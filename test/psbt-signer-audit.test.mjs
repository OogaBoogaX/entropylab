// Adversarial fixtures for the PSBT Signer Audit policy engine
// (src/js/psbt-signer-audit.js). Expected findings are written from the
// merged engineering spec, never from running the engine.
// Run with `npm test`.
import test from "node:test";
import assert from "node:assert/strict";
import { createECDH, createHash } from "node:crypto";
import { HDKey } from "../src/js/hdkey.js";
import { auditSigner, SIGNER_AUDIT_CODES } from "../src/js/psbt-signer-audit.js";
import { p2pkhScript, p2shScript, p2trKeyScript, p2wpkhScript } from "../src/js/addresses.js";
import { hex } from "../src/js/coders.js";
import { hash160, sha256 } from "../src/js/hashes.js";
import { secp256k1, secp256k1Ready } from "../src/js/secp256k1.js";
import { loadAppFunctions } from "./app-slice-harness.mjs";

// --- follow-up hardening: SA-4, SA-2, wallet-list guard ---

const FU_P2WPKH = `0014${"11".repeat(20)}`;
const FU_P2TR = `5120${"22".repeat(32)}`;
const FU_CHANGE_SCRIPT = `0014${"33".repeat(20)}`;

const fuDoc = (inputPairs, outputPairs, outScript = FU_CHANGE_SCRIPT) => ({
  tx: {
    version: 2,
    locktime: 0,
    inputs: [{ txid: "aa".repeat(32), vout: 0, scriptSig: "", sequence: 4294967295 }],
    outputs: [{ value: "10000", scriptPubKey: outScript }],
  },
  inputs: [inputPairs],
  outputs: [outputPairs],
  globals: [],
});

const fuWitnessUtxo = (scriptPubKey) => ({
  key: "01",
  name: "PSBT_IN_WITNESS_UTXO",
  value: "50c3000000000000",
  decoded: { value: "50000", scriptPubKey },
});

const fuTapKeySig = () => ({
  key: "13",
  name: "PSBT_IN_TAP_KEY_SIG",
  value: "44".repeat(64),
  decoded: { signature: "44".repeat(64) },
});

const fuOutDerivation = (fingerprint) => ({
  key: "02" + "55".repeat(33),
  name: "PSBT_OUT_BIP32_DERIVATION",
  value: "deadbeef" + "80000000",
  decoded: { pubkey: "55".repeat(33), fingerprint, path: "m/84'/0'/0'/0/0" },
});

const fuOutDerivationFor = (fingerprint, byte) => ({
  key: "02" + byte.repeat(33),
  name: "PSBT_OUT_BIP32_DERIVATION",
  value: "deadbeef" + "80000000",
  decoded: { pubkey: byte.repeat(33), fingerprint, path: "m/84'/0'/0'/0/0" },
});

test("SA-4: a Taproot signature field on a non-Taproot input is malformed", () => {
  const before = fuDoc([fuWitnessUtxo(FU_P2WPKH)], []);
  const after = fuDoc([fuWitnessUtxo(FU_P2WPKH), fuTapKeySig()], []);
  const result = auditSigner(before, after, {});
  const malformed = result.findings.filter((f) => f.code === "SIGNATURE_MALFORMED");
  assert.equal(malformed.length, 1);
  assert.equal(malformed[0].severity, "critical");
  assert.equal(malformed[0].scope, "input-map");
  assert.equal(malformed[0].index, 0);
  assert.equal(malformed[0].evidence.name, "PSBT_IN_TAP_KEY_SIG");
  assert.equal(result.verdict, "fail");

  // Control: the same field on a P2TR spent output is not malformed.
  const tapBefore = fuDoc([fuWitnessUtxo(FU_P2TR)], []);
  const tapAfter = fuDoc([fuWitnessUtxo(FU_P2TR), fuTapKeySig()], []);
  const tapResult = auditSigner(tapBefore, tapAfter, {});
  assert.equal(tapResult.findings.some((f) => f.code === "SIGNATURE_MALFORMED"), false);
});

test("SA-4: a Taproot signature field on an unknown spent output is not malformed", () => {
  const before = fuDoc([], []);
  const after = fuDoc([fuTapKeySig()], []);
  const result = auditSigner(before, after, {});
  assert.equal(result.findings.some((f) => f.code === "SIGNATURE_MALFORMED"), false);
  const unverified = result.findings.filter((f) => f.code === "SIGNATURE_UNVERIFIED");
  assert.equal(unverified.length, 1);
  assert.equal(unverified[0].severity, "critical");
  assert.equal(unverified[0].evidence.name, "PSBT_IN_TAP_KEY_SIG");
  assert.equal(result.verdict, "fail");
});

test("a malformed new signature does not count toward full_commitment", () => {
  const before = fuDoc([fuWitnessUtxo(FU_P2WPKH)], []);
  const after = fuDoc([fuWitnessUtxo(FU_P2WPKH), fuTapKeySig()], []);
  const result = auditSigner(before, after, {});
  assert.equal(result.findings.some((f) => f.code === "SIGNATURE_MALFORMED" && f.severity === "critical"), true);
  assert.equal(result.checks.sighashPolicy, "none");
});

test("SA-2: CHANGE_VERIFIED evidence carries a foreign fingerprint", () => {
  const before = fuDoc([], []);
  const after = fuDoc([], [fuOutDerivation("deadbeef")]);
  const result = auditSigner(before, after, {
    wallet: { fingerprints: ["aabbccdd"], scriptPubKeys: [FU_CHANGE_SCRIPT] },
  });
  const verified = result.findings.filter((f) => f.code === "CHANGE_VERIFIED");
  assert.equal(verified.length, 1);
  assert.equal(verified[0].severity, "info");
  assert.equal(verified[0].evidence.fingerprint, null);
  assert.equal(verified[0].evidence.foreignFingerprint, "deadbeef");
  // The script match is the authority; the metadata warning still fires.
  assert.equal(result.findings.some((f) => f.code === "METADATA_ADDED" && f.severity === "warning"), true);
});

test("SA-2: foreignFingerprint requires a non-empty wallet fingerprint list", () => {
  const before = fuDoc([], []);
  const after = fuDoc([], [fuOutDerivation("deadbeef")]);
  const scriptOnly = auditSigner(before, after, { wallet: { scriptPubKeys: [FU_CHANGE_SCRIPT] } });
  const verified = scriptOnly.findings.filter((f) => f.code === "CHANGE_VERIFIED");
  assert.equal(verified.length, 1);
  assert.equal("foreignFingerprint" in verified[0].evidence, false);

  const mixed = fuDoc([], [fuOutDerivationFor("aabbccdd", "55"), fuOutDerivationFor("deadbeef", "66")]);
  const mixedResult = auditSigner(before, mixed, { wallet: { fingerprints: ["aabbccdd"], scriptPubKeys: [FU_CHANGE_SCRIPT] } });
  const mixedVerified = mixedResult.findings.filter((f) => f.code === "CHANGE_VERIFIED");
  assert.equal(mixedVerified.length, 1);
  assert.equal(mixedVerified[0].evidence.fingerprint, "aabbccdd");
  assert.equal(mixedVerified[0].evidence.foreignFingerprint, "deadbeef");
});

test("malformed wallet lists are ignored entirely (fail closed)", () => {
  const before = fuDoc([], []);
  const after = fuDoc([], [fuOutDerivation("deadbeef")]);
  const noWallet = auditSigner(before, after, {});
  for (const wallet of [
    { fingerprints: "aabbccdd", scriptPubKeys: [FU_CHANGE_SCRIPT] },
    { fingerprints: ["aabbccdd"], scriptPubKeys: FU_CHANGE_SCRIPT },
  ]) {
    const result = auditSigner(before, after, { wallet });
    assert.deepEqual(result.findings, noWallet.findings);
    assert.equal(result.findings.some((f) => f.code === "CHANGE_VERIFIED"), false);
    assert.equal(result.findings.some((f) => f.code === "METADATA_ENRICHMENT"), false);
    assert.equal(result.checks.changeOutputs, noWallet.checks.changeOutputs);
  }
});

const P1_HEX = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
const P2_HEX = "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
const DERIV_VALUE = "12345678" + "54000080" + "00000080" + "00000080" + "00000000" + "00000000";
const SCRIPT1 = "0014" + "22".repeat(20);
const SCRIPT2 = "0014" + "33".repeat(20);
const SCRIPT3 = "0014" + "44".repeat(20);
// DER-shaped ECDSA signature (0x30 len 0x02 lenR R 0x02 lenS S), 71 bytes, so
// the PSBT value plus its sighash byte is 72 bytes. Shape only: never verified.
const derSig = (byte) => "3045" + "0221" + byte.repeat(33) + "0220" + byte.repeat(32);

const pair = (key, value, name, decoded) => ({ key, value, name, ...(decoded ? { decoded } : {}) });

const baseDoc = (overrides = {}) => ({
  tx: {
    version: 2,
    locktime: 0,
    inputs: [{ txid: "11".repeat(32), vout: 0, scriptSig: "", sequence: 4294967295 }],
    outputs: [{ value: 100000, scriptPubKey: SCRIPT1 }],
  },
  globals: [{ key: "00", value: "aa", name: "PSBT_GLOBAL_UNSIGNED_TX" }],
  inputs: [[
    pair("01", "cc", "PSBT_IN_WITNESS_UTXO", { value: "150000", scriptPubKey: SCRIPT1 }),
    pair("06" + P1_HEX, DERIV_VALUE, "PSBT_IN_BIP32_DERIVATION", { pubkey: P1_HEX, fingerprint: "12345678", path: "m/84'/0'/0'/0/0" }),
  ]],
  outputs: [[]],
  fee: { known: true, sats: "50000" },
  psbtVersion: 0,
  ...overrides,
});

const changeDoc = (overrides = {}) => {
  const d = baseDoc();
  d.tx.outputs = [
    { value: 100000, scriptPubKey: SCRIPT1 },
    { value: 40000, scriptPubKey: SCRIPT2 },
  ];
  d.outputs = [[], [pair("06" + P1_HEX, DERIV_VALUE, "PSBT_OUT_BIP32_DERIVATION", { pubkey: P1_HEX, fingerprint: "12345678", path: "m/84'/0'/0'/0/1" })]];
  d.fee = { known: true, sats: "10000" };
  return { ...d, ...overrides };
};

const withSig = (doc, pubkey, lastByte) => {
  const d = structuredClone(doc);
  const signature = derSig("11");
  d.inputs[0].push(pair("02" + pubkey, signature + lastByte, "PSBT_IN_PARTIAL_SIG", {
    pubkey,
    signature,
    sighash: "SIGHASH_ALL",
  }));
  return d;
};

const f10Docs = () => {
  const before = baseDoc();
  const after = withSig(before, P1_HEX, "01");
  const verification = { complete: true, signatures: [{ index: 0, name: "PSBT_IN_PARTIAL_SIG", pubkey: P1_HEX, key: "02" + P1_HEX, valid: true }] };
  return { before, after, verification };
};

test("SIGNER_AUDIT_CODES is frozen and complete", () => {
  assert.ok(Object.isFrozen(SIGNER_AUDIT_CODES));
  for (const code of ["DOC_UNDECODABLE", "TX_REORDERED", "SIGNATURE_ADDED", "FINALIZED", "CHANGE_VERIFIED"]) {
    assert.ok(SIGNER_AUDIT_CODES.includes(code), `missing ${code}`);
  }
});

test("F1 a changed destination output fails the audit", () => {
  const before = baseDoc();
  const after = baseDoc({ tx: { ...before.tx, outputs: [{ value: 100000, scriptPubKey: SCRIPT2 }] } });
  const report = auditSigner(before, after);
  assert.equal(report.verdict, "fail");
  assert.deepEqual(report.findings.map((f) => [f.code, f.severity]), [["TX_OUTPUT_CHANGED", "critical"]]);
  assert.equal(report.findings[0].evidence.index, 0);
  assert.equal(report.findings[0].evidence.field, "output[0].scriptPubKey");
  assert.equal(report.findings[0].evidence.kind, "changed");
  assert.equal(report.checks.transactionBody, "changed");
  assert.equal(report.checks.metadata, "unchanged");
});

test("F2 a replaced change output is a transaction change and a wallet mismatch", () => {
  const before = changeDoc();
  const after = changeDoc({ tx: { ...before.tx, outputs: [before.tx.outputs[0], { value: 40000, scriptPubKey: SCRIPT3 }] } });

  const noWallet = auditSigner(before, after);
  assert.deepEqual(noWallet.findings.map((f) => [f.code, f.severity]), [["TX_OUTPUT_CHANGED", "critical"]]);
  assert.equal(noWallet.findings[0].evidence.index, 1);

  const wallet = { fingerprints: ["12345678"], scriptPubKeys: [before.tx.outputs[1].scriptPubKey] };
  const mismatch = auditSigner(before, after, { wallet });
  assert.deepEqual(mismatch.findings.map((f) => [f.code, f.severity]), [
    ["TX_OUTPUT_CHANGED", "critical"],
    ["CHANGE_NOT_FROM_WALLET", "critical"],
  ]);
  assert.equal(mismatch.findings[1].evidence.index, 1);
  assert.equal(mismatch.findings[1].evidence.fingerprint, "12345678");
  assert.equal(mismatch.checks.changeOutputs, "not_from_wallet");

  const unverified = auditSigner(before, after, { wallet: { fingerprints: ["12345678"] } });
  assert.deepEqual(unverified.findings.map((f) => [f.code, f.severity]), [
    ["TX_OUTPUT_CHANGED", "critical"],
    ["CHANGE_UNVERIFIED", "warning"],
  ]);
});

test("F3/F4 an amount change moves the fee and is not a separate finding", () => {
  const before = changeDoc();
  const after = changeDoc({
    tx: { ...before.tx, outputs: [{ value: 99000, scriptPubKey: SCRIPT1 }, before.tx.outputs[1]] },
    fee: { known: true, sats: "11000" },
  });
  const report = auditSigner(before, after);
  assert.deepEqual(report.findings.map((f) => [f.code, f.severity]), [["TX_OUTPUT_CHANGED", "critical"]]);
  assert.equal(report.findings[0].evidence.field, "output[0].value");
  assert.equal(report.findings[0].evidence.before, 100000);
  assert.equal(report.findings[0].evidence.after, 99000);
  assert.equal(report.stats.feeBefore, 10000);
  assert.equal(report.stats.feeAfter, 11000);
  assert.equal(report.stats.feeAfter, report.stats.feeBefore + 1000);
});

test("F5 a changed prevout fails the audit", () => {
  const before = baseDoc();
  const after = baseDoc({ tx: { ...before.tx, inputs: [{ ...before.tx.inputs[0], txid: "33".repeat(32) }] } });
  const report = auditSigner(before, after);
  assert.deepEqual(report.findings.map((f) => [f.code, f.severity]), [["TX_INPUT_CHANGED", "critical"]]);
  assert.equal(report.findings[0].evidence.field, "input[0].txid");

  const voutAfter = baseDoc({ tx: { ...before.tx, inputs: [{ ...before.tx.inputs[0], vout: 1 }] } });
  const voutReport = auditSigner(before, voutAfter);
  assert.deepEqual(voutReport.findings.map((f) => [f.code, f.severity]), [["TX_INPUT_CHANGED", "critical"]]);
  assert.equal(voutReport.findings[0].evidence.field, "input[0].vout");
});

test("F6 a changed sequence fails the audit", () => {
  const before = baseDoc();
  const after = baseDoc({ tx: { ...before.tx, inputs: [{ ...before.tx.inputs[0], sequence: 4294967293 }] } });
  const report = auditSigner(before, after);
  assert.deepEqual(report.findings.map((f) => [f.code, f.severity]), [["TX_INPUT_CHANGED", "critical"]]);
  assert.equal(report.findings[0].evidence.field, "input[0].sequence");
  assert.equal(report.findings[0].evidence.before, 4294967295);
  assert.equal(report.findings[0].evidence.after, 4294967293);
});

test("F7 locktime and version changes fail the audit", () => {
  const before = baseDoc();
  const locktimeAfter = baseDoc({ tx: { ...before.tx, locktime: 800000 } });
  const locktimeReport = auditSigner(before, locktimeAfter);
  assert.deepEqual(locktimeReport.findings.map((f) => [f.code, f.severity]), [["TX_LOCKTIME_CHANGED", "critical"]]);
  assert.equal(locktimeReport.findings[0].evidence.before, 0);
  assert.equal(locktimeReport.findings[0].evidence.after, 800000);

  const versionAfter = baseDoc({ tx: { ...before.tx, version: 1 } });
  const versionReport = auditSigner(before, versionAfter);
  assert.deepEqual(versionReport.findings.map((f) => [f.code, f.severity]), [["TX_VERSION_CHANGED", "critical"]]);
});

test("F8 a reordered transaction is reported once and suppresses per-index changes", () => {
  const base = baseDoc();
  const inputs = [
    { txid: "11".repeat(32), vout: 0, scriptSig: "", sequence: 4294967295 },
    { txid: "22".repeat(32), vout: 1, scriptSig: "", sequence: 4294967295 },
  ];
  const before = baseDoc({ tx: { ...base.tx, inputs: [inputs[0], inputs[1]] }, inputs: [[], []] });
  const after = baseDoc({ tx: { ...base.tx, inputs: [inputs[1], inputs[0]] }, inputs: [[], []] });
  const report = auditSigner(before, after);
  assert.deepEqual(report.findings.map((f) => [f.code, f.severity]), [["TX_REORDERED", "critical"]]);
  assert.equal(report.findings[0].evidence.dimension, "inputs");
  assert.deepEqual(report.findings[0].evidence.order, [1, 0]);
  assert.equal(report.verdict, "fail");

  const outputs = [
    { value: 100000, scriptPubKey: SCRIPT1 },
    { value: 40000, scriptPubKey: SCRIPT2 },
  ];
  const outBefore = baseDoc({ tx: { ...base.tx, outputs: [outputs[0], outputs[1]] }, outputs: [[], []] });
  const outAfter = baseDoc({ tx: { ...base.tx, outputs: [outputs[1], outputs[0]] }, outputs: [[], []] });
  const outReport = auditSigner(outBefore, outAfter);
  assert.deepEqual(outReport.findings.map((f) => [f.code, f.severity]), [["TX_REORDERED", "critical"]]);
  assert.equal(outReport.findings[0].evidence.dimension, "outputs");
  assert.deepEqual(outReport.findings[0].evidence.order, [1, 0]);
});

test("F9 a changed UTXO declaration is transaction-critical", () => {
  const before = baseDoc();
  const after = baseDoc({ inputs: [[
    pair("01", "dd", "PSBT_IN_WITNESS_UTXO", { value: "149000", scriptPubKey: SCRIPT1 }),
    before.inputs[0][1],
  ]] });
  const report = auditSigner(before, after);
  assert.deepEqual(report.findings.map((f) => [f.code, f.severity]), [["UTXO_DECLARATION_CHANGED", "critical"]]);
  assert.equal(report.findings[0].evidence.index, 0);
  assert.equal(report.findings[0].evidence.name, "PSBT_IN_WITNESS_UTXO");
  assert.equal(report.findings[0].evidence.kind, "changed");
  assert.equal(report.findings[0].evidence.beforeValue, 150000);
  assert.equal(report.findings[0].evidence.afterValue, 149000);
  assert.equal(report.checks.utxoDeclarations, "changed");
  assert.equal(report.checks.transactionBody, "unchanged");
});

test("F9b a changed non-witness UTXO declaration is transaction-critical", () => {
  const before = baseDoc({ inputs: [[
    pair("00", "aa", "PSBT_IN_NON_WITNESS_UTXO", { txid: "11".repeat(32), outputCount: 1, prevout: { vout: 0, value: "150000", scriptPubKey: SCRIPT1 } }),
    pair("06" + P1_HEX, DERIV_VALUE, "PSBT_IN_BIP32_DERIVATION", { pubkey: P1_HEX, fingerprint: "12345678", path: "m/84'/0'/0'/0/0" }),
  ]] });
  const after = baseDoc({ inputs: [[
    pair("00", "bb", "PSBT_IN_NON_WITNESS_UTXO", { txid: "11".repeat(32), outputCount: 1, prevout: { vout: 0, value: "149000", scriptPubKey: SCRIPT1 } }),
    before.inputs[0][1],
  ]] });
  const report = auditSigner(before, after);
  assert.deepEqual(report.findings.map((f) => [f.code, f.severity]), [["UTXO_DECLARATION_CHANGED", "critical"]]);
  assert.equal(report.findings[0].evidence.name, "PSBT_IN_NON_WITNESS_UTXO");
  assert.equal(report.findings[0].evidence.beforeValue, 150000);
  assert.equal(report.findings[0].evidence.afterValue, 149000);
});

test("F10 a verified signature addition is the only finding", () => {
  const { before, after, verification } = f10Docs();
  const report = auditSigner(before, after, { verification });
  assert.equal(report.verdict, "pass");
  assert.deepEqual(report.findings.map((f) => [f.code, f.severity]), [["SIGNATURE_ADDED", "info"]]);
  assert.equal(report.findings[0].evidence.index, 0);
  assert.equal(report.findings[0].evidence.name, "PSBT_IN_PARTIAL_SIG");
  assert.equal(report.findings[0].evidence.pubkey, P1_HEX);
  assert.equal(report.findings[0].evidence.sighashAppended, 1);
  assert.equal(report.checks.transactionBody, "unchanged");
  assert.equal(report.checks.utxoDeclarations, "unchanged");
  assert.equal(report.checks.signatures, "valid");
  assert.equal(report.checks.sighashPolicy, "full_commitment");
  assert.equal(report.checks.signerKeys, "match");
  assert.equal(report.checks.metadata, "unchanged");
});

test("F11-F13 SIGHASH_NONE, SINGLE and ANYONECANPAY are flagged", () => {
  const before = baseDoc();
  for (const [lastByte, appended] of [["02", 2], ["03", 3], ["81", 0x81]]) {
    const after = withSig(before, P1_HEX, lastByte);
    const verification = { complete: true, signatures: [{ index: 0, name: "PSBT_IN_PARTIAL_SIG", pubkey: P1_HEX, key: "02" + P1_HEX, valid: true }] };
    const report = auditSigner(before, after, { verification });
    assert.deepEqual(report.findings.map((f) => [f.code, f.severity]), [
      ["SIGNATURE_ADDED", "info"],
      ["SIGHASH_WEAK", "critical"],
    ]);
    assert.equal(report.findings[1].evidence.appended, appended);
    assert.equal(report.verdict, "fail");
    assert.equal(report.checks.sighashPolicy, "weak");
  }
});

test("F13b a weak sighash the original PSBT declared is not flagged", () => {
  const before = baseDoc({ inputs: [[
    pair("01", "cc", "PSBT_IN_WITNESS_UTXO", { value: "150000", scriptPubKey: SCRIPT1 }),
    pair("06" + P1_HEX, DERIV_VALUE, "PSBT_IN_BIP32_DERIVATION", { pubkey: P1_HEX, fingerprint: "12345678", path: "m/84'/0'/0'/0/0" }),
    pair("03", "02000000", "PSBT_IN_SIGHASH_TYPE", { sighash: "SIGHASH_NONE", sighashType: 2 }),
  ]] });
  const after = withSig(before, P1_HEX, "02");
  const verification = { complete: true, signatures: [{ index: 0, name: "PSBT_IN_PARTIAL_SIG", pubkey: P1_HEX, key: "02" + P1_HEX, valid: true }] };
  const report = auditSigner(before, after, { verification });
  assert.deepEqual(report.findings.map((f) => [f.code, f.severity]), [["SIGNATURE_ADDED", "info"]]);
  assert.equal(report.checks.sighashPolicy, "weak_as_requested");
  assert.equal(report.verdict, "pass");
});

test("F13c declaration-only weak values are critical", () => {
  for (const value of ["02000000", "03000000", "81000000"]) {
    const before = baseDoc();
    const after = baseDoc({ inputs: [[
      ...before.inputs[0],
      pair("03", value, "PSBT_IN_SIGHASH_TYPE", { sighash: "SIGHASH_NONE", sighashType: parseInt(value.slice(0, 2), 16) }),
    ]] });
    const report = auditSigner(before, after);
    assert.deepEqual(report.findings.map((f) => [f.code, f.severity]), [["SIGHASH_DECLARATION_ADDED", "critical"]]);
    assert.equal(report.verdict, "fail");
  }
});

test("F14 Taproot SIGHASH_DEFAULT is clean", () => {
  const xonly = P1_HEX.slice(2);
  const before = baseDoc({ inputs: [[
    pair("01", "cc", "PSBT_IN_WITNESS_UTXO", { value: "150000", scriptPubKey: "5120" + "22".repeat(32) }),
    pair("17", xonly, "PSBT_IN_TAP_INTERNAL_KEY", { xonly }),
  ]] });
  const after = structuredClone(before);
  after.inputs[0].push(pair("13", "11".repeat(64), "PSBT_IN_TAP_KEY_SIG", { signature: "11".repeat(64), sighash: "SIGHASH_DEFAULT" }));
  const verification = { complete: true, signatures: [{ index: 0, name: "PSBT_IN_TAP_KEY_SIG", pubkey: null, key: "13", valid: true }] };
  const report = auditSigner(before, after, { verification });
  assert.equal(report.verdict, "pass");
  assert.deepEqual(report.findings.map((f) => [f.code, f.severity]), [["SIGNATURE_ADDED", "info"]]);
  assert.equal(report.findings[0].evidence.sighashAppended, 0);
  assert.equal(report.checks.sighashPolicy, "full_commitment");
});

test("F14b SIGHASH_DEFAULT on a non-taproot input is undefined", () => {
  const xonly = P1_HEX.slice(2);
  const before = baseDoc({ inputs: [[
    pair("01", "cc", "PSBT_IN_WITNESS_UTXO", { value: "150000", scriptPubKey: SCRIPT1 }),
  ]] });
  const after = structuredClone(before);
  after.inputs[0].push(pair("17", xonly, "PSBT_IN_TAP_INTERNAL_KEY", { xonly }));
  after.inputs[0].push(pair("03", "00000000", "PSBT_IN_SIGHASH_TYPE", { sighash: "SIGHASH_DEFAULT", sighashType: 0 }));
  const report = auditSigner(before, after);
  assert.equal(report.verdict, "fail");
  assert.ok(report.findings.some((f) => f.code === "SIGHASH_UNDEFINED" && f.severity === "critical"));
});

test("F15 an unexpected signer pubkey fails the audit", () => {
  const before = baseDoc();
  const after = withSig(before, P2_HEX, "01");
  const verification = { complete: true, signatures: [{ index: 0, name: "PSBT_IN_PARTIAL_SIG", pubkey: P2_HEX, key: "02" + P2_HEX, valid: true }] };
  const report = auditSigner(before, after, { verification });
  assert.deepEqual(report.findings.map((f) => [f.code, f.severity]), [["UNEXPECTED_SIGNER", "critical"]]);
  assert.equal(report.findings[0].evidence.pubkey, P2_HEX);
  assert.deepEqual(report.findings[0].evidence.expectedKeys, [P1_HEX]);
  assert.equal(report.verdict, "fail");
  assert.equal(report.checks.signerKeys, "unexpected");
});

test("F15b a cosigner key named by the original PSBT is expected", () => {
  const before = baseDoc({ inputs: [[
    pair("01", "cc", "PSBT_IN_WITNESS_UTXO", { value: "150000", scriptPubKey: SCRIPT1 }),
    pair("06" + P1_HEX, DERIV_VALUE, "PSBT_IN_BIP32_DERIVATION", { pubkey: P1_HEX, fingerprint: "12345678", path: "m/84'/0'/0'/0/0" }),
    pair("06" + P2_HEX, DERIV_VALUE, "PSBT_IN_BIP32_DERIVATION", { pubkey: P2_HEX, fingerprint: "12345678", path: "m/84'/0'/0'/0/1" }),
    pair("02" + P1_HEX, derSig("11") + "01", "PSBT_IN_PARTIAL_SIG", { pubkey: P1_HEX, signature: derSig("11"), sighash: "SIGHASH_ALL" }),
  ]] });
  const after = structuredClone(before);
  after.inputs[0].push(pair("02" + P2_HEX, derSig("22") + "01", "PSBT_IN_PARTIAL_SIG", { pubkey: P2_HEX, signature: derSig("22"), sighash: "SIGHASH_ALL" }));
  const verification = { complete: true, signatures: [{ index: 0, name: "PSBT_IN_PARTIAL_SIG", pubkey: P2_HEX, key: "02" + P2_HEX, valid: true }] };
  const report = auditSigner(before, after, { verification });
  assert.deepEqual(report.findings.map((f) => [f.code, f.severity]), [["SIGNATURE_ADDED", "info"]]);
});

test("F16 a fingerprint mismatch is critical and suppresses METADATA_CHANGED", () => {
  const before = baseDoc();
  const after = baseDoc({ inputs: [[
    pair("01", "cc", "PSBT_IN_WITNESS_UTXO", { value: "150000", scriptPubKey: SCRIPT1 }),
    pair("06" + P1_HEX, "87654321" + DERIV_VALUE.slice(8), "PSBT_IN_BIP32_DERIVATION", { pubkey: P1_HEX, fingerprint: "87654321", path: "m/84'/0'/0'/0/0" }),
  ]] });
  const report = auditSigner(before, after);
  assert.deepEqual(report.findings.map((f) => [f.code, f.severity]), [["FINGERPRINT_MISMATCH", "critical"]]);
  assert.equal(report.findings[0].evidence.fingerprintBefore, "12345678");
  assert.equal(report.findings[0].evidence.fingerprintAfter, "87654321");
});

test("F16b a derivation path mismatch is critical", () => {
  const before = baseDoc();
  const after = baseDoc({ inputs: [[
    pair("01", "cc", "PSBT_IN_WITNESS_UTXO", { value: "150000", scriptPubKey: SCRIPT1 }),
    pair("06" + P1_HEX, DERIV_VALUE.slice(0, -8) + "01000000", "PSBT_IN_BIP32_DERIVATION", { pubkey: P1_HEX, fingerprint: "12345678", path: "m/84'/0'/0'/0/1" }),
  ]] });
  const report = auditSigner(before, after);
  assert.deepEqual(report.findings.map((f) => [f.code, f.severity]), [["FINGERPRINT_MISMATCH", "critical"]]);
  assert.equal(report.findings[0].evidence.pathBefore, "m/84'/0'/0'/0/0");
  assert.equal(report.findings[0].evidence.pathAfter, "m/84'/0'/0'/0/1");
});

test("F17 an unexpected metadata addition is a warning, not a failure", () => {
  const before = baseDoc();
  const after = baseDoc({ inputs: [[...before.inputs[0], pair("04", "51", "PSBT_IN_REDEEM_SCRIPT")]] });
  const report = auditSigner(before, after);
  assert.deepEqual(report.findings.map((f) => [f.code, f.severity]), [["METADATA_ADDED", "warning"]]);
  assert.equal(report.findings[0].evidence.scope, "input-map");
  assert.equal(report.findings[0].evidence.index, 0);
  assert.equal(report.findings[0].evidence.name, "PSBT_IN_REDEEM_SCRIPT");
  assert.equal(report.verdict, "pass");
  assert.equal(report.checks.metadata, "additions");

  const proprietaryAfter = baseDoc({ globals: [...before.globals, pair("fc01", "aa", "PSBT_GLOBAL_PROPRIETARY")] });
  const proprietaryReport = auditSigner(before, proprietaryAfter);
  assert.deepEqual(proprietaryReport.findings.map((f) => [f.code, f.severity]), [["METADATA_ADDED", "warning"]]);
});

test("F18 a derivation for a new signature is enrichment", () => {
  const before = baseDoc({ inputs: [[
    pair("01", "cc", "PSBT_IN_WITNESS_UTXO", { value: "150000", scriptPubKey: SCRIPT1 }),
    pair("06" + P1_HEX, DERIV_VALUE, "PSBT_IN_BIP32_DERIVATION", { pubkey: P1_HEX, fingerprint: "12345678", path: "m/84'/0'/0'/0/0" }),
    pair("06" + P2_HEX, DERIV_VALUE, "PSBT_IN_BIP32_DERIVATION", { pubkey: P2_HEX, fingerprint: "12345678", path: "m/84'/0'/0'/0/1" }),
  ]] });
  const after = structuredClone(before);
  after.inputs[0].push(pair("06" + P2_HEX, DERIV_VALUE, "PSBT_IN_BIP32_DERIVATION", { pubkey: P2_HEX, fingerprint: "12345678", path: "m/84'/0'/0'/0/1" }));
  after.inputs[0].push(pair("02" + P2_HEX, derSig("22") + "01", "PSBT_IN_PARTIAL_SIG", { pubkey: P2_HEX, signature: derSig("22"), sighash: "SIGHASH_ALL" }));
  const verification = { complete: true, signatures: [{ index: 0, name: "PSBT_IN_PARTIAL_SIG", pubkey: P2_HEX, key: "02" + P2_HEX, valid: true }] };
  const report = auditSigner(before, after, { verification });
  assert.deepEqual(report.findings.map((f) => [f.code, f.severity]), [
    ["METADATA_ENRICHMENT", "info"],
    ["SIGNATURE_ADDED", "info"],
  ]);
  assert.equal(report.verdict, "pass");
});

test("F18b enrichment consistency: unmatched derivation, verified output, global xpub", () => {
  const before = baseDoc();
  const unmatched = baseDoc({ inputs: [[...before.inputs[0], pair("06" + P2_HEX, DERIV_VALUE, "PSBT_IN_BIP32_DERIVATION", { pubkey: P2_HEX, fingerprint: "12345678", path: "m/84'/0'/0'/0/1" })]] });
  const unmatchedReport = auditSigner(before, unmatched);
  assert.deepEqual(unmatchedReport.findings.map((f) => [f.code, f.severity]), [["METADATA_ADDED", "warning"]]);

  const outBefore = changeDoc({ outputs: [[], []] });
  const outAfter = changeDoc();
  const wallet = { fingerprints: ["12345678"], scriptPubKeys: [outAfter.tx.outputs[1].scriptPubKey] };
  const verifiedReport = auditSigner(outBefore, outAfter, { wallet });
  assert.deepEqual(verifiedReport.findings.map((f) => [f.code, f.severity]), [
    ["METADATA_ENRICHMENT", "info"],
    ["CHANGE_VERIFIED", "info"],
  ]);
  const noWalletReport = auditSigner(outBefore, outAfter);
  assert.deepEqual(noWalletReport.findings.map((f) => [f.code, f.severity]), [["METADATA_ADDED", "warning"]]);

  const xpubAfter = baseDoc({ globals: [...before.globals, pair("01aa", "bb", "PSBT_GLOBAL_XPUB")] });
  const xpubReport = auditSigner(before, xpubAfter);
  assert.deepEqual(xpubReport.findings.map((f) => [f.code, f.severity]), [["METADATA_ENRICHMENT", "info"]]);
});

test("#1670 a tap internal key is not enrichment for script-list-only verification", () => {
  const xonly = P1_HEX.slice(2);
  const internalKey = (value) => pair("05", value, "PSBT_OUT_TAP_INTERNAL_KEY", { xonly: value });
  const walletFor = (scriptPubKey) => ({ fingerprints: ["12345678"], scriptPubKeys: [scriptPubKey] });
  const findingsOf = (report) => report.findings.map((f) => [f.code, f.severity]);

  const legacyBefore = fuDoc([], [fuOutDerivation("12345678")]);
  const legacyAfter = fuDoc([], [fuOutDerivation("12345678"), internalKey(xonly)]);
  assert.deepEqual(findingsOf(auditSigner(legacyBefore, legacyAfter, { wallet: walletFor(FU_CHANGE_SCRIPT) })), [
    ["METADATA_ADDED", "warning"],
    ["CHANGE_VERIFIED", "info"],
  ]);

  const tapDerivation = pair("07" + xonly, DERIV_VALUE, "PSBT_OUT_TAP_BIP32_DERIVATION", {
    xonly,
    fingerprint: "12345678",
    path: "m/86'/0'/0'/1/0",
  });
  const tapReport = (addedKey) => {
    const before = fuDoc([], [tapDerivation], FU_P2TR);
    const after = fuDoc([], [tapDerivation, internalKey(addedKey)], FU_P2TR);
    return auditSigner(before, after, { wallet: walletFor(FU_P2TR) });
  };
  assert.deepEqual(findingsOf(tapReport(xonly)), [
    ["METADATA_ADDED", "warning"],
    ["CHANGE_VERIFIED", "info"],
  ]);
  assert.deepEqual(findingsOf(tapReport(P2_HEX.slice(2))), [
    ["METADATA_ADDED", "warning"],
    ["CHANGE_VERIFIED", "info"],
  ]);

  // The derivation and internal key are both signer-added. The script list
  // verifies the output, but it checks no derivation record.
  const addedBefore = fuDoc([], [], FU_P2TR);
  const addedAfter = fuDoc([], [tapDerivation, internalKey(xonly)], FU_P2TR);
  const addedReport = auditSigner(addedBefore, addedAfter, { wallet: walletFor(FU_P2TR) });
  const addedInternal = addedReport.findings.find((f) => f.evidence?.name === "PSBT_OUT_TAP_INTERNAL_KEY");
  assert.equal(addedInternal?.code, "METADATA_ADDED");
  assert.equal(addedInternal?.severity, "warning");
  assert.ok(addedReport.findings.some((f) => f.code === "METADATA_ENRICHMENT"
    && f.evidence?.name === "PSBT_OUT_TAP_BIP32_DERIVATION"));
  assert.ok(addedReport.findings.some((f) => f.code === "CHANGE_VERIFIED"));
});

test("F19 finalization-only change is a verified transition", () => {
  const before = baseDoc({ inputs: [[
    pair("01", "cc", "PSBT_IN_WITNESS_UTXO", { value: "150000", scriptPubKey: SCRIPT1 }),
    pair("06" + P1_HEX, DERIV_VALUE, "PSBT_IN_BIP32_DERIVATION", { pubkey: P1_HEX, fingerprint: "12345678", path: "m/84'/0'/0'/0/0" }),
    pair("03", "01000000", "PSBT_IN_SIGHASH_TYPE", { sighash: "SIGHASH_ALL", sighashType: 1 }),
    pair("02" + P1_HEX, derSig("11") + "01", "PSBT_IN_PARTIAL_SIG", { pubkey: P1_HEX, signature: derSig("11"), sighash: "SIGHASH_ALL" }),
  ]] });
  const after = baseDoc({ inputs: [[
    pair("01", "cc", "PSBT_IN_WITNESS_UTXO", { value: "150000", scriptPubKey: SCRIPT1 }),
    pair("08", "aa", "PSBT_IN_FINAL_SCRIPTWITNESS"),
  ]] });
  const verification = { complete: true, signatures: [{ index: 0, name: "PSBT_IN_FINAL_SCRIPTWITNESS", pubkey: P1_HEX, key: "08", valid: true }] };
  const report = auditSigner(before, after, { verification });
  assert.equal(report.verdict, "pass");
  assert.deepEqual(report.findings.map((f) => [f.code, f.severity]), [["FINALIZED", "info"]]);
  assert.ok(report.findings[0].evidence.finalFields.includes("PSBT_IN_FINAL_SCRIPTWITNESS"));
  assert.ok(report.findings[0].evidence.removedFields.includes("PSBT_IN_BIP32_DERIVATION"));
  assert.equal(report.findings.some((f) => f.code === "FIELD_REMOVED"), false);
  assert.equal(report.findings.some((f) => f.code === "SIGNATURE_REMOVED"), false);
});

test("F19b unverified finalization fails closed", () => {
  const before = baseDoc({ inputs: [[
    pair("01", "cc", "PSBT_IN_WITNESS_UTXO", { value: "150000", scriptPubKey: SCRIPT1 }),
    pair("06" + P1_HEX, DERIV_VALUE, "PSBT_IN_BIP32_DERIVATION", { pubkey: P1_HEX, fingerprint: "12345678", path: "m/84'/0'/0'/0/0" }),
  ]] });
  const after = baseDoc({ inputs: [[
    pair("01", "cc", "PSBT_IN_WITNESS_UTXO", { value: "150000", scriptPubKey: SCRIPT1 }),
    pair("08", "aa", "PSBT_IN_FINAL_SCRIPTWITNESS"),
  ]] });
  const noSignatures = auditSigner(before, after, { verification: { complete: false, signatures: [] } });
  assert.deepEqual(noSignatures.findings.map((f) => [f.code, f.severity]), [["FINALIZATION_INVALID", "critical"]]);
  assert.equal(noSignatures.findings[0].evidence.reason, "no_signatures");
  assert.equal(noSignatures.verdict, "fail");

  const invalid = auditSigner(before, after, { verification: { complete: true, signatures: [{ index: 0, name: "PSBT_IN_FINAL_SCRIPTWITNESS", pubkey: P1_HEX, key: "08", valid: false }] } });
  assert.equal(invalid.findings[0].evidence.reason, "signature_invalid");

  const unchecked = auditSigner(before, after, { verification: { complete: true, signatures: [{ index: 0, name: "PSBT_IN_FINAL_SCRIPTWITNESS", pubkey: P1_HEX, key: "08", valid: null }] } });
  assert.equal(unchecked.findings[0].evidence.reason, "unverified");
});

test("F19c finalization never clears the UTXO, unknown pairs or final fields", () => {
  const before = baseDoc({ inputs: [[
    pair("01", "cc", "PSBT_IN_WITNESS_UTXO", { value: "150000", scriptPubKey: SCRIPT1 }),
    pair("06" + P1_HEX, DERIV_VALUE, "PSBT_IN_BIP32_DERIVATION", { pubkey: P1_HEX, fingerprint: "12345678", path: "m/84'/0'/0'/0/0" }),
    pair("03", "01000000", "PSBT_IN_SIGHASH_TYPE", { sighash: "SIGHASH_ALL", sighashType: 1 }),
    pair("02" + P1_HEX, derSig("11") + "01", "PSBT_IN_PARTIAL_SIG", { pubkey: P1_HEX, signature: derSig("11"), sighash: "SIGHASH_ALL" }),
  ]] });
  const verification = { complete: true, signatures: [{ index: 0, name: "PSBT_IN_FINAL_SCRIPTWITNESS", pubkey: P1_HEX, key: "08", valid: true }] };

  const droppedUtxo = baseDoc({ inputs: [[pair("08", "aa", "PSBT_IN_FINAL_SCRIPTWITNESS")]] });
  const utxoReport = auditSigner(before, droppedUtxo, { verification });
  assert.deepEqual(utxoReport.findings.map((f) => [f.code, f.severity]), [
    ["UTXO_DECLARATION_CHANGED", "critical"],
    ["FINALIZED", "info"],
  ]);

  const withUnknown = baseDoc({ inputs: [[
    pair("01", "cc", "PSBT_IN_WITNESS_UTXO", { value: "150000", scriptPubKey: SCRIPT1 }),
    pair("06" + P1_HEX, DERIV_VALUE, "PSBT_IN_BIP32_DERIVATION", { pubkey: P1_HEX, fingerprint: "12345678", path: "m/84'/0'/0'/0/0" }),
    pair("03", "01000000", "PSBT_IN_SIGHASH_TYPE", { sighash: "SIGHASH_ALL", sighashType: 1 }),
    pair("02" + P1_HEX, derSig("11") + "01", "PSBT_IN_PARTIAL_SIG", { pubkey: P1_HEX, signature: derSig("11"), sighash: "SIGHASH_ALL" }),
    pair("fc01", "aa", null),
  ]] });
  const unknownAfter = baseDoc({ inputs: [[
    pair("01", "cc", "PSBT_IN_WITNESS_UTXO", { value: "150000", scriptPubKey: SCRIPT1 }),
    pair("08", "aa", "PSBT_IN_FINAL_SCRIPTWITNESS"),
  ]] });
  const unknownReport = auditSigner(withUnknown, unknownAfter, { verification });
  assert.deepEqual(unknownReport.findings.map((f) => [f.code, f.severity]), [
    ["FIELD_REMOVED", "critical"],
    ["FINALIZED", "info"],
  ]);

  const finalBefore = baseDoc({ inputs: [[
    pair("01", "cc", "PSBT_IN_WITNESS_UTXO", { value: "150000", scriptPubKey: SCRIPT1 }),
    pair("08", "aa", "PSBT_IN_FINAL_SCRIPTWITNESS"),
  ]] });
  const finalAfter = baseDoc({ inputs: [[pair("01", "cc", "PSBT_IN_WITNESS_UTXO", { value: "150000", scriptPubKey: SCRIPT1 })]] });
  const finalReport = auditSigner(finalBefore, finalAfter, { verification });
  assert.deepEqual(finalReport.findings.map((f) => [f.code, f.severity]), [["SIGNATURE_REMOVED", "critical"]]);
});

test("F20 a pre-existing signature removed or changed fails", () => {
  const before = baseDoc({ inputs: [[
    pair("01", "cc", "PSBT_IN_WITNESS_UTXO", { value: "150000", scriptPubKey: SCRIPT1 }),
    pair("06" + P1_HEX, DERIV_VALUE, "PSBT_IN_BIP32_DERIVATION", { pubkey: P1_HEX, fingerprint: "12345678", path: "m/84'/0'/0'/0/0" }),
    pair("02" + P1_HEX, derSig("11") + "01", "PSBT_IN_PARTIAL_SIG", { pubkey: P1_HEX, signature: derSig("11"), sighash: "SIGHASH_ALL" }),
  ]] });
  const removed = baseDoc({ inputs: [[
    pair("01", "cc", "PSBT_IN_WITNESS_UTXO", { value: "150000", scriptPubKey: SCRIPT1 }),
    pair("06" + P1_HEX, DERIV_VALUE, "PSBT_IN_BIP32_DERIVATION", { pubkey: P1_HEX, fingerprint: "12345678", path: "m/84'/0'/0'/0/0" }),
  ]] });
  const removedReport = auditSigner(before, removed);
  assert.deepEqual(removedReport.findings.map((f) => [f.code, f.severity]), [["SIGNATURE_REMOVED", "critical"]]);
  assert.equal(removedReport.findings[0].evidence.index, 0);
  assert.equal(removedReport.findings[0].evidence.name, "PSBT_IN_PARTIAL_SIG");

  const changed = structuredClone(before);
  changed.inputs[0][2] = pair("02" + P1_HEX, derSig("11") + "81", "PSBT_IN_PARTIAL_SIG", { pubkey: P1_HEX, signature: derSig("11"), sighash: "SIGHASH_ALL" });
  const changedReport = auditSigner(before, changed);
  assert.deepEqual(changedReport.findings.map((f) => [f.code, f.severity]), [["SIGNATURE_CHANGED", "critical"]]);
});

test("F20b cosigner signatures unchanged produce no findings", () => {
  const before = baseDoc({ inputs: [[
    pair("01", "cc", "PSBT_IN_WITNESS_UTXO", { value: "150000", scriptPubKey: SCRIPT1 }),
    pair("06" + P1_HEX, DERIV_VALUE, "PSBT_IN_BIP32_DERIVATION", { pubkey: P1_HEX, fingerprint: "12345678", path: "m/84'/0'/0'/0/0" }),
    pair("06" + P2_HEX, DERIV_VALUE, "PSBT_IN_BIP32_DERIVATION", { pubkey: P2_HEX, fingerprint: "12345678", path: "m/84'/0'/0'/0/1" }),
    pair("02" + P1_HEX, derSig("11") + "01", "PSBT_IN_PARTIAL_SIG", { pubkey: P1_HEX, signature: derSig("11"), sighash: "SIGHASH_ALL" }),
    pair("02" + P2_HEX, derSig("22") + "01", "PSBT_IN_PARTIAL_SIG", { pubkey: P2_HEX, signature: derSig("22"), sighash: "SIGHASH_ALL" }),
  ]] });
  const after = structuredClone(before);
  const report = auditSigner(before, after);
  assert.deepEqual(report.findings, []);
  assert.equal(report.verdict, "pass");
});

test("F21 nonce verdicts surface in findings and checks", () => {
  const { before, after, verification } = f10Docs();
  const reuse = auditSigner(before, after, { verification, nonce: { status: "reuse" } });
  assert.deepEqual(reuse.findings.map((f) => [f.code, f.severity]), [
    ["SIGNATURE_ADDED", "info"],
    ["NONCE_REUSE", "critical"],
  ]);
  assert.equal(reuse.verdict, "fail");

  const possible = auditSigner(before, after, { verification, nonce: { status: "possible" } });
  assert.deepEqual(possible.findings.map((f) => [f.code, f.severity]), [
    ["SIGNATURE_ADDED", "info"],
    ["NONCE_REUSE_POSSIBLE", "warning"],
  ]);
  assert.equal(possible.verdict, "pass");

  const crossKey = auditSigner(before, after, { verification, nonce: { status: "cross-key" } });
  assert.deepEqual(crossKey.findings.map((f) => [f.code, f.severity]), [
    ["SIGNATURE_ADDED", "info"],
    ["NONCE_CROSS_KEY", "critical"],
  ]);

  const incomplete = auditSigner(before, after, { verification, nonce: { status: "incomplete" } });
  assert.deepEqual(incomplete.findings.map((f) => [f.code, f.severity]), [
    ["SIGNATURE_ADDED", "info"],
    ["NONCE_COVERAGE_INCOMPLETE", "warning"],
  ]);

  const clean = auditSigner(before, after, { verification, nonce: { status: "clean" } });
  assert.deepEqual(clean.findings.map((f) => [f.code, f.severity]), [["SIGNATURE_ADDED", "info"]]);
  assert.equal(clean.checks.nonceReuse, "none_found");
});

test("F22 anti-exfil verified, failed and unavailable", () => {
  const { before, after, verification } = f10Docs();
  const verified = auditSigner(before, after, { verification, antiExfil: { status: "verified", signer: "jade" } });
  assert.deepEqual(verified.findings.map((f) => [f.code, f.severity]), [["SIGNATURE_ADDED", "info"]]);
  assert.equal(verified.checks.antiExfil, "verified");
  assert.equal(verified.verdict, "pass");

  const failed = auditSigner(before, after, { verification, antiExfil: { status: "failed", signer: "jade" } });
  assert.deepEqual(failed.findings.map((f) => [f.code, f.severity]), [
    ["SIGNATURE_ADDED", "info"],
    ["ANTIEXFIL_FAILED", "critical"],
  ]);
  assert.equal(failed.verdict, "fail");

  const unavailable = auditSigner(before, after, { verification });
  assert.deepEqual(unavailable.findings.map((f) => [f.code, f.severity]), [["SIGNATURE_ADDED", "info"]]);
  assert.equal(unavailable.checks.antiExfil, "not_available");
});

test("F23 fail closed on an undecodable input", () => {
  const before = baseDoc();
  const after = baseDoc({
    inputs: [[...before.inputs[0], pair("03", "02000000", "PSBT_IN_SIGHASH_TYPE", { sighash: "SIGHASH_NONE", sighashType: 2 })]],
    sanitize: { duplicateKeys: { state: "problem", findings: [], truncated: false } },
  });
  const report = auditSigner(before, after);
  assert.deepEqual(report.findings.map((f) => [f.code, f.severity]), [
    ["DOC_UNDECODABLE", "critical"],
    ["SIGHASH_DECLARATION_ADDED", "critical"],
  ]);
  assert.equal(report.findings[0].evidence.side, "after");
  assert.equal(report.findings[0].evidence.reason, "duplicate_keys");
  assert.equal(report.verdict, "fail");

  const beforeBroken = baseDoc({ rustBitcoinError: "duplicate key" });
  const symmetric = auditSigner(beforeBroken, baseDoc());
  assert.deepEqual(symmetric.findings.map((f) => [f.code, f.severity]), [["DOC_UNDECODABLE", "critical"]]);
  assert.equal(symmetric.findings[0].evidence.side, "before");
  assert.equal(symmetric.findings[0].evidence.reason, "rust_bitcoin_error");
});

test("F24 an unchecked signature fails closed", () => {
  const { before, after } = f10Docs();
  const exhausted = auditSigner(before, after, { verification: { complete: false, signatures: [] } });
  assert.deepEqual(exhausted.findings.map((f) => [f.code, f.severity]), [
    ["SIGNATURE_ADDED", "info"],
    ["SIGNATURE_UNVERIFIED", "critical"],
  ]);
  assert.equal(exhausted.findings[1].evidence.reason, "budget_exhausted");
  assert.equal(exhausted.verdict, "fail");

  const unavailable = auditSigner(before, after);
  assert.deepEqual(unavailable.findings.map((f) => [f.code, f.severity]), [
    ["SIGNATURE_ADDED", "info"],
    ["SIGNATURE_UNVERIFIED", "critical"],
  ]);
  assert.equal(unavailable.findings[1].evidence.reason, "verification_unavailable");
});

test("F25 metadata removal fails; global xpub and proprietary changes follow severity", () => {
  const before = changeDoc();
  const after = changeDoc({ outputs: [[], []] });
  const removed = auditSigner(before, after);
  assert.deepEqual(removed.findings.map((f) => [f.code, f.severity]), [["METADATA_REMOVED", "critical"]]);
  assert.equal(removed.findings[0].evidence.scope, "output-map");
  assert.equal(removed.findings[0].evidence.index, 1);
  assert.equal(removed.verdict, "fail");

  const xpubBefore = baseDoc({ globals: [...baseDoc().globals, pair("01aa", "aa", "PSBT_GLOBAL_XPUB")] });
  const xpubChanged = baseDoc({ globals: [...baseDoc().globals, pair("01aa", "bb", "PSBT_GLOBAL_XPUB")] });
  const xpubChangedReport = auditSigner(xpubBefore, xpubChanged);
  assert.deepEqual(xpubChangedReport.findings.map((f) => [f.code, f.severity]), [["METADATA_CHANGED", "critical"]]);

  const xpubRemoved = baseDoc();
  const xpubRemovedReport = auditSigner(xpubBefore, xpubRemoved);
  assert.deepEqual(xpubRemovedReport.findings.map((f) => [f.code, f.severity]), [["METADATA_REMOVED", "critical"]]);

  const propBefore = baseDoc({ globals: [...baseDoc().globals, pair("fc01", "aa", "PSBT_GLOBAL_PROPRIETARY")] });
  const propAfter = baseDoc({ globals: [...baseDoc().globals, pair("fc01", "bb", "PSBT_GLOBAL_PROPRIETARY")] });
  const propReport = auditSigner(propBefore, propAfter);
  assert.deepEqual(propReport.findings.map((f) => [f.code, f.severity]), [["METADATA_CHANGED", "warning"]]);
});

test("F26 sighash declaration changed, mismatch, undefined and removed", () => {
  const beforeDeclared = baseDoc({ inputs: [[
    pair("01", "cc", "PSBT_IN_WITNESS_UTXO", { value: "150000", scriptPubKey: SCRIPT1 }),
    pair("06" + P1_HEX, DERIV_VALUE, "PSBT_IN_BIP32_DERIVATION", { pubkey: P1_HEX, fingerprint: "12345678", path: "m/84'/0'/0'/0/0" }),
    pair("03", "01000000", "PSBT_IN_SIGHASH_TYPE", { sighash: "SIGHASH_ALL", sighashType: 1 }),
  ]] });
  const changed = baseDoc({ inputs: [[
    pair("01", "cc", "PSBT_IN_WITNESS_UTXO", { value: "150000", scriptPubKey: SCRIPT1 }),
    pair("06" + P1_HEX, DERIV_VALUE, "PSBT_IN_BIP32_DERIVATION", { pubkey: P1_HEX, fingerprint: "12345678", path: "m/84'/0'/0'/0/0" }),
    pair("03", "02000000", "PSBT_IN_SIGHASH_TYPE", { sighash: "SIGHASH_NONE", sighashType: 2 }),
  ]] });
  const changedReport = auditSigner(beforeDeclared, changed);
  assert.deepEqual(changedReport.findings.map((f) => [f.code, f.severity]), [["SIGHASH_DECLARATION_CHANGED", "critical"]]);

  const mismatchAfter = withSig(beforeDeclared, P1_HEX, "02");
  const verification = { complete: true, signatures: [{ index: 0, name: "PSBT_IN_PARTIAL_SIG", pubkey: P1_HEX, key: "02" + P1_HEX, valid: true }] };
  const mismatchReport = auditSigner(beforeDeclared, mismatchAfter, { verification });
  assert.deepEqual(mismatchReport.findings.map((f) => [f.code, f.severity]), [
    ["SIGNATURE_ADDED", "info"],
    ["SIGHASH_MISMATCH", "critical"],
    ["SIGHASH_WEAK", "critical"],
  ]);
  assert.equal(mismatchReport.findings[1].evidence.appended, 2);
  assert.equal(mismatchReport.findings[1].evidence.declared, 1);
  assert.equal(mismatchReport.findings[1].evidence.source, "original");

  const undefinedAfter = baseDoc({ inputs: [[
    ...baseDoc().inputs[0],
    pair("03", "04000000", "PSBT_IN_SIGHASH_TYPE"),
  ]] });
  const undefinedReport = auditSigner(baseDoc(), undefinedAfter);
  assert.deepEqual(undefinedReport.findings.map((f) => [f.code, f.severity]), [["SIGHASH_UNDEFINED", "critical"]]);
  assert.equal(undefinedReport.findings[0].evidence.source, "declared");

  const removed = baseDoc({ inputs: [[
    pair("01", "cc", "PSBT_IN_WITNESS_UTXO", { value: "150000", scriptPubKey: SCRIPT1 }),
    pair("06" + P1_HEX, DERIV_VALUE, "PSBT_IN_BIP32_DERIVATION", { pubkey: P1_HEX, fingerprint: "12345678", path: "m/84'/0'/0'/0/0" }),
  ]] });
  const removedReport = auditSigner(beforeDeclared, removed);
  assert.deepEqual(removedReport.findings.map((f) => [f.code, f.severity]), [["SIGHASH_DECLARATION_CHANGED", "critical"]]);
});

test("F27 identical PSBTs pass with no findings", () => {
  const before = baseDoc();
  const after = baseDoc();
  const report = auditSigner(before, after);
  assert.equal(report.equal, true);
  assert.equal(report.verdict, "pass");
  assert.deepEqual(report.findings, []);
  assert.equal(report.checks.signatures, "none_added");
});

test("F28 an invalid signature fails", () => {
  const { before, after } = f10Docs();
  const verification = { complete: true, signatures: [{ index: 0, name: "PSBT_IN_PARTIAL_SIG", pubkey: P1_HEX, key: "02" + P1_HEX, valid: false }] };
  const report = auditSigner(before, after, { verification });
  assert.deepEqual(report.findings.map((f) => [f.code, f.severity]), [
    ["SIGNATURE_ADDED", "info"],
    ["SIGNATURE_INVALID", "critical"],
  ]);
  assert.equal(report.checks.signatures, "invalid");
  assert.equal(report.verdict, "fail");
});

test("F29 MuSig2 material added is a warning", () => {
  const before = baseDoc();
  const after = baseDoc({ inputs: [[...before.inputs[0], pair("1a", "11", "PSBT_IN_MUSIG2_PARTICIPANT_PUBKEYS")]] });
  const report = auditSigner(before, after);
  assert.deepEqual(report.findings.map((f) => [f.code, f.severity]), [["MUSIG2_MATERIAL_ADDED", "warning"]]);
  assert.equal(report.verdict, "pass");
});

test("F30 a finalizer may clear PSBT_IN_POR_COMMITMENT", () => {
  const before = baseDoc({ inputs: [[
    pair("01", "cc", "PSBT_IN_WITNESS_UTXO", { value: "150000", scriptPubKey: SCRIPT1 }),
    pair("06" + P1_HEX, DERIV_VALUE, "PSBT_IN_BIP32_DERIVATION", { pubkey: P1_HEX, fingerprint: "12345678", path: "m/84'/0'/0'/0/0" }),
    pair("03", "01000000", "PSBT_IN_SIGHASH_TYPE", { sighash: "SIGHASH_ALL", sighashType: 1 }),
    pair("02" + P1_HEX, derSig("11") + "01", "PSBT_IN_PARTIAL_SIG", { pubkey: P1_HEX, signature: derSig("11"), sighash: "SIGHASH_ALL" }),
    pair("09", "aa".repeat(32), "PSBT_IN_POR_COMMITMENT"),
  ]] });
  const after = baseDoc({ inputs: [[
    pair("01", "cc", "PSBT_IN_WITNESS_UTXO", { value: "150000", scriptPubKey: SCRIPT1 }),
    pair("08", "aa", "PSBT_IN_FINAL_SCRIPTWITNESS"),
  ]] });
  const verification = { complete: true, signatures: [{ index: 0, name: "PSBT_IN_FINAL_SCRIPTWITNESS", pubkey: P1_HEX, key: "08", valid: true }] };
  const report = auditSigner(before, after, { verification });
  assert.equal(report.verdict, "pass");
  assert.deepEqual(report.findings.map((f) => [f.code, f.severity]), [["FINALIZED", "info"]]);
});

test("F31 malformed documents fail closed instead of throwing", () => {
  const nullInput = {
    tx: { version: 2, locktime: 0, inputs: [null], outputs: [] },
    globals: [],
    inputs: [[]],
    outputs: [],
    fee: { known: false },
    psbtVersion: 0,
  };
  const nullInputReport = auditSigner(nullInput, nullInput);
  assert.equal(nullInputReport.verdict, "fail");
  assert.deepEqual(nullInputReport.findings.map((f) => [f.code, f.severity]), [["DOC_UNDECODABLE", "critical"]]);
  assert.equal(nullInputReport.findings[0].evidence.reason, "malformed_document");

  const badMap = {
    tx: { version: 2, locktime: 0, inputs: [{ txid: "11".repeat(32), vout: 0, scriptSig: "", sequence: 4294967295 }], outputs: [] },
    globals: [],
    inputs: [{}],
    outputs: [],
    fee: { known: false },
    psbtVersion: 0,
  };
  const badMapReport = auditSigner(badMap, badMap);
  assert.equal(badMapReport.verdict, "fail");
  assert.deepEqual(badMapReport.findings.map((f) => [f.code, f.severity]), [["DOC_UNDECODABLE", "critical"]]);
  assert.equal(badMapReport.findings[0].evidence.reason, "malformed_document");
});

test("F32 a 65-byte taproot signature with explicit SIGHASH_DEFAULT is malformed", () => {
  const xonly = P1_HEX.slice(2);
  const before = baseDoc({ inputs: [[
    pair("01", "cc", "PSBT_IN_WITNESS_UTXO", { value: "150000", scriptPubKey: "5120" + "22".repeat(32) }),
    pair("17", xonly, "PSBT_IN_TAP_INTERNAL_KEY", { xonly }),
  ]] });
  const after = structuredClone(before);
  after.inputs[0].push(pair("13", "11".repeat(64) + "00", "PSBT_IN_TAP_KEY_SIG", { signature: "11".repeat(64), sighash: "SIGHASH_DEFAULT" }));
  const verification = { complete: true, signatures: [{ index: 0, name: "PSBT_IN_TAP_KEY_SIG", pubkey: null, key: "13", valid: true }] };
  const report = auditSigner(before, after, { verification });
  assert.equal(report.verdict, "fail");
  assert.deepEqual(report.findings.map((f) => [f.code, f.severity]), [
    ["SIGNATURE_ADDED", "info"],
    ["SIGNATURE_MALFORMED", "critical"],
  ]);
  assert.equal(report.checks.signatures, "unverified");
});

test("F33 finalization requires verification for every added final field", () => {
  const before = baseDoc({ inputs: [[
    pair("01", "cc", "PSBT_IN_WITNESS_UTXO", { value: "150000", scriptPubKey: SCRIPT1 }),
    pair("06" + P1_HEX, DERIV_VALUE, "PSBT_IN_BIP32_DERIVATION", { pubkey: P1_HEX, fingerprint: "12345678", path: "m/84'/0'/0'/0/0" }),
  ]] });
  const after = baseDoc({ inputs: [[
    pair("01", "cc", "PSBT_IN_WITNESS_UTXO", { value: "150000", scriptPubKey: SCRIPT1 }),
    pair("07", "aa", "PSBT_IN_FINAL_SCRIPTSIG"),
    pair("08", "bb", "PSBT_IN_FINAL_SCRIPTWITNESS"),
  ]] });
  const verification = { complete: true, signatures: [{ index: 0, name: "PSBT_IN_FINAL_SCRIPTWITNESS", pubkey: P1_HEX, key: "08", valid: true }] };
  const report = auditSigner(before, after, { verification });
  assert.equal(report.verdict, "fail");
  assert.deepEqual(report.findings.map((f) => [f.code, f.severity]), [["FINALIZATION_INVALID", "critical"]]);
  assert.equal(report.findings[0].evidence.reason, "no_signatures");
});

test("F34 a verification entry without valid === true is unverified", () => {
  const { before, after } = f10Docs();
  const verification = { complete: true, signatures: [{ index: 0, name: "PSBT_IN_PARTIAL_SIG", pubkey: P1_HEX, key: "02" + P1_HEX }] };
  const report = auditSigner(before, after, { verification });
  assert.deepEqual(report.findings.map((f) => [f.code, f.severity]), [
    ["SIGNATURE_ADDED", "info"],
    ["SIGNATURE_UNVERIFIED", "critical"],
  ]);
  assert.equal(report.verdict, "fail");
});

test("F35 one verification entry covers only one tapscript signature", () => {
  const xonly = P1_HEX.slice(2);
  const before = baseDoc({ inputs: [[
    pair("01", "cc", "PSBT_IN_WITNESS_UTXO", { value: "150000", scriptPubKey: "5120" + "22".repeat(32) }),
    pair("17", xonly, "PSBT_IN_TAP_INTERNAL_KEY", { xonly }),
  ]] });
  const after = structuredClone(before);
  after.inputs[0].push(pair("14" + xonly + "aa".repeat(32), "11".repeat(64), "PSBT_IN_TAP_SCRIPT_SIG", { xonly, leafHash: "aa".repeat(32) }));
  after.inputs[0].push(pair("14" + xonly + "bb".repeat(32), "22".repeat(64), "PSBT_IN_TAP_SCRIPT_SIG", { xonly, leafHash: "bb".repeat(32) }));
  const verification = { complete: true, signatures: [{ index: 0, name: "PSBT_IN_TAP_SCRIPT_SIG", pubkey: xonly, key: "14" + xonly + "aa".repeat(32), valid: true }] };
  const report = auditSigner(before, after, { verification });
  assert.equal(report.verdict, "fail");
  assert.equal(report.findings.filter((f) => f.code === "SIGNATURE_UNVERIFIED").length, 1);
});

test("F35b a verification entry is bound to its exact signature key", () => {
  const xonly = P1_HEX.slice(2);
  const before = baseDoc({ inputs: [[
    pair("01", "cc", "PSBT_IN_WITNESS_UTXO", { value: "150000", scriptPubKey: "5120" + "22".repeat(32) }),
    pair("17", xonly, "PSBT_IN_TAP_INTERNAL_KEY", { xonly }),
    pair("14" + xonly + "aa".repeat(32), "11".repeat(64), "PSBT_IN_TAP_SCRIPT_SIG", { xonly, leafHash: "aa".repeat(32) }),
  ]] });
  const after = structuredClone(before);
  after.inputs[0].push(pair("14" + xonly + "bb".repeat(32), "22".repeat(64), "PSBT_IN_TAP_SCRIPT_SIG", { xonly, leafHash: "bb".repeat(32) }));
  const verification = { complete: true, signatures: [
    { index: 0, name: "PSBT_IN_TAP_SCRIPT_SIG", pubkey: xonly, key: "14" + xonly + "aa".repeat(32), valid: true },
    { index: 0, name: "PSBT_IN_TAP_SCRIPT_SIG", pubkey: xonly, key: "14" + xonly + "bb".repeat(32), valid: false },
  ] };
  const report = auditSigner(before, after, { verification });
  assert.equal(report.verdict, "fail");
  assert.ok(report.findings.some((f) => f.code === "SIGNATURE_INVALID" && f.severity === "critical"));
});

test("F35c a verification entry without a key never matches", () => {
  const xonly = P1_HEX.slice(2);
  const before = baseDoc({ inputs: [[
    pair("01", "cc", "PSBT_IN_WITNESS_UTXO", { value: "150000", scriptPubKey: "5120" + "22".repeat(32) }),
    pair("17", xonly, "PSBT_IN_TAP_INTERNAL_KEY", { xonly }),
  ]] });
  const after = structuredClone(before);
  after.inputs[0].push(pair("14" + xonly + "bb".repeat(32), "22".repeat(64), "PSBT_IN_TAP_SCRIPT_SIG", { xonly, leafHash: "bb".repeat(32) }));
  const verification = { complete: true, signatures: [
    { index: 0, name: "PSBT_IN_TAP_SCRIPT_SIG", pubkey: xonly, valid: true },
  ] };
  const report = auditSigner(before, after, { verification });
  assert.equal(report.verdict, "fail");
  assert.ok(report.findings.some((f) => f.code === "SIGNATURE_UNVERIFIED" && f.severity === "critical"));
});

test("F36 a signature from an unknown signer fails closed", () => {
  const before = baseDoc({ inputs: [[pair("01", "cc", "PSBT_IN_WITNESS_UTXO", { value: "150000", scriptPubKey: SCRIPT1 })]] });
  const after = withSig(before, P1_HEX, "01");
  const verification = { complete: true, signatures: [{ index: 0, name: "PSBT_IN_PARTIAL_SIG", pubkey: P1_HEX, key: "02" + P1_HEX, valid: true }] };
  const report = auditSigner(before, after, { verification });
  assert.deepEqual(report.findings.map((f) => [f.code, f.severity]), [["SIGNER_UNKNOWN", "critical"]]);
  assert.equal(report.verdict, "fail");
});

test("F37 a null document fails closed instead of throwing", () => {
  const report = auditSigner(null, baseDoc());
  assert.equal(report.verdict, "fail");
  assert.deepEqual(report.findings.map((f) => [f.code, f.severity]), [["DOC_UNDECODABLE", "critical"]]);
  assert.equal(report.findings[0].evidence.side, "before");
  assert.equal(report.findings[0].evidence.reason, "malformed_document");
});

test("F38 an added output derivation must match the wallet", () => {
  const before = changeDoc();
  const after = structuredClone(before);
  after.outputs[1].push(pair("06" + P2_HEX, "87654321" + DERIV_VALUE.slice(8), "PSBT_OUT_BIP32_DERIVATION", { pubkey: P2_HEX, fingerprint: "87654321", path: "m/84'/0'/0'/0/2" }));
  const wallet = { fingerprints: ["12345678"], scriptPubKeys: [before.tx.outputs[1].scriptPubKey] };
  const report = auditSigner(before, after, { wallet });
  assert.deepEqual(report.findings.map((f) => [f.code, f.severity]), [
    ["METADATA_ADDED", "warning"],
    ["CHANGE_VERIFIED", "info"],
  ]);
  assert.equal(report.verdict, "pass");
});

test("F39 metadata summary reflects FIELD_REMOVED", () => {
  const before = baseDoc({ inputs: [[
    pair("01", "cc", "PSBT_IN_WITNESS_UTXO", { value: "150000", scriptPubKey: SCRIPT1 }),
    pair("04", "51", "PSBT_IN_REDEEM_SCRIPT"),
  ]] });
  const after = baseDoc({ inputs: [[
    pair("01", "cc", "PSBT_IN_WITNESS_UTXO", { value: "150000", scriptPubKey: SCRIPT1 }),
  ]] });
  const report = auditSigner(before, after);
  assert.equal(report.findings[0].code, "FIELD_REMOVED");
  assert.equal(report.checks.metadata, "mutated");
});

test("F40 metadata summary reflects a warning-tier METADATA_CHANGED", () => {
  const before = baseDoc({ globals: [...baseDoc().globals, pair("fc01", "aa", "PSBT_GLOBAL_PROPRIETARY")] });
  const after = baseDoc({ globals: [...baseDoc().globals, pair("fc01", "bb", "PSBT_GLOBAL_PROPRIETARY")] });
  const report = auditSigner(before, after);
  assert.deepEqual(report.findings.map((f) => [f.code, f.severity]), [["METADATA_CHANGED", "warning"]]);
  assert.equal(report.checks.metadata, "mutated");
});

test("F41 signatures summary reflects FINALIZATION_INVALID", () => {
  const before = baseDoc({ inputs: [[
    pair("01", "cc", "PSBT_IN_WITNESS_UTXO", { value: "150000", scriptPubKey: SCRIPT1 }),
    pair("06" + P1_HEX, DERIV_VALUE, "PSBT_IN_BIP32_DERIVATION", { pubkey: P1_HEX, fingerprint: "12345678", path: "m/84'/0'/0'/0/0" }),
  ]] });
  const after = baseDoc({ inputs: [[
    pair("01", "cc", "PSBT_IN_WITNESS_UTXO", { value: "150000", scriptPubKey: SCRIPT1 }),
    pair("08", "aa", "PSBT_IN_FINAL_SCRIPTWITNESS"),
  ]] });
  const report = auditSigner(before, after, { verification: { complete: false, signatures: [] } });
  assert.equal(report.findings[0].code, "FINALIZATION_INVALID");
  assert.equal(report.checks.signatures, "unverified");
});

test("F42 sighashPolicy summary reflects SIGHASH_DECLARATION_CHANGED", () => {
  const before = baseDoc({ inputs: [[
    pair("01", "cc", "PSBT_IN_WITNESS_UTXO", { value: "150000", scriptPubKey: SCRIPT1 }),
    pair("03", "01000000", "PSBT_IN_SIGHASH_TYPE", { sighash: "SIGHASH_ALL", sighashType: 1 }),
  ]] });
  const after = baseDoc({ inputs: [[
    pair("01", "cc", "PSBT_IN_WITNESS_UTXO", { value: "150000", scriptPubKey: SCRIPT1 }),
    pair("03", "02000000", "PSBT_IN_SIGHASH_TYPE", { sighash: "SIGHASH_NONE", sighashType: 2 }),
  ]] });
  const report = auditSigner(before, after);
  assert.equal(report.findings[0].code, "SIGHASH_DECLARATION_CHANGED");
  assert.equal(report.checks.sighashPolicy, "mismatch");
});

test("F43 change verification accepts a scriptPubKey match when fingerprints are also given", () => {
  const before = baseDoc();
  const after = baseDoc({ tx: { ...before.tx, outputs: [{ value: 100000, scriptPubKey: SCRIPT1 }] }, outputs: [[]] });
  const wallet = { fingerprints: ["12345678"], scriptPubKeys: [SCRIPT1] };
  const report = auditSigner(before, after, { wallet });
  assert.deepEqual(report.findings.map((f) => [f.code, f.severity]), [["CHANGE_VERIFIED", "info"]]);
  assert.equal(report.checks.changeOutputs, "verified");
});

test("F44 taproot SIGHASH_DEFAULT matches a declared SIGHASH_ALL", () => {
  const xonly = P1_HEX.slice(2);
  const before = baseDoc({ inputs: [[
    pair("01", "cc", "PSBT_IN_WITNESS_UTXO", { value: "150000", scriptPubKey: "5120" + "22".repeat(32) }),
    pair("17", xonly, "PSBT_IN_TAP_INTERNAL_KEY", { xonly }),
    pair("03", "01000000", "PSBT_IN_SIGHASH_TYPE", { sighash: "SIGHASH_ALL", sighashType: 1 }),
  ]] });
  const after = structuredClone(before);
  after.inputs[0].push(pair("13", "11".repeat(64), "PSBT_IN_TAP_KEY_SIG", { signature: "11".repeat(64), sighash: "SIGHASH_DEFAULT" }));
  const verification = { complete: true, signatures: [{ index: 0, name: "PSBT_IN_TAP_KEY_SIG", pubkey: null, key: "13", valid: true }] };
  const report = auditSigner(before, after, { verification });
  assert.equal(report.verdict, "pass");
  assert.deepEqual(report.findings.map((f) => [f.code, f.severity]), [["SIGNATURE_ADDED", "info"]]);
});

test("F45 reorder does not hide a UTXO change on a present input", () => {
  const base = baseDoc();
  const inputs = [
    { txid: "11".repeat(32), vout: 0, scriptSig: "", sequence: 4294967295 },
    { txid: "22".repeat(32), vout: 1, scriptSig: "", sequence: 4294967295 },
  ];
  const before = baseDoc({
    tx: { ...base.tx, inputs: [inputs[0], inputs[1]] },
    inputs: [
      [pair("01", "cc", "PSBT_IN_WITNESS_UTXO", { value: "150000", scriptPubKey: SCRIPT1 })],
      [pair("01", "dd", "PSBT_IN_WITNESS_UTXO", { value: "150000", scriptPubKey: SCRIPT2 })],
    ],
  });
  const after = baseDoc({
    tx: { ...base.tx, inputs: [inputs[1], inputs[0]] },
    inputs: [
      [pair("01", "dd", "PSBT_IN_WITNESS_UTXO", { value: "150000", scriptPubKey: SCRIPT2 })],
      [pair("01", "ee", "PSBT_IN_WITNESS_UTXO", { value: "149000", scriptPubKey: SCRIPT1 })],
    ],
  });
  const report = auditSigner(before, after);
  assert.deepEqual(report.findings.map((f) => [f.code, f.severity]), [
    ["TX_REORDERED", "critical"],
    ["UTXO_DECLARATION_CHANGED", "critical"],
  ]);
});

test("F46 a pure reorder with distinct per-input maps reports only TX_REORDERED", () => {
  const base = baseDoc();
  const inputs = [
    { txid: "11".repeat(32), vout: 0, scriptSig: "", sequence: 4294967295 },
    { txid: "22".repeat(32), vout: 1, scriptSig: "", sequence: 4294967295 },
  ];
  const mapA = [
    pair("01", "cc", "PSBT_IN_WITNESS_UTXO", { value: "150000", scriptPubKey: SCRIPT1 }),
    pair("06" + P1_HEX, DERIV_VALUE, "PSBT_IN_BIP32_DERIVATION", { pubkey: P1_HEX, fingerprint: "12345678", path: "m/84'/0'/0'/0/0" }),
  ];
  const mapB = [
    pair("01", "dd", "PSBT_IN_WITNESS_UTXO", { value: "150000", scriptPubKey: SCRIPT2 }),
    pair("06" + P2_HEX, DERIV_VALUE, "PSBT_IN_BIP32_DERIVATION", { pubkey: P2_HEX, fingerprint: "12345678", path: "m/84'/0'/0'/0/1" }),
  ];
  const before = baseDoc({ tx: { ...base.tx, inputs: [inputs[0], inputs[1]] }, inputs: [mapA, mapB] });
  const after = baseDoc({ tx: { ...base.tx, inputs: [inputs[1], inputs[0]] }, inputs: [mapB, mapA] });
  const report = auditSigner(before, after);
  assert.deepEqual(report.findings.map((f) => [f.code, f.severity]), [["TX_REORDERED", "critical"]]);
  assert.equal(report.checks.metadata, "unchanged");
  assert.equal(report.checks.utxoDeclarations, "unchanged");
});

test("F47 a reorder does not hide a UTXO rewrite on a present input", () => {
  const base = baseDoc();
  const inputs = [
    { txid: "11".repeat(32), vout: 0, scriptSig: "", sequence: 4294967295 },
    { txid: "22".repeat(32), vout: 1, scriptSig: "", sequence: 4294967295 },
  ];
  const cc = pair("01", "cc", "PSBT_IN_WITNESS_UTXO", { value: "150000", scriptPubKey: SCRIPT1 });
  const dd = pair("01", "dd", "PSBT_IN_WITNESS_UTXO", { value: "150000", scriptPubKey: SCRIPT2 });
  const before = baseDoc({ tx: { ...base.tx, inputs: [inputs[0], inputs[1]] }, inputs: [[cc], [dd]] });
  const after = baseDoc({ tx: { ...base.tx, inputs: [inputs[1], inputs[0]] }, inputs: [[cc], [cc]] });
  const report = auditSigner(before, after);
  assert.deepEqual(report.findings.map((f) => [f.code, f.severity]), [
    ["TX_REORDERED", "critical"],
    ["UTXO_DECLARATION_CHANGED", "critical"],
  ]);
  assert.equal(report.findings[1].evidence.index, 0);
  assert.equal(report.findings[1].evidence.beforeScriptPubKey, SCRIPT2);
  assert.equal(report.findings[1].evidence.afterScriptPubKey, SCRIPT1);
  assert.equal(report.checks.utxoDeclarations, "changed");
});

test("F48 a reorder attributes an added signature to the input that carries it", () => {
  const base = baseDoc();
  const inputs = [
    { txid: "11".repeat(32), vout: 0, scriptSig: "", sequence: 4294967295 },
    { txid: "22".repeat(32), vout: 1, scriptSig: "", sequence: 4294967295 },
  ];
  const mapA = [
    pair("01", "cc", "PSBT_IN_WITNESS_UTXO", { value: "150000", scriptPubKey: SCRIPT1 }),
    pair("06" + P1_HEX, DERIV_VALUE, "PSBT_IN_BIP32_DERIVATION", { pubkey: P1_HEX, fingerprint: "12345678", path: "m/84'/0'/0'/0/0" }),
  ];
  const mapB = [
    pair("01", "dd", "PSBT_IN_WITNESS_UTXO", { value: "150000", scriptPubKey: SCRIPT2 }),
    pair("06" + P2_HEX, DERIV_VALUE, "PSBT_IN_BIP32_DERIVATION", { pubkey: P2_HEX, fingerprint: "12345678", path: "m/84'/0'/0'/0/1" }),
  ];
  const sigB = pair("02" + P2_HEX, derSig("22") + "01", "PSBT_IN_PARTIAL_SIG", { pubkey: P2_HEX, signature: derSig("22"), sighash: "SIGHASH_ALL" });
  const before = baseDoc({ tx: { ...base.tx, inputs: [inputs[0], inputs[1]] }, inputs: [mapA, mapB] });
  const after = baseDoc({ tx: { ...base.tx, inputs: [inputs[1], inputs[0]] }, inputs: [[...mapB, sigB], mapA] });
  const verification = { complete: true, signatures: [{ index: 0, name: "PSBT_IN_PARTIAL_SIG", pubkey: P2_HEX, key: "02" + P2_HEX, valid: true }] };
  const report = auditSigner(before, after, { verification });
  assert.deepEqual(report.findings.map((f) => [f.code, f.severity]), [
    ["TX_REORDERED", "critical"],
    ["SIGNATURE_ADDED", "info"],
  ]);
  assert.equal(report.findings[1].evidence.index, 0);
  assert.equal(report.findings[1].evidence.pubkey, P2_HEX);
  assert.equal(report.checks.signerKeys, "match");
});

test("F49 a reorder with duplicate outputs fails closed as unpaired", () => {
  const base = baseDoc();
  const outputs = [
    { value: 100000, scriptPubKey: SCRIPT1 },
    { value: 100000, scriptPubKey: SCRIPT1 },
    { value: 40000, scriptPubKey: SCRIPT2 },
  ];
  const before = baseDoc({ tx: { ...base.tx, outputs }, outputs: [[], [], []] });
  const after = baseDoc({ tx: { ...base.tx, outputs: [outputs[2], outputs[0], outputs[1]] }, outputs: [[], [], []] });
  const report = auditSigner(before, after);
  assert.equal(report.verdict, "fail");
  assert.deepEqual(report.findings.map((f) => [f.code, f.severity]), [
    ["TX_REORDERED", "critical"],
    ["TX_OUTPUT_CHANGED", "critical"],
  ]);
  assert.equal(report.findings[1].evidence.kind, "unpaired");
});

test("F50 an injected weak sighash declaration is reflected in sighashPolicy", () => {
  const before = baseDoc();
  const after = baseDoc({ inputs: [[
    ...before.inputs[0],
    pair("03", "02000000", "PSBT_IN_SIGHASH_TYPE", { sighash: "SIGHASH_NONE", sighashType: 2 }),
  ]] });
  const report = auditSigner(before, after);
  assert.deepEqual(report.findings.map((f) => [f.code, f.severity]), [["SIGHASH_DECLARATION_ADDED", "critical"]]);
  assert.equal(report.checks.sighashPolicy, "weak");
});

test("F51 a document whose maps do not line up with the transaction fails closed", () => {
  const before = baseDoc();
  const after = baseDoc();

  const beforeInputs = auditSigner(baseDoc({ inputs: [] }), after);
  assert.equal(beforeInputs.verdict, "fail");
  assert.deepEqual(beforeInputs.findings.map((f) => [f.code, f.severity]), [["DOC_UNDECODABLE", "critical"]]);
  assert.equal(beforeInputs.findings[0].evidence.side, "before");
  assert.equal(beforeInputs.findings[0].evidence.reason, "malformed_document");

  const afterInputs = auditSigner(before, baseDoc({ inputs: [[], []] }));
  assert.equal(afterInputs.verdict, "fail");
  assert.deepEqual(afterInputs.findings.map((f) => [f.code, f.severity]), [["DOC_UNDECODABLE", "critical"]]);
  assert.equal(afterInputs.findings[0].evidence.side, "after");
  assert.equal(afterInputs.findings[0].evidence.reason, "malformed_document");

  const beforeOutputs = auditSigner(baseDoc({ outputs: [] }), after);
  assert.equal(beforeOutputs.verdict, "fail");
  assert.deepEqual(beforeOutputs.findings.map((f) => [f.code, f.severity]), [["DOC_UNDECODABLE", "critical"]]);
  assert.equal(beforeOutputs.findings[0].evidence.side, "before");

  const afterOutputs = auditSigner(before, baseDoc({ outputs: [[], []] }));
  assert.equal(afterOutputs.verdict, "fail");
  assert.deepEqual(afterOutputs.findings.map((f) => [f.code, f.severity]), [["DOC_UNDECODABLE", "critical"]]);
  assert.equal(afterOutputs.findings[0].evidence.side, "after");
});

test("F52 a partial signature that is not DER-shaped is malformed", () => {
  const before = baseDoc();
  const verification = { complete: true, signatures: [{ index: 0, name: "PSBT_IN_PARTIAL_SIG", pubkey: P1_HEX, key: "02" + P1_HEX, valid: true }] };

  const garbage = baseDoc({ inputs: [[
    ...before.inputs[0],
    pair("02" + P1_HEX, "00".repeat(8) + "01", "PSBT_IN_PARTIAL_SIG", { pubkey: P1_HEX }),
  ]] });
  const garbageReport = auditSigner(before, garbage, { verification });
  assert.equal(garbageReport.verdict, "fail");
  assert.deepEqual(garbageReport.findings.map((f) => [f.code, f.severity]), [
    ["SIGNATURE_ADDED", "info"],
    ["SIGNATURE_MALFORMED", "critical"],
  ]);
  assert.equal(garbageReport.checks.signatures, "unverified");

  const truncated = baseDoc({ inputs: [[
    ...before.inputs[0],
    pair("02" + P1_HEX, "3045" + "0221" + "11".repeat(33) + "0220" + "11".repeat(10) + "01", "PSBT_IN_PARTIAL_SIG", { pubkey: P1_HEX }),
  ]] });
  const truncatedReport = auditSigner(before, truncated, { verification });
  assert.equal(truncatedReport.verdict, "fail");
  assert.deepEqual(truncatedReport.findings.map((f) => [f.code, f.severity]), [
    ["SIGNATURE_ADDED", "info"],
    ["SIGNATURE_MALFORMED", "critical"],
  ]);
});

test("F53 a DER-shaped partial signature is accepted and its last byte is the sighash", () => {
  const before = baseDoc();
  const after = withSig(before, P1_HEX, "01");
  const verification = { complete: true, signatures: [{ index: 0, name: "PSBT_IN_PARTIAL_SIG", pubkey: P1_HEX, key: "02" + P1_HEX, valid: true }] };
  const report = auditSigner(before, after, { verification });
  assert.equal(report.verdict, "pass");
  assert.deepEqual(report.findings.map((f) => [f.code, f.severity]), [["SIGNATURE_ADDED", "info"]]);
  assert.equal(report.findings[0].evidence.sighashAppended, 1);
});

// #1501: without a script list, an own-fingerprint output stays an
// unverified warning only on a normal receive/change path whose account
// prefix and depth occur on a same-fingerprint input. Every other path is
// critical. On current source the unusual cases below are only warnings.
const auditChangePath = (outputPath, inputPath = "m/84'/0'/0'/0/0") => {
  const doc = changeDoc();
  doc.inputs[0][1].decoded.path = inputPath;
  doc.outputs[1][0].decoded.path = outputPath;
  return auditSigner(doc, doc, { wallet: { fingerprints: ["12345678"] } });
};

test("#1501 round 2 only the sent PSBT can corroborate a change path prefix", () => {
  const before = changeDoc();
  const outputPath = "m/84'/0'/1'/1/7";
  before.outputs[1][0].decoded.path = outputPath;
  const after = structuredClone(before);
  after.inputs[0].push(pair("06" + P2_HEX, DERIV_VALUE, "PSBT_IN_BIP32_DERIVATION", {
    pubkey: P2_HEX,
    fingerprint: "12345678",
    path: "m/84'/0'/1'/0/0",
  }));
  const wallet = { fingerprints: ["12345678"] };

  // The account-1 prefix exists only in the returned PSBT. It must not
  // downgrade the output's unusual path to an unverified warning.
  const attack = auditSigner(before, after, { wallet });
  assert.equal(attack.verdict, "fail");
  assert.deepEqual(attack.findings.filter((f) => f.code.startsWith("CHANGE_")).map((f) => [f.code, f.severity]), [
    ["CHANGE_UNUSUAL_PATH", "critical"],
  ]);
  assert.equal(attack.findings.find((f) => f.code === "CHANGE_UNUSUAL_PATH").evidence.path, outputPath);

  // The same derivation in the PSBT the user sent is valid corroboration.
  const sent = structuredClone(after);
  const corroborated = auditSigner(sent, sent, { wallet });
  assert.equal(corroborated.verdict, "pass");
  assert.deepEqual(corroborated.findings.map((f) => [f.code, f.severity]), [["CHANGE_UNVERIFIED", "warning"]]);
});

const assertUnusualChange = (report, path) => {
  assert.equal(report.verdict, "fail");
  assert.equal(report.checks.changeOutputs, "unverified");
  assert.deepEqual(report.findings.map((f) => [f.code, f.severity]), [["CHANGE_UNUSUAL_PATH", "critical"]]);
  assert.deepEqual(report.findings[0].evidence, { index: 1, scriptPubKey: SCRIPT2, fingerprint: "12345678", path });
};

test("#1501 receive and change branches with a matching input prefix remain unverified warnings", () => {
  for (const path of [
    "m/84'/0'/0'/0/7",
    "m/84'/0'/0'/1/7",
    "m/84h/0H/0h/1/7",
    "m/84'/0'/0'/1/999999",
  ]) {
    const report = auditChangePath(path);
    assert.equal(report.verdict, "pass", path);
    assert.equal(report.checks.changeOutputs, "unverified", path);
    assert.deepEqual(report.findings.map((f) => [f.code, f.severity]), [["CHANGE_UNVERIFIED", "warning"]], path);
    assert.deepEqual(report.findings[0].evidence, { index: 1, scriptPubKey: SCRIPT2, fingerprint: "12345678", reason: "fingerprint-only" }, path);
  }
});

test("#1501 unusual change paths are critical and fail the audit", () => {
  for (const path of [
    "m/84'/0'/0'/2/7",
    "m/84'/0'/0'/5000/7",
    "m/84'/0'/0'/1'/7",
    "m/84'/0'/0'/1/7'",
    "m/84'/0'/0'/1/1000000",
    "m/84'/0'/1'/1/7",
    "m/84'/0'/1/7",
    "m/84'/0'/0'/1/not-an-index",
    "m/0",
  ]) {
    assertUnusualChange(auditChangePath(path), path);
  }

  // A normal-looking output path still cannot be corroborated when no input
  // derivation carries its fingerprint.
  const noMatchingInput = changeDoc();
  const path = "m/84'/0'/0'/1/7";
  noMatchingInput.inputs[0][1].decoded.fingerprint = "87654321";
  noMatchingInput.outputs[1][0].decoded.path = path;
  assertUnusualChange(auditSigner(noMatchingInput, noMatchingInput, { wallet: { fingerprints: ["12345678"] } }), path);

  // A missing path is unusual too, and its evidence has no path to display.
  assertUnusualChange(auditChangePath(undefined), null);
});

test("#1501 any unusual own-fingerprint derivation flags the output", () => {
  const doc = changeDoc();
  const unusualPath = "m/84'/0'/0'/2/7";
  doc.outputs[1][0].decoded.path = "m/84'/0'/0'/0/7";
  doc.outputs[1].push(pair("06" + P2_HEX, DERIV_VALUE, "PSBT_OUT_BIP32_DERIVATION", {
    pubkey: P2_HEX,
    fingerprint: "12345678",
    path: unusualPath,
  }));
  assertUnusualChange(auditSigner(doc, doc, { wallet: { fingerprints: ["12345678"] } }), unusualPath);
});

test("#1501 a loaded script list leaves both script-list change branches unchanged", () => {
  const doc = changeDoc();
  doc.outputs[1][0].decoded.path = "m/84'/0'/0'/2/7";

  const verified = auditSigner(doc, doc, { wallet: { fingerprints: ["12345678"], scriptPubKeys: [SCRIPT2] } });
  assert.deepEqual(verified.findings.map((f) => [f.code, f.severity]), [["CHANGE_VERIFIED", "info"]]);
  assert.equal(verified.checks.changeOutputs, "verified");
  assert.equal(verified.verdict, "pass");

  const foreign = auditSigner(doc, doc, { wallet: { fingerprints: ["12345678"], scriptPubKeys: [SCRIPT3] } });
  assert.deepEqual(foreign.findings.map((f) => [f.code, f.severity]), [["CHANGE_NOT_FROM_WALLET", "critical"]]);
  assert.equal(foreign.checks.changeOutputs, "not_from_wallet");
  assert.equal(foreign.verdict, "fail");
});

// Wallet-callback fixtures start at the official BIP-32 test-vector-1 seed.
// Node's independent crypto implementation constructs the expected hash160
// scripts and the BIP-86 tweak; none of the expected scripts comes from the
// audit engine or an app-side derivation helper.
const walletFactHash160 = (bytes) => createHash("ripemd160")
  .update(createHash("sha256").update(bytes).digest())
  .digest();

const walletFactBigInt = (bytes) => {
  let value = 0n;
  for (const byte of bytes) value = (value << 8n) | BigInt(byte);
  return value;
};

const walletFactScalarBytes = (scalar) => {
  const bytes = new Uint8Array(32);
  let value = scalar;
  for (let index = 31; index >= 0; index--) {
    bytes[index] = Number(value & 0xffn);
    value >>= 8n;
  }
  return bytes;
};

const WALLET_FACT_SECP256K1_N = BigInt("0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141");

const walletFactBip86 = (node) => {
  const publicKey = Buffer.from(node.publicKey);
  const tapInternalKey = publicKey.subarray(1);
  const tagHash = createHash("sha256").update("TapTweak").digest();
  const tweakHash = createHash("sha256").update(Buffer.concat([tagHash, tagHash, tapInternalKey])).digest();
  const tweak = walletFactBigInt(tweakHash);
  assert.ok(tweak < WALLET_FACT_SECP256K1_N, "fixture: the BIP-341 tweak is in range");
  let secret = walletFactBigInt(node.privateKey);
  // BIP-341 lifts the x-only internal key to its even-Y point.
  if (publicKey[0] === 0x03) secret = WALLET_FACT_SECP256K1_N - secret;
  const tweaked = (secret + tweak) % WALLET_FACT_SECP256K1_N;
  assert.notEqual(tweaked, 0n, "fixture: the tweaked key is valid");
  const ecdh = createECDH("secp256k1");
  ecdh.setPrivateKey(walletFactScalarBytes(tweaked));
  const outputKey = ecdh.getPublicKey(null, "compressed").subarray(1).toString("hex");
  return { scriptPubKey: "5120" + outputKey, tapInternalKey: tapInternalKey.toString("hex") };
};

const walletFactVectorFixtures = () => {
  const root = HDKey.fromMasterSeed(Uint8Array.from(Buffer.from("000102030405060708090a0b0c0d0e0f", "hex")));
  const fingerprint = root.fingerprint.toString(16).padStart(8, "0");
  try {
    return [
      ["P2WPKH", "m/84'/0'/0'/0/1"],
      ["P2SH-P2WPKH", "m/49'/0'/0'/0/1"],
      ["P2PKH", "m/44'/0'/0'/0/1"],
      ["P2TR", "m/86'/0'/0'/0/1"],
    ].map(([kind, path]) => {
      const node = root.derive(path);
      try {
        const fixture = {
          kind,
          fingerprint,
          path,
          inputPath: path.replace(/\/1$/, "/0"),
          redeemScript: null,
          tapInternalKey: null,
        };
        if (kind === "P2TR") return Object.assign(fixture, walletFactBip86(node));
        const keyHash = walletFactHash160(node.publicKey).toString("hex");
        if (kind === "P2WPKH") fixture.scriptPubKey = "0014" + keyHash;
        if (kind === "P2PKH") fixture.scriptPubKey = "76a914" + keyHash + "88ac";
        if (kind === "P2SH-P2WPKH") {
          fixture.redeemScript = "0014" + keyHash;
          const redeemHash = walletFactHash160(Buffer.from(fixture.redeemScript, "hex")).toString("hex");
          fixture.scriptPubKey = "a914" + redeemHash + "87";
        }
        return fixture;
      } finally {
        node.wipePrivateData();
      }
    });
  } finally {
    root.wipePrivateData();
  }
};

const walletFactDoc = (fixture, scriptPubKey = fixture.scriptPubKey) => {
  const doc = changeDoc();
  doc.tx.outputs[1].scriptPubKey = scriptPubKey;
  doc.inputs[0][1].decoded.fingerprint = fixture.fingerprint;
  doc.inputs[0][1].decoded.path = fixture.inputPath;
  const derivation = doc.outputs[1][0];
  derivation.decoded.fingerprint = fixture.fingerprint;
  derivation.decoded.path = fixture.path;
  if (fixture.kind === "P2TR") {
    derivation.name = "PSBT_OUT_TAP_BIP32_DERIVATION";
    derivation.decoded = { xonly: fixture.tapInternalKey, leafHashes: [], fingerprint: fixture.fingerprint, path: fixture.path };
    doc.outputs[1].push(pair("05", fixture.tapInternalKey, "PSBT_OUT_TAP_INTERNAL_KEY", { xonly: fixture.tapInternalKey }));
  }
  if (fixture.redeemScript) {
    doc.outputs[1].push(pair("00", fixture.redeemScript, "PSBT_OUT_REDEEM_SCRIPT", { script: fixture.redeemScript }));
  }
  return doc;
};

const walletFactAudit = (fixture, deriveScript, scriptPubKey = fixture.scriptPubKey) => {
  const doc = walletFactDoc(fixture, scriptPubKey);
  return auditSigner(doc, doc, { wallet: { fingerprints: [fixture.fingerprint], deriveScript } });
};

test("deriveScript verifies each supported change kind and receives only the output facts", () => {
  for (const fixture of walletFactVectorFixtures()) {
    let seen = null;
    const report = walletFactAudit(fixture, (fingerprint, path, output) => {
      seen = { fingerprint, path, output };
      return fixture.scriptPubKey;
    });
    assert.deepEqual(report.findings.map((f) => [f.code, f.severity]), [["CHANGE_VERIFIED", "info"]], fixture.kind);
    assert.equal(report.checks.changeOutputs, "verified", fixture.kind);
    assert.equal(report.verdict, "pass", fixture.kind);
    assert.deepEqual(seen, {
      fingerprint: fixture.fingerprint,
      path: fixture.path,
      output: {
        scriptPubKey: fixture.scriptPubKey,
        pubkey: fixture.kind === "P2TR" ? fixture.tapInternalKey : P1_HEX,
        redeemScript: fixture.redeemScript,
        witnessScript: null,
        redeemScriptDeclared: fixture.redeemScript !== null,
        witnessScriptDeclared: false,
        tapInternalKey: fixture.tapInternalKey,
        leafHashCount: fixture.kind === "P2TR" ? 0 : null,
        hasTapTree: false,
      },
    }, fixture.kind);
  }
});

test("a forged output derivation record key is unverified and never enrichment", () => {
  const fixture = walletFactVectorFixtures()[0];
  const before = walletFactDoc(fixture);
  before.outputs[1] = [];
  const after = walletFactDoc(fixture);
  after.outputs[1][0] = pair("06" + P2_HEX, DERIV_VALUE, "PSBT_OUT_BIP32_DERIVATION", {
    pubkey: P2_HEX,
    fingerprint: fixture.fingerprint,
    path: fixture.path,
  });
  const report = auditSigner(before, after, { wallet: {
    fingerprints: [fixture.fingerprint],
    // The wallet double knows the leaf script; an explicitly unrelated
    // record key cannot derive it once the engine supplies that key.
    deriveScript: (fingerprint, path, output) => output.pubkey === P2_HEX ? null : fixture.scriptPubKey,
  } });
  assert.deepEqual(report.findings.map((f) => [f.code, f.severity]), [
    ["METADATA_ADDED", "warning"],
    ["CHANGE_UNVERIFIED", "warning"],
  ]);
  assert.equal(report.findings.some((f) => f.code === "METADATA_ENRICHMENT"), false);
  assert.equal(report.checks.changeOutputs, "unverified");
});

test("shared change output facts are scanned once for 2000 own records", () => {
  const fixture = walletFactVectorFixtures().find((item) => item.kind === "P2SH-P2WPKH");
  const doc = walletFactDoc(fixture);
  const record = doc.outputs[1][0];
  const redeem = doc.outputs[1][1];
  const pairs = Array.from({ length: 2000 }, (_, index) => {
    const item = structuredClone(record);
    if (index % 2 === 1) {
      item.key = "06" + P2_HEX;
      item.decoded.pubkey = P2_HEX;
    }
    return item;
  });
  pairs.push(redeem);
  let findScans = 0;
  let treeScans = 0;
  const find = pairs.find;
  const some = pairs.some;
  pairs.find = function (...args) {
    findScans += 1;
    return find.apply(this, args);
  };
  pairs.some = function (...args) {
    treeScans += 1;
    return some.apply(this, args);
  };
  doc.outputs[1] = pairs;

  const pubkeys = new Set();
  let calls = 0;
  const report = auditSigner(doc, doc, { wallet: {
    fingerprints: [fixture.fingerprint],
    deriveScript: (fingerprint, path, output) => {
      calls += 1;
      pubkeys.add(output.pubkey);
      assert.equal(output.redeemScript, fixture.redeemScript);
      assert.equal(output.hasTapTree, false);
      return fixture.scriptPubKey;
    },
  } });
  assert.deepEqual(report.findings.map((f) => [f.code, f.severity]), [["CHANGE_VERIFIED", "info"]]);
  assert.equal(calls, 2, "identical records share one derivation per record key");
  assert.deepEqual([...pubkeys].sort(), [P1_HEX, P2_HEX].sort(), "record-specific keys are not shared");
  assert.equal(findScans, 2, "redeem and internal-key lookups are shared by the output's records");
  assert.equal(treeScans, 1, "the tap-tree scan runs once for the output");
});

test("every own-fingerprint derivation record must verify the change output", () => {
  const fixture = walletFactVectorFixtures()[0];
  const doc = walletFactDoc(fixture);
  doc.outputs[1].push(pair("06" + P2_HEX, DERIV_VALUE, "PSBT_OUT_BIP32_DERIVATION", {
    pubkey: P2_HEX,
    fingerprint: fixture.fingerprint,
    path: fixture.path,
  }));
  const calls = [];
  const report = auditSigner(doc, doc, { wallet: {
    fingerprints: [fixture.fingerprint],
    deriveScript: (fingerprint, path, output) => {
      calls.push({ fingerprint, path, pubkey: output.pubkey });
      return output.pubkey === P2_HEX ? null : fixture.scriptPubKey;
    },
  } });
  assert.deepEqual(report.findings.map((f) => [f.code, f.severity]), [["CHANGE_UNVERIFIED", "warning"]]);
  assert.equal(report.findings.some((f) => f.code === "CHANGE_VERIFIED"), false);
  assert.deepEqual(calls.map((call) => [call.fingerprint, call.path, call.pubkey]), [
    [fixture.fingerprint, fixture.path, P1_HEX],
    [fixture.fingerprint, fixture.path, P2_HEX],
  ]);
});

test("a forged own-fingerprint change script is critical for every supported kind", () => {
  const forged = {
    P2WPKH: "0014" + "00".repeat(20),
    "P2SH-P2WPKH": "a914" + "00".repeat(20) + "87",
    P2PKH: "76a914" + "00".repeat(20) + "88ac",
    P2TR: "5120" + "00".repeat(32),
  };
  for (const fixture of walletFactVectorFixtures()) {
    const report = walletFactAudit(fixture, () => fixture.scriptPubKey, forged[fixture.kind]);
    assert.deepEqual(report.findings.map((f) => [f.code, f.severity]), [["CHANGE_NOT_FROM_WALLET", "critical"]], fixture.kind);
    assert.equal(report.checks.changeOutputs, "not_from_wallet", fixture.kind);
    assert.equal(report.verdict, "fail", fixture.kind);
  }
});

test("an unusual path is critical before deriveScript, even when its script would match", () => {
  const fixture = walletFactVectorFixtures()[0];
  const doc = walletFactDoc(fixture);
  const path = fixture.path.replace(/\/0\/1$/, "/5000/7");
  doc.outputs[1][0].decoded.path = path;
  let calls = 0;
  const report = auditSigner(doc, doc, { wallet: {
    fingerprints: [fixture.fingerprint],
    deriveScript: () => { calls += 1; return fixture.scriptPubKey; },
  } });
  assert.deepEqual(report.findings.map((f) => [f.code, f.severity]), [["CHANGE_UNUSUAL_PATH", "critical"]]);
  assert.equal(report.findings[0].evidence.path, path);
  assert.equal(calls, 0, "the wallet callback is never asked to bless an unusual path");
  assert.equal(report.verdict, "fail");
});

test("watch-only hardened gaps, P2WSH and a throwing deriveScript remain unverified warnings", () => {
  const fixture = walletFactVectorFixtures()[0];
  for (const [label, deriveScript, scriptPubKey] of [
    ["a watch-only root cannot cross the path's hardened steps", () => null, fixture.scriptPubKey],
    ["P2WSH change is unsupported", () => null, "0020" + "ab".repeat(32)],
    ["the callback throws", () => { throw new Error("derivation unavailable"); }, fixture.scriptPubKey],
  ]) {
    const report = walletFactAudit(fixture, deriveScript, scriptPubKey);
    assert.deepEqual(report.findings.map((f) => [f.code, f.severity]), [["CHANGE_UNVERIFIED", "warning"]], label);
    assert.equal(report.checks.changeOutputs, "unverified", label);
    assert.equal(report.verdict, "pass", label);
  }
});

test("every non-hex deriveScript result is unverified, never verified or critical", () => {
  const fixture = walletFactVectorFixtures()[0];
  for (const value of [null, undefined, {}, 7, "not-hex", "abc", ""]) {
    const report = walletFactAudit(fixture, () => value);
    assert.deepEqual(report.findings.map((f) => [f.code, f.severity]), [["CHANGE_UNVERIFIED", "warning"]], String(value));
    assert.equal(report.findings.some((f) => f.code === "CHANGE_NOT_FROM_WALLET"), false);
    assert.equal(report.verdict, "pass");
  }
});

test("only the exact exhausted deriveScript sentinel is critical", () => {
  const fixture = walletFactVectorFixtures()[0];
  const exhausted = walletFactAudit(fixture, () => ({ exhausted: true }));
  assert.deepEqual(exhausted.findings.map((f) => [f.code, f.severity]), [["CHANGE_UNVERIFIED", "critical"]]);
  assert.deepEqual(exhausted.findings[0].evidence, {
    index: 1,
    scriptPubKey: fixture.scriptPubKey,
    fingerprint: fixture.fingerprint,
    reason: "exhausted",
    exhausted: true,
  });
  assert.equal(exhausted.checks.changeOutputs, "unverified");
  assert.equal(exhausted.verdict, "fail");

  for (const value of [
    { exhausted: false },
    { exhausted: 1 },
    { exhausted: true, extra: true },
    [{ exhausted: true }],
  ]) {
    const report = walletFactAudit(fixture, () => value);
    assert.deepEqual(report.findings.map((f) => [f.code, f.severity]), [["CHANGE_UNVERIFIED", "warning"]]);
    assert.equal(report.verdict, "pass");
  }

  // A real script mismatch takes precedence over an exhausted record.
  const doc = walletFactDoc(fixture);
  doc.outputs[1].push(pair("06" + P2_HEX, DERIV_VALUE, "PSBT_OUT_BIP32_DERIVATION", {
    pubkey: P2_HEX,
    fingerprint: fixture.fingerprint,
    path: fixture.path,
  }));
  const mismatch = auditSigner(doc, doc, { wallet: {
    fingerprints: [fixture.fingerprint],
    deriveScript: (fingerprint, path, output) => output.pubkey === P2_HEX
      ? { exhausted: true }
      : SCRIPT3,
  } });
  assert.deepEqual(mismatch.findings.map((f) => [f.code, f.severity]), [["CHANGE_NOT_FROM_WALLET", "critical"]]);
});

test("without deriveScript behaviour is unchanged, and a script list still takes precedence", () => {
  const fixture = walletFactVectorFixtures()[0];
  const legacy = walletFactAudit(fixture, undefined);
  assert.deepEqual(legacy.findings.map((f) => [f.code, f.severity]), [["CHANGE_UNVERIFIED", "warning"]]);

  let calls = 0;
  const doc = walletFactDoc(fixture);
  const listed = auditSigner(doc, doc, { wallet: {
    fingerprints: [fixture.fingerprint],
    scriptPubKeys: [fixture.scriptPubKey],
    deriveScript: () => { calls += 1; return null; },
  } });
  assert.deepEqual(listed.findings.map((f) => [f.code, f.severity]), [["CHANGE_VERIFIED", "info"]]);
  assert.equal(calls, 0, "the existing script-list branch does not call deriveScript");
});

test("a tap internal key is enrichment after deriveScript verifies every record", () => {
  const fixture = walletFactVectorFixtures().find((item) => item.kind === "P2TR");
  const before = walletFactDoc(fixture);
  before.outputs[1] = before.outputs[1].filter((item) => item.name !== "PSBT_OUT_TAP_INTERNAL_KEY");
  const after = walletFactDoc(fixture);
  const report = auditSigner(before, after, { wallet: {
    fingerprints: [fixture.fingerprint],
    deriveScript: (fingerprint, path, output) => output.scriptPubKey,
  } });
  assert.deepEqual(report.findings.map((f) => [f.code, f.severity]), [
    ["METADATA_ENRICHMENT", "info"],
    ["CHANGE_VERIFIED", "info"],
  ]);
});

test("the exact taproot-tree sentinel is critical and keeps mismatch precedence", () => {
  const fixture = walletFactVectorFixtures().find((item) => item.kind === "P2TR");
  const foreignScript = "5120" + "00".repeat(32);
  const tree = walletFactAudit(fixture, () => ({ taprootTree: true }), foreignScript);
  assert.deepEqual(tree.findings.map((f) => [f.code, f.severity]), [
    ["CHANGE_TAPROOT_TREE", "critical"],
  ]);
  assert.deepEqual(tree.findings[0].evidence, {
    index: 1,
    scriptPubKey: foreignScript,
    fingerprint: fixture.fingerprint,
    path: fixture.path,
  });
  assert.equal(tree.checks.changeOutputs, "others_may_spend");
  assert.equal(tree.verdict, "fail");

  for (const value of [
    { taprootTree: false },
    { taprootTree: 1 },
    { taprootTree: true, extra: true },
    [{ taprootTree: true }],
  ]) {
    const report = walletFactAudit(fixture, () => value);
    assert.deepEqual(report.findings.map((f) => [f.code, f.severity]), [
      ["CHANGE_UNVERIFIED", "warning"],
    ]);
  }

  const doc = walletFactDoc(fixture, foreignScript);
  const otherKey = P2_HEX.slice(2);
  doc.outputs[1].push(pair("07" + otherKey, DERIV_VALUE, "PSBT_OUT_TAP_BIP32_DERIVATION", {
    xonly: otherKey,
    fingerprint: fixture.fingerprint,
    path: fixture.path,
  }));
  const withSecondResult = (result) => auditSigner(doc, doc, { wallet: {
    fingerprints: [fixture.fingerprint],
    deriveScript: (fingerprint, path, output) => output.pubkey === otherKey
      ? result
      : { taprootTree: true },
  } });
  assert.deepEqual(withSecondResult(SCRIPT3).findings.map((f) => [f.code, f.severity]), [
    ["CHANGE_NOT_FROM_WALLET", "critical"],
  ], "a different hex script wins over the tree sentinel");
  for (const result of [{ exhausted: true }, null]) {
    assert.deepEqual(withSecondResult(result).findings.map((f) => [f.code, f.severity]), [
      ["CHANGE_TAPROOT_TREE", "critical"],
    ], "the tree sentinel wins over exhaustion and unavailable derivation");
  }
});

test("deriveScript verification retains foreign-fingerprint evidence", () => {
  const fixture = walletFactVectorFixtures()[0];
  const doc = walletFactDoc(fixture);
  doc.outputs[1].push(pair("06" + P2_HEX, DERIV_VALUE, "PSBT_OUT_BIP32_DERIVATION", {
    pubkey: P2_HEX,
    fingerprint: "deadbeef",
    path: fixture.path,
  }));
  const report = auditSigner(doc, doc, { wallet: {
    fingerprints: [fixture.fingerprint],
    deriveScript: () => fixture.scriptPubKey,
  } });
  const verified = report.findings.find((f) => f.code === "CHANGE_VERIFIED");
  assert.equal(verified.evidence.fingerprint, fixture.fingerprint);
  assert.equal(verified.evidence.foreignFingerprint, "deadbeef");
});

test("an undecodable output derivation blocks verification without hiding a mismatch", () => {
  const fixture = walletFactVectorFixtures()[0];
  const doc = walletFactDoc(fixture);
  doc.outputs[1].push({
    key: "06" + P2_HEX,
    value: "00",
    name: "PSBT_OUT_BIP32_DERIVATION",
    decodeError: "truncated derivation",
  });
  const expectedEvidence = {
    index: 1,
    scriptPubKey: fixture.scriptPubKey,
    fingerprint: fixture.fingerprint,
    reason: "undecodable",
    undecodable: true,
  };

  // Both ownership mechanisms fail closed when any sibling record is
  // undecodable, even though the usable record or script list would match.
  for (const wallet of [
    { fingerprints: [fixture.fingerprint], deriveScript: () => fixture.scriptPubKey },
    { fingerprints: [fixture.fingerprint], scriptPubKeys: [fixture.scriptPubKey] },
  ]) {
    const report = auditSigner(doc, doc, { wallet });
    assert.deepEqual(report.findings.map((f) => [f.code, f.severity]), [["CHANGE_UNVERIFIED", "warning"]]);
    assert.deepEqual(report.findings[0].evidence, expectedEvidence);
    assert.equal(report.checks.changeOutputs, "unverified");
    assert.equal(report.verdict, "pass");
  }

  // An actual different derived script retains its critical precedence.
  const mismatch = auditSigner(doc, doc, { wallet: {
    fingerprints: [fixture.fingerprint],
    deriveScript: () => SCRIPT3,
  } });
  assert.deepEqual(mismatch.findings.map((f) => [f.code, f.severity]), [["CHANGE_NOT_FROM_WALLET", "critical"]]);
  assert.equal(mismatch.verdict, "fail");
});

test("a second tap internal key pair makes key-path change unverified", () => {
  const fixture = walletFactVectorFixtures().find((item) => item.kind === "P2TR");
  const doc = walletFactDoc(fixture);
  // The valid pair comes first: reading only it would wrongly verify.
  doc.outputs[1].push({
    key: "05",
    value: "00",
    name: "PSBT_OUT_TAP_INTERNAL_KEY",
    decodeError: "truncated internal key",
  });
  const report = auditSigner(doc, doc, { wallet: {
    fingerprints: [fixture.fingerprint],
    deriveScript: (fingerprint, path, output) => output.tapInternalKey === fixture.tapInternalKey
      ? fixture.scriptPubKey
      : null,
  } });
  assert.deepEqual(report.findings.map((f) => [f.code, f.severity]), [["CHANGE_UNVERIFIED", "warning"]]);
  assert.equal(report.checks.changeOutputs, "unverified");
  assert.equal(report.verdict, "pass");
});

test("an output with only an undecodable derivation is unverified beside verified change", () => {
  const doc = changeDoc();
  doc.outputs[1] = [{
    key: "06" + P2_HEX,
    value: "00",
    name: "PSBT_OUT_BIP32_DERIVATION",
    decodeError: "truncated derivation",
  }];
  const report = auditSigner(doc, doc, { wallet: {
    fingerprints: ["12345678"],
    scriptPubKeys: [SCRIPT1],
  } });
  assert.deepEqual(report.findings.map((f) => [f.code, f.severity]), [
    ["CHANGE_VERIFIED", "info"],
    ["CHANGE_UNVERIFIED", "warning"],
  ]);
  assert.deepEqual(report.findings[1].evidence, {
    index: 1,
    scriptPubKey: SCRIPT2,
    fingerprint: null,
    reason: "undecodable",
    undecodable: true,
  });
  assert.equal(report.checks.changeOutputs, "unverified");
  assert.equal(report.verdict, "pass");
});

test("#1670 the exact unchecked-script sentinel is critical and keeps precedence", () => {
  const fixture = walletFactVectorFixtures()[0];
  const scriptPubKey = "0020" + "ab".repeat(32);
  const unchecked = walletFactAudit(fixture, () => ({ uncheckedScript: true }), scriptPubKey);
  assert.deepEqual(unchecked.findings.map((f) => [f.code, f.severity]), [
    ["CHANGE_UNCHECKED_SCRIPT", "critical"],
  ]);
  assert.deepEqual(unchecked.findings[0].evidence, {
    index: 1,
    scriptPubKey,
    fingerprint: fixture.fingerprint,
    path: fixture.path,
  });
  assert.equal(unchecked.checks.changeOutputs, "others_may_spend");
  assert.equal(unchecked.verdict, "fail");

  for (const value of [
    { uncheckedScript: false },
    { uncheckedScript: 1 },
    { uncheckedScript: true, extra: true },
    [{ uncheckedScript: true }],
  ]) {
    const report = walletFactAudit(fixture, () => value, scriptPubKey);
    assert.deepEqual(report.findings.map((f) => [f.code, f.severity]), [
      ["CHANGE_UNVERIFIED", "warning"],
    ]);
  }

  const doc = walletFactDoc(fixture, scriptPubKey);
  doc.outputs[1].push(pair("06" + P2_HEX, DERIV_VALUE, "PSBT_OUT_BIP32_DERIVATION", {
    pubkey: P2_HEX,
    fingerprint: fixture.fingerprint,
    path: fixture.path,
  }));
  const withSecondResult = (result) => auditSigner(doc, doc, { wallet: {
    fingerprints: [fixture.fingerprint],
    deriveScript: (fingerprint, path, output) => output.pubkey === P2_HEX
      ? result
      : { uncheckedScript: true },
  } });
  assert.deepEqual(withSecondResult(SCRIPT3).findings.map((f) => [f.code, f.severity]), [
    ["CHANGE_NOT_FROM_WALLET", "critical"],
  ], "a different hex script wins over the unchecked-script sentinel");
  assert.deepEqual(withSecondResult({ taprootTree: true }).findings.map((f) => [f.code, f.severity]), [
    ["CHANGE_TAPROOT_TREE", "critical"],
  ], "the taproot-tree sentinel wins over the unchecked-script sentinel");
  for (const result of [{ exhausted: true }, null]) {
    assert.deepEqual(withSecondResult(result).findings.map((f) => [f.code, f.severity]), [
      ["CHANGE_UNCHECKED_SCRIPT", "critical"],
    ], "the unchecked-script sentinel wins over exhaustion and unavailable derivation");
  }
});

test("#1670 round 27 the exact script-missing sentinel is critical and keeps precedence", () => {
  const fixture = walletFactVectorFixtures()[0];
  const scriptPubKey = "0020" + "ab".repeat(32);
  const missing = walletFactAudit(fixture, () => ({ scriptMissing: true }), scriptPubKey);
  assert.deepEqual(missing.findings.map((f) => [f.code, f.severity]), [
    ["CHANGE_SCRIPT_MISSING", "critical"],
  ]);
  assert.deepEqual(missing.findings[0].evidence, {
    index: 1,
    scriptPubKey,
    fingerprint: fixture.fingerprint,
    path: fixture.path,
  });
  assert.equal(missing.checks.changeOutputs, "others_may_spend");
  assert.equal(missing.verdict, "fail");

  for (const value of [
    { scriptMissing: false },
    { scriptMissing: 1 },
    { scriptMissing: true, extra: true },
    [{ scriptMissing: true }],
  ]) {
    const report = walletFactAudit(fixture, () => value, scriptPubKey);
    assert.deepEqual(report.findings.map((f) => [f.code, f.severity]), [
      ["CHANGE_UNVERIFIED", "warning"],
    ]);
  }

  const doc = walletFactDoc(fixture, scriptPubKey);
  doc.outputs[1].push(pair("06" + P2_HEX, DERIV_VALUE, "PSBT_OUT_BIP32_DERIVATION", {
    pubkey: P2_HEX,
    fingerprint: fixture.fingerprint,
    path: fixture.path,
  }));
  const withSecondResult = (result) => auditSigner(doc, doc, { wallet: {
    fingerprints: [fixture.fingerprint],
    deriveScript: (fingerprint, path, output) => output.pubkey === P2_HEX
      ? result
      : { scriptMissing: true },
  } });
  assert.deepEqual(withSecondResult(SCRIPT3).findings.map((f) => [f.code, f.severity]), [
    ["CHANGE_NOT_FROM_WALLET", "critical"],
  ], "a different hex script wins over the script-missing sentinel");
  assert.deepEqual(withSecondResult({ taprootTree: true }).findings.map((f) => [f.code, f.severity]), [
    ["CHANGE_TAPROOT_TREE", "critical"],
  ], "the taproot-tree sentinel wins over the script-missing sentinel");
  assert.deepEqual(withSecondResult({ uncheckedScript: true }).findings.map((f) => [f.code, f.severity]), [
    ["CHANGE_UNCHECKED_SCRIPT", "critical"],
  ], "the unchecked-script sentinel wins over the script-missing sentinel");
  for (const result of [{ exhausted: true }, null]) {
    assert.deepEqual(withSecondResult(result).findings.map((f) => [f.code, f.severity]), [
      ["CHANGE_SCRIPT_MISSING", "critical"],
    ], "the script-missing sentinel wins over exhaustion and unavailable derivation");
  }
});

test("#1670 round 28 the exact script-unmatched sentinel is critical and keeps precedence", () => {
  const fixture = walletFactVectorFixtures()[0];
  const scriptPubKey = "0020" + "ab".repeat(32);
  const unmatched = walletFactAudit(fixture, () => ({ scriptUnmatched: true }), scriptPubKey);
  assert.deepEqual(unmatched.findings.map((f) => [f.code, f.severity]), [
    ["CHANGE_SCRIPT_UNMATCHED", "critical"],
  ]);
  assert.deepEqual(unmatched.findings[0].evidence, {
    index: 1,
    scriptPubKey,
    fingerprint: fixture.fingerprint,
    path: fixture.path,
  });
  assert.equal(unmatched.checks.changeOutputs, "others_may_spend");
  assert.equal(unmatched.verdict, "fail");

  for (const value of [
    { scriptUnmatched: false },
    { scriptUnmatched: 1 },
    { scriptUnmatched: true, extra: true },
    [{ scriptUnmatched: true }],
  ]) {
    const report = walletFactAudit(fixture, () => value, scriptPubKey);
    assert.deepEqual(report.findings.map((f) => [f.code, f.severity]), [
      ["CHANGE_UNVERIFIED", "warning"],
    ]);
  }

  const doc = walletFactDoc(fixture, scriptPubKey);
  doc.outputs[1].push(pair("06" + P2_HEX, DERIV_VALUE, "PSBT_OUT_BIP32_DERIVATION", {
    pubkey: P2_HEX,
    fingerprint: fixture.fingerprint,
    path: fixture.path,
  }));
  const withSecondResult = (result) => auditSigner(doc, doc, { wallet: {
    fingerprints: [fixture.fingerprint],
    deriveScript: (fingerprint, path, output) => output.pubkey === P2_HEX
      ? result
      : { scriptUnmatched: true },
  } });
  assert.deepEqual(withSecondResult(SCRIPT3).findings.map((f) => [f.code, f.severity]), [
    ["CHANGE_NOT_FROM_WALLET", "critical"],
  ], "a different hex script wins over the script-unmatched sentinel");
  assert.deepEqual(withSecondResult({ taprootTree: true }).findings.map((f) => [f.code, f.severity]), [
    ["CHANGE_TAPROOT_TREE", "critical"],
  ], "the taproot-tree sentinel wins over the script-unmatched sentinel");
  assert.deepEqual(withSecondResult({ uncheckedScript: true }).findings.map((f) => [f.code, f.severity]), [
    ["CHANGE_UNCHECKED_SCRIPT", "critical"],
  ], "the unchecked-script sentinel wins over the script-unmatched sentinel");
  assert.deepEqual(withSecondResult({ scriptMissing: true }).findings.map((f) => [f.code, f.severity]), [
    ["CHANGE_SCRIPT_UNMATCHED", "critical"],
  ], "the script-unmatched sentinel wins over the script-missing sentinel");
  for (const result of [{ exhausted: true }, null]) {
    assert.deepEqual(withSecondResult(result).findings.map((f) => [f.code, f.severity]), [
      ["CHANGE_SCRIPT_UNMATCHED", "critical"],
    ], "the script-unmatched sentinel wins over exhaustion and unavailable derivation");
  }
});

test("#1670 round 26 an unchecked script is distinct, but a forged output wins the change summary", () => {
  const fixture = walletFactVectorFixtures()[0];
  const forgedScript = "0014" + "00".repeat(20);
  const uncheckedScript = "0020" + "ab".repeat(32);

  const uncheckedOnly = walletFactAudit(fixture, () => ({ uncheckedScript: true }), uncheckedScript);
  assert.equal(uncheckedOnly.checks.changeOutputs, "others_may_spend");

  const doc = walletFactDoc(fixture, forgedScript);
  doc.tx.outputs.push({ value: 40000, scriptPubKey: uncheckedScript });
  doc.outputs.push(structuredClone(doc.outputs[1]));
  const report = auditSigner(doc, doc, { wallet: {
    fingerprints: [fixture.fingerprint],
    deriveScript: (fingerprint, path, output) => output.scriptPubKey === forgedScript
      ? fixture.scriptPubKey
      : { uncheckedScript: true },
  } });
  assert.deepEqual(report.findings.map((f) => [f.code, f.severity, f.evidence.index]), [
    ["CHANGE_NOT_FROM_WALLET", "critical", 1],
    ["CHANGE_UNCHECKED_SCRIPT", "critical", 2],
  ]);
  assert.equal(report.checks.changeOutputs, "not_from_wallet");
  assert.equal(report.verdict, "fail");
});

test("#1670 round 25 redeem-script ambiguity fails closed for wrapped change", () => {
  const fixture = walletFactVectorFixtures().find((item) => item.kind === "P2SH-P2WPKH");
  const redeemPair = (value, overrides = {}) => ({
    key: "00",
    value,
    name: "PSBT_OUT_REDEEM_SCRIPT",
    ...overrides,
  });
  const auditWith = (redeemPairs) => {
    const doc = walletFactDoc(fixture);
    doc.outputs[1] = [doc.outputs[1][0], ...redeemPairs];
    let seen;
    const report = auditSigner(doc, doc, { wallet: {
      fingerprints: [fixture.fingerprint],
      deriveScript: (fingerprint, path, output) => {
        seen = output.redeemScript;
        // Wrapped single-key change requires the exact derived redeem script.
        return output.redeemScript === fixture.redeemScript ? fixture.scriptPubKey : null;
      },
    } });
    return { report, seen };
  };

  const genuine = auditWith([redeemPair(fixture.redeemScript)]);
  assert.equal(genuine.seen, fixture.redeemScript);
  assert.deepEqual(genuine.report.findings.map((f) => [f.code, f.severity]), [
    ["CHANGE_VERIFIED", "info"],
  ]);
  assert.equal(genuine.report.checks.changeOutputs, "verified");

  for (const [label, redeemPairs] of [
    ["a malformed sibling", [
      redeemPair(fixture.redeemScript),
      redeemPair("00", { decodeError: "truncated redeem script" }),
    ]],
    ["two readable copies", [
      redeemPair(fixture.redeemScript),
      redeemPair(fixture.redeemScript),
    ]],
    ["key data", [redeemPair(fixture.redeemScript, { key: "00aa" })]],
    ["non-hex script data", [redeemPair("0")]],
    ["an unreadable declaration", [redeemPair("00", { decodeError: "truncated redeem script" })]],
  ]) {
    const { report, seen } = auditWith(redeemPairs);
    assert.equal(seen, "", label);
    assert.equal(report.findings.some((f) => f.code === "CHANGE_VERIFIED"), false, label);
    assert.deepEqual(report.findings.map((f) => [f.code, f.severity]), [
      ["CHANGE_UNVERIFIED", "warning"],
    ], label);
    assert.equal(report.checks.changeOutputs, "unverified", label);
  }
});

test("#1670 round 25 output facts accept only one well-formed witness declaration", () => {
  const fixture = walletFactVectorFixtures()[0];
  const witnessPair = (value, decodeError) => ({
    key: "01",
    value,
    name: "PSBT_OUT_WITNESS_SCRIPT",
    ...(decodeError ? { decodeError } : {}),
  });
  const witnessFor = (pairs) => {
    const doc = walletFactDoc(fixture);
    doc.outputs[1].push(...pairs);
    let seen;
    const report = auditSigner(doc, doc, { wallet: {
      fingerprints: [fixture.fingerprint],
      deriveScript: (fingerprint, path, output) => {
        seen = output.witnessScript;
        return null;
      },
    } });
    assert.deepEqual(report.findings.map((f) => [f.code, f.severity]), [
      ["CHANGE_UNVERIFIED", "warning"],
    ]);
    return seen;
  };

  assert.equal(witnessFor([witnessPair("6A")]), "6a");
  assert.equal(witnessFor([witnessPair("6a"), witnessPair("51")]), null, "two readable declarations are ambiguous");
  assert.equal(witnessFor([witnessPair("6a"), witnessPair("00", "truncated")]), null, "a malformed sibling withholds the declaration");
  assert.equal(witnessFor([{ ...witnessPair("6a"), key: "01aa" }]), null, "key data is malformed");
  assert.equal(witnessFor([witnessPair("0")]), null, "non-hex script data is withheld");
});

test("#1670 round 23 shared facts withhold over-limit declared scripts", () => {
  const fixture = walletFactVectorFixtures()[0];
  const doc = walletFactDoc(fixture, "0020" + "ab".repeat(32));
  doc.outputs[1].push(
    pair("00", "51".repeat(521), "PSBT_OUT_REDEEM_SCRIPT"),
    pair("01", "51".repeat(10001), "PSBT_OUT_WITNESS_SCRIPT"),
  );
  let seen = null;
  const report = auditSigner(doc, doc, { wallet: {
    fingerprints: [fixture.fingerprint],
    deriveScript: (fingerprint, path, output) => {
      seen = output;
      return null;
    },
  } });
  assert.deepEqual(report.findings.map((f) => [f.code, f.severity]), [
    ["CHANGE_UNVERIFIED", "warning"],
  ]);
  assert.ok(seen);
  assert.equal(seen.redeemScript, null, "a 521-byte redeem script is not evaluated");
  assert.equal(seen.witnessScript, null, "a 10,001-byte witness script is not evaluated");
});

test("#1670 an unreadable record beside a readable foreign record cannot hide an unchecked output", () => {
  const doc = changeDoc();
  doc.outputs[1] = [
    {
      key: "06" + P1_HEX,
      value: "00",
      name: "PSBT_OUT_BIP32_DERIVATION",
      decodeError: "truncated derivation",
    },
    pair("06" + P2_HEX, "deadbeef" + DERIV_VALUE.slice(8), "PSBT_OUT_BIP32_DERIVATION", {
      pubkey: P2_HEX,
      fingerprint: "deadbeef",
      path: "m/84'/0'/0'/0/2",
    }),
  ];
  const report = auditSigner(doc, doc, { wallet: {
    fingerprints: ["12345678"],
    scriptPubKeys: [SCRIPT1],
  } });
  assert.deepEqual(report.findings.map((f) => [f.code, f.severity]), [
    ["CHANGE_VERIFIED", "info"],
    ["CHANGE_UNVERIFIED", "warning"],
  ]);
  assert.deepEqual(report.findings[1].evidence, {
    index: 1,
    scriptPubKey: SCRIPT2,
    fingerprint: null,
    reason: "undecodable",
    undecodable: true,
  });
  assert.equal(report.checks.changeOutputs, "unverified");
  assert.equal(report.verdict, "pass");
});

test("#1670 every unverified change reason is explicit, with exhaustion first", () => {
  const withUndecodableRecord = () => {
    const doc = changeDoc();
    doc.outputs[1].push({
      key: "06" + P2_HEX,
      value: "00",
      name: "PSBT_OUT_BIP32_DERIVATION",
      decodeError: "truncated derivation",
    });
    return doc;
  };
  const unverified = (doc, wallet) => {
    const report = auditSigner(doc, doc, { wallet });
    const findings = report.findings.filter((f) => f.code === "CHANGE_UNVERIFIED");
    assert.equal(findings.length, 1);
    return findings[0];
  };
  const fingerprints = ["12345678"];

  const fingerprintOnly = unverified(changeDoc(), { fingerprints });
  assert.equal(fingerprintOnly.evidence.reason, "fingerprint-only");
  assert.equal(fingerprintOnly.severity, "warning");

  let calls = 0;
  const derivation = unverified(changeDoc(), { fingerprints, deriveScript: () => { calls += 1; return null; } });
  assert.equal(calls, 1, "the wallet derivation was attempted");
  assert.equal(derivation.evidence.reason, "derivation");
  assert.equal(derivation.severity, "warning");

  for (const wallet of [
    { fingerprints, deriveScript: () => null },
    { fingerprints },
    { fingerprints, scriptPubKeys: [SCRIPT2] },
  ]) {
    const finding = unverified(withUndecodableRecord(), wallet);
    assert.equal(finding.evidence.reason, "undecodable");
    assert.equal(finding.evidence.undecodable, true);
    assert.equal(finding.severity, "warning");
  }

  const exhausted = unverified(changeDoc(), { fingerprints, deriveScript: () => ({ exhausted: true }) });
  assert.equal(exhausted.evidence.reason, "exhausted");
  assert.equal(exhausted.evidence.exhausted, true);
  assert.equal(exhausted.severity, "critical");

  const both = unverified(withUndecodableRecord(), { fingerprints, deriveScript: () => ({ exhausted: true }) });
  assert.equal(both.evidence.reason, "exhausted", "exhaustion takes precedence over an undecodable sibling");
  assert.equal(both.evidence.exhausted, true);
  assert.equal(both.evidence.undecodable, true);
  assert.equal(both.severity, "critical");
});

test("#1670 round 29 other output types follow the panel rule", async () => {
  await secp256k1Ready;
  const root = HDKey.fromMasterSeed(
    Uint8Array.from(Buffer.from("000102030405060708090a0b0c0d0e0f", "hex")),
  );
  let wallet;
  let changeNode;
  try {
    const fixtures = walletFactVectorFixtures();
    const fixture = fixtures.find((item) => item.kind === "P2WPKH");
    const tapFixture = fixtures.find((item) => item.kind === "P2TR");
    const app = await loadAppFunctions(
      ["hodlPsbtSignerAuditPath", "hodlPsbtSignerAuditDerivedScript", "hodlPsbtSignerAuditWallet"],
      { stubs: {
        hodlSignerReportSources: (sources) => {
          sources.push({ node: root });
          return sources;
        },
        hodlSecp256k1: secp256k1,
        hodlHash160: hash160,
        hodlHex: hex,
        hodlSha256: sha256,
        p2pkhScript,
        p2shScript,
        p2trKeyScript,
        p2wpkhScript,
        // Share the host constructor with the slice's public-key check.
        Uint8Array,
      } },
    );
    wallet = app.hodlPsbtSignerAuditWallet([]);
    assert.ok(wallet);

    changeNode = root.derive(fixture.path);
    const publicKey = Buffer.from(changeNode.publicKey);
    const publicKeyHex = publicKey.toString("hex");
    assert.notEqual(publicKeyHex, P1_HEX, "fixture: the foreign P2PK key differs");
    const docFor = (scriptPubKey) => {
      const doc = walletFactDoc(fixture, scriptPubKey);
      const record = doc.outputs[1][0];
      record.key = "02" + publicKeyHex;
      record.decoded.pubkey = publicKeyHex;
      return doc;
    };
    const findingsFor = (doc) => auditSigner(doc, doc, { wallet }).findings
      .map((finding) => [finding.code, finding.severity]);

    // Controls: exact templates exposing another key or hash remain critical
    // mismatches, and witness v1 with a 32-byte program remains P2TR.
    assert.deepEqual(findingsFor(docFor("21" + P1_HEX + "ac")), [
      ["CHANGE_NOT_FROM_WALLET", "critical"],
    ], "bare P2PK exposes a foreign key");
    assert.deepEqual(findingsFor(docFor("0014" + "00".repeat(20))), [
      ["CHANGE_NOT_FROM_WALLET", "critical"],
    ], "a forged P2WPKH exposes a different hash");
    assert.match(tapFixture.scriptPubKey, /^5120[0-9a-f]{64}$/, "fixture: witness v1 with a 32-byte program is P2TR");
    const tapDoc = walletFactDoc(tapFixture);
    tapDoc.outputs[1][0].key = "07" + tapFixture.tapInternalKey;
    assert.deepEqual(findingsFor(tapDoc), [
      ["CHANGE_VERIFIED", "info"],
    ], "P2TR key-path verification is unchanged");

    // OP_1 <derived key> OP_1 OP_CHECKMULTISIG shows the wallet's own key,
    // but is not one of the exact single-key templates caught earlier.
    const oneOfOne = Buffer.concat([
      Buffer.from([0x51, 0x21]),
      publicKey,
      Buffer.from([0x51, 0xae]),
    ]).toString("hex");
    assert.deepEqual(findingsFor(docFor(oneOfOne)), [
      ["CHANGE_UNCHECKED_SCRIPT", "critical"],
    ], "a bare 1-of-1 multisig does not expose a different key");
    assert.deepEqual(findingsFor(docFor("5220" + "ab".repeat(32))), [
      ["CHANGE_UNCHECKED_SCRIPT", "critical"],
    ], "an unknown witness program stays unchecked");

    // #1670 round 30b: uncompressed is another encoding of the same key.
    // Node's EC, SHA-256 and RIPEMD-160 implementations build every script.
    const uncompressedEcdh = createECDH("secp256k1");
    uncompressedEcdh.setPrivateKey(Buffer.from(changeNode.privateKey));
    assert.equal(
      uncompressedEcdh.getPublicKey(null, "compressed").toString("hex"),
      publicKeyHex,
      "fixture: Node decodes the same secp256k1 private key",
    );
    const uncompressedKey = uncompressedEcdh.getPublicKey(null, "uncompressed");
    assert.equal(uncompressedKey.length, 65);
    assert.equal(uncompressedKey[0], 4);
    const uncompressedScripts = [];
    for (const [name, script] of [
      ["<pk> OP_CHECKSIG", Buffer.concat([Buffer.from([0x41]), uncompressedKey, Buffer.from([0xac])])],
      ["P2PKH", Buffer.concat([
        Buffer.from([0x76, 0xa9, 0x14]),
        walletFactHash160(uncompressedKey),
        Buffer.from([0x88, 0xac]),
      ])],
    ]) {
      const witnessProgram = Buffer.concat([
        Buffer.from([0x00, 0x20]),
        createHash("sha256").update(script).digest(),
      ]);
      uncompressedScripts.push(
        [`bare ${name}`, script.toString("hex")],
        [`P2WSH ${name}`, witnessProgram.toString("hex")],
        [`P2SH ${name}`, "a914" + walletFactHash160(script).toString("hex") + "87"],
        [`P2SH-P2WSH ${name}`, "a914" + walletFactHash160(witnessProgram).toString("hex") + "87"],
      );
    }
    assert.equal(uncompressedScripts.length, 8, "fixture: both uncompressed scripts in all four forms");
    for (const [label, scriptPubKey] of uncompressedScripts) {
      assert.deepEqual(findingsFor(docFor(scriptPubKey)), [
        ["CHANGE_UNVERIFIED", "warning"],
      ], label);
    }

    const foreignEcdh = createECDH("secp256k1");
    foreignEcdh.setPrivateKey(Buffer.from("00".repeat(31) + "01", "hex"));
    assert.equal(foreignEcdh.getPublicKey(null, "compressed").toString("hex"), P1_HEX);
    const foreignUncompressedKey = foreignEcdh.getPublicKey(null, "uncompressed");
    assert.deepEqual(findingsFor(docFor("41" + foreignUncompressedKey.toString("hex") + "ac")), [
      ["CHANGE_NOT_FROM_WALLET", "critical"],
    ], "a bare uncompressed foreign key is not the wallet's key");

    // Only the key data changes: the value and decoded x-only key are genuine.
    const tapKeyDataDoc = walletFactDoc(tapFixture);
    tapKeyDataDoc.outputs[1][0].key = "07" + tapFixture.tapInternalKey;
    tapKeyDataDoc.outputs[1][1].key = "05aa";
    assert.deepEqual(findingsFor(tapKeyDataDoc), [
      ["CHANGE_UNVERIFIED", "warning"],
    ], "BIP-371 forbids key data on PSBT_OUT_TAP_INTERNAL_KEY");
  } finally {
    wallet?.dispose();
    changeNode?.wipePrivateData();
    root.wipePrivateData();
  }
});

test("#1670 an output with no readable derivation keeps the undecodable reason", () => {
  for (const scriptPubKeys of [[SCRIPT2], [SCRIPT1]]) {
    const doc = changeDoc();
    doc.outputs[1] = [{
      key: "06" + P2_HEX,
      value: "00",
      name: "PSBT_OUT_BIP32_DERIVATION",
      decodeError: "truncated derivation",
    }];
    const report = auditSigner(doc, doc, { wallet: { fingerprints: ["12345678"], scriptPubKeys } });
    const finding = report.findings.find((f) => f.code === "CHANGE_UNVERIFIED");
    assert.ok(finding);
    assert.equal(finding.evidence.reason, "undecodable");
    assert.equal(finding.evidence.undecodable, true);
    assert.equal(finding.evidence.fingerprint, null);
    assert.equal(finding.severity, "warning");
  }
});

const gapCodes = (report) => report.findings.map((finding) => `${finding.code}:${finding.severity}`);
const gapEntry = (overrides = {}) => ({
  index: 0,
  name: "PSBT_IN_PARTIAL_SIG",
  pubkey: P1_HEX,
  key: "02" + P1_HEX,
  valid: true,
  ...overrides,
});
const gapUtxo = () => pair("01", "cc", "PSBT_IN_WITNESS_UTXO", {
  value: "150000",
  scriptPubKey: SCRIPT1,
});

test("a verification entry counts only for its own input, field and key", () => {
  const rows = [
    {
      label: "matching entry",
      entries: [gapEntry()],
      codes: ["SIGNATURE_ADDED:info"],
      verdict: "pass",
    },
    {
      label: "uppercase key",
      entries: [gapEntry({ key: ("02" + P1_HEX).toUpperCase() })],
      codes: ["SIGNATURE_ADDED:info"],
      verdict: "pass",
    },
    {
      label: "different input",
      entries: [gapEntry({ index: 1 })],
      codes: ["SIGNATURE_ADDED:info", "SIGNATURE_UNVERIFIED:critical"],
      verdict: "fail",
    },
    {
      label: "different field",
      entries: [gapEntry({ name: "PSBT_IN_TAP_KEY_SIG" })],
      codes: ["SIGNATURE_ADDED:info", "SIGNATURE_UNVERIFIED:critical"],
      verdict: "fail",
    },
    {
      label: "different key",
      entries: [gapEntry({ key: "02" + P2_HEX })],
      codes: ["SIGNATURE_ADDED:info", "SIGNATURE_UNVERIFIED:critical"],
      verdict: "fail",
    },
    {
      label: "undefined key",
      entries: [gapEntry({ key: undefined })],
      codes: ["SIGNATURE_ADDED:info", "SIGNATURE_UNVERIFIED:critical"],
      verdict: "fail",
    },
  ];

  for (const row of rows) {
    const before = baseDoc();
    const after = withSig(baseDoc(), P1_HEX, "01");
    const report = auditSigner(before, after, {
      verification: { complete: true, signatures: row.entries },
    });
    assert.deepEqual(gapCodes(report), row.codes, row.label);
    assert.equal(report.verdict, row.verdict, row.label);
    if (row.verdict === "fail") {
      assert.equal(report.checks.signatures, "unverified", row.label);
    }
  }
});

test("one verification entry covers one signature, also when two have the same key", () => {
  // BIP 174 allows a key once per map and the parser refuses such a file. The audit must not count one check twice even so.
  const rows = [
    { label: "one entry for two signatures", entries: 1, unverified: 1 },
    { label: "two entries for two signatures", entries: 2, unverified: 0 },
  ];

  for (const row of rows) {
    const before = baseDoc();
    const after = withSig(baseDoc(), P1_HEX, "01");
    const signaturePair = after.inputs[0][after.inputs[0].length - 1];
    after.inputs[0].push(structuredClone(signaturePair));
    const report = auditSigner(before, after, {
      verification: {
        complete: true,
        signatures: Array.from({ length: row.entries }, () => gapEntry()),
      },
    });
    const unverified = report.findings.filter((finding) => finding.code === "SIGNATURE_UNVERIFIED");
    assert.equal(unverified.length, row.unverified, row.label);
    if (row.unverified > 0) assert.equal(report.verdict, "fail", row.label);
  }
});

test("a finalization counts only with a valid check of each final field", () => {
  const rows = [
    {
      label: "valid final field check",
      entries: [gapEntry({ name: "PSBT_IN_FINAL_SCRIPTWITNESS", key: "08" })],
      codes: ["FINALIZED:info"],
      verdict: "pass",
      evidence: {
        index: 0,
        finalFields: ["PSBT_IN_FINAL_SCRIPTWITNESS"],
        removedFields: [],
        signatures: 1,
      },
    },
    {
      label: "check for another input",
      entries: [gapEntry({ index: 1, name: "PSBT_IN_FINAL_SCRIPTWITNESS", key: "08" })],
      codes: ["FINALIZATION_INVALID:critical"],
      verdict: "fail",
      reason: "no_signatures",
    },
    {
      label: "check for another key",
      entries: [gapEntry({ name: "PSBT_IN_FINAL_SCRIPTWITNESS", key: "07" })],
      codes: ["FINALIZATION_INVALID:critical"],
      verdict: "fail",
      reason: "no_signatures",
    },
    {
      label: "check with undefined key",
      entries: [gapEntry({ name: "PSBT_IN_FINAL_SCRIPTWITNESS", key: undefined })],
      codes: ["FINALIZATION_INVALID:critical"],
      verdict: "fail",
      reason: "no_signatures",
    },
    {
      label: "check for another final field",
      entries: [gapEntry({ name: "PSBT_IN_FINAL_SCRIPTSIG", key: "08" })],
      codes: ["FINALIZATION_INVALID:critical"],
      verdict: "fail",
      reason: "no_signatures",
    },
    {
      label: "check for a non-final field",
      entries: [gapEntry({ name: "PSBT_IN_PARTIAL_SIG", key: "08" })],
      codes: ["FINALIZATION_INVALID:critical"],
      verdict: "fail",
      reason: "no_signatures",
    },
    {
      label: "an invalid check poisons finalization",
      entries: [
        gapEntry({ name: "PSBT_IN_FINAL_SCRIPTWITNESS", key: "08" }),
        gapEntry({ name: "PSBT_IN_FINAL_SCRIPTWITNESS", key: "08", valid: false }),
      ],
      codes: ["FINALIZATION_INVALID:critical"],
      verdict: "fail",
      reason: "signature_invalid",
    },
    {
      label: "an unverified check poisons finalization",
      entries: [
        gapEntry({ name: "PSBT_IN_FINAL_SCRIPTWITNESS", key: "08" }),
        gapEntry({ name: "PSBT_IN_FINAL_SCRIPTWITNESS", key: "08", valid: null }),
      ],
      codes: ["FINALIZATION_INVALID:critical"],
      verdict: "fail",
      reason: "unverified",
    },
    {
      label: "no checks",
      entries: [],
      codes: ["FINALIZATION_INVALID:critical"],
      verdict: "fail",
      reason: "no_signatures",
    },
  ];

  for (const row of rows) {
    const before = baseDoc({ inputs: [[gapUtxo()]] });
    const after = baseDoc({
      inputs: [[gapUtxo(), pair("08", "bb", "PSBT_IN_FINAL_SCRIPTWITNESS")]],
    });
    const report = auditSigner(before, after, {
      verification: { complete: true, signatures: row.entries },
    });
    assert.deepEqual(gapCodes(report), row.codes, row.label);
    assert.equal(report.verdict, row.verdict, row.label);
    if (row.evidence) {
      assert.deepEqual(report.findings[0].evidence, row.evidence, row.label);
    } else {
      assert.equal(report.findings[0].evidence.reason, row.reason, row.label);
    }
  }
});

test("every new final field needs its own check, in either order", () => {
  const scriptSig = { key: "07", name: "PSBT_IN_FINAL_SCRIPTSIG" };
  const witness = { key: "08", name: "PSBT_IN_FINAL_SCRIPTWITNESS" };
  const rows = [
    {
      label: "a scriptSig alone, checked",
      added: [scriptSig],
      checked: [scriptSig],
      valid: true,
    },
    {
      label: "a scriptSig alone, not checked",
      added: [scriptSig],
      checked: [],
      valid: false,
    },
    {
      label: "both, both checked",
      added: [scriptSig, witness],
      checked: [scriptSig, witness],
      valid: true,
    },
    {
      label: "both, only the scriptSig checked",
      added: [scriptSig, witness],
      checked: [scriptSig],
      valid: false,
    },
    {
      label: "both, only the witness checked",
      added: [scriptSig, witness],
      checked: [witness],
      valid: false,
    },
    {
      label: "witness first, both checked, the checks in the same order",
      added: [witness, scriptSig],
      checked: [witness, scriptSig],
      valid: true,
    },
    {
      label: "witness first, both checked, the checks in the other order",
      added: [witness, scriptSig],
      checked: [scriptSig, witness],
      valid: true,
    },
    {
      label: "witness first, only the witness checked",
      added: [witness, scriptSig],
      checked: [witness],
      valid: false,
    },
    {
      label: "witness first, only the scriptSig checked",
      added: [witness, scriptSig],
      checked: [scriptSig],
      valid: false,
    },
  ];

  for (const row of rows) {
    const before = baseDoc({ inputs: [[gapUtxo()]] });
    const after = baseDoc({ inputs: [[gapUtxo(), ...row.added.map(({ key, name }) => pair(key, "bb", name))]] });
    const signatures = row.checked.map(({ key, name }) => gapEntry({ name, key }));
    const report = auditSigner(before, after, {
      verification: { complete: true, signatures },
    });

    assert.deepEqual(
      gapCodes(report),
      row.valid ? ["FINALIZED:info"] : ["FINALIZATION_INVALID:critical"],
      row.label + ": codes",
    );
    assert.equal(report.verdict, row.valid ? "pass" : "fail", row.label + ": verdict");
    if (row.valid) {
      assert.deepEqual(
        [...report.findings[0].evidence.finalFields].sort(),
        row.added.map(({ name }) => name).sort(),
        row.label + ": final fields",
      );
    } else {
      assert.equal(
        report.findings[0].evidence.reason,
        "no_signatures",
        row.label + ": reason",
      );
    }
  }
});

test("an input that is final already takes no other final field", () => {
  const rows = [
    {
      label: "final witness changed",
      before: [pair("08", "bb", "PSBT_IN_FINAL_SCRIPTWITNESS")],
      after: [pair("08", "cc", "PSBT_IN_FINAL_SCRIPTWITNESS")],
      codes: ["SIGNATURE_CHANGED:critical"],
    },
    {
      label: "final scriptSig added beside final witness",
      before: [pair("08", "bb", "PSBT_IN_FINAL_SCRIPTWITNESS")],
      after: [
        pair("08", "bb", "PSBT_IN_FINAL_SCRIPTWITNESS"),
        pair("07", "bb", "PSBT_IN_FINAL_SCRIPTSIG"),
      ],
      codes: ["SIGNATURE_CHANGED:critical"],
    },
    {
      label: "final witness added beside final scriptSig",
      before: [pair("07", "bb", "PSBT_IN_FINAL_SCRIPTSIG")],
      after: [
        pair("07", "bb", "PSBT_IN_FINAL_SCRIPTSIG"),
        pair("08", "bb", "PSBT_IN_FINAL_SCRIPTWITNESS"),
      ],
      codes: ["SIGNATURE_CHANGED:critical"],
    },
    {
      label: "final field and derivation removed",
      before: [
        pair("08", "bb", "PSBT_IN_FINAL_SCRIPTWITNESS"),
        pair("06" + P1_HEX, DERIV_VALUE, "PSBT_IN_BIP32_DERIVATION", {
          pubkey: P1_HEX,
          fingerprint: "12345678",
          path: "m/84'/0'/0'/0/0",
        }),
      ],
      after: [],
      codes: ["FIELD_REMOVED:critical", "SIGNATURE_REMOVED:critical"],
      sorted: true,
    },
  ];

  for (const row of rows) {
    const before = baseDoc({ inputs: [[gapUtxo(), ...row.before]] });
    const after = baseDoc({ inputs: [[gapUtxo(), ...row.after]] });
    const report = auditSigner(before, after, {
      verification: {
        complete: true,
        signatures: [
          gapEntry({ name: "PSBT_IN_FINAL_SCRIPTSIG", key: "07" }),
          gapEntry({ name: "PSBT_IN_FINAL_SCRIPTWITNESS", key: "08" }),
        ],
      },
    });
    const codes = gapCodes(report);
    if (row.sorted) codes.sort();
    assert.deepEqual(codes, row.codes, row.label);
    assert.equal(report.verdict, "fail", row.label);
    if (!row.sorted) {
      assert.equal(report.checks.signatures, "removed_or_changed", row.label);
    }
  }
});

test("MuSig2 fields may be added, and go only with a verified finalization", () => {
  const fields = [
    {
      name: "PSBT_IN_MUSIG2_PARTICIPANT_PUBKEYS",
      key: "1a" + P1_HEX,
      value: P1_HEX + P2_HEX,
      other: P2_HEX + P1_HEX,
    },
    {
      name: "PSBT_IN_MUSIG2_PUB_NONCE",
      key: "1b" + P1_HEX + P2_HEX,
      value: P1_HEX + P2_HEX,
      other: P2_HEX + P1_HEX,
    },
    {
      name: "PSBT_IN_MUSIG2_PARTIAL_SIG",
      key: "1c" + P1_HEX + P2_HEX,
      value: "11".repeat(32),
      other: "22".repeat(32),
    },
  ];

  for (const { name, key, value, other } of fields) {
    const rows = [
      {
        label: "added",
        before: [],
        after: [pair(key, value, name)],
        codes: ["MUSIG2_MATERIAL_ADDED:warning"],
        verdict: "pass",
      },
      {
        label: "changed",
        before: [pair(key, value, name)],
        after: [pair(key, other, name)],
        codes: ["SIGNATURE_CHANGED:critical"],
        verdict: "fail",
      },
      {
        label: "removed",
        before: [pair(key, value, name)],
        after: [],
        codes: ["SIGNATURE_REMOVED:critical"],
        verdict: "fail",
      },
      {
        label: "removed during verified finalization",
        before: [pair(key, value, name)],
        after: [pair("08", "bb", "PSBT_IN_FINAL_SCRIPTWITNESS")],
        codes: ["FINALIZED:info"],
        verdict: "pass",
        verified: true,
        removedFields: [name],
      },
      {
        label: "removed during unverified finalization",
        before: [pair(key, value, name)],
        after: [pair("08", "bb", "PSBT_IN_FINAL_SCRIPTWITNESS")],
        codes: ["FINALIZATION_INVALID:critical"],
        verdict: "fail",
      },
    ];

    for (const row of rows) {
      const label = `${name}: ${row.label}`;
      const before = baseDoc({ inputs: [[gapUtxo(), ...row.before]] });
      const after = baseDoc({ inputs: [[gapUtxo(), ...row.after]] });
      const options = row.verified ? {
        verification: {
          complete: true,
          signatures: [gapEntry({ name: "PSBT_IN_FINAL_SCRIPTWITNESS", key: "08" })],
        },
      } : {};
      const report = auditSigner(before, after, options);
      assert.deepEqual(gapCodes(report), row.codes, label);
      assert.equal(report.verdict, row.verdict, label);
      if (row.removedFields) {
        const finalized = report.findings.find((finding) => finding.code === "FINALIZED");
        assert.deepEqual(finalized.evidence.removedFields, row.removedFields, label);
      }
    }
  }
});

test("a verified finalization clears the fields BIP 174 lets it clear, in this input only", () => {
  const x = P1_HEX.slice(2);
  const fields = [
    ["02" + P1_HEX, "PSBT_IN_PARTIAL_SIG"],
    ["03", "PSBT_IN_SIGHASH_TYPE"],
    ["04", "PSBT_IN_REDEEM_SCRIPT"],
    ["05", "PSBT_IN_WITNESS_SCRIPT"],
    ["06" + P1_HEX, "PSBT_IN_BIP32_DERIVATION"],
    ["09", "PSBT_IN_POR_COMMITMENT"],
    ["0a" + "ab".repeat(20), "PSBT_IN_RIPEMD160"],
    ["0b" + "ab".repeat(32), "PSBT_IN_SHA256"],
    ["0c" + "ab".repeat(20), "PSBT_IN_HASH160"],
    ["0d" + "ab".repeat(32), "PSBT_IN_HASH256"],
    ["13", "PSBT_IN_TAP_KEY_SIG"],
    ["14" + x + "ab".repeat(32), "PSBT_IN_TAP_SCRIPT_SIG"],
    ["15" + "c0" + x, "PSBT_IN_TAP_LEAF_SCRIPT"],
    ["16" + x, "PSBT_IN_TAP_BIP32_DERIVATION"],
    ["17", "PSBT_IN_TAP_INTERNAL_KEY"],
    ["18", "PSBT_IN_TAP_MERKLE_ROOT"],
  ];
  const rows = [
    { label: "cleared by verified finalization", finalizes: true },
    { label: "removed without a final field", finalizes: false },
  ];

  for (const [key, name] of fields) {
    for (const row of rows) {
      const label = `${name}: ${row.label}`;
      const before = baseDoc({
        inputs: [[gapUtxo(), pair(key, "aa", name)]],
      });
      const afterPairs = [gapUtxo()];
      if (row.finalizes) {
        afterPairs.push(pair("08", "bb", "PSBT_IN_FINAL_SCRIPTWITNESS"));
      }
      const after = baseDoc({ inputs: [afterPairs] });
      const options = row.finalizes ? {
        verification: {
          complete: true,
          signatures: [gapEntry({ name: "PSBT_IN_FINAL_SCRIPTWITNESS", key: "08" })],
        },
      } : {};
      const report = auditSigner(before, after, options);
      if (row.finalizes) {
        assert.deepEqual(gapCodes(report), ["FINALIZED:info"], label);
        assert.equal(report.verdict, "pass", label);
        assert.deepEqual(report.findings[0].evidence.removedFields, [name], label);
      } else {
        assert.equal(report.verdict, "fail", label);
        assert.ok(report.findings.some((finding) => finding.severity === "critical"), label);
      }
    }
  }

  const refusedRows = [
    {
      label: "output derivation removed during finalization",
      kind: "output",
      code: "METADATA_REMOVED:critical",
    },
    {
      label: "input redeem script changed during finalization",
      kind: "changed",
      code: "METADATA_CHANGED:critical",
    },
    {
      label: "unknown input field removed during finalization",
      kind: "unknown",
      code: "FIELD_REMOVED:critical",
    },
    {
      label: "derivation of another input removed during finalization",
      kind: "other-input",
      code: "FIELD_REMOVED:critical",
    },
  ];

  for (const row of refusedRows) {
    let beforeExtra = [];
    let afterExtra = [];
    let beforeOutputs = [[]];
    const afterOutputs = [[]];
    let beforeInputs;
    let afterInputs;
    if (row.kind === "output") {
      beforeOutputs = [[pair("02" + P1_HEX, DERIV_VALUE, "PSBT_OUT_BIP32_DERIVATION", {
        pubkey: P1_HEX,
        fingerprint: "12345678",
        path: "m/84'/0'/0'/0/1",
      })]];
    } else if (row.kind === "changed") {
      beforeExtra = [pair("04", "aa", "PSBT_IN_REDEEM_SCRIPT")];
      afterExtra = [pair("04", "bb", "PSBT_IN_REDEEM_SCRIPT")];
    } else if (row.kind === "other-input") {
      beforeInputs = [
        [gapUtxo()],
        [gapUtxo(), pair("06" + P1_HEX, DERIV_VALUE, "PSBT_IN_BIP32_DERIVATION", {
          pubkey: P1_HEX,
          fingerprint: "12345678",
          path: "m/84'/0'/0'/0/0",
        })],
      ];
      afterInputs = [
        [gapUtxo(), pair("08", "bb", "PSBT_IN_FINAL_SCRIPTWITNESS")],
        [gapUtxo()],
      ];
    } else {
      beforeExtra = [pair("1dab", "aa", null)];
    }
    const before = baseDoc({
      inputs: beforeInputs ?? [[gapUtxo(), ...beforeExtra]],
      outputs: beforeOutputs,
    });
    const after = baseDoc({
      inputs: afterInputs ?? [[
        gapUtxo(),
        ...afterExtra,
        pair("08", "bb", "PSBT_IN_FINAL_SCRIPTWITNESS"),
      ]],
      outputs: afterOutputs,
    });
    if (row.kind === "other-input") {
      before.tx.inputs = [
        { txid: "11".repeat(32), vout: 0, scriptSig: "", sequence: 4294967295 },
        { txid: "11".repeat(32), vout: 1, scriptSig: "", sequence: 4294967295 },
      ];
      after.tx.inputs = [
        { txid: "11".repeat(32), vout: 0, scriptSig: "", sequence: 4294967295 },
        { txid: "11".repeat(32), vout: 1, scriptSig: "", sequence: 4294967295 },
      ];
    }
    const report = auditSigner(before, after, {
      verification: {
        complete: true,
        signatures: [gapEntry({ name: "PSBT_IN_FINAL_SCRIPTWITNESS", key: "08" })],
      },
    });
    const codes = gapCodes(report);
    assert.equal(report.verdict, "fail", row.label);
    assert.ok(codes.includes("FINALIZED:info"), row.label);
    assert.ok(codes.includes(row.code), row.label);
  }
});

test("a document the audit cannot read gives no result", () => {
  const rows = [
    { label: "null document", make: () => null },
    { label: "text document", make: () => "text" },
    { label: "numeric document", make: () => 7 },
    {
      label: "null tx",
      make: () => {
        const doc = changeDoc();
        doc.tx = null;
        return doc;
      },
    },
    {
      label: "null tx.inputs",
      make: () => {
        const doc = changeDoc();
        doc.tx.inputs = null;
        return doc;
      },
    },
    {
      label: "null transaction input",
      make: () => {
        const doc = changeDoc();
        doc.tx.inputs = [null];
        return doc;
      },
    },
    {
      label: "null tx.outputs",
      make: () => {
        const doc = changeDoc();
        doc.tx.outputs = null;
        return doc;
      },
    },
    {
      label: "null second transaction output",
      make: () => {
        const doc = changeDoc();
        doc.tx.outputs[1] = null;
        return doc;
      },
    },
    {
      label: "null inputs",
      make: () => {
        const doc = changeDoc();
        doc.inputs = null;
        return doc;
      },
    },
    {
      label: "null first input map",
      make: () => {
        const doc = changeDoc();
        doc.inputs[0] = null;
        return doc;
      },
    },
    {
      label: "null second transaction input",
      make: () => {
        const doc = changeDoc();
        doc.tx.inputs.push(null);
        doc.inputs.push([]);
        return doc;
      },
    },
    {
      label: "null second input map",
      make: () => {
        const doc = changeDoc();
        doc.tx.inputs.push({ txid: "22".repeat(32), vout: 0, scriptSig: "", sequence: 4294967295 });
        doc.inputs.push(null);
        return doc;
      },
    },
    {
      label: "null input pair",
      make: () => {
        const doc = changeDoc();
        doc.inputs[0].push(null);
        return doc;
      },
    },
    {
      label: "extra input map",
      make: () => {
        const doc = changeDoc();
        doc.inputs.push([]);
        return doc;
      },
    },
    {
      label: "null outputs",
      make: () => {
        const doc = changeDoc();
        doc.outputs = null;
        return doc;
      },
    },
    {
      label: "null second output map",
      make: () => {
        const doc = changeDoc();
        doc.outputs[1] = null;
        return doc;
      },
    },
    {
      label: "missing output map",
      make: () => {
        const doc = changeDoc();
        doc.outputs.pop();
        return doc;
      },
    },
    {
      label: "null globals",
      make: () => {
        const doc = changeDoc();
        doc.globals = null;
        return doc;
      },
    },
    {
      label: "null global pair",
      make: () => {
        const doc = changeDoc();
        doc.globals.push(null);
        return doc;
      },
    },
  ];
  const expected = (side) => ({
    verdict: "fail",
    equal: false,
    checks: {
      transactionBody: "unknown",
      utxoDeclarations: "unknown",
      signatures: "unknown",
      sighashPolicy: "unknown",
      signerKeys: "unknown",
      metadata: "unknown",
      nonceReuse: "unknown",
      antiExfil: "unknown",
      changeOutputs: "unknown",
      walletInputs: "not_checked",
    },
    findings: [{
      code: "DOC_UNDECODABLE",
      severity: "critical",
      scope: null,
      index: null,
      field: null,
      evidence: { side, reason: "malformed_document" },
    }],
    stats: null,
    diff: null,
  });

  for (const row of rows) {
    for (const side of ["before", "after"]) {
      const label = `${row.label}; ${side} document`;
      const broken = row.make();
      const before = side === "before" ? broken : changeDoc();
      const after = side === "after" ? broken : changeDoc();
      assert.deepEqual(auditSigner(before, after), expected(side), label);
    }
  }
});

test("a document its parser complained about fails the audit", () => {
  const rows = [
    {
      label: "rust-bitcoin error",
      reason: "rust_bitcoin_error",
      apply: (doc) => {
        doc.rustBitcoinError = "x";
      },
    },
    {
      label: "transaction sanity error",
      reason: "tx_sanity_error",
      apply: (doc) => {
        doc.txSanityError = "x";
      },
    },
    {
      label: "duplicate keys",
      reason: "duplicate_keys",
      apply: (doc) => {
        doc.sanitize = { duplicateKeys: { state: "problem" } };
      },
    },
  ];

  for (const row of rows) {
    for (const side of ["before", "after"]) {
      const label = `${row.label}; ${side} document`;
      const before = baseDoc();
      const after = baseDoc();
      row.apply(side === "before" ? before : after);
      const report = auditSigner(before, after);
      assert.deepEqual(gapCodes(report), ["DOC_UNDECODABLE:critical"], label);
      assert.equal(report.verdict, "fail", label);
      assert.deepEqual(report.findings[0].evidence, { side, reason: row.reason }, label);
    }
  }

  for (const side of ["before", "after"]) {
    const label = `duplicate-key check passed; ${side} document`;
    const before = baseDoc();
    const after = baseDoc();
    const doc = side === "before" ? before : after;
    doc.sanitize = { duplicateKeys: { state: "ok" } };
    const report = auditSigner(before, after);
    assert.deepEqual(gapCodes(report), [], label);
    assert.equal(report.verdict, "pass", label);
  }
});

test("records without a decoded part are judged, never thrown on", () => {
  const utxo = {
    added: ["UTXO_DECLARATION_CHANGED:critical"],
    removed: ["UTXO_DECLARATION_CHANGED:critical"],
    changed: ["UTXO_DECLARATION_CHANGED:critical"],
  };
  const signature = {
    added: ["SIGNER_UNKNOWN:critical", "SIGNATURE_MALFORMED:critical"],
    removed: ["SIGNATURE_REMOVED:critical"],
    changed: ["SIGNATURE_CHANGED:critical"],
  };
  const sighash = {
    added: ["SIGHASH_UNDEFINED:critical"],
    removed: ["SIGHASH_DECLARATION_CHANGED:critical"],
    changed: ["SIGHASH_DECLARATION_CHANGED:critical"],
  };
  const inputMetadata = {
    added: ["METADATA_ADDED:warning"],
    removed: ["FIELD_REMOVED:critical"],
    changed: ["METADATA_CHANGED:critical"],
  };
  const outputMetadata = {
    added: ["METADATA_ADDED:warning"],
    removed: ["METADATA_REMOVED:critical"],
    changed: ["METADATA_CHANGED:critical"],
  };
  const records = [
    { scope: "input-map", name: "PSBT_IN_NON_WITNESS_UTXO", key: "00", codes: utxo },
    { scope: "input-map", name: "PSBT_IN_WITNESS_UTXO", key: "01", codes: utxo },
    {
      scope: "input-map",
      name: "PSBT_IN_PARTIAL_SIG",
      key: "02" + P1_HEX,
      codes: signature,
    },
    { scope: "input-map", name: "PSBT_IN_SIGHASH_TYPE", key: "03", codes: sighash },
    {
      scope: "input-map",
      name: "PSBT_IN_BIP32_DERIVATION",
      key: "06" + P2_HEX,
      codes: inputMetadata,
    },
    { scope: "input-map", name: "PSBT_IN_TAP_KEY_SIG", key: "13", codes: signature },
    {
      scope: "input-map",
      name: "PSBT_IN_TAP_SCRIPT_SIG",
      key: "14" + P1_HEX.slice(2) + "aa".repeat(32),
      codes: signature,
    },
    {
      scope: "input-map",
      name: "PSBT_IN_TAP_BIP32_DERIVATION",
      key: "16" + P1_HEX.slice(2),
      codes: inputMetadata,
    },
    {
      scope: "input-map",
      name: "PSBT_IN_TAP_INTERNAL_KEY",
      key: "17",
      codes: inputMetadata,
    },
    {
      scope: "output-map",
      name: "PSBT_OUT_BIP32_DERIVATION",
      key: "02" + P1_HEX,
      codes: outputMetadata,
    },
    {
      scope: "output-map",
      name: "PSBT_OUT_TAP_BIP32_DERIVATION",
      key: "07" + P1_HEX.slice(2),
      codes: outputMetadata,
    },
    {
      scope: "output-map",
      name: "PSBT_OUT_TAP_INTERNAL_KEY",
      key: "05",
      codes: outputMetadata,
    },
  ];
  const operations = [
    { label: "added", beforePresent: false, afterPresent: true, afterValue: "aa" },
    { label: "removed", beforePresent: true, afterPresent: false, afterValue: "aa" },
    { label: "changed", beforePresent: true, afterPresent: true, afterValue: "bb" },
  ];
  const makeDoc = (record, present, value) => {
    const doc = baseDoc();
    const map = present ? [pair(record.key, value, record.name)] : [];
    if (record.scope === "input-map") doc.inputs[0] = map;
    else doc.outputs[0] = map;
    return doc;
  };
  const makeOptions = () => ({
    checkInputs: true,
    verification: { complete: true, signatures: [] },
    wallet: { fingerprints: ["12345678"], deriveScript: () => null },
  });

  for (const record of records) {
    for (const operation of operations) {
      const label = `${record.scope} ${record.name}; ${operation.label}`;
      const before = makeDoc(record, operation.beforePresent, "aa");
      const after = makeDoc(record, operation.afterPresent, operation.afterValue);
      let report;
      assert.doesNotThrow(() => {
        report = auditSigner(before, after, makeOptions());
      }, label);
      const expectedCodes = record.codes[operation.label];
      const actualCodes = gapCodes(report).filter(
        (code) => !code.startsWith("INPUT_") && !code.startsWith("CHANGE_"),
      );
      assert.deepEqual(actualCodes, expectedCodes, label);
      assert.equal(
        report.verdict,
        expectedCodes.some((code) => code.endsWith(":critical")) ? "fail" : "pass",
        label,
      );
    }
  }
});

test("after a reorder with two entries of one identity nothing is paired up, and the other half is still checked", () => {
  const outputDerivation = () => pair(
    "02" + P1_HEX,
    DERIV_VALUE,
    "PSBT_OUT_BIP32_DERIVATION",
    { pubkey: P1_HEX, fingerprint: "12345678", path: "m/84'/0'/0'/0/1" },
  );
  const duplicateInputDoc = (reversed, withOutputMetadata = false) => {
    const doc = baseDoc();
    const first = { txid: "11".repeat(32), vout: 0, scriptSig: "", sequence: 1 };
    const second = { txid: "11".repeat(32), vout: 0, scriptSig: "", sequence: 2 };
    doc.tx.inputs = reversed ? [second, first] : [first, second];
    const firstMap = [pair("0a" + "cd".repeat(20), "aa", "PSBT_IN_RIPEMD160")];
    const secondMap = [];
    doc.inputs = reversed ? [secondMap, firstMap] : [firstMap, secondMap];
    if (withOutputMetadata) doc.outputs[0].push(outputDerivation());
    return doc;
  };
  const duplicateOutputDoc = (reversed, withInputMetadata = false) => {
    const doc = baseDoc();
    const first = { value: 50000, scriptPubKey: "0014" + "ab".repeat(20) };
    const second = { value: 50000, scriptPubKey: "0014" + "AB".repeat(20) };
    doc.tx.outputs = reversed ? [second, first] : [first, second];
    const firstMap = [outputDerivation()];
    const secondMap = [];
    doc.outputs = reversed ? [secondMap, firstMap] : [firstMap, secondMap];
    if (withInputMetadata) {
      doc.inputs[0].push(pair("0a" + "cd".repeat(20), "aa", "PSBT_IN_RIPEMD160"));
    }
    return doc;
  };
  const controlDoc = (reversed) => {
    const doc = baseDoc();
    const first = { txid: "11".repeat(32), vout: 0, scriptSig: "", sequence: 1 };
    const second = { txid: "11".repeat(32), vout: 1, scriptSig: "", sequence: 2 };
    const firstMap = [gapUtxo()];
    const secondMap = [];
    doc.tx.inputs = reversed ? [second, first] : [first, second];
    doc.inputs = reversed ? [secondMap, firstMap] : [firstMap, secondMap];
    return doc;
  };
  const rows = [
    {
      label: "ambiguous input reorder",
      dimension: "inputs",
      expected: ["TX_REORDERED:critical", "TX_INPUT_CHANGED:critical"],
      run: () => auditSigner(duplicateInputDoc(false), duplicateInputDoc(true)),
    },
    {
      label: "ambiguous input reorder still checks output metadata",
      dimension: null,
      expected: ["TX_REORDERED:critical", "TX_INPUT_CHANGED:critical", "METADATA_ADDED:warning"],
      run: () => auditSigner(duplicateInputDoc(false), duplicateInputDoc(true, true)),
    },
    {
      label: "ambiguous output reorder",
      dimension: "outputs",
      expected: ["TX_REORDERED:critical", "TX_OUTPUT_CHANGED:critical"],
      run: () => auditSigner(duplicateOutputDoc(false), duplicateOutputDoc(true)),
    },
    {
      label: "ambiguous output reorder still checks input metadata",
      dimension: null,
      expected: ["TX_REORDERED:critical", "TX_OUTPUT_CHANGED:critical", "METADATA_ADDED:warning"],
      run: () => auditSigner(duplicateOutputDoc(false), duplicateOutputDoc(true, true)),
    },
  ];

  for (const row of rows) {
    const report = row.run();
    const actualCodes = [...gapCodes(report)].sort();
    assert.deepEqual(actualCodes, [...row.expected].sort(), row.label);
    if (row.dimension) {
      const code = row.dimension === "inputs" ? "TX_INPUT_CHANGED" : "TX_OUTPUT_CHANGED";
      const ambiguous = report.findings.find((item) => item.code === code);
      assert.ok(ambiguous, row.label);
      assert.deepEqual(ambiguous.evidence, {
        kind: "unpaired",
        reason: "ambiguous_identity",
        dimension: row.dimension,
      }, row.label);
    }
  }

  const stationaryInputLabel = "equal inputs staying in place produce no finding";
  const stationaryInputReport = auditSigner(duplicateInputDoc(false), duplicateInputDoc(false));
  assert.deepEqual(gapCodes(stationaryInputReport), [], stationaryInputLabel);
  assert.equal(stationaryInputReport.verdict, "pass", stationaryInputLabel);
  const stationaryOutputLabel = "equal outputs staying in place produce no finding";
  const stationaryOutputReport = auditSigner(duplicateOutputDoc(false), duplicateOutputDoc(false));
  assert.deepEqual(gapCodes(stationaryOutputReport), [], stationaryOutputLabel);
  assert.equal(stationaryOutputReport.verdict, "pass", stationaryOutputLabel);
  const controlLabel = "distinct inputs reorder with their maps";
  const controlReport = auditSigner(controlDoc(false), controlDoc(true));
  assert.deepEqual(gapCodes(controlReport), ["TX_REORDERED:critical"], controlLabel);
});

test("an entry with an odd key is no proof, and a record without decoded data never throws", () => {
  const x = P1_HEX.slice(2);
  const tapUtxo = pair("01", "cc", "PSBT_IN_WITNESS_UTXO", {
    value: "150000",
    scriptPubKey: "5120" + "22".repeat(32),
  });
  const keySig = pair("13", "11".repeat(64), "PSBT_IN_TAP_KEY_SIG", {});
  const internal = pair("17", x, "PSBT_IN_TAP_INTERNAL_KEY", { xonly: x });
  const internalWithoutDecoded = pair("17", x, "PSBT_IN_TAP_INTERNAL_KEY");
  const rows = [
    {
      label: "numeric signature verification key",
      before: [tapUtxo, internal],
      after: [tapUtxo, internal, keySig],
      name: "PSBT_IN_TAP_KEY_SIG",
      key: 13,
      codes: ["SIGNATURE_ADDED:info", "SIGNATURE_UNVERIFIED:critical"],
      verdict: "fail",
    },
    {
      label: "string signature verification key control",
      before: [tapUtxo, internal],
      after: [tapUtxo, internal, keySig],
      name: "PSBT_IN_TAP_KEY_SIG",
      key: "13",
      codes: ["SIGNATURE_ADDED:info"],
      verdict: "pass",
    },
    {
      label: "list finalization verification key",
      before: [gapUtxo()],
      after: [gapUtxo(), pair("08", "bb", "PSBT_IN_FINAL_SCRIPTWITNESS")],
      name: "PSBT_IN_FINAL_SCRIPTWITNESS",
      key: ["08"],
      codes: ["FINALIZATION_INVALID:critical"],
      verdict: "fail",
    },
    {
      label: "string finalization verification key control",
      before: [gapUtxo()],
      after: [gapUtxo(), pair("08", "bb", "PSBT_IN_FINAL_SCRIPTWITNESS")],
      name: "PSBT_IN_FINAL_SCRIPTWITNESS",
      key: "08",
      codes: ["FINALIZED:info"],
      verdict: "pass",
    },
    {
      label: "internal key record without decoded data",
      before: [tapUtxo, internalWithoutDecoded],
      after: [tapUtxo, internalWithoutDecoded, keySig],
      name: "PSBT_IN_TAP_KEY_SIG",
      key: "13",
      codes: ["SIGNATURE_ADDED:info"],
      verdict: "pass",
    },
    {
      label: "non-witness transaction record without an output",
      before: [pair("00", "aa", "PSBT_IN_NON_WITNESS_UTXO", {})],
      after: [pair("00", "bb", "PSBT_IN_NON_WITNESS_UTXO", {})],
      name: "PSBT_IN_TAP_KEY_SIG",
      key: "13",
      codes: ["UTXO_DECLARATION_CHANGED:critical"],
      verdict: "fail",
      evidence: {
        index: 0,
        name: "PSBT_IN_NON_WITNESS_UTXO",
        kind: "changed",
      },
    },
  ];

  for (const row of rows) {
    const before = structuredClone(baseDoc({ inputs: [[...row.before]] }));
    const after = structuredClone(baseDoc({ inputs: [[...row.after]] }));
    const report = auditSigner(before, after, {
      verification: {
        complete: true,
        signatures: [gapEntry({ name: row.name, key: row.key })],
      },
    });
    assert.deepEqual(gapCodes(report), row.codes, `${row.label}: codes`);
    assert.equal(report.verdict, row.verdict, `${row.label}: verdict`);
    if (row.evidence) {
      assert.deepEqual(report.findings[0].evidence, row.evidence, `${row.label}: evidence`);
    }
  }
});

test("origin problems are passed on as warnings", () => {
  const originItem = () => ({
    scope: "input-map",
    index: 0,
    name: "PSBT_IN_BIP32_DERIVATION",
    fingerprint: "12345678",
    reason: "mismatch",
  });
  const run = (side, origin) => {
    const before = baseDoc();
    const after = baseDoc();
    const doc = side === "before" ? before : after;
    doc.sanitize = { xpubDerivesChild: origin };
    return auditSigner(before, after);
  };

  const problemLabel = "after document reports an origin mismatch";
  const problemReport = run("after", { state: "problem", findings: [originItem()] });
  assert.deepEqual(gapCodes(problemReport), ["ORIGIN_INCONSISTENT:warning"], problemLabel);
  assert.deepEqual(problemReport.findings[0], {
    code: "ORIGIN_INCONSISTENT",
    severity: "warning",
    scope: "input-map",
    index: 0,
    field: "PSBT_IN_BIP32_DERIVATION",
    evidence: {
      scope: "input-map",
      index: 0,
      name: "PSBT_IN_BIP32_DERIVATION",
      fingerprint: "12345678",
      reason: "mismatch",
    },
  }, problemLabel);

  const emptyLabel = "origin item without fields";
  const emptyReport = run("after", { state: "problem", findings: [{}] });
  assert.deepEqual(gapCodes(emptyReport), ["ORIGIN_INCONSISTENT:warning"], emptyLabel);
  assert.equal(emptyReport.findings[0].scope, null, emptyLabel);
  assert.equal(emptyReport.findings[0].index, null, emptyLabel);
  assert.equal(emptyReport.findings[0].field, null, emptyLabel);

  const controls = [
    {
      label: "ok origin state ignores its items",
      side: "after",
      origin: () => ({ state: "ok", findings: [originItem()] }),
    },
    {
      label: "problem state without findings",
      side: "after",
      origin: () => ({ state: "problem" }),
    },
    {
      label: "origin problem only in the before document",
      side: "before",
      origin: () => ({ state: "problem", findings: [originItem()] }),
    },
  ];

  for (const row of controls) {
    const report = run(row.side, row.origin());
    assert.deepEqual(gapCodes(report), [], row.label);
  }
});

test("only a final field on an open input excuses a removal", () => {
  const derivation = pair("06" + P1_HEX, DERIV_VALUE, "PSBT_IN_BIP32_DERIVATION", { pubkey: P1_HEX, fingerprint: "12345678", path: "m/84'/0'/0'/0/0" });
  const redeem = pair("04", "aa", "PSBT_IN_REDEEM_SCRIPT");
  const partial = pair("02" + P1_HEX, derSig("11") + "01", "PSBT_IN_PARTIAL_SIG", { pubkey: P1_HEX });
  const sighash = pair("03", "01000000", "PSBT_IN_SIGHASH_TYPE", { sighashType: 1 });
  const nonce = pair("1b" + P1_HEX, "aa", "PSBT_IN_MUSIG2_PUB_NONCE");
  const finalScriptSig = pair("07", "bb", "PSBT_IN_FINAL_SCRIPTSIG");
  const finalWitness = pair("08", "bb", "PSBT_IN_FINAL_SCRIPTWITNESS");
  const sequence = pair("10", "ffffffff", "PSBT_IN_SEQUENCE");
  const rows = [
    { label: "metadata addition does not excuse derivation removal", before: [derivation], after: [redeem], codes: ["FIELD_REMOVED:critical", "METADATA_ADDED:warning"] },
    { label: "metadata addition does not excuse partial signature removal", before: [partial], after: [redeem], codes: ["METADATA_ADDED:warning", "SIGNATURE_REMOVED:critical"] },
    { label: "metadata addition does not excuse sighash removal", before: [sighash], after: [redeem], codes: ["METADATA_ADDED:warning", "SIGHASH_DECLARATION_CHANGED:critical"] },
    { label: "metadata addition does not excuse nonce removal", before: [nonce], after: [redeem], codes: ["METADATA_ADDED:warning", "SIGNATURE_REMOVED:critical"] },
    { label: "final field on an already final input does not excuse removal", before: [finalWitness, derivation], after: [finalWitness, finalScriptSig], codes: ["FIELD_REMOVED:critical", "SIGNATURE_CHANGED:critical"] },
    { label: "finalization does not excuse sequence removal", before: [sequence], after: [finalWitness], codes: ["FIELD_REMOVED:critical", "FINALIZED:info"] },
    { label: "final field on an open input excuses derivation removal", before: [derivation], after: [finalWitness], codes: ["FINALIZED:info"], verdict: "pass" },
  ];

  for (const row of rows) {
    const before = baseDoc({ inputs: [[gapUtxo(), ...structuredClone(row.before)]] });
    const after = baseDoc({ inputs: [[gapUtxo(), ...structuredClone(row.after)]] });
    const report = auditSigner(before, after, {
      verification: {
        complete: true,
        signatures: [
          gapEntry({ name: "PSBT_IN_FINAL_SCRIPTSIG", key: "07" }),
          gapEntry({ name: "PSBT_IN_FINAL_SCRIPTWITNESS", key: "08" }),
        ],
      },
    });
    assert.deepEqual(gapCodes(report).sort(), [...row.codes].sort(), row.label);
    assert.equal(report.verdict, row.verdict ?? "fail", row.label);
  }

  const label = "only checks of final fields count as finalized signatures";
  const before = baseDoc({ inputs: [[gapUtxo()]] });
  const after = baseDoc({
    inputs: [[gapUtxo(), pair("08", "bb", "PSBT_IN_FINAL_SCRIPTWITNESS")]],
  });
  const report = auditSigner(before, after, {
    verification: {
      complete: true,
      signatures: [
        gapEntry({ name: "PSBT_IN_FINAL_SCRIPTWITNESS", key: "08" }),
        gapEntry(),
      ],
    },
  });
  assert.deepEqual(gapCodes(report), ["FINALIZED:info"], label);
  assert.equal(report.verdict, "pass", label);
  const finalized = report.findings.find((finding) => finding.code === "FINALIZED");
  assert.equal(finalized?.evidence?.signatures, 1, label);
});

test("a partial signature must have the shape of a DER signature", () => {
  const byte = (value) => value.toString(16).padStart(2, "0");
  const build = (parts = {}) => {
    const r = parts.r ?? "11".repeat(32);
    const s = parts.s ?? "22".repeat(32);
    const extra = parts.extra ?? "";
    const body = (parts.rTag ?? "02") + byte(parts.rLength ?? r.length / 2) + r
      + (parts.sTag ?? "02") + byte(parts.sLength ?? s.length / 2) + s + extra;
    const total = body.length / 2 + (parts.totalDelta ?? 0);
    return (parts.tag ?? "30") + byte(total) + body + "01";
  };
  const added = ["SIGNATURE_ADDED:info"];
  const malformed = ["SIGNATURE_ADDED:info", "SIGNATURE_MALFORMED:critical"];
  const rows = [
    { label: "one-byte r and s", parts: { r: "11", s: "22" }, codes: added, pass: true },
    { label: "33-byte r and s", parts: { r: "0088" + "11".repeat(31), s: "0099" + "22".repeat(31) }, codes: added, pass: true },
    { label: "one-byte r and 33-byte s", parts: { r: "11", s: "0099" + "22".repeat(31) }, codes: added, pass: true },
    { label: "wrong outer tag", parts: { tag: "31" }, codes: malformed },
    { label: "total one too small", parts: { totalDelta: -1 }, codes: malformed },
    { label: "total one too large", parts: { totalDelta: 1 }, codes: malformed },
    { label: "wrong r tag", parts: { rTag: "03" }, codes: malformed },
    { label: "wrong s tag", parts: { sTag: "03" }, codes: malformed },
    { label: "empty r", parts: { r: "" }, codes: malformed },
    { label: "empty s", parts: { s: "" }, codes: malformed },
    { label: "34-byte r", parts: { r: "11".repeat(34) }, codes: malformed },
    { label: "34-byte s", parts: { s: "22".repeat(34) }, codes: malformed },
    { label: "s length exceeds its bytes", parts: { sLength: 33 }, codes: malformed },
    { label: "extra byte with old total", parts: { extra: "aa", totalDelta: -1 }, codes: malformed },
    { label: "extra byte with increased total", parts: { extra: "aa" }, codes: malformed },
    { label: "non-hex r", parts: { r: "zz" + "11".repeat(31) }, codes: malformed },
    { label: "odd-length field value", truncate: true, codes: malformed },
    { label: "decode error", decodeError: "bad", codes: malformed },
    { label: "missing decoded part", decoded: false, codes: malformed },
  ];
  for (const row of rows) {
    const before = baseDoc();
    const after = baseDoc();
    let value = build(row.parts);
    if (row.truncate) value = value.slice(0, -1);
    const key = "02" + P1_HEX;
    const eventPair = row.decoded === false
      ? pair(key, value, "PSBT_IN_PARTIAL_SIG")
      : pair(key, value, "PSBT_IN_PARTIAL_SIG", { pubkey: P1_HEX });
    if (row.decodeError) eventPair.decodeError = row.decodeError;
    after.inputs[0].push(eventPair);
    const report = auditSigner(before, after, {
      verification: {
        complete: true,
        signatures: [{ index: 0, name: eventPair.name, key: eventPair.key, valid: true }],
      },
    });
    assert.deepEqual(gapCodes(report), row.codes, row.label);
    assert.equal(report.verdict, row.pass ? "pass" : "fail", row.label);
    if (row.decodeError) {
      const finding = report.findings.find((item) => item.code === "SIGNATURE_MALFORMED");
      assert.ok(finding, row.label);
      assert.equal(finding.evidence.decodeError, row.decodeError, row.label);
    }
  }
});

test("a Taproot signature is 64 bytes, or 65 with a sighash byte that is not zero", () => {
  const x = P1_HEX.slice(2);
  const scriptPubKey = "5120" + "22".repeat(32);
  const makeDoc = () => {
    const doc = baseDoc();
    doc.inputs[0] = [
      pair("01", "cc", "PSBT_IN_WITNESS_UTXO", { value: "150000", scriptPubKey }),
      pair("17", x, "PSBT_IN_TAP_INTERNAL_KEY", { xonly: x }),
    ];
    return doc;
  };
  const added = ["SIGNATURE_ADDED:info"];
  const malformed = ["SIGNATURE_ADDED:info", "SIGNATURE_MALFORMED:critical"];
  const rows = [
    { label: "64 bytes", value: "11".repeat(64), appended: 0, codes: added, pass: true },
    { label: "65 bytes with SIGHASH_ALL", value: "11".repeat(64) + "01", appended: 1, codes: added, pass: true },
    { label: "63 bytes", value: "11".repeat(63), codes: malformed },
    { label: "66 bytes", value: "11".repeat(66), codes: malformed },
    { label: "explicit zero sighash", value: "11".repeat(64) + "00", codes: malformed },
  ];
  for (const row of rows) {
    const before = makeDoc();
    const after = makeDoc();
    const eventPair = pair("13", row.value, "PSBT_IN_TAP_KEY_SIG", {});
    after.inputs[0].push(eventPair);
    const report = auditSigner(before, after, {
      verification: {
        complete: true,
        signatures: [{ index: 0, name: eventPair.name, key: eventPair.key, valid: true }],
      },
    });
    assert.deepEqual(gapCodes(report), row.codes, row.label);
    assert.equal(report.verdict, row.pass ? "pass" : "fail", row.label);
    if (row.appended !== undefined) {
      const finding = report.findings.find((item) => item.code === "SIGNATURE_ADDED");
      assert.ok(finding, row.label);
      assert.equal(finding.evidence.sighashAppended, row.appended, row.label);
    }
  }
});

test("who may sign is read from the PSBT that was sent", () => {
  const x = P1_HEX.slice(2);
  const x2 = P2_HEX.slice(2);
  const tapScript = "5120" + "22".repeat(32);
  const tapUtxo = () => pair("01", "cc", "PSBT_IN_WITNESS_UTXO", {
    value: "150000",
    scriptPubKey: tapScript,
  });
  const derivation = () => pair("06" + P1_HEX, DERIV_VALUE, "PSBT_IN_BIP32_DERIVATION", {
    pubkey: P1_HEX,
    fingerprint: "12345678",
    path: "m/84'/0'/0'/0/0",
  });
  const brokenDerivation = () => {
    const result = derivation();
    result.decodeError = "bad";
    return result;
  };
  const tapDerivation = () => pair("16" + x, "00", "PSBT_IN_TAP_BIP32_DERIVATION", {
    xonly: x,
    fingerprint: "12345678",
    path: "m/86'/0'/0'/0/0",
  });
  const internal = (xonly = x) => pair("17", xonly, "PSBT_IN_TAP_INTERNAL_KEY", { xonly });
  const keySig = () => pair("13", "11".repeat(64), "PSBT_IN_TAP_KEY_SIG", {});
  const partial = (pubkey, decoded = { pubkey }) => pair(
    "02" + pubkey,
    derSig("11") + "01",
    "PSBT_IN_PARTIAL_SIG",
    decoded,
  );
  const leaf = (pubkey = x, leafByte = "aa", decoded = { xonly: pubkey }) => pair(
    "14" + pubkey + leafByte.repeat(32),
    "11".repeat(64),
    "PSBT_IN_TAP_SCRIPT_SIG",
    decoded,
  );
  const added = ["SIGNATURE_ADDED:info"];
  const rows = [
    {
      label: "key signature without taproot material",
      input: () => [tapUtxo()],
      event: keySig,
      codes: ["SIGNER_UNKNOWN:critical"],
    },
    {
      label: "ECDSA derivation does not authorize a taproot key signature",
      input: () => [tapUtxo(), derivation()],
      event: keySig,
      codes: ["SIGNER_UNKNOWN:critical"],
    },
    {
      label: "taproot derivation authorizes a key signature",
      input: () => [tapUtxo(), tapDerivation()],
      event: keySig,
      codes: added,
    },
    {
      label: "internal key authorizes a leaf signature",
      input: () => [tapUtxo(), internal()],
      event: () => leaf(),
      codes: added,
    },
    {
      label: "taproot derivation authorizes a leaf signature",
      input: () => [tapUtxo(), tapDerivation()],
      event: () => leaf(),
      codes: added,
    },
    {
      label: "an existing leaf signature authorizes the same key on another leaf",
      input: () => [tapUtxo(), leaf()],
      event: () => leaf(x, "bb"),
      codes: added,
    },
    {
      label: "a different x-only key is unexpected",
      input: () => [tapUtxo(), internal(x)],
      event: () => leaf(x2),
      codes: ["UNEXPECTED_SIGNER:critical"],
    },
    {
      label: "a derivation with a decode error is not identity evidence",
      input: () => [gapUtxo(), brokenDerivation()],
      event: () => partial(P1_HEX),
      codes: ["SIGNER_UNKNOWN:critical"],
    },
    {
      label: "an existing partial signature limits the expected keys",
      input: () => [gapUtxo(), partial(P1_HEX)],
      event: () => partial(P2_HEX),
      codes: ["UNEXPECTED_SIGNER:critical"],
      expectedKeys: [P1_HEX],
    },
    {
      label: "partial signature pubkey falls back to its key",
      event: () => partial(P1_HEX, {}),
      codes: added,
      expectedPubkey: P1_HEX,
    },
    {
      label: "leaf signature pubkey falls back to its key",
      input: () => [tapUtxo(), internal()],
      event: () => leaf(x, "aa", {}),
      codes: added,
      expectedPubkey: x,
    },
  ];
  for (const row of rows) {
    const makeDoc = () => {
      const doc = baseDoc();
      if (row.input) doc.inputs[0] = row.input();
      return doc;
    };
    const before = makeDoc();
    const after = makeDoc();
    const eventPair = row.event();
    after.inputs[0].push(eventPair);
    const report = auditSigner(before, after, {
      verification: {
        complete: true,
        signatures: [{ index: 0, name: eventPair.name, key: eventPair.key, valid: true }],
      },
    });
    assert.deepEqual(gapCodes(report), row.codes, row.label);
    assert.equal(
      report.verdict,
      row.codes.some((code) => code.endsWith(":critical")) ? "fail" : "pass",
      row.label,
    );
    if (row.expectedKeys) {
      const finding = report.findings.find((item) => item.code === "UNEXPECTED_SIGNER");
      assert.ok(finding, row.label);
      assert.deepEqual(finding.evidence.expectedKeys, row.expectedKeys, row.label);
    }
    if (row.expectedPubkey) {
      const finding = report.findings.find((item) => item.code === "SIGNATURE_ADDED");
      assert.ok(finding, row.label);
      assert.equal(finding.evidence.pubkey, row.expectedPubkey, row.label);
    }
  }
  {
    const label = "an internal key that only the returned file has";
    const before = baseDoc({ inputs: [[tapUtxo()]] });
    const after = baseDoc({ inputs: [[tapUtxo(), internal(), keySig()]] });
    const report = auditSigner(before, after, {
      verification: {
        complete: true,
        signatures: [gapEntry({ name: "PSBT_IN_TAP_KEY_SIG", key: "13" })],
      },
    });
    assert.ok(gapCodes(report).includes("SIGNER_UNKNOWN:critical"), label);
    assert.equal(report.verdict, "fail", label);
  }
});

test("a sighash byte outside the defined ones is refused, a weak one is flagged", () => {
  const x = P1_HEX.slice(2);
  const tapScript = "5120" + "22".repeat(32);
  const rows = [
    ...["00", "04", "41", "80", "ff"].map((byte) => ({
      label: "partial signature undefined " + byte,
      byte,
      tap: false,
      kind: "undefined",
    })),
    ...["02", "03", "81", "82", "83"].map((byte) => ({
      label: "partial signature weak " + byte,
      byte,
      tap: false,
      kind: "weak",
    })),
    { label: "taproot signature undefined 05", byte: "05", tap: true, kind: "undefined" },
    ...["02", "03", "81", "82", "83"].map((byte) => ({
      label: "taproot signature weak " + byte,
      byte,
      tap: true,
      kind: "weak",
    })),
  ];
  for (const row of rows) {
    const makeDoc = () => {
      const doc = baseDoc();
      if (row.tap) {
        doc.inputs[0] = [
          pair("01", "cc", "PSBT_IN_WITNESS_UTXO", { value: "150000", scriptPubKey: tapScript }),
          pair("17", x, "PSBT_IN_TAP_INTERNAL_KEY", { xonly: x }),
        ];
      }
      return doc;
    };
    const before = makeDoc();
    const after = makeDoc();
    const eventPair = row.tap
      ? pair("13", "11".repeat(64) + row.byte, "PSBT_IN_TAP_KEY_SIG", {})
      : pair("02" + P1_HEX, derSig("11") + row.byte, "PSBT_IN_PARTIAL_SIG", { pubkey: P1_HEX });
    after.inputs[0].push(eventPair);
    const report = auditSigner(before, after, {
      verification: {
        complete: true,
        signatures: [{ index: 0, name: eventPair.name, key: eventPair.key, valid: true }],
      },
    });
    const expected = row.kind === "undefined"
      ? ["SIGNATURE_ADDED:info", "SIGHASH_UNDEFINED:critical"]
      : ["SIGNATURE_ADDED:info", "SIGHASH_WEAK:critical"];
    assert.deepEqual(gapCodes(report), expected, row.label);
    assert.equal(report.verdict, "fail", row.label);
    if (row.kind === "undefined") {
      const finding = report.findings.find((item) => item.code === "SIGHASH_UNDEFINED");
      assert.ok(finding, row.label);
      assert.deepEqual(finding.evidence, {
        index: 0,
        source: "appended",
        value: parseInt(row.byte, 16),
      }, row.label);
      assert.equal(report.checks.sighashPolicy, "undefined", row.label);
    }
  }
});

test("a signature must use the sighash type that was declared", () => {
  const x = P1_HEX.slice(2);
  const tapScript = "5120" + "22".repeat(32);
  const byte = (value) => value.toString(16).padStart(2, "0");
  const littleEndian = (value) => value.toString(16).padStart(8, "0").match(/../g).reverse().join("");
  const makeDoc = (tap, declaration) => {
    const doc = baseDoc();
    if (tap) {
      doc.inputs[0] = [
        pair("01", "cc", "PSBT_IN_WITNESS_UTXO", { value: "150000", scriptPubKey: tapScript }),
        pair("17", x, "PSBT_IN_TAP_INTERNAL_KEY", { xonly: x }),
      ];
    }
    if (declaration !== null) {
      doc.inputs[0].push(pair(
        "03",
        littleEndian(declaration),
        "PSBT_IN_SIGHASH_TYPE",
        { sighashType: declaration },
      ));
    }
    return doc;
  };
  const added = ["SIGNATURE_ADDED:info"];
  const rows = [
    { label: "taproot default declaration accepts appended ALL", tap: true, scope: "both", declared: 0, appended: 1, codes: added },
    { label: "taproot ALL declaration accepts default signature", tap: true, scope: "both", declared: 1, appended: 0, codes: added },
    {
      label: "taproot NONE declaration rejects default signature",
      tap: true,
      scope: "both",
      declared: 2,
      appended: 0,
      codes: ["SIGNATURE_ADDED:info", "SIGHASH_MISMATCH:critical"],
      mismatch: { declared: 2, appended: 0, source: "original" },
    },
    {
      label: "taproot default declaration rejects NONE",
      tap: true,
      scope: "both",
      declared: 0,
      appended: 2,
      codes: ["SIGNATURE_ADDED:info", "SIGHASH_MISMATCH:critical", "SIGHASH_WEAK:critical"],
    },
    {
      label: "taproot NONE declaration rejects appended ALL",
      tap: true,
      scope: "both",
      declared: 2,
      appended: 1,
      codes: ["SIGNATURE_ADDED:info", "SIGHASH_MISMATCH:critical"],
    },
    {
      label: "taproot ALL declaration rejects ANYONECANPAY",
      tap: true,
      scope: "both",
      declared: 1,
      appended: 0x81,
      codes: ["SIGNATURE_ADDED:info", "SIGHASH_MISMATCH:critical", "SIGHASH_WEAK:critical"],
    },
    {
      label: "taproot weak sighash used as requested",
      tap: true,
      scope: "both",
      declared: 0x81,
      appended: 0x81,
      codes: added,
      policy: "weak_as_requested",
    },
    { label: "partial signature matches declared ALL", scope: "both", declared: 1, appended: 1, codes: added },
    {
      label: "partial signature conflicts with declared NONE",
      scope: "both",
      declared: 2,
      appended: 1,
      codes: ["SIGNATURE_ADDED:info", "SIGHASH_MISMATCH:critical"],
    },
    {
      label: "zero declaration is invalid for a partial signature",
      scope: "both",
      declared: 0,
      appended: 1,
      codes: [
        "SIGNATURE_ADDED:info",
        "SIGHASH_DECLARATION_INVALID:warning",
        "SIGHASH_UNDEFINED:critical",
        "SIGHASH_MISMATCH:critical",
      ],
    },
    {
      label: "returned ALL declaration matches",
      scope: "after",
      declared: 1,
      appended: 1,
      codes: ["SIGHASH_DECLARATION_ADDED:info", "SIGNATURE_ADDED:info"],
    },
    {
      label: "returned NONE declaration conflicts",
      scope: "after",
      declared: 2,
      appended: 1,
      codes: [
        "SIGHASH_DECLARATION_ADDED:critical",
        "SIGNATURE_ADDED:info",
        "SIGHASH_MISMATCH:critical",
      ],
      mismatch: { declared: 2, appended: 1, source: "returned" },
    },
    {
      label: "returned ALL declaration rejects weak signature",
      scope: "after",
      declared: 1,
      appended: 2,
      codes: [
        "SIGHASH_DECLARATION_ADDED:info",
        "SIGNATURE_ADDED:info",
        "SIGHASH_MISMATCH:critical",
        "SIGHASH_WEAK:critical",
      ],
    },
    {
      label: "returned taproot default declaration without a signature",
      tap: true,
      scope: "after",
      declared: 0,
      appended: null,
      codes: ["SIGHASH_DECLARATION_ADDED:info"],
    },
    {
      label: "returned taproot ALL declaration without a signature",
      tap: true,
      scope: "after",
      declared: 1,
      appended: null,
      codes: ["SIGHASH_DECLARATION_ADDED:info"],
    },
    ...[2, 3, 0x81].map((declared) => ({
      label: "returned weak taproot declaration " + declared,
      tap: true,
      scope: "after",
      declared,
      appended: null,
      codes: ["SIGHASH_DECLARATION_ADDED:critical"],
    })),
  ];
  for (const row of rows) {
    const before = makeDoc(row.tap, row.scope === "both" ? row.declared : null);
    const after = makeDoc(row.tap, row.declared);
    let eventPair = null;
    if (row.appended !== null) {
      eventPair = row.tap
        ? pair(
          "13",
          "11".repeat(64) + (row.appended === 0 ? "" : byte(row.appended)),
          "PSBT_IN_TAP_KEY_SIG",
          {},
        )
        : pair(
          "02" + P1_HEX,
          derSig("11") + byte(row.appended),
          "PSBT_IN_PARTIAL_SIG",
          { pubkey: P1_HEX },
        );
      after.inputs[0].push(eventPair);
    }
    const options = eventPair ? {
      verification: {
        complete: true,
        signatures: [{ index: 0, name: eventPair.name, key: eventPair.key, valid: true }],
      },
    } : {};
    const report = auditSigner(before, after, options);
    assert.deepEqual(gapCodes(report), row.codes, row.label);
    assert.equal(
      report.verdict,
      row.codes.some((code) => code.endsWith(":critical")) ? "fail" : "pass",
      row.label,
    );
    if (row.policy) assert.equal(report.checks.sighashPolicy, row.policy, row.label);
    if (row.mismatch) {
      const finding = report.findings.find((item) => item.code === "SIGHASH_MISMATCH");
      assert.ok(finding, row.label);
      for (const [key, value] of Object.entries(row.mismatch)) {
        assert.equal(finding.evidence[key], value, row.label);
      }
    }
  }
});

test("a declared sighash is read from four little-endian bytes", () => {
  const invalid = ["SIGNATURE_ADDED:info", "SIGHASH_DECLARATION_INVALID:warning"];
  const added = ["SIGNATURE_ADDED:info"];
  const mismatch = ["SIGNATURE_ADDED:info", "SIGHASH_MISMATCH:critical"];
  const rows = [
    { label: "one-byte declaration", value: "02", appended: "01", codes: invalid },
    { label: "five-byte declaration", value: "0200000000", appended: "01", codes: invalid },
    { label: "non-hex declaration", value: "0200000g", appended: "01", codes: invalid },
    {
      label: "declared NONE used as requested",
      value: "02000000",
      appended: "02",
      codes: added,
      policy: "weak_as_requested",
    },
    {
      label: "declared NONE mismatches appended ALL",
      value: "02000000",
      appended: "01",
      codes: mismatch,
      declared: 2,
    },
    {
      label: "decode error makes decoded declaration unavailable",
      value: "02000000",
      appended: "01",
      decoded: { sighashType: 1 },
      decodeError: "bad",
      codes: mismatch,
      declared: 2,
    },
    {
      label: "string decoded sighash is not a number",
      value: "02000000",
      appended: "01",
      decoded: { sighashType: "1" },
      codes: mismatch,
      declared: 2,
    },
    {
      label: "big-endian-looking declaration is interpreted little-endian",
      value: "00000002",
      appended: "01",
      undefinedValue: 33554432,
    },
  ];
  for (const row of rows) {
    const makeDoc = () => {
      const doc = baseDoc();
      const declaration = row.decoded === undefined
        ? pair("03", row.value, "PSBT_IN_SIGHASH_TYPE")
        : pair("03", row.value, "PSBT_IN_SIGHASH_TYPE", { ...row.decoded });
      if (row.decodeError) declaration.decodeError = row.decodeError;
      doc.inputs[0].push(declaration);
      return doc;
    };
    const before = makeDoc();
    const after = makeDoc();
    const eventPair = pair(
      "02" + P1_HEX,
      derSig("11") + row.appended,
      "PSBT_IN_PARTIAL_SIG",
      { pubkey: P1_HEX },
    );
    after.inputs[0].push(eventPair);
    const report = auditSigner(before, after, {
      verification: {
        complete: true,
        signatures: [{ index: 0, name: eventPair.name, key: eventPair.key, valid: true }],
      },
    });
    if (row.codes) {
      assert.deepEqual(gapCodes(report), row.codes, row.label);
    } else {
      assert.ok(gapCodes(report).includes("SIGHASH_UNDEFINED:critical"), row.label);
    }
    if (row.policy) assert.equal(report.checks.sighashPolicy, row.policy, row.label);
    if (row.declared !== undefined) {
      const finding = report.findings.find((item) => item.code === "SIGHASH_MISMATCH");
      assert.ok(finding, row.label);
      assert.equal(finding.evidence.declared, row.declared, row.label);
    }
    if (row.undefinedValue !== undefined) {
      const finding = report.findings.find((item) => item.code === "SIGHASH_UNDEFINED");
      assert.ok(finding, row.label);
      assert.equal(finding.evidence.value, row.undefinedValue, row.label);
    }
  }
});

test("whether an input is Taproot is read from the output it spends", () => {
  const x = P1_HEX.slice(2);
  const taprootScript = "5120" + "ab".repeat(32);
  const verificationOptions = () => ({
    verification: {
      complete: true,
      signatures: [
        { index: 0, name: "PSBT_IN_TAP_KEY_SIG", key: "13", valid: true },
      ],
    },
  });
  const makeUtxo = (kind, scriptPubKey) => {
    if (kind === "witness") {
      return pair("01", "cc", "PSBT_IN_WITNESS_UTXO", { value: "150000", scriptPubKey });
    }
    return pair("00", "dd", "PSBT_IN_NON_WITNESS_UTXO", {
      prevout: { value: "150000", scriptPubKey },
    });
  };
  const run = (utxoFactory, options) => {
    const before = baseDoc();
    const after = baseDoc();
    const internalKey = () => pair("17", x, "PSBT_IN_TAP_INTERNAL_KEY", { xonly: x });
    before.inputs[0] = [internalKey(), utxoFactory()];
    after.inputs[0] = [
      internalKey(),
      utxoFactory(),
      pair("13", "11".repeat(64), "PSBT_IN_TAP_KEY_SIG", {}),
    ];
    return auditSigner(before, after, options);
  };
  const scriptRows = [
    {
      label: "canonical P2TR script",
      scriptPubKey: taprootScript,
      codes: ["SIGNATURE_ADDED:info"],
      verdict: "pass",
    },
    {
      label: "capitalized P2TR script",
      scriptPubKey: taprootScript.toUpperCase(),
      codes: ["SIGNATURE_ADDED:info"],
      verdict: "pass",
    },
    {
      label: "P2WPKH script",
      scriptPubKey: SCRIPT1,
      codes: ["SIGNATURE_ADDED:info", "SIGNATURE_MALFORMED:critical"],
      verdict: "fail",
    },
    {
      label: "P2TR prefix with a short key",
      scriptPubKey: "5120" + "ab".repeat(31),
      codes: ["SIGNATURE_ADDED:info", "SIGNATURE_MALFORMED:critical"],
      verdict: "fail",
    },
    {
      label: "P2TR prefix with a long key",
      scriptPubKey: "5120" + "ab".repeat(33),
      codes: ["SIGNATURE_ADDED:info", "SIGNATURE_MALFORMED:critical"],
      verdict: "fail",
    },
    {
      label: "wrong witness version",
      scriptPubKey: "5220" + "ab".repeat(32),
      codes: ["SIGNATURE_ADDED:info", "SIGNATURE_MALFORMED:critical"],
      verdict: "fail",
    },
    {
      label: "extra leading byte",
      scriptPubKey: "00" + taprootScript,
      codes: ["SIGNATURE_ADDED:info", "SIGNATURE_MALFORMED:critical"],
      verdict: "fail",
    },
  ];
  const kinds = [
    { label: "witness UTXO", kind: "witness" },
    { label: "non-witness UTXO", kind: "non-witness" },
  ];
  for (const kind of kinds) {
    for (const row of scriptRows) {
      const label = `${kind.label}: ${row.label}`;
      const report = run(() => makeUtxo(kind.kind, row.scriptPubKey), verificationOptions());
      assert.deepEqual(gapCodes(report), row.codes, label);
      assert.equal(report.verdict, row.verdict, label);
    }
  }
  const undecodedRows = [
    {
      label: "undecoded UTXO with signature verification",
      options: verificationOptions,
      codes: ["SIGNATURE_ADDED:info"],
      verdict: "pass",
    },
    {
      label: "undecoded UTXO with empty options",
      options: () => ({}),
      codes: ["SIGNATURE_ADDED:info", "SIGNATURE_UNVERIFIED:critical"],
      verdict: "fail",
    },
  ];
  for (const row of undecodedRows) {
    const report = run(
      () => pair("01", "cc", "PSBT_IN_WITNESS_UTXO"),
      row.options(),
    );
    assert.deepEqual(gapCodes(report), row.codes, row.label);
    assert.equal(report.verdict, row.verdict, row.label);
  }
});

test("a change path is normal only with plain steps and the account of an input", () => {
  const normal = ["CHANGE_UNVERIFIED:warning"];
  const unusual = ["CHANGE_UNUSUAL_PATH:critical"];
  const rows = [
    {
      label: "ordinary change path",
      output: "m/84'/0'/0'/1/3",
      input: "m/84'/0'/0'/0/0",
      codes: normal,
    },
    {
      label: "alternative hardened suffixes",
      output: "m/84h/0H/0'/1/3",
      input: "m/84'/0'/0'/0/0",
      codes: normal,
    },
    {
      label: "largest account number",
      output: "m/84'/0'/2147483647'/1/3",
      input: "m/84'/0'/2147483647'/0/0",
      codes: normal,
    },
    {
      label: "largest bounded address index",
      output: "m/84'/0'/0'/1/999999",
      input: "m/84'/0'/0'/0/0",
      codes: normal,
    },
    {
      label: "two-step paths with an empty account prefix",
      output: "m/1/0",
      input: "m/0/5",
      codes: normal,
    },
    {
      label: "path does not start at m",
      output: "x/84'/0'/0'/1/3",
      input: "m/84'/0'/0'/0/0",
      codes: unusual,
    },
    {
      label: "an extra step that is no number",
      output: "m/84'/0'/0'/x/1/3",
      input: "m/84'/0'/0'/0/0",
      codes: unusual,
    },
    {
      label: "account step without its hardening",
      output: "m/84'/0'/0/1/3",
      input: "m/84'/0'/0'/0/0",
      codes: unusual,
    },
    {
      label: "non-numeric branch",
      output: "m/84'/0'/0'/x1/3",
      input: "m/84'/0'/0'/0/0",
      codes: unusual,
    },
    {
      label: "trailing junk on the branch",
      output: "m/84'/0'/0'/1x/3",
      input: "m/84'/0'/0'/0/0",
      codes: unusual,
    },
    {
      label: "trailing junk on the address index",
      output: "m/84'/0'/0'/1/3x",
      input: "m/84'/0'/0'/0/0",
      codes: unusual,
    },
    {
      label: "address index beyond the bound",
      output: "m/84'/0'/0'/1/1000000",
      input: "m/84'/0'/0'/0/0",
      codes: unusual,
    },
    {
      label: "component beyond the BIP-32 numeric range",
      output: "m/84'/0'/2147483648'/1/3",
      input: "m/84'/0'/2147483648'/0/0",
      codes: unusual,
    },
    {
      label: "component beyond the safe integer range",
      output: "m/84'/0'/9007199254740993'/1/3",
      input: "m/84'/0'/9007199254740993'/0/0",
      codes: unusual,
    },
    {
      label: "path too short to have a branch and address index",
      output: "m/0",
      input: "m/0",
      codes: unusual,
    },
  ];
  for (const row of rows) {
    const report = auditChangePath(row.output, row.input);
    assert.deepEqual(gapCodes(report), row.codes, row.label);
  }

  const inputRows = [
    {
      label: "input derivation with a decode error",
      adjust: (doc) => {
        doc.inputs[0][1].decodeError = "bad";
      },
      codes: unusual,
    },
    {
      label: "input derivation under another fingerprint",
      adjust: (doc) => {
        doc.inputs[0][1].decoded.fingerprint = "87654321";
      },
      codes: unusual,
    },
    {
      label: "input derivation with a numeric fingerprint",
      adjust: (doc) => {
        doc.inputs[0][1].decoded.fingerprint = 12345678;
      },
      codes: unusual,
    },
    {
      label: "input record is not a derivation",
      adjust: (doc) => {
        doc.inputs[0][1].name = "PSBT_IN_WITNESS_SCRIPT";
      },
      codes: unusual,
    },
    {
      label: "Taproot input derivation supplies the account prefix",
      adjust: (doc) => {
        doc.inputs[0][1].name = "PSBT_IN_TAP_BIP32_DERIVATION";
      },
      codes: normal,
    },
    {
      label: "fingerprints compare without letter case",
      adjust: (doc) => {
        doc.inputs[0][1].decoded.fingerprint = "ABCDEF12";
        doc.outputs[1][0].decoded.fingerprint = "abcdef12";
      },
      wallet: { fingerprints: ["abcdef12"] },
      codes: normal,
    },
  ];
  for (const row of inputRows) {
    const doc = changeDoc();
    doc.outputs[1][0].decoded.path = "m/84'/0'/0'/1/3";
    row.adjust(doc);
    const wallet = row.wallet ?? { fingerprints: ["12345678"] };
    const report = auditSigner(doc, doc, { wallet });
    assert.deepEqual(gapCodes(report), row.codes, row.label);
  }
});

test("every own record of a map is derived with its own key", () => {
  const x1 = P1_HEX.slice(2);
  const x2 = P2_HEX.slice(2);
  const own = "5120" + "ab".repeat(32);
  const other = "5120" + "cd".repeat(32);
  const tapPath = "m/86'/0'/0'/0/0";
  const makeDeriveScript = (calls) => (fingerprint, path, facts) => {
    calls.push([facts.pubkey, facts.leafHashCount]);
    return facts.pubkey === x1 ? own : other;
  };
  const outputRows = [
    {
      label: "a later output record with another key is checked",
      records: [
        { xonly: x1, leafHashes: [] },
        { xonly: x2, leafHashes: [] },
      ],
      codes: ["CHANGE_NOT_FROM_WALLET:critical"],
      calls: [[x1, 0], [x2, 0]],
    },
    {
      label: "output records are checked in reverse order too",
      records: [
        { xonly: x2, leafHashes: [] },
        { xonly: x1, leafHashes: [] },
      ],
      codes: ["CHANGE_NOT_FROM_WALLET:critical"],
      calls: [[x2, 0], [x1, 0]],
    },
    {
      label: "identical output records share one derivation",
      records: [
        { xonly: x1, leafHashes: [] },
        { xonly: x1, leafHashes: [] },
      ],
      codes: ["CHANGE_VERIFIED:info"],
      calls: [[x1, 0]],
    },
    {
      label: "leaf hash count distinguishes otherwise identical records",
      records: [
        { xonly: x1, leafHashes: [] },
        { xonly: x1, leafHashes: ["aa".repeat(32)] },
      ],
      codes: ["CHANGE_VERIFIED:info"],
      calls: [[x1, 0], [x1, 1]],
    },
  ];
  for (const row of outputRows) {
    const calls = [];
    const doc = changeDoc();
    doc.tx.outputs[1].scriptPubKey = own;
    doc.inputs[0][1].decoded.path = tapPath;
    doc.outputs[1] = row.records.map((record) => pair(
      "07" + record.xonly,
      "00",
      "PSBT_OUT_TAP_BIP32_DERIVATION",
      {
        xonly: record.xonly,
        fingerprint: "12345678",
        path: "m/86'/0'/0'/1/3",
        leafHashes: [...record.leafHashes],
      },
    ));
    const report = auditSigner(doc, doc, {
      wallet: { fingerprints: ["12345678"], deriveScript: makeDeriveScript(calls) },
    });
    assert.deepEqual(gapCodes(report), row.codes, row.label);
    assert.deepEqual(calls, row.calls, row.label);
  }

  const inputRows = [
    {
      label: "a later input record with another key is checked",
      records: [x1, x2],
      codes: ["INPUT_NOT_FROM_WALLET:critical"],
      calls: [[x1, 0], [x2, 0]],
      evidencePath: tapPath,
    },
    {
      label: "one matching Taproot input record verifies",
      records: [x1],
      codes: ["INPUT_VERIFIED:info"],
      calls: [[x1, 0]],
    },
  ];
  for (const row of inputRows) {
    const calls = [];
    const doc = baseDoc();
    doc.inputs[0] = [
      pair("01", "cc", "PSBT_IN_WITNESS_UTXO", { value: "150000", scriptPubKey: own }),
      ...row.records.map((xonly) => pair(
        "16" + xonly,
        "00",
        "PSBT_IN_TAP_BIP32_DERIVATION",
        {
          xonly,
          fingerprint: "12345678",
          path: tapPath,
          leafHashes: [],
        },
      )),
    ];
    const report = auditSigner(doc, doc, {
      checkInputs: true,
      wallet: { fingerprints: ["12345678"], deriveScript: makeDeriveScript(calls) },
    });
    assert.deepEqual(gapCodes(report), row.codes, row.label);
    assert.deepEqual(calls, row.calls, row.label);
    if (row.evidencePath !== undefined) {
      assert.equal(report.findings[0].evidence.path, row.evidencePath, row.label);
    }
  }

  const bip32Rows = [
    {
      label: "BIP-32 input records use their respective compressed keys",
      pubkeys: [P1_HEX, P2_HEX],
    },
  ];
  for (const row of bip32Rows) {
    const calls = [];
    const doc = baseDoc();
    doc.inputs[0] = [
      gapUtxo(),
      ...row.pubkeys.map((pubkey) => pair(
        "06" + pubkey,
        DERIV_VALUE,
        "PSBT_IN_BIP32_DERIVATION",
        {
          pubkey,
          fingerprint: "12345678",
          path: "m/84'/0'/0'/0/0",
        },
      )),
    ];
    const deriveScript = (fingerprint, path, facts) => {
      calls.push(facts.pubkey);
      return facts.pubkey === P1_HEX ? SCRIPT1 : SCRIPT2;
    };
    const report = auditSigner(doc, doc, {
      checkInputs: true,
      wallet: { fingerprints: ["12345678"], deriveScript },
    });
    assert.deepEqual(gapCodes(report), ["INPUT_NOT_FROM_WALLET:critical"], row.label);
    assert.deepEqual(calls, [P1_HEX, P2_HEX], row.label);
  }
});

test("an input is checked only against one clear record of what it spends", () => {
  const nonWitness = (scriptPubKey = SCRIPT1, value = "150000") => pair(
    "00",
    "dd",
    "PSBT_IN_NON_WITNESS_UTXO",
    { prevout: { value, scriptPubKey } },
  );
  const witnessValue = (value) => {
    const utxo = gapUtxo();
    utxo.decoded.value = value;
    return utxo;
  };
  const witnessScript = (scriptPubKey) => {
    const utxo = gapUtxo();
    utxo.decoded.scriptPubKey = scriptPubKey;
    return utxo;
  };
  const verified = "INPUT_VERIFIED:info";
  const noUtxo = "INPUT_UNVERIFIED:warning";
  const conflict = "INPUT_UNVERIFIED:critical";
  const rows = [
    {
      label: "one witness UTXO",
      pairs: () => [gapUtxo()],
      code: verified,
    },
    {
      label: "one non-witness UTXO with a decoded prevout",
      pairs: () => [nonWitness()],
      code: verified,
    },
    {
      label: "witness and non-witness declarations agree",
      pairs: () => [gapUtxo(), nonWitness()],
      code: verified,
    },
    {
      label: "script letter case does not make declarations disagree",
      pairs: () => [
        witnessScript(("0014" + "ab".repeat(20)).toUpperCase()),
        nonWitness("0014" + "ab".repeat(20)),
      ],
      derived: "0014" + "ab".repeat(20),
      code: verified,
    },
    {
      label: "a canonical zero value is valid",
      pairs: () => [witnessValue("0")],
      code: verified,
    },
    {
      label: "no UTXO declaration",
      pairs: () => [],
      code: noUtxo,
      reason: "no_utxo",
    },
    {
      label: "duplicate witness UTXO declarations",
      pairs: () => [gapUtxo(), gapUtxo()],
      code: noUtxo,
      reason: "no_utxo",
    },
    {
      label: "duplicate non-witness UTXO declarations",
      pairs: () => [nonWitness(), nonWitness()],
      code: noUtxo,
      reason: "no_utxo",
    },
    {
      label: "witness UTXO has the wrong key",
      pairs: () => [{ ...gapUtxo(), key: "0a" }],
      code: noUtxo,
      reason: "no_utxo",
    },
    {
      label: "witness UTXO has a decode error",
      pairs: () => [{ ...gapUtxo(), decodeError: "bad" }],
      code: noUtxo,
      reason: "no_utxo",
    },
    {
      label: "non-witness UTXO has no decoded part",
      pairs: () => [pair("00", "dd", "PSBT_IN_NON_WITNESS_UTXO")],
      code: noUtxo,
      reason: "no_utxo",
    },
    {
      label: "non-witness UTXO has no decoded prevout",
      pairs: () => [pair("00", "dd", "PSBT_IN_NON_WITNESS_UTXO", {})],
      code: noUtxo,
      reason: "no_utxo",
    },
    {
      label: "value has a leading zero",
      pairs: () => [witnessValue("0150000")],
      code: noUtxo,
      reason: "no_utxo",
    },
    {
      label: "value is a number",
      pairs: () => [witnessValue(150000)],
      code: noUtxo,
      reason: "no_utxo",
    },
    {
      label: "value is empty",
      pairs: () => [witnessValue("")],
      code: noUtxo,
      reason: "no_utxo",
    },
    {
      label: "value contains non-digits",
      pairs: () => [witnessValue("15x")],
      code: noUtxo,
      reason: "no_utxo",
    },
    {
      label: "value has too many digits",
      pairs: () => [witnessValue("1".repeat(21))],
      code: noUtxo,
      reason: "no_utxo",
    },
    {
      label: "script is not hexadecimal",
      pairs: () => [witnessScript("zz")],
      code: noUtxo,
      reason: "no_utxo",
    },
    {
      label: "script is a number",
      pairs: () => [witnessScript(1234)],
      code: noUtxo,
      reason: "no_utxo",
    },
    {
      label: "script has an odd number of hexadecimal digits",
      pairs: () => [witnessScript("001")],
      code: noUtxo,
      reason: "no_utxo",
    },
    {
      label: "script is empty",
      pairs: () => [witnessScript("")],
      code: noUtxo,
      reason: "no_utxo",
    },
    {
      label: "script is absent",
      pairs: () => [witnessScript(undefined)],
      code: noUtxo,
      reason: "no_utxo",
    },
    {
      label: "UTXO declarations disagree about the script",
      pairs: () => [gapUtxo(), nonWitness(SCRIPT2)],
      code: conflict,
      reason: "utxo_conflict",
    },
    {
      label: "UTXO declarations disagree about the value",
      pairs: () => [gapUtxo(), nonWitness(SCRIPT1, "150001")],
      code: conflict,
      reason: "utxo_conflict",
    },
  ];
  for (const row of rows) {
    const doc = baseDoc();
    const derivation = doc.inputs[0][1];
    doc.inputs[0] = [...row.pairs(), derivation];
    const report = auditSigner(doc, doc, {
      checkInputs: true,
      wallet: { fingerprints: ["12345678"], deriveScript: () => row.derived ?? SCRIPT1 },
    });
    assert.deepEqual(gapCodes(report), [row.code], row.label);
    if (row.reason !== undefined) {
      assert.equal(report.findings[0].evidence.reason, row.reason, row.label);
    }
  }
});

test("each kind of finding sets its part of the summary and the verdict", () => {
  const quiet = {
    transactionBody: "unchanged",
    utxoDeclarations: "unchanged",
    signatures: "none_added",
    sighashPolicy: "none",
    signerKeys: "no_new_signatures",
    metadata: "unchanged",
    nonceReuse: "not_checked",
    antiExfil: "not_available",
    changeOutputs: "not_checked",
    walletInputs: "not_checked"
  };
  const partial = (pubkey, end) => pair("02" + pubkey, derSig("11") + end, "PSBT_IN_PARTIAL_SIG", { pubkey });
  const declared = (n) => pair("03", "0" + n + "000000", "PSBT_IN_SIGHASH_TYPE", { sighashType: n });
  const signed = { signatures: "valid", sighashPolicy: "full_commitment", signerKeys: "match" };
  const good = (overrides = {}) => ({ verification: { complete: true, signatures: [gapEntry(overrides)] } });
  const rows = [
    { label: "nothing changed", checks: {}, verdict: "pass" },
    { label: "valid partial signature", edit: (before, after) => after.inputs[0].push(partial(P1_HEX, "01")), options: good(), checks: signed, verdict: "pass" },
    { label: "invalid partial signature", edit: (before, after) => after.inputs[0].push(partial(P1_HEX, "01")), options: good({ valid: false }), checks: { ...signed, signatures: "invalid" }, verdict: "fail" },
    { label: "partial signature without verification", edit: (before, after) => after.inputs[0].push(partial(P1_HEX, "01")), options: {}, checks: { ...signed, signatures: "unverified" }, verdict: "fail" },
    { label: "malformed partial signature", edit: (before, after) => after.inputs[0].push(pair("02" + P1_HEX, "aa01", "PSBT_IN_PARTIAL_SIG", { pubkey: P1_HEX })), options: good(), checks: { signatures: "unverified", signerKeys: "match" }, verdict: "fail" },
    {
      label: "existing partial signature changed",
      edit: (before, after) => {
        before.inputs[0].push(partial(P1_HEX, "01"));
        after.inputs[0].push({ ...partial(P1_HEX, "01"), value: derSig("22") + "01" });
      },
      checks: { signatures: "removed_or_changed" },
      verdict: "fail"
    },
    { label: "existing partial signature removed", edit: (before, after) => before.inputs[0].push(partial(P1_HEX, "01")), checks: { signatures: "removed_or_changed" }, verdict: "fail" },
    {
      label: "partial signature key replaced",
      edit: (before, after) => {
        before.inputs[0].push(partial(P2_HEX, "01"));
        after.inputs[0].push(partial(P1_HEX, "01"));
      },
      options: good({ valid: false }),
      checks: { ...signed, signatures: "removed_or_changed" },
      verdict: "fail"
    },
    { label: "unexpected signer key", edit: (before, after) => after.inputs[0].push(partial(P2_HEX, "01")), options: good({ pubkey: P2_HEX, key: "02" + P2_HEX }), checks: { ...signed, signerKeys: "unexpected" }, verdict: "fail" },
    {
      label: "unknown signer key",
      edit: (before, after) => {
        before.inputs[0] = [gapUtxo()];
        after.inputs[0] = [gapUtxo()];
        after.inputs[0].push(partial(P1_HEX, "01"));
      },
      options: good(),
      checks: { ...signed, signerKeys: "unknown" },
      verdict: "fail"
    },
    { label: "undefined sighash", edit: (before, after) => after.inputs[0].push(partial(P1_HEX, "04")), options: good(), checks: { ...signed, sighashPolicy: "undefined" }, verdict: "fail" },
    { label: "weak sighash", edit: (before, after) => after.inputs[0].push(partial(P1_HEX, "02")), options: good(), checks: { ...signed, sighashPolicy: "weak" }, verdict: "fail" },
    {
      label: "signature sighash mismatches declaration",
      edit: (before, after) => {
        before.inputs[0].push(declared(1));
        after.inputs[0].push(declared(1), partial(P1_HEX, "02"));
      },
      options: good(),
      checks: { ...signed, sighashPolicy: "mismatch" },
      verdict: "fail"
    },
    {
      label: "weak sighash as requested",
      edit: (before, after) => {
        before.inputs[0].push(declared(2));
        after.inputs[0].push(declared(2), partial(P1_HEX, "02"));
      },
      options: good(),
      checks: { ...signed, sighashPolicy: "weak_as_requested" },
      verdict: "pass"
    },
    {
      label: "sighash declaration changed",
      edit: (before, after) => {
        before.inputs[0].push(declared(1));
        after.inputs[0].push(declared(2));
      },
      checks: { sighashPolicy: "mismatch" },
      verdict: "fail"
    },
    { label: "weak sighash declaration added", edit: (before, after) => after.inputs[0].push(declared(2)), checks: { sighashPolicy: "weak" }, verdict: "fail" },
    { label: "full commitment sighash declaration added", edit: (before, after) => after.inputs[0].push(declared(1)), checks: {}, verdict: "pass" },
    { label: "input redeem script added", edit: (before, after) => after.inputs[0].push(pair("04", "aa", "PSBT_IN_REDEEM_SCRIPT")), checks: { metadata: "additions" }, verdict: "pass" },
    { label: "global xpub added", edit: (before, after) => after.globals.push(pair("01" + "aa".repeat(78), DERIV_VALUE, "PSBT_GLOBAL_XPUB")), checks: { metadata: "additions" }, verdict: "pass" },
    {
      label: "input redeem script mutated",
      edit: (before, after) => {
        before.inputs[0].push(pair("04", "aa", "PSBT_IN_REDEEM_SCRIPT"));
        after.inputs[0].push(pair("04", "bb", "PSBT_IN_REDEEM_SCRIPT"));
      },
      checks: { metadata: "mutated" },
      verdict: "fail"
    },
    { label: "input redeem script removed", edit: (before, after) => before.inputs[0].push(pair("04", "aa", "PSBT_IN_REDEEM_SCRIPT")), checks: { metadata: "mutated" }, verdict: "fail" },
    { label: "output redeem script removed", edit: (before, after) => before.outputs[0].push(pair("00", "aa", "PSBT_OUT_REDEEM_SCRIPT")), checks: { metadata: "mutated" }, verdict: "fail" },
    {
      label: "input derivation mutated",
      edit: (before, after) => {
        after.inputs[0][1].value = "99";
        after.inputs[0][1].decoded.path = "m/84'/0'/0'/0/9";
      },
      checks: { metadata: "mutated" },
      verdict: "fail"
    },
    { label: "witness UTXO mutated", edit: (before, after) => { after.inputs[0][0].value = "dd"; }, checks: { utxoDeclarations: "changed" }, verdict: "fail" },
    { label: "transaction version changed", edit: (before, after) => { after.tx.version = 1; }, checks: { transactionBody: "changed" }, verdict: "fail" },
    { label: "transaction locktime changed", edit: (before, after) => { after.tx.locktime = 1; }, checks: { transactionBody: "changed" }, verdict: "fail" },
    { label: "input sequence changed", edit: (before, after) => { after.tx.inputs[0].sequence = 1; }, checks: { transactionBody: "changed" }, verdict: "fail" },
    {
      label: "transaction outputs reordered",
      doc: changeDoc,
      edit: (before, after) => {
        after.tx.outputs.reverse();
        after.outputs.reverse();
      },
      checks: { transactionBody: "reordered" },
      verdict: "fail"
    },
    { label: "MuSig2 public nonce added", edit: (before, after) => after.inputs[0].push(pair("1b" + P1_HEX, "aa", "PSBT_IN_MUSIG2_PUB_NONCE")), checks: {}, verdict: "pass" },
    { label: "nonce reuse clean", options: { nonce: { status: "clean" } }, checks: { nonceReuse: "none_found" }, verdict: "pass" },
    { label: "nonce reuse found", options: { nonce: { status: "reuse" } }, checks: { nonceReuse: "reuse" }, verdict: "fail" },
    { label: "cross-key nonce reuse found", options: { nonce: { status: "cross-key" } }, checks: { nonceReuse: "cross_key" }, verdict: "fail" },
    { label: "possible nonce reuse", options: { nonce: { status: "possible" } }, checks: { nonceReuse: "possible" }, verdict: "pass" },
    { label: "incomplete nonce reuse check", options: { nonce: { status: "incomplete" } }, checks: { nonceReuse: "incomplete" }, verdict: "pass" },
    { label: "with an unknown nonce status no nonce check is claimed", options: { nonce: { status: "other" } }, checks: {}, verdict: "pass" },
    { label: "anti-exfil verified", options: { antiExfil: { status: "verified" } }, checks: { antiExfil: "verified" }, verdict: "pass" },
    { label: "anti-exfil failed", options: { antiExfil: { status: "failed" } }, checks: { antiExfil: "failed" }, verdict: "fail" },
    { label: "with an unknown anti-exfil status no such check is claimed", options: { antiExfil: { status: "other" } }, checks: {}, verdict: "pass" },
    {
      label: "final script witness verified",
      edit: (before, after) => after.inputs[0].push(pair("08", "bb", "PSBT_IN_FINAL_SCRIPTWITNESS")),
      options: good({ name: "PSBT_IN_FINAL_SCRIPTWITNESS", key: "08" }),
      checks: { signatures: "valid" },
      verdict: "pass"
    },
    {
      label: "final script witness invalid",
      edit: (before, after) => after.inputs[0].push(pair("08", "bb", "PSBT_IN_FINAL_SCRIPTWITNESS")),
      options: good({ name: "PSBT_IN_FINAL_SCRIPTWITNESS", key: "08", valid: false }),
      checks: { signatures: "invalid" },
      verdict: "fail"
    },
    {
      label: "final script witness unverified",
      edit: (before, after) => after.inputs[0].push(pair("08", "bb", "PSBT_IN_FINAL_SCRIPTWITNESS")),
      options: {},
      checks: { signatures: "unverified" },
      verdict: "fail"
    }
  ];

  for (const row of rows) {
    const makeDoc = row.doc ?? baseDoc;
    const before = makeDoc();
    const after = makeDoc();
    row.edit?.(before, after);
    const report = auditSigner(before, after, row.options ?? {});
    assert.deepEqual(report.checks, { ...quiet, ...row.checks }, `${row.label}: checks`);
    assert.equal(report.verdict, row.verdict, `${row.label}: verdict`);
  }
});

test("each wallet result sets its part of the summary and the verdict", () => {
  const quiet = {
    transactionBody: "unchanged",
    utxoDeclarations: "unchanged",
    signatures: "none_added",
    sighashPolicy: "none",
    signerKeys: "no_new_signatures",
    metadata: "unchanged",
    nonceReuse: "not_checked",
    antiExfil: "not_available",
    changeOutputs: "not_checked",
    walletInputs: "not_checked"
  };
  const rows = [
    { label: "script list verifies the change output", change: true, options: { wallet: { fingerprints: ["12345678"], scriptPubKeys: [SCRIPT2] } }, checks: { changeOutputs: "verified" }, verdict: "pass" },
    { label: "script list rejects a different change script", change: true, options: { wallet: { fingerprints: ["12345678"], scriptPubKeys: [SCRIPT3] } }, checks: { changeOutputs: "not_from_wallet" }, verdict: "fail" },
    {
      label: "a derivation on another output does not verify change",
      change: true,
      edit: (before, after) => {
        before.outputs[0].push(structuredClone(before.outputs[1][0]));
        after.outputs[0].push(structuredClone(after.outputs[1][0]));
      },
      options: { wallet: { fingerprints: ["12345678"], scriptPubKeys: [SCRIPT2] } },
      checks: { changeOutputs: "not_from_wallet" },
      verdict: "fail"
    },
    { label: "a wallet without a script source leaves change unverified", change: true, options: { wallet: { fingerprints: ["12345678"] } }, checks: { changeOutputs: "unverified" }, verdict: "pass" },
    {
      label: "an unexpected change path is unverified and fails",
      change: true,
      edit: (before, after) => {
        for (const doc of [before, after]) {
          doc.outputs[1][0].decoded.path = "m/84'/0'/0'/5/1";
        }
      },
      options: { wallet: { fingerprints: ["12345678"] } },
      checks: { changeOutputs: "unverified" },
      verdict: "fail"
    },
    { label: "no presented change key belongs to the wallet", change: true, options: { wallet: { fingerprints: ["87654321"] } }, checks: { changeOutputs: "none_presented" }, verdict: "pass" },
    { label: "with a non-list fingerprint option no change check is claimed", change: true, options: { wallet: { fingerprints: "12345678" } }, checks: {}, verdict: "pass" },
    { label: "derived script verifies change", change: true, options: { wallet: { fingerprints: ["12345678"], deriveScript: () => SCRIPT2 } }, checks: { changeOutputs: "verified" }, verdict: "pass" },
    { label: "derived script rejects change", change: true, options: { wallet: { fingerprints: ["12345678"], deriveScript: () => SCRIPT3 } }, checks: { changeOutputs: "not_from_wallet" }, verdict: "fail" },
    { label: "taproot tree change may be spent by others", change: true, options: { wallet: { fingerprints: ["12345678"], deriveScript: () => ({ taprootTree: true }) } }, checks: { changeOutputs: "others_may_spend" }, verdict: "fail" },
    { label: "unchecked change script may be spent by others", change: true, options: { wallet: { fingerprints: ["12345678"], deriveScript: () => ({ uncheckedScript: true }) } }, checks: { changeOutputs: "others_may_spend" }, verdict: "fail" },
    { label: "unmatched change script may be spent by others", change: true, options: { wallet: { fingerprints: ["12345678"], deriveScript: () => ({ scriptUnmatched: true }) } }, checks: { changeOutputs: "others_may_spend" }, verdict: "fail" },
    { label: "missing change script may be spent by others", change: true, options: { wallet: { fingerprints: ["12345678"], deriveScript: () => ({ scriptMissing: true }) } }, checks: { changeOutputs: "others_may_spend" }, verdict: "fail" },
    { label: "exhausted change derivation is unverified and fails", change: true, options: { wallet: { fingerprints: ["12345678"], deriveScript: () => ({ exhausted: true }) } }, checks: { changeOutputs: "unverified" }, verdict: "fail" },
    { label: "null change derivation is unverified and passes", change: true, options: { wallet: { fingerprints: ["12345678"], deriveScript: () => null } }, checks: { changeOutputs: "unverified" }, verdict: "pass" },
    { label: "derived input script is verified", options: { checkInputs: true, wallet: { fingerprints: ["12345678"], deriveScript: () => SCRIPT1 } }, checks: { changeOutputs: "none_presented", walletInputs: "verified" }, verdict: "pass" },
    { label: "derived input script is not from the wallet", options: { checkInputs: true, wallet: { fingerprints: ["12345678"], deriveScript: () => SCRIPT2 } }, checks: { changeOutputs: "none_presented", walletInputs: "not_from_wallet" }, verdict: "fail" },
    { label: "unchecked input script fails", options: { checkInputs: true, wallet: { fingerprints: ["12345678"], deriveScript: () => ({ uncheckedScript: true }) } }, checks: { changeOutputs: "none_presented", walletInputs: "unchecked_script" }, verdict: "fail" },
    { label: "exhausted input derivation is unverified and fails", options: { checkInputs: true, wallet: { fingerprints: ["12345678"], deriveScript: () => ({ exhausted: true }) } }, checks: { changeOutputs: "none_presented", walletInputs: "unverified" }, verdict: "fail" },
    { label: "null input derivation is unverified and passes", options: { checkInputs: true, wallet: { fingerprints: ["12345678"], deriveScript: () => null } }, checks: { changeOutputs: "none_presented", walletInputs: "unverified" }, verdict: "pass" },
    { label: "no input key is claimed by the wallet", options: { checkInputs: true, wallet: { fingerprints: ["87654321"], deriveScript: () => SCRIPT1 } }, checks: { changeOutputs: "none_presented", walletInputs: "none_claimed" }, verdict: "pass" },
    {
      label: "only some inputs are checked",
      edit: (before, after) => {
        for (const doc of [before, after]) {
          doc.tx.inputs.push({ txid: "22".repeat(32), vout: 0, scriptSig: "", sequence: 4294967295 });
          const derivation = structuredClone(doc.inputs[0][1]);
          derivation.decoded.fingerprint = "87654321";
          doc.inputs.push([gapUtxo(), derivation]);
        }
      },
      options: { checkInputs: true, wallet: { fingerprints: ["12345678"], deriveScript: () => SCRIPT1 } },
      checks: { changeOutputs: "none_presented", walletInputs: "partly_checked" },
      verdict: "pass"
    },
    { label: "input wallet checks can be disabled", options: { wallet: { fingerprints: ["12345678"], deriveScript: () => SCRIPT1 } }, checks: { changeOutputs: "none_presented", walletInputs: "not_checked" }, verdict: "pass" }
  ];
  for (const row of rows) {
    const before = row.change ? changeDoc() : baseDoc();
    const after = row.change ? changeDoc() : baseDoc();
    row.edit?.(before, after);
    const report = auditSigner(before, after, row.options);
    assert.deepEqual(report.checks, { ...quiet, ...row.checks }, `${row.label}: checks`);
    assert.equal(report.verdict, row.verdict, `${row.label}: verdict`);
  }
});

test("the numbers and the equal flag of a report", () => {
  const equalLabel = "equal change documents";
  const equalReport = auditSigner(changeDoc(), changeDoc());
  assert.equal(equalReport.equal, true, equalLabel);
  assert.deepEqual(equalReport.stats, {
    inputs: 1,
    outputs: 2,
    newSignatures: 0,
    feeBefore: 10000,
    feeAfter: 10000
  }, equalLabel);

  const signedLabel = "unknown fee before and two new signatures";
  const signedBefore = changeDoc();
  signedBefore.fee = { known: false, sats: "7" };
  const signedAfter = changeDoc();
  signedAfter.fee = { known: true, sats: "20000" };
  signedAfter.inputs[0].push(
    pair("02" + P1_HEX, derSig("11") + "01", "PSBT_IN_PARTIAL_SIG"),
    pair("02" + P2_HEX, derSig("22") + "01", "PSBT_IN_PARTIAL_SIG")
  );
  const signedReport = auditSigner(signedBefore, signedAfter);
  assert.equal(signedReport.stats.feeBefore, null, signedLabel);
  assert.equal(signedReport.stats.feeAfter, 20000, signedLabel);
  assert.equal(signedReport.stats.newSignatures, 2, signedLabel);
  assert.equal(signedReport.equal, false, signedLabel);

  const unknownAfterLabel = "unknown fee after";
  const unknownAfter = changeDoc();
  unknownAfter.fee = { known: false, sats: "7" };
  const unknownAfterReport = auditSigner(changeDoc(), unknownAfter);
  assert.equal(unknownAfterReport.stats.feeAfter, null, unknownAfterLabel);

  const reorderRows = [
    {
      label: "outputs reordered with their maps",
      make: () => {
        const before = changeDoc();
        const after = structuredClone(before);
        after.tx.outputs.reverse();
        after.outputs.reverse();
        return { before, after };
      }
    },
    {
      label: "inputs reordered with their maps",
      make: () => {
        const before = baseDoc();
        before.tx.inputs.push({ txid: "22".repeat(32), vout: 0, scriptSig: "", sequence: 4294967295 });
        before.inputs.push([]);
        const after = structuredClone(before);
        after.tx.inputs.reverse();
        after.inputs.reverse();
        return { before, after };
      }
    }
  ];
  for (const row of reorderRows) {
    const { before, after } = row.make();
    const report = auditSigner(before, after);
    assert.equal(report.equal, false, row.label);
    assert.equal(report.diff.equal, true, row.label);
  }

  const nonceLabel = "nonce reuse";
  const nonceReport = auditSigner(changeDoc(), changeDoc(), { nonce: { status: "reuse" } });
  assert.equal(nonceReport.equal, true, nonceLabel);
  assert.equal(nonceReport.verdict, "fail", nonceLabel);

  const antiExfilRows = [
    { label: "anti-exfil failure with signer", options: { antiExfil: { status: "failed", signer: "A" } }, evidence: { signer: "A" } },
    { label: "anti-exfil failure without signer", options: { antiExfil: { status: "failed" } }, evidence: { signer: null } }
  ];
  for (const row of antiExfilRows) {
    const report = auditSigner(changeDoc(), changeDoc(), row.options);
    assert.deepEqual(report.findings, [{
      code: "ANTIEXFIL_FAILED",
      severity: "critical",
      scope: null,
      index: null,
      field: null,
      evidence: row.evidence
    }], row.label);
  }
});

test("the wallet gets exact facts about the scripts of a record", () => {
  const x = P1_HEX.slice(2);
  const maps = [
    {
      label: "output",
      path: "m/84'/0'/0'/0/1",
      scriptPubKey: SCRIPT2,
      redeem: ["00", "PSBT_OUT_REDEEM_SCRIPT"],
      witness: ["01", "PSBT_OUT_WITNESS_SCRIPT"],
      internal: ["05", "PSBT_OUT_TAP_INTERNAL_KEY"],
      trees: [["06", "PSBT_OUT_TAP_TREE"]],
      ecdsa: ["02" + P1_HEX, "PSBT_OUT_BIP32_DERIVATION"],
      tap: ["07" + x, "PSBT_OUT_TAP_BIP32_DERIVATION"]
    },
    {
      label: "input",
      path: "m/84'/0'/0'/0/0",
      scriptPubKey: SCRIPT1,
      redeem: ["04", "PSBT_IN_REDEEM_SCRIPT"],
      witness: ["05", "PSBT_IN_WITNESS_SCRIPT"],
      internal: ["17", "PSBT_IN_TAP_INTERNAL_KEY"],
      trees: [["18", "PSBT_IN_TAP_MERKLE_ROOT"], ["15aa", "PSBT_IN_TAP_LEAF_SCRIPT"]],
      ecdsa: ["06" + P1_HEX, "PSBT_IN_BIP32_DERIVATION"],
      tap: ["16" + x, "PSBT_IN_TAP_BIP32_DERIVATION"]
    }
  ];
  const ecdsa = (map, decoded = {}) => pair(map.ecdsa[0], DERIV_VALUE, map.ecdsa[1], {
    pubkey: P1_HEX,
    fingerprint: "12345678",
    path: map.path,
    ...decoded
  });
  const tapDerivation = (map, decoded = {}) => pair(map.tap[0], DERIV_VALUE, map.tap[1], {
    xonly: x,
    fingerprint: "12345678",
    path: map.path,
    ...decoded
  });
  const rec = (spec, value, decoded) => pair(spec[0], value, spec[1], decoded);
  const wrong = (spec, value, decoded) => pair(spec[0] + "aa", value, spec[1], decoded);
  const broken = (spec, value, decoded) => ({ ...rec(spec, value, decoded), decodeError: "bad" });
  const twice = (spec, value, decoded) => [rec(spec, value, decoded), rec(spec, value, decoded)];
  const rf = (redeemScript) => ({ redeemScript, redeemScriptDeclared: true });
  const wf = (witnessScript) => ({ witnessScript, witnessScriptDeclared: true });
  const rowsFor = (map) => [
    { label: "no other record", facts: {} },
    { label: "redeem mixed case", records: [rec(map.redeem, "AaBb")], facts: rf("aabb") },
    { label: "redeem empty", records: [rec(map.redeem, "")], facts: rf("") },
    { label: "redeem 520 bytes", records: [rec(map.redeem, "ab".repeat(520))], facts: rf("ab".repeat(520)) },
    { label: "redeem 521 bytes", records: [rec(map.redeem, "ab".repeat(521))], facts: rf(null) },
    { label: "redeem non-hex", records: [rec(map.redeem, "zz")], facts: rf("") },
    { label: "redeem odd hex", records: [rec(map.redeem, "abc")], facts: rf("") },
    { label: "redeem wrong key", records: [wrong(map.redeem, "aabb")], facts: rf("") },
    { label: "redeem broken", records: [broken(map.redeem, "aabb")], facts: rf("") },
    { label: "redeem duplicate", records: twice(map.redeem, "aabb"), facts: rf("") },
    { label: "witness mixed case", records: [rec(map.witness, "AaBb")], facts: wf("aabb") },
    { label: "witness 10000 bytes", records: [rec(map.witness, "ab".repeat(10000))], facts: wf("ab".repeat(10000)) },
    { label: "witness 10001 bytes", records: [rec(map.witness, "ab".repeat(10001))], facts: wf(null) },
    { label: "witness non-hex", records: [rec(map.witness, "zz")], facts: wf(null) },
    { label: "witness odd hex", records: [rec(map.witness, "abc")], facts: wf(null) },
    { label: "witness wrong key", records: [wrong(map.witness, "aabb")], facts: wf(null) },
    { label: "witness broken", records: [broken(map.witness, "aabb")], facts: wf(null) },
    { label: "witness duplicate", records: twice(map.witness, "aabb"), facts: wf(null) },
    { label: "internal decoded mixed case", records: [rec(map.internal, x, { xonly: x.toUpperCase() })], facts: { tapInternalKey: x } },
    { label: "internal raw value", records: [rec(map.internal, x)], facts: { tapInternalKey: x } },
    { label: "internal numeric xonly", records: [rec(map.internal, x, { xonly: 7 })], facts: { tapInternalKey: "" } },
    { label: "internal short xonly", records: [rec(map.internal, x, { xonly: x.slice(2) })], facts: { tapInternalKey: "" } },
    { label: "internal wrong key", records: [wrong(map.internal, x, { xonly: x })], facts: { tapInternalKey: "" } },
    { label: "internal broken", records: [broken(map.internal, x, { xonly: x })], facts: { tapInternalKey: "" } },
    { label: "internal duplicate", records: twice(map.internal, x, { xonly: x }), facts: { tapInternalKey: "" } },
    ...map.trees.map((tree) => ({
      label: tree[1],
      records: [rec(tree, "aa")],
      facts: { hasTapTree: true }
    })),
    { label: "ecdsa uppercase pubkey", derivation: ecdsa(map, { pubkey: P1_HEX.toUpperCase() }), facts: { pubkey: P1_HEX } },
    { label: "ecdsa xonly pubkey", derivation: ecdsa(map, { pubkey: x }), facts: { pubkey: null } },
    { label: "ecdsa numeric pubkey", derivation: ecdsa(map, { pubkey: 7 }), facts: { pubkey: null } },
    { label: "ecdsa oversized pubkey", derivation: ecdsa(map, { pubkey: P1_HEX + "aa" }), facts: { pubkey: null } },
    { label: "tap empty leaf hashes", derivation: tapDerivation(map, { leafHashes: [] }), facts: { pubkey: x, leafHashCount: 0 } },
    { label: "tap two leaf hashes", derivation: tapDerivation(map, { leafHashes: ["aa", "bb"] }), facts: { pubkey: x, leafHashCount: 2 } },
    { label: "tap absent leaf hashes", derivation: tapDerivation(map), facts: { pubkey: x, leafHashCount: null } },
    { label: "tap non-list leaf hashes", derivation: tapDerivation(map, { leafHashes: "aabb" }), facts: { pubkey: x, leafHashCount: null } },
    { label: "tap invalid xonly", derivation: tapDerivation(map, { xonly: P1_HEX, leafHashes: [] }), facts: { pubkey: null, leafHashCount: 0 } }
  ];
  for (const map of maps) {
    for (const row of rowsFor(map)) {
      const label = `${map.label}: ${row.label}`;
      const before = map.label === "output" ? changeDoc() : baseDoc();
      const pairs = [row.derivation ?? ecdsa(map), ...(row.records ?? [])];
      if (map.label === "output") {
        before.outputs[1] = pairs;
      } else {
        before.inputs[0] = [gapUtxo(), ...pairs];
      }
      const after = structuredClone(before);
      const calls = [];
      const options = {
        wallet: {
          fingerprints: ["12345678"],
          deriveScript: (fingerprint, path, facts) => {
            calls.push({ fingerprint, path, facts: structuredClone(facts) });
            return null;
          }
        }
      };
      if (map.label === "input") {
        options.checkInputs = true;
      }
      auditSigner(before, after, options);
      assert.equal(calls.length, 1, `${label}: call count`);
      assert.equal(calls[0].fingerprint, "12345678", `${label}: fingerprint`);
      assert.equal(calls[0].path, map.path, `${label}: path`);
      assert.deepEqual(calls[0].facts, {
        scriptPubKey: map.scriptPubKey,
        pubkey: P1_HEX,
        redeemScript: null,
        witnessScript: null,
        redeemScriptDeclared: false,
        witnessScriptDeclared: false,
        tapInternalKey: null,
        leafHashCount: null,
        hasTapTree: false,
        ...row.facts
      }, `${label}: facts`);
    }
  }
});

test("a wallet result counts only as plain hex or as an exact marker", () => {
  const rows = [
    {
      label: "uppercase matching script",
      value: "0014" + "AB".repeat(20),
      script: "0014" + "ab".repeat(20),
      codes: ["CHANGE_VERIFIED:info"],
    },
    { label: "other plain hex", value: "00", codes: ["CHANGE_NOT_FROM_WALLET:critical"] },
    { label: "empty string", value: "", codes: ["CHANGE_UNVERIFIED:warning"], reason: "derivation" },
    { label: "truncated script", value: SCRIPT2.slice(0, -1), codes: ["CHANGE_UNVERIFIED:warning"], reason: "derivation" },
    { label: "non-hex suffix", value: SCRIPT2 + "zz", codes: ["CHANGE_UNVERIFIED:warning"], reason: "derivation" },
    { label: "number", value: 7, codes: ["CHANGE_UNVERIFIED:warning"], reason: "derivation" },
    { label: "undefined", value: undefined, codes: ["CHANGE_UNVERIFIED:warning"], reason: "derivation" },
    { label: "plain object", value: {}, codes: ["CHANGE_UNVERIFIED:warning"], reason: "derivation" },
    { label: "taproot marker with extra key", value: { taprootTree: true, other: 1 }, codes: ["CHANGE_UNVERIFIED:warning"], reason: "derivation" },
    { label: "non-boolean taproot marker", value: { taprootTree: "yes" }, codes: ["CHANGE_UNVERIFIED:warning"], reason: "derivation" },
    { label: "unrelated marker", value: { other: true }, codes: ["CHANGE_UNVERIFIED:warning"], reason: "derivation" },
    { label: "array with taproot marker", value: Object.assign([], { taprootTree: true }), codes: ["CHANGE_UNVERIFIED:warning"], reason: "derivation" },
    { label: "throwing deriveScript", throws: true, codes: ["CHANGE_UNVERIFIED:warning"], reason: "derivation" },
    { label: "exact taproot marker", value: { taprootTree: true }, codes: ["CHANGE_TAPROOT_TREE:critical"] },
    { label: "exact unchecked marker", value: { uncheckedScript: true }, codes: ["CHANGE_UNCHECKED_SCRIPT:critical"] },
    { label: "exact unmatched marker", value: { scriptUnmatched: true }, codes: ["CHANGE_SCRIPT_UNMATCHED:critical"] },
    { label: "exact missing marker", value: { scriptMissing: true }, codes: ["CHANGE_SCRIPT_MISSING:critical"] },
    { label: "exact exhausted marker", value: { exhausted: true }, codes: ["CHANGE_UNVERIFIED:critical"], reason: "exhausted" }
  ];
  for (const row of rows) {
    const before = changeDoc();
    if (row.script) {
      before.tx.outputs[1].scriptPubKey = row.script;
    }
    const after = structuredClone(before);
    const report = auditSigner(before, after, {
      wallet: {
        fingerprints: ["12345678"],
        deriveScript: () => {
          if (row.throws) {
            throw new Error("boom");
          }
          return row.value;
        }
      }
    });
    assert.deepEqual(gapCodes(report), row.codes, `${row.label}: codes`);
    if (row.reason) {
      assert.equal(report.findings[0]?.evidence?.reason, row.reason, `${row.label}: reason`);
    }
  }
});

test("with two own records the worst result counts", () => {
  const secondPath = "m/84'/0'/0'/0/2";
  const rows = [
    { label: "not from wallet beats taproot tree", results: [{ taprootTree: true }, SCRIPT3], codes: ["CHANGE_NOT_FROM_WALLET:critical"], calls: 2 },
    { label: "unchecked beats missing", results: [{ scriptMissing: true }, { uncheckedScript: true }], codes: ["CHANGE_UNCHECKED_SCRIPT:critical"], path: secondPath, calls: 2 },
    { label: "unmatched beats missing", results: [{ scriptMissing: true }, { scriptUnmatched: true }], codes: ["CHANGE_SCRIPT_UNMATCHED:critical"], path: secondPath, calls: 2 },
    { label: "taproot tree beats unchecked", results: [{ uncheckedScript: true }, { taprootTree: true }], codes: ["CHANGE_TAPROOT_TREE:critical"], path: secondPath, calls: 2 },
    { label: "unverified beats verified", results: [SCRIPT2, null], codes: ["CHANGE_UNVERIFIED:warning"], calls: 2 },
    { label: "both verified", results: [SCRIPT2, SCRIPT2], codes: ["CHANGE_VERIFIED:info"], calls: 2 },
    { label: "first exhausted short-circuits", results: [{ exhausted: true }, SCRIPT3], codes: ["CHANGE_UNVERIFIED:critical"], calls: 1 },
    { label: "second exhausted", results: [null, { exhausted: true }], codes: ["CHANGE_UNVERIFIED:critical"], calls: 2 }
  ];
  for (const row of rows) {
    const before = changeDoc();
    before.outputs[1] = [
      pair("02" + P1_HEX, DERIV_VALUE, "PSBT_OUT_BIP32_DERIVATION", {
        pubkey: P1_HEX,
        fingerprint: "12345678",
        path: "m/84'/0'/0'/0/1"
      }),
      pair("02" + P2_HEX, DERIV_VALUE, "PSBT_OUT_BIP32_DERIVATION", {
        pubkey: P2_HEX,
        fingerprint: "12345678",
        path: secondPath
      })
    ];
    const after = structuredClone(before);
    let calls = 0;
    const report = auditSigner(before, after, {
      wallet: {
        fingerprints: ["12345678"],
        deriveScript: (fingerprint, path, facts) => {
          calls += 1;
          return facts.pubkey === P1_HEX ? row.results[0] : row.results[1];
        }
      }
    });
    assert.deepEqual(gapCodes(report), row.codes, `${row.label}: codes`);
    if (row.path) {
      assert.equal(report.findings[0]?.evidence?.path, row.path, `${row.label}: path`);
    }
    assert.equal(calls, row.calls, `${row.label}: calls`);
  }
  {
    const label = "one key at two paths is derived twice";
    const firstPath = "m/84'/0'/0'/0/1";
    const secondPath = "m/84'/0'/0'/0/2";
    const before = changeDoc();
    before.outputs[1] = [
      pair("02" + P1_HEX, DERIV_VALUE, "PSBT_OUT_BIP32_DERIVATION", {
        pubkey: P1_HEX,
        fingerprint: "12345678",
        path: firstPath,
      }),
      pair("02" + P1_HEX + "aa", DERIV_VALUE, "PSBT_OUT_BIP32_DERIVATION", {
        pubkey: P1_HEX,
        fingerprint: "12345678",
        path: secondPath,
      }),
    ];
    const after = structuredClone(before);
    const derivedPaths = [];
    const report = auditSigner(before, after, {
      wallet: {
        fingerprints: ["12345678"],
        deriveScript: (fingerprint, path) => {
          derivedPaths.push(path);
          return path === firstPath ? SCRIPT2 : SCRIPT3;
        },
      },
    });
    assert.deepEqual(gapCodes(report), ["CHANGE_NOT_FROM_WALLET:critical"], label);
    assert.deepEqual(derivedPaths, [firstPath, secondPath], label);
  }
});

test("an added derivation record is expected only for the key that signed", () => {
  const x = P1_HEX.slice(2);
  const x2 = P2_HEX.slice(2);
  const tapUtxo = pair("01", "cc", "PSBT_IN_WITNESS_UTXO", { value: "150000", scriptPubKey: "5120" + "22".repeat(32) });
  const partial = (pubkey) => pair("02" + pubkey, derSig("11") + "01", "PSBT_IN_PARTIAL_SIG", { pubkey });
  const leaf = (xonly) => pair("14" + xonly + "aa".repeat(32), "11".repeat(64), "PSBT_IN_TAP_SCRIPT_SIG", { xonly });
  const deriv = (pubkey) => pair("06" + pubkey, DERIV_VALUE, "PSBT_IN_BIP32_DERIVATION", { pubkey, fingerprint: "12345678", path: "m/84'/0'/0'/0/0" });
  const tapDeriv = (xonly) => pair("16" + xonly, DERIV_VALUE, "PSBT_IN_TAP_BIP32_DERIVATION", { xonly, fingerprint: "12345678", path: "m/86'/0'/0'/0/0" });
  const internal = (xonly) => pair("17", xonly, "PSBT_IN_TAP_INTERNAL_KEY", { xonly });
  const rows = [
    { label: "segwit added derivation for another key", before: [gapUtxo(), deriv(P1_HEX)], added: [partial(P1_HEX), deriv(P2_HEX)], codes: ["METADATA_ADDED:warning", "SIGNATURE_ADDED:info"] },
    { label: "segwit added derivation for the signer", before: [gapUtxo()], added: [partial(P1_HEX), deriv(P1_HEX)], codes: ["METADATA_ENRICHMENT:info", "SIGNER_UNKNOWN:critical"] },
    { label: "segwit added derivation without a signature", before: [gapUtxo(), deriv(P1_HEX)], added: [deriv(P2_HEX)], codes: ["METADATA_ADDED:warning"] },
    { label: "taproot script signature with matching derivation", before: [tapUtxo, internal(x)], added: [leaf(x), tapDeriv(x)], codes: ["METADATA_ENRICHMENT:info", "SIGNATURE_ADDED:info"] },
    { label: "taproot script signature with another key's derivation", before: [tapUtxo, internal(x)], added: [leaf(x), tapDeriv(x2)], codes: ["METADATA_ADDED:warning", "SIGNATURE_ADDED:info"] },
    { label: "taproot script signature with internal key", before: [tapUtxo, tapDeriv(x)], added: [leaf(x), internal(x)], codes: ["METADATA_ENRICHMENT:info", "SIGNATURE_ADDED:info"] },
    { label: "taproot key signature with internal key", before: [tapUtxo, tapDeriv(x)], added: [pair("13", "11".repeat(64), "PSBT_IN_TAP_KEY_SIG", {}), internal(x)], codes: ["METADATA_ENRICHMENT:info", "SIGNATURE_ADDED:info"] },
    { label: "taproot internal key without a signature", before: [tapUtxo, tapDeriv(x)], added: [internal(x)], codes: ["METADATA_ADDED:warning"] },
    { label: "segwit signature with taproot internal key", before: [gapUtxo(), deriv(P1_HEX)], added: [partial(P1_HEX), internal(x)], codes: ["METADATA_ADDED:warning", "SIGNATURE_ADDED:info"] },
    { label: "segwit signature with redeem script", before: [gapUtxo(), deriv(P1_HEX)], added: [partial(P1_HEX), pair("04", "aa", "PSBT_IN_REDEEM_SCRIPT")], codes: ["METADATA_ADDED:warning", "SIGNATURE_ADDED:info"] }
  ];
  const signatureNames = new Set(["PSBT_IN_PARTIAL_SIG", "PSBT_IN_TAP_SCRIPT_SIG", "PSBT_IN_TAP_KEY_SIG"]);
  for (const row of rows) {
    const before = baseDoc({ inputs: [structuredClone(row.before)] });
    const after = structuredClone(before);
    const added = structuredClone(row.added);
    after.inputs[0].push(...added);
    const report = auditSigner(before, after, {
      verification: {
        complete: true,
        signatures: added.filter((p) => signatureNames.has(p.name)).map((p) => gapEntry({ name: p.name, key: p.key }))
      }
    });
    assert.deepEqual(gapCodes(report).sort(), row.codes, row.label);
  }
  const label = "two inputs keep metadata findings on their own input";
  const before = baseDoc({ inputs: [[gapUtxo(), deriv(P1_HEX)], [gapUtxo()]] });
  before.tx.inputs.push({ txid: "22".repeat(32), vout: 0, scriptSig: "", sequence: 4294967295 });
  const after = structuredClone(before);
  const signature = partial(P1_HEX);
  after.inputs[0].push(signature);
  after.inputs[1].push(deriv(P1_HEX));
  const report = auditSigner(before, after, {
    verification: {
      complete: true,
      signatures: [gapEntry({ name: signature.name, key: signature.key })]
    }
  });
  assert.deepEqual(gapCodes(report).sort(), ["METADATA_ADDED:warning", "SIGNATURE_ADDED:info"], label);
  const metadata = report.findings.find((finding) => finding.code === "METADATA_ADDED");
  assert.equal(metadata?.index, 1, label);
});

test("an added record of an output is expected only for the wallet's own, checked output", () => {
  const x = P1_HEX.slice(2);
  const x2 = P2_HEX.slice(2);
  const own = pair("02" + P1_HEX, DERIV_VALUE, "PSBT_OUT_BIP32_DERIVATION", { pubkey: P1_HEX, fingerprint: "12345678", path: "m/84'/0'/0'/0/1" });
  const foreign = pair("02" + P1_HEX, DERIV_VALUE, "PSBT_OUT_BIP32_DERIVATION", { pubkey: P1_HEX, fingerprint: "87654321", path: "m/84'/0'/0'/0/1" });
  const tapScript = "5120" + "ab".repeat(32);
  const ownTap = pair("07" + x, DERIV_VALUE, "PSBT_OUT_TAP_BIP32_DERIVATION", { xonly: x, fingerprint: "12345678", path: "m/84'/0'/0'/0/1", leafHashes: [] });
  const outInternal = (xonly) => pair("05", xonly, "PSBT_OUT_TAP_INTERNAL_KEY", { xonly });
  const checked = { fingerprints: ["12345678"], scriptPubKeys: [SCRIPT2] };
  const derived = (script) => ({ fingerprints: ["12345678"], deriveScript: () => script });
  const verifiedEnrichment = ["CHANGE_VERIFIED:info", "METADATA_ENRICHMENT:info"];
  const verifiedAdded = ["CHANGE_VERIFIED:info", "METADATA_ADDED:warning"];
  const rows = [
    { label: "own derivation on checked output", before: [], added: [own], wallet: checked, codes: verifiedEnrichment },
    { label: "foreign derivation on checked output", before: [], added: [foreign], wallet: checked, codes: verifiedAdded },
    { label: "own derivation without wallet", before: [], added: [own], codes: ["METADATA_ADDED:warning"] },
    { label: "own derivation outside wallet scripts", before: [], added: [own], wallet: { fingerprints: ["12345678"], scriptPubKeys: [SCRIPT3] }, codes: ["CHANGE_NOT_FROM_WALLET:critical", "METADATA_ADDED:warning"] },
    { label: "redeem script added to own output", before: [own], added: [pair("00", "aa", "PSBT_OUT_REDEEM_SCRIPT")], wallet: checked, codes: verifiedAdded },
    { label: "matching taproot internal key", script: tapScript, before: [ownTap], added: [outInternal(x)], wallet: derived(tapScript), codes: verifiedEnrichment },
    { label: "matching taproot internal key without decoded data", script: tapScript, before: [ownTap], added: [pair("05", x, "PSBT_OUT_TAP_INTERNAL_KEY")], wallet: derived(tapScript), codes: verifiedEnrichment },
    { label: "different taproot internal key", script: tapScript, before: [ownTap], added: [outInternal(x2)], wallet: derived(tapScript), codes: verifiedAdded },
    { label: "short taproot internal key", script: tapScript, before: [ownTap], added: [outInternal(x.slice(2))], wallet: derived(tapScript), codes: verifiedAdded },
    { label: "undecodable taproot internal key", script: tapScript, before: [ownTap], added: [{ ...outInternal(x), decodeError: "bad" }], wallet: derived(tapScript), codes: verifiedAdded },
    { label: "taproot internal key without taproot derivation", script: tapScript, before: [own], added: [outInternal(x)], wallet: derived(tapScript), codes: verifiedAdded },
    { label: "taproot internal key on non-taproot script", script: SCRIPT2, before: [ownTap], added: [outInternal(x)], wallet: derived(SCRIPT2), codes: verifiedAdded },
    { label: "taproot internal key with script list wallet", script: tapScript, before: [ownTap], added: [outInternal(x)], wallet: { fingerprints: ["12345678"], scriptPubKeys: [tapScript] }, codes: verifiedAdded }
  ];
  for (const row of rows) {
    const before = changeDoc();
    const after = changeDoc();
    for (const doc of [before, after]) {
      doc.tx.outputs[1].scriptPubKey = row.script ?? SCRIPT2;
      doc.outputs[1] = structuredClone(row.before);
    }
    after.outputs[1].push(...structuredClone(row.added));
    const options = row.wallet === undefined ? {} : { wallet: row.wallet };
    const report = auditSigner(before, after, options);
    assert.deepEqual(gapCodes(report).sort(), row.codes, row.label);
  }
});

test("changed and removed records keep their weight, also next to a finalization", () => {
  const final = pair("08", "bb", "PSBT_IN_FINAL_SCRIPTWITNESS");
  const rows = [
    { label: "input proprietary changed", target: "input", record: pair("fc01", "aa", "PSBT_IN_PROPRIETARY"), codes: ["METADATA_CHANGED:warning"], verdict: "pass" },
    { label: "unknown input record changed", target: "input", record: pair("f001", "aa", null), codes: ["METADATA_CHANGED:warning"], verdict: "pass" },
    { label: "output proprietary changed", target: "output", record: pair("fc01", "aa", "PSBT_OUT_PROPRIETARY"), codes: ["METADATA_CHANGED:warning"], verdict: "pass" },
    { label: "global proprietary changed", target: "global", record: pair("fc01", "aa", "PSBT_GLOBAL_PROPRIETARY"), codes: ["METADATA_CHANGED:warning"], verdict: "pass" },
    { label: "input RIPEMD160 changed", target: "input", record: pair("0a" + "cd".repeat(20), "aa", "PSBT_IN_RIPEMD160"), codes: ["METADATA_CHANGED:critical"], verdict: "fail" },
    { label: "global xpub changed", target: "global", record: pair("01" + "aa".repeat(78), DERIV_VALUE, "PSBT_GLOBAL_XPUB"), value: "99", codes: ["METADATA_CHANGED:critical"], verdict: "fail" },
    { label: "global xpub removed", target: "global", record: pair("01" + "aa".repeat(78), DERIV_VALUE, "PSBT_GLOBAL_XPUB"), removed: true, codes: ["METADATA_REMOVED:critical"], verdict: "fail" },
    { label: "input proprietary removed", target: "input", record: pair("fc01", "aa", "PSBT_IN_PROPRIETARY"), removed: true, codes: ["FIELD_REMOVED:critical"], verdict: "fail" },
    { label: "input proprietary removed next to finalization", target: "input", record: pair("fc01", "aa", "PSBT_IN_PROPRIETARY"), removed: true, final: true, codes: ["FIELD_REMOVED:critical", "FINALIZED:info"], verdict: "fail" },
    { label: "redeem script changed next to finalization", target: "input", record: pair("04", "aa", "PSBT_IN_REDEEM_SCRIPT"), final: true, codes: ["FINALIZED:info", "METADATA_CHANGED:critical"], verdict: "fail" },
    {
      label: "output derivation removed next to finalization",
      target: "output",
      record: pair("02" + P1_HEX, DERIV_VALUE, "PSBT_OUT_BIP32_DERIVATION", {
        pubkey: P1_HEX,
        fingerprint: "12345678",
        path: "m/84'/0'/0'/0/1",
      }),
      removed: true,
      final: true,
      codes: ["FINALIZED:info", "METADATA_REMOVED:critical"],
      verdict: "fail",
    },
    {
      label: "derivation fingerprint mismatch",
      target: "derivation",
      change: "fingerprint",
      codes: ["FINGERPRINT_MISMATCH:critical"],
      verdict: "fail",
      evidence: {
        scope: "input-map",
        index: 0,
        name: "PSBT_IN_BIP32_DERIVATION",
        pubkey: P1_HEX,
        fingerprintBefore: "12345678",
        fingerprintAfter: "87654321",
      },
    },
    {
      label: "derivation path mismatch",
      target: "derivation",
      change: "path",
      codes: ["FINGERPRINT_MISMATCH:critical"],
      verdict: "fail",
      evidence: {
        scope: "input-map",
        index: 0,
        name: "PSBT_IN_BIP32_DERIVATION",
        pubkey: P1_HEX,
        pathBefore: "m/84'/0'/0'/0/0",
        pathAfter: "m/84'/0'/0'/0/9",
      },
    },
    { label: "derivation decode error", target: "derivation", change: "decodeError", codes: ["METADATA_CHANGED:critical"], verdict: "fail" },
  ];
  const mapFor = (doc, target) => {
    if (target === "global") {
      return doc.globals;
    }
    return target === "output" ? doc.outputs[0] : doc.inputs[0];
  };
  const optionsFor = (finalized) => ({
    verification: {
      complete: true,
      signatures: finalized
        ? [gapEntry({ name: "PSBT_IN_FINAL_SCRIPTWITNESS", key: "08" })]
        : [],
    },
  });
  for (const row of rows) {
    const before = baseDoc();
    const after = baseDoc();
    if (row.target === "derivation") {
      const record = after.inputs[0][1];
      record.value = "99";
      if (row.change === "fingerprint") {
        record.decoded.fingerprint = "87654321";
      } else if (row.change === "path") {
        record.decoded.path = "m/84'/0'/0'/0/9";
      } else {
        record.decodeError = "bad";
      }
    } else {
      mapFor(before, row.target).push(structuredClone(row.record));
      if (!row.removed) {
        const record = structuredClone(row.record);
        record.value = row.value ?? "bb";
        mapFor(after, row.target).push(record);
      }
    }
    if (row.final) {
      after.inputs[0].push(structuredClone(final));
    }
    const report = auditSigner(before, after, optionsFor(row.final));
    assert.deepEqual(gapCodes(report).sort(), row.codes, `${row.label}: codes`);
    assert.equal(report.verdict, row.verdict, `${row.label}: verdict`);
    if (row.evidence) {
      assert.deepEqual(report.findings[0].evidence, row.evidence, `${row.label}: evidence`);
    }
  }
});

test("a derived script in capitals is no mismatch next to a second record", () => {
  const script = "0014" + "ab".repeat(20);
  const rows = [
    {
      label: "capitals and unchecked",
      results: [script.toUpperCase(), { uncheckedScript: true }],
      codes: ["CHANGE_UNCHECKED_SCRIPT:critical"],
    },
    {
      label: "capitals and no answer",
      results: [script.toUpperCase(), null],
      codes: ["CHANGE_UNVERIFIED:warning"],
    },
    {
      label: "capitals twice",
      results: [script.toUpperCase(), script.toUpperCase()],
      codes: ["CHANGE_VERIFIED:info"],
    },
    {
      label: "another script in capitals",
      results: [("0014" + "cd".repeat(20)).toUpperCase(), { uncheckedScript: true }],
      codes: ["CHANGE_NOT_FROM_WALLET:critical"],
    },
  ];

  for (const row of rows) {
    const before = changeDoc();
    before.tx.outputs[1].scriptPubKey = script;
    before.outputs[1] = [
      pair("02" + P1_HEX, DERIV_VALUE, "PSBT_OUT_BIP32_DERIVATION", {
        pubkey: P1_HEX,
        fingerprint: "12345678",
        path: "m/84'/0'/0'/0/1",
      }),
      pair("02" + P2_HEX, DERIV_VALUE, "PSBT_OUT_BIP32_DERIVATION", {
        pubkey: P2_HEX,
        fingerprint: "12345678",
        path: "m/84'/0'/0'/0/2",
      }),
    ];
    const report = auditSigner(before, structuredClone(before), {
      wallet: {
        fingerprints: ["12345678"],
        deriveScript: (fingerprint, path, facts) =>
          facts.pubkey === P1_HEX ? row.results[0] : row.results[1],
      },
    });
    assert.deepEqual(gapCodes(report), row.codes, row.label);
  }
});
