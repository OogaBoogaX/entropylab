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

test("F18c beside a Taproot signature an added key record is expected only for a key that was sent or signed", () => {
  const x = P1_HEX.slice(2);
  const other = P2_HEX.slice(2);
  const utxo = pair("01", "cc", "PSBT_IN_WITNESS_UTXO", { value: "150000", scriptPubKey: "5120" + "22".repeat(32) });
  const internal = (k) => pair("17", k, "PSBT_IN_TAP_INTERNAL_KEY", { xonly: k });
  const origin = (k) => pair("16" + k, DERIV_VALUE, "PSBT_IN_TAP_BIP32_DERIVATION", { xonly: k, fingerprint: "12345678", path: "m/86'/0'/0'/0/0" });
  const keySig = pair("13", "11".repeat(64), "PSBT_IN_TAP_KEY_SIG", {});
  const leafSig = pair("14" + x + "aa".repeat(32), "11".repeat(64), "PSBT_IN_TAP_SCRIPT_SIG", { xonly: x });
  const rows = [
    {
      label: "key-path signature and matching origin",
      before: [utxo, internal(x)],
      signature: keySig,
      added: origin(x),
      code: "METADATA_ENRICHMENT",
      severity: "info",
    },
    {
      label: "key-path signature and unrelated origin",
      before: [utxo, internal(x)],
      signature: keySig,
      added: origin(other),
      code: "METADATA_ADDED",
      severity: "warning",
    },
    {
      label: "key-path signature and matching internal key",
      before: [utxo, origin(x)],
      signature: keySig,
      added: internal(x),
      code: "METADATA_ENRICHMENT",
      severity: "info",
    },
    {
      label: "key-path signature and unrelated internal key",
      before: [utxo, origin(x)],
      signature: keySig,
      added: internal(other),
      code: "METADATA_ADDED",
      severity: "warning",
    },
    {
      label: "script signature and matching internal key",
      before: [utxo, origin(x)],
      signature: leafSig,
      added: internal(x),
      code: "METADATA_ENRICHMENT",
      severity: "info",
    },
    {
      label: "script signature and unrelated internal key",
      before: [utxo, origin(x)],
      signature: leafSig,
      added: internal(other),
      code: "METADATA_ADDED",
      severity: "warning",
    },
    {
      label: "returned internal key has a decode error",
      before: [utxo, origin(x)],
      signature: keySig,
      added: { ...internal(x), decodeError: "bad" },
      code: "METADATA_ADDED",
      severity: "warning",
    },
    {
      label: "sent origin has a decode error",
      before: [utxo, origin(x), { ...origin(other), decodeError: "bad" }],
      signature: keySig,
      added: pair("16" + other + "00", DERIV_VALUE, "PSBT_IN_TAP_BIP32_DERIVATION", { xonly: other, fingerprint: "12345678", path: "m/86'/0'/0'/0/1" }),
      code: "METADATA_ADDED",
      severity: "warning",
    },
    {
      label: "sent file names no key, internal key added",
      unknownSigner: true,
      before: [utxo],
      signature: keySig,
      added: internal(x),
      code: "METADATA_ADDED",
      severity: "warning",
    },
    {
      label: "sent file names no key, origin added",
      unknownSigner: true,
      before: [utxo],
      signature: keySig,
      added: origin(x),
      code: "METADATA_ADDED",
      severity: "warning",
    },
    {
      label: "sent file names no key, script signature names it",
      unknownSigner: true,
      before: [utxo],
      signature: leafSig,
      added: internal(x),
      code: "METADATA_ENRICHMENT",
      severity: "info",
    },
    {
      label: "sent internal key in capitals",
      before: [utxo, { ...internal(x), decoded: { xonly: x.toUpperCase() } }],
      signature: keySig,
      added: origin(x),
      code: "METADATA_ENRICHMENT",
      severity: "info",
    },
    {
      label: "added internal key in capitals",
      before: [utxo, origin(x)],
      signature: keySig,
      added: { ...internal(x), decoded: { xonly: x.toUpperCase() } },
      code: "METADATA_ENRICHMENT",
      severity: "info",
    },
  ];
  for (const row of rows) {
    const before = baseDoc({ inputs: [row.before] });
    const after = baseDoc({ inputs: [[...row.before, row.signature, row.added]] });
    const out = auditSigner(before, after, {
      verification: {
        complete: true,
        signatures: [{
          index: 0,
          name: row.signature.name,
          key: row.signature.key,
          valid: true,
        }],
      },
    });
    assert.equal(out.verdict, row.unknownSigner ? "fail" : "pass", row.label);
    assert.deepEqual(
      out.findings.map((finding) => [finding.code, finding.severity]).sort(),
      [
        [row.code, row.severity],
        row.unknownSigner
          ? ["SIGNER_UNKNOWN", "critical"]
          : ["SIGNATURE_ADDED", "info"],
      ].sort(),
      row.label,
    );
  }

  const addedCodes = (report) =>
    report.findings
      .filter((f) => f.code.startsWith("METADATA_"))
      .map((f) => [f.code, f.severity, f.index]);

  {
    const two = baseDoc();
    const inputs = [two.tx.inputs[0], { ...two.tx.inputs[0], vout: 7 }];
    const first = [utxo, internal(other)];
    const second = [utxo, internal(x)];
    const docOf = (maps) => baseDoc({ tx: { ...two.tx, inputs }, inputs: maps });
    const run = (added) => {
      const before = docOf([first, second]);
      const after = docOf([first, [...second, keySig, added]]);
      return auditSigner(before, after, {
        verification: {
          complete: true,
          signatures: [
            { index: 1, name: keySig.name, key: keySig.key, valid: true },
          ],
        },
      });
    };
    assert.deepEqual(
      addedCodes(run(origin(x))),
      [["METADATA_ENRICHMENT", "info", 1]],
      "own key of the second input",
    );
    assert.deepEqual(
      addedCodes(run(origin(other))),
      [["METADATA_ADDED", "warning", 1]],
      "key of the first input",
    );
  }

  {
    const p2wpkh = {
      ...utxo,
      decoded: {
        ...utxo.decoded,
        scriptPubKey: "0014" + "22".repeat(20),
      },
    };
    const before = baseDoc({ inputs: [[p2wpkh]] });
    const after = baseDoc({
      inputs: [
        [
          p2wpkh,
          pair("02" + x, "30".repeat(70), "PSBT_IN_PARTIAL_SIG", { pubkey: x }),
          internal(x),
        ],
      ],
    });
    assert.deepEqual(
      addedCodes(auditSigner(before, after)),
      [["METADATA_ADDED", "warning", 0]],
      "a 32-byte key beside an ECDSA record",
    );
  }
});

test("F18d an origin record added to a change output is expected only under a fingerprint of the wallet", () => {
  const script = changeDoc().tx.outputs[1].scriptPubKey;
  const origin = (fingerprint) => pair("02" + P1_HEX, DERIV_VALUE, "PSBT_OUT_BIP32_DERIVATION", {
    pubkey: P1_HEX,
    fingerprint,
    path: "m/84'/0'/0'/0/1",
  });
  const rows = [
    {
      label: "own fingerprint, script list",
      fingerprint: "12345678",
      wallet: { fingerprints: ["12345678"], scriptPubKeys: [script] },
      expected: ["METADATA_ENRICHMENT", "info"],
    },
    {
      label: "own fingerprint in capitals",
      fingerprint: "ABCDEF12",
      wallet: { fingerprints: ["abcdef12"], scriptPubKeys: [script] },
      expected: ["METADATA_ENRICHMENT", "info"],
    },
    {
      label: "foreign fingerprint",
      fingerprint: "87654321",
      wallet: { fingerprints: ["12345678"], scriptPubKeys: [script] },
      expected: ["METADATA_ADDED", "warning"],
    },
    {
      label: "script list without fingerprints",
      fingerprint: "12345678",
      wallet: { scriptPubKeys: [script] },
      expected: ["METADATA_ADDED", "warning"],
    },
    {
      label: "script list with an empty fingerprint list",
      fingerprint: "12345678",
      wallet: { fingerprints: [], scriptPubKeys: [script] },
      expected: ["METADATA_ADDED", "warning"],
    },
  ];
  for (const row of rows) {
    const before = changeDoc({ outputs: [[], []] });
    const after = changeDoc({ outputs: [[], [origin(row.fingerprint)]] });
    const result = auditSigner(before, after, { wallet: row.wallet });
    assert.deepEqual(
      result.findings.map((finding) => [finding.code, finding.severity]).sort(),
      [["CHANGE_VERIFIED", "info"], row.expected].sort(),
      `${row.label}: findings`,
    );
    assert.equal(result.verdict, "pass", `${row.label}: verdict`);
  }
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
