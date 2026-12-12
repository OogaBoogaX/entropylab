// Signer audit: each input's spent script checked against the script the
// loaded Key Station master derives at the path the input claims (#1676).
//
// Security contract: an input is reported as the loaded key's only when the
// scriptPubKey of its trusted previous output (PSBT_IN_WITNESS_UTXO, or a
// PSBT_IN_NON_WITNESS_UTXO whose txid matches the input's prevout) equals the
// script the loaded master derives at every own-fingerprint path the input
// claims. A different script is critical, and anything the audit could not
// check (missing or untrusted UTXO, foreign fingerprint, another script form
// of the key, a hardened step from a watch-only master, exhausted work
// budget) is never reported as a match.
//
// Every PSBT here is real: built with @scure/btc-signer, decoded by the
// app's own WASM inspector, checked by app.js's real wallet slice and the
// real engine. Expected scripts come from the published BIP-44/49/84/86
// addresses for the public "abandon … about" mnemonic, decoded with
// @scure/btc-signer's address decoder (an independent reference), or from
// Node's own hashes; none comes from the code under test.
// Run with `npm test`.
import test from "node:test";
import assert from "node:assert/strict";
import { createHash, pbkdf2Sync } from "node:crypto";
import * as btc from "@scure/btc-signer";
import { loadAppFunctions } from "./app-slice-harness.mjs";
import { p2pkhScript, p2shScript, p2trKeyScript, p2wpkhScript } from "../src/js/addresses.js";
import { hex } from "../src/js/coders.js";
import { hash160, sha256 } from "../src/js/hashes.js";
import { HDKey } from "../src/js/hdkey.js";
import { secp256k1Ready } from "../src/js/secp256k1.js";
import { psbtInspectDoc, psbtWasmReady } from "../src/js/psbt-wasm.js";
import { auditSigner } from "../src/js/psbt-signer-audit.js";
import { psbtSignerAuditHtml } from "../src/js/psbt-signer-audit-view.js";

await Promise.all([secp256k1Ready, psbtWasmReady]);

const MNEMONIC = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const publishedRoot = () => HDKey.fromMasterSeed(
  Uint8Array.from(pbkdf2Sync(MNEMONIC.normalize("NFKD"), "mnemonic", 2048, 64, "sha512")),
);

// Published vectors: BIP-84, BIP-86 and BIP-49 list these first receive
// addresses for the mnemonic above (BIP-49's vector is testnet); BIP-44's
// m/44'/0'/0'/0/0 for the same mnemonic is the widely published
// 1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA.
const PUBLISHED = {
  p2wpkh: { path: "m/84'/0'/0'/0/0", address: "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu", network: btc.NETWORK },
  p2wpkhNext: { path: "m/84'/0'/0'/0/1", address: "bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g", network: btc.NETWORK },
  p2tr: { path: "m/86'/0'/0'/0/0", address: "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr", network: btc.NETWORK },
  p2sh: { path: "m/49'/1'/0'/0/0", address: "2Mww8dCYPUpKHofjgcXcBCEGmniw9CoaiD2", network: btc.TEST_NETWORK },
  p2pkh: { path: "m/44'/0'/0'/0/0", address: "1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA", network: btc.NETWORK },
};
const publishedScript = ({ address, network }) => btc.OutScript.encode(btc.Address(network).decode(address));

const nodeHash160 = (bytes) => createHash("ripemd160").update(createHash("sha256").update(bytes).digest()).digest();
const pathSteps = (path) => path.slice(2).split("/").map((part) => (
  part.endsWith("'") ? (Number(part.slice(0, -1)) + 0x80000000) >>> 0 : Number(part)
));
const txidFor = (index) => (index + 1).toString(16).padStart(64, "0");
const DEST = hex.decode("0014" + "22".repeat(20));

// The record key for a path is fixture data (what a coordinator writes into
// the PSBT), so it is read from HDKey; the expected script is not.
const recordKey = (root, path) => {
  const node = root.derive(path);
  try {
    return Uint8Array.from(node.publicKey);
  } finally {
    node.wipePrivateData();
  }
};

// A previous transaction paying `script` at output 0, serialized by hand:
// it is the UTXO being spent, not the code under test.
const prevTx = (script) => {
  const parts = [
    Uint8Array.of(2, 0, 0, 0, 1), new Uint8Array(32).fill(0x99), Uint8Array.of(0, 0, 0, 0, 1, 0x51, 0xff, 0xff, 0xff, 0xff),
    Uint8Array.of(1), Uint8Array.of(0xa0, 0x86, 0x01, 0, 0, 0, 0, 0), Uint8Array.of(script.length), script,
    Uint8Array.of(0, 0, 0, 0),
  ];
  const bytes = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
  let at = 0;
  for (const part of parts) { bytes.set(part, at); at += part.length; }
  const txid = Buffer.from(createHash("sha256").update(createHash("sha256").update(bytes).digest()).digest()).reverse().toString("hex");
  return { bytes, txid };
};

// One input's PSBT fields for a kind, claiming `path` under `fingerprint`.
const inputFields = (root, kind, path, { script, fingerprint = root.fingerprint, utxo = "witness" } = {}) => {
  const pub = recordKey(root, path);
  const der = { fingerprint, path: pathSteps(path) };
  const fields = {};
  if (utxo === "witness") fields.witnessUtxo = { script, amount: 100_000n };
  if (kind === "p2tr") {
    fields.tapInternalKey = pub.subarray(1);
    fields.tapBip32Derivation = [[pub.subarray(1), { hashes: [], der }]];
  } else {
    fields.bip32Derivation = [[pub, der]];
  }
  if (kind === "p2sh") fields.redeemScript = Uint8Array.from(Buffer.concat([Buffer.from([0x00, 0x14]), nodeHash160(pub)]));
  return fields;
};

const buildPsbt = (inputs) => {
  const tx = new btc.Transaction({ disableScriptCheck: true, allowUnknownInputs: true, allowUnknownOutputs: true });
  inputs.forEach((input, index) => tx.addInput({ txid: input.txid ?? txidFor(index), index: 0, ...input.fields }));
  tx.addOutput({ script: DEST, amount: 1_000n });
  return tx.toPSBT();
};

const loadWallet = async (sources) => {
  const app = await loadAppFunctions(
    ["hodlPsbtSignerAuditPath", "hodlPsbtSignerAuditDerivedScript", "hodlPsbtSignerAuditWallet"],
    { stubs: {
      hodlSignerReportSources: (target) => { target.push(...sources); return target; },
      hodlHash160: hash160,
      hodlHex: hex,
      hodlSha256: sha256,
      p2pkhScript,
      p2shScript,
      p2trKeyScript,
      p2wpkhScript,
      Uint8Array,
    } },
  );
  return app.hodlPsbtSignerAuditWallet([]);
};

const auditInputs = (wallet, psbt) => {
  const doc = psbtInspectDoc(psbt);
  return auditSigner(doc, doc, { wallet, checkInputs: true });
};
const inputFindings = (report) => report.findings
  .filter((finding) => finding.code.startsWith("INPUT_"))
  .map((finding) => [finding.code, finding.severity, finding.index]);

test("fixture: the published addresses decode to the expected script types", () => {
  assert.match(hex.encode(publishedScript(PUBLISHED.p2wpkh)), /^0014[0-9a-f]{40}$/);
  assert.match(hex.encode(publishedScript(PUBLISHED.p2tr)), /^5120[0-9a-f]{64}$/);
  assert.match(hex.encode(publishedScript(PUBLISHED.p2sh)), /^a914[0-9a-f]{40}87$/);
  assert.match(hex.encode(publishedScript(PUBLISHED.p2pkh)), /^76a914[0-9a-f]{40}88ac$/);
  const root = publishedRoot();
  try {
    assert.equal(root.fingerprint.toString(16).padStart(8, "0"), "73c5da0a", "the mnemonic's published master fingerprint");
  } finally {
    root.wipePrivateData();
  }
});

test("inputs at the published BIP-84, BIP-86, BIP-49 and BIP-44 paths match the loaded key", async () => {
  const root = publishedRoot();
  let wallet;
  try {
    wallet = await loadWallet([{ node: root }]);
    const legacy = prevTx(publishedScript(PUBLISHED.p2pkh));
    const psbt = buildPsbt([
      { fields: inputFields(root, "p2wpkh", PUBLISHED.p2wpkh.path, { script: publishedScript(PUBLISHED.p2wpkh) }) },
      { fields: inputFields(root, "p2tr", PUBLISHED.p2tr.path, { script: publishedScript(PUBLISHED.p2tr) }) },
      { fields: inputFields(root, "p2sh", PUBLISHED.p2sh.path, { script: publishedScript(PUBLISHED.p2sh) }) },
      { txid: legacy.txid, fields: { ...inputFields(root, "p2pkh", PUBLISHED.p2pkh.path, { utxo: "none" }), nonWitnessUtxo: legacy.bytes } },
    ]);
    const report = auditInputs(wallet, psbt);
    assert.deepEqual(inputFindings(report), [
      ["INPUT_VERIFIED", "info", 0],
      ["INPUT_VERIFIED", "info", 1],
      ["INPUT_VERIFIED", "info", 2],
      ["INPUT_VERIFIED", "info", 3],
    ]);
    assert.equal(report.findings[0].evidence.scriptPubKey, hex.encode(publishedScript(PUBLISHED.p2wpkh)));
    assert.equal(report.checks.walletInputs, "verified");
    assert.equal(report.verdict, "pass");
  } finally {
    wallet?.dispose();
    root.wipePrivateData();
  }
});

test("a swapped script, a wrong claimed path and another script form of the key are never a match", async () => {
  const root = publishedRoot();
  let wallet;
  try {
    wallet = await loadWallet([{ node: root }]);

    // The record names m/84'/0'/0'/0/0, but the UTXO pays the published
    // m/84'/0'/0'/0/1 address: a different key's script.
    const swapped = auditInputs(wallet, buildPsbt([
      { fields: inputFields(root, "p2wpkh", PUBLISHED.p2wpkh.path, { script: publishedScript(PUBLISHED.p2wpkhNext) }) },
    ]));
    assert.deepEqual(inputFindings(swapped), [["INPUT_NOT_FROM_WALLET", "critical", 0]]);
    assert.equal(swapped.checks.walletInputs, "not_from_wallet");
    assert.equal(swapped.verdict, "fail");

    // The record claims m/84'/0'/0'/0/1, but the UTXO is the /0/0 script.
    const wrongPath = auditInputs(wallet, buildPsbt([
      { fields: inputFields(root, "p2wpkh", PUBLISHED.p2wpkhNext.path, { script: publishedScript(PUBLISHED.p2wpkh) }) },
    ]));
    assert.deepEqual(inputFindings(wrongPath), [["INPUT_NOT_FROM_WALLET", "critical", 0]]);
    assert.equal(wrongPath.verdict, "fail");

    // The record names the genuine BIP-84 key, but the UTXO is that same
    // key's P2PKH script (built here with Node's hashes): not the script the
    // claimed path derives, so it is not verified, exactly as #1670 treats
    // another script form of the loaded key on a change output.
    const pub = recordKey(root, PUBLISHED.p2wpkh.path);
    const p2pkhOfSameKey = Uint8Array.from(Buffer.concat([Buffer.from("76a914", "hex"), nodeHash160(pub), Buffer.from("88ac", "hex")]));
    const wrongType = auditInputs(wallet, buildPsbt([
      { fields: inputFields(root, "p2wpkh", PUBLISHED.p2wpkh.path, { script: p2pkhOfSameKey }) },
    ]));
    assert.deepEqual(inputFindings(wrongType), [["INPUT_UNVERIFIED", "warning", 0]]);
    assert.equal(wrongType.findings.find((finding) => finding.code === "INPUT_UNVERIFIED").evidence.reason, "derivation");
    assert.equal(wrongType.checks.walletInputs, "unverified");
  } finally {
    wallet?.dispose();
    root.wipePrivateData();
  }
});

test("a foreign fingerprint, a missing UTXO and a txid-mismatched non-witness UTXO are not checked", async () => {
  const root = publishedRoot();
  let wallet;
  try {
    wallet = await loadWallet([{ node: root }]);
    const genuine = publishedScript(PUBLISHED.p2wpkh);

    const foreign = auditInputs(wallet, buildPsbt([
      { fields: inputFields(root, "p2wpkh", PUBLISHED.p2wpkh.path, { script: genuine, fingerprint: 0x12345678 }) },
    ]));
    assert.deepEqual(inputFindings(foreign), [["INPUT_NOT_CLAIMED", "info", 0]]);
    assert.equal(foreign.checks.walletInputs, "none_claimed");

    const missing = auditInputs(wallet, buildPsbt([
      { fields: inputFields(root, "p2wpkh", PUBLISHED.p2wpkh.path, { utxo: "none" }) },
    ]));
    assert.deepEqual(inputFindings(missing), [["INPUT_UNVERIFIED", "warning", 0]]);
    assert.equal(missing.findings.find((finding) => finding.code === "INPUT_UNVERIFIED").evidence.reason, "no_utxo");
    assert.equal(missing.checks.walletInputs, "unverified");

    // The embedded previous transaction pays the genuine script, but the
    // input spends a different txid: the inspector withholds its prevout,
    // and the audit must not fall back to the embedded output.
    const prev = prevTx(genuine);
    const honest = buildPsbt([
      { txid: prev.txid, fields: { ...inputFields(root, "p2wpkh", PUBLISHED.p2wpkh.path, { utxo: "none" }), nonWitnessUtxo: prev.bytes } },
    ]);
    assert.deepEqual(inputFindings(auditInputs(wallet, honest)), [["INPUT_VERIFIED", "info", 0]], "fixture: the matching txid verifies");
    const wireTxid = Buffer.from(prev.txid, "hex").reverse();
    const at = Buffer.from(honest).indexOf(wireTxid);
    assert.ok(at > 0, "fixture: the unsigned transaction carries the prevout txid");
    const mismatched = Uint8Array.from(honest);
    mismatched[at] ^= 0x01;
    const doc = psbtInspectDoc(mismatched);
    const nonWitness = doc.inputs[0].find((pair) => pair.name === "PSBT_IN_NON_WITNESS_UTXO");
    assert.ok(nonWitness?.decoded && nonWitness.decoded.prevout === undefined, "fixture: the inspector withholds the mismatched prevout");
    const report = auditSigner(doc, doc, { wallet, checkInputs: true });
    assert.deepEqual(inputFindings(report), [["INPUT_UNVERIFIED", "warning", 0]]);
    assert.equal(report.findings.find((finding) => finding.code === "INPUT_UNVERIFIED").evidence.reason, "no_utxo");
  } finally {
    wallet?.dispose();
    root.wipePrivateData();
  }
});

// Insert one raw key-value pair at the start of input 0's map: the global
// map is walked by its compact-size lengths, all under 0xfd here.
const withInput0Pair = (psbt, key, value) => {
  let at = 5;
  for (;;) {
    const keyLength = psbt[at];
    assert.ok(keyLength < 0xfd, "fixture: one-byte key length");
    at += 1;
    if (keyLength === 0) break;
    at += keyLength;
    assert.ok(psbt[at] < 0xfd, "fixture: one-byte value length");
    at += 1 + psbt[at];
  }
  const pair = Uint8Array.from([key.length, ...key, value.length, ...value]);
  return Uint8Array.from([...psbt.subarray(0, at), ...pair, ...psbt.subarray(at)]);
};

test("a verified input requires both UTXO declarations to agree on the exact script and amount", async () => {
  const root = publishedRoot();
  let wallet;
  try {
    wallet = await loadWallet([{ node: root }]);
    const claimed = publishedScript(PUBLISHED.p2wpkh);
    // prevTx always pays 100,000 sats. Change just the low byte in the
    // witness amount to test a one-satoshi disagreement independently.
    for (const [recipient, lowByte, agrees] of [
      [PUBLISHED.p2wpkh, 0xa0, true],
      [PUBLISHED.p2wpkh, 0xa1, false],
      [PUBLISHED.p2wpkhNext, 0xa0, false],
    ]) {
      const prev = prevTx(publishedScript(recipient));
      const base = buildPsbt([
        { txid: prev.txid, fields: { ...inputFields(root, "p2wpkh", PUBLISHED.p2wpkh.path, { utxo: "none" }), nonWitnessUtxo: prev.bytes } },
      ]);
      const witnessUtxo = Uint8Array.from([lowByte, 0x86, 0x01, 0, 0, 0, 0, 0, claimed.length, ...claimed]);
      const doc = psbtInspectDoc(withInput0Pair(base, [0x01], witnessUtxo));
      const pairs = doc.inputs[0];
      assert.equal(pairs.find((p) => p.name === "PSBT_IN_WITNESS_UTXO").decoded.scriptPubKey, hex.encode(claimed));
      assert.equal(pairs.find((p) => p.name === "PSBT_IN_NON_WITNESS_UTXO").decoded.prevout.scriptPubKey, hex.encode(publishedScript(recipient)));
      assert.equal(doc.problems.some((p) => p.code === "utxo_claim_conflict"), !agrees);
      const report = auditSigner(doc, doc, { wallet, checkInputs: true });
      if (agrees) {
        assert.deepEqual(inputFindings(report), [["INPUT_VERIFIED", "info", 0]]);
        assert.equal(report.checks.walletInputs, "verified");
        continue;
      }
      assert.deepEqual(inputFindings(report), [["INPUT_UNVERIFIED", "critical", 0]]);
      assert.equal(report.findings.find((f) => f.code === "INPUT_UNVERIFIED").evidence.reason, "utxo_conflict");
      assert.equal(report.checks.walletInputs, "unverified");
      assert.equal(report.verdict, "fail");
      assert.ok(psbtSignerAuditHtml(report, doc, doc, "mainnet").includes('data-audit-tier="fail"'));
    }
  } finally {
    wallet?.dispose();
    root.wipePrivateData();
  }
});

test("a mismatch identifies the failing path regardless of derivation record order", async () => {
  const root = publishedRoot();
  let wallet;
  try {
    wallet = await loadWallet([{ node: root }]);
    const script = publishedScript(PUBLISHED.p2wpkh);
    const fields = inputFields(root, "p2wpkh", PUBLISHED.p2wpkh.path, { script });
    fields.bip32Derivation.push(...inputFields(root, "p2wpkh", PUBLISHED.p2wpkhNext.path, { script }).bip32Derivation);
    const doc = psbtInspectDoc(buildPsbt([{ fields }]));
    for (const pairs of [doc.inputs[0], [...doc.inputs[0]].reverse()]) {
      const ordered = { ...doc, inputs: [pairs] };
      const report = auditSigner(ordered, ordered, { wallet, checkInputs: true });
      assert.deepEqual(inputFindings(report), [["INPUT_NOT_FROM_WALLET", "critical", 0]]);
      const evidence = report.findings.find((f) => f.code === "INPUT_NOT_FROM_WALLET").evidence;
      assert.equal(evidence.path, PUBLISHED.p2wpkhNext.path);
      assert.equal(evidence.fingerprint, "73c5da0a");
    }
  } finally {
    wallet?.dispose();
    root.wipePrivateData();
  }
});

test("verified inputs beside inputs the loaded key does not claim read as partly checked, never verified", async () => {
  const root = publishedRoot();
  let wallet;
  try {
    wallet = await loadWallet([{ node: root }]);
    const report = auditInputs(wallet, buildPsbt([
      { fields: inputFields(root, "p2wpkh", PUBLISHED.p2wpkh.path, { script: publishedScript(PUBLISHED.p2wpkh) }) },
      { fields: inputFields(root, "p2wpkh", PUBLISHED.p2wpkhNext.path, { script: publishedScript(PUBLISHED.p2wpkhNext), fingerprint: 0x12345678 }) },
      { fields: { witnessUtxo: { script: publishedScript(PUBLISHED.p2tr), amount: 100_000n } } },
    ]));
    assert.deepEqual(inputFindings(report), [
      ["INPUT_VERIFIED", "info", 0],
      ["INPUT_NOT_CLAIMED", "info", 1],
      ["INPUT_NOT_CLAIMED", "info", 2],
    ]);
    assert.equal(report.findings.find((finding) => finding.code === "INPUT_NOT_CLAIMED").evidence.foreignFingerprint, "12345678");
    assert.equal(report.checks.walletInputs, "partly_checked");
    const html = psbtSignerAuditHtml(report, null, null, "mainnet");
    assert.ok(!html.includes('data-audit-check="walletInputs" data-audit-tone="ok"'));
  } finally {
    wallet?.dispose();
    root.wipePrivateData();
  }
});

test("an own-claimed input spending a script form the app cannot check is critical, never a match", async () => {
  const root = publishedRoot();
  let wallet;
  try {
    wallet = await loadWallet([{ node: root }]);
    // A P2WSH UTXO of a 2-of-2 multisig, built with Node's SHA-256, claimed
    // at the genuine BIP-84 path: no witness script, then one that does not
    // hash to the program, then the matching one (which the single-key
    // check cannot vouch for).
    const pub = Buffer.from(recordKey(root, PUBLISHED.p2wpkh.path));
    const other = Buffer.from(recordKey(root, PUBLISHED.p2wpkhNext.path));
    const multisig = Buffer.concat([Buffer.from([0x52, 0x21]), pub, Buffer.from([0x21]), other, Buffer.from([0x52, 0xae])]);
    const p2wsh = Uint8Array.from(Buffer.concat([Buffer.from([0x00, 0x20]), createHash("sha256").update(multisig).digest()]));
    const reasons = [];
    for (const witnessScript of [undefined, Uint8Array.of(0x51), Uint8Array.from(multisig)]) {
      const fields = inputFields(root, "p2wpkh", PUBLISHED.p2wpkh.path, { script: p2wsh });
      if (witnessScript) fields.witnessScript = witnessScript;
      const report = auditInputs(wallet, buildPsbt([{ fields }]));
      assert.deepEqual(inputFindings(report), [["INPUT_UNCHECKED_SCRIPT", "critical", 0]]);
      assert.equal(report.checks.walletInputs, "unchecked_script");
      assert.equal(report.verdict, "fail");
      reasons.push(report.findings.find((finding) => finding.code === "INPUT_UNCHECKED_SCRIPT").evidence.reason);
    }
    assert.deepEqual(reasons, ["scriptMissing", "scriptUnmatched", "uncheckedScript"]);

    // A Taproot input on the loaded key's own BIP-86 internal key that
    // declares a script tree (PSBT_IN_TAP_MERKLE_ROOT) and spends an output
    // key other than the BIP-86 key-path tweak.
    const fields = inputFields(root, "p2tr", PUBLISHED.p2tr.path, { script: hex.decode("5120" + "11".repeat(32)) });
    fields.tapMerkleRoot = new Uint8Array(32).fill(0x22);
    const tree = auditInputs(wallet, buildPsbt([{ fields }]));
    assert.deepEqual(inputFindings(tree), [["INPUT_UNCHECKED_SCRIPT", "critical", 0]]);
    assert.equal(tree.findings.find((finding) => finding.code === "INPUT_UNCHECKED_SCRIPT").evidence.reason, "taprootTree");
  } finally {
    wallet?.dispose();
    root.wipePrivateData();
  }
});

test("a hardened step under a watch-only master is never a match", async () => {
  const root = publishedRoot();
  const watchOnly = HDKey.fromExtendedKey(root.publicExtendedKey);
  let wallet;
  try {
    assert.equal(watchOnly.hasPrivateKey, false, "fixture: the master is watch-only");
    wallet = await loadWallet([{ node: watchOnly }]);
    const report = auditInputs(wallet, buildPsbt([
      { fields: inputFields(root, "p2wpkh", PUBLISHED.p2wpkh.path, { script: publishedScript(PUBLISHED.p2wpkh) }) },
    ]));
    assert.deepEqual(inputFindings(report), [["INPUT_UNVERIFIED", "warning", 0]]);
    assert.equal(report.checks.walletInputs, "unverified");
  } finally {
    wallet?.dispose();
    root.wipePrivateData();
  }
});

test("inputs share the per-PSBT 2000-unit derivation budget and fail closed once it runs out", async () => {
  const root = publishedRoot();
  let wallet;
  try {
    // 700 genuine BIP-84 receive inputs. Expected scripts are built with
    // Node's hashes from each record key.
    const inputs = [];
    for (let index = 0; index < 700; index++) {
      const path = `m/84'/0'/0'/0/${index}`;
      const script = Uint8Array.from(Buffer.concat([Buffer.from([0x00, 0x14]), nodeHash160(recordKey(root, path))]));
      inputs.push({ fields: inputFields(root, "p2wpkh", path, { script }) });
    }
    wallet = await loadWallet([{ node: root }]);
    const report = auditInputs(wallet, buildPsbt(inputs));
    // The first input costs seven units (one call, five derivations, one
    // candidate set) and each later new leaf three, so 665 inputs use 1999
    // units and the next cannot start.
    const found = inputFindings(report);
    assert.equal(found.length, 700);
    const verified = found.filter(([code]) => code === "INPUT_VERIFIED");
    assert.equal(verified.length, 665);
    assert.deepEqual(verified.map(([, , index]) => index), Array.from({ length: 665 }, (_, index) => index));
    const exhausted = report.findings.filter((finding) => finding.code === "INPUT_UNVERIFIED");
    assert.equal(exhausted.length, 35);
    assert.ok(exhausted.every((finding) => finding.severity === "critical" && finding.evidence.reason === "exhausted"));
    assert.equal(report.checks.walletInputs, "unverified");
    assert.equal(report.verdict, "fail");
  } finally {
    wallet?.dispose();
    root.wipePrivateData();
  }
});

test("without checkInputs, or without a deriving wallet, inputs are not checked", async () => {
  const root = publishedRoot();
  let wallet;
  try {
    wallet = await loadWallet([{ node: root }]);
    const doc = psbtInspectDoc(buildPsbt([
      { fields: inputFields(root, "p2wpkh", PUBLISHED.p2wpkh.path, { script: publishedScript(PUBLISHED.p2wpkhNext) }) },
    ]));
    for (const options of [{ wallet }, { checkInputs: true }, { wallet: { fingerprints: [wallet.fingerprints[0]] }, checkInputs: true }]) {
      const report = auditSigner(doc, doc, options);
      assert.deepEqual(inputFindings(report), []);
      assert.equal(report.checks.walletInputs, "not_checked");
    }
  } finally {
    wallet?.dispose();
    root.wipePrivateData();
  }
});

test("the view never paints a mismatched or unchecked input as a pass", async () => {
  const root = publishedRoot();
  let wallet;
  try {
    wallet = await loadWallet([{ node: root }]);
    const render = (fields) => {
      const doc = psbtInspectDoc(buildPsbt([{ fields }]));
      const report = auditSigner(doc, doc, { wallet, checkInputs: true });
      return { report, html: psbtSignerAuditHtml(report, doc, doc, "mainnet") };
    };
    const genuine = render(inputFields(root, "p2wpkh", PUBLISHED.p2wpkh.path, { script: publishedScript(PUBLISHED.p2wpkh) }));
    assert.ok(genuine.html.includes('data-audit-code="INPUT_VERIFIED"'));
    assert.ok(genuine.html.includes('data-audit-check="walletInputs" data-audit-tone="ok"'));

    const swapped = render(inputFields(root, "p2wpkh", PUBLISHED.p2wpkh.path, { script: publishedScript(PUBLISHED.p2wpkhNext) }));
    assert.ok(swapped.html.includes('data-audit-tier="fail"'));
    assert.ok(swapped.html.includes('data-audit-code="INPUT_NOT_FROM_WALLET"'));
    assert.ok(swapped.html.includes('data-audit-check="walletInputs" data-audit-tone="bad"'));

    for (const fields of [
      inputFields(root, "p2wpkh", PUBLISHED.p2wpkh.path, { utxo: "none" }),
      inputFields(root, "p2wpkh", PUBLISHED.p2wpkh.path, { script: publishedScript(PUBLISHED.p2wpkh), fingerprint: 0x12345678 }),
    ]) {
      const { html } = render(fields);
      assert.ok(!html.includes('data-audit-code="INPUT_VERIFIED"'));
      assert.ok(!html.includes('data-audit-check="walletInputs" data-audit-tone="ok"'));
    }
  } finally {
    wallet?.dispose();
    root.wipePrivateData();
  }
});
