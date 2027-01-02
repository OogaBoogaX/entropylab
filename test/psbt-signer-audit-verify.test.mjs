// Differential tests for the PSBT Signer Audit's signature verification
// (src/js/psbt-signer-audit-verify.js). Fixtures are built and signed with
// @scure/btc-signer and @noble/curves — independent implementations, the
// same convention as test/sighash-differential-fuzz.test.mjs — so the
// expected verdicts (a genuine signature verifies, a flipped byte cannot,
// a missing UTXO claim or an exhausted budget fails closed) never come
// from the code under test. Run with `npm test`.
import { createHash } from "node:crypto";
import { runInNewContext } from "node:vm";
import { verifyBip322 } from "../src/js/bip322.js";
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import * as btc from "@scure/btc-signer";
import { bech32, bech32m } from "@scure/base";
import { secp256k1 as nobleSecp256k1, schnorr as nobleSchnorr } from "@noble/curves/secp256k1.js";
import { sha256 as hodlSha256, hash160 as hodlHash160 } from "../src/js/hashes.js";
import { hex as hodlHex } from "../src/js/coders.js";
import { secp256k1, secp256k1Ready } from "../src/js/secp256k1.js";
import { psbtInspectDoc, psbtWasmReady } from "../src/js/psbt-wasm.js";
import { auditSigner } from "../src/js/psbt-signer-audit.js";
import { psbtSignerAuditVerification, psbtSegwitV0Context, SIGNER_AUDIT_MAX_SIGNATURE_CHECKS, SIGNER_AUDIT_MAX_DIGEST_BYTES, psbtTaprootVerification } from "../src/js/psbt-signer-audit-verify.js";

await Promise.all([secp256k1Ready, psbtWasmReady]);

const hex = (text) => hodlHex.decode(text);
const hexOf = (bytes) => hodlHex.encode(bytes);
// The output script of a scure payment object, across its field naming.
const spkOf = (payment) => payment.scriptPubKey ?? payment.script;

const concat = (...parts) => {
  const out = new Uint8Array(parts.reduce((sum, p) => sum + p.length, 0));
  let at = 0;
  for (const p of parts) { out.set(p, at); at += p.length; }
  return out;
};
const u32le = (n) => { const out = new Uint8Array(4); new DataView(out.buffer).setUint32(0, n >>> 0, true); return out; };
const u64le = (v) => { const out = new Uint8Array(8); new DataView(out.buffer).setBigUint64(0, v, true); return out; };
// BIP-341 tagged hash, from the specification (not the code under test).
const taggedHash = (tag, ...messages) => {
  const tagHash = hodlSha256(new TextEncoder().encode(tag));
  return hodlSha256(concat(tagHash, tagHash, ...messages));
};
const leafHashOf = (script, version = 0xc0) => taggedHash("TapLeaf", Uint8Array.of(version), Uint8Array.of(script.length), script);

// A witness stack in its PSBT field form (CompactSize count, then each
// item length-prefixed), built by hand so the fixture does not depend on the
// code under test.
const serializeWitness = (items) => concat(
  Uint8Array.of(items.length),
  ...items.flatMap((item) => [Uint8Array.of(item.length), item]),
);
const finalWitnessStack = (value) => {
  const items = [];
  let at = 1;
  for (let left = value[0]; left > 0; left--) {
    const size = value[at++];
    items.push(value.subarray(at, at + size));
    at += size;
  }
  return items;
};

const PRIV = hex("01".repeat(32));
const PUB = nobleSecp256k1.getPublicKey(PRIV, true);
// A known output script: @scure/btc-signer 2.x refuses unknown output
// scripts unless allowUnknownOutputs is set. The destination is not what
// these fixtures exercise, so the fixture key's own P2WPKH script is as
// neutral.
const DEST = spkOf(btc.p2wpkh(PUB));
// @scure/btc-signer 2.x keyMap shape: an array of [pubkey, { fingerprint, path }]
// pairs (fingerprint a u32, path u32 indexes), not bitcoinjs-style objects.
const DERIVATION = [[PUB, { fingerprint: 0x12345678, path: [0x80000054, 0x80000000, 0x80000000, 0, 0] }]];

const indexOfSubarray = (haystack, needle) => {
  for (let i = 0; i + needle.length <= haystack.length; i++) {
    let match = true;
    for (let j = 0; j < needle.length; j++) if (haystack[i + j] !== needle[j]) { match = false; break; }
    if (match) return i;
  }
  return -1;
};
// One byte flipped inside the signature's bytes in the serialized PSBT:
// the encoding stays well-formed, so verification runs and fails.
const withFlippedSignatureByte = (psbtBytes, doc, name) => {
  const pair = doc.inputs[0].find((p) => p.name === name);
  const sig = hex(pair.value);
  const at = indexOfSubarray(psbtBytes, sig);
  assert.ok(at >= 0, "fixture: the signature appears in the PSBT bytes");
  const flipped = psbtBytes.slice();
  flipped[at + 10] ^= 1;
  return flipped;
};

const segwitFixture = () => {
  const tx = new btc.Transaction();
  tx.addInput({ txid: "11".repeat(32), index: 0, witnessUtxo: { script: spkOf(btc.p2wpkh(PUB)), amount: 100_000n } });
  tx.updateInput(0, { bip32Derivation: DERIVATION });
  tx.addOutput({ script: DEST, amount: 90_000n });
  const before = tx.toPSBT();
  tx.sign(PRIV);
  return { before, after: tx.toPSBT() };
};

const wrappedFixture = () => {
  const redeem = spkOf(btc.p2wpkh(PUB));
  const tx = new btc.Transaction();
  tx.addInput({
    txid: "44".repeat(32),
    index: 0,
    redeemScript: redeem,
    witnessUtxo: { script: spkOf(btc.p2sh(btc.p2wpkh(PUB))), amount: 100_000n },
  });
  tx.updateInput(0, { bip32Derivation: DERIVATION });
  tx.addOutput({ script: DEST, amount: 90_000n });
  const before = tx.toPSBT();
  tx.sign(PRIV);
  return { before, after: tx.toPSBT() };
};

// The previous transaction paying the fixture key's P2PKH output,
// serialized by hand: it is fixture data (the UTXO being spent), not the
// code under test.
const legacyPrevTx = () => {
  const script = spkOf(btc.p2pkh(PUB));
  const bytes = concat(
    u32le(2), Uint8Array.of(1),
    hex("99".repeat(32)), u32le(0), Uint8Array.of(1, 0x51), u32le(0xffffffff),
    Uint8Array.of(1), u64le(100_000n), Uint8Array.of(script.length), script,
    u32le(0),
  );
  const txid = hexOf(hodlSha256(hodlSha256(bytes)).slice().reverse());
  return { bytes, txid };
};
const legacyFixture = () => {
  const prev = legacyPrevTx();
  const tx = new btc.Transaction();
  tx.addInput({ txid: prev.txid, index: 0, nonWitnessUtxo: prev.bytes });
  tx.updateInput(0, { bip32Derivation: DERIVATION });
  tx.addOutput({ script: DEST, amount: 90_000n });
  const before = tx.toPSBT();
  tx.sign(PRIV);
  return { before, after: tx.toPSBT() };
};

// Finalizing moves the signatures from the partial records into
// PSBT_IN_FINAL_SCRIPTSIG / PSBT_IN_FINAL_SCRIPTWITNESS. That is the common
// success shape a signer returns, so the audit must verify it too or every
// correctly signed result reads as a failure.
const finalize = (tx) => {
  tx.finalize();
  return tx.toPSBT();
};
const finalSegwitFixture = () => {
  const tx = new btc.Transaction();
  tx.addInput({ txid: "55".repeat(32), index: 0, witnessUtxo: { script: spkOf(btc.p2wpkh(PUB)), amount: 100_000n } });
  tx.addOutput({ script: DEST, amount: 90_000n });
  const before = tx.toPSBT();
  tx.sign(PRIV);
  return { before, after: finalize(tx) };
};
const finalWrappedFixture = () => {
  const redeem = spkOf(btc.p2wpkh(PUB));
  const tx = new btc.Transaction();
  tx.addInput({
    txid: "66".repeat(32), index: 0,
    redeemScript: redeem,
    witnessUtxo: { script: spkOf(btc.p2sh(btc.p2wpkh(PUB))), amount: 100_000n },
  });
  tx.addOutput({ script: DEST, amount: 90_000n });
  const before = tx.toPSBT();
  tx.sign(PRIV);
  return { before, after: finalize(tx) };
};
const finalP2wshFixture = () => {
  const tx = new btc.Transaction();
  const witnessScript = spkOf(btc.p2pk(PUB));
  tx.addInput({
    txid: "88".repeat(32), index: 0,
    witnessScript,
    witnessUtxo: { script: spkOf(btc.p2wsh(btc.p2pk(PUB))), amount: 100_000n },
  });
  tx.addOutput({ script: DEST, amount: 90_000n });
  const before = tx.toPSBT();
  tx.sign(PRIV);
  return { before, after: finalize(tx) };
};
const MULTI_PRIV = [hex("06".repeat(32)), hex("07".repeat(32))];
const MULTI_PUB = MULTI_PRIV.map((key) => nobleSecp256k1.getPublicKey(key, true));
const finalLegacyMultisigFixture = () => {
  const redeem = spkOf(btc.p2ms(2, MULTI_PUB));
  // A legacy spend may rest on the witness UTXO when told so; the fixture
  // keeps the PSBT shape simple.
  const tx = new btc.Transaction({ allowLegacyWitnessUtxo: true });
  tx.addInput({ txid: "99".repeat(32), index: 0, redeemScript: redeem, witnessUtxo: { script: spkOf(btc.p2sh(btc.p2ms(2, MULTI_PUB))), amount: 100_000n } });
  tx.addOutput({ script: DEST, amount: 90_000n });
  const before = tx.toPSBT();
  for (const key of MULTI_PRIV) tx.signIdx(key, 0);
  return { before, after: finalize(tx) };
};
const finalLegacyFixture = () => {
  const prev = legacyPrevTx();
  const tx = new btc.Transaction();
  tx.addInput({ txid: prev.txid, index: 0, nonWitnessUtxo: prev.bytes });
  tx.addOutput({ script: DEST, amount: 90_000n });
  const before = tx.toPSBT();
  tx.sign(PRIV);
  return { before, after: finalize(tx) };
};
const finalTaprootKeyFixture = () => {
  const tx = new btc.Transaction();
  tx.addInput({
    txid: "77".repeat(32), index: 0,
    witnessUtxo: { script: spkOf(btc.p2tr(TAP_INTERNAL)), amount: 50_000n },
    tapInternalKey: TAP_INTERNAL,
  });
  tx.addOutput({ script: DEST, amount: 40_000n });
  const before = tx.toPSBT();
  tx.sign(TAP_PRIV);
  return { before, after: finalize(tx) };
};

const TAP_PRIV = hex("03".repeat(32));
const TAP_INTERNAL = nobleSchnorr.getPublicKey(TAP_PRIV);
// scure signs the key path with BIP-340 (noble's schnorr, deterministic:
// aux_rand defaults to 32 zero bytes), so this is a real BIP-340 signature
// verified through the WASM facade.
const taprootKeyFixture = () => {
  const tx = new btc.Transaction();
  tx.addInput({
    txid: "22".repeat(32),
    index: 0,
    witnessUtxo: { script: spkOf(btc.p2tr(TAP_INTERNAL)), amount: 50_000n },
    tapInternalKey: TAP_INTERNAL,
  });
  tx.addOutput({ script: DEST, amount: 40_000n });
  const before = tx.toPSBT();
  tx.sign(TAP_PRIV);
  return { before, after: tx.toPSBT() };
};

const LEAF_PRIV = hex("04".repeat(32));
const LEAF_XONLY = nobleSchnorr.getPublicKey(LEAF_PRIV);
const LEAF_SCRIPT = Uint8Array.of(0x20, ...LEAF_XONLY, 0xac); // <xonly> OP_CHECKSIG
const taprootScriptFixture = () => {
  // A lone leaf is passed as the leaf itself; in scure's TaprootScriptTree an
  // array is a branch and must have two children.
  const payment = btc.p2tr(TAP_INTERNAL, { script: LEAF_SCRIPT, leafVersion: 0xc0 });
  assert.ok(payment.tapLeafScript?.length, "fixture: scure exposes the leaf's control block");
  const tx = new btc.Transaction();
  tx.addInput({
    txid: "33".repeat(32),
    index: 0,
    witnessUtxo: { script: spkOf(payment), amount: 50_000n },
    tapInternalKey: TAP_INTERNAL,
    tapLeafScript: payment.tapLeafScript,
  });
  tx.addOutput({ script: DEST, amount: 40_000n });
  const before = tx.toPSBT();
  tx.sign(LEAF_PRIV);
  return { before, after: tx.toPSBT() };
};
const finalTaprootScriptFixture = () => {
  const payment = btc.p2tr(TAP_INTERNAL, { script: LEAF_SCRIPT, leafVersion: 0xc0 });
  const tx = new btc.Transaction();
  tx.addInput({
    txid: "34".repeat(32),
    index: 0,
    witnessUtxo: { script: spkOf(payment), amount: 50_000n },
    tapInternalKey: TAP_INTERNAL,
    tapLeafScript: payment.tapLeafScript,
  });
  tx.addOutput({ script: DEST, amount: 40_000n });
  const before = tx.toPSBT();
  tx.sign(LEAF_PRIV);
  return { before, after: finalize(tx) };
};

const FINAL_MULTI_PRIV = [hex("06".repeat(32)), hex("07".repeat(32)), hex("08".repeat(32))];
const FINAL_MULTI_PUB = FINAL_MULTI_PRIV.map((key) => nobleSecp256k1.getPublicKey(key, true));
const finalSegwitMultisigFixture = (wrapped = false) => {
  const multisig = btc.p2ms(2, FINAL_MULTI_PUB);
  const script = spkOf(multisig);
  const program = spkOf(btc.p2wsh(multisig));
  const tx = new btc.Transaction();
  tx.addInput({
    txid: (wrapped ? "8a" : "89").repeat(32), index: 0,
    ...(wrapped ? { redeemScript: program } : {}),
    witnessScript: script,
    witnessUtxo: { script: wrapped ? spkOf(btc.p2sh(btc.p2wsh(multisig))) : program, amount: 100_000n },
  });
  tx.addOutput({ script: DEST, amount: 90_000n });
  const before = tx.toPSBT();
  for (const key of FINAL_MULTI_PRIV.slice(0, 2)) tx.signIdx(key, 0);
  return { before, after: finalize(tx) };
};

// A malformed CHECKMULTISIG says OP_3 but supplies only two keys. Scure
// still provides the independent BIP-143 preimage; the final field is then
// assembled explicitly because no finalizer should accept this script.
const mismatchedMultisigFixture = () => {
  const secondPriv = hex("05".repeat(32));
  const secondPub = nobleSecp256k1.getPublicKey(secondPriv, true);
  const script = concat(Uint8Array.of(0x52, 0x21), PUB, Uint8Array.of(0x21), secondPub, Uint8Array.of(0x53, 0xae));
  const spk = concat(Uint8Array.of(0x00, 0x20), hodlSha256(script));
  const tx = new btc.Transaction(SCURE_ANY);
  tx.addInput({ txid: "8b".repeat(32), index: 0, witnessUtxo: { script: spk, amount: 100_000n }, witnessScript: script });
  tx.addOutput({ script: DEST, amount: 90_000n });
  const before = tx.toPSBT();
  const digest = tx.preimageWitnessV0(0, script, btc.SigHash.ALL, 100_000n);
  const signatures = [PRIV, secondPriv].map((key) => concat(nobleSecp256k1.sign(digest, key, { prehash: false, format: "der" }), Uint8Array.of(0x01)));
  tx.updateInput(0, { finalScriptWitness: [new Uint8Array(), ...signatures, script] }, true);
  return { before, after: tx.toPSBT() };
};

// Sixteen keys make this otherwise standard CHECKMULTISIG redeem script 547
// bytes. Scure supplies the independent legacy digest and noble the valid
// signatures; the final field is explicit because P2SH finalizers reject the
// 520-byte consensus stack-element limit this fixture deliberately exceeds.
const oversizedLegacyMultisigFixture = () => {
  const keys = Array.from({ length: 16 }, (_, i) => new Uint8Array(32).fill(i + 1));
  const pubs = keys.map((key) => nobleSecp256k1.getPublicKey(key, true));
  const script = concat(Uint8Array.of(0x60), ...pubs.map((pub) => concat(Uint8Array.of(0x21), pub)), Uint8Array.of(0x60, 0xae));
  assert.equal(script.length, 547, "fixture: the redeem stack element exceeds 520 bytes");
  const spk = concat(Uint8Array.of(0xa9, 0x14), hodlHash160(script), Uint8Array.of(0x87));
  const tx = new btc.Transaction({ allowLegacyWitnessUtxo: true });
  tx.addInput({ txid: "8c".repeat(32), index: 0, redeemScript: script, witnessUtxo: { script: spk, amount: 100_000n } });
  tx.addOutput({ script: DEST, amount: 90_000n });
  const before = tx.toPSBT();
  const digest = tx.preimageLegacy(0, script, btc.SigHash.ALL);
  const push = (item) => concat(item.length <= 0x4b ? Uint8Array.of(item.length)
    : item.length <= 0xff ? Uint8Array.of(0x4c, item.length)
      : Uint8Array.of(0x4d, item.length & 0xff, item.length >> 8), item);
  const signatures = keys.map((key) => concat(nobleSecp256k1.sign(digest, key, { prehash: false, format: "der" }), Uint8Array.of(0x01)));
  const finalScriptSig = concat(Uint8Array.of(0), ...signatures.map(push), push(script));
  tx.updateInput(0, { finalScriptSig }, true);
  return { before, after: tx.toPSBT() };
};

test("a correctly signed segwit v0 PSBT verifies and the audit passes with no SIGNATURE_UNVERIFIED", () => {
  const { before, after } = segwitFixture();
  const beforeDoc = psbtInspectDoc(before), afterDoc = psbtInspectDoc(after);
  const verification = psbtSignerAuditVerification(beforeDoc, afterDoc);
  assert.equal(verification.complete, true);
  // The entry names the exact PSBT key it verified: the pair's keydata with
  // its type byte, which is what the engine's Phase F matches on.
  assert.deepEqual(verification.signatures, [{ index: 0, name: "PSBT_IN_PARTIAL_SIG", key: "02" + hexOf(PUB), pubkey: hexOf(PUB), valid: true }]);
  const report = auditSigner(beforeDoc, afterDoc, { verification });
  assert.equal(report.verdict, "pass");
  assert.equal(report.checks.signatures, "valid");
  assert.deepEqual(report.findings.map((f) => [f.code, f.severity]), [["SIGNATURE_ADDED", "info"]]);
});

test("one flipped segwit v0 signature byte is SIGNATURE_INVALID and fails the audit", () => {
  const { before, after } = segwitFixture();
  const beforeDoc = psbtInspectDoc(before), afterDoc = psbtInspectDoc(after);
  const flippedDoc = psbtInspectDoc(withFlippedSignatureByte(after, afterDoc, "PSBT_IN_PARTIAL_SIG"));
  const verification = psbtSignerAuditVerification(beforeDoc, flippedDoc);
  assert.equal(verification.signatures.length, 1);
  assert.equal(verification.signatures[0].valid, false);
  const report = auditSigner(beforeDoc, flippedDoc, { verification });
  assert.equal(report.verdict, "fail");
  assert.equal(report.checks.signatures, "invalid");
  assert.ok(report.findings.some((f) => f.code === "SIGNATURE_INVALID" && f.severity === "critical"));
  assert.ok(!report.findings.some((f) => f.code === "SIGNATURE_UNVERIFIED"));
});

test("a correctly signed wrapped P2SH-P2WPKH PSBT verifies; a flipped byte fails", () => {
  const { before, after } = wrappedFixture();
  const beforeDoc = psbtInspectDoc(before), afterDoc = psbtInspectDoc(after);
  const verification = psbtSignerAuditVerification(beforeDoc, afterDoc);
  assert.deepEqual(verification.signatures, [{ index: 0, name: "PSBT_IN_PARTIAL_SIG", key: "02" + hexOf(PUB), pubkey: hexOf(PUB), valid: true }]);
  const flippedDoc = psbtInspectDoc(withFlippedSignatureByte(after, afterDoc, "PSBT_IN_PARTIAL_SIG"));
  assert.equal(psbtSignerAuditVerification(beforeDoc, flippedDoc).signatures[0].valid, false);
});

test("a correctly signed legacy P2PKH PSBT verifies; a flipped byte fails", () => {
  const { before, after } = legacyFixture();
  const beforeDoc = psbtInspectDoc(before), afterDoc = psbtInspectDoc(after);
  const verification = psbtSignerAuditVerification(beforeDoc, afterDoc);
  assert.deepEqual(verification.signatures, [{ index: 0, name: "PSBT_IN_PARTIAL_SIG", key: "02" + hexOf(PUB), pubkey: hexOf(PUB), valid: true }]);
  const report = auditSigner(beforeDoc, afterDoc, { verification });
  assert.equal(report.verdict, "pass");
  const flippedDoc = psbtInspectDoc(withFlippedSignatureByte(after, afterDoc, "PSBT_IN_PARTIAL_SIG"));
  assert.equal(psbtSignerAuditVerification(beforeDoc, flippedDoc).signatures[0].valid, false);
});

test("a taproot key-path signature verifies through the WASM facade and the audit passes; a flipped one is SIGNATURE_INVALID", () => {
  const { before, after } = taprootKeyFixture();
  const beforeDoc = psbtInspectDoc(before), afterDoc = psbtInspectDoc(after);
  const verification = psbtSignerAuditVerification(beforeDoc, afterDoc);
  assert.equal(verification.complete, true);
  assert.deepEqual(verification.signatures, [{ index: 0, name: "PSBT_IN_TAP_KEY_SIG", key: "13", pubkey: null, valid: true }]);
  const report = auditSigner(beforeDoc, afterDoc, { verification });
  assert.equal(report.verdict, "pass");
  assert.equal(report.checks.signatures, "valid");
  assert.deepEqual(report.findings.map((f) => [f.code, f.severity]), [["SIGNATURE_ADDED", "info"]]);
  const flippedDoc = psbtInspectDoc(withFlippedSignatureByte(after, afterDoc, "PSBT_IN_TAP_KEY_SIG"));
  const flipped = psbtSignerAuditVerification(beforeDoc, flippedDoc);
  assert.equal(flipped.signatures[0].valid, false);
  const flippedReport = auditSigner(beforeDoc, flippedDoc, { verification: flipped });
  assert.equal(flippedReport.verdict, "fail");
  assert.ok(flippedReport.findings.some((f) => f.code === "SIGNATURE_INVALID"));
});

test("the WASM facade verifies a BIP-340 signature produced by @noble/curves (fixed key, fixed message)", () => {
  const priv = hex("03".repeat(32));
  const xonly = nobleSchnorr.getPublicKey(priv);
  const message = hodlSha256(new TextEncoder().encode("entropylab signer audit"));
  const signature = nobleSchnorr.sign(message, priv); // deterministic: aux_rand defaults to zeros
  assert.equal(secp256k1.schnorr.verify(signature, message, xonly), true);
  const flipped = signature.slice();
  flipped[0] ^= 1;
  assert.equal(secp256k1.schnorr.verify(flipped, message, xonly), false);
});

test("a taproot script-path signature verifies; a flipped one fails", () => {
  const { before, after } = taprootScriptFixture();
  const beforeDoc = psbtInspectDoc(before), afterDoc = psbtInspectDoc(after);
  const verification = psbtSignerAuditVerification(beforeDoc, afterDoc);
  assert.equal(verification.complete, true);
  assert.deepEqual(verification.signatures, [{
    index: 0,
    name: "PSBT_IN_TAP_SCRIPT_SIG",
    key: "14" + hexOf(LEAF_XONLY) + hexOf(leafHashOf(LEAF_SCRIPT)),
    pubkey: hexOf(LEAF_XONLY),
    valid: true,
  }]);
  const flippedDoc = psbtInspectDoc(withFlippedSignatureByte(after, afterDoc, "PSBT_IN_TAP_SCRIPT_SIG"));
  assert.equal(psbtSignerAuditVerification(beforeDoc, flippedDoc).signatures[0].valid, false);
});

test("a Taproot signature on an input whose spent output is not P2TR is invalid, never unverified", () => {
  const { before, after } = taprootKeyFixture();
  const beforeDoc = psbtInspectDoc(before), afterDoc = psbtInspectDoc(after);
  // The sent PSBT claims a P2WPKH prevout for the input the signer signed
  // with a Taproot key-path signature.
  const p2wpkh = "0014" + "22".repeat(20);
  const rewritten = structuredClone(beforeDoc);
  rewritten.inputs[0] = rewritten.inputs[0].map((pair) => pair.name === "PSBT_IN_WITNESS_UTXO"
    ? {
      ...pair,
      value: hexOf(concat(u64le(50_000n), Uint8Array.of(p2wpkh.length / 2), hex(p2wpkh))),
      decoded: { value: "50000", scriptPubKey: p2wpkh },
    }
    : pair);
  const verification = psbtSignerAuditVerification(rewritten, afterDoc);
  assert.equal(verification.signatures.length, 1);
  assert.equal(verification.signatures[0].name, "PSBT_IN_TAP_KEY_SIG");
  assert.equal(verification.signatures[0].valid, false);
});

test("an entry whose key does not match the pair leaves the signature unverified", () => {
  const { before, after } = segwitFixture();
  const beforeDoc = psbtInspectDoc(before), afterDoc = psbtInspectDoc(after);
  const verification = psbtSignerAuditVerification(beforeDoc, afterDoc);
  assert.equal(verification.signatures[0].valid, true);
  const mismatched = { ...verification, signatures: verification.signatures.map((entry) => ({ ...entry, key: "02" + "00".repeat(32) })) };
  const report = auditSigner(beforeDoc, afterDoc, { verification: mismatched });
  assert.equal(report.verdict, "fail");
  assert.ok(report.findings.some((f) => f.code === "SIGNATURE_UNVERIFIED" && f.severity === "critical"));
  assert.ok(!report.findings.some((f) => f.code === "SIGNATURE_INVALID"), "a key mismatch is unverified, not invalid");
});

test("an entry without a key never matches, so the signature stays unverified", () => {
  const { before, after } = segwitFixture();
  const beforeDoc = psbtInspectDoc(before), afterDoc = psbtInspectDoc(after);
  const verification = psbtSignerAuditVerification(beforeDoc, afterDoc);
  const keyless = { ...verification, signatures: verification.signatures.map(({ key, ...rest }) => rest) };
  const report = auditSigner(beforeDoc, afterDoc, { verification: keyless });
  assert.equal(report.verdict, "fail");
  assert.ok(report.findings.some((f) => f.code === "SIGNATURE_UNVERIFIED" && f.severity === "critical"));
});

test("a signature whose input lacks its UTXO claim is unverified, never valid", () => {
  const { before, after } = segwitFixture();
  const strip = (doc) => {
    const clone = structuredClone(doc);
    clone.inputs[0] = clone.inputs[0].filter((p) => p.name !== "PSBT_IN_WITNESS_UTXO");
    return clone;
  };
  const beforeDoc = strip(psbtInspectDoc(before)), afterDoc = strip(psbtInspectDoc(after));
  const verification = psbtSignerAuditVerification(beforeDoc, afterDoc);
  assert.equal(verification.complete, true);
  assert.equal(verification.signatures.length, 1);
  assert.equal(verification.signatures[0].valid, null);
  const report = auditSigner(beforeDoc, afterDoc, { verification });
  assert.equal(report.verdict, "fail");
  assert.ok(report.findings.some((f) => f.code === "SIGNATURE_UNVERIFIED" && f.severity === "critical"));
  assert.ok(!report.findings.some((f) => f.code === "SIGNATURE_INVALID"), "unverified is not invalid");
});

test("past the per-file check budget, signatures are unverified and never valid", () => {
  // The budget mirrors the consensus layer's MAX_SIGNATURE_CHECKS
  // (psbt-wasm/src/verify.rs), pinned there by the crate's tests.
  assert.equal(SIGNER_AUDIT_MAX_SIGNATURE_CHECKS, 256);
  const utxo = {
    key: "01",
    value: "a086010000000000" + "16" + "0014" + "22".repeat(20),
    name: "PSBT_IN_WITNESS_UTXO",
    decoded: { value: "100000", scriptPubKey: "0014" + "22".repeat(20) },
  };
  // A well-formed DER shape (30 44 02 20 R 02 20 S) plus the SIGHASH_ALL
  // byte: the engine's Phase E refuses a malformed blob before Phase F, so
  // the fixture must be shaped like a real signature for verification to
  // run at all. Its bytes are garbage, so every checked one fails.
  const der = "3044" + "0220" + "11".repeat(32) + "0220" + "11".repeat(32);
  const sigPair = (n) => {
    const pubkey = "02" + n.toString(16).padStart(64, "0");
    return { key: "02" + pubkey, value: der + "01", name: "PSBT_IN_PARTIAL_SIG", decoded: { pubkey, signature: der, sighashByte: 1, sighash: "SIGHASH_ALL" } };
  };
  const doc = (sigs) => ({
    psbtVersion: 0,
    tx: { version: 2, locktime: 0, inputs: [{ txid: "11".repeat(32), vout: 0, scriptSig: "", sequence: 4294967295 }], outputs: [{ value: "1000", scriptPubKey: "51" }] },
    globals: [],
    inputs: [[utxo, ...sigs]],
    outputs: [[]],
  });
  const count = SIGNER_AUDIT_MAX_SIGNATURE_CHECKS + 1;
  const beforeDoc = doc([]), afterDoc = doc(Array.from({ length: count }, (_, n) => sigPair(n + 1)));
  const verification = psbtSignerAuditVerification(beforeDoc, afterDoc);
  assert.equal(verification.signatures.length, count);
  assert.equal(verification.complete, false);
  // Every signature inside the budget was actually checked (a garbage DER
  // blob fails), the first one past it is unverified, and none is valid.
  for (const entry of verification.signatures.slice(0, 256)) assert.equal(entry.valid, false);
  assert.equal(verification.signatures[256].valid, null);
  assert.ok(verification.signatures.every((entry) => entry.valid !== true));
  const report = auditSigner(beforeDoc, afterDoc, { verification });
  assert.equal(report.verdict, "fail");
  const unverified = report.findings.filter((f) => f.code === "SIGNATURE_UNVERIFIED");
  assert.equal(unverified.length, 1);
  assert.equal(unverified[0].evidence.reason, "budget_exhausted");
});

test("no added signatures: complete, empty, and the audit is untouched", () => {
  const { before } = segwitFixture();
  const beforeDoc = psbtInspectDoc(before);
  assert.deepEqual(psbtSignerAuditVerification(beforeDoc, beforeDoc), { complete: true, signatures: [] });
});

// Two P2WPKH inputs to the same key: a signer can return them in the other
// order with a fresh signature on each.
const twoInputTx = (order) => {
  const tx = new btc.Transaction();
  for (const [txid, index, amount] of order) {
    tx.addInput({ txid, index, witnessUtxo: { script: spkOf(btc.p2wpkh(PUB)), amount } });
  }
  tx.updateInput(0, { bip32Derivation: DERIVATION });
  tx.updateInput(1, { bip32Derivation: DERIVATION });
  tx.addOutput({ script: DEST, amount: 140_000n });
  return tx;
};

test("a returned PSBT with the sent inputs swapped and a new signature fails with TX_REORDERED", () => {
  const sent = twoInputTx([["11".repeat(32), 0, 100_000n], ["22".repeat(32), 1, 50_000n]]);
  const before = sent.toPSBT();
  const returned = twoInputTx([["22".repeat(32), 1, 50_000n], ["11".repeat(32), 0, 100_000n]]);
  returned.sign(PRIV);
  const beforeDoc = psbtInspectDoc(before), afterDoc = psbtInspectDoc(returned.toPSBT());
  const verification = psbtSignerAuditVerification(beforeDoc, afterDoc);
  const report = auditSigner(beforeDoc, afterDoc, { verification });
  assert.equal(report.verdict, "fail");
  assert.ok(report.findings.some((f) => f.code === "TX_REORDERED" && f.severity === "critical"));
});

test("a returned PSBT with an input the sent one lacks fails", () => {
  const sent = new btc.Transaction();
  sent.addInput({ txid: "11".repeat(32), index: 0, witnessUtxo: { script: spkOf(btc.p2wpkh(PUB)), amount: 100_000n } });
  sent.updateInput(0, { bip32Derivation: DERIVATION });
  sent.addOutput({ script: DEST, amount: 90_000n });
  const before = sent.toPSBT();
  const returned = new btc.Transaction();
  returned.addInput({ txid: "11".repeat(32), index: 0, witnessUtxo: { script: spkOf(btc.p2wpkh(PUB)), amount: 100_000n } });
  returned.addInput({ txid: "22".repeat(32), index: 1, witnessUtxo: { script: spkOf(btc.p2wpkh(PUB)), amount: 50_000n } });
  returned.updateInput(0, { bip32Derivation: DERIVATION });
  returned.updateInput(1, { bip32Derivation: DERIVATION });
  returned.addOutput({ script: DEST, amount: 90_000n });
  returned.sign(PRIV);
  const beforeDoc = psbtInspectDoc(before), afterDoc = psbtInspectDoc(returned.toPSBT());
  const verification = psbtSignerAuditVerification(beforeDoc, afterDoc);
  const report = auditSigner(beforeDoc, afterDoc, { verification });
  assert.equal(report.verdict, "fail");
});

// The shipped module must not import @noble: every secp256k1 operation in
// the page goes through src/js/secp256k1.js, the facade over libsecp256k1
// compiled to WebAssembly, and every hash through src/js/hashes.js, so the
// release page carries a single vendored cryptography stack (issue #56).
// @noble/curves appears in this test file only, as the independent oracle.
// The hand-rolled BIP-340 path (FIELD_P, BigInt point math, a JS fallback)
// is gone for good: its field prime was wrong and the page never does curve
// math in JavaScript.
// ---- Wicked's review of #1118 ------------------------------------------

// scure options for scripts it does not know (witness v2, a v0 program of
// the wrong length, unexecutable witness scripts): these fixtures must
// carry exactly the bytes under test.
const SCURE_ANY = { allowUnknownOutputs: true, allowUnknownInputs: true, allowUnknownVersion: true, disableScriptCheck: true };
const derSig = (digest) => concat(nobleSecp256k1.sign(digest, PRIV, { prehash: false, format: "der" }), Uint8Array.of(0x01));
const auditOf = ({ before, after }) => {
  const beforeDoc = psbtInspectDoc(before), afterDoc = psbtInspectDoc(after);
  const verification = psbtSignerAuditVerification(beforeDoc, afterDoc);
  return { verification, report: auditSigner(beforeDoc, afterDoc, { verification }) };
};

// A real signature over the LEGACY digest of the script the old fallback
// used: valid under that rule, so the old code reported it valid.
const legacySignedSpend = (prevSpk, redeemScript) => {
  const tx = new btc.Transaction(SCURE_ANY);
  tx.addInput({ txid: "55".repeat(32), index: 0, witnessUtxo: { script: prevSpk, amount: 100_000n }, ...(redeemScript ? { redeemScript } : {}) });
  tx.addOutput({ script: DEST, amount: 90_000n });
  const before = tx.toPSBT();
  tx.updateInput(0, { partialSig: [[PUB, derSig(tx.preimageLegacy(0, redeemScript ?? prevSpk, btc.SigHash.ALL))]] }, true);
  return { before, after: tx.toPSBT() };
};

test("an unsupported witness program is never verified with a legacy digest (native and P2SH-wrapped)", () => {
  const v2 = concat(Uint8Array.of(0x52, 0x20), hex("33".repeat(32)));
  const badV0 = hex("00021111");
  const p2shOf = (redeem) => concat(Uint8Array.of(0xa9, 0x14), hodlHash160(redeem), Uint8Array.of(0x87));
  for (const [label, spk, redeem] of [["witness v2", v2], ["v0 of length 2", badV0], ["wrapped witness v2", p2shOf(v2), v2], ["wrapped v0 of length 2", p2shOf(badV0), badV0]]) {
    const { verification, report } = auditOf(legacySignedSpend(spk, redeem));
    assert.equal(verification.signatures.length, 1, label);
    assert.notEqual(verification.signatures[0].valid, true, label);
    assert.notEqual(report.verdict, "pass", label);
  }
});

// A real BIP-143 signature over a P2WSH witness script.
const p2wshSignedSpend = (script) => {
  const tx = new btc.Transaction(SCURE_ANY);
  const spk = concat(Uint8Array.of(0x00, 0x20), hodlSha256(script));
  tx.addInput({ txid: "66".repeat(32), index: 0, witnessUtxo: { script: spk, amount: 100_000n }, witnessScript: script });
  tx.addOutput({ script: DEST, amount: 90_000n });
  const before = tx.toPSBT();
  tx.updateInput(0, { partialSig: [[PUB, derSig(tx.preimageWitnessV0(0, script, btc.SigHash.ALL, 100_000n))]] }, true);
  return { before, after: tx.toPSBT() };
};

test("a script that cannot execute never yields a valid signature; an executable one still does", () => {
  const checksig = concat(Uint8Array.of(0x21), PUB, Uint8Array.of(0xac)); // <PUB> OP_CHECKSIG
  const accepted = auditOf(p2wshSignedSpend(checksig));
  assert.equal(accepted.verification.signatures[0].valid, true, "an executable script still verifies");
  for (const [label, script] of [
    ["truncated push", concat(Uint8Array.of(0x21), PUB.slice(0, 10))],
    ["unmatched IF", concat(Uint8Array.of(0x63), checksig)],
    ["more than 201 opcodes", concat(new Uint8Array(202).fill(0x61), checksig)],
  ]) {
    const { verification, report } = auditOf(p2wshSignedSpend(script));
    assert.equal(verification.signatures.length, 1, label);
    assert.notEqual(verification.signatures[0].valid, true, label);
    assert.notEqual(report.verdict, "pass", label);
  }
});

test("the Inspector's own verdict caps the signature it names, and only that one", () => {
  const { before, after } = segwitFixture();
  const beforeDoc = psbtInspectDoc(before);
  // The decoder names a partial signature by its pubkey's first 16 hex digits.
  const mine = `partial signature (pubkey ${hexOf(PUB).slice(0, 16)}…) does not verify`;
  const other = `partial signature (pubkey ${"02" + "ab".repeat(7)}…) does not verify`;
  const withProblem = (code, message, scope = "input 0") => {
    const doc = structuredClone(psbtInspectDoc(after));
    doc.problems = [...(doc.problems ?? []), { scope, code, severity: "warning", message }];
    return doc;
  };
  const validOf = (doc) => psbtSignerAuditVerification(beforeDoc, doc).signatures[0].valid;
  assert.equal(validOf(psbtInspectDoc(after)), true, "uncapped, the fixture verifies");
  assert.equal(validOf(withProblem("partial_sig_invalid", mine)), false, "named invalid: invalid");
  assert.equal(validOf(withProblem("partial_sig_unchecked", mine)), null, "named unchecked: never valid");
  assert.equal(validOf(withProblem("partial_sig_invalid", other)), true, "another signer's invalid signature does not blame this one");
  assert.equal(validOf(withProblem("partial_sig_invalid", "unattributed")), null, "a problem naming no key leaves the input uncertain, never invalid");
  assert.equal(validOf(withProblem("partial_sig_invalid", `partial signature (pubkey ${hexOf(PUB).slice(0, 8)}…) short`)), null, "only the decoder's exact 16-digit form names a key");
  // A key name that is not at the start of the decoder's own sentence (text
  // a hostile PSBT might get into a message) names nothing.
  assert.equal(validOf(withProblem("partial_sig_invalid", `could not read field: partial signature (pubkey ${hexOf(PUB).slice(0, 16)}…)`)), null, "an embedded key name is not trusted");
  assert.equal(validOf(withProblem("partial_sig_invalid", `partial signature (pubkey ${"02" + "ab".repeat(7)}…) bad; see partial signature (pubkey ${hexOf(PUB).slice(0, 16)}…)`)), true, "only the leading key is named");
  assert.equal(validOf(withProblem("partial_sig_invalid", mine, "input 1")), true, "another input's problem does not cap this one");
  const budget = psbtSignerAuditVerification(beforeDoc, withProblem("verification_budget", "budget exhausted", "psbt"));
  assert.equal(budget.signatures[0].valid, null);
  assert.equal(budget.complete, false);
});

test("one key in two Taproot leaves: leaf A's bad signature does not make leaf B's valid one invalid", () => {
  // Wicked's recheck: the decoder names a script-path signature by its key
  // only, so a problem about leaf A cannot be pinned to leaf B. Two valid
  // leaves using the same key; the sent PSBT has an invalid leaf-A signature,
  // the returned one keeps it and adds a valid leaf-B signature.
  const leafA = Uint8Array.of(0x20, ...LEAF_XONLY, 0xac); // <key> OP_CHECKSIG
  const leafB = Uint8Array.of(0x20, ...LEAF_XONLY, 0xad, 0x51); // <key> OP_CHECKSIGVERIFY OP_TRUE
  const payment = btc.p2tr(TAP_INTERNAL, [{ script: leafA, leafVersion: 0xc0 }, { script: leafB, leafVersion: 0xc0 }], undefined, true);
  const spk = spkOf(payment);
  const base = () => {
    const tx = new btc.Transaction(SCURE_ANY);
    tx.addInput({ txid: "88".repeat(32), index: 0, witnessUtxo: { script: spk, amount: 50_000n }, tapInternalKey: TAP_INTERNAL, tapLeafScript: payment.tapLeafScript });
    tx.addOutput({ script: DEST, amount: 40_000n });
    return tx;
  };
  const digestFor = (leaf) => base().preimageWitnessV1(0, [spk], btc.SigHash.DEFAULT, [50_000n], undefined, leaf, 0xc0);
  const badA = nobleSchnorr.sign(digestFor(leafA), LEAF_PRIV).slice();
  badA[10] ^= 1;
  const sigB = nobleSchnorr.sign(digestFor(leafB), LEAF_PRIV);
  const keyA = { pubKey: LEAF_XONLY, leafHash: leafHashOf(leafA) }, keyB = { pubKey: LEAF_XONLY, leafHash: leafHashOf(leafB) };
  const withSigs = (sigs) => {
    const tx = base();
    if (sigs.length) tx.updateInput(0, { tapScriptSig: sigs }, true);
    return tx.toPSBT();
  };
  const after = withSigs([[keyA, badA], [keyB, sigB]]);
  const flagged = (psbtInspectDoc(after).problems ?? []).filter((p) => p.code === "tap_sig_invalid" && p.message.startsWith(`script-path signature (xonly ${hexOf(LEAF_XONLY).slice(0, 16)}`));
  assert.ok(flagged.length >= 1, "fixture: the decoder flags the key, not the leaf");
  const { verification, report } = auditOf({ before: withSigs([[keyA, badA]]), after });
  const added = verification.signatures.filter((s) => s.name === "PSBT_IN_TAP_SCRIPT_SIG");
  assert.equal(added.length, 1, "only leaf B's signature is new");
  assert.notEqual(added[0].valid, false, "leaf B's valid signature is not reported invalid");
  assert.ok(!report.findings.some((f) => f.code === "SIGNATURE_INVALID"), "no SIGNATURE_INVALID is raised against leaf B");
  // On its own, the same leaf-B signature verifies.
  const alone = auditOf({ before: withSigs([]), after: withSigs([[keyB, sigB]]) });
  assert.equal(alone.verification.signatures[0].valid, true);
});

test("a 2-of-2 multisig with one signer's invalid signature does not blame the other's valid one", () => {
  // Wicked's reproduction: the sent PSBT carries an invalid key-1 signature,
  // the returned one keeps it and adds a valid key-2 signature. The decoder
  // names key 1; the audit must not report key 2's signature invalid.
  const PRIV2 = hex("05".repeat(32)), PUB2 = nobleSecp256k1.getPublicKey(PRIV2, true);
  const script = concat(Uint8Array.of(0x52, 0x21), PUB, Uint8Array.of(0x21), PUB2, Uint8Array.of(0x52, 0xae)); // 2 <k1> <k2> 2 CHECKMULTISIG
  const tx = new btc.Transaction(SCURE_ANY);
  tx.addInput({ txid: "77".repeat(32), index: 0, witnessUtxo: { script: concat(Uint8Array.of(0x00, 0x20), hodlSha256(script)), amount: 100_000n }, witnessScript: script });
  tx.addOutput({ script: DEST, amount: 90_000n });
  const digest = tx.preimageWitnessV0(0, script, btc.SigHash.ALL, 100_000n);
  const bad1 = derSig(digest);
  bad1[10] ^= 1;
  tx.updateInput(0, { partialSig: [[PUB, bad1]] }, true);
  const before = tx.toPSBT();
  const sig2 = concat(nobleSecp256k1.sign(digest, PRIV2, { prehash: false, format: "der" }), Uint8Array.of(0x01));
  tx.updateInput(0, { partialSig: [[PUB, bad1], [PUB2, sig2]] }, true);
  const after = tx.toPSBT();
  const afterDoc = psbtInspectDoc(after);
  assert.ok((afterDoc.problems ?? []).some((p) => p.code === "partial_sig_invalid" && p.message.includes(hexOf(PUB).slice(0, 16))), "fixture: the decoder names key 1");
  const { verification } = auditOf({ before, after });
  const entry = verification.signatures.find((s) => s.pubkey === hexOf(PUB2));
  assert.ok(entry, "key 2's signature is the new one");
  assert.equal(entry.valid, true, "key 2's valid signature is not blamed for key 1's");
});

// One output whose script is `scriptBytes` long, and one P2TR key-path
// signature per input (64 garbage bytes: verification runs and fails).
const taprootDoc = (inputs, scriptBytes) => {
  // A real x-only key, so the facade verifies (and rejects) the garbage
  // signatures rather than refusing the key.
  const spk = "5120" + hexOf(TAP_INTERNAL);
  const utxo = { key: "01", value: "a086010000000000" + "22" + spk, name: "PSBT_IN_WITNESS_UTXO", decoded: { value: "100000", scriptPubKey: spk } };
  const keySig = { key: "13", value: "44".repeat(64), name: "PSBT_IN_TAP_KEY_SIG", decoded: {} };
  const doc = (withSig) => ({
    psbtVersion: 0,
    tx: {
      version: 2, locktime: 0,
      inputs: Array.from({ length: inputs }, (_, i) => ({ txid: (i + 1).toString(16).padStart(64, "0"), vout: 0, scriptSig: "", sequence: 4294967295 })),
      outputs: [{ value: "1000", scriptPubKey: "6a" + "00".repeat(scriptBytes - 1) }],
    },
    globals: [],
    inputs: Array.from({ length: inputs }, () => (withSig ? [utxo, keySig] : [utxo])),
    outputs: [[]],
  });
  return { beforeDoc: doc(false), afterDoc: doc(true) };
};

test("Taproot hashing counts against the digest budget, and the shared hashes are computed once", () => {
  // Wicked's review: every key-path signature re-hashed the transaction's
  // outputs without charging the budget. One 33 MiB output is now refused
  // before it is hashed...
  const huge = taprootDoc(1, 33 * 1024 * 1024);
  const refused = psbtSignerAuditVerification(huge.beforeDoc, huge.afterDoc);
  assert.equal(refused.complete, false);
  assert.equal(refused.signatures[0].valid, null);
  // ...and a 2 MiB output shared by 64 signatures is hashed once: charged per
  // signature it would be 128 MiB, past the 32 MiB budget.
  const repeated = taprootDoc(64, 2 * 1024 * 1024);
  const shared = psbtSignerAuditVerification(repeated.beforeDoc, repeated.afterDoc);
  assert.equal(shared.signatures.length, 64);
  assert.equal(shared.complete, true, "the shared hashes are charged once, not per signature");
  assert.ok(shared.signatures.every((entry) => entry.valid === false), "garbage signatures were checked and failed");
});

// A hand-built document (as in the budget test above): one P2WSH input with
// the given witness script and `count` garbage-but-well-shaped signatures.
const p2wshDoc = (script, count) => {
  const spk = "0020" + hexOf(hodlSha256(script));
  const utxo = { key: "01", value: "a086010000000000" + "22" + spk, name: "PSBT_IN_WITNESS_UTXO", decoded: { value: "100000", scriptPubKey: spk } };
  const witnessScript = { key: "05", value: hexOf(script), name: "PSBT_IN_WITNESS_SCRIPT", decoded: { hex: hexOf(script) } };
  const der = "3044" + "0220" + "11".repeat(32) + "0220" + "11".repeat(32);
  const sigs = Array.from({ length: count }, (_, n) => {
    const pubkey = "02" + (n + 1).toString(16).padStart(64, "0");
    return { key: "02" + pubkey, value: der + "01", name: "PSBT_IN_PARTIAL_SIG", decoded: { pubkey, signature: der, sighashByte: 1, sighash: "SIGHASH_ALL" } };
  });
  const doc = (pairs) => ({
    psbtVersion: 0,
    tx: { version: 2, locktime: 0, inputs: [{ txid: "11".repeat(32), vout: 0, scriptSig: "", sequence: 4294967295 }], outputs: [{ value: "1000", scriptPubKey: "51" }] },
    globals: [],
    inputs: [pairs],
    outputs: [[]],
  });
  return { beforeDoc: doc([utxo, witnessScript]), afterDoc: doc([utxo, witnessScript, ...sigs]) };
};

test("every signature spends the check budget, even one that exits early on a separator", () => {
  // OP_CODESEPARATOR <key> OP_CHECKSIG: every signature exits early. The old
  // code charged the budget only after that exit, so 257 of them still came
  // back complete.
  const script = concat(Uint8Array.of(0xab, 0x21), PUB, Uint8Array.of(0xac));
  const { beforeDoc, afterDoc } = p2wshDoc(script, SIGNER_AUDIT_MAX_SIGNATURE_CHECKS + 1);
  const verification = psbtSignerAuditVerification(beforeDoc, afterDoc);
  assert.equal(verification.complete, false);
  assert.ok(verification.signatures.every((entry) => entry.valid === null));
});

test("bytes hashed are bounded too: a huge witness script stops being checked past the digest budget", () => {
  assert.equal(SIGNER_AUDIT_MAX_DIGEST_BYTES, 32 * 1024 * 1024); // psbt-wasm/src/verify.rs MAX_LEGACY_DIGEST_BYTES
  // 1 MiB of OP_NOP then <key> OP_CHECKSIG: no separator, so each signature
  // hashes the whole script. 40 of them is far under the check count but
  // past 32 MiB of hashing.
  const script = concat(new Uint8Array(1024 * 1024).fill(0x61), Uint8Array.of(0x21), PUB, Uint8Array.of(0xac));
  const { beforeDoc, afterDoc } = p2wshDoc(script, 40);
  const started = Date.now();
  const verification = psbtSignerAuditVerification(beforeDoc, afterDoc);
  assert.equal(verification.complete, false);
  assert.ok(verification.signatures.some((entry) => entry.valid === null), "signatures past the digest budget are unverified");
  assert.ok(verification.signatures.every((entry) => entry.valid !== true));
  assert.ok(Date.now() - started < 20000, "bounded work");
});

// A hand-made document with a bare legacy claim, in the style of p2wshDoc:
// the UTXO claim is a PSBT_IN_NON_WITNESS_UTXO pair whose decoded.prevout
// carries the spent output. The txid is a palindrome, so byte order cannot
// matter between the document and a hand-built digest.
const legacyDoc = (scriptPubKey, sigs) => {
  const utxo = { key: "00", value: "", name: "PSBT_IN_NON_WITNESS_UTXO", decoded: { prevout: { vout: 0, value: "100000", scriptPubKey: hexOf(scriptPubKey) } } };
  const doc = (pairs) => ({
    psbtVersion: 0,
    tx: { version: 2, locktime: 0, inputs: [{ txid: "11".repeat(32), vout: 0, scriptSig: "", sequence: 4294967295 }], outputs: [{ value: "1000", scriptPubKey: "51" }] },
    globals: [],
    inputs: [pairs],
    outputs: [[]],
  });
  return { beforeDoc: doc([utxo]), afterDoc: doc([utxo, ...sigs]) };
};

test("an oversized partial signature on a huge legacy script is refused before any search", () => {
  // A 200,000-byte script of OP_0 and a 100,001-byte "signature" of zeros
  // ending in 0x01: the legacy digest's containsBytes search would run
  // ~10^10 byte comparisons, and the digest budget does not cover searching.
  const sigValue = concat(new Uint8Array(100000), Uint8Array.of(0x01));
  const pubkey = "02" + "11".repeat(32);
  const sig = { key: "02" + pubkey, value: hexOf(sigValue), name: "PSBT_IN_PARTIAL_SIG", decoded: { pubkey, signature: hexOf(sigValue.subarray(0, -1)), sighashByte: 1, sighash: "SIGHASH_ALL" } };
  const { beforeDoc, afterDoc } = legacyDoc(new Uint8Array(200000), [sig]);
  const started = Date.now();
  const verification = psbtSignerAuditVerification(beforeDoc, afterDoc);
  assert.ok(Date.now() - started < 5000, "bounded work");
  assert.equal(verification.signatures.length, 1);
  assert.ok(verification.signatures[0].valid === null);
  assert.ok(verification.signatures.every((entry) => entry.valid !== true));
});

test("an oversized partial signature does not spend a signature check", () => {
  const { before, after } = legacyFixture();
  const beforeDoc = psbtInspectDoc(before), afterDoc = psbtInspectDoc(after);
  // 74 bytes ending in 0x01: one past the 73-byte maximum, so each pair is
  // refused before it can spend a check. On the base they exhaust the check
  // budget first and the real signature comes back unverified.
  const oversized = Array.from({ length: SIGNER_AUDIT_MAX_SIGNATURE_CHECKS }, (_, n) => {
    const pubkey = "02" + (n + 1).toString(16).padStart(64, "0");
    const value = "30" + "41".repeat(72) + "01";
    return { key: "02" + pubkey, value, name: "PSBT_IN_PARTIAL_SIG", decoded: { pubkey, signature: value.slice(0, -2), sighashByte: 1, sighash: "SIGHASH_ALL" } };
  });
  const at = afterDoc.inputs[0].findIndex((pair) => pair.name === "PSBT_IN_PARTIAL_SIG");
  assert.ok(at >= 0, "fixture: the signed input carries a partial signature");
  afterDoc.inputs[0].splice(at, 0, ...oversized);
  const verification = psbtSignerAuditVerification(beforeDoc, afterDoc);
  const entry = verification.signatures.find((signature) => signature.key === "02" + hexOf(PUB));
  assert.ok(entry, "the real signature has an entry");
  assert.equal(entry.valid, true);
});

test("a legacy script past the consensus 10,000-byte limit is not verified, even correctly signed", () => {
  // The legacy SIGHASH_ALL digest, built here from the consensus rules
  // (Bitcoin Core's SignatureHash), not from the module: the one-input
  // transaction with the script in its input's script position, every
  // field little-endian, SIGHASH_ALL appended, double SHA-256.
  const digestOf = (script) => hodlSha256(hodlSha256(concat(
    u32le(2), Uint8Array.of(1),
    hex("11".repeat(32)), u32le(0),
    Uint8Array.of(0xfd, script.length & 0xff, (script.length >> 8) & 0xff), script,
    u32le(0xffffffff),
    Uint8Array.of(1), u64le(1000n), Uint8Array.of(1, 0x51),
    u32le(0), Uint8Array.of(1, 0, 0, 0),
  )));
  const build = (nops) => {
    const script = concat(new Uint8Array(nops).fill(0x61), Uint8Array.of(0x21), PUB, Uint8Array.of(0xac));
    const value = hexOf(derSig(digestOf(script)));
    const sig = { key: "02" + hexOf(PUB), value, name: "PSBT_IN_PARTIAL_SIG", decoded: { pubkey: hexOf(PUB), signature: value.slice(0, -2), sighashByte: 1, sighash: "SIGHASH_ALL" } };
    return legacyDoc(script, [sig]);
  };
  // 9,966 OP_NOPs + push + key + OP_CHECKSIG = 10,001 bytes: over the limit.
  const over = build(9966);
  assert.ok(psbtSignerAuditVerification(over.beforeDoc, over.afterDoc).signatures[0].valid === null);
  // Control: at exactly 10,000 bytes the same construction verifies, so the
  // null above is the size limit, not a bad fixture digest.
  const exact = build(9965);
  assert.equal(psbtSignerAuditVerification(exact.beforeDoc, exact.afterDoc).signatures[0].valid, true);
});

test("the shipped verifier does no curve math and imports no @noble code", () => {
  const source = readFileSync(new URL("../src/js/psbt-signer-audit-verify.js", import.meta.url), "utf8");
  assert.ok(!/from\s*["']@noble/.test(source), "psbt-signer-audit-verify.js must not import @noble; BIP-340 runs on the WASM facade");
  assert.ok(!/FIELD_P|bip340Verify|bytesToInt/.test(source), "the hand-rolled BIP-340 path must be gone");
  assert.ok(/schnorr\.verify/.test(source), "BIP-340 verification goes through the facade's schnorr.verify");
});

test("a finalized segwit v0 input is verified, and the audit reports it finalized", () => {
  const { before, after } = finalSegwitFixture();
  const beforeDoc = psbtInspectDoc(before), afterDoc = psbtInspectDoc(after);
  const verification = psbtSignerAuditVerification(beforeDoc, afterDoc);
  assert.deepEqual(verification.signatures, [{ index: 0, name: "PSBT_IN_FINAL_SCRIPTWITNESS", key: "08", pubkey: null, valid: true }]);
  const report = auditSigner(beforeDoc, afterDoc, { verification });
  assert.equal(report.verdict, "pass");
  assert.ok(report.findings.some((f) => f.code === "FINALIZED"), "the finalization is accepted");
  assert.ok(!report.findings.some((f) => f.code === "FINALIZATION_INVALID"));
});

test("a flipped byte inside a finalized signature is invalid, not unverified", () => {
  const { before, after } = finalSegwitFixture();
  const beforeDoc = psbtInspectDoc(before), afterDoc = psbtInspectDoc(after);
  const flippedDoc = psbtInspectDoc(withFlippedSignatureByte(after, afterDoc, "PSBT_IN_FINAL_SCRIPTWITNESS"));
  const verification = psbtSignerAuditVerification(beforeDoc, flippedDoc);
  assert.equal(verification.signatures[0].valid, false);
  const report = auditSigner(beforeDoc, flippedDoc, { verification });
  assert.equal(report.verdict, "fail");
  assert.ok(report.findings.some((f) => f.code === "FINALIZATION_INVALID" && f.evidence.reason === "signature_invalid"));
});

test("a finalized wrapped P2SH-P2WPKH input is verified", () => {
  const { before, after } = finalWrappedFixture();
  const beforeDoc = psbtInspectDoc(before), afterDoc = psbtInspectDoc(after);
  const verification = psbtSignerAuditVerification(beforeDoc, afterDoc);
  // The redeemScript push and the witness are separate added fields; both
  // are checked and both must verify.
  assert.deepEqual(verification.signatures.map((entry) => [entry.name, entry.valid]), [
    ["PSBT_IN_FINAL_SCRIPTSIG", true],
    ["PSBT_IN_FINAL_SCRIPTWITNESS", true],
  ]);
});

test("a finalized wrapped-segwit scriptSig must use the exact canonical redeem push", () => {
  // BIP-141 / Core SCRIPT_ERR_WITNESS_MALLEATED_P2SH: even with an unchanged
  // valid witness, OP_PUSHDATA1 <22-byte redeem> is not the required direct
  // push. The same mutation is only non-minimal policy for legacy P2SH.
  const { before, after } = finalWrappedFixture();
  const beforeDoc = psbtInspectDoc(before), afterDoc = psbtInspectDoc(after);
  const pair = afterDoc.inputs[0].find((field) => field.name === "PSBT_IN_FINAL_SCRIPTSIG");
  assert.equal(pair.value.length, 46, "fixture: one direct length byte and the 22-byte redeem script");
  pair.value = "4c" + pair.value;
  const verification = psbtSignerAuditVerification(beforeDoc, afterDoc);
  assert.deepEqual(verification.signatures.map((entry) => [entry.name, entry.valid]), [
    ["PSBT_IN_FINAL_SCRIPTSIG", false],
    ["PSBT_IN_FINAL_SCRIPTWITNESS", false],
  ]);
  const report = auditSigner(beforeDoc, afterDoc, { verification });
  assert.equal(report.verdict, "fail");
  assert.ok(report.findings.some((finding) => finding.code === "FINALIZATION_INVALID" && finding.evidence.reason === "signature_invalid"));
});

test("a finalized taproot key-path input is verified", () => {
  const { before, after } = finalTaprootKeyFixture();
  const beforeDoc = psbtInspectDoc(before), afterDoc = psbtInspectDoc(after);
  const verification = psbtSignerAuditVerification(beforeDoc, afterDoc);
  assert.equal(verification.signatures.length, 1);
  assert.equal(verification.signatures[0].valid, true);
});

test("a finalized P2WSH P2PK input is verified", () => {
  const { before, after } = finalP2wshFixture();
  const beforeDoc = psbtInspectDoc(before), afterDoc = psbtInspectDoc(after);
  const verification = psbtSignerAuditVerification(beforeDoc, afterDoc);
  assert.equal(verification.signatures.length, 1);
  assert.equal(verification.signatures[0].valid, true);
});

test("a finalized legacy P2PKH input is verified", () => {
  const { before, after } = finalLegacyFixture();
  const beforeDoc = psbtInspectDoc(before), afterDoc = psbtInspectDoc(after);
  const verification = psbtSignerAuditVerification(beforeDoc, afterDoc);
  assert.deepEqual(verification.signatures.map((entry) => [entry.name, entry.valid]), [["PSBT_IN_FINAL_SCRIPTSIG", true]]);
});

test("a final field whose signature names no key is invalid", () => {
  // A P2WPKH witness whose public key does not hash to the output: the
  // signature is still well formed, so this is a disagreement, not a skip.
  const { before, after } = finalSegwitFixture();
  const beforeDoc = psbtInspectDoc(before), afterDoc = psbtInspectDoc(after);
  const other = nobleSecp256k1.getPublicKey(hex("05".repeat(32)), true);
  const witnessPair = afterDoc.inputs[0].find((pair) => pair.name === "PSBT_IN_FINAL_SCRIPTWITNESS");
  const items = finalWitnessStack(hex(witnessPair.value));
  witnessPair.value = hexOf(serializeWitness([items[0], other]));
  const verification = psbtSignerAuditVerification(beforeDoc, afterDoc);
  assert.equal(verification.signatures[0].valid, false);
});

test("a finalized legacy P2SH multisig input is verified", () => {
  const { before, after } = finalLegacyMultisigFixture();
  const beforeDoc = psbtInspectDoc(before), afterDoc = psbtInspectDoc(after);
  const verification = psbtSignerAuditVerification(beforeDoc, afterDoc);
  assert.deepEqual(verification.signatures.map((entry) => [entry.name, entry.valid]), [["PSBT_IN_FINAL_SCRIPTSIG", true]]);
});

test("a finalized legacy P2SH redeem script over 520 bytes is invalid even when every signature verifies", () => {
  const { before, after } = oversizedLegacyMultisigFixture();
  const beforeDoc = psbtInspectDoc(before), afterDoc = psbtInspectDoc(after);
  const verification = psbtSignerAuditVerification(beforeDoc, afterDoc);
  assert.deepEqual(verification.signatures.map((entry) => [entry.name, entry.valid]), [["PSBT_IN_FINAL_SCRIPTSIG", false]]);
  const report = auditSigner(beforeDoc, afterDoc, { verification });
  assert.equal(report.verdict, "fail");
  assert.ok(report.findings.some((finding) => finding.code === "FINALIZATION_INVALID" && finding.evidence.reason === "signature_invalid"));
});

test("CHECKMULTISIG rejects a non-empty dummy in legacy and witness spends alike", () => {
  // BIP-147 NULLDUMMY is consensus for every OP_CHECKMULTISIG since segwit
  // activation: Bitcoin Core's GetBlockScriptFlags sets SCRIPT_VERIFY_NULLDUMMY
  // for all scripts, and the interpreter's check ignores sigversion. Neither
  // signature nor the digest changes when the dummy's encoding is changed here.
  const legacy = finalLegacyMultisigFixture();
  const beforeDoc = psbtInspectDoc(legacy.before), legacyDoc = psbtInspectDoc(legacy.after);
  const legacyPair = legacyDoc.inputs[0].find((field) => field.name === "PSBT_IN_FINAL_SCRIPTSIG");
  assert.ok(legacyPair.value.startsWith("00"), "fixture: scure finalized an empty dummy");
  legacyPair.value = "0101" + legacyPair.value.slice(2);
  assert.deepEqual(psbtSignerAuditVerification(beforeDoc, legacyDoc).signatures.map((entry) => entry.valid), [false]);

  const witness = finalSegwitMultisigFixture();
  const witnessBefore = psbtInspectDoc(witness.before), witnessDoc = psbtInspectDoc(witness.after);
  const witnessPair = witnessDoc.inputs[0].find((field) => field.name === "PSBT_IN_FINAL_SCRIPTWITNESS");
  const items = finalWitnessStack(hex(witnessPair.value));
  witnessPair.value = hexOf(serializeWitness([Uint8Array.of(1), ...items.slice(1)]));
  assert.deepEqual(psbtSignerAuditVerification(witnessBefore, witnessDoc).signatures.map((entry) => entry.valid), [false]);
});

test("legacy CHECKMULTISIG rejects a large dummy stack element on either side of the 520-byte limit", () => {
  // A non-empty dummy fails NULLDUMMY (BIP-147) whatever its size; one over
  // 520 bytes also breaks the scriptSig element limit. The independently
  // generated signatures and their digest are unchanged by this mutation.
  const { before, after } = finalLegacyMultisigFixture();
  const beforeDoc = psbtInspectDoc(before);
  for (const [size, expected] of [[520, false], [521, false]]) {
    const afterDoc = psbtInspectDoc(after);
    const pair = afterDoc.inputs[0].find((field) => field.name === "PSBT_IN_FINAL_SCRIPTSIG");
    assert.ok(pair.value.startsWith("00"), "fixture: scure finalized an empty dummy");
    const remainder = hex(pair.value).subarray(1);
    const dummy = new Uint8Array(size).fill(1);
    const push = concat(Uint8Array.of(0x4d, size & 0xff, size >>> 8), dummy);
    pair.value = hexOf(concat(push, remainder));
    assert.equal(psbtSignerAuditVerification(beforeDoc, afterDoc).signatures[0].valid, expected, `${size}-byte dummy`);
  }
});

test("a finalized Taproot script-path input is unverified, never signature_invalid", () => {
  const { before, after } = finalTaprootScriptFixture();
  const beforeDoc = psbtInspectDoc(before), afterDoc = psbtInspectDoc(after);
  const verification = psbtSignerAuditVerification(beforeDoc, afterDoc);
  assert.deepEqual(verification.signatures.map((entry) => [entry.name, entry.valid]), [["PSBT_IN_FINAL_SCRIPTWITNESS", null]]);
  const report = auditSigner(beforeDoc, afterDoc, { verification });
  const invalid = report.findings.find((finding) => finding.code === "FINALIZATION_INVALID");
  assert.equal(invalid?.evidence.reason, "unverified");
  assert.ok(!report.findings.some((finding) => finding.evidence?.reason === "signature_invalid"));
});

test("a finalized Taproot signature with an annex is unverified until its digest commits to that annex", () => {
  const { before, after } = finalTaprootKeyFixture();
  const beforeDoc = psbtInspectDoc(before), afterDoc = psbtInspectDoc(after);
  const pair = afterDoc.inputs[0].find((field) => field.name === "PSBT_IN_FINAL_SCRIPTWITNESS");
  const items = finalWitnessStack(hex(pair.value));
  pair.value = hexOf(serializeWitness([...items, Uint8Array.of(0x50, 0x01)]));
  assert.equal(psbtSignerAuditVerification(beforeDoc, afterDoc).signatures[0].valid, null);
});

test("a 65-byte finalized Taproot signature ending in SIGHASH_DEFAULT is invalid", () => {
  // BIP-341: a 65-byte signature's appended hash type must be nonzero.
  const { before, after } = finalTaprootKeyFixture();
  const beforeDoc = psbtInspectDoc(before), afterDoc = psbtInspectDoc(after);
  const pair = afterDoc.inputs[0].find((field) => field.name === "PSBT_IN_FINAL_SCRIPTWITNESS");
  const items = finalWitnessStack(hex(pair.value));
  pair.value = hexOf(serializeWitness([concat(items[0], Uint8Array.of(0x00))]));
  assert.equal(psbtSignerAuditVerification(beforeDoc, afterDoc).signatures[0].valid, false);
});

test("finalized native and wrapped P2WSH multisig inputs are verified", () => {
  for (const wrapped of [false, true]) {
    const { before, after } = finalSegwitMultisigFixture(wrapped);
    const beforeDoc = psbtInspectDoc(before), afterDoc = psbtInspectDoc(after);
    const verification = psbtSignerAuditVerification(beforeDoc, afterDoc);
    assert.ok(verification.signatures.length > 0, wrapped ? "wrapped fixture" : "native fixture");
    assert.ok(verification.signatures.every((entry) => entry.valid === true), wrapped ? "wrapped fixture" : "native fixture");
  }
});

test("finalized CHECKMULTISIG signatures must follow public-key order", () => {
  const { before, after } = finalSegwitMultisigFixture();
  const beforeDoc = psbtInspectDoc(before), afterDoc = psbtInspectDoc(after);
  const pair = afterDoc.inputs[0].find((field) => field.name === "PSBT_IN_FINAL_SCRIPTWITNESS");
  const items = finalWitnessStack(hex(pair.value));
  assert.equal(items.length, 4, "dummy, two signatures, witness script");
  pair.value = hexOf(serializeWitness([items[0], items[2], items[1], items[3]]));
  assert.equal(psbtSignerAuditVerification(beforeDoc, afterDoc).signatures[0].valid, false);
});

test("a finalized CHECKMULTISIG whose key count disagrees with OP_n is invalid", () => {
  const { before, after } = mismatchedMultisigFixture();
  const beforeDoc = psbtInspectDoc(before), afterDoc = psbtInspectDoc(after);
  const verification = psbtSignerAuditVerification(beforeDoc, afterDoc);
  assert.deepEqual(verification.signatures.map((entry) => [entry.name, entry.valid]), [["PSBT_IN_FINAL_SCRIPTWITNESS", false]]);
});

test("a final scriptSig without its required segwit witness is invalid", () => {
  const cases = [finalSegwitFixture, finalP2wshFixture, finalTaprootKeyFixture, finalWrappedFixture, () => finalSegwitMultisigFixture(true)];
  for (const fixture of cases) {
    const { before, after } = fixture();
    const beforeDoc = psbtInspectDoc(before), afterDoc = psbtInspectDoc(after);
    const native = !afterDoc.inputs[0].some((field) => field.name === "PSBT_IN_FINAL_SCRIPTSIG");
    if (native) {
      afterDoc.inputs[0].push({ key: "07", value: "", name: "PSBT_IN_FINAL_SCRIPTSIG", decoded: { hex: "" } });
    }
    afterDoc.inputs[0] = afterDoc.inputs[0].filter((field) => field.name !== "PSBT_IN_FINAL_SCRIPTWITNESS");
    const verification = psbtSignerAuditVerification(beforeDoc, afterDoc);
    const scriptSig = verification.signatures.find((entry) => entry.name === "PSBT_IN_FINAL_SCRIPTSIG");
    assert.equal(scriptSig?.valid, false, fixture.name);
  }
});

test("a malformed final witness cannot make its sibling scriptSig valid", () => {
  const cases = [finalSegwitFixture, finalP2wshFixture, finalTaprootKeyFixture, finalWrappedFixture, () => finalSegwitMultisigFixture(true)];
  for (const fixture of cases) {
    const { before, after } = fixture();
    const beforeDoc = psbtInspectDoc(before), afterDoc = psbtInspectDoc(after);
    if (!afterDoc.inputs[0].some((field) => field.name === "PSBT_IN_FINAL_SCRIPTSIG")) {
      afterDoc.inputs[0].push({ key: "07", value: "", name: "PSBT_IN_FINAL_SCRIPTSIG", decoded: { hex: "" } });
    }
    // One declared witness item with no length byte is malformed. The sibling
    // scriptSig cannot become valid merely because that field name exists.
    afterDoc.inputs[0].find((field) => field.name === "PSBT_IN_FINAL_SCRIPTWITNESS").value = "01";
    const verification = psbtSignerAuditVerification(beforeDoc, afterDoc);
    const scriptSig = verification.signatures.find((entry) => entry.name === "PSBT_IN_FINAL_SCRIPTSIG");
    assert.equal(scriptSig?.valid, false, fixture.name);
  }
});

const SPEND_ANY = { ...SCURE_ANY, allowLegacyWitnessUtxo: true };
// One input that spends `script`, one output: what every row below signs.
const spendOf = (script) => {
  const tx = new btc.Transaction(SPEND_ANY);
  tx.addInput({
    txid: "a1".repeat(32),
    index: 0,
    witnessUtxo: { script, amount: 100_000n },
  });
  tx.addOutput({ script: DEST, amount: 90_000n });
  return tx;
};
// A signature over `digest` followed by its hash type byte.
const signedBy = (digest, key = PRIV, hashType = 0x01) => concat(
  nobleSecp256k1.sign(digest, key, { prehash: false, format: "der" }),
  Uint8Array.of(hashType),
);
// Script pushes and witness items in their shortest form.
const pushOf = (item) => concat(
  item.length <= 0x4b
    ? Uint8Array.of(item.length)
    : item.length <= 0xff
      ? Uint8Array.of(0x4c, item.length)
      : Uint8Array.of(0x4d, item.length & 0xff, item.length >> 8),
  item,
);
const compactSize = (n) => n < 0xfd
  ? Uint8Array.of(n)
  : n <= 0xffff
    ? Uint8Array.of(0xfd, n & 0xff, n >> 8)
    : concat(Uint8Array.of(0xfe), u32le(n));
const witnessOf = (items) => concat(
  compactSize(items.length),
  ...items.flatMap((item) => [compactSize(item.length), item]),
);
// The verdicts for the final fields given, added to a document without them.
const finalVerdicts = ({ spk, scriptSig, witness }) => {
  const before = psbtInspectDoc(spendOf(spk).toPSBT());
  const after = structuredClone(before);
  if (scriptSig) {
    after.inputs[0].push({
      key: "07",
      name: "PSBT_IN_FINAL_SCRIPTSIG",
      value: hexOf(scriptSig),
      decoded: { hex: hexOf(scriptSig) },
    });
  }
  if (witness) {
    after.inputs[0].push({
      key: "08",
      name: "PSBT_IN_FINAL_SCRIPTWITNESS",
      value: hexOf(witness),
      decoded: {},
    });
  }
  return psbtSignerAuditVerification(before, after).signatures.map((entry) => entry.valid);
};
const p2wshOf = (script) => concat(Uint8Array.of(0x00, 0x20), hodlSha256(script));
const p2shOf = (redeem) => concat(
  Uint8Array.of(0xa9, 0x14),
  hodlHash160(redeem),
  Uint8Array.of(0x87),
);
// The same script as a witness script and as a bare output, each with correct signatures.
const witnessScriptVerdict = (script, stack) => {
  const spk = p2wshOf(script);
  const digest = spendOf(spk).preimageWitnessV0(0, script, btc.SigHash.ALL, 100_000n);
  return finalVerdicts({ spk, witness: witnessOf([...stack(digest), script]) });
};
const bareScriptVerdict = (script, stack) => {
  const digest = spendOf(script).preimageLegacy(0, script, btc.SigHash.ALL);
  return finalVerdicts({ spk: script, scriptSig: concat(...stack(digest).map(pushOf)) });
};

test("only the exact script shapes name the keys a final signature is checked against", () => {
  const K = PUB;
  const U = nobleSecp256k1.getPublicKey(PRIV, false);
  const H = hodlHash160(PUB);
  const A = concat(Uint8Array.of(0x21), MULTI_PUB[0]);
  const B = concat(Uint8Array.of(0x21), MULTI_PUB[1]);
  const one = (digest) => [signedBy(digest)];
  const withKey = (digest) => [signedBy(digest), PUB];
  const first = (digest) => [new Uint8Array(), signedBy(digest, MULTI_PRIV[0])];
  const both = (digest) => [
    new Uint8Array(),
    signedBy(digest, MULTI_PRIV[0]),
    signedBy(digest, MULTI_PRIV[1]),
  ];
  const bothSame = (digest) => [
    new Uint8Array(),
    signedBy(digest, MULTI_PRIV[0]),
    signedBy(digest, MULTI_PRIV[0]),
  ];
  const p2pkhScript = concat(
    Uint8Array.of(0x76, 0xa9, 0x14),
    H,
    Uint8Array.of(0x88, 0xac),
  );
  const sixteenPrivateKeys = Array.from({ length: 16 }, (_, i) => new Uint8Array(32).fill(i + 1));
  const sixteenPublicKeys = sixteenPrivateKeys.map((key) => nobleSecp256k1.getPublicKey(key, true));

  const rows = [
    ["P2PK with a compressed key", concat(Uint8Array.of(0x21), K, Uint8Array.of(0xac)), one, true],
    ["P2PK with an uncompressed key", concat(Uint8Array.of(0x41), U, Uint8Array.of(0xac)), one, true],
    ["P2PKH", p2pkhScript, withKey, true],
    ["one-of-one multisig", concat(Uint8Array.of(0x51), A, Uint8Array.of(0x51, 0xae)), first, true],
    ["one-of-two multisig", concat(Uint8Array.of(0x51), A, B, Uint8Array.of(0x52, 0xae)), first, true],
    ["two-of-two multisig", concat(Uint8Array.of(0x52), A, B, Uint8Array.of(0x52, 0xae)), both, true],
    [
      "one-of-one multisig with an uncompressed key",
      concat(Uint8Array.of(0x51, 0x41), U, Uint8Array.of(0x51, 0xae)),
      (digest) => [new Uint8Array(), signedBy(digest)],
      true,
    ],
    [
      "sixteen-of-sixteen multisig",
      concat(
        Uint8Array.of(0x60),
        ...sixteenPublicKeys.map((key) => concat(Uint8Array.of(0x21), key)),
        Uint8Array.of(0x60, 0xae),
      ),
      (digest) => [
        new Uint8Array(),
        ...sixteenPrivateKeys.map((key) => signedBy(digest, key)),
      ],
      true,
    ],

    ["P2PK with a NOP behind it", concat(Uint8Array.of(0x21), K, Uint8Array.of(0xac, 0x61)), one, null],
    ["P2PK with a second signature check", concat(Uint8Array.of(0x21), K, Uint8Array.of(0xac, 0xac)), one, null],
    ["P2PK with CHECKSIGVERIFY", concat(Uint8Array.of(0x21), K, Uint8Array.of(0xad)), one, null],
    ["P2PK with a long key push", concat(Uint8Array.of(0x22), K, Uint8Array.of(0xac)), one, null],
    ["P2PK with a NOP in front", concat(Uint8Array.of(0x61, 0x21), K, Uint8Array.of(0xac)), one, null],
    ["uncompressed P2PK with a NOP behind it", concat(Uint8Array.of(0x41), U, Uint8Array.of(0xac, 0x61)), one, null],
    ["uncompressed P2PK with a second signature check", concat(Uint8Array.of(0x41), U, Uint8Array.of(0xac, 0xac)), one, null],
    ["uncompressed P2PK with CHECKSIGVERIFY", concat(Uint8Array.of(0x41), U, Uint8Array.of(0xad)), one, null],
    ["uncompressed P2PK with a long key push", concat(Uint8Array.of(0x42), U, Uint8Array.of(0xac)), one, null],

    ["P2PKH with a NOP instead of DUP", concat(Uint8Array.of(0x61, 0xa9, 0x14), H, Uint8Array.of(0x88, 0xac)), withKey, null],
    ["P2PKH with HASH256", concat(Uint8Array.of(0x76, 0xaa, 0x14), H, Uint8Array.of(0x88, 0xac)), withKey, null],
    ["P2PKH with a long hash push", concat(Uint8Array.of(0x76, 0xa9, 0x15), H, Uint8Array.of(0x88, 0xac)), withKey, null],
    ["P2PKH with EQUAL instead of EQUALVERIFY", concat(Uint8Array.of(0x76, 0xa9, 0x14), H, Uint8Array.of(0x87, 0xac)), withKey, null],
    ["P2PKH with CHECKSIGVERIFY", concat(Uint8Array.of(0x76, 0xa9, 0x14), H, Uint8Array.of(0x88, 0xad)), withKey, null],
    ["P2PKH with a NOP behind it", concat(Uint8Array.of(0x76, 0xa9, 0x14), H, Uint8Array.of(0x88, 0xac, 0x61)), withKey, null],
    ["P2PKH with a second signature check", concat(Uint8Array.of(0x76, 0xa9, 0x14), H, Uint8Array.of(0x88, 0xac, 0xac)), withKey, null],

    ["multisig with CHECKMULTISIGVERIFY", concat(Uint8Array.of(0x51), A, Uint8Array.of(0x51, 0xaf)), first, null],
    ["multisig with a NOP before the key count", concat(Uint8Array.of(0x51), A, Uint8Array.of(0x61, 0x51, 0xae)), first, null],
    ["multisig with a NOP after the key count", concat(Uint8Array.of(0x51), A, Uint8Array.of(0x51, 0x61, 0xae)), first, null],
    ["multisig with an extra OP_1", concat(Uint8Array.of(0x51), A, Uint8Array.of(0x51, 0x51, 0xae)), first, null],
    ["multisig with a NOP instead of the signature count", concat(Uint8Array.of(0x61), A, Uint8Array.of(0x51, 0xae)), first, null],
    ["multisig with OP_RESERVED instead of the signature count", concat(Uint8Array.of(0x50), A, Uint8Array.of(0x51, 0xae)), first, null],
    ["multisig with OP_RESERVED as the key count", concat(Uint8Array.of(0x51), A, Uint8Array.of(0x50, 0xae)), first, null],
    ["multisig with a NOP as the key count", concat(Uint8Array.of(0x51), A, Uint8Array.of(0x61, 0xae)), first, null],
    ["multisig with OP_0 as the key count", concat(Uint8Array.of(0x51), A, Uint8Array.of(0x00, 0xae)), first, null],
    ["only CHECKMULTISIG", Uint8Array.of(0xae), first, null],
    ["multisig without a key", Uint8Array.of(0x51, 0xae), first, null],
    ["multisig with an x-only key", concat(Uint8Array.of(0x51, 0x20), MULTI_PUB[0].subarray(1), Uint8Array.of(0x51, 0xae)), first, null],

    ["two signatures with one declared key", concat(Uint8Array.of(0x52), A, Uint8Array.of(0x51, 0xae)), bothSame, false],
    ["one key with OP_2 as the key count", concat(Uint8Array.of(0x51), A, Uint8Array.of(0x52, 0xae)), first, false],
    ["two keys with OP_1 as the key count", concat(Uint8Array.of(0x51), A, B, Uint8Array.of(0x51, 0xae)), first, false],
    ["multisig without keys or a key push", Uint8Array.of(0x51, 0x51, 0xae), first, false],
  ];
  for (const [label, script, stack, expected] of rows) {
    assert.deepEqual(witnessScriptVerdict(script, stack), [expected], `${label} as a witness script`);
    assert.deepEqual(bareScriptVerdict(script, stack), [expected], `${label} as a bare output`);
  }

  // Scure cannot read this truncated key push as a bare output.
  const truncatedKeyScript = concat(
    Uint8Array.of(0x51, 0x21),
    MULTI_PUB[0].subarray(0, 20),
    Uint8Array.of(0x51, 0xae),
  );
  assert.deepEqual(witnessScriptVerdict(truncatedKeyScript, first), [null]);
});

test("a final signature with another hash type than ALL is never called valid", () => {
  const H = hodlHash160(PUB);
  const keyScript = concat(Uint8Array.of(0x21), PUB, Uint8Array.of(0xac));
  const keyHashScript = concat(
    Uint8Array.of(0x76, 0xa9, 0x14),
    H,
    Uint8Array.of(0x88, 0xac),
  );
  const A = concat(Uint8Array.of(0x21), MULTI_PUB[0]);
  const B = concat(Uint8Array.of(0x21), MULTI_PUB[1]);
  const multiScript = concat(Uint8Array.of(0x52), A, B, Uint8Array.of(0x52, 0xae));
  const wpkhSpk = spkOf(btc.p2wpkh(PUB));
  const wpkhDigest = spendOf(wpkhSpk).preimageWitnessV0(
    0,
    keyHashScript,
    btc.SigHash.ALL,
    100_000n,
  );

  // Keep the ALL digest so only the appended hash type changes.
  for (const hashType of [0x00, 0x02, 0x03, 0x81, 0x82, 0x83, 0x01]) {
    const expected = hashType === 0x01 ? true : null;
    assert.deepEqual(
      finalVerdicts({
        spk: wpkhSpk,
        witness: witnessOf([signedBy(wpkhDigest, PRIV, hashType), PUB]),
      }),
      [expected],
      `P2WPKH hash type ${hashType}`,
    );
    assert.deepEqual(
      witnessScriptVerdict(keyScript, (digest) => [signedBy(digest, PRIV, hashType)]),
      [expected],
      `P2PK witness hash type ${hashType}`,
    );
    assert.deepEqual(
      bareScriptVerdict(keyHashScript, (digest) => [signedBy(digest, PRIV, hashType), PUB]),
      [expected],
      `P2PKH bare hash type ${hashType}`,
    );
    assert.deepEqual(
      witnessScriptVerdict(multiScript, (digest) => [
        new Uint8Array(),
        signedBy(digest, MULTI_PRIV[0], hashType),
        signedBy(digest, MULTI_PRIV[1]),
      ]),
      [expected],
      `first multisig signature hash type ${hashType}`,
    );
    assert.deepEqual(
      witnessScriptVerdict(multiScript, (digest) => [
        new Uint8Array(),
        signedBy(digest, MULTI_PRIV[0]),
        signedBy(digest, MULTI_PRIV[1], hashType),
      ]),
      [expected],
      `second multisig signature hash type ${hashType}`,
    );
  }
});

test("a final field that breaks a spending rule is invalid, next to the same field in order", () => {
  const rows = [];
  const add = (label, fields, expected) => rows.push([label, fields, expected]);
  const H = hodlHash160(PUB);
  const keyHashScript = concat(
    Uint8Array.of(0x76, 0xa9, 0x14),
    H,
    Uint8Array.of(0x88, 0xac),
  );
  const U = nobleSecp256k1.getPublicKey(PRIV, false);
  const C = concat(Uint8Array.of(0x21), PUB, Uint8Array.of(0xac));
  const uncompressedScript = concat(Uint8Array.of(0x41), U, Uint8Array.of(0xac));
  const A = concat(Uint8Array.of(0x21), MULTI_PUB[0]);
  const B = concat(Uint8Array.of(0x21), MULTI_PUB[1]);
  const oneOfTwoScript = concat(Uint8Array.of(0x51), A, B, Uint8Array.of(0x52, 0xae));
  const empty = new Uint8Array();
  const otherScript = concat(Uint8Array.of(0x21), MULTI_PUB[0], Uint8Array.of(0xac));

  const W = spkOf(btc.p2wpkh(PUB));
  const wpkhDigest = spendOf(W).preimageWitnessV0(0, keyHashScript, btc.SigHash.ALL, 100_000n);
  const wpkhSig = signedBy(wpkhDigest);
  add("P2WPKH with a good witness", { spk: W, witness: witnessOf([wpkhSig, PUB]) }, [true]);
  add("P2WPKH without its public key", { spk: W, witness: witnessOf([wpkhSig]) }, [false]);
  add("P2WPKH with an extra empty item", { spk: W, witness: witnessOf([wpkhSig, PUB, empty]) }, [false]);
  add("P2WPKH with an empty item first", { spk: W, witness: witnessOf([empty, wpkhSig, PUB]) }, [false]);
  add(
    "P2WPKH with another key and its own good signature",
    { spk: W, witness: witnessOf([signedBy(wpkhDigest, MULTI_PRIV[0]), MULTI_PUB[0]]) },
    [false],
  );

  const nestedWpkhSpk = p2shOf(W);
  const nestedWpkhDigest = spendOf(nestedWpkhSpk).preimageWitnessV0(
    0,
    keyHashScript,
    btc.SigHash.ALL,
    100_000n,
  );
  const nestedWpkhSig = signedBy(nestedWpkhDigest);
  const nestedWpkhGoodWitness = witnessOf([nestedWpkhSig, PUB]);
  add(
    "P2SH-P2WPKH with a good witness",
    { spk: nestedWpkhSpk, scriptSig: pushOf(W), witness: nestedWpkhGoodWitness },
    [true, true],
  );
  add(
    "P2SH-P2WPKH without its public key",
    { spk: nestedWpkhSpk, scriptSig: pushOf(W), witness: witnessOf([nestedWpkhSig]) },
    [false, false],
  );
  add(
    "P2SH-P2WPKH with an extra empty item",
    { spk: nestedWpkhSpk, scriptSig: pushOf(W), witness: witnessOf([nestedWpkhSig, PUB, empty]) },
    [false, false],
  );
  add(
    "P2SH-P2WPKH with another public key",
    { spk: nestedWpkhSpk, scriptSig: pushOf(W), witness: witnessOf([nestedWpkhSig, MULTI_PUB[0]]) },
    [false, false],
  );
  add(
    "P2SH-P2WPKH with an extra scriptSig item",
    {
      spk: nestedWpkhSpk,
      scriptSig: concat(Uint8Array.of(0x01, 0x01), pushOf(W)),
      witness: nestedWpkhGoodWitness,
    },
    [false, false],
  );
  add(
    "P2SH-P2WPKH with another witness program",
    {
      spk: nestedWpkhSpk,
      scriptSig: pushOf(spkOf(btc.p2wpkh(MULTI_PUB[0]))),
      witness: nestedWpkhGoodWitness,
    },
    [false, false],
  );
  add(
    "P2SH-P2WPKH with another key and its own good signature",
    {
      spk: nestedWpkhSpk,
      scriptSig: pushOf(W),
      witness: witnessOf([signedBy(nestedWpkhDigest, MULTI_PRIV[0]), MULTI_PUB[0]]),
    },
    [false, false],
  );

  const p2wshSpk = p2wshOf(C);
  const p2wshDigest = spendOf(p2wshSpk).preimageWitnessV0(0, C, btc.SigHash.ALL, 100_000n);
  const p2wshSig = signedBy(p2wshDigest);
  add("P2WSH with a good witness", { spk: p2wshSpk, witness: witnessOf([p2wshSig, C]) }, [true]);
  add("P2WSH with no witness items", { spk: p2wshSpk, witness: witnessOf([]) }, [false]);
  add(
    "P2WSH with another witness script",
    { spk: p2wshSpk, witness: witnessOf([p2wshSig, uncompressedScript]) },
    [false],
  );
  add(
    "P2WSH with another script and a good signature for it",
    {
      spk: p2wshSpk,
      witness: witnessOf([
        signedBy(
          spendOf(p2wshSpk).preimageWitnessV0(0, otherScript, btc.SigHash.ALL, 100_000n),
          MULTI_PRIV[0],
        ),
        otherScript,
      ]),
    },
    [false],
  );

  const program = p2wshOf(C);
  const nestedWshSpk = p2shOf(program);
  const nestedWshDigest = spendOf(nestedWshSpk).preimageWitnessV0(0, C, btc.SigHash.ALL, 100_000n);
  const nestedWshSig = signedBy(nestedWshDigest);
  const nestedWshGoodWitness = witnessOf([nestedWshSig, C]);
  add(
    "P2SH-P2WSH with a good witness",
    { spk: nestedWshSpk, scriptSig: pushOf(program), witness: nestedWshGoodWitness },
    [true, true],
  );
  add(
    "P2SH-P2WSH with no witness items",
    { spk: nestedWshSpk, scriptSig: pushOf(program), witness: witnessOf([]) },
    [false, false],
  );
  add(
    "P2SH-P2WSH with another witness script",
    { spk: nestedWshSpk, scriptSig: pushOf(program), witness: witnessOf([nestedWshSig, uncompressedScript]) },
    [false, false],
  );
  add(
    "P2SH-P2WSH with an extra scriptSig item",
    {
      spk: nestedWshSpk,
      scriptSig: concat(Uint8Array.of(0x01, 0x01), pushOf(program)),
      witness: nestedWshGoodWitness,
    },
    [false, false],
  );
  add(
    "P2SH-P2WSH with another script and a good signature for it",
    {
      spk: nestedWshSpk,
      scriptSig: pushOf(program),
      witness: witnessOf([
        signedBy(
          spendOf(nestedWshSpk).preimageWitnessV0(0, otherScript, btc.SigHash.ALL, 100_000n),
          MULTI_PRIV[0],
        ),
        otherScript,
      ]),
    },
    [false, false],
  );
  add(
    "P2SH-P2WSH with its program in a longer push form",
    {
      spk: nestedWshSpk,
      scriptSig: concat(Uint8Array.of(0x4c, 0x22), program),
      witness: nestedWshGoodWitness,
    },
    [false, false],
  );

  const keyHashWshSpk = p2wshOf(keyHashScript);
  const keyHashWshDigest = spendOf(keyHashWshSpk).preimageWitnessV0(
    0,
    keyHashScript,
    btc.SigHash.ALL,
    100_000n,
  );
  const keyHashWshSig = signedBy(keyHashWshDigest);
  add(
    "P2WSH key hash script with a good witness",
    { spk: keyHashWshSpk, witness: witnessOf([keyHashWshSig, PUB, keyHashScript]) },
    [true],
  );
  add(
    "P2WSH key hash script with another key",
    {
      spk: keyHashWshSpk,
      witness: witnessOf([signedBy(keyHashWshDigest, MULTI_PRIV[0]), MULTI_PUB[0], keyHashScript]),
    },
    [false],
  );

  const oneOfTwoSpk = p2wshOf(oneOfTwoScript);
  const oneOfTwoDigest = spendOf(oneOfTwoSpk).preimageWitnessV0(
    0,
    oneOfTwoScript,
    btc.SigHash.ALL,
    100_000n,
  );
  const oneOfTwoSig = signedBy(oneOfTwoDigest, MULTI_PRIV[0]);
  const changedSig = oneOfTwoSig.slice();
  changedSig[0] = 0x31;
  const shortSig = oneOfTwoSig.slice(0, 8);
  const longSig = concat(
    oneOfTwoSig.slice(0, -1),
    new Uint8Array(74 - oneOfTwoSig.length),
    oneOfTwoSig.slice(-1),
  );
  add(
    "P2WSH one-of-two with a good witness",
    { spk: oneOfTwoSpk, witness: witnessOf([empty, oneOfTwoSig, oneOfTwoScript]) },
    [true],
  );
  add(
    "P2WSH one-of-two with a changed DER prefix",
    { spk: oneOfTwoSpk, witness: witnessOf([empty, changedSig, oneOfTwoScript]) },
    [false],
  );
  add(
    "P2WSH one-of-two with a short signature",
    { spk: oneOfTwoSpk, witness: witnessOf([empty, shortSig, oneOfTwoScript]) },
    [false],
  );
  add(
    "P2WSH one-of-two with a padded signature",
    { spk: oneOfTwoSpk, witness: witnessOf([empty, longSig, oneOfTwoScript]) },
    [false],
  );

  const twoOfTwoScript = concat(Uint8Array.of(0x52), A, B, Uint8Array.of(0x52, 0xae));
  const twoOfTwoSpk = p2wshOf(twoOfTwoScript);
  const twoOfTwoDigest = spendOf(twoOfTwoSpk).preimageWitnessV0(
    0,
    twoOfTwoScript,
    btc.SigHash.ALL,
    100_000n,
  );
  const first = signedBy(twoOfTwoDigest, MULTI_PRIV[0]);
  const second = signedBy(twoOfTwoDigest, MULTI_PRIV[1]);
  add(
    "P2WSH two-of-two with both signatures",
    { spk: twoOfTwoSpk, witness: witnessOf([empty, first, second, twoOfTwoScript]) },
    [true],
  );
  add(
    "P2WSH two-of-two with the second signature cut short",
    { spk: twoOfTwoSpk, witness: witnessOf([empty, first, second.slice(0, 8), twoOfTwoScript]) },
    [false],
  );

  const tapSpk = spkOf(btc.p2tr(TAP_INTERNAL));
  const tapTx = spendOf(tapSpk);
  tapTx.updateInput(0, { tapInternalKey: TAP_INTERNAL });
  tapTx.sign(TAP_PRIV);
  const tapSig = tapTx.getInput(0).tapKeySig;
  add("taproot key path with a good signature", { spk: tapSpk, witness: witnessOf([tapSig]) }, [true]);
  add("taproot key path with a short signature", { spk: tapSpk, witness: witnessOf([tapSig.slice(0, 63)]) }, [false]);
  add(
    "taproot key path with an oversized signature",
    { spk: tapSpk, witness: witnessOf([concat(tapSig, Uint8Array.of(0x01, 0x00))]) },
    [false],
  );

  const p2shSpk = p2shOf(C);
  const p2shDigest = spendOf(p2shSpk).preimageLegacy(0, C, btc.SigHash.ALL);
  const p2shSig = signedBy(p2shDigest);
  add(
    "P2SH with a good redeem script",
    { spk: p2shSpk, scriptSig: concat(pushOf(p2shSig), pushOf(C)) },
    [true],
  );
  add(
    "P2SH with another redeem script",
    { spk: p2shSpk, scriptSig: concat(pushOf(p2shSig), pushOf(uncompressedScript)) },
    [false],
  );
  add(
    "P2SH with another redeem script and a good signature for it",
    {
      spk: p2shSpk,
      scriptSig: concat(
        pushOf(
          signedBy(
            spendOf(p2shSpk).preimageLegacy(0, otherScript, btc.SigHash.ALL),
            MULTI_PRIV[0],
          ),
        ),
        pushOf(otherScript),
      ),
    },
    [false],
  );

  for (const [label, fields, expected] of rows) {
    assert.deepEqual(finalVerdicts(fields), expected, label);
  }
});

// r and s both take 33 bytes. Signers make a low s; consensus takes n - s too.
// The keys are fixed, so the signatures are the same in every run.
test("a signature of 73 bytes, the longest there is, is valid as a partial and as a final one", () => {
  const n = nobleSecp256k1.Point.CURVE().n;
  const highSignedBy = (digest, key) => {
    const low = nobleSecp256k1.Signature.fromBytes(signedBy(digest, key).slice(0, -1), "der");
    return concat(new nobleSecp256k1.Signature(low.r, n - low.s).toBytes("der"), Uint8Array.of(0x01));
  };
  const longest = { single: 0, multisig: 0 };
  for (let i = 1; i <= 32; i++) {
    const key = new Uint8Array(32).fill(i);
    const pub = nobleSecp256k1.getPublicKey(key, true);
    const spk = spkOf(btc.p2wpkh(pub));
    const script = concat(Uint8Array.of(0x76, 0xa9, 0x14), hodlHash160(pub), Uint8Array.of(0x88, 0xac));
    const signature = highSignedBy(spendOf(spk).preimageWitnessV0(0, script, btc.SigHash.ALL, 100_000n), key);
    if (signature.length === 73) longest.single++;
    assert.deepEqual(finalVerdicts({ spk, witness: witnessOf([signature, pub]) }), [true], `final, key ${i}`);

    const before = psbtInspectDoc(spendOf(spk).toPSBT());
    const after = structuredClone(before);
    after.inputs[0].push({ key: "02" + hexOf(pub), name: "PSBT_IN_PARTIAL_SIG", value: hexOf(signature), decoded: { pubkey: hexOf(pub) } });
    assert.deepEqual(psbtSignerAuditVerification(before, after).signatures.map(({ valid }) => valid), [true], `partial, key ${i}`);

    const multisig = concat(Uint8Array.of(0x51, 0x21), pub, Uint8Array.of(0x51, 0xae));
    const verdict = witnessScriptVerdict(multisig, (digest) => {
      const item = highSignedBy(digest, key);
      if (item.length === 73) longest.multisig++;
      return [new Uint8Array(), item];
    });
    assert.deepEqual(verdict, [true], `multisig, key ${i}`);
  }
  assert.ok(longest.single > 0 && longest.multisig > 0, "fixture: signatures of 73 bytes in both");
});

test("a final scriptSig is read in every push form, and a broken one is not checked", () => {
  const spk = concat(
    Uint8Array.of(0x76, 0xa9, 0x14),
    hodlHash160(PUB),
    Uint8Array.of(0x88, 0xac),
  );
  const digest = spendOf(spk).preimageLegacy(0, spk, btc.SigHash.ALL);
  const s = signedBy(digest);
  const pubPush = pushOf(PUB);
  const good = concat(pushOf(s), pubPush);
  const rows = [
    ["shortest pushes", good, [true]],
    ["PUSHDATA1 for the signature", concat(Uint8Array.of(0x4c, s.length), s, pubPush), [true]],
    ["PUSHDATA2 for the signature", concat(Uint8Array.of(0x4d, s.length, 0x00), s, pubPush), [true]],
    ["PUSHDATA4 for the signature", concat(Uint8Array.of(0x4e), u32le(s.length), s, pubPush), [true]],
    ["an empty item before the signature", concat(Uint8Array.of(0x00), good), [true]],
    [
      "a 75-byte item before the signature",
      concat(Uint8Array.of(0x4b), new Uint8Array(75).fill(0x01), good),
      [true],
    ],
    [
      "a 76-byte item before the signature",
      concat(Uint8Array.of(0x4c, 0x4c), new Uint8Array(76).fill(0x01), good),
      [true],
    ],
    [
      "a 256-byte PUSHDATA2 item before the signature",
      concat(Uint8Array.of(0x4d, 0x00, 0x01), new Uint8Array(256).fill(0x01), good),
      [true],
    ],
    [
      "a 256-byte PUSHDATA4 item before the signature",
      concat(Uint8Array.of(0x4e, 0x00, 0x01, 0x00, 0x00), new Uint8Array(256).fill(0x01), good),
      [true],
    ],
    [
      "126 extra pushes before the signature",
      concat(...Array.from({ length: 126 }, () => Uint8Array.of(0x01, 0x01)), good),
      [true],
    ],
    [
      "127 extra pushes before the signature",
      concat(...Array.from({ length: 127 }, () => Uint8Array.of(0x01, 0x01)), good),
      [null],
    ],
    ["a trailing PUSHDATA1 opcode", concat(good, Uint8Array.of(0x4c)), [null]],
    ["a trailing PUSHDATA2 opcode", concat(good, Uint8Array.of(0x4d)), [null]],
    ["a truncated PUSHDATA2 length", concat(good, Uint8Array.of(0x4d, 0x01)), [null]],
    ["a trailing PUSHDATA4 opcode", concat(good, Uint8Array.of(0x4e)), [null]],
    ["a truncated PUSHDATA4 length", concat(good, Uint8Array.of(0x4e, 0x01)), [null]],
    ["two bytes of a PUSHDATA4 length", concat(good, Uint8Array.of(0x4e, 0x01, 0x00)), [null]],
    ["a NOP that would read as a long push", concat(Uint8Array.of(0x61, 0x01, 0x00, 0x00, 0x00, 0x01), good), [null]],
    ["a nearly complete PUSHDATA4 length", concat(good, Uint8Array.of(0x4e, 0x01, 0x00, 0x00)), [null]],
    ["an oversized PUSHDATA4 length", concat(good, Uint8Array.of(0x4e, 0xff, 0xff, 0xff, 0xff)), [null]],
    ["a PUSHDATA1 item without its data", concat(good, Uint8Array.of(0x4c, 0x01)), [null]],
    ["a direct push without its data", concat(good, Uint8Array.of(0x05, 0x01)), [null]],
  ];
  for (const opcode of [0x4f, 0x50, 0x51, 0x60, 0x61]) {
    rows.push([
      "a non-push opcode before the signature",
      concat(Uint8Array.of(opcode), good),
      [null],
    ]);
  }

  // Extra legacy stack items are allowed, but malformed pushes are not checked.
  for (const [label, scriptSig, expected] of rows) {
    assert.deepEqual(finalVerdicts({ spk, scriptSig }), expected, label);
  }
});
test("a final witness is read with Bitcoin Core's rules for lengths", () => {
  const keys = Array.from({ length: 8 }, (_, i) => new Uint8Array(32).fill(i + 1));
  const script8 = concat(
    hex("51"),
    ...keys.map((key) => concat(hex("21"), nobleSecp256k1.getPublicKey(key, true))),
    hex("58ae"),
  );
  assert.equal(script8.length, 275);
  const spk = p2wshOf(script8);
  const digest = spendOf(spk).preimageWitnessV0(0, script8, btc.SigHash.ALL, 100_000n);
  const sig = signedBy(digest, keys[0]);
  const parts = ({
    count = hex("03"),
    empty = hex("00"),
    sigLength = compactSize(sig.length),
    scriptLength = hex("fd1301"),
  } = {}) => concat(count, empty, sigLength, sig, scriptLength, script8);
  const good = parts();
  assert.deepEqual(good, witnessOf([new Uint8Array(), sig, script8]));
  const verdicts = (witness) =>
    finalVerdicts({ spk, witness });
  assert.deepEqual(verdicts(good), [true]);

  for (const witness of [
    parts({ count: hex("fd0300") }),
    parts({ count: hex("fe03000000") }),
    parts({ empty: hex("fd0000") }),
    parts({ sigLength: concat(hex("fd"), compactSize(sig.length), hex("00")) }),
    parts({ scriptLength: hex("fe13010000") }),
    parts({ scriptLength: concat(hex("ff1301"), new Uint8Array(6)) }),
    hex("fd"),
    hex("fd03"),
    hex("03"),
    good.slice(0, -1),
    concat(good, hex("00")),
    hex("01ff"),
    hex("01fe000001"),
  ]) {
    assert.deepEqual(verdicts(witness), [null], hexOf(witness.subarray(0, 12)));
  }

  const other = (n) => new Uint8Array(n).fill(0x61);
  for (const witness of [
    concat(hex("01fc"), other(252)),
    concat(hex("01fdfd00"), other(253)),
    concat(hex("01fdffff"), other(65535)),
    concat(hex("01fe00000100"), other(65536)),
  ]) {
    assert.deepEqual(verdicts(witness), [false], hexOf(witness.subarray(0, 12)));
  }
  for (const witness of [
    concat(hex("01fdfc00"), other(252)),
    concat(hex("01feffff0000"), other(65535)),
  ]) {
    assert.deepEqual(verdicts(witness), [null], hexOf(witness.subarray(0, 12)));
  }

  const empties = (n) => Array.from({ length: n }, () => new Uint8Array());
  assert.deepEqual(verdicts(witnessOf([...empties(126), sig, script8])), [false]);
  assert.deepEqual(verdicts(witnessOf([...empties(127), sig, script8])), [null]);
});

test("a decoder problem counts only for the input, the family and the signature it names", () => {
  const docWith = (after, problems) => {
    const doc = structuredClone(psbtInspectDoc(after));
    doc.problems = [...(doc.problems ?? []), ...problems];
    return doc;
  };
  const verify = ({ before, after }, problems = []) =>
    psbtSignerAuditVerification(
      psbtInspectDoc(before),
      docWith(
        after,
        problems.map((problem) => ({
          scope: "input 0",
          severity: "warning",
          ...problem,
        })),
      ),
    );
  const validOf = (fixture, problem) =>
    verify(fixture, problem === undefined ? [] : [problem]).signatures[0].valid;

  const keyFixture = taprootKeyFixture();
  const scriptFixture = taprootScriptFixture();
  const ecdsaFixture = segwitFixture();
  for (const fixture of [keyFixture, scriptFixture, ecdsaFixture]) {
    assert.equal(validOf(fixture), true);
  }

  const leafMessage =
    `script-path signature (xonly ${hexOf(LEAF_XONLY).slice(0, 16)}…) does not verify`;
  assert.equal(
    validOf(keyFixture, {
      code: "tap_sig_invalid",
      message: "key-path signature does not verify",
    }),
    false,
  );
  assert.equal(
    validOf(keyFixture, {
      code: "tap_sig_invalid",
      message: "the key-path signature does not verify",
    }),
    null,
  );
  assert.equal(
    validOf(keyFixture, { code: "tap_sig_invalid", message: leafMessage }),
    true,
  );
  assert.equal(
    validOf(keyFixture, { code: "partial_sig_invalid", message: "unattributed" }),
    true,
  );
  assert.equal(
    validOf(keyFixture, {
      code: "partial_sig_invalid",
      message: "key-path signature does not verify",
    }),
    true,
  );
  assert.equal(
    validOf(ecdsaFixture, {
      code: "partial_sig_invalid",
      message: "key-path signature does not verify",
    }),
    null,
  );
  assert.equal(
    validOf(keyFixture, { code: "partial_sig_on_taproot", message: "unattributed" }),
    true,
  );

  assert.equal(
    validOf(scriptFixture, { code: "tap_sig_invalid", message: leafMessage }),
    false,
  );
  assert.equal(
    validOf(scriptFixture, {
      code: "tap_sig_invalid",
      message: "key-path signature does not verify",
    }),
    true,
  );
  assert.equal(
    validOf(scriptFixture, { code: "tap_sig_invalid", message: "unattributed" }),
    null,
  );
  assert.equal(
    validOf(scriptFixture, {
      code: "partial_sig_invalid",
      message:
        `partial signature (pubkey ${hexOf(LEAF_XONLY).slice(0, 16)}…) does not verify`,
    }),
    true,
  );

  const mine =
    `partial signature (pubkey ${hexOf(PUB).slice(0, 16)}…) does not verify`;
  assert.equal(
    validOf(ecdsaFixture, { code: "partial_sig_invalid", message: mine }),
    false,
  );
  assert.equal(
    validOf(ecdsaFixture, { code: "tap_sig_invalid", message: "unattributed" }),
    true,
  );
  assert.equal(
    validOf(ecdsaFixture, {
      code: "tap_sig_invalid",
      message: "key-path signature does not verify",
    }),
    true,
  );
  assert.equal(
    validOf(ecdsaFixture, {
      code: "partial_sig_invalid",
      message: "ECDSA " + mine,
    }),
    false,
  );
  for (const problems of [
    [
      { code: "partial_sig_unchecked", message: mine },
      { code: "partial_sig_invalid", message: mine },
    ],
    [
      { code: "partial_sig_invalid", message: mine },
      { code: "partial_sig_unchecked", message: mine },
    ],
  ]) {
    assert.equal(verify(ecdsaFixture, problems).signatures[0].valid, false);
  }
  // A signature problem that names no input could mean any of them.
  for (const scope of ["input 00x", "the input 0", "input 0 and more", "input", ""]) {
    const { complete, signatures } = verify(ecdsaFixture, [{ scope, code: "partial_sig_invalid", message: mine }]);
    assert.deepEqual(signatures.map((signature) => signature.valid), [null], scope);
    assert.equal(complete, true, scope);
  }
  const finalFixture = finalSegwitFixture();
  assert.equal(validOf(finalFixture), true);
  assert.equal(
    validOf(finalFixture, { scope: "input", code: "partial_sig_invalid", message: mine }),
    null,
  );
  assert.equal(
    validOf(ecdsaFixture, { code: "missing_witness_utxo", message: "unattributed" }),
    true,
  );

  const tx = new btc.Transaction(SCURE_ANY);
  for (let i = 0; i < 12; i++) {
    tx.addInput({
      txid: (i + 1).toString(16).padStart(2, "0").repeat(32),
      index: 0,
      witnessUtxo: { script: spkOf(btc.p2wpkh(PUB)), amount: 100_000n },
    });
  }
  tx.addOutput({ script: DEST, amount: 90_000n });
  const before = tx.toPSBT();
  tx.sign(PRIV);
  const many = { before, after: tx.toPSBT() };
  for (const [scope, bad] of [["input 11", 11], ["input 1", 1]]) {
    const valids = verify(many, [
      { scope, code: "partial_sig_invalid", message: mine },
    ]).signatures.map((signature) => signature.valid);
    assert.deepEqual(valids, Array.from({ length: 12 }, (_, i) => i !== bad));
  }
  const everywhere = verify(many, [{ scope: "input", code: "partial_sig_invalid", message: mine }]).signatures.map((signature) => signature.valid);
  assert.deepEqual(everywhere, Array.from({ length: 12 }, () => null));
});

test("one key in two leaves: a problem that names the key leaves each signature unchecked, never invalid", () => {
  const leafA = LEAF_SCRIPT;
  const leafB = concat(hex("20"), LEAF_XONLY, hex("ad51"));
  const payment = btc.p2tr(
    TAP_INTERNAL,
    [
      { script: leafA, leafVersion: 0xc0 },
      { script: leafB, leafVersion: 0xc0 },
    ],
    undefined,
    true,
  );
  const spk = spkOf(payment);
  const makeTx = () => {
    const tx = new btc.Transaction(SCURE_ANY);
    tx.addInput({
      txid: "88".repeat(32),
      index: 0,
      witnessUtxo: { script: spk, amount: 50_000n },
      tapInternalKey: TAP_INTERNAL,
      tapLeafScript: payment.tapLeafScript,
    });
    tx.addOutput({ script: DEST, amount: 40_000n });
    return tx;
  };
  const tx = makeTx();
  const digestFor = (leaf) =>
    tx.preimageWitnessV1(
      0,
      [spk],
      btc.SigHash.DEFAULT,
      [50_000n],
      undefined,
      leaf,
      0xc0,
    );
  const entryFor = (leaf) => [
    { pubKey: LEAF_XONLY, leafHash: leafHashOf(leaf) },
    nobleSchnorr.sign(digestFor(leaf), LEAF_PRIV),
  ];
  const entryA = entryFor(leafA);
  const entryB = entryFor(leafB);
  const before = tx.toPSBT();
  tx.updateInput(0, { tapScriptSig: [entryA, entryB] }, true);
  const after = tx.toPSBT();
  const problem = {
    scope: "input 0",
    code: "tap_sig_invalid",
    severity: "warning",
    message:
      `script-path signature (xonly ${hexOf(LEAF_XONLY).slice(0, 16)}…) does not verify`,
  };
  const valids = (afterPsbt, problems = []) => {
    const doc = structuredClone(psbtInspectDoc(afterPsbt));
    doc.problems = [...(doc.problems ?? []), ...problems];
    return psbtSignerAuditVerification(psbtInspectDoc(before), doc).signatures.map(
      (signature) => signature.valid,
    );
  };
  assert.deepEqual(valids(after), [true, true]);
  assert.deepEqual(valids(after, [problem]), [null, null]);

  const onlyB = makeTx();
  onlyB.updateInput(0, { tapScriptSig: [entryB] }, true);
  assert.deepEqual(valids(onlyB.toPSBT(), [problem]), [false]);
});

test("a leaf with OP_CODESEPARATOR is never called valid, and its neighbour is checked", () => {
  const leafA = concat(hex("ab20"), MULTI_PUB[0].slice(1), hex("ac"));
  const leafB = LEAF_SCRIPT;
  const payment = btc.p2tr(
    TAP_INTERNAL,
    [
      { script: leafA, leafVersion: 0xc0 },
      { script: leafB, leafVersion: 0xc0 },
    ],
    undefined,
    true,
  );
  const spk = spkOf(payment);
  const keyFor = (leaf, pubKey) =>
    "14" + hexOf(pubKey) + hexOf(leafHashOf(leaf));
  const verdictsFor = (separatorOfA) => {
    const tx = new btc.Transaction(SCURE_ANY);
    tx.addInput({
      txid: "88".repeat(32),
      index: 0,
      witnessUtxo: { script: spk, amount: 50_000n },
      tapInternalKey: TAP_INTERNAL,
      tapLeafScript: payment.tapLeafScript,
    });
    tx.addOutput({ script: DEST, amount: 40_000n });
    const digestFor = (leaf, separator) =>
      tx.preimageWitnessV1(
        0,
        [spk],
        btc.SigHash.DEFAULT,
        [50_000n],
        separator,
        leaf,
        0xc0,
      );
    const entryFor = (leaf, pubKey, privKey, separator) => [
      { pubKey, leafHash: leafHashOf(leaf) },
      nobleSchnorr.sign(digestFor(leaf, separator), privKey),
    ];
    const before = tx.toPSBT();
    tx.updateInput(
      0,
      {
        tapScriptSig: [
          entryFor(
            leafA,
            MULTI_PUB[0].slice(1),
            MULTI_PRIV[0],
            separatorOfA,
          ),
          entryFor(leafB, LEAF_XONLY, LEAF_PRIV, undefined),
        ],
      },
      true,
    );
    const result = psbtSignerAuditVerification(
      psbtInspectDoc(before),
      psbtInspectDoc(tx.toPSBT()),
    );
    const signatureA = result.signatures.find(
      (signature) => signature.key === keyFor(leafA, MULTI_PUB[0].slice(1)),
    );
    const signatureB = result.signatures.find(
      (signature) => signature.key === keyFor(leafB, LEAF_XONLY),
    );
    assert.ok(signatureA);
    assert.ok(signatureB);
    return [signatureA.valid, signatureB.valid];
  };
  assert.deepEqual(
    verdictsFor(0),
    [null, true],
    "signed for the separator's position",
  );
  // The decoder knows the separator's position and reports this one as invalid.
  assert.deepEqual(
    verdictsFor(undefined),
    [false, true],
    "signed as if the leaf had no separator",
  );
});

test("the check limit holds for every kind of signature", () => {
  const repeated = (doc, count) => {
    const copy = structuredClone(doc);
    const input = copy.tx.inputs[0];
    const pairs = copy.inputs[0];
    copy.tx.inputs = Array.from({ length: count }, (_, index) => ({
      ...structuredClone(input),
      txid: (index + 1).toString(16).padStart(64, "0"),
    }));
    copy.inputs = Array.from({ length: count }, () => structuredClone(pairs));
    return copy;
  };
  const fixtures = [
    segwitFixture,
    legacyFixture,
    taprootKeyFixture,
    taprootScriptFixture,
    finalSegwitFixture,
    finalLegacyFixture,
    finalTaprootKeyFixture,
  ];
  for (const fixture of fixtures) {
    const { before, after } = fixture();
    const beforeDoc = psbtInspectDoc(before);
    const afterDoc = psbtInspectDoc(after);
    for (const count of [
      SIGNER_AUDIT_MAX_SIGNATURE_CHECKS,
      SIGNER_AUDIT_MAX_SIGNATURE_CHECKS + 1,
    ]) {
      const result = psbtSignerAuditVerification(
        repeated(beforeDoc, count),
        repeated(afterDoc, count),
      );
      const list = result.signatures;
      assert.equal(
        result.complete,
        count === SIGNER_AUDIT_MAX_SIGNATURE_CHECKS,
        fixture.name,
      );
      assert.equal(list.length, count, fixture.name);
      assert.ok(list.every((signature, index) => (
        signature.valid === (index < SIGNER_AUDIT_MAX_SIGNATURE_CHECKS ? false : null)
      )), fixture.name);
    }
  }
  // A final script-path spend is read by psbtTaprootVerification only.
  const finalScript = psbtInspectDoc(finalTaprootScriptFixture().after);
  for (const count of [SIGNER_AUDIT_MAX_SIGNATURE_CHECKS, SIGNER_AUDIT_MAX_SIGNATURE_CHECKS + 1]) {
    const { complete, entries } = psbtTaprootVerification(repeated(finalScript, count));
    assert.equal(complete, count === SIGNER_AUDIT_MAX_SIGNATURE_CHECKS, "final script path");
    assert.equal(entries.length, count, "final script path");
    assert.ok(entries.every((entry, index) => (
      entry.kind === "final-script" &&
      entry.valid === (index < SIGNER_AUDIT_MAX_SIGNATURE_CHECKS ? false : null)
    )), "final script path");
  }
});

test("a partial signature that is malformed or of another type is left unchecked", () => {
  const { before, after } = segwitFixture();
  const pair = psbtInspectDoc(after).inputs[0].find(
    (current) => current.name === "PSBT_IN_PARTIAL_SIG",
  );
  const good = pair.value;
  const change = (changed, dropUtxo = false) => {
    const beforeDoc = psbtInspectDoc(before);
    const afterDoc = psbtInspectDoc(after);
    afterDoc.inputs[0] = afterDoc.inputs[0]
      .filter((current) => !dropUtxo || current.name !== "PSBT_IN_WITNESS_UTXO")
      .map((current) => (
        current.name === "PSBT_IN_PARTIAL_SIG" ? structuredClone(changed) : current
      ));
    return psbtSignerAuditVerification(beforeDoc, afterDoc).signatures[0].valid;
  };

  assert.equal(change(pair), true, "unchanged partial signature");

  const badValues = [
    ["sighash type zero", good.slice(0, -2) + "00"],
    ["sighash type none", good.slice(0, -2) + "02"],
    ["sighash type single", good.slice(0, -2) + "03"],
    ["sighash all with anyone can pay", good.slice(0, -2) + "81"],
    ["sighash none with anyone can pay", good.slice(0, -2) + "82"],
    ["sighash single with anyone can pay", good.slice(0, -2) + "83"],
    ["eight byte signature", "30" + "11".repeat(6) + "01"],
    ["seventy four byte signature", "30" + "11".repeat(72) + "01"],
    ["non hexadecimal signature", "zz"],
    ["odd length signature", good.slice(0, -1)],
  ];
  for (const [label, value] of badValues) {
    assert.equal(change({ ...pair, value }), null, label);
  }

  const withoutDecoded = structuredClone(pair);
  delete withoutDecoded.decoded;
  assert.equal(
    change(withoutDecoded),
    true,
    "public key recovered from the pair key",
  );

  const malformedKey = structuredClone(pair);
  delete malformedKey.decoded;
  malformedKey.key = "02" + "zz".repeat(33);
  assert.equal(change(malformedKey), null, "malformed public key in the pair key");

  const otherKey = structuredClone(pair);
  otherKey.decoded = { pubkey: hexOf(MULTI_PUB[0]) };
  assert.equal(change(otherKey), false, "partial signature for another public key");
  assert.equal(change(pair, true), null, "missing witness utxo");
});

test("a Taproot signature must have a right size, type, output, key and leaf", () => {
  const fixture = taprootScriptFixture();
  const pair = psbtInspectDoc(fixture.after).inputs[0].find(
    (current) => current.name === "PSBT_IN_TAP_SCRIPT_SIG",
  );
  const verify = (beforeDoc, afterDoc) => (
    psbtSignerAuditVerification(beforeDoc, afterDoc).signatures[0].valid
  );
  const change = (changed, { dropLeaf = false, dropSentUtxo = false } = {}) => {
    const beforeDoc = psbtInspectDoc(fixture.before);
    const afterDoc = psbtInspectDoc(fixture.after);
    afterDoc.inputs[0] = afterDoc.inputs[0].map((current) => (
      current.name === "PSBT_IN_TAP_SCRIPT_SIG" ? structuredClone(changed) : current
    ));
    if (dropLeaf) {
      afterDoc.inputs[0] = afterDoc.inputs[0].filter(
        (current) => current.name !== "PSBT_IN_TAP_LEAF_SCRIPT",
      );
    }
    if (dropSentUtxo) {
      beforeDoc.inputs[0] = beforeDoc.inputs[0].filter(
        (current) => current.name !== "PSBT_IN_WITNESS_UTXO",
      );
    }
    return verify(beforeDoc, afterDoc);
  };

  const payment = btc.p2tr(TAP_INTERNAL, {
    script: LEAF_SCRIPT,
    leafVersion: 0xc0,
  });
  const spk = spkOf(payment);
  const tx = new btc.Transaction(SCURE_ANY);
  tx.addInput({
    txid: "33".repeat(32),
    index: 0,
    witnessUtxo: { script: spk, amount: 50_000n },
    tapInternalKey: TAP_INTERNAL,
    tapLeafScript: payment.tapLeafScript,
  });
  tx.addOutput({ script: DEST, amount: 40_000n });
  const signedLeaf = (type) => nobleSchnorr.sign(
    tx.preimageWitnessV1(
      0,
      [spk],
      type,
      [50_000n],
      undefined,
      LEAF_SCRIPT,
      0xc0,
    ),
    LEAF_PRIV,
  );
  const D = hexOf(signedLeaf(btc.SigHash.DEFAULT));
  const A = hexOf(signedLeaf(btc.SigHash.ALL));

  const valueCases = [
    ["default signature", D, true],
    ["explicit all signature", A + "01", true],
    ["default signature with an all type", D + "01", false],
    ["all signature with no type byte", A, false],
    ["all signature with a zero type", A + "00", null],
    ["all signature with a none type", A + "02", null],
    ["all signature with a single type", A + "03", null],
    ["all signature with all anyone can pay", A + "81", null],
    ["all signature with none anyone can pay", A + "82", null],
    ["all signature with single anyone can pay", A + "83", null],
    ["all signature with an unknown type", A + "04", null],
    ["default signature missing one byte", D.slice(0, -2), null],
    ["signature with two trailing bytes", A + "0100", null],
  ];
  for (const [label, value, expected] of valueCases) {
    assert.equal(change({ ...pair, value }), expected, label);
  }

  const withoutDecoded = structuredClone(pair);
  delete withoutDecoded.decoded;
  assert.equal(
    change(withoutDecoded),
    true,
    "leaf key and hash recovered from the pair key",
  );

  const leafHash = hexOf(leafHashOf(LEAF_SCRIPT));
  const decodedCases = [
    [
      "thirty one byte leaf key",
      { xonly: hexOf(LEAF_XONLY).slice(2), leafHash },
      null,
    ],
    [
      "thirty one byte leaf hash",
      { xonly: hexOf(LEAF_XONLY), leafHash: "11".repeat(31) },
      null,
    ],
    [
      "undeclared leaf hash",
      { xonly: hexOf(LEAF_XONLY), leafHash: "11".repeat(32) },
      null,
    ],
    [
      "another leaf key",
      { xonly: hexOf(TAP_INTERNAL), leafHash },
      false,
    ],
  ];
  for (const [label, decoded, expected] of decodedCases) {
    const changed = structuredClone(pair);
    changed.decoded = decoded;
    assert.equal(change(changed), expected, label);
  }

  assert.equal(
    change(pair, { dropLeaf: true }),
    null,
    "missing tap leaf script",
  );
  assert.equal(
    change(pair, { dropSentUtxo: true }),
    null,
    "missing witness utxo in the sent document",
  );

  const segwit = segwitFixture();
  const sent = psbtInspectDoc(segwit.before);
  const returned = structuredClone(sent);
  returned.inputs[0].push(structuredClone(pair));
  assert.equal(
    verify(sent, returned),
    false,
    "taproot leaf signature on a non taproot output",
  );

  const keyFixture = taprootKeyFixture();
  const keyPair = psbtInspectDoc(keyFixture.after).inputs[0].find(
    (current) => current.name === "PSBT_IN_TAP_KEY_SIG",
  );
  const changeKey = (changed) => {
    const afterDoc = psbtInspectDoc(keyFixture.after);
    afterDoc.inputs[0] = afterDoc.inputs[0].map((current) => (
      current.name === "PSBT_IN_TAP_KEY_SIG" ? structuredClone(changed) : current
    ));
    return verify(psbtInspectDoc(keyFixture.before), afterDoc);
  };
  assert.equal(changeKey(keyPair), true, "unchanged taproot key signature");

  const keyCases = [
    ["key signature with an all type", keyPair.value + "01", false],
    ["key signature with a zero type", keyPair.value + "00", null],
    ["key signature with a none type", keyPair.value + "02", null],
    ["key signature missing one byte", keyPair.value.slice(0, -2), null],
  ];
  for (const [label, value, expected] of keyCases) {
    assert.equal(changeKey({ ...keyPair, value }), expected, label);
  }
});

test("a final scriptSig keeps the size limits of a stack item, a redeem script and a script", () => {
  const C = concat(Uint8Array.of(0x21), PUB, Uint8Array.of(0xac));
  const spk = p2shOf(C);
  const sig = signedBy(spendOf(spk).preimageLegacy(0, C, btc.SigHash.ALL));
  const filler = (n) => new Uint8Array(n).fill(0x61);
  const rows = [
    [
      "an unused item of 520 bytes",
      { spk, scriptSig: concat(pushOf(filler(520)), pushOf(sig), pushOf(C)) },
      [true],
    ],
    [
      "an unused item of 521 bytes",
      { spk, scriptSig: concat(pushOf(filler(521)), pushOf(sig), pushOf(C)) },
      [false],
    ],
    [
      "nineteen unused items of 500 bytes",
      {
        spk,
        scriptSig: concat(
          ...Array.from({ length: 19 }, () => pushOf(filler(500))),
          pushOf(sig),
          pushOf(C),
        ),
      },
      [true],
    ],
    [
      "twenty unused items of 500 bytes, more than 10,000 bytes",
      {
        spk,
        scriptSig: concat(
          ...Array.from({ length: 20 }, () => pushOf(filler(500))),
          pushOf(sig),
          pushOf(C),
        ),
      },
      [false],
    ],
    [
      "a redeem script of 520 bytes that is not read here",
      { spk: p2shOf(filler(520)), scriptSig: pushOf(filler(520)) },
      [null],
    ],
    [
      "a redeem script of 521 bytes",
      { spk: p2shOf(filler(521)), scriptSig: pushOf(filler(521)) },
      [false],
    ],
  ];
  for (const [label, input, expected] of rows) {
    assert.deepEqual(finalVerdicts(input), expected, label);
  }
});

test("a Taproot signature is checked only against a leaf record that can be read", () => {
  const { before, after } = taprootScriptFixture();
  const rows = [
    ["unchanged", null, true],
    [
      "a decode error",
      (pair) => {
        pair.decodeError = "bad";
      },
      null,
    ],
    [
      "decoded deleted",
      (pair) => {
        delete pair.decoded;
      },
      null,
    ],
    [
      "another pair name",
      (pair) => {
        pair.name = "PSBT_IN_TAP_LEAF_OTHER";
      },
      null,
    ],
    [
      "a two-byte leaf version",
      (pair) => {
        pair.decoded = { ...pair.decoded, leafVersion: "c0c0" };
      },
      null,
    ],
    [
      "a non-hex leaf version",
      (pair) => {
        pair.decoded = { ...pair.decoded, leafVersion: "zz" };
      },
      null,
    ],
    [
      "an unsupported leaf version",
      (pair) => {
        pair.decoded = { ...pair.decoded, leafVersion: "c2" };
      },
      null,
    ],
    [
      "a non-hex script",
      (pair) => {
        pair.decoded = { ...pair.decoded, script: "zz" };
      },
      null,
    ],
  ];
  for (const [label, change, expected] of rows) {
    const beforeDoc = psbtInspectDoc(before);
    const afterDoc = psbtInspectDoc(after);
    const pair = afterDoc.inputs[0].find((pair) => pair.name === "PSBT_IN_TAP_LEAF_SCRIPT");
    if (change) change(pair);
    assert.equal(psbtSignerAuditVerification(beforeDoc, afterDoc).signatures[0].valid, expected, label);
  }
});

// The leaf hash covers version, length and script without separators, so a record with a longer version can have the hash of another script.
test("a leaf record whose version hides the start of the script is not used", () => {
  const signed = concat(hex("012375"), LEAF_SCRIPT);
  const shown = concat(hex("75"), LEAF_SCRIPT);
  assert.deepEqual(taggedHash("TapLeaf", hex("c02501"), Uint8Array.of(shown.length), shown), leafHashOf(signed));
  const payment = btc.p2tr(TAP_INTERNAL, { script: LEAF_SCRIPT, leafVersion: 0xc0 });
  const spk = spkOf(payment);
  const tx = new btc.Transaction();
  tx.addInput({ txid: "33".repeat(32), index: 0, witnessUtxo: { script: spk, amount: 50_000n }, tapInternalKey: TAP_INTERNAL, tapLeafScript: payment.tapLeafScript });
  tx.addOutput({ script: DEST, amount: 40_000n });
  const signature = nobleSchnorr.sign(tx.preimageWitnessV1(0, [spk], btc.SigHash.DEFAULT, [50_000n], undefined, signed, 0xc0), LEAF_PRIV);
  const verdict = (record) => {
    const before = psbtInspectDoc(tx.toPSBT());
    const after = structuredClone(before);
    const pair = after.inputs[0].find((pair) => pair.name === "PSBT_IN_TAP_LEAF_SCRIPT");
    pair.decoded = { ...pair.decoded, ...record };
    after.inputs[0].push({ name: "PSBT_IN_TAP_SCRIPT_SIG", key: "14" + hexOf(LEAF_XONLY) + hexOf(leafHashOf(signed)), value: hexOf(signature), decoded: { xonly: hexOf(LEAF_XONLY), leafHash: hexOf(leafHashOf(signed)), signature: hexOf(signature) } });
    return psbtSignerAuditVerification(before, after).signatures.map((entry) => entry.valid);
  };
  assert.deepEqual(verdict({ script: hexOf(signed), leafVersion: "c0" }), [true]);
  assert.deepEqual(verdict({ script: hexOf(shown), leafVersion: "c02501" }), [null]);
  assert.deepEqual(verdict({ script: hexOf(shown), leafVersion: "c0" }), [null]);
});

test("an empty record in an input changes no verdict", () => {
  for (const fixture of [
    segwitFixture,
    taprootKeyFixture,
    taprootScriptFixture,
    finalSegwitFixture,
    finalLegacyFixture,
    finalTaprootKeyFixture,
  ]) {
    const { before, after } = fixture();
    const first = psbtSignerAuditVerification(psbtInspectDoc(before), psbtInspectDoc(after))
      .signatures.map(({ valid }) => valid);
    assert.ok(first.every((valid) => valid === true), fixture.name);

    const beforeDoc = psbtInspectDoc(before);
    const afterDoc = psbtInspectDoc(after);
    for (const doc of [beforeDoc, afterDoc]) {
      doc.inputs[0].unshift(null);
      doc.inputs[0].push(null);
    }
    const second = psbtSignerAuditVerification(beforeDoc, afterDoc)
      .signatures.map(({ valid }) => valid);
    assert.deepEqual(second, first, fixture.name);
  }
});

// #1485 contract: a supported final spend is valid only with its actual
// sibling fields, one coherent UTXO claim, a serializable transaction and
// available verification budgets. BIP-141/147 stack rules remain consensus
// rules, not relay policy. Signatures below come from scure/noble above.
const finalField = (doc, name) => doc.inputs[0].find((pair) => pair.name === name);
const emptyFinalScriptSig = () => ({ key: "07", name: "PSBT_IN_FINAL_SCRIPTSIG", value: "", decoded: { hex: "" } });
const FINAL_FIXTURES = [finalSegwitFixture, finalP2wshFixture, finalTaprootKeyFixture, finalWrappedFixture, () => finalSegwitMultisigFixture(true), finalLegacyFixture, finalLegacyMultisigFixture];

test("final follow-up: a sent witness is verified before its newly added scriptSig", () => {
  for (const fixture of FINAL_FIXTURES.slice(0, 5)) {
    for (const corrupt of [false, true]) {
      const { before, after } = fixture();
      const beforeDoc = psbtInspectDoc(before), afterDoc = psbtInspectDoc(after);
      if (!finalField(afterDoc, "PSBT_IN_FINAL_SCRIPTSIG")) afterDoc.inputs[0].push(emptyFinalScriptSig());
      const witness = finalField(afterDoc, "PSBT_IN_FINAL_SCRIPTWITNESS");
      if (corrupt) {
        const items = finalWitnessStack(hex(witness.value));
        const signature = items.find((item) => item.length >= 64);
        signature[10] ^= 1;
        witness.value = hexOf(serializeWitness(items));
      }
      beforeDoc.inputs[0].push(structuredClone(witness));
      const result = psbtSignerAuditVerification(beforeDoc, afterDoc);
      assert.deepEqual(result.signatures.map((entry) => entry.valid), [!corrupt], `${fixture.name}, corrupt=${corrupt}`);
    }
  }
});

test("final follow-up: a native witness checks a sent scriptSig's actual bytes", () => {
  for (const fixture of [finalSegwitFixture, finalP2wshFixture, finalTaprootKeyFixture]) {
    for (const [value, expected] of [["", true], ["00", false], ["4c", false], ["zz", null]]) {
      const { before, after } = fixture();
      const beforeDoc = psbtInspectDoc(before), afterDoc = psbtInspectDoc(after);
      const scriptSig = { ...emptyFinalScriptSig(), value };
      beforeDoc.inputs[0].push(scriptSig);
      afterDoc.inputs[0].push(scriptSig);
      assert.equal(psbtSignerAuditVerification(beforeDoc, afterDoc).signatures[0].valid, expected, `${fixture.name}, ${value}`);
    }
  }
});

test("final follow-up: a sent unsupported Taproot witness leaves its scriptSig unverified", () => {
  for (const fixture of [finalTaprootKeyFixture, finalTaprootScriptFixture]) {
    const { before, after } = fixture();
    const beforeDoc = psbtInspectDoc(before), afterDoc = psbtInspectDoc(after);
    const witness = finalField(afterDoc, "PSBT_IN_FINAL_SCRIPTWITNESS");
    if (fixture === finalTaprootKeyFixture) witness.value = hexOf(serializeWitness([...finalWitnessStack(hex(witness.value)), Uint8Array.of(0x50, 0x01)]));
    beforeDoc.inputs[0].push(structuredClone(witness));
    afterDoc.inputs[0].push(emptyFinalScriptSig());
    assert.deepEqual(psbtSignerAuditVerification(beforeDoc, afterDoc).signatures.map((entry) => entry.valid), [null]);
  }
});

test("final follow-up: an unserializable transaction never throws or verifies a final field", () => {
  const mutations = [
    (tx) => { tx.outputs[0].value = "not-an-amount"; },
    (tx) => { tx.outputs[0].scriptPubKey = "0"; },
    (tx) => { tx.inputs[0].txid = "00"; },
    (tx) => { tx.inputs[0].sequence = -1; },
    (tx) => { tx.locktime = -1; },
    (tx) => { tx.outputs[0].value = 2 ** 53; },
    (tx) => { tx.outputs[0].value = ` ${tx.outputs[0].value}`; },
    (tx) => { tx.outputs[0].value += " "; },
    (tx) => { tx.outputs[0].value = ""; },
    (tx) => { tx.outputs[0].value = "-1"; },
    (tx) => { tx.outputs[0].value = -1; },
    (tx) => { tx.outputs[0].value = -1n; },
    (tx) => { tx.outputs[0].value = (2n ** 64n + BigInt(tx.outputs[0].value)).toString(); },
    (tx) => { tx.version += 0.5; },
    (tx) => { tx.locktime += 2 ** 32; },
    (tx) => { tx.inputs[0].vout = 0.5; },
    (tx) => { tx.inputs[0].vout = -1; },
    (tx) => { tx.inputs[0].vout += 2 ** 32; },
    (tx) => { tx.inputs[0].sequence += 2 ** 32; },
  ];
  for (const fixture of FINAL_FIXTURES) {
    const { before, after } = fixture();
    for (const mutate of mutations) {
      const beforeDoc = psbtInspectDoc(before), afterDoc = psbtInspectDoc(after);
      mutate(afterDoc.tx);
      assert.ok(psbtSignerAuditVerification(beforeDoc, afterDoc).signatures.every((entry) => entry.valid === null), fixture.name);
    }
  }
});

test("final follow-up: decoder budget caps valid finals but preserves invalid signatures", () => {
  for (const fixture of FINAL_FIXTURES) {
    const { before, after } = fixture();
    const beforeDoc = psbtInspectDoc(before), afterDoc = psbtInspectDoc(after);
    afterDoc.problems.push({ code: "verification_budget", scope: "psbt", message: "budget exhausted" });
    const result = psbtSignerAuditVerification(beforeDoc, afterDoc);
    assert.equal(result.complete, false);
    assert.ok(result.signatures.every((entry) => entry.valid === null), fixture.name);
  }
  const { before, after } = finalSegwitFixture();
  const afterDoc = psbtInspectDoc(after);
  const flipped = psbtInspectDoc(withFlippedSignatureByte(after, afterDoc, "PSBT_IN_FINAL_SCRIPTWITNESS"));
  flipped.problems.push({ code: "verification_budget", scope: "psbt", message: "budget exhausted" });
  assert.equal(psbtSignerAuditVerification(psbtInspectDoc(before), flipped).signatures[0].valid, false);
});

test("final follow-up: returned UTXO claims cannot replace the spent amount or script", () => {
  for (const fixture of FINAL_FIXTURES.filter((fixture) => fixture !== finalLegacyFixture)) {
    const { before, after } = fixture();
    for (const field of ["value", "scriptPubKey"]) {
      const beforeDoc = psbtInspectDoc(before), afterDoc = psbtInspectDoc(after);
      // Mutate the sent claim, leaving the independently signed returned
      // transaction valid against its own claim. Mixing the two is unsound.
      const utxo = finalField(beforeDoc, "PSBT_IN_WITNESS_UTXO");
      if (field === "value") { utxo.decoded.value = "1"; utxo.value = "0100000000000000" + utxo.value.slice(16); }
      else { utxo.decoded.scriptPubKey = "51"; utxo.value = utxo.value.slice(0, 16) + "0151"; }
      const verification = psbtSignerAuditVerification(beforeDoc, afterDoc);
      assert.ok(verification.signatures.every((entry) => entry.valid === null), `${fixture.name}, ${field}`);
      const audit = auditSigner(beforeDoc, afterDoc, { verification });
      assert.ok(audit.findings.some((finding) => finding.code === "UTXO_DECLARATION_CHANGED" && finding.severity === "critical"));
    }
  }
});

// BIP-144/174 CompactSize for a large witness item. This is serialization of
// fixture data, not a digest oracle.
const largeWitness = (script) => hexOf(concat(Uint8Array.of(1, 0xfe), u32le(script.length), script));
test("final follow-up: final P2WSH resolution spends the work budget even without signatures", () => {
  for (const wrapped of [false, true]) {
    for (const wrongHash of [false, true]) {
      const { before, after } = finalSegwitMultisigFixture(wrapped);
      const beforeDoc = psbtInspectDoc(before), afterDoc = psbtInspectDoc(after);
      const script = new Uint8Array(1024 * 1024).fill(0x61); // unsupported OP_NOP script
      const program = concat(Uint8Array.of(0, 32), hodlSha256(wrongHash ? Uint8Array.of(0x51) : script));
      const spk = wrapped ? concat(Uint8Array.of(0xa9, 20), hodlHash160(program), Uint8Array.of(0x87)) : program;
      for (const doc of [beforeDoc, afterDoc]) {
        const utxo = finalField(doc, "PSBT_IN_WITNESS_UTXO");
        utxo.decoded.scriptPubKey = hexOf(spk);
        utxo.value = hexOf(concat(u64le(100_000n), Uint8Array.of(spk.length), spk));
        if (wrapped && finalField(doc, "PSBT_IN_FINAL_SCRIPTSIG")) finalField(doc, "PSBT_IN_FINAL_SCRIPTSIG").value = hexOf(concat(Uint8Array.of(program.length), program));
        doc.tx.inputs = Array.from({ length: 40 }, () => ({ ...doc.tx.inputs[0] }));
      }
      finalField(afterDoc, "PSBT_IN_FINAL_SCRIPTWITNESS").value = largeWitness(script);
      for (const doc of [beforeDoc, afterDoc]) doc.inputs = Array.from({ length: 40 }, () => doc.inputs[0]);
      const result = psbtSignerAuditVerification(beforeDoc, afterDoc);
      assert.equal(result.complete, false, `wrapped=${wrapped}, wrongHash=${wrongHash}`);
      assert.equal(result.signatures.at(-1).valid, null);
      assert.ok(result.signatures.every((entry) => entry.valid !== true));
    }
  }
});

test("final follow-up: a wrapped witness's signature budget is spent once for its two fields", () => {
  // 128 independent 2-of-3 witnesses use exactly 256 signature checks.
  const multi = btc.p2ms(2, FINAL_MULTI_PUB), payment = btc.p2sh(btc.p2wsh(multi));
  const tx = new btc.Transaction();
  for (let index = 0; index < SIGNER_AUDIT_MAX_SIGNATURE_CHECKS / 2; index++) tx.addInput({
    txid: index.toString(16).padStart(64, "0"), index: 0,
    redeemScript: spkOf(btc.p2wsh(multi)), witnessScript: spkOf(multi),
    witnessUtxo: { script: spkOf(payment), amount: 100_000n },
  });
  tx.addOutput({ script: DEST, amount: 90_000n });
  const before = tx.toPSBT();
  for (const key of FINAL_MULTI_PRIV.slice(0, 2)) tx.sign(key);
  const after = finalize(tx);
  const result = psbtSignerAuditVerification(psbtInspectDoc(before), psbtInspectDoc(after));
  assert.equal(result.complete, true);
  assert.equal(result.signatures.length, SIGNER_AUDIT_MAX_SIGNATURE_CHECKS);
  assert.ok(result.signatures.every((entry) => entry.valid === true));
});

test("final follow-up: legacy extra stack items are not witness CLEANSTACK", () => {
  // Bitcoin Core's CLEANSTACK is policy for legacy but BIP-141 consensus for
  // v0 witness. In multisig the dummy is immediately below the signatures,
  // not the bottom of a legacy stack containing unused items.
  for (const fixture of [finalLegacyFixture, finalLegacyMultisigFixture]) {
    const { before, after } = fixture();
    const beforeDoc = psbtInspectDoc(before), afterDoc = psbtInspectDoc(after);
    finalField(afterDoc, "PSBT_IN_FINAL_SCRIPTSIG").value = "0101" + finalField(afterDoc, "PSBT_IN_FINAL_SCRIPTSIG").value;
    assert.equal(psbtSignerAuditVerification(beforeDoc, afterDoc).signatures[0].valid, true, fixture.name);
  }
  for (const fixture of [finalP2wshFixture, finalSegwitMultisigFixture]) {
    const { before, after } = fixture();
    const beforeDoc = psbtInspectDoc(before), afterDoc = psbtInspectDoc(after);
    const witness = finalField(afterDoc, "PSBT_IN_FINAL_SCRIPTWITNESS");
    witness.value = hexOf(serializeWitness([Uint8Array.of(1), ...finalWitnessStack(hex(witness.value))]));
    assert.equal(psbtSignerAuditVerification(beforeDoc, afterDoc).signatures[0].valid, false);
  }
});

test("final follow-up: legacy spends reject unexpected witness data but allow an empty witness", () => {
  for (const fixture of [finalLegacyFixture, finalLegacyMultisigFixture]) {
    const { before, after } = fixture();
    for (const [value, expected] of [["00", true], ["010101", false], ["01", null]]) {
      const beforeDoc = psbtInspectDoc(before), afterDoc = psbtInspectDoc(after);
      const witness = { key: "08", name: "PSBT_IN_FINAL_SCRIPTWITNESS", value, decoded: {} };
      beforeDoc.inputs[0].push(witness);
      afterDoc.inputs[0].push(witness);
      assert.equal(psbtSignerAuditVerification(beforeDoc, afterDoc).signatures[0].valid, expected, `${fixture.name}, ${value}`);
    }
  }
});

test("final follow-up: legacy extra stack items still obey the 10000-byte script limit", () => {
  const { before, after } = finalLegacyFixture();
  const beforeDoc = psbtInspectDoc(before), afterDoc = psbtInspectDoc(after);
  const pair = finalField(afterDoc, "PSBT_IN_FINAL_SCRIPTSIG");
  const push = "4d0802" + "01".repeat(520);
  pair.value = push.repeat(20) + pair.value;
  assert.ok(pair.value.length / 2 > 10000);
  assert.equal(psbtSignerAuditVerification(beforeDoc, afterDoc).signatures[0].valid, false);
});

test("final follow-up: uncompressed v0 witness keys are consensus-valid, not relay policy", () => {
  // Core SCRIPT_VERIFY_WITNESS_PUBKEYTYPE is standardness policy, not a
  // mandatory consensus flag. Scure supplies each BIP-143 digest and noble
  // signs it; the witness is explicit because finalizers prefer compressed keys.
  const pub = nobleSecp256k1.getPublicKey(PRIV, false);
  for (const p2wsh of [false, true]) {
    const code = p2wsh ? concat(Uint8Array.of(65), pub, Uint8Array.of(0xac))
      : concat(Uint8Array.of(0x76, 0xa9, 20), hodlHash160(pub), Uint8Array.of(0x88, 0xac));
    const spk = p2wsh ? concat(Uint8Array.of(0, 32), hodlSha256(code))
      : concat(Uint8Array.of(0, 20), hodlHash160(pub));
    const tx = new btc.Transaction(SCURE_ANY);
    tx.addInput({ txid: "ad".repeat(32), index: 0, witnessUtxo: { script: spk, amount: 100_000n }, ...(p2wsh ? { witnessScript: code } : {}) });
    tx.addOutput({ script: DEST, amount: 90_000n });
    const before = tx.toPSBT();
    const digest = tx.preimageWitnessV0(0, code, btc.SigHash.ALL, 100_000n);
    const sig = concat(nobleSecp256k1.sign(digest, PRIV, { prehash: false, format: "der" }), Uint8Array.of(1));
    tx.updateInput(0, { finalScriptWitness: p2wsh ? [sig, code] : [sig, pub] }, true);
    const after = tx.toPSBT(), beforeDoc = psbtInspectDoc(before), afterDoc = psbtInspectDoc(after);
    assert.equal(psbtSignerAuditVerification(beforeDoc, afterDoc).signatures[0].valid, true, `p2wsh=${p2wsh}`);
    const flipped = psbtInspectDoc(withFlippedSignatureByte(after, afterDoc, "PSBT_IN_FINAL_SCRIPTWITNESS"));
    assert.equal(psbtSignerAuditVerification(beforeDoc, flipped).signatures[0].valid, false);
  }
});

test("final follow-up: legacy scriptSig size is accepted at 10000 bytes and rejected at 10001", () => {
  for (const fixture of [finalLegacyFixture, finalLegacyMultisigFixture]) {
    const { before, after } = fixture();
    for (const [size, expected] of [[10000, true], [10001, false]]) {
      const beforeDoc = psbtInspectDoc(before), afterDoc = psbtInspectDoc(after);
      const pair = finalField(afterDoc, "PSBT_IN_FINAL_SCRIPTSIG"), original = hex(pair.value);
      const padding = size - original.length, full = Math.floor(padding / 523), remainder = padding % 523;
      const item = concat(Uint8Array.of(0x4d, 8, 2), new Uint8Array(520));
      const header = remainder <= 76 ? Uint8Array.of(remainder - 1)
        : remainder <= 257 ? Uint8Array.of(0x4c, remainder - 2)
          : Uint8Array.of(0x4d, (remainder - 3) & 255, (remainder - 3) >>> 8);
      const last = remainder ? concat(header, new Uint8Array(remainder - header.length)) : new Uint8Array();
      pair.value = hexOf(concat(...Array(full).fill(item), last, original));
      assert.equal(pair.value.length / 2, size);
      assert.equal(psbtSignerAuditVerification(beforeDoc, afterDoc).signatures[0].valid, expected, `${fixture.name}, ${size}`);
    }
  }
});

test("an unsupported native witness program is unverified by the recomputation itself, without the decoder's cap", () => {
  for (const spk of [concat(Uint8Array.of(0x52, 0x20), hex("33".repeat(32))), hex("00021111")]) {
    const { before, after } = legacySignedSpend(spk);
    const beforeDoc = psbtInspectDoc(before), afterDoc = psbtInspectDoc(after);
    afterDoc.problems = [];
    assert.equal(psbtSignerAuditVerification(beforeDoc, afterDoc).signatures[0].valid, null, hexOf(spk));
  }
});

test("a legacy script that embeds its own partial signature is unverified, not invalid", () => {
  const der = "3044" + "0220" + "11".repeat(32) + "0220" + "11".repeat(32);
  const value = der + "01";
  const spk = "47" + value + "75" + "21" + hexOf(PUB) + "ac";
  const utxo = {
    key: "01",
    value: "a086010000000000" + (spk.length / 2).toString(16) + spk,
    name: "PSBT_IN_WITNESS_UTXO",
    decoded: { value: "100000", scriptPubKey: spk },
  };
  const sig = {
    key: "02" + hexOf(PUB),
    value,
    name: "PSBT_IN_PARTIAL_SIG",
    decoded: { pubkey: hexOf(PUB), signature: der, sighashByte: 1, sighash: "SIGHASH_ALL" },
  };
  const doc = (pairs) => ({
    psbtVersion: 0,
    tx: { version: 2, locktime: 0, inputs: [{ txid: "11".repeat(32), vout: 0, scriptSig: "", sequence: 4294967295 }], outputs: [{ value: "1000", scriptPubKey: "51" }] },
    globals: [],
    inputs: [pairs],
    outputs: [[]],
  });
  assert.equal(psbtSignerAuditVerification(doc([utxo]), doc([utxo, sig])).signatures[0].valid, null);
});

test("a legacy scriptCode that embeds its signature is refused, not hashed without FindAndDelete", () => {
  const checksig = concat(Uint8Array.of(0x21), PUB, Uint8Array.of(0xac));
  const checksigverify = concat(Uint8Array.of(0x21), PUB, Uint8Array.of(0xad));
  const build = (spk) => {
    const tx = new btc.Transaction(SCURE_ANY);
    tx.addInput({ txid: "ae".repeat(32), index: 0, witnessUtxo: { script: spk, amount: 100_000n } });
    tx.addOutput({ script: DEST, amount: 90_000n });
    return tx;
  };
  for (const [label, codeAfterDelete, place] of [
    ["in the middle", concat(Uint8Array.of(0x75), checksig), (push, code) => concat(push, code)],
    ["at the end", checksigverify, (push, code) => concat(code, push)],
  ]) {
    // Core's legacy digest FindAndDeletes the signature's own push, so the
    // independent signer signs the script without it.
    const sig = derSig(build(codeAfterDelete).preimageLegacy(0, codeAfterDelete, btc.SigHash.ALL));
    const tx = build(place(concat(Uint8Array.of(sig.length), sig), codeAfterDelete));
    const before = tx.toPSBT();
    tx.updateInput(0, { partialSig: [[PUB, sig]] }, true);
    const after = tx.toPSBT();
    assert.ok(!(psbtInspectDoc(after).problems ?? []).some((p) => p.code.startsWith("partial_sig")), `${label}: fixture: the decoder accepts it after FindAndDelete`);
    assert.equal(auditOf({ before, after }).verification.signatures[0].valid, null, label);
  }
});

test("a separator after a PUSHDATA1/PUSHDATA4 push is still found", () => {
  for (const script of [
    concat(Uint8Array.of(0x4c, 0x02, 0x02, 0x00, 0xab, 0x21), PUB, Uint8Array.of(0xac)),
    concat(Uint8Array.of(0x4e, 1, 0, 0, 0, 0x00, 0xab, 0x21), PUB, Uint8Array.of(0xac)),
  ]) {
    const { beforeDoc, afterDoc } = p2wshDoc(script, 1);
    assert.equal(psbtSignerAuditVerification(beforeDoc, afterDoc).signatures[0].valid, null, hexOf(script));
  }
});

test("near-miss segwit v0 outputs never get a BIP-143 context", () => {
  const ctxDoc = (spk, extra = []) => ({
    psbtVersion: 0,
    tx: { version: 2, locktime: 0, inputs: [{ txid: "11".repeat(32), vout: 0, scriptSig: "", sequence: 4294967295 }], outputs: [{ value: "1000", scriptPubKey: "51" }] },
    globals: [],
    inputs: [[{ key: "01", name: "PSBT_IN_WITNESS_UTXO", value: "", decoded: { value: "100000", scriptPubKey: spk } }, ...extra]],
    outputs: [[]],
  });
  const h = hexOf(hodlHash160(PUB));
  const W = concat(Uint8Array.of(0x21), PUB, Uint8Array.of(0xac));
  const ws = { key: "05", name: "PSBT_IN_WITNESS_SCRIPT", value: hexOf(W), decoded: { hex: hexOf(W) } };
  assert.equal(psbtSegwitV0Context(ctxDoc("0014" + h), 0)?.form, "p2wpkh");
  for (const spk of ["5114" + h, "0013" + h, "0014" + h + "00"]) {
    assert.equal(psbtSegwitV0Context(ctxDoc(spk), 0), null, spk);
  }
  assert.equal(psbtSegwitV0Context(ctxDoc("0020" + hexOf(hodlSha256(W)), [ws]), 0)?.form, "p2wsh");
  assert.equal(psbtSegwitV0Context(ctxDoc("001f" + hexOf(hodlSha256(W)), [ws]), 0), null);
  const redeemOf = (script) => ({
    key: "04",
    name: "PSBT_IN_REDEEM_SCRIPT",
    value: hexOf(script),
    decoded: { hex: hexOf(script) },
  });
  const nestedKey = hex("0014" + h);
  assert.equal(
    psbtSegwitV0Context(ctxDoc(hexOf(p2shOf(nestedKey)), [redeemOf(nestedKey)]), 0)?.form,
    "p2sh-p2wpkh",
  );
  const nestedScript = p2wshOf(W);
  assert.equal(
    psbtSegwitV0Context(ctxDoc(hexOf(p2shOf(nestedScript)), [redeemOf(nestedScript), ws]), 0)?.form,
    "p2sh-p2wsh",
  );
});

const partialDoc = (spk, extra = []) => {
  const utxo = { key: "01", value: "", name: "PSBT_IN_WITNESS_UTXO", decoded: { value: "100000", scriptPubKey: spk } };
  const der = "3044" + "0220" + "11".repeat(32) + "0220" + "11".repeat(32);
  const pubkey = "02" + "1".padStart(64, "0");
  const sig = { key: "02" + pubkey, value: der + "01", name: "PSBT_IN_PARTIAL_SIG", decoded: { pubkey, signature: der, sighashByte: 1, sighash: "SIGHASH_ALL" } };
  const doc = (pairs) => ({
    psbtVersion: 0,
    tx: { version: 2, locktime: 0, inputs: [{ txid: "11".repeat(32), vout: 0, scriptSig: "", sequence: 4294967295 }], outputs: [{ value: "1000", scriptPubKey: "51" }] },
    globals: [],
    inputs: [pairs],
    outputs: [[]],
  });
  return { beforeDoc: doc([utxo, ...extra]), afterDoc: doc([utxo, ...extra, sig]) };
};
const validFor = (spk, extra) => {
  const { beforeDoc, afterDoc } = partialDoc(spk, extra);
  return psbtSignerAuditVerification(beforeDoc, afterDoc).signatures[0].valid;
};

test("a 00 20 script of the wrong length is not P2WSH", () => {
  assert.equal(validFor("0020" + "11".repeat(33)), false);
});

test("near-P2TR scripts are not Taproot", () => {
  for (const spk of ["6a20" + "11".repeat(32), "5120" + "11".repeat(32) + "00", "511f" + "11".repeat(32)]) {
    assert.equal(validFor(spk), false, spk);
  }
  // A real key-path signature on a witness v2 output must not become valid
  // merely because its second byte matches P2TR's program length.
  const spk = concat(Uint8Array.of(0x52, 0x20), TAP_INTERNAL);
  const tx = new btc.Transaction(SCURE_ANY);
  tx.addInput({ txid: "11".repeat(32), index: 0, sequence: 0xffffffff, witnessUtxo: { script: spk, amount: 100_000n } });
  tx.addOutput({ script: hex("51"), amount: 1000n });
  const sig = nobleSchnorr.sign(tx.preimageWitnessV1(0, [spk], btc.SigHash.DEFAULT, [100_000n]), TAP_PRIV);
  const utxo = { key: "01", value: "", name: "PSBT_IN_WITNESS_UTXO", decoded: { value: "100000", scriptPubKey: hexOf(spk) } };
  const doc = (pairs) => ({
    psbtVersion: 0,
    tx: { version: 2, locktime: 0, inputs: [{ txid: "11".repeat(32), vout: 0, scriptSig: "", sequence: 4294967295 }], outputs: [{ value: "1000", scriptPubKey: "51" }] },
    globals: [],
    inputs: [pairs],
    outputs: [[]],
  });
  const result = psbtSignerAuditVerification(doc([utxo]), doc([utxo, { key: "13", value: hexOf(sig), name: "PSBT_IN_TAP_KEY_SIG", decoded: {} }]));
  assert.equal(result.signatures[0].valid, false);
});

test("near-P2SH scripts are not P2SH", () => {
  for (const spk of [
    "6a" + "00".repeat(21) + "87",
    "6a14" + "00".repeat(20) + "87",
    "a914" + "00".repeat(20) + "8700",
    "a913" + "00".repeat(20) + "87",
    "a914" + "00".repeat(20) + "88",
  ]) {
    assert.equal(validFor(spk), false, spk);
  }
});

test("witness programs at the version/length bounds are never legacy-verified", () => {
  for (const spk of ["5228" + "33".repeat(40), "5114" + "33".repeat(20), "6002" + "3333"]) {
    assert.equal(validFor(spk), null, spk);
  }
});

// Equivalent mutants, so no test: making only isWitnessProgram's s.length >= 4 or s.length <= 42 condition true; the push-length bounds already imply both.
test("script-shaped legacy outputs are not witness programs", () => {
  for (const spk of ["6a02abcd", "4c02abcd", "5102abcdef"]) {
    assert.equal(validFor(spk), false, spk);
  }
});

const sepVerdict = (head) => {
  const { beforeDoc, afterDoc } = p2wshDoc(concat(head, Uint8Array.of(0x21), PUB, Uint8Array.of(0xac)), 1);
  return psbtSignerAuditVerification(beforeDoc, afterDoc).signatures[0].valid;
};

test("a separator after a PUSHDATA push is still found", () => {
  assert.equal(sepVerdict(Uint8Array.of(0x4c, 0x01, 0x00, 0xab)), null);
  assert.equal(sepVerdict(Uint8Array.of(0x4d, 0x01, 0x00, 0x00, 0xab)), null);
  assert.equal(sepVerdict(Uint8Array.of(0x4e, 0x01, 0x00, 0x00, 0x00, 0x00, 0xab)), null);
  assert.equal(sepVerdict(concat(Uint8Array.of(0x4d, 0x00, 0x01), new Uint8Array(256), Uint8Array.of(0xab))), null);
  assert.equal(sepVerdict(concat(Uint8Array.of(0x4e, 0x00, 0x01, 0x00, 0x00), new Uint8Array(256), Uint8Array.of(0xab))), null);
});

test("a PUSHDATA4 length with its high bytes set overruns cleanly and never stalls the separator walk", () => {
  assert.equal(sepVerdict(Uint8Array.of(0x4e, 0x00, 0x00, 0x01, 0x00)), false);
  assert.equal(sepVerdict(Uint8Array.of(0x4e, 0x00, 0x00, 0x00, 0x01)), false);
});

test("0xab inside a direct push is data, and a push's data never hides a later separator", () => {
  assert.equal(sepVerdict(Uint8Array.of(0x01, 0xab, 0x75)), false);
  assert.equal(sepVerdict(concat(Uint8Array.of(0x4b, 0xab), new Uint8Array(74), Uint8Array.of(0x75))), false);
  assert.equal(sepVerdict(Uint8Array.of(0x05, 0x4e, 0xff, 0xff, 0xff, 0xff, 0xab)), null);
});

test("PUSHDATA length bytes and data are not opcodes", () => {
  const body = new Uint8Array(171);
  assert.equal(sepVerdict(concat(Uint8Array.of(0x4c, 0xab), body, Uint8Array.of(0x75))), false);
  assert.equal(sepVerdict(concat(Uint8Array.of(0x4d, 0xab, 0x00), body, Uint8Array.of(0x75))), false);
  assert.equal(sepVerdict(concat(Uint8Array.of(0x4e, 0xab, 0, 0, 0), body, Uint8Array.of(0x75))), false);
  assert.equal(sepVerdict(concat(Uint8Array.of(0x4c, 0x50, 0x4e, 0xff, 0xff, 0xff, 0xff), new Uint8Array(75), Uint8Array.of(0xab))), null);
});

test("a P2SH redeem script that does not hash to the spent output is never used", () => {
  const { before, after } = wrappedFixture();
  const beforeDoc = psbtInspectDoc(before), afterDoc = psbtInspectDoc(after);
  const other = nobleSecp256k1.getPublicKey(hex("05".repeat(32)), true);
  const spk = hexOf(spkOf(btc.p2sh(btc.p2wpkh(other))));
  for (const doc of [beforeDoc, afterDoc]) {
    const utxo = doc.inputs[0].find((pair) => pair.name === "PSBT_IN_WITNESS_UTXO");
    utxo.decoded.scriptPubKey = spk;
    utxo.value = utxo.value.slice(0, 16) + "17" + spk;
  }
  assert.equal(psbtSignerAuditVerification(beforeDoc, afterDoc).signatures[0].valid, null);
});

test("a partial signature on a legacy P2SH multisig input verifies against its redeem script", () => {
  const redeem = spkOf(btc.p2ms(2, MULTI_PUB));
  const tx = new btc.Transaction({ allowLegacyWitnessUtxo: true });
  tx.addInput({ txid: "9a".repeat(32), index: 0, redeemScript: redeem, witnessUtxo: { script: spkOf(btc.p2sh(btc.p2ms(2, MULTI_PUB))), amount: 100_000n } });
  tx.addOutput({ script: DEST, amount: 90_000n });
  const before = tx.toPSBT();
  tx.signIdx(MULTI_PRIV[0], 0);
  const { verification } = auditOf({ before, after: tx.toPSBT() });
  assert.deepEqual(verification.signatures, [{ index: 0, name: "PSBT_IN_PARTIAL_SIG", key: "02" + hexOf(MULTI_PUB[0]), pubkey: hexOf(MULTI_PUB[0]), valid: true }]);
});

test("a two-input legacy P2PKH PSBT verifies both signatures", () => {
  const spk = spkOf(btc.p2pkh(PUB));
  const tx = new btc.Transaction({ allowLegacyWitnessUtxo: true });
  tx.addInput({ txid: "0123456789abcdef".repeat(4), index: 0, witnessUtxo: { script: spk, amount: 100_000n } });
  tx.addInput({ txid: "fedcba9876543210".repeat(4), index: 1, witnessUtxo: { script: spk, amount: 50_000n } });
  tx.addOutput({ script: DEST, amount: 140_000n });
  const before = tx.toPSBT();
  tx.sign(PRIV);
  const { verification } = auditOf({ before, after: tx.toPSBT() });
  assert.deepEqual(verification.signatures.map((entry) => [entry.index, entry.valid]), [[0, true], [1, true]]);
});

test("a Taproot signature is unverified, not a crash, when another input lacks its UTXO claim", () => {
  const { beforeDoc, afterDoc } = taprootDoc(2, 1);
  beforeDoc.inputs[1] = [];
  afterDoc.inputs[1] = [];
  let verification;
  assert.doesNotThrow(() => { verification = psbtSignerAuditVerification(beforeDoc, afterDoc); });
  assert.equal(verification.complete, true);
  assert.deepEqual(verification.signatures.map((entry) => [entry.index, entry.valid]), [[0, null]]);
});

test("a taproot key-path signature on a non-palindromic prevout txid verifies", () => {
  const tx = new btc.Transaction();
  tx.addInput({ txid: "00112233445566778899aabbccddeeff".repeat(2), index: 0, witnessUtxo: { script: spkOf(btc.p2tr(TAP_INTERNAL)), amount: 50_000n }, tapInternalKey: TAP_INTERNAL });
  tx.addOutput({ script: DEST, amount: 40_000n });
  const before = tx.toPSBT();
  tx.sign(TAP_PRIV);
  const { verification } = auditOf({ before, after: tx.toPSBT() });
  assert.deepEqual(verification.signatures.map((entry) => entry.valid), [true]);
});

test("an explicit SIGHASH_ALL Taproot key-path signature verifies, partial and finalized", () => {
  const tx = new btc.Transaction();
  tx.addInput({ txid: "a1".repeat(32), index: 0, witnessUtxo: { script: spkOf(btc.p2tr(TAP_INTERNAL)), amount: 50_000n }, tapInternalKey: TAP_INTERNAL, sighashType: btc.SigHash.ALL });
  tx.addOutput({ script: DEST, amount: 40_000n });
  const before = tx.toPSBT();
  tx.sign(TAP_PRIV, [btc.SigHash.ALL]);
  const beforeDoc = psbtInspectDoc(before), afterDoc = psbtInspectDoc(tx.toPSBT());
  const sig = hex(afterDoc.inputs[0].find((pair) => pair.name === "PSBT_IN_TAP_KEY_SIG").value);
  assert.equal(sig.length, 65, "fixture: explicit hash type");
  assert.equal(sig[64], 0x01, "fixture: SIGHASH_ALL");
  assert.deepEqual(psbtSignerAuditVerification(beforeDoc, afterDoc).signatures.map((entry) => entry.valid), [true]);
  const finalDoc = psbtInspectDoc(finalize(tx));
  assert.deepEqual(psbtSignerAuditVerification(beforeDoc, finalDoc).signatures.map((entry) => [entry.name, entry.valid]), [["PSBT_IN_FINAL_SCRIPTWITNESS", true]]);
});

test("a high-S segwit v0 partial signature is consensus-valid and verifies", () => {
  const { before, after } = segwitFixture();
  const beforeDoc = psbtInspectDoc(before), afterDoc = psbtInspectDoc(after);
  const pair = afterDoc.inputs[0].find((field) => field.name === "PSBT_IN_PARTIAL_SIG");
  const low = nobleSecp256k1.Signature.fromBytes(hex(pair.value).slice(0, -1), "der");
  const n = nobleSecp256k1.Point.CURVE().n;
  const highSignature = new nobleSecp256k1.Signature(low.r, n - low.s);
  assert.ok(highSignature.s > n / 2n, "fixture: S was replaced with n - S");
  const high = highSignature.toBytes("der");
  pair.value = hexOf(concat(high, Uint8Array.of(1)));
  pair.decoded.signature = hexOf(high);
  assert.equal(psbtSignerAuditVerification(beforeDoc, afterDoc).signatures[0].valid, true);
});

test("UTXO claims are used when they agree and rejected for amount or near-equal script conflicts", () => {
  const { before, after } = segwitFixture();
  const baseBefore = psbtInspectDoc(before), baseAfter = psbtInspectDoc(after);
  const spk = hexOf(spkOf(btc.p2wpkh(PUB)));
  const run = (value, scriptPubKey = spk) => {
    const add = (doc) => {
      const clone = structuredClone(doc);
      clone.inputs[0].push({ key: "00", value: "", name: "PSBT_IN_NON_WITNESS_UTXO", decoded: { prevout: { vout: 0, value, scriptPubKey } } });
      return clone;
    };
    return psbtSignerAuditVerification(add(baseBefore), add(baseAfter)).signatures[0].valid;
  };
  assert.equal(run("100000"), true, "agreeing claims: the signature is checked");
  assert.equal(run("99999"), null, "a disputed amount is no claim");
  const changedLastByte = spk.slice(0, -2) + (spk.endsWith("00") ? "01" : "00");
  assert.equal(run("100000", changedLastByte), null, "a same-length script disagreement is no claim");
  assert.equal(run("100000", spk + "00"), null, "a strict-prefix script disagreement is no claim");
});

test("a declared witness script is used only when it hashes to the P2WSH program", () => {
  const script = concat(Uint8Array.of(0x21), PUB, Uint8Array.of(0xac));
  const { before, after } = p2wshSignedSpend(script);
  const baseBefore = psbtInspectDoc(before), baseAfter = psbtInspectDoc(after);
  const program = "0020" + hexOf(hodlSha256(Uint8Array.of(0x51)));
  const withWrongProgram = (doc) => {
    const clone = structuredClone(doc);
    const utxo = clone.inputs[0].find((pair) => pair.name === "PSBT_IN_WITNESS_UTXO");
    utxo.decoded.scriptPubKey = program;
    utxo.value = utxo.value.slice(0, 16) + "22" + program;
    return clone;
  };
  assert.equal(psbtSignerAuditVerification(withWrongProgram(baseBefore), withWrongProgram(baseAfter)).signatures[0].valid, null, "a real signature over the declared script cannot bypass its hash binding");
  const withoutScript = (doc) => {
    const clone = structuredClone(doc);
    clone.inputs[0] = clone.inputs[0].filter((pair) => pair.name !== "PSBT_IN_WITNESS_SCRIPT");
    return clone;
  };
  let missing;
  assert.doesNotThrow(() => { missing = psbtSignerAuditVerification(withoutScript(baseBefore), withoutScript(baseAfter)); });
  assert.equal(missing.signatures[0].valid, null, "no declared witness script is no digest");
});

test("a non-witness UTXO with no matching prevout is no claim, and never throws", () => {
  const { before, after } = legacyFixture();
  const beforeDoc = psbtInspectDoc(before), afterDoc = psbtInspectDoc(after);
  const edit = (doc, mutate) => {
    const clone = structuredClone(doc);
    for (const pair of clone.inputs[0]) if (pair.name === "PSBT_IN_NON_WITNESS_UTXO") mutate(pair.decoded);
    return clone;
  };
  for (const [label, mutate] of [
    ["missing prevout", (decoded) => { delete decoded.prevout; }],
    ["unparseable prevout value", (decoded) => { decoded.prevout.value = "-1"; }],
  ]) {
    let verification;
    assert.doesNotThrow(() => { verification = psbtSignerAuditVerification(edit(beforeDoc, mutate), edit(afterDoc, mutate)); }, label);
    assert.equal(verification.signatures.length, 1, label);
    assert.equal(verification.signatures[0].valid, null, label);
  }
});

test("an unparseable witness UTXO is no claim, and never throws", () => {
  const { before, after } = segwitFixture();
  const beforeDoc = psbtInspectDoc(before), afterDoc = psbtInspectDoc(after);
  const edit = (doc) => {
    const clone = structuredClone(doc);
    for (const pair of clone.inputs[0]) if (pair.name === "PSBT_IN_WITNESS_UTXO") pair.decoded = { ...pair.decoded, scriptPubKey: "zz" };
    return clone;
  };
  let segwitResult;
  assert.doesNotThrow(() => { segwitResult = psbtSignerAuditVerification(edit(beforeDoc), edit(afterDoc)); });
  assert.equal(segwitResult.signatures[0].valid, null);
  const tap = taprootDoc(1, 1);
  for (const doc of [tap.beforeDoc, tap.afterDoc]) doc.inputs[0][0] = { ...doc.inputs[0][0], decoded: { value: "-1", scriptPubKey: doc.inputs[0][0].decoded.scriptPubKey } };
  let taprootResult;
  assert.doesNotThrow(() => { taprootResult = psbtSignerAuditVerification(tap.beforeDoc, tap.afterDoc); });
  assert.equal(taprootResult.signatures[0].valid, null);
});

test("outputs at the CompactSize boundaries do not break a valid legacy signature", () => {
  const prev = legacyPrevTx();
  const tx = new btc.Transaction(SCURE_ANY);
  tx.addInput({ txid: prev.txid, index: 0, nonWitnessUtxo: prev.bytes });
  tx.updateInput(0, { bip32Derivation: DERIVATION });
  for (const size of [253, 65535, 65536]) tx.addOutput({ script: concat(Uint8Array.of(0x6a), new Uint8Array(size - 1)), amount: 1_000n });
  tx.addOutput({ script: DEST, amount: 80_000n });
  const before = tx.toPSBT();
  tx.sign(PRIV);
  const { verification } = auditOf({ before, after: tx.toPSBT() });
  assert.deepEqual(verification.signatures.map((entry) => entry.valid), [true]);
});

// Equivalent mutant, no observable effect: 127:7 typeof value === "number" -> true; Number.isSafeInteger still rejects non-numbers.
test("safe numeric amounts serialize, and exactly 2^64-1 sats remains serializable", () => {
  const { before, after } = segwitFixture();
  for (const [value, expected] of [[90_000, true], [90_000n, true], ["18446744073709551615", false]]) {
    const beforeDoc = psbtInspectDoc(before), afterDoc = psbtInspectDoc(after);
    afterDoc.tx.outputs[0].value = value;
    assert.equal(psbtSignerAuditVerification(beforeDoc, afterDoc).signatures[0].valid, expected, String(value));
  }
});

test("u32 maxima and a zero sequence serialize", () => {
  const tx = new btc.Transaction({ lockTime: 0xffffffff });
  tx.addInput({ txid: "af".repeat(32), index: 0xffffffff, sequence: 0, witnessUtxo: { script: spkOf(btc.p2wpkh(PUB)), amount: 100_000n } });
  tx.addOutput({ script: DEST, amount: 90_000n });
  const before = tx.toPSBT();
  tx.sign(PRIV);
  const beforeDoc = psbtInspectDoc(before), afterDoc = psbtInspectDoc(tx.toPSBT());
  assert.equal(afterDoc.tx.locktime, 0xffffffff);
  assert.equal(afterDoc.tx.inputs[0].vout, 0xffffffff);
  assert.equal(afterDoc.tx.inputs[0].sequence, 0);
  assert.deepEqual(psbtSignerAuditVerification(beforeDoc, afterDoc).signatures.map((entry) => entry.valid), [true]);
});

test("serializeDocTx refuses a malformed legacy input script without throwing", () => {
  const { before, after } = legacyFixture();
  const beforeDoc = psbtInspectDoc(before), afterDoc = psbtInspectDoc(after);
  afterDoc.tx.inputs[0].scriptSig = "zz";
  let verification;
  assert.doesNotThrow(() => { verification = psbtSignerAuditVerification(beforeDoc, afterDoc); });
  assert.equal(verification.complete, true);
  assert.deepEqual(verification.signatures.map((entry) => [entry.name, entry.valid]), [["PSBT_IN_PARTIAL_SIG", null]]);
});

test("serializeDocTx handles null and malformed outputs without throwing", () => {
  const { before, after } = segwitFixture();
  for (const [label, output, expected] of [
    ["null entry", null, null],
    ["non-hex script", { value: "90000", scriptPubKey: "zz" }, null],
    // A missing scriptPubKey becomes an empty script. That differs from the
    // nonempty output script scure signed, so verification runs and fails.
    ["missing script", { value: "90000" }, false],
  ]) {
    const beforeDoc = psbtInspectDoc(before), afterDoc = psbtInspectDoc(after);
    afterDoc.tx.outputs[0] = output;
    let verification;
    assert.doesNotThrow(() => { verification = psbtSignerAuditVerification(beforeDoc, afterDoc); }, label);
    assert.equal(verification.signatures.length, 1, label);
    assert.equal(verification.signatures[0].valid, expected, label);
  }
});

test("inputClaim ignores null, decode-error and undecoded pairs next to a valid UTXO", () => {
  const { before, after } = segwitFixture();
  const cleanBefore = psbtInspectDoc(before), cleanAfter = psbtInspectDoc(after);
  assert.equal(psbtSignerAuditVerification(cleanBefore, cleanAfter).signatures[0].valid, true, "fixture: the independent signature verifies");
  const cases = [
    ["null pair", null],
    ["decode-error pair", {
      key: "01",
      value: "",
      name: "PSBT_IN_WITNESS_UTXO",
      decodeError: "invalid",
      // If the decode-error pair is wrongly used, it replaces the valid claim
      // and the signature no longer matches its amount or script.
      decoded: { value: "1", scriptPubKey: "0014" + "22".repeat(20) },
    }],
    ["undecoded pair", { key: "01", value: "", name: "PSBT_IN_WITNESS_UTXO" }],
  ];
  for (const [label, extra] of cases) {
    const beforeDoc = structuredClone(cleanBefore), afterDoc = structuredClone(cleanAfter);
    beforeDoc.inputs[0].push(structuredClone(extra));
    afterDoc.inputs[0].push(structuredClone(extra));
    let verification;
    assert.doesNotThrow(() => { verification = psbtSignerAuditVerification(beforeDoc, afterDoc); }, label);
    assert.equal(verification.complete, true, label);
    assert.deepEqual(verification.signatures.map((entry) => entry.valid), [true], label);
  }
});

// Remove the Inspector's own cap so these cases reach hasCodeSeparator in the
// recomputation. Scure's preimage and noble's signature remain the independent
// oracle; normalizing the declaration also keeps large scripts out of decoder
// policy decisions that are not under test here.
const recomputedP2wshVerdict = (script) => {
  const { before, after } = p2wshSignedSpend(script);
  const beforeDoc = psbtInspectDoc(before), afterDoc = psbtInspectDoc(after);
  for (const doc of [beforeDoc, afterDoc]) {
    const declared = doc.inputs[0].find((pair) => pair.name === "PSBT_IN_WITNESS_SCRIPT");
    assert.ok(declared, "fixture: the witness script is declared");
    declared.value = hexOf(script);
    declared.decoded = { hex: hexOf(script) };
    declared.decodeError = false;
  }
  afterDoc.problems = [];
  const verification = psbtSignerAuditVerification(beforeDoc, afterDoc);
  assert.equal(verification.signatures.length, 1);
  return verification.signatures[0].valid;
};

test("a bare OP_CODESEPARATOR fails closed while 0xab in push data remains verifiable", () => {
  const checksig = concat(Uint8Array.of(0x21), PUB, Uint8Array.of(0xac));
  assert.equal(recomputedP2wshVerdict(concat(Uint8Array.of(0xab), checksig)), null);
  assert.equal(recomputedP2wshVerdict(concat(Uint8Array.of(0x01, 0xab, 0x75), checksig)), true);
});

test("a 64 KiB PUSHDATA4 push does not hide the OP_CODESEPARATOR that follows it", () => {
  const script = concat(
    Uint8Array.of(0x4e, 0x00, 0x00, 0x01, 0x00),
    new Uint8Array(64 * 1024),
    Uint8Array.of(0xab, 0x21),
    PUB,
    Uint8Array.of(0xac),
  );
  assert.equal(recomputedP2wshVerdict(script), null);
});

// Equivalent mutants, so no test (gaps1212 kill check, 12-12 triage; GLM review 12-16):
// 180:16 (else-if -> true): only PSBT_IN_NON_WITNESS_UTXO pairs carry a decoded prevout, so other names still yield no claim.
// 195:10 (`pc < script.length` -> `<=`): one extra loop turn reads op undefined, matches no branch, and the scan ends false.
// 196/198-200/202 boundary mutants (left/len arithmetic, `left < n` -> false or `<=`, `data > left - header` -> false or `>=`): each only turns "break" into "skip past the end" on a truncated or exactly-fitting final push; both end the scan false.
// 200:134 (`* 16777216` -> `/`): differs only for a push of 16 MiB or more, which no PSBT within the load limits carries.

// Exercise the verifier's script-classification and delayed-template boundaries
// without constructing any signed proof. The existing public interoperability
// cases below cover the full verification path.
test("BIP322 classification requires exact canonical output and redeem scripts", () => {
  const source = readFileSync(new URL("../src/js/bip322.js", import.meta.url), "utf8");
  const helpers = source.slice(source.indexOf("function check("), source.indexOf("function challengeScript("));
  const prefix = source.slice(source.indexOf("function verifyInput("), source.indexOf("  const segwit ="));
  const unsupported = Symbol("unsupported");
  const classify = runInNewContext(helpers + prefix + "return program.type; }\nverifyInput", {
    OutScript: btc.OutScript, Script: btc.Script, Uint8Array,
    empty: new Uint8Array(), eqBytes: (a,b) => Buffer.from(a).equals(Buffer.from(b)),
    hash160: hodlHash160, unsupported,
  });
  const program = new Uint8Array(20);
  const canonical = btc.OutScript.encode({ type: "wpkh", hash: program });
  const nonminimal = Uint8Array.of(0, 0x4c, 20, ...program);
  const inputs = script => ({ claim: { scriptPubKey: script }, scriptSig: new Uint8Array(), stack: [] });
  assert.equal(classify({}, 0, inputs(canonical)), "wpkh");
  assert.throws(() => classify({}, 0, inputs(nonminimal)), error => error === unsupported);
  for (const redeem of [canonical, nonminimal]) {
    const wrapped = btc.OutScript.encode({ type: "sh", hash: hodlHash160(redeem) });
    const input = { ...inputs(wrapped), scriptSig: btc.Script.encode([redeem]) };
    if (redeem === canonical) assert.equal(classify({}, 0, input), "wpkh");
    else assert.throws(() => classify({}, 0, input), error => error === unsupported);
  }
});

test("BIP322 delayed-key template requires a numeric operand before choosing an arm", () => {
  const source = readFileSync(new URL("../src/js/bip322.js", import.meta.url), "utf8");
  const helpers = source.slice(source.indexOf("function check("), source.indexOf("function challengeScript("));
  const parser = source.slice(source.indexOf("function delayedKey("), source.indexOf("// Route the exact witness"));
  const unsupported = Symbol("unsupported");
  const delayedKey = runInNewContext(helpers + parser + "\ndelayedKey", {
    Script: btc.Script, ScriptNum: btc.ScriptNum, Uint8Array, unsupported,
    eqBytes: (a,b) => Buffer.from(a).equals(Buffer.from(b)),
  });
  for (const width of [32, 33]) {
    const immediate = new Uint8Array(width).fill(2);
    const delayed = new Uint8Array(width).fill(3);
    const template = operand => btc.Script.encode(["IF", immediate, "ELSE", operand,
      "CHECKSEQUENCEVERIFY", "DROP", delayed, "ENDIF", "CHECKSIG"]);
    const args = [new Uint8Array(), Uint8Array.of(1)];
    const tx = { version: 2, inputs: [{ sequence: 10 }] };
    assert.deepEqual(delayedKey(template(10), args, tx, 0, width), immediate);
    assert.throws(() => delayedKey(template("NOP"), args, tx, 0, width));
  }
});

// BIP322 message verification uses the audit digests. Public vectors and independent proofs.
{
  const { Transaction, Script, p2wpkh } = btc;
  const P2TR = "bc1pcquvhrqv0q68t4m0hfq6tpn006qrskyc7yrqnp2uyrf2emg3wynsdjyk38";
  const P2TR_MESSAGE = "PURVOQ544B6HUATVBJZN5EZJUU";
  const P2TR_SIGNATURE = "AUB6B2Rbupzua8LTQIF06516wzl+cwKy1be8RgoiW0riyXdKwe6GTz/5Hnb37m67pJwIKCh+D5jDueG6KpvYpmu8";

  const P2WPKH = "bc1qqthe0hz8klx90e7stf6shclhsvqd5ly96pn53v";
  const P2WPKH_MESSAGE = "2V6TUTMSH4VQ3Z7WZWKYD7DFNH";
  const P2WPKH_SIGNATURE = "AkgwRQIhALC6hdfxNy1n45d7UXSskRBdfZW0Al259E1kDMpipdYkAiAJPfZqb+WurZuf1apU5xeE6Igui9dvt5tihQLDvxlY1AEhAqbnruyo677ktQjio7XOchO3w51Dh9AbRVngha5jtNfT";

  const P2WSH = "bc1qw6g0rgrpuxvj4edkwtvzpmt3c5m08mhp8nuk3mrk4erufvlczp5ssdscjd";
  const P2WSH_MESSAGE = "G7ZTXXOVJFHGDD6XYJAGBAMT5A";
  const P2WSH_SIGNATURE = "BABIMEUCIQCKl1f9Cj26k0fFWE48+O4ibhYJYPytbDZWJRaaG9BybwIgCbk+3BViWkpuu2RI+41dwtlQ/m/01G860pTFCzDFfokBSDBFAiEA0O77DJsaM7IO+Ht06sp3umzXB64CNNOwf2isZuPfdmwCIGlggOwRSkXsqlPhE1gMdd5hf7ycL33Orfrr4v/XnMGSAUdSIQNsu/OwZurHvJMoiJoSAmmCHLoqIc5Wblh+rek+7rhASCECgYVkUspeAxwRfM6v4GRBhN/gGxTfpPqZuOlBIYZxTJZSrg==";

  const FULL_ADDRESS = "bc1qrqtlzcq86850yzgsyq9sssawx2qxlx5yq3xpkd";
  const FULL_MESSAGE = "KLE5MMJBTNF4AVZXIO3GIL5UWF";
  const FULL_SIGNATURE = "AgAAAAABAUrfzHHOLAKmgCIFSTT3krp+cQxj1BDPBN4GBg3tRmFXAAAAAADgBwAAAQAAAAAAAAAAAWoCSDBFAiEAjYj85zyhQKa9DbMO0reDwdhkNwKJkF3q2qFcijXDgMUCIAaQ75s3fwqrCeYIUJugLvhxZFxQIVquGN90vIKCW3QLASEDMurnDzvc0zABUwVwCADfGXoDx/M3SQnYt7e3IHDoU3PgBwAA";
  const FUTURE_VERSION_SIGNATURE = "AwAAAAABAUrfzHHOLAKmgCIFSTT3krp+cQxj1BDPBN4GBg3tRmFXAAAAAADgBwAAAQAAAAAAAAAAAWoCSDBFAiEAjYj85zyhQKa9DbMO0reDwdhkNwKJkF3q2qFcijXDgMUCIAaQ75s3fwqrCeYIUJugLvhxZFxQIVquGN90vIKCW3QLASEDMurnDzvc0zABUwVwCADfGXoDx/M3SQnYt7e3IHDoU3PgBwAA";

  const LEGACY_ADDRESS = "14vV3aCHBeStb5bkenkNHbe2YAFinYdXgc";
  const LEGACY_MESSAGE = "Hello World";
  const LEGACY_SIGNATURE = "IPg+QjkJZe3tgZttQ9tb8q3Me93e1VQbu2zYrYRjpWgFyxHArrut7BGI4yNvkywSXxs74wSG1zVF+qsYrj0iLy0=";

  const result = (message, address, signature) => verifyBip322(message, address, signature);

  // Independent BIP322 fixtures. Use @scure transactions and the public SEC2
  // generator (scalar 1), including freshly signed inconsistent UTXO claims.
  const scalar = Buffer.from("00".repeat(31) + "01", "hex");
  const hash = (name, data) => createHash(name).update(data).digest();
  function messageSpend(script, message = "proof") {
    const tag = hash("sha256", "BIP0322-signed-message");
    const digest = hash("sha256", Buffer.concat([tag, tag, Buffer.from(message)]));
    const spend = new Transaction({ version: 0, allowUnknownVersion: true });
    spend.addOutput({ script, amount: 0n });
    spend.addInput({ txid: new Uint8Array(32), index: 0xffffffff, sequence: 0,
      finalScriptSig: Script.encode([0, digest]) });
    return spend.id;
  }

  test("BIP322 P2WSH delayed-key template accepts a valid immediate-arm signature", () => {
    const immediate = nobleSecp256k1.getPublicKey(scalar, true);
    const delayed = nobleSecp256k1.getPublicKey(Buffer.from("00".repeat(31) + "02", "hex"), true);
    const witnessScript = Script.encode(["IF", immediate, "ELSE", 6, "CHECKSEQUENCEVERIFY",
      "DROP", delayed, "ENDIF", "CHECKSIG"]);
    const script = Script.encode([0, hash("sha256", witnessScript)]);
    const tx = new Transaction({ version: 2, allowUnknownOutputs: true });
    tx.addInput({ txid: messageSpend(script), index: 0, sequence: 0 });
    tx.addOutput({ script: Uint8Array.of(0x6a), amount: 0n });
    const digest = tx.preimageWitnessV0(0, witnessScript, 1, 0n);
    const der = nobleSecp256k1.sign(digest, scalar, { prehash: false, format: "der" });
    const verify = signature => {
      tx.updateInput(0, { finalScriptWitness: [Uint8Array.of(...signature, 1), Uint8Array.of(1), witnessScript] }, true);
      return result("proof", Buffer.from(script).toString("hex"), "ful" + Buffer.from(tx.hex, "hex").toString("base64"));
    };
    assert.equal(verify(der).state, "valid");
    // Redundant leading zero on R, with both DER lengths adjusted (BIP66).
    const padded = Uint8Array.of(0x30, der[1] + 1, 0x02, der[3] + 1, 0, ...der.slice(4));
    assert.equal(verify(padded).state, "invalid");
  });

  test("full P2PKH enforces STRICTENC even for a correctly signed hybrid key", () => {
    for (const prefix of [2, 4, 6]) {
      const pub = nobleSecp256k1.getPublicKey(scalar, prefix === 2);
      pub[0] = prefix;
      const script = Script.encode(["DUP", "HASH160", hash("ripemd160", hash("sha256", pub)), "EQUALVERIFY", "CHECKSIG"]);
      const tx = new Transaction({ version: 2, allowUnknownOutputs: true });
      tx.addInput({ txid: messageSpend(script), index: 0, sequence: 0 });
      tx.addOutput({ script: Uint8Array.of(0x6a), amount: 0n });
      const der = nobleSecp256k1.sign(tx.preimageLegacy(0, script, 1), scalar, { prehash: false, format: "der" });
      tx.updateInput(0, { finalScriptSig: Script.encode([Uint8Array.of(...der, 1), pub]) });
      const checked = result("proof", Buffer.from(script).toString("hex"), "ful" + Buffer.from(tx.hex, "hex").toString("base64"));
      assert.equal(checked.state, prefix === 6 ? "invalid" : "valid", "prefix " + prefix);
    }
  });

  function sharedProof(claimed, sequence = 0, reverse = false, message = "proof", input = message, embedded) {
    const { script, address } = p2wpkh(nobleSecp256k1.getPublicKey(scalar));
    const previous = new Transaction();
    previous.addInput({ txid: new Uint8Array(32).fill(1), index: 0 });
    for (const amount of [21000n, 42000n]) previous.addOutput({ script, amount });
    const tx = new Transaction({ version: 2, allowUnknownOutputs: true });
    tx.addInput({ txid: messageSpend(script, message), index: 0, sequence: 0, witnessUtxo: { script, amount: 0n } });
    const claims = [
      { txid: previous.id, index: 0, sequence, witnessUtxo: { script, amount: claimed } },
      { txid: previous.id, index: 1, sequence: 0, nonWitnessUtxo: previous.toBytes(true) },
    ];
    for (const input of reverse ? claims.reverse() : claims) tx.addInput(input);
    tx.addOutput({ script: Uint8Array.of(0x6a), amount: 0n });
    assert.equal(tx.sign(scalar), 3);
    tx.finalize();
    const proof = Buffer.from(tx.toPSBT());
    return result(input, address, "pof" + (embedded === undefined ? proof : addMessage(proof, Buffer.from(embedded))).toString("base64"));
  }

  test("proof reconciles witness claims with a shared previous transaction in either order", () => {
    for (const reverse of [false, true]) {
      assert.equal(sharedProof(21000n, 0, reverse).state, "valid");
      const conflict = sharedProof(23000n, 0, reverse);
      assert.equal(conflict.state, "invalid");
      assert.deepEqual(conflict.claims, []);
    }
  });

  test("later proof sequences are advisory under BIP322 and leave the challenge verdict intact", () => {
    const checked = sharedProof(21000n, 144);
    assert.equal(checked.state, "valid");
    assert.deepEqual(checked.time_locks, { T: 0, S: 0, active: false });
    assert.equal(checked.claims[0].sequence, 144);
    assert.equal(sharedProof(21000n, 0x80000001).claims[0].sequence, undefined);
  });

  test("BIP-322 simple verifies an official P2TR vector", async () => {
    const verified = await result(P2TR_MESSAGE, P2TR, P2TR_SIGNATURE);
    assert.equal(verified.state, "valid");
    assert.equal(verified.prefix, "smp");
    assert.equal(verified.challenge_type, "p2tr");
    assert.match(verified.message_hash, /^[0-9a-f]{64}$/);
  });

  test("canonical smp prefix verifies the same witness", async () => {
    const verified = await result(P2TR_MESSAGE, P2TR, `smp${P2TR_SIGNATURE}`);
    assert.equal(verified.state, "valid");
    assert.equal(verified.prefix, "smp");
  });

  test("slash-separated smp prefix is rejected", async () => {
    const verified = await result(P2TR_MESSAGE, P2TR, `smp/${P2TR_SIGNATURE}`);
    assert.equal(verified.state, "invalid");
    assert.equal(verified.prefix, "unknown");
  });

  test("prefixless signature assumes simple variant", async () => {
    const verified = await result(P2TR_MESSAGE, P2TR, P2TR_SIGNATURE);
    assert.equal(verified.prefix, "smp");
  });

  test("legacy colon prefix is not accepted as a BIP-322 prefix", async () => {
    const verified = await result(P2TR_MESSAGE, P2TR, `smp:${P2TR_SIGNATURE}`);
    assert.equal(verified.state, "invalid");
  });

  test("malformed explicit prefix is rejected", async () => {
    const verified = await result(P2TR_MESSAGE, P2TR, `wat/${P2TR_SIGNATURE}`);
    assert.equal(verified.state, "invalid");
    assert.equal(verified.prefix, "unknown");
  });

  test("wrong address invalidates a valid witness", async () => {
    const verified = await result(P2TR_MESSAGE, "bc1p0v6x0v6x0v6x0v6x0v6x0v6x0v6x0v6x0v6x0v6x0v6x0", P2TR_SIGNATURE);
    assert.equal(verified.state, "invalid");
  });

  test("tampering with the message invalidates the witness", async () => {
    const verified = await result(`${P2TR_MESSAGE}!`, P2TR, P2TR_SIGNATURE);
    assert.equal(verified.state, "invalid");
  });

  test("exact message hashing rejects unpaired surrogates before UTF-8 replacement", () => {
    for (const message of ["\ud800", "a\udfff", "\ud800b"]) {
      const checked = result(message, P2TR, P2TR_SIGNATURE);
      assert.equal(checked.state, "invalid");
      assert.equal(checked.message_hash, null);
    }
    for (const message of ["\ud83d\udd11", "\ufffd"]) {
      assert.match(result(message, P2TR, P2TR_SIGNATURE).message_hash, /^[0-9a-f]{64}$/);
    }
  });

  test("BIP-322 simple verifies an official P2WPKH vector", async () => {
    const verified = await result(P2WPKH_MESSAGE, P2WPKH, P2WPKH_SIGNATURE);
    assert.equal(verified.state, "valid");
    assert.equal(verified.prefix, "smp");
    assert.equal(verified.challenge_type, "p2wpkh");
  });

  test("BIP322 hex challenges require a canonical output template", () => {
    const { hash } = btc.Address(btc.NETWORK).decode(P2WPKH);
    assert.equal(result(P2WPKH_MESSAGE, hexOf(Script.encode([0, hash])), P2WPKH_SIGNATURE).state, "valid");
    // OP_PUSHDATA1 is nonminimal here; the published signature is unchanged.
    assert.equal(result(P2WPKH_MESSAGE, "004c14" + hexOf(hash), P2WPKH_SIGNATURE).state, "inconclusive");
  });

  test("BIP322 distinguishes unrecognized witness addresses from malformed ones", () => {
    for (const hrp of ["bc", "tb", "bcrt"]) {
      for (const version of [1, 2, 16]) {
        const words = [version, ...bech32m.toWords(Uint8Array.of(1, 2))];
        const address = bech32m.encode(hrp, words);
        assert.equal(result("proof", address, "smpAQA=").state, "inconclusive", address);
        assert.equal(result("proof", address.toUpperCase(), "smpAQA=").state, "inconclusive");
        const equivalent = hexOf(Script.encode([version, Uint8Array.of(1, 2)]));
        assert.equal(result("proof", equivalent, "smpAQA=").state, "inconclusive");
        assert.equal(result("proof", bech32.encode(hrp, words), "smpAQA=").state, "invalid");
        assert.equal(result("proof", address[0].toUpperCase() + address.slice(1), "smpAQA=").state, "invalid");
      }
    }
    const words = [2, ...bech32m.toWords(Uint8Array.of(1, 2))];
    assert.equal(result("proof", bech32m.encode("xx", words), "smpAQA=").state, "invalid");
    for (const version of [1, 2, 16]) {
      for (const length of [0, 1, 41]) {
        const malformed = bech32m.encode("bc", [version, ...bech32m.toWords(new Uint8Array(length))]);
        assert.equal(result("proof", malformed, "smpAQA=").state, "invalid");
      }
      const badPadding = bech32m.encode("bc", [version, 0, 0, 0, 1]);
      assert.equal(result("proof", badPadding, "smpAQA=").state, "invalid");
    }
  });

  test("BIP322 refuses nonstandard signature flags, high-S and extra witness items", () => {
    const decode = signature => btc.RawWitness.decode(Buffer.from(signature, "base64"));
    const encode = stack => Buffer.from(btc.RawWitness.encode(stack)).toString("base64");
    const [ecdsa, pubkey] = decode(P2WPKH_SIGNATURE);
    const low = nobleSecp256k1.Signature.fromBytes(ecdsa.slice(0, -1), "der");
    const high = new nobleSecp256k1.Signature(low.r, nobleSecp256k1.Point.CURVE().n - low.s).toBytes("der");
    assert.equal(result(P2WPKH_MESSAGE, P2WPKH, P2WPKH_SIGNATURE).state, "valid");
    for (const [label, stack] of [
      ["high S", [concat(high, Uint8Array.of(1)), pubkey]],
      ...[0x81, 0x02].map(flag => ["ECDSA flag " + flag, [concat(ecdsa.slice(0, -1), Uint8Array.of(flag)), pubkey]]),
      ["extra item", [ecdsa, pubkey, Uint8Array.of(1)]],
    ]) {
      assert.equal(result(P2WPKH_MESSAGE, P2WPKH, encode(stack)).state, "invalid", label);
    }
    const [schnorr] = decode(P2TR_SIGNATURE);
    assert.equal(result(P2TR_MESSAGE, P2TR, P2TR_SIGNATURE).state, "valid");
    assert.equal(result(P2TR_MESSAGE, P2TR, encode([concat(schnorr, Uint8Array.of(0))])).state,
      "invalid", "Schnorr explicit DEFAULT flag");
    const legacy = Buffer.from(LEGACY_SIGNATURE, "base64");
    assert.equal(result(LEGACY_MESSAGE, LEGACY_ADDRESS, LEGACY_SIGNATURE).state, "valid");
    for (let header = 35; header <= 42; header++) {
      legacy[0] = header;
      assert.equal(result(LEGACY_MESSAGE, LEGACY_ADDRESS, legacy.toString("base64")).state, "invalid", "legacy header " + header);
    }
  });

  test("BIP322 refuses a valid Taproot Schnorr signature made with SIGHASH_SINGLE", () => {
    const key = nobleSchnorr.getPublicKey(scalar);
    const script = Script.encode([1, key]);
    const tx = new Transaction({ version: 2, allowUnknownOutputs: true });
    tx.addInput({ txid: messageSpend(script), index: 0, sequence: 0 });
    tx.addOutput({ script: Uint8Array.of(0x6a), amount: 0n });
    for (const [flag, state] of [[btc.SigHash.ALL, "valid"], [btc.SigHash.SINGLE, "invalid"]]) {
      // Reference digest and signature for the same public fixture; SINGLE
      // is rejected by BIP322 policy, not by a mismatched Schnorr signature.
      const digest = tx.preimageWitnessV1(0, [script], flag, [0n]);
      const sig = nobleSchnorr.sign(digest, scalar, new Uint8Array(32));
      assert.ok(nobleSchnorr.verify(sig, digest, key));
      tx.updateInput(0, { finalScriptWitness: [concat(sig, Uint8Array.of(flag))] }, true);
      assert.equal(result("proof", hexOf(script), "ful" + Buffer.from(tx.hex, "hex").toString("base64")).state, state);
    }
  });

  test("BIP322 refuses malformed multisig stacks and wrapped redeem pushes", () => {
    const [dummy, first, second, script] = btc.RawWitness.decode(Buffer.from(P2WSH_SIGNATURE, "base64"));
    assert.equal(dummy.length, 0);
    assert.equal(result(P2WSH_MESSAGE, P2WSH, P2WSH_SIGNATURE).state, "valid");
    for (const [label, stack] of [
      ["order", [dummy, second, first, script]],
      ["repeat", [dummy, first, first, script]],
      ["dummy", [Uint8Array.of(1), first, second, script]],
    ]) {
      const signature = Buffer.from(btc.RawWitness.encode(stack)).toString("base64");
      assert.equal(result(P2WSH_MESSAGE, P2WSH, signature).state, "invalid", label);
    }

    const wrapped = examples.find(v => v.variant === "full" && v.type === "p2sh-p2wpkh");
    assert.equal(result(wrapped.message, wrapped.address, wrapped.signature).state, "inconclusive");
    const raw = Buffer.from(wrapped.signature.slice(3), "base64");
    // Version, witness marker/flag, one input, and its 36-byte outpoint.
    const at = 4 + 2 + 1 + 36;
    assert.deepEqual([...raw.subarray(at, at + 4)], [23, 22, 0, 20]);
    const changed = Buffer.from(raw);
    changed[at + 4] ^= 1;
    const nonminimal = Buffer.concat([raw.subarray(0, at), Buffer.from([24, 0x4c, 22]), raw.subarray(at + 2)]);
    for (const malformed of [changed, nonminimal]) {
      assert.equal(result(wrapped.message, wrapped.address, "ful" + malformed.toString("base64")).state, "invalid");
    }
  });

  test("BIP322 refuses a correctly committed uncompressed witness public key", () => {
    const key = nobleSecp256k1.getPublicKey(scalar, false);
    const keyHash = hash("ripemd160", hash("sha256", key));
    const script = Script.encode([0, keyHash]);
    const scriptCode = Script.encode(["DUP", "HASH160", keyHash, "EQUALVERIFY", "CHECKSIG"]);
    const tx = new Transaction({ version: 2, allowUnknownOutputs: true });
    tx.addInput({ txid: messageSpend(script), index: 0, sequence: 0 });
    tx.addOutput({ script: Uint8Array.of(0x6a), amount: 0n });
    const der = nobleSecp256k1.sign(tx.preimageWitnessV0(0, scriptCode, 1, 0n),
      scalar, { prehash: false, format: "der" });
    tx.updateInput(0, { finalScriptWitness: [concat(der, Uint8Array.of(1)), key] }, true);
    assert.equal(result("proof", hexOf(script), "ful" + Buffer.from(tx.hex, "hex").toString("base64")).state, "invalid");
  });

  test("BIP322 refuses unsupported delayed-key templates and invalid CSV conditions", () => {
    const immediate = nobleSecp256k1.getPublicKey(scalar, true);
    const delayedScalar = Buffer.from("00".repeat(31) + "02", "hex");
    const delayed = nobleSecp256k1.getPublicKey(delayedScalar, true);
    const template = ["IF", immediate, "ELSE", 6, "CHECKSEQUENCEVERIFY", "DROP", delayed, "ENDIF", "CHECKSIG"];
    function verify(ops, selector, sequence) {
      const witnessScript = Script.encode(ops);
      const script = Script.encode([0, hash("sha256", witnessScript)]);
      const tx = new Transaction({ version: 2, allowUnknownOutputs: true });
      tx.addInput({ txid: messageSpend(script), index: 0, sequence });
      tx.addOutput({ script: Uint8Array.of(0x6a), amount: 0n });
      const der = nobleSecp256k1.sign(tx.preimageWitnessV0(0, witnessScript, 1, 0n),
        selector.length ? scalar : delayedScalar, { prehash: false, format: "der" });
      tx.updateInput(0, { finalScriptWitness: [concat(der, Uint8Array.of(1)), selector, witnessScript] }, true);
      return result("proof", hexOf(script), "ful" + Buffer.from(tx.hex, "hex").toString("base64"));
    }
    const empty = new Uint8Array(0);
    const supported = verify(template, empty, 6);
    assert.equal(supported.state, "inconclusive");
    assert.equal(supported.time_locks?.active, true);
    assert.equal(verify(template, empty, 5).state, "invalid");
    assert.equal(verify(template, empty, 0x400006).state, "invalid");
    assert.equal(verify(template, Uint8Array.of(2), 0).state, "invalid");
    for (const ops of [[...template, "NOP"], [...template.slice(0, -1), "CHECKSIGVERIFY"]]) {
      const unsupported = verify(ops, Uint8Array.of(1), 0);
      assert.equal(unsupported.state, "inconclusive");
      assert.equal(unsupported.time_locks, undefined);
    }
  });

  test("BIP-322 simple verifies an official P2WSH vector", async () => {
    const verified = await result(P2WSH_MESSAGE, P2WSH, P2WSH_SIGNATURE);
    assert.equal(verified.state, "valid");
    assert.equal(verified.prefix, "smp");
    assert.equal(verified.challenge_type, "p2wsh");
  });

  test("BIP-322 full verifies an official transaction vector", async () => {
    const verified = await result(FULL_MESSAGE, FULL_ADDRESS, `ful${FULL_SIGNATURE}`);
    // This official vector is version 2 with nLockTime=2016 and nSequence=2016 (difficulty interval),
    // so it is timelocked: "valid at time T and age S" -> inconclusive per BIP-322 spec.
    assert.equal(verified.state, "inconclusive");
    assert.equal(verified.prefix, "ful");
    assert.equal(verified.challenge_type, "p2wpkh");
    assert.equal(verified.time_locks.active, true);
    assert.equal(verified.time_locks.T, 2016);
    assert.equal(verified.time_locks.S, 2016);
  });

  test("future full transaction version is inconclusive", async () => {
    const verified = await result(FULL_MESSAGE, FULL_ADDRESS, `ful${FUTURE_VERSION_SIGNATURE}`);
    assert.equal(verified.state, "inconclusive");
    assert.equal(verified.prefix, "ful");
  });

  test("legacy BIP-137 P2PKH signature verifies only through prefixless fallback", async () => {
    const verified = await result(LEGACY_MESSAGE, LEGACY_ADDRESS, LEGACY_SIGNATURE);
    assert.equal(verified.state, "valid");
    assert.equal(verified.prefix, "legacy");
    assert.equal(verified.challenge_type, "p2pkh");
    assert.equal(verified.message_hash, null);
  });

  test("legacy signature cannot be forced through smp", async () => {
    const verified = await result(LEGACY_MESSAGE, LEGACY_ADDRESS, `smp${LEGACY_SIGNATURE}`);
    assert.equal(verified.state, "invalid");
  });

  test("pof stays invalid for malformed input even with an unsupported message", async () => {
    const verified = await result("é", P2TR, "pofnot-a-psbt");
    assert.equal(verified.state, "invalid");
    assert.equal(verified.prefix, "pof");
    assert.equal(verified.error, undefined);
  });

  test("pof rejects malformed PSBT input", async () => {
    const verified = await result("proof", P2TR, "pofnot-a-psbt");
    assert.equal(verified.state, "invalid");
    assert.equal(verified.prefix, "pof");
  });

  // Independent @scure/btc-signer Transaction fixture, Node crypto SHA256,
  // public test key 1, version 0, sequence 0, OP_RETURN, fictitious 21000 sat input.
  const proof = Buffer.from("cHNidP8BAGYAAAAAAnXoD2fdYTMlZcewtsHSeBizWNxULLXr0D03yPdFAbvkAAAAAAAAAAAAAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEAAAAAAAAAAAABAAAAAAAAAAABagAAAAAAAQEfAAAAAAAAAAAWABR1HnboGZGW1FSUHEXRs6Mj8UM71gEIbAJIMEUCIQCJ/JTpgQyac/fg/NN9oF+97lipIUntrTgVGzz1kSxoSQIgVM+OjY3D8RYc5wfLNdockHlhwc54+HA386zPac738F0BIQJ5vmZ++dy7rFWgYpXOhwsHApv82y3OKNlZ8oFbFvgXmAABAR8IUgAAAAAAABYAFHUedugZkZbUVJQcRdGzoyPxQzvWAQhrAkcwRAIgb+Mhi4zyy51l1swzGpwhD35WivduszAMDYPtJr1KFDUCIA0vaDYv0JEyUtBDeXc0rb2HGmoLQBq7nzUGU1OHtk/OASECeb5mfvncu6xVoGKVzocLBwKb/NstzijZWfKBWxb4F5gAAA==", "base64");
  const challenge = "0014751e76e8199196d454941c45d1b3a323f1433bd6";
  const pof = (raw, m = "proof") => result(m, challenge, "pof" + raw.toString("base64"));
  function addMessage(raw, bytes, at = 5) {
    const length = bytes.length < 253 ? [bytes.length] : [253, bytes.length & 255, bytes.length >> 8];
    return Buffer.concat([raw.subarray(0, at), Buffer.from([1, 9, ...length]), bytes, raw.subarray(at)]);
  }
  const withMessage = (m, at = 5) => addMessage(proof, Buffer.from(m), at);

  test("pof distinguishes an unsupported or missing message from malformed or mismatched proof data", () => {
    assert.equal(pof(proof, "").state, "inconclusive");
    assert.equal(pof(proof, "").error, "MESSAGE_REQUIRED");
    const broken = Buffer.from(proof);
    broken[10] ^= 1;
    assert.equal(pof(broken, "").state, "invalid");
    assert.equal(pof(addMessage(proof, Buffer.from([0xc3, 0x28])), "").state, "invalid");
    for (const message of ["Café", " line", "line\nnext", "two   words", "x".repeat(331)]) {
      const typed = sharedProof(21000n, 0, false, message);
      assert.equal(typed.state, "inconclusive");
      assert.equal(typed.error, "ASCII");
      const embedded = sharedProof(21000n, 0, false, message, "", message);
      assert.equal(embedded.state, "inconclusive");
      assert.equal(embedded.error, "ASCII");
      const mismatch = sharedProof(21000n, 0, false, message, "wrong", message);
      assert.equal(mismatch.state, "invalid");
      assert.equal(mismatch.error, undefined);
      assert.equal(pof(withMessage(message), "").state, "invalid", "embedded message does not match the transaction commitment");
    }
  });

  test("finalized proof verifies every input and binds optional global 09 independent of map order", async () => {
    for (const raw of [proof, withMessage("proof"), withMessage("proof", 110)]) {
      const r = await pof(raw);
      assert.equal(r.state, "valid");
      assert.deepEqual(r.claims, [{ outpoint: "01".repeat(32) + ":0", sats: "21000" }]);
    }
    assert.equal((await pof(withMessage("proof"), "")).state, "valid");
    for (const m of ["proof ", " proof", "a   b", "p", "wrong", "pro\nof"]) {
      assert.equal((await pof(withMessage(m))).state, "invalid");
    }
    assert.equal((await pof(withMessage("wrong"), "")).state, "invalid");
    for (const offset of [10, 115, 159, 260, 300, 355]) {
      const tampered = Buffer.from(proof);
      tampered[offset] ^= 1;
      assert.equal((await pof(tampered)).state, "invalid");
    }
  });

  test("reject extra bytes, incorrect key commitments and forced simple legacy signatures", async () => {
    assert.equal((await result(P2WPKH_MESSAGE, challenge, P2WPKH_SIGNATURE)).state, "invalid");
    assert.equal((await result(P2WPKH_MESSAGE, P2WPKH, P2WPKH_SIGNATURE + "AAAA")).state, "invalid");
    assert.equal((await result(LEGACY_MESSAGE + " ", LEGACY_ADDRESS, LEGACY_SIGNATURE)).state, "invalid");
    assert.equal((await result("x", "5220" + "01".repeat(32), "smpAQA=")).state, "inconclusive");
  });

  test("failed verifier readiness survives language changes, input and Clear", async () => {
    const source = readFileSync(new URL("../src/js/bip322-view.js", import.meta.url), "utf8");
    const mount = runInNewContext(source.replace(/^import .*$/gm, "").replace("export function", "function") + "\nmountBip322", {
      wasmReady: Promise.resolve(), psbtWasmReady: Promise.reject(new Error("offline")),
      document: { createElement: () => ({}) },
    });
    const controls = new Map();
    const host = { querySelector(id) {
      if (!controls.has(id)) controls.set(id, {
        dataset: {}, disabled: true, addEventListener(type, fn) { this[type] = fn; },
        replaceChildren() { this.textContent = ""; }, append(node) { this.textContent += node.textContent; },
      });
      return controls.get(id);
    } };
    let translations = 0;
    const view = mount(host, () => String(++translations));
    await new Promise(resolve => setImmediate(resolve));
    const status = controls.get("#bip322-result");
    assert.ok(status.textContent);
    for (const action of [view.invalidate, controls.get("#bip322-message").input, view.clear]) {
      const previous = status.textContent;
      action();
      assert.ok(status.textContent);
      assert.notEqual(status.textContent, previous);
      assert.equal(controls.get("#bip322-verify").disabled, true);
    }
  });

  // Public fields only, flattened from bitcoin/bips bip-0322/{basic,generated}-test-vectors.json.
  // Each signature is a case. Key-generation material is deliberately omitted.
  const examples = JSON.parse(readFileSync(new URL("./fixtures/bip322-messages.json", import.meta.url), "utf8"));
  for (const [i, v] of examples.entries()) test("BIP322 vector " + i + " " + v.variant + " " + v.type, () => {
    const checked = verifyBip322(v.message, v.address, v.signature);
    if (v.variant === "error") return assert.equal(checked.state, "invalid");
    if (v.variant === "simple") return assert.equal(checked.state, "valid");
    assert.equal(checked.state, "inconclusive");
    assert.deepEqual(checked.time_locks, { active: true, T: v.lock, S: v.seq });
    if (v.variant === "proof_of_funds") assert.ok(checked.claims.length);
  });

  test("BIP322 CSV paths bind the control parity, selected key and signature", () => {
    for (const v of examples.filter(v => v.variant === "full" && v.type.endsWith("-time-lock"))) {
      const raw = Buffer.from(v.signature.slice(3), "base64");
      for (const offset of v.type.startsWith("p2tr") ? [65, raw.length - 37] : [67]) {
        const damaged = Buffer.from(raw);
        damaged[offset] ^= 1;
        assert.equal(verifyBip322(v.message, v.address, "ful" + damaged.toString("base64")).state, "invalid");
      }
    }
  });
}
