import { test } from "node:test";
import assert from "node:assert/strict";
import * as btc from "@scure/btc-signer";
import { secp256k1 as nobleSecp256k1, schnorr as nobleSchnorr } from "@noble/curves/secp256k1.js";
import { sha256 as hodlSha256 } from "../src/js/hashes.js";
import { hex as hodlHex } from "../src/js/coders.js";
import { secp256k1 as realSecp256k1, secp256k1Ready } from "../src/js/secp256k1.js";
import { psbtInspectDoc, psbtWasmReady } from "../src/js/psbt-wasm.js";
import * as auditVerify from "../src/js/psbt-signer-audit-verify.js";
import { snapshotSession } from "../src/js/journal.js";
import { nonceHistoryRecord, schnorrNonceHistoryRecord } from "../src/js/nonce-history.js";
import { loadAppFunctions } from "./app-slice-harness.mjs";

await Promise.all([secp256k1Ready, psbtWasmReady]);

const hex = (text) => hodlHex.decode(text);
const hexOf = (bytes) => hodlHex.encode(bytes);
const fill = (value) => new Uint8Array(32).fill(value);
const spkOf = (payment) => payment.scriptPubKey ?? payment.script;
const concat = (...parts) => {
  const out = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
  let at = 0;
  for (const part of parts) {
    out.set(part, at);
    at += part.length;
  }
  return out;
};
const taggedHash = (tag, ...messages) => {
  const tagHash = hodlSha256(new TextEncoder().encode(tag));
  return hodlSha256(concat(tagHash, tagHash, ...messages));
};
const leafHashOf = (script, version = 0xc0) => taggedHash("TapLeaf", Uint8Array.of(version), Uint8Array.of(script.length), script);
const SCURE_ANY = { allowUnknownOutputs: true, allowUnknownInputs: true, allowUnknownVersion: true, disableScriptCheck: true };

const PRIV = hex("01".repeat(32));
const PUB = nobleSecp256k1.getPublicKey(PRIV, true);
const OTHER_PUB = nobleSecp256k1.getPublicKey(hex("05".repeat(32)), true);
const DEST = spkOf(btc.p2wpkh(PUB));
const TAP_PRIV = hex("03".repeat(32));
const TAP_INTERNAL = nobleSchnorr.getPublicKey(TAP_PRIV);
const TAP_SPK = spkOf(btc.p2tr(TAP_INTERNAL));
const LEAF_PRIV = hex("04".repeat(32));
const LEAF_XONLY = nobleSchnorr.getPublicKey(LEAF_PRIV);
const LEAF_SCRIPT = Uint8Array.of(0x20, ...LEAF_XONLY, 0xac);

// A namespace import keeps the pre-fix failure about the missing verification
// behaviour, rather than an ES-module linking error.
const taprootVerification = (doc) => {
  assert.equal(typeof auditVerify.psbtTaprootVerification, "function", "one-document Taproot verification is exported");
  return auditVerify.psbtTaprootVerification(doc);
};

const twoInputTaprootPsbt = () => {
  const tx = new btc.Transaction();
  tx.addInput({ txid: "22".repeat(32), index: 0, witnessUtxo: { script: TAP_SPK, amount: 50_000n }, tapInternalKey: TAP_INTERNAL });
  tx.addInput({ txid: "33".repeat(32), index: 1, witnessUtxo: { script: TAP_SPK, amount: 50_000n }, tapInternalKey: TAP_INTERNAL });
  tx.addOutput({ script: DEST, amount: 80_000n });
  tx.sign(TAP_PRIV);
  return tx.toPSBT();
};

const indexOfSubarray = (haystack, needle) => {
  for (let i = 0; i + needle.length <= haystack.length; i++) {
    let match = true;
    for (let j = 0; j < needle.length; j++) if (haystack[i + j] !== needle[j]) { match = false; break; }
    if (match) return i;
  }
  return -1;
};
const withFlippedSignatureByte = (psbtBytes, doc, name, input = 0) => {
  const pair = doc.inputs[input].find((candidate) => candidate.name === name);
  const signature = hex(pair.value);
  const at = indexOfSubarray(psbtBytes, signature);
  assert.ok(at >= 0, "fixture: the signature appears in the PSBT bytes");
  const flipped = psbtBytes.slice();
  flipped[at + 10] ^= 1;
  return flipped;
};

test("(m1) two genuine P2TR key-path signatures verify without changing the document", () => {
  const doc = psbtInspectDoc(twoInputTaprootPsbt());
  const before = structuredClone(doc);
  const result = taprootVerification(doc);
  const xonly = hexOf(TAP_SPK.slice(2, 34));
  assert.equal(result.complete, true);
  assert.deepEqual(result.entries, [
    { index: 0, kind: "key", xonly, leafHash: null, valid: true },
    { index: 1, kind: "key", xonly, leafHash: null, valid: true },
  ]);
  assert.deepEqual(doc, before, "verification does not mutate its input document");
});

test("(m2) a flipped signature byte fails only its own entry", () => {
  const bytes = twoInputTaprootPsbt();
  const doc = psbtInspectDoc(withFlippedSignatureByte(bytes, psbtInspectDoc(bytes), "PSBT_IN_TAP_KEY_SIG"));
  const result = taprootVerification(doc);
  assert.deepEqual(result.entries.map((entry) => entry.valid), [false, true]);
});

test("(m3) a missing prevout makes every BIP341 result unchecked, not valid or invalid", () => {
  const doc = psbtInspectDoc(twoInputTaprootPsbt());
  const clone = structuredClone(doc);
  clone.inputs[1] = clone.inputs[1].filter((pair) => pair.name !== "PSBT_IN_WITNESS_UTXO");
  const result = taprootVerification(clone);
  assert.equal(result.complete, true);
  assert.deepEqual(result.entries.map((entry) => entry.valid), [null, null]);
  assert.equal(result.entries[1].xonly, null);
});

test("(m4) a declared script-path leaf verifies with its key and leaf hash", () => {
  const payment = btc.p2tr(TAP_INTERNAL, { script: LEAF_SCRIPT, leafVersion: 0xc0 });
  const tx = new btc.Transaction();
  tx.addInput({
    txid: "44".repeat(32), index: 0,
    witnessUtxo: { script: spkOf(payment), amount: 50_000n },
    tapInternalKey: TAP_INTERNAL,
    tapLeafScript: payment.tapLeafScript,
  });
  tx.addOutput({ script: DEST, amount: 40_000n });
  tx.sign(LEAF_PRIV);
  const result = taprootVerification(psbtInspectDoc(tx.toPSBT()));
  assert.equal(result.complete, true);
  assert.deepEqual(result.entries, [{
    index: 0,
    kind: "script",
    xonly: hexOf(LEAF_XONLY),
    leafHash: hexOf(leafHashOf(LEAF_SCRIPT)),
    valid: true,
  }]);
});

const curveN = nobleSecp256k1.Point.CURVE().n;
const bytesToNum = (bytes) => BigInt("0x" + Buffer.from(bytes).toString("hex"));
const numToBytes = (value) => Uint8Array.from(Buffer.from(value.toString(16).padStart(64, "0"), "hex"));
const signWithNonce = (message, secret, k) => {
  // Independent BIP340 fixture signer from psbt-nonce-render.test.mjs: the
  // fixed k makes two different messages share R without using app code.
  const px = nobleSchnorr.getPublicKey(numToBytes(secret));
  const rx = nobleSchnorr.getPublicKey(numToBytes(k));
  const e = bytesToNum(nobleSchnorr.utils.taggedHash("BIP0340/challenge", rx, px, message)) % curveN;
  for (const d of [secret, curveN - secret]) {
    for (const kEven of [k, curveN - k]) {
      const sig = Uint8Array.from([...rx, ...numToBytes((kEven + e * d) % curveN)]);
      if (nobleSchnorr.verify(sig, message, px)) return sig;
    }
  }
  throw new Error("no parity combination produced a valid signature");
};

test("(m5) two genuine signatures with one key and one nonce both verify", () => {
  const secret = bytesToNum(fill(0x42));
  const k = bytesToNum(fill(0xaa));
  const xonly = nobleSchnorr.getPublicKey(numToBytes(secret));
  // signWithNonce uses the raw secret, so this is deliberately the untweaked
  // key's own P2TR script, not btc.p2tr's tweaked output key.
  const spk = Uint8Array.of(0x51, 0x20, ...xonly);
  const amt = 50_000n;
  const tx = new btc.Transaction(SCURE_ANY);
  tx.addInput({ txid: "55".repeat(32), index: 0, witnessUtxo: { script: spk, amount: amt } });
  tx.addInput({ txid: "66".repeat(32), index: 1, witnessUtxo: { script: spk, amount: amt } });
  tx.addOutput({ script: DEST, amount: 80_000n });
  const digests = [0, 1].map((index) => tx.preimageWitnessV1(index, [spk, spk], btc.SigHash.DEFAULT, [amt, amt]));
  const signatures = digests.map((digest) => signWithNonce(digest, secret, k));
  assert.deepEqual(signatures[0].slice(0, 32), signatures[1].slice(0, 32), "fixture: forced shared R");
  assert.notDeepEqual(signatures[0].slice(32), signatures[1].slice(32), "fixture: different messages have different s");
  signatures.forEach((sig, index) => tx.updateInput(index, { tapKeySig: sig }, true));
  const result = taprootVerification(psbtInspectDoc(tx.toPSBT()));
  assert.equal(result.complete, true);
  assert.deepEqual(result.entries.map((entry) => [entry.index, entry.kind, entry.xonly, entry.valid]), [
    [0, "key", hexOf(xonly), true],
    [1, "key", hexOf(xonly), true],
  ]);
});

test("(m6) an ECDSA-only PSBT has no Taproot entries", () => {
  const tx = new btc.Transaction();
  tx.addInput({ txid: "77".repeat(32), index: 0, witnessUtxo: { script: spkOf(btc.p2wpkh(PUB)), amount: 100_000n } });
  tx.addOutput({ script: DEST, amount: 90_000n });
  tx.sign(PRIV);
  assert.deepEqual(taprootVerification(psbtInspectDoc(tx.toPSBT())), { complete: true, entries: [] });
});

test("(m7) a finalized P2TR key-path signature verifies from the final witness", () => {
  const tx = new btc.Transaction();
  tx.addInput({ txid: "88".repeat(32), index: 0, witnessUtxo: { script: TAP_SPK, amount: 50_000n }, tapInternalKey: TAP_INTERNAL });
  tx.addOutput({ script: DEST, amount: 40_000n });
  tx.sign(TAP_PRIV);
  tx.finalize();
  const bytes = tx.toPSBT();
  const doc = psbtInspectDoc(bytes);
  assert.ok(doc.inputs[0].some((pair) => pair.name === "PSBT_IN_WITNESS_UTXO"), "fixture: the previous output is still present");
  assert.ok(!doc.inputs[0].some((pair) => pair.name === "PSBT_IN_TAP_KEY_SIG"), "fixture: the partial key signature is gone");
  const finalWitness = doc.inputs[0].find((pair) => pair.name === "PSBT_IN_FINAL_SCRIPTWITNESS");
  assert.ok(finalWitness, "fixture: the signature sits in the final witness");
  const witness = hex(finalWitness.value);
  assert.equal(witness[0], 1, "fixture: one witness item");
  assert.equal(witness[1], 64, "fixture: a 64-byte Schnorr signature");
  const result = taprootVerification(doc);
  assert.equal(result.complete, true);
  assert.equal(result.entries.length, 1);
  assert.equal(result.entries[0].index, 0);
  assert.equal(result.entries[0].kind, "final-key");
  assert.equal(result.entries[0].valid, true);
  // Flip one byte of s (signature bytes 32..63) inside the final witness.
  const at = indexOfSubarray(bytes, witness.slice(2, 66));
  assert.ok(at >= 0, "fixture: the signature appears in the PSBT bytes");
  const flipped = bytes.slice();
  flipped[at + 40] ^= 1;
  const failed = taprootVerification(psbtInspectDoc(flipped));
  assert.equal(failed.entries.length, 1);
  assert.equal(failed.entries[0].valid, false);
});

// Round 24: BIP-341 lets a key-path spend append an annex — a last witness
// item starting with 0x50 — and the annex changes the signature message,
// which this module does not rebuild. Such a spend must be unchecked (null),
// never false: verifyFinalField already returns null for any final witness
// that is not the one-item key-path shape (its own comment names the annex),
// and the Nonce Inspector reads null as unchecked (test a2). This pins the
// real verifier's result — (a16) tests the app's handling of a supplied
// false, not the verifier itself — so a refactor of that shape check cannot
// turn a valid annexed spend into a "does not verify" alarm.
test("(m8) an annexed final key-path witness is unchecked, not invalid", () => {
  const tx = new btc.Transaction();
  tx.addInput({ txid: "99".repeat(32), index: 0, witnessUtxo: { script: TAP_SPK, amount: 50_000n }, tapInternalKey: TAP_INTERNAL });
  tx.addOutput({ script: DEST, amount: 40_000n });
  tx.sign(TAP_PRIV);
  tx.finalize();
  const doc = psbtInspectDoc(tx.toPSBT());
  const finalWitness = doc.inputs[0].find((pair) => pair.name === "PSBT_IN_FINAL_SCRIPTWITNESS");
  assert.ok(finalWitness, "fixture: the finalized input carries a final witness");
  const witness = hex(finalWitness.value);
  assert.equal(witness[0], 1, "fixture: one witness item before the annex");
  assert.equal(witness[1], 64, "fixture: a 64-byte Schnorr signature");
  // Control: the same final witness without the annex verifies, as (m7).
  assert.equal(taprootVerification(doc).entries[0].valid, true);
  // BIP-341 annex: a last witness item starting with 0x50.
  finalWitness.value = hexOf(concat(Uint8Array.of(2, 64), witness.slice(2), Uint8Array.of(2, 0x50, 0x01)));
  const result = taprootVerification(doc);
  assert.equal(result.complete, true);
  assert.deepEqual(result.entries, [
    { index: 0, kind: "final-key", xonly: hexOf(TAP_SPK.slice(2, 34)), leafHash: null, valid: null },
  ]);
});

const LEAF2_PRIV = hex("06".repeat(32));
const LEAF2_XONLY = nobleSchnorr.getPublicKey(LEAF2_PRIV);
const LEAF2_SCRIPT = Uint8Array.of(0x20, ...LEAF2_XONLY, 0xac);

// The fixture witnesses are small, so their CompactSize count and item
// lengths each occupy one byte.
const finalStack = (doc, input = 0) => {
  const pair = doc.inputs[input].find((candidate) => candidate.name === "PSBT_IN_FINAL_SCRIPTWITNESS");
  assert.ok(pair, "fixture: the finalized input carries a final witness");
  const bytes = hex(pair.value);
  const items = [];
  let at = 1;
  for (let index = 0; index < bytes[0]; index++) {
    const size = bytes[at++];
    assert.ok(size !== undefined && at + size <= bytes.length, "fixture: a complete witness item");
    items.push(bytes.slice(at, at + size));
    at += size;
  }
  assert.equal(at, bytes.length, "fixture: no trailing witness bytes");
  return items;
};
const finalStackBytes = (items) => Uint8Array.from([items.length, ...items.flatMap((item) => [item.length, ...item])]);

const makeFinalScriptPath = (script, sign, txid = "aa") => {
  const payment = btc.p2tr(TAP_INTERNAL, { script, leafVersion: 0xc0 });
  const tx = new btc.Transaction();
  tx.addInput({
    txid: txid.repeat(32), index: 0,
    witnessUtxo: { script: spkOf(payment), amount: 50_000n },
    tapInternalKey: TAP_INTERNAL,
    tapLeafScript: payment.tapLeafScript,
  });
  tx.addOutput({ script: DEST, amount: 40_000n });
  sign(tx);
  tx.finalize();
  return tx.toPSBT();
};

const makeTwoFinalScriptPaths = () => {
  const payments = [LEAF_SCRIPT, LEAF2_SCRIPT].map((script) => btc.p2tr(TAP_INTERNAL, { script, leafVersion: 0xc0 }));
  const tx = new btc.Transaction();
  payments.forEach((payment, index) => tx.addInput({
    txid: (index ? "ac" : "ab").repeat(32), index,
    witnessUtxo: { script: spkOf(payment), amount: 50_000n },
    tapInternalKey: TAP_INTERNAL,
    tapLeafScript: payment.tapLeafScript,
  }));
  tx.addOutput({ script: DEST, amount: 80_000n });
  tx.sign(LEAF_PRIV);
  tx.sign(LEAF2_PRIV);
  tx.finalize();
  return tx.toPSBT();
};

test("(m9) a finalized pk() script-path signature verifies from the final witness", () => {
  const bytes = makeFinalScriptPath(LEAF_SCRIPT, (tx) => tx.sign(LEAF_PRIV));
  const doc = psbtInspectDoc(bytes);
  assert.ok(doc.inputs[0].some((pair) => pair.name === "PSBT_IN_FINAL_SCRIPTWITNESS"), "fixture: the signature is finalized");
  assert.ok(!doc.inputs[0].some((pair) => pair.name === "PSBT_IN_TAP_SCRIPT_SIG"), "fixture: the declared signature is gone");
  const result = taprootVerification(doc);
  assert.equal(result.complete, true);
  assert.deepEqual(result.entries, [{
    index: 0,
    kind: "final-script",
    xonly: hexOf(LEAF_XONLY),
    leafHash: hexOf(leafHashOf(LEAF_SCRIPT)),
    valid: true,
  }]);
});

test("(m10) flipping one finalized script-path signature byte fails only its entry", () => {
  const bytes = makeTwoFinalScriptPaths();
  const signature = finalStack(psbtInspectDoc(bytes), 0)[0];
  const at = indexOfSubarray(bytes, signature);
  assert.ok(at >= 0, "fixture: the signature appears in the PSBT bytes");
  const flipped = bytes.slice();
  flipped[at + 40] ^= 1;
  const result = taprootVerification(psbtInspectDoc(flipped));
  assert.deepEqual(result.entries.map((entry) => [entry.index, entry.kind, entry.valid]), [
    [0, "final-script", false],
    [1, "final-script", true],
  ]);
});

// One signing, seen both before and after finalizing, so the declared field
// and the final witness hold the same signature.
const signedBothWays = () => {
  const payment = btc.p2tr(TAP_INTERNAL, { script: LEAF_SCRIPT, leafVersion: 0xc0 });
  const tx = new btc.Transaction();
  tx.addInput({
    txid: "ad".repeat(32), index: 0,
    witnessUtxo: { script: spkOf(payment), amount: 50_000n },
    tapInternalKey: TAP_INTERNAL,
    tapLeafScript: payment.tapLeafScript,
  });
  tx.addOutput({ script: DEST, amount: 40_000n });
  tx.sign(LEAF_PRIV);
  const declared = psbtInspectDoc(tx.toPSBT()).inputs[0].find((pair) => pair.name === "PSBT_IN_TAP_SCRIPT_SIG");
  assert.ok(declared, "fixture: the signed PSBT declares the script-path signature");
  tx.finalize();
  return { declared, doc: psbtInspectDoc(tx.toPSBT()) };
};

// CodeRabbit on #1747: a finalizer that keeps the declared field must not
// cost a second check of the same signature.
test("(m14) a kept declared field holding the final signature is checked once", () => {
  const { declared, doc } = signedBothWays();
  doc.inputs[0].push(declared);
  assert.deepEqual(taprootVerification(doc).entries, [{
    index: 0,
    kind: "script",
    xonly: hexOf(LEAF_XONLY),
    leafHash: hexOf(leafHashOf(LEAF_SCRIPT)),
    valid: true,
  }]);
});

// CodeRabbit on #1747: the decoder names problems only for fields it saw.
// A declared signature under another leaf, which JavaScript cannot check
// (its leaf is not declared) and the decoder rejects, stays invalid; the
// final witness signature under the same key keeps its own result.
test("(m15) a synthetic final signature neither dilutes nor inherits a decoder problem", () => {
  const { declared, doc } = signedBothWays();
  const otherLeaf = "77".repeat(32), xonly = hexOf(LEAF_XONLY);
  doc.inputs[0].push({ ...declared, key: "14" + xonly + otherLeaf, decoded: { ...declared.decoded, xonly, leafHash: otherLeaf } });
  doc.problems = [...(doc.problems ?? []), { scope: "input 0", code: "tap_sig_invalid", message: `script-path signature (xonly ${xonly.slice(0, 16)}…) does not verify` }];
  assert.deepEqual(taprootVerification(doc).entries.map((entry) => [entry.kind, entry.leafHash, entry.valid]), [
    ["script", otherLeaf, false],
    ["final-script", hexOf(leafHashOf(LEAF_SCRIPT)), true],
  ]);
});

test("(m11) a finalized script-path signature without its previous output is unchecked", () => {
  const bytes = makeFinalScriptPath(LEAF_SCRIPT, (tx) => tx.sign(LEAF_PRIV));
  const doc = psbtInspectDoc(bytes);
  doc.inputs[0] = doc.inputs[0].filter((pair) => pair.name !== "PSBT_IN_WITNESS_UTXO" && pair.name !== "PSBT_IN_NON_WITNESS_UTXO");
  const result = taprootVerification(doc);
  assert.equal(result.entries.length, 1);
  assert.equal(result.entries[0].kind, "final-script");
  assert.equal(result.entries[0].valid, null);
});

test("(m12) an annexed final script-path witness has no verification entry", () => {
  const bytes = makeFinalScriptPath(LEAF_SCRIPT, (tx) => tx.sign(LEAF_PRIV));
  const doc = psbtInspectDoc(bytes);
  const finalWitness = doc.inputs[0].find((pair) => pair.name === "PSBT_IN_FINAL_SCRIPTWITNESS");
  const stack = finalStack(doc);
  finalWitness.value = hexOf(finalStackBytes([...stack, Uint8Array.of(0x50, 0x01)]));
  assert.deepEqual(taprootVerification(doc).entries, []);
});

test("(m13) finalized multi_a signatures use reverse-order key attribution and skip empty items", () => {
  const script = Uint8Array.of(
    0x20, ...LEAF_XONLY, 0xac,
    0x20, ...LEAF2_XONLY, 0xba,
    0x52, 0x9c,
  );
  const bytes = makeFinalScriptPath(script, (tx) => {
    tx.sign(LEAF_PRIV);
    tx.sign(LEAF2_PRIV);
  }, "ad");
  const doc = psbtInspectDoc(bytes);
  const leafHash = hexOf(leafHashOf(script));
  const result = taprootVerification(doc);
  assert.deepEqual(result.entries.map((entry) => [entry.kind, entry.xonly, entry.leafHash, entry.valid]), [
    ["final-script", hexOf(LEAF_XONLY), leafHash, true],
    ["final-script", hexOf(LEAF2_XONLY), leafHash, true],
  ]);
  const stack = finalStack(doc);
  assert.equal(stack.length, 4, "fixture: two signatures, the leaf and the control block");
  const one = structuredClone(doc);
  const finalWitness = one.inputs[0].find((pair) => pair.name === "PSBT_IN_FINAL_SCRIPTWITNESS");
  // The first witness item belongs to the second leaf key. Leaving it empty
  // leaves only the first key's signature to verify.
  finalWitness.value = hexOf(finalStackBytes([new Uint8Array(), stack[1], stack[2], stack[3]]));
  const unsigned = taprootVerification(one);
  assert.deepEqual(unsigned.entries.map((entry) => [entry.kind, entry.xonly, entry.valid]), [
    ["final-script", hexOf(LEAF_XONLY), true],
  ]);
});

test("(m16) a declared signature with other bytes does not hide the one in the final witness", () => {
  const { declared, doc } = signedBothWays();
  const changed = structuredClone(declared);
  changed.value = changed.value.slice(0, -2) + (changed.value.slice(-2) === "00" ? "01" : "00");
  doc.inputs[0].push(changed);
  const L = hexOf(leafHashOf(LEAF_SCRIPT));
  assert.deepEqual(
    taprootVerification(doc).entries.map(({ kind, leafHash, valid }) => [kind, leafHash, valid]),
    [["script", L, false], ["final-script", L, true]],
  );
});

test("(m17) a final witness that is not a readable leaf spend has no entry that counts", () => {
  const rows = [
    ["unchanged", null, [["final-script", true]]],
    [
      "a key with extra bytes",
      (pair) => {
        pair.key = "0801";
      },
      [],
    ],
    [
      "a leaf with an unknown opcode",
      (pair, stack) => {
        const items = [stack[0], concat(Uint8Array.of(0x50), stack[1]), stack[2]];
        pair.value = hexOf(finalStackBytes(items));
      },
      [],
    ],
    [
      "two signatures for one key",
      (pair, stack) => {
        const items = [stack[0], stack[0], stack[1], stack[2]];
        pair.value = hexOf(finalStackBytes(items));
      },
      [],
    ],
    [
      "a control block one byte short",
      (pair, stack) => {
        const items = [stack[0], stack[1], stack[2].slice(0, -1)];
        pair.value = hexOf(finalStackBytes(items));
      },
      [],
    ],
  ];
  for (const [label, change, expected] of rows) {
    const doc = psbtInspectDoc(makeFinalScriptPath(LEAF_SCRIPT, (tx) => tx.sign(LEAF_PRIV)));
    const pair = doc.inputs[0].find((pair) => pair.name === "PSBT_IN_FINAL_SCRIPTWITNESS");
    const stack = finalStack(doc);
    if (change) change(pair, stack);
    assert.deepEqual(
      taprootVerification(doc).entries.map(({ kind, valid }) => [kind, valid]),
      expected,
      label,
    );
  }

  const keyRows = [
    ["a key signature", null, [["final-key", true]]],
    [
      "a key signature under a key with extra bytes",
      (pair) => {
        pair.key = "0801";
      },
      [],
    ],
  ];
  for (const [label, change, expected] of keyRows) {
    const tx = new btc.Transaction();
    tx.addInput({
      txid: "88".repeat(32),
      index: 0,
      witnessUtxo: { script: TAP_SPK, amount: 50_000n },
      tapInternalKey: TAP_INTERNAL,
    });
    tx.addOutput({ script: DEST, amount: 40_000n });
    tx.sign(TAP_PRIV);
    tx.finalize();
    const doc = psbtInspectDoc(tx.toPSBT());
    const pair = doc.inputs[0].find((pair) => pair.name === "PSBT_IN_FINAL_SCRIPTWITNESS");
    if (change) change(pair);
    assert.deepEqual(
      taprootVerification(doc).entries.map(({ kind, valid }) => [kind, valid]),
      expected,
      label,
    );
  }
});

// --- Application wiring -----------------------------------------------------
// The app fixtures carry no raw bytes: a fixed verification result is supplied
// through the memoization seam, isolating rendering and verdict behaviour.
const rawSig = (r, s) => Uint8Array.of(...fill(r), ...fill(s));
const smallDerSignature = (r) => Uint8Array.of(0x30, 6, 2, 1, r, 2, 1, 1, 1);
const witnessUtxoEntry = (script, amount = 1000n) => {
  const val = new Uint8Array(8 + 1 + script.length);
  new DataView(val.buffer).setBigUint64(0, amount, true);
  val[8] = script.length;
  val.set(script, 9);
  return { type: 1, keydata: new Uint8Array(), val };
};
const p2trScript = (key) => Uint8Array.of(0x51, 0x20, ...key);
const tapUtxoEntry = (key) => witnessUtxoEntry(p2trScript(key));
const tapKeySigEntry = (val) => ({ type: 19, keydata: new Uint8Array(), val });
const witnessStack = (items) => Uint8Array.from([items.length, ...items.flatMap((item) => [item.length, ...item])]);
const appTapKey = nobleSchnorr.getPublicKey(fill(0x42));
const keyEntry = (index, key, valid, kind = "key") => ({ index, kind, xonly: hexOf(key), leafHash: null, valid });
const appTapPsbt = (inputEntries) => ({
  tx: {
    version: 2, locktime: 0, segwit: false,
    inputs: inputEntries.map((_, vout) => ({ txid: fill(0x11), vout, sequence: 0xffffffff, scriptSig: new Uint8Array() })),
    outputs: [{ amount: 1000n, script: Uint8Array.of(0x51) }],
  },
  inputs: inputEntries,
  outputs: [[]],
});

async function makeAppHarness(extraStubs = {}, realNonceHistory = false) {
  const recorded = [], historyResult = { innerHTML: "" };
  const app = await loadAppFunctions([
    "hodlRenderPsbt",
    ...(realNonceHistory ? [
      "hodlPsbtRecordNonceInspection", "hodlPsbtRenderNonceHistoryComparison",
      "hodlPsbtNonceHistoryPriorRecords", "hodlPsbtNonceRecordsFor",
      "hodlPsbtNonceHistoryVerdict", "hodlPsbtCurrentNonceRecords",
    ] : []),
  ], {
    settable: realNonceHistory ? [
      "hodlPsbtNonceHistory", "hodlPsbtCurrentNonceRecords", "hodlPsbtNonceHistoryVerdict",
      "hodlPsbtNonceVerdict", "hodlPsbtNonceVerdictKind", "hodlPsbtNonceInspected",
      "hodlPsbtCurrentTaprootSkipped", "hodlPsbtCurrentInspectionIncomplete",
    ] : [],
    stubs: {
      hodlNoncePreview: true,
      document: { getElementById: (id) => id === "psbt-nonce-history-result" ? historyResult : null },
      hodlSessionOwnership: () => new Map(),
      hodlRenderOutputHtml: () => "",
      hodlOwnershipWarning: () => "",
      hodlPublicInlineHtml: (text) => text,
      hodlPsbtReferenceVerdict: () => ({ state: "incomplete" }),
      hodlPrivForPub: () => null,
      hodlPrivFromPath: () => null,
      hodlPsbtMasterFingerprint: () => null,
      ...(realNonceHistory
        ? { hodlPsbtSyncNonceHistoryControls: () => {} }
        : { hodlPsbtRecordNonceInspection: () => {} }),
      hodlPsbtTaprootVerification: (psbt) => psbt.tapVerification ?? null,
      ...extraStubs,
    },
  });
  return {
    app,
    recorded,
    historyResult,
    render(psbt) {
      return app.hodlRenderPsbt(psbt, undefined, undefined, "all", { collect: (payload) => recorded.push(payload) });
    },
    renderSingle(psbt, sourceTag, checkedAt) {
      return app.hodlRenderPsbt(psbt, sourceTag, checkedAt, "all");
    },
  };
}

function assertSummaryProblem(html) {
  // State handles, not the row's translated "Problem found" label.
  assert.equal((html.match(/<li data-psbt-check-state='problem'>/g) || []).length, 1);
  assert.match(html, /data-psbt-analysis-overall='problem'/);
}

test("(a7b) real finalized script-path verification is clean in preview and release behaviour is unchanged", async () => {
  const bytes = makeTwoFinalScriptPaths();
  const doc = psbtInspectDoc(bytes);
  assert.notDeepEqual(finalStack(doc, 0)[0].slice(0, 32), finalStack(doc, 1)[0].slice(0, 32), "fixture: distinct R values");
  const parser = await loadAppFunctions(["hodlParsePsbt"], {
    stubs: { hodlNoncePreview: true, document: { getElementById: () => null } },
  });
  let calls = 0;
  const preview = await makeAppHarness({
    hodlPsbtTaprootVerification: (psbt) => {
      calls++;
      return taprootVerification(psbtInspectDoc(psbt.raw));
    },
  });
  preview.render(parser.hodlParsePsbt(bytes));
  assert.ok(calls > 0, "the real verifier ran");
  assert.equal(preview.recorded.at(-1).verdict, "clean");
  assert.equal(preview.recorded.at(-1).incomplete, false);

  const release = await makeAppHarness({ hodlNoncePreview: false });
  release.render(parser.hodlParsePsbt(bytes));
  assert.equal(release.recorded.at(-1).verdict, "clean", "rock's release behaviour is unchanged");
  assert.equal(release.recorded.at(-1).incomplete, false);
});

test("(a1) two verified same-key signatures sharing R get the firm finding and a problem row", async () => {
  const harness = await makeAppHarness();
  const psbt = appTapPsbt([
    [tapUtxoEntry(appTapKey), tapKeySigEntry(rawSig(0xa1, 0x01))],
    [tapUtxoEntry(appTapKey), tapKeySigEntry(rawSig(0xa1, 0x02))],
  ]);
  psbt.tapVerification = { complete: true, entries: [keyEntry(0, appTapKey, true), keyEntry(1, appTapKey, true)] };
  const html = harness.render(psbt);
  assert.match(html, /data-nonce-finding='taproot-same' data-nonce-verified='both'/);
  assert.equal(harness.recorded.at(-1).verdict, "reuse");
  assertSummaryProblem(html);
});

test("(a2) an unchecked signature keeps the conditional finding and is not called invalid", async () => {
  const harness = await makeAppHarness();
  const psbt = appTapPsbt([
    [tapUtxoEntry(appTapKey), tapKeySigEntry(rawSig(0xa1, 0x01))],
    [tapUtxoEntry(appTapKey), tapKeySigEntry(rawSig(0xa1, 0x02))],
  ]);
  psbt.tapVerification = { complete: true, entries: [keyEntry(0, appTapKey, true), keyEntry(1, appTapKey, null)] };
  const html = harness.render(psbt);
  assert.match(html, /data-nonce-finding='taproot-same'/);
  assert.doesNotMatch(html, /data-nonce-verified/);
  assert.doesNotMatch(html, /data-nonce-invalid/);
});

test("(a2b) unchecked keyed Taproot verification is incomplete in preview only", async () => {
  const fixture = () => {
    const psbt = appTapPsbt([
      [tapUtxoEntry(appTapKey), tapKeySigEntry(rawSig(0xa1, 0x01))],
      [tapUtxoEntry(appTapKey), tapKeySigEntry(rawSig(0xa2, 0x02))],
    ]);
    psbt.tapVerification = { complete: true, entries: [keyEntry(0, appTapKey, null), keyEntry(1, appTapKey, null)] };
    return psbt;
  };
  const inspections = [];
  const preview = await makeAppHarness({ hodlPsbtRecordNonceInspection: (...args) => inspections.push(args) });
  const html = preview.render(fixture());
  assert.equal(preview.recorded.at(-1).verdict, "incomplete");
  assert.equal(preview.recorded.at(-1).incomplete, true);
  assert.doesNotMatch(html, /data-nonce-limit="biased"/);
  assert.doesNotMatch(html, /No repeated BIP340 nonces/);
  preview.renderSingle(fixture(), new Uint8Array(36).fill(0x66), "2026-09-12T20:15:30.000Z");
  assert.equal(inspections.length, 1);
  assert.equal(inspections[0][7], true, "the unchecked coverage reaches nonce history");

  const verified = fixture();
  verified.tapVerification.entries.forEach((entry) => { entry.valid = true; });
  const clean = await makeAppHarness();
  const cleanHtml = clean.render(verified);
  assert.equal(clean.recorded.at(-1).verdict, "clean");
  assert.equal(clean.recorded.at(-1).incomplete, false);
  assert.match(cleanHtml, /data-nonce-limit="biased"/);

  const release = await makeAppHarness({ hodlNoncePreview: false });
  release.render(fixture());
  assert.equal(release.recorded.at(-1).verdict, "clean", "rock's release behaviour is unchanged");
  assert.equal(release.recorded.at(-1).incomplete, false);
});

test("(a3) one failed signature is named and becomes the invalid verdict", async () => {
  const harness = await makeAppHarness();
  const psbt = appTapPsbt([
    [tapUtxoEntry(appTapKey), tapKeySigEntry(rawSig(0xa1, 0x01))],
    [tapUtxoEntry(appTapKey), tapKeySigEntry(rawSig(0xa2, 0x02))],
  ]);
  psbt.tapVerification = { complete: true, entries: [keyEntry(0, appTapKey, false), keyEntry(1, appTapKey, true)] };
  const html = harness.render(psbt);
  assert.match(html, /data-nonce-invalid='0'/);
  assert.equal((html.match(/data-nonce-invalid=/g) || []).length, 1);
  assert.equal(harness.recorded.at(-1).verdict, "invalid");
  assertSummaryProblem(html);
  assert.doesNotMatch(html, /data-nonce-limit="biased"/);
  assert.doesNotMatch(html, /No repeated BIP340 nonces/);
});

test("(a4) a failed signature still joins reuse comparison but never firms the wording", async () => {
  const harness = await makeAppHarness();
  const psbt = appTapPsbt([
    [tapUtxoEntry(appTapKey), tapKeySigEntry(rawSig(0xa1, 0x01))],
    [tapUtxoEntry(appTapKey), tapKeySigEntry(rawSig(0xa1, 0x02))],
  ]);
  psbt.tapVerification = { complete: true, entries: [keyEntry(0, appTapKey, false), keyEntry(1, appTapKey, true)] };
  const html = harness.render(psbt);
  assert.match(html, /data-nonce-finding='taproot-same'/);
  assert.doesNotMatch(html, /data-nonce-verified/);
  assert.match(html, /data-nonce-invalid='0'/);
  assert.equal(harness.recorded.at(-1).verdict, "reuse");
});

test("(a5) verification is memoized per PSBT, including a thrown verifier's null", async () => {
  const expected = { complete: true, entries: [] };
  let calls = 0, shouldThrow = false;
  const app = await loadAppFunctions(["hodlPsbtTaprootVerification"], { stubs: {
    hodlNoncePreview: true,
    psbtInspectDoc: () => ({}),
    hodlPsbtTaprootVerify: () => {
      calls++;
      if (shouldThrow) throw new Error("WASM retired");
      return expected;
    },
  } });
  const psbt = { raw: new Uint8Array([1]) };
  assert.equal(app.hodlPsbtTaprootVerification(psbt), expected);
  assert.equal(app.hodlPsbtTaprootVerification(psbt), expected);
  assert.equal(calls, 1, "a repaint does not verify again");
  shouldThrow = true;
  const broken = { raw: new Uint8Array([2]) };
  assert.equal(app.hodlPsbtTaprootVerification(broken), null);
  assert.equal(app.hodlPsbtTaprootVerification(broken), null);
  assert.equal(calls, 2, "the null result is memoized too");
});

test("(e) the real chain verifies a signed P2TR key-path PSBT end to end", async () => {
  // No verifier stub and no inspect stub: the real hodlParsePsbt feeds the
  // real hodlPsbtTaprootVerification, which runs the real verifier.
  const app = await loadAppFunctions(["hodlParsePsbt", "hodlPsbtTaprootVerification"], {
    stubs: { hodlNoncePreview: true, document: { getElementById: () => null } },
  });
  const psbt = app.hodlParsePsbt(twoInputTaprootPsbt());
  assert.ok(psbt.raw instanceof Uint8Array, "the parsed PSBT carries its raw bytes");
  const result = app.hodlPsbtTaprootVerification(psbt);
  assert.ok(result, "the real verifier ran on the parsed PSBT");
  assert.equal(result.complete, true);
  assert.equal(result.entries.find((entry) => entry.index === 0).valid, true);
});

const derEncode = (compact) => {
  const integer = (bytes) => {
    let start = 0;
    while (start < bytes.length - 1 && bytes[start] === 0 && bytes[start + 1] < 0x80) start++;
    let raw = bytes.slice(start);
    if (raw[0] >= 0x80) raw = Uint8Array.of(0, ...raw);
    return Uint8Array.of(0x02, raw.length, ...raw);
  };
  const body = Uint8Array.of(...integer(compact.slice(0, 32)), ...integer(compact.slice(32)));
  return Uint8Array.of(0x30, body.length, ...body);
};

test("(a6) cross-scheme wording requires both the real ECDSA verify result and the Taproot result", async () => {
  let ecdsaValid = true;
  const harness = await makeAppHarness({
    hodlBip143: () => fill(9),
    hodlSecp256k1: Object.assign(Object.create(realSecp256k1), { verify: () => ecdsaValid }),
  });
  const r = fill(0x31);
  const der = derEncode(Uint8Array.of(...r, ...fill(0x22)));
  const fixture = () => {
    const psbt = appTapPsbt([
      [witnessUtxoEntry(spkOf(btc.p2wpkh(PUB)), 100_000n), { type: 2, keydata: PUB, val: Uint8Array.of(...der, 0x01) }],
      [tapUtxoEntry(appTapKey), tapKeySigEntry(Uint8Array.of(...r, ...fill(0x44)))],
    ]);
    psbt.tapVerification = { complete: true, entries: [keyEntry(1, appTapKey, true)] };
    return psbt;
  };
  assert.match(harness.render(fixture()), /data-nonce-finding="cross-scheme" data-nonce-verified="both"/);
  ecdsaValid = false;
  assert.doesNotMatch(harness.render(fixture()), /data-nonce-verified/);
});

test("(a7) history records use the Taproot verification result, not the old valid field", async () => {
  const { hodlPsbtNonceRecordsFor } = await loadAppFunctions(["hodlPsbtNonceRecordsFor"], {
    stubs: { document: { getElementById: () => null } },
  });
  const value = (verified) => ({ input: 0, pubkey: fill(0x22), r: fill(0x33), s: fill(0x44), verified });
  const sourceTag = new Uint8Array(36).fill(0x66);
  const checkedAt = "2026-09-10T20:15:30.000Z";
  assert.equal(hodlPsbtNonceRecordsFor([], [value(true)], sourceTag, checkedAt)[0].verified, true);
  assert.equal(hodlPsbtNonceRecordsFor([], [value(false)], sourceTag, checkedAt)[0].verified, false);
});

test("(a10) invalid ranks below an ECDSA cross-key or possible finding", async () => {
  for (const [sameKey, expected] of [[false, "cross-key"], [true, "possible"]]) {
    const harness = await makeAppHarness();
    const psbt = appTapPsbt([
      [{ type: 2, keydata: PUB, val: smallDerSignature(1) }],
      [{ type: 2, keydata: sameKey ? PUB : OTHER_PUB, val: smallDerSignature(1) }],
      [tapUtxoEntry(appTapKey), tapKeySigEntry(rawSig(0xa1, 0x01))],
    ]);
    psbt.tapVerification = { complete: true, entries: [keyEntry(2, appTapKey, false)] };
    harness.render(psbt);
    assert.equal(harness.recorded.at(-1).verdict, expected);
  }
});

test("(a11) an unreadable finalized input keeps its coverage note beside an invalid signature", async () => {
  const harness = await makeAppHarness();
  const controlBlock = Uint8Array.of(0xc0, ...fill(0x55));
  const unknownLeaf = { type: 8, keydata: new Uint8Array(), val: witnessStack([rawSig(0xa2, 0x02), Uint8Array.of(0x51), controlBlock]) };
  const psbt = appTapPsbt([
    [tapUtxoEntry(appTapKey), tapKeySigEntry(rawSig(0xa1, 0x01))],
    [tapUtxoEntry(appTapKey), unknownLeaf],
    [tapUtxoEntry(appTapKey), tapKeySigEntry(rawSig(0xa3, 0x03))],
  ]);
  psbt.tapVerification = { complete: true, entries: [keyEntry(0, appTapKey, false), keyEntry(2, appTapKey, true)] };
  const html = harness.render(psbt);
  assert.match(html, /data-nonce-invalid='0'/);
  assert.match(html, /could not be read/);
  assert.equal(harness.recorded.at(-1).verdict, "invalid");
});

// Kimi K3 (round 9): no green ECDSA all-clear beside a failed Taproot
// signature.
test("(a12) distinct ECDSA r values do not draw an ECDSA all-clear beside a failed Taproot signature", async () => {
  const harness = await makeAppHarness();
  const psbt = appTapPsbt([
    [{ type: 2, keydata: PUB, val: smallDerSignature(1) }],
    [{ type: 2, keydata: PUB, val: smallDerSignature(2) }],
    [tapUtxoEntry(appTapKey), tapKeySigEntry(rawSig(0xa1, 0x01))],
  ]);
  psbt.tapVerification = { complete: true, entries: [keyEntry(2, appTapKey, false)] };
  const html = harness.render(psbt);
  assert.match(html, /data-nonce-invalid='2'/);
  assert.doesNotMatch(html, /No repeated ECDSA nonce/);
  assert.equal(harness.recorded.at(-1).verdict, "invalid");
});

// Multi-item runs use the same seams as nonce-multi-paste.test.mjs. Each item
// carries two comparable ECDSA signatures so across-item coverage itself is
// complete and cannot mask the invalid-only run verdict as "incomplete".
const encoder = new TextEncoder();
const decoder = new TextDecoder();
const interpolate = (text, vars = {}) => String(text).replace(/\{(\w+)\}/g, (match, key) => (Object.hasOwn(vars, key) ? String(vars[key]) : match));
async function makeRunHarness() {
  const fields = {
    "nonce-text": { value: "" },
    "nonce-key": { value: "" },
    "nonce-pass": { value: "" },
    "psbt-ax-transcript": { value: "" },
    "nonce-out": { innerHTML: "" },
    "nonce-error": { textContent: "" },
    "psbt-nonce-history-result": { innerHTML: "" },
  };
  const state = { values: new Map(), error: null };
  const render = (kind) => (parsed, sourceTag, checkedAt, view, options) => {
    if (typeof options?.collect === "function") {
      const values = state.values.get(parsed.line);
      assert.ok(values, `fixture values for ${parsed.line}`);
      options.collect({ kind, rValues: values.rValues, schnorrRecords: values.schnorrRecords, verdict: values.verdict, sourceTag, incomplete: values.incomplete === true });
    }
    return `<p data-rendered="${kind}"></p>`;
  };
  const app = await loadAppFunctions([
    "hodlRunNonce", "hodlPsbtNonceHistory", "hodlPsbtNonceVerdict", "hodlPsbtNonceHistoryVerdict", "hodlNonceLast",
  ], {
    stubs: {
      hodlNoncePreview: true,
      document: { getElementById: (id) => fields[id] ?? null },
      hodlSetNonceError: (spec) => {
        state.error = spec;
        fields["nonce-error"].textContent = !spec ? "" : spec.key ? interpolate(spec.key, spec.vars) : spec.raw || "";
      },
      // The whole two-line paste must fail to parse, or the run never takes
      // the multi-item path (as in test/nonce-multi-paste.test.mjs).
      hodlPsbtBytes: (raw) => {
        const text = String(raw).trim();
        if (/\s/.test(text)) throw new Error("fixture parse refusal");
        return encoder.encode(text);
      },
      isPsbtMagic: () => true,
      hodlParsePsbt: (bytes) => ({ line: decoder.decode(bytes) }),
      parseRawTx: () => { throw new Error("PSBT-only fixture"); },
      hodlSha256: (bytes) => new Uint8Array(bytes),
      hodlInspectorNetwork: () => "mainnet",
      hodlRenderPsbt: render("psbt"),
      hodlRenderRawTx: render("transaction"),
      hodlPaintPsbtSession: () => {},
      hodlLoadPsbtKey: () => {},
      hodlStationPassphraseBytes: () => null,
      hodlClearStationPassphrase: () => {},
      hodlPsbtSyncNonceHistoryControls: () => {},
      hodlScheduleJournalStateRefresh: () => {},
      hodlJournalLog: () => {},
      hodlT: interpolate,
      hodlTText: interpolate,
      hodlTAttr: (text) => text,
    },
    settable: [
      "hodlPsbtNonceHistory", "hodlPsbtCurrentNonceRecords", "hodlPsbtNonceHistoryVerdict",
      "hodlPsbtNonceVerdict", "hodlPsbtNonceVerdictKind", "hodlPsbtNonceInspected", "hodlNonceLast",
    ],
  });
  return {
    app,
    state,
    run(text) {
      fields["nonce-text"].value = text;
      app.hodlRunNonce();
      return fields["nonce-out"].innerHTML;
    },
  };
}

// Review of part 2d-a: "invalid" outranks "incomplete" in the verdict word,
// so an item with a failed signature AND unchecked signatures must still keep
// the between-items result from being clean.
test("(a9b) an invalid item whose coverage was partial blocks the between-items clean line", async () => {
  const harness = await makeRunHarness();
  const values = (base, verdict, incomplete) => ({
    rValues: [0, 1].map((input) => ({
      input,
      pubkey: PUB,
      r: fill(base + input),
      s: fill(base + 0x10 + input),
      sighash: fill(base + 0x20 + input),
      valid: true,
    })),
    schnorrRecords: [],
    verdict,
    incomplete,
  });
  harness.state.values.set("psbt-one", values(0x31, "invalid", true));
  harness.state.values.set("psbt-two", values(0x41, "clean", false));
  const html = harness.run("psbt-one\npsbt-two");
  assert.match(html, /data-nonce-across-clean="incomplete"/);
  assert.doesNotMatch(html, /data-nonce-across-clean="clean"/);
  harness.state.values.set("psbt-one", values(0x31, "invalid", false));
  const second = harness.run("psbt-one\npsbt-two");
  // The item's own invalid finding stands, so no between-items all-clear sits beside it (round 6).
  assert.doesNotMatch(second, /data-nonce-across-clean="clean"/);
  harness.state.values.set("psbt-one", values(0x31, "clean", false));
  const third = harness.run("psbt-one\npsbt-two");
  assert.match(third, /data-nonce-across-clean="clean"/);
});

test("(a9) a multi-item run records an invalid-only finding and still lets reuse win", async () => {
  const harness = await makeRunHarness();
  const values = (base, verdict) => ({
    rValues: [0, 1].map((input) => ({
      input,
      pubkey: PUB,
      r: fill(base + input),
      s: fill(base + 0x10 + input),
      sighash: fill(base + 0x20 + input),
      valid: true,
    })),
    schnorrRecords: [],
    verdict,
  });
  harness.state.values.set("psbt-one", values(0x31, "invalid"));
  harness.state.values.set("psbt-two", values(0x41, "clean"));
  harness.run("psbt-one\npsbt-two");
  assert.equal(harness.app.hodlPsbtNonceVerdict, "invalid");
  harness.state.values.set("psbt-two", values(0x41, "reuse"));
  harness.run("psbt-one\npsbt-two");
  assert.equal(harness.app.hodlPsbtNonceVerdict, "reuse");
});

test("(a8) the journal records an invalid nonce verdict", () => {
  // The "invalid" verdict is #1721's preview-gated behaviour in journal.js;
  // the flag is read at call time, so it is set only around the call.
  globalThis.__ENTROPYLAB_PREVIEW__ = true;
  try {
    const text = snapshotSession({ psbt: { loaded: true, nonce: "invalid", nonceKind: "psbt" } });
    assert.match(text, /nonce verdict:/);
    assert.match(text, /failed verification/);
  } finally {
    delete globalThis.__ENTROPYLAB_PREVIEW__;
  }
});

// Round 19b, item 1: a final-witness signature that shares r and s with a
// 0x13 field but appends a different sighash byte is not the field's
// duplicate — BIP341 commits to the sighash type, so it cannot verify — and
// its own failed verification must reach the invalid verdict. The equal r
// and s under one key is the same signature, never nonce reuse.
test("(a13) a final witness with the field's r and s but a different sighash byte keeps its own verification", async () => {
  const harness = await makeAppHarness();
  const field = rawSig(0xa1, 0x01); // 64 bytes: SIGHASH_DEFAULT
  const finalWitness = Uint8Array.of(...field, 0x01); // same r and s, SIGHASH_ALL suffix
  const psbt = appTapPsbt([
    [tapUtxoEntry(appTapKey), tapKeySigEntry(field), { type: 8, keydata: new Uint8Array(), val: witnessStack([finalWitness]) }],
  ]);
  psbt.tapVerification = { complete: true, entries: [
    keyEntry(0, appTapKey, true),
    { index: 0, kind: "final-key", xonly: hexOf(appTapKey), leafHash: null, valid: false },
  ] };
  const html = harness.render(psbt);
  assert.match(html, /data-nonce-invalid='0'/);
  assert.equal(harness.recorded.at(-1).verdict, "invalid");
  assert.doesNotMatch(html, /data-nonce-finding='taproot-same'/);
  assert.doesNotMatch(html, /data-nonce-finding='taproot-unknown'/);
  assert.doesNotMatch(html, /data-nonce-finding='taproot-different'/);
  assert.doesNotMatch(html, /data-nonce-finding="cross-scheme"/);
});

// Round 19b, item 2: the verifier reports a Taproot key signature whose
// previous output is a known non-P2TR script as valid:false with xonly:null.
// The keyless record must read that known failure as invalid, not as an
// unchecked signature.
test("(a14) a key signature with a known failure and no attributable key is invalid, not incomplete", async () => {
  const harness = await makeAppHarness();
  const psbt = appTapPsbt([
    [tapKeySigEntry(rawSig(0xa1, 0x01))], // no previous output: the record is keyless
    [tapUtxoEntry(appTapKey), tapKeySigEntry(rawSig(0xa2, 0x02))],
  ]);
  psbt.tapVerification = { complete: true, entries: [
    { index: 0, kind: "key", xonly: null, leafHash: null, valid: false },
    keyEntry(1, appTapKey, true),
  ] };
  const html = harness.render(psbt);
  assert.match(html, /data-nonce-invalid='0'/);
  assert.doesNotMatch(html, /data-nonce-invalid='1'/);
  assert.equal(harness.recorded.at(-1).verdict, "invalid");
});

// Round 19b, item 3: when Taproot signatures were skipped, the nonce-history
// verdict is "incomplete", so the green no-match line must not render. The
// comparison renderer is loaded directly: the run harness stubs
// hodlRenderPsbt, and the real render is what calls
// hodlPsbtRecordNonceInspection — the only path that merges history, assigns
// the skipped count and renders the comparison — so a stubbed render never
// exercises it. Everything the renderer reads is made settable, its helpers
// (the recorder and the prior-records filter) are real, and the prior record
// carries a different source tag and an earlier timestamp so it counts as
// earlier history. The control run proves the green line still appears when
// nothing is skipped, so a missing line is the fix and not a fixture that
// never compares.
test("(a15) skipped Taproot signatures suppress the nonce-history all-clear line", async () => {
  const result = { innerHTML: "" };
  const app = await loadAppFunctions(["hodlPsbtRenderNonceHistoryComparison", "hodlPsbtNonceHistoryPriorRecords", "hodlPsbtNonceRecordsFor", "hodlPsbtNonceHistoryVerdict"], {
    settable: ["hodlPsbtNonceInspected", "hodlPsbtCurrentNonceRecords", "hodlPsbtNonceHistory", "hodlPsbtCurrentTaprootSkipped", "hodlPsbtNonceHistoryVerdict"],
    stubs: {
      hodlNoncePreview: true,
      document: { getElementById: (id) => (id === "psbt-nonce-history-result" ? result : null) },
      hodlT: interpolate,
      hodlTText: interpolate,
    },
  });
  // Records come from the real recorder, as in (a7). The prior record's tag
  // and timestamp differ from the current inspection's, so the real filter
  // counts it as earlier history rather than as part of this inspection.
  const priorHistory = app.hodlPsbtNonceRecordsFor([], [{ input: 0, pubkey: fill(0x22), r: fill(0x33), s: fill(0x44), verified: true }], new Uint8Array(36).fill(0x66), "2026-09-10T20:15:30.000Z");
  const currentRecords = app.hodlPsbtNonceRecordsFor([], [{ input: 0, pubkey: fill(0x22), r: fill(0x77), s: fill(0x78), verified: true }], new Uint8Array(36).fill(0x99), "2026-09-11T20:15:30.000Z");
  assert.ok(priorHistory.some((record) => record.scheme === "bip340"), "fixture: earlier nonce history holds a Taproot record");
  assert.ok(currentRecords.some((record) => record.scheme === "bip340"), "fixture: the current inspection has Taproot records to compare");
  app.__set.hodlPsbtNonceInspected(true);
  app.__set.hodlPsbtCurrentNonceRecords(currentRecords);
  app.__set.hodlPsbtNonceHistory(priorHistory);
  const prior = app.hodlPsbtNonceHistoryPriorRecords();
  assert.equal(prior.length, 1, "fixture: the prior Taproot record counts as earlier history");
  assert.equal(prior[0].scheme, "bip340", "fixture: the earlier history record is the Taproot one");
  const compare = (skipped) => {
    app.__set.hodlPsbtCurrentTaprootSkipped(skipped);
    result.innerHTML = "";
    app.hodlPsbtRenderNonceHistoryComparison();
    return result.innerHTML;
  };
  const skipped = compare(1);
  assert.doesNotMatch(skipped, /data-nonce-history-finding="taproot-clean"/);
  assert.doesNotMatch(skipped, /data-nonce-history-finding="taproot-none"/);
  assert.equal(app.hodlPsbtNonceHistoryVerdict, "incomplete");
  const control = compare(0);
  assert.match(control, /data-nonce-history-finding="taproot-clean"/);
  assert.equal(app.hodlPsbtNonceHistoryVerdict, "clean");
});

// Round 23, Kimi K3: BIP341's key-path message commits to the annex (the
// spend_type annex bit and sha_annex), so a final witness [sig, annex] is a
// different message from the same signature bytes in a 0x13 field. Its own
// failed verification must reach the invalid verdict instead of being
// dropped as the field's duplicate, and the equal r and s under one key is
// the same signature to the comparator, never nonce reuse.
test("(a16) an annexed final witness with the field's r and s keeps its own verification", async () => {
  const harness = await makeAppHarness();
  const field = rawSig(0xa1, 0x01); // 64 bytes: SIGHASH_DEFAULT
  const annex = Uint8Array.of(0x50, 0x01, 0x02);
  const psbt = appTapPsbt([
    [tapUtxoEntry(appTapKey), tapKeySigEntry(field), { type: 8, keydata: new Uint8Array(), val: witnessStack([field, annex]) }],
  ]);
  psbt.tapVerification = { complete: true, entries: [
    keyEntry(0, appTapKey, true),
    { index: 0, kind: "final-key", xonly: hexOf(appTapKey), leafHash: null, valid: false },
  ] };
  const html = harness.render(psbt);
  assert.match(html, /data-nonce-invalid='0'/);
  assert.equal(harness.recorded.at(-1).verdict, "invalid");
  assert.doesNotMatch(html, /data-nonce-finding='taproot-same'/);
  assert.doesNotMatch(html, /data-nonce-finding='taproot-unknown'/);
  assert.doesNotMatch(html, /data-nonce-finding='taproot-different'/);
  assert.doesNotMatch(html, /data-nonce-finding="cross-scheme"/);
  // Control: without the annex the same final witness is the field's
  // duplicate, and the failed final-key result must not appear.
  const control = await makeAppHarness();
  const controlPsbt = appTapPsbt([
    [tapUtxoEntry(appTapKey), tapKeySigEntry(field), { type: 8, keydata: new Uint8Array(), val: witnessStack([field]) }],
  ]);
  controlPsbt.tapVerification = { complete: true, entries: [
    keyEntry(0, appTapKey, true),
    { index: 0, kind: "final-key", xonly: hexOf(appTapKey), leafHash: null, valid: false },
  ] };
  const controlHtml = control.render(controlPsbt);
  assert.doesNotMatch(controlHtml, /data-nonce-invalid=/);
  assert.notEqual(control.recorded.at(-1).verdict, "invalid");
});

// Kimi K3 (round 26): a lone Taproot signature that fails verification is a
// problem row, not a nothing-to-compare row the overall line can drop, or
// the headline reads LISTED CHECKS COMPLETE over the red nonce row.
test("(a17) one failed Taproot signature keeps the overall line from reading complete", async () => {
  const harness = await makeAppHarness({ hodlPsbtReferenceVerdict: () => ({ state: "complete" }) });
  const psbt = appTapPsbt([
    [tapUtxoEntry(appTapKey), tapKeySigEntry(rawSig(0xa1, 0x01))],
  ]);
  psbt.tapVerification = { complete: true, entries: [keyEntry(0, appTapKey, false)] };
  const html = harness.render(psbt);
  assert.match(html, /data-nonce-invalid='0'/);
  assert.doesNotMatch(html, /data-incomplete-reason=["']nothing-to-compare["']/);
  assertSummaryProblem(html);
  assert.equal(harness.recorded.at(-1).verdict, "invalid");
});

// Kimi K3 (round 26): the cross-scheme finding is a problem row too; with
// one signature of each kind the row must not read nothing-to-compare.
test("(a18) a cross-scheme finding with one signature of each kind is counted by the overall line", async () => {
  const harness = await makeAppHarness({
    hodlPsbtReferenceVerdict: () => ({ state: "complete" }),
    hodlBip143: () => fill(9),
    hodlSecp256k1: Object.assign(Object.create(realSecp256k1), { verify: () => true }),
  });
  const r = fill(0x31);
  const der = derEncode(Uint8Array.of(...r, ...fill(0x22)));
  const psbt = appTapPsbt([
    [witnessUtxoEntry(spkOf(btc.p2wpkh(PUB)), 100_000n), { type: 2, keydata: PUB, val: Uint8Array.of(...der, 0x01) }],
    [tapUtxoEntry(appTapKey), tapKeySigEntry(Uint8Array.of(...r, ...fill(0x44)))],
  ]);
  psbt.tapVerification = { complete: true, entries: [keyEntry(1, appTapKey, true)] };
  const html = harness.render(psbt);
  assert.match(html, /data-nonce-finding="cross-scheme"/);
  assert.doesNotMatch(html, /data-incomplete-reason=["']nothing-to-compare["']/);
  assertSummaryProblem(html);
  assert.equal(harness.recorded.at(-1).verdict, "reuse");
});

// Kimi K3 (round 26): a nonce-history comparison that refuses (the nonce
// comparison limit) must not leave the previous green result on screen with
// an empty verdict. The comparator is stubbed to throw the limit error: the
// real ECDSA comparison ahead of the wrapped calls refuses on record bulk
// regardless of scheme, so no real-record fixture can reach the wrapped
// region's refusal. Every nonce-history.js name the renderer references is
// stubbed with it, so the harness does not pull that module's import line
// and re-declare compareSchnorrNonceHistory beside the stub — the tx.js
// lesson already pinned in psbt-nonce-render.test.mjs. Before the fix the
// throw escaped the renderer and both assertions below failed on the stale
// state.
test("(a19) a refused Schnorr history comparison clears the previous result and fails closed", async () => {
  const result = { innerHTML: "<p class='psbt-ok' data-nonce-history-finding='taproot-clean'>previous green line</p>" };
  const app = await loadAppFunctions(["hodlPsbtRenderNonceHistoryComparison", "hodlPsbtNonceHistoryVerdict"], {
    settable: ["hodlPsbtNonceInspected", "hodlPsbtCurrentNonceRecords", "hodlPsbtCurrentTaprootSkipped", "hodlPsbtNonceHistoryVerdict"],
    stubs: {
      hodlNoncePreview: true,
      document: { getElementById: (id) => (id === "psbt-nonce-history-result" ? result : null) },
      hodlT: interpolate,
      hodlTText: interpolate,
      // Plumbing, not the behaviour under test: the comparison only needs
      // non-empty inputs to reach the comparators.
      hodlPsbtNonceHistoryPriorRecords: () => [{}],
      compareNonceHistory: () => ({ reused: [], possible: [], crossKey: [] }),
      compareCrossSchemeNonceHistory: () => ({ reused: [] }),
      compareSchnorrNonceHistory: () => { throw new Error("Nonce comparison limit exceeded"); },
    },
  });
  app.__set.hodlPsbtNonceInspected(true);
  app.__set.hodlPsbtCurrentNonceRecords([{}]);
  app.__set.hodlPsbtCurrentTaprootSkipped(0);
  app.hodlPsbtRenderNonceHistoryComparison();
  assert.equal(result.innerHTML, "");
  assert.equal(app.hodlPsbtNonceHistoryVerdict, "incomplete");
});

// Kimi K3 (round 26b): the ECDSA comparison ahead of the wrapped calls
// refuses on the same nonce comparison limit, so it belongs inside the same
// guard. With the preview on, a refusal must clear the previous green result
// and fail the verdict closed; with the preview off it must still reach the
// caller, as in rock. The comparator is stubbed to throw the limit error for
// the same reason as (a19): the real ECDSA comparison refuses on record
// bulk, which no real-record fixture can reach deterministically here.
test("(a20) a refused ECDSA history comparison fails closed under the preview and still throws without it", async () => {
  const result = { innerHTML: "<p class='psbt-ok' data-nonce-history-finding='taproot-clean'>previous green line</p>" };
  const makeApp = (preview) => loadAppFunctions(["hodlPsbtRenderNonceHistoryComparison", "hodlPsbtNonceHistoryVerdict"], {
    settable: ["hodlPsbtNonceInspected", "hodlPsbtCurrentNonceRecords", "hodlPsbtCurrentTaprootSkipped", "hodlPsbtNonceHistoryVerdict"],
    stubs: {
      hodlNoncePreview: preview,
      document: { getElementById: (id) => (id === "psbt-nonce-history-result" ? result : null) },
      hodlT: interpolate,
      hodlTText: interpolate,
      // Plumbing, not the behaviour under test: the comparison only needs
      // non-empty inputs to reach the comparators.
      hodlPsbtNonceHistoryPriorRecords: () => [{}],
      compareNonceHistory: () => { throw new Error("Nonce comparison limit exceeded"); },
      compareCrossSchemeNonceHistory: () => ({ reused: [] }),
      compareSchnorrNonceHistory: () => ({ reused: [], possible: [], crossKey: [] }),
    },
  });
  const previewApp = await makeApp(true);
  previewApp.__set.hodlPsbtNonceInspected(true);
  previewApp.__set.hodlPsbtCurrentNonceRecords([{}]);
  previewApp.__set.hodlPsbtCurrentTaprootSkipped(0);
  previewApp.hodlPsbtRenderNonceHistoryComparison();
  assert.equal(result.innerHTML, "");
  assert.equal(previewApp.hodlPsbtNonceHistoryVerdict, "incomplete");
  // Rock behaviour: with the flag off the refusal reaches the caller.
  result.innerHTML = "previous green line";
  const rockApp = await makeApp(false);
  rockApp.__set.hodlPsbtNonceInspected(true);
  rockApp.__set.hodlPsbtCurrentNonceRecords([{}]);
  rockApp.__set.hodlPsbtCurrentTaprootSkipped(0);
  assert.throws(() => rockApp.hodlPsbtRenderNonceHistoryComparison(), /Nonce comparison limit exceeded/);
});

test("(a21) unreadable signature coverage suppresses the single-item history all-clear in both builds", async () => {
  const earlier = "2026-09-10T20:15:30.000Z", checkedAt = "2026-09-11T20:15:30.000Z";
  const sourceTag = new Uint8Array(36).fill(0x99);
  const der = derEncode(Uint8Array.of(...fill(0x70), ...fill(0x41)));
  const fixture = () => appTapPsbt([
    [{ type: 2, keydata: PUB, val: Uint8Array.of(...der, 0x01) }],
    [{ type: 2, keydata: PUB, val: Uint8Array.of(0x01, 0x02, 0x03) }],
  ]);
  const inspections = [];
  const spy = await makeAppHarness({ hodlPsbtRecordNonceInspection: (...args) => inspections.push(args) });
  spy.renderSingle(fixture(), sourceTag, checkedAt);
  assert.equal(inspections.length, 1);
  assert.equal(inspections[0][7], true, "inspectionIncomplete");
  const runWithHistory = async (preview) => {
    const harness = await makeAppHarness({ hodlNoncePreview: preview }, true);
    harness.app.__set.hodlPsbtNonceHistory([nonceHistoryRecord({
      checkedAt: earlier, pubkey: PUB, r: fill(0x33), sighash: fill(0x88), valid: true,
    })]);
    harness.renderSingle(fixture(), sourceTag, checkedAt);
    return harness;
  };
  const preview = await runWithHistory(true);
  assert.equal(preview.app.hodlPsbtCurrentNonceRecords.length, 1, "fixture: one readable DER signature");
  assert.equal(preview.historyResult.innerHTML, "", "no psbt-ok history line");
  assert.equal(preview.app.hodlPsbtNonceHistoryVerdict, "incomplete");
  const release = await runWithHistory(false);
  assert.doesNotMatch(release.historyResult.innerHTML, /data-nonce-history-finding="ecdsa-clean"/);
  assert.doesNotMatch(release.historyResult.innerHTML, /data-nonce-history-finding='ecdsa-clean'/);
  assert.equal(release.app.hodlPsbtNonceHistoryVerdict, "incomplete");
});

// Control for (a21): the release build still draws its green ECDSA history
// line when every signature could be inspected, so the suppressed line above
// is the fix's doing and not a fixture that never compares.
test("(a21b) two readable ECDSA signatures keep the single-item history all-clear in the release build", async () => {
  const earlier = "2026-09-10T20:15:30.000Z", checkedAt = "2026-09-11T20:15:30.000Z";
  const sourceTag = new Uint8Array(36).fill(0x99);
  const fixture = () => appTapPsbt([
    [{ type: 2, keydata: PUB, val: Uint8Array.of(...derEncode(Uint8Array.of(...fill(0x70), ...fill(0x41))), 0x01) }],
    [{ type: 2, keydata: PUB, val: Uint8Array.of(...derEncode(Uint8Array.of(...fill(0x71), ...fill(0x42))), 0x01) }],
  ]);
  const release = await makeAppHarness({ hodlNoncePreview: false }, true);
  release.app.__set.hodlPsbtNonceHistory([nonceHistoryRecord({
    checkedAt: earlier, pubkey: PUB, r: fill(0x33), sighash: fill(0x88), valid: true,
  })]);
  release.renderSingle(fixture(), sourceTag, checkedAt);
  assert.equal(release.app.hodlPsbtCurrentNonceRecords.length, 2, "fixture: both ECDSA signatures are readable");
  assert.match(release.historyResult.innerHTML, /data-nonce-history-finding="ecdsa-clean"/);
  assert.equal(release.app.hodlPsbtNonceHistoryVerdict, "clean");
});

async function makeHistoryRefusalHarness(comparators) {
  const result = { innerHTML: "<p class='psbt-ok' data-nonce-history-finding='taproot-clean'>previous green line</p>" };
  const app = await loadAppFunctions(["hodlPsbtRenderNonceHistoryComparison", "hodlPsbtNonceHistoryVerdict"], {
    settable: ["hodlPsbtNonceInspected", "hodlPsbtCurrentNonceRecords", "hodlPsbtCurrentTaprootSkipped", "hodlPsbtNonceHistoryVerdict"],
    stubs: {
      hodlNoncePreview: true,
      document: { getElementById: (id) => (id === "psbt-nonce-history-result" ? result : null) },
      hodlT: interpolate,
      hodlTText: interpolate,
      hodlPsbtNonceHistoryPriorRecords: () => [{}],
      ...comparators,
    },
  });
  app.__set.hodlPsbtNonceInspected(true);
  app.__set.hodlPsbtCurrentNonceRecords([{}]);
  app.__set.hodlPsbtCurrentTaprootSkipped(0);
  return { app, result };
}

const emptyEcdsaHistory = () => ({ reused: [], possible: [], crossKey: [] });
const emptyHistoryMatches = () => ({ matches: [] });
const refuseHistoryComparison = () => { throw new Error("Nonce comparison limit exceeded"); };

test("(a22) a Schnorr history refusal keeps the ECDSA reuse finding", async () => {
  const { app, result } = await makeHistoryRefusalHarness({
    compareNonceHistory: () => ({ reused: [{}], possible: [], crossKey: [] }),
    compareCrossSchemeNonceHistory: emptyHistoryMatches,
    compareSchnorrNonceHistory: refuseHistoryComparison,
  });
  app.hodlPsbtRenderNonceHistoryComparison();
  // Only the ECDSA comparator has a finding in this fixture.
  assert.equal((result.innerHTML.match(/<p\b/g) || []).length, 1);
  assert.doesNotMatch(result.innerHTML, /data-nonce-history-finding=["']taproot-clean["']/);
  assert.equal(app.hodlPsbtNonceHistoryVerdict, "reuse");
});

test("(a23) a Schnorr history refusal keeps a completed cross-scheme finding", async () => {
  const { app, result } = await makeHistoryRefusalHarness({
    compareNonceHistory: emptyEcdsaHistory,
    compareCrossSchemeNonceHistory: () => ({ matches: [{
      present: { scheme: "bip340", verified: true },
      prior: { verified: true, checkedAt: "2026-09-10T20:15:30.000Z" },
    }] }),
    compareSchnorrNonceHistory: refuseHistoryComparison,
  });
  app.hodlPsbtRenderNonceHistoryComparison();
  assert.match(result.innerHTML, /data-nonce-history-finding="cross-scheme"/);
  assert.equal(app.hodlPsbtNonceHistoryVerdict, "reuse");
});

// Rock already fails closed here; this controls against a split guard making it clean.
test("(a24) a refused history comparison with no findings cannot be clean", async () => {
  const { app, result } = await makeHistoryRefusalHarness({
    compareNonceHistory: emptyEcdsaHistory,
    compareCrossSchemeNonceHistory: emptyHistoryMatches,
    compareSchnorrNonceHistory: refuseHistoryComparison,
  });
  app.hodlPsbtRenderNonceHistoryComparison();
  assert.equal(result.innerHTML, "");
  assert.equal(app.hodlPsbtNonceHistoryVerdict, "incomplete");
});

test("(a25) only a loaded ECDSA prior gets the preview file claim", async () => {
  const earlier = "2026-09-10T20:15:30.000Z", checkedAt = "2026-09-11T20:15:30.000Z";
  const sourceTag = new Uint8Array(36).fill(0x99);
  const r = fill(0x63);
  const values = (sighash) => [{ input: 0, pubkey: PUB, r, sighash, valid: true }];
  const loadedRun = async (preview) => {
    const harness = await makeAppHarness({ hodlNoncePreview: preview }, true);
    harness.app.__set.hodlPsbtNonceHistory([nonceHistoryRecord({
      checkedAt: earlier, pubkey: PUB, r, sighash: fill(0x88), valid: true,
    })]);
    harness.app.hodlPsbtRecordNonceInspection("transaction", values(fill(0x99)), sourceTag, "clean", checkedAt);
    return harness;
  };
  const preview = await loadedRun(true);
  assert.equal(preview.app.hodlPsbtNonceHistoryVerdict, "reuse");
  assert.match(preview.historyResult.innerHTML, /data-nonce-history-claim="file"/);
  const release = await loadedRun(false);
  assert.equal(release.app.hodlPsbtNonceHistoryVerdict, "reuse");
  assert.doesNotMatch(release.historyResult.innerHTML, /data-nonce-history-claim="file"/);
  const session = await makeAppHarness({}, true);
  session.app.hodlPsbtRecordNonceInspection("transaction", values(fill(0x88)), sourceTag, "clean", earlier);
  session.app.hodlPsbtRecordNonceInspection("transaction", values(fill(0x99)), sourceTag, "clean", checkedAt);
  assert.equal(session.app.hodlPsbtNonceHistoryVerdict, "reuse");
  assert.doesNotMatch(session.historyResult.innerHTML, /data-nonce-history-claim="file"/);
});

// Panel 12-17 (5/5), after CodeRabbit's review of #1747: an invalid Taproot
// signature's R is unauthenticated, so nonce history gives no all-clear
// beside it. The R is still compared, and a match is still reported.
test("(a26) an invalid Taproot signature withholds the history all-clear in preview only", async () => {
  const twoSigs = () => appTapPsbt([
    [tapUtxoEntry(appTapKey), tapKeySigEntry(rawSig(0xa1, 0x01))],
    [tapUtxoEntry(appTapKey), tapKeySigEntry(rawSig(0xa2, 0x02))],
  ]);
  const withEntries = (valid0) => {
    const psbt = twoSigs();
    psbt.tapVerification = { complete: true, entries: [keyEntry(0, appTapKey, valid0), keyEntry(1, appTapKey, true)] };
    return psbt;
  };
  const preview = await makeAppHarness();
  preview.render(withEntries(false));
  assert.equal(preview.recorded.at(-1).verdict, "invalid");
  assert.equal(preview.recorded.at(-1).coverageIncomplete, true, "an invalid signature makes history coverage incomplete");
  preview.render(withEntries(true));
  assert.equal(preview.recorded.at(-1).coverageIncomplete, false, "control: all signatures verify");
  const release = await makeAppHarness({ hodlNoncePreview: false });
  release.render(withEntries(false));
  assert.equal(release.recorded.at(-1).coverageIncomplete, false, "release behaviour is unchanged");

  // End to end through the real history comparison: an earlier Taproot
  // record with another R gives the green line only when every signature
  // in this inspection verifies.
  const prior = () => [schnorrNonceHistoryRecord({
    checkedAt: "2026-09-10T20:15:30.000Z",
    pubkey: appTapKey,
    r: new Uint8Array(32).fill(0x77),
    s: new Uint8Array(32).fill(0x44),
    context: new TextEncoder().encode("earlier"),
    valid: true,
  })];
  const history = await makeAppHarness({}, true);
  for (const [valid0, clean] of [[true, true], [false, false]]) {
    history.app.__set.hodlPsbtNonceHistory(prior());
    history.historyResult.innerHTML = "";
    history.renderSingle(withEntries(valid0), new TextEncoder().encode("now"), "2026-09-11T08:00:00.000Z");
    if (clean) {
      assert.match(history.historyResult.innerHTML, /data-nonce-history-finding="taproot-clean"/);
      assert.equal(history.app.hodlPsbtNonceHistoryVerdict, "clean");
    } else {
      assert.doesNotMatch(history.historyResult.innerHTML, /data-nonce-history-finding="taproot-clean"/);
      assert.equal(history.app.hodlPsbtNonceHistoryVerdict, "incomplete");
    }
  }

  // The invalid signature's R is still compared: an earlier record with the
  // same key and R (another s) is still reported beside it (GLM on #1748).
  history.app.__set.hodlPsbtNonceHistory([schnorrNonceHistoryRecord({
    checkedAt: "2026-09-10T20:15:30.000Z",
    pubkey: appTapKey,
    r: fill(0xa1),
    s: new Uint8Array(32).fill(0x44),
    context: new TextEncoder().encode("earlier"),
    valid: true,
  })]);
  history.historyResult.innerHTML = "";
  history.renderSingle(withEntries(false), new TextEncoder().encode("now"), "2026-09-11T08:00:00.000Z");
  assert.match(history.historyResult.innerHTML, /data-nonce-history-finding="taproot-same"/);
  assert.equal(history.app.hodlPsbtNonceHistoryVerdict, "reuse");
});
