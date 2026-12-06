// The signer availability report over the app's own parser and collectors.
// Expected values come from the fixture generator (test/fixtures/psbt/
// generate.mjs), whose keys are the public test private keys 1, 2 and 3.
// Run with `npm test`.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { Transaction } from "@scure/btc-signer";
import { psbtSignerReport } from "../src/js/psbt-signer-report.js";
import { secp256k1 } from "../src/js/secp256k1.js";
import { hash160, sha256 } from "../src/js/hashes.js";
import { loadAppFunctions } from "./app-slice-harness.mjs";

const fixture = (name) => Uint8Array.from(Buffer.from(readFileSync(new URL(`./fixtures/psbt/${name}.b64`, import.meta.url), "utf8").trim(), "base64"));
const { hodlParsePsbt, hodlSignerReportInputs, hodlSignerReportVerifier } = await loadAppFunctions(["hodlParsePsbt", "hodlSignerReportInputs", "hodlSignerReportFinalSetup", "hodlSignerReportVerifier"], {
  stubs: { Uint8Array, hodlHash160: hash160, hodlSha256: sha256 },
});

const priv = (n) => {
  const key = new Uint8Array(32);
  key[31] = n;
  return key;
};
const singleSource = (id, n) => {
  const key = priv(n);
  return { id, label: `Key ${n}`, private: true, pubkeys: [secp256k1.getPublicKey(key, true), secp256k1.getPublicKey(key, false)] };
};
const reportOf = (name, sources) => {
  const psbt = hodlParsePsbt(fixture(name));
  const inputs = hodlSignerReportInputs(psbt);
  return psbtSignerReport({ inputs, sources, network: "mainnet", verify: hodlSignerReportVerifier(psbt, inputs) });
};

const finalConcat = (...parts) => {
  const out = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
};
const finalCompact = (value) => {
  if (value < 0xfd) return Uint8Array.of(value);
  if (value <= 0xffff) return Uint8Array.of(0xfd, value & 0xff, value >>> 8);
  return Uint8Array.of(0xfe, value & 0xff, (value >>> 8) & 0xff, (value >>> 16) & 0xff, (value >>> 24) & 0xff);
};
// The reference signer independently builds the BIP-143 digest and signatures.
const finalScureRow = ({ script, witnessScript, privateKeys }, change = () => {}) => {
  const tx = new Transaction();
  tx.addInput({
    txid: "11".repeat(32),
    index: 0,
    sequence: 0xffffffff,
    witnessUtxo: { script, amount: 100000n },
    ...(witnessScript ? { witnessScript } : {}),
  });
  tx.addOutput({ script, amount: 90000n });
  for (const key of privateKeys) tx.signIdx(key, 0);
  tx.finalizeIdx(0);
  // Read the reference signer's serialized final witness through the app parser.
  const psbt = hodlParsePsbt(tx.toPSBT());
  const final = psbt.inputs[0].find((entry) => entry.type === 8 && entry.keydata.length === 0);
  assert.ok(final);
  assert.ok(final.val.length > 0);
  change(psbt.inputs[0]);
  const input = hodlSignerReportInputs(psbt)[0];
  const row = psbtSignerReport({ inputs: [input], sources: [], network: "mainnet" }).inputs[0];
  return { input, row };
};
const finalP2wpkhRow = (change) => {
  const pubkey = secp256k1.getPublicKey(priv(3), true);
  const script = finalConcat(Uint8Array.of(0x00, 0x14), hash160(pubkey));
  return finalScureRow({ script, privateKeys: [priv(3)] }, change);
};
const finalRow = (name, index, change) => {
  const psbt = hodlParsePsbt(fixture(name));
  change(psbt.inputs[index]);
  const input = hodlSignerReportInputs(psbt)[index];
  const row = psbtSignerReport({ inputs: [input], sources: [], network: "mainnet" }).inputs[0];
  return { input, row };
};
const finalP2wshRow = (badSignature) => {
  const pubkeys = [1, 2, 3].map((number) => secp256k1.getPublicKey(priv(number), true));
  const witnessScript = finalConcat(
    Uint8Array.of(0x52),
    ...pubkeys.map((pubkey) => finalConcat(Uint8Array.of(0x21), pubkey)),
    Uint8Array.of(0x53, 0xae),
  );
  const script = finalConcat(Uint8Array.of(0x00, 0x20), sha256(witnessScript));
  return finalScureRow({ script, witnessScript, privateKeys: [priv(1), priv(2)] }, (entries) => {
    if (!badSignature) return;
    const final = entries.find((entry) => entry.type === 8 && entry.keydata.length === 0).val;
    assert.equal(final[0], 4);
    assert.equal(final[1], 0);
    const signatureLength = final[2];
    final[3 + signatureLength - 2] ^= 1;
  });
};

// Native and nested P2WPKH use the same BIP-143 scriptCode and amount, so
// input 4's known-valid signature still verifies after wrapping its program
// in P2SH. The nested fixtures below differ only in their scriptSig encoding.
const finalNestedP2wpkhRow = (makeScriptSig) => finalRow("mixed-many-inputs", 4, (entries) => {
  const utxo = entries.find((entry) => entry.type === 1 && entry.keydata.length === 0);
  assert.ok(utxo, "fixture: input 4 has a witness UTXO");
  assert.equal(utxo.val.length, 31);
  assert.equal(utxo.val[8], 22);
  const redeem = utxo.val.slice(9);
  assert.equal(redeem[0], 0x00);
  assert.equal(redeem[1], 0x14);
  const prevoutScript = finalConcat(Uint8Array.of(0xa9, 0x14), hash160(redeem), Uint8Array.of(0x87));
  utxo.val = finalConcat(utxo.val.slice(0, 8), finalCompact(prevoutScript.length), prevoutScript);
  entries.push({ type: 7, keydata: new Uint8Array(), val: makeScriptSig(redeem) });
});

test("BIP-141: a native P2WPKH input rejects a non-empty final scriptSig", () => {
  // The valid witness is unchanged. 01 01 is a readable one-byte push, but a
  // native witness program requires an empty scriptSig.
  const result = finalRow("mixed-many-inputs", 4, (entries) => {
    entries.push({ type: 7, keydata: new Uint8Array(), val: Uint8Array.of(0x01, 0x01) });
  });
  assert.equal(result.input.finalCheck, "invalid");
  assert.equal(result.row.state, "unknown");
  assert.equal(result.row.reason, "final-invalid");
});

test("BIP-141: a nested P2WPKH scriptSig is exactly the canonical program push", () => {
  const canonical = finalNestedP2wpkhRow((redeem) => finalConcat(Uint8Array.of(0x16), redeem));
  assert.equal(canonical.input.finalCheck, "valid");
  assert.equal(canonical.row.state, "finalized");

  // OP_PUSHDATA1 pushes the same program but is not the exact 23-byte
  // scriptSig required for nested P2WPKH.
  const pushdata = finalNestedP2wpkhRow((redeem) => finalConcat(Uint8Array.of(0x4c, 0x16), redeem));
  assert.equal(pushdata.input.finalCheck, "invalid");
  assert.equal(pushdata.row.state, "unknown");
  assert.equal(pushdata.row.reason, "final-invalid");
});

test("multisig-2of3-p2wsh: one, two and three keys, and a duplicate import", () => {
  const one = reportOf("multisig-2of3-p2wsh", [singleSource("1", 1)]);
  assert.equal(one.inputs[1].state, "short");
  assert.equal(one.inputs[1].signed + one.inputs[1].canAdd, 1);
  const two = reportOf("multisig-2of3-p2wsh", [singleSource("1", 1), singleSource("2", 2)]);
  assert.equal(two.inputs[1].state, "ready");
  assert.equal(two.inputs[1].all, false);
  const three = reportOf("multisig-2of3-p2wsh", [singleSource("1", 1), singleSource("2", 2), singleSource("3", 3)]);
  assert.equal(three.inputs[1].state, "ready");
  assert.equal(three.inputs[1].all, true);
  const twice = reportOf("multisig-2of3-p2wsh", [singleSource("1", 1), singleSource("1b", 1)]);
  assert.equal(twice.inputs[1].state, "short");
  assert.equal(twice.inputs[1].signed + twice.inputs[1].canAdd, 1);
  // Input 0's two fixture signatures sign nothing.
  assert.equal(three.inputs[0].invalid, 2);
});

test("mixed-many-inputs: every script shape through the app's own parser", () => {
  const report = reportOf("mixed-many-inputs", [singleSource("1", 1), singleSource("2", 2), singleSource("3", 3)]);
  assert.equal(report.inputs[0].state, "ready");
  assert.equal(report.inputs[0].script, "p2pkh");
  assert.equal(report.inputs[1].state, "ready");
  assert.equal(report.inputs[1].invalid, 1);
  assert.equal(report.inputs[2].state, "unsupported");
  assert.equal(report.inputs[2].reason, "taproot");
  // Input 3's existing partial signature is not SIGHASH_ALL: loaded keys
  // cannot make that input ready, regardless of how many keys are present.
  assert.equal(report.inputs[3].state, "unsupported");
  assert.equal(report.inputs[3].reason, "sighash");
  assert.equal(report.inputs[4].state, "finalized");
  const onlyTwo = reportOf("mixed-many-inputs", [singleSource("2", 2)]);
  assert.equal(onlyTwo.inputs[3].state, "unsupported");
  assert.equal(onlyTwo.inputs[3].reason, "sighash");
});

test("a finalized P2WPKH input is finalized only while its final signature verifies", () => {
  const valid = finalP2wpkhRow();
  assert.equal(valid.input.finalCheck, "valid");
  assert.equal(valid.row.state, "finalized");

  const invalid = finalP2wpkhRow((entries) => {
    const final = entries.find((entry) => entry.type === 8 && entry.keydata.length === 0).val;
    const signatureLength = final[1];
    final[2 + signatureLength - 2] ^= 1;
  });
  assert.equal(invalid.input.finalCheck, "invalid");
  assert.equal(invalid.row.state, "unknown");
  assert.equal(invalid.row.reason, "final-invalid");

  const none = finalP2wpkhRow((entries) => {
    const final = entries.find((entry) => entry.type === 8 && entry.keydata.length === 0).val;
    const signatureLength = final[1];
    final[2 + signatureLength - 1] = 0x02;
  });
  assert.equal(none.input.finalCheck, "unchecked");
  assert.equal(none.row.state, "unknown");
  assert.equal(none.row.reason, "final-unchecked");

  const noPrevout = finalP2wpkhRow((entries) => {
    entries.splice(0, entries.length, ...entries.filter((entry) => entry.type !== 0 && entry.type !== 1));
  });
  assert.equal(noPrevout.input.finalCheck, "unchecked");
  assert.equal(noPrevout.row.state, "unknown");
  assert.equal(noPrevout.row.reason, "final-unchecked");
});

test("a finalized 2-of-3 P2WSH input verifies its signatures in key order", () => {
  const valid = finalP2wshRow(false);
  assert.equal(valid.input.finalCheck, "valid");
  assert.equal(valid.row.state, "finalized");

  const invalid = finalP2wshRow(true);
  assert.equal(invalid.input.finalCheck, "invalid");
  assert.equal(invalid.row.state, "unknown");
  assert.equal(invalid.row.reason, "final-invalid");
});

test("p2tr-taproot: both inputs are unsupported", () => {
  const report = reportOf("p2tr-taproot", [singleSource("1", 1)]);
  assert.deepEqual(report.inputs.map((row) => row.state), ["unsupported", "unsupported"]);
});

test("bip174-valid-vector-2: a legacy finalized input is unchecked and a nested P2WPKH classifies", () => {
  const report = reportOf("bip174-valid-vector-2", [singleSource("1", 1)]);
  assert.equal(report.inputs[0].state, "unknown");
  assert.equal(report.inputs[0].reason, "final-unchecked");
  assert.equal(report.inputs[1].script, "p2sh-p2wpkh");
});

test("the verifier checks a real BIP-143 signature and refuses what it cannot check", () => {
  const psbt = hodlParsePsbt(fixture("mixed-many-inputs"));
  const inputs = hodlSignerReportInputs(psbt);
  const verify = hodlSignerReportVerifier(psbt, inputs);
  // Input 4's final witness is `02 <len> <sig> 21 <pk3>`.
  const final = psbt.inputs[4].find((entry) => entry.type === 8 && entry.keydata.length === 0).val;
  const sigLength = final[1];
  const signature = final.slice(2, 2 + sigLength);
  const pubkey = final.slice(3 + sigLength);
  assert.equal(verify(4, pubkey, signature), true);
  const flipped = Uint8Array.from(signature);
  flipped[10] ^= 0x01;
  assert.equal(verify(4, pubkey, flipped), false);
  const wrongSighash = Uint8Array.from(signature);
  wrongSighash[wrongSighash.length - 1] = 0x81;
  assert.equal(verify(4, pubkey, wrongSighash), null);
  // A legacy P2PKH input has no BIP-143 sighash here.
  assert.equal(verify(0, pubkey, signature), null);
});
