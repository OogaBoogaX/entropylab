// The signer availability report over the app's own parser and collectors.
// Expected values come from the fixture generator (test/fixtures/psbt/
// generate.mjs), whose keys are the public test private keys 1, 2 and 3.
// Run with `npm test`.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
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
const finalReadCompact = (bytes, offset) => {
  const first = bytes[offset];
  assert.notEqual(first, undefined);
  if (first < 0xfd) return [first, offset + 1];
  const size = first === 0xfd ? 2 : first === 0xfe ? 4 : 8;
  assert.ok(offset + 1 + size <= bytes.length);
  let value = 0;
  for (let i = size - 1; i >= 0; i--) value = value * 256 + bytes[offset + 1 + i];
  return [value, offset + 1 + size];
};
const finalReadMap = (bytes, offset) => {
  const pairs = [];
  let at = offset;
  while (true) {
    let keyLength;
    [keyLength, at] = finalReadCompact(bytes, at);
    if (keyLength === 0) return { pairs, offset: at };
    assert.ok(at + keyLength <= bytes.length);
    const key = bytes.slice(at, at + keyLength);
    at += keyLength;
    let valueLength;
    [valueLength, at] = finalReadCompact(bytes, at);
    assert.ok(at + valueLength <= bytes.length);
    const value = bytes.slice(at, at + valueLength);
    at += valueLength;
    pairs.push({ key, value });
  }
};
const finalRawTransaction = (raw) => {
  const version = raw.slice(0, 4);
  let at = 4;
  let inputCount;
  [inputCount, at] = finalReadCompact(raw, at);
  const inputs = [];
  for (let i = 0; i < inputCount; i++) {
    const outpoint = raw.slice(at, at + 36);
    at += 36;
    let scriptLength;
    [scriptLength, at] = finalReadCompact(raw, at);
    at += scriptLength;
    const sequence = raw.slice(at, at + 4);
    at += 4;
    inputs.push({ outpoint, sequence });
  }
  let outputCount;
  [outputCount, at] = finalReadCompact(raw, at);
  const outputs = [];
  for (let i = 0; i < outputCount; i++) {
    const start = at;
    at += 8;
    let scriptLength;
    [scriptLength, at] = finalReadCompact(raw, at);
    at += scriptLength;
    outputs.push(raw.slice(start, at));
  }
  const locktime = raw.slice(at, at + 4);
  at += 4;
  assert.equal(at, raw.length);
  return { version, inputs, outputs, locktime };
};
const finalRawPsbt = (name) => {
  const bytes = fixture(name);
  assert.equal(Buffer.from(bytes.slice(0, 5)).toString("hex"), "70736274ff");
  const globals = finalReadMap(bytes, 5);
  const unsigned = globals.pairs.find((pair) => pair.key.length === 1 && pair.key[0] === 0);
  assert.ok(unsigned);
  const tx = finalRawTransaction(unsigned.value);
  const inputs = [];
  let at = globals.offset;
  for (let i = 0; i < tx.inputs.length; i++) {
    const map = finalReadMap(bytes, at);
    inputs.push(map.pairs);
    at = map.offset;
  }
  return { tx, inputs };
};
const finalMapValue = (map, type) => {
  const pair = map.find((item) => item.key.length === 1 && item.key[0] === type);
  assert.ok(pair, `fixture map contains type ${type}`);
  return pair.value;
};
const finalDoubleSha = (bytes) => sha256(sha256(bytes));
const finalDigest = (raw, index, scriptCode, amount) => {
  const { tx } = raw;
  const input = tx.inputs[index];
  return finalDoubleSha(finalConcat(
    tx.version,
    finalDoubleSha(finalConcat(...tx.inputs.map((item) => item.outpoint))),
    finalDoubleSha(finalConcat(...tx.inputs.map((item) => item.sequence))),
    input.outpoint,
    finalCompact(scriptCode.length),
    scriptCode,
    amount,
    input.sequence,
    finalDoubleSha(finalConcat(...tx.outputs)),
    tx.locktime,
    Uint8Array.of(1, 0, 0, 0),
  ));
};
const finalInverse = (value, modulus) => {
  let oldR = value, r = modulus, oldS = 1n, s = 0n;
  while (r !== 0n) {
    const quotient = oldR / r;
    [oldR, r] = [r, oldR - quotient * r];
    [oldS, s] = [s, oldS - quotient * s];
  }
  assert.equal(oldR, 1n);
  return (oldS % modulus + modulus) % modulus;
};
const finalSign = (digest, privateNumber, nonceNumber) => {
  // Test-only ECDSA over the published private keys 1, 2 and 3. The small
  // nonces are never used for a real wallet; the expected validity follows
  // directly from ECDSA and strict DER, not from the report implementation.
  const order = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
  const toBig = (bytes) => BigInt("0x" + Buffer.from(bytes).toString("hex"));
  const noncePoint = secp256k1.getPublicKey(priv(nonceNumber), false);
  const r = toBig(noncePoint.slice(1, 33)) % order;
  let s = (finalInverse(BigInt(nonceNumber), order) * (toBig(digest) + r * BigInt(privateNumber))) % order;
  assert.ok(r > 0n && s > 0n);
  if (s > order / 2n) s = order - s;
  const integer = (value) => {
    let text = value.toString(16);
    if (text.length % 2) text = "0" + text;
    const bytes = Uint8Array.from(Buffer.from(text, "hex"));
    return bytes[0] & 0x80 ? finalConcat(Uint8Array.of(0), bytes) : bytes;
  };
  const rBytes = integer(r), sBytes = integer(s);
  const body = finalConcat(Uint8Array.of(0x02, rBytes.length), rBytes, Uint8Array.of(0x02, sBytes.length), sBytes);
  return finalConcat(Uint8Array.of(0x30, body.length), body, Uint8Array.of(0x01));
};
const finalWitness = (items) => finalConcat(finalCompact(items.length), ...items.map((item) => finalConcat(finalCompact(item.length), item)));
const finalRow = (name, index, change) => {
  const psbt = hodlParsePsbt(fixture(name));
  change(psbt.inputs[index]);
  const input = hodlSignerReportInputs(psbt)[index];
  const row = psbtSignerReport({ inputs: [input], sources: [], network: "mainnet" }).inputs[0];
  return { input, row };
};
const finalP2wshRow = (badSignature) => {
  const name = "multisig-2of3-p2wsh", index = 1;
  const raw = finalRawPsbt(name);
  const witnessScript = finalMapValue(raw.inputs[index], 5);
  const witnessUtxo = finalMapValue(raw.inputs[index], 1);
  assert.equal(witnessScript[0], 0x52);
  assert.equal(witnessScript[witnessScript.length - 1], 0xae);
  const m = witnessScript[0] - 0x50;
  const keys = [];
  let at = 1;
  while (at < witnessScript.length - 2) {
    assert.equal(witnessScript[at], 0x21);
    keys.push(witnessScript.slice(at + 1, at + 34));
    at += 34;
  }
  assert.equal(at, witnessScript.length - 2);
  assert.equal(keys.length, witnessScript[witnessScript.length - 2] - 0x50);
  const privateNumbers = keys.map((pubkey) => {
    for (const number of [1, 2, 3]) {
      if (Buffer.from(pubkey).equals(Buffer.from(secp256k1.getPublicKey(priv(number), true)))) return number;
    }
    throw new Error("fixture multisig key is not one of the published test keys");
  });
  const digest = finalDigest(raw, index, witnessScript, witnessUtxo.slice(0, 8));
  const signatures = privateNumbers.slice(0, m).map((number, i) => finalSign(digest, number, i + 1));
  if (badSignature) signatures[0][signatures[0].length - 2] ^= 1;
  const psbt = hodlParsePsbt(fixture(name));
  psbt.inputs[index] = psbt.inputs[index].filter((entry) => entry && (entry.type === 0 || entry.type === 1));
  psbt.inputs[index].push({
    type: 8,
    keydata: new Uint8Array(),
    val: finalWitness([new Uint8Array(), ...signatures, witnessScript]),
  });
  const input = hodlSignerReportInputs(psbt)[index];
  const row = psbtSignerReport({ inputs: [input], sources: [], network: "mainnet" }).inputs[0];
  return { input, row };
};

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
  const valid = finalRow("mixed-many-inputs", 4, () => {});
  assert.equal(valid.input.finalCheck, "valid");
  assert.equal(valid.row.state, "finalized");

  const invalid = finalRow("mixed-many-inputs", 4, (entries) => {
    const final = entries.find((entry) => entry.type === 8 && entry.keydata.length === 0).val;
    const signatureLength = final[1];
    final[2 + signatureLength - 2] ^= 1;
  });
  assert.equal(invalid.input.finalCheck, "invalid");
  assert.equal(invalid.row.state, "unknown");
  assert.equal(invalid.row.reason, "final-invalid");

  const none = finalRow("mixed-many-inputs", 4, (entries) => {
    const final = entries.find((entry) => entry.type === 8 && entry.keydata.length === 0).val;
    const signatureLength = final[1];
    final[2 + signatureLength - 1] = 0x02;
  });
  assert.equal(none.input.finalCheck, "unchecked");
  assert.equal(none.row.state, "unknown");
  assert.equal(none.row.reason, "final-unchecked");

  const noPrevout = finalRow("mixed-many-inputs", 4, (entries) => {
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
