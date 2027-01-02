import { test } from "node:test";
import assert from "node:assert/strict";
import { Buffer } from "node:buffer";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { HDKey } from "@scure/bip32";
import { p2tr } from "@scure/btc-signer";
import { Address, NETWORK, TEST_NETWORK } from "@scure/btc-signer";
import { bech32m } from "@scure/base";
import { secp256k1 } from "../src/js/secp256k1.js";
import { hash160, sha256 } from "../src/js/hashes.js";
import { bech32mEncode, toWords } from "../src/js/bech32.js";
import { HDKey as PageHDKey } from "../src/js/hdkey.js";
import {
  BIP352_K_MAX,
  createLabeledSilentPaymentAddress,
  createSilentPaymentOutputs,
  decodeSilentPaymentAddress,
  deriveSilentPaymentKeys,
  eligibleInputKeys,
  encodeSilentPaymentAddress,
  encodeSpscan,
  encodeSpspend,
  extractInputPubKey,
  formatSpDescriptor,
  generateLabel,
  hrpForNetwork,
  p2trAddressFromXonly,
  scanSilentPaymentOutputs,
  spendPrivForOutput,
  taprootOutputPrivateKey,
  taggedHash,
  inputHash,
  parseWitnessHex,
  serializeOutpoint,
  isP2pkh,
  isP2sh,
  isP2wpkh,
  isP2tr,
  serUint32,
  scalarFromBytes,
  Point,
  hexToBytes,
  bytesToHex,
  vinHasSpendData,
} from "../src/js/bip352.js";

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const vectors = JSON.parse(readFileSync(join(root, "test/fixtures/bip352-send-and-receive.json"), "utf8"));

test("K_max matches the published reference (2323)", () => {
  assert.equal(BIP352_K_MAX, 2323);
});

test("a witness stack with trailing bytes is refused, not truncated", () => {
  assert.deepEqual(parseWitnessHex("0100"), [new Uint8Array()]);
  assert.throws(() => parseWitnessHex("010000"), /trailing bytes/);
  // A 0xfe count is read unsigned: 0x80000000 was a negative number before.
  assert.throws(() => parseWitnessHex("fe00000080"), /Witness ended early/);
});

test("tagged hash is BIP-340 style with the BIP-352 tags", () => {
  const digest = taggedHash("BIP0352/Label", new Uint8Array(32), new Uint8Array(4));
  assert.equal(digest.length, 32);
});

test("official receiving addresses encode from the given scan/spend keys", () => {
  const given = vectors[0].receiving[0].given.key_material;
  const expected = vectors[0].receiving[0].expected.addresses[0];
  const scan = hexToBytes(given.scan_priv_key);
  const spend = hexToBytes(given.spend_priv_key);
  const scanPoint = secp256k1.Point.fromBytes(secp256k1.getPublicKey(scan, true));
  const spendPoint = secp256k1.Point.fromBytes(secp256k1.getPublicKey(spend, true));
  const address = encodeSilentPaymentAddress(scanPoint, spendPoint, "sp");
  assert.equal(address, expected);
  const decoded = decodeSilentPaymentAddress(address, "sp");
  assert.equal(bytesToHex(decoded.scan.toBytes(true)), bytesToHex(secp256k1.getPublicKey(scan, true)));
  assert.equal(bytesToHex(decoded.spend.toBytes(true)), bytesToHex(secp256k1.getPublicKey(spend, true)));
});

test("labeled addresses from the even-parity vector match the published set", () => {
  const row = vectors.find((item) => item.comment.startsWith("Receiving with labels: label with even parity"));
  const given = row.receiving[0].given;
  const scan = hexToBytes(given.key_material.scan_priv_key);
  const spend = hexToBytes(given.key_material.spend_priv_key);
  const spendPoint = secp256k1.Point.fromBytes(secp256k1.getPublicKey(spend, true));
  const scanPoint = secp256k1.Point.fromBytes(secp256k1.getPublicKey(scan, true));
  const addresses = [encodeSilentPaymentAddress(scanPoint, spendPoint, "sp")];
  for (const label of given.labels) addresses.push(createLabeledSilentPaymentAddress(scan, spendPoint, label, "sp"));
  assert.deepEqual(addresses, row.receiving[0].expected.addresses);
});

for (const [index, vector] of vectors.entries()) {
  test(`BIP-352 vector ${index}: ${vector.comment} (send)`, () => {
    for (const sending of vector.sending) {
      const vins = sending.given.vin;
      const { pubkeys } = eligibleInputKeys(vins);
      const expectedPubs = sending.expected.input_pub_keys || [];
      assert.deepEqual(pubkeys.map((entry) => bytesToHex(entry.point.toBytes(true))), expectedPubs);
      if (!pubkeys.length) {
        assert.deepEqual(sending.expected.outputs[0], []);
        continue;
      }
      const result = createSilentPaymentOutputs(vins, sending.given.recipients, { hrp: "sp" });
      if (sending.expected.input_private_key_sum && result.inputPrivateKeySum && result.inputPrivateKeySum !== "0".repeat(64)) {
        assert.equal(result.inputPrivateKeySum, sending.expected.input_private_key_sum);
      }
      // Exact counts first, then an order-insensitive multiset match (vectors
      // permit alternative orderings) — never a Set, which would hide a lost
      // duplicate (issue #332).
      const actual = result.outputs;
      const matched = sending.expected.outputs.some((candidate) => {
        return actual.length === candidate.length && [...actual].sort().join(",") === [...candidate].sort().join(",");
      });
      assert.equal(matched, true, `send outputs ${actual.join(",")} did not match any expected set`);
    }
  });

  test(`BIP-352 vector ${index}: ${vector.comment} (receive)`, () => {
    for (const receiving of vector.receiving) {
      const given = receiving.given;
      const expected = receiving.expected;
      const scan = hexToBytes(given.key_material.scan_priv_key);
      const spend = hexToBytes(given.key_material.spend_priv_key);
      const spendPub = secp256k1.getPublicKey(spend, true);
      const scanPoint = secp256k1.Point.fromBytes(secp256k1.getPublicKey(scan, true));
      const spendPoint = secp256k1.Point.fromBytes(spendPub);
      const addresses = [encodeSilentPaymentAddress(scanPoint, spendPoint, "sp")];
      for (const label of given.labels || []) addresses.push(createLabeledSilentPaymentAddress(scan, spendPoint, label, "sp"));
      assert.deepEqual(addresses, expected.addresses);
      const result = scanSilentPaymentOutputs({
        scanPriv: scan,
        spendPub,
        vins: given.vin,
        outputs: given.outputs,
        labels: given.labels || [],
      });
      if (expected.input_pub_key_sum) assert.equal(result.inputPubKeySum, expected.input_pub_key_sum);
      if (expected.tweak) assert.equal(result.tweak, expected.tweak);
      if (expected.shared_secret) assert.equal(result.sharedSecret, expected.shared_secret);
      if (Array.isArray(expected.outputs)) {
        const actual = new Set(result.outputs.map((row) => `${row.pub_key}:${row.priv_key_tweak}`));
        const expect = new Set(expected.outputs.map((row) => `${row.pub_key}:${row.priv_key_tweak}`));
        assert.deepEqual(actual, expect);
        for (const row of result.outputs) {
          const full = spendPrivForOutput(spend, row.priv_key_tweak);
          const pub = secp256k1.getPublicKey(full, true);
          assert.equal(bytesToHex(pub.slice(1)), row.pub_key);
          if (row.label !== null) assert.ok((given.labels || []).includes(row.label), `label ${row.label} must come from the scanned label set`);
        }
      } else if ("n_outputs" in expected) {
        assert.equal(result.outputs.length, expected.n_outputs);
      } else {
        assert.fail("vector is missing outputs / n_outputs");
      }
    }
  });
}

test("hardened BIP-352 paths refuse watch-only seeds", () => {
  const seed = hexToBytes("00".repeat(64));
  const keys = deriveSilentPaymentKeys(seed, { coinType: 0, account: 0 });
  assert.equal(keys.scanPath, "m/352'/0'/0'/1'/0");
  assert.equal(keys.spendPath, "m/352'/0'/0'/0'/0");
  assert.equal(keys.scanPriv.length, 32);
  assert.equal(keys.spendPriv.length, 32);
  const address = encodeSilentPaymentAddress(keys.scanPoint, keys.spendPoint, "sp");
  assert.match(address, /^sp1q/);
  const roundTrip = decodeSilentPaymentAddress(address, "sp");
  assert.equal(bytesToHex(roundTrip.scan.toBytes(true)), bytesToHex(keys.scanPub));
  const xpub = HDKey.fromMasterSeed(seed).derive("m/84'/0'/0'").publicExtendedKey;
  const watch = HDKey.fromExtendedKey(xpub);
  assert.equal(watch.privateKey, null);
  assert.throws(() => watch.derive("m/352'/0'/0'/1'/0"));
  // Bech32m case rules: all-uppercase is a valid encoding, mixed case is not
  // (issue #335) — reject before any lowercasing launders it.
  assert.deepEqual(decodeSilentPaymentAddress(address.toUpperCase(), "sp").hrp, "sp");
  const mixed = address.slice(0, 6) + address[6].toUpperCase() + address.slice(7);
  assert.ok(mixed !== mixed.toLowerCase() && mixed !== mixed.toUpperCase());
  assert.throws(() => decodeSilentPaymentAddress(mixed, "sp"), /mixed case/);
});

test("BIP-392 spscan / spspend encode and wrap in sp()", () => {
  const scan = hexToBytes("0f694e068028a717f8af6b9411f9a133dd3565258714cc226594b34db90c1f2c");
  const spend = hexToBytes("9d6ad855ce3417ef84e836892e5a56392bfba05fa5d97ccea30e266f540e08b3");
  const spendPub = secp256k1.getPublicKey(spend, true);
  const spscan = encodeSpscan(scan, spendPub, "mainnet");
  const spspend = encodeSpspend(scan, spend, "mainnet");
  assert.match(spscan, /^spscan1q/);
  assert.match(spspend, /^spspend1q/);
  assert.equal(formatSpDescriptor(spscan), `sp(${spscan})`);
  const tsp = encodeSpscan(scan, spendPub, "testnet");
  assert.match(tsp, /^tspscan1q/);
});

test("computed silent-payment outputs encode as mainnet P2TR", () => {
  const address = p2trAddressFromXonly("3e9fce73d4e77a4809908e3c3a2e54ee147b9312dc5044a193d1fc85de46e3c1", "mainnet");
  assert.match(address, /^bc1p/);
});

test("NUMS internal-key taproot inputs are skipped by extractInputPubKey", () => {
  const vector = vectors.find((item) => item.comment.includes("NUMS point"));
  const vins = structuredClone(vector.sending[0].given.vin);
  const numsH = hexToBytes("50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0");
  const order = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
  // Rebuild each NUMS prevout from its own script and control block, with
  // BIP-341 hashes constructed independently of the module's helper.
  const tagged = (tag, ...chunks) => {
    const tagHash = sha256(new TextEncoder().encode(tag));
    const message = new Uint8Array(64 + chunks.reduce((total, chunk) => total + chunk.length, 0));
    message.set(tagHash, 0);
    message.set(tagHash, 32);
    let offset = 64;
    for (const chunk of chunks) {
      message.set(chunk, offset);
      offset += chunk.length;
    }
    return sha256(message);
  };
  for (const vin of vins) {
    const stack = parseWitnessHex(vin.txinwitness || "");
    if (stack.length < 2) continue;
    const script = stack[stack.length - 2];
    const control = stack[stack.length - 1];
    if (control.length !== 33 || bytesToHex(control.slice(1)) !== bytesToHex(numsH)) continue;
    const leaf = tagged("TapLeaf", Uint8Array.of(control[0] & 0xfe), Uint8Array.of(script.length), script);
    const tweak = BigInt("0x" + bytesToHex(tagged("TapTweak", numsH, leaf)));
    assert.ok(tweak > 0n && tweak < order);
    const internal = secp256k1.Point.fromBytes(Uint8Array.of(0x02, ...numsH));
    const output = internal.add(secp256k1.Point.BASE.multiply(tweak));
    vin.prevout = "5120" + bytesToHex(output.toBytes(true).slice(1));
  }
  const extracted = vins.map((vin) => extractInputPubKey(vin));
  const present = extracted.filter(Boolean);
  assert.equal(present.length, vector.sending[0].expected.input_pub_keys.length);
});

test("a P2SH-P2WPKH input whose redeem script does not hash to its prevout is refused", () => {
  // BIP143's P2SH-P2WPKH worked example: the redeem script
  // 001479091972186c449eb1ded22b78e40d009bdf0089 hashes (hash160) to
  // 4733f37cf4db86fbc2efed2500b4f4e49f312023.
  const pub = "03ad1d8e89212f0b92c74d23bb710c00662ad1470198ac48c43f7d6f93a2a26873";
  const base = {
    txid: "11".repeat(32),
    vout: 0,
    scriptSig: "16001479091972186c449eb1ded22b78e40d009bdf0089",
    // Only the last witness item is read; the signature placeholder is never parsed.
    txinwitness: "02" + "47" + "00".repeat(71) + "21" + pub,
    prevout: "a9144733f37cf4db86fbc2efed2500b4f4e49f31202387",
  };
  const extracted = extractInputPubKey(base);
  assert.equal(bytesToHex(extracted.point.toBytes(true)), pub);
  // The same unlocking data under a prevout whose hash it does not commit
  // to (a mistyped prevout, say) must be refused: skipping it would leave a
  // key the chain counts out of the sender's sum.
  const mismatchedPrevout = { ...base, prevout: "a914" + "00".repeat(20) + "87" };
  assert.throws(() => extractInputPubKey(mismatchedPrevout), /redeem script its prevout commits to/);
  assert.throws(() => eligibleInputKeys([mismatchedPrevout]), /redeem script its prevout commits to/);
  // Likewise a redeem script the prevout does not commit to, and a push
  // that is not the single 22-byte redeem push.
  assert.throws(() => extractInputPubKey({ ...base, scriptSig: "160014" + "00".repeat(20) }), /redeem script its prevout commits to/);
  // A non-minimal OP_PUSHDATA1 push of the right redeem script.
  assert.throws(() => extractInputPubKey({ ...base, scriptSig: "4c16" + base.scriptSig.slice(2) }), /redeem script its prevout commits to/);
  // The witness key must hash to the redeem script's key hash: another
  // input's key (here the generator point) or a missing witness is refused.
  const otherKey = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
  assert.throws(() => extractInputPubKey({ ...base, txinwitness: "02" + "47" + "00".repeat(71) + "21" + otherKey }), /witness key does not hash/);
  assert.throws(() => extractInputPubKey({ ...base, txinwitness: "" }), /witness key does not hash/);
  // Native P2WPKH under the same key hash: the matching key counts, and a
  // mismatched or missing witness key is refused the same way.
  const native = { ...base, scriptSig: "", prevout: "001479091972186c449eb1ded22b78e40d009bdf0089" };
  assert.equal(bytesToHex(extractInputPubKey(native).point.toBytes(true)), pub);
  assert.throws(() => extractInputPubKey({ ...native, txinwitness: "02" + "47" + "00".repeat(71) + "21" + otherKey }), /witness key does not hash/);
  assert.throws(() => extractInputPubKey({ ...native, txinwitness: "" }), /witness key does not hash/);
  // The redeem script pasted as the scriptSig (missing its push byte) and an
  // empty scriptSig are refused too, not dropped from the key sum.
  assert.throws(() => extractInputPubKey({ ...base, scriptSig: base.scriptSig.slice(2) }), /redeem script its prevout commits to/);
  assert.throws(() => extractInputPubKey({ ...base, scriptSig: "" }), /redeem script its prevout commits to/);
  // A consistent P2SH-P2WSH spend (BIP143's worked example: redeem
  // 0020a16b…cb54 under P2SH a9149993…a587) is ineligible and still skipped.
  const p2shP2wsh = {
    ...base,
    scriptSig: "220020a16b5755f7f6f96dbd65f5f0d6ab9418b89af4b1f14a1bb8a09062c35f0dcb54",
    prevout: "a9149993a429037b5d912407a71c252019287b8d27a587",
  };
  assert.equal(extractInputPubKey(p2shP2wsh), null);
});

test("an address of another network is refused", () => {
  const keys = deriveSilentPaymentKeys(hexToBytes("00".repeat(64)));
  const sp = encodeSilentPaymentAddress(keys.scanPoint, keys.spendPoint, "sp");
  const tsp = encodeSilentPaymentAddress(keys.scanPoint, keys.spendPoint, "tsp");
  assert.throws(() => decodeSilentPaymentAddress(tsp, "sp"), /HRP is tsp, expected sp/);
  assert.throws(() => decodeSilentPaymentAddress(sp, "tsp"), /HRP is sp, expected tsp/);
  for (const [address, hrp] of [[sp, "sp"], [tsp, "tsp"]]) {
    for (const expectedHrp of [hrp, undefined]) {
      const decoded = expectedHrp
        ? decodeSilentPaymentAddress(address, expectedHrp)
        : decodeSilentPaymentAddress(address);
      assert.equal(decoded.hrp, hrp);
      assert.equal(decoded.version, 0);
      assert.deepEqual(decoded.scan.toBytes(true), keys.scanPoint.toBytes(true));
      assert.deepEqual(decoded.spend.toBytes(true), keys.spendPoint.toBytes(true));
    }
  }
  const unknown = encodeSilentPaymentAddress(keys.scanPoint, keys.spendPoint, "bc");
  assert.throws(() => decodeSilentPaymentAddress(unknown), /Unknown silent payment HRP/);
  assert.throws(() => decodeSilentPaymentAddress(tsp.toUpperCase(), "sp"), /HRP is tsp, expected sp/);
});

test("the default prefix is mainnet's", () => {
  const keys = deriveSilentPaymentKeys(hexToBytes("00".repeat(64)));
  const explicit = encodeSilentPaymentAddress(keys.scanPoint, keys.spendPoint, "sp");
  assert.equal(encodeSilentPaymentAddress(keys.scanPoint, keys.spendPoint), explicit);
  const labeled = createLabeledSilentPaymentAddress(keys.scanPriv, keys.spendPoint, 1);
  const labeledSp = createLabeledSilentPaymentAddress(keys.scanPriv, keys.spendPoint, 1, "sp");
  assert.equal(labeled, labeledSp);
  assert.equal(decodeSilentPaymentAddress(labeled).hrp, "sp");
  for (const network of ["regtest", "signet", "testnet"]) {
    assert.equal(hrpForNetwork(network), "tsp");
  }
  assert.equal(hrpForNetwork("mainnet"), "sp");
});

// BIP-352 address decoding: v0 requires exactly 66 bytes, v1–v30 read the first
// 66 bytes and discard the rest, and v31 fails.
test("address versions", () => {
  const keys = deriveSilentPaymentKeys(hexToBytes("00".repeat(64)));
  for (const version of [-1, 31]) {
    assert.throws(
      () => encodeSilentPaymentAddress(keys.scanPoint, keys.spendPoint, "sp", version),
      /0–30/,
    );
  }
  for (const version of [0, 1, 30]) {
    const address = encodeSilentPaymentAddress(keys.scanPoint, keys.spendPoint, "sp", version);
    assert.equal(decodeSilentPaymentAddress(address).version, version);
  }
  const payload = new Uint8Array([...keys.scanPub, ...keys.spendPub]);
  const reserved = bech32mEncode("sp", [31, ...toWords(payload)]);
  assert.throws(() => decodeSilentPaymentAddress(reserved), /version 31 is reserved/);
});

test("a v0 address has exactly 66 bytes; a later version may be longer", () => {
  const keys = deriveSilentPaymentKeys(hexToBytes("00".repeat(64)));
  const payload = new Uint8Array([...keys.scanPub, ...keys.spendPub]);
  const oneExtra = new Uint8Array([...payload, 1]);
  const fiveExtra = new Uint8Array([...payload, 1, 2, 3, 4, 5]);
  const short = payload.slice(0, 65);
  const encodePayload = (version, bytes) => bech32mEncode("sp", [version, ...toWords(bytes)]);

  assert.throws(() => decodeSilentPaymentAddress(encodePayload(0, oneExtra)), /must be 66 bytes/);
  assert.throws(() => decodeSilentPaymentAddress(encodePayload(0, fiveExtra)), /must be 66 bytes/);
  assert.throws(() => decodeSilentPaymentAddress(encodePayload(0, short)), /must be 66 bytes/);

  const decoded = decodeSilentPaymentAddress(encodePayload(1, fiveExtra));
  assert.equal(decoded.version, 1);
  assert.deepEqual(decoded.scan.toBytes(true), keys.scanPoint.toBytes(true));
  assert.deepEqual(decoded.spend.toBytes(true), keys.spendPoint.toBytes(true));
  assert.throws(() => decodeSilentPaymentAddress(encodePayload(1, short)), /too short/);

  assert.equal(
    encodePayload(0, payload),
    encodeSilentPaymentAddress(keys.scanPoint, keys.spendPoint, "sp"),
  );
});

test("coin type and account go up to 2^31 - 1", () => {
  const seed = hexToBytes("00".repeat(64));
  const max = 0x7fffffff;
  const keys = deriveSilentPaymentKeys(seed, { coinType: max, account: max });
  assert.equal(keys.scanPath, `m/352'/${max}'/${max}'/1'/0`);

  for (const value of [0x80000000, -1, 1.5, NaN, "0"]) {
    assert.throws(() => deriveSilentPaymentKeys(seed, { coinType: value }), /coin_type is out of range/);
    assert.throws(() => deriveSilentPaymentKeys(seed, { account: value }), /account is out of range/);
  }
  for (const badSeed of [new Uint8Array(), "00".repeat(64), undefined]) {
    assert.throws(() => deriveSilentPaymentKeys(badSeed), /needs a BIP32 master seed/);
  }
});

test("the scan and spend keys are the ones an independent BIP32 library derives", () => {
  for (const seed of [
    hexToBytes("000102030405060708090a0b0c0d0e0f"),
    hexToBytes("00".repeat(64)),
  ]) {
    for (const { coinType, account } of [
      { coinType: 0, account: 0 },
      { coinType: 1, account: 0 },
      { coinType: 0, account: 3 },
      { coinType: 0x7fffffff, account: 0x7fffffff },
    ]) {
      const keys = deriveSilentPaymentKeys(seed, { coinType, account });
      const root = HDKey.fromMasterSeed(seed);
      const scan = root.derive(`m/352'/${coinType}'/${account}'/1'/0`);
      const spend = root.derive(`m/352'/${coinType}'/${account}'/0'/0`);

      assert.equal(bytesToHex(keys.scanPriv), bytesToHex(scan.privateKey));
      assert.equal(bytesToHex(keys.spendPriv), bytesToHex(spend.privateKey));
      assert.equal(bytesToHex(keys.scanPub), bytesToHex(scan.publicKey));
      assert.equal(bytesToHex(keys.spendPub), bytesToHex(spend.publicKey));
      assert.equal(keys.fingerprint, root.fingerprint);
      assert.notEqual(bytesToHex(keys.scanPriv), bytesToHex(keys.spendPriv));
    }
  }

  const seed = hexToBytes("00".repeat(64));
  const keys = deriveSilentPaymentKeys(seed);
  const root = HDKey.fromMasterSeed(seed);
  const scan = root.derive("m/352'/0'/0'/1'/0");
  const spend = root.derive("m/352'/0'/0'/0'/0");
  assert.equal(bytesToHex(keys.scanPriv), bytesToHex(scan.privateKey));
  assert.equal(bytesToHex(keys.spendPriv), bytesToHex(spend.privateKey));
  assert.equal(bytesToHex(keys.scanPub), bytesToHex(scan.publicKey));
  assert.equal(bytesToHex(keys.spendPub), bytesToHex(spend.publicKey));
  assert.equal(keys.fingerprint, root.fingerprint);
});

test("the derived public keys are compressed and match", () => {
  const keys = deriveSilentPaymentKeys(hexToBytes("00".repeat(64)));
  for (const [pub, priv, point] of [
    [keys.scanPub, keys.scanPriv, keys.scanPoint],
    [keys.spendPub, keys.spendPriv, keys.spendPoint],
  ]) {
    assert.equal(pub.length, 33);
    assert.ok(pub[0] === 2 || pub[0] === 3);
    assert.deepEqual(pub, secp256k1.getPublicKey(priv, true));
    assert.deepEqual(point.toBytes(true), pub);
  }
});

test("an input without spend data", () => {
  for (const vin of [
    { witness: [] },
    { witness: [], scriptSig: "", txinwitness: "" },
    { scriptSig: new Uint8Array(0) },
    {},
  ]) {
    assert.equal(vinHasSpendData(vin), false);
  }
  for (const vin of [
    { witness: [new Uint8Array(0)] },
    { scriptSig: "00" },
    { witness: [], txinwitness: "0101aa" },
  ]) {
    assert.equal(vinHasSpendData(vin), true);
  }
});

test("deriving keys and labels wipes what it made", () => {
  const seed = hexToBytes("00".repeat(64));
  const keys = deriveSilentPaymentKeys(seed);
  const scanHex = bytesToHex(keys.scanPriv);
  const caller = Uint8Array.from(keys.scanPriv);
  const callerBefore = bytesToHex(caller);
  const wiped = [];
  const inheritedFill = Uint8Array.prototype.fill;
  Uint8Array.prototype.fill = function (...args) {
    if (args[0] === 0) wiped.push({ array: this, hex: bytesToHex(this) });
    return inheritedFill.apply(this, args);
  };
  try {
    generateLabel(BigInt(`0x${scanHex}`), 1);
    const matches = wiped.filter((entry) => entry.hex === scanHex);
    assert.ok(matches.length > 0);
    for (const { array } of matches) {
      assert.ok(array.every((byte) => byte === 0));
    }
    generateLabel(caller, 1);
    assert.equal(bytesToHex(caller), callerBefore);
  } finally {
    delete Uint8Array.prototype.fill;
  }

  const originalWipe = PageHDKey.prototype.wipePrivateData;
  const nodes = [];
  let derived;
  PageHDKey.prototype.wipePrivateData = function (...args) {
    nodes.push(this);
    return originalWipe.apply(this, args);
  };
  try {
    derived = deriveSilentPaymentKeys(seed);
  } finally {
    PageHDKey.prototype.wipePrivateData = originalWipe;
  }

  // derive() wipes the nodes between the root and each final node.
  assert.equal(nodes.length, 11);
  assert.equal(new Set(nodes).size, 11);
  for (const node of nodes) assert.equal(node.hasPrivateKey, false);
  assert.deepEqual(nodes.map((node) => node.depth).sort((a, b) => a - b), [0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5]);
  assert.ok(derived.scanPriv.some((byte) => byte !== 0));
  assert.ok(derived.spendPriv.some((byte) => byte !== 0));
  assert.deepEqual(secp256k1.getPublicKey(derived.scanPriv, true), derived.scanPub);
  assert.deepEqual(secp256k1.getPublicKey(derived.spendPriv, true), derived.spendPub);
});

test("hrp follows the wallet network", () => {
  assert.equal(hrpForNetwork("mainnet"), "sp");
  assert.equal(hrpForNetwork("testnet"), "tsp");
  assert.equal(hrpForNetwork("signet"), "tsp");
});

test("group sizes beyond K_max fail before any expansion", () => {
  const address = vectors[0].receiving[0].expected.addresses[0];
  const vin = vectors[0].sending[0].given.vin;
  // A pasted count this large would exhaust memory if recipients were
  // expanded before the per-group K_max check; it must fail silently instead.
  const result = createSilentPaymentOutputs(vin, [{ address, count: 1e10 }], { hrp: "sp" });
  assert.deepEqual(result.outputs, []);
  assert.equal(result.sharedSecrets, null);
  assert.throws(() => createSilentPaymentOutputs(vin, [{ address, count: 0 }], { hrp: "sp" }), /positive integer/);
});

test("future SegWit inputs fail sending and make v0 receivers skip the transaction", () => {
  const sending = structuredClone(vectors[0].sending[0].given);
  const futureWitnessInput = {
    txid: "22".repeat(32),
    vout: 1,
    scriptSig: "",
    txinwitness: "",
    prevout: { scriptPubKey: { hex: "5220" + "33".repeat(32) } },
  };
  sending.vin.push(futureWitnessInput);
  assert.throws(
    () => createSilentPaymentOutputs(sending.vin, sending.recipients, { hrp: "sp" }),
    /future SegWit version/i,
  );

  const receiving = vectors[0].receiving[0].given;
  const scan = hexToBytes(receiving.key_material.scan_priv_key);
  const spend = hexToBytes(receiving.key_material.spend_priv_key);
  const result = scanSilentPaymentOutputs({
    scanPriv: scan,
    spendPub: secp256k1.getPublicKey(spend, true),
    vins: [...receiving.vin, futureWitnessInput],
    outputs: vectors[0].sending[0].expected.outputs[0],
    labels: receiving.labels || [],
  });
  assert.deepEqual(result, { outputs: [], inputPubKeySum: null, tweak: null, sharedSecret: null });
});

test("sender rejects a private key that does not match its eligible input", () => {
  const given = structuredClone(vectors[0].sending[0].given);
  given.vin[0].private_key = "00".repeat(31) + "01";
  assert.throws(
    () => createSilentPaymentOutputs(given.vin, given.recipients, { hrp: "sp" }),
    /input 0 private key does not match/i,
  );
});

test("sending needs the private key of every eligible input", () => {
  const vector = vectors[0].sending[0];
  const given = structuredClone(vector.given);
  const result = createSilentPaymentOutputs(given.vin, given.recipients, { hrp: "sp" });
  assert.deepEqual(result.outputs, vector.expected.outputs[0]);

  for (const missing of [[0], [1], [0, 1]]) {
    const withoutKeys = structuredClone(vector.given);
    for (const index of missing) delete withoutKeys.vin[index].private_key;
    assert.throws(
      () => createSilentPaymentOutputs(withoutKeys.vin, withoutKeys.recipients, { hrp: "sp" }),
      /private key for every eligible input/,
    );
  }
});

test("spscan and spspend carry exactly the two keys", () => {
  const scanHex = "0f694e068028a717f8af6b9411f9a133dd3565258714cc226594b34db90c1f2c";
  const spendHex = "9d6ad855ce3417ef84e836892e5a56392bfba05fa5d97ccea30e266f540e08b3";
  const scan = hexToBytes(scanHex);
  const spend = hexToBytes(spendHex);
  const spendPub = secp256k1.getPublicKey(spend, true);
  const scanBefore = scan.slice();
  const spendBefore = spend.slice();
  const spendPubBefore = spendPub.slice();
  const scanPayload = new Uint8Array([...scan, ...spendPub]);
  const spendPayload = new Uint8Array([...scan, ...spend]);

  const checkEncoding = (text, expectedPrefix, expectedPayload) => {
    const { prefix, words } = bech32m.decode(text, false);
    assert.equal(prefix, expectedPrefix);
    assert.equal(words[0], 0);
    assert.deepEqual(
      Array.from(bech32m.fromWords(words.slice(1))),
      Array.from(expectedPayload),
    );
  };

  for (const [scanKey, spendKey] of [
    [scan, spend],
    [BigInt("0x" + scanHex), BigInt("0x" + spendHex)],
  ]) {
    checkEncoding(encodeSpscan(scanKey, spendPub), "spscan", scanPayload);
    checkEncoding(encodeSpspend(scanKey, spendKey), "spspend", spendPayload);
    checkEncoding(encodeSpscan(scanKey, spendPub, "mainnet"), "spscan", scanPayload);
    checkEncoding(encodeSpspend(scanKey, spendKey, "mainnet"), "spspend", spendPayload);
    checkEncoding(encodeSpscan(scanKey, spendPub, "testnet"), "tspscan", scanPayload);
    checkEncoding(encodeSpspend(scanKey, spendKey, "testnet"), "tspspend", spendPayload);
  }

  assert.deepEqual(scan, scanBefore);
  assert.deepEqual(spend, spendBefore);
  assert.deepEqual(spendPub, spendPubBefore);
});

test("a descriptor keeps its key origin", () => {
  assert.equal(
    formatSpDescriptor("spscan1qexample", "0f056943/352h/0h/0h"),
    "sp([0f056943/352h/0h/0h]spscan1qexample)",
  );
  assert.equal(formatSpDescriptor("spscan1qexample"), "sp(spscan1qexample)");
});

test("a Taproot output address is the one an independent library gives", () => {
  const xonly = "3e9fce73d4e77a4809908e3c3a2e54ee147b9312dc5044a193d1fc85de46e3c1";
  const pubkey = hexToBytes(xonly);
  const mainnetAddress = Address(NETWORK).encode({ type: "tr", pubkey });
  const testnetAddress = Address(TEST_NETWORK).encode({ type: "tr", pubkey });

  for (const key of [xonly, pubkey]) {
    assert.equal(p2trAddressFromXonly(key), mainnetAddress);
    assert.equal(p2trAddressFromXonly(key, "mainnet"), mainnetAddress);
    assert.equal(p2trAddressFromXonly(key, "testnet"), testnetAddress);
    assert.equal(p2trAddressFromXonly(key, "signet"), testnetAddress);
  }

  assert.throws(() => p2trAddressFromXonly(new Uint8Array(31)), /32 bytes/);
  assert.throws(() => p2trAddressFromXonly(new Uint8Array(33)), /32 bytes/);
});

test("without a network, sending accepts mainnet addresses only", () => {
  const sending = vectors[0].sending[0];
  const vins = sending.given.vin;
  const A = spSendWalletA();
  const recipient = (wallet, count) => ({ address: wallet.address, count });
  const mainnet = createSilentPaymentOutputs(vins, [recipient(A, 1)]);
  assert.equal(mainnet.outputs.length, 1);

  const { scan, spend } = decodeSilentPaymentAddress(A.address);
  const address = encodeSilentPaymentAddress(scan, spend, "tsp");
  const recipients = [recipient({ address }, 1)];
  assert.throws(() => createSilentPaymentOutputs(vins, recipients));
  assert.throws(() =>
    createSilentPaymentOutputs(vins, recipients, { includePrivateKeySum: false }),
  );
  const testnet = createSilentPaymentOutputs(vins, recipients, { hrp: "tsp" });
  assert.deepEqual(testnet.outputs, mainnet.outputs);
});

test("the limit of 2,323 outputs holds for each scan key on its own", () => {
  const sending = vectors[0].sending[0];
  const vins = sending.given.vin;
  const A = spSendWalletA();
  const B = spSendWalletB();
  const recipient = (wallet, count) => ({ address: wallet.address, count });
  const orders = [
    [recipient(A, BIP352_K_MAX + 1), recipient(B, 1)],
    [recipient(B, 1), recipient(A, BIP352_K_MAX + 1)],
    // Both entries for A share a scan key, so their output counts add up.
    [recipient(A, BIP352_K_MAX), recipient(B, 1), recipient(A, 1)],
  ];
  for (const recipients of orders) {
    const result = createSilentPaymentOutputs(vins, recipients);
    assert.deepEqual(result.outputs, []);
    assert.deepEqual(result.outputRecipients, []);
    assert.equal(result.sharedSecrets, null);
    assert.deepEqual(result.inputPubKeys, sending.expected.input_pub_keys);
    assert.equal(result.inputPrivateKeySum, sending.expected.input_private_key_sum);
  }

  const repeatedAddress = createSilentPaymentOutputs(vins, [
    recipient(A, 2),
    recipient(B, 1),
    recipient(A, 1),
  ]);
  assert.equal(repeatedAddress.outputs.length, 4);
  assert.equal(new Set(repeatedAddress.outputs).size, 4);
  assert.deepEqual([...repeatedAddress.outputRecipients].sort(), [0, 0, 1, 2]);

  const atLimit = createSilentPaymentOutputs(vins, [
    recipient(A, BIP352_K_MAX),
    recipient(B, 1),
  ]);
  assert.equal(atLimit.outputs.length, BIP352_K_MAX + 1);
  assert.equal(new Set(atLimit.outputs).size, BIP352_K_MAX + 1);
  assert.equal(atLimit.sharedSecrets.length, 2);
  assert.equal(atLimit.outputRecipients.length, BIP352_K_MAX + 1);
  assert.equal(
    atLimit.outputRecipients.filter((index) => index === 0).length,
    BIP352_K_MAX,
  );
  assert.equal(
    atLimit.outputRecipients.filter((index) => index === 1).length,
    1,
  );
});

test("a send reports the input keys and their sum as the official data has them", () => {
  let checked = 0;
  for (const vector of vectors) {
    for (const sending of vector.sending || []) {
      const expected = sending.expected;
      if (!Array.isArray(expected.input_pub_keys) || expected.input_pub_keys.length === 0) continue;
      const { vin, recipients } = sending.given;
      const result = createSilentPaymentOutputs(vin, recipients);
      assert.deepEqual(result.inputPubKeys, expected.input_pub_keys);
      if (expected.input_private_key_sum && expected.input_private_key_sum !== "0".repeat(64)) {
        assert.equal(result.inputPrivateKeySum, expected.input_private_key_sum);
      }

      const withoutSum = createSilentPaymentOutputs(vin, recipients, { includePrivateKeySum: false });
      assert.equal(withoutSum.inputPrivateKeySum, null);
      assert.deepEqual(withoutSum.outputs, result.outputs);
      checked += 1;
    }
  }
  assert.ok(checked >= 20, `only ${checked} eligible sending vectors were checked`);
});

test("no eligible input and keys that sum to zero send nothing and say so", () => {
  const noEligible = vectors.find((vector) => vector.comment.startsWith("No valid inputs"));
  assert.ok(noEligible, "missing the no-valid-inputs vector");
  const noEligibleSending = noEligible.sending[0];
  assert.deepEqual(
    createSilentPaymentOutputs(noEligibleSending.given.vin, noEligibleSending.given.recipients),
    { outputs: [], outputRecipients: [], inputPubKeys: [], inputPrivateKeySum: null, sharedSecrets: [] },
  );

  const zeroSum = vectors.find((vector) => vector.comment.startsWith("Input keys sum up to zero"));
  assert.ok(zeroSum, "missing the zero-sum-inputs vector");
  const zeroSumSending = zeroSum.sending[0];
  const result = createSilentPaymentOutputs(zeroSumSending.given.vin, zeroSumSending.given.recipients);
  assert.deepEqual(result.outputs, []);
  assert.deepEqual(result.sharedSecrets, []);
  assert.deepEqual(result.inputPubKeys, zeroSumSending.expected.input_pub_keys);
  assert.equal(result.inputPrivateKeySum, "0".repeat(64));

  const withoutSum = createSilentPaymentOutputs(zeroSumSending.given.vin, zeroSumSending.given.recipients, {
    includePrivateKeySum: false,
  });
  assert.equal(withoutSum.inputPrivateKeySum, null);
});

test("scanning takes outputs as bytes like outputs as text", () => {
  const receiving = vectors[0].receiving[0];
  const { given, expected } = receiving;
  const scanPriv = hexToBytes(given.key_material.scan_priv_key);
  const spendPriv = hexToBytes(given.key_material.spend_priv_key);
  const spendPub = secp256k1.getPublicKey(spendPriv, true);
  const common = { scanPriv, spendPub, vins: given.vin, labels: given.labels || [] };

  const fromHex = scanSilentPaymentOutputs({ ...common, outputs: given.outputs });
  const outputBytes = given.outputs.map((output) => hexToBytes(output));
  const originalBytes = outputBytes.map((output) => output.slice());
  const fromBytes = scanSilentPaymentOutputs({ ...common, outputs: outputBytes });

  assert.deepEqual(fromBytes, fromHex);
  const wanted = expected.outputs[0];
  for (const result of [fromHex, fromBytes]) {
    assert.ok(
      result.outputs.some(
        (output) => output.pub_key === wanted.pub_key && output.priv_key_tweak === wanted.priv_key_tweak,
      ),
      "the first official output and its tweak were not found",
    );
  }
  assert.deepEqual(outputBytes, originalBytes);
});

test("the key that spends a found output belongs to that output and has an even public key", () => {
  const n = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
  let oddPlainSum = 0;
  let evenPlainSum = 0;

  for (const vector of vectors) {
    for (const receiving of vector.receiving || []) {
      const spendHex = receiving.given.key_material.spend_priv_key;
      const spend = hexToBytes(spendHex);
      const spendScalar = BigInt(`0x${spendHex}`);
      const expectedOutputs = Array.isArray(receiving.expected.outputs) ? receiving.expected.outputs : [];

      for (const expected of expectedOutputs.slice(0, 20)) {
        if (!expected.pub_key || !expected.priv_key_tweak) continue;
        const tweakHex = expected.priv_key_tweak;
        const tweak = BigInt(`0x${tweakHex}`);
        const fromHex = spendPrivForOutput(spend, tweakHex);
        const fromBytes = spendPrivForOutput(spend, hexToBytes(tweakHex));
        const fromBigInt = spendPrivForOutput(spend, tweak);

        assert.equal(fromHex.length, 32);
        assert.equal(fromBytes.length, 32);
        assert.equal(fromBigInt.length, 32);
        assert.deepEqual(fromBytes, fromHex);
        assert.deepEqual(fromBigInt, fromHex);

        const publicKey = secp256k1.getPublicKey(fromHex, true);
        assert.equal(publicKey[0], 2);
        assert.equal(bytesToHex(publicKey.slice(1, 33)), expected.pub_key);

        const plainSum = (spendScalar + tweak) % n;
        const plainSumBytes = hexToBytes(plainSum.toString(16).padStart(64, "0"));
        const plainPublicKey = secp256k1.getPublicKey(plainSumBytes, true);
        if (plainPublicKey[0] === 3) {
          oddPlainSum += 1;
        } else {
          assert.equal(plainPublicKey[0], 2);
          evenPlainSum += 1;
        }
      }
    }
  }

  assert.ok(oddPlainSum > 0, "no output exercised negating an odd plain-sum public key");
  assert.ok(evenPlainSum > 0, "no output exercised an already-even plain-sum public key");
});

test("generateLabel is deterministic", () => {
  const scan = hexToBytes("0f694e068028a717f8af6b9411f9a133dd3565258714cc226594b34db90c1f2c");
  const a = generateLabel(scan, 0);
  const b = generateLabel(scan, 0);
  const c = generateLabel(scan, 1);
  assert.equal(a, b);
  assert.notEqual(a, c);
});

test("deliberately coincident generated outputs are both kept (issue #332)", () => {
  // A spend point crafted relative to another spend point and the known
  // per-index tweaks makes two requested outputs coincide: with recipient
  // spend P at k=0, Q = P + (t0 - t1)·G makes Q + t1·G === P + t0·G.
  // Deduplication would silently drop one payment.
  const sending = vectors[0].sending.find((s) => s.given.vin.length && s.expected.outputs[0].length);
  const vins = sending.given.vin;
  const recipient = sending.given.recipients[0];
  const { scan, spend } = decodeSilentPaymentAddress(recipient.address, "sp");
  const base = createSilentPaymentOutputs(vins, [recipient], { hrp: "sp" });
  assert.equal(base.outputs.length, 1);
  const secret = hexToBytes(base.sharedSecrets[0]);
  const t0 = scalarFromBytes(taggedHash("BIP0352/SharedSecret", secret, serUint32(0)));
  const t1 = scalarFromBytes(taggedHash("BIP0352/SharedSecret", secret, serUint32(1)));
  const n = BigInt("0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141"); // secp256k1 group order
  const delta = (((t0 - t1) % n) + n) % n;
  const crafted = spend.add(Point.BASE.multiply(delta));
  const second = { address: encodeSilentPaymentAddress(scan, crafted, "sp"), count: 1 };
  const result = createSilentPaymentOutputs(vins, [recipient, second], { hrp: "sp" });
  assert.equal(result.outputs.length, 2, "both requested outputs must be returned");
  assert.equal(result.outputs[1], result.outputs[0], "the crafted outputs coincide");
  assert.equal(result.outputs[0], base.outputs[0], "the first output is untouched");
});

test("P2SH commitment is checked with or without a witness; legacy P2SH stays ineligible", () => {
  const hash160Hex = (bytes) => bytesToHex(hash160(bytes));
  const key = hexToBytes("03ad1d8e89212f0b92c74d23bb710c00662ad1470198ac48c43f7d6f93a2a26873");
  // BIP143's P2SH-P2WPKH worked example redeem script.
  const redeem = hexToBytes("001479091972186c449eb1ded22b78e40d009bdf0089");
  const base = {
    txid: "11".repeat(32),
    vout: 0,
    scriptSig: "16" + bytesToHex(redeem),
    txinwitness: "02" + "47" + "00".repeat(71) + "21" + bytesToHex(key),
    prevout: "a914" + hash160Hex(redeem) + "87",
  };
  // The BIP143 vector still returns the key, and a consistent P2SH-P2WSH
  // spend (BIP143's redeem 0020a16b…cb54) is still ineligible.
  assert.equal(bytesToHex(extractInputPubKey(base).point.toBytes(true)), bytesToHex(key));
  const p2wshRedeem = hexToBytes("0020a16b5755f7f6f96dbd65f5f0d6ab9418b89af4b1f14a1bb8a09062c35f0dcb54");
  assert.equal(extractInputPubKey({ ...base, scriptSig: "22" + bytesToHex(p2wshRedeem), prevout: "a914" + hash160Hex(p2wshRedeem) + "87" }), null);
  // A pasted vin with no witness and one mangled field must be refused, not
  // silently dropped from the sender's key sum while the chain counts it.
  const noWitness = { ...base, txinwitness: "" };
  assert.throws(() => extractInputPubKey({ ...noWitness, prevout: "a914" + "00".repeat(20) + "87" }), /redeem script its prevout commits to/);
  assert.throws(() => extractInputPubKey({ ...noWitness, scriptSig: bytesToHex(redeem) }), /redeem script its prevout commits to/);
  assert.throws(() => eligibleInputKeys([{ ...noWitness, prevout: "a914" + "00".repeat(20) + "87" }]), /redeem script its prevout commits to/);
  // A legacy P2SH 1-of-1 multisig spend: consistent, ineligible, no witness.
  const multisigKey = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
  const multisigRedeem = hexToBytes("5121" + multisigKey + "51ae");
  const multisig = {
    txid: "33".repeat(32),
    vout: 0,
    scriptSig: "00" + "47" + "30" + "44" + "00".repeat(69) + "25" + bytesToHex(multisigRedeem),
    txinwitness: "",
    prevout: "a914" + hash160Hex(multisigRedeem) + "87",
  };
  assert.equal(extractInputPubKey(multisig), null);
  // The same spend carrying a witness is consensus-invalid (WITNESS_UNEXPECTED).
  assert.throws(() => extractInputPubKey({ ...multisig, txinwitness: "0140" + "5a".repeat(64) }), /redeem script its prevout commits to/);
  // A mistyped prevout, and a non-push opcode in front of the redeem push.
  assert.throws(() => extractInputPubKey({ ...multisig, prevout: "a914" + "00".repeat(20) + "87" }), /redeem script its prevout commits to/);
  assert.throws(() => extractInputPubKey({ ...multisig, scriptSig: "76" + multisig.scriptSig }), /redeem script its prevout commits to/);
});

test("a P2PKH input reveals its key or is refused", () => {
  const hash160Hex = (bytes) => bytesToHex(hash160(bytes));
  const compressed = hexToBytes("03ad1d8e89212f0b92c74d23bb710c00662ad1470198ac48c43f7d6f93a2a26873");
  // The secp256k1 generator point in uncompressed form (published constant).
  const uncompressed = hexToBytes("0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8");
  const scriptSigFor = (keyBytes) => "47" + "30" + "44" + "00".repeat(69) + bytesToHex(Uint8Array.of(keyBytes.length)) + bytesToHex(keyBytes);
  const vinFor = (keyBytes) => ({
    txid: "44".repeat(32),
    vout: 0,
    scriptSig: scriptSigFor(keyBytes),
    txinwitness: "",
    prevout: "76a914" + hash160Hex(keyBytes) + "88ac",
  });
  // A compressed key hashing to the key hash is eligible, as before.
  assert.equal(bytesToHex(extractInputPubKey(vinFor(compressed)).point.toBytes(true)), bytesToHex(compressed));
  // An uncompressed key is consistent but ineligible under BIP-352.
  assert.equal(extractInputPubKey(vinFor(uncompressed)), null);
  // A scriptSig holding a key that does not hash to the prevout's key hash
  // is mangled paste: skipping the input would silently drop it from the
  // key sum while the chain counts it.
  assert.throws(() => extractInputPubKey({ ...vinFor(uncompressed), scriptSig: scriptSigFor(compressed) }), /does not contain the key/);
});

test("a P2TR input with no witness is refused, not skipped", () => {
  const vin = { txid: "55".repeat(32), vout: 0, scriptSig: "", txinwitness: "", prevout: "5120" + "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798" };
  assert.throws(() => extractInputPubKey(vin), /P2TR input has no witness/);
  assert.throws(() => eligibleInputKeys([vin]), /P2TR input has no witness/);
  // With a key-path signature the same input is eligible.
  assert.equal(extractInputPubKey({ ...vin, txinwitness: "0140" + "5a".repeat(64) }).isTaproot, true);
});

test("a P2TR script-path spend with an ordinary internal key counts, with or without an annex", () => {
  const outputKey = "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
  const internalKey = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
  const signature = hexToBytes("5a".repeat(64));
  const script = hexToBytes("51");
  const control = hexToBytes("c0" + internalKey);
  const base = {
    txid: "55".repeat(32),
    vout: 0,
    scriptSig: "",
    prevout: "5120" + outputKey,
  };

  for (const witness of [
    [signature, script, control],
    [signature, script, control, hexToBytes("50aa")],
  ]) {
    const extracted = extractInputPubKey({ ...base, witness });
    assert.equal(extracted.isTaproot, true);
    assert.equal(bytesToHex(extracted.point.toBytes(true)), "02" + outputKey);
  }
});

test("a one-item P2TR witness is a signature, and a key-path annex is ignored", () => {
  const outputKey = "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
  const numsH = "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0";
  // Both one-item witnesses are 64-byte signatures. The second also has
  // NUMS_H in bytes 1..32, but one item is never a control block.
  const witnesses = [
    [hexToBytes("50" + "5a".repeat(63))],
    [hexToBytes("50" + numsH + "5a".repeat(31))],
    [hexToBytes("5a".repeat(64)), hexToBytes("50" + numsH)],
  ];

  for (const witness of witnesses) {
    const extracted = extractInputPubKey({
      txid: "55".repeat(32),
      vout: 0,
      scriptSig: "",
      witness,
      prevout: "5120" + outputKey,
    });
    assert.equal(extracted.isTaproot, true);
    assert.equal(bytesToHex(extracted.point.toBytes(true)), "02" + outputKey);
  }
});

test("removing a P2TR annex does not mutate the caller's witness array", () => {
  const numsH = "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0";
  const witness = [hexToBytes("5a".repeat(64)), hexToBytes("50" + numsH)];
  const before = witness.map((item) => item.slice());
  const extracted = extractInputPubKey({
    txid: "55".repeat(32),
    vout: 0,
    scriptSig: "",
    witness,
    prevout: "5120c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5",
  });
  assert.equal(extracted.isTaproot, true);
  assert.deepEqual(witness, before);
});

test("a bare P2PKH key is found when compressed and ineligible when uncompressed", () => {
  const compressed = "03ad1d8e89212f0b92c74d23bb710c00662ad1470198ac48c43f7d6f93a2a26873";
  const extracted = extractInputPubKey({
    txid: "33".repeat(32),
    vout: 0,
    scriptSig: compressed,
    txinwitness: "",
    prevout: "76a91479091972186c449eb1ded22b78e40d009bdf008988ac",
  });
  assert.equal(extracted.isTaproot, false);
  assert.equal(bytesToHex(extracted.point.toBytes(true)), compressed);

  const uncompressed = "04"
    + "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
    + "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8";
  assert.equal(extractInputPubKey({
    txid: "33".repeat(32),
    vout: 1,
    scriptSig: uncompressed,
    txinwitness: "",
    prevout: "76a91491b24bf9f5288532960ac687abb035127b1d28a588ac",
  }), null);
});

test("a P2PKH key matching its prevout but not on the curve is refused", () => {
  const candidate = "02" + "ff".repeat(32);
  const vin = {
    txid: "33".repeat(32),
    vout: 0,
    scriptSig: candidate,
    txinwitness: "",
    prevout: "76a914" + bytesToHex(hash160(hexToBytes(candidate))) + "88ac",
  };
  assert.throws(() => extractInputPubKey(vin), /does not contain the key/);
});

test("a P2SH-P2WPKH redeem script must be the only scriptSig push", () => {
  const pub = "03ad1d8e89212f0b92c74d23bb710c00662ad1470198ac48c43f7d6f93a2a26873";
  const redeem = "001479091972186c449eb1ded22b78e40d009bdf0089";
  const vin = {
    txid: "11".repeat(32),
    vout: 0,
    // Another 22-byte push precedes the otherwise valid redeem-script push.
    scriptSig: "16" + "00".repeat(22) + "16" + redeem,
    txinwitness: "02" + "47" + "00".repeat(71) + "21" + pub,
    prevout: "a9144733f37cf4db86fbc2efed2500b4f4e49f31202387",
  };
  assert.throws(() => extractInputPubKey(vin), /redeem script its prevout commits to/);
});

test("a large legacy P2SH redeem pushed with OP_PUSHDATA1/2/4 is read little-endian and stays ineligible", () => {
  const key = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
  // 1-of-8 multisig: OP_1 <8 x 33-byte key> OP_8 OP_CHECKMULTISIG, 275 bytes.
  const redeem = hexToBytes("51" + ("21" + key).repeat(8) + "58ae");
  assert.equal(redeem.length, 275);
  const prevout = "a914" + bytesToHex(hash160(redeem)) + "87";
  const sig = "47" + "30" + "44" + "00".repeat(69);
  const vin = (push) => ({ txid: "66".repeat(32), vout: 0, scriptSig: "00" + sig + push + bytesToHex(redeem), txinwitness: "", prevout });
  // 275 = 0x0113: OP_PUSHDATA2 13 01, OP_PUSHDATA4 13 01 00 00.
  assert.equal(extractInputPubKey(vin("4d1301")), null);
  assert.equal(extractInputPubKey(vin("4e13010000")), null);
  // The big-endian reading (0x1301 = 4865) would overrun; so does a length one too long.
  assert.throws(() => extractInputPubKey(vin("4d1401")), /redeem script its prevout commits to/);
  // A 37-byte redeem pushed with OP_PUSHDATA1 is read the same way.
  const small = hexToBytes("5121" + key + "51ae");
  assert.equal(extractInputPubKey({ txid: "66".repeat(32), vout: 1, scriptSig: "00" + sig + "4c25" + bytesToHex(small), txinwitness: "", prevout: "a914" + bytesToHex(hash160(small)) + "87" }), null);
});

test("an unsigned input carrying its private key sends exactly like its signed form", () => {
  // A sender builds the outputs before signing, so its inputs have no
  // scriptSig or witness: eligibility and the key come from the prevout
  // script type and the scalar, and must agree with the later signed spend.
  const scalar = hexToBytes("11".repeat(32));
  const pub = secp256k1.getPublicKey(scalar, true);
  const keyHash = bytesToHex(hash160(pub));
  const tweaked = taprootOutputPrivateKey(scalar);
  const recipient = vectors[0].receiving[0].expected.addresses[0];
  const sigPush = "47" + "30" + "44" + "00".repeat(69);
  const keyPush = "21" + bytesToHex(pub);
  const sigWitness = "02" + "47" + "00".repeat(71) + keyPush;
  const cases = [
    ["P2PKH", "76a914" + keyHash + "88ac", sigPush + keyPush, "", scalar],
    ["P2WPKH", "0014" + keyHash, "", sigWitness, scalar],
    ["P2SH-P2WPKH", "a914" + bytesToHex(hash160(hexToBytes("0014" + keyHash))) + "87", "16" + "0014" + keyHash, sigWitness, scalar],
    ["P2TR", "5120" + bytesToHex(secp256k1.getPublicKey(tweaked, true).slice(1)), "", "01" + "40" + "5a".repeat(64), tweaked],
  ];
  for (const [name, prevout, scriptSig, txinwitness, key] of cases) {
    const base = { txid: "66".repeat(32), vout: 0, prevout };
    const recipients = [{ address: recipient, count: 1 }];
    const unsigned = createSilentPaymentOutputs([{ ...base, scriptSig: "", txinwitness: "", private_key: key }], recipients, { hrp: "sp" });
    const signed = createSilentPaymentOutputs([{ ...base, scriptSig, txinwitness, private_key: key }], recipients, { hrp: "sp" });
    assert.equal(unsigned.outputs.length, 1, name);
    assert.deepEqual(unsigned, signed, name);
  }
});

test("an unsigned input whose private key does not produce its prevout is refused", () => {
  const scalar = hexToBytes("11".repeat(32));
  const wrong = hexToBytes("22".repeat(32));
  const pub = secp256k1.getPublicKey(scalar, true);
  const keyHash = bytesToHex(hash160(pub));
  const tweaked = taprootOutputPrivateKey(scalar);
  const recipient = vectors[0].receiving[0].expected.addresses[0];
  const prevouts = [
    "76a914" + keyHash + "88ac",
    "0014" + keyHash,
    "a914" + bytesToHex(hash160(hexToBytes("0014" + keyHash))) + "87",
    "5120" + bytesToHex(secp256k1.getPublicKey(tweaked, true).slice(1)),
  ];
  for (const prevout of prevouts) {
    const vin = { txid: "77".repeat(32), vout: 0, scriptSig: "", txinwitness: "", prevout, private_key: wrong };
    assert.throws(() => createSilentPaymentOutputs([vin], [{ address: recipient, count: 1 }], { hrp: "sp" }), /does not match its eligible input public key/);
  }
});

test("an unsigned P2WSH input is skipped, and an unsigned input without its key is still refused", () => {
  const scalar = hexToBytes("11".repeat(32));
  const pub = secp256k1.getPublicKey(scalar, true);
  const recipient = vectors[0].receiving[0].expected.addresses[0];
  // P2WSH is not an eligible type: even carrying a key, the input is skipped.
  const p2wsh = { txid: "88".repeat(32), vout: 0, scriptSig: "", txinwitness: "", prevout: "0020" + "ab".repeat(32), private_key: scalar };
  const skipped = createSilentPaymentOutputs([p2wsh], [{ address: recipient, count: 1 }], { hrp: "sp" });
  assert.deepEqual(skipped.outputs, []);
  assert.deepEqual(skipped.inputPubKeys, []);
  // Without a private key an unsigned P2WPKH input keeps the #1018 refusal:
  // there is no witness key to check against the prevout's key hash.
  const p2wpkh = { txid: "99".repeat(32), vout: 0, scriptSig: "", txinwitness: "", prevout: "0014" + bytesToHex(hash160(pub)) };
  assert.throws(() => eligibleInputKeys([p2wpkh]), /witness key does not hash/);
  assert.throws(() => createSilentPaymentOutputs([p2wpkh], [{ address: recipient, count: 1 }], { hrp: "sp" }), /witness key does not hash/);
});

test("unsigned uncompressed-key inputs stay ineligible, and a witness array counts as spend data", () => {
  const scalar = hexToBytes("0000000000000000000000000000000000000000000000000000000000000001");
  const uncompressed = hexToBytes("0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8");
  const compressed = hexToBytes("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
  const unsigned = (prevout) => ({ txid: "77".repeat(32), vout: 0, scriptSig: "", txinwitness: "", prevout, private_key: bytesToHex(scalar) });
  // Paying the uncompressed key: consistent, ineligible (skipped), like the signed form.
  assert.deepEqual(eligibleInputKeys([unsigned("76a914" + bytesToHex(hash160(uncompressed)) + "88ac")]).pubkeys, []);
  assert.deepEqual(eligibleInputKeys([unsigned("0014" + bytesToHex(hash160(uncompressed)))]).pubkeys, []);
  // A key hash of neither form is still refused.
  assert.throws(() => eligibleInputKeys([unsigned("76a914" + "00".repeat(20) + "88ac")]), /does not match its eligible input public key/);
  // A vin given in the witness-array form is spend data: a mismatched
  // witness key is refused rather than replaced by the private key's.
  const p2wpkh = { ...unsigned("0014" + bytesToHex(hash160(compressed))), witness: [hexToBytes("47" + "00".repeat(71)), hexToBytes("03ad1d8e89212f0b92c74d23bb710c00662ad1470198ac48c43f7d6f93a2a26873")] };
  assert.throws(() => eligibleInputKeys([p2wpkh]), /witness key does not hash/);
  assert.equal(eligibleInputKeys([{ ...p2wpkh, witness: [hexToBytes("47" + "00".repeat(71)), compressed] }]).pubkeys.length, 1);
});

test("unsigned P2SH: an uncompressed-key P2SH-P2WPKH match is skipped, other P2SH is refused until its scriptSig is pasted", () => {
  const scalar = "0000000000000000000000000000000000000000000000000000000000000001";
  const uncompressed = hexToBytes("0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8");
  const wrapped = (key) => { const redeem = hexToBytes("0014" + bytesToHex(hash160(key))); return "a914" + bytesToHex(hash160(redeem)) + "87"; };
  const unsigned = (prevout, extra = {}) => ({ txid: "88".repeat(32), vout: 0, scriptSig: "", txinwitness: "", prevout, private_key: scalar, ...extra });
  assert.deepEqual(eligibleInputKeys([unsigned(wrapped(uncompressed))]).pubkeys, []);
  // P2SH-P2WSH: refused while unsigned; with its redeem push pasted it is skipped.
  const p2wshRedeem = hexToBytes("0020a16b5755f7f6f96dbd65f5f0d6ab9418b89af4b1f14a1bb8a09062c35f0dcb54");
  const p2wshPrevout = "a914" + bytesToHex(hash160(p2wshRedeem)) + "87";
  assert.throws(() => eligibleInputKeys([unsigned(p2wshPrevout)]), /does not match its eligible input public key/);
  assert.deepEqual(eligibleInputKeys([unsigned(p2wshPrevout, { scriptSig: "22" + bytesToHex(p2wshRedeem) })]).pubkeys, []);
  // An empty witness array next to hex witness data is spend data, not unsigned.
  const keyhashVin = { txid: "88".repeat(32), vout: 1, scriptSig: "", witness: [], txinwitness: "02" + "47" + "00".repeat(71) + "21" + "03ad1d8e89212f0b92c74d23bb710c00662ad1470198ac48c43f7d6f93a2a26873", prevout: "001479091972186c449eb1ded22b78e40d009bdf0089" };
  assert.equal(vinHasSpendData(keyhashVin), true);
});

test("a witness array of hex strings is read, and an empty array does not hide txinwitness", () => {
  const key = "03ad1d8e89212f0b92c74d23bb710c00662ad1470198ac48c43f7d6f93a2a26873";
  const prevout = "001479091972186c449eb1ded22b78e40d009bdf0089";
  const sig = "00".repeat(71);
  // Hex-string items are spend data and are checked, not dropped.
  assert.equal(eligibleInputKeys([{ txid: "99".repeat(32), vout: 0, scriptSig: "", witness: [sig, key], prevout }]).pubkeys.length, 1);
  assert.throws(() => eligibleInputKeys([{ txid: "99".repeat(32), vout: 0, scriptSig: "", witness: [sig, "02" + key.slice(2)], prevout, private_key: "00".repeat(31) + "01" }]), /witness key does not hash/);
  // An empty witness array next to hex witness data uses the hex data.
  const vin = { txid: "99".repeat(32), vout: 1, scriptSig: "", witness: [], txinwitness: "02" + "47" + sig + "21" + key, prevout };
  assert.equal(bytesToHex(extractInputPubKey(vin).point.toBytes(true)), key);
  assert.equal(eligibleInputKeys([vin]).pubkeys.length, 1);
});

test("unsigned hybrid-key inputs are skipped like their uncompressed form", () => {
  // SEC1 hybrid encoding: the uncompressed body under 0x06 (even y) or 0x07
  // (odd y). G is a published constant with even y; -G (scalar n-1, n
  // published) shares its x with the odd-y prefix.
  const scalar = "0000000000000000000000000000000000000000000000000000000000000001";
  const negScalar = "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140";
  const g = secp256k1.getPublicKey(hexToBytes(scalar), true);
  const negG = secp256k1.getPublicKey(hexToBytes(negScalar), true);
  assert.equal(bytesToHex(g), "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
  assert.equal(bytesToHex(negG), "0379be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
  const hybrid = hexToBytes("06" + "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8");
  const negHybrid = Uint8Array.from(secp256k1.Point.fromBytes(negG).toBytes(false));
  negHybrid[0] = 0x07;
  const wrapped = (key) => { const redeem = hexToBytes("0014" + bytesToHex(hash160(key))); return "a914" + bytesToHex(hash160(redeem)) + "87"; };
  const unsigned = (prevout, key = scalar) => ({ txid: "77".repeat(32), vout: 0, scriptSig: "", txinwitness: "", prevout, private_key: key });
  // The signed form (scriptSig pushing the hybrid key) is skipped, so the
  // unsigned form must be too: consistent but ineligible under BIP-352.
  assert.equal(extractInputPubKey({ txid: "77".repeat(32), vout: 0, scriptSig: "47" + "30" + "44" + "00".repeat(69) + "41" + bytesToHex(hybrid), txinwitness: "", prevout: "76a914" + bytesToHex(hash160(hybrid)) + "88ac" }), null);
  assert.deepEqual(eligibleInputKeys([unsigned("76a914" + bytesToHex(hash160(hybrid)) + "88ac")]).pubkeys, []);
  assert.deepEqual(eligibleInputKeys([unsigned("0014" + bytesToHex(hash160(hybrid)))]).pubkeys, []);
  assert.deepEqual(eligibleInputKeys([unsigned(wrapped(hybrid))]).pubkeys, []);
  assert.deepEqual(eligibleInputKeys([unsigned("76a914" + bytesToHex(hash160(negHybrid)) + "88ac", negScalar)]).pubkeys, []);
  // A key hash matching no encoding of the scalar's key is still refused.
  assert.throws(() => eligibleInputKeys([unsigned("76a914" + "00".repeat(20) + "88ac")]), /does not match its eligible input public key/);
  assert.throws(() => eligibleInputKeys([unsigned("0014" + "00".repeat(20))]), /does not match its eligible input public key/);
  assert.throws(() => eligibleInputKeys([unsigned(wrapped(hexToBytes("02" + "00".repeat(32))))]), /does not match its eligible input public key/);
});

test("a NUMS control block must commit to its P2TR prevout before the input is skipped", () => {
  const numsH = hexToBytes("50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0");
  const order = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
  // Independently construct the BIP-341 hashes instead of calling the
  // module's taggedHash helper or using any output produced by it.
  const tagged = (tag, ...chunks) => {
    const tagHash = sha256(new TextEncoder().encode(tag));
    const message = new Uint8Array(64 + chunks.reduce((total, chunk) => total + chunk.length, 0));
    message.set(tagHash, 0);
    message.set(tagHash, 32);
    let offset = 64;
    for (const chunk of chunks) {
      message.set(chunk, offset);
      offset += chunk.length;
    }
    return sha256(message);
  };
  const generatorX = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
  // <x-only generator key> OP_CHECKSIG, 34 bytes, so its compact-size
  // length is the single byte 0x22.
  const script = hexToBytes("20" + generatorX + "ac");
  const leaf = tagged("TapLeaf", Uint8Array.of(0xc0), Uint8Array.of(script.length), script);
  const tweakBytes = tagged("TapTweak", numsH, leaf);
  const tweak = BigInt("0x" + bytesToHex(tweakBytes));
  assert.ok(tweak > 0n && tweak < order);
  const internal = secp256k1.Point.fromBytes(Uint8Array.of(0x02, ...numsH));
  const output = internal.add(secp256k1.Point.BASE.multiply(tweak));
  const outputBytes = output.toBytes(true);
  const program = outputBytes.slice(1);
  const control = new Uint8Array(33);
  control[0] = 0xc0 | (outputBytes[0] & 1);
  control.set(numsH, 1);
  const signature = new Uint8Array(64);
  const vin = {
    txid: "aa".repeat(32),
    vout: 0,
    scriptSig: "",
    witness: [signature, script, control],
    prevout: "5120" + bytesToHex(program),
  };

  // A genuine single-leaf NUMS script-path spend remains ineligible.
  assert.equal(extractInputPubKey(vin), null);

  // The same witness cannot skip an input belonging to another output key.
  const otherProgram = hexToBytes(generatorX);
  assert.notEqual(bytesToHex(program), bytesToHex(otherProgram));
  const mismatch = /control block does not match its prevout/;
  assert.throws(() => extractInputPubKey({ ...vin, prevout: "5120" + generatorX }), mismatch);

  // Published BIP-352 vector 19 carries a control byte whose parity bit does
  // not match Q. A wrong parity bit on an otherwise committing control block
  // is therefore still skipped.
  const wrongParity = control.slice();
  wrongParity[0] ^= 1;
  assert.equal(extractInputPubKey({ ...vin, witness: [signature, script, wrongParity] }), null);

  // An extra Merkle node changes the root and therefore the required output
  // key; it must not turn a non-committing witness into another silent skip.
  const extended = new Uint8Array(65);
  extended.set(control, 0);
  extended.set(hexToBytes("11".repeat(32)), 33);
  assert.throws(() => extractInputPubKey({ ...vin, witness: [signature, script, extended] }), mismatch);

  // A key-path spend of the same output still contributes its output key.
  const keyPath = extractInputPubKey({ ...vin, witness: [signature] });
  assert.ok(keyPath);
  assert.equal(keyPath.isTaproot, true);
  assert.equal(bytesToHex(keyPath.point.toBytes(true).slice(1)), bytesToHex(program));
});

const numsH = Buffer.from("50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0", "hex");
const numsOrder = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;

const numsTagged = (tag, ...chunks) => {
  const tagHash = createHash("sha256").update(tag).digest();
  const hash = createHash("sha256").update(tagHash).update(tagHash);
  for (const chunk of chunks) hash.update(chunk);
  return new Uint8Array(hash.digest());
};

const numsPrevout = (root) => {
  const tweakBytes = numsTagged("TapTweak", numsH, root);
  const tweak = BigInt("0x" + Buffer.from(tweakBytes).toString("hex"));
  assert.ok(tweak > 0n && tweak < numsOrder);
  const internal = secp256k1.Point.fromBytes(Uint8Array.of(0x02, ...numsH));
  const outputBytes = internal.add(secp256k1.Point.BASE.multiply(tweak)).toBytes(true);
  return {
    prevout: "5120" + Buffer.from(outputBytes.slice(1)).toString("hex"),
    parity: outputBytes[0] & 1,
  };
};

const numsSpend = (script, path, leafVersion = 0xc0) => {

  let scriptLength;
  if (script.length < 0xfd) {
    scriptLength = Uint8Array.of(script.length);
  } else if (script.length <= 0xffff) {
    scriptLength = Uint8Array.of(0xfd, script.length & 0xff, script.length >>> 8);
  } else {
    scriptLength = Uint8Array.of(
      0xfe,
      script.length & 0xff,
      (script.length >>> 8) & 0xff,
      (script.length >>> 16) & 0xff,
      script.length >>> 24,
    );
  }

  const leaf = numsTagged("TapLeaf", Uint8Array.of(leafVersion & 0xfe), scriptLength, script);
  let k = leaf;
  for (const node of path) {
    const kFirst = Buffer.compare(Buffer.from(k), Buffer.from(node)) <= 0;
    k = numsTagged("TapBranch", kFirst ? k : node, kFirst ? node : k);
  }

  const { prevout, parity } = numsPrevout(k);
  const control = new Uint8Array(33 + 32 * path.length);
  control[0] = leafVersion | parity;
  control.set(numsH, 1);
  path.forEach((node, index) => control.set(node, 33 + 32 * index));

  return {
    vin: {
      txid: "aa".repeat(32),
      vout: 0,
      scriptSig: "",
      witness: [new Uint8Array(64), script, control],
      prevout,
    },
    leaf,
  };
};

test("NUMS Merkle branches order both halves at the first differing byte", () => {
  const mismatch = /control block does not match its prevout/;
  let script;
  let leaf;
  for (let i = 0; i < 256; i++) {
    const candidate = Uint8Array.of(0x51, i);
    const candidateLeaf = numsSpend(candidate, []).leaf;
    if ([0, 1, 31].every((index) => candidateLeaf[index] !== 0x00 && candidateLeaf[index] !== 0xff)) {
      script = candidate;
      leaf = candidateLeaf;
      break;
    }
  }
  assert.ok(script && leaf);

  for (const index of [0, 1, 31]) {
    for (const delta of [-1, 1]) {
      const node = leaf.slice();
      node[index] = leaf[index] + delta;
      assert.notEqual(node[index], leaf[index]);
      assert.notDeepEqual(node, leaf);
      const comparison = Buffer.compare(Buffer.from(leaf), Buffer.from(node));
      assert.ok(delta < 0 ? comparison > 0 : comparison < 0);

      const { vin } = numsSpend(script, [node]);
      assert.equal(extractInputPubKey(vin), null);

      const left = comparison < 0 ? leaf : node;
      const right = comparison < 0 ? node : leaf;
      const wrongBranch = numsTagged("TapBranch", right, left);
      const { prevout: wrongPrevout } = numsPrevout(wrongBranch);
      assert.notEqual(wrongPrevout, vin.prevout);
      assert.throws(() => extractInputPubKey({ ...vin, prevout: wrongPrevout }), mismatch);
    }
  }
});

test("NUMS Merkle paths enforce the BIP-341 depth and node-size limits", () => {
  const mismatch = /control block does not match its prevout/;
  const script = Uint8Array.of(0x51, 0x52, 0x53);
  const nodes = Array.from({ length: 128 }, (_, i) => {
    return Uint8Array.from({ length: 32 }, (_, j) => (i * 17 + j) & 0xff);
  });

  assert.equal(extractInputPubKey(numsSpend(script, nodes.slice(0, 3)).vin), null);
  assert.equal(extractInputPubKey(numsSpend(script, nodes).vin), null);

  const node129 = Uint8Array.from({ length: 32 }, (_, j) => (0x80 + j) & 0xff);
  const tooMany = numsSpend(script, [...nodes, node129]);
  assert.equal(tooMany.vin.witness[2].length, 33 + 129 * 32);
  assert.throws(() => extractInputPubKey(tooMany.vin), mismatch);

  let malformedScript;
  let malformedLeaf;
  for (let i = 0; i < 256; i++) {
    const candidate = Uint8Array.of(0x51, i);
    const candidateLeaf = numsSpend(candidate, []).leaf;
    if (candidateLeaf[0] !== 0x00 && candidateLeaf[0] !== 0xff) {
      malformedScript = candidate;
      malformedLeaf = candidateLeaf;
      break;
    }
  }
  assert.ok(malformedScript && malformedLeaf);

  // A larger rest is the right-hand TapBranch half (hash, rest); a smaller
  // one exercises (rest, hash). Both commitments are otherwise exact.
  for (const restAfterHash of [true, false]) {
    const rest = new Uint8Array(16).fill(restAfterHash ? 0xa5 : 0x5a);
    rest[0] = malformedLeaf[0] + (restAfterHash ? 1 : -1);
    const comparison = Buffer.compare(Buffer.from(malformedLeaf), Buffer.from(rest));
    assert.ok(restAfterHash ? comparison < 0 : comparison > 0);
    const malformed = numsSpend(malformedScript, [rest]);
    // Remove the unused half of the full node slot allocated by numsSpend,
    // leaving a 33+16-byte control block with the same computed prevout.
    const control = malformed.vin.witness[2].slice(0, 49);
    assert.equal(control.length, 49);
    assert.deepEqual(control.subarray(33), rest);
    const witness = [malformed.vin.witness[0], malformed.vin.witness[1], control];
    assert.throws(() => extractInputPubKey({ ...malformed.vin, witness }), mismatch);
  }
});

test("NUMS TapLeaf commitments use compact-size script lengths", () => {
  const mismatch = /control block does not match its prevout/;
  for (const length of [252, 253, 4660, 65535, 65536, 74565]) {
    const script = new Uint8Array(length).fill(0x51);
    const { vin, leaf } = numsSpend(script, []);
    assert.equal(extractInputPubKey(vin), null);
    if (length !== 253 && length !== 65536) continue;

    // Keep the correct marker byte, but encode the length bytes big-endian.
    const wrongLength = length === 253
      ? Uint8Array.of(0xfd, 0x00, 0xfd)
      : Uint8Array.of(0xfe, 0x00, 0x01, 0x00, 0x00);
    const wrongLeaf = numsTagged(
      "TapLeaf",
      Uint8Array.of(vin.witness[2][0] & 0xfe),
      wrongLength,
      script,
    );
    assert.notDeepEqual(wrongLeaf, leaf);
    const { prevout: wrongPrevout } = numsPrevout(wrongLeaf);
    assert.notEqual(wrongPrevout, vin.prevout);
    assert.throws(() => extractInputPubKey({ ...vin, prevout: wrongPrevout }), mismatch);
  }
});

test("NUMS script-path spends agree with an independent Taproot implementation", () => {
  const mismatch = /control block does not match its prevout/;
  const a = Uint8Array.of(0x51);
  const b = Uint8Array.of(0x52);
  const c = Uint8Array.of(0x53);
  const payment = p2tr(numsH, [{ script: a }, { script: b }, { script: c }], undefined, true);
  assert.ok(Array.isArray(payment.tapLeafScript));
  assert.equal(payment.tapLeafScript.length, 3);
  assert.ok(payment.tapLeafScript.some(([control]) => control.merklePath.length === 2));
  const prevout = Buffer.from(payment.script).toString("hex");

  for (const [index, entry] of payment.tapLeafScript.entries()) {
    const [{ version, internalKey, merklePath }, leafScript] = entry;
    const script = leafScript.slice(0, -1);
    const control = new Uint8Array(33 + 32 * merklePath.length);
    control[0] = version;
    control.set(internalKey, 1);
    for (const [nodeIndex, node] of merklePath.entries()) {
      control.set(node, 33 + 32 * nodeIndex);
    }
    const signature = new Uint8Array(64);
    const vin = {
      txid: "aa".repeat(32),
      vout: 0,
      scriptSig: "",
      witness: [signature, script, control],
      prevout,
    };
    assert.equal(extractInputPubKey(vin), null);

    const otherLeafScript = payment.tapLeafScript[(index + 1) % payment.tapLeafScript.length][1];
    const otherScript = otherLeafScript.slice(0, -1);
    assert.notDeepEqual(otherScript, script);
    assert.throws(
      () => extractInputPubKey({ ...vin, witness: [signature, otherScript, control] }),
      mismatch,
    );
  }
});

test("an annex does not hide a NUMS script-path spend, and other leaf versions commit too", () => {
  const mismatch = /control block does not match its prevout/;
  const script = Uint8Array.of(0x51);
  const node = Uint8Array.from({ length: 32 }, (_, index) => index);
  const annexed = numsSpend(script, [node]);
  annexed.vin.witness.push(Uint8Array.of(0x50, 0xaa));
  assert.equal(annexed.vin.witness.length, 4);
  assert.equal(extractInputPubKey(annexed.vin), null);

  const other = numsSpend(Uint8Array.of(0x52), [node]);
  assert.notEqual(other.vin.prevout, annexed.vin.prevout);
  assert.throws(
    () => extractInputPubKey({ ...annexed.vin, prevout: other.vin.prevout }),
    mismatch,
  );
  assert.equal(annexed.vin.witness.length, 4);

  const versioned = numsSpend(script, [node], 0xc2);
  assert.equal(extractInputPubKey(versioned.vin), null);
  const wrongControl = versioned.vin.witness[2].slice();
  wrongControl[0] = 0xc0 | (wrongControl[0] & 1);
  const wrongWitness = versioned.vin.witness.slice();
  wrongWitness[2] = wrongControl;
  assert.throws(
    () => extractInputPubKey({ ...versioned.vin, witness: wrongWitness }),
    mismatch,
  );

  let oddSpend;
  let evenSpend;
  for (let i = 0; i < 256 && (!oddSpend || !evenSpend); i++) {
    const spend = numsSpend(Uint8Array.of(0x51, i), []);
    if (spend.vin.witness[2][0] & 1) {
      oddSpend = spend;
    } else {
      evenSpend = spend;
    }
  }
  assert.ok(oddSpend && evenSpend);
  assert.equal(oddSpend.vin.witness[2][0] & 1, 1);
  assert.equal(evenSpend.vin.witness[2][0] & 1, 0);
  assert.equal(extractInputPubKey(oddSpend.vin), null);
  assert.equal(extractInputPubKey(evenSpend.vin), null);
});

// The Send result must name which typed recipient each output pays. The
// builder groups by scan key, so recipients typed A, B, A produce their
// outputs ordered A, A, B; outputRecipients maps every output back to the
// typed recipient whose spend key produced it. Every receiving wallet in
// the published vectors shares one scan/spend key pair, so the second
// wallet here is built from fixed bytes that are valid secp256k1 keys.
const spSendWalletA = () => {
  const given = vectors[0].receiving[0].given.key_material;
  return {
    scanPriv: hexToBytes(given.scan_priv_key),
    spendPriv: hexToBytes(given.spend_priv_key),
    address: vectors[0].receiving[0].expected.addresses[0],
  };
};
const spSendWalletB = () => {
  const scanPriv = new Uint8Array(32).fill(0x11);
  const spendPriv = new Uint8Array(32).fill(0x22);
  const scanPoint = Point.fromBytes(secp256k1.getPublicKey(scanPriv, true));
  const spendPoint = Point.fromBytes(secp256k1.getPublicKey(spendPriv, true));
  return { scanPriv, spendPriv, address: encodeSilentPaymentAddress(scanPoint, spendPoint, "sp") };
};

test("send outputRecipients maps each output to its typed recipient (A, B, A)", () => {
  const vins = vectors[0].sending[0].given.vin;
  const a = spSendWalletA(), b = spSendWalletB();
  assert.notEqual(a.address, b.address, "the two recipients must be different wallets");
  const recipients = [{ address: a.address }, { address: b.address }, { address: a.address }];
  // The reference call runs before the new field is read: adding the
  // mapping must not change the outputs or their order by one byte.
  const reference = createSilentPaymentOutputs(vins, recipients, { hrp: "sp" }).outputs;
  const result = createSilentPaymentOutputs(vins, recipients, { hrp: "sp" });
  assert.deepEqual(result.outputs, reference);
  assert.equal(result.outputs.length, 3);
  assert.deepEqual(result.outputRecipients, [0, 2, 1]);
  // The mapping is RIGHT, not just stable: scanning as A (its scan private
  // key and spend public key, as the vector receive tests scan) finds
  // exactly the outputs at the positions mapped to A's typed indices 0 and
  // 2, and scanning as B finds exactly the one mapped to 1.
  const paidTo = (...typed) => result.outputRecipients
    .map((recipient, index) => (typed.includes(recipient) ? result.outputs[index] : null))
    .filter((output) => output !== null)
    .sort();
  const scanFinds = (wallet) => scanSilentPaymentOutputs({
    scanPriv: wallet.scanPriv,
    spendPub: secp256k1.getPublicKey(wallet.spendPriv, true),
    vins,
    outputs: result.outputs,
    labels: [],
  }).outputs.map((row) => row.pub_key).sort();
  assert.equal(paidTo(0, 2).length, 2);
  assert.equal(paidTo(1).length, 1);
  assert.deepEqual(scanFinds(a), paidTo(0, 2));
  assert.deepEqual(scanFinds(b), paidTo(1));
});

test("send outputRecipients: a recipient with count 2 appears twice", () => {
  const vins = vectors[0].sending[0].given.vin;
  const a = spSendWalletA(), b = spSendWalletB();
  const result = createSilentPaymentOutputs(vins, [{ address: a.address, count: 2 }, { address: b.address }], { hrp: "sp" });
  assert.equal(result.outputs.length, 3);
  assert.deepEqual(result.outputRecipients, [0, 0, 1]);
});

test("send outputRecipients: one recipient, and the no-eligible-input early return", () => {
  const vins = vectors[0].sending[0].given.vin;
  const a = spSendWalletA();
  const single = createSilentPaymentOutputs(vins, [{ address: a.address }], { hrp: "sp" });
  assert.equal(single.outputs.length, 1);
  assert.deepEqual(single.outputRecipients, [0]);
  // A P2WSH input is ineligible, so nothing is paid and nothing is mapped.
  const none = createSilentPaymentOutputs(
    [{ txid: "88".repeat(32), vout: 0, scriptSig: "", txinwitness: "", prevout: "0020" + "ab".repeat(32) }],
    [{ address: a.address }],
    { hrp: "sp" },
  );
  assert.deepEqual(none.outputs, []);
  assert.deepEqual(none.outputRecipients, []);
});

test("send outputRecipients has one in-range entry per output for every sending vector", () => {
  for (const vector of vectors) {
    for (const sending of vector.sending) {
      const result = createSilentPaymentOutputs(sending.given.vin, sending.given.recipients, { hrp: "sp" });
      assert.ok(Array.isArray(result.outputRecipients), vector.comment);
      assert.equal(result.outputRecipients.length, result.outputs.length, vector.comment);
      for (const recipient of result.outputRecipients) {
        assert.ok(Number.isInteger(recipient) && recipient >= 0 && recipient < sending.given.recipients.length, vector.comment);
      }
    }
  }
});

{
  const mk = (hex) => Uint8Array.from(hex.match(/../g) || [], (p) => parseInt(p, 16));
  const cat = (...parts) => Uint8Array.from(parts.flatMap((p) => [...p]));
  const direct = (bytes) => cat(Uint8Array.of(bytes.length), bytes);
  const p2sh = (committed) => cat(mk("a914"), hash160(committed), mk("87"));
  const id = "11".repeat(31) + "22";
  const run = (scriptSig, committed, withWitness) => extractInputPubKey({
    txid: id,
    vout: 0,
    scriptSig,
    prevout: p2sh(committed),
    witness: withWitness ? [Uint8Array.of(1)] : [],
  });

  test("serializeOutpoint reverses the txid and validates its fields", () => {
    assert.equal(bytesToHex(serializeOutpoint(id, 0)), "22" + "11".repeat(31) + "00000000");
    assert.equal(bytesToHex(serializeOutpoint(id, 0xffffffff)).slice(-8), "ffffffff");
    assert.equal(bytesToHex(serializeOutpoint(id, 0x01020304)).slice(-8), "04030201");
    for (const [name, vout] of [
      ["negative", -1],
      ["fractional", 1.5],
      ["too large", 2 ** 32],
      ["string", "1"],
      ["NaN", NaN],
    ]) {
      assert.throws(() => serializeOutpoint(id, vout), Error, name);
    }
    for (const [name, txid] of [
      ["empty", ""],
      ["31 bytes", "11".repeat(31)],
      ["33 bytes", "11".repeat(33)],
    ]) {
      assert.throws(() => serializeOutpoint(txid, 0), Error, name);
    }
  });

  test("the four script-type checks require their exact fixed bytes and lengths", () => {
    const real = {
      p2pkh: mk("76a914" + "ab".repeat(20) + "88ac"),
      p2sh: mk("a914" + "ab".repeat(20) + "87"),
      p2wpkh: mk("0014" + "ab".repeat(20)),
      p2tr: mk("5120" + "ab".repeat(32)),
    };
    const rows = [
      { name: "p2pkh", check: isP2pkh, fixed: [0, 1, 2, 23, 24] },
      { name: "p2sh", check: isP2sh, fixed: [0, 1, 22] },
      { name: "p2wpkh", check: isP2wpkh, fixed: [0, 1] },
      { name: "p2tr", check: isP2tr, fixed: [0, 1] },
    ];
    for (const row of rows) {
      const script = real[row.name];
      assert.equal(row.check(script), true, `${row.name}: real script`);
      for (const [otherName, other] of Object.entries(real)) {
        if (otherName === row.name) continue;
        assert.equal(row.check(other), false, `${row.name}: ${otherName}`);
      }
      assert.equal(row.check(script.slice(0, -1)), false, `${row.name}: truncated`);
      assert.equal(row.check(cat(script, Uint8Array.of(0))), false, `${row.name}: extra byte`);
      assert.equal(row.check(new Uint8Array(0)), false, `${row.name}: empty`);
      for (const index of row.fixed) {
        const flipped = script.slice();
        flipped[index] ^= 1;
        assert.equal(row.check(flipped), false, `${row.name}: fixed byte ${index}`);
      }
      const changed = script.slice();
      changed[5] ^= 0xff;
      assert.equal(row.check(changed), true, `${row.name}: payload byte`);
    }
  });

  test("future SegWit inputs are refused on Send without catching lookalikes", () => {
    const vin = (spkHex) => ({
      txid: id,
      vout: 0,
      scriptSig: "",
      txinwitness: "",
      prevout: { scriptPubKey: { hex: spkHex } },
    });
    const send = (spkHex) => createSilentPaymentOutputs([vin(spkHex)], [], { includePrivateKeySum: false });
    const refused = [
      ["version 2, shortest", "5202abcd"],
      ["version 2, longest", "5228" + "ab".repeat(40)],
      ["version 16", "6020" + "ab".repeat(32)],
      ["version 16, longest", "6028" + "ab".repeat(40)],
      ["version 2, four-byte program", "5204abcdabcd"],
    ];
    for (const [name, spkHex] of refused) {
      assert.throws(() => send(spkHex), Error, name);
    }
    const lookalikes = [
      ["too long", "5229" + "ab".repeat(41)],
      ["too short", "5201ab"],
      ["wrong length byte", "5203abcd"],
      ["not a version", "6102abcd"],
      ["version 1 is not future", "5102abcd"],
      ["version 0", "0002abcd"],
      ["OP_1NEGATE", "4f02abcd"],
      ["version byte alone", "52"],
    ];
    for (const [name, spkHex] of lookalikes) {
      const result = send(spkHex);
      assert.equal(result.outputs.length, 0, name);
    }
  });

  test("P2SH scriptSig pushes are read exactly and malformed spends are refused", () => {
    const legacy = mk("ac");
    const empty = new Uint8Array(0);
    const r75 = new Uint8Array(75).fill(0xab);
    const r76 = new Uint8Array(76).fill(0xab);
    const r256 = new Uint8Array(256).fill(0xab);
    const rows = [
      { name: "4f then the redeem", scriptSig: cat(mk("4f"), direct(legacy)), committed: legacy, expected: "left out" },
      { name: "the redeem then 4f", scriptSig: cat(direct(legacy), mk("4f")), committed: legacy, expected: "refused" },
      { name: "4f alone", scriptSig: mk("4f"), committed: mk("81"), expected: "left out" },
      { name: "51 then the redeem", scriptSig: cat(mk("51"), direct(legacy)), committed: legacy, expected: "left out" },
      { name: "60 then the redeem", scriptSig: cat(mk("60"), direct(legacy)), committed: legacy, expected: "left out" },
      { name: "51 alone", scriptSig: mk("51"), committed: mk("01"), expected: "left out" },
      { name: "60 alone", scriptSig: mk("60"), committed: mk("10"), expected: "left out" },
      { name: "51 alone, wrong number", scriptSig: mk("51"), committed: mk("a1"), expected: "refused" },
      { name: "50 then the redeem", scriptSig: cat(mk("50"), direct(legacy)), committed: legacy, expected: "refused" },
      { name: "61 then the redeem", scriptSig: cat(mk("61"), direct(legacy)), committed: legacy, expected: "refused" },
      { name: "50 and five bytes, then the redeem", scriptSig: cat(mk("5001000000aa"), direct(legacy)), committed: legacy, expected: "refused" },
      { name: "61 and five bytes, then the redeem", scriptSig: cat(mk("6101000000aa"), direct(legacy)), committed: legacy, expected: "refused" },
      { name: "75-byte redeem, direct push", scriptSig: direct(r75), committed: r75, expected: "left out" },
      { name: "76-byte redeem, one-byte length", scriptSig: cat(mk("4c4c"), r76), committed: r76, expected: "left out" },
      { name: "256-byte redeem, two-byte length", scriptSig: cat(mk("4d0001"), r256), committed: r256, expected: "left out" },
      { name: "one byte 81, four-byte length", scriptSig: mk("4e0100000081"), committed: mk("81"), expected: "left out" },
      { name: "empty push, one-byte length", scriptSig: mk("4c00"), committed: empty, expected: "left out" },
      { name: "00 alone", scriptSig: mk("00"), committed: empty, expected: "left out" },
      { name: "4c alone", scriptSig: mk("4c"), committed: empty, expected: "refused" },
      { name: "4d with one length byte", scriptSig: mk("4d00"), committed: empty, expected: "refused" },
      { name: "4e with three length bytes", scriptSig: mk("4e000000"), committed: empty, expected: "refused" },
      { name: "50 alone", scriptSig: mk("50"), committed: empty, expected: "refused" },
      { name: "00 then a push of 6 with 5 bytes", scriptSig: mk("0006aabbccddee"), committed: empty, expected: "refused" },
      { name: "empty scriptSig", scriptSig: empty, committed: empty, expected: "refused" },
      { name: "prevout commits to another script", scriptSig: direct(legacy), committed: mk("ad"), expected: "refused" },
      { name: "legacy redeem with a witness", scriptSig: direct(legacy), committed: legacy, expected: "refused", withWitness: true },
    ];
    for (const row of rows) {
      const invoke = () => run(row.scriptSig, row.committed, row.withWitness === true);
      if (row.expected === "left out") {
        assert.equal(invoke(), null, row.name);
      } else {
        assert.throws(invoke, Error, row.name);
      }
    }
  });

  test("only exact witness-program redeems may carry a witness", () => {
    const rows = [
      { name: "v0 two-byte program", redeem: mk("0002aabb"), expected: "left out" },
      { name: "v0 forty-byte program", redeem: mk("0028" + "ab".repeat(40)), expected: "left out" },
      { name: "v1 two-byte program", redeem: mk("5102aabb"), expected: "left out" },
      { name: "v16 two-byte program", redeem: mk("6002aabb"), expected: "left out" },
      { name: "v1 thirty-two-byte program", redeem: mk("5120" + "ab".repeat(32)), expected: "left out" },
      { name: "v0 thirty-two-byte program", redeem: mk("0020" + "ab".repeat(32)), expected: "left out" },
      { name: "v8 twenty-byte program", redeem: mk("5814" + "ab".repeat(20)), expected: "left out" },
      { name: "non-version 01", redeem: mk("0102aabb"), expected: "refused" },
      { name: "too short with zero length", redeem: mk("0000"), expected: "refused" },
      { name: "length byte too large", redeem: mk("0003aabb"), expected: "refused" },
      { name: "non-version 61", redeem: mk("6102aabb"), expected: "refused" },
      { name: "three bytes", redeem: mk("0001aa"), expected: "refused" },
      { name: "forty-three bytes", redeem: mk("0029" + "ab".repeat(41)), expected: "refused" },
      { name: "OP_1NEGATE is not a version", redeem: mk("4f02aabb"), expected: "refused" },
      { name: "OP_RESERVED is not a version", redeem: mk("5002aabb"), expected: "refused" },
      { name: "program has trailing byte", redeem: mk("0002aabbcc"), expected: "refused" },
      { name: "one-byte program", redeem: mk("0001aabb"), expected: "refused" },
    ];
    for (const row of rows) {
      const scriptSig = direct(row.redeem);
      assert.equal(run(scriptSig, row.redeem, false), null, `${row.name}: without witness`);
      if (row.expected === "left out") {
        assert.equal(run(scriptSig, row.redeem, true), null, `${row.name}: with witness`);
      } else {
        assert.throws(() => run(scriptSig, row.redeem, true), Error, `${row.name}: with witness`);
      }
    }
  });

  test("a program redeem must be the single direct push", () => {
    const wsh = mk("0020" + "ab".repeat(32));
    assert.throws(() => run(cat(mk("4c22"), wsh), wsh, true), Error);
    assert.throws(() => run(cat(mk("51"), direct(wsh)), wsh, true), Error);
  });

  test("parseWitnessHex reads large items and refuses non-minimal or truncated input", () => {
    const fill = (n, b = "ab") => b.repeat(n);
    const large = [
      ["253 bytes", "01" + "fdfd00" + fill(253), 253],
      ["300 bytes", "01" + "fd2c01" + fill(300), 300],
      ["65535 bytes", "01" + "fdffff" + fill(65535), 65535],
      ["65536 bytes", "01" + "fe00000100" + fill(65536), 65536],
      ["66051 bytes", "01" + "fe03020100" + fill(66051), 66051],
    ];
    for (const [name, hex, length] of large) {
      const stack = parseWitnessHex(hex);
      assert.equal(stack.length, 1, name);
      assert.equal(stack[0].length, length, name);
      assert.ok(stack[0].every((x) => x === 0xab), name);
    }

    const mixed = parseWitnessHex("03" + "01aa" + "fdfd00" + fill(253, "cd") + "02bbcc");
    assert.equal(mixed.length, 3);
    assert.equal(mixed[0].length, 1);
    assert.equal(bytesToHex(mixed[0]), "aa");
    assert.equal(mixed[1].length, 253);
    assert.ok(mixed[1].every((x) => x === 0xcd));
    assert.equal(mixed[2].length, 2);
    assert.equal(bytesToHex(mixed[2]), "bbcc");

    const emptyItems = parseWitnessHex("fdfd00" + "00".repeat(253));
    assert.equal(emptyItems.length, 253);
    for (const item of emptyItems) {
      assert.equal(item.length, 0);
      assert.equal(bytesToHex(item), "");
    }

    const refused = [
      ["zero count written the long way", "fd0000"],
      ["zero item length written the long way", "01" + "fd0000"],
      ["251 written the long way", "01" + "fdfb00" + fill(251)],
      ["252 written the long way", "01" + "fdfc00" + fill(252)],
      ["65535 written the five-byte way", "01" + "feffff0000" + fill(65535)],
      ["zero written the five-byte way", "01" + "fe00000000"],
      ["nine-byte length", "01" + "ff0000010000000000" + fill(65536)],
      ["nine-byte marker with a five-byte length", "01" + "ff00000100" + fill(65536)],
      ["one byte short", "01" + "fdfd00" + fill(252)],
      ["one byte too many", "01" + "fdfd00" + fill(254)],
      ["cut-off fd length", "01" + "fdfd"],
      ["cut-off fe length", "01" + "fe000001"],
    ];
    for (const [name, hex] of refused) {
      assert.throws(() => parseWitnessHex(hex), Error, name);
    }
  });
}
