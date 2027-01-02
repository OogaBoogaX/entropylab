// Tests for the script/address WASM facade (src/js/addresses.js) and the
// bech32m facade (src/js/bech32.js), backed by rust-bitcoin's Address/
// ScriptBuf and bech32 crates (entropylab-wasm/). Run with `npm test`.
//
// Three layers of assurance:
//  1. Fixed, independently published constants (the generator-point legacy
//     address, the BIP173/BIP350 reference address, the BIP86 first address,
//     and the BIP433 P2A address).
//  2. Differential checks against @scure/btc-signer and @scure/base (pinned,
//     previously the implementation).
//  3. Round-trips through the existing PSBT/descriptors suites exercise these
//     paths end to end (psbt-*, descriptor, msig-*, bip352 tests).
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { NETWORK, TEST_NETWORK, WIF, p2ms, p2pkh, p2sh, p2tr, p2tr_ms, p2wpkh, p2wsh } from "@scure/btc-signer";
import { bech32m } from "@scure/base";
import { base58checkEncode, base58checkDecode, base58checkDecodeBytes } from "../src/js/base58.js";
import { bech32mDecode, bech32mEncode, fromWords, toWords } from "../src/js/bech32.js";
import { addressFor, addressFromScript, descriptorDerive, multisigScript, multisigTrScript, p2pkhScript, p2shP2wpkhScript, p2shScript, p2trKeyScript, p2trLeafScript, p2wpkhScript, p2wshScript } from "../src/js/addresses.js";
import { hex, base64 } from "../src/js/coders.js";
import { hash160 } from "../src/js/hashes.js";
import { heap, withInput } from "../src/js/entropylab-wasm.js";

const hexToBytes = (h) => hex.decode(h);
const bytesToHex = (b) => hex.encode(b);
const sha256Sync = (bytes) => new Uint8Array(createHash("sha256").update(bytes).digest());
const G_COMPRESSED = hexToBytes("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
const G_UNCOMPRESSED = hexToBytes("0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8");
const NUMS = hexToBytes("50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0");

test("generator point renders its published legacy and SegWit addresses", () => {
  // Well-known: secret key 1.
  assert.equal(addressFor("p2pkh", G_COMPRESSED, "mainnet"), "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH");
  // BIP173/BIP350 reference P2WPKH address for the generator's hash160.
  assert.equal(addressFor("p2wpkh", G_COMPRESSED, "mainnet"), "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4");
  assert.equal(addressFor("p2wpkh", G_COMPRESSED, "testnet"), "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx");
  // Signet shares the testnet encodings; regtest keeps testnet's base58
  // versions but renders SegWit with the bcrt HRP (issue #329).
  assert.equal(addressFor("p2wpkh", G_COMPRESSED, "signet"), "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx");
  assert.equal(addressFor("p2wpkh", G_COMPRESSED, "regtest"), "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080");
  assert.equal(addressFor("p2tr", G_COMPRESSED, "signet"), "tb1pmfr3p9j00pfxjh0zmgp99y8zftmd3s5pmedqhyptwy6lm87hf5ssk79hv2");
  assert.equal(addressFor("p2tr", G_COMPRESSED, "regtest"), "bcrt1pmfr3p9j00pfxjh0zmgp99y8zftmd3s5pmedqhyptwy6lm87hf5ssm803es");
  assert.equal(addressFor("p2pkh", G_COMPRESSED, "regtest"), addressFor("p2pkh", G_COMPRESSED, "testnet"));
});

test("BIP86 first address matches the published vector", async () => {
  // BIP86 test vector: mnemonic "abandon ... about", m/86'/0'/0'/0/0.
  const { HDKey } = await import("../src/js/hdkey.js");
  const { mnemonicToSeedSync } = await import("../src/js/bip39.js");
  const seed = mnemonicToSeedSync("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about", "");
  const node = HDKey.fromMasterSeed(seed).derive("m/86'/0'/0'/0/0");
  assert.equal(
    addressFor("p2tr", node.publicKey, "mainnet"),
    "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr"
  );
});

test("differential: addresses match @scure/btc-signer for every template", () => {
  for (const [network, net] of [["mainnet", NETWORK], ["testnet", TEST_NETWORK]]) {
    for (const key of [G_COMPRESSED, G_UNCOMPRESSED]) {
      assert.equal(addressFor("p2pkh", key, network), p2pkh(key, net).address, `p2pkh ${network}`);
      if (key.length === 33) {
        assert.equal(addressFor("p2wpkh", key, network), p2wpkh(key, net).address, `p2wpkh ${network}`);
        assert.equal(addressFor("p2sh-p2wpkh", key, network), p2sh(p2wpkh(key, net), net).address, `p2sh-p2wpkh ${network}`);
        assert.equal(addressFor("p2tr", key, network), p2tr(key.slice(1), undefined, net).address, `p2tr ${network}`);
      } else {
        assert.throws(() => p2wpkhScript(key), /compressed/);
        assert.throws(() => p2shP2wpkhScript(key), /compressed/);
      }
    }
  }
});

test("differential: script bytes match scure for every template", () => {
  assert.equal(bytesToHex(p2pkhScript(G_COMPRESSED)), bytesToHex(p2pkh(G_COMPRESSED, NETWORK).script));
  assert.equal(bytesToHex(p2wpkhScript(G_COMPRESSED)), bytesToHex(p2wpkh(G_COMPRESSED, NETWORK).script));
  assert.equal(bytesToHex(p2shP2wpkhScript(G_COMPRESSED)), bytesToHex(p2sh(p2wpkh(G_COMPRESSED, NETWORK), NETWORK).script));
  assert.equal(bytesToHex(p2trKeyScript(G_COMPRESSED.slice(1))), bytesToHex(p2tr(G_COMPRESSED.slice(1), undefined, NETWORK).script));
});

test("P2SH/P2WSH wrapping matches scure", () => {
  const redeem = p2wpkhScript(G_COMPRESSED);
  assert.equal(bytesToHex(p2shScript(redeem)), bytesToHex(p2sh({ script: redeem }, NETWORK).script));
  assert.equal(bytesToHex(p2wshScript(redeem)), "0020" + bytesToHex(sha256Sync(redeem)));
});

test("multisig scripts match scure's ms and tr_ms encodings", () => {
  const keys = [G_COMPRESSED, hexToBytes("02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5")];
  const ours = multisigScript(2, keys);
  // scure reference shape: OP_2 <pk1> <pk2> OP_2 OP_CHECKMULTISIG
  assert.equal(bytesToHex(ours), "5221" + bytesToHex(keys[0]) + "21" + bytesToHex(keys[1]) + "52ae");
  const xonly = keys.map((k) => k.slice(1));
  const tr = multisigTrScript(1, xonly);
  assert.equal(bytesToHex(tr), "20" + bytesToHex(xonly[0]) + "ac" + "20" + bytesToHex(xonly[1]) + "ba" + "519c");
  // and the leaf tweaks to the same address scure's p2tr with that leaf makes
  const scureTr = p2tr(NUMS, { script: tr }, NETWORK);
  assert.equal(addressFromScript(p2trLeafScript(NUMS, tr), "mainnet"), scureTr.address);
});

test("P2A (BIP433) renders the fixed address", () => {
  const p2a = hexToBytes("51024e73");
  assert.equal(addressFromScript(p2a, "mainnet"), "bc1pfeessrawgf");
});

test("unknown scripts return null (caller shows script hex)", () => {
  assert.equal(addressFromScript(hexToBytes("6a0b68656c6c6f20776f726c64"), "mainnet"), null); // OP_RETURN
  assert.equal(addressFromScript(hexToBytes("00" + "14".padStart(2, "0")), "mainnet"), null); // truncated
});

test("bech32m word-level encode/decode matches @scure/base including >90 chars", () => {
  const payload = new Uint8Array(66).map((_, i) => (i * 41 + 7) & 0xff); // BIP352-sized
  const words = [0, ...toWords(payload)];
  const ours = bech32mEncode("sp", words);
  const theirs = bech32m.encode("sp", words, 1023);
  assert.equal(ours, theirs);
  assert.ok(ours.length > 90, "silent payment addresses exceed the BIP173 limit");
  const decoded = bech32mDecode(ours);
  assert.equal(decoded.prefix, "sp");
  assert.deepEqual(decoded.words, words);
  assert.deepEqual(Array.from(fromWords(decoded.words.slice(1))), Array.from(payload));
  // scure decodes the same string identically
  const scureDecoded = bech32m.decodeUnsafe(ours, 1023);
  assert.equal(scureDecoded.prefix, decoded.prefix);
  assert.deepEqual(scureDecoded.words, decoded.words);
  // bad checksum -> null (decodeUnsafe-style), not a throw
  const tampered = ours.slice(0, -2) + (ours.endsWith("q") ? "p" : "q");
  assert.equal(bech32mDecode(tampered), null);
});

test("bech32m encode refuses word values that are not 5-bit integers", () => {
  for (const [words, message] of [
    ["ab", /must be an array of integers/],
    [null, /must be an array of integers/],
    [[0, 32], /word values must be integers 0\.\.31/],
    [[0, -1], /word values must be integers 0\.\.31/],
    [[0, 1.5], /word values must be integers 0\.\.31/],
    [new Uint8Array([0, 255]), /word values must be integers 0\.\.31/],
  ]) assert.throws(() => bech32mEncode("sp", words), message);
  assert.equal(typeof bech32mEncode("sp", Uint8Array.from([0, 1, 2])), "string", "typed arrays of valid words still encode");
});

test("mnemonicToSeedSync refuses non-canonical phrase input", async () => {
  const { mnemonicToSeedSync } = await import("../src/js/bip39.js");
  const good = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
  assert.ok(mnemonicToSeedSync(good, "") instanceof Uint8Array);
  for (const bad of [null, 12, "", "abandon abandon", good.replaceAll(" ", "  "), good + "\n"]) {
    assert.throws(() => mnemonicToSeedSync(bad, ""), /Invalid mnemonic/);
  }
});

test("bech32m handles HRPs up to the BIP-173 limit of 83 characters (audit A1H-5)", () => {
  // The decode buffer was sized for the app's own short HRPs (16 bytes) and
  // rejected standard-conforming strings with longer ones. @scure/base is the
  // reference; both directions must agree with it.
  for (const hrp of ["a".repeat(17), "x".repeat(83)]) {
    const words = [0, 7, 20, 31];
    const reference = bech32m.encode(hrp, words, 1023);
    assert.equal(bech32mEncode(hrp, words), reference);
    const decoded = bech32mDecode(reference);
    assert.equal(decoded?.prefix, hrp);
    assert.deepEqual(decoded?.words, words);
  }
  // 84 characters exceeds the BIP-173 maximum: our side refuses it in both
  // directions rather than truncating the HRP. (@scure/base itself does not
  // police the limit, so the rejection is asserted on our codec only.)
  assert.throws(() => bech32mEncode("x".repeat(84), [0]), /bech32m encoding failed/);
  assert.equal(bech32mDecode(bech32m.encode("x".repeat(84), [0], 1023)), null);
});

// ── descriptorDerive: rust-miniscript through the WASM boundary ──────────────

test("descriptorDerive derives the app taproot multisig (sortedmulti_a)", () => {
  // Same keys and NUMS internal key as the msig-address-kinds vectors.
  const keys = [G_COMPRESSED, hexToBytes("02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"), hexToBytes("02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9")];
  const inner = (list) => list.map((k) => bytesToHex(k.slice(1))).join(",");
  const sorted = descriptorDerive(`tr(${bytesToHex(NUMS)},sortedmulti_a(2,${inner(keys)}))`, 0, "mainnet");
  assert.equal(sorted.address, "bc1pm5jn9xnjz3v9xm7jjw2yheajy92pps5fdazdpfnmvzfymu787hhs2vktyy");
  // sortedmulti_a ignores the written order; multi_a is defined by it.
  const reversed = [...keys].reverse();
  assert.equal(descriptorDerive(`tr(${bytesToHex(NUMS)},sortedmulti_a(2,${inner(reversed)}))`, 0, "mainnet").scriptHex, sorted.scriptHex);
  assert.notEqual(descriptorDerive(`tr(${bytesToHex(NUMS)},multi_a(2,${inner(reversed)}))`, 0, "mainnet").scriptHex, sorted.scriptHex);
});

test("descriptorDerive: xpub descriptors and raw-key descriptors agree", async () => {
  // The two paths to a multisig address must never drift: deriving the
  // branch descriptor's xpubs in the crate equals deriving the child keys
  // (hdkey.js, BIP32-vector-tested) and evaluating the raw-key descriptor.
  const { HDKey } = await import("../src/js/hdkey.js");
  const cosigners = [
    "[73c5da0a/48h/1h/0h/2h]tpubDFH9dgzveyD8zTbPUFuLrGmCydNvxehyNdUXKJAQN8x4aZ4j6UZqGfnqFrD4NqyaTVGKbvEW54tsvPTK2UoSbCC1PJY8iCNiwTL3RWZEheQ",
    "[b8688df1/48h/1h/0h/2h]tpubDEfobrrtptRTbKf4gysDhoabneABDTAcdj3Vbn4XwPsLE2pmqpizSPRG6zHsbAMuiSgWmWPsYCLHTKTPpyrGJ5rAoTpKoQNZcxodiPf2tSJ",
    "[3f635a63/48h/1h/0h/2h]tpubDFPtPArj4GzBEFHohegg1Xatrc1Fi9oSox5LzuSRX91miwQxuUrEpBxpvDRsmZYJKYFhgdK3UStsjC8JKXfUbMinjFqiEM4uNwzVaCaHpys",
  ];
  const branchDescriptor = `wsh(sortedmulti(2,${cosigners.map((c) => `${c}/0/*`).join(",")}))`;
  for (const index of [0, 1, 7]) {
    const fromXpubs = descriptorDerive(branchDescriptor, index, "testnet");
    const rawKeys = cosigners.map((c) => HDKey.fromExtendedKey(c.slice(c.indexOf("]") + 1), { private: 0x04358394, public: 0x043587cf }).derive(`m/0/${index}`).publicKey);
    const fromRawKeys = descriptorDerive(`wsh(sortedmulti(2,${rawKeys.map((k) => bytesToHex(k)).join(",")}))`, 0, "testnet");
    assert.equal(fromXpubs.address, fromRawKeys.address, `index ${index}`);
    assert.equal(fromXpubs.scriptHex, fromRawKeys.scriptHex, `index ${index}`);
    assert.deepEqual(fromXpubs.pubkeys, fromRawKeys.pubkeys, `index ${index}`);
    assert.match(fromXpubs.address, /^tb1q/);
  }
  // The Taproot flow (BIP87-style origins, x-only keys under the NUMS
  // internal key) agrees the same way, with sortedmulti_a doing the sort.
  const taprootDescriptor = `tr(${bytesToHex(NUMS)},sortedmulti_a(2,${cosigners.map((c) => `${c}/1/*`).join(",")}))`;
  for (const index of [0, 3]) {
    const fromXpubs = descriptorDerive(taprootDescriptor, index, "testnet");
    const rawKeys = cosigners.map((c) => HDKey.fromExtendedKey(c.slice(c.indexOf("]") + 1), { private: 0x04358394, public: 0x043587cf }).derive(`m/1/${index}`).publicKey);
    const fromRawKeys = descriptorDerive(`tr(${bytesToHex(NUMS)},sortedmulti_a(2,${rawKeys.map((k) => bytesToHex(k.slice(1))).join(",")}))`, 0, "testnet");
    assert.equal(fromXpubs.address, fromRawKeys.address, `taproot index ${index}`);
    assert.equal(fromXpubs.scriptHex, fromRawKeys.scriptHex, `taproot index ${index}`);
    assert.match(fromXpubs.address, /^tb1p/);
  }
});

test("descriptorDerive verifies a supplied #checksum and refuses multipath", () => {
  const body = `tr(${bytesToHex(NUMS)},sortedmulti_a(2,${bytesToHex(G_COMPRESSED.slice(1))},${bytesToHex(hexToBytes("02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5").slice(1))}))`;
  const good = descriptorDerive(body, 0, "mainnet");
  // rfjlk7yv is the BIP380 checksum of this exact body (the app's Le agrees).
  const checksummed = descriptorDerive(`${body}#rfjlk7yv`, 0, "mainnet");
  assert.equal(checksummed.scriptHex, good.scriptHex);
  assert.throws(() => descriptorDerive(`${body}#qqqqqqqq`, 0, "mainnet"), /Invalid output descriptor/);
  assert.throws(() => descriptorDerive("wpkh(xpub6BgBgsespWvERF3LHQu6CnqdvfEvtMcQjYrcRzx53QJjSxarj2afYWcLteoGVky7D3UKDP9QyrLprQ3VCECoY49yfdDEHGCtMMj92pReUsQ/<0;1>/*)", 0, "mainnet"), /Invalid output descriptor/);
  // The four picker networks all derive (issue #329): signet renders tb1p…
  // like testnet, regtest renders bcrt1p…; unknown names still fail.
  assert.match(descriptorDerive(body, 0, "signet").address, /^tb1p/);
  assert.match(descriptorDerive(body, 0, "regtest").address, /^bcrt1p/);
  assert.throws(() => descriptorDerive(body, 0, "mutinynet"), /Unknown Bitcoin network/);
});

test("descriptorDerive refuses hardened steps on public keys instead of trapping", async () => {
  // rust-miniscript escalates public keys with hardened steps to a panic,
  // which with panic=abort is an unrecoverable WASM trap; the facade rejects
  // them first, matching Bitcoin Core's acceptance rules.
  const XPUB = "xpub6BgBgsespWvERF3LHQu6CnqdvfEvtMcQjYrcRzx53QJjSxarj2afYWcLteoGVky7D3UKDP9QyrLprQ3VCECoY49yfdDEHGCtMMj92pReUsQ";
  for (const descriptor of [
    `wpkh(${XPUB}/0')`,
    `wpkh(${XPUB}/0h/*)`,
    `wpkh(${XPUB}/*h)`,
    `wpkh(${XPUB}/*')`,
    `wsh(sortedmulti(2,${XPUB}/0'/*,${XPUB}/*))`,
    `pk(${bytesToHex(G_COMPRESSED)}/0')`,
    `tr(${bytesToHex(G_COMPRESSED.slice(1))}/0h)`,
  ]) assert.throws(() => descriptorDerive(descriptor, 0, "mainnet"), /hardened/, descriptor);
  // The same xpub without hardened steps derives normally, including one
  // whose base58 body itself ends in <digit>h before the path separator.
  const XPUB_TAIL_4H = "xpub6DGDSTSv42ve3BBRALC4UVi3LdaoQjA9R2yV9RSDojTRKQTK5Jk73WKqm6v392eeF3Lxawf8gHiBpD5xBDx7HYvbkLoZ6e1Emu9fvW2M24h";
  assert.match(descriptorDerive(`wpkh(${XPUB}/0/*)`, 0, "mainnet").address, /^bc1q/);
  assert.match(descriptorDerive(`wpkh(${XPUB_TAIL_4H}/0/*)`, 0, "mainnet").address, /^bc1q/);
  // Private keys are exempt: their hardened steps are derived privately.
  const { HDKey } = await import("../src/js/hdkey.js");
  const root = HDKey.fromMasterSeed(new Uint8Array(32).fill(7));
  assert.match(descriptorDerive(`wpkh(${root.privateExtendedKey}/0'/*)`, 0, "mainnet").address, /^bc1q/);
});

// Contract: descriptorDerive takes a whole-number index from 0 to 2^31 - 1
// and refuses everything else before the WASM sees it. The WASM reads the
// index as a u32, so without the check 2^32 + 5 derived index 5 and 1.5
// derived index 1 (found by the mutation-testing pilot: every mutant of the
// check survived). Expected addresses: the published BIP84 vector for index 0,
// @scure/bip32 + @scure/btc-signer for the last non-hardened index.
test("descriptorDerive refuses indexes outside 0 to 2^31 - 1 instead of wrapping them", async () => {
  const { HDKey: ScureHDKey } = await import("@scure/bip32");
  const { mnemonicToSeedSync } = await import("@scure/bip39");
  const account = ScureHDKey.fromMasterSeed(mnemonicToSeedSync("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about")).derive("m/84'/0'/0'");
  const descriptor = `wpkh(${account.publicExtendedKey}/0/*)`;
  const expected = (index) => p2wpkh(account.deriveChild(0).deriveChild(index).publicKey, NETWORK).address;
  assert.equal(descriptorDerive(descriptor, 0, "mainnet").address, "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu");
  assert.equal(descriptorDerive(descriptor, 2 ** 31 - 1, "mainnet").address, expected(2 ** 31 - 1));
  for (const index of [2 ** 32 + 5, 2 ** 31, 1.5, -1, Number.NaN, Infinity, 2 ** 53, "5", null, undefined]) {
    assert.throws(() => descriptorDerive(descriptor, index, "mainnet"), /0 to 2,147,483,647/, String(index));
  }
});

const KEY_2G = "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
const KEY_3G = "02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9";
const OFF_CURVE = "eefdea4cdb677750a420fee807eacf21eb9898ae79b9768766e4faa04a2d4a34";

test("descriptorDerive lists the participant keys in the order of the descriptor", async () => {
  const keys = [KEY_3G, bytesToHex(G_COMPRESSED), KEY_2G];
  const joined = keys.join(",");
  for (const [name, descriptor] of [
    ["multi", `wsh(multi(2,${joined}))`],
    ["sortedmulti", `wsh(sortedmulti(2,${joined}))`],
  ]) {
    assert.deepEqual(descriptorDerive(descriptor, 0, "mainnet").pubkeys, keys, name);
  }
  assert.deepEqual(descriptorDerive(`wpkh(${KEY_2G})`, 0, "mainnet").pubkeys, [KEY_2G], "wpkh");

  const { HDKey: ScureHDKey } = await import("@scure/bip32");
  const root1 = ScureHDKey.fromMasterSeed(new Uint8Array(32).fill(21));
  const root2 = ScureHDKey.fromMasterSeed(new Uint8Array(32).fill(22));
  const account1 = root1.derive("m/48'/0'/0'/2'");
  const account2 = root2.derive("m/48'/0'/0'/2'");
  const derived1 = bytesToHex(account1.deriveChild(0).deriveChild(5).publicKey);
  const derived2 = bytesToHex(account2.deriveChild(0).deriveChild(5).publicKey);
  const accountDescriptor = (first, second) => `wsh(sortedmulti(2,${first}/0/*,${second}/0/*))`;

  // sortedmulti sorts the script, not the reported participant list.
  assert.deepEqual(
    descriptorDerive(accountDescriptor(account1.publicExtendedKey, account2.publicExtendedKey), 5, "mainnet").pubkeys,
    [derived1, derived2],
    "account keys keep descriptor order"
  );
  assert.deepEqual(
    descriptorDerive(accountDescriptor(account2.publicExtendedKey, account1.publicExtendedKey), 5, "mainnet").pubkeys,
    [derived2, derived1],
    "swapped account keys keep descriptor order"
  );
});

test("a hardened step on a raw public key is refused whatever the key starts with", () => {
  for (const prefix of ["02", "03", "04", "79", "ff"]) {
    const key = prefix + "11".repeat(31);
    for (const path of ["/0h", "/0'", "/1/2h"]) {
      const descriptor = `tr(${key}${path})`;
      assert.throws(() => descriptorDerive(descriptor, 0, "mainnet"), /hardened/, descriptor);
    }
  }
  assert.throws(
    () => descriptorDerive(`pk(${KEY_2G}/0h)`, 0, "mainnet"),
    /hardened/,
    "compressed raw key"
  );
  assert.throws(
    () => descriptorDerive(`pk(${bytesToHex(G_UNCOMPRESSED)}/0')`, 0, "mainnet"),
    /hardened/,
    "uncompressed raw key"
  );
});

test("the Taproot builders take an x-only key of exactly 32 bytes", () => {
  const xonly = G_COMPRESSED.slice(1);
  const leaf = hexToBytes("20" + bytesToHex(hexToBytes(KEY_2G).slice(1)) + "ac");
  const builders = [
    ["p2trKeyScript", (key) => p2trKeyScript(key)],
    ["p2trLeafScript", (key) => p2trLeafScript(key, leaf)],
  ];
  const badKeys = [
    ["0 bytes", new Uint8Array(0)],
    ["31 bytes", G_COMPRESSED.slice(0, 31)],
    ["33 bytes", G_COMPRESSED],
    ["64 bytes", G_UNCOMPRESSED.slice(1)],
  ];
  for (const [name, build] of builders) {
    for (const [label, key] of badKeys) {
      assert.throws(() => build(key), /must be 32 bytes/, `${name}: ${label}`);
    }
  }

  const keyScript = p2trKeyScript(xonly);
  const leafScript = p2trLeafScript(xonly, leaf);
  for (const [name, script] of [["key path", keyScript], ["leaf", leafScript]]) {
    assert.equal(script.length, 34, `${name} script length`);
    assert.equal(bytesToHex(script).slice(0, 4), "5120", `${name} script prefix`);
  }
  const reference = p2tr(xonly, { script: leaf }, NETWORK);
  assert.equal(bytesToHex(leafScript), bytesToHex(reference.script), "leaf script matches @scure/btc-signer");
});

test("every script builder refuses text, arrays and buffers in place of bytes", () => {
  const xonly = G_COMPRESSED.slice(1);
  const leaf = hexToBytes("20" + bytesToHex(xonly) + "ac");
  const script = hexToBytes("51");
  const cases = [
    ["p2pkhScript", (value) => p2pkhScript(value), G_COMPRESSED],
    ["p2wpkhScript", (value) => p2wpkhScript(value), G_COMPRESSED],
    ["p2shP2wpkhScript", (value) => p2shP2wpkhScript(value), G_COMPRESSED],
    ["p2trKeyScript", (value) => p2trKeyScript(value), xonly],
    ["p2shScript", (value) => p2shScript(value), script],
    ["p2wshScript", (value) => p2wshScript(value), script],
    ["p2trLeafScript wrong key", (value) => p2trLeafScript(value, leaf), xonly],
    ["p2trLeafScript wrong leaf", (value) => p2trLeafScript(xonly, value), leaf],
    ["multisigScript", (value) => multisigScript(1, [value]), G_COMPRESSED],
    ["multisigTrScript", (value) => multisigTrScript(1, [value]), xonly],
    ["addressFromScript", (value) => addressFromScript(value, "mainnet"), script],
  ];

  // Each case keeps valid byte content and changes only its representation.
  for (const [name, call, fitting] of cases) {
    const values = [
      ["hex text", bytesToHex(fitting)],
      ["plain array", Array.from(fitting)],
      ["ArrayBuffer", fitting.buffer],
      ["null", null],
      ["undefined", undefined],
    ];
    for (const [kind, value] of values) {
      assert.throws(() => call(value), /must be a Uint8Array/, `${name}: ${kind}`);
    }
  }
});

test("a point off the curve, a wrong key length or an impossible threshold throws instead of giving a script", () => {
  const off = hexToBytes("02" + OFF_CURVE);
  const x = hexToBytes(OFF_CURVE);
  const leaf = hexToBytes("20" + bytesToHex(G_COMPRESSED.slice(1)) + "ac");
  const invalidCases = [
    ["p2pkhScript", () => p2pkhScript(off), /Invalid/],
    ["p2wpkhScript", () => p2wpkhScript(off), /compressed/],
    ["p2shP2wpkhScript", () => p2shP2wpkhScript(off), /compressed/],
    ["multisigScript off-curve key", () => multisigScript(1, [off]), /Invalid/],
    ["p2trKeyScript", () => p2trKeyScript(x), /Invalid/],
    ["p2trLeafScript", () => p2trLeafScript(x, leaf), /Invalid/],
    ["multisigTrScript off-curve key", () => multisigTrScript(1, [x]), /Invalid/],
  ];
  for (const [name, call, pattern] of invalidCases) {
    assert.throws(call, pattern, name);
  }

  const thresholdCases = [
    ["multisigScript", (m, keys) => multisigScript(m, keys), [G_COMPRESSED, hexToBytes(KEY_2G)]],
    ["multisigTrScript", (m, keys) => multisigTrScript(m, keys), [G_COMPRESSED.slice(1), hexToBytes(KEY_2G).slice(1)]],
  ];
  for (const [name, call, validKeys] of thresholdCases) {
    assert.throws(() => call(0, validKeys), /Invalid/, `${name}: zero threshold`);
    assert.throws(() => call(validKeys.length + 1, validKeys), /Invalid/, `${name}: threshold above key count`);
    assert.throws(() => call(1, []), /Invalid/, `${name}: no keys`);
  }

  assert.throws(
    () => multisigScript(1, [G_COMPRESSED.slice(1)]),
    /must be 33 bytes/,
    "multisigScript rejects a 32-byte key"
  );
  assert.throws(
    () => multisigScript(1, [G_UNCOMPRESSED]),
    /must be 33 bytes/,
    "multisigScript rejects an uncompressed key"
  );
  assert.throws(
    () => multisigTrScript(1, [G_COMPRESSED]),
    /must be 32 bytes/,
    "multisigTrScript rejects a 33-byte key"
  );

  for (const [name, type] of [["p2wsh", "p2wsh"], ["undefined", undefined], ["uppercase P2TR", "P2TR"]]) {
    assert.throws(() => addressFor(type, G_COMPRESSED, "mainnet"), /Unknown script type/, name);
  }
});

test("base58check and coders match @scure/base", async () => {
  const { createBase58check, hex: scureHex, base64: scureBase64 } = await import("@scure/base");
  const { sha256 } = await import("../src/js/hashes.js");
  const scure58 = createBase58check(sha256);
  for (let i = 0; i < 8; i++) {
    const payload = new Uint8Array(21 + (i % 3) * 13).map((_, j) => (i * 91 + j * 7) & 0xff);
    const encoded = base58checkEncode(payload);
    assert.equal(encoded, scure58.encode(payload));
    assert.deepEqual(Array.from(base58checkDecode(encoded)), Array.from(payload));
    assert.equal(hex.encode(payload), scureHex.encode(payload));
    assert.deepEqual(Array.from(hex.decode(hex.encode(payload))), Array.from(payload));
    assert.equal(base64.encode(payload), scureBase64.encode(payload));
  }
  assert.throws(() => base58checkDecode("0OIl"));
  assert.throws(() => hex.decode("xyz"));
});

test("byte coders require Uint8Array input and hex decoding requires whole bytes of hexadecimal digits", () => {
  const numbers = [0xab, 0xcd, 0x01];
  const bytes = Uint8Array.from(numbers);

  assert.throws(() => hex.encode(numbers), Error, "hex.encode refuses a plain array");
  assert.equal(hex.encode(bytes), "abcd01", "hex.encode accepts the same numbers in a Uint8Array");

  assert.throws(() => base64.encode(numbers), Error, "base64.encode refuses a plain array");
  assert.equal(base64.encode(bytes), "q80B", "base64.encode accepts the same numbers in a Uint8Array");

  const payloadNumbers = Array.from({ length: 21 }, (_, index) => index);
  const payload = Uint8Array.from(payloadNumbers);
  assert.throws(() => base58checkEncode(payloadNumbers), Error, "base58checkEncode refuses a plain array");
  const encoded = base58checkEncode(payload);
  assert.equal(typeof encoded, "string", "base58checkEncode accepts the same numbers in a Uint8Array");

  const asciiNumbers = Array.from(encoded, (character) => character.charCodeAt(0));
  const asciiBytes = Uint8Array.from(asciiNumbers);
  assert.throws(() => base58checkDecodeBytes(asciiNumbers), Error, "base58checkDecodeBytes refuses a plain array");
  assert.deepEqual(base58checkDecodeBytes(asciiBytes), payload, "base58checkDecodeBytes accepts the same ASCII numbers in a Uint8Array");
  assert.deepEqual(asciiBytes, new Uint8Array(asciiNumbers), "base58checkDecodeBytes leaves accepted ASCII bytes unchanged");

  const refusedAsciiBytes = asciiBytes.slice();
  refusedAsciiBytes[refusedAsciiBytes.length - 1] = (encoded.endsWith("1") ? "2" : "1").charCodeAt(0);
  const refusedAsciiNumbers = Array.from(refusedAsciiBytes);
  assert.throws(() => base58checkDecodeBytes(refusedAsciiBytes), Error, "base58checkDecodeBytes refuses ASCII bytes with an invalid checksum");
  assert.deepEqual(refusedAsciiBytes, new Uint8Array(refusedAsciiNumbers), "base58checkDecodeBytes leaves refused ASCII bytes unchanged");

  assert.deepEqual(hex.decode("11"), new Uint8Array([0x11]), "hex.decode accepts a whole byte of hexadecimal digits");
  for (const text of ["zz11", "11zz", "1g", "abc", "a", " 11", "0x11"]) {
    assert.throws(() => hex.decode(text), Error, `hex.decode refuses ${JSON.stringify(text)}`);
  }
  assert.deepEqual(hex.decode(""), new Uint8Array(), "empty hexadecimal text gives no bytes");
  assert.deepEqual(hex.decode("AbCd"), new Uint8Array([0xab, 0xcd]), "mixed-case hexadecimal is accepted");
  assert.deepEqual(hex.decode("abcd"), new Uint8Array([0xab, 0xcd]), "lowercase hexadecimal is accepted");
});

test("bech32 word decoding requires zero spare bits and refuses an extra word that fills no byte", () => {
  // Spare bits left after converting 1, 2, 3, 4 and 5 bytes to 5-bit words.
  const spareBits = [2, 4, 1, 3, 0];
  for (let length = 1; length <= 5; length++) {
    const payload = new Uint8Array(length).fill(0xa5);
    const words = toWords(payload);
    const label = `${length}-byte payload`;
    assert.deepEqual(fromWords(words), payload, `${label}: unchanged words round-trip`);

    for (let value = 1; value < 2 ** spareBits[length - 1]; value++) {
      const changed = words.slice();
      changed[changed.length - 1] |= value;
      assert.throws(() => fromWords(changed), Error, `${label}: spare-bit value ${value} is refused`);
    }
  }

  // For 2 and 4 bytes, the extra word instead adds a valid whole zero byte.
  for (const length of [1, 3, 5]) {
    const payload = new Uint8Array(length).fill(0xa5);
    const words = toWords(payload);
    assert.deepEqual(fromWords(words), payload, `${length}-byte payload without an extra word is accepted`);
    assert.throws(() => fromWords(words.concat(0)), Error, `${length}-byte payload with an extra zero word is refused`);
  }
});

test("bech32m encoding requires a nonempty string prefix", () => {
  const words = [0, 1, 2];
  assert.equal(typeof bech32mEncode("sp", words), "string", "the string prefix sp is accepted with the same words");
  for (const prefix of [["sp"], 5, null, undefined, ""]) {
    assert.throws(() => bech32mEncode(prefix, words), Error, `prefix case ${String(prefix)} of type ${typeof prefix} is refused`);
  }
});

test("descriptorDerive wipes its UTF-8 descriptor copy", () => {
  const descriptor = "wpkh(xpub6BgBgsespWvERF3LHQu6CnqdvfEvtMcQjYrcRzx53QJjSxarj2afYWcLteoGVky7D3UKDP9QyrLprQ3VCECoY49yfdDEHGCtMMj92pReUsQ/0/*)";
  const original = TextEncoder.prototype.encode;
  let captured = null;
  TextEncoder.prototype.encode = function (value) {
    captured = original.call(this, value);
    return captured;
  };
  try {
    descriptorDerive(descriptor, 0, "mainnet");
    assert.ok(captured, "the descriptor was encoded");
    assert.ok(captured.every((byte) => byte === 0), "the descriptor copy is wiped after derivation");
  } finally {
    TextEncoder.prototype.encode = original;
  }
});

const settled = () => new Promise((resolve) => setImmediate(resolve));
const wasmMemoryContains = (bytes) => Buffer.from(heap().buffer).indexOf(Buffer.from(bytes)) !== -1;
const checkMemoryScanner = (bytes) => withInput(bytes, () => {
  assert.ok(wasmMemoryContains(bytes), "positive control: the scanner must see the test bytes");
});

test("descriptorDerive wipes the xprv keys rust-miniscript parsed", async () => {
  const { HDKey } = await import("@scure/bip32");
  const root = HDKey.fromMasterSeed(new Uint8Array(32).fill(7));
  const xprv = root.privateExtendedKey;
  checkMemoryScanner(root.privateKey);
  assert.match(descriptorDerive(`wpkh(${xprv}/0/*)`, 0, "mainnet").address, /^bc1q/);
  await settled();
  assert.equal(wasmMemoryContains(root.privateKey), false, "the parsed xprv private key survived in WASM linear memory");
});

test("descriptorDerive wipes its descriptor copy when sortedmulti_a is refused", async () => {
  const { HDKey } = await import("@scure/bip32");
  const xprv = HDKey.fromMasterSeed(new Uint8Array(32).fill(11)).privateExtendedKey;
  // Large enough that the copy gets its own heap block; the marker sits in
  // its interior, past allocator bookkeeping.
  const marker = "ZLAT9MARKER" + "q".repeat(52);
  const descriptor = `tr(${xprv}${marker.repeat(100)},sortedmulti_a(2,${bytesToHex(G_COMPRESSED)},zzzz))`;
  assert.throws(() => descriptorDerive(descriptor, 0, "mainnet"), /Invalid output descriptor/);
  await settled();
  const copied = new TextEncoder().encode(marker);
  assert.equal(wasmMemoryContains(copied), false, "the descriptor copy carrying the xprv survived in WASM linear memory");
});

// Contract: accepted private descriptors keep their independently computed
// scripts; rejected descriptors still fail, and neither path leaves the
// parsed keys or rewritten private text in module memory after stack scrub.
for (const count of [2, 12]) {
  test(`descriptorDerive wipes every parsed key in a ${count}-key descriptor`, async () => {
    const { HDKey } = await import("@scure/bip32");
    const roots = Array.from({ length: count }, (_, i) => HDKey.fromMasterSeed(new Uint8Array(32).fill(80 + i)));
    for (const key of roots) checkMemoryScanner(key.privateKey);
    const descriptor = `wsh(multi(2,${roots.map((key) => key.privateExtendedKey).join(",")}))`;
    const expected = p2wsh(p2ms(2, roots.map((key) => key.publicKey)), NETWORK);
    assert.equal(descriptorDerive(descriptor, 0, "mainnet").scriptHex, bytesToHex(expected.script));
    await settled();
    for (const key of roots) {
      assert.equal(wasmMemoryContains(key.privateKey), false, "a parsed multisig private key survived in WASM linear memory");
    }
  });
}

test("descriptorDerive wipes parsed keys when a later key is invalid", async () => {
  const { HDKey } = await import("@scure/bip32");
  const root = HDKey.fromMasterSeed(new Uint8Array(32).fill(101));
  checkMemoryScanner(root.privateKey);
  assert.throws(() => descriptorDerive(`wsh(multi(2,${root.privateExtendedKey},invalid))`, 0, "mainnet"), /Invalid output descriptor/);
  await settled();
  assert.equal(wasmMemoryContains(root.privateKey), false, "a private key parsed before refusal survived in WASM linear memory");
});

for (const encoding of ["xprv", "WIF"]) {
  test(`descriptorDerive wipes private text after a sortedmulti_a ${encoding} rewrite`, async () => {
    const { HDKey } = await import("@scure/bip32");
    const roots = Array.from({ length: 3 }, (_, i) => HDKey.fromMasterSeed(new Uint8Array(32).fill(120 + i)));
    const secrets = roots.map((key) => encoding === "xprv" ? key.privateExtendedKey : WIF().encode(key.privateKey));
    const markers = secrets.map((secret) => new TextEncoder().encode(secret.slice(16, 48)));
    for (const marker of markers) checkMemoryScanner(marker);
    const pubkeys = roots.slice(0, 2).map((key) => key.publicKey.slice(1)).sort((a, b) => Buffer.compare(a, b));
    const leaf = p2tr_ms(1, pubkeys);
    const sibling = { script: Uint8Array.from([32, ...roots[2].publicKey.slice(1), 0xac]) };
    const expected = p2tr(NUMS, [leaf, sibling], NETWORK);
    // The untouched sibling shifts when the first leaf shrinks or grows.
    const descriptor = `tr(${bytesToHex(NUMS)},{sortedmulti_a(1,${secrets.slice(0, 2).join(",")}),pk(${secrets[2]})})`;
    assert.equal(descriptorDerive(descriptor, 0, "mainnet").address, expected.address);
    await settled();
    for (const marker of markers) {
      assert.equal(wasmMemoryContains(marker), false, "rewritten private text survived in WASM linear memory");
    }
  });
}

for (const [i, kind] of ["WIF", "hardened xprv", "multipath refusal", "secret conversion refusal"].entries()) {
  test(`descriptorDerive erases parsed secrets on ${kind}`, async () => {
    const { HDKey } = await import("@scure/bip32");
    const root = HDKey.fromMasterSeed(new Uint8Array(32).fill(151 + i));
    checkMemoryScanner(root.privateKey);
    if (kind === "WIF") {
      assert.equal(descriptorDerive(`wpkh(${WIF().encode(root.privateKey)})`, 0, "mainnet").address, p2wpkh(root.publicKey, NETWORK).address);
    } else if (kind === "hardened xprv") {
      const child = root.derive("m/0'/0");
      assert.equal(descriptorDerive(`wpkh(${root.privateExtendedKey}/0'/*)`, 0, "mainnet").address, p2wpkh(child.publicKey, NETWORK).address);
    } else {
      const path = kind === "multipath refusal" ? "<0;1>/*" : "<0h;1h>/*";
      assert.throws(() => descriptorDerive(`wpkh(${root.privateExtendedKey}/${path})`, 0, "mainnet"), /Invalid output descriptor/);
    }
    await settled();
    assert.equal(wasmMemoryContains(root.privateKey), false, "the parsed private key survived in WASM linear memory");
  });
}
