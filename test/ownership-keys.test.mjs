// Ownership indexing for single (non-HD) session keys and the small
// normalize/label helpers in ownership.js. indexSingleKey is what lets the
// transaction inspectors recognize a wallet derived from a pasted private
// key; a regression there mislabels owned outputs as external (or worse,
// external as ours). Expected addresses are published values for the
// private key 1 (BIP173's own example among them).
// Run with `npm test`.
import { test } from "node:test";
import assert from "node:assert/strict";
import { HDKey } from "@scure/bip32";
import { mnemonicToSeedSync } from "@scure/bip39";
import { p2pkh, p2sh, p2tr, p2wpkh, TEST_NETWORK } from "@scure/btc-signer";
import { indexSingleKey, indexHdKey, matchOwnership, normalizeAddress, pathLabel, addressFromPubkey } from "../src/js/ownership.js";
import { secp256k1 } from "../src/js/secp256k1.js";
import { HDKey as WasmHDKey } from "../src/js/hdkey.js";

// Fixed public material: the private key 1. Nothing here is secret.
const KEY1 = new Uint8Array(32);
KEY1[31] = 1;

const KEY1_MAINNET = {
  p2pkh: "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH",
  "p2sh-p2wpkh": "3JvL6Ymt8MVWiCNHC7oWU6nLeHNJKLZGLN",
  p2wpkh: "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
  p2tr: "bc1pmfr3p9j00pfxjh0zmgp99y8zftmd3s5pmedqhyptwy6lm87hf5sspknck9",
  p2pkhUncompressed: "1EHNa6Q4Jz2uvNExL497mE43ikXhwF6kZm",
};
const KEY1_TESTNET_P2WPKH = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx";
// hash160 of the compressed generator point, from BIP143's own example.
const KEY1_P2WPKH_SCRIPT = "0014751e76e8199196d454941c45d1b3a323f1433bd6";

test("indexSingleKey covers every script type plus the uncompressed legacy form", () => {
  const map = indexSingleKey(KEY1, "mainnet", secp256k1.getPublicKey);
  // Four compressed-key records plus the uncompressed p2pkh record, each
  // remembered under both its address and its raw script hex.
  assert.equal(map.size, 10);
  for (const [script, address] of Object.entries(KEY1_MAINNET)) {
    const hit = matchOwnership(map, address);
    assert.equal(hit.state, "ours", `${script} address must be recognized`);
    assert.equal(hit.scriptType, script === "p2pkhUncompressed" ? "p2pkh" : script);
    assert.equal(hit.role, "key");
    assert.equal(hit.index, null);
    assert.equal(hit.path, script === "p2pkhUncompressed" ? "session key (uncompressed)" : "session key");
  }
  const segwit = matchOwnership(map, KEY1_MAINNET.p2wpkh);
  assert.equal(segwit.bip, "bip84");
  assert.equal(segwit.scriptHex, KEY1_P2WPKH_SCRIPT);
});

test("indexSingleKey indexes testnet scripts under testnet addresses", () => {
  const map = indexSingleKey(KEY1, "testnet", secp256k1.getPublicKey);
  assert.equal(matchOwnership(map, KEY1_TESTNET_P2WPKH).state, "ours");
  assert.equal(matchOwnership(map, KEY1_MAINNET.p2wpkh).state, "external", "mainnet form is not in a testnet index");
});

test("indexSingleKey refuses to index nothing", () => {
  assert.equal(indexSingleKey(null, "mainnet", secp256k1.getPublicKey).size, 0);
  assert.equal(indexSingleKey(KEY1, "mainnet", undefined).size, 0);
});

test("matchOwnership recognizes outputs by raw script, not just address strings", () => {
  const map = indexSingleKey(KEY1, "mainnet", secp256k1.getPublicKey);
  const byBytes = matchOwnership(map, Buffer.from(KEY1_P2WPKH_SCRIPT, "hex"));
  assert.equal(byBytes.state, "ours");
  assert.equal(byBytes.scriptType, "p2wpkh");
  const byText = matchOwnership(map, `  script ${KEY1_P2WPKH_SCRIPT.slice(0, 8)} ${KEY1_P2WPKH_SCRIPT.slice(8)}  `);
  assert.equal(byText.state, "ours", "the script form tolerates whitespace");
  const upper = matchOwnership(map, KEY1_MAINNET.p2wpkh.toUpperCase());
  assert.equal(upper.state, "ours", "bech32 case is normalized");
});

test("matchOwnership reports the empty, no-session, and external states", () => {
  assert.equal(matchOwnership(new Map(), KEY1_MAINNET.p2wpkh).state, "no-session");
  assert.equal(matchOwnership(null, KEY1_MAINNET.p2wpkh).state, "no-session");
  const map = indexSingleKey(KEY1, "mainnet", secp256k1.getPublicKey);
  assert.equal(matchOwnership(map, "   ").state, "empty");
  const miss = matchOwnership(map, "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh");
  assert.equal(miss.state, "external");
  assert.equal(miss.searched, map.size);
});

test("normalizeAddress lowercases bech32 but never base58", () => {
  assert.equal(normalizeAddress("  BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4 "), "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4");
  assert.equal(normalizeAddress(KEY1_MAINNET.p2pkh), KEY1_MAINNET.p2pkh, "base58 is case-sensitive");
  // Mixed-case bech32 is invalid; it is returned as-is so it simply never matches.
  assert.equal(normalizeAddress("bC1Qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"), "bC1Qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4");
  assert.equal(normalizeAddress(""), "");
  assert.equal(normalizeAddress(null), "");
});

test("pathLabel renders hardened suffixes and rejects non-arrays", () => {
  assert.equal(pathLabel([0x8000002c, 0x80000000, 0x80000005, 1, 7]), "44h/0h/5h/1/7");
  assert.equal(pathLabel([0]), "0");
  assert.equal(pathLabel([]), "");
  assert.equal(pathLabel("m/44'/0'/0'"), "");
  assert.equal(pathLabel(null), "");
});

test("indexHdKey indexes every test chain under BIP44 coin type 1", () => {
  // Expected addresses come from @scure/btc-signer, not from the code under
  // test: signet and testnet share the tb1 HRP, regtest uses bcrt1.
  const seed = mnemonicToSeedSync("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about", "");
  const account = HDKey.fromMasterSeed(seed).derive("m/84'/1'/0'");
  const pubkey = account.deriveChild(0).deriveChild(0).publicKey;
  const expected = {
    signet: p2wpkh(pubkey, TEST_NETWORK).address,
    regtest: p2wpkh(pubkey, { ...TEST_NETWORK, bech32: "bcrt" }).address,
  };
  assert.notEqual(expected.signet, expected.regtest);
  for (const network of ["signet", "regtest"]) {
    const other = network === "signet" ? expected.regtest : expected.signet;
    const map = indexHdKey(WasmHDKey.fromMasterSeed(seed), network, { gap: 1, accounts: 1 });
    const hit = matchOwnership(map, expected[network]);
    assert.equal(hit.state, "ours", `${network} receive 0 must be indexed as ours`);
    assert.equal(hit.path, "m/84h/1h/0h/0/0", `${network} must derive under coin type 1`);
    assert.equal(matchOwnership(map, other).state, "external", `${network} must not index the other test chain's address`);
  }
});

// ---------------------------------------------------------------------------
// Imported account keys (depth != 0): the path below the key names no
// purpose, so the scan takes the address family from the key itself. A known
// family (a z/v or y/u SLIP-132 private key) scans that one address type;
// anything else fails closed to all four types, every record marked
// familyUnknown, so the inspector can demand independent evidence of the
// address type before painting an output green. Expected addresses come from
// @scure/btc-signer, not from the code under test.
const ACCOUNT_SEED = mnemonicToSeedSync("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about", "");
const ACCOUNT_SCURE = HDKey.fromMasterSeed(ACCOUNT_SEED).derive("m/84'/0'/0'");
const accountAddresses = (chain, index) => {
  const pubkey = ACCOUNT_SCURE.deriveChild(chain).deriveChild(index).publicKey;
  return {
    p2pkh: p2pkh(pubkey).address,
    "p2sh-p2wpkh": p2sh(p2wpkh(pubkey)).address,
    p2wpkh: p2wpkh(pubkey).address,
    p2tr: p2tr(pubkey.slice(1)).address,
  };
};
const wasmAccount = () => WasmHDKey.fromMasterSeed(ACCOUNT_SEED).derive("m/84'/0'/0'");

test("indexHdKey below the master with a known family scans that one address type", () => {
  const map = indexHdKey(wasmAccount(), "mainnet", { family: "p2wpkh", gap: 10 });
  assert.equal(map.size, 40, "one type, two branches, ten indices, remembered by address and by script");
  for (const [chain, index] of [[0, 0], [1, 5]]) {
    const expected = accountAddresses(chain, index);
    const hit = matchOwnership(map, expected.p2wpkh);
    assert.equal(hit.state, "ours", `the Native SegWit form of ${chain}/${index} is owned`);
    assert.equal(hit.scriptType, "p2wpkh");
    assert.equal(hit.path, `m/${chain}/${index}`);
    assert.equal(hit.familyUnknown, undefined);
    for (const scriptType of ["p2pkh", "p2sh-p2wpkh", "p2tr"]) {
      assert.equal(matchOwnership(map, expected[scriptType]).state, "external",
        `the ${scriptType} form of ${chain}/${index} is not scanned under a p2wpkh family`);
    }
  }
  for (const meta of map.values()) assert.equal(meta.familyUnknown, undefined);
});

test("indexHdKey below the master with no known family scans all four types, each marked familyUnknown", () => {
  for (const options of [{ gap: 10 }, { gap: 10, family: "nonsense" }]) {
    const map = indexHdKey(wasmAccount(), "mainnet", options);
    for (const [chain, index] of [[0, 0], [1, 5]]) {
      const expected = accountAddresses(chain, index);
      for (const [scriptType, address] of Object.entries(expected)) {
        const hit = matchOwnership(map, address);
        assert.equal(hit.state, "ours", `the ${scriptType} form of ${chain}/${index} is owned`);
        assert.equal(hit.scriptType, scriptType);
        assert.equal(hit.familyUnknown, true, "an unknown family marks every record");
      }
    }
    for (const meta of map.values()) assert.equal(meta.familyUnknown, true);
  }
});

test("a match names its standard, its address and its chain", () => {
  const map = indexSingleKey(KEY1, "mainnet", secp256k1.getPublicKey);
  const rows = [
    ["p2pkh", "bip44"],
    ["p2sh-p2wpkh", "bip49"],
    ["p2wpkh", "bip84"],
    ["p2tr", "bip86"],
    ["p2pkhUncompressed", "bip44"],
  ];
  for (const [name, bip] of rows) {
    const address = KEY1_MAINNET[name];
    const hit = matchOwnership(map, address);
    assert.equal(hit.bip, bip, name);
    assert.equal(hit.address, address, name);
    assert.equal(hit.role, "key", name);
    assert.equal(hit.chain, "key", name);
  }
});

test("records below an account key say receive or change, and their path from that key", () => {
  const rows = [
    [0, 2, "receive"],
    [1, 0, "change"],
  ];
  for (const options of [{ family: "p2wpkh", gap: 3 }, { gap: 3 }]) {
    const map = indexHdKey(wasmAccount(), "mainnet", options);
    for (const [chain, index, role] of rows) {
      const label = `${options.family ?? "all"} ${chain}/${index}`;
      const hit = matchOwnership(map, accountAddresses(chain, index).p2wpkh);
      assert.equal(hit.role, role, label);
      assert.equal(hit.chain, role, label);
      assert.equal(hit.index, index, label);
      assert.equal(hit.account, null, label);
      assert.equal(hit.path, `m/${chain}/${index}`, label);
    }
  }
  const map = indexHdKey(WasmHDKey.fromMasterSeed(ACCOUNT_SEED), "mainnet", { gap: 3, accounts: 1 });
  for (const [chain, index, role] of rows) {
    const label = `master ${chain}/${index}`;
    const hit = matchOwnership(map, accountAddresses(chain, index).p2wpkh);
    assert.equal(hit.role, role, label);
    assert.equal(hit.chain, role, label);
    assert.equal(hit.index, index, label);
    assert.equal(hit.account, 0, label);
    assert.equal(hit.path, `m/84h/0h/0h/${chain}/${index}`, label);
  }
});

test("without a network the coin type is Bitcoin's, and without a key nothing is listed", () => {
  const pubkey = HDKey.fromMasterSeed(ACCOUNT_SEED).derive("m/84'/0'/0'").deriveChild(0).deriveChild(0).publicKey;
  for (const network of [undefined, null]) {
    const label = `network ${String(network)}`;
    const map = indexHdKey(WasmHDKey.fromMasterSeed(ACCOUNT_SEED), network, { gap: 1, accounts: 1 });
    const hit = matchOwnership(map, p2wpkh(pubkey).script);
    assert.equal(hit.state, "ours", label);
    assert.equal(hit.path, "m/84h/0h/0h/0/0", label);
    assert.equal(hit.address, "", label);
  }
  assert.equal(indexHdKey(null, "mainnet").size, 0, "no key");
});

test("text that only looks like a script is external", () => {
  const map = indexSingleKey(KEY1, "mainnet", secp256k1.getPublicKey);
  const rows = [
    `garbage${KEY1_P2WPKH_SCRIPT}`,
    `scripts ${KEY1_P2WPKH_SCRIPT}`,
    `script ${KEY1_P2WPKH_SCRIPT.slice(0, -2)}`,
  ];
  for (const text of rows) {
    assert.deepEqual(matchOwnership(map, text), { state: "external", searched: map.size }, text);
  }
  assert.deepEqual(matchOwnership(map, new Uint8Array(22)), { state: "external", searched: map.size }, "new Uint8Array(22)");
});

test("a key of the wrong size has no address", () => {
  assert.equal(addressFromPubkey("p2wpkh", new Uint8Array(5), "mainnet"), null, "wrong size");
  assert.equal(addressFromPubkey("p2wpkh", secp256k1.getPublicKey(KEY1, true), "nonsense"), null, "unknown network");
  assert.equal(addressFromPubkey("p2wpkh", secp256k1.getPublicKey(KEY1, true), "mainnet"), KEY1_MAINNET.p2wpkh, "valid key");
});

test("indexHdKey at the master ignores the family option and marks nothing", () => {
  const masterPub = (purpose) => HDKey.fromMasterSeed(ACCOUNT_SEED).derive(`m/${purpose}'/0'/0'`).deriveChild(0).deriveChild(0).publicKey;
  const expected = {
    p2pkh: p2pkh(masterPub(44)).address,
    "p2sh-p2wpkh": p2sh(p2wpkh(masterPub(49))).address,
    p2wpkh: p2wpkh(masterPub(84)).address,
    p2tr: p2tr(masterPub(86).slice(1)).address,
  };
  for (const options of [{ gap: 1, accounts: 1 }, { gap: 1, accounts: 1, family: "p2wpkh" }]) {
    const map = indexHdKey(WasmHDKey.fromMasterSeed(ACCOUNT_SEED), "mainnet", options);
    for (const [scriptType, address] of Object.entries(expected)) {
      const hit = matchOwnership(map, address);
      assert.equal(hit.state, "ours", `${scriptType} of account 0 receive 0 is owned`);
      assert.equal(hit.scriptType, scriptType, "the family option must not narrow a master scan");
      assert.equal(hit.familyUnknown, undefined);
    }
    for (const meta of map.values()) assert.equal(meta.familyUnknown, undefined);
  }
});
