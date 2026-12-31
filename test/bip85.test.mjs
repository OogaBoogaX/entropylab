// Official BIP-85 test vectors (bitcoin/bips bip-0085.mediawiki) plus the
// English 15/21-word lengths the BIP table allows but does not vector.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { HDKey } from "@scure/bip32";
import { entropyToMnemonic, validateMnemonic } from "@scure/bip39";
import { wordlist as bip39English } from "@scure/bip39/wordlists/english.js";
import { hex as hexCoder } from "@scure/base";
import {
  BIP85_APPS,
  BIP85_HMAC_KEY,
  BIP85_PURPOSE,
  INDEX_MAX,
  RFC1924_ALPHABET,
  SECP256K1_ORDER,
  assertValidSecp256k1Secret,
  bip85Path,
  bip85SecretLength,
  deriveApplication,
  deriveBip39,
  deriveBip85Entropy,
  deriveHex,
  derivePwdBase64,
  derivePwdBase85,
  deriveWif,
  deriveXprv,
  encodeRfc1924Base85,
  encodeWifCompressed,
  encodeXprv,
  hardenedPath,
  isValidSecp256k1Secret,
  parseChildIndex,
  truncateEntropy,
  wipeBip85Result,
  wipeBytes
} from "../src/js/bip85.js";

const MASTER = "xprv9s21ZrQH143K2LBWUUQRFXhucrQqBpKdRRxNVq2zBqsx8HVqFk2uYo8kmbaLLHRdqtQpUm98uKfu3vca1LqdGhUtyoFnCNkfmXRyPXLjbKb";
const repoRoot = dirname(dirname(fileURLToPath(import.meta.url)));
const root = HDKey.fromExtendedKey(MASTER);

test("path builder is fully hardened from purpose 83696968'", () => {
  assert.equal(hardenedPath([BIP85_PURPOSE, 0, 0]), "m/83696968'/0'/0'");
  assert.equal(bip85Path(BIP85_APPS.BIP39, 0, 12, 0), "m/83696968'/39'/0'/12'/0'");
  assert.equal(bip85Path(BIP85_APPS.WIF, 0), "m/83696968'/2'/0'");
  assert.equal(bip85Path(BIP85_APPS.XPRV, 0), "m/83696968'/32'/0'");
  assert.equal(bip85Path(BIP85_APPS.HEX, 64, 0), "m/83696968'/128169'/64'/0'");
  assert.equal(bip85Path(BIP85_APPS.PWD_BASE64, 21, 0), "m/83696968'/707764'/21'/0'");
  assert.equal(bip85Path(BIP85_APPS.PWD_BASE85, 12, 0), "m/83696968'/707785'/12'/0'");
});

test("HMAC-SHA512 test case 1 (m/83696968'/0'/0')", () => {
  let entropy = deriveBip85Entropy(root, "m/83696968'/0'/0'");
  assert.equal(hexCoder.encode(entropy), "efecfbccffea313214232d29e71563d941229afb4338c21f9517c41aaa0d16f00b83d2a09ef747e7a64e8e2bd5a14869e693da66ce94ac2da570ab7ee48618f7");
  assert.equal(BIP85_HMAC_KEY, "bip-entropy-from-k");
});

test("HMAC-SHA512 test case 2 (m/83696968'/0'/1')", () => {
  let entropy = deriveBip85Entropy(root, "m/83696968'/0'/1'");
  assert.equal(hexCoder.encode(entropy), "70c6e3e8ebee8dc4c0dbba66076819bb8c09672527c4277ca8729532ad711872218f826919f6b67218adde99018a6df9095ab2b58d803b5b93ec9802085a690e");
});

test("truncateEntropy keeps the leftmost (most significant) bytes", () => {
  let digest = deriveBip85Entropy(root, "m/83696968'/0'/0'");
  assert.equal(hexCoder.encode(truncateEntropy(digest, 16)), "efecfbccffea313214232d29e71563d9");
  assert.equal(hexCoder.encode(truncateEntropy(digest, 32)), "efecfbccffea313214232d29e71563d941229afb4338c21f9517c41aaa0d16f0");
  assert.equal(hexCoder.encode(truncateEntropy(digest, 64)), hexCoder.encode(digest));
});

test("BIP39 English 12 words", () => {
  let derived = deriveBip39(root, { words: 12, index: 0 });
  assert.equal(derived.path, "m/83696968'/39'/0'/12'/0'");
  assert.equal(derived.entropyHex, "6250b68daf746d12a24d58b4787a714b");
  assert.equal(derived.secret, "girl mad pet galaxy egg matter matrix prison refuse sense ordinary nose");
});

test("BIP39 English 18 words", () => {
  let derived = deriveBip39(root, { words: 18, index: 0 });
  assert.equal(derived.path, "m/83696968'/39'/0'/18'/0'");
  assert.equal(derived.entropyHex, "938033ed8b12698449d4bbca3c853c66b293ea1b1ce9d9dc");
  assert.equal(derived.secret, "near account window bike charge season chef number sketch tomorrow excuse sniff circle vital hockey outdoor supply token");
});

test("BIP39 English 24 words", () => {
  let derived = deriveBip39(root, { words: 24, index: 0 });
  assert.equal(derived.path, "m/83696968'/39'/0'/24'/0'");
  assert.equal(derived.entropyHex, "ae131e2312cdc61331542efe0d1077bac5ea803adf24b313a4f0e48e9c51f37f");
  assert.equal(derived.secret, "puppy ocean match cereal symbol another shed magic wrap hammer bulb intact gadget divorce twin tonight reason outdoor destroy simple truth cigar social volcano");
});

test("BIP39 English 15 and 21 words are valid checksummed phrases", () => {
  for (const words of [15, 21]) {
    let derived = deriveBip39(root, { words, index: 0 });
    assert.equal(derived.entropy.length, words === 15 ? 20 : 28);
    assert.equal(derived.secret.split(/\s+/).length, words);
    assert.equal(validateMnemonic(derived.secret, bip39English), true, `${words} words`);
    assert.equal(derived.path, `m/83696968'/39'/0'/${words}'/0'`);
  }
});

test("HD-seed WIF (compressed mainnet)", () => {
  let derived = deriveWif(root, { index: 0 });
  assert.equal(derived.path, "m/83696968'/2'/0'");
  assert.equal(derived.entropyHex, "7040bb53104f27367f317558e78a994ada7296c6fde36a364e5baf206e502bb1");
  assert.equal(derived.secret, "Kzyv4uF39d4Jrw2W7UryTHwZr1zQVNk4dAFyqE6BuMrMh1Za7uhp");
  assert.equal(encodeWifCompressed(derived.entropy, false), derived.secret);
});

test("XPRV reverses the BIP32 HMAC split and forces depth 0", () => {
  let derived = deriveXprv(root, { index: 0 });
  assert.equal(derived.path, "m/83696968'/32'/0'");
  assert.equal(derived.entropyHex, "ead0b33988a616cf6a497f1c169d9e92562604e38305ccd3fc96f2252c177682");
  assert.equal(derived.secret, "xprv9s21ZrQH143K2srSbCSg4m4kLvPMzcWydgmKEnMmoZUurYuBuYG46c6P71UGXMzmriLzCCBvKQWBUv3vPB3m1SATMhp3uEjXHJ42jFg7myX");
  let child = HDKey.fromExtendedKey(derived.secret);
  assert.equal(child.depth, 0);
  assert.equal(child.index, 0);
  assert.equal(child.parentFingerprint, 0);
  assert.equal(hexCoder.encode(child.privateKey), derived.entropyHex);
});

test("HEX 64 bytes keeps the full HMAC (leftmost 64)", () => {
  let derived = deriveHex(root, { numBytes: 64, index: 0 });
  assert.equal(derived.path, "m/83696968'/128169'/64'/0'");
  assert.equal(derived.entropyHex, "492db4698cf3b73a5a24998aa3e9d7fa96275d85724a91e71aa2d645442f878555d078fd1f1f67e368976f04137b1f7a0d19232136ca50c44614af72b5582a5c");
  assert.equal(derived.secret, derived.entropyHex);
});

test("PWD BASE64 21 characters", () => {
  let derived = derivePwdBase64(root, { length: 21, index: 0 });
  assert.equal(derived.path, "m/83696968'/707764'/21'/0'");
  assert.equal(derived.entropyHex, "74a2e87a9ba0cdd549bdd2f9ea880d554c6c355b08ed25088cfa88f3f1c4f74632b652fd4a8f5fda43074c6f6964a3753b08bb5210c8f5e75c07a4c2a20bf6e9");
  assert.equal(derived.secret, "dKLoepugzdVJvdL56ogNV");
  assert.equal(derived.secret.length, 21);
  assert.doesNotMatch(derived.secret, /=/);
});

test("PWD BASE85 12 characters uses RFC1924", () => {
  assert.equal(RFC1924_ALPHABET.length, 85);
  let derived = derivePwdBase85(root, { length: 12, index: 0 });
  assert.equal(derived.path, "m/83696968'/707785'/12'/0'");
  assert.equal(derived.entropyHex, "f7cfe56f63dca2490f65fcbf9ee63dcd85d18f751b6b5e1c1b8733af6459c904a75e82b4a22efff9b9e69de2144b293aa8714319a054b6cb55826a8e51425209");
  assert.equal(derived.secret, "_s`{TW89)i4`");
  assert.equal(encodeRfc1924Base85(derived.entropy).slice(0, 12), derived.secret);
});

test("deriveApplication dispatches the six v1 apps", () => {
  assert.equal(deriveApplication(root, { app: "bip39", words: 12 }).secret.split(" ").length, 12);
  assert.equal(deriveApplication(root, { app: "wif" }).secret.startsWith("K") || deriveApplication(root, { app: "wif" }).secret.startsWith("L"), true);
  assert.match(deriveApplication(root, { app: "xprv" }).secret, /^xprv/);
  assert.equal(deriveApplication(root, { app: "hex", numBytes: 32 }).secret.length, 64);
  assert.equal(deriveApplication(root, { app: "pwd-base64", length: 21 }).secret.length, 21);
  assert.equal(deriveApplication(root, { app: "pwd-base85", length: 12 }).secret.length, 12);
});

test("invalid secp256k1 secrets hard-fail", () => {
  assert.equal(isValidSecp256k1Secret(new Uint8Array(32)), false);
  let n = new Uint8Array(32);
  for (let i = 0; i < 32; i++) n[i] = Number((SECP256K1_ORDER >> BigInt((31 - i) * 8)) & 0xffn);
  assert.equal(isValidSecp256k1Secret(n), false);
  assert.throws(() => assertValidSecp256k1Secret(n), /increment the index/);
  assert.throws(() => encodeWifCompressed(new Uint8Array(32)), /increment the index/);
  assert.throws(() => encodeXprv(new Uint8Array(32), new Uint8Array(32)), /increment the index/);
});

test("range checks reject values the BIP does not define", () => {
  assert.throws(() => deriveBip39(root, { words: 13 }), /12, 15, 18, 21, or 24/);
  assert.throws(() => deriveBip39(root, { language: 1 }), /English/);
  assert.throws(() => deriveHex(root, { numBytes: 15 }), /16 to 64/);
  assert.throws(() => deriveHex(root, { numBytes: 65 }), /16 to 64/);
  assert.throws(() => derivePwdBase64(root, { length: 19 }), /20 to 86/);
  assert.throws(() => derivePwdBase85(root, { length: 9 }), /10 to 80/);
  assert.throws(() => parseChildIndex(-1), /0 to 2147483647/);
  assert.throws(() => parseChildIndex(INDEX_MAX + 1), /0 to 2147483647/);
  assert.throws(() => deriveApplication(root, { app: "rsa" }), /Unknown BIP-85 application/);
});

test("parseChildIndex accepts plain decimal notation only (audit A1H-3)", () => {
  // Number() reads "1e3" as 1000 and "0x10" as 16: anyone typing those
  // derives a different child than the digits on screen suggest.
  assert.equal(parseChildIndex("1000"), 1000);
  assert.equal(parseChildIndex(" 42 "), 42);
  assert.equal(parseChildIndex("007"), 7);
  assert.equal(parseChildIndex(INDEX_MAX), INDEX_MAX);
  for (const bad of ["1e3", "1E3", "0x10", "0b101", "1_000", "5.0", "+5", "-1", "", "   ", "abc", "12 34"]) {
    assert.throws(() => parseChildIndex(bad), /0 to 2147483647/, JSON.stringify(bad));
  }
});

test("watch-only roots cannot derive children", () => {
  let watch = HDKey.fromExtendedKey(root.publicExtendedKey);
  assert.equal(watch.privateKey, null);
  // Refused inside derive(): the fully-hardened path rejects a watch-only
  // node before any private key exists, with no copying preflight (#546).
  assert.throws(() => deriveBip39(watch, { words: 12 }), /private key|Watch-only|hardened child key/);
});

test("wiping a result discards secret bytes", () => {
  let derived = deriveBip39(root, { words: 12, index: 0 });
  let copy = derived.entropy.slice();
  wipeBip85Result(derived);
  assert.equal(derived.secret, "");
  assert.equal(derived.entropyHex, "");
  assert.ok(derived.entropy.every((b) => b === 0));
  assert.notEqual(hexCoder.encode(copy), hexCoder.encode(derived.entropy));
  wipeBytes(copy);
});

test("password results hold a wipeable copy, not the live HMAC (audit #365)", () => {
  // The password apps encode all 64 HMAC bytes; the digest is wiped at derive
  // time like the other four apps, and the result's own copy still wipes.
  for (const derive of [derivePwdBase64, derivePwdBase85]) {
    let derived = derive(root, { index: 0 });
    assert.equal(derived.entropy.length, 64);
    wipeBip85Result(derived);
    assert.equal(derived.secret, "");
    assert.equal(derived.entropyHex, "");
    assert.ok(derived.entropy.every((b) => b === 0));
  }
  // And the digest wipe at derive time must not clobber the result.
  assert.equal(derivePwdBase64(root, { length: 21, index: 0 }).secret, "dKLoepugzdVJvdL56ogNV");
});

// Issue #352: the version bytes must follow the session network on every
// BIP-85 parent-load path — a testnet wallet used to yield mainnet-version
// children when loaded via mnemonic but testnet-version ones via its xprv.
test("the mnemonic load path follows the session network like the xprv path", () => {
  const app = readFileSync(join(repoRoot, "src/js/app.js"), "utf8");
  const slice = (name) => {
    const start = app.indexOf(`function ${name}(`);
    assert.ok(start >= 0, name);
    let depth = 0;
    for (let i = app.indexOf("{", start); i < app.length; i++) {
      if (app[i] === "{") depth++;
      else if (app[i] === "}") { depth--; if (depth === 0) return app.slice(start, i + 1); }
    }
    throw new Error(name);
  };
  // Pre-fix sources have no guard to slice; their old loader still runs, so
  // the new refusal test below fails by deriving blank, not by a missing import.
  const keyPassphraseGuards = ["hodlKeyPassphraseUnusable", "hodlThrowIfKeyPassphraseUnusable", "hodlThrowIfSessionPassphraseUnusable"]
    .filter((name) => app.includes(`function ${name}(`))
    .map((name) => slice(name)).join("; ");
  const hodlUseKeyForBip85 = new Function(
    "hodlBip85WipeParent", "hodlMnemonicToSeed", "hodlSeedFromEntropy", "hodlHDKey", "hodlWipeBytes", "hodlNetworkFamily", "hodlParseExtendedKey", "hodlResultRootNode", "hodlEntropyToMnemonic", "hodlBip39Wordlist", "hodlError",
    `${slice("hodlNetworkFamily")}; ${slice("hodlResultHasSeed")}; ${slice("hodlResultMnemonic")}; ${slice("hodlSeedSessionRoot")}; ${keyPassphraseGuards}; ${slice("hodlUseKeyForBip85")}; return hodlUseKeyForBip85;`,
  )(
    () => {},
    () => new Uint8Array(64), // a stand-in seed; only the flag is under test
    () => new Uint8Array(64), // the same stand-in for the byte-based path
    HDKey,
    (bytes) => bytes.fill(0),
    undefined, // hodlNetworkFamily is sliced in
    undefined, // hodlParseExtendedKey is not reached by the mnemonic branch
    undefined, // hodlResultRootNode is not reached: these results carry seed entropy, not a root node
    entropyToMnemonic,
    bip39English,
    (text) => new Error(String(text)),
  );
  // A seed key as a station session carries it: its BIP39 entropy as bytes (#546 B3).
  const state = (network) => ({ id: "k1", name: "test", fields: { pass: "" }, result: { kind: "hd", entropy: new Uint8Array(16), network } });
  hodlUseKeyForBip85(state("testnet"));
  assert.equal(globalThis.hodlBip85Testnet, true, "a testnet mnemonic session must yield testnet-version children");
  hodlUseKeyForBip85(state("mainnet"));
  assert.equal(globalThis.hodlBip85Testnet, false, "a mainnet mnemonic session keeps mainnet versions");
  // Both load paths now read the same convention; nothing hardcodes mainnet.
  const useKey = app.slice(app.indexOf("function hodlUseKeyForBip85"), app.indexOf("function hodlPickBip85SessionKey"));
  assert.doesNotMatch(useKey, /hodlBip85Testnet = false/);
  assert.ok((useKey.match(/hodlNetworkFamily\(result\.network\) === "testnet"/g) || []).length >= 2, "mnemonic and xprv paths both read the session network");
  delete globalThis.hodlBip85Testnet;
});

test("a root path is refused without wiping the caller's root", () => {
  const root = HDKey.fromExtendedKey(MASTER);
  assert.throws(() => deriveBip85Entropy(root, "m"), /root/);
  assert.throws(() => deriveBip85Entropy(root, "m'"), /root/);
  assert.ok(root.privateKey, "the caller-owned root still has its private key");
});

test("BIP-85 session loading refuses a refused or lost passphrase instead of deriving blank", async () => {
  const { loadAppFunctions } = await import("./app-slice-harness.mjs");
  const appSource = readFileSync(join(repoRoot, "src/js/app.js"), "utf8");
  const guards = ["hodlKeyPassphraseUnusable", "hodlThrowIfKeyPassphraseUnusable"]
    .filter((name) => appSource.includes(`function ${name}(`));
  const previous = globalThis.hodlFileLock;
  globalThis.hodlFileLock = { fileRefusal: () => "online lock refusal" };
  try {
    let roots = 0, wipes = 0;
    const api = await loadAppFunctions(["hodlUseKeyForBip85", ...guards], {
      stubs: {
        hodlBip85WipeParent: () => { wipes += 1; },
        hodlResultHasSeed: () => true,
        hodlResultHasRoot: () => false,
        hodlSeedSessionRoot: (_result, passphrase) => {
          roots += 1;
          assert.equal(passphrase, "");
          return { root: true };
        },
        hodlNetworkFamily: () => "mainnet",
        hodlError: (text) => new Error(String(text)),
      },
      settable: ["hodlBip85Root", "hodlBip85Testnet", "hodlBip85Note", "hodlBip85Source"],
    });
    const state = (overrides = {}) => ({
      id: 7,
      name: "Session",
      fields: { pass: "" },
      result: { kind: "hd", network: "mainnet", passphraseUsed: false },
      ...overrides,
    });
    assert.throws(() => api.hodlUseKeyForBip85(state({ passphraseRefused: true })), /online lock refusal/);
    assert.equal(roots, 0, "a refused key reached the session-root builder");
    assert.throws(() => api.hodlUseKeyForBip85(state({
      fields: { pass: new Uint8Array(0) },
      result: { kind: "hd", network: "mainnet", passphraseUsed: true },
    })), /online lock refusal/);
    assert.equal(roots, 0, "a lost passphrase was retried as blank");
    assert.equal(wipes, 0, "a refused pick wiped the loaded session");
    // A derived wallet keeps its own root: the stored passphrase is not read,
    // so a refusal of the emptied box does not block it.
    api.hodlUseKeyForBip85(state({ passphraseRefused: true, result: { kind: "hd", network: "mainnet", passphraseUsed: true, rootNode: {} } }));
    assert.equal(roots, 1, "a refused key with its derived root was not loaded");
    api.hodlUseKeyForBip85(state());
    assert.equal(roots, 2, "an intentionally empty, unrefused passphrase must still load");
  } finally {
    if (previous === undefined) delete globalThis.hodlFileLock;
    else globalThis.hodlFileLock = previous;
  }
});

{
  const e64 = Uint8Array.from({ length: 64 }, (_, i) => i + 1);
  const cc = Uint8Array.from({ length: 32 }, (_, i) => i + 1);
  const key = Uint8Array.from({ length: 32 }, (_, i) => 0x40 + i);
  // Runs fn and returns [its result, a copy of every Uint8Array as it was just before being filled with zeros].
  const zeroFills = (fn) => {
    const seen = [];
    const original = Uint8Array.prototype.fill;
    Uint8Array.prototype.fill = function (value, ...rest) {
      if (value === 0 && rest.length === 0) seen.push(Uint8Array.from(this));
      return original.call(this, value, ...rest);
    };
    try { return [fn(), seen]; } finally { Uint8Array.prototype.fill = original; }
  };

  test("truncateEntropy enforces its input and length bounds", () => {
    const one = truncateEntropy(e64, 1);
    assert.equal(one.length, 1);
    assert.deepEqual(one, Uint8Array.of(1));
    const all = truncateEntropy(e64, 64);
    assert.equal(all.length, 64);
    assert.deepEqual(all, e64);
    assert.notEqual(all, e64);
    for (const length of [0, 65, 1.5, "16", NaN, -1, undefined]) {
      assert.throws(() => truncateEntropy(e64, length), Error);
    }
    for (const input of [e64.slice(0, 63), new Uint8Array(65), Array.from(e64), null]) {
      assert.throws(() => truncateEntropy(input, 64), Error);
    }
  });

  test("WIF and XPRV encoding default to mainnet and validate chain codes", () => {
    const mainnetXprv = encodeXprv(cc, key);
    assert.equal(mainnetXprv, encodeXprv(cc, key, false));
    assert.equal(mainnetXprv, "xprv9s21ZrQH143K24wRdsX9TnFuNKBUZJDDM4DfJkKgF4HkNxzHqVaWQNr7moJXDhzKnPaUJA53dysPT91MEUiGujWk3quPSTfWyGYyxWz597U");
    assert.equal(encodeXprv(cc, key, true), "tprv8ZgxMBicQKsPctAxJSNedRstgSbgnpFDgc8nBAk8j2nEAZjNprvFv8DZgyUBE5Ne9q7FJFgooLTBuzZ6Mh4DinnLaV7h6pPZtNJQQ8aGEVw");
    for (const chainCode of [cc.slice(0, 31), new Uint8Array(33), Array.from(cc), null]) {
      assert.throws(() => encodeXprv(chainCode, key), Error);
    }
    const mainnetWif = encodeWifCompressed(key);
    assert.equal(mainnetWif, encodeWifCompressed(key, false));
    assert.equal(mainnetWif, "KyNcZu2qBVHrfAABmJcTFdAyR3SdyDdfVGsQ7vX25HEgWdcpGBx3");
    assert.equal(encodeWifCompressed(key, true), "cPjc2p2gcYz7pbdT9iRacwg33Gk3dfjMZK1sELyXaPtgmNfsLRTT");
    assert.equal(key[0], 0x40);
    assert.equal(cc[0], 1);
  });

  test("encodeRfc1924Base85 accepts only complete four-byte groups", () => {
    assert.equal(encodeRfc1924Base85(new Uint8Array()), "");
    assert.equal(encodeRfc1924Base85(new Uint8Array(4)), "00000");
    assert.equal(encodeRfc1924Base85(Uint8Array.of(255, 255, 255, 255)), "|NsC0");
    assert.equal(encodeRfc1924Base85(Uint8Array.of(1, 2, 3, 4, 5, 6, 7, 8)), "0RjUA1qKHQ");
    for (const length of [1, 3, 5, 7]) {
      assert.throws(() => encodeRfc1924Base85(new Uint8Array(length)), Error);
    }
    for (const input of [[0, 0, 0, 0], null, "abcd"]) {
      assert.throws(() => encodeRfc1924Base85(input), Error);
    }
  });

  test("bip85SecretLength tracks live children and zeroes after wiping", () => {
    assert.equal(bip85SecretLength(null), 0);
    assert.equal(bip85SecretLength(undefined), 0);
    const children = [
      [deriveHex(root, { numBytes: 16 }), 32],
      [deriveHex(root, { numBytes: 64 }), 128],
      [deriveWif(root), 52],
      [deriveXprv(root), 111],
      [derivePwdBase64(root, { length: 21 }), 21],
      [derivePwdBase85(root, { length: 12 }), 12]
    ];
    for (const [child, length] of children) {
      assert.equal(bip85SecretLength(child), length);
      assert.equal(bip85SecretLength(child), child.secret.length);
    }
    const phrase = deriveBip39(root, { words: 12 });
    assert.equal(bip85SecretLength(phrase), 0);
    children.push([phrase, 0]);
    for (const [child] of children) {
      wipeBip85Result(child);
      assert.equal(bip85SecretLength(child), 0);
      assert.equal(child.secret, "");
      assert.equal(child.entropyHex, "");
    }
  });

  test("the testnet XPRV child preserves the BIP-85 key material", () => {
    const secret = deriveXprv(root, { testnet: true }).secret;
    assert.equal(secret, "tprv8ZgxMBicQKsPdh5yFmJBEQgjf3oaE8YyyEgS7CnEHXyPe9eGtubocMTq2BdvXjP6E9smCHogUm5ywmbfWPPhpVS3tM2MZbTaCPoTB1Yq51L");
    const testnet = HDKey.fromExtendedKey(secret, { private: 0x04358394, public: 0x043587cf });
    const mainnet = HDKey.fromExtendedKey(deriveXprv(root).secret);
    assert.equal(hexCoder.encode(testnet.privateKey), hexCoder.encode(mainnet.privateKey));
    assert.equal(hexCoder.encode(testnet.chainCode), hexCoder.encode(mainnet.chainCode));
    assert.equal(testnet.depth, 0);
    assert.equal(testnet.index, 0);
    assert.equal(testnet.parentFingerprint, 0);
  });

  test("hardened paths reject malformed input and root paths before deriving", () => {
    for (const indices of [[], "x", null]) {
      assert.throws(() => hardenedPath(indices), Error);
    }
    assert.equal(hardenedPath([0]), "m/0'");
    const standIn = {
      calls: 0,
      privateKey: Uint8Array.from(key),
      derive() { this.calls++; return this; },
      wipePrivateData() {}
    };
    for (const path of ["m", " m ", "m'", " m' ", "M", "\tM'\n"]) {
      assert.throws(() => deriveBip85Entropy(standIn, path), Error);
    }
    assert.equal(standIn.calls, 0);
  });

  test("deriveBip85Entropy wipes a derived child but not a root handed back by derive", () => {
    const k = Uint8Array.from(key);
    let wiped = 0;
    const child = { privateKey: k, wipePrivateData() { wiped++; } };
    const entropy = deriveBip85Entropy({ derive: () => child }, "m/83696968'/0'/0'");
    assert.equal(entropy.length, 64);
    assert.equal(wiped, 1);
    assert.ok(k.every((byte) => byte === 0));
    const rootKey = Uint8Array.from(key);
    let rootWiped = 0;
    const self = {
      privateKey: rootKey,
      derive() { return this; },
      wipePrivateData() { rootWiped++; }
    };
    const rootEntropy = deriveBip85Entropy(self, "m/83696968'/0'/0'");
    assert.equal(rootEntropy.length, 64);
    assert.equal(rootWiped, 0);
  });

  test("WIF, XPRV and BIP39 intermediate secret bytes are wiped", () => {
    const [, wifFills] = zeroFills(() => encodeWifCompressed(key));
    assert.ok(wifFills.some((bytes) => (
      bytes.length === 34 &&
      bytes[0] === 128 &&
      bytes[33] === 1 &&
      key.every((byte, i) => bytes[i + 1] === byte)
    )));
    const [, xprvFills] = zeroFills(() => encodeXprv(cc, key));
    assert.ok(xprvFills.some((bytes) => bytes.length === 32 && key.every((byte, i) => bytes[i] === byte)));
    const [child, seen] = zeroFills(() => deriveBip39(root, { words: 12 }));
    assert.ok(seen.some((bytes) => bytes.length === 64 && child.entropy.every((byte, i) => bytes[i] === byte)));
  });

  test("every BIP-85 application wipes the HMAC it worked on", () => {
    const derivations = [
      () => deriveWif(root),
      () => deriveXprv(root),
      () => deriveHex(root, { numBytes: 64 }),
      () => derivePwdBase64(root),
      () => derivePwdBase85(root)
    ];
    for (const derive of derivations) {
      const [child, seen] = zeroFills(derive);
      const hmac = deriveBip85Entropy(root, child.path);
      try {
        const hmacFill = seen.findIndex((bytes) => (
          bytes.length === 64 && bytes.every((byte, i) => byte === hmac[i])
        ));
        assert.ok(hmacFill >= 0, `${child.app} did not wipe its HMAC`);
        if (child.app === "xprv") {
          const afterHmac = seen.slice(hmacFill + 1);
          assert.ok(afterHmac.some((bytes) => (
            bytes.length === 32 && bytes.every((byte, i) => byte === hmac[i])
          )), "xprv did not wipe its chain code");
          assert.ok(afterHmac.some((bytes) => (
            bytes.length === 32 && bytes.every((byte, i) => byte === hmac[i + 32])
          )), "xprv did not wipe its private-key half");
          assert.ok(child.chainCode.every((byte, i) => byte === hmac[i]));
          assert.ok(child.entropy.every((byte, i) => byte === hmac[i + 32]));
          assert.ok(child.chainCode.some((byte) => byte !== 0));
          assert.ok(child.entropy.some((byte) => byte !== 0));
        }
      } finally {
        wipeBytes(hmac);
      }
    }
  });

  test("password lengths: the limits themselves are allowed, one more is refused", () => {
    for (const length of [20, 86]) {
      const child = derivePwdBase64(root, { length });
      assert.equal(child.secret.length, length);
      wipeBip85Result(child);
    }
    for (const length of [10, 80]) {
      const child = derivePwdBase85(root, { length });
      assert.equal(child.secret.length, length);
      wipeBip85Result(child);
    }
    assert.throws(() => derivePwdBase64(root, { length: 87 }), (error) => {
      assert.match(error.message, /\b20\b/);
      assert.match(error.message, /\b86\b/);
      return true;
    });
    assert.throws(() => derivePwdBase85(root, { length: 81 }), (error) => {
      assert.match(error.message, /\b10\b/);
      assert.match(error.message, /\b80\b/);
      return true;
    });
  });

  test("every BIP-85 child carries a label and a note; only a testnet XPRV child warns", () => {
    const wif = deriveWif(root);
    const xprv = deriveXprv(root);
    const hex = deriveHex(root, { numBytes: 24 });
    const base64 = derivePwdBase64(root, { length: 33 });
    const base85 = derivePwdBase85(root, { length: 44 });
    const children = [deriveBip39(root), wif, xprv, hex, base64, base85];
    for (const child of children) {
      assert.equal(typeof child.secretLabel, "string");
      assert.ok(child.secretLabel.length > 0);
      assert.ok(Array.isArray(child.notes));
      assert.ok(child.notes.length > 0);
      assert.ok(child.notes.every((note) => typeof note === "string" && note.trim().length > 0));
      assert.deepEqual(child.warnings, []);
    }
    for (const [child, number] of [[hex, 24], [base64, 33], [base85, 44]]) {
      assert.ok(child.secretLabel.includes(String(number)));
    }
    const testnetWif = deriveWif(root, { testnet: true });
    const testnetXprv = deriveXprv(root, { testnet: true });
    assert.ok(typeof testnetWif.secretLabel === 'string' && testnetWif.secretLabel.trim().length > 0);
    assert.ok(typeof testnetXprv.secretLabel === 'string' && testnetXprv.secretLabel.trim().length > 0);
    assert.notEqual(wif.secretLabel, testnetWif.secretLabel);
    assert.notEqual(xprv.secretLabel, testnetXprv.secretLabel);
    assert.deepEqual(testnetWif.warnings, []);
    assert.equal(testnetXprv.warnings.length, 1);
    assert.equal(typeof testnetXprv.warnings[0], "string");
    assert.ok(testnetXprv.warnings[0].trim().length > 0);
  });

  test("deriveApplication without an application gives the BIP39 child", () => {
    const implicit = deriveApplication(root);
    const explicit = deriveApplication(root, { app: "bip39" });
    assert.equal(implicit.app, "bip39");
    assert.equal(implicit.secret.trim().split(/\s+/).length, 24);
    assert.equal(implicit.path, explicit.path);
    assert.equal(implicit.entropyHex, explicit.entropyHex);
  });
}
