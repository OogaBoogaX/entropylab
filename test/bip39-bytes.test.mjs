// Tests for the byte-based BIP39 seed derivation (seedFromEntropy /
// seedFromIndices in src/js/bip39.js): the BIP39 seed without ever building
// the phrase as a JavaScript string. Run with `npm test`.
//
// Assurance:
//  1. The published BIP39 vector already pinned in
//     test/hdkey-bip39-wasm.test.mjs (trezor/python-mnemonic, "TREZOR").
//  2. Agreement with today's text path, mnemonicToSeedSync(entropyToMnemonic(e), p),
//     for every entropy length and ASCII / non-ASCII passphrases.
//  3. Refusals and buffer wiping, observed as the module's existing tests do.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { bip39English, entropyToMnemonic, mnemonicToSeedSync, seedFromEntropy, seedFromIndices, entropyFromWordIndices, indicesFromEntropy } from "../src/js/bip39.js";
import * as scureBip39 from "@scure/bip39";
import { wordlist as scureEnglish } from "@scure/bip39/wordlists/english.js";
import { HDKey as ScureHDKey } from "@scure/bip32";
import { HDKey } from "../src/js/hdkey.js";
import vm from "node:vm";

const repoRoot = dirname(dirname(fileURLToPath(import.meta.url)));
const hexToBytes = (hex) => new Uint8Array(hex.match(/.{2}/g).map((b) => parseInt(b, 16)));
const bytesToHex = (bytes) => [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
const indicesOf = (phrase) => Uint16Array.from(phrase.split(" "), (word) => bip39English.indexOf(word));

const VECTOR_PHRASE = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const VECTOR_ENTROPY = hexToBytes("00000000000000000000000000000000");
const VECTOR_SEED = "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04";

test("byte-based seeds reproduce the published BIP39 vector (TREZOR passphrase)", () => {
  assert.equal(bytesToHex(seedFromEntropy(VECTOR_ENTROPY, "TREZOR")), VECTOR_SEED);
  assert.equal(bytesToHex(seedFromIndices(indicesOf(VECTOR_PHRASE), "TREZOR")), VECTOR_SEED);
});

test("byte-based seeds agree with mnemonicToSeedSync for every length and passphrase", () => {
  const passphrases = [
    "",
    "TREZOR",
    "pässwörd", // precomposed
    "pässwörd".normalize("NFD"), // decomposed
    "a\u030A\u0301", // combining marks
    "日本語",
    "🔑",
  ];
  for (let length = 16; length <= 32; length += 4) {
    for (let round = 0; round < 4; round++) {
      const entropy = new Uint8Array(length).map((_, j) => (length * 53 + round * 77 + j * 31 + 11) & 0xff);
      const phrase = entropyToMnemonic(entropy);
      const indices = indicesOf(phrase);
      for (const passphrase of passphrases) {
        const expected = mnemonicToSeedSync(phrase, passphrase);
        assert.deepEqual(seedFromEntropy(entropy, passphrase), expected, `entropy ${length}/${round} ${JSON.stringify(passphrase)}`);
        assert.deepEqual(seedFromIndices(indices, passphrase), expected, `indices ${length}/${round} ${JSON.stringify(passphrase)}`);
      }
    }
  }
});

// Build the BIP39 11-bit groups directly from entropy and its checksum.
function wordIndices(entropy) {
  const entropyBits = entropy.length * 8;
  const checksum = createHash("sha256").update(entropy).digest();
  const indices = new Uint16Array((entropyBits + entropy.length / 4) / 11);
  for (let i = 0; i < indices.length; i++) {
    let value = 0;
    for (let bit = 0; bit < 11; bit++) {
      const position = i * 11 + bit;
      const inEntropy = position < entropyBits;
      const offset = inEntropy ? position : position - entropyBits;
      const bytes = inEntropy ? entropy : checksum;
      value = (value << 1) | ((bytes[offset >> 3] >> (7 - (offset & 7))) & 1);
    }
    indices[i] = value;
  }
  return indices;
}

test("the last word of the list, index 2047, is a word like any other", () => {
  // The all-0xff vector from trezor/python-mnemonic.
  const entropy = new Uint8Array(16).fill(0xff);
  const phrase = "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong";
  const expectedSeed = "ac27495480225222079d7be181583751e86f571027b0497b5b5d11218e0a8a13332572917f0f8e5a589620c6f15b11c61dee327651a14c34e18231052e48c069";
  const indices = indicesOf(phrase);
  assert.equal(indices.length, 12);
  assert.deepEqual(indices.slice(0, 11), new Uint16Array(11).fill(2047));
  assert.equal(bytesToHex(seedFromIndices(indices, "TREZOR")), expectedSeed);
  assert.equal(bytesToHex(seedFromEntropy(entropy, "TREZOR")), expectedSeed);
  assert.deepEqual(entropyFromWordIndices(indices), entropy);

  const tooBig = Uint16Array.from(indices);
  tooBig[0] = 2048;
  assert.throws(() => seedFromIndices(tooBig, "TREZOR"), /Invalid mnemonic/);
  assert.throws(() => entropyFromWordIndices(tooBig), /Invalid mnemonic/);
});

test("only 12, 15, 18, 21 and 24 words are accepted, even with a valid checksum", () => {
  assert.deepEqual(wordIndices(VECTOR_ENTROPY), indicesOf(VECTOR_PHRASE));
  for (const length of [16, 20, 24, 28, 32]) {
    const entropy = new Uint8Array(length).map((_, i) => (i % 255) + 1);
    assert.deepEqual(entropyFromWordIndices(wordIndices(entropy)), entropy, `${length} bytes`);
  }

  for (const count of [3, 6, 9, 27, 30]) {
    const entropy = new Uint8Array((count / 3) * 4).map((_, i) => (i * 29 + 7) & 255);
    const indices = wordIndices(entropy);
    assert.equal(indices.length, count);
    assert.throws(() => seedFromIndices(indices), /Invalid mnemonic/);
    assert.throws(() => entropyFromWordIndices(indices), /Invalid mnemonic/);
  }
});

test("word indices are taken only as a Uint16Array", () => {
  const indices = indicesOf(VECTOR_PHRASE);
  for (const invalid of [Array.from(indices), new Uint32Array(indices)]) {
    assert.throws(() => seedFromIndices(invalid), /Invalid mnemonic/);
    assert.throws(() => entropyFromWordIndices(invalid), /Invalid mnemonic/);
  }
});

test("without a passphrase the seed is that of the empty passphrase", () => {
  const entropy = new Uint8Array(16).map((_, i) => i + 1);
  const expected = scureBip39.mnemonicToSeedSync(scureBip39.entropyToMnemonic(entropy, scureEnglish), "");
  const indices = wordIndices(entropy);
  for (const derive of [
    () => seedFromEntropy(entropy),
    () => seedFromEntropy(entropy, undefined),
    () => seedFromEntropy(entropy, ""),
    () => seedFromIndices(indices),
    () => seedFromIndices(indices, undefined),
    () => seedFromIndices(indices, ""),
  ]) {
    assert.deepEqual(derive(), expected);
  }
});

test("lone surrogates are refused at both ends of their range", () => {
  for (const surrogate of ["\uD800", "\uDBFF", "\uDC00", "\uDFFF"]) {
    const passphrase = "a" + surrogate + "b";
    assert.throws(() => seedFromEntropy(VECTOR_ENTROPY, passphrase), /Invalid passphrase/);
    assert.throws(() => mnemonicToSeedSync(VECTOR_PHRASE, passphrase), /Invalid passphrase/);
  }

  for (const character of ["\uD7FF", "\uE000", "\u{1F511}"]) {
    const passphrase = "a" + character + "b";
    const expected = scureBip39.mnemonicToSeedSync(VECTOR_PHRASE, passphrase);
    assert.deepEqual(seedFromEntropy(VECTOR_ENTROPY, passphrase), expected);
    assert.deepEqual(mnemonicToSeedSync(VECTOR_PHRASE, passphrase), expected);
  }
});

test("byte-based seeds refuse bad input", () => {
  // Wrong checksum: the all-"abandon" twelve-word phrase is invalid.
  const badChecksum = Uint16Array.from(indicesOf(VECTOR_PHRASE));
  badChecksum[11] = 0; // "about" -> "abandon"
  assert.throws(() => seedFromIndices(badChecksum), /Invalid mnemonic/);
  // Wrong number of indices.
  for (const count of [11, 13, 23]) {
    assert.throws(() => seedFromIndices(new Uint16Array(count)), /Invalid mnemonic/);
  }
  // An index above 2047.
  const tooBig = Uint16Array.from(indicesOf(VECTOR_PHRASE));
  tooBig[3] = 2048;
  assert.throws(() => seedFromIndices(tooBig), /Invalid mnemonic/);
  // Wrong entropy length.
  for (const length of [15, 17, 33]) {
    assert.throws(() => seedFromEntropy(new Uint8Array(length)), /invalid entropy length/);
  }
});

// Observe the buffers bip39.js allocates for a call (the phrase bytes, the
// salt, the indices copy, the checksum) by proxying the Uint8Array
// constructor, as the hdkey tests observe its allocations. After the call
// every one must be zero.
function observeBip39Allocations(operation) {
  // Both typed-array kinds bip39.js allocates directly: the phrase, salt and
  // checksum bytes, and the Uint16Array word-index copies (new or .from()).
  // Frame 3 (under this helper and the trap) is the allocating call site, so
  // buffers hashes.js returns (the seed itself) are not counted.
  const allocated = [], real = { Uint8Array: globalThis.Uint8Array, Uint16Array: globalThis.Uint16Array };
  const fromBip39 = () => new Error().stack.split("\n")[3]?.includes("/src/js/bip39.js:");
  const observe = (Real) => {
    const Observed = new Proxy(Real, {
      construct(target, args, newTarget) {
        const bytes = Reflect.construct(target, args, newTarget === Observed ? target : newTarget);
        if (fromBip39()) allocated.push(bytes);
        return bytes;
      },
      get(target, key) {
        if (key !== "from") return Reflect.get(target, key);
        return function from(...args) {
          const bytes = Real.from(...args);
          if (fromBip39()) allocated.push(bytes);
          return bytes;
        };
      },
    });
    return Observed;
  };
  let result, error;
  globalThis.Uint8Array = observe(real.Uint8Array);
  globalThis.Uint16Array = observe(real.Uint16Array);
  try { result = operation(); } catch (caught) { error = caught; } finally {
    globalThis.Uint8Array = real.Uint8Array;
    globalThis.Uint16Array = real.Uint16Array;
  }
  return { result, error, allocated };
}

test("a passphrase saltFor refuses leaves no word-index copy behind", () => {
  for (const passphrase of [null, "\uD800"]) {
    for (const operation of [
      () => seedFromEntropy(VECTOR_ENTROPY, passphrase),
      () => seedFromIndices(indicesOf(VECTOR_PHRASE), passphrase),
    ]) {
      const { error, allocated } = observeBip39Allocations(operation);
      assert.match(String(error?.message), /Invalid passphrase/);
      assert.ok(allocated.some((buffer) => buffer instanceof globalThis.Uint16Array && buffer.length > 0), "must observe the word-index copy");
      for (const buffer of allocated) {
        assert.ok(buffer.every((value) => value === 0), `a ${buffer.length}-element ${buffer.constructor.name} still holds secret material`);
      }
    }
  }
});

test("byte-based seed derivation zeroes the phrase, salt and index buffers", () => {
  for (const operation of [
    () => seedFromEntropy(VECTOR_ENTROPY, "TREZOR"),
    () => seedFromIndices(indicesOf(VECTOR_PHRASE), "TREZOR"),
  ]) {
    const { result, allocated } = observeBip39Allocations(operation);
    assert.equal(bytesToHex(result), VECTOR_SEED);
    assert.ok(allocated.length > 0, "must observe real buffers");
    for (const bytes of allocated) {
      assert.ok(bytes.every((byte) => byte === 0), `a ${bytes.length}-byte buffer still holds secret material`);
    }
  }
});

// Capture intermediate contents before bip39.js zeroes its temporary buffers.
function copiesMadeBy(operation) {
  const copies = [];
  const realEncode = TextEncoder.prototype.encode;
  const realSlice = Uint8Array.prototype.slice;
  const keep = (bytes) => {
    copies.push({ bytes, hex: bytesToHex(bytes) });
    return bytes;
  };
  TextEncoder.prototype.encode = function (...args) {
    return keep(realEncode.apply(this, args));
  };
  Uint8Array.prototype.slice = function (...args) {
    return keep(realSlice.apply(this, args));
  };
  try {
    const { result, error, allocated } = observeBip39Allocations(operation);
    return {
      result,
      error,
      copies: copies.concat(allocated.map((bytes) => ({ bytes, hex: "" }))),
    };
  } finally {
    TextEncoder.prototype.encode = realEncode;
    Uint8Array.prototype.slice = realSlice;
  }
}

// The result belongs to the caller; every other observed buffer must be zero.
function assertOnlyResultLeft(run, label) {
  for (const { bytes } of run.copies) {
    if (bytes === run.result) continue;
    assert.ok(
      bytes.every((value) => value === 0),
      `${label}: ${bytes.constructor.name} of length ${bytes.length} was not wiped`,
    );
  }
}

test("no byte copy of the passphrase, the checksum or the entropy is left after a seed is made", () => {
  const entropy = new Uint8Array(16).map((_, i) => (i * 29 + 7) & 255);
  const originalEntropy = Uint8Array.from(entropy);
  const phrase = scureBip39.entropyToMnemonic(entropy, scureEnglish);
  const indices = indicesOf(phrase);
  const originalIndices = Uint16Array.from(indices);
  const checksumHex = createHash("sha256").update(entropy).digest("hex");
  const passphrases = [
    { text: "TREZOR", value: "TREZOR" },
    { text: "TREZOR", value: new TextEncoder().encode("TREZOR") },
    { text: "p\u00E4ss", value: "p\u00E4ss" },
  ];

  for (const { text, value } of passphrases) {
    const expected = scureBip39.mnemonicToSeedSync(phrase, text);
    const saltHex = typeof value === "string"
      ? Buffer.from(("mnemonic" + text).normalize("NFKD")).toString("hex")
      : undefined;
    for (const [kind, operation] of [
      ["seedFromEntropy", () => seedFromEntropy(entropy, value)],
      ["seedFromIndices", () => seedFromIndices(indices, value)],
    ]) {
      const label = `${kind}, ${text === "TREZOR" ? "ASCII" : "non-ASCII"} ${typeof value === "string" ? "text" : "bytes"}`;
      const run = copiesMadeBy(operation);
      assert.equal(run.error, undefined, label);
      assert.deepEqual(run.result, expected, label);
      assert.ok(run.copies.some((copy) => copy.hex === checksumHex), `${label}: no checksum copy observed`);
      if (saltHex !== undefined) {
        assert.ok(run.copies.some((copy) => copy.hex === saltHex), `${label}: no salt copy observed`);
      }
      assertOnlyResultLeft(run, label);
    }
  }

  assert.deepEqual(entropy, originalEntropy);
  assert.deepEqual(indices, originalIndices);
});

test("no byte copy of the checksum or the entropy is left when words are turned into entropy, or refused", () => {
  const entropy = new Uint8Array(16).map((_, i) => (i * 29 + 7) & 255);
  const phrase = scureBip39.entropyToMnemonic(entropy, scureEnglish);
  const indices = indicesOf(phrase);
  const checksumHex = createHash("sha256").update(entropy).digest("hex");

  for (const [label, operation, expected] of [
    ["indicesFromEntropy", () => indicesFromEntropy(entropy), indices],
    ["entropyFromWordIndices", () => entropyFromWordIndices(indices), entropy],
  ]) {
    const run = copiesMadeBy(operation);
    assert.equal(run.error, undefined, label);
    assert.deepEqual(run.result, expected, label);
    assert.ok(run.copies.some((copy) => copy.hex === checksumHex), `${label}: no checksum copy observed`);
    assertOnlyResultLeft(run, label);
  }

  const wrong = Uint16Array.from(indices);
  wrong[wrong.length - 1] ^= 1;
  for (const [label, operation] of [
    ["seedFromIndices", () => seedFromIndices(wrong, "TREZOR")],
    ["entropyFromWordIndices", () => entropyFromWordIndices(wrong)],
  ]) {
    const run = copiesMadeBy(operation);
    assert.match(String(run.error?.message), /Invalid mnemonic/, label);
    assert.equal(run.result, undefined, label);
    assert.ok(run.copies.some((copy) => copy.hex === checksumHex), `${label}: no checksum copy observed`);
    assert.ok(
      run.copies.some(({ bytes }) => bytes instanceof Uint8Array && bytes.length === 16),
      `${label}: no 16-byte entropy copy observed`,
    );
    assertOnlyResultLeft(run, label);
  }
});

// a decoded string could not be wiped; the decoder is the one way to a string that this module has.
test("an ASCII passphrase given as bytes does not go through the text decoder", () => {
  const realDecode = TextDecoder.prototype.decode;
  const expectedNonAscii = bytesToHex(scureBip39.mnemonicToSeedSync(VECTOR_PHRASE, "p\u00E4ss"));
  let calls = 0;
  TextDecoder.prototype.decode = function (...args) {
    calls++;
    return realDecode.apply(this, args);
  };
  try {
    const ascii = new TextEncoder().encode("TREZOR");
    assert.equal(bytesToHex(mnemonicToSeedSync(VECTOR_PHRASE, ascii)), VECTOR_SEED);
    assert.equal(bytesToHex(seedFromEntropy(VECTOR_ENTROPY, ascii)), VECTOR_SEED);
    assert.equal(calls, 0);

    const nonAscii = new TextEncoder().encode("p\u00E4ss");
    assert.equal(bytesToHex(mnemonicToSeedSync(VECTOR_PHRASE, nonAscii)), expectedNonAscii);
    assert.equal(bytesToHex(seedFromEntropy(VECTOR_ENTROPY, nonAscii)), expectedNonAscii);
    assert.ok(calls > 0, "non-ASCII bytes must exercise the decoder");
  } finally {
    TextDecoder.prototype.decode = realDecode;
  }
});

test("no call site passes a joined or regenerated phrase string to hodlMnemonicToSeed", () => {
  const source = readFileSync(join(repoRoot, "src/js/app.js"), "utf8");
  assert.doesNotMatch(source, /hodlMnemonicToSeed\(\s*hodlResultMnemonic/);
  assert.doesNotMatch(source, /hodlMnemonicToSeed\(\s*[a-z]+\.words\.join\(/);
  assert.doesNotMatch(source, /let mnemonic = validation\.words\.join\(" "\), seed = hodlMnemonicToSeed/);
});

test("entropyFromWordIndices round-trips with seedFromEntropy's indices and refuses bad input", () => {
  for (let length = 16; length <= 32; length += 4) {
    for (let round = 0; round < 4; round++) {
      const entropy = new Uint8Array(length).map((_, j) => (length * 53 + round * 77 + j * 31 + 11) & 0xff);
      const phrase = entropyToMnemonic(entropy);
      const indices = indicesOf(phrase);
      assert.deepEqual(entropyFromWordIndices(indices), entropy, `entropy ${length}/${round}`);
    }
  }
  // Bad checksum: the all-"abandon" twelve-word phrase is invalid.
  const badChecksum = Uint16Array.from(indicesOf(VECTOR_PHRASE));
  badChecksum[11] = 0; // "about" -> "abandon"
  assert.throws(() => entropyFromWordIndices(badChecksum), /Invalid mnemonic/);
  // Wrong number of indices.
  for (const count of [11, 13, 23]) {
    assert.throws(() => entropyFromWordIndices(new Uint16Array(count)), /Invalid mnemonic/);
  }
  // An index above 2047.
  const tooBig = Uint16Array.from(indicesOf(VECTOR_PHRASE));
  tooBig[3] = 2048;
  assert.throws(() => entropyFromWordIndices(tooBig), /Invalid mnemonic/);
});

test("entropyFromWordIndices zeroes its index copy", () => {
  const { result, allocated } = observeBip39Allocations(() => entropyFromWordIndices(indicesOf(VECTOR_PHRASE)));
  assert.deepEqual(result, VECTOR_ENTROPY);
  assert.ok(allocated.some((buffer) => buffer instanceof globalThis.Uint16Array && buffer.length > 0), "must observe the word-index copy");
  for (const buffer of allocated) {
    if (buffer instanceof globalThis.Uint16Array) {
      assert.ok(buffer.every((value) => value === 0), "the index copy still holds secret material");
    }
  }
});

test("byte-based seeds match @scure/bip39 for every length and passphrase", () => {
  const passphrases = [
    "",
    "TREZOR",
    "pässwörd",
    "pässwörd".normalize("NFD"),
    "a\u030A\u0301",
    "日本語",
    "🔑",
  ];
  for (let length = 16; length <= 32; length += 4) {
    for (let round = 0; round < 4; round++) {
      const entropy = new Uint8Array(length).map((_, j) => (length * 53 + round * 77 + j * 31 + 11) & 0xff);
      const phrase = scureBip39.entropyToMnemonic(entropy, scureEnglish);
      for (const passphrase of passphrases) {
        const expected = scureBip39.mnemonicToSeedSync(phrase, passphrase);
        assert.deepEqual(seedFromEntropy(entropy, passphrase), expected, `entropy ${length}/${round} ${JSON.stringify(passphrase)}`);
      }
    }
  }
});

test("hodlMasterFingerprint derives from { entropy } and { indices } with the real bip39 and hdkey", () => {
  const appSource = readFileSync(join(repoRoot, "src/js/app.js"), "utf8");
  const fnSource = appSource.match(/^function hodlMasterFingerprint\([^]*?^}/m)[0];
  // Record every root the function builds, so the test can see whether the
  // master private key was wiped before the node was dropped.
  const roots = [];
  const context = vm.createContext({
    hodlSeedFromEntropy: seedFromEntropy,
    hodlSeedFromIndices: seedFromIndices,
    hodlHDKey: {
      fromMasterSeed(seed, versions) {
        const root = HDKey.fromMasterSeed(seed, versions);
        roots.push(root);
        return root;
      },
    },
    hodlFingerprintHex: (fingerprint) => fingerprint,
  });
  vm.runInContext(fnSource, context);
  const expected = (passphrase) => {
    const seed = scureBip39.mnemonicToSeedSync(VECTOR_PHRASE, passphrase);
    return ScureHDKey.fromMasterSeed(seed).fingerprint;
  };
  const assertRootsWiped = (label) => {
    assert.ok(roots.length > 0, `must observe the root node for ${label}`);
    for (const root of roots) {
      assert.equal(root.privateKey, null, `the root node for ${label} still holds the master private key`);
    }
    roots.length = 0;
  };
  for (const passphrase of ["", "TREZOR"]) {
    assert.equal(context.hodlMasterFingerprint({ entropy: VECTOR_ENTROPY }, passphrase), expected(passphrase), `entropy ${passphrase}`);
    assertRootsWiped(`entropy ${JSON.stringify(passphrase)}`);
    assert.equal(context.hodlMasterFingerprint({ indices: indicesOf(VECTOR_PHRASE) }, passphrase), expected(passphrase), `indices ${passphrase}`);
    assertRootsWiped(`indices ${JSON.stringify(passphrase)}`);
  }
});

test("hodlRenderMasterFingerprintPreview zeroes the fingerprint source in a finally", () => {
  const appSource = readFileSync(join(repoRoot, "src/js/app.js"), "utf8");
  const fnSource = appSource.match(/^function hodlRenderMasterFingerprintPreview\([^]*?^}/m)[0];
  assert.match(fnSource, /finally\s*\{\s*source\.entropy\?\.fill\(0\);\s*source\.indices\?\.fill\(0\);\s*\}/);
});
