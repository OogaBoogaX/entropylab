// Secure entry P3a: parse a private key from bytes, never a string.
//
// Expected values: the published Bitcoin wiki WIF vector, the published
// Casascius mini key example, SHA-256 from @noble/hashes, and WIF encoding
// from @scure/base's Base58Check. The differential half runs app.js's own
// string decoders through the slice harness.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { sha256 } from "@noble/hashes/sha2.js";
import { createBase58check, hex } from "@scure/base";
import { loadAppFunctions } from "./app-slice-harness.mjs";
import { base58checkDecode, base58checkDecodeBytes } from "../src/js/base58.js";
import { sha256 as wasmSha256 } from "../src/js/hashes.js";
import { KeyBytesError, parsePrivateKeyBytes } from "../src/js/key-bytes.js";

const b58 = createBase58check(sha256);
const wifOf = (key, network, compressed) => b58.encode(Uint8Array.from([network === "mainnet" ? 0x80 : 0xef, ...key, ...(compressed ? [1] : [])]));
const WIKI_KEY = hex.decode("0c28fca386c7a227600b2fe50b7cae11ec86d3bf1fbe471be89827e19d72aa1d");
const WIKI_WIF = "5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ";
const MINI = "S6c56bnXQiBjk9mqSYE7ykVQ7NzrRy";
const MINI_KEY = hex.decode("4c7a9640c72dc2099f23715d0c8a0d8a35f8906e3cab61dd3f78b67bf887c9ab");
const utf8 = (text) => new TextEncoder().encode(text);

const parse = (input, options) => {
  const before = input.slice();
  const result = parsePrivateKeyBytes(input, options);
  assert.deepEqual(input, before, "input must be untouched");
  return result;
};

const expectCode = (input, options, code) => {
  const before = input.slice();
  assert.throws(() => parsePrivateKeyBytes(input, options), (error) => error instanceof KeyBytesError && error.code === code);
  assert.deepEqual(input, before, "input must be untouched");
};

test("parses the published vectors", () => {
  const wif = parse(utf8(WIKI_WIF));
  assert.equal(wif.source, "wif");
  assert.deepEqual(wif.priv, WIKI_KEY);
  assert.equal(wif.compressed, false);
  assert.equal(wif.network, "mainnet");
  assert.equal(wif.minikey, null);

  const compressedMainnet = parse(utf8(wifOf(WIKI_KEY, "mainnet", true)));
  assert.deepEqual(compressedMainnet.priv, WIKI_KEY);
  assert.equal(compressedMainnet.compressed, true);
  assert.equal(compressedMainnet.network, "mainnet");

  const compressedTestnet = parse(utf8(wifOf(WIKI_KEY, "testnet", true)));
  assert.deepEqual(compressedTestnet.priv, WIKI_KEY);
  assert.equal(compressedTestnet.compressed, true);
  assert.equal(compressedTestnet.network, "testnet");

  const mini = parse(utf8(MINI));
  assert.equal(mini.source, "minikey");
  assert.deepEqual(mini.priv, MINI_KEY);
  assert.equal(mini.compressed, null);
  assert.equal(mini.network, null);
  assert.deepEqual(mini.minikey, utf8(MINI));

  const lower = hex.encode(WIKI_KEY);
  const upper = lower.toUpperCase();
  for (const text of [lower, upper, "0x" + lower, "0X" + upper, "  " + lower.slice(0, 32) + "\n" + lower.slice(32) + "  "]) {
    const result = parse(utf8(text));
    assert.equal(result.source, "hex");
    assert.deepEqual(result.priv, WIKI_KEY);
    assert.equal(result.compressed, null);
    assert.equal(result.network, null);
    assert.equal(result.minikey, null);
  }
});

test("matches the string decoders", async () => {
  const { hodlDecodeWif, hodlIsMiniKey, hodlDecodeMiniKey } = await loadAppFunctions(
    ["hodlDecodeWif", "hodlIsMiniKey", "hodlDecodeMiniKey"],
    { stubs: { hodlBase58Check: { decode: base58checkDecode }, hodlSha256: wasmSha256, hodlError: (key) => new Error(key) } }
  );
  const stringParse = (text, kind) => {
    const a = text.trim();
    const mini = hodlIsMiniKey(a);
    if (kind === "minikey" || mini) {
      if (!mini) throw new Error("BAD_MINIKEY");
      return { source: "minikey", priv: hodlDecodeMiniKey(a), compressed: null, network: null };
    }
    if (/^[5KL9c][1-9A-HJ-NP-Za-km-z]{50,51}$/.test(a)) {
      const wif = hodlDecodeWif(a);
      return { source: "wif", priv: wif.priv, compressed: wif.compressed, network: wif.network };
    }
    const hexText = a.replace(/\s/g, "").replace(/^0x/i, "");
    if (!/^[0-9a-fA-F]{64}$/.test(hexText)) throw new Error("BAD_FORMAT");
    return { source: "hex", priv: hex.decode(hexText.toLowerCase()), compressed: null, network: null };
  };
  const changedWif = WIKI_WIF.slice(0, 10) + (WIKI_WIF[10] === "1" ? "2" : "1") + WIKI_WIF.slice(11);
  const changedMini = MINI.slice(0, 10) + (MINI[10] === "1" ? "2" : "1") + MINI.slice(11);
  const corpus = [
    WIKI_WIF,
    wifOf(WIKI_KEY, "mainnet", true),
    wifOf(WIKI_KEY, "testnet", true),
    MINI,
    hex.encode(WIKI_KEY),
    hex.encode(WIKI_KEY).toUpperCase(),
    "0x" + hex.encode(WIKI_KEY),
    "  " + hex.encode(WIKI_KEY).slice(0, 32) + "\n" + hex.encode(WIKI_KEY).slice(32) + "  ",
    changedWif,
    WIKI_WIF.slice(0, -1),
    b58.encode(Uint8Array.from([0x81, ...WIKI_KEY])),
    b58.encode(Uint8Array.from([0x80, ...WIKI_KEY, 0x02])),
    changedMini,
    MINI.slice(0, 21),
  ];
  for (const text of corpus) {
    for (const kind of ["wif", "hex-key", "minikey"]) {
      const input = utf8(text);
      const before = input.slice();
      let byteResult, byteError;
      try {
        byteResult = parsePrivateKeyBytes(input, { kind });
      } catch (error) {
        byteError = error;
      }
      assert.deepEqual(input, before, "input must be untouched");
      let stringResult, stringError;
      try {
        stringResult = stringParse(text, kind);
      } catch (error) {
        stringError = error;
      }
      if (byteError || stringError) {
        assert.ok(byteError && stringError, `both must refuse: ${text} (${kind})`);
        continue;
      }
      assert.equal(byteResult.source, stringResult.source, text);
      assert.deepEqual(byteResult.priv, stringResult.priv, text);
      assert.equal(byteResult.compressed, stringResult.compressed, text);
      assert.equal(byteResult.network, stringResult.network, text);
    }
  }
});

test("refuses with the right code", () => {
  expectCode(utf8(WIKI_WIF + "\u00a0"), undefined, "NOT_ASCII");
  expectCode(utf8("   "), undefined, "EMPTY");
  expectCode(utf8(WIKI_WIF), { kind: "minikey" }, "BAD_MINIKEY");
  const changedWif = WIKI_WIF.slice(0, 10) + (WIKI_WIF[10] === "1" ? "2" : "1") + WIKI_WIF.slice(11);
  expectCode(utf8(changedWif), undefined, "BAD_CHECKSUM");
  expectCode(utf8(hex.encode(WIKI_KEY).slice(0, 63)), undefined, "BAD_FORMAT");
  expectCode(utf8(WIKI_WIF), { kind: "brain" }, "BAD_KIND");
  expectCode("not bytes", undefined, "BAD_INPUT");
  // A null options object takes the default kind (GLM's review).
  assert.deepEqual(parsePrivateKeyBytes(utf8(WIKI_WIF), null).priv, WIKI_KEY);
  expectCode("not bytes", null, "BAD_INPUT");
});

test("the module never builds a string", () => {
  const source = readFileSync(new URL("../src/js/key-bytes.js", import.meta.url), "utf8");
  for (const forbidden of ["TextDecoder", "fromCharCode", "String(", ".toString("]) {
    assert.equal(source.includes(forbidden), false, `key-bytes.js must not contain ${forbidden}`);
  }
});

test("base58checkDecode is unchanged", () => {
  const text = base58checkDecode(WIKI_WIF);
  const bytes = base58checkDecodeBytes(utf8(WIKI_WIF));
  assert.deepEqual(text, bytes);
  const changedWif = WIKI_WIF.slice(0, 10) + (WIKI_WIF[10] === "1" ? "2" : "1") + WIKI_WIF.slice(11);
  assert.throws(() => base58checkDecode(changedWif));
  assert.throws(() => base58checkDecodeBytes(utf8(changedWif)));
});

test("64 characters with one that is not hex are refused", () => {
  const digits = hex.encode(WIKI_KEY);
  for (const bad of ["/", ":", "@", "G", "W", "`", "g", "z", "-"]) {
    for (const position of [0, 32, 63]) {
      const text = digits.slice(0, position) + bad + digits.slice(position + 1);
      expectCode(utf8(text), undefined, "BAD_FORMAT");
      expectCode(utf8("0x" + text), undefined, "BAD_FORMAT");
    }
  }
});

test("only 0x or 0X may stand before the 64 digits", () => {
  const digits = hex.encode(WIKI_KEY);
  for (const prefix of ["1x", "00", "x0", "0y"]) {
    expectCode(utf8(prefix + digits), undefined, "BAD_FORMAT");
  }
  expectCode(utf8("0x" + digits.slice(0, 62)), undefined, "BAD_FORMAT");
  expectCode(utf8(digits + "00"), undefined, "BAD_FORMAT");
});

test("only 51 or 52 characters can be a WIF", () => {
  for (const first of ["5", "9", "c"]) {
    const key = hex.decode((first + "1a2b3c4d".repeat(8)).slice(0, 64));
    const digits = hex.encode(key);
    assert.equal(key.length, 32);
    assert.equal(digits.length, 64);
    assert.equal(digits.includes("0"), false);
    for (const options of [undefined, { kind: "wif" }, { kind: "hex-key" }]) {
      const parsed = parse(utf8(digits), options);
      assert.equal(parsed.source, "hex");
      assert.deepEqual(parsed.priv, key);
    }
  }

  for (const first of ["5", "K", "L", "9", "c"]) {
    for (const length of [50, 53]) {
      const text = first.repeat(length);
      expectCode(utf8(text), undefined, "BAD_FORMAT");
      for (const wifLength of [51, 52]) {
        const candidate = text.padEnd(wifLength, first).slice(0, wifLength);
        assert.equal(candidate.length, wifLength);
        assert.throws(() => b58.decode(candidate), "the test candidate must have a bad checksum");
        expectCode(utf8(candidate), undefined, "BAD_CHECKSUM");
      }
    }
  }
});

const MINI_BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

const miniCandidate = (length, counter, first = "S") => {
  let value = BigInt(counter);
  let suffix = "";
  for (let index = 1; index < length; index++) {
    suffix = MINI_BASE58[Number(value % 58n)] + suffix;
    value /= 58n;
  }
  assert.equal(value, 0n, "the counter must fit in the candidate");
  return first + suffix;
};

const hasMiniCheck = (text) => sha256(utf8(text + "?"))[0] === 0;

const findMiniText = (length, first = "S", invalid) => {
  for (let counter = 0; counter < 100000; counter++) {
    let text = miniCandidate(length, counter, first);
    if (invalid !== undefined) text = text.slice(0, -1) + invalid;
    if (hasMiniCheck(text)) return text;
  }
  assert.fail(`no mini-key candidate found for length ${length}`);
};

test("mini keys of all three lengths", () => {
  for (const length of [22, 26, 30]) {
    const text = findMiniText(length);
    assert.equal(text.length, length);
    assert.equal(text[0], "S");
    const expected = {
      source: "minikey",
      priv: sha256(utf8(text)),
      compressed: null,
      network: null,
      minikey: utf8(text),
    };
    for (const options of [undefined, { kind: "minikey" }]) {
      assert.deepEqual(parse(utf8(text), options), expected);
    }
  }
});

test("what is almost a mini key is none", () => {
  const candidates = [];
  for (const length of [21, 23, 25, 27, 29, 31]) {
    candidates.push(findMiniText(length));
  }
  for (const first of ["T", "s"]) {
    candidates.push(findMiniText(22, first));
  }
  for (const invalid of ["0", "O", "I", "l"]) {
    candidates.push(findMiniText(22, "S", invalid));
  }
  for (const text of candidates) {
    assert.equal(hasMiniCheck(text), true, "the candidate must pass the hash check");
    expectCode(utf8(text), { kind: "minikey" }, "BAD_MINIKEY");
  }

  let withoutCheck;
  for (let counter = 0; counter < 100000 && !withoutCheck; counter++) {
    const text = miniCandidate(22, counter);
    if (!hasMiniCheck(text)) withoutCheck = text;
  }
  assert.ok(withoutCheck, "a right-length candidate without the hash check must exist");
  assert.equal(withoutCheck.length, 22);
  assert.equal(hasMiniCheck(withoutCheck), false);
  expectCode(utf8(withoutCheck), { kind: "minikey" }, "BAD_MINIKEY");
});

test("spaces and line breaks around a key are ignored", () => {
  const whitespace = [" ", "\t", "\n", "\v", "\f", "\r"];
  const cases = [
    [WIKI_WIF, {
      source: "wif",
      priv: WIKI_KEY,
      compressed: false,
      network: "mainnet",
      minikey: null,
    }],
    [MINI, {
      source: "minikey",
      priv: sha256(utf8(MINI)),
      compressed: null,
      network: null,
      minikey: utf8(MINI),
    }],
  ];
  for (const [text, expected] of cases) {
    for (const character of whitespace) {
      const variants = [
        character + text,
        text + character,
        character + text + character,
        character.repeat(3) + text + character.repeat(2),
      ];
      for (const variant of variants) {
        assert.deepEqual(parse(utf8(variant)), expected);
      }
    }
    const several = whitespace.join("");
    assert.deepEqual(parse(utf8(several + text + several)), expected);
  }

  for (const code of [0x01, 0x08, 0x0e, 0x1f]) {
    const character = String.fromCharCode(code);
    expectCode(utf8(character + WIKI_WIF), undefined, "BAD_FORMAT");
    expectCode(utf8(WIKI_WIF + character), undefined, "BAD_FORMAT");
  }
  expectCode(
    utf8(WIKI_WIF.slice(0, 20) + " " + WIKI_WIF.slice(20)),
    undefined,
    "BAD_FORMAT"
  );

  const digits = hex.encode(WIKI_KEY);
  const expectedHex = {
    source: "hex",
    priv: WIKI_KEY,
    compressed: null,
    network: null,
    minikey: null,
  };
  for (const character of whitespace) {
    const text = digits.slice(0, 32) + character + digits.slice(32);
    assert.deepEqual(parse(utf8(text)), expectedHex);
  }
});

const counterKey = (counter) => {
  const bytes = new Uint8Array(4);
  new DataView(bytes.buffer).setUint32(0, counter, false);
  return sha256(bytes);
};

const findWifWithFirst = (network, compressed, first) => {
  for (let counter = 0; counter < 10000; counter++) {
    const priv = counterKey(counter);
    const text = wifOf(priv, network, compressed);
    if (text[0] === first) return { text, priv };
  }
  assert.fail(`no ${network} WIF beginning with ${first} found`);
};

test("every first letter of a WIF", () => {
  const cases = [
    ["K", "mainnet", true],
    ["L", "mainnet", true],
    ["9", "testnet", false],
    ["c", "testnet", true],
    ["5", "mainnet", false],
  ];
  for (const [first, network, compressed] of cases) {
    const sample = findWifWithFirst(network, compressed, first);
    assert.equal(sample.text[0], first);
    const result = parse(utf8(sample.text));
    assert.equal(result.source, "wif");
    assert.deepEqual(result.priv, sample.priv);
    assert.equal(result.compressed, compressed);
    assert.equal(result.network, network);
  }
});

const hasWifShape = (text) => /^[5KL9c][1-9A-HJ-NP-Za-km-z]{50,51}$/.test(text);

test("the codes for a wrong version and a wrong suffix", () => {
  const versions = [0x81, 0x7f, 0xee, 0xf0];
  for (let version = 0; version < 256; version++) {
    if (version !== 0x80 && version !== 0xef && !versions.includes(version)) {
      versions.push(version);
    }
  }

  let wrongVersion;
  versionSearch:
  for (const version of versions) {
    for (let counter = 0; counter < 1024; counter++) {
      const priv = counterKey(counter);
      const text = b58.encode(Uint8Array.from([version, ...priv]));
      if (hasWifShape(text)) {
        wrongVersion = { version, priv, text };
        break versionSearch;
      }
    }
  }
  assert.ok(wrongVersion, "a wrong-version payload with the WIF shape must be found");
  assert.ok(hasWifShape(wrongVersion.text), "the sample must reach the version check");
  assert.notEqual(wrongVersion.version, 0x80);
  assert.notEqual(wrongVersion.version, 0xef);
  const wrongVersionPayload = b58.decode(wrongVersion.text);
  assert.equal(wrongVersionPayload.length, 33);
  assert.equal(wrongVersionPayload[0], wrongVersion.version);
  expectCode(utf8(wrongVersion.text), undefined, "BAD_WIF_PREFIX");

  let wrongSuffix;
  for (let counter = 0; counter < 10000 && !wrongSuffix; counter++) {
    const priv = counterKey(counter);
    const text = b58.encode(Uint8Array.from([0x80, ...priv, 0x02]));
    if (hasWifShape(text)) wrongSuffix = { priv, text };
  }
  assert.ok(wrongSuffix, "a wrong-suffix payload with the WIF shape must be found");
  assert.ok(hasWifShape(wrongSuffix.text), "the sample must reach the suffix check");
  const wrongSuffixPayload = b58.decode(wrongSuffix.text);
  assert.equal(wrongSuffixPayload.length, 34);
  assert.equal(wrongSuffixPayload[0], 0x80);
  assert.equal(wrongSuffixPayload[33], 0x02);
  expectCode(utf8(wrongSuffix.text), undefined, "BAD_WIF_SUFFIX");
});

test("the error names itself", () => {
  const error = new KeyBytesError("BAD_FORMAT");
  assert.equal(error.name, "KeyBytesError");
  assert.equal(error.message, "BAD_FORMAT");
  assert.equal(error.code, "BAD_FORMAT");
  assert.equal(error.message, error.code);
});

const recordFullZeroFills = (fn) => {
  const wipes = [];
  const inheritedFill = Uint8Array.prototype.fill;
  Uint8Array.prototype.fill = function (...args) {
    if (args.length === 1 && args[0] === 0) wipes.push(hex.encode(this));
    return Reflect.apply(inheritedFill, this, args);
  };
  let result;
  try {
    result = fn();
  } finally {
    delete Uint8Array.prototype.fill;
  }
  return { result, wipes };
};

const assertWiped = (wipes, bytes, label) => {
  assert.ok(wipes.includes(hex.encode(bytes)), `${label} must be fully wiped`);
};

test("nothing of the key stays behind", () => {
  const wifRun = recordFullZeroFills(() => parse(utf8(" \n" + WIKI_WIF + "\t")));
  assertWiped(wifRun.wipes, utf8(WIKI_WIF), "the trimmed WIF text");
  assertWiped(wifRun.wipes, b58.decode(WIKI_WIF), "the decoded WIF payload");
  assert.deepEqual(wifRun.result.priv, WIKI_KEY);

  const digits = hex.encode(WIKI_KEY);
  const hexText = digits.slice(0, 32) + " " + digits.slice(32);
  const hexRun = recordFullZeroFills(() => parse(utf8("\r" + hexText + "\n")));
  assertWiped(hexRun.wipes, utf8(hexText), "the trimmed hex text");
  const compacted = new Uint8Array(utf8(hexText).length);
  compacted.set(utf8(digits));
  assertWiped(hexRun.wipes, compacted, "the compacted hex buffer");
  assert.deepEqual(hexRun.result.priv, WIKI_KEY);

  const withQuestion = utf8(MINI + "?");
  const miniRun = recordFullZeroFills(() => parse(utf8("\t" + MINI + " ")));
  assertWiped(miniRun.wipes, utf8(MINI), "the trimmed mini-key text");
  assertWiped(miniRun.wipes, withQuestion, "the mini-key text plus question mark");
  assertWiped(miniRun.wipes, sha256(withQuestion), "the mini-key check hash");
  assert.deepEqual(miniRun.result.priv, sha256(utf8(MINI)));
  assert.deepEqual(miniRun.result.minikey, utf8(MINI));

  const badDigits = digits.slice(0, 63) + "g";
  const refusedRun = recordFullZeroFills(() => {
    expectCode(utf8(" " + badDigits + "\n"), undefined, "BAD_FORMAT");
  });
  const refusedHex = hex.encode(utf8(badDigits));
  assert.ok(
    refusedRun.wipes.filter((wipe) => wipe === refusedHex).length >= 2,
    "both the trimmed text and the digits buffer of a refused key must be wiped"
  );
});
