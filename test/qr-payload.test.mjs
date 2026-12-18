import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { classifyQrPayload, classifyExtendedKeyPayload } from "../src/js/qr-payload.js";
import { bip39English, indicesFromEntropy } from "../src/js/bip39.js";
import { randomBytes } from "node:crypto";

// The app's SeedQR encoder, re-implemented from its few lines (app.js
// hodlSeedQrDigits): each word becomes its 4-digit, zero-padded index.
const seedQrDigits = (mnemonic) => {
  const words = String(mnemonic ?? "").trim().split(/\s+/).filter(Boolean);
  if (words.length !== 12 && words.length !== 24) return "";
  let digits = "";
  for (const word of words) {
    const index = bip39English.indexOf(word);
    if (index < 0) return "";
    digits += String(index).padStart(4, "0");
  }
  return digits;
};

const bytesOf = (text) => new TextEncoder().encode(text);

// BIP39 test vectors: all-zero entropy, 128 and 256 bits.
const ABANDON_12 = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const ABANDON_24 =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon " +
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";

// An independent base58check encoder, so the WIF fixtures come from the
// specification rather than from the module under test.
const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

const base58Encode = (bytes) => {
  let zeros = 0;
  while (zeros < bytes.length && bytes[zeros] === 0) zeros += 1;
  const digits = [];
  for (let i = zeros; i < bytes.length; i += 1) {
    let carry = bytes[i];
    for (let j = 0; j < digits.length; j += 1) {
      carry += digits[j] * 256;
      digits[j] = carry % 58;
      carry = Math.floor(carry / 58);
    }
    while (carry > 0) {
      digits.push(carry % 58);
      carry = Math.floor(carry / 58);
    }
  }
  let out = "1".repeat(zeros);
  for (let i = digits.length - 1; i >= 0; i -= 1) out += B58[digits[i]];
  return out;
};

const sha256 = (bytes) => createHash("sha256").update(bytes).digest();

const wifFor = (key, { testnet = false, compressed = true } = {}) => {
  const parts = [Buffer.from([testnet ? 0xef : 0x80]), Buffer.from(key)];
  if (compressed) parts.push(Buffer.from([0x01]));
  const payload = Buffer.concat(parts);
  const checksum = sha256(sha256(payload)).subarray(0, 4);
  return base58Encode(Buffer.concat([payload, checksum]));
};

const KEY_ONE = new Uint8Array(32);
KEY_ONE[31] = 1;

test("the WIF fixtures match the published vectors", () => {
  assert.equal(wifFor(KEY_ONE), "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn");
  assert.equal(wifFor(KEY_ONE, { compressed: false }), "5HpHagT65TZzG1PH3CSu63k8DbpvD8s5ip4nEB3kEsreAnchuDf");
});

test("a 12-word Standard SeedQR keeps its indices, including a leading-zero group", () => {
  const digits = seedQrDigits(ABANDON_12);
  assert.equal(digits, "0000".repeat(11) + "0003");
  const result = classifyQrPayload(bytesOf(digits));
  assert.equal(result.format, "standard-seedqr");
  assert.equal(result.words, 12);
  assert.deepEqual(Array.from(result.indices), [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3]);
});

test("a 24-word Standard SeedQR round-trips", () => {
  const digits = seedQrDigits(ABANDON_24);
  assert.equal(digits, "0000".repeat(23) + "0102");
  const result = classifyQrPayload(bytesOf(digits));
  assert.equal(result.format, "standard-seedqr");
  assert.equal(result.words, 24);
  assert.equal(result.indices.length, 24);
  for (let i = 0; i < 23; i += 1) assert.equal(result.indices[i], 0);
  assert.equal(result.indices[23], 102);
});

test("a Standard SeedQR with a bad checksum is unknown", () => {
  const digits = "0000".repeat(11) + "0004";
  assert.deepEqual(classifyQrPayload(bytesOf(digits)), { format: "unknown", length: 48 });
});

test("a Standard SeedQR group over 2047 is unknown", () => {
  const digits = "0000".repeat(11) + "2048";
  assert.equal(classifyQrPayload(bytesOf(digits)).format, "unknown");
});

test("a Standard SeedQR with the wrong digit count is unknown", () => {
  const digits = "0000".repeat(11);
  assert.equal(classifyQrPayload(bytesOf(digits)).format, "unknown");
  // SeedQR defines 12 and 24 words only: a 60-digit (15-word) payload is
  // refused by its length, before any checksum.
  assert.equal(classifyQrPayload(bytesOf("0000".repeat(15))).format, "unknown");
});

test("16 zero bytes are a 12-word CompactSeedQR", () => {
  const result = classifyQrPayload(new Uint8Array(16));
  assert.equal(result.format, "compact-seedqr");
  assert.equal(result.words, 12);
  assert.deepEqual(Array.from(result.indices), [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3]);
});

test("32 zero bytes are a 24-word CompactSeedQR", () => {
  const result = classifyQrPayload(new Uint8Array(32));
  assert.equal(result.format, "compact-seedqr");
  assert.equal(result.words, 24);
  assert.equal(result.indices.length, 24);
  for (let i = 0; i < 23; i += 1) assert.equal(result.indices[i], 0);
  assert.equal(result.indices[23], 102);
});

test("16 ASCII digits are not read as CompactSeedQR entropy", () => {
  assert.equal(classifyQrPayload(bytesOf("1234567890123456")).format, "unknown");
});

test("16 or 32 bytes of text are not read as CompactSeedQR entropy", () => {
  // Hex text, a password or a label (gates on b3f2e6a and ba2a83d: MiniMax,
  // DeepSeek red team), in any language.
  assert.equal(classifyQrPayload(bytesOf("0123456789abcdef0123456789abcdef")).format, "unknown");
  assert.equal(classifyQrPayload(bytesOf("correct horse ba")).format, "unknown");
  const accented = new TextEncoder().encode("contraseña 1234");
  assert.equal(accented.length, 16);
  assert.equal(classifyQrPayload(accented).format, "unknown");
  // Bytes that are not valid UTF-8 text are raw entropy.
  const binary = bytesOf("correct horse ba");
  binary[7] = 0x80;
  assert.equal(classifyQrPayload(binary).format, "compact-seedqr");
  // So is text with a control character in it.
  const controlled = bytesOf("correct horse ba");
  controlled[3] = 0x01;
  assert.equal(classifyQrPayload(controlled).format, "compact-seedqr");
});

test("a compressed mainnet WIF is classified", () => {
  const text = wifFor(KEY_ONE);
  const result = classifyQrPayload(bytesOf(text));
  assert.equal(result.format, "wif");
  assert.equal(result.network, "mainnet");
  assert.equal(result.compressed, true);
  assert.equal("text" in result, false, "the classifier must not build a string");
  assert.deepEqual(Array.from(result.bytes), Array.from(bytesOf(text)));
  result.bytes.fill(0);
});

test("an uncompressed mainnet WIF is classified", () => {
  const text = wifFor(KEY_ONE, { compressed: false });
  const result = classifyQrPayload(bytesOf(text));
  assert.equal(result.format, "wif");
  assert.equal(result.network, "mainnet");
  assert.equal(result.compressed, false);
  assert.deepEqual(Array.from(result.bytes), Array.from(bytesOf(text)));
  result.bytes.fill(0);
});

test("a testnet WIF is classified", () => {
  const text = wifFor(KEY_ONE, { testnet: true });
  const result = classifyQrPayload(bytesOf(text));
  assert.equal(result.format, "wif");
  assert.equal(result.network, "testnet");
  assert.equal(result.compressed, true);
  assert.deepEqual(Array.from(result.bytes), Array.from(bytesOf(text)));
  result.bytes.fill(0);
});

test("a WIF with a corrupted checksum is unknown", () => {
  const text = wifFor(KEY_ONE);
  const corrupted = text.slice(0, 10) + (text[10] === "a" ? "b" : "a") + text.slice(11);
  assert.equal(classifyQrPayload(bytesOf(corrupted)).format, "unknown");
});

test("a WIF result carries the payload bytes, never text", () => {
  const text = wifFor(KEY_ONE);
  const payload = bytesOf(text);
  const result = classifyQrPayload(payload);
  assert.equal(result.format, "wif");
  assert.equal("text" in result, false, "the classifier must not build a string");
  assert.ok(result.bytes instanceof Uint8Array);
  assert.deepEqual(Array.from(result.bytes), Array.from(payload));
  assert.notEqual(result.bytes, payload, "the caller owns a fresh copy");
  // The caller zeroes its own payload; the result's copy is independent.
  payload.fill(0);
  assert.deepEqual(Array.from(result.bytes), Array.from(bytesOf(text)));
  result.bytes.fill(0);
});

test("a mini key or a hex key is not classified as a WIF", () => {
  const mini = "S6c56bnXQiBjk9mqSYE7ykVQ7NzrRy";
  assert.notEqual(classifyQrPayload(bytesOf(mini)).format, "wif");
  const hexKey = "0c28fca386c7a227600b2fe50b7cae11ec86d3bf1fbe471be89827e19d72aa1d";
  assert.notEqual(classifyQrPayload(bytesOf(hexKey)).format, "wif");
});

test("classifyWif never builds a string", () => {
  const source = readFileSync(new URL("../src/js/qr-payload.js", import.meta.url), "utf8");
  const start = source.indexOf("const classifyWif = (bytes) => {");
  assert.ok(start >= 0, "classifyWif is defined");
  const end = source.indexOf("\n};", start);
  assert.ok(end > start, "classifyWif has an end");
  const body = source.slice(start, end);
  for (const forbidden of ["fromCharCode", "TextDecoder", "join(", "`"]) {
    assert.equal(body.includes(forbidden), false, `classifyWif must not contain ${forbidden}`);
  }
});

test("a 12-word phrase is classified as words", () => {
  const result = classifyQrPayload(bytesOf(ABANDON_12));
  assert.equal(result.format, "words");
  assert.equal(result.words, 12);
  assert.deepEqual(Array.from(result.indices), [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3]);
});

test("an uppercase phrase is unknown", () => {
  assert.equal(classifyQrPayload(bytesOf(ABANDON_12.replace("about", "About"))).format, "unknown");
});

test("a double-spaced phrase is unknown", () => {
  assert.equal(classifyQrPayload(bytesOf(ABANDON_12.replace("abandon abandon", "abandon  abandon"))).format, "unknown");
});

test("a phrase with an unknown word is unknown", () => {
  assert.equal(classifyQrPayload(bytesOf(ABANDON_12.replace("about", "abandonx"))).format, "unknown");
});

test("an unknown payload is not echoed", () => {
  const secret = bytesOf("correct horse battery staple");
  const result = classifyQrPayload(secret);
  assert.deepEqual(result, { format: "unknown", length: secret.length });
});

// A words QR is matched byte for byte: decoding it made the scan path's only
// string copies of the mnemonic (red-team sweep 0eed735, qr-payload #3).
test("a words QR classifies without decoding the payload to text", () => {
  const words = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
  const decode = TextDecoder.prototype.decode, seen = [];
  TextDecoder.prototype.decode = function (input, options) {
    const text = decode.call(this, input, options);
    seen.push(text);
    return text;
  };
  let result;
  try {
    result = classifyQrPayload(new TextEncoder().encode(words));
  } finally {
    TextDecoder.prototype.decode = decode;
  }
  assert.equal(result.format, "words");
  assert.deepEqual([...result.indices], [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3]);
  assert.ok(!seen.some((text) => text.includes("abandon")), "no decoded copy of the words");
  for (const bad of [words.replace("about", "About"), words.replace(" about", "  about"), words + " ", words.replace("about", "abouT"), "\ufeff" + words]) {
    assert.notEqual(classifyQrPayload(new TextEncoder().encode(bad)).format, "words", JSON.stringify(bad.slice(-8)));
  }
});

test("the byte-level word match finds every word at its own index", () => {
  // Random valid phrases of each length; their indices come from bip39.js,
  // and the words from the published list.
  let seen = 0;
  for (let round = 0; round < 300; round += 1) {
    const entropy = randomBytes([16, 20, 24, 28, 32][round % 5]);
    const expected = [...indicesFromEntropy(entropy)];
    const result = classifyQrPayload(new TextEncoder().encode(expected.map((index) => bip39English[index]).join(" ")));
    assert.equal(result.format, "words", `round ${round}`);
    assert.deepEqual([...result.indices], expected, `round ${round}`);
    seen += expected.length;
  }
  assert.ok(seen > 4000, "the rounds cover the list widely");
  // The first and last words of the list, which a sort slip would lose first,
  // found through the matcher itself (BIP39 vectors: all-zero and all-ones
  // entropy; #1478 gate, Kimi, GLM, MiniMax).
  const ends = (phrase) => [...classifyQrPayload(new TextEncoder().encode(phrase)).indices];
  assert.deepEqual(ends("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"), [...Array(11).fill(0), bip39English.indexOf("about")]);
  assert.deepEqual(ends("zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong"), [...Array(11).fill(2047), bip39English.indexOf("wrong")]);
});

// Text with a tab or line break is text, not CompactSeedQR entropy (red-team
// sweep 0eed735, qr-payload #5).
test("16 or 32 bytes of text ending in a line break are not read as a CompactSeedQR", () => {
  for (const text of ["my password!123\n", "my password!12\r\n", "tab\tseparated!!!", "x".repeat(31) + "\n"]) {
    const bytes = new TextEncoder().encode(text);
    assert.ok([16, 32].includes(bytes.length), `fixture length ${bytes.length}`);
    assert.notEqual(classifyQrPayload(bytes).format, "compact-seedqr", JSON.stringify(text));
  }
});

// Extended keys (#1672). The Key Station's seed field takes a single-signature
// extended key as typed text; a scanned one is offered only when it is one of
// those keys, as its exact base58 string. Fixtures: BIP-32 test vector 1 (the
// master xprv/xpub) and BIP-84 (the account-0 zprv/zpub). The other SLIP-132
// versions re-wrap test vector 1's payload with the independent encoder above,
// using the version bytes SLIP-132 publishes.
const TV1_XPRV = "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi";
const TV1_XPUB = "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8";
const BIP84_ZPRV = "zprvAdG4iTXWBoARxkkzNpNh8r6Qag3irQB8PzEMkAFeTRXxHpbF9z4QgEvBRmfvqWvGp42t42nvgGpNgYSJA9iefm1yYNZKEm7z6qUWCroSQnE";
const BIP84_ZPUB = "zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs";

const B58_INDEX = new Map([...B58].map((character, index) => [character, index]));
const base58Decode = (text) => {
  let value = 0n;
  for (const character of text) value = value * 58n + BigInt(B58_INDEX.get(character));
  const bytes = [];
  while (value > 0n) {
    bytes.unshift(Number(value & 0xffn));
    value >>= 8n;
  }
  for (const character of text) {
    if (character !== "1") break;
    bytes.unshift(0);
  }
  return Uint8Array.from(bytes);
};
// The 78-byte payload of a key string, checksum dropped.
const xkeyBody = (text) => base58Decode(text).subarray(0, 78);
const withChecksum = (body) => base58Encode(Buffer.concat([Buffer.from(body), sha256(sha256(body)).subarray(0, 4)]));
const reversion = (text, version) => {
  const body = Uint8Array.from(xkeyBody(text));
  new DataView(body.buffer).setUint32(0, version, false);
  return withChecksum(body);
};

// SLIP-132 version bytes for the single-signature keys the Key Station's
// field accepts.
const SLIP132 = [
  ["xpub", 0x0488b21e, false, "mainnet"], ["xprv", 0x0488ade4, true, "mainnet"],
  ["ypub", 0x049d7cb2, false, "mainnet"], ["yprv", 0x049d7878, true, "mainnet"],
  ["zpub", 0x04b24746, false, "mainnet"], ["zprv", 0x04b2430c, true, "mainnet"],
  ["tpub", 0x043587cf, false, "testnet"], ["tprv", 0x04358394, true, "testnet"],
  ["upub", 0x044a5262, false, "testnet"], ["uprv", 0x044a4e28, true, "testnet"],
  ["vpub", 0x045f1cf6, false, "testnet"], ["vprv", 0x045f18bc, true, "testnet"],
];

test("the extended-key fixtures decode with their published version and checksum", () => {
  assert.equal(withChecksum(xkeyBody(TV1_XPRV)), TV1_XPRV);
  assert.equal(withChecksum(xkeyBody(TV1_XPUB)), TV1_XPUB);
  assert.equal(withChecksum(xkeyBody(BIP84_ZPUB)), BIP84_ZPUB);
  assert.equal(new DataView(xkeyBody(BIP84_ZPRV).slice().buffer).getUint32(0, false), 0x04b2430c);
});

test("a published xprv and xpub are classified as extended keys, as their exact bytes", () => {
  for (const [text, isPrivate, prefix] of [[TV1_XPRV, true, "xprv"], [TV1_XPUB, false, "xpub"], [BIP84_ZPRV, true, "zprv"], [BIP84_ZPUB, false, "zpub"]]) {
    const input = bytesOf(text);
    const result = classifyExtendedKeyPayload(input);
    assert.equal(result.format, "xkey", prefix);
    assert.equal(result.isPrivate, isPrivate, prefix);
    assert.equal(result.prefix, prefix);
    assert.equal(result.network, "mainnet");
    assert.ok(result.bytes instanceof Uint8Array);
    assert.deepEqual([...result.bytes], [...bytesOf(text)], `${prefix}: the offered bytes are not the key's`);
    assert.notEqual(result.bytes.buffer, input.buffer, "the result must be the caller's own copy");
    assert.deepEqual([...input], [...bytesOf(text)], "the caller's payload must be left for the caller to wipe");
  }
});

test("every single-signature SLIP-132 version is classified with its prefix and network", () => {
  for (const [prefix, version, isPrivate, network] of SLIP132) {
    const text = reversion(isPrivate ? TV1_XPRV : TV1_XPUB, version);
    assert.ok(text.startsWith(prefix), `fixture ${prefix}: ${text.slice(0, 4)}`);
    const result = classifyExtendedKeyPayload(bytesOf(text));
    assert.equal(result.format, "xkey", prefix);
    assert.equal(result.prefix, prefix);
    assert.equal(result.isPrivate, isPrivate, prefix);
    assert.equal(result.network, network, prefix);
  }
});

test("ASCII whitespace around the key is dropped, as the typed field trims it", () => {
  for (const text of [`${TV1_XPUB}\n`, `${TV1_XPUB}\r\n`, ` ${TV1_XPRV}\t`, `\n${BIP84_ZPUB} `]) {
    const result = classifyExtendedKeyPayload(bytesOf(text));
    assert.equal(result.format, "xkey", JSON.stringify(text.slice(0, 6)));
    assert.deepEqual([...result.bytes], [...bytesOf(text.trim())]);
  }
});

test("anything the typed field would not take as a single-signature key is unknown", () => {
  const flip = (text) => text.slice(0, -1) + (text.endsWith("1") ? "2" : "1");
  const refused = {
    "bad checksum": flip(TV1_XPUB),
    "bad checksum, private": flip(TV1_XPRV),
    "truncated by one": TV1_XPUB.slice(0, -1),
    "truncated": TV1_XPRV.slice(0, 100),
    "one character too many": TV1_XPUB + "1",
    "space inside": TV1_XPUB.slice(0, 50) + " " + TV1_XPUB.slice(50),
    "line break inside": TV1_XPRV.slice(0, 50) + "\n" + TV1_XPRV.slice(50),
    "key-origin prefix": `[3442193e/84h/0h/0h]${BIP84_ZPUB}`,
    "key-origin prefix, apostrophes": `[3442193e/84'/0'/0']${BIP84_ZPUB}`,
    "descriptor": `wpkh(${TV1_XPUB}/0/*)`,
    "derivation suffix": `${TV1_XPUB}/0/*`,
    "quoted": `"${TV1_XPUB}"`,
    "multisig Zpub (SLIP-132 0x02aa7ed3)": reversion(TV1_XPUB, 0x02aa7ed3),
    "multisig Ypub (SLIP-132 0x0295b43f)": reversion(TV1_XPUB, 0x0295b43f),
    "multisig Vprv (SLIP-132 0x02575048)": reversion(TV1_XPRV, 0x02575048),
    "Litecoin Ltub (0x019da462)": reversion(TV1_XPUB, 0x019da462),
    "unknown version": reversion(TV1_XPUB, 0x01020304),
    "xprv version on a public key": reversion(TV1_XPUB, 0x0488ade4),
    "xpub version on a private key": reversion(TV1_XPRV, 0x0488b21e),
    "a WIF": "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn",
    "a Standard SeedQR": "0000".repeat(11) + "0003",
    "seed words": ABANDON_12,
    "plain text": "hello world",
    "empty": "",
    "only whitespace": " \n ",
  };
  for (const [name, text] of Object.entries(refused)) {
    const result = classifyExtendedKeyPayload(bytesOf(text));
    assert.equal(result.format, "unknown", name);
    assert.equal(result.bytes, undefined, `${name}: a refusal must not carry the payload`);
  }
});

test("an oversized or non-ASCII payload is unknown, and the classifier refuses a non-buffer", () => {
  assert.equal(classifyExtendedKeyPayload(bytesOf(TV1_XPUB.repeat(40))).format, "unknown");
  assert.equal(classifyExtendedKeyPayload(bytesOf(TV1_XPUB + " ".repeat(4096))).format, "unknown");
  assert.equal(classifyExtendedKeyPayload(new Uint8Array(4096).fill(0x31)).format, "unknown");
  const wide = bytesOf(TV1_XPUB);
  wide[10] = 0xc3;
  assert.equal(classifyExtendedKeyPayload(wide).format, "unknown");
  assert.deepEqual(classifyExtendedKeyPayload(TV1_XPUB), { format: "unknown", length: 0 });
  assert.deepEqual(classifyExtendedKeyPayload(null), { format: "unknown", length: 0 });
});

// The seed and WIF scans keep their classifier: an extended key is still
// unknown there, so neither panel starts offering one.
test("the shared classifier still reports an extended key as unknown", () => {
  for (const text of [TV1_XPRV, TV1_XPUB, BIP84_ZPUB]) assert.equal(classifyQrPayload(bytesOf(text)).format, "unknown");
});
