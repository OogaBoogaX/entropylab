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

test("a 12- or 24-word phrase with a wrong checksum is unknown", () => {
  const cases = [
    ["12 words", Array(12).fill("abandon").join(" "), ABANDON_12, 12],
    ["24 words", Array(24).fill("abandon").join(" "), ABANDON_24, 24],
  ];
  for (const [label, text, controlText, wordCount] of cases) {
    const payload = bytesOf(text);
    assert.deepEqual(
      classifyQrPayload(payload),
      { format: "unknown", length: payload.length },
      `${label}: wrong checksum`,
    );
    const control = classifyQrPayload(bytesOf(controlText));
    assert.equal(control.format, "words", `${label}: valid control`);
    assert.equal(control.words, wordCount, `${label}: valid control word count`);
  }
});

test("a word outside the English list is unknown even when a listed word would make the phrase valid", () => {
  const middle = Array(10).fill("abandon");
  const invalidAbility = bytesOf(["abilitx", ...middle, "accuse"].join(" "));
  assert.deepEqual(
    classifyQrPayload(invalidAbility),
    { format: "unknown", length: invalidAbility.length },
    "abilitx is not a word",
  );
  const abilityControl = classifyQrPayload(bytesOf(["ability", ...middle, "accuse"].join(" ")));
  assert.equal(abilityControl.format, "words", "ability is the valid one-letter control");
  assert.deepEqual(
    [...abilityControl.indices],
    [1, ...Array(10).fill(0), bip39English.indexOf("accuse")],
    "the control has the expected word numbers",
  );

  const invalidAbandon = bytesOf(ABANDON_12.replace(/^abandon/, "abandom"));
  assert.deepEqual(
    classifyQrPayload(invalidAbandon),
    { format: "unknown", length: invalidAbandon.length },
    "abandom is not a word",
  );
  assert.equal(classifyQrPayload(bytesOf(ABANDON_12)).format, "words", "abandon is the valid control");
});

test("Standard SeedQR takes word 2047 and rejects non-digit characters", () => {
  const zooDigits = "2047".repeat(11) + "0007";
  assert.equal(zooDigits.length, 48, "the zoo fixture has 12 groups");
  const zoo = classifyQrPayload(bytesOf(zooDigits));
  assert.equal(zoo.format, "standard-seedqr", "word number 2047 is accepted");
  assert.equal(zoo.words, 12);
  assert.deepEqual([...zoo.indices], [...Array(11).fill(2047), 7]);

  const tenThenNine = "0010" + "0000".repeat(10) + "0009";
  assert.equal(tenThenNine.length, 48);
  const tenControl = classifyQrPayload(bytesOf(tenThenNine));
  assert.equal(tenControl.format, "standard-seedqr", "the 0010 control is valid");
  assert.deepEqual([...tenControl.indices], [10, ...Array(10).fill(0), 9]);

  const entropy = Uint8Array.from([0x01, 0x20, ...Array(14).fill(0)]);
  const nineFirstDigits = Array.from(
    indicesFromEntropy(entropy),
    (index) => String(index).padStart(4, "0"),
  ).join("");
  assert.equal(nineFirstDigits.length, 48);
  assert.ok(nineFirstDigits.startsWith("0009"), "the first word number is 9");
  const nineControl = classifyQrPayload(bytesOf(nineFirstDigits));
  assert.equal(nineControl.format, "standard-seedqr", "the 0009 control is valid");

  // Without a digit check, "000:" arithmetic gives 10 and "001/" gives 9.
  const cases = [
    ["colon in the first group", "000:" + tenThenNine.slice(4)],
    ["slash in the first group", "001/" + nineFirstDigits.slice(4)],
    ["colon as the last character", nineFirstDigits.slice(0, -1) + ":"],
    ["slash as the last character", nineFirstDigits.slice(0, -1) + "/"],
    ["slash as the last character, counting as the right number", tenThenNine.slice(0, -4) + "001/"],
  ];
  for (const [label, digits] of cases) {
    assert.equal(digits.length, 48, label);
    assert.deepEqual(
      classifyQrPayload(bytesOf(digits)),
      { format: "unknown", length: 48 },
      label,
    );
  }
});

test("16 bytes are CompactSeedQR entropy only when they are not text", () => {
  const payloadWith = (tail) => Uint8Array.from([
    ...bytesOf("a".repeat(16 - tail.length)),
    ...tail,
  ]);
  const compactCases = [
    ["U+0000", [0x00]],
    ["U+001F", [0x1f]],
    ["U+007F", [0x7f]],
    ["U+0080", [0xc2, 0x80]],
    ["U+009F", [0xc2, 0x9f]],
    ["invalid UTF-8 byte ff", [0xff]],
  ];
  for (const [label, tail] of compactCases) {
    const payload = payloadWith(tail);
    assert.equal(payload.length, 16, label);
    const result = classifyQrPayload(payload);
    assert.equal(result.format, "compact-seedqr", label);
    assert.equal(result.words, 12, label);
  }

  const textCases = [
    ["tab", [0x09], [0x00]],
    ["line feed", [0x0a], [0x00]],
    ["carriage return", [0x0d], [0x00]],
    ["space", [0x20], [0x1f]],
    ["tilde", [0x7e], [0x7f]],
    ["U+00A0", [0xc2, 0xa0], [0xc2, 0x80]],
  ];
  for (const [label, tail, controlTail] of textCases) {
    const payload = payloadWith(tail);
    assert.equal(payload.length, 16, `${label}: payload length`);
    assert.deepEqual(
      classifyQrPayload(payload),
      { format: "unknown", length: 16 },
      `${label}: text is unknown`,
    );
    const controlPayload = payloadWith(controlTail);
    assert.equal(controlPayload.length, 16, `${label}: control length`);
    const control = classifyQrPayload(controlPayload);
    assert.equal(control.format, "compact-seedqr", `${label}: non-text control`);
    assert.equal(control.words, 12, `${label}: non-text control word count`);
  }
});

test("non-Uint8Array values are unknown and extended-key payloads are limited to 256 bytes", () => {
  const standardArray = Array.from(bytesOf(seedQrDigits(ABANDON_12)));
  const xpubArray = Array.from(bytesOf(TV1_XPUB));
  const cases = [
    ["null", null, null],
    ["undefined", undefined, undefined],
    ["valid phrase text", ABANDON_12, ABANDON_12],
    ["an array of payload numbers", standardArray, xpubArray],
  ];
  for (const [label, qrInput, extendedInput] of cases) {
    assert.deepEqual(
      classifyQrPayload(qrInput),
      { format: "unknown", length: 0 },
      `${label}: QR classifier`,
    );
    assert.deepEqual(
      classifyExtendedKeyPayload(extendedInput),
      { format: "unknown", length: 0 },
      `${label}: extended-key classifier`,
    );
  }
  assert.equal(classifyQrPayload(bytesOf(ABANDON_12)).format, "words", "phrase bytes are the accepted control");
  assert.equal(
    classifyQrPayload(Uint8Array.from(standardArray)).format,
    "standard-seedqr",
    "Standard SeedQR bytes are the accepted control",
  );
  assert.equal(
    classifyExtendedKeyPayload(Uint8Array.from(xpubArray)).format,
    "xkey",
    "xpub bytes are the accepted control",
  );

  const atCap = bytesOf(TV1_XPUB + " ".repeat(256 - TV1_XPUB.length));
  assert.equal(atCap.length, 256);
  const accepted = classifyExtendedKeyPayload(atCap);
  assert.equal(accepted.format, "xkey", "256 bytes with trailing spaces are accepted");
  assert.ok(
    Buffer.from(accepted.bytes).equals(Buffer.from(bytesOf(TV1_XPUB))),
    "the accepted result is the exact xpub text",
  );
  const overCap = bytesOf(TV1_XPUB + " ".repeat(257 - TV1_XPUB.length));
  assert.equal(overCap.length, 257);
  assert.deepEqual(
    classifyExtendedKeyPayload(overCap),
    { format: "unknown", length: 257 },
    "257 bytes are refused",
  );
});

test("classification wipes secret working copies and preserves inputs and returned values", () => {
  const sequence = (length) => Array.from({ length }, (_, index) => index + 1);
  // A Uint16Array is wiped through its byte view: the bytes use the machine's own order.
  const indexBytes = (indices) => new Uint8Array(Uint16Array.from(indices).buffer);
  const digitsFor = (indices) => indices.map((index) => String(index).padStart(4, "0")).join("");
  const oneToTwelve = sequence(12);
  const oneToEleven = oneToTwelve.slice(0, 11);
  const badChecksumDigits = bytesOf(digitsFor(oneToTwelve));
  const outOfRangeDigits = bytesOf(digitsFor([...oneToEleven, 2048]));
  const badChecksumWords = bytesOf(oneToTwelve.map((index) => bip39English[index]).join(" "));
  const unknownLastWord = bytesOf([
    ...oneToEleven.map((index) => bip39English[index]),
    "abilitx",
  ].join(" "));
  const twelveIndexBytes = indexBytes(oneToTwelve);
  const elevenIndicesAndZero = indexBytes([...oneToEleven, 0]);

  const validEntropy = Uint8Array.from(sequence(16));
  const validIndices = Array.from(indicesFromEntropy(validEntropy));
  const validStandardInput = bytesOf(digitsFor(validIndices));
  const validIndexBytes = indexBytes(validIndices);

  const wifKeyBytes = Uint8Array.from(sequence(32));
  const wifText = wifFor(Uint8Array.from(wifKeyBytes), { testnet: false, compressed: true });
  const wifInput = bytesOf(wifText);
  const wifTextBytes = bytesOf(wifText);
  const xprvInput = bytesOf(TV1_XPRV);
  const xprvPayload = Uint8Array.from(xkeyBody(TV1_XPRV));
  assert.equal(xprvPayload.length, 78, "the decoded xprv fixture has a 78-byte payload");

  const records = [];
  const expectWipe = (label, expected) => {
    const matches = records.filter(({ before }) =>
      before.length === expected.length && Buffer.from(before).equals(Buffer.from(expected))
    );
    const count = matches.length;
    assert.ok(count >= 1, label);
    assert.ok(
      matches.every(({ array }) => array.every((byte) => byte === 0)),
      `${label}: every matching array is zero`,
    );
  };
  const run = (label, input, action) => {
    const before = Uint8Array.from(input);
    records.length = 0;
    const result = action();
    assert.ok(
      input.length === before.length && Buffer.from(input).equals(Buffer.from(before)),
      `${label}: caller input is unchanged`,
    );
    return result;
  };

  const originalFill = Object.getPrototypeOf(Uint8Array.prototype).fill;
  const ownFill = Object.getOwnPropertyDescriptor(Uint8Array.prototype, "fill");
  Uint8Array.prototype.fill = function (...args) {
    if (args[0] === 0) {
      records.push({ array: this, before: Uint8Array.from(this) });
    }
    return originalFill.apply(this, args);
  };
  try {
    const refusalCases = [
      ["Standard SeedQR with a wrong checksum", badChecksumDigits, twelveIndexBytes],
      ["Standard SeedQR with word number 2048", outOfRangeDigits, elevenIndicesAndZero],
      ["words with a wrong checksum", badChecksumWords, twelveIndexBytes],
      ["words with an unknown last word", unknownLastWord, elevenIndicesAndZero],
    ];
    for (const [label, input, expected] of refusalCases) {
      const result = run(label, input, () => classifyQrPayload(input));
      assert.deepEqual(
        result,
        { format: "unknown", length: input.length },
        `${label}: unknown result`,
      );
      expectWipe(`${label}: index bytes were wiped`, expected);
    }

    const standard = run(
      "valid Standard SeedQR",
      validStandardInput,
      () => classifyQrPayload(validStandardInput),
    );
    assert.equal(standard.format, "standard-seedqr", "valid Standard SeedQR is accepted");
    expectWipe("valid Standard SeedQR: entropy was wiped", validEntropy);
    expectWipe("valid Standard SeedQR: comparison indices were wiped", validIndexBytes);
    assert.deepEqual([...standard.indices], validIndices, "the returned indices are intact");
    assert.ok(standard.indices.some((index) => index !== 0), "the returned indices were not zeroed");

    const wif = run("valid WIF", wifInput, () => classifyQrPayload(wifInput));
    assert.equal(wif.format, "wif", "valid WIF is accepted");
    expectWipe("valid WIF: private key bytes were wiped", wifKeyBytes);
    expectWipe("valid WIF: working text copy was wiped", wifTextBytes);
    assert.ok(
      Buffer.from(wif.bytes).equals(Buffer.from(wifTextBytes)),
      "the returned WIF bytes are still the text",
    );

    const xprv = run(
      "valid xprv",
      xprvInput,
      () => classifyExtendedKeyPayload(xprvInput),
    );
    assert.equal(xprv.format, "xkey", "valid xprv is accepted");
    expectWipe("valid xprv: decoded payload was wiped", xprvPayload);
  } finally {
    if (ownFill) Object.defineProperty(Uint8Array.prototype, "fill", ownFill);
    else Reflect.deleteProperty(Uint8Array.prototype, "fill");
  }
});

test("copies made with slice() from scanned WIF bytes are zeroed, except the returned bytes", () => {
  const key = Uint8Array.from({ length: 32 }, (_, index) => index + 1);
  const text = wifFor(key);

  const scan = (input) => {
    const copies = [];
    const originalSlice = Object.getPrototypeOf(Uint8Array.prototype).slice;
    const ownSlice = Object.getOwnPropertyDescriptor(Uint8Array.prototype, "slice");
    Object.defineProperty(Uint8Array.prototype, "slice", {
      configurable: true,
      writable: true,
      value: function (...args) {
        const result = Reflect.apply(originalSlice, this, args);
        if (this === input) copies.push(result);
        return result;
      },
    });

    let result;
    try {
      result = classifyQrPayload(input);
    } finally {
      if (ownSlice) {
        Object.defineProperty(Uint8Array.prototype, "slice", ownSlice);
      } else {
        Reflect.deleteProperty(Uint8Array.prototype, "slice");
      }
    }
    return { result, copies };
  };

  const input = bytesOf(text);
  const { result, copies } = scan(input);
  assert.equal(result.format, "wif");
  assert.ok(copies.includes(result.bytes));
  assert.ok(Buffer.from(result.bytes).equals(Buffer.from(text)));

  const otherCopies = copies.filter((copy) => copy !== result.bytes);
  assert.ok(otherCopies.length >= 1);
  for (const copy of otherCopies) {
    assert.equal(copy.length, input.length);
    assert.ok(copy.every((byte) => byte === 0));
  }
  assert.ok(Buffer.from(input).equals(Buffer.from(text)));

  const badText = text.slice(0, -1) + (text.endsWith("1") ? "2" : "1");
  const bad = scan(bytesOf(badText));
  assert.deepEqual(bad.result, { format: "unknown", length: 52 });
  assert.ok(bad.copies.length >= 1);
  for (const copy of bad.copies) {
    assert.ok(copy.every((byte) => byte === 0));
  }
});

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
