// Tests for src/js/network-check.js using Node's built-in test runner.
// The module is a browser IIFE, so each test executes it inside a sandbox
// with stubbed document/navigator/window globals and asserts how it treats
// the #network-status tag.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { containsMainnetPrivateKey, createOnlineLockState, isMainnetPrivateKeyBytes, isMainnetPrivateKeyText, isOnline, lockDecision } from "../src/js/online-lock.js";
import { PassphraseVault, bindVaultField } from "../src/js/passphrase-vault.js";
import { base58checkDecode as repoBase58checkDecode, base58checkEncode as repoBase58checkEncode } from "../src/js/base58.js";
import vm from "node:vm";
import { mountKeyScan } from "../src/js/qr-key-scan.js";
import { MiniDocument } from "./mini-dom.mjs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { hex as codersHex } from "../src/js/coders.js";

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const read = (path) => readFileSync(join(root, path), "utf8");
const src = read("src/js/network-check.js");

const ONLINE_LOCK_MAINNET_COMPRESSED = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn";
const ONLINE_LOCK_MAINNET_UNCOMPRESSED = "5HpHagT65TZzG1PH3CSu63k8DbpvD8s5ip4nEB3kEsreAnchuDf";
const ONLINE_LOCK_TESTNET_WIF = "cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87JcbXMTcA";
// BIP-32 test vector 1, master private key.
const ONLINE_LOCK_XPRV = "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi";
const ONLINE_LOCK_TPRV = "tprv8ZgxMBicQKsPd7Uf69XL1XwhmjHopUGep8GuEiJDZmbQz6o58LninorQAfcKZWARbtRtfnLcJ5MQ2AtHcQJCCRUcMRvmDUjyEmNUWwx8UbK";
const ONLINE_LOCK_XPUB = "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8";

// Independent Base58Check for the WIF and extended-key fixtures (Bitcoin
// wiki, "Base58Check encoding"): Base58 over BigInt, with the first four
// bytes of SHA256(SHA256(payload)) as the checksum. The network-check CI job
// installs no npm packages, so this file may import only node: built-ins and
// repo files under src/js. Unqualified Base58Check calls below use this
// codec; repoBase58* is reserved for the cross-check and base58.js's own pin.
const ONLINE_LOCK_BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const onlineLockBase58Encode = (bytes) => {
  let value = 0n;
  for (const byte of bytes) value = (value << 8n) | BigInt(byte);
  let text = "";
  while (value > 0n) {
    text = ONLINE_LOCK_BASE58_ALPHABET[Number(value % 58n)] + text;
    value /= 58n;
  }
  for (const byte of bytes) {
    if (byte !== 0) break;
    text = `1${text}`;
  }
  return text;
};
const onlineLockBase58Decode = (text) => {
  let value = 0n;
  for (const character of text) {
    const digit = ONLINE_LOCK_BASE58_ALPHABET.indexOf(character);
    if (digit < 0) throw new Error("Invalid Base58 character.");
    value = value * 58n + BigInt(digit);
  }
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
const onlineLockSha256d = (bytes) => {
  const first = createHash("sha256").update(bytes).digest();
  const second = createHash("sha256").update(first).digest();
  first.fill(0);
  return second;
};
const ONLINE_LOCK_BASE58CHECK = {
  encode: (payload) => {
    const hash = onlineLockSha256d(payload);
    const framed = Uint8Array.from([...payload, ...hash.subarray(0, 4)]);
    try {
      return onlineLockBase58Encode(framed);
    } finally {
      framed.fill(0);
      hash.fill(0);
    }
  },
  decode: (text) => {
    const framed = onlineLockBase58Decode(text);
    if (framed.length < 4) {
      framed.fill(0);
      throw new Error("Invalid Base58Check string.");
    }
    const payload = framed.slice(0, -4);
    const hash = onlineLockSha256d(payload);
    let mismatch = 0;
    for (let index = 0; index < 4; index++) mismatch |= framed[framed.length - 4 + index] ^ hash[index];
    framed.fill(0);
    hash.fill(0);
    if (mismatch !== 0) {
      payload.fill(0);
      throw new Error("Invalid Base58Check string.");
    }
    return payload;
  },
};
const base58checkDecode = ONLINE_LOCK_BASE58CHECK.decode;
const base58checkEncode = ONLINE_LOCK_BASE58CHECK.encode;

// The BIP-32/SLIP-132 payload rules, checked against the independent codec.
const onlineLockMainnetPayload = (payload) => {
  if (payload.length === 33) return payload[0] === 0x80;
  if (payload.length === 34) return payload[0] === 0x80 && payload[33] === 0x01;
  if (payload.length !== 78) return false;
  const version = new DataView(payload.buffer, payload.byteOffset, 4).getUint32(0, false);
  return [0x0488ade4, 0x049d7878, 0x04b2430c, 0x0295b005, 0x02aa7a99].includes(version);
};
const onlineLockChecksumText = (text) => {
  let payload = null;
  try {
    payload = base58checkDecode(text);
    return onlineLockMainnetPayload(payload);
  } catch {
    return false;
  } finally {
    payload?.fill(0);
  }
};
const onlineLockChecksumBytes = (bytes) => onlineLockChecksumText(new TextDecoder().decode(bytes));

test("the independent Base58Check codec and base58.js agree on every fixture", () => {
  for (const text of [
    ONLINE_LOCK_MAINNET_COMPRESSED,
    ONLINE_LOCK_MAINNET_UNCOMPRESSED,
    ONLINE_LOCK_TESTNET_WIF,
    ONLINE_LOCK_XPRV,
    ONLINE_LOCK_TPRV,
    ONLINE_LOCK_XPUB,
  ]) {
    const payload = base58checkDecode(text);
    const repoPayload = repoBase58checkDecode(text);
    try {
      assert.deepEqual(Array.from(repoPayload), Array.from(payload), `${text.slice(0, 12)}: decode`);
      assert.equal(base58checkEncode(payload), text, `${text.slice(0, 12)}: independent encode`);
      assert.equal(repoBase58checkEncode(payload), text, `${text.slice(0, 12)}: base58.js encode`);
    } finally {
      payload.fill(0);
      repoPayload.fill(0);
    }
  }
});

test("online-lock counts only an explicit false onLine value as offline", () => {
  assert.equal(isOnline({ onLine: true }), true);
  assert.equal(isOnline({ onLine: false }), false);
  assert.equal(isOnline({ onLine: undefined }), true);
  assert.equal(isOnline({}), true);
  assert.equal(isOnline(), true, "a missing navigator is online");
  assert.equal(isOnline("offline"), true, "an unknown value is online");
  assert.equal(isOnline({ onLine: "false" }), true, "the string false is not the boolean false");
});

test("online-lock recognises only the specified mainnet private-key shapes", () => {
  const diceRolls = ["5", ...Array(50).fill("3")].join(" ");
  const spacedWif = `${ONLINE_LOCK_MAINNET_COMPRESSED.slice(0, 26)} ${ONLINE_LOCK_MAINNET_COMPRESSED.slice(26)}`;
  const lineWrappedWif = `${ONLINE_LOCK_MAINNET_COMPRESSED.slice(0, 26)}\n${ONLINE_LOCK_MAINNET_COMPRESSED.slice(26)}`;
  const twiceWrappedWif = `${ONLINE_LOCK_MAINNET_COMPRESSED.slice(0, 17)}\n${ONLINE_LOCK_MAINNET_COMPRESSED.slice(17, 34)}\n${ONLINE_LOCK_MAINNET_COMPRESSED.slice(34)}`;
  const fourPieceWif = `${ONLINE_LOCK_MAINNET_COMPRESSED.slice(0, 13)}\n${ONLINE_LOCK_MAINNET_COMPRESSED.slice(13, 26)}\n${ONLINE_LOCK_MAINNET_COMPRESSED.slice(26, 39)}\n${ONLINE_LOCK_MAINNET_COMPRESSED.slice(39)}`;
  const fourPieceSpacedWif = fourPieceWif.split("\n").join(" ");
  const fourPieceXprv = `${ONLINE_LOCK_XPRV.slice(0, 28)}\n${ONLINE_LOCK_XPRV.slice(28, 56)}\n${ONLINE_LOCK_XPRV.slice(56, 84)}\n${ONLINE_LOCK_XPRV.slice(84)}`;
  const uppercasePhrase = "LEGAL THANK ABLE WAVE YEAR AUNT ARMY SAME SAND SEAT SEED GUESS";
  const digitFreeWif = "KwDiBfQgGbjEhKnhXJuHLrciVrZiqYjgdMrFUsVHnoWnKwDiBfQg".slice(0, 52);
  const chunkedDigitFreeWif = digitFreeWif.match(/.{1,4}/g).join(" ");
  // BIP-39's published 128-bit zero-entropy vector.
  const bip39Phrase = `${"abandon ".repeat(11)}about`;
  // Thirteen real four-letter BIP-39 prefixes: 52 Base58 letters, no I or O.
  const abbreviatedPhrase = "LEGA THAN ABLE WAVE YEAR AUNT ARMY SAME SAND SEAT SEED GUES KEEP";
  const compactAbbreviatedPhrase = abbreviatedPhrase.replace(/\s/g, "");
  assert.equal(diceRolls.split(" ").length, 51);
  assert.equal(digitFreeWif.length, 52);
  assert.match(digitFreeWif, /^K[1-9A-HJ-NP-Za-km-z]{51}$/);
  assert.equal(/\d/.test(digitFreeWif), false);
  assert.equal(chunkedDigitFreeWif.split(" ").length, 13);
  assert.equal(bip39Phrase.split(" ").length, 12);
  assert.equal(abbreviatedPhrase.split(" ").length, 13);
  assert.ok(abbreviatedPhrase.split(" ").every((piece) => piece.length === 4));
  assert.equal(compactAbbreviatedPhrase.length, 52);
  assert.match(compactAbbreviatedPhrase, /^L[1-9A-HJ-NP-Za-km-z]{51}$/);
  for (const text of [
    ONLINE_LOCK_MAINNET_COMPRESSED,
    ONLINE_LOCK_MAINNET_UNCOMPRESSED,
    `  ${ONLINE_LOCK_MAINNET_COMPRESSED}\n`,
    ONLINE_LOCK_XPRV,
    `  ${ONLINE_LOCK_XPRV}\n`,
    `${ONLINE_LOCK_XPRV.slice(0, 47)}\n${ONLINE_LOCK_XPRV.slice(47)}`,
    `${ONLINE_LOCK_XPRV.slice(0, 31)} ${ONLINE_LOCK_XPRV.slice(31, 79)} ${ONLINE_LOCK_XPRV.slice(79)}`,
    spacedWif,
    lineWrappedWif,
    twiceWrappedWif,
    fourPieceWif,
    fourPieceSpacedWif,
    digitFreeWif,
    chunkedDigitFreeWif,
    fourPieceXprv,
  ]) assert.equal(isMainnetPrivateKeyText(text), true, text.slice(0, 12));

  const withZero = `K${"1".repeat(49)}0`;
  const withO = `K${"1".repeat(49)}O`;
  assert.equal(withZero.length, 51);
  assert.equal(withO.length, 51);
  for (const text of [
    ONLINE_LOCK_TESTNET_WIF,
    ONLINE_LOCK_TPRV,
    ONLINE_LOCK_XPUB,
    withZero,
    withO,
    ONLINE_LOCK_MAINNET_UNCOMPRESSED.slice(0, -1),
    "legal winner thank year wave sausage worth useful legal winner thank yellow",
    bip39Phrase,
    abbreviatedPhrase,
    uppercasePhrase,
    uppercasePhrase.split(" ").join("\n"),
    uppercasePhrase.toLowerCase(),
  ]) assert.equal(isMainnetPrivateKeyText(text), false, text.slice(0, 12));
  assert.equal(isMainnetPrivateKeyText(compactAbbreviatedPhrase), true, "the same letters without spaces have the compressed-WIF shape");
  // Compacting these digits gives them an uncompressed-WIF shape, and their
  // digit pieces are not a word list. The shape alone is not a complete
  // mainnet key, so the validating decision level does not clear them.
  assert.equal(isMainnetPrivateKeyText(diceRolls), true);
});

test("online-lock ignores non-ASCII characters in WIF and xprv text", () => {
  for (const separator of ["\u200B", "\u200C", "\u200D", "\u2060", "\uFEFF", "\u00AD", "\u200E", "\uFE0F", "\u2063", "\u034F", "\u180B", "\u180C", "\u180D", "\u180F", "\u3000"]) {
    const label = `U+${separator.codePointAt(0).toString(16).toUpperCase()}`;
    const wif = `${ONLINE_LOCK_MAINNET_COMPRESSED.slice(0, 26)}${separator}${ONLINE_LOCK_MAINNET_COMPRESSED.slice(26)}`;
    const xprv = `${ONLINE_LOCK_XPRV.slice(0, 47)}${separator}${ONLINE_LOCK_XPRV.slice(47)}`;
    assert.equal(isMainnetPrivateKeyText(wif), true, `${label} inside a mainnet WIF`);
    assert.equal(isMainnetPrivateKeyText(xprv), true, `${label} inside a mainnet xprv`);
  }
  assert.equal(isMainnetPrivateKeyText(`\uFEFF${ONLINE_LOCK_MAINNET_COMPRESSED}`), true, "a byte-order mark before a mainnet WIF");
  // The word-list exemption still splits on whitespace alone.
  assert.equal(isMainnetPrivateKeyText(`${"abandon ".repeat(11)}about`), false);
  // A kana phrase built from BIP-39 Japanese words, used only to show that
  // non-ASCII text cannot form a WIF.
  const japanesePhrase = `${"あいこくしん ".repeat(11)}あおぞら`;
  assert.equal(japanesePhrase.split(" ").length, 12);
  assert.equal(isMainnetPrivateKeyText(japanesePhrase), false);
});

test("online-lock recognises mainnet private-key shapes in vault bytes", () => {
  const encode = (text) => new TextEncoder().encode(text);
  for (const text of [ONLINE_LOCK_MAINNET_COMPRESSED, ONLINE_LOCK_MAINNET_UNCOMPRESSED, ONLINE_LOCK_XPRV]) {
    assert.equal(isMainnetPrivateKeyBytes(encode(text)), true, text.slice(0, 12));
  }
  const withZero = `K${"1".repeat(49)}0`;
  assert.equal(withZero.length, 51);
  for (const text of [ONLINE_LOCK_TESTNET_WIF, ONLINE_LOCK_TPRV, withZero]) {
    assert.equal(isMainnetPrivateKeyBytes(encode(text)), false, text.slice(0, 12));
  }
  const spacedWif = `${ONLINE_LOCK_MAINNET_COMPRESSED.slice(0, 26)} \n${ONLINE_LOCK_MAINNET_COMPRESSED.slice(26)}`;
  assert.equal(isMainnetPrivateKeyBytes(encode(spacedWif)), true, "ASCII whitespace is skipped");

  for (const separator of ["\u0000", "\u0008", "\u000b", "\u001f", "\u007f"]) {
    const separatedWif = `${ONLINE_LOCK_MAINNET_COMPRESSED.slice(0, 26)}${separator}${ONLINE_LOCK_MAINNET_COMPRESSED.slice(26)}`;
    const label = `U+${separator.codePointAt(0).toString(16).toUpperCase()}`;
    assert.equal(isMainnetPrivateKeyText(separatedWif, onlineLockChecksumText), true, `${label} in text`);
    assert.equal(isMainnetPrivateKeyBytes(encode(separatedWif), onlineLockChecksumBytes), true, `${label} in vault bytes`);
  }

  for (const separator of ["\u00a0", "\u2003", "\u3000", "\ufeff"]) {
    const separatedWif = `${ONLINE_LOCK_MAINNET_COMPRESSED.slice(0, 26)}${separator}${ONLINE_LOCK_MAINNET_COMPRESSED.slice(26)}`;
    assert.equal(isMainnetPrivateKeyBytes(encode(separatedWif)), true, `U+${separator.codePointAt(0).toString(16)} is skipped`);
  }
  const wifShapedAscii = `K${"1".repeat(50)}`;
  const nonAsciiSuffix = `${wifShapedAscii}\u00a2`;
  assert.equal(wifShapedAscii.length, 51);
  assert.equal(encode(nonAsciiSuffix).length, 53);
  assert.equal(isMainnetPrivateKeyBytes(encode(nonAsciiSuffix)), true, "non-ASCII junk cannot hide 51 Base58 bytes");
  const nbspTestnetWif = `${ONLINE_LOCK_TESTNET_WIF.slice(0, 26)}\u00a0${ONLINE_LOCK_TESTNET_WIF.slice(26)}`;
  assert.equal(isMainnetPrivateKeyBytes(encode(nbspTestnetWif)), false, "skipping non-ASCII bytes does not make a testnet WIF mainnet");
});

test("online-lock classifies private-key shapes in any ArrayBuffer view, not only byte arrays", () => {
  // A DataView is an ArrayBuffer view without BYTES_PER_ELEMENT, so the
  // byte-view guard read it as "not a mainnet key": a mainnet WIF held in
  // such a view would escape the clear-key decision on a test network.
  const encode = (text) => new TextEncoder().encode(text);
  const view = (text) => {
    const bytes = encode(text);
    return new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  };
  assert.equal(isMainnetPrivateKeyBytes(view(ONLINE_LOCK_MAINNET_COMPRESSED)), true, "a DataView over a mainnet WIF");
  assert.equal(isMainnetPrivateKeyBytes(view(ONLINE_LOCK_MAINNET_UNCOMPRESSED)), true, "a DataView over an uncompressed mainnet WIF");
  assert.equal(isMainnetPrivateKeyBytes(view(ONLINE_LOCK_XPRV)), true, "a DataView over a mainnet xprv");
  assert.equal(isMainnetPrivateKeyBytes(view(ONLINE_LOCK_MAINNET_COMPRESSED), onlineLockChecksumBytes), true, "a DataView's bytes must reach the checksum validator");
  assert.equal(isMainnetPrivateKeyBytes(view(ONLINE_LOCK_TESTNET_WIF)), false, "a DataView over a testnet WIF");
  assert.equal(isMainnetPrivateKeyBytes(view(ONLINE_LOCK_TPRV)), false, "a DataView over a testnet xprv");
  // A view into the middle of a larger buffer reads only its own bytes.
  const framed = new Uint8Array(4 + ONLINE_LOCK_MAINNET_COMPRESSED.length + 4);
  framed.set(encode(ONLINE_LOCK_MAINNET_COMPRESSED), 4);
  assert.equal(isMainnetPrivateKeyBytes(new DataView(framed.buffer, 4, ONLINE_LOCK_MAINNET_COMPRESSED.length)), true, "a DataView with a non-zero byteOffset");
  // A non-view is still refused.
  assert.equal(isMainnetPrivateKeyBytes(Array.from(encode(ONLINE_LOCK_MAINNET_COMPRESSED))), false, "a plain array");
  assert.equal(isMainnetPrivateKeyBytes(ONLINE_LOCK_MAINNET_COMPRESSED), false, "a string");
});

test("online-lock requires Base58Check and a mainnet private version when validation is supplied", () => {
  // Choose each corruption with the independent Base58Check decoder,
  // preserving the WIF or extended-private-key shape while guaranteeing a
  // bad checksum.
  const badChecksum = (text) => {
    for (const last of ["m", "n", "o", "p", "q", "r", "s", "t"]) {
      const candidate = `${text.slice(0, -1)}${last}`;
      try {
        base58checkDecode(candidate);
      } catch {
        return candidate;
      }
    }
    throw new Error("could not construct a bad-checksum fixture");
  };
  const badWif = badChecksum(ONLINE_LOCK_MAINNET_COMPRESSED);
  const badXprv = badChecksum(ONLINE_LOCK_XPRV);
  const encode = (text) => new TextEncoder().encode(text);
  for (const text of [badWif, badXprv]) {
    assert.throws(() => base58checkDecode(text));
    assert.equal(isMainnetPrivateKeyText(text), true, "the no-callback form remains shape-only");
    assert.equal(isMainnetPrivateKeyText(text, onlineLockChecksumText), false);
    assert.equal(isMainnetPrivateKeyBytes(encode(text), onlineLockChecksumBytes), false);
  }

  // Re-version BIP-32 test vector 1 with the SLIP-132 private versions using
  // the independent Base58Check encoder. Only the version changes: depth and
  // every other payload byte remain as published, with no search for a
  // preferred prefix.
  const reversion = (version) => {
    const payload = base58checkDecode(ONLINE_LOCK_XPRV);
    try {
      assert.equal(payload.length, 78, "the BIP-32 fixture is an extended-key payload");
      const view = new DataView(payload.buffer, payload.byteOffset, payload.byteLength);
      view.setUint32(0, version, false);
      assert.equal(view.getUint32(0, false), version, "the re-versioned fixture has the wrong payload version");
      return base58checkEncode(payload);
    } finally {
      payload.fill(0);
    }
  };
  const slip132 = [
    0x049d7878, // yprv
    0x04b2430c, // zprv
    0x0295b005, // Yprv
    0x02aa7a99, // Zprv
  ].map(reversion);
  // SLIP-132's 0x0295b43f is Ypub, a public version, not Yprv.
  const ypubPayload = base58checkDecode(ONLINE_LOCK_XPRV);
  let ypub;
  try {
    new DataView(ypubPayload.buffer, ypubPayload.byteOffset, ypubPayload.byteLength).setUint32(0, 0x0295b43f, false);
    ypub = base58checkEncode(ypubPayload);
  } finally {
    ypubPayload.fill(0);
  }
  assert.equal(onlineLockChecksumText(ypub), false, "Ypub must not be mainnet-private");

  // A deterministic pseudo-random Base58 string with an independently verified
  // bad checksum is not mainnet. Every compact 110..112-character candidate
  // must nevertheless reach the supplied checksum/version hook.
  const base58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
  let randomState = 0x1411;
  const randomBase58 = (length) => Array.from({ length }, () => {
    randomState = (Math.imul(randomState, 1664525) + 1013904223) >>> 0;
    return base58Alphabet[randomState % 58];
  }).join("");
  const random111 = badChecksum(`1${randomBase58(110)}`);
  assert.match(random111, /^[1-9A-HJ-NP-Za-km-z]{111}$/);
  assert.doesNotMatch(random111, /^[xyzYZ]prv/);
  assert.throws(() => base58checkDecode(random111));
  assert.equal(isMainnetPrivateKeyText(random111), false, "the no-hook form remains prefix-only");
  assert.equal(isMainnetPrivateKeyBytes(encode(random111)), false, "the no-hook byte form remains prefix-only");
  assert.equal(isMainnetPrivateKeyText(random111, onlineLockChecksumText), false);
  assert.equal(isMainnetPrivateKeyBytes(encode(random111), onlineLockChecksumBytes), false);

  for (const length of [110, 111, 112]) {
    const candidate = badChecksum(`1${randomBase58(length - 1)}`);
    let seenText = "";
    assert.equal(isMainnetPrivateKeyText(candidate, (text) => {
      seenText = text;
      return onlineLockChecksumText(text);
    }), false);
    assert.equal(seenText, candidate, `${length}-character compact Base58 text was not offered to the checksum hook`);
  }
  let seenBytes = null;
  assert.equal(isMainnetPrivateKeyBytes(encode(random111), (bytes) => {
    seenBytes = Uint8Array.from(bytes);
    return onlineLockChecksumBytes(bytes);
  }), false);
  assert.deepEqual(seenBytes, encode(random111), "the byte classifier did not offer the same compact candidate to the checksum hook");

  for (const text of [
    ONLINE_LOCK_MAINNET_COMPRESSED,
    ONLINE_LOCK_MAINNET_UNCOMPRESSED,
    ONLINE_LOCK_XPRV,
    ...slip132,
  ]) {
    assert.equal(isMainnetPrivateKeyText(text, onlineLockChecksumText), true, text.slice(0, 12));
    assert.equal(isMainnetPrivateKeyBytes(encode(text), onlineLockChecksumBytes), true, text.slice(0, 12));
  }
  for (const text of [ONLINE_LOCK_TESTNET_WIF, ONLINE_LOCK_TPRV]) {
    assert.equal(isMainnetPrivateKeyText(text, onlineLockChecksumText), false, text.slice(0, 12));
  }

  const spacedWif = `${ONLINE_LOCK_MAINNET_COMPRESSED.slice(0, 26)} \n${ONLINE_LOCK_MAINNET_COMPRESSED.slice(26)}`;
  assert.equal(isMainnetPrivateKeyText(spacedWif, onlineLockChecksumText), true);
  let compactCopy = null;
  assert.equal(isMainnetPrivateKeyBytes(encode(spacedWif), (bytes) => {
    compactCopy = bytes;
    return onlineLockChecksumBytes(bytes);
  }), true);
  assert.ok(compactCopy, "the byte classifier did not validate its compact copy");
  assert.ok(compactCopy.every((byte) => byte === 0), "the byte classifier did not zero its compact copy");

  const decision = (value) => ({
    online: true,
    optIn: false,
    fieldNetwork: "testnet",
    value,
    checksumOk: onlineLockChecksumText,
  });
  assert.equal(lockDecision(decision(badWif)), "test-note", "a bad-checksum lookalike must not be cleared");
  assert.equal(lockDecision(decision(random111)), "test-note", "a random bad-checksum candidate must not be cleared");
  assert.equal(lockDecision(decision(ONLINE_LOCK_MAINNET_COMPRESSED)), "clear-key");
});

test("base58.js uses the online lock's exact bad-checksum message", () => {
  const badWif = `${ONLINE_LOCK_MAINNET_COMPRESSED.slice(0, -1)}m`;
  assert.throws(() => repoBase58checkDecode(badWif), (error) => {
    assert.equal(error?.message, "Invalid Base58Check string.");
    return true;
  }, "the WIF fixture must have a bad checksum");
});

test("app.js binds every online-lock alias it uses", () => {
  const app = read("src/js/app.js");
  const firstLine = app.split("\n", 1)[0];
  assert.match(firstLine, /^import\s+\{[^}]*\}\s+from\s+"\.\/online-lock\.js";$/, "the online-lock import must stay on line 1");
  const imported = new Set([...firstLine.matchAll(/\bas\s+(hodlOnlineLock[A-Za-z]+)\b/g)].map((match) => match[1]));
  const separatelyImported = new Set();
  // hodlOnlineLockCreateModal is imported from modal.js on line 2.
  for (const statement of app.matchAll(/^import\s+\{([^}]*)\}\s+from\s+"([^"]+)";/gm)) {
    if (statement[2] === "./online-lock.js") continue;
    for (const alias of statement[1].matchAll(/\bas\s+(hodlOnlineLock[A-Za-z]+)\b/g)) {
      separatelyImported.add(alias[1]);
    }
  }
  const declared = new Set([...app.matchAll(/\b(?:const|let|function)\s+(hodlOnlineLock[A-Za-z]+)\b/g)].map((match) => match[1]));
  const used = new Set(app.match(/\bhodlOnlineLock[A-Za-z]+\b/g) ?? []);
  for (const name of used) {
    if (separatelyImported.has(name)) continue;
    assert.ok(imported.has(name) || declared.has(name), `${name} is neither an online-lock alias on line 1 nor declared in app.js`);
  }
});

test("lockDecision implements every online/network/opt-in row", () => {
  const rows = [
    ["offline mainnet", { online: false, optIn: false, fieldNetwork: "mainnet", value: "" }, "allow"],
    ["offline test network with a mainnet key", { online: false, optIn: false, fieldNetwork: "testnet", value: ONLINE_LOCK_MAINNET_COMPRESSED }, "allow"],
    ["online mainnet locked", { online: true, optIn: false, fieldNetwork: "mainnet", value: "" }, "lock"],
    ["online mainnet locked with a key", { online: true, optIn: false, fieldNetwork: "mainnet", value: ONLINE_LOCK_XPRV }, "lock"],
    ["online mainnet opted in", { online: true, optIn: true, fieldNetwork: "mainnet", value: "" }, "allow"],
    ["online mainnet opted in with a key", { online: true, optIn: true, fieldNetwork: "mainnet", value: ONLINE_LOCK_MAINNET_COMPRESSED }, "allow"],
    ["online testnet with a mainnet WIF", { online: true, optIn: false, fieldNetwork: "testnet", value: ONLINE_LOCK_MAINNET_COMPRESSED }, "clear-key"],
    ["online signet with a mainnet xprv", { online: true, optIn: false, fieldNetwork: "signet", value: ONLINE_LOCK_XPRV }, "clear-key"],
    ["online testnet mainnet key opted in", { online: true, optIn: true, fieldNetwork: "testnet", value: ONLINE_LOCK_MAINNET_COMPRESSED }, "allow"],
    ["online testnet test key", { online: true, optIn: false, fieldNetwork: "testnet", value: ONLINE_LOCK_TESTNET_WIF }, "test-note"],
    ["online regtest empty", { online: true, optIn: false, fieldNetwork: "regtest", value: "" }, "test-note"],
    ["online test network opted in without a mainnet key", { online: true, optIn: true, fieldNetwork: "testnet", value: "test secret" }, "test-note"],
    ["a field without a network is mainnet", { online: true, optIn: false, fieldNetwork: undefined, value: "" }, "lock"],
  ];
  for (const [label, input, expected] of rows) assert.equal(lockDecision(input), expected, label);
});

test("the online opt-in is in-memory state with subscriptions", () => {
  const state = createOnlineLockState();
  assert.equal(state.optIn, false);
  assert.equal(state.getOptIn(), false);
  let notifications = 0;
  const unsubscribe = state.subscribe(() => { notifications += 1; });
  state.setOptIn(true);
  assert.equal(state.optIn, true);
  assert.equal(state.getOptIn(), true);
  state.optIn = false;
  assert.equal(state.getOptIn(), false);
  state.notify();
  assert.equal(notifications, 3);
  unsubscribe();
  state.notify();
  assert.equal(notifications, 3);
});

const loadModule = ({ onLine, withConnectionApi = false, hasElement = true }) => {
  const el = {
    dataset: { state: "online" },
    textContent: "Online",
    attributes: {},
    setAttribute(name, value) {
      this.attributes[name] = value;
    },
  };
  const listeners = {};
  const connectionListeners = {};
  const nav = { onLine };
  if (withConnectionApi) {
    nav.connection = { addEventListener: (type, fn) => { connectionListeners[type] = fn; } };
  }
  const sandbox = {
    document: { getElementById: (id) => (hasElement && id === "network-status" ? el : null) },
    navigator: nav,
    window: { addEventListener: (type, fn) => { listeners[type] = fn; } },
  };
  new Function(...Object.keys(sandbox), src)(...Object.values(sandbox));
  return { el, listeners, connectionListeners, nav };
};

test("never generates network traffic", () => {
  assert.doesNotMatch(src, /\bfetch\b|XMLHttpRequest|WebSocket|RTCPeerConnection|sendBeacon|WebTransport/);
});

// The tag's three faces move together, so each check reads all of them: a
// state the colour follows, the visible word, and the label screen readers get.
const assertOnline = (el) => {
  assert.equal(el.dataset.state, "online");
  assert.equal(el.textContent, "Online");
  assert.equal(el.attributes["aria-label"], "Network status: online");
};

const assertOffline = (el) => {
  assert.equal(el.dataset.state, "offline");
  assert.equal(el.textContent, "Offline");
  assert.equal(el.attributes["aria-label"], "Network status: offline");
};

test("reads online when a network adapter is available", () => {
  assertOnline(loadModule({ onLine: true }).el);
});

test("reads offline when no network adapter is available", () => {
  assertOffline(loadModule({ onLine: false }).el);
});

test("reads online when the online event fires", () => {
  const { el, listeners, nav } = loadModule({ onLine: false });
  assertOffline(el);
  nav.onLine = true;
  listeners.online();
  assertOnline(el);
});

test("reads offline when the offline event fires", () => {
  const { el, listeners, nav } = loadModule({ onLine: true });
  assertOnline(el);
  nav.onLine = false;
  listeners.offline();
  assertOffline(el);
});

test("re-checks when the Network Information API reports a change", () => {
  const { el, connectionListeners, nav } = loadModule({ onLine: true, withConnectionApi: true });
  assertOnline(el);
  assert.equal(typeof connectionListeners.change, "function");
  nav.onLine = false;
  connectionListeners.change();
  assertOffline(el);
});

test("works without the Network Information API (Firefox/Safari)", () => {
  assertOnline(loadModule({ onLine: true, withConnectionApi: false }).el);
});

test("never leaves a stale offline tag standing when the adapter returns", () => {
  // The dangerous direction: a tag still reading OFFLINE on a machine that has
  // come back online would vouch for an air gap that no longer exists.
  const { el, listeners, nav } = loadModule({ onLine: false });
  assertOffline(el);
  nav.onLine = true;
  listeners.online();
  assertOnline(el);
  nav.onLine = false;
  listeners.offline();
  assertOffline(el);
});

test("an unknown onLine value reads online, only an explicit false reads offline", () => {
  for (const onLine of [undefined, null, 0, "", "false"]) {
    const { el, listeners, nav } = loadModule({ onLine });
    assertOnline(el);
    nav.onLine = false;
    listeners.offline();
    assertOffline(el);
    nav.onLine = undefined;
    listeners.online();
    assertOnline(el);
  }
});

test("does not throw when the status tag is missing", () => {
  assert.doesNotThrow(() => loadModule({ onLine: true, hasElement: false }));
  assert.doesNotThrow(() => loadModule({ onLine: false, hasElement: false }));
});

test("the status tag ships online, sits in the header, and is wired to the build", () => {
  const template = read("src/index.html");
const shell = read("src/shell.html");
  const app = read("src/js/app.js");
  const build = read("scripts/build.mjs");
  const css = read("src/css/styles.css");
  const live = (markup) => markup.replace(/<!--[\s\S]*?-->/g, "");
  for (const markup of [shell]) {
    const doc = live(markup);
    const tag = doc.match(/<span[^>]*id="network-status"[^>]*>/)?.[0];
    assert.ok(tag, "the network status tag is missing from the live document");
    // Ships in the cautionary state: a script-less or not-yet-checked render
    // must never claim an air gap that nothing has verified.
    assert.match(tag, /data-state="online"/);
    assert.match(tag, /role="status"/);
    assert.match(doc, /id="network-status"[^>]*>Online</);
    // It belongs to the header, not the page body the banner used to sit in.
    const header = doc.indexOf('<div class="site-header no-print">');
    const wrapper = doc.indexOf('<div class="wrap">');
    const tagAt = doc.indexOf('id="network-status"');
    assert.ok(header < tagAt && tagAt < wrapper, "the status tag must sit inside the header");
    // The banner it replaced is gone from the live document; only the TODO
    // comment keeps its copy, for the modal that is to come.
    assert.doesNotMatch(doc, /id="network-warning"/);
    assert.match(markup, /TODO:[\s\S]*?air-gapped computer\." -->/);
  }
  assert.match(template, /\/\*@@JS_NETWORK@@\*\//);
  assert.match(build, /network-check\.js/);
  // Green when offline, bright red when online, carried by the text alone.
  // Both themes have to define these, or one of them falls back to nothing.
  for (const token of ["--danger-bright", "--ok-bright"]) {
  }
  // letter-spacing leaves a trailing gap after the last letter; the indent puts
  // a matching one in front so the word sits centred in its own box.
  // Transparent, but still 1px: the outline goes without the height moving.
  // Half the tag's height is how far it rises above the rule, and the logo art
  // clears that by ~2px, so its height cannot be left to the font's metrics.
  // The bar's own rule follows the tag, off the same attribute, so the two can
  // never disagree about whether an adapter is live.
  // Nothing repaints it for the offline state; it falls back to the grey.
  // Left-aligned under the lockup, which needs the header row as its containing
  // block. Still derived from the bar's own padding token so the two cannot
  // drift, offset by the 3px the halo reaches past the label.
  // The tag's halo reaches up under the lockup, so the mark outranks it.
  // Hung half over the bottom rule, with an opaque fill so the rule stops at
  // the tag's edges instead of striking through the word.
  // It clears the control row, so it stays centred at every width and nothing
  // in the header has to be dropped to make room for it.
  const narrow = css.slice(css.indexOf("@media (max-width: 719px)"));
  // The old banner's rules went with the banner.
});

test("CSP keeps connect-src locked down to 'none'", () => {
  const csp = read("src/index.html").match(/connect-src[^;"]*/)?.[0] ?? "";
  assert.equal(csp.trim(), "connect-src 'none'");
});

// #1411: the PSBT Inspector's session-key network. hodlPsbtPriv is raw
// bytes, so the reconnect relevance check cannot read a network off the key
// itself; the loader records the network beside the key, and the check
// consults it for both a WIF and an extended/seed session key. These tests
// run the real loader (hodlLoadPsbtKey) and the real lock
// (hodlInitOnlineLock) on one stub page: going online with mainnet
// relevance wipes the session through hodlClearSecretFields, and a testnet
// session key on a testnet Inspector must not. Collaborators that are not
// under test are spec-faithful stand-ins: WIF decoding follows the Bitcoin
// wiki's "Wallet import format" (0x80 mainnet, 0xef testnet) over the
// independent Base58Check above, and the private-key assertion checks the
// 32-byte shape the loader hands it.
const appSource = read("src/js/app.js");
function appSlice(name) {
  const start = appSource.indexOf(`function ${name}(`);
  assert.ok(start >= 0, name);
  let depth = 0, end = -1;
  for (let index = appSource.indexOf("{", start); index < appSource.length; index++) {
    if (appSource[index] === "{") depth++;
    else if (appSource[index] === "}") {
      depth--;
      if (depth === 0) { end = index + 1; break; }
    }
  }
  assert.ok(end > start, name);
  return appSource.slice(start, end);
}
function inspectorLockHarness({ network = "testnet" } = {}) {
  const wipes = [];
  const element = () => ({
    dataset: {}, hidden: false, textContent: "", children: [], isConnected: true, attributes: {},
    setAttribute(name, value) { this.attributes[name] = value; },
    replaceChildren() { this.children = []; },
    append(...nodes) { this.children.push(...nodes); },
    appendChild(node) { this.children.push(node); },
    querySelector: () => null,
    dispatchEvent() { return true; },
    addEventListener() {},
  });
  const windowListeners = new Map();
  const navigator = { onLine: false };
  const context = vm.createContext({
    __ENTROPYLAB_PREVIEW__: true,
    document: {
      getElementById: () => null,
      querySelectorAll: () => [],
      createElement: () => element(),
      addEventListener: () => {},
      body: element(),
    },
    window: { addEventListener: (type, listener) => windowListeners.set(type, listener) },
    navigator,
    setTimeout: () => 0,
    TextEncoder, TextDecoder,
    hodlOnlineLockCreateState: createOnlineLockState,
    hodlOnlineLockIsOnline: isOnline,
    hodlOnlineLockDecision: lockDecision,
    hodlOnlineLockIsMainnetKey: isMainnetPrivateKeyText,
    hodlOnlineLockIsMainnetKeyBytes: isMainnetPrivateKeyBytes,
    base58checkDecode,
    base58checkDecodeBytes: (bytes) => base58checkDecode(new TextDecoder().decode(bytes)),
    hodlExtendedKeyVersions: { mainnet: { x: { prv: 0x0488ade4 }, y: { prv: 0x049d7878 }, z: { prv: 0x04b2430c } } },
    hodlMultisigKeyVersions: [],
    hodlTText: (text) => text,
    hodlGetLocale: () => "en",
    hodlNetworkChoice: network,
    hodlKeys: [], hodlKeyManagerPending: [], hodlKeyManagerIgnored: [],
    hodlCommittedResults: new Set(), hodlWalletResult: null,
    hodlPsbtPriv: null, hodlPsbtHd: null, hodlPsbtKeyNetwork: null, hodlPsbtLast: null,
    hodlPsbtSource: "", hodlPsbtSessionSpec: null, hodlNonceLast: null,
    hodlClearSecretFields: () => wipes.push("session-wiped"),
    hodlPsbtResetNonceInspection: () => {},
    hodlNote: (key, vars) => (vars == null ? { key } : { key, vars }),
    hodlError: (key) => new Error(String(key)),
    hodlAssertPrivateKey: (priv) => {
      if (!ArrayBuffer.isView(priv) || priv.length !== 32) throw new Error("Invalid private key.");
    },
    hodlHex: codersHex,
    hodlDecodeWif: (text) => {
      const payload = base58checkDecode(text);
      try {
        return {
          priv: Uint8Array.from(payload.slice(1, 33)),
          network: payload[0] === 0xef ? "testnet" : "mainnet",
          compressed: payload.length === 34,
        };
      } finally {
        payload.fill(0);
      }
    },
  });
  vm.runInContext([
    appSlice("hodlPsbtWipeMem"),
    appSlice("hodlPsbtAcceptKey"),
    appSlice("hodlLoadPsbtKey"),
    appSlice("hodlInitOnlineLock"),
    "hodlInitOnlineLock();",
  ].join("\n"), context);
  return {
    context, wipes,
    goOnline: () => {
      navigator.onLine = true;
      windowListeners.get("online")();
    },
  };
}

test("a testnet WIF session key on a testnet Inspector is not mainnet-relevant online", () => {
  const harness = inspectorLockHarness({ network: "testnet" });
  harness.context.hodlLoadPsbtKey(ONLINE_LOCK_TESTNET_WIF);
  // Production shape: the session key is raw bytes in page memory, with the
  // WIF's own network recorded beside it.
  assert.ok(ArrayBuffer.isView(harness.context.hodlPsbtPriv) && harness.context.hodlPsbtPriv.length === 32, "the session key is not raw bytes");
  assert.ok(harness.context.hodlPsbtPriv.some((byte) => byte !== 0), "the session key bytes are empty");
  assert.equal(harness.context.hodlPsbtKeyNetwork, "testnet", "the loader did not record the WIF's network");
  harness.goOnline();
  assert.equal(harness.wipes.length, 0, "a testnet session key was wiped as mainnet on reconnect");
});

test("a mainnet WIF session key stays mainnet-relevant on a testnet Inspector", () => {
  const harness = inspectorLockHarness({ network: "testnet" });
  harness.context.hodlLoadPsbtKey(ONLINE_LOCK_MAINNET_COMPRESSED);
  assert.equal(harness.context.hodlPsbtKeyNetwork, "mainnet", "the loader did not record the WIF's network");
  harness.goOnline();
  assert.equal(harness.wipes.length, 1, "a mainnet session key was not wiped on reconnect");
});

test("a hex session key records the network in force when it was loaded", () => {
  const testnet = inspectorLockHarness({ network: "testnet" });
  testnet.context.hodlLoadPsbtKey("01".repeat(32));
  assert.ok(ArrayBuffer.isView(testnet.context.hodlPsbtPriv) && testnet.context.hodlPsbtPriv.length === 32, "the session key is not raw bytes");
  assert.equal(testnet.context.hodlPsbtKeyNetwork, "testnet", "a hex key must record the Inspector's network at load time");
  testnet.goOnline();
  assert.equal(testnet.wipes.length, 0, "a hex session key was wiped as mainnet on a testnet Inspector");

  const mainnet = inspectorLockHarness({ network: "mainnet" });
  mainnet.context.hodlLoadPsbtKey("01".repeat(32));
  assert.equal(mainnet.context.hodlPsbtKeyNetwork, "mainnet", "a hex key must record the Inspector's network at load time");
  mainnet.goOnline();
  assert.equal(mainnet.wipes.length, 1, "a hex session key on a mainnet Inspector was not wiped on reconnect");
});

test("an extended session key's prefix names its network", () => {
  const node = { wipePrivateData() {} };
  // SLIP-132 names the network in the prefix: tprv is a testnet private
  // prefix and xprv a mainnet one; a prefix it does not name fails closed
  // as mainnet.
  for (const [key, expectedNetwork, expectedWipes] of [
    [ONLINE_LOCK_TPRV, "testnet", 0],
    [ONLINE_LOCK_XPRV, "mainnet", 1],
    [ONLINE_LOCK_TPRV.replace(/^tprv/, "qprv"), "mainnet", 1],
  ]) {
    const harness = inspectorLockHarness({ network: "testnet" });
    harness.context.hodlParseExtendedKey = (text) => ({ isPrivate: true, node, prefix: text.trim().slice(0, 4) });
    harness.context.hodlLoadPsbtKey(key);
    assert.equal(harness.context.hodlPsbtHd, node, `${key.slice(0, 4)}: the extended key did not become the session key`);
    assert.equal(harness.context.hodlPsbtKeyNetwork, expectedNetwork, `${key.slice(0, 4)}: the loader recorded the wrong network`);
    harness.goOnline();
    assert.equal(harness.wipes.length, expectedWipes, `${key.slice(0, 4)}: wrong reconnect wipe outcome`);
  }
});

test("an inactive draft's Secure Entry vault decides relevance over its saved network", () => {
  // The draft is inactive (its tab is not rendered), its saved network is
  // testnet and it has no secret fields: only the mainnet WIF in its Secure
  // Entry vault can make the reconnect relevant.
  const harness = inspectorLockHarness({ network: "testnet" });
  const draft = { id: 1, fields: { network: "testnet" } };
  harness.context.hodlKeys = [draft];
  harness.context.hodlSecureSession = "secure-session";
  harness.context.hodlSecureKeyOf = (state) => state === draft ? "draft-vault" : null;
  harness.context.sessionGet = (session, keyId, kind) => session === "secure-session" && keyId === "draft-vault" && kind === "key"
    ? { vault: { bytes: () => new TextEncoder().encode(ONLINE_LOCK_MAINNET_COMPRESSED) } }
    : null;
  harness.goOnline();
  assert.equal(harness.wipes.length, 1, "a mainnet WIF in a testnet draft's vault did not wipe on reconnect");
});

// The rewrite must reach the same decision the old bytes-only check did for
// every shape that check could actually distinguish. Production loaders
// store raw bytes, so these shapes never occur in the page; the pin keeps
// the fail-closed rule (a session key that is not loader-produced bytes is
// mainnet unless it names a test network) from regressing.
test("a session key that is not the bytes a loader produced fails closed as mainnet", () => {
  for (const fixture of [{ key: ONLINE_LOCK_XPRV }, { key: ONLINE_LOCK_XPRV, network: "mainnet" }, ONLINE_LOCK_XPRV]) {
    const harness = inspectorLockHarness({ network: "testnet" });
    harness.context.hodlPsbtPriv = fixture;
    harness.goOnline();
    assert.equal(harness.wipes.length, 1, "a foreign-shaped session key was not mainnet-relevant");
  }
  const named = inspectorLockHarness({ network: "testnet" });
  named.context.hodlPsbtPriv = { key: ONLINE_LOCK_XPRV, network: "testnet" };
  named.goOnline();
  assert.equal(named.wipes.length, 0, "a foreign shape naming a test network lost the old check's exemption");
});

// #1411 round 47: the online lock's own page. inspectorLockHarness above
// proves when the reconnect wipe fires; these tests prove what the lock does
// to a scope the page-wide flag cannot see, to fields a vault owns, what a
// wipe of an HD-only session tells the user, and that the note and the
// opt-in dialog follow the locale. One harness serves them: a stub document
// whose runtime-created elements (the note) are findable by id again,
// captured window/document listeners, a mutable locale behind hodlTText,
// and the same spec-faithful collaborators as the Inspector harness.
function onlineLockPageHarness({ network = "mainnet", onLine = false, fields = [], helpers = [], keyNetwork = "mainnet", selectors = [], globals = {} } = {}) {
  const wipes = [];
  const elements = new Map();
  for (const field of fields) elements.set(field.id, field);
  const element = () => ({
    dataset: {}, hidden: false, textContent: "", children: [], isConnected: true, attributes: {}, value: "",
    setAttribute(name, value) {
      this.attributes[name] = value;
      // A real DOM reflects data-* attributes in dataset; mirror that so a
      // data hook stays findable however the source sets it.
      if (name.startsWith("data-")) {
        this.dataset[name.slice(5).replace(/-([a-z])/g, (_, character) => character.toUpperCase())] = value;
      }
    },
    removeAttribute(name) { delete this.attributes[name]; },
    getAttribute(name) { return this.attributes[name] ?? null; },
    replaceChildren() { this.children = []; },
    append(...nodes) { this.children.push(...nodes); },
    appendChild(node) { this.children.push(node); },
    after() {},
    querySelector: () => null,
    dispatchEvent() { return true; },
    addEventListener() {},
  });
  const windowListeners = new Map();
  const documentListeners = new Map();
  const navigator = { onLine };
  const locale = { current: "en" };
  const modalParts = {
    "#online-lock-title": { textContent: "", addEventListener() {} },
    "#online-lock-message": { textContent: "", addEventListener() {} },
    "#online-lock-allow": { textContent: "", addEventListener() {} },
    "#online-lock-cancel": { textContent: "", addEventListener() {} },
  };
  const context = vm.createContext({
    __ENTROPYLAB_PREVIEW__: true,
    document: {
      getElementById: (id) => elements.get(id) ?? (selectors.includes(`#${id}`) ? element() : null),
      querySelector: (selector) => (selectors.includes(selector) ? element() : null),
      querySelectorAll: (selector) => (selector.includes("data-on-screen-keyboard") ? helpers : fields),
      createElement: () => element(),
      addEventListener: (type, listener) => documentListeners.set(type, listener),
      body: { append(node) { if (node?.id) elements.set(node.id, node); } },
    },
    window: { addEventListener: (type, listener) => windowListeners.set(type, listener) },
    navigator,
    setTimeout: () => 0,
    Event: class { constructor(type) { this.type = type; } },
    TextEncoder, TextDecoder,
    hodlOnlineLockCreateState: createOnlineLockState,
    hodlOnlineLockIsOnline: isOnline,
    hodlOnlineLockDecision: lockDecision,
    hodlOnlineLockIsMainnetKey: isMainnetPrivateKeyText,
    hodlOnlineLockIsMainnetKeyBytes: isMainnetPrivateKeyBytes,
    hodlOnlineLockContainsMainnetKey: containsMainnetPrivateKey,
    hodlOnlineLockCreateModal: () => ({ overlay: { querySelector: (selector) => modalParts[selector] ?? null }, hide() {}, show() {} }),
    base58checkDecode,
    base58checkDecodeBytes: (bytes) => base58checkDecode(new TextDecoder().decode(bytes)),
    hodlExtendedKeyVersions: { mainnet: { x: { prv: 0x0488ade4 }, y: { prv: 0x049d7878 }, z: { prv: 0x04b2430c } } },
    hodlMultisigKeyVersions: [],
    hodlTText: (text) => (locale.current === "fr" ? `fr:${text}` : text),
    hodlGetLocale: () => locale.current,
    hodlNetworkChoice: network,
    hodlSelectedKeyNetwork: () => keyNetwork,
    hodlJournalSuppressSettingAudit: false,
    hodlKeys: [], hodlKeyManagerPending: [], hodlKeyManagerIgnored: [],
    hodlCommittedResults: new Set(), hodlWalletResult: null,
    hodlPsbtPriv: null, hodlPsbtHd: null, hodlPsbtKeyNetwork: null, hodlPsbtLast: null,
    hodlClearSecretFields: () => wipes.push("session-wiped"),
    ...globals,
  });
  vm.runInContext(`${appSlice("hodlInitOnlineLock")}\nthis.scanAllowed = hodlInitOnlineLock();`, context);
  return {
    context, wipes, locale, modalParts,
    note: () => elements.get("online-lock-note"),
    goOnline: () => {
      navigator.onLine = true;
      windowListeners.get("online")();
    },
    // A reevaluation without a wipe, as the window's load event produces.
    reevaluate: () => windowListeners.get("load")(),
    reevaluateWipe: () => documentListeners.get("hodl:network-default")(),
    switchHeaderNetwork: (value) => {
      context.hodlNetworkChoice = value;
      documentListeners.get("change")({ target: { id: "network" } });
    },
    input: (field) => documentListeners.get("input")({
      target: field,
      preventDefault() {},
      stopImmediatePropagation() {},
    }),
    // Run the window-capture screen first, then the registered document
    // listener only when the screen did not stop the event.
    transfer: (type, field, text) => {
      let allowed = true;
      const data = { getData: () => text };
      const event = {
        type, target: field, cancelable: true,
        preventDefault() { allowed = false; },
        stopImmediatePropagation() { allowed = false; },
      };
      if (type === "paste") event.clipboardData = data;
      else event.dataTransfer = data;
      windowListeners.get(type)(event);
      if (allowed) documentListeners.get(type)(event);
      return allowed;
    },
    screenedInput: (field) => {
      let allowed = true;
      const event = {
        type: "input", target: field,
        preventDefault() { allowed = false; },
        stopImmediatePropagation() { allowed = false; },
      };
      windowListeners.get("input")(event);
      if (allowed) documentListeners.get("input")(event);
      return allowed;
    },
    openOptIn: () => documentListeners.get("change")({ target: { id: "online-lock-opt-in", checked: true } }),
    focusIn: (field) => documentListeners.get("focusin")({ target: field }),
    helper: (type, target) => { const event = { type, target, prevented: false, stopped: false, preventDefault() { event.prevented = true; }, stopImmediatePropagation() { event.stopped = true; } }; documentListeners.get(type)(event); return event; },
    switchChange: (checked) => {
      const target = { id: "online-lock-opt-in", checked };
      documentListeners.get("change")({ target });
      return target;
    },
  };
}
const onlineLockField = (id, value = "") => ({
  id, tagName: "INPUT", type: "text", value, readOnly: false, dataset: {}, attributes: {},
  dispatchEvent() { return true; },
  getAttribute(name) { return this.attributes[name] ?? null; },
  setAttribute(name, value) { this.attributes[name] = value; },
  removeAttribute(name) { delete this.attributes[name]; },
});

test("the cleared notice names a mainnet key rejected on an online test network", () => {
  const field = onlineLockField("seed");
  const harness = onlineLockPageHarness({
    network: "testnet", onLine: true, keyNetwork: "testnet", fields: [field],
  });
  field.value = ONLINE_LOCK_MAINNET_COMPRESSED;
  harness.input(field);
  harness.reevaluate();
  assert.equal(field.value, "", "the rejected mainnet key was not removed");
  const cleared = harness.note()?.children.find((child) => child.dataset?.onlineLock === "cleared");
  assert.ok(cleared, "the cleared notice line is missing");
  assert.equal(cleared.dataset.onlineLockReason, "key");
});

test("the cleared notice names the page wipe when the opt-in is turned off with a locked field holding text", () => {
  const field = onlineLockField("seed");
  const lockState = createOnlineLockState();
  const harness = onlineLockPageHarness({
    network: "mainnet", onLine: true, keyNetwork: "mainnet", fields: [field],
    globals: { hodlOnlineLockCreateState: () => lockState },
  });
  // Use the opt-in subscription, whose reevaluation lets applyFields own the
  // wipe. A later load reevaluation would instead see the entering transition.
  lockState.setOptIn(true);
  field.value = "restored mainnet seed text";
  lockState.setOptIn(false);
  assert.equal(field.value, "", "the locked field kept its restored text");
  const cleared = harness.note()?.children.find((child) => child.dataset?.onlineLock === "cleared");
  assert.ok(cleared, "the cleared notice line is missing");
  assert.equal(cleared.dataset.onlineLockReason, "page");
});

test("a mainnet key rejection after a reconnect wipe keeps the online notice reason", () => {
  const field = onlineLockField("seed");
  const harness = onlineLockPageHarness({
    network: "testnet", onLine: false, keyNetwork: "testnet", fields: [field],
  });
  harness.context.hodlPsbtHd = { wipePrivateData() {} };
  harness.context.hodlPsbtKeyNetwork = "mainnet";
  harness.goOnline();
  assert.equal(harness.wipes.length, 1, "the reconnect fixture did not wipe");
  field.value = ONLINE_LOCK_MAINNET_COMPRESSED;
  harness.input(field);
  harness.reevaluate();
  assert.equal(field.value, "", "the mainnet key was not rejected after the reconnect");
  const cleared = harness.note()?.children.find((child) => child.dataset?.onlineLock === "cleared");
  assert.ok(cleared, "the cleared notice line is missing");
  assert.equal(cleared.dataset.onlineLockReason, "online");
});

test("a retained session key wipes when its scope turns mainnet, even with an empty mainnet scope elsewhere", () => {
  // Header testnet, Key Station coin type mainnet with empty fields: the
  // page is mainnet-relevant, but the boot wipe refuses empty fields, so
  // nothing is wiped and the page-wide lastActive flag is already true.
  const harness = onlineLockPageHarness({ network: "testnet", onLine: true, keyNetwork: "mainnet", fields: [onlineLockField("seed")] });
  assert.equal(harness.wipes.length, 0, "the empty mainnet Key Station wiped at boot");
  // A hex session key loaded on the testnet Inspector: raw bytes in page
  // memory, the Inspector's scope still testnet.
  harness.context.hodlPsbtPriv = new TextEncoder().encode("01".repeat(32));
  harness.context.hodlPsbtKeyNetwork = "testnet";
  harness.reevaluateWipe();
  assert.equal(harness.wipes.length, 0, "a session key was wiped while its scope stayed testnet");
  // The header switches to mainnet; the Inspector's scope follows it.
  harness.switchHeaderNetwork("mainnet");
  assert.equal(harness.wipes.length, 1, "the retained session key was not wiped when its scope turned mainnet");
  // The transition is consumed: later reevaluations do not wipe again.
  harness.reevaluateWipe();
  assert.equal(harness.wipes.length, 1, "an unchanged network configuration wiped again");
});

test("a retained session key is not wiped while its scope stays on a test network", () => {
  const harness = onlineLockPageHarness({ network: "testnet", onLine: true, keyNetwork: "mainnet", fields: [onlineLockField("seed")] });
  harness.context.hodlPsbtPriv = new TextEncoder().encode("01".repeat(32));
  harness.context.hodlPsbtKeyNetwork = "testnet";
  harness.reevaluateWipe();
  harness.switchHeaderNetwork("signet");
  assert.equal(harness.wipes.length, 0, "a testnet-to-testnet header switch wiped the retained session key");
});

test("the cleared notice names the page wipe when a scope turns mainnet while already online", () => {
  // The computer is online the whole time: a test-network private field
  // holds text, and the header switch turns a tool's scope mainnet. The
  // wipe must fire, but only a reconnect may claim the "online" reason.
  const field = onlineLockField("seed", "unsaved testnet draft");
  const harness = onlineLockPageHarness({
    network: "testnet", onLine: true, keyNetwork: "testnet", fields: [field],
  });
  assert.equal(harness.wipes.length, 0, "the test-network draft wiped at boot");
  harness.reevaluateWipe();
  assert.equal(harness.wipes.length, 0, "the draft was wiped while its scope stayed testnet");
  harness.switchHeaderNetwork("mainnet");
  assert.equal(harness.wipes.length, 1, "the retained draft was not wiped when its scope turned mainnet");
  const cleared = harness.note()?.children.find((child) => child.dataset?.onlineLock === "cleared");
  assert.ok(cleared, "the cleared notice line is missing");
  assert.equal(cleared.hidden, false, "the cleared notice line is hidden");
  assert.equal(cleared.dataset.onlineLockReason, "page", "a scope turning mainnet while online claimed a reconnect");
});

test("a locked vault field keeps no browser-restored text over an empty vault", () => {
  // bfcache or form restore can put text back into field.value without an
  // input event, so the vault never sees it. The locked field must be
  // cleared, not kept because the vault holds nothing.
  const psbtPass = onlineLockField("psbt-pass", "restored psbt passphrase");
  const pass = onlineLockField("pass", "restored key passphrase");
  const secureKey = onlineLockField("secure-key", "restored secure entry mask");
  const harness = onlineLockPageHarness({
    network: "mainnet",
    onLine: true,
    keyNetwork: "mainnet",
    fields: [psbtPass, pass, secureKey],
    globals: {
      hodlStationPassphraseFields: {
        "psbt-pass": { vault: { length: 0, clear() {} }, api: { clear() {} } },
      },
      hodlPassphraseVaultField: { clear() {} },
      hodlPassphraseVaultActive: () => true,
      hodlPassphraseVault: { length: 0, clear() {} },
      hodlSecureKeyEntry: () => ({ vault: { length: 0, clear() {}, bytes: () => new Uint8Array(0) } }),
    },
  });
  assert.ok(harness.wipes.length >= 1, "the restored text over empty vaults did not reach the shared wipe");
  assert.equal(psbtPass.value, "", "the locked #psbt-pass kept browser-restored text over an empty vault");
  assert.equal(pass.value, "", "the locked #pass kept browser-restored text over an empty vault");
  assert.equal(secureKey.value, "", "the locked #secure-key kept browser-restored text over an empty vault");
});

test("the online-lock note rebuilds in the new locale after a language switch", () => {
  // Locale tags prove which language rendered each line without pinning copy.
  let translatorLocale = { current: "en" };
  const harness = onlineLockPageHarness({
    network: "mainnet",
    onLine: true,
    fields: [],
    globals: { hodlTText: (text) => `[${translatorLocale.current}]${text}` },
  });
  translatorLocale = harness.locale;
  const note = harness.note();
  assert.ok(note, "the note was not created");
  assert.ok(note.children.some((child) => child.textContent.startsWith("[en]")), "the note did not render in the starting locale");
  harness.locale.current = "fr";
  harness.reevaluate();
  assert.ok(note.children.some((child) => child.textContent.startsWith("[fr]")), "the note kept the old language after a locale switch");
  assert.ok(note.children.every((child) => !child.textContent.startsWith("[en]")), "an English line survived the locale switch");
});

test("the note rebuilds on a locale code change even when no string is translated", () => {
  // Round 51 of #1411: the signature's locale marker is the locale code
  // from hodlGetLocale, not a translated string. A catalog can leave the
  // old probe string untranslated while translating the note's lines, so
  // only the code reliably changes with the catalog. hodlTText here returns
  // the same text in every locale: only the code change can rebuild the
  // note, and a stale signature would leave the old language on screen.
  const harness = onlineLockPageHarness({
    network: "mainnet",
    onLine: true,
    fields: [],
    globals: { hodlTText: (text) => text },
  });
  const note = harness.note();
  assert.ok(note, "the note was not created");
  const childCount = note.children.length;
  assert.ok(childCount > 0, "the note did not render its lines");
  const firstChild = note.children[0];
  harness.locale.current = "fr";
  harness.reevaluate();
  assert.equal(note.children.length, childCount, "the note's line count changed after a locale switch");
  assert.notEqual(note.children[0], firstChild, "the note was not rebuilt after the locale code changed");
});

test("the opt-in dialog refills its text in the new locale on every opening", () => {
  let translatorLocale = { current: "en" };
  const harness = onlineLockPageHarness({
    network: "mainnet",
    onLine: true,
    fields: [],
    globals: { hodlTText: (text) => `[${translatorLocale.current}]${text}` },
  });
  translatorLocale = harness.locale;
  harness.openOptIn();
  assert.ok(harness.modalParts["#online-lock-title"].textContent.startsWith("[en]"), "the dialog title did not render in the starting locale");
  harness.locale.current = "fr";
  harness.openOptIn();
  assert.ok(harness.modalParts["#online-lock-title"].textContent.startsWith("[fr]"), "the dialog title kept the old language");
  assert.ok(harness.modalParts["#online-lock-allow"].textContent.startsWith("[fr]"), "the Allow button kept the old language");
  assert.ok(harness.modalParts["#online-lock-cancel"].textContent.startsWith("[fr]"), "the Cancel button kept the old language");
  assert.ok(harness.modalParts["#online-lock-message"].textContent.startsWith("[fr]"), "the dialog message kept the old language");
});

test("a wipe of an HD-only Inspector session still shows the cleared notice", () => {
  let translatorLocale = { current: "en" };
  const harness = onlineLockPageHarness({
    network: "mainnet",
    onLine: false,
    fields: [],
    globals: { hodlTText: (text) => `[${translatorLocale.current}]${text}` },
  });
  translatorLocale = harness.locale;
  harness.context.hodlPsbtHd = { wipePrivateData() {} };
  harness.locale.current = "fr";
  harness.goOnline();
  assert.equal(harness.wipes.length, 1, "the HD-only session was not wiped on reconnect");
  const note = harness.note();
  assert.ok(note, "the cleared notice was not created");
  assert.equal(note.hidden, false, "the cleared notice is hidden");
  // Keyed on the data hook app.js sets on the cleared line: the ordinary
  // lock line is also "[fr]"-tagged on this page, so translated text alone
  // cannot tell the two apart.
  const cleared = note.children.find((child) => child.dataset?.onlineLock === "cleared");
  assert.ok(cleared, "the cleared notice line is missing");
  assert.equal(cleared.hidden, false, "the cleared notice line is hidden");
  assert.equal(cleared.dataset.onlineLockReason, "online", "the reconnect notice names its reason");
  assert.ok(cleared.textContent.startsWith("[fr]"), "the cleared notice line did not render in the active locale");
});

test("an online lock with nothing to clear shows no cleared notice line", () => {
  // The negative half of the notice hook: the same mainnet page as the
  // HD-only wipe above, online from the start with nothing in any field.
  // The boot wipe refuses empty fields and the load reevaluation wipes
  // nothing, so the note may hold the ordinary lock line but never a
  // cleared line. (Going offline→online fires the reconnect wipe even with
  // nothing to clear, so this session never makes that transition.)
  const harness = onlineLockPageHarness({ network: "mainnet", onLine: true, fields: [] });
  harness.reevaluate();
  assert.equal(harness.wipes.length, 0, "an empty online session was wiped");
  const note = harness.note();
  assert.ok(note, "the note was not created");
  assert.equal(note.children.find((child) => child.dataset?.onlineLock === "cleared"), undefined, "a cleared notice line appeared without anything cleared");
});

test("a retained Vanity match wipes when its scope turns mainnet", () => {
  // Header testnet, Key Station coin type mainnet with empty fields: the
  // page is mainnet-relevant, but the boot wipe refuses empty fields, so
  // nothing is wiped and the page-wide lastActive flag is already true.
  const harness = onlineLockPageHarness({ network: "testnet", onLine: true, keyNetwork: "mainnet", fields: [onlineLockField("seed")] });
  assert.equal(harness.wipes.length, 0, "the empty mainnet Key Station wiped at boot");
  // An unsaved Vanity passphrase match: no rendered field, no draft, no
  // derived result — only the retained match table holds the secret.
  harness.context.hodlVanityMatches = [{ passphrase: "vanity passphrase", index: null, address: "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu", savedTo: "" }];
  harness.reevaluateWipe();
  assert.equal(harness.wipes.length, 0, "a Vanity match was wiped while its scope stayed testnet");
  // The header switches to mainnet; the match's passphrase derived a
  // mainnet wallet, so the scope turning mainnet must wipe it.
  harness.switchHeaderNetwork("mainnet");
  assert.equal(harness.wipes.length, 1, "the retained Vanity match was not wiped when its scope turned mainnet");
  // The transition is consumed: later reevaluations do not wipe again.
  harness.reevaluateWipe();
  assert.equal(harness.wipes.length, 1, "an unchanged network configuration wiped again");
});

test("a locked #secure-key with no vault keeps no browser-restored text", () => {
  // The same browser-restore path with no Secure Entry vault at all: the
  // vault never saw the text, and a missing vault must not vouch for it.
  // The restored text is a complete mainnet WIF (public test vector).
  const secureKey = onlineLockField("secure-key", ONLINE_LOCK_MAINNET_COMPRESSED);
  const harness = onlineLockPageHarness({
    network: "mainnet",
    onLine: true,
    keyNetwork: "mainnet",
    fields: [secureKey],
    globals: {
      hodlSecureKeyEntry: () => null,
    },
  });
  assert.ok(harness.wipes.length >= 1, "the restored text with no vault did not reach the shared wipe");
  assert.equal(secureKey.value, "", "the locked #secure-key kept browser-restored text with no vault");
});

test("a locked vault field's bullet mask over an empty vault is not restored text", () => {
  // Secure Entry and the passphrase vaults mask the value with U+2022
  // bullets while the vault holds it. bfcache or form restore can put the
  // mask back into field.value without an input event, over a vault that
  // holds nothing: the mask is not key text, so the page counts as empty
  // and no wipe fires. Real restored text over the same empty vault (a
  // complete mainnet WIF, public test vector) still counts and is cleared
  // while locked.
  const emptySecureVault = () => ({ vault: { length: 0, clear() {}, bytes: () => new Uint8Array(0) } });
  const secureMask = onlineLockField("secure-key", "\u2022\u2022\u2022");
  const psbtMask = onlineLockField("psbt-pass", "\u2022\u2022\u2022");
  const masked = onlineLockPageHarness({
    network: "mainnet",
    onLine: true,
    keyNetwork: "mainnet",
    fields: [secureMask, psbtMask],
    globals: {
      hodlSecureKeyEntry: emptySecureVault,
      hodlStationPassphraseFields: {
        "psbt-pass": { vault: { length: 0, clear() {} }, api: { clear() {} } },
      },
    },
  });
  assert.equal(masked.wipes.length, 0, "the bullet mask over an empty vault was counted as key text");
  const secureWif = onlineLockField("secure-key", ONLINE_LOCK_MAINNET_COMPRESSED);
  const restored = onlineLockPageHarness({
    network: "mainnet",
    onLine: true,
    keyNetwork: "mainnet",
    fields: [secureWif],
    globals: {
      hodlSecureKeyEntry: emptySecureVault,
    },
  });
  assert.ok(restored.wipes.length >= 1, "restored key text over an empty vault did not reach the shared wipe");
  assert.equal(secureWif.value, "", "the locked #secure-key kept browser-restored key text over an empty vault");
});

// #1411 round 54: the same browser-restore path on a test network. The DOM
// text over a missing or empty Secure Entry vault can be a complete mainnet
// WIF, and isMainnetKey must classify that text like any other field's —
// not return false because the vault holds nothing. On a test network the
// shared wipe is the reconnect wipe, so these pages come online the same
// way the Inspector session tests above do.
test("a restored mainnet WIF in #secure-key is cleared and counted on a test network", () => {
  for (const secureKeyEntry of [
    () => null,
    () => ({ vault: { length: 0, clear() {}, bytes: () => new Uint8Array(0) } }),
  ]) {
    const secureKey = onlineLockField("secure-key", ONLINE_LOCK_MAINNET_COMPRESSED);
    const harness = onlineLockPageHarness({
      network: "testnet",
      onLine: false,
      keyNetwork: "testnet",
      fields: [secureKey],
      globals: { hodlSecureKeyEntry: secureKeyEntry },
    });
    harness.goOnline();
    assert.ok(harness.wipes.length >= 1, "a restored mainnet WIF over a missing or empty vault did not reach the shared wipe");
    assert.equal(secureKey.value, "", "an online test-network page kept a restored mainnet WIF in #secure-key");
    const note = harness.note();
    assert.ok(note, "the note was not created");
    const cleared = note.children.find((child) => child.dataset?.onlineLock === "cleared");
    assert.ok(cleared, "the cleared notice line is missing");
    assert.equal(cleared.hidden, false, "the cleared notice line is hidden");
  }
});

test("a restored testnet WIF in #secure-key is not cleared on a test network", () => {
  const secureKey = onlineLockField("secure-key", ONLINE_LOCK_TESTNET_WIF);
  const harness = onlineLockPageHarness({
    network: "testnet",
    onLine: false,
    keyNetwork: "testnet",
    fields: [secureKey],
    globals: { hodlSecureKeyEntry: () => null },
  });
  harness.goOnline();
  assert.equal(harness.wipes.length, 0, "a restored testnet WIF was wiped as mainnet");
  assert.equal(secureKey.value, ONLINE_LOCK_TESTNET_WIF, "a restored testnet WIF was cleared from #secure-key");
  const note = harness.note();
  assert.equal(note?.children.find((child) => child.dataset?.onlineLock === "cleared"), undefined, "a cleared notice line appeared for a testnet WIF");
});

test("a restored mainnet WIF over a bytes-only empty Secure Entry vault is cleared on a test network", () => {
  const secureKey = onlineLockField("secure-key", ONLINE_LOCK_MAINNET_COMPRESSED);
  const harness = onlineLockPageHarness({
    network: "testnet",
    onLine: false,
    keyNetwork: "testnet",
    fields: [secureKey],
    globals: {
      hodlSecureKeyEntry: () => ({
        vault: { clear() {}, bytes: () => new Uint8Array(0) },
      }),
    },
  });
  harness.goOnline();
  assert.ok(harness.wipes.length >= 1, "a restored mainnet WIF over a bytes-only empty vault did not reach the shared wipe");
  assert.equal(secureKey.value, "", "an online test-network page kept a restored mainnet WIF over a bytes-only empty vault");
  const note = harness.note();
  assert.ok(note, "the note was not created");
  const cleared = note.children.find((child) => child.dataset?.onlineLock === "cleared");
  assert.ok(cleared, "the cleared notice line is missing");
  assert.equal(cleared.hidden, false, "the cleared notice line is hidden");
});

test("a restored testnet WIF over a bytes-only empty Secure Entry vault is not cleared on a test network", () => {
  const secureKey = onlineLockField("secure-key", ONLINE_LOCK_TESTNET_WIF);
  const harness = onlineLockPageHarness({
    network: "testnet",
    onLine: false,
    keyNetwork: "testnet",
    fields: [secureKey],
    globals: {
      hodlSecureKeyEntry: () => ({
        vault: { clear() {}, bytes: () => new Uint8Array(0) },
      }),
    },
  });
  harness.goOnline();
  assert.equal(harness.wipes.length, 0, "a restored testnet WIF over a bytes-only empty vault was wiped as mainnet");
  assert.equal(secureKey.value, ONLINE_LOCK_TESTNET_WIF, "a restored testnet WIF was cleared from #secure-key");
  const note = harness.note();
  assert.equal(note?.children.find((child) => child.dataset?.onlineLock === "cleared"), undefined, "a cleared notice line appeared for a testnet WIF");
});

test("a bytes-only Secure Entry vault holding a testnet WIF keeps the byte classification", () => {
  const secureKey = onlineLockField("secure-key", "\u2022\u2022\u2022");
  const harness = onlineLockPageHarness({
    network: "testnet",
    onLine: false,
    keyNetwork: "testnet",
    fields: [secureKey],
    globals: {
      hodlSecureKeyEntry: () => ({
        vault: {
          clear() {},
          bytes: () => new TextEncoder().encode(ONLINE_LOCK_TESTNET_WIF),
        },
      }),
    },
  });
  harness.goOnline();
  assert.equal(harness.wipes.length, 0, "a testnet WIF in a bytes-only vault was wiped as mainnet");
  assert.equal(secureKey.value, "\u2022\u2022\u2022", "the masked field changed for a testnet vault key");
});

test("a bullet mask over a real Secure Entry vault keeps the byte classification", () => {
  // The vault holds a complete mainnet WIF (public test vector) and the DOM
  // shows only the U+2022 mask: the vault's bytes decide, as before, and the
  // restored-text path never sees the mask.
  const secureKey = onlineLockField("secure-key", "\u2022\u2022\u2022");
  const harness = onlineLockPageHarness({
    network: "testnet",
    onLine: false,
    keyNetwork: "testnet",
    fields: [secureKey],
    globals: {
      hodlSecureKeyEntry: () => ({
        vault: {
          length: ONLINE_LOCK_MAINNET_COMPRESSED.length,
          clear() {},
          bytes: () => new TextEncoder().encode(ONLINE_LOCK_MAINNET_COMPRESSED),
        },
      }),
    },
  });
  harness.goOnline();
  assert.ok(harness.wipes.length >= 1, "a mainnet WIF in a real vault did not reach the shared wipe");
});

// #1411 round 57: retained Journal, Vanity and PSBT-text material must reach
// the same reconnect relevance decision as the shared wipe's inventory. Every
// scope is on a test network and there is no opt-in. Assertions key on the
// cleared line's data hook, never on its translated copy.
const assertOnlineLockReconnectWipe = (harness) => {
  assert.equal(harness.wipes.length, 1, "mainnet-relevant retained material was not wiped on reconnect");
  const cleared = harness.note()?.children.find((child) => child.dataset?.onlineLock === "cleared");
  assert.ok(cleared, "the cleared notice line is missing");
  assert.equal(cleared.hidden, false, "the cleared notice line is hidden");
};
const assertOnlineLockReconnectKept = (harness) => {
  assert.equal(harness.wipes.length, 0, "test-network-only material was wiped on reconnect");
  assert.equal(harness.note()?.children.find((child) => child.dataset?.onlineLock === "cleared"), undefined, "a cleared notice line appeared without a wipe");
};

test("a retained Journal session snapshot is mainnet-relevant on reconnect", () => {
  const harness = onlineLockPageHarness({
    network: "testnet", onLine: false, keyNetwork: "testnet", fields: [],
    globals: {
      hodlJournal: { pages: [{ notesText: "" }], stateText: "retained session snapshot" },
      hodlJournalKeys: null,
      hodlJournalDoc: null,
    },
  });
  harness.goOnline();
  assertOnlineLockReconnectWipe(harness);
});

test("an open Journal notebook record is mainnet-relevant, but empty Journal text is not", () => {
  const notebook = onlineLockPageHarness({
    network: "testnet", onLine: false, keyNetwork: "testnet", fields: [],
    globals: {
      hodlJournal: { pages: [{ notesText: "" }], stateText: "" },
      hodlJournalKeys: { passwordProtected: true },
      hodlJournalDoc: {
        entries: [{ method: "seed", input: "", phrase: "", label: "", notes: "retained record text" }],
      },
    },
  });
  notebook.goOnline();
  assertOnlineLockReconnectWipe(notebook);

  const empty = onlineLockPageHarness({
    network: "testnet", onLine: false, keyNetwork: "testnet", fields: [],
    globals: {
      hodlJournal: { pages: [{ notesText: "" }], stateText: "" },
      hodlJournalKeys: { passwordProtected: true },
      hodlJournalDoc: { entries: [] },
    },
  });
  empty.goOnline();
  assertOnlineLockReconnectKept(empty);
});

// #1411 round 59: the session refresh stores a report on every Journal open
// or create, and that report is never empty — with the private box unticked it
// is all public metadata. The refresh records beside it whether it carries
// private material, and the relevance check must not read a private-free
// report as retained secret text: its live sources are counted by the other
// checks, and wiping for it alone cleared unsaved testnet work. A report
// marked private, and a report from before the flag existed, still count.
test("a Journal session report without private material is not mainnet-relevant on reconnect", () => {
  const draft = onlineLockField("seed", "unsaved testnet draft");
  const harness = onlineLockPageHarness({
    network: "testnet", onLine: false, keyNetwork: "testnet", fields: [draft],
    globals: {
      hodlJournal: { pages: [{ notesText: "" }], stateText: "session report: private material omitted", stateTextPrivate: false },
      hodlJournalKeys: null,
      hodlJournalDoc: null,
    },
  });
  harness.goOnline();
  assertOnlineLockReconnectKept(harness);
  assert.equal(draft.value, "unsaved testnet draft", "the unsaved testnet draft was cleared on reconnect");
});

for (const [label, report] of [
  ["marked private", { stateText: "retained session report", stateTextPrivate: true }],
  ["from before the flag existed", { stateText: "retained session report" }],
]) {
  test(`a Journal session report ${label} is mainnet-relevant on reconnect`, () => {
    const harness = onlineLockPageHarness({
      network: "testnet", onLine: false, keyNetwork: "testnet", fields: [],
      globals: {
        hodlJournal: { pages: [{ notesText: "" }], ...report },
        hodlJournalKeys: null,
        hodlJournalDoc: null,
      },
    });
    harness.goOnline();
    assertOnlineLockReconnectWipe(harness);
  });
}

// #1411 round 60: a restored report is never re-rendered, so its imported
// privacy flag cannot vouch for it. The live report is public and every scope
// is on a test network with no opt-in; only the saved report can cause a wipe.
test("a saved Journal report is mainnet-relevant without trusting its imported privacy flag", () => {
  for (const [backup, shouldWipe] of [
    [{ snapshot: { text: ONLINE_LOCK_XPRV, includePrivate: true } }, true],
    [{ snapshot: { text: ONLINE_LOCK_XPRV, includePrivate: false } }, true],
    // A non-object snapshot fails closed; absent snapshots change nothing.
    [{ snapshot: ONLINE_LOCK_XPRV }, true],
    [null, false],
    [{ snapshot: null }, false],
  ]) {
    const harness = onlineLockPageHarness({
      network: "testnet", onLine: false, keyNetwork: "testnet", fields: [],
      globals: {
        hodlJournal: {
          pages: [{ notesText: "" }],
          stateText: "session report: private material omitted",
          stateTextPrivate: false,
          backup,
        },
        hodlJournalKeys: null,
        hodlJournalDoc: null,
      },
    });
    harness.goOnline();
    if (shouldWipe) assertOnlineLockReconnectWipe(harness);
    else assertOnlineLockReconnectKept(harness);
  }
});

test("an unsaved Vanity match is mainnet-relevant on reconnect; an empty match table is not", () => {
  // The real match shape, as the round-47 fixture: no network field. Vanity
  // matching is Bitcoin mainnet only — app.js refuses a key whose coin type
  // is not 0, and every match address is mainnet-encoded — so any unsaved
  // match is mainnet material. A match carrying a network field cannot exist.
  const match = { passphrase: "retained vanity passphrase", index: null, address: "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu", savedTo: "" };
  const retained = onlineLockPageHarness({
    network: "testnet", onLine: false, keyNetwork: "testnet", fields: [],
    globals: { hodlVanityMatches: [match] },
  });
  retained.goOnline();
  assertOnlineLockReconnectWipe(retained);

  const none = onlineLockPageHarness({
    network: "testnet", onLine: false, keyNetwork: "testnet", fields: [],
    globals: { hodlVanityMatches: [] },
  });
  none.goOnline();
  assertOnlineLockReconnectKept(none);
});

test("the reconnect relevance check reads no network off a Vanity match", () => {
  // Vanity matching is Bitcoin mainnet only (app.js refuses a key whose coin
  // type is not 0, and every match address is mainnet-encoded), so a match
  // record carries no network field and the relevance check may not read
  // one. Round 57's check did; its correct outcome for real matches rested
  // on undefined falling into the fail-closed comparison.
  assert.doesNotMatch(appSlice("hodlInitOnlineLock"), /\bmatch\.network\b/, "the relevance check still reads a network off Vanity matches");
});

// A minimal BIP-174 v0 envelope around a structurally valid unsigned
// transaction, constructed from the BIP's field layout rather than app code.
function onlineLockBase64Psbt() {
  const unsignedTx = Uint8Array.from([
    0x02, 0x00, 0x00, 0x00, // transaction version
    0x01, // one input
    ...new Uint8Array(32), // previous transaction id
    0x00, 0x00, 0x00, 0x00, // previous output index
    0x00, // empty scriptSig
    0xff, 0xff, 0xff, 0xff, // sequence
    0x01, // one output
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // value
    0x00, // empty scriptPubKey
    0x00, 0x00, 0x00, 0x00, // locktime
  ]);
  const psbt = Uint8Array.from([
    0x70, 0x73, 0x62, 0x74, 0xff, // PSBT magic
    0x01, 0x00, unsignedTx.length, ...unsignedTx, // global unsigned transaction
    0x00, // end of the global map
    0x00, // end of the input map
    0x00, // end of the output map
  ]);
  return Buffer.from(psbt).toString("base64");
}

test("a mainnet WIF in #psbt-text is relevant on reconnect, testnet WIF and PSBT text are not", () => {
  const mainnet = onlineLockPageHarness({
    network: "testnet", onLine: false, keyNetwork: "testnet",
    fields: [onlineLockField("psbt-text", ONLINE_LOCK_MAINNET_COMPRESSED)],
  });
  mainnet.goOnline();
  assertOnlineLockReconnectWipe(mainnet);

  for (const value of [ONLINE_LOCK_TESTNET_WIF, onlineLockBase64Psbt()]) {
    const harness = onlineLockPageHarness({
      network: "testnet", onLine: false, keyNetwork: "testnet",
      fields: [onlineLockField("psbt-text", value)],
    });
    harness.goOnline();
    assertOnlineLockReconnectKept(harness);
  }
});

// The mnemonic path's collaborators are spec-faithful stubs: validation
// accepts the published BIP-39 vector, and the seed is a 64-byte buffer,
// the length BIP-39 specifies for it.
function inspectorSeedSession(harness, mnemonic) {
  harness.context.hodlValidateMnemonic = (value) => value === mnemonic ? { ok: true, words: value.split(" ") } : { ok: false };
  harness.context.hodlWordIndices = () => new Uint8Array(12);
  harness.context.hodlSeedFromIndices = () => new Uint8Array(64);
  harness.context.hodlHDKey = { fromMasterSeed: () => ({ wipePrivateData() {} }) };
  harness.context.hodlLoadPsbtKey(mnemonic);
  return harness.context.hodlPsbtHd;
}

test("a seed-phrase session key records the network in force when it was loaded", () => {
  // BIP-39's published 128-bit zero-entropy vector.
  const mnemonic = `${"abandon ".repeat(11)}about`;
  for (const [network, expectedWipes] of [["testnet", 0], ["mainnet", 1]]) {
    const harness = inspectorLockHarness({ network });
    assert.ok(inspectorSeedSession(harness, mnemonic), `${network}: the seed phrase did not become the session key`);
    assert.equal(harness.context.hodlPsbtKeyNetwork, network, `${network}: the loader did not record the network in force at load time`);
    harness.goOnline();
    assert.equal(harness.wipes.length, expectedWipes, `${network}: wrong reconnect wipe outcome for a seed session key`);
  }
});

test("a session key loaded under a mainnet header stays mainnet-relevant after the header switches to a test network", () => {
  // Offline, header mainnet, load the key; switch the header to testnet; go
  // online without opt-in. The key was loaded for mainnet, so it must not
  // survive online as testnet material.
  const hex = inspectorLockHarness({ network: "mainnet" });
  hex.context.hodlLoadPsbtKey("01".repeat(32));
  hex.context.hodlNetworkChoice = "testnet";
  hex.goOnline();
  assert.equal(hex.wipes.length, 1, "a hex session key loaded under a mainnet header survived the header switch online");

  const mnemonic = `${"abandon ".repeat(11)}about`;
  const seed = inspectorLockHarness({ network: "mainnet" });
  assert.ok(inspectorSeedSession(seed, mnemonic), "the seed phrase did not become the session key");
  seed.context.hodlNetworkChoice = "testnet";
  seed.goOnline();
  assert.equal(seed.wipes.length, 1, "a seed session key loaded under a mainnet header survived the header switch online");
});

// #1411 round 61: a revealed report on an all-testnet page. Round 59 kept a
// private-free report from counting as retained secret text; a revealed
// report must be judged by its private sources' own networks the same way.
// The refresh runs for real (hodlJournalRefreshSessionState, with the
// snapshot builder stubbed to a revealed report over the stubbed sources),
// and the lock consumes the resulting flag exactly as round 59's harness
// does. The flag is stored before the refresh's rendering tail, so a render
// collaborator the stubs do not model cannot mask the flag under test.
function refreshJournalReport({ keys = [], bip85Children = [] } = {}) {
  const refreshSource = appSlice("hodlJournalRefreshSessionState");
  const helperName = "hodlJournalSnapshotHasMainnetPrivate";
  const inert = new Proxy(function () {}, {
    get: (target, key) => key === Symbol.toPrimitive ? () => "" : key === "then" ? undefined : inert,
    apply: () => inert,
  });
  const journal = { pages: [{ notesText: "" }], stateText: "", stateTextPrivate: undefined, backup: null };
  const context = vm.createContext({
    document: {
      getElementById: () => inert,
      querySelector: () => null,
      querySelectorAll: () => [],
    },
    hodlJournal: journal,
    hodlKeys: keys,
    hodlBip85Children: bip85Children,
    // A revealed report: the stubbed builder records one private span, as
    // the real builder does over these sources.
    hodlJournalSessionSnapshot: (includePrivate, privateSpans) => {
      if (includePrivate) privateSpans.push({ text: "private value" });
      return "session report";
    },
  });
  // Any other hodl* helper the refresh references is a rendering
  // collaborator, not part of the flag: a permissive no-op keeps the slice
  // running as shipped without pinning those collaborators.
  for (const name of new Set(refreshSource.match(/\bhodl[A-Za-z0-9_]+\b/g) ?? [])) {
    if (name === "hodlJournalRefreshSessionState" || name === helperName || name in context) continue;
    context[name] = () => {};
  }
  const helper = appSource.includes(`function ${helperName}(`) ? `${appSlice(helperName)}\n` : "";
  try {
    vm.runInContext(`${helper}${refreshSource}\nhodlJournalRefreshSessionState();`, context);
  } catch {
    // The flag is assigned before the rendering tail; a tail the stubs do
    // not model must not mask the flag under test.
  }
  return journal;
}

const journalReportLockPage = (journal, keys, bip85Children) => onlineLockPageHarness({
  network: "testnet", onLine: false, keyNetwork: "testnet", fields: [],
  globals: {
    hodlJournal: journal, hodlJournalKeys: null, hodlJournalDoc: null, hodlKeys: keys, hodlBip85Children: bip85Children,
    hodlNetworkFamily: (network) => ["testnet", "signet", "regtest"].includes(network) ? "testnet" : "mainnet",
  },
});

test("a revealed Journal report whose only private source is a testnet key result is not mainnet-relevant on reconnect", () => {
  const keys = [{ id: 1, fields: {}, result: { network: "testnet" } }];
  const journal = refreshJournalReport({ keys });
  assert.equal(journal.stateTextPrivate, false, "a report whose only private source is testnet was marked as mainnet material");
  const harness = journalReportLockPage(journal, keys, []);
  harness.goOnline();
  assertOnlineLockReconnectKept(harness);
});

test("a revealed Journal report with a mainnet key result is mainnet-relevant on reconnect", () => {
  const keys = [{ id: 1, fields: {}, result: { network: "mainnet" } }];
  const journal = refreshJournalReport({ keys });
  assert.equal(journal.stateTextPrivate, true, "a report with a mainnet private source was not marked as mainnet material");
  const harness = journalReportLockPage(journal, keys, []);
  harness.goOnline();
  assertOnlineLockReconnectWipe(harness);
});

test("a revealed Journal report with a key result that names no network is mainnet-relevant on reconnect", () => {
  const keys = [{ id: 1, fields: {}, result: {} }];
  const journal = refreshJournalReport({ keys });
  assert.equal(journal.stateTextPrivate, true, "a private source that names no network was not marked as mainnet material");
  const harness = journalReportLockPage(journal, keys, []);
  harness.goOnline();
  assertOnlineLockReconnectWipe(harness);
});

test("a revealed report's BIP-85 private sources decide by their own networks", () => {
  for (const [label, children, expected] of [
    ["a testnet child", [{ id: 2, isLab: false, result: { app: "bip39", secret: "child secret", network: "testnet" } }], false],
    ["a mainnet child", [{ id: 2, isLab: false, result: { app: "bip39", secret: "child secret", network: "mainnet" } }], true],
    // result.network missing: the child's own state.network decides.
    ["a testnet child naming its network on the state", [{ id: 2, isLab: false, network: "testnet", result: { app: "bip39", secret: "child secret" } }], false],
    ["a child naming no network", [{ id: 2, isLab: false, result: { app: "bip39", secret: "child secret" } }], true],
    // A lab child or an empty secret is not one of the report's private sources.
    ["a lab child", [{ id: 2, isLab: true, result: { app: "bip39", secret: "child secret", network: "mainnet" } }], false],
    ["a child with an empty secret", [{ id: 2, isLab: false, result: { app: "bip39", secret: "", network: "mainnet" } }], false],
  ]) {
    const journal = refreshJournalReport({ bip85Children: children });
    assert.equal(journal.stateTextPrivate, expected, label);
  }
});

test("a lookup failure while reading a report's private sources fails closed as mainnet", () => {
  const journal = refreshJournalReport({ keys: [{ id: 1, fields: {}, get result() { throw new Error("mid-update"); } }] });
  assert.equal(journal.stateTextPrivate, true, "a throwing source lookup must not mark the report testnet-only");
});

test("extended-key scans follow the live lock and the private key's own network", () => {
  const field = onlineLockField("seed");
  const state = createOnlineLockState();
  const page = onlineLockPageHarness({
    network: "testnet", keyNetwork: "testnet", fields: [field],
    globals: { hodlOnlineLockCreateState: () => state },
  });
  const key = new TextEncoder().encode(ONLINE_LOCK_XPRV);
  assert.equal(page.context.scanAllowed(key), true);
  page.goOnline();
  assert.equal(page.context.scanAllowed(), true);
  assert.equal(page.context.scanAllowed(key), false);
  state.setOptIn(true);
  assert.equal(page.context.scanAllowed(key), true);
  state.setOptIn(false);
  assert.equal(page.context.scanAllowed(key), false);
});

test("reconnecting with an empty seed field re-checks a key held in the extended-key scan panel", () => {
  const field = onlineLockField("seed");
  const state = createOnlineLockState();
  let rechecks = 0;
  const page = onlineLockPageHarness({
    network: "testnet", keyNetwork: "testnet", fields: [field],
    globals: { hodlOnlineLockCreateState: () => state, hodlXkeyScan: { recheck: () => { rechecks += 1; } } },
  });
  const before = rechecks;
  page.goOnline();
  assert.ok(rechecks > before, "going online did not re-check the held scan key");
});

test("reconnect and opt-in withdrawal clear a held mainnet key but preserve a testnet scan on an empty testnet form", () => {
  for (const [key, optIn] of [[ONLINE_LOCK_XPRV, false], [ONLINE_LOCK_XPRV, true], [ONLINE_LOCK_TPRV, false]]) {
    const field = onlineLockField("seed");
    const state = createOnlineLockState();
    const page = onlineLockPageHarness({
      network: "testnet", keyNetwork: "testnet", fields: [field],
      globals: { hodlOnlineLockCreateState: () => state },
    });
    const doc = new MiniDocument();
    const host = doc.createElement("div");
    doc.body.appendChild(host);
    let deliver, held;
    const panel = mountKeyScan(host, {
      accept: "xkey", idPrefix: "xkey-scan", doc, win: page.context.window,
      createDecoder: () => ({ stop() {} }),
      wasmBytes: () => new Uint8Array(),
      createScanner: ({ onResult }) => {
        deliver = onResult;
        return { start() {}, stop() {} };
      },
      allowKey(bytes) { held = bytes; return page.context.scanAllowed(bytes); },
      privateValue: (text) => text,
    });
    page.context.hodlXkeyScan = panel;
    panel.open();
    const bytes = new TextEncoder().encode(key);
    deliver(bytes.slice());
    doc.getElementById("xkey-scan-reveal").dispatchEvent({ type: "click" });
    const review = doc.getElementById("xkey-scan-confirm");
    assert.ok(review.textContent.includes(key));
    const buffer = held;
    assert.deepEqual(buffer, bytes);
    if (optIn) state.setOptIn(true);
    page.goOnline();
    if (optIn) {
      assert.ok(review.textContent.includes(key));
      state.setOptIn(false);
    }
    assert.equal(field.value, "");
    assert.equal(page.wipes.length, 0, "only the pending scan should need cleanup");
    if (key === ONLINE_LOCK_TPRV) {
      assert.equal(review.hidden, false);
      assert.ok(review.textContent.includes(key));
      assert.deepEqual(buffer, bytes);
    } else {
      assert.equal(review.hidden, true, "the blocked key stayed visible after reconnect");
      assert.equal(review.textContent.includes(key), false);
      assert.ok(buffer.every((byte) => byte === 0), "the held scan buffer was not erased");
    }
    panel.destroy();
  }
});

test("heldKeyAllowed follows connectivity, opt-in and the WIF network", () => {
  const state = createOnlineLockState();
  const page = onlineLockPageHarness({
    network: "testnet", keyNetwork: "testnet", fields: [onlineLockField("seed")],
    globals: { hodlOnlineLockCreateState: () => state },
  });
  const mainnet = new TextEncoder().encode(ONLINE_LOCK_MAINNET_COMPRESSED);
  const testnet = new TextEncoder().encode(ONLINE_LOCK_TESTNET_WIF);
  let broken = null;
  try {
    // Without the fix this assertion fails: the returned lock function has no
    // heldKeyAllowed property.
    assert.equal(typeof page.context.scanAllowed.heldKeyAllowed, "function");
    const allowed = page.context.scanAllowed.heldKeyAllowed;
    assert.equal(allowed(mainnet), true, "offline use allows a held mainnet key");
    page.goOnline();
    assert.equal(allowed(mainnet), false, "an online mainnet WIF was allowed");
    assert.equal(allowed(testnet), true, "an online testnet WIF was refused");
    assert.equal(allowed(ONLINE_LOCK_MAINNET_COMPRESSED), false, "a non-view was allowed");
    state.setOptIn(true);
    assert.equal(allowed(mainnet), true, "opt-in did not allow the held key");
    state.setOptIn(false);
    assert.equal(allowed(mainnet), false, "withdrawing opt-in allowed the mainnet key");
    // One character changed breaks the checksum; the key's shape still
    // marks it mainnet, so it stays refused.
    broken = new TextEncoder().encode(ONLINE_LOCK_MAINNET_COMPRESSED.slice(0, -1)
      + (ONLINE_LOCK_MAINNET_COMPRESSED.endsWith("1") ? "2" : "1"));
    assert.equal(allowed(broken), false, "a mainnet WIF with a bad checksum was allowed");
    // A mainnet Key Station refuses even a testnet WIF online, like scanAllowed.
    page.context.hodlSelectedKeyNetwork = () => "mainnet";
    assert.equal(allowed(testnet), false, "a testnet WIF was kept on an online mainnet Key Station");
    page.context.hodlSelectedKeyNetwork = () => "testnet";
    assert.equal(allowed(testnet), true, "switching back to testnet did not allow the testnet WIF");
    page.context.hodlOnlineLockIsMainnetKeyBytes = () => { throw new Error("classifier failed"); };
    assert.equal(allowed(testnet), false, "a classifier failure did not fail closed");
  } finally {
    mainnet.fill(0);
    testnet.fill(0);
    broken?.fill(0);
  }
});

test("reconnecting with an empty testnet form re-checks a key held in the WIF scan panel", () => {
  const field = onlineLockField("seed");
  const state = createOnlineLockState();
  let rechecks = 0;
  const page = onlineLockPageHarness({
    network: "testnet", keyNetwork: "testnet", fields: [field],
    globals: {
      hodlOnlineLockCreateState: () => state,
      hodlKeyScan: { recheck: () => { rechecks += 1; } },
    },
  });
  const before = rechecks;
  page.goOnline();
  // Without the fix this assertion fails: reconnect re-checks only hodlXkeyScan.
  assert.ok(rechecks > before, "going online did not re-check the held WIF");
});

test("each reevaluation re-checks a seed held in the seed scan panel once", () => {
  let rechecks = 0;
  const page = onlineLockPageHarness({
    network: "testnet",
    keyNetwork: "testnet",
    fields: [onlineLockField("seed")],
    globals: { hodlSeedScan: { recheck: () => { rechecks += 1; } } },
  });
  const before = rechecks;
  page.reevaluate();
  assert.equal(rechecks, before + 1, "a reevaluation did not re-check the held seed exactly once");
  page.reevaluate();
  assert.equal(rechecks, before + 2, "the next reevaluation did not re-check the held seed exactly once");
});

test("reconnect and opt-in withdrawal clear a held mainnet WIF but preserve a testnet scan on an empty testnet form", () => {
  for (const [key, optIn] of [
    [ONLINE_LOCK_MAINNET_COMPRESSED, false],
    [ONLINE_LOCK_MAINNET_COMPRESSED, true],
    [ONLINE_LOCK_TESTNET_WIF, false],
  ]) {
    const field = onlineLockField("seed");
    const state = createOnlineLockState();
    const page = onlineLockPageHarness({
      network: "testnet", keyNetwork: "testnet", fields: [field],
      globals: { hodlOnlineLockCreateState: () => state },
    });
    const doc = new MiniDocument();
    const host = doc.createElement("div");
    doc.body.appendChild(host);
    let deliver, held;
    const panel = mountKeyScan(host, {
      accept: "wif", idPrefix: "key-scan", doc, win: page.context.window,
      createDecoder: () => ({ stop() {} }),
      wasmBytes: () => new Uint8Array(),
      createScanner: ({ onResult }) => {
        deliver = onResult;
        return { start() {}, stop() {} };
      },
      allowKey(bytes) {
        held = bytes;
        const check = page.context.scanAllowed.heldKeyAllowed;
        // Fails closed like the preview wiring when the lock has no check.
        return typeof check === "function" && check(bytes) === true;
      },
      privateValue: (text) => text,
    });
    page.context.hodlKeyScan = panel;
    panel.open();
    const bytes = new TextEncoder().encode(key);
    deliver(bytes.slice());
    doc.getElementById("key-scan-reveal").dispatchEvent({ type: "click" });
    const review = doc.getElementById("key-scan-confirm");
    assert.ok(review.textContent.includes(key));
    if (optIn) state.setOptIn(true);
    page.goOnline();
    if (optIn) {
      assert.ok(review.textContent.includes(key));
      state.setOptIn(false);
    }
    assert.equal(field.value, "");
    assert.equal(page.wipes.length, 0, "only the pending scan should need cleanup");
    if (key === ONLINE_LOCK_TESTNET_WIF) {
      assert.equal(review.hidden, false);
      assert.ok(review.textContent.includes(key));
      assert.ok(held, "the WIF panel never consulted allowKey");
      assert.deepEqual(Array.from(held), Array.from(bytes));
    } else {
      // Without the fix this assertion fails for both mainnet cases: the WIF
      // panel is not re-checked, so review.hidden remains false.
      assert.equal(review.hidden, true, "the blocked WIF stayed visible after reconnect");
      assert.equal(review.textContent.includes(key), false);
      assert.ok(held && held.every((byte) => byte === 0), "the held WIF buffer was not erased");
    }
    panel.destroy();
  }
});

test("private-material file loads reuse the live online lock decision", () => {
  const state = createOnlineLockState();
  const page = onlineLockPageHarness({
    network: "mainnet", onLine: true, keyNetwork: "mainnet", fields: [],
    globals: { hodlOnlineLockCreateState: () => state },
  });
  const lock = page.context.scanAllowed;
  assert.equal(typeof lock.fileAllowed, "function");
  assert.equal(lock.fileAllowed({ network: "mainnet" }), false);
  assert.equal(lock.fileAllowed({ network: "testnet" }), true);
  assert.equal(lock.fileAllowed({ network: "signet" }), true);
  assert.equal(lock.fileAllowed({ network: "regtest" }), true);
  assert.equal(lock.fileAllowed({ network: "unknown" }), false, "an unknown chain did not fail closed");
  assert.equal(lock.fileAllowed({ network: "mainnet", privateMaterial: false }), true, "watch-only material was refused");
  state.setOptIn(true);
  assert.equal(lock.fileAllowed({ network: "mainnet" }), true);
  state.setOptIn(false);
  assert.equal(lock.fileAllowed({ network: "mainnet" }), false);

  const offline = onlineLockPageHarness({ network: "mainnet", onLine: false, keyNetwork: "mainnet", fields: [] });
  assert.equal(offline.context.scanAllowed.fileAllowed({ network: "mainnet" }), true);
});

test("Journal key-manager imports judge each key's own network and the live opt-in", () => {
  const state = createOnlineLockState();
  const page = onlineLockPageHarness({
    network: "testnet", onLine: true, keyNetwork: "testnet", fields: [],
    globals: { hodlOnlineLockCreateState: () => state },
  });
  const lock = page.context.scanAllowed;
  assert.equal(typeof lock.journalImportAllowed, "function");
  const mainnet = { fields: { seed: ONLINE_LOCK_MAINNET_COMPRESSED, network: "mainnet" } };
  const testnet = { fields: { seed: ONLINE_LOCK_TESTNET_WIF, network: "testnet" } };
  assert.equal(lock.journalImportAllowed([testnet]), true);
  assert.equal(lock.journalImportAllowed([mainnet]), false);
  assert.equal(lock.journalImportAllowed([{ fields: { seed: "retained secret", network: "unknown" } }]), false);
  state.setOptIn(true);
  assert.equal(lock.journalImportAllowed([mainnet]), true);
  state.setOptIn(false);
  assert.equal(lock.journalImportAllowed([mainnet]), false);

  const offline = onlineLockPageHarness({ network: "testnet", onLine: false, keyNetwork: "testnet", fields: [] });
  assert.equal(offline.context.scanAllowed.journalImportAllowed([mainnet]), true);
});

test("a parsed wallet.dat is reconnect-relevant by its own chain and private material", () => {
  const pageWithWallet = (info) => {
    const coreFile = onlineLockField("core-file");
    coreFile.hodlWalletInfo = () => info;
    return onlineLockPageHarness({
      network: "testnet", onLine: false, keyNetwork: "testnet", fields: [coreFile],
    });
  };
  for (const info of [
    { network: "mainnet", privateMaterial: true },
    { network: undefined, privateMaterial: true },
  ]) {
    const page = pageWithWallet(info);
    page.goOnline();
    assert.equal(page.wipes.length, 1, "a mainnet or unknown-chain private wallet was not wiped on reconnect");
  }
  for (const info of [
    { network: "mainnet", privateMaterial: false },
    { network: "testnet", privateMaterial: true },
  ]) {
    const page = pageWithWallet(info);
    page.goOnline();
    assert.equal(page.wipes.length, 0, "watch-only mainnet or testnet material caused a reconnect wipe");
  }
});

// The panel passphrase fields use the real vault and binding. The key is the
// published mainnet WIF above, so reconnect relevance is independently
// decidable without treating an arbitrary passphrase as a mainnet key.
const panelVaultField = (id) => {
  const field = onlineLockField(id);
  field.addEventListener = () => {};
  const vault = new PassphraseVault();
  const api = bindVaultField(field, vault);
  const bytes = new TextEncoder().encode(ONLINE_LOCK_MAINNET_COMPRESSED);
  try {
    api.setBytes(bytes);
  } finally {
    bytes.fill(0);
  }
  return { field, vault };
};

for (const id of ["slip39-check-pass", "slip39-check-make-pass", "seedqr-check-pass"]) {
  test(`reconnect wipes the ${id} vault, while the opt-in keeps it`, () => {
    const locked = panelVaultField(id);
    const page = onlineLockPageHarness({
      network: "testnet", onLine: false, keyNetwork: "testnet", fields: [locked.field],
    });
    page.goOnline();
    assert.ok(page.wipes.length >= 1, `${id}: the mainnet vault value did not trigger the reconnect wipe`);
    assert.equal(locked.vault.length, 0, `${id}: the wipe cleared only the mask, not the vault`);
    assert.equal(locked.field.value, "", `${id}: the field was not cleared`);

    const optedIn = createOnlineLockState();
    optedIn.setOptIn(true);
    const kept = panelVaultField(id);
    const allowed = onlineLockPageHarness({
      network: "testnet", onLine: false, keyNetwork: "testnet", fields: [kept.field],
      globals: { hodlOnlineLockCreateState: () => optedIn },
    });
    allowed.goOnline();
    assert.equal(kept.vault.length, ONLINE_LOCK_MAINNET_COMPRESSED.length, `${id}: the opt-in did not keep the vault`);
    assert.equal(allowed.wipes.length, 0, `${id}: the opt-in still wiped the page`);
  });
}

test("a refused panel passphrase is remembered until an accepted edit, and only for that field", () => {
  const emptyVaultField = (id) => {
    const field = onlineLockField(id);
    field.addEventListener = () => {};
    const vault = new PassphraseVault();
    const api = bindVaultField(field, vault);
    return { field, vault, api };
  };
  const make = emptyVaultField("slip39-check-make-pass");
  const backup = emptyVaultField("slip39-check-pass");
  const page = onlineLockPageHarness({
    network: "testnet", onLine: true, keyNetwork: "testnet",
    fields: [make.field, backup.field],
  });
  const lock = page.context.scanAllowed;
  const key = new TextEncoder().encode(ONLINE_LOCK_MAINNET_COMPRESSED);
  const accepted = new TextEncoder().encode("ordinary test passphrase");
  try {
    assert.equal(typeof lock.passphraseRefused, "function");
    make.api.setBytes(key);
    page.input(make.field);
    assert.equal(make.vault.length, 0, "the mainnet key was not refused");
    assert.equal(lock.passphraseRefused(make.field.id), true, "the refused make passphrase was not remembered");
    assert.equal(lock.passphraseRefused(backup.field.id), false, "the refusal marked another field");

    // An input event that leaves the vault empty is not a choice: a deletion
    // in the emptied field, or raw IME composing text the vault has not taken.
    page.input(make.field);
    assert.equal(lock.passphraseRefused(make.field.id), true, "an input over an empty vault resolved the refusal");
    make.field.value = "\u304b";
    page.input(make.field);
    assert.equal(lock.passphraseRefused(make.field.id), true, "uncommitted composing text resolved the refusal");
    make.field.value = "";

    // The capture-phase lock inputs above ran before the vault's target-phase
    // commit. Committing now, with no further lock input, must still resolve.
    make.api.setBytes(accepted);
    assert.equal(lock.passphraseRefused(make.field.id), false, "a late vault commit did not resolve the refusal");
    page.input(make.field);
    assert.equal(lock.passphraseRefused(make.field.id), false, "an accepted edit did not resolve the refusal");

    backup.api.setBytes(key);
    page.input(backup.field);
    assert.equal(lock.passphraseRefused(backup.field.id), true, "the backup field's own refusal was not remembered");
    assert.equal(lock.passphraseRefused(make.field.id), false, "the other field's refusal marked the make field again");
  } finally {
    key.fill(0);
    accepted.fill(0);
  }
});

test("a page wipe keeps a panel passphrase refusal until the panel itself resets", () => {
  // The shared wipe stub here does nothing, as if it had thrown: rolls the panel
  // held could survive, so the refusal must too.
  const locked = panelVaultField("slip39-check-make-pass");
  const page = onlineLockPageHarness({
    network: "testnet", onLine: false, keyNetwork: "testnet", fields: [locked.field],
  });
  page.goOnline();
  assert.equal(locked.vault.length, 0, "the reconnect fixture did not clear the vault");
  const lock = page.context.scanAllowed;
  assert.equal(lock.passphraseRefused(locked.field.id), true, "the wipe resolved the refusal itself");
  lock.resolvePassphraseRefusal("slip39-check-pass");
  assert.equal(lock.passphraseRefused(locked.field.id), true, "resolving another field resolved this one");
  lock.resolvePassphraseRefusal(locked.field.id);
  assert.equal(lock.passphraseRefused(locked.field.id), false, "the panel's reset did not resolve the refusal");
});

test("a page wipe whose panel reset emptied the vault first leaves no refusal", () => {
  // The real wipe calls the panel's clear() before the lock's own per-field
  // clears; the panel resolves its refusal there, and an already empty vault
  // must not be marked again.
  const state = createOnlineLockState();
  state.setOptIn(true);
  const locked = panelVaultField("slip39-check-make-pass");
  const api = locked.field.hodlPassphraseVault.api;
  let panelReset = 0;
  const page = onlineLockPageHarness({
    network: "mainnet", onLine: true, keyNetwork: "mainnet", fields: [locked.field],
    // The connectivity wipe misses this store (a no-op first call); the lock's
    // own fallback wipe then resets the panel before its per-field clears run.
    globals: { hodlOnlineLockCreateState: () => state, hodlClearSecretFields: () => { panelReset += 1; if (panelReset > 1) api.clear(); } },
  });
  assert.equal(locked.vault.length > 0, true, "the opt-in fixture did not keep the passphrase");
  state.setOptIn(false);
  page.switchHeaderNetwork("mainnet");
  assert.ok(panelReset > 1, "the lock's fallback wipe did not run");
  assert.equal(locked.vault.length, 0, "the wipe did not clear the vault");
  assert.equal(page.context.scanAllowed.passphraseRefused(locked.field.id), false, "an already empty vault was marked refused");
});

test("a refusal set by the switch-to-mainnet wipe also outlives that wipe", () => {
  const state = createOnlineLockState();
  state.setOptIn(true);
  const locked = panelVaultField("slip39-check-make-pass");
  const page = onlineLockPageHarness({
    network: "mainnet", onLine: true, keyNetwork: "mainnet", fields: [locked.field],
    globals: { hodlOnlineLockCreateState: () => state },
  });
  assert.equal(locked.vault.length > 0, true, "the opt-in fixture did not keep the passphrase");
  state.setOptIn(false);
  page.switchHeaderNetwork("mainnet");
  assert.equal(locked.vault.length, 0, "withdrawing the opt-in did not clear the vault");
  assert.equal(page.context.scanAllowed.passphraseRefused(locked.field.id), true, "the wipe resolved the refusal itself");
});

test("key text pasted offline into a SLIP-39 dice box is swept on reconnect, as on rock", () => {
  for (const id of ["slip39-check-make-dice", "slip39-check-resplit-dice"]) {
    const field = onlineLockField(id);
    field.value = `rolls 1234 ${ONLINE_LOCK_MAINNET_COMPRESSED} 5612`;
    const page = onlineLockPageHarness({
      network: "testnet", onLine: false, keyNetwork: "testnet", fields: [field],
    });
    page.goOnline();
    assert.equal(field.value, "", `${id}: embedded key text survived the reconnect`);
  }
  const rolls = onlineLockField("slip39-check-make-dice");
  rolls.value = "1234561234561234";
  const page = onlineLockPageHarness({
    network: "testnet", onLine: false, keyNetwork: "testnet", fields: [rolls],
  });
  page.goOnline();
  assert.equal(rolls.value, "1234561234561234", "ordinary rolls were swept");
});

test("the panel action lock follows connectivity and the opt-in", () => {
  const state = createOnlineLockState();
  const page = onlineLockPageHarness({
    network: "testnet", onLine: false, keyNetwork: "testnet", fields: [],
    globals: { hodlOnlineLockCreateState: () => state },
  });
  const lock = page.context.scanAllowed;
  assert.equal(typeof lock.panelLocked, "function");
  assert.equal(lock.panelLocked(), false, "offline panel actions are locked");
  page.goOnline();
  assert.equal(lock.panelLocked(), true, "online panel actions are not locked without opt-in");
  state.setOptIn(true);
  assert.equal(lock.panelLocked(), false, "the opt-in did not unlock panel actions");
  state.setOptIn(false);
  assert.equal(lock.panelLocked(), true, "withdrawing opt-in did not lock panel actions");
});

test("the panel action lock follows its anchor field's network and fails closed", () => {
  const state = createOnlineLockState();
  const fields = ["seedqr-check-text", "slip39-check-make-dice", "slip39-check-resplit-dice", "slip39-check-backup-share-1"]
    .map((id) => onlineLockField(id));
  const page = onlineLockPageHarness({
    network: "testnet", onLine: false, keyNetwork: "testnet", fields,
    globals: { hodlOnlineLockCreateState: () => state },
  });
  const lock = page.context.scanAllowed;
  for (const field of fields) assert.equal(lock.panelLocked(field.id), false, `${field.id}: offline`);
  page.goOnline();
  for (const field of fields) assert.equal(lock.panelLocked(field.id), false, `${field.id}: a test-network field was locked online`);
  assert.equal(lock.panelLocked("no-such-panel-field"), true, "an unregistered anchor did not fail closed");
  state.setOptIn(true);
  for (const field of fields) assert.equal(lock.panelLocked(field.id), false, `${field.id}: the opt-in did not unlock the field`);
  state.setOptIn(false);
  page.switchHeaderNetwork("mainnet");
  for (const field of fields) assert.equal(lock.panelLocked(field.id), true, `${field.id}: a mainnet field was not locked`);
  state.setOptIn(true);
  for (const field of fields) assert.equal(lock.panelLocked(field.id), false, `${field.id}: mainnet opt-in`);
  state.setOptIn(false);
  for (const field of fields) assert.equal(lock.panelLocked(field.id), true, `${field.id}: withdrawing mainnet opt-in`);
  page.context.hodlOnlineLockDecision = () => { throw new Error("decision failed"); };
  assert.equal(lock.panelLocked(fields[0].id), true, "a decision failure did not fail closed");
});

test("screenRestored refuses key text a SLIP-39 panel puts back, only while the screen applies", () => {
  const embedded = `rolls 1234 ${ONLINE_LOCK_MAINNET_COMPRESSED} 5612`;
  const run = (network, value) => {
    const field = onlineLockField("slip39-check-make-dice");
    field.after = () => {};
    const page = onlineLockPageHarness({
      network, onLine: true, keyNetwork: network === "mainnet" ? "mainnet" : "testnet", fields: [field],
    });
    // The panel writes the restored text directly, after the page is up.
    field.value = value;
    return { refused: page.context.scanAllowed.screenRestored(field), value: field.value };
  };
  assert.deepEqual(run("testnet", embedded), { refused: true, value: "" });
  assert.deepEqual(run("testnet", "1234561234561234"), { refused: false, value: "1234561234561234" });
});

test("a refused paste into an empty Make passphrase is remembered as a refusal, not a blank", () => {
  const field = onlineLockField("slip39-check-make-pass");
  field.after = () => {};
  field.addEventListener = () => {};
  const vault = new PassphraseVault();
  bindVaultField(field, vault);
  const page = onlineLockPageHarness({
    network: "testnet", onLine: true, keyNetwork: "testnet", fields: [field],
  });
  const allowed = page.transfer("paste", field, `x ${ONLINE_LOCK_MAINNET_COMPRESSED} x`);
  assert.equal(allowed, false, "the paste was not refused");
  assert.equal(vault.length, 0);
  assert.equal(page.context.scanAllowed.passphraseRefused(field.id), true, "a refused paste into an empty box left a usable blank");
});

test("the registered SLIP-39 make fields keep the embedded-key screen on an online test network", () => {
  const embedded = `rolls 1234 ${ONLINE_LOCK_MAINNET_COMPRESSED} 5612`;
  const ids = ["slip39-check-make-pass", "slip39-check-make-dice", "slip39-check-resplit-dice"];
  const targetFor = (id) => {
    const target = { field: onlineLockField(id) };
    // A screened refusal places its note after the field.
    target.field.after = () => {};
    if (id === "slip39-check-make-pass") {
      target.field.addEventListener = () => {};
      target.vault = new PassphraseVault();
      target.api = bindVaultField(target.field, target.vault);
    }
    return target;
  };
  const pageFor = (target, network = "testnet", state = null) => onlineLockPageHarness({
    network, onLine: true, keyNetwork: network === "mainnet" ? "mainnet" : "testnet", fields: [target.field],
    ...(state ? { globals: { hodlOnlineLockCreateState: () => state } } : {}),
  });
  const commit = (target, text) => {
    if (!target.api) {
      target.field.value = text;
      return;
    }
    const bytes = new TextEncoder().encode(text);
    try { target.api.setBytes(bytes); } finally { bytes.fill(0); }
  };
  const heldText = (target) => target.vault ? target.vault.text() : target.field.value;

  for (const id of ids) {
    for (const type of ["paste", "drop"]) {
      const target = targetFor(id), page = pageFor(target);
      // Also start with committed key-bearing text in the vault: the refusal
      // must clear that store, not only the visible mask.
      if (target.api) commit(target, embedded);
      const allowed = page.transfer(type, target.field, embedded);
      // An unrefused transfer is committed by the browser and its vault binding.
      if (allowed) commit(target, embedded);
      assert.equal(heldText(target), "", `${id}: ${type} committed an embedded mainnet WIF`);
      assert.equal(target.field.value, "", `${id}: ${type} left text or a mask in the box`);
      assert.equal(allowed, false, `${id}: ${type} was not refused`);
      if (target.vault) assert.equal(page.context.scanAllowed.passphraseRefused(id), true, `${id}: ${type} did not remember the refusal`);
    }
    const typed = targetFor(id), page = pageFor(typed);
    typed.field.value = embedded;
    page.screenedInput(typed.field);
    assert.equal(heldText(typed), "", `${id}: typed text committed an embedded mainnet WIF`);
    assert.equal(typed.field.value, "", `${id}: typed key-bearing text stayed in the box`);
    if (typed.vault) assert.equal(page.context.scanAllowed.passphraseRefused(id), true, `${id}: the typed refusal was not remembered`);
  }

  for (const id of ids) {
    const target = targetFor(id), page = pageFor(target);
    const ordinary = target.vault ? "ordinary test passphrase" : "rolls 1234 5612";
    const allowed = page.transfer("paste", target.field, ordinary);
    if (allowed) commit(target, ordinary);
    assert.equal(allowed, true, `${id}: ordinary text was screened`);
    assert.equal(heldText(target), ordinary, `${id}: ordinary text was not accepted`);
  }

  for (const id of ids) {
    const target = targetFor(id), page = pageFor(target, "mainnet");
    const allowed = page.transfer("paste", target.field, embedded);
    if (allowed) commit(target, embedded);
    assert.equal(allowed, false, `${id}: the mainnet lock allowed the paste`);
    assert.equal(target.field.readOnly, true, `${id}: the mainnet field was not locked`);
    assert.equal(heldText(target), "", `${id}: the mainnet lock kept key text`);
    assert.equal(target.field.value, "", `${id}: the mainnet lock left a value`);
  }

  for (const id of ids) {
    const target = targetFor(id), state = createOnlineLockState();
    state.setOptIn(true);
    const page = pageFor(target, "testnet", state);
    const allowed = page.transfer("paste", target.field, embedded);
    if (allowed) commit(target, embedded);
    assert.equal(allowed, true, `${id}: the opt-in still screened the paste`);
    assert.equal(heldText(target), embedded, `${id}: the opt-in did not keep the committed text`);
  }
});

test("the SLIP-39 dice boxes are registered, locked and wiped with mainnet fields", () => {
  const fields = ["slip39-check-make-dice", "slip39-check-resplit-dice"]
    .map((id) => onlineLockField(id, "123456"));
  const page = onlineLockPageHarness({
    network: "mainnet", onLine: true, keyNetwork: "mainnet", fields,
  });
  assert.ok(page.wipes.length >= 1, "the dice text did not reach the page wipe");
  for (const field of fields) {
    assert.equal(field.value, "", `${field.id}: dice text survived the online lock`);
    assert.equal(field.readOnly, true, `${field.id}: the dice box was not locked`);
  }
});

test("the real lock marks a held #pass refused, not an empty one, and the Key Station reset resolves it", () => {
  const fixture = (held, withOtherKey = false) => {
    const field = onlineLockField("pass");
    field.addEventListener = () => {};
    const vault = new PassphraseVault();
    const api = bindVaultField(field, vault);
    if (held) {
      const bytes = new TextEncoder().encode(ONLINE_LOCK_MAINNET_COMPRESSED);
      try { api.setBytes(bytes); } finally { bytes.fill(0); }
    }
    const fields = [field];
    // Let the empty-vault case share a page that really is wiped, rather than
    // merely proving that an unrelated, inactive lock makes no mark.
    if (withOtherKey) fields.push(onlineLockField("seed", ONLINE_LOCK_MAINNET_COMPRESSED));
    const page = onlineLockPageHarness({
      network: "testnet", onLine: false, keyNetwork: "testnet", fields,
      globals: {
        hodlPassphraseVault: vault,
        hodlPassphraseVaultField: api,
        hodlPassphraseVaultActive: () => true,
        hodlPassphraseFieldBytes: () => vault.bytes(),
        hodlPassphraseShown: false,
      },
    });
    page.goOnline();
    return { vault, page };
  };

  const empty = fixture(false, true);
  assert.ok(empty.page.wipes.length >= 1, "the empty-vault control did not reach the online wipe");
  assert.equal(empty.page.context.scanAllowed.passphraseRefused("pass"), false, "an already empty vault was marked refused");

  const held = fixture(true);
  assert.equal(held.vault.length, 0, "the held mainnet-key passphrase was not cleared");
  assert.equal(held.page.context.scanAllowed.passphraseRefused("pass"), true, "the cleared passphrase was not remembered as refused");
  vm.runInContext(`${appSlice("hodlClearPassphraseField")}\nhodlClearPassphraseField();`, held.page.context);
  assert.equal(held.page.context.scanAllowed.passphraseRefused("pass"), false, "the Key Station reset did not resolve the refusal");
});

test("typed BIP-39 words lift a refused #pass only while they are there, when its vault is inactive", () => {
  const field = onlineLockField("pass");
  field.addEventListener = () => {};
  const vault = new PassphraseVault();
  const api = bindVaultField(field, vault);
  const page = onlineLockPageHarness({
    network: "testnet", onLine: false, keyNetwork: "testnet", fields: [field],
    globals: {
      hodlPassphraseVault: vault,
      hodlPassphraseVaultField: api,
      hodlPassphraseVaultActive: () => false,
      hodlPassphraseFieldBytes: () => new TextEncoder().encode(field.value),
      hodlPassphraseShown: false,
    },
  });
  const lock = page.context.scanAllowed;
  lock.markPassphraseRefused("pass");
  page.input(field);
  assert.equal(lock.passphraseRefused("pass"), true, "an empty word-mode field resolved its refusal");
  field.value = "abandon abandon about";
  page.input(field);
  assert.equal(lock.passphraseRefused("pass"), false, "typed words did not lift the refusal");
  // The field may show an uncommitted composition: when it is cancelled, or
  // the words are deleted, the box is the lock's emptied one again.
  field.value = "";
  page.input(field);
  assert.equal(lock.passphraseRefused("pass"), true, "text that is gone again left the refusal lifted");
  lock.resolvePassphraseRefusal("pass");
  assert.equal(lock.passphraseRefused("pass"), false, "Clear no longer makes a blank passphrase a choice");
});

test("markPassphraseRefused restores a refusal only for a vault passphrase field", () => {
  const page = onlineLockPageHarness({ network: "testnet", onLine: false, keyNetwork: "testnet", fields: [] });
  const lock = page.context.scanAllowed;
  assert.equal(typeof lock.markPassphraseRefused, "function");
  lock.markPassphraseRefused("pass");
  assert.equal(lock.passphraseRefused("pass"), true);
  assert.equal(lock.passphraseRefused("psbt-pass"), false, "marking #pass marked another vault field");
  for (const id of ["seed", "not-a-passphrase-field"]) {
    lock.markPassphraseRefused(id);
    assert.equal(lock.passphraseRefused(id), false, id);
  }
  lock.resolvePassphraseRefusal("pass");
  assert.equal(lock.passphraseRefused("pass"), false);
});

test("secureEntryAllowed follows the online lock's seed-field rule", () => {
  const offline = onlineLockPageHarness({
    network: "mainnet", onLine: false, keyNetwork: "mainnet", fields: [],
  });
  assert.equal(typeof offline.context.scanAllowed.secureEntryAllowed, "function");
  assert.equal(offline.context.scanAllowed.secureEntryAllowed(), true, "offline Secure entry was refused");

  const state = createOnlineLockState();
  const mainnet = onlineLockPageHarness({
    network: "mainnet", onLine: true, keyNetwork: "mainnet", fields: [],
    globals: { hodlOnlineLockCreateState: () => state },
  });
  assert.equal(mainnet.context.scanAllowed.secureEntryAllowed(), false, "an online mainnet Key Station allowed Secure entry");
  state.setOptIn(true);
  assert.equal(mainnet.context.scanAllowed.secureEntryAllowed(), true, "the opt-in did not allow Secure entry");

  const testnet = onlineLockPageHarness({
    network: "mainnet", onLine: true, keyNetwork: "testnet", fields: [],
  });
  assert.equal(testnet.context.scanAllowed.secureEntryAllowed(), true, "the header network overrode the testnet Key Station");
});

const secureEntryLockFixture = (hasData, { selectors = [], fields = [], globals = {} } = {}) => {
  const calls = { end: 0, order: [] };
  let harness;
  harness = onlineLockPageHarness({
    network: "mainnet",
    onLine: true,
    keyNetwork: "testnet",
    fields,
    selectors,
    globals: {
      hodlSecureEntryOn: true,
      hodlSecureEntryEnd: () => {
        calls.end += 1;
        calls.order.push("end");
        harness.context.hodlSecureEntryOn = false;
      },
      hodlKeys: [{}],
      hodlSecureKeyOf: () => "secure-entry-key",
      hodlSecureEntryHasData: hasData,
      ...globals,
    },
  });
  // Start allowed so the fixture is fully built before the lock refuses it.
  // The load reevaluation below does not run the network-transition wipe.
  harness.context.hodlSelectedKeyNetwork = () => "mainnet";
  return { harness, calls };
};

test("the lock closes the Secure entry confirm dialog before ending Secure entry", () => {
  const { harness, calls } = secureEntryLockFixture(() => false, {
    globals: {
      hodlSecureEntryConfirm: { close: () => calls.order.push("close") },
    },
  });
  harness.reevaluate();
  assert.deepEqual(calls.order, ["close", "end"], "the confirm dialog was not closed before Secure entry ended");
});

test("the lock ends Secure entry when no confirm dialog is present", () => {
  const { harness, calls } = secureEntryLockFixture(() => false);
  assert.doesNotThrow(() => harness.reevaluate());
  assert.equal(calls.end, 1, "Secure entry was not ended");
  assert.equal(harness.context.hodlSecureEntryOn, false, "Secure entry stayed on");
});

test("the lock redraws a mounted Secure entry seed picker after ending the session", () => {
  const { harness, calls } = secureEntryLockFixture(() => true, { selectors: ["#seed-picker-host"] });
  const modes = [];
  harness.context.hodlKeyMode = "seed";
  harness.context.hodlSetMode = (mode) => {
    modes.push(mode);
    calls.order.push("mode");
  };
  harness.reevaluate();
  assert.equal(calls.end, 1, "Secure entry was not ended");
  assert.deepEqual(modes, ["seed"], "the seed picker was not redrawn with the current key mode");
  assert.deepEqual(calls.order, ["end", "mode"], "the seed picker was not redrawn after Secure entry ended");
});

test("the lock releases and redraws mounted Secure entry key and dice fields", () => {
  for (const selector of ["[data-secure-key]", "#secure-dice-host"]) {
    const { harness, calls } = secureEntryLockFixture(() => true, { selectors: [selector] });
    const modes = [];
    harness.context.hodlKeyMode = "private-key";
    harness.context.hodlSetMode = (mode) => {
      modes.push(mode);
      calls.order.push("mode");
    };
    harness.context.hodlReleaseSecureKeyField = () => calls.order.push("release");
    harness.reevaluate();
    assert.deepEqual(modes, ["private-key"], `${selector}: the field was not redrawn with the current key mode`);
    assert.deepEqual(calls.order, ["end", "release", "mode"], `${selector}: the release or redraw did not follow the end`);
  }
});

test("the lock does not redraw the key form without a mounted Secure entry field", () => {
  const { harness, calls } = secureEntryLockFixture(() => true);
  const modes = [];
  harness.context.hodlKeyMode = "seed";
  harness.context.hodlSetMode = (mode) => modes.push(mode);
  harness.reevaluate();
  assert.equal(calls.end, 1, "Secure entry was not ended");
  assert.deepEqual(modes, [], "a form without Secure entry controls was redrawn");
});

test("allowed Secure entry is not ended or redrawn", () => {
  const calls = [];
  const harness = onlineLockPageHarness({
    network: "mainnet",
    onLine: false,
    keyNetwork: "mainnet",
    fields: [],
    selectors: ["#seed-picker-host", "[data-secure-key]", "#secure-dice-host"],
    globals: {
      hodlSecureEntryOn: true,
      hodlKeys: [],
      hodlKeyMode: "seed",
      hodlSecureEntryEnd: () => calls.push("end"),
      hodlSetMode: () => calls.push("mode"),
      hodlReleaseSecureKeyField: () => calls.push("release"),
    },
  });
  harness.reevaluate();
  assert.equal(harness.context.hodlSecureEntryOn, true, "allowed Secure entry was ended");
  assert.deepEqual(calls, [], "allowed Secure entry was ended or redrawn");
});

test("a throwing Secure entry redraw does not interrupt the lock", () => {
  const field = onlineLockField("seed", "unsaved draft");
  const { harness, calls } = secureEntryLockFixture(() => true, {
    fields: [field],
    selectors: ["#seed-picker-host"],
  });
  harness.context.hodlKeyMode = "seed";
  harness.context.hodlSetMode = () => { throw new Error("redraw failed"); };
  assert.doesNotThrow(() => harness.reevaluate());
  assert.equal(calls.end, 1, "Secure entry was not ended");
  assert.equal(harness.context.hodlSecureEntryOn, false, "Secure entry stayed on");
  assert.equal(field.readOnly, true, "the field's locked state was not applied");
});

test("Secure-entry data in key-manager drafts produces the cleared notice", () => {
  for (const group of ["hodlKeyManagerPending", "hodlKeyManagerIgnored"]) {
    const { harness, calls } = secureEntryLockFixture(() => true, {
      globals: { hodlKeys: [], [group]: [{ id: group }] },
    });
    harness.reevaluate();
    assert.equal(harness.wipes.length, 1, `${group}: the session was not wiped`);
    assert.equal(calls.end, 1, `${group}: Secure entry was not ended`);
    assert.equal(harness.context.hodlSecureEntryOn, false, `${group}: Secure entry stayed on`);
    const cleared = harness.note()?.children.find((child) => child.dataset?.onlineLock === "cleared");
    assert.ok(cleared, `${group}: the draft's Secure-entry data did not produce the cleared notice line`);
  }
});

test("a plain reevaluation wipes Secure entry with held data when the lock refuses it", () => {
  const { harness, calls } = secureEntryLockFixture(() => true);
  harness.reevaluate();
  assert.equal(harness.wipes.length, 1, "the refused Secure entry did not reach the shared wipe");
  assert.equal(calls.end, 1, "Secure entry was not ended after the stubbed shared wipe");
  assert.equal(harness.context.hodlSecureEntryOn, false, "Secure entry stayed on");
  const cleared = harness.note()?.children.find((child) => child.dataset?.onlineLock === "cleared");
  assert.ok(cleared, "held Secure-entry data did not produce the cleared notice line");
});

test("a plain reevaluation ends empty Secure entry without a cleared notice", () => {
  const { harness, calls } = secureEntryLockFixture(() => false);
  harness.reevaluate();
  assert.equal(harness.wipes.length, 1, "empty but refused Secure entry did not reach the shared wipe");
  assert.equal(calls.end, 1, "empty Secure entry was not ended after the stubbed shared wipe");
  assert.equal(harness.context.hodlSecureEntryOn, false, "empty Secure entry stayed on");
  const cleared = harness.note()?.children.find((child) => child.dataset?.onlineLock === "cleared");
  assert.equal(cleared, undefined, "empty Secure entry produced a cleared notice line");
});

test("Secure entry stays on without a wipe while the online lock allows it", () => {
  for (const [label, onLine, keyNetwork, optIn] of [
    ["offline", false, "mainnet", false],
    ["online testnet Key Station", true, "testnet", false],
    ["online after opt-in", true, "mainnet", true],
  ]) {
    const state = createOnlineLockState();
    if (optIn) state.setOptIn(true);
    const harness = onlineLockPageHarness({
      network: "mainnet", onLine, keyNetwork, fields: [],
      globals: {
        hodlOnlineLockCreateState: () => state,
        hodlSecureEntryOn: true,
        hodlKeys: [],
      },
    });
    harness.reevaluate();
    assert.equal(harness.wipes.length, 0, `${label}: allowed Secure entry was wiped`);
    assert.equal(harness.context.hodlSecureEntryOn, true, `${label}: allowed Secure entry was ended`);
  }
});

test("the Secure entry switch follows the online lock and Journal derivation", () => {
  const state = createOnlineLockState();
  const control = { id: "secure-entry-switch", tagName: "INPUT", type: "checkbox", disabled: false };
  const page = onlineLockPageHarness({
    network: "mainnet", onLine: true, keyNetwork: "mainnet", fields: [control],
    globals: { hodlOnlineLockCreateState: () => state },
  });
  page.reevaluate();
  assert.equal(control.disabled, true, "the switch stayed enabled while the lock refused Secure entry");
  state.setOptIn(true);
  page.reevaluate();
  assert.equal(control.disabled, false, "the switch stayed disabled after the opt-in");

  const journalControl = { id: "secure-entry-switch", tagName: "INPUT", type: "checkbox", disabled: false };
  const journalPage = onlineLockPageHarness({
    network: "mainnet", onLine: false, keyNetwork: "mainnet", fields: [journalControl],
    globals: { hodlJournalKeyDerivation: true },
  });
  journalPage.reevaluate();
  assert.equal(journalControl.disabled, true, "Journal key derivation enabled the switch while the lock allowed it");
});

test("the lock redraws the Secure entry control when it starts and stops being the reason", () => {
  const state = createOnlineLockState();
  const control = { id: "secure-entry-switch", tagName: "INPUT", type: "checkbox", disabled: false, dataset: {} };
  let redraws = 0;
  let page;
  const redraw = () => {
    redraws += 1;
    if (page.context.hodlFileLock.secureEntryAllowed() === false) {
      control.dataset.onlineLockBlocked = "";
    } else {
      delete control.dataset.onlineLockBlocked;
    }
  };
  page = onlineLockPageHarness({
    network: "mainnet", onLine: true, keyNetwork: "mainnet", fields: [control],
    globals: { hodlOnlineLockCreateState: () => state, hodlRenderSecureEntryControl: redraw, hodlSecureEntryOn: false },
  });
  assert.equal(redraws, 0, "the first lock check redrew the control before the page existed");
  page.reevaluate();
  assert.equal(redraws, 1, "the lock did not redraw the control when it became the reason");
  assert.equal(control.disabled, true, "the switch stayed enabled while the lock refused Secure entry");
  page.reevaluate();
  page.reevaluate();
  assert.equal(redraws, 1, "an unchanged blocked control was redrawn again");
  state.setOptIn(true);
  page.reevaluate();
  assert.equal(redraws, 2, "the lock did not redraw the control when it stopped being the reason");
  assert.equal(control.disabled, false, "the switch stayed disabled after the opt-in");
});

test("a redraw that changes nothing is not repeated", () => {
  const state = createOnlineLockState();
  const control = { id: "secure-entry-switch", tagName: "INPUT", type: "checkbox", disabled: false, dataset: {} };
  let redraws = 0;
  const redraw = () => { redraws += 1; };
  const page = onlineLockPageHarness({
    network: "mainnet", onLine: true, keyNetwork: "mainnet", fields: [control],
    globals: { hodlOnlineLockCreateState: () => state, hodlRenderSecureEntryControl: redraw, hodlSecureEntryOn: false },
  });
  assert.equal(redraws, 0, "the first lock check unexpectedly redrew the control");
  for (let attempt = 0; attempt < 5; attempt += 1) page.reevaluate();
  assert.equal(redraws, 1, "a redraw that left the dataset unchanged was repeated");
});

test("no redraw while Secure entry is on", () => {
  const state = createOnlineLockState();
  const control = { id: "secure-entry-switch", tagName: "INPUT", type: "checkbox", disabled: false, dataset: {} };
  let redraws = 0;
  const redraw = () => { redraws += 1; };
  const page = onlineLockPageHarness({
    network: "mainnet", onLine: true, keyNetwork: "mainnet", fields: [control],
    globals: { hodlOnlineLockCreateState: () => state, hodlRenderSecureEntryControl: redraw, hodlSecureEntryOn: true },
  });
  page.reevaluate();
  page.reevaluate();
  page.reevaluate();
  assert.equal(redraws, 0, "the control was redrawn while Secure entry was on");
  assert.equal(control.disabled, true, "the switch stayed enabled while the lock refused Secure entry");
});

test("a redraw that failed to show the reason is tried again the next time the lock becomes the reason", () => {
  const state = createOnlineLockState();
  const control = { id: "secure-entry-switch", tagName: "INPUT", type: "checkbox", disabled: false, dataset: {} };
  let redraws = 0;
  const redraw = () => { redraws += 1; };
  const page = onlineLockPageHarness({
    network: "mainnet", onLine: true, keyNetwork: "mainnet", fields: [control],
    globals: { hodlOnlineLockCreateState: () => state, hodlRenderSecureEntryControl: redraw, hodlSecureEntryOn: false },
  });
  page.reevaluate();
  assert.equal(redraws, 1, "the lock did not redraw the control when it became the reason");
  assert.equal(control.disabled, true, "the switch stayed enabled while the lock refused Secure entry");
  state.setOptIn(true);
  page.reevaluate();
  assert.equal(redraws, 1, "the control was redrawn after the opt-in despite no redraw being needed");
  assert.equal(control.disabled, false, "the switch stayed disabled after the opt-in");
  state.setOptIn(false);
  page.reevaluate();
  assert.equal(redraws, 2, "the failed redraw was not retried when the lock became the reason again");
  assert.equal(control.disabled, true, "the switch stayed enabled when the lock refused Secure entry again");
  page.reevaluate();
  assert.equal(redraws, 2, "the failed redraw was repeated without a new lock transition");
});

test("no redraw while the lock is not the reason", () => {
  const state = createOnlineLockState();
  const control = { id: "secure-entry-switch", tagName: "INPUT", type: "checkbox", disabled: false, dataset: {} };
  let redraws = 0;
  const redraw = () => { redraws += 1; };
  const page = onlineLockPageHarness({
    network: "mainnet", onLine: false, keyNetwork: "mainnet", fields: [control],
    globals: { hodlOnlineLockCreateState: () => state, hodlRenderSecureEntryControl: redraw, hodlSecureEntryOn: false },
  });
  assert.equal(redraws, 0, "the first lock check unexpectedly redrew the control");
  page.reevaluate();
  assert.equal(redraws, 0, "the control was redrawn while the offline lock allowed Secure entry");
});

test("the Allow switch opens the dialog even when the page has already written the box back to off", () => {
  const lockState = createOnlineLockState();
  const harness = onlineLockPageHarness({
    network: "mainnet", onLine: true, fields: [],
    globals: { hodlOnlineLockCreateState: () => lockState },
  });
  const title = harness.modalParts["#online-lock-title"];
  title.textContent = "";
  const box = harness.switchChange(false);
  assert.notEqual(title.textContent, "", "the rewritten-off box did not open the dialog");
  assert.equal(lockState.getOptIn(), false, "the change opted in without the dialog");
  assert.equal(box.checked, false, "the box no longer mirrors the stored off choice");
});

test("the Allow switch turns the mode off even when the page has already written the box back to on", () => {
  const lockState = createOnlineLockState();
  const harness = onlineLockPageHarness({
    network: "mainnet", onLine: true, fields: [],
    globals: { hodlOnlineLockCreateState: () => lockState },
  });
  const title = harness.modalParts["#online-lock-title"];
  lockState.setOptIn(true);
  title.textContent = "";
  harness.switchChange(true);
  assert.equal(lockState.getOptIn(), false, "the rewritten-on box kept the mode on");
  assert.equal(title.textContent, "", "turning the mode off opened the dialog");
});

test("the Allow switch keeps working when the box does hold the tap", () => {
  const lockState = createOnlineLockState();
  const harness = onlineLockPageHarness({
    network: "mainnet", onLine: true, fields: [],
    globals: { hodlOnlineLockCreateState: () => lockState },
  });
  const title = harness.modalParts["#online-lock-title"];
  title.textContent = "";
  const box = harness.switchChange(true);
  assert.notEqual(title.textContent, "", "an ordinary check did not open the dialog");
  assert.equal(lockState.getOptIn(), false, "an ordinary check opted in without Allow");
  assert.equal(box.checked, false, "an ordinary check was not reset before the dialog");

  const enabledState = createOnlineLockState();
  const enabledHarness = onlineLockPageHarness({
    network: "mainnet", onLine: true, fields: [],
    globals: { hodlOnlineLockCreateState: () => enabledState },
  });
  const enabledTitle = enabledHarness.modalParts["#online-lock-title"];
  enabledState.setOptIn(true);
  enabledTitle.textContent = "";
  enabledHarness.switchChange(false);
  assert.equal(enabledState.getOptIn(), false, "an ordinary uncheck did not turn the mode off");
  assert.equal(enabledTitle.textContent, "", "an ordinary uncheck opened the dialog");
});

{
  const lockBox = (id, shown = true) => {
    const afterNodes = [];
    return {
      ...onlineLockField(id),
      afterNodes,
      after(node) { afterNodes.push(node); },
      getClientRects: () => (shown ? [{}] : []),
      focusCount: 0,
      focus() { this.focusCount += 1; },
    };
  };
  const lockedPage = (fields) => onlineLockPageHarness({ network: "mainnet", onLine: true, fields });
  const padKeyFor = (box) => {
    const pad = { id: "", closest: (selector) => (selector === "#form" ? { querySelectorAll: () => [box] } : null) };
    return { nodeType: 1, closest: (selector) => (selector.includes(".dice-input-pad") ? pad : null) };
  };

  test("the note starts under the first locked box that is on screen", () => {
    const seed = lockBox("seed", false);
    const dice = lockBox("dice");
    const pass = lockBox("pass");
    const harness = lockedPage([seed, dice, pass]);
    assert.ok(dice.afterNodes.length > 0, "the note did not start under the first visible locked box");
    assert.ok(dice.afterNodes.every((node) => node === harness.note()), "a different node was placed under the box");
    assert.equal(seed.afterNodes.length, 0, "the hidden box received the note");
    assert.equal(pass.afterNodes.length, 0, "a later visible box also received the note");
  });

  test("the note keeps its place when no locked box is on screen", () => {
    const seed = lockBox("seed", false);
    const dice = lockBox("dice", false);
    const harness = lockedPage([seed, dice]);
    assert.ok(harness.note(), "the note was not created");
    assert.equal(seed.afterNodes.length, 0);
    assert.equal(dice.afterNodes.length, 0);
  });

  test("offline, no box is locked and the note is not moved", () => {
    const dice = lockBox("dice");
    onlineLockPageHarness({ network: "mainnet", onLine: false, fields: [dice] });
    assert.equal(dice.afterNodes.length, 0);
  });

  test("with the mode allowed, no box is locked and the note is not moved", () => {
    const lockState = createOnlineLockState();
    lockState.setOptIn(true);
    const dice = lockBox("dice");
    onlineLockPageHarness({
      network: "mainnet",
      onLine: true,
      fields: [dice],
      globals: { hodlOnlineLockCreateState: () => lockState },
    });
    assert.equal(dice.afterNodes.length, 0);
  });

  test("a box that had focus keeps the note", () => {
    const dice = lockBox("dice");
    const pass = lockBox("pass");
    const harness = lockedPage([dice, pass]);
    harness.focusIn(pass);
    const diceNoteCount = dice.afterNodes.length;
    harness.reevaluate();
    assert.ok(pass.afterNodes.length > 0, "the focused box did not receive the note");
    assert.equal(dice.afterNodes.length, diceNoteCount, "the fallback took the note back from the focused box");
  });

  test("a refused click on a pad key is cancelled and moves focus to the pad's box", () => {
    const dice = lockBox("dice");
    const harness = lockedPage([dice]);
    const padKey = padKeyFor(dice);
    const pointerdown = harness.helper("pointerdown", padKey);
    assert.equal(pointerdown.prevented, true, "pointerdown was not cancelled");
    assert.equal(pointerdown.stopped, true, "pointerdown reached the pad handler");
    assert.equal(dice.focusCount, 0, "pointerdown moved focus before the tap was over");
    const click = harness.helper("click", padKey);
    assert.equal(click.prevented, true, "click was not cancelled");
    assert.equal(click.stopped, true, "click reached the pad handler");
    assert.equal(dice.focusCount, 1, "the refused click did not focus the pad's box");
    assert.equal(dice.value, "", "the refused pad key wrote into the box");
    assert.deepEqual(harness.wipes, [], "the refused pad key caused a page wipe");
  });

  test("offline, a pad key is left alone", () => {
    const dice = lockBox("dice");
    const harness = onlineLockPageHarness({ network: "mainnet", onLine: false, fields: [dice] });
    const click = harness.helper("click", padKeyFor(dice));
    assert.equal(click.prevented, false);
    assert.equal(click.stopped, false);
    assert.equal(dice.focusCount, 0);
  });

  test("a refused click on a built-in keyboard key moves focus to that keyboard's box", () => {
    const seed = lockBox("seed");
    const pass = lockBox("pass");
    const harness = lockedPage([seed, pass]);
    const keyboardKey = {
      nodeType: 1,
      closest: (selector) => (selector === "[data-on-screen-keyboard], #last-words" ? { id: "passphrase-keyboard" } : null),
    };
    const click = harness.helper("click", keyboardKey);
    assert.equal(click.prevented, true);
    assert.equal(click.stopped, true);
    assert.equal(pass.focusCount, 1, "the passphrase keyboard's own box was not focused");
    assert.equal(seed.focusCount, 0, "the first box was focused instead of the keyboard's box");
  });

  test("a refused seed keyboard key focuses the keyboard's live target", () => {
    const seed = lockBox("seed");
    const pass = lockBox("pass");
    const harness = lockedPage([seed, pass]);
    const keyboard = { id: "seed-keyboard", dataset: { keyboardTarget: "pass" } };
    const keyboardKey = {
      nodeType: 1,
      closest: (selector) => (selector === "[data-on-screen-keyboard], #last-words" ? keyboard : null),
    };
    const click = harness.helper("click", keyboardKey);
    assert.equal(click.prevented, true);
    assert.equal(click.stopped, true);
    assert.equal(pass.focusCount, 1, "the live passphrase target was not focused");
    assert.equal(seed.focusCount, 0, "the keyboard's own box took the focus");
  });

  test("a refused seed keyboard key falls back to its own box when the live target is unusable", () => {
    const keyboardKey = (keyboardTarget) => ({
      nodeType: 1,
      closest: (selector) => (selector === "[data-on-screen-keyboard], #last-words"
        ? { id: "seed-keyboard", dataset: { keyboardTarget } }
        : null),
    });
    const hiddenSeed = lockBox("seed");
    const hiddenPass = lockBox("pass", false);
    const hiddenHarness = lockedPage([hiddenSeed, hiddenPass]);
    const hiddenClick = hiddenHarness.helper("click", keyboardKey("pass"));
    assert.equal(hiddenClick.prevented, true);
    assert.equal(hiddenClick.stopped, true);
    assert.equal(hiddenSeed.focusCount, 1, "an off-screen target did not fall back to seed");
    assert.equal(hiddenPass.focusCount, 0);

    const seed = lockBox("seed");
    const pass = lockBox("pass");
    const other = lockBox("other");
    const harness = lockedPage([seed, pass, other]);
    const click = harness.helper("click", keyboardKey("other"));
    assert.equal(click.prevented, true);
    assert.equal(click.stopped, true);
    assert.equal(seed.focusCount, 1, "an unregistered target did not fall back to seed");
    assert.equal(pass.focusCount, 0);
    assert.equal(other.focusCount, 0);
  });

  test("a refused click scrolls the note into view when it sits under that box", () => {
    const dice = lockBox("dice");
    const harness = lockedPage([dice]);
    let scrolls = 0;
    harness.note().scrollIntoView = () => { scrolls += 1; };
    const click = harness.helper("click", padKeyFor(dice));
    assert.equal(scrolls, 1, "the adjacent note was not scrolled into view");
    assert.equal(click.prevented, true);
    assert.equal(click.stopped, true);
  });

  test("the note under a locked Key Station box uses that box's network", () => {
    const dice = lockBox("dice");
    const harness = onlineLockPageHarness({
      network: "testnet", onLine: true, keyNetwork: "mainnet", fields: [dice],
    });
    const note = harness.note();
    assert.ok(note, "the note was not created");
    assert.ok(dice.afterNodes.includes(note), "the note was not placed under the dice box");
    assert.equal(note.dataset.state, "locked");
    assert.equal(note.dataset.network, "mainnet");
    const containsOptIn = (node) => node?.id === "online-lock-opt-in"
      || (node?.children ?? []).some(containsOptIn);
    assert.ok(containsOptIn(note), "the note does not hold the Allow switch");
  });

  test("an off-screen locked box leaves the note on the header network", () => {
    const dice = lockBox("dice", false);
    const harness = onlineLockPageHarness({
      network: "testnet", onLine: true, keyNetwork: "mainnet", fields: [dice],
    });
    assert.equal(harness.note()?.dataset.state, "test");
  });

  test("the allowed mode leaves the note on the header network", () => {
    const lockState = createOnlineLockState();
    lockState.setOptIn(true);
    const dice = lockBox("dice");
    const harness = onlineLockPageHarness({
      network: "testnet", onLine: true, keyNetwork: "mainnet", fields: [dice],
      globals: { hodlOnlineLockCreateState: () => lockState },
    });
    assert.equal(harness.note()?.dataset.state, "test");
  });

  test("a test-network Key Station box does not move the mainnet header note", () => {
    const dice = lockBox("dice");
    const harness = onlineLockPageHarness({
      network: "mainnet", onLine: true, keyNetwork: "testnet", fields: [dice],
    });
    assert.equal(dice.afterNodes.length, 0, "the note moved under the unlocked dice box");
    assert.equal(harness.note()?.dataset.state, "locked");
  });
}

{
  const hostedLockBox = (id, shown = true) => {
    const box = {
      ...onlineLockField(id),
      parentElement: {},
      noteAfters: 0,
      getClientRects: () => (shown ? [{}] : []),
      focusCount: 0,
      focus() { this.focusCount += 1; },
    };
    box.after = (node) => {
      if (node?.id !== "online-lock-note") return;
      box.noteAfters += 1;
      node.previousElementSibling = box;
      node.parentElement = box.parentElement;
    };
    return box;
  };
  const trackBodyNoteAppends = (harness, note) => {
    const body = harness.context.document.body;
    const append = body.append;
    let count = 0;
    body.append = (node) => {
      if (node === note) {
        count += 1;
        note.parentElement = body;
        note.previousElementSibling = null;
      }
      append.call(body, node);
    };
    return { body, count: () => count };
  };
  const containsAllowSwitch = (node) => node?.id === "online-lock-opt-in"
    || (node?.children ?? []).some(containsAllowSwitch);

  test("an attached note whose host goes off screen moves to body only once", () => {
    const dice = hostedLockBox("dice");
    const harness = onlineLockPageHarness({
      network: "mainnet", onLine: true, keyNetwork: "mainnet", fields: [dice],
    });
    const note = harness.note();
    assert.ok(note, "the note was not created");
    assert.equal(note.previousElementSibling, dice, "the fixture did not place the note under dice");
    const appends = trackBodyNoteAppends(harness, note);
    dice.getClientRects = () => [];
    harness.reevaluate();
    assert.equal(note.parentElement, appends.body, "the attached note stayed in its off-screen panel");
    assert.equal(appends.count(), 1, "the note was not appended to body exactly once");
    harness.reevaluate();
    assert.equal(appends.count(), 1, "a second pass appended the body-level note again");
  });

  test("Allow changes keep the note after its visible box and on that box's network", () => {
    const lockState = createOnlineLockState();
    const dice = hostedLockBox("dice");
    const harness = onlineLockPageHarness({
      network: "testnet",
      onLine: true,
      keyNetwork: "mainnet",
      fields: [dice],
      globals: { hodlOnlineLockCreateState: () => lockState },
    });
    const note = harness.note();
    assert.ok(note, "the note was not created");
    assert.equal(note.previousElementSibling, dice, "the fixture did not place the note under dice");
    const parent = note.parentElement;
    const appends = trackBodyNoteAppends(harness, note);
    const moveCount = () => dice.noteAfters + appends.count();
    const initialMoveCount = moveCount();

    lockState.setOptIn(true);
    harness.reevaluate();
    assert.equal(note.previousElementSibling, dice, "Allow moved the note away from dice");
    assert.equal(note.parentElement, parent, "Allow changed the note's parent");
    assert.equal(note.dataset.state, "opt-in");
    assert.equal(note.dataset.network, "mainnet", "the note fell back to the header network");
    assert.ok(containsAllowSwitch(note), "the Allow switch is missing");
    assert.equal(moveCount(), initialMoveCount, "Allow moved the note with an after or append call");

    lockState.setOptIn(false);
    harness.reevaluate();
    assert.equal(note.previousElementSibling, dice, "withdrawing Allow moved the note away from dice");
    assert.equal(note.parentElement, parent, "withdrawing Allow changed the note's parent");
    assert.equal(note.dataset.state, "locked");
    assert.equal(note.dataset.network, "mainnet");
    assert.equal(moveCount(), initialMoveCount, "withdrawing Allow moved the note with an after or append call");
  });

  test("a screened refusal keeps the note after its own box and on the header network", () => {
    const file = hostedLockBox("screened-file");
    const dice = hostedLockBox("dice");
    const harness = onlineLockPageHarness({
      network: "testnet",
      onLine: true,
      keyNetwork: "mainnet",
      fields: [file, dice],
    });
    const note = harness.note();
    assert.ok(note, "the note was not created");
    assert.equal(harness.transfer("paste", file, ONLINE_LOCK_MAINNET_COMPRESSED), false, "the screened key text was not refused");
    harness.reevaluate();
    assert.equal(note.previousElementSibling, file, "the locked on-screen box took the refused file's note");
    assert.equal(file.noteAfters, 1, "the note did not remain after the refused file's box");
    assert.equal(note.dataset.network, "testnet", "the refusal used the locked box's network instead of the header's");
    assert.equal(note.dataset.state, "test");
  });

  test("a screened refusal's note leaves a hidden page and returns to its box", () => {
    const file = hostedLockBox("screened-file");
    const parent = { getClientRects: () => [{}] };
    file.parentElement = parent;
    const harness = onlineLockPageHarness({
      network: "mainnet",
      onLine: true,
      keyNetwork: "mainnet",
      fields: [file],
    });
    const note = harness.note();
    assert.ok(note, "the note was not created");
    assert.equal(harness.transfer("paste", file, ONLINE_LOCK_MAINNET_COMPRESSED), false, "the screened key text was not refused");
    assert.equal(note.previousElementSibling, file, "the refusal note did not start after its box");
    assert.ok(containsAllowSwitch(note), "the refusal note lost the Allow switch");
    const appends = trackBodyNoteAppends(harness, note);
    file.getClientRects = () => [];
    parent.getClientRects = () => [];
    harness.reevaluate();
    assert.equal(note.parentElement, appends.body, "the note stayed on the hidden page");
    assert.equal(appends.count(), 1, "the note was not appended to body exactly once");
    harness.reevaluate();
    assert.equal(appends.count(), 1, "a second pass appended the body-level note again");
    assert.ok(containsAllowSwitch(note), "the hidden page's note lost the Allow switch");

    file.getClientRects = () => [{}];
    parent.getClientRects = () => [{}];
    harness.reevaluate();
    assert.equal(note.previousElementSibling, file, "the note did not return after its visible box");
    assert.equal(note.parentElement, parent, "the note did not return to the box's card");

    file.getClientRects = () => [];
    harness.reevaluate();
    assert.equal(note.previousElementSibling, file, "a hidden file input in a visible card lost the note");
    assert.equal(note.parentElement, parent, "a hidden file input in a visible card moved the note");
  });

  test("a hidden refusal note under a locked box uses that box's network", () => {
    const file = hostedLockBox("screened-file");
    const parent = { getClientRects: () => [{}] };
    file.parentElement = parent;
    const dice = hostedLockBox("dice");
    const harness = onlineLockPageHarness({
      network: "testnet",
      onLine: true,
      keyNetwork: "mainnet",
      fields: [file, dice],
    });
    const note = harness.note();
    assert.ok(note, "the note was not created");
    assert.equal(harness.transfer("paste", file, ONLINE_LOCK_MAINNET_COMPRESSED), false, "the screened key text was not refused");
    harness.reevaluate();
    assert.equal(note.previousElementSibling, file, "the refusal note did not start after its box");
    assert.equal(note.dataset.network, "testnet", "the visible refusal did not use the header network");

    file.getClientRects = () => [];
    parent.getClientRects = () => [];
    harness.reevaluate();
    assert.equal(note.previousElementSibling, dice, "the note did not move under the on-screen locked box");
    assert.equal(note.dataset.network, "mainnet", "the moved note kept the header network");
    assert.equal(note.dataset.state, "locked", "the moved note did not take the locked box's state");
    assert.ok(note.children.some((child) => child.dataset?.onlineLock === "refusal"), "the refusal line disappeared");
    assert.ok(containsAllowSwitch(note), "the moved note lost the Allow switch");

    file.getClientRects = () => [{}];
    parent.getClientRects = () => [{}];
    harness.reevaluate();
    assert.equal(note.previousElementSibling, file, "the note did not return after its visible box");
    assert.equal(note.dataset.network, "testnet", "the returned note did not use the header network");
    assert.equal(note.dataset.state, "test", "the returned note did not take the header state");
  });

  test("a hidden refusal note without a locked box keeps the header network", () => {
    const file = hostedLockBox("screened-file");
    const parent = { getClientRects: () => [{}] };
    file.parentElement = parent;
    const harness = onlineLockPageHarness({
      network: "testnet",
      onLine: true,
      keyNetwork: "mainnet",
      fields: [file],
    });
    const note = harness.note();
    assert.ok(note, "the note was not created");
    assert.equal(harness.transfer("paste", file, ONLINE_LOCK_MAINNET_COMPRESSED), false, "the screened key text was not refused");
    assert.equal(note.previousElementSibling, file, "the refusal note did not start after its box");
    const appends = trackBodyNoteAppends(harness, note);
    file.getClientRects = () => [];
    parent.getClientRects = () => [];
    harness.reevaluate();
    assert.equal(note.parentElement, appends.body, "the note did not move to document.body");
    assert.equal(appends.count(), 1, "the note was not appended to body exactly once");
    assert.equal(note.dataset.network, "testnet", "the body-level note did not keep the header network");
  });

  test("a pad tap in #form skips an off-screen locked box when moving focus", () => {
    const hidden = hostedLockBox("seed", false);
    const visible = hostedLockBox("dice");
    const harness = onlineLockPageHarness({
      network: "mainnet",
      onLine: true,
      keyNetwork: "mainnet",
      fields: [hidden, visible],
    });
    const form = { querySelectorAll: () => [hidden, visible] };
    const pad = { id: "", closest: (selector) => (selector === "#form" ? form : null) };
    const padKey = {
      nodeType: 1,
      closest: (selector) => (selector.includes(".dice-input-pad") ? pad : null),
    };
    const click = harness.helper("click", padKey);
    assert.equal(click.prevented, true, "the locked pad tap was not cancelled");
    assert.equal(click.stopped, true, "the locked pad tap reached the pad handler");
    assert.equal(hidden.focusCount, 0, "the off-screen locked box received focus");
    assert.equal(visible.focusCount, 1, "the on-screen locked box did not receive focus");
  });

  test("a clicked box that goes off screen releases the note to body and takes it back on return", () => {
    const dice = hostedLockBox("dice");
    const harness = onlineLockPageHarness({
      network: "mainnet", onLine: true, keyNetwork: "mainnet", fields: [dice],
    });
    const note = harness.note();
    assert.ok(note, "the note was not created");
    harness.focusIn(dice);
    assert.equal(note.previousElementSibling, dice, "the fixture did not place the note after the clicked box");
    const appends = trackBodyNoteAppends(harness, note);
    dice.getClientRects = () => [];
    harness.reevaluate();
    assert.equal(note.parentElement, appends.body, "the note stayed under the off-screen clicked box");
    assert.equal(appends.count(), 1, "the note was not appended to body exactly once");
    harness.reevaluate();
    assert.equal(appends.count(), 1, "a second pass appended the body-level note again");
    dice.getClientRects = () => [{}];
    harness.reevaluate();
    assert.equal(note.previousElementSibling, dice, "the note did not return to the clicked box when it came back on screen");
  });

  test("a clicked box that goes off screen yields the note to an on-screen locked box", () => {
    const dice = hostedLockBox("dice");
    const seed = hostedLockBox("seed");
    const harness = onlineLockPageHarness({
      network: "mainnet", onLine: true, keyNetwork: "mainnet", fields: [dice, seed],
    });
    const note = harness.note();
    assert.ok(note, "the note was not created");
    harness.focusIn(dice);
    assert.equal(note.previousElementSibling, dice, "the fixture did not place the note after the clicked box");
    dice.getClientRects = () => [];
    harness.reevaluate();
    assert.equal(note.previousElementSibling, seed, "the note did not move to the on-screen locked box");
    assert.equal(seed.noteAfters, 1, "the on-screen locked box did not receive the note exactly once");
  });

  test("a test-network host cannot weaken the mainnet header's locked note", () => {
    const dice = hostedLockBox("dice");
    const harness = onlineLockPageHarness({
      network: "mainnet", onLine: true, keyNetwork: "mainnet", fields: [dice],
    });
    const note = harness.note();
    assert.ok(note, "the note was not created");
    assert.equal(note.previousElementSibling, dice, "the fixture did not place the note under dice");
    assert.equal(note.dataset.state, "locked", "the fixture did not start locked");
    assert.equal(note.dataset.network, "mainnet", "the fixture did not start on mainnet");
    assert.ok(containsAllowSwitch(note), "the fixture did not render the Allow switch");
    const parent = note.parentElement;
    const noteAfters = dice.noteAfters;
    const appends = trackBodyNoteAppends(harness, note);
    harness.context.hodlSelectedKeyNetwork = () => "testnet";
    harness.reevaluate();
    assert.equal(note.dataset.state, "locked", "the host's test network removed the mainnet lock");
    assert.equal(note.dataset.network, "mainnet", "the note left the stricter header network");
    assert.ok(containsAllowSwitch(note), "the Allow switch disappeared with the mainnet lock");
    assert.equal(note.previousElementSibling, dice, "the note moved away from its host");
    assert.equal(note.parentElement, parent, "the note changed parents");
    assert.equal(dice.noteAfters, noteAfters, "the note was placed after dice again");
    assert.equal(appends.count(), 0, "the note was appended to body");
  });

  test("an on-screen clicked box still decides the note's network", () => {
    const dice = hostedLockBox("dice");
    const harness = onlineLockPageHarness({
      network: "mainnet", onLine: true, keyNetwork: "testnet", fields: [dice],
    });
    harness.focusIn(dice);
    const note = harness.note();
    assert.ok(note, "the note was not created");
    assert.equal(note.previousElementSibling, dice, "the clicked box did not receive the note");
    assert.equal(note.dataset.state, "test", "the clicked test-network box did not decide the note");
    assert.equal(note.dataset.network, "testnet", "the clicked box's network was not retained");
  });

  test("an off-screen clicked box no longer decides the note's network", () => {
    const dice = hostedLockBox("dice");
    const harness = onlineLockPageHarness({
      network: "mainnet", onLine: true, keyNetwork: "testnet", fields: [dice],
    });
    harness.focusIn(dice);
    const note = harness.note();
    assert.ok(note, "the note was not created");
    assert.equal(note.previousElementSibling, dice, "the clicked box did not receive the note");
    assert.equal(note.dataset.state, "test", "the clicked test-network box did not decide the note");
    assert.equal(note.dataset.network, "testnet", "the clicked box's network was not retained");
    assert.equal(containsAllowSwitch(note), false, "the test-network note rendered the Allow switch");
    const appends = trackBodyNoteAppends(harness, note);
    dice.getClientRects = () => [];
    harness.reevaluate();
    assert.equal(note.parentElement, appends.body, "the note stayed under the off-screen clicked box");
    assert.equal(appends.count(), 1, "the note was not appended to body exactly once");
    assert.equal(note.dataset.state, "locked", "the off-screen clicked box still decided the note");
    assert.equal(note.dataset.network, "mainnet", "the note did not return to the header network");
    assert.ok(containsAllowSwitch(note), "the locked header note does not hold the Allow switch");
    dice.getClientRects = () => [{}];
    harness.reevaluate();
    assert.equal(note.previousElementSibling, dice, "the note did not return to the clicked box when it came back on screen");
    assert.equal(note.dataset.state, "test", "the returned test-network box did not decide the note");
    assert.equal(note.dataset.network, "testnet", "the returned box's network was not retained");
  });

  test("a hidden refusal's note follows a focused test-network box", () => {
    const file = hostedLockBox("screened-file");
    const parent = { getClientRects: () => [{}] };
    file.parentElement = parent;
    const locked = hostedLockBox("dice");
    const testBox = hostedLockBox("slip39-check-make-dice");
    const harness = onlineLockPageHarness({
      network: "testnet",
      onLine: true,
      keyNetwork: "mainnet",
      fields: [file, locked, testBox],
    });
    const note = harness.note();
    assert.ok(note, "the note was not created");
    assert.equal(harness.transfer("paste", file, ONLINE_LOCK_MAINNET_COMPRESSED), false, "the screened key text was not refused");

    file.getClientRects = () => [];
    parent.getClientRects = () => [];
    harness.reevaluate();
    assert.equal(note.previousElementSibling, locked, "the hidden refusal note did not move under the locked box");
    assert.equal(note.dataset.network, "mainnet");
    assert.equal(note.dataset.state, "locked");
    assert.ok(containsAllowSwitch(note), "the locked note lost the Allow switch");

    harness.focusIn(testBox);
    assert.equal(note.previousElementSibling, testBox, "the note did not follow the focused test-network box");
    assert.equal(note.dataset.network, "testnet");
    assert.equal(note.dataset.state, "test");
    assert.equal(containsAllowSwitch(note), false, "the test-network note kept the Allow switch");
    assert.ok(note.children.some((child) => child.dataset?.onlineLock === "refusal"), "the refusal line disappeared");
  });

  test("a visible refusal's note keeps its own box's network after another box is focused", () => {
    const refused = hostedLockBox("slip39-check-make-dice");
    const mainnet = hostedLockBox("dice");
    const harness = onlineLockPageHarness({
      network: "testnet",
      onLine: true,
      keyNetwork: "mainnet",
      fields: [refused, mainnet],
    });
    const note = harness.note();
    assert.ok(note, "the note was not created");
    const embedded = `rolls 1234 ${ONLINE_LOCK_MAINNET_COMPRESSED} 5612`;
    assert.equal(harness.transfer("paste", refused, embedded), false, "the screened key text was not refused");
    assert.equal(note.previousElementSibling, refused, "the refusal note did not start after its box");
    assert.equal(note.dataset.network, "testnet");

    harness.focusIn(mainnet);
    assert.equal(note.previousElementSibling, refused, "the note moved away from the visible refusal's box");
    assert.equal(note.dataset.network, "testnet", "the focused mainnet box changed the visible refusal's network");
    assert.equal(note.dataset.state, "test");
  });

  test("a visible refusal in an unregistered box uses the header network", () => {
    const file = hostedLockBox("screened-file");
    const harness = onlineLockPageHarness({
      network: "testnet",
      onLine: true,
      keyNetwork: "mainnet",
      fields: [file],
    });
    const note = harness.note();
    assert.ok(note, "the note was not created");
    assert.equal(harness.transfer("paste", file, ONLINE_LOCK_MAINNET_COMPRESSED), false, "the screened key text was not refused");
    harness.reevaluate();
    assert.equal(note.previousElementSibling, file, "the note did not stay after the unregistered refusal's box");
    assert.equal(note.dataset.network, "testnet", "the unregistered refusal did not use the header network");
  });

  test("a host box that turned to a test network leaves the note on the header network", () => {
    const dice = hostedLockBox("dice");
    const harness = onlineLockPageHarness({
      network: "testnet", onLine: true, keyNetwork: "mainnet", fields: [dice],
    });
    const note = harness.note();
    assert.ok(note, "the note was not created");
    assert.equal(note.previousElementSibling, dice, "the fixture did not place the note after dice");
    assert.equal(note.dataset.network, "mainnet", "the fixture did not start on the host's mainnet network");
    assert.equal(note.dataset.state, "locked", "the fixture did not start locked");
    harness.context.hodlSelectedKeyNetwork = () => "testnet";
    harness.reevaluate();
    assert.equal(note.previousElementSibling, dice, "the note moved away from dice");
    assert.equal(note.dataset.network, "testnet", "the note did not follow the header network");
    assert.equal(note.dataset.state, "test", "the note did not enter the test-network state");
    assert.equal(containsAllowSwitch(note), false, "the test-network note still contains the Allow switch");
  });

  test("a missing header network counts as mainnet for the note", () => {
    const harness = onlineLockPageHarness({
      network: "", onLine: true, keyNetwork: "testnet", fields: [],
    });
    const note = harness.note();
    assert.ok(note, "the note was not created");
    assert.equal(note.dataset.network, "mainnet", "the missing header network did not count as mainnet");
    assert.equal(note.dataset.state, "locked", "the missing header network did not leave the note locked");
    assert.ok(containsAllowSwitch(note), "the mainnet note did not render the Allow switch");
  });

  test("after a refusal in an unregistered box has ended the note goes to the locked box", () => {
    const file = hostedLockBox("screened-file");
    const dice = hostedLockBox("dice");
    const harness = onlineLockPageHarness({
      network: "testnet",
      onLine: true,
      keyNetwork: "mainnet",
      fields: [file, dice],
    });
    const note = harness.note();
    assert.ok(note, "the note was not created");
    assert.equal(harness.transfer("paste", file, ONLINE_LOCK_MAINNET_COMPRESSED), false, "the screened key text was not refused");
    assert.equal(note.previousElementSibling, file, "the note did not move after the unregistered refusal's box");
    harness.context.navigator.onLine = false;
    harness.reevaluate();
    harness.goOnline();
    harness.reevaluate();
    assert.equal(note.previousElementSibling, dice, "the note did not return to the locked box");
    assert.equal(note.dataset.network, "mainnet", "the note did not return to the locked box's network");
    assert.equal(note.dataset.state, "locked", "the note did not return to the locked state");
    assert.equal(note.children.some((child) => child.dataset.onlineLock === "refusal"), false, "the note still contains a refusal marker");
  });

  test("a refused tap scrolls to the note while a refused paste holds it under another box", () => {
    const file = hostedLockBox("screened-file");
    const dice = hostedLockBox("dice");
    const harness = onlineLockPageHarness({
      network: "mainnet", onLine: true, keyNetwork: "mainnet", fields: [file, dice],
    });
    const note = harness.note();
    assert.ok(note, "the note was not created");
    assert.equal(harness.transfer("paste", file, ONLINE_LOCK_MAINNET_COMPRESSED), false, "the paste was not refused");
    assert.equal(note.previousElementSibling, file, "the note did not move after the refused paste's box");
    let scrolls = 0;
    note.scrollIntoView = () => { scrolls += 1; };
    const pad = { id: "", closest: (selector) => (selector === "#form" ? { querySelectorAll: () => [dice] } : null) };
    const padKey = { nodeType: 1, closest: (selector) => (selector.includes(".dice-input-pad") ? pad : null) };
    const click = harness.helper("click", padKey);
    assert.equal(click.prevented, true, "the tap was not refused");
    assert.equal(dice.focusCount, 1, "the tap did not focus the locked box exactly once");
    assert.equal(note.previousElementSibling, file, "the tap moved the note away from the refused paste's box");
    assert.equal(scrolls, 1, "the note under the other box was not scrolled into view exactly once");
  });

  const onlineLockKey = (preset) => ({
    attributes: preset === undefined ? {} : { "aria-disabled": preset },
    dataset: {},
    setAttribute(name, value) { this.attributes[name] = value; },
    getAttribute(name) { return this.attributes[name] ?? null; },
    removeAttribute(name) { delete this.attributes[name]; },
  });
  const onlineLockHelper = (id, keys) => ({
    id,
    querySelectorAll: (selector) => (selector === "button" ? keys : []),
  });
  const readOnlineLockKey = (key) => [
    key.getAttribute("aria-disabled"),
    key.dataset.onlineLockDisabled !== undefined,
  ];

  test("the lock marks a refused helper's keys and takes back only its own marks", () => {
    const state = createOnlineLockState();
    const keys = [onlineLockKey(), onlineLockKey(), onlineLockKey("true")];
    const page = onlineLockPageHarness({
      network: "mainnet",
      onLine: true,
      fields: [onlineLockField("seed")],
      helpers: [onlineLockHelper("seed-keyboard", keys)],
      globals: { hodlOnlineLockCreateState: () => state },
    });
    page.reevaluate();
    assert.deepEqual(keys.map(readOnlineLockKey), [["true", true], ["true", true], ["true", false]]);

    const added = onlineLockKey();
    keys.push(added);
    page.reevaluate();
    assert.deepEqual(readOnlineLockKey(added), ["true", true]);

    state.setOptIn(true);
    page.reevaluate();
    assert.deepEqual(keys.map(readOnlineLockKey), [[null, false], [null, false], ["true", false], [null, false]]);
  });

  test("offline, no key is marked", () => {
    const keys = [onlineLockKey(), onlineLockKey("false")];
    const page = onlineLockPageHarness({
      onLine: false,
      fields: [onlineLockField("seed")],
      helpers: [onlineLockHelper("seed-keyboard", keys)],
    });
    page.reevaluate();
    assert.deepEqual(keys.map(readOnlineLockKey), [[null, false], ["false", false]]);
  });

  test("a pad with no box of its own follows any locked Key Station box", () => {
    const keys = [onlineLockKey(), onlineLockKey()];
    const page = onlineLockPageHarness({
      onLine: true,
      fields: [onlineLockField("dice")],
      helpers: [onlineLockHelper("", keys)],
    });
    page.reevaluate();
    assert.deepEqual(keys.map(readOnlineLockKey), [["true", true], ["true", true]]);
  });

  test("a pad with no box of its own ignores another tool's locked box", () => {
    const dice = onlineLockField("dice");
    const psbtPass = onlineLockField("psbt-pass");
    const keys = [onlineLockKey(), onlineLockKey()];
    const page = onlineLockPageHarness({
      network: "mainnet",
      onLine: true,
      keyNetwork: "testnet",
      fields: [dice, psbtPass],
      helpers: [onlineLockHelper("", keys)],
    });
    page.reevaluate();
    assert.equal(psbtPass.readOnly, true, "the other tool's box is not locked");
    assert.equal(dice.readOnly, false, "the testnet Key Station's box is locked");
    assert.deepEqual(keys.map(readOnlineLockKey), [[null, false], [null, false]]);
    const pad = { id: "", closest: (selector) => (selector === "#form" ? { querySelectorAll: () => [dice, psbtPass] } : null) };
    const padKey = { nodeType: 1, closest: (selector) => (selector.includes(".dice-input-pad") ? pad : null) };
    const click = page.helper("click", padKey);
    assert.equal(click.prevented, false, "another tool's locked box refused the Key Station pad tap");
  });

  test("a keyboard follows its own box", () => {
    const keys = [onlineLockKey()];
    const page = onlineLockPageHarness({
      network: "mainnet",
      onLine: true,
      keyNetwork: "testnet",
      fields: [onlineLockField("seed")],
      helpers: [onlineLockHelper("seed-keyboard", keys)],
    });
    page.reevaluate();
    assert.deepEqual(keys.map(readOnlineLockKey), [[null, false]]);
  });

  test("a helper that cannot be read does not stop the others or the check", () => {
    const key = onlineLockKey();
    const broken = {
      id: "broken",
      querySelectorAll() { throw new Error("unreadable"); },
    };
    const page = onlineLockPageHarness({
      onLine: true,
      fields: [onlineLockField("dice")],
      helpers: [broken, onlineLockHelper("", [key])],
    });
    assert.doesNotThrow(() => page.reevaluate());
    assert.deepEqual(readOnlineLockKey(key), ["true", true]);
  });
}
