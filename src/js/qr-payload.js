// Classifies the raw bytes of a scanned QR code before any text decoding.
// The caller owns `bytes`; the returned `indices` are the caller's too. Every
// other buffer this module creates is zeroed before it returns.
//
// Security contract: a payload is reported as a seed only when its exact
// length, alphabet and BIP39 checksum all hold, a WIF only when its base58
// checksum and version byte hold, and anything else is reported as "unknown"
// with its length alone — the bytes are never echoed, repaired or guessed at.

import { bip39English, entropyFromWordIndices, indicesFromEntropy } from "./bip39.js";
import { parsePrivateKeyBytes } from "./key-bytes.js";
import { base58checkDecodeBytes } from "./base58.js";

const STANDARD_LENGTHS = new Set([48, 96]);
const COMPACT_LENGTHS = new Set([16, 32]);
const WIF_LENGTHS = new Set([51, 52]);
const WORD_COUNTS = new Set([12, 15, 18, 21, 24]);

const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const BASE58_BYTES = (() => {
  const table = new Uint8Array(128);
  for (let i = 0; i < BASE58_ALPHABET.length; i += 1) table[BASE58_ALPHABET.charCodeAt(i)] = 1;
  return table;
})();

const strictTextDecoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

const isDigit = (byte) => byte >= 0x30 && byte <= 0x39;
const isBase58 = (byte) => byte < 128 && BASE58_BYTES[byte] === 1;

const wipe = (buffer) => {
  try {
    if (ArrayBuffer.isView(buffer)) new Uint8Array(buffer.buffer, buffer.byteOffset, buffer.byteLength).fill(0);
    else if (buffer instanceof ArrayBuffer) new Uint8Array(buffer).fill(0);
  } catch {
    // A detached buffer holds nothing to wipe.
  }
};

const allBytes = (bytes, predicate) => {
  for (let i = 0; i < bytes.length; i += 1) if (!predicate(bytes[i])) return false;
  return true;
};

// The BIP39 checksum, checked by round-tripping the indices through the
// entropy they encode: a wrong checksum cannot survive the trip, whether or
// not entropyFromWordIndices validates it itself.
const checksumValid = (indices) => {
  let entropy = null;
  let again = null;
  try {
    entropy = entropyFromWordIndices(indices);
    if (!(entropy instanceof Uint8Array)) return false;
    again = indicesFromEntropy(entropy);
    if (again.length !== indices.length) return false;
    for (let i = 0; i < indices.length; i += 1) if (again[i] !== indices[i]) return false;
    return true;
  } catch {
    return false;
  } finally {
    if (entropy) wipe(entropy);
    if (again) wipe(again);
  }
};

const classifyStandard = (bytes) => {
  if (!STANDARD_LENGTHS.has(bytes.length)) return null;
  if (!allBytes(bytes, isDigit)) return null;
  const count = bytes.length / 4;
  const indices = new Uint16Array(count);
  for (let i = 0; i < count; i += 1) {
    const offset = i * 4;
    const index =
      (bytes[offset] - 0x30) * 1000 +
      (bytes[offset + 1] - 0x30) * 100 +
      (bytes[offset + 2] - 0x30) * 10 +
      (bytes[offset + 3] - 0x30);
    if (index > 2047) {
      wipe(indices);
      return null;
    }
    indices[i] = index;
  }
  if (!checksumValid(indices)) {
    wipe(indices);
    return null;
  }
  return { format: "standard-seedqr", words: count, indices };
};

// Valid UTF-8 with no control characters other than tab, line feed and
// carriage return is text (digits, hex, a password, a label in any language),
// not raw entropy. A trailing newline left "my password!123\n" reading as
// CompactSeedQR entropy (red-team sweep 0eed735, qr-payload #5).
const isText = (bytes) => {
  let text;
  try {
    text = strictTextDecoder.decode(bytes);
  } catch {
    return false;
  }
  for (const character of text) {
    const code = character.codePointAt(0);
    if ((code < 0x20 && code !== 0x09 && code !== 0x0a && code !== 0x0d) || (code >= 0x7f && code <= 0x9f)) return false;
  }
  return true;
};

const classifyCompact = (bytes) => {
  if (!COMPACT_LENGTHS.has(bytes.length)) return null;
  // Text is refused (fail closed) rather than read as a seed. Random 16-byte
  // entropy is valid control-free UTF-8 well under one time in a million.
  if (isText(bytes)) return null;
  return { format: "compact-seedqr", words: bytes.length === 16 ? 12 : 24, indices: indicesFromEntropy(bytes) };
};

const classifyWif = (bytes) => {
  if (!WIF_LENGTHS.has(bytes.length)) return null;
  if (!allBytes(bytes, isBase58)) return null;
  const copy = bytes.slice();
  let parsed = null;
  try {
    parsed = parsePrivateKeyBytes(copy, { kind: "wif" });
    if (!parsed || parsed.source !== "wif") return null;
    return { format: "wif", network: parsed.network, compressed: parsed.compressed, bytes: bytes.slice() };
  } catch {
    return null;
  } finally {
    try { parsed?.priv?.fill(0); } catch {}
    try { parsed?.minikey?.fill(0); } catch {}
    try { copy.fill(0); } catch {}
  }
};

// The English wordlist as bytes, sorted by byte order, for matching a words
// QR without decoding it: the decoded text and its split words were the scan
// path's only string copies of the mnemonic, and no wipe can clear a string
// (red-team sweep 0eed735, qr-payload #3). The words are ASCII.
const WORD_ENTRIES = bip39English
  .map((word, index) => ({ bytes: Uint8Array.from(word, (character) => character.charCodeAt(0)), index }))
  .sort((a, b) => compareBytes(a.bytes, 0, a.bytes.length, b.bytes));
function compareBytes(bytes, start, end, word) {
  const length = end - start;
  for (let i = 0; i < length && i < word.length; i += 1) {
    if (bytes[start + i] !== word[i]) return bytes[start + i] - word[i];
  }
  return length - word.length;
}
// The wordlist index of bytes[start, end), or -1.
const wordIndexAt = (bytes, start, end) => {
  let low = 0, high = WORD_ENTRIES.length - 1;
  while (low <= high) {
    const mid = (low + high) >> 1, order = compareBytes(bytes, start, end, WORD_ENTRIES[mid].bytes);
    if (!order) return WORD_ENTRIES[mid].index;
    if (order < 0) high = mid - 1;
    else low = mid + 1;
  }
  return -1;
};

// Words separated by single spaces, matched byte for byte: a non-ASCII or
// invalid UTF-8 byte, an empty word or any other separator matches no word,
// as the decoded text's split did.
const classifyWords = (bytes) => {
  let count = 1;
  for (const byte of bytes) if (byte === 0x20) count += 1;
  if (!WORD_COUNTS.has(count)) return null;
  const indices = new Uint16Array(count);
  let start = 0, at = 0;
  for (let i = 0; i <= bytes.length; i += 1) {
    if (i < bytes.length && bytes[i] !== 0x20) continue;
    const index = wordIndexAt(bytes, start, i);
    if (index < 0) {
      wipe(indices);
      return null;
    }
    indices[at++] = index;
    start = i + 1;
  }
  if (!checksumValid(indices)) {
    wipe(indices);
    return null;
  }
  return { format: "words", words: count, indices };
};

export function classifyQrPayload(bytes, { network } = {}) {
  // `network` is the caller's context; a WIF's version byte is what decides
  // the network reported below, so it never reinterprets the payload.
  if (!(bytes instanceof Uint8Array)) return { format: "unknown", length: 0 };
  return (
    classifyStandard(bytes) ??
    classifyCompact(bytes) ??
    classifyWif(bytes) ??
    classifyWords(bytes) ?? { format: "unknown", length: bytes.length }
  );
}

// Extended keys (#1672), for the Key Station's seed field, which takes a
// single-signature extended key as typed text. Security contract: a payload
// is reported as an extended key only when, with ASCII whitespace removed from
// its two ends (the field trims its text), every byte is base58, its base58
// checksum holds, the payload is 78 bytes, its version is one of the twelve
// single-signature SLIP-132 versions the field accepts, and its key byte
// agrees with that version (0x00 private, 0x02 or 0x03 public). Anything else
// is "unknown" with its length alone: a key-origin prefix, a descriptor,
// whitespace inside, a multisig or foreign version, a seed or a WIF. The
// result's bytes are the trimmed payload, the caller's to zero; the decoded
// payload is zeroed here. The app's own parser still checks the key at load.
const EXTENDED_KEY_VERSIONS = new Map([
  [0x0488b21e, { prefix: "xpub", isPrivate: false, network: "mainnet" }],
  [0x0488ade4, { prefix: "xprv", isPrivate: true, network: "mainnet" }],
  [0x049d7cb2, { prefix: "ypub", isPrivate: false, network: "mainnet" }],
  [0x049d7878, { prefix: "yprv", isPrivate: true, network: "mainnet" }],
  [0x04b24746, { prefix: "zpub", isPrivate: false, network: "mainnet" }],
  [0x04b2430c, { prefix: "zprv", isPrivate: true, network: "mainnet" }],
  [0x043587cf, { prefix: "tpub", isPrivate: false, network: "testnet" }],
  [0x04358394, { prefix: "tprv", isPrivate: true, network: "testnet" }],
  [0x044a5262, { prefix: "upub", isPrivate: false, network: "testnet" }],
  [0x044a4e28, { prefix: "uprv", isPrivate: true, network: "testnet" }],
  [0x045f1cf6, { prefix: "vpub", isPrivate: false, network: "testnet" }],
  [0x045f18bc, { prefix: "vprv", isPrivate: true, network: "testnet" }],
]);
// 82 bytes (payload and checksum) led by 0x04 encode to 111 or 112
// characters; the cap on the raw payload bounds the work before the trim.
const EXTENDED_KEY_TEXT_LENGTHS = new Set([111, 112]);
const EXTENDED_KEY_PAYLOAD_CAP = 256;
const isAsciiSpace = (byte) => byte === 0x20 || byte === 0x09 || byte === 0x0a || byte === 0x0d;

export function classifyExtendedKeyPayload(bytes) {
  if (!(bytes instanceof Uint8Array)) return { format: "unknown", length: 0 };
  const unknown = { format: "unknown", length: bytes.length };
  if (bytes.length > EXTENDED_KEY_PAYLOAD_CAP) return unknown;
  let start = 0, end = bytes.length;
  while (start < end && isAsciiSpace(bytes[start])) start += 1;
  while (end > start && isAsciiSpace(bytes[end - 1])) end -= 1;
  const text = bytes.subarray(start, end);
  if (!EXTENDED_KEY_TEXT_LENGTHS.has(text.length) || !allBytes(text, isBase58)) return unknown;
  let payload = null;
  try {
    payload = base58checkDecodeBytes(text);
    if (payload.length !== 78) return unknown;
    const version = ((payload[0] << 24) | (payload[1] << 16) | (payload[2] << 8) | payload[3]) >>> 0;
    const entry = EXTENDED_KEY_VERSIONS.get(version);
    if (!entry) return unknown;
    const keyByte = payload[45];
    if (entry.isPrivate ? keyByte !== 0x00 : keyByte !== 0x02 && keyByte !== 0x03) return unknown;
    return { format: "xkey", prefix: entry.prefix, isPrivate: entry.isPrivate, network: entry.network, bytes: text.slice() };
  } catch {
    return unknown;
  } finally {
    if (payload) wipe(payload);
  }
}
