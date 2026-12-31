import { sha256 } from "./hashes.js";
import {
  JOURNAL_ITERATIONS,
  deriveNonceHistoryKeys,
  openBytesWithKeys,
  sealBytesWithKeys,
} from "./journal.js";

// The encrypted nonce history file uses the Journal's construction under its
// own salt prefix, so its key never equals a Journal key. The salt comes from
// the passphrase, not from randomness (EntropyLab never calls a random-number
// generator), so the same passphrase gives the same key in every file and for
// every user: an attacker can grind common passphrases once for all files, and
// the same history under the same passphrase encrypts to the same file. That is
// the deliberate price of not trusting a random-number generator. Use a long,
// unique passphrase.

export const NONCE_HISTORY_FORMAT = "entropylab-nonce-history";
export const NONCE_HISTORY_VERSION = 2;
export const NONCE_HISTORY_ENCRYPTED_FORMAT = "entropylab-nonce-history-encrypted";
export const NONCE_HISTORY_ENCRYPTED_VERSION = 1;
export const NONCE_HISTORY_MAX_RECORDS = 10000;
export const NONCE_HISTORY_MAX_TEXT = 5000000;
// An encrypted file hex-codes the ciphertext (twice the plaintext, plus the
// 16-byte GCM tag) inside a small JSON wrapper. Any plaintext the reader
// accepts must still fit once encrypted, so this cap is derived from it.
export const NONCE_HISTORY_ENCRYPTED_MAX_TEXT = 2 * NONCE_HISTORY_MAX_TEXT + 4096;

const encoder = new TextEncoder();
const hexPattern = /^[0-9a-f]{64}$/;

function concatBytes(first, second) {
  const out = new Uint8Array(first.length + second.length);
  out.set(first);
  out.set(second, first.length);
  return out;
}

function hex(bytes) {
  return [...bytes].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

function fromHex(value) {
  if (typeof value !== "string" || value.length % 2 !== 0 || !/^[0-9a-f]*$/i.test(value)) throw new Error("Nonce history hex is invalid.");
  const out = new Uint8Array(value.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(value.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function codedError(code) {
  const error = new Error(code);
  error.code = code;
  return error;
}

function taggedIdentity(label, bytes) {
  if (!(bytes instanceof Uint8Array) || !bytes.length) throw new Error(`Nonce history ${label} must be bytes.`);
  return hex(sha256(concatBytes(encoder.encode(`EntropyLab nonce history ${label} v1\0`), bytes)));
}

function checkedAt(value) {
  if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(value)) {
    throw new Error("Nonce history checkedAt values must be ISO 8601 UTC timestamps.");
  }
  const parsed = new Date(value);
  if (!Number.isFinite(parsed.getTime()) || parsed.toISOString() !== value) {
    throw new Error("Nonce history contains an invalid checkedAt timestamp.");
  }
  return value;
}

function normalizeRecord(record) {
  if (!record || typeof record !== "object" || Array.isArray(record)) throw new Error("Nonce history contains an invalid record.");
  const scheme = Object.prototype.hasOwnProperty.call(record, "scheme") ? record.scheme : "ecdsa";
  if (scheme !== "ecdsa" && scheme !== "bip340") throw new Error("Nonce history record schemes must be ecdsa or bip340.");
  const allowed = new Set(scheme === "bip340"
    ? ["checkedAt", "masterFingerprint", "keyTag", "r", "sTag", "messageTag", "verified", "scheme"]
    : ["checkedAt", "masterFingerprint", "keyTag", "r", "messageTag", "verified", "scheme"]);
  if (Object.keys(record).some((key) => !allowed.has(key))) {
    throw new Error("Nonce history records contain unsupported fields.");
  }
  // A pattern test coerces an array to its text, so ["<64 hex>"] passed and
  // then missed every lookup by r (red-team sweep 0eed735, nonce-history #2).
  const text = (value) => (typeof value === "string" ? value : "");
  if (record.masterFingerprint !== null && !/^[0-9a-f]{8}$/.test(text(record.masterFingerprint))) {
    throw new Error("Nonce history master fingerprints must be null or 8 lowercase hexadecimal characters.");
  }
  if (scheme === "bip340") {
    if (record.keyTag !== null && !hexPattern.test(text(record.keyTag))) {
      throw new Error("Nonce history key tags must be null or 32-byte lowercase hex values.");
    }
  } else if (!hexPattern.test(text(record.keyTag))) {
    throw new Error("Nonce history key tags must be 32-byte lowercase hex values.");
  }
  if (!hexPattern.test(text(record.r))) {
    throw new Error("Nonce history r values must be 32-byte lowercase hex values.");
  }
  if (scheme === "bip340" && !hexPattern.test(text(record.sTag))) {
    throw new Error("Nonce history s tags must be 32-byte lowercase hex values.");
  }
  if (record.messageTag !== null && !hexPattern.test(text(record.messageTag))) {
    throw new Error("Nonce history message tags must be null or 32-byte lowercase hex values.");
  }
  if (typeof record.verified !== "boolean") throw new Error("Nonce history verified flags must be true or false.");
  if (scheme === "bip340" && record.keyTag === null && record.verified) {
    throw new Error("Nonce history Taproot records without a key tag cannot be verified.");
  }
  return {
    checkedAt: checkedAt(record.checkedAt),
    masterFingerprint: record.masterFingerprint,
    keyTag: record.keyTag,
    r: record.r,
    ...(scheme === "bip340" ? { sTag: record.sTag } : {}),
    messageTag: record.messageTag,
    verified: record.verified,
    scheme,
  };
}

function identity(record) {
  if (record.scheme === "bip340") return `bip340:${record.keyTag || "-"}:${record.r}:${record.sTag}`;
  return `${record.keyTag}:${record.r}:${record.messageTag || ""}`;
}

export function nonceHistoryRecord({ checkedAt: inspectedAt = new Date().toISOString(), masterFingerprint = null, pubkey, r, sighash, context, valid } = {}) {
  const hasMessage = sighash instanceof Uint8Array && sighash.length > 0;
  if (!(pubkey instanceof Uint8Array) || pubkey.length !== 33 || (pubkey[0] !== 2 && pubkey[0] !== 3)) {
    throw new Error("Nonce history public keys must be compressed secp256k1 keys.");
  }
  if (!(r instanceof Uint8Array) || r.length !== 32) throw new Error("Nonce history r values must be 32 bytes.");
  if (sighash !== null && sighash !== undefined && !(sighash instanceof Uint8Array)) throw new Error("Nonce history message digests must be 32 bytes.");
  if (hasMessage && sighash.length !== 32) throw new Error("Nonce history message digests must be 32 bytes.");
  if (!hasMessage && (!(context instanceof Uint8Array) || !context.length)) throw new Error("Nonce history needs a message digest or source context.");
  return normalizeRecord({
    checkedAt: inspectedAt,
    masterFingerprint,
    keyTag: taggedIdentity("key", pubkey),
    r: hex(r),
    messageTag: hasMessage ? taggedIdentity("message", sighash) : context instanceof Uint8Array && context.length ? taggedIdentity("context", context) : null,
    verified: valid === true && hasMessage,
  });
}

export function schnorrNonceHistoryRecord({ checkedAt: inspectedAt = new Date().toISOString(), masterFingerprint = null, pubkey, r, s, context, valid } = {}) {
  const keyUnknown = pubkey === null || pubkey === undefined || (pubkey instanceof Uint8Array && pubkey.length === 0);
  if (!keyUnknown && (!(pubkey instanceof Uint8Array) || pubkey.length !== 32)) {
    throw new Error("Nonce history Taproot keys must be 32-byte x-only keys.");
  }
  if (!(r instanceof Uint8Array) || r.length !== 32) throw new Error("Nonce history r values must be 32 bytes.");
  if (!(s instanceof Uint8Array) || s.length !== 32) throw new Error("Nonce history s values must be 32 bytes.");
  if (!(context instanceof Uint8Array) || !context.length) throw new Error("Nonce history needs a source context.");
  const keyTag = keyUnknown ? null : taggedIdentity("xonly key", pubkey);
  return normalizeRecord({
    checkedAt: inspectedAt,
    masterFingerprint,
    keyTag,
    r: hex(r),
    sTag: taggedIdentity("schnorr s", s),
    messageTag: taggedIdentity("context", context),
    verified: valid === true && keyTag !== null,
    scheme: "bip340",
  });
}

export function mergeNonceHistory(...groups) {
  const merged = new Map();
  for (const group of groups) {
    if (!Array.isArray(group)) throw new Error("Nonce history records must be an array.");
    for (const candidate of group) {
      const record = normalizeRecord(candidate), key = identity(record), previous = merged.get(key);
      if (previous) {
        previous.verified ||= record.verified;
        if (record.checkedAt < previous.checkedAt) previous.checkedAt = record.checkedAt;
        if (previous.masterFingerprint === null) previous.masterFingerprint = record.masterFingerprint;
        else if (record.masterFingerprint !== null && previous.masterFingerprint !== record.masterFingerprint) previous.masterFingerprint = null;
      } else merged.set(key, record);
      if (merged.size > NONCE_HISTORY_MAX_RECORDS) throw new Error(`Nonce history is limited to ${NONCE_HISTORY_MAX_RECORDS} records.`);
    }
  }
  return [...merged.values()];
}

export function compareNonceHistory(current, historical) {
  const now = mergeNonceHistory(current).filter((record) => record.scheme === "ecdsa");
  const before = mergeNonceHistory(historical).filter((record) => record.scheme === "ecdsa");
  const byR = new Map();
  for (const record of before) {
    if (!byR.has(record.r)) byR.set(record.r, new Map());
    const keys = byR.get(record.r);
    if (!keys.has(record.keyTag)) keys.set(record.keyTag, { records: new Map(), verified: new Map() });
    const group = keys.get(record.keyTag);
    group.records.set(record.messageTag, record);
    if (record.verified && record.messageTag) group.verified.set(record.messageTag, record);
  }
  const otherThan = (map, messageTag) => {
    for (const [tag, record] of map) if (tag !== messageTag) return record;
    return null;
  };
  const reused = [], possible = [], crossKey = [];
  for (const present of now) {
    const keys = byR.get(present.r);
    if (!keys) continue;
    for (const [keyTag, group] of keys) {
      if (keyTag !== present.keyTag) {
        crossKey.push([present, group.records.values().next().value]);
        break;
      }
    }
    const sameKey = keys.get(present.keyTag);
    if (!sameKey) continue;
    const verifiedPrior = present.verified && present.messageTag ? otherThan(sameKey.verified, present.messageTag) : null;
    if (verifiedPrior) reused.push([present, verifiedPrior]);
    else {
      const uncertainPrior = otherThan(sameKey.records, present.messageTag);
      if (uncertainPrior) possible.push([present, uncertainPrior]);
    }
  }
  return { reused, possible, crossKey };
}

export function compareSchnorrNonceHistory(current, historical) {
  const now = mergeNonceHistory(current).filter((record) => record.scheme === "bip340");
  const before = mergeNonceHistory(historical).filter((record) => record.scheme === "bip340");
  const byR = new Map();
  for (const record of before) {
    if (!byR.has(record.r)) byR.set(record.r, []);
    byR.get(record.r).push(record);
  }
  let candidates = 0;
  for (const present of now) {
    candidates += (byR.get(present.r) || []).length;
    if (candidates > 32768) throw new Error("Nonce comparison limit exceeded: too many signatures share the same r value.");
  }
  const matches = [];
  for (const present of now) {
    for (const prior of byR.get(present.r) || []) {
      // Equal s is the same signature only under the same key or when a key is
      // unknown; under two different known keys it is still reported.
      if (prior.sTag === present.sTag && (present.keyTag === null || prior.keyTag === null || present.keyTag === prior.keyTag)) continue;
      let keys = "unknown";
      if (present.keyTag !== null && prior.keyTag !== null) keys = present.keyTag === prior.keyTag ? "same" : "different";
      matches.push({ present, prior, keys });
    }
  }
  return { matches };
}

// History records already carry 32-byte hex r values. Only Taproot R needs
// the group-order reduction, in either comparison direction.
export function compareNonceItems(items) {
  if (!Array.isArray(items)) throw new Error("Nonce items must be an array.");
  if (items.length > 20) throw new Error("Nonce item comparison is limited to 20 items.");
  const ecdsa = [], taproot = [], crossScheme = [];
  for (let i = 0; i < items.length; i++) {
    for (let j = 0; j < i; j++) {
      const current = items[i].records, historical = items[j].records;
      const a = items[j].n, b = items[i].n;
      const ecdsaMatches = compareNonceHistory(current, historical);
      const kind = ecdsaMatches.reused.length ? "reused" : ecdsaMatches.possible.length ? "possible" : ecdsaMatches.crossKey.length ? "crossKey" : null;
      if (kind) ecdsa.push({ a, b, kind });
      const schnorrMatches = compareSchnorrNonceHistory(current, historical).matches;
      if (schnorrMatches.length) {
        // The firm wording needs a verified match under the same key: two
        // unrelated keys that repeat a nonce do not expose each other, so a
        // verified different-key match keeps the conditional wording.
        const verifiedSameKey = schnorrMatches.some((match) => match.keys === "same" && match.present.verified === true && match.prior.verified === true);
        const verifiedDifferentKey = !verifiedSameKey && schnorrMatches.some((match) => match.keys === "different" && match.present.verified === true && match.prior.verified === true);
        taproot.push({
          a,
          b,
          verified: verifiedSameKey,
          ...(verifiedDifferentKey ? { differentKeys: true } : {}),
        });
      }
      const crossMatches = compareCrossSchemeNonceHistory(current, historical).matches;
      if (crossMatches.length) {
        // A pair contributes at most one entry per direction. The present
        // record identifies which side holds the BIP340 record; when matches
        // run both ways, report both, smallest Taproot item number first.
        const presentIsTaproot = crossMatches.some((match) => match.present.scheme === "bip340");
        const presentIsEcdsa = crossMatches.some((match) => match.present.scheme === "ecdsa");
        const bothVerified = (scheme) => crossMatches.some((match) => match.present.scheme === scheme && match.present.verified === true && match.prior.verified === true);
        const directions = [];
        if (presentIsTaproot) directions.push({ taproot: b, ecdsa: a, verified: bothVerified("bip340") });
        if (presentIsEcdsa) directions.push({ taproot: a, ecdsa: b, verified: bothVerified("ecdsa") });
        directions.sort((first, second) => first.taproot - second.taproot);
        for (const direction of directions) crossScheme.push(direction);
      }
    }
  }
  return { ecdsa, taproot, crossScheme };
}

export function compareCrossSchemeNonceHistory(current, historical) {
  const order = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141n;
  const reducedR = (r) => (BigInt("0x" + r) % order).toString(16).padStart(64, "0");
  const now = mergeNonceHistory(current), before = mergeNonceHistory(historical);
  const ecdsaByR = new Map(), taprootByR = new Map();
  const add = (map, tag, record) => {
    let group = map.get(tag);
    if (!group) map.set(tag, (group = []));
    group.push(record);
  };
  for (const record of before) {
    if (record.scheme === "bip340") add(taprootByR, reducedR(record.r), record);
    else add(ecdsaByR, record.r, record);
  }
  const priorsFor = (present) => (present.scheme === "bip340"
    ? ecdsaByR.get(reducedR(present.r))
    : taprootByR.get(present.r)) || [];
  let candidates = 0;
  for (const present of now) {
    candidates += priorsFor(present).length;
    if (candidates > 32768) throw new Error("Nonce comparison limit exceeded: too many signatures share the same r value.");
  }
  const matches = [];
  for (const present of now) {
    for (const prior of priorsFor(present)) matches.push({ present, prior });
  }
  return { matches };
}

export function serializeNonceHistory(records) {
  const merged = mergeNonceHistory(records);
  const version = merged.some((record) => record.scheme === "bip340") ? NONCE_HISTORY_VERSION : 1;
  const written = version === 1 ? merged.map((record) => ({
    checkedAt: record.checkedAt,
    masterFingerprint: record.masterFingerprint,
    keyTag: record.keyTag,
    r: record.r,
    messageTag: record.messageTag,
    verified: record.verified,
  })) : merged;
  return JSON.stringify({
    format: NONCE_HISTORY_FORMAT,
    version,
    records: written,
  }, null, 2) + "\n";
}

export function parseNonceHistory(text, options = {}) {
  const value = String(text ?? "");
  if (!value.trim()) throw new Error("Nonce history file is empty.");
  if (value.length > NONCE_HISTORY_MAX_TEXT) throw new Error("Nonce history file is too large.");
  let parsed;
  try {
    parsed = JSON.parse(value);
  } catch {
    throw new Error("Nonce history file is not valid JSON.");
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw new Error("Nonce history file must contain an object.");
  const allowed = new Set(["format", "version", "records"]);
  if (Object.keys(parsed).some((key) => !allowed.has(key))) throw new Error("Nonce history file contains unsupported fields.");
  // Version 2 (bip340 records) exists only behind the preview flag: a
  // release build keeps rock's reader, which refused every version but 1,
  // so a Taproot-only file cannot load and then be reported as a clean
  // ECDSA history that was never compared.
  if (parsed.format !== NONCE_HISTORY_FORMAT || (parsed.version !== 1 && (parsed.version !== NONCE_HISTORY_VERSION || options.allowV2 !== true))) {
    throw new Error("Unsupported nonce history format or version.");
  }
  if (!Array.isArray(parsed.records)) throw new Error("Nonce history file must contain a records array.");
  if (parsed.records.length > NONCE_HISTORY_MAX_RECORDS) throw new Error(`Nonce history is limited to ${NONCE_HISTORY_MAX_RECORDS} records.`);
  if (parsed.version === 1 && parsed.records.some((record) => record && typeof record === "object" && Object.prototype.hasOwnProperty.call(record, "scheme"))) {
    throw new Error("Nonce history version 1 records contain unsupported fields (scheme).");
  }
  // Version 2 is non-empty and every record carries its scheme: relabelling a
  // version 1 file (including an empty one) does not make a version 2 file.
  if (parsed.version === NONCE_HISTORY_VERSION && (!parsed.records.length || parsed.records.some((record) => record && typeof record === "object" && !Array.isArray(record) && !Object.prototype.hasOwnProperty.call(record, "scheme")))) {
    throw new Error("Unsupported nonce history format or version.");
  }
  return mergeNonceHistory(parsed.records);
}

export async function encryptNonceHistory(records, passphrase) {
  const plaintext = serializeNonceHistory(records);
  // Never write a file the reader would refuse: that copy would be lost.
  if (plaintext.length > NONCE_HISTORY_MAX_TEXT) throw new Error("Nonce history is too large to save as one file.");
  const keys = await deriveNonceHistoryKeys(passphrase);
  const { iv, ciphertext } = await sealBytesWithKeys(plaintext, keys);
  const file = JSON.stringify({
    format: NONCE_HISTORY_ENCRYPTED_FORMAT,
    version: NONCE_HISTORY_ENCRYPTED_VERSION,
    kdf: "PBKDF2-SHA-256",
    iterations: keys.iterations,
    cipher: "AES-256-GCM",
    iv: hex(iv),
    ciphertext: hex(ciphertext),
  }, null, 2) + "\n";
  if (file.length > NONCE_HISTORY_ENCRYPTED_MAX_TEXT) throw new Error("Nonce history is too large to save as one file.");
  return file;
}

export function isEncryptedNonceHistory(text) {
  if (typeof text !== "string" || text.length > NONCE_HISTORY_ENCRYPTED_MAX_TEXT) return false;
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    return false;
  }
  return Boolean(parsed && typeof parsed === "object" && !Array.isArray(parsed) && parsed.format === NONCE_HISTORY_ENCRYPTED_FORMAT);
}

export async function decryptNonceHistory(text, passphrase, options = {}) {
  if (typeof text !== "string" || text.length > NONCE_HISTORY_ENCRYPTED_MAX_TEXT) throw codedError("NONCE_HISTORY_BAD_FILE");
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw codedError("NONCE_HISTORY_BAD_FILE");
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw codedError("NONCE_HISTORY_BAD_FILE");
  // Exactly the seven fields the writer emits, as the plain reader refuses
  // unknown fields too.
  const fields = ["cipher", "ciphertext", "format", "iterations", "iv", "kdf", "version"];
  if (Object.keys(parsed).sort().join() !== fields.join()) throw codedError("NONCE_HISTORY_BAD_FILE");
  if (parsed.format !== NONCE_HISTORY_ENCRYPTED_FORMAT || parsed.version !== NONCE_HISTORY_ENCRYPTED_VERSION) throw codedError("NONCE_HISTORY_BAD_FILE");
  if (parsed.kdf !== "PBKDF2-SHA-256" || parsed.cipher !== "AES-256-GCM") throw codedError("NONCE_HISTORY_BAD_FILE");
  // Version 1 is always written at JOURNAL_ITERATIONS. A file may not pick its
  // own cost: a crafted count would stall the page on every attempt.
  if (parsed.iterations !== JOURNAL_ITERATIONS) throw codedError("NONCE_HISTORY_BAD_FILE");
  let iv, ciphertext;
  try {
    iv = fromHex(parsed.iv);
    ciphertext = fromHex(parsed.ciphertext);
  } catch {
    throw codedError("NONCE_HISTORY_BAD_FILE");
  }
  if (iv.length !== 12 || !ciphertext.length) throw codedError("NONCE_HISTORY_BAD_FILE");
  const keys = await deriveNonceHistoryKeys(passphrase, parsed.iterations);
  const plaintext = await openBytesWithKeys({ iv, ciphertext }, keys);
  return parseNonceHistory(plaintext, options);
}
