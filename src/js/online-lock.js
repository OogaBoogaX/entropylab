// Online-lock policy. This module deliberately has no DOM dependencies: the
// app supplies the browser state and performs the effects.
import { wordlist } from "./bip39-english.js";

const MAINNET_WIF = /^[5KL][1-9A-HJ-NP-Za-km-z]{50,51}$/;
const MAINNET_EXTENDED_PRIVATE = /^[xyzYZ]prv[1-9A-HJ-NP-Za-km-z]{107}$/;
const BASE58_EXTENDED_CANDIDATE = /^[1-9A-HJ-NP-Za-km-z]{110,112}$/;
const JOINED_CHECK_LIMIT = 256;
const REJECTED_INTACT_LIMIT = 256;
// Total join steps per call, so run-dense text cannot hold the page.
const JOINED_STEP_LIMIT = 200000;
// A joined key must start like a WIF (5, K, L) or an xprv-family key.
const JOINED_KEY_START = /^[5KLxyzYZ]/;
const BIP39_WORDS = new Set(wordlist);
const BIP39_PREFIXES = new Set(wordlist.filter((word) => word.length >= 4).map((word) => word.slice(0, 4)));

// An absent or unknown navigator.onLine is online. Only an explicit false is
// evidence that the browser currently reports no usable network adapter.
export const isOnline = (nav) => nav?.onLine !== false;

export const isMainnetPrivateKeyText = (text, checksumOk) => {
  if (typeof text !== "string") return false;
  const value = text.trim();
  const compact = value.replace(/[^\x21-\x7E]/g, "");
  const pieces = value.split(/\s+/);
  // Only BIP-39 words and their unique four-letter prefixes exempt text from
  // the WIF check; arbitrary letter chunks can otherwise hide a key.
  const wordList = pieces.length >= 3 && pieces.every((piece) => {
    const word = piece.toLowerCase();
    return BIP39_WORDS.has(word) || (word.length === 4 && BIP39_PREFIXES.has(word));
  });
  // A supplied validator judges the decoded payload version, not the prefix
  // that Base58 happens to produce. Without one, retain the prefix-only shape.
  const extended = MAINNET_EXTENDED_PRIVATE.test(compact) ||
    (typeof checksumOk === "function" && BASE58_EXTENDED_CANDIDATE.test(compact));
  const shaped = (!wordList && MAINNET_WIF.test(compact)) || extended;
  if (!shaped || typeof checksumOk !== "function") return shaped;
  // Without a validator this remains shape-only. A validator failure is not
  // evidence of a test key, so an unexpected one fails closed.
  try { return checksumOk(compact) === true; } catch { return true; }
};

// Find complete keys embedded in otherwise public text. Whitespace and other
// characters the key classifier compacts away may separate pieces of a key;
// joined pieces must carry a WIF or xprv-family prefix, and any visible ASCII
// character between runs keeps them apart. Joins start only at a piece that
// can begin a key, and very run-dense text gets at most 256 distinct decodes
// and 200,000 join steps. If either limit stops the joined pass before every
// candidate was looked at, the answer is true; false always means the whole
// text was scanned and no key was found. A key glued to other Base58
// characters is not split out of the resulting longer run.
export const containsMainnetPrivateKey = (text, checksumOk) => {
  if (typeof text !== "string") return false;
  const rejectedIntact = new Set();
  const intactRuns = /[1-9A-HJ-NP-Za-km-z]+/g;
  let intact;
  while ((intact = intactRuns.exec(text)) !== null) {
    const run = intact[0];
    if (![51, 52, 111].includes(run.length)) continue;
    if (rejectedIntact.has(run)) continue;
    try {
      if (isMainnetPrivateKeyText(run, checksumOk)) return true;
    } catch {
      // A classifier failure is not evidence that the text is safe.
      return true;
    }
    // A full set stops new insertions, never checks of uncached candidates.
    if (rejectedIntact.size < REJECTED_INTACT_LIMIT) rejectedIntact.add(run);
  }
  const checkedJoined = new Set();
  let joinedChecks = 0;
  let joinedSteps = 0;
  // One pass over the runs. `open` holds the joins still growing: each is
  // at most 111 characters and every run adds at least one, so it never
  // holds more than 111 entries, and each gap is read once.
  const runs = /[1-9A-HJ-NP-Za-km-z]+/g;
  const printable = /[\x21-\x7E]/g;
  let open = [];
  let previousEnd = -1;
  let current;
  while ((current = runs.exec(text)) !== null) {
    const run = current[0];
    if (previousEnd >= 0 && open.length > 0) {
      printable.lastIndex = previousEnd;
      const mark = printable.exec(text);
      // The gap is pure when its first printable character is the run itself.
      if (!mark || mark.index < current.index) open = [];
    }
    previousEnd = current.index + run.length;
    const still = [];
    for (const start of open) {
      joinedSteps += 1;
      if (joinedSteps > JOINED_STEP_LIMIT) return true;
      if (start.length + run.length > 111) continue;
      const joined = start + run;
      still.push(joined);
      if (joined.length !== 51 && joined.length !== 52 && joined.length !== 111) continue;
      const shaped = (joined.length === 51 || joined.length === 52)
        ? MAINNET_WIF.test(joined)
        : MAINNET_EXTENDED_PRIVATE.test(joined);
      if (!shaped) continue;
      if (checkedJoined.has(joined)) continue;
      if (joinedChecks >= JOINED_CHECK_LIMIT) return true;
      checkedJoined.add(joined);
      joinedChecks += 1;
      try {
        if (isMainnetPrivateKeyText(joined, checksumOk)) return true;
      } catch {
        // A classifier failure is not evidence that the text is safe.
        return true;
      }
    }
    open = still;
    if (run.length < 111 && JOINED_KEY_START.test(run)) open.push(run);
  }
  return false;
};

const isBase58Byte = (byte) => (
  byte >= 0x31 && byte <= 0x39 ||
  byte >= 0x41 && byte <= 0x48 ||
  byte >= 0x4a && byte <= 0x4e ||
  byte >= 0x50 && byte <= 0x5a ||
  byte >= 0x61 && byte <= 0x6b ||
  byte >= 0x6d && byte <= 0x7a
);
const isSkippedKeyByte = (byte) => byte < 0x21 || byte > 0x7e;

// Secure Entry holds one key, never a mnemonic, so there is no word-list
// exception here. Classify its bytes without decoding them into a string.
export const isMainnetPrivateKeyBytes = (bytes, checksumOk) => {
  if (!ArrayBuffer.isView(bytes)) return false;
  // A DataView is an ArrayBuffer view without BYTES_PER_ELEMENT, so the
  // byte-view guard read it as "not a mainnet key". Read any view through
  // its own bytes; a non-view is still refused.
  const view = new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let length = 0, first = 0, second = 0, third = 0, fourth = 0;
  for (let index = 0; index < view.length; index++) {
    const byte = view[index];
    // Match the text classifier: everything outside 0x21-0x7E is skipped.
    if (isSkippedKeyByte(byte)) continue;
    if (!isBase58Byte(byte)) return false;
    if (length === 0) first = byte;
    else if (length === 1) second = byte;
    else if (length === 2) third = byte;
    else if (length === 3) fourth = byte;
    length += 1;
  }
  const wif = (length === 51 || length === 52) && (first === 0x35 || first === 0x4b || first === 0x4c);
  const extended = length === 111 &&
    (first === 0x78 || first === 0x79 || first === 0x7a || first === 0x59 || first === 0x5a) &&
    second === 0x70 && third === 0x72 && fourth === 0x76;
  const candidate = typeof checksumOk === "function" && length >= 110 && length <= 112;
  if (!wif && !extended && !candidate) return false;
  if (typeof checksumOk !== "function") return true;
  const compact = new Uint8Array(length);
  let offset = 0;
  for (let index = 0; index < view.length; index++) {
    const byte = view[index];
    if (isSkippedKeyByte(byte)) continue;
    compact[offset] = byte;
    offset += 1;
  }
  // Validate the compact copy without rebuilding the key as a string, and
  // erase that copy even when the validator throws or retains a reference.
  try { return checksumOk(compact) === true; } catch { return true; } finally { compact.fill(0); }
};

export const lockDecision = ({ online, optIn, fieldNetwork, value, checksumOk } = {}) => {
  if (online === false) return "allow";
  // A missing field network is mainnet (notably the Journal). Every other
  // explicit network other than mainnet is a test network.
  const mainnet = fieldNetwork == null || fieldNetwork === "" || fieldNetwork === "mainnet";
  if (mainnet) return optIn === true ? "allow" : "lock";
  if (isMainnetPrivateKeyText(value, checksumOk)) return optIn === true ? "allow" : "clear-key";
  return "test-note";
};

export const createOnlineLockState = () => {
  let optIn = false;
  const listeners = new Set();
  const notify = () => {
    for (const listener of [...listeners]) listener(optIn);
  };
  const setOptIn = (value) => {
    optIn = value === true;
    notify();
  };
  return {
    get optIn() { return optIn; },
    set optIn(value) { setOptIn(value); },
    getOptIn: () => optIn,
    setOptIn,
    subscribe: (listener) => {
      listeners.add(listener);
      return () => listeners.delete(listener);
    },
    notify,
  };
};
