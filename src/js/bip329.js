// BIP329 JSON Lines. Build a proposed session without editing the current
// records. The caller must explicitly accept replacements (test/bip329.test.mjs).
import { Address, NETWORK, TEST_NETWORK } from "@scure/btc-signer";
import { base58checkDecode } from "./base58.js";
import { bech32mDecode, fromWords } from "./bech32.js";
import { secp256k1 } from "./secp256k1.js";
import { descriptorChecksum } from "./core-importdescriptors.js";

export const LABEL_BYTES = 1048576;
const MAX_LINES = 10000;
const MAX_LINE = 65536;
const addresses = [NETWORK, TEST_NETWORK, { ...TEST_NETWORK, bech32: "bcrt" }].map((net) => Address(net));
const types = new Set(["tx", "addr", "pubkey", "input", "output", "xpub", "spscan"]);
const integer = Number.isSafeInteger;
const natural = (value) => integer(value) && value >= 0;
const object = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
const string = (value) => typeof value === "string" && !/[\r\n\0\uD800-\uDFFF]/u.test(value);

function validReference(type, ref) {
  if (!string(ref) || !ref || ref.length > 130) return false; // 65-byte uncompressed pubkey in hex
  switch (type) {
    case "tx": return /^[0-9a-f]{64}$/i.test(ref);
    case "input":
    case "output":
      return /^[0-9a-f]{64}:(0|[1-9]\d{0,9})$/i.test(ref) && Number(ref.slice(65)) <= 0xffffffff;
    case "addr":
      return ref.length <= 90 && addresses.some((codec) => {
        try { return Boolean(codec.decode(ref)); } catch { return false; }
      });
    case "pubkey":
      if (!/^(?:(?:0[23])?[a-f0-9]{64}|04[a-f0-9]{128})$/i.test(ref)) return false;
      return Boolean(secp256k1.Point.fromHex(ref.length === 64 ? "02" + ref : ref));
    case "xpub": {
      if (!/^[xtyzuvYZUV]pub/.test(ref) || !hodlCoreWallet.descriptorIsPublic(ref, base58checkDecode)) return false;
      const data = base58checkDecode(ref);
      try {
        return (data[4] !== 0 || data.subarray(5, 13).every((b) => b === 0))
          && Boolean(secp256k1.Point.fromBytes(data.subarray(45)));
      } finally { data.fill(0); }
    }
    case "spscan": {
      if (ref !== ref.toLowerCase() && ref !== ref.toUpperCase()) return false;
      const decoded = bech32mDecode(ref.toLowerCase());
      if (!decoded) return false;
      const { prefix, words } = decoded;
      let bytes;
      try {
        if (!["spscan", "tspscan"].includes(prefix) || words.length !== 105 || words.shift() !== 0) return false;
        bytes = fromWords(words);
        return secp256k1.utils.isValidSecretKey(bytes.subarray(0, 32))
          && Boolean(secp256k1.Point.fromBytes(bytes.subarray(32)));
      } finally {
        words.fill(0);
        bytes?.fill(0);
      }
    }
    default: return false;
  }
}

function validKeypath(path) {
  if (!string(path) || !path || path.length > 4096) return false;
  if (path.startsWith("/")) return path.slice(1).split("/").every((n) => /^\d{1,10}$/.test(n) && Number(n) < 0x80000000);
  const [body, checksum, extra] = path.split("#");
  if (extra !== undefined || (checksum !== undefined && descriptorChecksum(body) !== checksum)) return false;
  return hodlCoreWallet.isLabelKeypath(body, base58checkDecode, (x) => validReference("pubkey", x));
}

function validTime(value) {
  if (!string(value) || !/^\d{4}-\d\d-\d\dT/.test(value) || !Number.isFinite(Date.parse(value))) return false;
  // Date.parse rolls February 30 into March. Check the calendar day in
  // isolation so a valid offset crossing midnight cannot change the date.
  const day = value.slice(0, 10);
  return new Date(day + "T00:00:00Z").toISOString().slice(0, 10) === day;
}

function validField(type, field, value) {
  const io = type === "input" || type === "output";
  switch (field) {
    case "type":
    case "ref": return true; // checked together
    case "origin": return string(value) && value.length <= 4096 && hodlCoreWallet.isLabelOrigin(value);
    case "label": return string(value);
    case "spendable": return type === "output" && typeof value === "boolean";
    case "height": return (io || type === "tx") && natural(value);
    case "heights": return type === "addr" && Array.isArray(value) && value.every(natural);
    case "time": return (io || type === "tx") && validTime(value);
    case "fee": return type === "tx" && natural(value);
    case "value": return type === "tx" ? integer(value) : io && natural(value);
    case "keypath": return (io || type === "addr") && validKeypath(value);
    case "rate":
    case "fmv":
      return (field === "rate" ? type === "tx" : io) && object(value) && Object.keys(value).length > 0
        && Object.entries(value).every(([code, amount]) => /^[A-Za-z0-9._-]{1,16}$/.test(code)
          && Number.isFinite(amount) && amount >= 0 && amount <= Number.MAX_SAFE_INTEGER);
    default: return false;
  }
}

// Compare decimal digits and scale before/after a JSON number round trip.
// Refuse loss of precision rather than silently changing a quote or amount.
function decimal(token) {
  const [mantissa, exponent = "0"] = token.toLowerCase().split("e");
  const [whole, fraction = ""] = mantissa.replace(/^-/, "").split(".");
  const digits = (whole + fraction).replace(/^0+/, "");
  if (!digits) return "0";
  let end = digits.length;
  while (digits[end - 1] === "0") end--;
  return digits.slice(0, end) + "e" + (Number(exponent) - fraction.length + digits.length - end);
}

// JSON.parse keeps only the last duplicate. Count the decoded member names
// (including escaped spellings) before a duplicate can hide a frozen output.
// JSON syntax is already checked. The only nested objects are currency maps.
function unambiguous(line) {
  const stack = [];
  let token;
  for (const [part] of line.matchAll(/"(?:[^"\\]|\\.)*"|[{}:]|-?[0-9.eE+-]+/g)) {
    if (/^[-0-9]/.test(part)) {
      const value = Number(part);
      if (!Number.isFinite(value) || decimal(part) !== decimal(String(value))) return false;
    }
    if (part === "{") stack.push(new Set());
    if (part === "}") stack.pop();
    if (part === ":") {
      const names = stack.at(-1);
      const name = JSON.parse(token);
      if (names.has(name)) return false;
      names.add(name);
    }
    token = part;
  }
  return true;
}

// Compare the SEC point, not the encoding. BIP340's x-only convention
// selects the even-Y point; the opposite 03 point remains distinct.
// Preserve the original record's ref when merging and tolerate old rows.
function pubkeyIdentity(ref) {
  try {
    return Array.from(secp256k1.Point.fromHex(ref.length === 64 ? "02" + ref : ref).toBytes(true),
      (byte) => byte.toString(16).padStart(2, "0")).join("");
  } catch {
    return ref.toLowerCase();
  }
}

function identity({ type, ref, origin }) {
  const fold = type !== "xpub" && (type !== "addr" || /^(bc|tb|bcrt)1/i.test(ref));
  const wallet = origin?.replace(/\[[\da-fA-F]{8}/g, (fp) => fp.toLowerCase()).replace(/(\d)h/g, "$1'");
  return JSON.stringify([type, type === "pubkey" ? pubkeyIdentity(ref) : fold ? ref.toLowerCase() : ref, wallet]);
}

function checkSize(text) {
  if (text.length > LABEL_BYTES) throw new RangeError();
  const bytes = new TextEncoder().encode(text);
  try {
    if (bytes.length > LABEL_BYTES) throw new RangeError();
  } finally { bytes.fill(0); }
}

export function exportLabels(records) {
  if (records.length > MAX_LINES) throw new RangeError();
  const text = records.map((record) => {
    const line = JSON.stringify(record);
    if (line.length > MAX_LINE) throw new RangeError();
    return line + "\n";
  }).join("");
  checkSize(text);
  return text;
}

export function reviewLabels(current, sources) {
  const byKey = new Map(current.map((row) => [identity(row), row]));
  // A wallet origin separates label records, not the output they describe.
  const frozenRefs = new Set(current.filter((row) => row.type === "output" && row.spendable === false)
    .map((row) => row.ref.toLowerCase()));
  const issues = [], conflicts = [], thawLines = [];
  let line = 0, accepted = 0;
  checkSize(sources.join("\n"));
  for (const source of sources) {
    for (const raw of source.replace(/\r?\n$/, "").split(/\r?\n/)) {
      if (++line > MAX_LINES) throw new RangeError();
      let row;
      try {
        if (raw.length > MAX_LINE) throw new RangeError();
        row = JSON.parse(raw);
        if (!object(row) || !string(row.type) || !string(row.ref) || !unambiguous(raw)) throw new Error();
        if (!types.has(row.type)) {
          issues.push({ line, reason: "unsupported" });
          continue;
        }
        if (!validReference(row.type, row.ref) || !Object.entries(row).every(([k, v]) => validField(row.type, k, v))) throw new Error();
      } catch {
        issues.push({ line, reason: "invalid" });
        continue;
      }
      const key = identity(row);
      const before = byKey.get(key);
      if (!before && Object.keys(row).every((k) => ["type", "ref", "origin"].includes(k))) {
        issues.push({ line, reason: "empty" });
        continue;
      }
      const after = before ? { ...before, ...row, ref: before.ref } : row;
      if (before?.origin) after.origin = before.origin;
      if (before && Object.keys(row).some((k) => Object.hasOwn(before, k) && JSON.stringify(before[k]) !== JSON.stringify(after[k]))) {
        conflicts.push({ line, before, after });
      }
      if (row.type === "output") {
        const ref = row.ref.toLowerCase();
        if (row.spendable === true && frozenRefs.has(ref)) thawLines.push(line);
        if (row.spendable === false) frozenRefs.add(ref);
      }
      byKey.set(key, after);
      accepted++;
    }
  }
  const records = Array.from(byKey.values());
  // Enforce the same bounds on the merged export as on the input.
  exportLabels(records);
  return { records, accepted, issues, conflicts, thawLines };
}
