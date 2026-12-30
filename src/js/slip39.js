// SLIP-39 share sets (SLIP-0039, "Shamir's Secret-Sharing for Mnemonic
// Codes"), written from the specification for the Verify tab's "Check a
// SLIP-39 backup" (preview builds only). It reads shares, combines a
// threshold set into the encrypted master secret, decrypts it with the
// passphrase, reconstructs the random values a set was split with, for the
// randomness test, and splits a secret into shares. It never makes a random
// value: a split reads every one from the byte source it is given, and the
// dice functions derive that source from the user's rolls.
//
// Security contract (test/slip39.test.mjs): a share is read only with a
// valid RS1024 checksum, a valid length and zero padding. A set is combined
// only when every share agrees on identifier, extendable flag, iteration
// exponent, group threshold, group count and length, each group has exactly
// its member threshold of distinct members, there are exactly the group
// threshold of groups, and every digest verifies, at the member level and at
// the group level. Anything else is refused with a reason and returns no
// master secret, encrypted secret or random value. The passphrase must be
// printable ASCII, as the specification requires. Intermediate buffers are
// zeroed before return; callers zero what they are given (wipeSlip39).
import { sha256 } from "./hashes.js";
import { hkdfSha256, hmacSha256 } from "./hsm-secret.js";
import { slip39Wordlist } from "./slip39-wordlist.js";

const METADATA_WORDS = 7; // identifier and exponent (2), share parameters (2), checksum (3)
const MIN_SECRET_BYTES = 16;
const MAX_SECRET_BYTES = 64; // a BIP32 seed is at most 512 bits
const SECRET_INDEX = 255;
const DIGEST_INDEX = 254;
const DIGEST_BYTES = 4;
const BASE_ITERATIONS = 10000;
const ROUNDS = 4;
// The randomness test reports a common run of this many bytes: two
// independent 32-byte values share one with odds near 2^-54.
const MIN_REPEAT_BYTES = 8;
// Repeats listed before the list says there are more and the search stops:
// a stuck generator repeats every pair of values, up to 130,000 pairs in the
// largest sets, and the first few already say it.
const MAX_LISTED_REPEATS = 32;

const wordIndex = new Map(slip39Wordlist.map((word, index) => [word, index]));
const asciiCodes = (text) => Array.from(text, (character) => character.charCodeAt(0));
const CUSTOMIZATION = { original: asciiCodes("shamir"), extendable: asciiCodes("shamir_extendable") };

// ── RS1024 (the specification's Checksum section) ────────────────────────
const GENERATOR = [0xe0e040, 0x1c1c080, 0x3838100, 0x7070200, 0xe0e0009, 0x1c0c2412, 0x38086c24, 0x3090fc48, 0x21b1f890, 0x3f3f120];
function polymod(values) {
  let check = 1;
  for (const value of values) {
    const top = check >>> 20;
    check = ((check & 0xfffff) << 10) ^ value;
    for (let i = 0; i < 10; i++) if ((top >>> i) & 1) check ^= GENERATOR[i];
  }
  return check;
}
const checksumValid = (indices, extendable) => polymod([...(extendable ? CUSTOMIZATION.extendable : CUSTOMIZATION.original), ...indices]) === 1;

// ── GF(256), Rijndael polynomial x^8 + x^4 + x^3 + x + 1, generator x + 1 ─
const EXP = new Uint8Array(255);
const LOG = new Uint8Array(256);
for (let i = 0, poly = 1; i < 255; i++) {
  EXP[i] = poly;
  LOG[poly] = i;
  poly ^= poly << 1;
  if (poly & 0x100) poly ^= 0x11b;
}

// f(x) from points { x, y } with distinct x and equal-length y (Lagrange).
function interpolate(points, x) {
  const known = points.find((point) => point.x === x);
  if (known) return Uint8Array.from(known.y);
  const out = new Uint8Array(points[0].y.length);
  let logProduct = 0;
  for (const point of points) logProduct += LOG[point.x ^ x];
  for (const point of points) {
    let logBasis = logProduct - LOG[point.x ^ x];
    for (const other of points) if (other !== point) logBasis -= LOG[point.x ^ other.x];
    logBasis = ((logBasis % 255) + 255) % 255;
    for (let k = 0; k < out.length; k++) if (point.y[k]) out[k] ^= EXP[(LOG[point.y[k]] + logBasis) % 255];
  }
  return out;
}

const refuse = (reason, details = {}) => ({ ok: false, reason, ...details });

// ── Reading one share ────────────────────────────────────────────────────
// A share's words (any case, any whitespace between them) to its fields, or
// a refusal: "empty", "unknown-word" (with its 1-based position), "length",
// "checksum", "group-threshold" (greater than the group count) or "padding".
export function parseSlip39Share(text) {
  const words = String(text ?? "").trim().toLowerCase().split(/\s+/).filter(Boolean);
  if (!words.length) return refuse("empty");
  const indices = new Uint16Array(words.length);
  try {
    for (let i = 0; i < words.length; i++) {
      const index = wordIndex.get(words[i]);
      if (index === undefined) return refuse("unknown-word", { position: i + 1 });
      indices[i] = index;
    }
    const valueWords = words.length - METADATA_WORDS;
    const padding = (valueWords * 10) % 16;
    const length = (valueWords * 10 - padding) / 8;
    if (valueWords < 1 || padding > 8 || length < MIN_SECRET_BYTES || length > MAX_SECRET_BYTES) return refuse("length", { words: words.length });
    const idExp = (indices[0] << 10) | indices[1];
    const extendable = ((idExp >>> 4) & 1) === 1;
    if (!checksumValid(indices, extendable)) return refuse("checksum");
    const params = (indices[2] << 10) | indices[3];
    const groupThreshold = ((params >>> 12) & 15) + 1, groupCount = ((params >>> 8) & 15) + 1;
    if (groupThreshold > groupCount) return refuse("group-threshold");
    // The value is big-endian base 1024 behind `padding` zero bits.
    const first = indices[4];
    if (first >>> (10 - padding)) return refuse("padding");
    const value = new Uint8Array(length);
    let acc = first & ((1 << (10 - padding)) - 1), bits = 10 - padding, out = 0;
    for (let i = 4; ; ) {
      while (bits >= 8) {
        bits -= 8;
        value[out++] = (acc >>> bits) & 0xff;
        acc &= (1 << bits) - 1;
      }
      if (++i >= words.length - 3) break;
      acc = (acc << 10) | indices[i];
      bits += 10;
    }
    acc = 0;
    return {
      ok: true,
      share: {
        identifier: idExp >>> 5,
        extendable,
        iterationExponent: idExp & 15,
        groupIndex: (params >>> 16) & 15,
        groupThreshold,
        groupCount,
        memberIndex: (params >>> 4) & 15,
        memberThreshold: (params & 15) + 1,
        value,
      },
    };
  } finally {
    indices.fill(0);
  }
}

// ── Combining ────────────────────────────────────────────────────────────
const COMMON = [["identifier", "identifier"], ["extendable", "extendable"], ["iterationExponent", "iteration-exponent"], ["groupThreshold", "group-threshold"], ["groupCount", "group-count"]];

// RecoverSecret: the secret at x = 255, checked against the digest at x = 254
// (its first 4 bytes are HMAC-SHA256(key = R, msg = secret), R the rest).
function recoverSecret(threshold, points) {
  if (threshold === 1) return { secret: Uint8Array.from(points[0].y), digest: null };
  const secret = interpolate(points, SECRET_INDEX);
  const digest = interpolate(points, DIGEST_INDEX);
  const check = hmacSha256(digest.subarray(DIGEST_BYTES), secret);
  let same = 0;
  for (let i = 0; i < DIGEST_BYTES; i++) same |= check[i] ^ digest[i];
  check.fill(0);
  if (same) {
    secret.fill(0);
    digest.fill(0);
    return null;
  }
  return { secret, digest };
}

// The random values one split drew: R (the digest share's bytes after the
// first 4) and, for a threshold of 3 or more, the random shares at x = 0 to
// threshold - 3.
function splitRandomValues(threshold, points, digest, label) {
  if (threshold === 1) return [];
  const values = [{ ...label, x: DIGEST_INDEX, bytes: digest.slice(DIGEST_BYTES) }];
  for (let x = 0; x < threshold - 2; x++) values.push({ ...label, x, bytes: interpolate(points, x) });
  return values;
}

// The checks every set must pass, and its shares by group: the same
// identifier, flags, thresholds, group count and length; one member
// threshold per group; no member twice; at least the group threshold of
// groups. Groups and their members keep the order they were entered in.
function groupShares(shares) {
  if (!shares?.length) return refuse("no-shares");
  const first = shares[0];
  for (let i = 1; i < shares.length; i++) {
    for (const [key, field] of COMMON) if (shares[i][key] !== first[key]) return refuse("mismatch", { field, share: i });
    if (shares[i].value.length !== first.value.length) return refuse("mismatch", { field: "length", share: i });
  }
  const groups = new Map();
  for (const [i, share] of shares.entries()) {
    const members = groups.get(share.groupIndex) ?? [];
    if (members.length && members[0].memberThreshold !== share.memberThreshold) return refuse("member-threshold", { group: share.groupIndex, share: i });
    if (members.some((member) => member.memberIndex === share.memberIndex)) return refuse("duplicate-member", { group: share.groupIndex, member: share.memberIndex, share: i });
    members.push(share);
    groups.set(share.groupIndex, members);
  }
  const need = first.groupThreshold;
  if (groups.size < need) return refuse("too-few-groups", { have: groups.size, need });
  return { ok: true, first, need, groups };
}

function recover(shares, { withRandom }) {
  const grouped = groupShares(shares);
  if (!grouped.ok) return grouped;
  const { first, need, groups } = grouped;
  if (groups.size > need) return refuse("too-many-groups", { have: groups.size, need });
  const ordered = [...groups.entries()].sort(([a], [b]) => a - b);
  for (const [group, members] of ordered) {
    const threshold = members[0].memberThreshold;
    if (members.length < threshold) return refuse("too-few-members", { group, have: members.length, need: threshold });
    if (members.length > threshold) return refuse("too-many-members", { group, have: members.length, need: threshold });
  }
  const groupPoints = [], values = [];
  const wipeAll = () => {
    for (const point of groupPoints) point.y.fill(0);
    for (const value of values) value.bytes.fill(0);
  };
  for (const [group, members] of ordered) {
    const threshold = members[0].memberThreshold;
    const points = members.map((member) => ({ x: member.memberIndex, y: member.value }));
    const recovered = recoverSecret(threshold, points);
    if (!recovered) {
      wipeAll();
      return refuse("digest", { level: "member", group });
    }
    if (withRandom) values.push(...splitRandomValues(threshold, points, recovered.digest, { level: "member", group }));
    recovered.digest?.fill(0);
    groupPoints.push({ x: group, y: recovered.secret });
  }
  const recovered = recoverSecret(need, groupPoints);
  if (!recovered) {
    wipeAll();
    return refuse("digest", { level: "group" });
  }
  if (withRandom) values.unshift(...splitRandomValues(need, groupPoints, recovered.digest, { level: "group", group: null }));
  recovered.digest?.fill(0);
  for (const point of groupPoints) point.y.fill(0);
  const result = {
    ok: true,
    identifier: first.identifier,
    extendable: first.extendable,
    iterationExponent: first.iterationExponent,
    groupThreshold: need,
    groupCount: first.groupCount,
    length: first.value.length,
    groups: ordered.map(([index, members]) => ({ index, threshold: members[0].memberThreshold, members: members.map((member) => member.memberIndex).sort((a, b) => a - b) })),
    ems: recovered.secret,
  };
  if (withRandom) result.values = values;
  return result;
}

// The set's shape and its encrypted master secret, or a refusal: "no-shares",
// "mismatch" (with the field and the first share that differs),
// "member-threshold", "duplicate-member", "too-few-groups",
// "too-many-groups", "too-few-members", "too-many-members" or "digest".
export const recoverSlip39 = (shares) => recover(shares, { withRandom: false });

// As recoverSlip39, plus every random value the set's splits drew, group
// level first: { level: "group" | "member", group, x, bytes }.
export const slip39RandomValues = (shares) => recover(shares, { withRandom: true });

// ── Every share of a backup ──────────────────────────────────────────────
// Whether a split's points give `value` at x.
function onSplit(points, x, value) {
  const expected = interpolate(points, x);
  try {
    return equalBytes(expected, value);
  } finally {
    expected.fill(0);
  }
}

// A backup entered with more shares than it needs, which recoverSlip39
// refuses as the specification does. The first threshold shares of a group,
// in the order entered, define its split and are checked by its digest;
// every later share of the group must be that split's value at its index.
// The first group-threshold groups define the group-level split the same
// way, and every later group's group share, checked by its own digest, must
// be on it. Returns the shares to combine (the first threshold of each of
// the first groups: the same objects, in the order entered) and how many
// were checked; or a refusal: recoverSlip39's other than "too-many-groups"
// and "too-many-members", "stray-share" (with its group, member, place in
// the set and the group's threshold) or "stray-group" (with its group, the
// place of its first share and the group threshold). A bad share among the
// ones that define a split fails that split's digest instead.
export function checkAllSlip39Shares(shares) {
  const grouped = groupShares(shares);
  if (!grouped.ok) return grouped;
  const { need, groups } = grouped;
  for (const [group, members] of [...groups.entries()].sort(([a], [b]) => a - b)) {
    const threshold = members[0].memberThreshold;
    if (members.length < threshold) return refuse("too-few-members", { group, have: members.length, need: threshold });
  }
  const place = new Map(shares.map((share, at) => [share, at]));
  const groupPoints = [];
  try {
    for (const [group, members] of groups) {
      const threshold = members[0].memberThreshold;
      const points = members.slice(0, threshold).map((member) => ({ x: member.memberIndex, y: member.value }));
      const recovered = recoverSecret(threshold, points);
      if (!recovered) return refuse("digest", { level: "member", group });
      recovered.digest?.fill(0);
      groupPoints.push({ x: group, y: recovered.secret, at: place.get(members[0]) });
      for (const member of members.slice(threshold)) {
        if (!onSplit(points, member.memberIndex, member.value)) return refuse("stray-share", { group, member: member.memberIndex, share: place.get(member), need: threshold });
      }
    }
    const base = groupPoints.slice(0, need);
    const recovered = recoverSecret(need, base);
    if (!recovered) return refuse("digest", { level: "group" });
    recovered.secret.fill(0);
    recovered.digest?.fill(0);
    for (const extra of groupPoints.slice(need)) {
      if (!onSplit(base, extra.x, extra.y)) return refuse("stray-group", { group: extra.x, share: extra.at, need });
    }
  } finally {
    for (const point of groupPoints) point.y.fill(0);
  }
  const picked = new Set([...groups.values()].slice(0, need).flatMap((members) => members.slice(0, members[0].memberThreshold)));
  return { ok: true, shares: shares.filter((share) => picked.has(share)), checked: shares.length };
}

// PBKDF2 (RFC 8018) with HMAC-SHA256 as its PRF, on the repository's sha256.
export function pbkdf2HmacSha256(password, salt, iterations, length) {
  if (!Number.isSafeInteger(iterations) || iterations < 1) throw new Error("PBKDF2 iterations must be a positive integer.");
  if (!Number.isSafeInteger(length) || length < 1 || length > 1024) throw new Error("PBKDF2 length must be between 1 and 1024 bytes.");
  const out = new Uint8Array(length);
  const first = new Uint8Array(salt.length + 4);
  first.set(salt);
  try {
    for (let block = 1, offset = 0; offset < length; block++, offset += 32) {
      new DataView(first.buffer).setUint32(salt.length, block);
      let u = hmacSha256(password, first);
      const t = Uint8Array.from(u);
      for (let i = 1; i < iterations; i++) {
        const next = hmacSha256(password, u);
        u.fill(0);
        u = next;
        for (let k = 0; k < 32; k++) t[k] ^= u[k];
      }
      u.fill(0);
      out.set(t.subarray(0, Math.min(32, length - offset)), offset);
      t.fill(0);
    }
    return out;
  } finally {
    first.fill(0);
  }
}

// The specification's Encryption and Decryption: a four-round Feistel
// network with PBKDF2-HMAC-SHA256 as the round function. Encryption runs
// rounds 0 to 3, decryption 3 to 0; both output R || L.
function feistel(input, passphrase, { identifier, extendable, iterationExponent }, rounds) {
  const half = input.length / 2;
  const prefix = extendable ? [] : [...CUSTOMIZATION.original, identifier >>> 8, identifier & 0xff];
  const iterations = (BASE_ITERATIONS << iterationExponent) / ROUNDS;
  // Owned copies: a Buffer's slice is a view, and the halves are zeroed.
  let left = Uint8Array.from(input.subarray(0, half)), right = Uint8Array.from(input.subarray(half));
  for (const round of rounds) {
    const password = new Uint8Array(1 + passphrase.length);
    password[0] = round;
    password.set(passphrase, 1);
    const salt = new Uint8Array(prefix.length + half);
    salt.set(prefix);
    salt.set(right, prefix.length);
    const f = pbkdf2HmacSha256(password, salt, iterations, half);
    const next = new Uint8Array(half);
    for (let k = 0; k < half; k++) next[k] = left[k] ^ f[k];
    for (const buffer of [password, salt, f, left]) buffer.fill(0);
    left = right;
    right = next;
  }
  const output = new Uint8Array(input.length);
  output.set(right);
  output.set(left, half);
  left.fill(0);
  right.fill(0);
  return output;
}
const decrypt = (ems, passphrase, params) => feistel(ems, passphrase, params, [3, 2, 1, 0]);
const encrypt = (masterSecret, passphrase, params) => feistel(masterSecret, passphrase, params, [0, 1, 2, 3]);
const printable = (byte) => byte >= 32 && byte <= 126;

// A threshold set and the passphrase's bytes to the master secret (the BIP32
// seed itself), with the set's shape; or a refusal: "passphrase" (not
// printable ASCII), "iteration-exponent" (over `maxIterationExponent`: each
// step doubles the PBKDF2 work, which runs on the page's thread) or any of
// recoverSlip39's.
export function combineSlip39(shares, passphrase = new Uint8Array(0), { maxIterationExponent = 15 } = {}) {
  if (!passphrase.every(printable)) return refuse("passphrase");
  const recovered = recover(shares, { withRandom: false });
  if (!recovered.ok) return recovered;
  const { ems, ...shape } = recovered;
  if (shape.iterationExponent > maxIterationExponent) {
    ems.fill(0);
    return refuse("iteration-exponent", { exponent: shape.iterationExponent, max: maxIterationExponent });
  }
  try {
    return { ...shape, masterSecret: decrypt(ems, passphrase, shape) };
  } finally {
    ems.fill(0);
  }
}

// ── Making shares ────────────────────────────────────────────────────────
const MAX_SHARES = 16; // group and member counts and thresholds are 4-bit fields

// The specification's rs1024_create_checksum.
function createChecksum(indices, extendable) {
  const check = polymod([...(extendable ? CUSTOMIZATION.extendable : CUSTOMIZATION.original), ...indices, 0, 0, 0]) ^ 1;
  return [(check >>> 20) & 1023, (check >>> 10) & 1023, check & 1023];
}

// A share's fields to its words: the inverse of parseSlip39Share.
function encodeShare({ identifier, extendable, iterationExponent, groupIndex, groupThreshold, groupCount, memberIndex, memberThreshold, value }) {
  const valueWords = Math.ceil((value.length * 8) / 10);
  const idExp = (identifier << 5) | ((extendable ? 1 : 0) << 4) | iterationExponent;
  const params = (groupIndex << 16) | ((groupThreshold - 1) << 12) | ((groupCount - 1) << 8) | (memberIndex << 4) | (memberThreshold - 1);
  const indices = [idExp >>> 10, idExp & 1023, params >>> 10, params & 1023];
  // The value is big-endian base 1024 behind its zero padding bits.
  let acc = 0, bits = valueWords * 10 - value.length * 8;
  for (const byte of value) {
    acc = (acc << 8) | byte;
    bits += 8;
    while (bits >= 10) {
      bits -= 10;
      indices.push((acc >>> bits) & 1023);
      acc &= (1 << bits) - 1;
    }
  }
  acc = 0;
  indices.push(...createChecksum(indices, extendable));
  const words = indices.map((index) => slip39Wordlist[index]).join(" ");
  indices.fill(0);
  return words;
}

const take = (randomBytes, n) => {
  const bytes = randomBytes(n);
  if (!(bytes instanceof Uint8Array) || bytes.length !== n) throw new Error("The byte source gave the wrong number of bytes.");
  return Uint8Array.from(bytes);
};

// The specification's SplitSecret: the random shares at x = 0..T-3 and R
// (in that order) from the byte source, the digest share at x = 254, the
// secret at x = 255, and every other share interpolated.
function splitSecret(threshold, count, secret, randomBytes) {
  if (threshold === 1) return Array.from({ length: count }, (_, x) => ({ x, y: Uint8Array.from(secret) }));
  // Every draw is zeroed on the way out, also when the byte source fails.
  const drawn = [];
  let random = null, digest = null;
  try {
    for (let x = 0; x < threshold - 2; x++) drawn.push({ x, y: take(randomBytes, secret.length) });
    random = take(randomBytes, secret.length - DIGEST_BYTES);
    const check = hmacSha256(random, secret);
    digest = new Uint8Array(secret.length);
    digest.set(check.subarray(0, DIGEST_BYTES));
    digest.set(random, DIGEST_BYTES);
    check.fill(0);
    const base = [...drawn, { x: DIGEST_INDEX, y: digest }, { x: SECRET_INDEX, y: secret }];
    const shares = drawn.map(({ x, y }) => ({ x, y: Uint8Array.from(y) }));
    for (let x = threshold - 2; x < count; x++) shares.push({ x, y: interpolate(base, x) });
    return shares;
  } finally {
    for (const point of drawn) point.y.fill(0);
    random?.fill(0);
    digest?.fill(0);
  }
}

// The group shape a split may take: at most 16 groups, each a threshold of
// at most 16 shares, and one share when one is needed. A refusal or null.
function checkGroups(groupThreshold, groups) {
  if (!Array.isArray(groups) || groups.length < 1 || groups.length > MAX_SHARES) return refuse("count");
  if (!Number.isInteger(groupThreshold) || groupThreshold < 1 || groupThreshold > groups.length) return refuse("group-threshold");
  for (const [threshold, count] of groups) {
    if (!Number.isInteger(count) || count < 1 || count > MAX_SHARES) return refuse("count");
    if (!Number.isInteger(threshold) || threshold < 1 || threshold > count) return refuse("threshold");
    if (threshold === 1 && count > 1) return refuse("threshold-one");
  }
  return null;
}

// The bytes one SplitSecret draws: T - 2 random shares and R.
const splitDraws = (threshold, length) => (threshold >= 2 ? (threshold - 2) * length + length - DIGEST_BYTES : 0);

// The reference's split_ems: an encrypted master secret to its shares,
// grouped, the group-level split first, then each group's.
function splitEms(ems, { identifier, extendable, iterationExponent, groupThreshold, groups, randomBytes }) {
  const groupShares = splitSecret(groupThreshold, groups.length, ems, randomBytes);
  try {
    return groupShares.map(({ x: groupIndex, y: groupSecret }) => {
      const [memberThreshold, count] = groups[groupIndex];
      const members = splitSecret(memberThreshold, count, groupSecret, randomBytes);
      try {
        return members.map(({ x: memberIndex, y: value }) => encodeShare({ identifier, extendable, iterationExponent, groupIndex, groupThreshold, groupCount: groups.length, memberIndex, memberThreshold, value }));
      } finally {
        for (const member of members) member.y.fill(0);
      }
    });
  } finally {
    for (const share of groupShares) share.y.fill(0);
  }
}

// The specification's GenerateShares: a master secret (16 to 64 bytes,
// even) to its shares, grouped, with every random value read from
// `randomBytes(n)` in the order the specification draws them: the
// identifier (15 bits of 2 bytes), then the group-level split, then each
// group's. Refusals: "length", "count", "group-threshold", "threshold",
// "threshold-one" (one share needed but several made), "iteration-exponent"
// and "passphrase". This module never makes a random value itself.
export function splitSlip39(masterSecret, { groupThreshold = 1, groups, passphrase = new Uint8Array(0), iterationExponent = 1, extendable = false, randomBytes } = {}) {
  const length = masterSecret?.length ?? 0;
  if (length < MIN_SECRET_BYTES || length > MAX_SECRET_BYTES || length % 2) return refuse("length");
  const invalid = checkGroups(groupThreshold, groups);
  if (invalid) return invalid;
  if (!Number.isInteger(iterationExponent) || iterationExponent < 0 || iterationExponent > 15) return refuse("iteration-exponent");
  if (!passphrase.every(printable)) return refuse("passphrase");
  if (typeof randomBytes !== "function") throw new Error("splitSlip39 needs a byte source.");
  const id = take(randomBytes, 2);
  const identifier = ((id[0] << 8) | id[1]) & 0x7fff;
  id.fill(0);
  const ems = encrypt(masterSecret, passphrase, { identifier, extendable, iterationExponent });
  try {
    return { ok: true, identifier, groups: splitEms(ems, { identifier, extendable, iterationExponent, groupThreshold, groups, randomBytes }) };
  } finally {
    ems.fill(0);
  }
}

// Fair-die rolls needed to carry `bytes` of entropy (log2 6 bits a roll):
// the Key Station's table, 50 for 128 bits to 100 for 256.
export const slip39DiceRollsNeeded = (bytes) => Math.ceil((bytes * 8) / Math.log2(6));

// Rolls Replace these shares needs for a backup of this shape: none when a
// backup that is not extendable is made again as one share, since the
// identifier and the iteration exponent are kept and a one-share split
// draws nothing; otherwise as many as the secret needs.
export const slip39ResplitRollsNeeded = ({ length, extendable }, threshold, count) => (!extendable && threshold === 1 && count === 1 ? 0 : slip39DiceRollsNeeded(length));

// The roll digits (faces 1-6; spaces and line breaks between them allowed),
// or a refusal: "not-dice" (with the 1-based position) or "too-few-rolls".
// The caller zeroes `digits`.
function readDice(text, need) {
  const input = String(text ?? "");
  const digits = new Uint8Array(input.length);
  let rolls = 0;
  for (let i = 0; i < input.length; i++) {
    const code = input.charCodeAt(i);
    if (code >= 0x31 && code <= 0x36) digits[rolls++] = code;
    else if (!/\s/.test(input[i])) {
      digits.fill(0);
      return refuse("not-dice", { position: i + 1 });
    }
  }
  if (rolls < need) {
    digits.fill(0);
    return refuse("too-few-rolls", { have: rolls, need });
  }
  return { ok: true, digits: digits.subarray(0, rolls), all: digits, rolls };
}

// Draws read in order from HKDF-SHA256(ikm, empty salt, info); the stream is
// derived on the first draw, after the split has checked its options.
function hkdfSource(ikm, info, length) {
  let stream = null, offset = 0;
  const randomBytes = (n) => {
    stream ??= hkdfSha256(ikm, new Uint8Array(0), info, length());
    // A view: take() copies it, and wipe() clears the bytes behind it.
    const out = stream.subarray(offset, offset + n);
    offset += n;
    return out;
  };
  randomBytes.used = () => offset;
  randomBytes.wipe = () => stream?.fill(0);
  return randomBytes;
}

// A byte source for a split that draws nothing: any draw throws.
function noDraws() {
  const randomBytes = () => {
    throw new Error("This split has nothing to draw.");
  };
  randomBytes.used = () => 0;
  randomBytes.wipe = () => {};
  return randomBytes;
}

// A stream's info: its label, then the secret's length, the threshold and
// the count (a byte each), then a 32-byte digest of what else it is bound to.
function boundInfo(label, length, threshold, count, digest) {
  const info = new Uint8Array(label.length + 3 + digest.length);
  info.set(label);
  info.set([length, threshold, count], label.length);
  info.set(digest, label.length + 3);
  return info;
}

// Make shares from dice: the rolls are the only randomness. As the Key
// Station's hashed rolls, the master secret is the first 16 or 32 bytes of
// SHA-256 of the roll digits (the pool); every splitting value is read in
// order from HKDF-SHA256 (empty salt) keyed with SHA-256 of "EntropyLab
// SLIP-39 stream" followed by the roll digits, with the info bound to the
// settings: "EntropyLab SLIP-39 shares", the secret's length, the threshold,
// the count, and SHA-256 of the passphrase. The stream key is not the pool:
// a threshold of shares learns the master secret for a passphrase guess, and
// at 256 bits that secret is the whole pool, so a stream keyed with the pool
// would let the guess be checked offline against the identifier every share
// prints, and a wrong passphrase could be told from the right one. (At 128
// bits the pool's other half never leaves the page, but both sizes follow
// one rule.) The same rolls and settings make the same set again. At one
// secret size, the same rolls with another threshold, count or passphrase
// make the same wallet in an unrelated set, with its own identifier and
// random values, so no two sets made from one set of rolls share a random
// value. The size is not such a setting: a 128-bit secret is the hash's
// first 16 bytes and a 256-bit one all 32, so the same rolls at the two
// sizes make two different wallets, but not independent ones: a leaked
// 128-bit secret is half of the 256-bit one. Rolls used for one size must
// not be used again for the other. One group, threshold-of-count, iteration
// exponent 1, the original (not extendable) format that every SLIP-39 wallet
// restores. Shares below the threshold keep the secret as long as the rolls
// cannot be guessed. Refusals: "length", readDice's (50 rolls for 128 bits,
// 100 for 256) and splitSlip39's.
// SHA-256 of a stream's label followed by the roll digits: the key of the
// HKDF stream a dice split draws from. It is never SHA-256 of the digits
// alone (the pool the master secret comes from), and the make and re-split
// streams use different labels, so the same rolls give unrelated streams.
// The concatenation is zeroed before return.
function diceStreamKey(label, digits) {
  const input = new Uint8Array(label.length + digits.length);
  input.set(label);
  input.set(digits, label.length);
  try {
    return sha256(input);
  } finally {
    input.fill(0);
  }
}

const DICE_INFO = Uint8Array.from(asciiCodes("EntropyLab SLIP-39 shares"));
const DICE_STREAM_LABEL = Uint8Array.from(asciiCodes("EntropyLab SLIP-39 stream"));
export function slip39SharesFromDice(text, { bytes = 16, threshold, count, passphrase = new Uint8Array(0) } = {}) {
  if (bytes !== 16 && bytes !== 32) return refuse("length");
  const dice = readDice(text, slip39DiceRollsNeeded(bytes));
  if (!dice.ok) return dice;
  const pool = sha256(dice.digits);
  // The stream key, made before the digits are wiped: SHA-256 of the label
  // followed by the roll digits, so the split's stream is not keyed with the
  // pool the master secret comes from.
  const streamKey = diceStreamKey(DICE_STREAM_LABEL, dice.digits);
  dice.all.fill(0);
  const masterSecret = pool.slice(0, bytes);
  // The master secret leaves only in a result; every other way out wipes it.
  let kept = false, info = null, randomBytes = null;
  try {
    const passphraseDigest = sha256(passphrase);
    info = boundInfo(DICE_INFO, bytes, threshold, count, passphraseDigest);
    passphraseDigest.fill(0);
    randomBytes = hkdfSource(streamKey, info, () => 2 + splitDraws(threshold, bytes));
    const result = splitSlip39(masterSecret, { groups: [[threshold, count]], passphrase, iterationExponent: 1, extendable: false, randomBytes });
    if (!result.ok) return result;
    if (randomBytes.used() !== 2 + splitDraws(threshold, bytes)) throw new Error("The split drew an unexpected number of bytes.");
    kept = true;
    return { ok: true, masterSecret, identifier: result.identifier, shares: result.groups[0], rolls: dice.rolls };
  } finally {
    if (!kept) masterSecret.fill(0);
    pool.fill(0);
    streamKey.fill(0);
    info?.fill(0);
    randomBytes?.wipe();
  }
}

// The set a re-split replaces, as a 32-byte digest: its identifier, flags
// and encrypted secret, then every random value its splits drew, as
// recover gives them (group level first, each split's R before its random
// shares), each behind its level, group, x and length.
function setDigest({ identifier, extendable, iterationExponent, ems, values }) {
  const parts = [Uint8Array.of(identifier >>> 8, identifier & 0xff, extendable ? 1 : 0, iterationExponent, ems.length), ems];
  for (const { level, group, x, bytes } of values) parts.push(Uint8Array.of(level === "group" ? 0 : 1, group ?? 255, x, bytes.length), bytes);
  const all = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
  let at = 0;
  for (const part of parts) {
    all.set(part, at);
    at += part.length;
  }
  try {
    return sha256(all);
  } finally {
    all.fill(0);
  }
}

// Replace these shares: a threshold set to new shares of the same encrypted
// master secret, so every passphrase opens the same wallet as before and no
// passphrase is needed. The rolls are the only new randomness: every value
// the split draws is read in order from HKDF-SHA256 (empty salt) keyed with
// SHA-256 of "EntropyLab SLIP-39 re-split stream" followed by the roll
// digits, with the info bound to the new settings and to the set it
// replaces: "EntropyLab SLIP-39 re-split", the secret's length, the
// threshold, the count, and the old set's digest (setDigest). The key is
// not the roll hash: the rolls may be the ones a 256-bit backup was made
// from, and then the roll hash is that backup's master secret. A threshold
// of the old shares gives the encrypted secret and every random value its
// splits drew, hence the info, and the new shares give the bytes this split
// drew, so a stream keyed with the roll hash would let a passphrase guess
// be checked offline against them. Bound this way, the same rolls give an
// unrelated set for other settings, and replacing the new set again with
// them gives another. At least ceil(bits / log2(6)) rolls are needed, 50
// for 128 bits to 100 for 256 (slip39ResplitRollsNeeded). An extendable
// backup gets a new identifier, drawn first, so an old share cannot be mixed
// in; the original format keeps its identifier, which salts the encryption,
// so with the same threshold and count an old share and a new one are told
// apart only by the 4-byte digest. Made again as one share, the original
// format draws nothing: the share is fixed by the identifier, the iteration
// exponent and the encrypted secret, and matches any earlier single share of
// the backup word for word, so no rolls are needed and none are read
// ("rolls" is 0). The new shares are read back before return and must carry
// the same encrypted secret.
// Refusals: recoverSlip39's, checkGroups', readDice's, "no-change" (a set
// with no random value made again as one share: that share is the whole
// encrypted secret, so the new one would hold the same encrypted secret, word
// for word in the original format and under a new identifier in the
// extendable one, and the card it replaced would stay just as sensitive) and
// "same-identifier" (an extendable set's new identifier came out as the old
// one: another roll gives another).
const RESPLIT_INFO = Uint8Array.from(asciiCodes("EntropyLab SLIP-39 re-split"));
const RESPLIT_STREAM_LABEL = Uint8Array.from(asciiCodes("EntropyLab SLIP-39 re-split stream"));
export function slip39ResplitFromDice(shares, text, { threshold, count } = {}) {
  const recovered = recover(shares, { withRandom: true });
  if (!recovered.ok) return recovered;
  const { ems, extendable, iterationExponent, length, values } = recovered;
  // Everything made from the old set or the rolls is declared here and wiped
  // on every way out, a throw included.
  let dice = null, streamKey = null, old = null, info = null, randomBytes = null, check = null;
  const parsed = [];
  try {
    const invalid = checkGroups(1, [[threshold, count]]);
    if (invalid) return invalid;
    if (threshold === 1 && values.length === 0) return refuse("no-change");
    const need = slip39ResplitRollsNeeded(recovered, threshold, count);
    if (need > 0) {
      dice = readDice(text, need);
      if (!dice.ok) return dice;
      streamKey = diceStreamKey(RESPLIT_STREAM_LABEL, dice.digits);
      old = setDigest(recovered);
      info = boundInfo(RESPLIT_INFO, length, threshold, count, old);
    }
    const rolls = dice?.rolls ?? 0;
    const draws = (extendable ? 2 : 0) + splitDraws(threshold, length);
    // With no rolls there is no stream, and a draw throws.
    randomBytes = streamKey ? hkdfSource(streamKey, info, () => draws) : noDraws();
    let identifier = recovered.identifier;
    if (extendable) {
      const id = take(randomBytes, 2);
      identifier = ((id[0] << 8) | id[1]) & 0x7fff;
      id.fill(0);
      if (identifier === recovered.identifier) return refuse("same-identifier");
    }
    const [made] = splitEms(ems, { identifier, extendable, iterationExponent, groupThreshold: 1, groups: [[threshold, count]], randomBytes });
    if (randomBytes.used() !== draws) throw new Error("The split drew an unexpected number of bytes.");
    for (const mnemonic of made.slice(0, threshold)) {
      const read = parseSlip39Share(mnemonic);
      if (!read.ok) throw new Error("A new share could not be read back.");
      parsed.push(read.share);
    }
    check = recover(parsed, { withRandom: false });
    if (!check.ok || !equalBytes(check.ems, ems)) throw new Error("The new shares do not carry the same encrypted secret.");
    return { ok: true, shares: made, identifier, keptIdentifier: !extendable, length, rolls };
  } finally {
    // Wiped on success too. The result holds only the new mnemonics and
    // plain numbers, none of the arrays wiped here: ems and the old set's
    // values belong to this call's recover alone. The shares passed in are
    // the caller's to wipe.
    dice?.all?.fill(0);
    streamKey?.fill(0);
    old?.fill(0);
    info?.fill(0);
    randomBytes?.wipe();
    for (const share of parsed) wipeSlip39(share);
    check?.ems?.fill(0);
    ems.fill(0);
    for (const value of values) value.bytes.fill(0);
  }
}

// ── The randomness test ──────────────────────────────────────────────────
const label = ({ level, group, x }) => ({ level, group, x });
const equalBytes = (a, b) => a.length === b.length && a.every((byte, i) => byte === b[i]);

// The longest run of bytes both values contain, at any offsets.
function longestCommonRun(a, b) {
  let best = 0;
  let previous = new Uint16Array(b.length + 1), current = new Uint16Array(b.length + 1);
  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      current[j] = a[i - 1] === b[j - 1] ? previous[j - 1] + 1 : 0;
      if (current[j] > best) best = current[j];
    }
    [previous, current] = [current, previous];
  }
  return best;
}

// A value's 8-byte windows, each as a 32-bit FNV-1a hash, sorted. Two values
// share a run of 8 or more bytes only if their lists share a hash, which a
// merge finds in time linear in their lengths; the exact run, which costs
// the product of the lengths, is then measured only for those pairs. A hash
// shared by chance costs one exact measurement and is never reported.
function windowHashes(bytes) {
  const hashes = new Uint32Array(Math.max(0, bytes.length - MIN_REPEAT_BYTES + 1));
  for (let i = 0; i < hashes.length; i++) {
    let hash = 0x811c9dc5;
    for (let k = 0; k < MIN_REPEAT_BYTES; k++) hash = Math.imul(hash ^ bytes[i + k], 0x01000193);
    hashes[i] = hash;
  }
  return hashes.sort();
}

function shareAHash(a, b) {
  for (let i = 0, j = 0; i < a.length && j < b.length; ) {
    if (a[i] === b[j]) return true;
    if (a[i] < b[j]) i++;
    else j++;
  }
  return false;
}

// A value no working generator gives: all zero, one byte repeated, a block
// of 2 to 4 bytes repeated, or a counter (1, 2 or 4-byte words, either byte
// order, rising or falling by one fixed step).
function trivialPattern(bytes) {
  if (bytes.every((byte) => byte === 0)) return "zero";
  if (bytes.every((byte) => byte === bytes[0])) return "repeated-byte";
  for (let period = 2; period <= 4; period++) {
    if (bytes.length >= 2 * period && bytes.every((byte, i) => i < period || byte === bytes[i - period])) return "repeated-block";
  }
  for (const size of [1, 2, 4]) {
    const count = Math.floor(bytes.length / size);
    if (count < 3) continue;
    for (const little of [false, true]) {
      const words = [];
      for (let w = 0; w < count; w++) {
        let word = 0;
        for (let k = 0; k < size; k++) word = word * 256 + bytes[w * size + (little ? size - 1 - k : k)];
        words.push(word);
      }
      const modulus = 2 ** (8 * size);
      const step = (words[1] - words[0] + modulus) % modulus;
      if (step && words.every((word, w) => w === 0 || (word - words[w - 1] + modulus) % modulus === step)) return "counter";
    }
  }
  return null;
}

// Two sets' random values (slip39RandomValues results) to findings:
// "same-backup" (same identifier and encrypted secret: nothing else is
// listed), "same-secret", "same-identifier", "repeat" (a run of 8 or more
// bytes in both sets), "repeat-within" (in one set), "more-repeats" (after
// the first 32 repeats, when there are more: the search stops there) and
// "pattern".
export function compareSlip39Randomness(a, b) {
  const tally = (set) => ({ values: set.values.length, bytes: set.values.reduce((sum, value) => sum + value.bytes.length, 0) });
  const checked = { a: tally(a), b: tally(b) };
  const sameSecret = equalBytes(a.ems, b.ems), sameIdentifier = a.identifier === b.identifier;
  if (sameSecret && sameIdentifier) return { findings: [{ kind: "same-backup" }], checked };
  const findings = [];
  if (sameSecret) findings.push({ kind: "same-secret" });
  if (sameIdentifier) findings.push({ kind: "same-identifier" });
  const hashes = new Map([...a.values, ...b.values].map((value) => [value, windowHashes(value.bytes)]));
  let listed = 0;
  // False once the list is full and one more repeat was found.
  const repeat = (kind, set, x, y) => {
    if (!shareAHash(hashes.get(x), hashes.get(y))) return true;
    const length = longestCommonRun(x.bytes, y.bytes);
    if (length < MIN_REPEAT_BYTES) return true;
    if (listed === MAX_LISTED_REPEATS) {
      findings.push({ kind: "more-repeats", listed });
      return false;
    }
    listed++;
    findings.push({ kind, ...(set ? { set } : {}), a: label(x), b: label(y), length, whole: length === x.bytes.length && length === y.bytes.length });
    return true;
  };
  const search = () => {
    for (const x of a.values) for (const y of b.values) if (!repeat("repeat", null, x, y)) return;
    for (const [name, set] of [["a", a], ["b", b]]) {
      for (let i = 0; i < set.values.length; i++) for (let j = i + 1; j < set.values.length; j++) if (!repeat("repeat-within", name, set.values[i], set.values[j])) return;
    }
  };
  try {
    search();
  } finally {
    for (const list of hashes.values()) list.fill(0);
  }
  for (const [name, set] of [["a", a], ["b", b]]) {
    for (const value of set.values) {
      const pattern = trivialPattern(value.bytes);
      if (pattern) findings.push({ kind: "pattern", set: name, value: label(value), pattern });
    }
  }
  return { findings, checked };
}

const shapeOf = ({ identifier, extendable, iterationExponent, groupThreshold, groupCount, length, groups }) => ({ identifier, extendable, iterationExponent, groupThreshold, groupCount, length, groups });

// Two threshold sets, from two throwaway wallets, to the comparison of their
// random values; or a refusal naming the set ("a" or "b") that does not
// combine or has no random values. A share that is in both sets is not
// refused: a generator restarted from the same state gives two wallets the
// same random share, word for word, so it is compared like any other value
// (one set entered twice shows as "same-backup"). No passphrase is needed:
// the random values sit above the encryption.
export function testSlip39Randomness(sharesA, sharesB) {
  const a = slip39RandomValues(sharesA);
  if (!a.ok) return { ...a, set: "a" };
  const b = slip39RandomValues(sharesB);
  if (!b.ok) {
    wipeSlip39(a);
    return { ...b, set: "b" };
  }
  try {
    if (!a.values.length) return refuse("no-random-values", { set: "a" });
    if (!b.values.length) return refuse("no-random-values", { set: "b" });
    return { ok: true, ...compareSlip39Randomness(a, b), a: shapeOf(a), b: shapeOf(b) };
  } finally {
    wipeSlip39(a);
    wipeSlip39(b);
  }
}

// One share as a 32-byte digest of every field it carries, so a share typed
// back can be matched against a set just made without keeping its words.
export function slip39ShareDigest({ identifier, extendable, iterationExponent, groupIndex, groupThreshold, groupCount, memberIndex, memberThreshold, value }) {
  const all = new Uint8Array(9 + value.length);
  all.set([identifier >>> 8, identifier & 0xff, extendable ? 1 : 0, iterationExponent, groupIndex, groupThreshold, groupCount, memberIndex, memberThreshold]);
  all.set(value, 9);
  try {
    return sha256(all);
  } finally {
    all.fill(0);
  }
}

// Zeroes what a result or a share holds.
export function wipeSlip39(result) {
  if (!result) return;
  result.masterSecret?.fill(0);
  result.ems?.fill(0);
  result.value?.fill(0);
  for (const value of result.values ?? []) value.bytes.fill(0);
}

