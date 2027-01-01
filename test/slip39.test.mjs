// SLIP-39 shares (src/js/slip39.js): reading, combining and decrypting a
// share set, and the randomness test's comparison of two sets.
//
// Security contract: a share is read only with a valid RS1024 checksum, a
// valid length and zero padding; a set is combined only when every share
// agrees on identifier, extendable flag, iteration exponent, group threshold,
// group count and length, each group has exactly its threshold of distinct
// members, there are exactly the group threshold of groups, and every digest
// (member level and group level) verifies. Any other set is refused with a
// reason and carries no master secret, encrypted secret or random value. The
// passphrase must be printable ASCII.
//
// Expected values come from outside the code under test: the official
// SLIP-0039 vectors (python-shamir-mnemonic v0.3.0 vectors.json, linked from
// the SLIP-0039 specification) for combine, decrypt and the BIP32 master key,
// the published wordlist's SHA-256, @noble/hashes for PBKDF2-HMAC-SHA256,
// @scure/bip32 for the master key, and the specification's stated rejection
// conditions. The comparison tests build their inputs by hand, so each
// expected finding holds by construction.
// Run with: npm test
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { pbkdf2 as noblePbkdf2 } from "@noble/hashes/pbkdf2.js";
import { sha256 as nobleSha256 } from "@noble/hashes/sha2.js";
import { HDKey as ScureHDKey } from "@scure/bip32";
import { HDKey } from "../src/js/hdkey.js";
import { slip39Wordlist } from "../src/js/slip39-wordlist.js";
import {
  checkAllSlip39Shares,
  combineSlip39,
  compareSlip39Randomness,
  parseSlip39Share,
  pbkdf2HmacSha256,
  recoverSlip39,
  slip39RandomValues,
  slip39ShareDigest,
  slip39SharesFromDice,
  testSlip39Randomness,
  wipeSlip39,
} from "../src/js/slip39.js";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const vectorsText = readFileSync(join(root, "test/fixtures/slip39/vectors.json"), "utf8");
const vectors = JSON.parse(vectorsText);
const hex = (bytes) => Buffer.from(bytes).toString("hex");
const sha256Hex = (text) => createHash("sha256").update(text).digest("hex");
const ascii = (text) => new TextEncoder().encode(text);
// The passphrase the SLIP-0039 specification gives for every valid vector.
const VECTOR_PASSPHRASE = ascii("TREZOR");

const parseAll = (mnemonics) => {
  const shares = [];
  for (const [index, mnemonic] of mnemonics.entries()) {
    const parsed = parseSlip39Share(mnemonic);
    if (!parsed.ok) return { ok: false, reason: parsed.reason, share: index };
    shares.push(parsed.share);
  }
  return { ok: true, shares };
};
const refusalOf = (result) => (result.reason === "mismatch" ? `mismatch:${result.field}` : result.reason);
const SECRET_FIELDS = ["masterSecret", "ems", "values"];

// What each invalid official vector must be refused for, read from the
// vector's own description (vectors 21-35 repeat 2-16 at 256 bits).
const REFUSALS = {
  2: "checksum", 3: "padding", 5: "too-few-members", 6: "mismatch:identifier", 7: "mismatch:iteration-exponent",
  8: "mismatch:group-threshold", 9: "mismatch:group-count", 10: "group-threshold", 11: "duplicate-member",
  12: "member-threshold", 13: "digest", 14: "too-few-groups", 15: "too-few-groups", 16: "too-few-members",
  39: "length", 40: "length",
};
for (let n = 2; n <= 16; n++) if (REFUSALS[n]) REFUSALS[n + 19] = REFUSALS[n];

test("the wordlist is the published SLIP-0039 list", () => {
  assert.equal(slip39Wordlist.length, 1024);
  // SHA-256 of the specification's wordlist.txt (spec repository e2824d00, 2026-10-30).
  assert.equal(sha256Hex(`${slip39Wordlist.join("\n")}\n`), "bcc4555340332d169718aed8bf31dd9d5248cb7da6e5d355140ef4f1e601eec3");
  // The specification's criteria: sorted, 4 to 8 letters, unique 4-letter prefixes.
  assert.deepEqual([...slip39Wordlist].sort(), [...slip39Wordlist]);
  assert.ok(slip39Wordlist.every((word) => /^[a-z]{4,8}$/.test(word)));
  assert.equal(new Set(slip39Wordlist.map((word) => word.slice(0, 4))).size, 1024);
});

test("the vectors file is the published one", () => {
  // SHA-256 of vectors.json in python-shamir-mnemonic v0.3.0 (08bbb74b).
  assert.equal(sha256Hex(vectorsText), "13ebecebdd869dd2bc2cdf69e7ce3a158cf106cac76c39d17682b1c6cdabbdc4");
  assert.equal(vectors.length, 45);
});

test("PBKDF2-HMAC-SHA256 matches @noble/hashes", () => {
  const cases = [
    [ascii("passwd"), ascii("salt"), 1, 64],
    [ascii("\x00passphrase"), ascii("shamir\x12\x34abcdefgh"), 2500, 8],
    [ascii("\x03"), new Uint8Array(16), 5000, 16],
    [new Uint8Array(100).fill(0x41), ascii("long password"), 3, 32],
  ];
  for (const [password, salt, iterations, length] of cases) {
    assert.equal(hex(pbkdf2HmacSha256(password, salt, iterations, length)), hex(noblePbkdf2(nobleSha256, password, salt, { c: iterations, dkLen: length })));
  }
});

for (const [index, [description, mnemonics, secret, xprv]] of vectors.entries()) {
  const n = index + 1;
  test(`official vector ${description}`, () => {
    const parsed = parseAll(mnemonics);
    if (secret === "") {
      assert.ok(REFUSALS[n], `vector ${n} has an expected refusal`);
      const result = parsed.ok ? combineSlip39(parsed.shares, VECTOR_PASSPHRASE) : parsed;
      assert.equal(result.ok, false);
      assert.equal(refusalOf(result), REFUSALS[n]);
      for (const field of SECRET_FIELDS) assert.equal(result[field], undefined, field);
      if (parsed.ok) {
        const random = slip39RandomValues(parsed.shares);
        assert.equal(random.ok, false);
        for (const field of SECRET_FIELDS) assert.equal(random[field], undefined, field);
      }
      return;
    }
    assert.equal(parsed.ok, true);
    const result = combineSlip39(parsed.shares, VECTOR_PASSPHRASE);
    assert.equal(result.ok, true, result.reason);
    assert.equal(hex(result.masterSecret), secret);
    // The master secret is the BIP32 seed itself.
    assert.equal(HDKey.fromMasterSeed(result.masterSecret).privateExtendedKey, xprv);
    assert.equal(ScureHDKey.fromMasterSeed(Buffer.from(secret, "hex")).privateExtendedKey, xprv);
  });
}

test("a share is read case-insensitively across any run of whitespace", () => {
  const [, [mnemonic]] = vectors[0];
  const loose = `  ${mnemonic.toUpperCase().split(" ").join(" \n\t ")}\n`;
  assert.equal(hex(parseSlip39Share(loose).share.value), hex(parseSlip39Share(mnemonic).share.value));
});

test("unknown words and empty fields are refused, naming the word's position", () => {
  const [, [mnemonic]] = vectors[0];
  const words = mnemonic.split(" ");
  words[4] = "abandon"; // a BIP39 word, not a SLIP-39 one
  assert.deepEqual(parseSlip39Share(words.join(" ")), { ok: false, reason: "unknown-word", position: 5 });
  assert.deepEqual(parseSlip39Share(" \n "), { ok: false, reason: "empty" });
});

test("RS1024: changing one, two or three words is always caught", () => {
  // The checksum is an MDS code that detects any error in at most 3 words.
  const [, [mnemonic]] = vectors[0];
  const words = mnemonic.split(" ");
  let checked = 0;
  for (let position = 0; position < words.length; position++) {
    for (const step of [1, 2, 511, 1023]) {
      const changed = [...words];
      changed[position] = slip39Wordlist[(slip39Wordlist.indexOf(words[position]) + step) % 1024];
      assert.equal(parseSlip39Share(changed.join(" ")).reason, "checksum", `word ${position + 1} +${step}`);
      checked++;
    }
  }
  for (let trial = 0; trial < 60; trial++) {
    const changed = [...words];
    for (let k = 0; k < 2 + (trial % 2); k++) {
      const position = (trial * 7 + k * 5) % words.length;
      changed[position] = slip39Wordlist[(slip39Wordlist.indexOf(changed[position]) + 1 + trial + k) % 1024];
    }
    assert.equal(parseSlip39Share(changed.join(" ")).reason, "checksum", `trial ${trial}`);
    checked++;
  }
  assert.ok(checked > 100);
});

test("the extendable flag is read from the share", () => {
  // Vectors 42-45 are extendable: their checksums verify only under
  // "shamir_extendable", which the official-vector tests above cover.
  const [, [mnemonic]] = vectors[41];
  assert.equal(parseSlip39Share(mnemonic).share.extendable, true);
  assert.equal(parseSlip39Share(vectors[0][1][0]).share.extendable, false);
});

test("the passphrase must be printable ASCII", () => {
  const parsed = parseAll(vectors[0][1]);
  for (const passphrase of ["café", "tab\there", "line\n", "\u0000"]) {
    const result = combineSlip39(parsed.shares, new TextEncoder().encode(passphrase));
    assert.equal(result.ok, false, JSON.stringify(passphrase));
    assert.equal(result.reason, "passphrase");
    assert.equal(result.masterSecret, undefined);
  }
  for (const passphrase of [" ", "~", "Aa1 !\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~"]) {
    assert.equal(combineSlip39(parsed.shares, ascii(passphrase)).ok, true, passphrase);
  }
});

test("a set whose iteration exponent is over the caller's limit is refused before decrypting", () => {
  // The official vectors use exponents 0, 2 and 3 (word 2 of each share).
  const byExponent = new Map();
  for (const [, mnemonics, secret] of vectors) {
    if (!secret) continue;
    const parsed = parseAll(mnemonics);
    byExponent.set(parsed.shares[0].iterationExponent, parsed.shares);
  }
  assert.deepEqual([...byExponent.keys()].sort(), [0, 2, 3]);
  const refused = combineSlip39(byExponent.get(3), VECTOR_PASSPHRASE, { maxIterationExponent: 2 });
  assert.deepEqual(refused, { ok: false, reason: "iteration-exponent", exponent: 3, max: 2 });
  assert.equal(combineSlip39(byExponent.get(2), VECTOR_PASSPHRASE, { maxIterationExponent: 2 }).ok, true);
});

test("recovering without a passphrase gives the set's shape and its encrypted secret only", () => {
  // Vector 17: a two-level set (the 5 shares span the group threshold).
  const parsed = parseAll(vectors[16][1]);
  const recovered = recoverSlip39(parsed.shares);
  assert.equal(recovered.ok, true);
  assert.equal(recovered.masterSecret, undefined);
  assert.equal(recovered.length, 16);
  assert.equal(recovered.ems.length, 16);
  assert.equal(recovered.groups.length, recovered.groupThreshold);
  assert.equal(recovered.groups.reduce((sum, group) => sum + group.members.length, 0), 5);
  for (const group of recovered.groups) assert.equal(group.members.length, group.threshold);
});

test("random values: a threshold-1 set has none, a 2-of-N group gives R alone", () => {
  // Vector 1 is 1-of-1; vector 4 is 2-of-3 in one group.
  const single = slip39RandomValues(parseAll(vectors[0][1]).shares);
  assert.equal(single.ok, true);
  assert.equal(single.values.length, 0);
  const pair = slip39RandomValues(parseAll(vectors[3][1]).shares);
  assert.equal(pair.ok, true);
  assert.deepEqual(pair.values.map(({ level, group, x, bytes }) => [level, group, x, bytes.length]), [["member", 0, 254, 12]]);
});

test("random values: a 256-bit set's R is 28 bytes", () => {
  const pair = slip39RandomValues(parseAll(vectors[22][1]).shares);
  assert.deepEqual(pair.values.map(({ x, bytes }) => [x, bytes.length]), [[254, 28]]);
});

// ── The comparison, on hand-built values ──────────────────────────────────

// Distinct, unpatterned bytes for hand-built random values.
const bytesOf = (label, length) => {
  const out = new Uint8Array(length);
  for (let block = 0; block * 32 < length; block++) out.set(createHash("sha256").update(`${label}/${block}`).digest().subarray(0, Math.min(32, length - block * 32)), block * 32);
  return out;
};
const value = (label, x, length, { level = "member", group = 0, bytes } = {}) => ({ level, group, x, bytes: bytes ?? bytesOf(label, length) });
const setOf = (name, values, { identifier = 1000, ems = bytesOf(`${name} ems`, 16) } = {}) => ({ identifier, ems, values });
const kinds = (findings) => findings.map((finding) => finding.kind);

test("two sets of independent values: no finding, and what was compared is counted", () => {
  const a = setOf("a", [value("a r", 254, 12), value("a s0", 0, 16)], { identifier: 1 });
  const b = setOf("b", [value("b r", 254, 12), value("b s0", 0, 16)], { identifier: 2 });
  const outcome = compareSlip39Randomness(a, b);
  assert.deepEqual(outcome.findings, []);
  assert.deepEqual(outcome.checked, { a: { values: 2, bytes: 28 }, b: { values: 2, bytes: 28 } });
});

test("a value repeated in the other set is reported with both places", () => {
  const shared = bytesOf("shared", 12);
  const a = setOf("a", [value("", 254, 12, { bytes: shared }), value("a s0", 0, 16)], { identifier: 1 });
  const b = setOf("b", [value("b s0", 0, 16), value("", 254, 12, { bytes: Uint8Array.from(shared) })], { identifier: 2 });
  const { findings } = compareSlip39Randomness(a, b);
  assert.deepEqual(kinds(findings), ["repeat"]);
  assert.deepEqual([findings[0].a.x, findings[0].b.x, findings[0].length, findings[0].whole], [254, 254, 12, true]);
});

test("a shifted overlap of 8 bytes or more is a repeat; 7 bytes is not", () => {
  const stream = bytesOf("stream", 40);
  const run = (offsetA, offsetB, length) => {
    const a = setOf("a", [value("", 0, 16, { bytes: stream.slice(offsetA, offsetA + 16) })], { identifier: 1 });
    const bBytes = bytesOf("b", 16);
    bBytes.set(stream.subarray(offsetB, offsetB + length), 16 - length);
    const b = setOf("b", [value("", 0, 16, { bytes: bBytes })], { identifier: 2 });
    return compareSlip39Randomness(a, b).findings;
  };
  const hit = run(0, 3, 8);
  assert.deepEqual(kinds(hit), ["repeat"]);
  assert.equal(hit[0].length, 8);
  assert.equal(hit[0].whole, false);
  assert.deepEqual(run(0, 3, 7), []);
});

test("a repeat inside one set is reported for that set", () => {
  const shared = bytesOf("inner", 16);
  const a = setOf("a", [value("", 0, 16, { bytes: shared }), value("", 1, 16, { bytes: Uint8Array.from(shared) }), value("a r", 254, 12)], { identifier: 1 });
  const b = setOf("b", [value("b r", 254, 12)], { identifier: 2 });
  const { findings } = compareSlip39Randomness(a, b);
  assert.deepEqual(kinds(findings), ["repeat-within"]);
  assert.equal(findings[0].set, "a");
  assert.deepEqual([findings[0].a.x, findings[0].b.x], [0, 1]);
});

test("trivial patterns: zero, one repeated byte, a short repeated block, counters", () => {
  const patterned = {
    zero: new Uint8Array(12),
    "repeated-byte": new Uint8Array(16).fill(0xa7),
    "repeated-block": Uint8Array.from({ length: 12 }, (_, i) => [0xde, 0xad, 0xbe][i % 3]),
    "counter up": Uint8Array.from({ length: 12 }, (_, i) => 0x10 + i),
    "counter down": Uint8Array.from({ length: 16 }, (_, i) => (0x03 - i) & 0xff),
    "counter 2-byte": Uint8Array.from({ length: 12 }, (_, i) => (i % 2 ? i >> 1 : 0x7a)),
    "counter 4-byte little-endian": Uint8Array.from({ length: 16 }, (_, i) => (i % 4 === 0 ? 5 + 3 * (i / 4) : 0)),
  };
  for (const [name, bytes] of Object.entries(patterned)) {
    const a = setOf("a", [value("", 254, bytes.length, { bytes })], { identifier: 1 });
    const b = setOf("b", [value("b r", 254, 12)], { identifier: 2 });
    const { findings } = compareSlip39Randomness(a, b);
    assert.deepEqual(kinds(findings), ["pattern"], name);
    assert.equal(findings[0].set, "a");
    assert.equal(findings[0].pattern, name.split(" ")[0], name);
  }
  // Unpatterned values raise none, at every length a share can have.
  for (const length of [12, 14, 16, 18, 28, 32, 60, 64]) {
    const a = setOf("a", [value(`plain ${length}`, 254, length)], { identifier: 1 });
    assert.deepEqual(compareSlip39Randomness(a, setOf("b", [value("b", 0, 16)], { identifier: 2 })).findings, [], String(length));
  }
});

test("counters that carry, and blocks that only look repeated", () => {
  const cases = [
    ["2-byte big-endian carry", "00FE 00FF 0100 0101 0102 0103", "counter"],
    ["2-byte little-endian carry", "FE00 FF00 0001 0101 0201 0301", "counter"],
    ["2-byte big-endian borrow", "0102 0101 0100 00FF 00FE 00FD", "counter"],
    ["three 4-byte big-endian words", "000000FE 000000FF 00000100", "counter"],
    ["three 4-byte little-endian words", "FE000000 FF000000 00010000", "counter"],
    ["4-byte carry into the third byte", "0000FFFE 0000FFFF 00010000 00010001", "counter"],
    ["a 4-byte repeated block", "DE AD BE EF DE AD BE EF DE AD BE EF", "repeated-block"],
    ["a block that only looks repeated", "01 02 03 02 03 02 03 02 03 02 03 02", null],
    ["two 4-byte words alone are not a counter", "000000FE 00000100", null],
    ["a counter only until its last word", "000000FE 000000FF 00000100 00000102", null],
  ];
  for (const [name, text, pattern] of cases) {
    const bytes = Uint8Array.from(Buffer.from(text.replace(/ /g, ""), "hex"));
    const a = setOf("a", [value("", 254, bytes.length, { bytes })], { identifier: 1 });
    const b = setOf("b", [value("b r", 254, 12)], { identifier: 2 });
    const expected = pattern === null ? [] : [{
      kind: "pattern",
      set: "a",
      value: { level: "member", group: 0, x: 254 },
      pattern,
    }];
    assert.deepEqual(compareSlip39Randomness(a, b).findings, expected, name);
  }

  const bytes = Uint8Array.from(Buffer.from(cases[0][1].replace(/ /g, ""), "hex"));
  const a = setOf("a", [value("a r", 254, 12)], { identifier: 1 });
  const b = setOf("b", [value("", 254, bytes.length, { bytes })], { identifier: 2 });
  assert.deepEqual(compareSlip39Randomness(a, b).findings, [{
    kind: "pattern",
    set: "b",
    value: { level: "member", group: 0, x: 254 },
    pattern: "counter",
  }]);
});

test("the same identifier, the same secret, or both", () => {
  const values = (name) => [value(`${name} r`, 254, 12)];
  const ems = bytesOf("one ems", 16);
  // The same identifier alone: worth noting, 1 in 32,768 by chance.
  assert.deepEqual(kinds(compareSlip39Randomness(setOf("a", values("a"), { identifier: 7 }), setOf("b", values("b"), { identifier: 7 })).findings), ["same-identifier"]);
  // The same encrypted secret: one wallet, not two.
  assert.deepEqual(kinds(compareSlip39Randomness(setOf("a", values("a"), { identifier: 7, ems }), setOf("b", values("b"), { identifier: 8, ems: Uint8Array.from(ems) })).findings), ["same-secret"]);
  // Both: one backup entered twice, or a device that made the same wallet
  // twice. Its repeats say nothing more, so they are not listed.
  const same = compareSlip39Randomness(setOf("a", values("x"), { identifier: 7, ems }), setOf("b", values("x"), { identifier: 7, ems: Uint8Array.from(ems) }));
  assert.deepEqual(kinds(same.findings), ["same-backup"]);
});

test("a shorter secret that begins a longer one is not the same secret", () => {
  const short = bytesOf("short ems", 16);
  const long = new Uint8Array(32);
  long.set(short);
  long.set(bytesOf("long ems tail", 16), 16);
  for (const [emsA, emsB] of [[short, long], [long, short]]) {
    const a = setOf("a", [value("a r", 254, 12)], { identifier: 7, ems: emsA });
    const b = setOf("b", [value("b r", 254, 12)], { identifier: 8, ems: emsB });
    assert.deepEqual(compareSlip39Randomness(a, b).findings, []);
  }
});

// ── The comparison's cost ─────────────────────────────────────────────────
// The largest recovery set SLIP-39 allows is 16 groups of 16 shares: 15
// random values at the group level (R and 14 random shares) and 15 in each
// group, 255 in all, each up to 64 bytes (R is 4 bytes shorter).
const largestSet = (name, length, bytesFor = (label, size) => bytesOf(label, size)) => {
  const values = [];
  const add = (level, group, x) => values.push(value("", x, 0, { level, group, bytes: bytesFor(`${name} ${level} ${group} ${x}`, x === 254 ? length - 4 : length) }));
  add("group", null, 254);
  for (let x = 0; x < 14; x++) add("group", null, x);
  for (let group = 0; group < 16; group++) {
    add("member", group, 254);
    for (let x = 0; x < 14; x++) add("member", group, x);
  }
  return setOf(name, values, { identifier: name === "a" ? 1 : 2 });
};
// CPU time, not wall time: other processes' load counts in neither run, so
// a ratio of two measures the work.
const cpuMs = () => {
  const usage = process.threadCpuUsage ? process.threadCpuUsage() : process.cpuUsage();
  return (usage.user + usage.system) / 1000;
};
// Two runs timed in turn, so both see the same machine: warm-up, cache and
// frequency drift hit the two alike, and the least of seven runs each drops
// a one-off pause. A ratio of the two minima is then the work's ratio.
const costs = (first, second) => {
  first();
  second();
  let firstMs = Infinity, secondMs = Infinity;
  for (let i = 0; i < 7; i++) {
    let start = cpuMs();
    first();
    firstMs = Math.min(firstMs, cpuMs() - start);
    start = cpuMs();
    second();
    secondMs = Math.min(secondMs, cpuMs() - start);
  }
  return [firstMs, secondMs];
};

test("the comparison finds exactly what a direct search finds", () => {
  // Every byte offset of every pair, by hand: the longest run two values share.
  const longestRun = (x, y) => {
    let best = 0;
    for (let i = 0; i < x.length; i++) {
      for (let j = 0; j < y.length; j++) {
        let k = 0;
        while (i + k < x.length && j + k < y.length && x[i + k] === y[j + k]) k++;
        best = Math.max(best, k);
      }
    }
    return best;
  };
  const label = ({ level, group, x }) => ({ level, group, x });
  // Planted runs of 6 to 20 bytes, at offsets and between values picked from
  // a hash, inside and between the sets; and two whole values repeated.
  const pick = (seed, n) => createHash("sha256").update(seed).digest().readUInt32BE(0) % n;
  const lengths = [12, 16, 28, 32, 60, 64];
  const build = (name) => Array.from({ length: 24 }, (_, i) => value(`${name} ${i}`, i < 20 ? i : 254, lengths[i % lengths.length], { group: i % 3 }));
  const a = setOf("a", build("a"), { identifier: 1 }), b = setOf("b", build("b"), { identifier: 2 });
  const all = [...a.values, ...b.values];
  for (let plant = 0; plant < 30; plant++) {
    const from = all[pick(`from ${plant}`, all.length)].bytes, to = all[pick(`to ${plant}`, all.length)].bytes;
    const length = Math.min(6 + pick(`length ${plant}`, 15), from.length, to.length);
    to.set(from.subarray(pick(`at ${plant}`, from.length - length + 1)).subarray(0, length), pick(`into ${plant}`, to.length - length + 1));
  }
  b.values[5].bytes = Uint8Array.from(a.values[11].bytes);
  a.values[3].bytes = Uint8Array.from(a.values[9].bytes);
  const expected = [];
  const check = (kind, set, x, y) => {
    const length = longestRun(x.bytes, y.bytes);
    if (length >= 8) expected.push({ kind, ...(set ? { set } : {}), a: label(x), b: label(y), length, whole: length === x.bytes.length && length === y.bytes.length });
  };
  for (const x of a.values) for (const y of b.values) check("repeat", null, x, y);
  for (const [name, set] of [["a", a], ["b", b]]) for (let i = 0; i < set.values.length; i++) for (let j = i + 1; j < set.values.length; j++) check("repeat-within", name, set.values[i], set.values[j]);
  assert.ok(expected.length >= 10 && expected.length <= 32, `the planted runs give ${expected.length} repeats, under the list's limit`);
  assert.ok(expected.some((finding) => finding.length === 8) && expected.some((finding) => finding.whole), "a bare 8-byte run and a whole value are among them");
  const { findings } = compareSlip39Randomness(a, b);
  assert.deepEqual(findings.filter((finding) => finding.kind.startsWith("repeat")), expected);
});

test("the comparison's cost grows with a value's length, not with its square", () => {
  // Searching every pair of offsets makes 64-byte values cost 16 times what
  // 16-byte values cost; a search that is linear in the length makes it 4.
  const small = largestSet("a", 16), smallB = largestSet("b", 16);
  const large = largestSet("a", 64), largeB = largestSet("b", 64);
  assert.deepEqual(compareSlip39Randomness(large, largeB).findings, []);
  // Both sizes are timed in turn, so a loaded machine slows the two alike.
  // 12 still separates a linear search (about 4) from a quadratic one
  // (about 16), with room for the noise a shared machine adds.
  const [smallMs, largeMs] = costs(() => compareSlip39Randomness(small, smallB), () => compareSlip39Randomness(large, largeB));
  const ratio = largeMs / Math.max(1, smallMs);
  assert.ok(ratio < 12, `64-byte values cost ${ratio.toFixed(1)} times 16-byte values`);
});

test("when everything repeats, the first 32 repeats are listed, then that there are more", () => {
  // A generator stuck on one output: every value of both sets is the same.
  const stuck = bytesOf("stuck", 64);
  const same = (_, size) => stuck.slice(0, size);
  const a = largestSet("a", 64, same), b = largestSet("b", 64, same);
  const { findings } = compareSlip39Randomness(a, b);
  // The count first: a failing comparison of 130,000 findings is no help.
  assert.equal(findings.length, 33, `${findings.length} findings listed`);
  assert.deepEqual(kinds(findings), [...Array(32).fill("repeat"), "more-repeats"]);
  // The first 32 in the order they are checked: the first value of the first
  // set against the second set's values in turn.
  assert.deepEqual(findings.slice(0, 32).map((finding) => [finding.a.x, finding.b.x, finding.b.group]), b.values.slice(0, 32).map((y) => [254, y.x, y.group]));
  assert.equal(findings[32].listed, 32);
  // It stops looking there: cheaper than comparing two sets with nothing in common.
  const differentA = largestSet("a", 16), differentB = largestSet("b", 16);
  const [stuckMs, differentMs] = costs(() => compareSlip39Randomness(a, b), () => compareSlip39Randomness(differentA, differentB));
  assert.ok(stuckMs < Math.max(5, differentMs), "the comparison stopped at the list's limit");
  // Repeats inside a set count toward the same limit: 10 between the sets,
  // then 22 of the 780 inside the first.
  const shared = Array.from({ length: 10 }, (_, i) => value(`shared ${i}`, i, 16));
  const stuckValues = Array.from({ length: 40 }, (_, i) => value("", 10 + i, 16, { bytes: stuck.slice(0, 16) }));
  const mixed = compareSlip39Randomness(
    setOf("a", [...shared, ...stuckValues], { identifier: 1 }),
    setOf("b", shared.map((v) => ({ ...v, bytes: Uint8Array.from(v.bytes) })), { identifier: 2 }),
  ).findings;
  assert.deepEqual(kinds(mixed), [...Array(10).fill("repeat"), ...Array(22).fill("repeat-within"), "more-repeats"]);
  // At the limit: 32 repeats are all listed with nothing more said; 33 list
  // 32 and say there are more. Each value of the second set copies one of
  // the first, so each repeats once.
  const copies = (count) => {
    const first = Array.from({ length: count }, (_, i) => value(`copy ${i}`, i, 16));
    const second = first.map((v) => ({ ...v, bytes: Uint8Array.from(v.bytes) }));
    return compareSlip39Randomness(setOf("a", first, { identifier: 1 }), setOf("b", second, { identifier: 2 })).findings;
  };
  assert.deepEqual(kinds(copies(32)), Array(32).fill("repeat"));
  assert.deepEqual(kinds(copies(33)), [...Array(32).fill("repeat"), "more-repeats"]);
});

test("the randomness test refuses a set that does not combine, naming the set", () => {
  const good = parseAll(vectors[3][1]).shares;
  const badDigest = parseAll(vectors[12][1]).shares;
  const outcome = testSlip39Randomness(good, badDigest);
  assert.equal(outcome.ok, false);
  assert.equal(outcome.set, "b");
  assert.equal(outcome.reason, "digest");
  assert.equal(outcome.findings, undefined);
});

test("randomness refusals name the bad set and return nothing secret", () => {
  const good = parseAll(vectors[3][1]).shares;
  const badDigest = parseAll(vectors[12][1]).shares;
  const assertNoSecrets = (outcome) => {
    for (const field of SECRET_FIELDS) assert.equal(field in outcome, false, field);
  };

  const fromA = testSlip39Randomness(badDigest, good);
  assert.equal(fromA.ok, false);
  assert.equal(fromA.set, "a");
  assert.equal(fromA.reason, "digest");
  assert.equal(fromA.findings, undefined);
  assertNoSecrets(fromA);

  const fromB = testSlip39Randomness(good, parseAll(vectors[0][1]).shares);
  assert.equal(fromB.ok, false);
  assert.equal(fromB.set, "b");
  assert.equal(fromB.reason, "no-random-values");
  assertNoSecrets(fromB);
});

test("one set entered twice is reported as one backup, never refused; a set with no random values is refused", () => {
  // The same share in both sets is not refused: a generator restarted from
  // the same state gives two wallets the same random share, word for word
  // (test/slip39-reference.test.mjs), and refusing it would hide that.
  const pair = parseAll(vectors[3][1]).shares;
  const twice = testSlip39Randomness(pair, parseAll(vectors[3][1]).shares);
  assert.equal(twice.ok, true);
  assert.deepEqual(twice.findings.map((finding) => finding.kind), ["same-backup"]);
  const single = testSlip39Randomness(parseAll(vectors[0][1]).shares, pair);
  assert.equal(single.ok, false);
  assert.equal(single.set, "a");
  assert.equal(single.reason, "no-random-values");
});

test("the randomness test compares two official 2-of-3 sets and finds nothing", () => {
  // Vectors 4 and 23 are different wallets (128 and 256 bits).
  const outcome = testSlip39Randomness(parseAll(vectors[3][1]).shares, parseAll(vectors[22][1]).shares);
  assert.equal(outcome.ok, true);
  assert.deepEqual(outcome.findings, []);
  assert.deepEqual(outcome.checked, { a: { values: 1, bytes: 12 }, b: { values: 1, bytes: 28 } });
});

test("the randomness test returns each set's shape and nothing secret", () => {
  const sharesA = parseAll(vectors[3][1]).shares;
  const sharesB = parseAll(vectors[22][1]).shares;
  const outcome = testSlip39Randomness(sharesA, sharesB);
  assert.equal(outcome.ok, true);

  const shapeKeys = ["identifier", "extendable", "iterationExponent", "groupThreshold", "groupCount", "length", "groups"];
  for (const shape of [outcome.a, outcome.b]) {
    assert.deepEqual(Object.keys(shape).sort(), [...shapeKeys].sort());
  }
  for (const holder of [outcome, outcome.a, outcome.b]) {
    for (const field of SECRET_FIELDS) assert.equal(field in holder, false, field);
  }

  const headerOf = (mnemonic) => {
    const [firstWord, secondWord] = mnemonic.trim().split(/\s+/);
    const first = slip39Wordlist.indexOf(firstWord);
    const second = slip39Wordlist.indexOf(secondWord);
    assert.ok(first >= 0 && second >= 0);
    return {
      identifier: first * 32 + (second >> 5),
      extendable: (second & 0x10) !== 0,
      iterationExponent: second & 0x0f,
    };
  };
  const groupShapeOf = (mnemonics) => {
    const decoded = mnemonics.map((mnemonic) => {
      const words = mnemonic.trim().split(/\s+/);
      const w3 = slip39Wordlist.indexOf(words[2]);
      const w4 = slip39Wordlist.indexOf(words[3]);
      assert.ok(w3 >= 0 && w4 >= 0);
      const bits = w3 * 1024 + w4;
      return {
        groupIndex: bits >> 16,
        groupThreshold: ((bits >> 12) & 0x0f) + 1,
        groupCount: ((bits >> 8) & 0x0f) + 1,
        memberIndex: (bits >> 4) & 0x0f,
        memberThreshold: (bits & 0x0f) + 1,
      };
    });
    const byGroup = new Map();
    for (const share of decoded) {
      if (!byGroup.has(share.groupIndex)) byGroup.set(share.groupIndex, []);
      byGroup.get(share.groupIndex).push(share);
    }
    const ordered = [...byGroup.entries()].sort(([a], [b]) => a - b);
    for (const share of decoded) {
      assert.equal(share.groupThreshold, decoded[0].groupThreshold);
      assert.equal(share.groupCount, decoded[0].groupCount);
    }
    return {
      groupThreshold: decoded[0].groupThreshold,
      groupCount: decoded[0].groupCount,
      groups: ordered.map(([index, members]) => ({
        index,
        threshold: members[0].memberThreshold,
        members: members.map((member) => member.memberIndex).sort((a, b) => a - b),
      })),
    };
  };
  assert.deepEqual(outcome.a, {
    ...headerOf(vectors[3][1][0]),
    ...groupShapeOf(vectors[3][1]),
    length: 16,
  });
  assert.deepEqual(outcome.b, {
    ...headerOf(vectors[22][1][0]),
    ...groupShapeOf(vectors[22][1]),
    length: 32,
  });
});

test("a share's digest depends on every field", () => {
  const share = parseAll(vectors[3][1]).shares[0];
  const copy = { ...share, value: Uint8Array.from(share.value) };
  const digest = slip39ShareDigest(share);
  assert.equal(digest.length, 32);
  assert.deepEqual(slip39ShareDigest(copy), digest);

  const preimage = new Uint8Array(9 + share.value.length);
  preimage.set([
    share.identifier >>> 8,
    share.identifier & 0xff,
    share.extendable ? 1 : 0,
    share.iterationExponent,
    share.groupIndex,
    share.groupThreshold,
    share.groupCount,
    share.memberIndex,
    share.memberThreshold,
  ]);
  preimage.set(share.value, 9);
  assert.equal(hex(digest), createHash("sha256").update(preimage).digest("hex"));

  const variants = [
    ["identifier + 1", { ...share, identifier: share.identifier + 1 }],
    ["identifier + 256", { ...share, identifier: share.identifier + 256 }],
    ["extendable flipped", { ...share, extendable: !share.extendable }],
  ];
  for (const field of ["iterationExponent", "groupIndex", "groupThreshold", "groupCount", "memberIndex", "memberThreshold"]) {
    variants.push([field, { ...share, [field]: share[field] + 1 }]);
  }
  const firstValue = Uint8Array.from(share.value);
  firstValue[0] ^= 1;
  const lastValue = Uint8Array.from(share.value);
  lastValue[lastValue.length - 1] ^= 1;
  variants.push(
    ["the first value byte", { ...share, value: firstValue }],
    ["the last value byte", { ...share, value: lastValue }],
  );

  const seen = new Set([hex(digest)]);
  for (const [name, variant] of variants) {
    const altered = slip39ShareDigest(variant);
    assert.notDeepEqual(altered, digest, name);
    const key = hex(altered);
    assert.equal(seen.has(key), false, `${name} duplicates another digest`);
    seen.add(key);
  }
  assert.equal(seen.size, variants.length + 1);
});

test("a split the dice maker refuses is returned as a refusal", () => {
  const rolls = Array.from(bytesOf("dice refusal rolls", 50), (byte) => String((byte % 6) + 1)).join("");
  assert.equal(rolls.length, 50);
  for (const [options, reason] of [
    [{ threshold: 3, count: 2 }, "threshold"],
    [{ threshold: 1, count: 2 }, "threshold-one"],
    [{ threshold: 2, count: 17 }, "count"],
  ]) {
    const outcome = slip39SharesFromDice(rolls, options);
    assert.equal(outcome.ok, false);
    assert.equal(outcome.reason, reason);
    for (const field of [...SECRET_FIELDS, "shares"]) assert.equal(field in outcome, false, field);
  }
});

test("wiping zeroes everything a result or a share holds", () => {
  const result = {
    masterSecret: Uint8Array.from([1, 2, 3]),
    ems: Uint8Array.from([4, 5, 6]),
    value: Uint8Array.from([7, 8]),
    values: [
      { bytes: Uint8Array.from([9, 10, 11]) },
      { bytes: Uint8Array.from([12, 13]) },
    ],
  };
  const held = [result.masterSecret, result.ems, result.value, ...result.values.map(({ bytes }) => bytes)];
  wipeSlip39(result);
  for (const bytes of held) assert.deepEqual(bytes, new Uint8Array(bytes.length));

  for (const partial of [
    { masterSecret: Uint8Array.from([1]) },
    { ems: Uint8Array.from([2]) },
    { value: Uint8Array.from([3]) },
    { values: [{ bytes: Uint8Array.from([4]) }] },
    {},
  ]) {
    const partialHeld = [
      partial.masterSecret,
      partial.ems,
      partial.value,
      ...(partial.values ?? []).map(({ bytes }) => bytes),
    ].filter((bytes) => bytes !== undefined);
    assert.doesNotThrow(() => wipeSlip39(partial));
    for (const bytes of partialHeld) assert.deepEqual(bytes, new Uint8Array(bytes.length));
  }
  assert.doesNotThrow(() => wipeSlip39(null));
  assert.doesNotThrow(() => wipeSlip39(undefined));
});

const zeroFills = (run) => {
  const bytes = [];
  const lists = [];
  const inheritedFill = Object.getPrototypeOf(Uint8Array.prototype).fill;
  try {
    Uint8Array.prototype.fill = function (...args) {
      if (args.length === 1 && args[0] === 0) bytes.push(hex(this));
      return inheritedFill.apply(this, args);
    };
    Uint32Array.prototype.fill = function (...args) {
      if (args.length === 1 && args[0] === 0) lists.push(this.length);
      return inheritedFill.apply(this, args);
    };
    return { result: run(), bytes, lists };
  } finally {
    delete Uint8Array.prototype.fill;
    delete Uint32Array.prototype.fill;
  }
};
const countHex = (values, wanted) => values.reduce((count, value) => count + (value === wanted ? 1 : 0), 0);

test("making shares from dice wipes the rolls and what it hashed from them", () => {
  const rolls = Array.from(bytesOf("dice rolls", 50), (byte) => String((byte % 6) + 1)).join("");
  assert.equal(rolls.length, 50);
  const passphrase = ascii("wipe test");
  const rollBytes = ascii(rolls);
  const pool = createHash("sha256").update(rollBytes).digest();
  const streamInput = ascii("EntropyLab SLIP-39 stream" + rolls);
  const streamKey = createHash("sha256").update(streamInput).digest();
  const passphraseDigest = createHash("sha256").update(passphrase).digest();
  const masterSecretHex = hex(pool.subarray(0, 16));

  const { result, bytes } = zeroFills(() => slip39SharesFromDice(rolls, {
    bytes: 16,
    threshold: 2,
    count: 3,
    passphrase,
  }));
  assert.equal(result.ok, true);
  for (const [name, wanted] of [
    ["the roll digits", hex(rollBytes)],
    ["the pool", hex(pool)],
    ["the stream input", hex(streamInput)],
    ["the stream key", hex(streamKey)],
    ["the passphrase digest", hex(passphraseDigest)],
  ]) {
    assert.ok(countHex(bytes, wanted) >= 1, `${name} was not wiped`);
  }
  assert.equal(hex(result.masterSecret), masterSecretHex);

  const refused = zeroFills(() => slip39SharesFromDice(rolls, { threshold: 3, count: 2 }));
  assert.equal(refused.result.ok, false);
  assert.equal(refused.result.reason, "threshold");
  assert.ok(countHex(refused.bytes, masterSecretHex) >= 1, "the unreturned master secret was not wiped");
});

test("the randomness test wipes the secrets and values it compared", () => {
  const sharesA = parseAll(vectors[3][1]).shares;
  const sharesB = parseAll(vectors[22][1]).shares;
  const recoveredA = slip39RandomValues(sharesA);
  const recoveredB = slip39RandomValues(sharesB);
  assert.equal(recoveredA.ok, true);
  assert.equal(recoveredB.ok, true);
  const emsA = hex(recoveredA.ems);
  const emsB = hex(recoveredB.ems);
  const valueA = hex(recoveredA.values[0].bytes);
  const valueB = hex(recoveredB.values[0].bytes);

  const baselineA = zeroFills(() => slip39RandomValues(sharesA));
  const baselineB = zeroFills(() => slip39RandomValues(sharesB));
  assert.equal(baselineA.result.ok, true);
  assert.equal(baselineB.result.ok, true);
  const watchedA = [
    ["set a ems", emsA, baselineA],
    ["set a first value", valueA, baselineA],
  ];
  const watchedB = [
    ["set b ems", emsB, baselineB],
    ["set b first value", valueB, baselineB],
  ];
  const assertExtraWipes = (actual, expected) => {
    for (const [name, wanted, baseline] of expected) {
      assert.ok(
        countHex(actual, wanted) >= countHex(baseline.bytes, wanted) + 1,
        `${name} did not get an extra wipe`,
      );
    }
  };

  const compared = zeroFills(() => testSlip39Randomness(sharesA, sharesB));
  assert.equal(compared.result.ok, true);
  assertExtraWipes(compared.bytes, [...watchedA, ...watchedB]);
  assert.equal(compared.lists.length, 2);

  const badDigestShares = parseAll(vectors[12][1]).shares;
  const badDigest = zeroFills(() => testSlip39Randomness(sharesA, badDigestShares));
  assert.equal(badDigest.result.ok, false);
  assert.equal(badDigest.result.set, "b");
  assertExtraWipes(badDigest.bytes, watchedA);

  const sharesWithoutRandom = parseAll(vectors[0][1]).shares;
  const recoveredWithoutRandom = slip39RandomValues(sharesWithoutRandom);
  assert.equal(recoveredWithoutRandom.ok, true);
  assert.equal(recoveredWithoutRandom.values.length, 0);
  const baselineWithoutRandom = zeroFills(() => slip39RandomValues(sharesWithoutRandom));
  assert.equal(baselineWithoutRandom.result.ok, true);
  const noRandom = zeroFills(() => testSlip39Randomness(sharesA, sharesWithoutRandom));
  assert.equal(noRandom.result.ok, false);
  assert.equal(noRandom.result.reason, "no-random-values");
  assert.equal(noRandom.result.set, "b");
  assertExtraWipes(noRandom.bytes, [
    ...watchedA,
    ["set b ems without random values", hex(recoveredWithoutRandom.ems), baselineWithoutRandom],
  ]);
});

test("the randomness test zeroes the hash lists themselves", () => {
  const sharesA = parseAll(vectors[3][1]).shares;
  const sharesB = parseAll(vectors[22][1]).shares;
  const inheritedSort = Object.getPrototypeOf(Uint32Array.prototype).sort;
  const lists = [];
  Uint32Array.prototype.sort = function (...args) {
    const list = inheritedSort.apply(this, args);
    lists.push({ list, before: Array.from(list) });
    return list;
  };
  let result;
  try {
    result = testSlip39Randomness(sharesA, sharesB);
  } finally {
    delete Uint32Array.prototype.sort;
  }
  assert.ok(result.ok, "randomness comparison succeeded");
  assert.equal(
    lists.length,
    result.checked.a.values + result.checked.b.values,
    "captured one hash list per compared value",
  );
  lists.forEach(({ list, before }, index) => {
    const label = `hash list ${index + 1}`;
    assert.ok(list.length > 0, `${label} has numbers`);
    assert.ok(before.some((value) => value !== 0), `${label} had a nonzero number before wiping`);
    assert.ok(list.every((value) => value === 0), `${label} itself was zero-filled`);
  });
});

test("a share's digest leaves no copy of the share", () => {
  const share = parseAll(vectors[3][1]).shares[0];
  const preimage = new Uint8Array(9 + share.value.length);
  preimage.set([
    share.identifier >>> 8,
    share.identifier & 0xff,
    share.extendable ? 1 : 0,
    share.iterationExponent,
    share.groupIndex,
    share.groupThreshold,
    share.groupCount,
    share.memberIndex,
    share.memberThreshold,
  ]);
  preimage.set(share.value, 9);
  const valueBefore = hex(share.value);

  const { result, bytes } = zeroFills(() => slip39ShareDigest(share));
  assert.equal(result.length, 32);
  assert.equal(countHex(bytes, hex(preimage)), 1);
  assert.equal(hex(share.value), valueBefore);
});

// ── Every share of a backup ───────────────────────────────────────────────
// Vectors 14 to 19 are sets from one backup (2 of 4 groups, 128-bit), and 33
// to 38 from another (256-bit); 17, 18 and 19 (and 36, 37, 38) each restore
// it. Entered together they hold more shares and groups than it needs.
const family = (first, last) => [...new Set(vectors.slice(first - 1, last).flatMap(([, mnemonics]) => mnemonics))];

test("one backup's official subsets entered together: every share is checked, and the wallet restores", () => {
  for (const [first, last] of [[14, 19], [33, 38]]) {
    const texts = family(first, last);
    const { shares } = parseAll(texts);
    // recoverSlip39 keeps the specification's rule: exactly the thresholds.
    assert.equal(recoverSlip39(shares).reason, "too-many-groups");
    const checked = checkAllSlip39Shares(shares);
    assert.equal(checked.ok, true, checked.reason);
    assert.equal(checked.checked, texts.length);
    assert.ok(checked.shares.length < texts.length && checked.shares.every((share) => shares.includes(share)), "a subset of the shares entered, not copies");
    const combined = combineSlip39(checked.shares, VECTOR_PASSPHRASE);
    assert.equal(combined.ok, true, combined.reason);
    assert.equal(hex(combined.masterSecret), vectors[last - 1][2], `vectors ${first} to ${last}`);
    // In another order, other shares are picked and the wallet is the same.
    const reversed = checkAllSlip39Shares([...shares].reverse());
    assert.equal(reversed.ok, true, reversed.reason);
    assert.equal(hex(combineSlip39(reversed.shares, VECTOR_PASSPHRASE).masterSecret), vectors[last - 1][2]);
  }
});

test("checking every share refuses what combining refuses, naming the share as entered", () => {
  const { shares } = parseAll(family(14, 19));
  const other = parseAll(vectors[3][1]).shares[0];
  assert.deepEqual(checkAllSlip39Shares([...shares, other]), { ok: false, reason: "mismatch", field: "identifier", share: shares.length });
  assert.deepEqual(checkAllSlip39Shares([...shares, shares[2]]), { ok: false, reason: "duplicate-member", group: shares[2].groupIndex, member: shares[2].memberIndex, share: shares.length });
  assert.equal(checkAllSlip39Shares([]).reason, "no-shares");
  // Vector 13: two shares whose digest fails, and vector 16: a group short of its threshold.
  assert.equal(checkAllSlip39Shares(parseAll(vectors[12][1]).shares).reason, "digest");
  assert.equal(checkAllSlip39Shares(parseAll(vectors[15][1]).shares).reason, "too-few-members");
  assert.equal(checkAllSlip39Shares(parseAll(vectors[13][1]).shares).reason, "too-few-groups");
});

