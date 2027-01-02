// SLIP-39 share making (src/js/slip39.js): splitting a master secret into
// shares, and Make shares from dice, where the user's rolls are the only
// source of randomness.
//
// Security contract: a split draws every random value from the byte source
// it is given, in the order the specification's GenerateShares draws them
// (identifier, then each split's random shares and R, group level first), and
// nothing else; with the same bytes it gives exactly the shares the reference
// implementation gives. From dice, the master secret is the first 16 or 32
// bytes of SHA-256 of the roll digits (the Key Station's hashed rolls) and
// every splitting value is read from HKDF-SHA256 keyed with SHA-256 of
// "EntropyLab SLIP-39 stream" and the roll digits, never with that hash (at
// 256 bits the master secret is the whole hash, and a stream keyed with it
// would hand a threshold of shares an offline passphrase test), so the page
// invents nothing. The stream is bound to the settings (and, for a re-split,
// to the set replaced), so the same rolls never give two sets that share a
// random value. Fewer rolls than the secret needs (50 for 128 bits, 100 for
// 256), a character that is not a die face, an impossible threshold or
// count, a passphrase that is not printable ASCII, a one-share backup made
// again as one share, and a re-split that draws the old identifier are
// refused with no shares.
//
// Expected values come from python-shamir-mnemonic v0.3.0 (the SLIP-0039
// reference implementation): the fixture's 19 sets with their recorded
// draws, and 5 dice sets whose SHA-256 and HKDF ran in Python's standard
// library (scripts/slip39-reference.py); and from node:crypto for the hash
// and HKDF. The shares made here also combine through the official-vector
// tested combine.
// Run with: npm test
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash, createHmac, hkdfSync } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { checkAllSlip39Shares, combineSlip39, parseSlip39Share, recoverSlip39, slip39DiceRollsNeeded, slip39RandomValues, slip39ResplitFromDice, slip39ResplitRollsNeeded, slip39ShareDigest, slip39SharesFromDice, splitSlip39, testSlip39Randomness, wipeSlip39 } from "../src/js/slip39.js";
import { slip39Wordlist } from "../src/js/slip39-wordlist.js";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const fixture = JSON.parse(readFileSync(join(root, "test/fixtures/slip39/reference-sets.json"), "utf8"));
const vectors = JSON.parse(readFileSync(join(root, "test/fixtures/slip39/vectors.json"), "utf8"));
const hex = (bytes) => Buffer.from(bytes).toString("hex");
const ascii = (text) => new TextEncoder().encode(text);
const parse = (mnemonics) => mnemonics.map((mnemonic) => {
  const parsed = parseSlip39Share(mnemonic);
  assert.equal(parsed.ok, true, parsed.reason);
  return parsed.share;
});
// The reference's recorded draws, handed out in order; a request of another
// size than the next recorded draw fails the test.
const recorded = (draws) => {
  let next = 0;
  const source = (n) => {
    const draw = draws[next++];
    assert.ok(draw, "no draw left");
    assert.equal(n, draw.hex.length / 2, `draw ${next - 1} (${draw.kind}) size`);
    return Uint8Array.from(Buffer.from(draw.hex, "hex"));
  };
  source.used = () => next;
  return source;
};

for (const entry of fixture.sets) {
  test(`split reproduces the reference's shares from its own draws: ${entry.name}`, () => {
    const randomBytes = recorded(entry.draws);
    const result = splitSlip39(Buffer.from(entry.masterSecret, "hex"), {
      groupThreshold: entry.groupThreshold,
      groups: entry.groups,
      passphrase: ascii(entry.passphrase),
      iterationExponent: entry.iterationExponent,
      extendable: entry.extendable,
      randomBytes,
    });
    assert.equal(result.ok, true, result.reason);
    assert.equal(randomBytes.used(), entry.draws.length, "every draw used, none extra");
    assert.equal(result.identifier, entry.identifier);
    assert.deepEqual(result.groups, entry.mnemonics);
  });
}

for (const entry of fixture.dice) {
  test(`dice give the reference's shares end to end: ${entry.name}`, () => {
    const [threshold, count] = entry.groups[0];
    // The pool is SHA-256 of the roll digits, as node:crypto computes it.
    assert.equal(createHash("sha256").update(entry.rolls).digest("hex"), entry.pool);
    const result = slip39SharesFromDice(entry.rolls, { bytes: entry.masterSecret.length / 2, threshold, count, passphrase: ascii(entry.passphrase) });
    assert.equal(result.ok, true, result.reason);
    assert.equal(hex(result.masterSecret), entry.masterSecret);
    assert.equal(result.identifier, entry.identifier);
    assert.deepEqual(result.shares, entry.mnemonics[0]);
  });
}

// The info a make stream is bound to: the label, then the secret's length,
// the threshold and the count (a byte each), then SHA-256 of the passphrase.
const makeInfo = (bytes, threshold, count, passphrase) => Buffer.concat([Buffer.from("EntropyLab SLIP-39 shares"), Buffer.from([bytes, threshold, count]), createHash("sha256").update(passphrase).digest()]);

test("the splitting bytes are HKDF-SHA256 of the stream key, SHA-256 of the label and rolls, bound to the settings, as node:crypto derives them", () => {
  for (const entry of fixture.dice) {
    const [threshold, count] = entry.groups[0];
    const length = entry.draws.reduce((sum, draw) => sum + draw.hex.length / 2, 0);
    const info = makeInfo(entry.masterSecret.length / 2, threshold, count, entry.passphrase);
    // The stream key is SHA-256 of the label followed by the roll digits, as
    // node:crypto computes it from the fixture's rolls.
    const streamKey = createHash("sha256").update("EntropyLab SLIP-39 stream").update(entry.rolls).digest();
    assert.equal(streamKey.toString("hex"), entry.streamKey, entry.name);
    const stream = Buffer.from(hkdfSync("sha256", streamKey, Buffer.alloc(0), info, length));
    assert.equal(entry.draws.map((draw) => draw.hex).join(""), stream.toString("hex"), entry.name);
  }
});

test("a threshold of 256-bit dice shares gives no passphrase test", () => {
  // A threshold of shares gives the master secret to whoever guesses the
  // passphrase. The splitting stream must not be keyed with anything that
  // secret reveals: at 256 bits the secret is the whole roll hash. Keyed
  // with the master secret, or with the roll hash, the stream must not
  // reproduce the set's first draw, the two bytes every share prints as its
  // identifier; if it did, a wrong passphrase could be told from the right
  // one offline.
  for (const entry of fixture.dice) {
    const [threshold, count] = entry.groups[0];
    const bytes = entry.masterSecret.length / 2;
    const info = makeInfo(bytes, threshold, count, entry.passphrase);
    const first = entry.draws[0].hex;
    for (const key of [Buffer.from(entry.masterSecret, "hex"), Buffer.from(entry.pool, "hex")]) {
      const stream = Buffer.from(hkdfSync("sha256", key, Buffer.alloc(0), info, first.length / 2));
      assert.notEqual(stream.toString("hex"), first, `${entry.name}: a stream the secret rebuilds`);
      if (bytes === 32) assert.notEqual(((stream[0] << 8) | stream[1]) & 0x7fff, entry.identifier, entry.name);
    }
  }
});

test("shares from dice combine back, from any threshold subset", () => {
  const entry = fixture.dice.find((d) => d.name === "dice 5-of-7, 128-bit, extra rolls");
  const made = slip39SharesFromDice(entry.rolls, { bytes: 16, threshold: 5, count: 7 });
  const shares = parse(made.shares);
  const subsets = [];
  const pick = (start, chosen) => {
    if (chosen.length === 5) return subsets.push(chosen);
    for (let i = start; i < 7; i++) pick(i + 1, [...chosen, shares[i]]);
  };
  pick(0, []);
  assert.equal(subsets.length, 21);
  const ems = new Set(subsets.map((subset) => hex(recoverSlip39(subset).ems)));
  assert.equal(ems.size, 1);
  const combined = combineSlip39(subsets[20]);
  assert.equal(hex(combined.masterSecret), entry.masterSecret);
});

test("the same rolls always give the same shares; one more roll changes everything", () => {
  const entry = fixture.dice.find((d) => d.name === "dice 2-of-3, 128-bit");
  const again = slip39SharesFromDice(entry.rolls, { bytes: 16, threshold: 2, count: 3 });
  assert.deepEqual(again.shares, entry.mnemonics[0]);
  const more = slip39SharesFromDice(`${entry.rolls}1`, { bytes: 16, threshold: 2, count: 3 });
  assert.notEqual(hex(more.masterSecret), entry.masterSecret);
  assert.ok(more.shares.every((share, i) => share !== entry.mnemonics[0][i]));
});

test("dice: too few rolls, or anything but die faces, is refused with no shares", () => {
  const fifty = "1234561234".repeat(5);
  assert.deepEqual(slip39SharesFromDice(fifty.slice(1), { bytes: 16, threshold: 2, count: 3 }), { ok: false, reason: "too-few-rolls", have: 49, need: 50 });
  assert.equal(slip39SharesFromDice(fifty, { bytes: 16, threshold: 2, count: 3 }).ok, true);
  assert.deepEqual(slip39SharesFromDice(fifty + fifty.slice(1), { bytes: 32, threshold: 2, count: 3 }), { ok: false, reason: "too-few-rolls", have: 99, need: 100 });
  // Spaces and line breaks between rolls are allowed; other characters are not.
  assert.equal(slip39SharesFromDice(fifty.split("").join(" "), { bytes: 16, threshold: 2, count: 3 }).ok, true);
  for (const bad of [`${fifty}0`, `${fifty}7`, `${fifty}a`, `${fifty},`]) {
    const result = slip39SharesFromDice(bad, { bytes: 16, threshold: 2, count: 3 });
    assert.equal(result.reason, "not-dice", bad.slice(-1));
    assert.equal(result.position, 51);
    assert.equal(result.shares, undefined);
  }
  assert.equal(slip39SharesFromDice(fifty, { bytes: 24, threshold: 2, count: 3 }).reason, "length");
});

test("impossible splits are refused with no shares", () => {
  const ms = new Uint8Array(16).fill(7);
  const bytes = (n) => new Uint8Array(n).fill(1);
  const cases = [
    [{ groups: [[3, 2]] }, "threshold"],
    [{ groups: [[0, 2]] }, "threshold"],
    [{ groups: [[1, 3]] }, "threshold-one"],
    [{ groups: [[2, 17]] }, "count"],
    [{ groupThreshold: 2, groups: [[2, 3]] }, "group-threshold"],
    [{ groups: Array.from({ length: 17 }, () => [1, 1]) }, "count"],
    [{ groups: [[2, 3]], passphrase: new TextEncoder().encode("café") }, "passphrase"],
    [{ groups: [[2, 3]], iterationExponent: 16 }, "iteration-exponent"],
  ];
  for (const [options, reason] of cases) {
    const result = splitSlip39(ms, { randomBytes: bytes, ...options });
    assert.equal(result.ok, false, JSON.stringify(options));
    assert.equal(result.reason, reason, JSON.stringify(options));
    assert.equal(result.groups, undefined);
  }
  for (const length of [15, 17, 66]) assert.equal(splitSlip39(new Uint8Array(length), { groups: [[2, 3]], randomBytes: bytes }).reason, "length", String(length));
});

function wipedDuring(run) {
  const counts = new Map();
  const uint8Fill = Uint8Array.prototype.fill;
  const arrayFill = Object.getOwnPropertyDescriptor(Array.prototype, "fill");
  const record = (key) => counts.set(key, (counts.get(key) ?? 0) + 1);
  Uint8Array.prototype.fill = function (value, ...range) {
    if (value === 0 && range.length === 0) record(hex(this));
    return uint8Fill.apply(this, [value, ...range]);
  };
  Array.prototype.fill = function (value, ...range) {
    if (value === 0 && range.length === 0) record(JSON.stringify(this));
    return arrayFill.value.apply(this, [value, ...range]);
  };
  let result, error;
  try {
    result = run();
  } catch (caught) {
    error = caught;
  } finally {
    delete Uint8Array.prototype.fill;
    Object.defineProperty(Array.prototype, "fill", arrayFill);
  }
  return { result, error, count: (key) => counts.get(key) ?? 0 };
}

test("a malformed split is refused before a byte is drawn", () => {
  const randomBytes = () => assert.fail("the byte source was called");
  const secret = new Uint8Array(16);
  const cases = [
    [secret, { groups: undefined }, "count"],
    [secret, { groups: null }, "count"],
    [secret, { groups: "2-of-3" }, "count"],
    [secret, { groups: { length: 1 } }, "count"],
    [secret, { groups: [] }, "count"],
    [secret, { groups: [[1, 0]] }, "count"],
    [secret, { groups: [[1, 1.5]] }, "count"],
    [secret, { groups: [[2, 2.5]] }, "count"],
    [secret, { groups: [[1, "2"]] }, "count"],
    [secret, { groupThreshold: 0, groups: [[2, 3], [2, 3]] }, "group-threshold"],
    [secret, { groupThreshold: -1, groups: [[2, 3], [2, 3]] }, "group-threshold"],
    [secret, { groupThreshold: 1.5, groups: [[2, 3], [2, 3]] }, "group-threshold"],
    [secret, { groupThreshold: "1", groups: [[2, 3], [2, 3]] }, "group-threshold"],
    [secret, { groupThreshold: null, groups: [[2, 3], [2, 3]] }, "group-threshold"],
    [secret, { groups: [[1.5, 3]] }, "threshold"],
    [secret, { groups: [["2", 3]] }, "threshold"],
    [secret, { groups: [[-1, 3]] }, "threshold"],
    [undefined, { groups: [[2, 3]] }, "length"],
    [null, { groups: [[2, 3]] }, "length"],
    [new Uint8Array(0), { groups: [[2, 3]] }, "length"],
    [new Uint8Array(14), { groups: [[2, 3]] }, "length"],
    [secret, { groups: [[2, 3]], iterationExponent: -1 }, "iteration-exponent"],
    [secret, { groups: [[2, 3]], iterationExponent: 1.5 }, "iteration-exponent"],
    [secret, { groups: [[2, 3]], iterationExponent: NaN }, "iteration-exponent"],
    [secret, { groups: [[2, 3]], iterationExponent: "1" }, "iteration-exponent"],
  ];
  for (const [masterSecret, options, reason] of cases) {
    assert.deepEqual(splitSlip39(masterSecret, { randomBytes, ...options }), { ok: false, reason });
  }
});

test("a byte source that gives something else than the bytes asked for is refused", () => {
  const secret = new Uint8Array(16);
  const badSources = [
    (n) => new Uint8Array(n - 1),
    (n) => new Uint8Array(n + 1),
    (n) => Array.from({ length: n }, () => 0),
    () => undefined,
  ];
  for (const badSource of badSources) {
    assert.throws(() => splitSlip39(secret, { groups: [[2, 3]], randomBytes: badSource }), /wrong number of bytes/);
    let calls = 0;
    const randomBytes = (n) => {
      calls += 1;
      return calls === 1 ? new Uint8Array(n) : badSource(n);
    };
    assert.throws(() => splitSlip39(secret, { groups: [[2, 3]], randomBytes }), /wrong number of bytes/);
    assert.equal(calls, 2);
  }
  assert.throws(() => splitSlip39(secret, { groups: [[2, 3]] }), /needs a byte source/);
});

test("the largest split the format allows", () => {
  const randomBytes = (n) => new Uint8Array(n).fill(1);
  const secret = Uint8Array.from({ length: 16 }, (_, i) => i + 1);
  const result = splitSlip39(secret, {
    groupThreshold: 2,
    groups: Array.from({ length: 16 }, () => [1, 1]),
    randomBytes,
  });
  assert.equal(result.ok, true, result.reason);
  assert.equal(result.groups.length, 16);
  const combined = combineSlip39(parse([result.groups[0][0], result.groups[15][0]]));
  assert.equal(combined.ok, true, combined.reason);
  assert.deepEqual(combined.masterSecret, secret);

  const longSecret = Uint8Array.from({ length: 64 }, (_, i) => i);
  const longSplit = splitSlip39(longSecret, { groups: [[2, 3]], randomBytes });
  assert.equal(longSplit.ok, true, longSplit.reason);
  for (const [a, b] of [[0, 1], [0, 2], [1, 2]]) {
    const pair = combineSlip39(parse([longSplit.groups[0][a], longSplit.groups[0][b]]));
    assert.equal(pair.ok, true, pair.reason);
    assert.deepEqual(pair.masterSecret, longSecret);
  }

  assert.throws(() => splitSlip39(secret, {
    groups: [[2, 3]],
    iterationExponent: 15,
    randomBytes: () => { throw new Error("reached"); },
  }), /reached/);
  assert.deepEqual(splitSlip39(secret, {
    groups: [[2, 3]],
    iterationExponent: 16,
    randomBytes: () => assert.fail("the byte source was called"),
  }), { ok: false, reason: "iteration-exponent" });
});

test("a split is in the original format unless asked", () => {
  const source = () => {
    let next = 0;
    return (n) => Uint8Array.from({ length: n }, () => next++);
  };
  const secret = new Uint8Array(16).fill(7);
  const implicit = splitSlip39(secret, { groups: [[2, 3]], randomBytes: source() });
  const explicit = splitSlip39(secret, { groups: [[2, 3]], extendable: false, randomBytes: source() });
  const extended = splitSlip39(secret, { groups: [[2, 3]], extendable: true, randomBytes: source() });
  assert.equal(implicit.ok, true, implicit.reason);
  assert.equal(explicit.ok, true, explicit.reason);
  assert.equal(extended.ok, true, extended.reason);
  assert.deepEqual(implicit.groups, explicit.groups);
  for (const mnemonic of implicit.groups[0]) {
    const parsed = parseSlip39Share(mnemonic);
    assert.equal(parsed.ok, true, parsed.reason);
    assert.equal(parsed.share.extendable, false);
    assert.equal(parsed.share.iterationExponent, 1);
  }
  for (const mnemonic of extended.groups[0]) {
    const parsed = parseSlip39Share(mnemonic);
    assert.equal(parsed.ok, true, parsed.reason);
    assert.equal(parsed.share.extendable, true);
  }
});

test("combining gives the wallet and the set's shape, nothing the shares hid", () => {
  const result = splitSlip39(new Uint8Array(16).fill(9), {
    groups: [[2, 3]],
    randomBytes: (n) => new Uint8Array(n).fill(2),
  });
  assert.equal(result.ok, true, result.reason);
  const combined = combineSlip39(parse(result.groups[0].slice(0, 2)));
  assert.deepEqual(Object.keys(combined).sort(), [
    "extendable",
    "groupCount",
    "groupThreshold",
    "groups",
    "identifier",
    "iterationExponent",
    "length",
    "masterSecret",
    "ok",
  ]);
});

// Every Uint8Array, Uint16Array and Uint32Array made during run(), by
// constructor, of(), from() or slice().
// Views of WebAssembly memory (64 KiB or more) are left out. Arrays of at
// most 5 elements are listed apart, as small: they hold the public set
// header, labels and HKDF counters, and the copies of a very short
// passphrase.
// Not seen: plain number lists, text, arrays from map() or filter(), which
// this code never uses on typed arrays, and subarray() views, which share the
// memory of an array that is seen.
function arraysMadeDuring(run) {
  const made = [];
  const small = [];
  const note = (array) => {
    if (array.length > 5 && array.buffer.byteLength < 65_536) made.push(array);
    if (array.length > 0 && array.length <= 5 && array.buffer.byteLength < 65_536) small.push(array);
    return array;
  };
  const originals = [];
  for (const name of ["Uint8Array", "Uint16Array", "Uint32Array"]) {
    const Real = globalThis[name];
    const slice = Real.prototype.slice;
    const Observed = new Proxy(Real, {
      construct: (target, args, newTarget) => note(Reflect.construct(target, args, newTarget === Observed ? target : newTarget)),
      get: (target, key) => (key === "from" ? (...args) => note(Real.from(...args)) : Reflect.get(target, key)),
    });
    originals.push([name, Real]);
    Real.prototype.slice = function (...args) { return note(slice.apply(this, args)); };
    globalThis[name] = Observed;
  }
  let result, error;
  try { result = run(); } catch (caught) { error = caught; } finally {
    for (const [name, Real] of originals) {
      globalThis[name] = Real;
      delete Real.prototype.slice;
    }
  }
  return { result, error, made, small, left: (...kept) => made.filter((array) => !kept.includes(array) && array.some((value) => value !== 0)) };
}

test("no typed array the SLIP-39 code makes keeps a secret, on success or refusal", () => {
  const setNamed = (name) => fixture.sets.find((candidate) => candidate.name === name);
  const rows = [];
  const masterSecret = Uint8Array.from({ length: 16 }, (_, i) => i * 11 + 3);
  const passphrase = ascii("TREZOR");
  let counter = 0;
  const draws = [];
  // The draws are the byte source's own arrays.
  const randomBytes = (n) => {
    const bytes = Uint8Array.from({ length: n }, () => (counter++ * 37 + 11) % 256);
    draws.push(bytes);
    return bytes;
  };
  rows.push(
    ["split 4-of-6", () => splitSlip39(masterSecret, { groups: [[4, 6]], passphrase, randomBytes }), { ok: true }, () => draws],
    ["split groups", () => splitSlip39(masterSecret, { groupThreshold: 2, groups: [[1, 1], [2, 3], [3, 5]], randomBytes }), { ok: true }, () => draws],
  );

  for (const name of [
    "2-of-3, 128-bit, passphrase",
    "5-of-8, 128-bit, not extendable",
    "3 of 4 groups, 256-bit",
  ]) {
    const set = fixture.sets.find((candidate) => candidate.name === name);
    const mnemonics = set.groups
      .slice(0, set.groupThreshold)
      .flatMap(([threshold], index) => set.mnemonics[index].slice(0, threshold));
    const shares = parse(mnemonics);
    const all = parse(set.mnemonics.flat());
    const badDigest = parse(mnemonics);
    badDigest[badDigest.length - 1].value[3] ^= 1;
    rows.push(
      [`${name}: recover`, () => recoverSlip39(shares), { ok: true }, (result) => [result.ems]],
      [
        `${name}: random values`,
        () => slip39RandomValues(shares),
        { ok: true },
        (result) => [result.ems, ...result.values.map((value) => value.bytes)],
      ],
      [`${name}: combine`, () => combineSlip39(shares), { ok: true }, (result) => [result.masterSecret]],
      [
        `${name}: iteration exponent refusal`,
        () => combineSlip39(shares, new Uint8Array(0), { maxIterationExponent: -1 }),
        { ok: false, reason: "iteration-exponent" },
        () => [],
      ],
      [`${name}: recover digest refusal`, () => recoverSlip39(badDigest), { ok: false, reason: "digest" }, () => []],
      [`${name}: random values digest refusal`, () => slip39RandomValues(badDigest), { ok: false, reason: "digest" }, () => []],
      [`${name}: combine digest refusal`, () => combineSlip39(badDigest), { ok: false, reason: "digest" }, () => []],
      [`${name}: check all`, () => checkAllSlip39Shares(all), { ok: true }, () => []],
      [`${name}: check all digest refusal`, () => checkAllSlip39Shares(badDigest), { ok: false, reason: "digest" }, () => []],
      [
        `${name}: random values wiped by the caller`,
        () => {
          const result = slip39RandomValues(shares);
          wipeSlip39(result);
          return result;
        },
        { ok: true },
        () => [],
      ],
      [
        `${name}: combined and wiped by the caller`,
        () => {
          const result = combineSlip39(shares);
          wipeSlip39(result);
          return result;
        },
        { ok: true },
        () => [],
      ],
      [
        `${name}: share digest`,
        () => ({ ok: true, digest: slip39ShareDigest(shares[0]) }),
        { ok: true },
        (result) => [result.digest],
      ],
    );
  }

  const stray = parse(setNamed("2-of-3, 128-bit, passphrase").mnemonics.flat());
  stray[stray.length - 1].value[3] ^= 1;
  const first = parse(setNamed("run 1").mnemonics[0].slice(0, 3));
  const second = parse(setNamed("run 2").mnemonics[0].slice(0, 3));
  rows.push(
    [
      "a spare share with one byte changed",
      () => checkAllSlip39Shares(stray),
      { ok: false, reason: "stray-share" },
      () => [],
    ],
    [
      "the randomness test",
      () => testSlip39Randomness(first, second),
      { ok: true },
      () => [],
    ],
  );

  for (const entry of fixture.dice) {
    const options = {
      bytes: entry.masterSecret.length / 2,
      threshold: entry.groups[0][0],
      count: entry.groups[0][1],
      passphrase: ascii(entry.passphrase),
    };
    rows.push([
      `${entry.name}: shares from dice`,
      () => slip39SharesFromDice(entry.rolls, options),
      { ok: true },
      (result) => [result.masterSecret],
    ]);
  }
  rows.push(
    [
      "dice threshold refusal",
      () => slip39SharesFromDice(fixture.dice[0].rolls, { bytes: 16, threshold: 20, count: 3 }),
      { ok: false, reason: "threshold" },
      () => [],
    ],
    [
      "dice passphrase refusal",
      () => slip39SharesFromDice(fixture.dice[0].rolls, { bytes: 16, threshold: 2, count: 3, passphrase: Uint8Array.of(7) }),
      { ok: false, reason: "passphrase" },
      () => [],
    ],
  );

  for (const entry of fixture.resplit) {
    const shares = parse(entry.old);
    rows.push([
      `${entry.name}: resplit`,
      () => slip39ResplitFromDice(shares, entry.rolls, {
        threshold: entry.groups[0][0],
        count: entry.groups[0][1],
      }),
      { ok: true },
      () => [],
    ]);
  }

  const refused = fixture.resplitRefused[0];
  const oldShares = parse(refused.old);
  rows.push(
    [
      "resplit same-identifier refusal",
      () => slip39ResplitFromDice(oldShares, refused.rolls, { threshold: 2, count: 3 }),
      { ok: false, reason: "same-identifier" },
      () => [],
    ],
    [
      "resplit too-few-rolls refusal",
      () => slip39ResplitFromDice(oldShares, "12341234", { threshold: 2, count: 3 }),
      { ok: false, reason: "too-few-rolls" },
      () => [],
    ],
    [
      "dice too-few-rolls refusal",
      () => slip39SharesFromDice("12341234", { bytes: 16, threshold: 2, count: 3 }),
      { ok: false, reason: "too-few-rolls" },
      () => [],
    ],
    [
      "dice not-dice refusal",
      () => slip39SharesFromDice("12341234x", { bytes: 16, threshold: 2, count: 3 }),
      { ok: false, reason: "not-dice" },
      () => [],
    ],
  );

  for (const [label, run, expectation, kept] of rows) {
    const { result, error, made, left } = arraysMadeDuring(run);
    assert.ifError(error, label);
    assert.equal(result.ok, expectation.ok, label);
    if (!expectation.ok) assert.equal(result.reason, expectation.reason, label);
    assert.ok(made.length > 0, label);
    assert.equal(left(...kept(result)).length, 0, label);
  }
});

test("a passphrase of three bytes stays in no array, however small", () => {
  const passphrase = ascii("abc");
  const masterSecret = Uint8Array.from({ length: 16 }, (_, i) => i * 11 + 3);
  const shares = parse(
    fixture.sets.find((set) => set.name === "2-of-3, 128-bit, passphrase")
      .mnemonics[0].slice(0, 2),
  );
  const randomBytes = (n) => new Uint8Array(n).fill(0x5a);
  const entry = fixture.dice[0];

  for (const [label, run] of [
    ["split", () => splitSlip39(masterSecret, {
      groups: [[2, 3]], passphrase, randomBytes,
    })],
    ["combine", () => combineSlip39(shares, passphrase)],
    ["shares from dice", () => slip39SharesFromDice(entry.rolls, {
      bytes: entry.masterSecret.length / 2,
      threshold: entry.groups[0][0],
      count: entry.groups[0][1],
      passphrase,
    })],
  ]) {
    const { result, error, made, small } = arraysMadeDuring(run);
    assert.ifError(error, label);
    assert.equal(result.ok, true, label);
    assert.ok(
      small.some((array) => array.length === 4),
      label + ": the round number and the passphrase were recorded",
    );
    for (const array of [...made, ...small]) {
      const bytes = new Uint8Array(array.buffer, array.byteOffset, array.byteLength);
      assert.ok(!hex(bytes).includes("616263"), label);
    }
  }
  assert.equal(hex(passphrase), "616263");
});

test("no rolls at all is zero rolls", () => {
  for (const rolls of [null, undefined]) {
    assert.deepEqual(slip39SharesFromDice(rolls, { bytes: 16, threshold: 2, count: 3 }), {
      ok: false,
      reason: "too-few-rolls",
      have: 0,
      need: 50,
    });
  }
});

test("a split wipes what it computed", () => {
  const masterSecret = Uint8Array.from({ length: 16 }, (_, i) => i * 11 + 3);
  const passphrase = ascii("TREZOR");
  const draws = [];
  let counter = 0;
  const randomBytes = (n) => {
    const draw = Uint8Array.from({ length: n }, () => (counter++ * 37 + 11) % 256);
    draws.push(draw);
    return draw;
  };
  const wipes = wipedDuring(() => splitSlip39(masterSecret, { groups: [[4, 6]], passphrase, randomBytes }));
  assert.ifError(wipes.error);
  const result = wipes.result;
  assert.equal(result.ok, true, result.reason);
  assert.deepEqual(draws.map((draw) => draw.length), [2, 16, 16, 12]);

  const recovered = recoverSlip39(parse(result.groups[0].slice(0, 4)));
  assert.equal(recovered.ok, true, recovered.reason);
  const ems = recovered.ems;
  for (let round = 0; round < 4; round++) {
    const password = Uint8Array.from([round, ...passphrase]);
    assert.ok(wipes.count(hex(password)) >= 1, `round ${round} password`);
  }
  const salt = Uint8Array.from([
    ...ascii("shamir"),
    result.identifier >>> 8,
    result.identifier & 0xff,
    ...masterSecret.subarray(masterSecret.length / 2),
  ]);
  assert.ok(wipes.count(hex(salt)) >= 1, "round 0 salt");
  for (const half of [ems.subarray(0, ems.length / 2), ems.subarray(ems.length / 2)]) {
    assert.ok(wipes.count(hex(half)) >= 1, "encrypted master secret half");
  }
  assert.ok(wipes.count(hex(ems)) >= 2, "encrypted master secret");
  const r = draws[draws.length - 1];
  assert.ok(wipes.count(hex(r)) >= 1, "R");
  const check = createHmac("sha256", r).update(ems).digest();
  assert.ok(wipes.count(hex(check)) >= 1, "digest share check");
  const digestShare = Uint8Array.from([...check.subarray(0, 4), ...r]);
  assert.ok(wipes.count(hex(digestShare)) >= 1, "digest share");

  const values = result.groups[0].map((mnemonic) => {
    const parsed = parseSlip39Share(mnemonic);
    assert.equal(parsed.ok, true, parsed.reason);
    return hex(parsed.share.value);
  });
  assert.equal(values[0], hex(draws[1]));
  assert.equal(values[1], hex(draws[2]));
  for (const [index, value] of values.entries()) {
    assert.ok(wipes.count(value) >= (index < 2 ? 2 : 1), `share ${index} value`);
  }
  for (const mnemonic of result.groups[0]) {
    const indices = mnemonic.split(" ").map((word) => slip39Wordlist.indexOf(word));
    assert.ok(wipes.count(JSON.stringify(indices)) >= 1, "share word indexes");
  }
});

test("combining wipes the encrypted secret", () => {
  const split = splitSlip39(new Uint8Array(16).fill(5), {
    groups: [[2, 3]],
    iterationExponent: 1,
    randomBytes: (n) => new Uint8Array(n).fill(4),
  });
  assert.equal(split.ok, true, split.reason);
  const recovered = recoverSlip39(parse(split.groups[0].slice(0, 2)));
  assert.equal(recovered.ok, true, recovered.reason);
  const emsHex = hex(recovered.ems);
  const shares = parse(split.groups[0].slice(0, 2));

  const normal = wipedDuring(() => combineSlip39(shares));
  assert.ifError(normal.error);
  assert.equal(normal.result.ok, true, normal.result.reason);
  // recover() wipes one copy of these bytes; combineSlip39 must wipe the second.
  assert.ok(normal.count(emsHex) >= 2);

  const refused = wipedDuring(() => combineSlip39(shares, new Uint8Array(0), { maxIterationExponent: 0 }));
  assert.ifError(refused.error);
  assert.equal(refused.result.ok, false);
  assert.equal(refused.result.reason, "iteration-exponent");
  // recover() wipes one copy on this path too; combineSlip39 must wipe the second.
  assert.ok(refused.count(emsHex) >= 2);
});

test("refused rolls are wiped", () => {
  const options = { bytes: 16, threshold: 2, count: 3 };
  const invalid = wipedDuring(() => slip39SharesFromDice("1234x", options));
  assert.ifError(invalid.error);
  assert.equal(invalid.result.reason, "not-dice");
  assert.ok(invalid.count("3132333400") >= 1);

  const short = wipedDuring(() => slip39SharesFromDice("1234", options));
  assert.ifError(short.error);
  assert.equal(short.result.reason, "too-few-rolls");
  assert.ok(short.count("31323334") >= 1);
});

test("Make wipes its stream", () => {
  const entry = fixture.dice[0];
  const [threshold, count] = entry.groups[0];
  const wipes = wipedDuring(() => slip39SharesFromDice(entry.rolls, {
    bytes: entry.masterSecret.length / 2,
    threshold,
    count,
    passphrase: ascii(entry.passphrase),
  }));
  assert.ifError(wipes.error);
  assert.equal(wipes.result.ok, true, wipes.result.reason);
  const stream = entry.draws.map((draw) => draw.hex).join("");
  assert.ok(wipes.count(stream) >= 1);
});

test("Make wipes the roll digits, their hash, the stream key and the settings the stream is bound to", () => {
  for (const entry of fixture.dice) {
    const [threshold, count] = entry.groups[0];
    const bytes = entry.masterSecret.length / 2;
    const passphrase = ascii(entry.passphrase);
    const passphraseDigest = createHash("sha256").update(passphrase).digest();
    const info = Buffer.concat([
      Buffer.from("EntropyLab SLIP-39 shares"),
      Buffer.from([bytes, threshold, count]),
      passphraseDigest,
    ]);
    const wipes = wipedDuring(() => slip39SharesFromDice(entry.rolls, {
      bytes,
      threshold,
      count,
      passphrase,
    }));
    assert.equal(wipes.error, undefined, `${entry.name}: Make error`);
    assert.equal(wipes.result?.ok, true, `${entry.name}: Make result.ok`);
    assert.ok(wipes.count(hex(ascii(entry.rolls))) >= 1, `${entry.name}: roll digits wipe`);
    assert.ok(wipes.count(hex(ascii("EntropyLab SLIP-39 stream" + entry.rolls))) >= 1, `${entry.name}: stream key input wipe`);
    assert.ok(wipes.count(entry.pool) >= 1, `${entry.name}: pool wipe`);
    assert.ok(wipes.count(entry.streamKey) >= 1, `${entry.name}: stream key wipe`);
    assert.ok(wipes.count(hex(passphraseDigest)) >= 1, `${entry.name}: passphrase SHA-256 wipe`);
    assert.ok(wipes.count(hex(info)) >= 1, `${entry.name}: stream info wipe`);
  }
});

// ── Replace these shares: a re-split of the same encrypted master secret ──

test("rolls needed follow the Key Station's table: 50, 62, 75, 87 and 100 for 16 to 32 bytes", () => {
  // app.js hodlSeedLengths: hashRolls for 128, 160, 192, 224 and 256 bits.
  assert.deepEqual([16, 20, 24, 28, 32].map(slip39DiceRollsNeeded), [50, 62, 75, 87, 100]);
});

for (const entry of fixture.resplit) {
  test(`re-split gives the reference's new shares from the same rolls: ${entry.name}`, () => {
    const [threshold, count] = entry.groups[0];
    const result = slip39ResplitFromDice(parse(entry.old), entry.rolls, { threshold, count });
    assert.equal(result.ok, true, result.reason);
    assert.equal(result.identifier, entry.identifier);
    assert.equal(result.keptIdentifier, entry.keptIdentifier);
    assert.deepEqual(result.shares, entry.mnemonics);
    // The same encrypted master secret, so every passphrase opens the same wallet as before.
    assert.equal(hex(recoverSlip39(parse(entry.mnemonics.slice(-threshold))).ems), hex(recoverSlip39(parse(entry.old)).ems));
  });
}

test("the new shares restore the original wallet with its passphrase, and another passphrase's wallet too", () => {
  const entry = fixture.resplit.find((r) => r.name.startsWith("re-split 2-of-3 (extendable, passphrase)"));
  const base = fixture.sets.find((set) => set.name === entry.base);
  const fresh = parse(entry.mnemonics.slice(1, 4));
  assert.equal(hex(combineSlip39(fresh, ascii(base.passphrase)).masterSecret), base.masterSecret);
  assert.equal(hex(combineSlip39(fresh, ascii("another passphrase")).masterSecret), hex(combineSlip39(parse(entry.old), ascii("another passphrase")).masterSecret));
});

test("an old share never combines with the new ones", () => {
  // Every fixture re-split changes the identifier or the shape, so these
  // mixes are refused by the group checks before any digest is computed; the
  // next test covers the case only the digest refuses.
  for (const entry of fixture.resplit) {
    const [threshold] = entry.groups[0];
    const mixed = parse([entry.old[0], ...entry.mnemonics.slice(0, threshold - 1)]);
    assert.equal(recoverSlip39(mixed).ok, false, entry.name);
  }
});

test("Replace a 2-of-3 by a 2-of-3 in the original format: an old card and a new one are refused by the digest alone", () => {
  // The case a half-destroyed set leaves: the original format keeps the
  // identifier, and the same threshold and count keep the shape, so one old
  // card and one new card pass every group check. Only the 4-byte digest
  // tells the two sets apart.
  const make = fixture.dice.find((d) => d.name === "dice 2-of-3, 128-bit").rolls;
  const replace = fixture.dice.find((d) => d.name === "dice 5-of-7, 128-bit, extra rolls").rolls;
  const original = slip39SharesFromDice(make, { bytes: 16, threshold: 2, count: 3 });
  assert.equal(original.ok, true, original.reason);
  const old = parse(original.shares);
  const replaced = slip39ResplitFromDice(old.slice(0, 2), replace, { threshold: 2, count: 3 });
  assert.equal(replaced.ok, true, replaced.reason);
  assert.equal(replaced.keptIdentifier, true);
  const fresh = parse(replaced.shares);
  for (const key of ["identifier", "extendable", "iterationExponent", "groupIndex", "groupThreshold", "groupCount", "memberThreshold"]) {
    assert.deepEqual(fresh.map((share) => share[key]), old.map((share) => share[key]), key);
  }
  // Each set on its own restores the wallet the rolls made.
  assert.equal(hex(combineSlip39(fresh.slice(1)).masterSecret), hex(original.masterSecret));
  assert.equal(hex(combineSlip39(old.slice(1)).masterSecret), hex(original.masterSecret));
  for (const a of old) for (const b of fresh) {
    const pair = `old ${a.memberIndex} with new ${b.memberIndex}`;
    for (const mixed of [[a, b], [b, a]]) {
      const result = recoverSlip39(mixed);
      assert.equal(result.ok, false, pair);
      // The same member index twice is caught before the digest; any other pair reaches it.
      if (a.memberIndex === b.memberIndex) assert.equal(result.reason, "duplicate-member", pair);
      else assert.deepEqual([result.reason, result.level], ["digest", "member"], pair);
    }
  }
  original.masterSecret.fill(0);
});

test("Replace by one share of a backup that is not extendable needs no rolls, reads none, and gives back the original card", () => {
  // One card at a non-default iteration exponent, replaced by a 2-of-3 and
  // then by one share again. Both steps keep the identifier and the
  // exponent, and a one-share split draws nothing, so the last step needs no
  // rolls and gives the first card back word for word.
  const ms = Uint8Array.from({ length: 16 }, (_, i) => 0x30 + i);
  const first = splitSlip39(ms, { groups: [[1, 1]], extendable: false, iterationExponent: 3, randomBytes: (n) => new Uint8Array(n).fill(0x2a) });
  assert.equal(first.ok, true, first.reason);
  const [card] = first.groups[0];
  const [original] = parse([card]);
  assert.equal(original.iterationExponent, 3);
  const { rolls } = fixture.dice.find((d) => d.name === "dice 2-of-3, 128-bit");
  const middle = slip39ResplitFromDice([original], rolls, { threshold: 2, count: 3 });
  assert.equal(middle.ok, true, middle.reason);
  assert.equal(middle.rolls, 50);
  for (const share of parse(middle.shares)) {
    assert.equal(share.identifier, original.identifier);
    assert.equal(share.iterationExponent, 3);
  }
  // No rolls, a character that is not a die face, or other rolls: never read.
  const other = fixture.dice.find((d) => d.name === "dice 5-of-7, 128-bit, extra rolls").rolls;
  for (const text of ["", "not dice", other]) {
    const back = slip39ResplitFromDice(parse(middle.shares.slice(1)), text, { threshold: 1, count: 1 });
    assert.equal(back.ok, true, back.reason);
    assert.equal(back.rolls, 0);
    assert.deepEqual(back.shares, [card], JSON.stringify(text));
    const [share] = parse(back.shares);
    assert.equal(share.identifier, original.identifier);
    assert.equal(share.iterationExponent, 3);
  }
  assert.equal(hex(combineSlip39(parse([card])).masterSecret), hex(ms));
  // Only that case: a threshold of 2, or an extendable backup's new
  // identifier, still needs the rolls.
  assert.deepEqual([[false, 1, 1], [false, 2, 3], [true, 1, 1]].map(([extendable, t, n]) => slip39ResplitRollsNeeded({ length: 16, extendable }, t, n)), [0, 50, 50]);
  assert.equal(slip39ResplitRollsNeeded({ length: 32, extendable: false }, 1, 1), 0);
  assert.deepEqual(slip39ResplitFromDice(parse(middle.shares.slice(1)), "", { threshold: 2, count: 2 }), { ok: false, reason: "too-few-rolls", have: 0, need: 50 });
  const extendable = fixture.sets.find((set) => set.name === "2-of-3, 128-bit, passphrase");
  assert.deepEqual(slip39ResplitFromDice(parse(extendable.mnemonics[0].slice(0, 2)), "", { threshold: 1, count: 1 }), { ok: false, reason: "too-few-rolls", have: 0, need: 50 });
});

test("re-split: too few rolls for the secret's length, a set that does not combine, or an impossible split makes nothing", () => {
  const wide = fixture.resplit.find((r) => r.name.startsWith("re-split 2-of-2 (192-bit"));
  assert.deepEqual(slip39ResplitFromDice(parse(wide.old), wide.rolls.slice(0, 74), { threshold: 2, count: 3 }), { ok: false, reason: "too-few-rolls", have: 74, need: 75 });
  const badDigest = parse(vectors[12][1]);
  const refused = slip39ResplitFromDice(badDigest, wide.rolls, { threshold: 2, count: 3 });
  assert.equal(refused.reason, "digest");
  assert.equal(refused.shares, undefined);
  assert.equal(slip39ResplitFromDice(parse(wide.old), wide.rolls, { threshold: 4, count: 3 }).reason, "threshold");
  assert.equal(slip39ResplitFromDice(parse(wide.old), `${wide.rolls}x`, { threshold: 2, count: 3 }).reason, "not-dice");
});


// ── The same rolls, used again ───────────────────────────────────────────
// Two sets share randomness when any random value of one shares a run of 8
// or more bytes with a random value of the other: searched here at every
// offset, independently of the module's randomness test.
const runOf = (x, y) => {
  let best = 0;
  for (let i = 0; i < x.length; i++) for (let j = 0; j < y.length; j++) {
    let k = 0;
    while (i + k < x.length && j + k < y.length && x[i + k] === y[j + k]) k++;
    best = Math.max(best, k);
  }
  return best;
};
const sharedRandomness = (a, b) => {
  const values = (mnemonics, threshold) => slip39RandomValues(parse(mnemonics.slice(0, threshold))).values;
  const x = values(a.shares, a.threshold), y = values(b.shares, b.threshold);
  return x.flatMap((u) => y.map((v) => runOf(u.bytes, v.bytes))).some((length) => length >= 8);
};
// The original format keeps a re-split backup's identifier, which salts its
// encryption; every other new set has its own.
const unrelated = (name, a, b, { keptIdentifier = false } = {}) => {
  assert.equal(a.ok && b.ok, true, name);
  if (keptIdentifier) assert.equal(a.identifier, b.identifier, `${name}: the kept identifier`);
  else assert.notEqual(a.identifier, b.identifier, `${name}: identifiers`);
  assert.equal(a.shares.filter((share) => b.shares.includes(share)).length, 0, `${name}: shares in common`);
  assert.equal(sharedRandomness(a, b), false, `${name}: random values in common`);
};

test("Make: the same rolls with another threshold, count or passphrase give an unrelated set", () => {
  const { rolls } = fixture.dice.find((d) => d.name === "dice 2-of-3, 128-bit");
  const make = (threshold, count, passphrase = "") => ({ ...slip39SharesFromDice(rolls, { bytes: 16, threshold, count, passphrase: ascii(passphrase) }), threshold });
  const base = make(2, 3);
  // The same rolls and settings make the same set, so the wallet and its shares can be made again.
  assert.deepEqual(make(2, 3).shares, base.shares);
  // With a threshold of 3 the first share is drawn where a threshold of 2
  // draws R: bound to the settings, the two draws are unrelated.
  unrelated("2-of-3 and 3-of-5", base, make(3, 5));
  unrelated("2-of-3 and 2-of-5", base, make(2, 5));
  unrelated("2-of-3 and 2-of-3 with a passphrase", base, make(2, 3, "another"));
  // Every one restores the same wallet: the rolls are its master secret.
  for (const other of [make(3, 5), make(2, 5)]) assert.equal(hex(combineSlip39(parse(other.shares.slice(0, other.threshold))).masterSecret), hex(base.masterSecret));
});

test("Make: the same rolls at 128 and 256 bits make two different wallets, the 128-bit secret half of the 256-bit one", () => {
  const { rolls } = fixture.dice.find((d) => d.name === "dice 3-of-5, 256-bit, passphrase");
  const small = slip39SharesFromDice(rolls, { bytes: 16, threshold: 2, count: 3 });
  const large = slip39SharesFromDice(rolls, { bytes: 32, threshold: 2, count: 3 });
  // The size picks how much of the one hash is the secret: its first 16 bytes
  // or all 32. So the two wallets are not independent: a leaked 128-bit
  // secret is half of the 256-bit one.
  assert.notEqual(hex(small.masterSecret), hex(large.masterSecret));
  assert.equal(hex(small.masterSecret), hex(large.masterSecret.subarray(0, 16)));
  small.masterSecret.fill(0);
  large.masterSecret.fill(0);
});

test("Replace: the same rolls with another threshold or count, or on the new set, give an unrelated set", () => {
  for (const name of ["2-of-3, 128-bit, passphrase", "5-of-8, 128-bit, not extendable"]) {
    const base = fixture.sets.find((set) => set.name === name);
    const old = parse(base.mnemonics[0].slice(0, base.groups[0][0]));
    const { rolls } = fixture.resplit[0];
    const replace = (shares, threshold, count) => ({ ...slip39ResplitFromDice(shares, rolls, { threshold, count }), threshold });
    const first = replace(old, 2, 3);
    const keptIdentifier = !base.extendable;
    unrelated(`${name}: 2-of-3 and 3-of-5`, first, replace(old, 3, 5), { keptIdentifier });
    unrelated(`${name}: 2-of-3 and 2-of-5`, first, replace(old, 2, 5), { keptIdentifier });
    // Replacing the new set again with the same rolls makes another new set.
    const again = replace(parse(first.shares.slice(0, 2)), 2, 3);
    assert.equal(again.ok, true, again.reason);
    assert.equal(again.shares.filter((share) => first.shares.includes(share)).length, 0, `${name}: the second replacement repeats the first`);
    assert.equal(sharedRandomness(first, again), false, `${name}: random values in common with the first replacement`);
  }
});

// The digest of the set being replaced includes member-level random values
// only from the groups combined, so which groups those are can change the new
// set. In this backup each pair of groups has its own such values and gives
// its own set; other members of the same two groups, or the two typed the
// other way round, give the same one. Every set is correct for the same wallet.
test("Replace a backup of several groups: which groups are combined can change the set, which of their members cannot", () => {
  const base = fixture.sets.find((set) => set.name === "2 of 3 groups, 128-bit, not extendable");
  const { rolls } = fixture.resplit[0];
  const members = (group, from = 0) => base.mnemonics[group].slice(from, from + base.groups[group][0]);
  const replace = (mnemonics) => {
    const made = slip39ResplitFromDice(parse(mnemonics), rolls, { threshold: 2, count: 3 });
    assert.equal(made.ok, true, made.reason);
    return made.shares;
  };
  const first = replace([...members(0), ...members(1)]);
  const others = [replace([...members(0), ...members(2)]), replace([...members(1), ...members(2)])];
  for (const other of others) assert.equal(other.filter((share) => first.includes(share)).length, 0, "other groups gave a share of the same set");
  assert.deepEqual(replace([...members(1), ...members(0)]), first, "the order the groups were typed in changed the set");
  assert.deepEqual(replace([...members(0, 1), ...members(1)]), first, "other members of the same groups changed the set");
  // With more groups typed than needed, the first ones typed are combined.
  const combined = (...groups) => {
    const checked = checkAllSlip39Shares(parse(groups.flatMap((group) => members(group))));
    assert.equal(checked.ok, true, checked.reason);
    return slip39ResplitFromDice(checked.shares, rolls, { threshold: 2, count: 3 }).shares;
  };
  assert.deepEqual(combined(0, 1, 2), first);
  assert.deepEqual(combined(0, 2, 1), others[0]);
  for (const made of [first, ...others]) {
    assert.equal(hex(combineSlip39(parse(made.slice(0, 2)), ascii(base.passphrase)).masterSecret), base.masterSecret);
  }
});

test("Replace a backup of several groups: a group that needs one share adds no random values, so another like it gives the same set", () => {
  const { rolls } = fixture.resplit[0];
  let next = 0;
  const { groups } = splitSlip39(new Uint8Array(16).fill(0x5a), { groupThreshold: 2, groups: [[2, 3], [1, 1], [1, 1]], randomBytes: (n) => Uint8Array.from({ length: n }, () => next++) });
  const replace = (group) => slip39ResplitFromDice(parse([...groups[0].slice(0, 2), ...groups[group]]), rolls, { threshold: 2, count: 3 });
  assert.notEqual(groups[1][0], groups[2][0]);
  assert.equal(replace(1).ok, true);
  assert.deepEqual(replace(1).shares, replace(2).shares);
});

test("Replace refuses a set with no randomness made again as one share: it would hold the same encrypted secret", () => {
  const { rolls } = fixture.resplit[0];
  for (const extendable of [true, false]) {
    const ms = new Uint8Array(16).fill(0x5a);
    const one = splitSlip39(ms, { groups: [[1, 1]], extendable, randomBytes: (n) => new Uint8Array(n).fill(3) });
    // Why: a lone share is the encrypted secret itself. The extendable
    // format's identifier does not salt the encryption, so a new one only puts
    // new words around the same value, and the card it replaced would open the
    // wallet just the same. The original format's identifier salts it, so
    // Replace keeps that identifier there, and the share would not change.
    const other = splitSlip39(ms, { groups: [[1, 1]], extendable, randomBytes: (n) => new Uint8Array(n).fill(4) });
    const [a, b] = [one, other].map((set) => parseSlip39Share(set.groups[0][0]).share);
    assert.notEqual(a.identifier, b.identifier);
    assert.equal(hex(a.value) === hex(b.value), extendable, `extendable ${extendable}`);
    const result = slip39ResplitFromDice(parse(one.groups[0]), rolls, { threshold: 1, count: 1 });
    assert.equal(result.reason, "no-change", `extendable ${extendable}`);
    assert.equal(result.shares, undefined);
    // Splitting it into several shares is a change, and allowed.
    assert.equal(slip39ResplitFromDice(parse(one.groups[0]), rolls, { threshold: 2, count: 3 }).ok, true);
  }
  // A set with randomness may become one share: that share is new.
  const base = fixture.sets.find((set) => set.name === "5-of-8, 128-bit, not extendable");
  const single = slip39ResplitFromDice(parse(base.mnemonics[0].slice(0, 5)), rolls, { threshold: 1, count: 1 });
  assert.equal(single.ok, true, single.reason);
  assert.equal(base.mnemonics[0].includes(single.shares[0]), false);
});

test("Replace refuses an extendable set whose new identifier comes out as the old one", () => {
  // Rolls the reference generator searched for: their stream's first two
  // bytes give the old set's identifier.
  for (const entry of fixture.resplitRefused) {
    const [threshold, count] = entry.groups[0];
    const result = slip39ResplitFromDice(parse(entry.old), entry.rolls, { threshold, count });
    assert.equal(result.reason, entry.reason, entry.name);
    assert.equal(result.shares, undefined);
  }
  assert.ok(fixture.resplitRefused.some((entry) => entry.reason === "same-identifier"));
});

// The old set's digest: its identifier, flags, encrypted secret and every
// random value its splits drew, group level first, each split's R before
// its random shares, each behind its level, group, x and length.
const bindingOf = ({ identifier, extendable, iterationExponent, ems, values }) => {
  const parts = [Buffer.from([identifier >> 8, identifier & 255, extendable ? 1 : 0, iterationExponent, ems.length]), Buffer.from(ems)];
  for (const { level, group, x, bytes } of values) parts.push(Buffer.from([level === "group" ? 0 : 1, group ?? 255, x, bytes.length]), Buffer.from(bytes));
  return createHash("sha256").update(Buffer.concat(parts)).digest();
};
// A fixture set's recorded draws as the random values its splits drew, in
// the order recover reports them: group level first, each split's R before
// its random shares.
const drawnValues = (base, groupsUsed) => {
  const values = [];
  const split = (level, group) => {
    const draws = base.draws.filter((draw) => draw.kind !== "identifier" && draw.level === level && (level === "group" || draw.group === group));
    const r = draws.find((draw) => draw.kind === "digest-random");
    if (r) values.push({ level, group, x: 254, bytes: Buffer.from(r.hex, "hex") });
    for (const draw of draws.filter((d) => d.kind === "share").sort((a, b) => a.x - b.x)) values.push({ level, group, x: draw.x, bytes: Buffer.from(draw.hex, "hex") });
  };
  split("group", null);
  for (const group of groupsUsed) split("member", group);
  return values;
};

test("the re-split stream is bound to the new settings and the old set, as node:crypto derives it", () => {
  for (const entry of fixture.resplit) {
    const base = fixture.sets.find((set) => set.name === entry.base);
    const binding = bindingOf({ identifier: base.identifier, extendable: base.extendable, iterationExponent: base.iterationExponent, ems: Buffer.from(base.encryptedMasterSecret, "hex"), values: drawnValues(base, base.groups.slice(0, base.groupThreshold).map((_, group) => group)) });
    assert.equal(binding.toString("hex"), entry.binding, entry.name);
    const [threshold, count] = entry.groups[0];
    const info = Buffer.concat([Buffer.from("EntropyLab SLIP-39 re-split"), Buffer.from([base.encryptedMasterSecret.length / 2, threshold, count]), binding]);
    // The pool is SHA-256 of the roll digits, and the stream key is SHA-256
    // of the label followed by the roll digits, as node:crypto computes them.
    assert.equal(createHash("sha256").update(entry.rolls).digest("hex"), entry.pool, entry.name);
    const streamKey = createHash("sha256").update("EntropyLab SLIP-39 re-split stream").update(entry.rolls).digest();
    assert.equal(streamKey.toString("hex"), entry.streamKey, entry.name);
    const stream = Buffer.from(hkdfSync("sha256", streamKey, Buffer.alloc(0), info, 2));
    if (!entry.keptIdentifier) assert.equal(((stream[0] << 8) | stream[1]) & 0x7fff, entry.identifier, entry.name);
  }
});

test("a re-split wipes the rolls, the stream and its key, the old set's values, the new shares it read back and the encrypted secret", () => {
  for (const entry of fixture.resplit) {
    const base = fixture.sets.find((set) => set.name === entry.base);
    const [threshold, count] = entry.groups[0];
    const ems = Buffer.from(base.encryptedMasterSecret, "hex");
    const values = drawnValues(base, base.groups.slice(0, base.groupThreshold).map((_, group) => group));
    const parts = [Buffer.from([base.identifier >> 8, base.identifier & 255, base.extendable ? 1 : 0, base.iterationExponent, ems.length]), ems];
    for (const { level, group, x, bytes } of values) parts.push(Buffer.from([level === "group" ? 0 : 1, group ?? 255, x, bytes.length]), bytes);
    const digestInput = Buffer.concat(parts);
    const binding = createHash("sha256").update(digestInput).digest();
    assert.equal(binding.toString("hex"), entry.binding, `${entry.name}: old set digest input SHA-256`);
    const info = Buffer.concat([Buffer.from("EntropyLab SLIP-39 re-split"), Buffer.from([base.encryptedMasterSecret.length / 2, threshold, count]), binding]);
    const streamKey = createHash("sha256").update("EntropyLab SLIP-39 re-split stream").update(entry.rolls).digest();
    const n = ems.length;
    const streamLength = (entry.keptIdentifier ? 0 : 2) + (threshold - 2) * n + n - 4;
    const stream = Buffer.from(hkdfSync("sha256", streamKey, Buffer.alloc(0), info, streamLength));
    const identifierDraw = entry.keptIdentifier ? null : stream.subarray(0, 2);
    const oldShares = parse(entry.old);
    const newShares = parse(entry.mnemonics);
    const wipes = wipedDuring(() => slip39ResplitFromDice(oldShares, entry.rolls, { threshold, count }));
    const result = wipes.result;
    assert.equal(wipes.error, undefined, `${entry.name}: re-split error`);
    assert.equal(result?.ok, true, `${entry.name}: re-split result.ok`);
    assert.ok(wipes.count(hex(ascii(entry.rolls))) >= 1, `${entry.name}: roll digits wipe`);
    assert.ok(wipes.count(hex(ascii("EntropyLab SLIP-39 re-split stream" + entry.rolls))) >= 1, `${entry.name}: stream key input wipe`);
    assert.ok(wipes.count(entry.streamKey) >= 1, `${entry.name}: stream key wipe`);
    assert.ok(wipes.count(entry.binding) >= 1, `${entry.name}: old set digest wipe`);
    assert.ok(wipes.count(hex(info)) >= 1, `${entry.name}: stream info wipe`);
    assert.ok(wipes.count(hex(stream)) >= 1, `${entry.name}: stream wipe`);
    assert.ok(wipes.count(hex(digestInput)) >= 1, `${entry.name}: old set digest input wipe`);
    if (!entry.keptIdentifier) assert.ok(wipes.count(hex(identifierDraw)) >= 1, `${entry.name}: new identifier draw wipe`);
    for (const [index, { bytes }] of values.entries()) {
      assert.ok(wipes.count(hex(bytes)) >= 1, `${entry.name}: old set value ${index} wipe`);
    }
    for (const [index, share] of newShares.slice(0, threshold).entries()) {
      // A randomly drawn value also has its drawn copy wiped.
      assert.ok(wipes.count(hex(share.value)) >= (index < threshold - 2 ? 3 : 2), `${entry.name}: new share ${index + 1} value made and read-back wipes`);
    }
    // 5 and 4 are the copy counts the code makes today; a version with
    // fewer copies may lower them.
    const expectedEmsWipes = base.groups.length === 1 ? 5 : 4;
    assert.ok(wipes.count(hex(ems)) >= expectedEmsWipes, `${entry.name}: encrypted secret wipe count`);
  }
});

test("re-splitting with the rolls a 256-bit set was made from gives no passphrase test", () => {
  // The reviewer's reproduction: the owner of a 256-bit dice-made set types
  // the same rolls into Replace these shares. At 256 bits the master secret
  // is the whole roll hash, so a re-split stream keyed with that hash is
  // keyed with the secret itself. The attacker holds a threshold of the
  // replaced shares and the new shares, and tests a passphrase guess
  // offline: the old shares alone give the info (the old set's digest,
  // built as in the test above), the new shares give the bytes the split
  // drew, and the guess gives the key. The right passphrase must not
  // reproduce the drawn bytes, and neither may the roll hash.
  const passphrase = "replace pass";
  const rolls = "123456".repeat(17); // 102 rolls; a 256-bit secret needs 100
  const made = slip39SharesFromDice(rolls, { bytes: 32, threshold: 3, count: 5, passphrase: ascii(passphrase) });
  assert.equal(made.ok, true, made.reason);
  const rollHash = createHash("sha256").update(rolls).digest();
  assert.equal(hex(made.masterSecret), rollHash.toString("hex"), "at 256 bits the master secret is the roll hash");
  const replaced = slip39ResplitFromDice(parse(made.shares.slice(0, 3)), rolls, { threshold: 2, count: 3 });
  assert.equal(replaced.ok, true, replaced.reason);
  // The attacker rebuilds the info from a threshold of the old shares alone.
  const old = slip39RandomValues(parse(made.shares.slice(0, 3)));
  assert.equal(old.ok, true, old.reason);
  const info = Buffer.concat([Buffer.from("EntropyLab SLIP-39 re-split"), Buffer.from([32, 2, 3]), bindingOf(old)]);
  // The 28 bytes the new split drew (a 2-of-3 draws only R), read from the
  // new shares.
  const drawn = slip39RandomValues(parse(replaced.shares.slice(0, 2))).values;
  assert.equal(drawn.length, 1);
  assert.equal(drawn[0].bytes.length, 28);
  // The key the right passphrase gives, and the roll hash: neither may
  // reproduce the drawn bytes.
  const masterSecret = combineSlip39(parse(made.shares.slice(0, 3)), ascii(passphrase)).masterSecret;
  assert.equal(hex(masterSecret), hex(made.masterSecret), "the right passphrase decrypts the secret");
  for (const [name, key] of [["the master secret", masterSecret], ["the roll hash", rollHash]]) {
    const stream = Buffer.from(hkdfSync("sha256", key, Buffer.alloc(0), info, 28));
    assert.notEqual(stream.toString("hex"), hex(drawn[0].bytes), `a stream keyed with ${name} reproduces the draw`);
  }
  masterSecret.fill(0);
});

test("a Buffer handed to splitSlip39 keeps its bytes", () => {
  const ms = Buffer.from("0f1e2d3c4b5a69788796a5b4c3d2e1f0", "hex");
  const result = splitSlip39(ms, { groups: [[2, 3]], randomBytes: (n) => new Uint8Array(n).fill(9) });
  assert.equal(result.ok, true);
  assert.equal(ms.toString("hex"), "0f1e2d3c4b5a69788796a5b4c3d2e1f0");
});

test("a byte source that fails part way: every draw already taken is zeroed", () => {
  // The copies the module makes of each draw are caught as they are made.
  const given = [], copies = [];
  const from = Uint8Array.from;
  Uint8Array.from = function (source, ...rest) {
    const out = from.call(this, source, ...rest);
    if (given.includes(source)) copies.push(out);
    return out;
  };
  try {
    let calls = 0;
    const failing = (n) => {
      if (++calls === 4) throw new Error("source failed");
      const bytes = new Uint8Array(n).fill(0x77);
      given.push(bytes);
      return bytes;
    };
    // 4-of-5: the identifier, then two random shares; the fourth draw (R) fails.
    assert.throws(() => splitSlip39(new Uint8Array(16).fill(1), { groups: [[4, 5]], randomBytes: failing }), /source failed/);
  } finally {
    Uint8Array.from = from;
  }
  assert.equal(copies.length, 3);
  for (const copy of copies) assert.ok(copy.every((byte) => byte === 0), "a taken draw left in memory");
});


test("Make: when the split throws, the master secret is wiped", () => {
  // A passphrase whose check throws inside the split. The module's copy of
  // the master secret is caught as it is sliced from the roll digest.
  const entry = fixture.dice.find((set) => set.name === "dice 2-of-3, 128-bit");
  const slices = [];
  const slice = Uint8Array.prototype.slice;
  Uint8Array.prototype.slice = function (...args) {
    const out = slice.apply(this, args);
    slices.push({ out, was: hex(out) });
    return out;
  };
  const passphrase = new Uint8Array(0);
  passphrase.every = () => {
    throw new Error("split failed");
  };
  try {
    assert.throws(() => slip39SharesFromDice(entry.rolls, { bytes: 16, threshold: 2, count: 3, passphrase }), /split failed/);
  } finally {
    Uint8Array.prototype.slice = slice;
  }
  const secrets = slices.filter((caught) => caught.was === entry.masterSecret);
  assert.equal(secrets.length, 1, "the master secret is sliced once");
  assert.ok(secrets[0].out.every((byte) => byte === 0), "the master secret was left in memory");
});
