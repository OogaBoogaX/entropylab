import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { hodlLooksSchnorr, hodlParseSchnorr, hodlTapSighashProblems, hodlCompareSchnorrNonces, hodlTapKeySigs, hodlTapScriptPathSigs, hodlTapScriptSigs, hodlTapWitnessShape, hodlCrossSchemeNonceMatches, hodlLooksControlBlock, hodlTapLeafKeys } from "../src/js/psbt-schnorr.js";

const root = dirname(fileURLToPath(import.meta.url));

const eq = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);
const rA = new Uint8Array(32).fill(0x11);
const key = new Uint8Array(32).fill(0x33);

test("ECDSA r and Taproot R values are compared across schemes", async () => {
  const { hodlCrossSchemeNonceMatches } = await import("../src/js/psbt-schnorr.js");
  assert.equal(typeof hodlCrossSchemeNonceMatches, "function", "cross-scheme nonce comparison is available");
  const match = (ecdsaR, taprootR) => hodlCrossSchemeNonceMatches(
    [{ input: 3, r: ecdsaR }],
    [{ input: 7, r: taprootR }],
  );
  const expected = [{ ecdsaInput: 3, taprootInput: 7, taprootVerified: false, ecdsaVerified: false }];
  assert.deepEqual(match(Uint8Array.of(0, ...rA), rA), expected, "a leading DER zero is stripped");
  const shortR = new Uint8Array(31).fill(0x22);
  assert.deepEqual(match(shortR, Uint8Array.of(0, ...shortR)), expected, "a short ECDSA integer is left-padded");
  const five = new Uint8Array(32);
  five[31] = 5;
  // secp256k1's group order plus five, whose reduction modulo n is five.
  const orderPlusFive = Uint8Array.from(Buffer.from("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364146", "hex"));
  assert.deepEqual(match(five, orderPlusFive), expected, "Taproot R is reduced modulo the secp256k1 order");
  assert.deepEqual(match(rA, new Uint8Array(32).fill(0x22)), [], "different values do not match");
  assert.deepEqual(match(rA, null), [], "a null Taproot r is skipped");
});

test("parses 64 and 65 byte Schnorr signatures", () => {
  const raw = new Uint8Array(64);
  raw.set(rA);
  assert.equal(hodlParseSchnorr(raw).sighash, 0);
  const raw2 = new Uint8Array(65);
  raw2.set(rA);
  raw2[64] = 0x81;
  assert.equal(hodlParseSchnorr(raw2).sighash, 0x81);
});

test("DEFAULT and ALL are safe; ANYONECANPAY is not", () => {
  const label = (p) => "0x" + p.toString(16);
  assert.deepEqual(hodlTapSighashProblems(0, 1, label), []);
  assert.ok(hodlTapSighashProblems(0x82, 0x82, label).length >= 2);
});

test("ANYONECANPAY|ALL drops input commitment while NONE/SINGLE drop outputs (issue #333)", () => {
  const label = (p) => "0x" + p.toString(16);
  const inputs = hodlTapSighashProblems(null, 0x81, label);
  assert.equal(inputs.length, 1);
  assert.ok(inputs[0].includes("does not commit to all shown inputs"), inputs[0]);
  assert.ok(!inputs[0].includes("outputs"), inputs[0]);
  for (const value of [0x02, 0x03, 0x82, 0x83]) {
    const problems = hodlTapSighashProblems(value, null, label);
    assert.ok(problems[0].includes("does not commit to all shown outputs"), `0x${value.toString(16)}: ${problems[0]}`);
  }
  const undefinedByte = hodlTapSighashProblems(null, 0x7f, label);
  assert.ok(undefinedByte[0].includes("not a defined Taproot sighash"), undefinedByte[0]);
});

test("same R under the same key is reuse, across inputs or on one input (BIP341 commits to index, path and leaf)", () => {
  const leafA = new Uint8Array(32).fill(0x44);
  const leafB = new Uint8Array(32).fill(0x55);
  const cases = [
    ["two inputs", [
      { input: 0, source: "tap-key", r: rA, pubkey: key },
      { input: 1, source: "tap-key", r: rA, pubkey: key },
    ]],
    ["key path and script path on one input", [
      { input: 0, source: "tap-key", r: rA, pubkey: key },
      { input: 0, source: "tap-script", r: rA, pubkey: key, leafHash: leafA },
    ]],
    ["two different leaves on one input", [
      { input: 0, source: "tap-script", r: rA, pubkey: key, leafHash: leafA },
      { input: 0, source: "tap-script", r: rA, pubkey: key, leafHash: leafB },
    ]],
    ["identical records (an invalid PSBT map fails closed)", [
      { input: 0, source: "tap-script", r: rA, pubkey: key, leafHash: leafA },
      { input: 0, source: "tap-script", r: rA, pubkey: key, leafHash: leafA },
    ]],
  ];
  for (const [name, records] of cases) {
    const scan = hodlCompareSchnorrNonces(records, eq);
    assert.equal(scan.reused.length, 1, name);
    assert.equal(scan.incomplete, 0, name);
  }
  const spread = hodlCompareSchnorrNonces([
    { input: 0, source: "tap-key", r: rA, pubkey: key },
    { input: 1, source: "tap-key", r: rA, pubkey: key },
    { input: 2, source: "tap-key", r: rA, pubkey: key },
  ], eq);
  assert.equal(spread.reused.length, 3, "every pair of the shared R is reported");
});

test("66- and 96-byte Schnorr signatures are refused even with a defined sighash byte at index 64", () => {
  const plain = new Uint8Array(64);
  assert.equal(hodlLooksSchnorr(plain), true, "64-byte signature");
  assert.ok(hodlParseSchnorr(plain) !== null, "64-byte signature parses");
  for (const length of [66, 96]) {
    const raw = new Uint8Array(length);
    raw[64] = 0x01;
    const control = raw.slice(0, 65);
    const label = `${length} bytes with 0x01 at place 64`;
    assert.equal(hodlLooksSchnorr(control), true, `${label}: 65-byte control`);
    assert.ok(hodlParseSchnorr(control) !== null, `${label}: 65-byte control parses`);
    assert.equal(hodlLooksSchnorr(raw), false, label);
    assert.equal(hodlParseSchnorr(raw), null, label);
  }
});

test("Taproot sighash problem counts include policy warnings and real disagreements", () => {
  const label = (p) => "0x" + p.toString(16);
  const cases = [
    [2, 1, 2],
    [1, 2, 2],
    [2, 0, 2],
    [0, 2, 2],
    [2, 2, 2],
    [2, 3, 3],
    [3, 2, 3],
    [0x81, 0x81, 2],
    [0x81, 1, 2],
    [0, 1, 0],
    [1, 0, 0],
    [0, 0, 0],
    [1, 1, 0],
    [2, null, 1],
    [null, 2, 1],
    [null, null, 0],
  ];
  for (const [declared, suffix, expected] of cases) {
    const caseLabel = `declared ${String(declared)}, suffix ${String(suffix)}`;
    assert.equal(hodlTapSighashProblems(declared, suffix, label).length, expected, caseLabel);
  }
});

test("Taproot signature collection filters entries and keeps unreadable key signatures", () => {
  const find = (entries, type) => entries.filter((entry) => entry.type === type);
  const s = new Uint8Array(32).fill(0x44);
  const readableRaw = new Uint8Array(64);
  readableRaw.set(rA);
  readableRaw.set(s, 32);
  const unreadableRaw = new Uint8Array(63).fill(0x55);
  const keys = hodlTapKeySigs([
    { type: 19, keydata: new Uint8Array([0x01]), val: readableRaw },
    { type: 20, keydata: new Uint8Array(), val: readableRaw },
    { type: 19, keydata: new Uint8Array(), val: unreadableRaw },
    { type: 19, keydata: new Uint8Array(), val: readableRaw },
  ], find);
  assert.equal(keys.length, 2, "only type 19 entries without key data are collected");
  const [unreadable, readable] = keys;
  assert.equal(unreadable.source, "tap-key", "unreadable key signature source");
  assert.equal(unreadable.pubkey.length, 0, "unreadable key signature has an empty pubkey");
  assert.equal(unreadable.r, null, "unreadable key signature has no r");
  assert.equal(unreadable.s, null, "unreadable key signature has no s");
  assert.equal(unreadable.sighash, null, "unreadable key signature has no sighash");
  assert.ok(eq(unreadable.raw, unreadableRaw), "unreadable key signature keeps its 63 raw bytes");
  assert.equal(readable.source, "tap-key", "readable key signature source");
  assert.equal(readable.pubkey.length, 0, "readable key signature has an empty pubkey");
  assert.ok(eq(readable.r, rA), "readable key signature r");
  assert.ok(eq(readable.s, s), "readable key signature s");

  const scriptKey = new Uint8Array(64);
  scriptKey.set(key);
  scriptKey.set(rA, 32);
  const longScriptKey = new Uint8Array(65);
  longScriptKey.set(scriptKey);
  const scripts = hodlTapScriptSigs([
    { type: 20, keydata: scriptKey.slice(0, 63), val: readableRaw },
    { type: 20, keydata: longScriptKey, val: readableRaw },
    { type: 20, keydata: scriptKey, val: readableRaw },
  ], find);
  assert.equal(scripts.length, 1, "only 64-byte script key data is accepted");
  assert.equal(scripts[0].source, "tap-script", "script signature source");
  assert.ok(eq(scripts[0].pubkey, key), "script signature pubkey comes from the accepted key data");
  assert.ok(eq(scripts[0].leafHash, rA), "script signature leaf hash comes from the accepted key data");
});

test("Nonce comparison uses exact 32-byte R values and reports key knowledge", () => {
  const record = (input, r, s, pubkey) => ({ input, source: "tap-key", r, s, pubkey });
  const sA = new Uint8Array(32).fill(0x21);
  const sB = new Uint8Array(32).fill(0x22);
  const firstR = new Uint8Array(32).fill(0x44);
  firstR[0] = 0x01;
  firstR[1] = 0x23;
  const secondR = new Uint8Array(32).fill(0x44);
  secondR[0] = 0x12;
  secondR[1] = 0x03;
  // Dropping a zero nibble would make these different R values collide.
  const differentR = hodlCompareSchnorrNonces([
    record(1, firstR, sA, key),
    record(2, secondR, sB, key),
  ], eq);
  assert.equal(differentR.reused.length, 0, "different R values are not reuse");
  const equalR = hodlCompareSchnorrNonces([
    record(1, firstR, sA, key),
    record(2, firstR, sB, key),
  ], eq);
  assert.equal(equalR.reused.length, 1, "equal R control produces one pair");

  const shortR = new Uint8Array(31).fill(0x11);
  const unreadable = hodlCompareSchnorrNonces([
    record(1, shortR, sA, key),
    record(2, shortR, sB, key),
  ], eq);
  assert.equal(unreadable.reused.length, 0, "31-byte R values are not compared");
  assert.equal(unreadable.unreadable, 2, "both 31-byte R values are unreadable");
  assert.equal(unreadable.incomplete, 2, "both records with unreadable R are incomplete");

  const shortKey = new Uint8Array(31).fill(0x33);
  const otherKey = new Uint8Array(32).fill(0x34);
  const keyCases = [
    ["two empty pubkeys", new Uint8Array(), new Uint8Array(), false, false],
    ["two undefined pubkeys", undefined, undefined, false, false],
    ["two equal 31-byte pubkeys", shortKey, shortKey.slice(), false, false],
    ["one known pubkey and one empty pubkey", key, new Uint8Array(), false, false],
    ["two equal 32-byte pubkeys", key, key, true, true],
    ["two different 32-byte pubkeys", key, otherKey, false, true],
  ];
  for (const [label, firstKey, secondKey, sameKey, keysKnown] of keyCases) {
    const result = hodlCompareSchnorrNonces([
      record(1, rA, sA, firstKey),
      record(2, rA, sB, secondKey),
    ], eq);
    assert.equal(result.reused.length, 1, label);
    assert.equal(result.reused[0]?.sameKey, sameKey, label);
    assert.equal(result.reused[0]?.keysKnown, keysKnown, label);
  }
});

test("Equal R and s are reuse only under different known keys with the cross-key option", () => {
  const s = new Uint8Array(32).fill(0x44);
  const empty = new Uint8Array();
  const otherKey = new Uint8Array(32).fill(0x34);
  const record = (input, pubkey) => ({ input, source: "tap-key", r: rA, s, pubkey });
  const copiedCases = [
    ["known key then empty key", key, empty],
    ["empty key then known key", empty, key],
    ["two empty keys", empty, empty],
    ["the same known key twice", key, key],
  ];
  for (const [label, firstKey, secondKey] of copiedCases) {
    const result = hodlCompareSchnorrNonces([
      record(1, firstKey),
      record(2, secondKey),
    ], eq, { crossKeySameS: true });
    assert.equal(result.reused.length, 0, label);
  }
  const differentKnownKeys = [record(3, key), record(4, otherKey)];
  assert.equal(
    hodlCompareSchnorrNonces(differentKnownKeys, eq, { crossKeySameS: true }).reused.length,
    1,
    "equal R and s under different known keys are reported with the option",
  );
  assert.equal(
    hodlCompareSchnorrNonces(differentKnownKeys, eq).reused.length,
    0,
    "equal R and s under different known keys are skipped without the option",
  );
});

test("Nonce comparison limits are exact and cross-scheme matches require full-width Taproot R values", () => {
  let counter = 0;
  const makeRecord = (r) => {
    const input = counter++;
    const s = new Uint8Array(32);
    s[28] = (input >>> 24) & 0xff;
    s[29] = (input >>> 16) & 0xff;
    s[30] = (input >>> 8) & 0xff;
    s[31] = input & 0xff;
    return { input, source: "tap-key", r, s, pubkey: key };
  };
  const records = [];
  const groupSizes = [256, 16, 4, 2, 2];
  // 32,640 + 120 + 6 + 1 + 1 = 32,768 candidate pairs.
  for (let group = 0; group < groupSizes.length; group++) {
    const r = new Uint8Array(32);
    r[0] = group + 1;
    for (let index = 0; index < groupSizes[group]; index++) records.push(makeRecord(r));
  }
  const atLimit = hodlCompareSchnorrNonces(records, eq);
  assert.equal(atLimit.reused.length, 32768, "exactly 32,768 Schnorr candidate pairs pass");
  const extraR = new Uint8Array(32);
  extraR[0] = 6;
  const overLimit = records.concat([makeRecord(extraR), makeRecord(extraR)]);
  assert.throws(
    () => hodlCompareSchnorrNonces(overLimit, eq),
    Error,
    "one more two-record group exceeds the Schnorr candidate limit",
  );

  const tapRecord = (input, r) => ({
    input,
    source: "tap-key",
    r,
    s: new Uint8Array(32).fill(0x55),
    pubkey: key,
  });
  const oneTaproot = tapRecord(40000, rA);
  const ecdsaValues = Array.from({ length: 32768 }, (_, input) => ({ input, r: rA }));
  const matches = hodlCrossSchemeNonceMatches(ecdsaValues, [oneTaproot]);
  assert.equal(matches.length, 32768, "exactly 32,768 cross-scheme candidates pass");
  assert.throws(
    () => hodlCrossSchemeNonceMatches(
      ecdsaValues.concat([{ input: 32768, r: rA }]),
      [oneTaproot],
    ),
    Error,
    "32,769 cross-scheme candidates exceed the limit",
  );

  const ordered = hodlCrossSchemeNonceMatches(
    [{ input: 6, r: rA }],
    [tapRecord(7, rA), tapRecord(8, rA)],
  );
  assert.equal(ordered.length, 2, "one ECDSA value matches both Taproot records");
  assert.equal(ordered[0].taprootInput, 7, "the first Taproot record is returned first");
  assert.equal(ordered[1].taprootInput, 8, "the second Taproot record is returned second");

  const shortR = new Uint8Array(31).fill(0x22);
  const paddedR = new Uint8Array(32);
  paddedR.set(shortR, 1);
  const shortMatch = hodlCrossSchemeNonceMatches(
    [{ input: 9, r: shortR }],
    [tapRecord(10, shortR)],
  );
  assert.equal(shortMatch.length, 0, "a 31-byte Taproot R is not comparable");
  const paddedMatch = hodlCrossSchemeNonceMatches(
    [{ input: 9, r: shortR }],
    [tapRecord(10, paddedR)],
  );
  assert.equal(paddedMatch.length, 1, "a zero-padded 32-byte Taproot R matches the short ECDSA r");
});

test("tap key sig records are collected", () => {
  const raw = new Uint8Array(64);
  raw.set(rA);
  const keys = hodlTapKeySigs([{ type: 19, keydata: new Uint8Array(), val: raw }], (e, t) => e.filter((x) => x.type === t));
  assert.equal(keys.length, 1);
});

test("looksSchnorr decides by length and suffix only, never the first signature byte (issue #333)", () => {
  assert.equal(hodlLooksSchnorr(null), false);
  assert.equal(hodlLooksSchnorr(new Uint8Array(63)), false);
  assert.equal(hodlLooksSchnorr(new Uint8Array(64)), true);
  const derLookalike = new Uint8Array(65);
  derLookalike[0] = 0x30; // DER's sequence marker is a fine R.x first byte
  derLookalike[64] = 0x01;
  assert.equal(hodlLooksSchnorr(derLookalike), true, "first byte 0x30 must not classify the signature as DER");
  // The 65th byte must be a defined Taproot sighash: explicit 0x00 is invalid
  // (DEFAULT is only ever the 64-byte form), and undefined bytes are invalid.
  const zeroSuffix = new Uint8Array(65); // suffix defaults to 0x00
  assert.equal(hodlLooksSchnorr(zeroSuffix), false, "explicit 0x00 suffix is not SIGHASH_DEFAULT");
  const undefinedSuffix = new Uint8Array(65);
  undefinedSuffix[64] = 0x04;
  assert.equal(hodlLooksSchnorr(undefinedSuffix), false, "undefined sighash byte");
  for (const defined of [0x01, 0x02, 0x03, 0x81, 0x82, 0x83]) {
    const valid = new Uint8Array(65);
    valid[64] = defined;
    assert.equal(hodlLooksSchnorr(valid), true, `sighash 0x${defined.toString(16)}`);
  }
  assert.equal(hodlLooksSchnorr(new Uint8Array(66)), false);
  assert.equal(hodlParseSchnorr(new Uint8Array(10)), null);
});

test("parse splits r and s and defaults the sighash to DEFAULT", () => {
  const raw = new Uint8Array(64);
  raw.set(rA, 0);
  raw.set(new Uint8Array(32).fill(0x22), 32);
  const parsed = hodlParseSchnorr(raw);
  assert.deepEqual(parsed.r, rA);
  assert.deepEqual(parsed.s, new Uint8Array(32).fill(0x22));
  assert.equal(parsed.sighash, 0, "SIGHASH_DEFAULT when the suffix byte is absent");
});

test("sighash problems flag unsafe declarations, suffixes, and disagreements", () => {
  const label = (p) => "0x" + p.toString(16);
  assert.deepEqual(hodlTapSighashProblems(null, null, label), []);
  assert.deepEqual(hodlTapSighashProblems(1, 0, label), [], "DEFAULT and ALL are interchangeable");
  assert.deepEqual(hodlTapSighashProblems(0, 0x81, label).length, 2, "unsafe suffix that also disagrees with the declaration");
  assert.deepEqual(hodlTapSighashProblems(0x83, null, label).length, 1, "unsafe declaration alone");
});

test("tap script sig records slice the x-only pubkey out of the keydata", () => {
  const raw = new Uint8Array(64);
  raw.set(rA);
  const leafHash = new Uint8Array(32).fill(0x44);
  const withLeaf = hodlTapScriptSigs([{ type: 20, keydata: Uint8Array.from([...key, ...leafHash]), val: raw }], (e, t) => e.filter((x) => x.type === t));
  assert.equal(withLeaf.length, 1);
  assert.deepEqual(withLeaf[0].pubkey, key);
  assert.deepEqual(withLeaf[0].leafHash, leafHash, "the record carries the leaf hash from keydata bytes 32..64");
  assert.deepEqual(withLeaf[0].r, rA);
  assert.equal(withLeaf[0].source, "tap-script");
  const shortKeydata = hodlTapScriptSigs([{ type: 20, keydata: new Uint8Array(31), val: raw }], (e, t) => e.filter((x) => x.type === t));
  assert.equal(shortKeydata.length, 0, "short keydata is a lookalike, not a script-path signature");
  const unparseable = hodlTapScriptSigs([{ type: 20, keydata: Uint8Array.from([...key, ...leafHash]), val: new Uint8Array(10) }], (e, t) => e.filter((x) => x.type === t));
  assert.equal(unparseable[0].r, null, "an unparseable value still records the pubkey");
  assert.deepEqual(unparseable[0].pubkey, key);
  assert.deepEqual(unparseable[0].leafHash, leafHash);
});

test("same R under different keys is a reused nonce, reported as cross-key; different R is not reuse", () => {
  // A reused nonce leaks related keys (an output key and its internal key,
  // one wallet's non-hardened keys): DeepSeek's red-team of #1051, F1.
  const differentKeys = hodlCompareSchnorrNonces([
    { input: 0, source: "tap-key", r: rA, pubkey: key },
    { input: 1, source: "tap-key", r: rA, pubkey: new Uint8Array(32).fill(0x55) },
  ], eq);
  assert.equal(differentKeys.reused.length, 1, "same R under different keys is a reused nonce");
  assert.equal(differentKeys.reused[0].sameKey, false, "and is marked cross-key");
  assert.equal(differentKeys.incomplete, 0);
  const differentR = hodlCompareSchnorrNonces([
    { input: 0, source: "tap-key", r: rA, pubkey: key },
    { input: 1, source: "tap-key", r: new Uint8Array(32).fill(0x22), pubkey: key },
  ], eq);
  assert.equal(differentR.reused.length, 0, "different R values never flag");
  assert.equal(differentR.incomplete, 0);
});

test("records without a parsed R or a 32-byte key count as incomplete, never skipped", () => {
  const missingR = hodlCompareSchnorrNonces([
    { input: 0, source: "tap-key", r: null, pubkey: key },
    { input: 1, source: "tap-key", r: rA, pubkey: key },
  ], eq);
  assert.equal(missingR.reused.length, 0, "unparseable records never flag");
  assert.equal(missingR.incomplete, 1, "the unparseable record is counted");
  const missingKey = hodlCompareSchnorrNonces([
    { input: 0, source: "tap-key", r: rA, pubkey: new Uint8Array() },
    { input: 1, source: "tap-key", r: rA, pubkey: key },
  ], eq);
  assert.equal(missingKey.incomplete, 1, "a keyless record cannot be attributed");
  assert.equal(missingKey.reused.length, 1, "but its R still joins the comparison: a shared R is reported");
  assert.equal(missingKey.reused[0].sameKey, false);
  const shortKey = hodlCompareSchnorrNonces([
    { input: 0, source: "tap-key", r: rA, pubkey: new Uint8Array(31) },
    { input: 1, source: "tap-key", r: rA, pubkey: key },
  ], eq);
  assert.equal(shortKey.incomplete, 1, "a non-32-byte key is not a key");
  assert.equal(shortKey.reused.length, 1, "the shared R is still reported");
});

test("unreadable counts only records without a readable R, and keysKnown requires two 32-byte keys", () => {
  const known = { input: 0, source: "tap-key", r: rA, pubkey: key };
  const keyless = { input: 1, source: "tap-key", r: rA, pubkey: new Uint8Array() };
  const scan = hodlCompareSchnorrNonces([known, keyless, { input: 2, source: "tap-key", r: null, pubkey: key }], eq);
  assert.equal(scan.unreadable, 1, "only the record without a readable R is unreadable");
  assert.equal(scan.incomplete, 2, "the keyless and unreadable records keep their existing incomplete accounting");
  assert.equal(scan.reused.length, 1, "the readable keyless record still joins the comparison");
  assert.equal(scan.reused[0].keysKnown, false, "a missing second key leaves the signer unknown");
  const reversed = hodlCompareSchnorrNonces([keyless, known], eq);
  assert.equal(reversed.unreadable, 0, "a keyless record with a readable R is not unreadable");
  assert.equal(reversed.reused[0].keysKnown, false, "a missing first key leaves the signer unknown");
  const bothKnown = hodlCompareSchnorrNonces([
    known,
    { input: 3, source: "tap-key", r: rA, pubkey: new Uint8Array(32).fill(0x55) },
  ], eq);
  assert.equal(bothKnown.reused.length, 1);
  assert.equal(bothKnown.reused[0].keysKnown, true, "both 32-byte keys are known, even when they differ");
});

test("the comparison budget refuses a flood of identical R values, like the ECDSA cap", () => {
  const flood = Array.from({ length: 257 }, (_, input) => ({ input, source: "tap-key", r: rA, pubkey: key }));
  assert.throws(() => hodlCompareSchnorrNonces(flood, eq), /Nonce comparison limit exceeded: too many signatures share the same r value\./);
  const atBudget = Array.from({ length: 256 }, (_, input) => ({ input, source: "tap-key", r: rA, pubkey: key }));
  const scan = hodlCompareSchnorrNonces(atBudget, eq);
  assert.equal(scan.reused.length, 256 * 255 / 2, "256 records stay under the 32768-pair cap");
  const twoGroups = [
    ...Array.from({ length: 200 }, (_, input) => ({ input, source: "tap-key", r: rA, pubkey: key })),
    ...Array.from({ length: 200 }, (_, input) => ({ input: input + 200, source: "tap-key", r: new Uint8Array(32).fill(0x22), pubkey: key })),
  ];
  assert.throws(() => hodlCompareSchnorrNonces(twoGroups, eq), /Nonce comparison limit exceeded/, "the cap is on total candidate pairs across groups");
});

test("the report counts only parseable Schnorr signatures as present (issue #333)", () => {
  // Unparseable values stay in the collection (with r null) so the policy
  // analysis can flag them…
  const keys = hodlTapKeySigs([
    { type: 19, keydata: new Uint8Array(), val: new Uint8Array(64) },
    { type: 19, keydata: new Uint8Array(), val: new Uint8Array(10) },
  ], (e, t) => e.filter((x) => x.type === t));
  assert.equal(keys.length, 2);
  assert.equal(keys.filter((sig) => sig.r).length, 1, "exactly one parses under BIP341");
  // …but the inspector's count lines run on the parseable subset: the
  // per-input "signature(s) present" line and the Taproot total both use the
  // parsed count, and the unparseable entry only shows in the policy problem.
  const app = readFileSync(join(root, "..", "src/js/app.js"), "utf8");
  assert.match(app, /let parsedTapSignatures = tapSignatures\.reduce/);
  assert.match(app, /tapSignatureCount \+= parsedTapSignatures/);
  // The condition and the number shown both count only parseable Schnorr
  // signatures; the wrapping span is presentation and may change.
  assert.match(app, /signatures\.length \+ parsedTapSignatures \? "<span class='[^']*'>" \+ hodlT\("\{count\} signature\(s\) present", \{ count: signatures\.length \+ parsedTapSignatures \}\)/);
  assert.doesNotMatch(app, /tapSignatureCount \+= tapSignatures\.length/);
});

test("one signature copied into two fields is not reuse; the same R with a different s is", () => {
  // Same R and key with the same s means the same challenge e, so the same
  // message: a copy leaks nothing. A different s under the same R and key is
  // a second message, and s1 - s2 = (e1 - e2)*d reveals the key.
  const sA = new Uint8Array(32).fill(0x61), sB = new Uint8Array(32).fill(0x62);
  const copied = hodlCompareSchnorrNonces([
    { input: 0, source: "tap-key", r: rA, s: sA, pubkey: key },
    { input: 1, source: "tap-key", r: rA, s: sA, pubkey: key },
  ], eq);
  assert.equal(copied.reused.length, 0, "an identical copy is not a key leak");
  assert.equal(copied.incomplete, 0, "and it was compared, not skipped");
  const second = hodlCompareSchnorrNonces([
    { input: 0, source: "tap-key", r: rA, s: sA, pubkey: key },
    { input: 1, source: "tap-key", r: rA, s: sB, pubkey: key },
  ], eq);
  assert.equal(second.reused.length, 1, "same R, same key, different s is reuse");
  const oneMissing = hodlCompareSchnorrNonces([
    { input: 0, source: "tap-key", r: rA, s: sA, pubkey: key },
    { input: 1, source: "tap-key", r: rA, pubkey: key },
  ], eq);
  assert.equal(oneMissing.reused.length, 1, "a missing s fails closed");
});

// --- finalized script-path spends (#1051 round 3) ---------------------------
// Real spends built and finalized by @scure/btc-signer: every signature the
// reader attributes must verify under its key against the BIP341 script-path
// sighash, which pins the reverse key order of a multi_a witness.
const scureSpend = async (leafScript, signers) => {
  const { Transaction } = await import("@scure/btc-signer");
  const { p2tr: scureP2TR } = await import("@scure/btc-signer/payment.js");
  const { schnorr } = await import("@noble/curves/secp256k1.js");
  const internal = schnorr.getPublicKey(new Uint8Array(32).fill(0x31));
  const payment = scureP2TR(internal, { script: leafScript }, undefined, true);
  const tx = new Transaction();
  tx.addInput({ txid: "11".repeat(32), index: 0, witnessUtxo: { script: payment.script, amount: 50000n }, tapInternalKey: payment.tapInternalKey, tapMerkleRoot: payment.tapMerkleRoot, tapLeafScript: payment.tapLeafScript });
  tx.addOutput({ script: Uint8Array.of(0x00, 0x14, ...new Uint8Array(20).fill(0x33)), amount: 40000n });
  for (const key of signers) tx.signIdx(key, 0);
  const message = tx.preimageWitnessV1(0, [payment.script], 0, [50000n], -1, leafScript, 0xc0);
  tx.finalizeIdx(0);
  return { witness: tx.getInput(0).finalScriptWitness, message, schnorr };
};

test("a finalized multi_a script-path witness attributes each signature to its key, in reverse stack order", async () => {
  const { p2tr_ms } = await import("@scure/btc-signer/payment.js");
  const { schnorr } = await import("@noble/curves/secp256k1.js");
  const secrets = [0x41, 0x42, 0x43].map((byte) => new Uint8Array(32).fill(byte));
  const pubs = secrets.map((secret) => schnorr.getPublicKey(secret));
  const { witness, message } = await scureSpend(p2tr_ms(2, pubs).script, [secrets[0], secrets[2]]);
  const records = hodlTapScriptPathSigs(witness);
  assert.equal(records.length, 2, "two of three keys signed");
  assert.deepEqual(records.map((record) => Buffer.from(record.pubkey).toString("hex")), [pubs[0], pubs[2]].map((pub) => Buffer.from(pub).toString("hex")));
  for (const record of records) {
    assert.ok(schnorr.verify(Uint8Array.of(...record.r, ...record.s), message, record.pubkey), "each signature verifies under the key it is attributed to");
    assert.equal(record.source, "tap-script");
  }
  assert.equal(hodlTapWitnessShape(witness), "script");
});

test("a finalized pk() script-path witness yields its one signature, keyed by the leaf key", async () => {
  const { schnorr } = await import("@noble/curves/secp256k1.js");
  const secret = new Uint8Array(32).fill(0x44), pub = schnorr.getPublicKey(secret);
  const leaf = Uint8Array.of(0x20, ...pub, 0xac);
  const { witness, message } = await scureSpend(leaf, [secret]);
  const records = hodlTapScriptPathSigs(witness);
  assert.equal(records.length, 1);
  assert.deepEqual(records[0].pubkey, pub);
  assert.ok(schnorr.verify(Uint8Array.of(...records[0].r, ...records[0].s), message, pub));
  // An annex (last element starting 0x50) is dropped first.
  assert.deepEqual(hodlTapScriptPathSigs([...witness, Uint8Array.of(0x50, 1, 2)]).map((record) => record.r), records.map((record) => record.r));
});

test("script-path witnesses the reader cannot attribute return null; shapes are told apart", () => {
  const sig = new Uint8Array(64).fill(0x07), key = new Uint8Array(32).fill(0x44);
  const pk = Uint8Array.of(0x20, ...key, 0xac), control = Uint8Array.of(0xc0, ...new Uint8Array(32).fill(0x55));
  assert.equal(hodlTapScriptPathSigs([sig, Uint8Array.of(0x51), control]), null, "an unknown leaf script");
  assert.equal(hodlTapScriptPathSigs([sig, pk, Uint8Array.of(0xc2, ...control.slice(1))]), null, "a leaf version other than tapscript");
  assert.equal(hodlTapScriptPathSigs([sig, sig, pk, control]), null, "more stack items than keys");
  assert.equal(hodlTapScriptPathSigs([new Uint8Array(), pk, control]), null, "no signature at all");
  const short = hodlTapScriptPathSigs([new Uint8Array(10), pk, control]);
  assert.equal(short.length, 1);
  assert.equal(short[0].r, null, "an unparseable signature is kept as incomplete, never skipped");
  assert.equal(hodlTapWitnessShape([sig]), "key");
  assert.equal(hodlTapWitnessShape([Uint8Array.of(...sig, 0x01)]), "key");
  assert.equal(hodlTapWitnessShape([sig, Uint8Array.of(0x50)]), "key", "key path with an annex");
  assert.equal(hodlTapWitnessShape([sig, pk, control]), "script");
  assert.equal(hodlTapWitnessShape([new Uint8Array(72).fill(0x30), new Uint8Array(33).fill(0x02)]), null, "a P2WPKH witness");
});

test("control blocks require tapscript versions and 33 plus 32m bytes", () => {
  const item = (length, first = 0xc0) => {
    const bytes = new Uint8Array(length);
    bytes[0] = first;
    return bytes;
  };
  for (const [length, first] of [[33, 0xc0], [65, 0xc0], [4129, 0xc0], [33, 0xc1]]) {
    assert.equal(hodlLooksControlBlock(item(length, first)), true, `${length} bytes with first byte ${first}`);
  }
  for (const length of [1, 32, 34, 64, 4130, 4161]) {
    assert.equal(hodlLooksControlBlock(item(length)), false, `${length} bytes with first byte c0`);
  }
  for (const first of [0xc2, 0xbf, 0x50, 0x00]) {
    assert.equal(hodlLooksControlBlock(item(33, first)), false, `33 bytes with first byte ${first}`);
  }
});

test("witness shapes distinguish key-path and script-path spends", () => {
  const sig64 = new Uint8Array(64).fill(0x07);
  const sig65 = Uint8Array.of(...sig64, 0x01);
  const annex = Uint8Array.of(0x50, 1, 2);
  const control = Uint8Array.of(0xc0, ...new Uint8Array(32).fill(0x55));
  const leaf = Uint8Array.of(0x51);
  const cases = [
    ["one 64-byte item", [sig64], "key"],
    ["one 65-byte item", [sig65], "key"],
    ["one 64-byte item with an annex", [sig64, annex], "key"],
    ["one 65-byte item with an annex", [sig65, annex], "key"],
    ["one 63-byte item", [new Uint8Array(63)], null],
    ["one 66-byte item", [new Uint8Array(66)], null],
    ["one 33-byte item", [new Uint8Array(33)], null],
    ["one control-block-shaped item", [control], null],
    ["two items ending in a control block", [leaf, control], "script"],
    ["three items ending in a control block", [sig64, leaf, control], "script"],
    ["a script-path witness with an annex", [leaf, control, annex], "script"],
    ["two items whose last item is not a control block", [sig64, leaf], null],
  ];
  for (const [label, stack, expected] of cases) {
    assert.equal(hodlTapWitnessShape(stack), expected, label);
  }
});

test("exact pk() and multi_a leaves preserve key order and reject malformed templates", () => {
  const makeKeys = (count) => Array.from({ length: count }, (_, index) => {
    const result = new Uint8Array(32).fill(0x33);
    result[0] = 0x40;
    result[1] = index >> 8;
    result[2] = index & 0xff;
    return result;
  });
  const number = (m) => {
    if (m <= 16) return [0x50 + m];
    if (m <= 127) return [0x01, m];
    return [0x02, m & 0xff, m >> 8];
  };
  const multi = (keys, numberBytes, suffix = [0x9c], ops = {}) => {
    const bytes = [];
    keys.forEach((k, index) => {
      bytes.push(
        index === 0 ? 0x20 : (ops.laterPush ?? 0x20),
        ...k,
        index === 0 ? (ops.firstCheck ?? 0xac) : (ops.laterCheck ?? 0xba),
      );
    });
    bytes.push(...numberBytes, ...suffix);
    return Uint8Array.from(bytes);
  };

  const pk = Uint8Array.of(0x20, ...key, 0xac);
  const accepted = [["pk()", pk, [key]]];
  for (const [m, count] of [[1, 2], [2, 2], [16, 16], [16, 20], [17, 20], [20, 20], [128, 130], [300, 300]]) {
    const keys = makeKeys(count);
    accepted.push([`multi_a ${m} of ${count}`, multi(keys, number(m)), keys]);
  }
  for (const [label, leaf, expectedKeys] of accepted) {
    const actual = hodlTapLeafKeys(leaf);
    assert.ok(actual !== null, `${label}: accepted`);
    assert.equal(actual.length, expectedKeys.length, `${label}: key count`);
    for (let index = 0; index < expectedKeys.length; index += 1) {
      assert.ok(
        Buffer.from(actual[index]).equals(Buffer.from(expectedKeys[index])),
        `${label}: key ${index} stays in order`,
      );
    }
  }

  const twoKeys = makeKeys(2);
  const rejected = [
    ["pk() with last opcode 0xad", Uint8Array.of(0x20, ...key, 0xad)],
    ["pk() with first byte 0x21", Uint8Array.of(0x21, ...key, 0xac)],
    ["pk() with one more byte behind it", Uint8Array.of(0x20, ...key, 0xac, 0x51)],
    ["multi_a 3 of 2", multi(makeKeys(2), number(3))],
    ["multi_a with number 0 as opcode 0x00", multi(twoKeys, [0x00])],
    ["multi_a with no number", multi(twoKeys, [])],
    ["multi_a with an opcode behind OP_NUMEQUAL", multi(twoKeys, number(2), [0x9c, 0x51])],
    ["multi_a with 0x87 instead of OP_NUMEQUAL", multi(twoKeys, number(2), [0x87])],
    ["multi_a with OP_NUMEQUAL missing", multi(twoKeys, number(2), [])],
    ["multi_a with the second key using OP_CHECKSIG", multi(twoKeys, number(2), [0x9c], { laterCheck: 0xac })],
    ["multi_a with the first key using OP_CHECKSIGADD", multi(twoKeys, number(2), [0x9c], { firstCheck: 0xba })],
    ["multi_a with a 0x21 push for the second key", multi(twoKeys, number(2), [0x9c], { laterPush: 0x21 })],
    ["multi_a 17 of 16", multi(makeKeys(16), number(17))],
    ["multi_a 300 of 299", multi(makeKeys(299), number(300))],
  ];
  for (const [label, leaf] of rejected) {
    // Avoid node:assert's line-by-line diff of 299 arrays, which can use over a gigabyte of memory.
    assert.ok(hodlTapLeafKeys(leaf) === null, label);
  }
});

test("script-path signatures follow reverse leaf-key order and keep unreadable items incomplete", () => {
  const k1 = new Uint8Array(32).fill(0x41);
  const k2 = new Uint8Array(32).fill(0x42);
  const k3 = new Uint8Array(32).fill(0x43);
  const leaf = Uint8Array.of(
    0x20, ...k1, 0xac,
    0x20, ...k2, 0xba,
    0x20, ...k3, 0xba,
    0x52, 0x9c,
  );
  const control = Uint8Array.of(0xc0, ...new Uint8Array(32).fill(0x55));
  const r1 = new Uint8Array(32).fill(0x11);
  const s1 = new Uint8Array(32).fill(0x12);
  const r3 = new Uint8Array(32).fill(0x31);
  const s3 = new Uint8Array(32).fill(0x32);
  const sig1 = Uint8Array.of(...r1, ...s1, 0x01);
  const sig3 = Uint8Array.of(...r3, ...s3);
  const empty = new Uint8Array();
  // The top stack item is checked first, so k3's item is listed first.
  const stack = [sig3, empty, sig1, leaf, control];
  const expected = [
    { pubkey: k1, r: r1, s: s1, sighash: 1 },
    { pubkey: k3, r: r3, s: s3, sighash: 0 },
  ];
  const checkRecords = (actual, label) => {
    assert.ok(actual !== null, `${label}: records returned`);
    assert.equal(actual.length, expected.length, `${label}: record count`);
    for (let index = 0; index < expected.length; index += 1) {
      const record = actual[index];
      const want = expected[index];
      assert.ok(record.pubkey && Buffer.from(record.pubkey).equals(Buffer.from(want.pubkey)), `${label}: key ${index}`);
      assert.ok(record.r && Buffer.from(record.r).equals(Buffer.from(want.r)), `${label}: r ${index}`);
      assert.ok(record.s && Buffer.from(record.s).equals(Buffer.from(want.s)), `${label}: s ${index}`);
      assert.equal(record.sighash, want.sighash, `${label}: sighash ${index}`);
      assert.equal(record.source, "tap-script", `${label}: source ${index}`);
    }
  };
  checkRecords(hodlTapScriptPathSigs(stack), "without an annex");
  checkRecords(hodlTapScriptPathSigs([...stack, Uint8Array.of(0x50, 1, 2)]), "with an annex");

  const invalid = hodlTapScriptPathSigs([
    sig3, new Uint8Array(63).fill(0x07), sig1, leaf, control,
  ]);
  assert.ok(invalid !== null, "an unreadable signature does not discard the other records");
  assert.equal(invalid.length, 3, "the unreadable k2 item remains a record");
  assert.deepEqual(invalid[1], { pubkey: k2, r: null, s: null, source: "tap-script" }, "the unreadable k2 item is incomplete");

  const unreadableLeaf = Uint8Array.from(leaf);
  unreadableLeaf[unreadableLeaf.length - 1] = 0x87;
  const rejected = [
    ["one item too few", [sig3, sig1, leaf, control]],
    ["one item too many", [sig3, empty, sig1, sig3, leaf, control]],
    ["all three items empty", [empty, empty, empty, leaf, control]],
    ["a leaf ending in 0x87", [sig3, empty, sig1, unreadableLeaf, control]],
  ];
  for (const [label, value] of rejected) {
    assert.equal(hodlTapScriptPathSigs(value), null, label);
  }
});

// Equal s is a duplicate only under the same key or an unknown one (Kimi K3
// red team of the Taproot branch).
test("hodlCompareSchnorrNonces: equal R and s under different known keys is reported", () => {
  // Round 20 gates the cross-key equal-s rule behind { crossKeySameS: true }.
  const eq = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);
  const r = new Uint8Array(32).fill(0x31), s = new Uint8Array(32).fill(0x41);
  const differentKeys = hodlCompareSchnorrNonces([
    { input: 0, pubkey: new Uint8Array(32).fill(0x01), r, s },
    { input: 1, pubkey: new Uint8Array(32).fill(0x02), r, s },
  ], eq, { crossKeySameS: true });
  assert.equal(differentKeys.reused.length, 1);
  assert.equal(differentKeys.reused[0].keysKnown, true);
  assert.equal(differentKeys.reused[0].sameKey, false);
  const oneUnknown = hodlCompareSchnorrNonces([
    { input: 0, pubkey: new Uint8Array(32).fill(0x01), r, s },
    { input: 1, pubkey: new Uint8Array(), r, s },
  ], eq, { crossKeySameS: true });
  assert.equal(oneUnknown.reused.length, 0, "the same signature seen with and without its key");
  const sameKey = hodlCompareSchnorrNonces([
    { input: 0, pubkey: new Uint8Array(32).fill(0x01), r, s },
    { input: 1, pubkey: new Uint8Array(32).fill(0x01), r, s },
  ], eq, { crossKeySameS: true });
  assert.equal(sameKey.reused.length, 0);
});
