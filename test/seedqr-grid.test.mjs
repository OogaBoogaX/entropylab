// SeedQR copy check: the square-by-square reader in src/js/seedqr-grid.js.
//
// Security contract: a copy is reported as a seed only when its format
// information decodes unambiguously, its codewords decode within the
// level-L correction limit that keeps the specification's misdecode
// protection (2, 4 and 7 codewords for 21, 25 and 29 squares), and its
// payload is a Standard or Compact SeedQR with a valid BIP39 checksum;
// anything else is refused with no seed. Every square that differs from a
// fresh encoding is reported, and nothing else.
//
// Expected results come from outside the module under test: the SeedQR
// specification's own test vectors (words, digit streams, CompactSeedQR
// bitstreams, and the grids sampled from its PNGs, test/fixtures/seedqr),
// uqr as the independent encoder of rejection cases, and quircs (the Scan QR
// decoder, qr-wasm) as an independent reader of the same grids.
// Run with: npm test
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { encode } from "uqr";
import { bip39English } from "../src/js/bip39.js";
import { QR_WASM_B64 } from "../src/js/qr-wasm-b64.js";
import { classifyQrPayload } from "../src/js/qr-payload.js";
import {
  SEEDQR_GRID_SIZES,
  checkSeedQrGrid,
  parseSeedQrText,
  seedQrLayout,
  seedQrReferenceGrid,
} from "../src/js/seedqr-grid.js";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const spec = JSON.parse(readFileSync(join(root, "test/fixtures/seedqr/spec-vectors.json"), "utf8"));

const gridOf = (rows) => Uint8Array.from(rows.join(""), (character) => (character === "1" ? 1 : 0));
const wordsOf = (indices) => Array.from(indices, (index) => bip39English[index]).join(" ");
const hexOf = (bytes) => Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
const cellsOf = (differences) => differences.map(({ row, col }) => `${row},${col}`).sort();

// uqr, border 0: the independent encoder for every grid that is not a spec
// vector.
const uqrGrid = (data, options = {}) => {
  const { size, data: modules, maskPattern } = encode(data, { ecc: "L", border: 0, ...options });
  const grid = new Uint8Array(size * size);
  for (let row = 0; row < size; row++) for (let col = 0; col < size; col++) grid[row * size + col] = modules[row][col] ? 1 : 0;
  return { size, grid, mask: maskPattern };
};

// A seeded xorshift picks the squares to flip, so every run injects the same
// errors. It chooses positions only; it is never key material.
const prng = (seed) => {
  let state = seed >>> 0 || 1;
  return (limit) => {
    state ^= state << 13;
    state ^= state >>> 17;
    state ^= state << 5;
    return (state >>> 0) % limit;
  };
};

// ── quircs, the Scan QR decoder, as an independent reader ──────────────────

const wasm = (() => {
  const binary = atob(QR_WASM_B64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return new WebAssembly.Instance(new WebAssembly.Module(bytes), {}).exports;
})();

function quircsDecode(grid, size) {
  const px = 4, border = 4, side = (size + border * 2) * px;
  const pixels = new Uint8Array(side * side).fill(255);
  for (let row = 0; row < size; row++) for (let col = 0; col < size; col++) {
    if (!grid[row * size + col]) continue;
    for (let dy = 0; dy < px; dy++) for (let dx = 0; dx < px; dx++) pixels[((border + row) * px + dy) * side + (border + col) * px + dx] = 0;
  }
  const outCap = 512;
  const gray = wasm.qr_alloc(pixels.length), out = wasm.qr_alloc(outCap);
  try {
    new Uint8Array(wasm.memory.buffer).set(pixels, gray);
    const code = wasm.qr_decode(gray, side, side, out, outCap);
    return code < 0 ? null : new Uint8Array(wasm.memory.buffer).slice(out, out + code);
  } finally {
    wasm.qr_free(gray, pixels.length);
    wasm.qr_free(out, outCap);
  }
}

// The payload a SeedQR carries, from the specification's own fields.
const specPayload = (vector) =>
  vector.kind === "standard" ? new TextEncoder().encode(vector.digits) : Uint8Array.from(vector.compactHex.match(/../g), (pair) => parseInt(pair, 16));

// ── Spec vectors ───────────────────────────────────────────────────────────

test("the fixture carries every SeedQR specification test vector", () => {
  assert.equal(spec.vectors.length, 16);
  const kinds = spec.vectors.map((vector) => `${vector.kind}-${vector.words.split(" ").length}-${vector.size}`);
  for (const expected of ["standard-12-25", "standard-24-29", "compact-12-21", "compact-24-25"]) assert.ok(kinds.includes(expected), expected);
  for (const vector of spec.vectors) assert.equal(vector.rows.length, vector.size, vector.name);
});

test("grid sizes follow the specification: 25 and 29 Standard, 21 and 25 Compact", () => {
  assert.deepEqual(SEEDQR_GRID_SIZES, { standard: { 12: 25, 24: 29 }, compact: { 12: 21, 24: 25 } });
});

for (const vector of spec.vectors) {
  test(`spec ${vector.name}: decodes to the specification's words, exact match`, () => {
    const result = checkSeedQrGrid(gridOf(vector.rows), vector.size);
    assert.equal(result.ok, true, result.reason);
    assert.equal(result.format, vector.kind === "standard" ? "standard-seedqr" : "compact-seedqr");
    assert.equal(result.words, vector.words.split(" ").length);
    assert.equal(wordsOf(result.indices), vector.words);
    assert.equal(result.correctedCodewords, 0);
    assert.equal(result.formatBitErrors, 0);
    assert.equal(result.ecc, "L");
    assert.deepEqual(result.differences, []);
  });

  test(`spec ${vector.name}: quircs reads the same grid to the specification's payload`, () => {
    assert.deepEqual(quircsDecode(gridOf(vector.rows), vector.size), specPayload(vector));
  });
}

test("a reference grid built from the spec words decodes back to the spec words", () => {
  for (const vector of spec.vectors) {
    const indices = Uint16Array.from(vector.words.split(" "), (word) => bip39English.indexOf(word));
    const format = vector.kind === "standard" ? "standard-seedqr" : "compact-seedqr";
    const reference = seedQrReferenceGrid(format, indices);
    assert.equal(reference.size, vector.size, vector.name);
    assert.deepEqual(quircsDecode(reference.grid, reference.size), specPayload(vector), vector.name);
    const result = checkSeedQrGrid(reference.grid, reference.size);
    assert.equal(wordsOf(result.indices), vector.words, vector.name);
    assert.deepEqual(result.differences, [], vector.name);
    // The same seed, the same mask, the same grid as the specification's PNG
    // when the mask agrees; otherwise only the mask-dependent squares differ.
    const forced = seedQrReferenceGrid(format, indices, checkSeedQrGrid(gridOf(vector.rows), vector.size).mask);
    assert.deepEqual(forced.grid, gridOf(vector.rows), vector.name);
  }
});

test("every mask pattern is read from the format information and decoded", () => {
  const vector = spec.vectors.find((entry) => entry.name === "vector 4 standard");
  for (let mask = 0; mask < 8; mask++) {
    const { size, grid } = uqrGrid(vector.digits, { maskPattern: mask });
    const result = checkSeedQrGrid(grid, size);
    assert.equal(result.mask, mask);
    assert.equal(wordsOf(result.indices), vector.words);
    assert.deepEqual(result.differences, []);
  }
});

// ── Pasted digits ──────────────────────────────────────────────────────────

test("pasted SeedQR digits and CompactSeedQR hex are read; anything else is refused", () => {
  const twelve = spec.vectors.find((entry) => entry.name === "vector 5 standard");
  const twentyFour = spec.vectors.find((entry) => entry.name === "vector 1 standard");
  const spaced = twelve.digits.match(/..../g).join(" ");
  assert.equal(wordsOf(parseSeedQrText(spaced).indices), twelve.words);
  assert.equal(parseSeedQrText(`\n${twelve.digits}\n`).format, "standard-seedqr");
  assert.equal(wordsOf(parseSeedQrText(twentyFour.digits).indices), twentyFour.words);
  assert.equal(parseSeedQrText(twentyFour.compactHex).format, "compact-seedqr");
  assert.equal(wordsOf(parseSeedQrText(twentyFour.compactHex.toUpperCase()).indices), twentyFour.words);
  // Wrong length, a bad checksum, an index past 2047, other text.
  assert.equal(parseSeedQrText(twelve.digits.slice(1)), null);
  assert.equal(parseSeedQrText("0".repeat(48)), null);
  assert.equal(parseSeedQrText(`2048${twelve.digits.slice(4)}`), null);
  assert.equal(parseSeedQrText(twelve.words), null);
  assert.equal(parseSeedQrText(""), null);
});

test("all-digit strings at CompactSeedQR lengths are refused; hex with a letter is read", () => {
  const twelve = spec.vectors.find((entry) => entry.name === "vector 5 standard");
  const twentyFour = spec.vectors.find((entry) => entry.name === "vector 1 standard");
  const cutShort = [
    twelve.digits.slice(0, 32),
    twentyFour.digits.slice(0, 64),
    twentyFour.digits.slice(0, 32),
  ];
  for (const digits of cutShort) {
    assert.equal(parseSeedQrText(digits), null);
    assert.equal(parseSeedQrText(digits.match(/..../g).join(" ")), null);
  }

  const oneLetter = parseSeedQrText("0".repeat(31) + "a");
  assert.equal(oneLetter.format, "compact-seedqr");
  // BIP39, independently of the parser: append the first four SHA-256 bits
  // to the 128 entropy bits, then split the 132 bits into 11-bit indices.
  const entropy = new Uint8Array(16);
  entropy[15] = 0x0a;
  const entropyBits = Array.from(entropy, (byte) => byte.toString(2).padStart(8, "0")).join("");
  const checksum = createHash("sha256").update(entropy).digest()[0] >> 4;
  const bitString = `${entropyBits}${checksum.toString(2).padStart(4, "0")}`;
  const expectedIndices = bitString.match(/.{11}/g).map((group) => parseInt(group, 2));
  assert.equal(wordsOf(oneLetter.indices), wordsOf(expectedIndices));
  assert.equal(parseSeedQrText("0".repeat(63) + "F").format, "compact-seedqr");
});

// ── Error injection ────────────────────────────────────────────────────────

// Data squares grouped by the codeword they belong to, in reading order.
const codewordCells = (size) => {
  const { order, regions } = seedQrLayout(size);
  const cells = [];
  for (let i = 0; i + 8 <= order.length; i += 8) cells.push(Array.from(order.slice(i, i + 8)));
  assert.ok(cells.every((group) => group.every((cell) => regions[cell] === 0)));
  return cells;
};
const LIMITS = { 21: { codewords: 26, max: 2 }, 25: { codewords: 44, max: 4 }, 29: { codewords: 70, max: 7 } };

// Flips one square in each of `count` distinct codewords.
function flipCodewords(grid, size, count, next) {
  const groups = codewordCells(size);
  const chosen = new Set();
  while (chosen.size < count) chosen.add(next(groups.length));
  const flipped = grid.slice();
  const cells = [];
  for (const group of chosen) {
    const cell = groups[group][next(8)];
    flipped[cell] ^= 1;
    cells.push(cell);
  }
  return { flipped, cells: cells.map((cell) => `${Math.floor(cell / size)},${cell % size}`).sort() };
}

test("codeword layout: SeedQR sizes have one level-L block each", () => {
  for (const size of [21, 25, 29]) assert.equal(codewordCells(size).length, LIMITS[size].codewords, `${size}`);
});

for (const vector of spec.vectors) {
  const { codewords, max } = LIMITS[vector.size];
  test(`spec ${vector.name}: 1..${max} wrong data squares are corrected, counted and listed exactly`, () => {
    const next = prng(vector.size * 7919 + vector.rows[9].length + vector.name.length);
    const grid = gridOf(vector.rows);
    for (let count = 1; count <= max; count++) for (let trial = 0; trial < 25; trial++) {
      const { flipped, cells } = flipCodewords(grid, vector.size, count, next);
      const result = checkSeedQrGrid(flipped, vector.size);
      assert.equal(result.ok, true, `${count} errors`);
      assert.equal(result.correctedCodewords, count);
      assert.equal(result.totalCodewords, codewords);
      assert.equal(result.maxCorrectable, max);
      assert.equal(wordsOf(result.indices), vector.words);
      assert.deepEqual(cellsOf(result.differences), cells);
      for (const difference of result.differences) {
        assert.equal(difference.region, "data");
        assert.equal(difference.dark, grid[difference.row * vector.size + difference.col] === 1);
      }
      // The independent reader agrees on the payload it corrects to.
      assert.deepEqual(quircsDecode(flipped, vector.size), specPayload(vector));
    }
  });

  test(`spec ${vector.name}: past ${max} wrong codewords the copy is refused with no seed`, () => {
    const next = prng(vector.size * 104729 + vector.name.length);
    const grid = gridOf(vector.rows);
    for (let count = max + 1; count <= max + 6; count++) for (let trial = 0; trial < 40; trial++) {
      const { flipped } = flipCodewords(grid, vector.size, count, next);
      const result = checkSeedQrGrid(flipped, vector.size);
      assert.equal(result.ok, false, `${count} errors decoded`);
      assert.equal(result.reason, "too-many-errors");
      assert.equal(result.indices, null);
      assert.equal(result.format, null);
    }
  });
}

test("several wrong squares inside one codeword count as one correction", () => {
  const vector = spec.vectors.find((entry) => entry.name === "vector 2 standard");
  const grid = gridOf(vector.rows);
  const [first] = codewordCells(vector.size);
  const flipped = grid.slice();
  for (const cell of first) flipped[cell] ^= 1;
  const result = checkSeedQrGrid(flipped, vector.size);
  assert.equal(result.correctedCodewords, 1);
  assert.equal(result.differences.length, 8);
  assert.equal(wordsOf(result.indices), vector.words);
});

test("wrong format squares: up to 3 per copy decode, and every wrong square is listed", () => {
  for (const vector of spec.vectors.filter((entry) => entry.kind === "standard")) {
    const { regions } = seedQrLayout(vector.size);
    const formatCells = [];
    for (let cell = 0; cell < regions.length; cell++) if (regions[cell] === 5) formatCells.push(cell);
    assert.equal(formatCells.length, 30, vector.name);
    const grid = gridOf(vector.rows);
    // Near the top-left finder: column 8 and row 8; the other copy sits by
    // the other two finders.
    const nearTopLeft = formatCells.filter((cell) => Math.floor(cell / vector.size) <= 8 && cell % vector.size <= 8);
    assert.equal(nearTopLeft.length, 15, vector.name);
    for (let count = 1; count <= 3; count++) {
      const flipped = grid.slice();
      const cells = nearTopLeft.slice(0, count);
      for (const cell of cells) flipped[cell] ^= 1;
      const result = checkSeedQrGrid(flipped, vector.size);
      assert.equal(result.ok, true, `${vector.name} ${count}`);
      assert.equal(result.formatBitErrors, count);
      assert.equal(result.correctedCodewords, 0);
      assert.deepEqual(cellsOf(result.differences), cells.map((cell) => `${Math.floor(cell / vector.size)},${cell % vector.size}`).sort());
      assert.ok(result.differences.every((difference) => difference.region === "format"));
    }
    // One copy left blank: the other copy still names the mask.
    const blanked = grid.slice();
    for (const cell of nearTopLeft) blanked[cell] = 0;
    const result = checkSeedQrGrid(blanked, vector.size);
    assert.equal(wordsOf(result.indices), vector.words);
    assert.ok(result.formatBitErrors > 3);
    // One copy inverted: the inverse of a format codeword is another format
    // codeword (the all-ones word is in the BCH(15,5) code), so the two
    // copies name different masks equally well. That is refused, not guessed.
    const inverted = grid.slice();
    for (const cell of nearTopLeft) inverted[cell] ^= 1;
    const refused = checkSeedQrGrid(inverted, vector.size);
    assert.equal(refused.ok, false);
    assert.equal(refused.reason, "format");
    assert.equal(refused.indices, null);
  }
});

test("format information too damaged in both copies is refused with no seed", () => {
  const vector = spec.vectors.find((entry) => entry.name === "vector 6 standard");
  const { regions } = seedQrLayout(vector.size);
  const flipped = gridOf(vector.rows);
  for (let cell = 0; cell < regions.length; cell++) if (regions[cell] === 5) flipped[cell] ^= 1;
  const result = checkSeedQrGrid(flipped, vector.size);
  assert.equal(result.ok, false);
  assert.equal(result.indices, null);
});

test("wrong finder, timing, alignment and dark squares are listed by area and do not change the seed", () => {
  for (const vector of spec.vectors) {
    const { regions } = seedQrLayout(vector.size);
    const grid = gridOf(vector.rows);
    const byRegion = new Map();
    for (let cell = 0; cell < regions.length; cell++) if ([1, 2, 3, 4].includes(regions[cell]) && !byRegion.has(regions[cell])) byRegion.set(regions[cell], cell);
    assert.equal(byRegion.has(3), vector.size > 21, `${vector.name}: alignment pattern`);
    const flipped = grid.slice();
    const expected = [];
    for (const cell of byRegion.values()) {
      flipped[cell] ^= 1;
      expected.push(`${Math.floor(cell / vector.size)},${cell % vector.size}`);
    }
    const result = checkSeedQrGrid(flipped, vector.size);
    assert.equal(result.ok, true, vector.name);
    assert.equal(result.correctedCodewords, 0);
    assert.equal(wordsOf(result.indices), vector.words);
    assert.deepEqual(cellsOf(result.differences), expected.sort());
    assert.deepEqual(result.differences.map((difference) => difference.region).sort(), [...byRegion.keys()].map((region) => ["data", "finder", "timing", "alignment", "dark"][region]).sort());
  }
});

test("the dark square sits at row size-8, column 8, and timing squares alternate", () => {
  for (const size of [21, 25, 29]) {
    const { regions, fixed } = seedQrLayout(size);
    assert.equal(regions[(size - 8) * size + 8], 4);
    assert.equal(fixed[(size - 8) * size + 8], 1);
    for (let i = 8; i <= size - 9; i++) {
      assert.equal(regions[6 * size + i], 2);
      assert.equal(fixed[6 * size + i], i % 2 === 0 ? 1 : 0);
      assert.equal(fixed[i * size + 6], i % 2 === 0 ? 1 : 0);
    }
    // uqr's function patterns sit on exactly the fixed squares of the layout.
    const { size: encodedSize, data: modules, types } = encode("0".repeat(size === 21 ? 10 : size === 25 ? 48 : 96), { ecc: "L", border: 0, minVersion: (size - 17) / 4, maxVersion: (size - 17) / 4 });
    assert.equal(encodedSize, size);
    for (let row = 0; row < size; row++) for (let col = 0; col < size; col++) {
      const region = regions[row * size + col];
      if (region >= 1 && region <= 4) assert.equal(modules[row][col] ? 1 : 0, fixed[row * size + col], `${size}: ${row},${col}`);
      // uqr marks every function square (finders, separators, timing,
      // alignment, format, dark) with a non-zero type and data squares 0.
      assert.equal(region !== 0 && region !== 6, Boolean(types[row][col]), `${size}: ${row},${col}`);
    }
  }
});

test("a wrong unused square is listed but needs no correction", () => {
  const vector = spec.vectors.find((entry) => entry.name === "vector 3 standard");
  const { regions } = seedQrLayout(vector.size);
  const remainder = [];
  for (let cell = 0; cell < regions.length; cell++) if (regions[cell] === 6) remainder.push(cell);
  assert.equal(remainder.length, 7);
  const flipped = gridOf(vector.rows);
  flipped[remainder[0]] ^= 1;
  const result = checkSeedQrGrid(flipped, vector.size);
  assert.equal(result.correctedCodewords, 0);
  assert.deepEqual(result.differences.map((difference) => difference.region), ["remainder"]);
});

// ── Rejections ─────────────────────────────────────────────────────────────

test("sizes outside SeedQR, and grids that are not 0/1 squares, are refused", () => {
  assert.equal(checkSeedQrGrid(new Uint8Array(33 * 33), 33).reason, "size");
  assert.equal(checkSeedQrGrid(new Uint8Array(24), 25).reason, "size");
  const grid = gridOf(spec.vectors[0].rows);
  grid[200] = 2;
  assert.throws(() => checkSeedQrGrid(grid, 25), /0 or 1/);
  assert.throws(() => checkSeedQrGrid([0, 1], 25), /Uint8Array/);
});

test("an empty grid is refused at the format information, with the fixed-pattern squares listed", () => {
  const result = checkSeedQrGrid(new Uint8Array(25 * 25), 25);
  assert.equal(result.ok, false);
  assert.equal(result.reason, "format");
  assert.equal(result.indices, null);
  const { fixed, regions } = seedQrLayout(25);
  let darkFixed = 0;
  for (let cell = 0; cell < fixed.length; cell++) if (regions[cell] >= 1 && regions[cell] <= 4 && fixed[cell]) darkFixed++;
  assert.equal(result.differences.length, darkFixed);
  assert.ok(result.differences.every((difference) => difference.dark === true));
});

test("valid QR codes that are not a SeedQR are refused with no seed", () => {
  const cases = [
    ["text", uqrGrid("https://example.com/seedqr", { minVersion: 2, maxVersion: 2 })],
    ["bad checksum", uqrGrid("0".repeat(48))],
    ["index past 2047", uqrGrid(`2048${"0".repeat(44)}`)],
    // A compressed mainnet WIF for the private key 1.
    ["WIF", uqrGrid("KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn")],
    ["words as text", uqrGrid(Array.from(new TextEncoder().encode(spec.vectors[0].words)), { minVersion: 3, maxVersion: 40 })],
  ];
  for (const [name, { size, grid }] of cases) {
    if (![21, 25, 29].includes(size)) continue;
    const result = checkSeedQrGrid(grid, size);
    assert.equal(result.ok, false, name);
    assert.equal(result.reason, "not-seedqr", name);
    assert.equal(result.indices, null, name);
  }
  assert.ok(cases.filter(([, { size }]) => [21, 25, 29].includes(size)).length >= 4);
});

test("digit groups 000 and 999 inside a Standard SeedQR are read like any other", () => {
  const phrase = `${"abandon ".repeat(11)}about`;
  const cases = [
    ["zero-filled groups", "0".repeat(47) + "3", phrase],
    ["000 and 999 groups", "000100010001199900010999000100010001000100010006", null],
  ];
  // Numeric mode packs three digits, so leading zeroes and 999 are ordinary data.
  for (const [name, digits, words] of cases) {
    assert.equal(digits.length, 48, name);
    const { size, grid } = uqrGrid(digits);
    assert.equal(size, 25, name);
    const result = checkSeedQrGrid(grid, size);
    assert.equal(result.ok, true, name);
    assert.equal(result.format, "standard-seedqr", name);
    assert.deepEqual(result.differences, [], name);
    const expected = Array.from({ length: digits.length / 4 }, (_, index) =>
      Number(digits.slice(index * 4, index * 4 + 4)));
    assert.deepEqual(Array.from(result.indices ?? []), expected, name);
    if (words !== null) assert.equal(wordsOf(result.indices), words, name);
  }
});

test("a code with more or fewer digits or bytes than a seed is refused", () => {
  const configurations = [
    { name: "vector 5 standard", minVersion: 2, byteLength: 16 },
    { name: "vector 1 standard", minVersion: 3, byteLength: 32 },
  ];
  // Only the exact digit and byte lengths of a seed can be classified as SeedQR.
  for (const { name, minVersion, byteLength } of configurations) {
    const vector = spec.vectors.find((entry) => entry.name === name);
    assert.ok(vector, name);
    const digitCases = [
      ["one digit more", `${vector.digits}0`],
      ["two digits more", `${vector.digits}00`],
      ["three digits more", `${vector.digits}000`],
      ["one digit fewer", vector.digits.slice(0, -1)],
      ["two digits fewer", vector.digits.slice(0, -2)],
      ["three digits fewer", vector.digits.slice(0, -3)],
    ];
    for (const [change, digits] of digitCases) {
      const label = `${name}: ${change}`;
      const { size, grid } = uqrGrid(digits, { minVersion });
      assert.ok([21, 25, 29].includes(size), label);
      const result = checkSeedQrGrid(grid, size);
      assert.equal(result.ok, false, label);
      assert.equal(result.reason, "not-seedqr", label);
      assert.ok(result.indices === null, label);
    }

    const bytes = Uint8Array.from(vector.compactHex.match(/../g), (pair) => Number.parseInt(pair, 16));
    assert.equal(bytes.length, byteLength, name);
    const byteCases = [
      ["one byte more", Uint8Array.from([...bytes, 0])],
      ["one byte fewer", bytes.slice(0, -1)],
    ];
    for (const [change, data] of byteCases) {
      const label = `${name}: ${change}`;
      const { size, grid } = uqrGrid(Array.from(data), { minVersion: 2 });
      assert.ok([21, 25, 29].includes(size), label);
      const result = checkSeedQrGrid(grid, size);
      assert.equal(result.ok, false, label);
      assert.equal(result.reason, "not-seedqr", label);
      assert.ok(result.indices === null, label);
    }

    const controls = [
      ["unchanged digits", vector.digits, { minVersion }, "standard-seedqr"],
      ["unchanged bytes", Array.from(bytes), { minVersion: 2 }, "compact-seedqr"],
    ];
    for (const [change, payload, options, format] of controls) {
      const label = `${name}: ${change}`;
      const { size, grid } = uqrGrid(payload, options);
      assert.ok([21, 25, 29].includes(size), label);
      const result = checkSeedQrGrid(grid, size);
      assert.equal(result.ok, true, label);
      assert.equal(result.format, format, label);
      assert.equal(wordsOf(result.indices), vector.words, label);
      assert.deepEqual(result.differences, [], label);
    }
  }
});

test("a QR code of another kind is refused without an error", () => {
  const phrase = `${"zoo ".repeat(11)}wrong`;
  const cases = [
    ["alphanumeric text", 21, uqrGrid("HELLO WORLD")],
    // its 9-bit character count starts with the 8-bit count 16.
    ["alphanumeric 16-byte count", 25, uqrGrid("ABCDEFGHIJKLMNOPQRSTUV00WXYZABCD")],
    ["BIP39 words as text", 29, uqrGrid(Array.from(new TextEncoder().encode(phrase)), { minVersion: 3, maxVersion: 3 })],
  ];
  // Decodable text, even a valid BIP39 phrase, is not a SeedQR payload.
  for (const [label, expectedSize, encoded] of cases) {
    const { size, grid } = encoded;
    assert.equal(size, expectedSize, label);
    const result = checkSeedQrGrid(grid, size);
    assert.equal(result.ok, false, label);
    assert.equal(result.reason, "not-seedqr", label);
    assert.ok(result.indices === null, label);
    assert.deepEqual(result.differences, [], label);
  }
});

test("pasted text with a typing mistake is refused, not repaired", () => {
  const shortVector = spec.vectors.find((entry) => entry.name === "vector 5 standard");
  const longVector = spec.vectors.find((entry) => entry.name === "vector 1 standard");
  assert.ok(shortVector && longVector, "compact text vectors");
  assert.equal(shortVector.compactHex.length, 32, "vector 5 standard: compactHex length");
  assert.equal(longVector.compactHex.length, 64, "vector 1 standard: compactHex length");
  // Compact hex needs a letter to distinguish it from truncated Standard digits.
  for (const vector of [shortVector, longVector]) {
    assert.ok(/[a-f]/i.test(vector.compactHex), `${vector.name}: compactHex has no letter a-f`);
  }

  const invalid = [];
  const replaceAt = (text, index, replacement) => text.slice(0, index) + replacement + text.slice(index + 1);
  for (const vector of [shortVector, longVector]) {
    const hex = vector.compactHex;
    const positions = [
      ["first", 0],
      ["middle", Math.floor(hex.length / 2)],
      ["last", hex.length - 1],
    ];
    for (const replacement of ["O", "g", "-"]) {
      for (const [position, index] of positions) {
        invalid.push([
          `${vector.name}: ${replacement} at ${position} hex character`,
          replaceAt(hex, index, replacement),
        ]);
      }
    }
    invalid.push(
      [`${vector.name}: extra a at end`, `${hex}a`],
      [`${vector.name}: extra a at start`, `a${hex}`],
      [`${vector.name}: one hex character fewer`, hex.slice(0, -1)],
      [`${vector.name}: two hex characters fewer`, hex.slice(0, -2)],
    );
  }

  invalid.push(["vector 5 standard: 0x before compact hex", `0x${shortVector.compactHex}`]);
  const digitPositions = [
    ["first", 0],
    ["middle", Math.floor(shortVector.digits.length / 2)],
    ["last", shortVector.digits.length - 1],
  ];
  for (const [position, index] of digitPositions) {
    invalid.push([
      `vector 5 standard: O at ${position} digit`,
      replaceAt(shortVector.digits, index, "O"),
    ]);
  }
  invalid.push(
    ["vector 5 standard: one digit more", `${shortVector.digits}0`],
    ["vector 5 standard: x before digits", `x${shortVector.digits}`],
    ["vector 1 standard: one digit more", `${longVector.digits}0`],
  );

  // A paste is parsed whole; an invalid character or length is never trimmed away.
  for (const [label, text] of invalid) {
    assert.ok(parseSeedQrText(text) === null, label);
  }

  const controls = [];
  for (const vector of [shortVector, longVector]) {
    controls.push(
      [`${vector.name}: compact hex lower case`, vector.compactHex.toLowerCase(), vector, "compact-seedqr"],
      [`${vector.name}: compact hex upper case`, vector.compactHex.toUpperCase(), vector, "compact-seedqr"],
      [`${vector.name}: standard digits`, vector.digits, vector, "standard-seedqr"],
    );
  }
  for (const [label, text, vector, format] of controls) {
    const result = parseSeedQrText(text);
    assert.ok(result, label);
    assert.equal(result.format, format, label);
    assert.equal(wordsOf(result.indices), vector.words, label);
  }
});

test("a SeedQR at error correction level M is refused: the specification uses L", () => {
  const vector = spec.vectors.find((entry) => entry.name === "vector 4 standard");
  const { size, grid } = uqrGrid(vector.digits, { ecc: "M" });
  assert.equal(size, 25);
  const result = checkSeedQrGrid(grid, size);
  assert.equal(result.ok, false);
  assert.equal(result.reason, "ecc-level");
  assert.equal(result.ecc, "M");
  assert.equal(result.indices, null);
});

test("a refused copy lists only the fixed squares that are wrong", () => {
  const vector = spec.vectors.find((entry) => entry.name === "vector 1 standard");
  assert.equal(vector.size, 29, "vector 1 standard size");
  const grid = gridOf(vector.rows);
  const groups = codewordCells(29);
  const damaged = grid.slice();
  for (let group = 0; group < 8; group++) damaged[groups[group][0]] ^= 1;

  const refused = checkSeedQrGrid(damaged, 29);
  assert.equal(refused.ok, false, "eight damaged codewords");
  assert.equal(refused.reason, "too-many-errors", "eight damaged codewords");
  assert.equal(refused.indices, null, "eight damaged codewords");
  assert.deepEqual(refused.differences, [], "eight damaged codewords");

  const fixedDamaged = damaged.slice();
  fixedDamaged[0] ^= 1;
  fixedDamaged[21 * 29 + 8] ^= 1;
  const fixedResult = checkSeedQrGrid(fixedDamaged, 29);
  assert.equal(fixedResult.ok, false, "fixed squares");
  assert.equal(fixedResult.reason, "too-many-errors", "fixed squares");
  assert.equal(fixedResult.indices, null, "fixed squares");
  assert.deepEqual(fixedResult.differences, [
    { row: 0, col: 0, dark: true, region: "finder" },
    { row: 21, col: 8, dark: true, region: "dark" },
  ], "fixed squares");

  const vector4 = spec.vectors.find((entry) => entry.name === "vector 4 standard");
  const cases = [
    ["not a SeedQR", uqrGrid("https://example.com/seedqr", { minVersion: 2, maxVersion: 2, boostEcc: false }), "not-seedqr"],
    ["level M", uqrGrid(vector4.digits, { ecc: "M", boostEcc: false }), "ecc-level"],
  ];
  for (const [label, { size, grid: encoded }, reason] of cases) {
    assert.ok([21, 25, 29].includes(size), label);
    const result = checkSeedQrGrid(encoded, size);
    assert.equal(result.ok, false, label);
    assert.equal(result.reason, reason, label);
    assert.equal(result.indices, null, label);
    assert.deepEqual(result.differences, [], label);
  }

  const wrongSize = checkSeedQrGrid(new Uint8Array(33 * 33), 33);
  assert.equal(wrongSize.ok, false, "wrong size");
  assert.equal(wrongSize.reason, "size", "wrong size");
  assert.equal(wrongSize.indices, null, "wrong size");
  assert.deepEqual(wrongSize.differences, [], "wrong size");
});

test("nine wrong codewords are refused even where the search for their places fails", () => {
  const vector = spec.vectors.find((entry) => entry.name === "vector 1 standard");
  const cells = [309, 516, 214, 261, 625, 389, 341, 365, 13];
  const groups = codewordCells(29);
  const groupNumbers = cells.map((cell) => groups.findIndex((group) => group.includes(cell)));
  assert.ok(groupNumbers.every((group) => group >= 0), "all nine squares are data squares");
  assert.equal(new Set(groupNumbers).size, 9, "the squares belong to nine different codewords");

  const flipped = gridOf(vector.rows);
  for (const cell of cells) flipped[cell] ^= 1;
  const result = checkSeedQrGrid(flipped, 29);
  assert.equal(result.ok, false, "nine damaged codewords");
  assert.equal(result.reason, "too-many-errors", "nine damaged codewords");
  assert.equal(result.correctedCodewords, null, "nine damaged codewords");
  assert.equal(result.indices, null, "nine damaged codewords");
});

test("three wrong format squares in both copies are read, four in both are not", () => {
  const vector = spec.vectors.find((entry) => entry.name === "vector 4 standard");
  const grid = gridOf(vector.rows);
  const layout = seedQrLayout(vector.size);
  const flipFormat = (nearBits, farBits) => {
    const flipped = grid.slice();
    for (const bit of nearBits) flipped[layout.formatNear[bit]] ^= 1;
    for (const bit of farBits) flipped[layout.formatFar[bit]] ^= 1;
    return flipped;
  };

  const three = [0, 1, 2];
  const read = checkSeedQrGrid(flipFormat(three, three), vector.size);
  assert.equal(read.ok, true, "three errors in each format copy");
  assert.equal(wordsOf(read.indices), vector.words, "three errors in each format copy");
  assert.equal(read.formatBitErrors, 6, "three errors in each format copy");
  const expectedCells = [
    ...three.map((bit) => layout.formatNear[bit]),
    ...three.map((bit) => layout.formatFar[bit]),
  ].map((cell) => `${Math.floor(cell / vector.size)},${cell % vector.size}`).sort();
  assert.deepEqual(cellsOf(read.differences), expectedCells, "three errors in each format copy");
  assert.ok(read.differences.every(({ region }) => region === "format"), "only format squares differ");

  const four = [0, 1, 2, 3];
  const refused = checkSeedQrGrid(flipFormat(four, four), vector.size);
  // This pattern is at least four squares away from every valid format word.
  assert.equal(refused.ok, false, "four errors in each format copy");
  assert.equal(refused.reason, "format", "four errors in each format copy");
  assert.equal(refused.indices, null, "four errors in each format copy");
  assert.equal(refused.ecc, null, "four errors in each format copy");
  assert.equal(refused.mask, null, "four errors in each format copy");

  const asymmetric = [
    ["three near and four far", three, four],
    ["four near and three far", four, three],
  ];
  for (const [label, nearBits, farBits] of asymmetric) {
    const result = checkSeedQrGrid(flipFormat(nearBits, farBits), vector.size);
    assert.equal(result.ok, true, label);
    assert.equal(wordsOf(result.indices), vector.words, label);
    assert.equal(result.formatBitErrors, 7, label);
    assert.equal(result.differences.length, 7, label);
    assert.ok(result.differences.every(({ region }) => region === "format"), label);
  }
});

test("a refused copy names its wrong format square", () => {
  const vector = spec.vectors.find((entry) => entry.name === "vector 1 standard");
  const grid = gridOf(vector.rows);
  const groups = codewordCells(29);
  const damaged = grid.slice();
  for (let group = 0; group < 8; group++) damaged[groups[group][0]] ^= 1;

  const layout = seedQrLayout(29);
  const formatCells = [...layout.formatNear, ...layout.formatFar];
  assert.equal(formatCells.length, 30, "both format copies have 15 squares");
  for (const cell of formatCells) {
    const row = Math.floor(cell / 29);
    const col = cell % 29;
    const label = `format square ${row},${col}`;
    const flipped = damaged.slice();
    flipped[cell] ^= 1;
    const result = checkSeedQrGrid(flipped, 29);
    assert.equal(result.ok, false, label);
    assert.equal(result.reason, "too-many-errors", label);
    assert.equal(result.indices, null, label);
    assert.equal(result.formatBitErrors, 1, label);
    assert.deepEqual(result.differences, [
      { row, col, dark: grid[cell] === 1, region: "format" },
    ], label);
  }
});

test("nothing that held the seed is left after a check", () => {
  const withFillNotes = (fn) => {
    const notes = [];
    const uint8Prototype = Uint8Array.prototype;
    const uint16Prototype = Uint16Array.prototype;
    const typedFill = Object.getPrototypeOf(uint8Prototype).fill;
    const arrayFill = Array.prototype.fill;
    // Only fill(0) without a range is the full wipe used for secret buffers.
    const wrap = (original) => function (value) {
      if (arguments.length === 1 && value === 0) {
        notes.push({ object: this, before: this.slice() });
      }
      return original.apply(this, arguments);
    };
    try {
      uint8Prototype.fill = wrap(typedFill);
      uint16Prototype.fill = wrap(typedFill);
      Array.prototype.fill = wrap(arrayFill);
      return { value: fn(), notes };
    } finally {
      delete uint8Prototype.fill;
      delete uint16Prototype.fill;
      Array.prototype.fill = arrayFill;
    }
  };
  const sameContents = (left, right) => left.length === right.length
    && Array.from(left).every((value, index) => value === right[index]);
  const uint8Note = (expected) => ({ object, before }) => object instanceof Uint8Array
    && before instanceof Uint8Array && sameContents(before, expected);
  const arrayNote = (expected) => ({ object, before }) => Array.isArray(object)
    && Array.isArray(before) && sameContents(before, expected);
  const requireZeroedNote = (notes, label, matches) => {
    const note = notes.find(matches);
    assert.ok(note, label);
    assert.ok(Array.from(note.object).every((value) => value === 0), label);
  };

  const compact = spec.vectors.find((entry) => entry.kind === "compact" && entry.size === 21);
  assert.ok(compact, "a 21-square compact vector");
  const entropy = Uint8Array.from(compact.compactHex.match(/../g), (pair) => parseInt(pair, 16));
  assert.equal(entropy.length, 16, "compact entropy length");
  const grid = gridOf(compact.rows);
  const checked = withFillNotes(() => checkSeedQrGrid(grid, 21));
  const result = checked.value;
  assert.equal(result.ok, true, "compact grid check");
  requireZeroedNote(checked.notes, "check wipes the entropy Uint8Array", uint8Note(entropy));
  const entropyArrays = new Set(checked.notes.filter(arrayNote(entropy)).map(({ object }) => object));
  assert.equal(entropyArrays.size, 2, "check wipes two distinct entropy Arrays");
  for (const object of entropyArrays) {
    assert.ok(object.every((value) => value === 0), "both entropy Arrays are zeroed");
  }
  requireZeroedNote(checked.notes, "check wipes 26 nonzero codewords", ({ object, before }) =>
    object instanceof Uint8Array && before instanceof Uint8Array
    && before.length === 26 && before.some((value) => value !== 0));
  requireZeroedNote(checked.notes, "check wipes the re-encoded grid", uint8Note(grid));
  assert.ok(checked.notes.every(({ object }) => object !== result.indices), "returned indices are not wiped");
  assert.equal(wordsOf(result.indices), compact.words, "returned indices still give the words");

  const parsedCompact = withFillNotes(() => parseSeedQrText(compact.compactHex));
  assert.ok(parsedCompact.value, "compact text parses");
  requireZeroedNote(parsedCompact.notes, "compact text bytes are wiped", uint8Note(entropy));

  const digitBytes = new TextEncoder().encode(compact.digits);
  assert.equal(digitBytes.length, 48, "standard digit byte length");
  const parsedDigits = withFillNotes(() => parseSeedQrText(compact.digits));
  assert.ok(parsedDigits.value, "standard digits parse");
  requireZeroedNote(parsedDigits.notes, "standard digit bytes are wiped", uint8Note(digitBytes));

  const phrase = `${"zoo ".repeat(11)}wrong`;
  const phraseGrid = uqrGrid(Array.from(new TextEncoder().encode(phrase)), { minVersion: 3, maxVersion: 3 });
  assert.equal(phraseGrid.size, 29, "phrase QR size");
  const phraseCheck = withFillNotes(() => checkSeedQrGrid(phraseGrid.grid, 29));
  assert.equal(phraseCheck.value.ok, false, "phrase text is not a SeedQR");
  assert.equal(phraseCheck.value.reason, "not-seedqr", "phrase text is not a SeedQR");
  assert.equal(phraseCheck.value.indices, null, "phrase text is not a SeedQR");
  const phraseIndices = Uint16Array.from([...Array(11).fill(2047), 2037]);
  const phraseControl = withFillNotes(() => classifyQrPayload(new TextEncoder().encode(phrase)));
  assert.equal(phraseControl.value.format, "words", "phrase control classification");
  assert.deepEqual(phraseControl.value.indices, phraseIndices, "control indices are not wiped");
  const phraseIndexNote = ({ object, before }) => object instanceof Uint16Array
    && before instanceof Uint16Array && sameContents(before, phraseIndices);
  const wipedPhraseIndices = (notes) => new Set(notes.filter(phraseIndexNote)
    .map(({ object }) => object));
  const controlWipes = wipedPhraseIndices(phraseControl.notes);
  const checkWipes = wipedPhraseIndices(phraseCheck.notes);
  assert.equal(checkWipes.size, controlWipes.size + 1,
    "check wipes one more phrase index buffer than the classifier");
  for (const object of [...controlWipes, ...checkWipes]) {
    assert.ok(object.every((value) => value === 0), "phrase word index buffers are zeroed");
  }

  const reference = withFillNotes(() => seedQrReferenceGrid("compact-seedqr", result.indices));
  requireZeroedNote(reference.notes, "reference wipes the entropy Uint8Array", uint8Note(entropy));
  requireZeroedNote(reference.notes, "reference wipes the entropy Array", arrayNote(entropy));
});

test("a reference grid needs 12 or 24 indices and a known format, and refusals name their level", () => {
  const validIndices = Uint16Array.from([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]);
  assert.throws(
    () => seedQrReferenceGrid("standard-seedqr", Array.from(validIndices)),
    RangeError,
    "a plain array is refused",
  );
  assert.throws(
    () => seedQrReferenceGrid("standard-seedqr", new Uint8Array(12)),
    RangeError,
    "a Uint8Array is refused",
  );
  for (const length of [0, 11, 13, 15, 23, 25]) {
    const label = `${length} indices`;
    assert.throws(
      () => seedQrReferenceGrid("standard-seedqr", new Uint16Array(length)),
      RangeError,
      label,
    );
  }
  for (const format of ["text", "", undefined]) {
    const label = `format ${String(format)}`;
    assert.throws(() => seedQrReferenceGrid(format, validIndices), RangeError, label);
  }

  const vector = spec.vectors.find((entry) => entry.name === "vector 4 standard");
  const options = { minVersion: 3, maxVersion: 3, boostEcc: false };
  let levelH;
  try {
    levelH = uqrGrid(vector.digits, { ...options, ecc: "H" });
  } catch {
    levelH = uqrGrid("123", { ...options, ecc: "H" });
  }
  const levelQ = uqrGrid(vector.digits, { ...options, ecc: "Q" });
  for (const [level, encoded] of [["H", levelH], ["Q", levelQ]]) {
    const label = `level ${level}`;
    assert.equal(encoded.size, 29, label);
    const result = checkSeedQrGrid(encoded.grid, encoded.size);
    assert.equal(result.ok, false, label);
    assert.equal(result.reason, "ecc-level", label);
    assert.equal(result.indices, null, label);
    assert.equal(result.ecc, level, label);
  }
});

test("a SeedQR drawn mirrored is refused rather than read", () => {
  const vector = spec.vectors.find((entry) => entry.name === "vector 5 standard");
  const grid = gridOf(vector.rows), size = vector.size, mirrored = new Uint8Array(grid.length);
  for (let row = 0; row < size; row++) for (let col = 0; col < size; col++) mirrored[row * size + col] = grid[row * size + (size - 1 - col)];
  const result = checkSeedQrGrid(mirrored, size);
  assert.equal(result.ok, false);
  assert.equal(result.indices, null);
});
