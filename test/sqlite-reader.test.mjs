// Tests for src/js/sqlite-reader.js using Node's built-in test runner.
// Round-trip tests build databases with src/js/sqlite-writer.js and read them
// back; database-level cross-checks (including overflow pages and WAL mode,
// which the writer deliberately does not produce) create files with Python's
// sqlite3 module (the real SQLite C library) and compare the reader's rows
// against it. Run with `npm test`.
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const read = (path) => readFileSync(join(root, path), "utf8");
const readerSrc = read("src/js/sqlite-reader.js");
const writerSrc = read("src/js/sqlite-writer.js");

const loadModules = () =>
  new Function(`${writerSrc}\n${readerSrc}\nreturn { writer: hodlSqliteWriter, reader: hodlSqliteReader };`)();

const hex = (bytes) => Buffer.from(bytes).toString("hex");
const fromHex = (text) => new Uint8Array(Buffer.from(text, "hex"));

const PYTHON_SQLITE = (() => {
  const probe = spawnSync("python3", ["-c", "import sqlite3"], { stdio: "pipe" });
  return probe.status === 0;
})();

const MAIN_SQL = "CREATE TABLE main(key BLOB PRIMARY KEY NOT NULL, value BLOB NOT NULL)";

const makeDb = (rows, applicationId = 0xf9beb4d9) =>
  loadModules().writer.createDatabase({
    applicationId,
    tables: [{ name: "main", sql: MAIN_SQL, primaryKey: 0, rows }],
  });

const readMainHex = (db) =>
  loadModules().reader.readDatabase(db).readTable("main").map(([key, value]) => [hex(key), hex(value)]);

// Several small rows in one table: the `main` root is a single leaf page
// (page 2) and every cell's payload-length varint is one byte.
const PATCH_ROWS = [
  [fromHex("0776657273696f6e"), fromHex("ec460400")],
  [fromHex("0a6d696e76657273696f6e"), fromHex("ac970200")],
  [fromHex("05666c616769"), fromHex("0000000007000000")],
  [fromHex("036b6579"), fromHex("0178")],
];

// Rewrites one cell of a table leaf page in a writer-built database, growing
// it downward into the unallocated gap between the cell pointer array and
// the cell content area: the cells below it move down with it unchanged, and
// their cell-pointer entries and the content-area field move with them, so
// no other cell's bytes change. A negative pointerIndex names the lowest
// cell, the one the content-area field points at. makeNewCell gets the
// cell's current bytes and returns the (longer) replacement. All offsets
// below are page-relative except the ones indexing db itself.
const rewriteLeafCell = (db, pageNumber, pointerIndex, makeNewCell) => {
  const view = new DataView(db.buffer, db.byteOffset, db.length);
  const pageSize = view.getUint16(16, false);
  const base = (pageNumber - 1) * pageSize;
  const header = pageNumber === 1 ? 100 : 0; // page 1's b-tree header follows the 100-byte database header
  const cellCount = view.getUint16(base + header + 3, false);
  const contentStart = view.getUint16(base + header + 5, false);
  const pointerAt = (index) => view.getUint16(base + header + 8 + 2 * index, false);
  let index = pointerIndex;
  if (index < 0) {
    for (let i = 0; i < cellCount; i++) {
      if (pointerAt(i) === contentStart) { index = i; break; }
    }
  }
  assert.ok(index >= 0 && index < cellCount, "the named cell exists");
  const start = pointerAt(index);
  let end = pageSize; // the cell ends where the next cell up begins
  for (let i = 0; i < cellCount; i++) {
    const other = pointerAt(i);
    if (other > start && other < end) end = other;
  }
  const cell = db.slice(base + start, base + end);
  const replacement = makeNewCell(cell);
  const shift = replacement.length - cell.length;
  assert.ok(shift > 0, "the replacement cell is longer");
  assert.ok(header + 8 + 2 * cellCount < contentStart - shift, "the cell grows into the unallocated gap");
  db.copyWithin(base + contentStart - shift, base + contentStart, base + start);
  db.set(replacement, base + start - shift);
  for (let i = 0; i < cellCount; i++) {
    if (pointerAt(i) <= start) view.setUint16(base + header + 8 + 2 * i, pointerAt(i) - shift, false);
  }
  view.setUint16(base + header + 5, contentStart - shift, false);
};

// Enough rows that the `main` root of a writer-built database is an
// interior page (the shape of the multi-page round-trip test below).
const BIG_ROWS = (() => {
  const rows = [];
  for (let i = 0; i < 500; i++) {
    const key = new Uint8Array(40);
    key[0] = 7;
    new DataView(key.buffer).setUint32(36, i, false);
    rows.push([key, new Uint8Array(120).fill(i & 0xff)]);
  }
  return rows;
})();

// Finds the schema cell of the named row on page 1 of a writer-built
// database and returns the file offsets of its record header's serial-type
// bytes (headerAt) and of its rootpage body byte (rootPageBodyAt), asserting
// the shape the patches below rely on: five columns, one-byte TEXT serial
// types for type, name and table name, and the one-byte integer serial
// type 1 for the root page.
const schemaCellOffsets = (db, name) => {
  const { reader } = loadModules();
  const view = new DataView(db.buffer, db.byteOffset, db.length);
  assert.equal(db[100], 0x0d, "page 1 is a single leaf page");
  const cellCount = view.getUint16(103, false);
  for (let i = 0; i < cellCount; i++) {
    const cellAt = view.getUint16(108 + 2 * i, false); // on page 1 the file offset is the page offset
    const payloadLength = reader.readVarint(db, cellAt);
    const rowid = reader.readVarint(db, payloadLength.next);
    const recordAt = rowid.next;
    const headerLength = reader.readVarint(db, recordAt);
    const headerAt = headerLength.next;
    const headerEnd = recordAt + Number(headerLength.value);
    const types = [];
    let at = headerAt;
    while (at < headerEnd) {
      const type = reader.readVarint(db, at);
      types.push({ value: type.value, at, next: type.next });
      at = type.next;
    }
    assert.equal(types.length, 5, "a schema row has five columns");
    const textLength = (index) => {
      assert.equal(types[index].next - types[index].at, 1, "a one-byte serial-type varint");
      assert.ok(types[index].value >= 13n && types[index].value % 2n === 1n, "a TEXT serial type");
      return (Number(types[index].value) - 13) / 2;
    };
    const nameAt = headerEnd + textLength(0);
    const nameLength = textLength(1);
    if (Buffer.from(db.subarray(nameAt, nameAt + nameLength)).toString("utf8") !== name) continue;
    textLength(2);
    assert.equal(types[3].next - types[3].at, 1, "the rootpage serial type is a one-byte varint");
    assert.equal(types[3].value, 1n, "the rootpage serial type is the one-byte integer type 1");
    return { headerAt, rootPageBodyAt: headerEnd + textLength(0) + textLength(1) + textLength(2) };
  }
  throw new Error(`no schema row named ${name}`);
};

test("never generates network traffic", () => {
  assert.doesNotMatch(readerSrc, /\bfetch\b|XMLHttpRequest|WebSocket|RTCPeerConnection|sendBeacon|WebTransport/);
});

test("the build inlines the reader next to the writer", () => {
  const build = read("scripts/build.mjs");
  const template = read("src/index.html");
  assert.match(build, /sqlite-reader\.js/);
  assert.match(build, /JS_SQLITE_READER/);
  assert.match(template, /\/\*@@JS_SQLITE_READER@@\*\//);
});

test("round-trips a wallet-shaped database", () => {
  const rows = [
    [fromHex("0776657273696f6e"), fromHex("ec460400")],
    [fromHex("0a6d696e76657273696f6e"), fromHex("ac970200")],
    [fromHex("05666c616769"), fromHex("0000000007000000")],
  ];
  const db = makeDb(rows);
  const read = loadModules().reader.readDatabase(db);
  assert.equal(read.pageSize, 4096);
  assert.equal(read.applicationId, 0xf9beb4d9);
  assert.equal(read.userVersion, 0);
  assert.equal(read.readVersion, 1);
  assert.deepEqual(
    read.schema.map(({ type, name }) => [type, name]),
    [["table", "main"], ["index", "sqlite_autoindex_main_1"]],
  );
  assert.deepEqual(
    read.readTable("main").map(([key, value]) => [hex(key), hex(value)]),
    rows.map(([key, value]) => [hex(key), hex(value)]),
  );
});

test("round-trips a multi-page b-tree with an interior level", () => {
  const rows = [];
  for (let i = 0; i < 500; i++) {
    const key = new Uint8Array(40);
    key[0] = 7;
    new DataView(key.buffer).setUint32(36, i, false);
    const value = new Uint8Array(120).fill(i & 0xff);
    rows.push([key, value]);
  }
  const db = makeDb(rows);
  assert.ok(db.length > 4096 * 3, "fixture must span several pages");
  assert.deepEqual(readMainHex(db), rows.map(([key, value]) => [hex(key), hex(value)]));
});

test("decodes every serial type the writer cannot produce", { skip: !PYTHON_SQLITE }, () => {
  // nulls, negative and wide integers, floats, empty and non-ASCII text.
  const dir = mkdtempSync(join(tmpdir(), "entropylab-sqliteread-"));
  const file = join(dir, "types.db");
  try {
    execFileSync("python3", [
      "-c",
      `
import sqlite3, sys
con = sqlite3.connect(sys.argv[1])
con.execute("CREATE TABLE t(a, b, c, d, e, f)")
con.execute("INSERT INTO t VALUES (NULL, -1, 4611686018427387904, 1.5, '', 'héllo')")
con.commit(); con.close()
`,
      file,
    ]);
    const db = new Uint8Array(readFileSync(file));
    const rows = loadModules().reader.readDatabase(db).readTable("t");
    assert.equal(rows.length, 1);
    const [a, b, c, d, e, f] = rows[0];
    assert.equal(a, null);
    assert.equal(b, -1);
    assert.equal(c, 2n ** 62n);
    assert.equal(d, 1.5);
    assert.equal(e, "");
    assert.equal(f, "héllo");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("follows overflow page chains for large records", { skip: !PYTHON_SQLITE }, () => {
  const dir = mkdtempSync(join(tmpdir(), "entropylab-sqliteread-"));
  const file = join(dir, "overflow.db");
  const payload = "ab".repeat(20000); // 40 KB blob: many overflow pages
  try {
    execFileSync("python3", [
      "-c",
      `
import sqlite3, sys
con = sqlite3.connect(sys.argv[1])
con.execute("CREATE TABLE main(key BLOB PRIMARY KEY NOT NULL, value BLOB NOT NULL)")
con.execute("INSERT INTO main VALUES (x'03626967', x'" + "ab" * 20000 + "')")
con.commit(); con.close()
`,
      file,
    ]);
    const db = new Uint8Array(readFileSync(file));
    const rows = readMainHex(db);
    assert.deepEqual(rows, [["03626967", payload]]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("reads a WAL-mode database and reports the journal mode", { skip: !PYTHON_SQLITE }, () => {
  const dir = mkdtempSync(join(tmpdir(), "entropylab-sqliteread-"));
  const file = join(dir, "wal.db");
  try {
    execFileSync("python3", [
      "-c",
      `
import sqlite3, sys
con = sqlite3.connect(sys.argv[1])
con.execute("PRAGMA journal_mode=WAL")
con.execute("CREATE TABLE main(key BLOB PRIMARY KEY NOT NULL, value BLOB NOT NULL)")
con.execute("INSERT INTO main VALUES (x'0776657273696f6e', x'ec460400')")
con.commit()
con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
con.close()
`,
      file,
    ]);
    const db = new Uint8Array(readFileSync(file));
    const read = loadModules().reader.readDatabase(db);
    assert.equal(read.readVersion, 2);
    assert.deepEqual(readMainHex(db), [["0776657273696f6e", "ec460400"]]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("reader output matches the real SQLite library row for row", { skip: !PYTHON_SQLITE }, () => {
  const rows = [];
  for (let i = 0; i < 80; i++) {
    const key = new Uint8Array([5, 105, 110, 100, 101, 120, i]);
    rows.push([key, new Uint8Array(200).fill(i)]);
  }
  const db = makeDb(rows, 0x0b110907);
  const dir = mkdtempSync(join(tmpdir(), "entropylab-sqliteread-"));
  const file = join(dir, "check.db");
  writeFileSync(file, db);
  try {
    const out = execFileSync(
      "python3",
      [
        "-c",
        `
import sqlite3, json, sys
con = sqlite3.connect(sys.argv[1])
result = {
  "integrity": con.execute("PRAGMA integrity_check").fetchone()[0],
  "app_id": con.execute("PRAGMA application_id").fetchone()[0] & 0xFFFFFFFF,
  "rows": [[k.hex(), v.hex()] for k, v in con.execute("SELECT key, value FROM main")],
}
con.close()
print(json.dumps(result))
`,
        file,
      ],
      { encoding: "utf8", maxBuffer: 1 << 26 },
    );
    const report = JSON.parse(out);
    assert.equal(report.integrity, "ok");
    const read = loadModules().reader.readDatabase(db);
    assert.equal(read.applicationId, report.app_id);
    assert.deepEqual(readMainHex(db), report.rows);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("repeated cell pointers cannot copy more record bytes than the file holds", () => {
  const { reader } = loadModules();
  const normal = makeDb(BIG_ROWS);
  assert.deepEqual(
    readMainHex(normal),
    BIG_ROWS.map(([key, value]) => [hex(key), hex(value)]),
    "a sound file whose rows fill most of its pages still reads",
  );

  const valueBytes = 300;
  const db = makeDb([[fromHex("036b6579"), new Uint8Array(valueBytes).fill(0x61)]]);
  const view = new DataView(db.buffer, db.byteOffset, db.length);
  const pageSize = view.getUint16(16, false);
  const base = pageSize; // Page 2 is the one-page main table.
  assert.equal(db[base], 0x0d);
  const cell = view.getUint16(base + 8, false);
  const cellCount = Math.floor(db.length / valueBytes) + 1;
  assert.ok(8 + 2 * cellCount < view.getUint16(base + 5, false), "the pointer array fits before the cell");
  view.setUint16(base + 3, cellCount, false);
  for (let i = 0; i < cellCount; i++) view.setUint16(base + 8 + 2 * i, cell, false);
  assert.throws(
    () => reader.readDatabase(db).readTable("main"),
    (error) => {
      assert.equal(error.message, "sqlite read: the records are larger than the file (corrupt page)");
      return true;
    },
  );
});

test("rejects files that are not SQLite databases", () => {
  const { reader } = loadModules();
  assert.throws(() => reader.readDatabase(new Uint8Array(100)), /too small/);
  // Berkeley DB hash magic (legacy wallet.dat) must not parse as SQLite.
  const bdb = new Uint8Array(4096);
  bdb.set(fromHex("00053162"), 12);
  assert.throws(() => reader.readDatabase(bdb), /bad magic/);
  const truncated = makeDb([[fromHex("036b6579"), fromHex("0178")]]).slice(0, 5000);
  assert.throws(() => reader.readDatabase(truncated), /whole number of pages/);
});

test("rejects structural corruption instead of guessing", () => {
  const { reader } = loadModules();
  const db = makeDb([[fromHex("036b6579"), fromHex("0178")]]);
  // Point the main table's root at a page beyond the file.
  const corrupt = new Uint8Array(db);
  // sqlite_master row sits on page 1; flip the schema cookie path instead:
  // corrupt the page-1 b-tree header type byte (offset 100).
  corrupt[100] = 0x06;
  assert.throws(() => reader.readDatabase(corrupt), /unexpected page type/);
  // A bogus page size is refused outright.
  const badPageSize = new Uint8Array(db);
  badPageSize[16] = 0x00;
  badPageSize[17] = 0x03;
  assert.throws(() => reader.readDatabase(badPageSize), /page size/);
  // The header length counts its own varint, so 0 is corrupt; 1 is the
  // legitimate empty header of a zero-column record.
  assert.throws(() => reader.decodeRecord(Uint8Array.of(0)), /header length mismatch/);
  assert.throws(() => reader.decodeRecord(Uint8Array.of(0, 1, 2)), /header length mismatch/);
  assert.deepEqual(reader.decodeRecord(Uint8Array.of(1)), []);
});

// The shortest-form rule through the public surface: one 1-byte integer
// column (header length 2, serial type 1, value 42) decodes exactly, and
// every padded or over-long form of the same record is refused.
test("decodeRecord refuses padded header varints and a record with trailing bytes", () => {
  const { reader } = loadModules();
  assert.deepEqual(reader.decodeRecord(Uint8Array.of(2, 1, 42)), [42], "the exact record still decodes");
  // The header length 2 in a padded two-byte form.
  assert.throws(() => reader.decodeRecord(Uint8Array.of(0x80, 2, 1, 42)), /record header is not in its shortest form/);
  // The serial type 1 in a padded two-byte form (the header length counts it).
  assert.throws(() => reader.decodeRecord(Uint8Array.of(3, 0x80, 1, 42)), /record header is not in its shortest form/);
  // One trailing byte after the last column.
  assert.throws(() => reader.decodeRecord(Uint8Array.of(2, 1, 42, 0)), /record does not fill its payload/);
});

// File level: the lowest cell of the `main` root leaf (page 2) gets a 0x80
// byte in front of its one-byte payload length, a padded two-byte form that
// reads as the same length under both varint loops.
test("refuses a table leaf cell whose payload length is a padded two-byte varint", () => {
  const db = makeDb(PATCH_ROWS);
  assert.deepEqual(readMainHex(db), PATCH_ROWS.map(([key, value]) => [hex(key), hex(value)]), "the unpatched file reads fine");
  rewriteLeafCell(db, 2, -1, (cell) => {
    assert.ok(cell[0] < 0x80, "the payload length is a one-byte varint");
    const padded = new Uint8Array(cell.length + 1);
    padded[0] = 0x80;
    padded.set(cell, 1);
    return padded;
  });
  const read = loadModules().reader.readDatabase(db);
  assert.throws(() => read.readTable("main"), /payload length is not in its shortest form/);
});

// The same move with eight 0x80 bytes in front of a one-byte length: a
// padded nine-byte form, still the same length under both readings.
test("refuses a table leaf cell whose payload length is a padded nine-byte varint", () => {
  const db = makeDb(PATCH_ROWS);
  assert.deepEqual(readMainHex(db), PATCH_ROWS.map(([key, value]) => [hex(key), hex(value)]), "the unpatched file reads fine");
  rewriteLeafCell(db, 2, -1, (cell) => {
    assert.ok(cell[0] < 0x80, "the payload length is one byte, below 128");
    const padded = new Uint8Array(cell.length + 8);
    padded.fill(0x80, 0, 8);
    padded.set(cell, 8);
    return padded;
  });
  const read = loadModules().reader.readDatabase(db);
  assert.throws(() => read.readTable("main"), /payload length is not in its shortest form/);
});

// The slack: the lowest cell grows one byte of payload its record does not
// fill (the one-byte length goes up by one and a 0x00 byte is appended).
test("refuses a record that does not fill its cell payload", () => {
  const db = makeDb(PATCH_ROWS);
  assert.deepEqual(readMainHex(db), PATCH_ROWS.map(([key, value]) => [hex(key), hex(value)]), "the unpatched file reads fine");
  rewriteLeafCell(db, 2, -1, (cell) => {
    assert.ok(cell[0] < 0x7f, "the payload length is one byte, below 127");
    const grown = new Uint8Array(cell.length + 1);
    grown[0] = cell[0] + 1;
    grown.set(cell.subarray(1), 1);
    grown[grown.length - 1] = 0x00;
    return grown;
  });
  const read = loadModules().reader.readDatabase(db);
  assert.throws(() => read.readTable("main"), /record does not fill its payload/);
});

// A schema row's rootpage must be a stored integer: SQLite converts a
// non-integer rootpage its own way (the one-byte BLOB x'32' reads as the
// text digit "2", page 2), so any other storage can read as two different
// pages on the two sides -- one file, two wallets.
test("refuses a schema row whose rootpage is stored as a BLOB", () => {
  const db = makeDb(PATCH_ROWS);
  assert.deepEqual(readMainHex(db), PATCH_ROWS.map(([key, value]) => [hex(key), hex(value)]), "the unpatched file reads fine");
  const { headerAt, rootPageBodyAt } = schemaCellOffsets(db, "main");
  assert.equal(db[headerAt + 3], 1, "the rootpage serial type is the one-byte integer type 1");
  assert.equal(db[rootPageBodyAt], 2, "the body byte is the root page number");
  db[headerAt + 3] = 14; // a one-byte BLOB, same length
  db[rootPageBodyAt] = 0x32;
  assert.throws(() => loadModules().reader.readDatabase(db), /schema row has no integer root page/);
});

// The same divergence with a one-byte TEXT rootpage: the digit "2".
test("refuses a schema row whose rootpage is stored as TEXT", () => {
  const db = makeDb(PATCH_ROWS);
  assert.deepEqual(readMainHex(db), PATCH_ROWS.map(([key, value]) => [hex(key), hex(value)]), "the unpatched file reads fine");
  const { headerAt, rootPageBodyAt } = schemaCellOffsets(db, "main");
  db[headerAt + 3] = 15; // a one-byte TEXT, same length
  db[rootPageBodyAt] = 0x32; // the digit "2"
  assert.throws(() => loadModules().reader.readDatabase(db), /schema row has no integer root page/);
});

// The type column must be TEXT: a BLOB of the same length is not the string
// "table".
test("refuses a schema row whose type column is not TEXT", () => {
  const db = makeDb(PATCH_ROWS);
  assert.deepEqual(readMainHex(db), PATCH_ROWS.map(([key, value]) => [hex(key), hex(value)]), "the unpatched file reads fine");
  const { headerAt } = schemaCellOffsets(db, "main");
  assert.equal(db[headerAt], 23, 'the type column is the five-byte TEXT "table"');
  db[headerAt] = 22; // a five-byte BLOB, same length
  assert.throws(() => loadModules().reader.readDatabase(db), /malformed schema row/);
});

// The name column must be TEXT as well: a BLOB of the same length is not
// the string "main". (Pins existing behaviour: the malformed-schema-row
// check already refuses it.)
test("refuses a schema row whose name column is not TEXT", () => {
  const db = makeDb(PATCH_ROWS);
  assert.deepEqual(readMainHex(db), PATCH_ROWS.map(([key, value]) => [hex(key), hex(value)]), "the unpatched file reads fine");
  const { headerAt } = schemaCellOffsets(db, "main");
  assert.equal(db[headerAt + 1], 21, 'the name column is the four-byte TEXT "main"');
  db[headerAt + 1] = 20; // a four-byte BLOB, same length
  assert.throws(() => loadModules().reader.readDatabase(db), /malformed schema row/);
});

// The table-name column under the same rule. (Also pins existing behaviour.)
test("refuses a schema row whose table-name column is not TEXT", () => {
  const db = makeDb(PATCH_ROWS);
  assert.deepEqual(readMainHex(db), PATCH_ROWS.map(([key, value]) => [hex(key), hex(value)]), "the unpatched file reads fine");
  const { headerAt } = schemaCellOffsets(db, "main");
  assert.equal(db[headerAt + 2], 21, 'the table-name column is the four-byte TEXT "main"');
  db[headerAt + 2] = 20; // a four-byte BLOB, same length
  assert.throws(() => loadModules().reader.readDatabase(db), /malformed schema row/);
});

// A negative root page is no page at all. (Pins existing behaviour: the
// rootpage check already refuses negative integers.)
test("refuses a schema row whose rootpage is a negative integer", () => {
  const db = makeDb(PATCH_ROWS);
  assert.deepEqual(readMainHex(db), PATCH_ROWS.map(([key, value]) => [hex(key), hex(value)]), "the unpatched file reads fine");
  const { headerAt, rootPageBodyAt } = schemaCellOffsets(db, "main");
  assert.equal(db[headerAt + 3], 1, "the rootpage serial type stays the one-byte integer type 1");
  db[rootPageBodyAt] = 0xfe; // -2 as a one-byte signed integer
  assert.throws(() => loadModules().reader.readDatabase(db), /schema row has no integer root page/);
});

// An interior page's cell pointer is two bytes; the reader's DataView spans
// the whole file, so a pointer at or past the page end would read the child
// page number from the next page. SQLite masks or rejects such a pointer;
// the reader must refuse it. (The writer fixes the page size at 4096 -- it
// cannot be chosen -- so case (ii) uses the largest 16-bit pointer.)
test("refuses an interior cell pointer whose four bytes do not end inside the page", () => {
  const { reader } = loadModules();
  const build = () => {
    const db = makeDb(BIG_ROWS);
    const read = reader.readDatabase(db);
    const rootPage = read.schema.find((row) => row.type === "table" && row.name === "main").rootPage;
    assert.equal(db[(rootPage - 1) * read.pageSize], 0x05, "the `main` root is an interior page");
    assert.deepEqual(readMainHex(db), BIG_ROWS.map(([key, value]) => [hex(key), hex(value)]), "the unpatched file reads every row");
    return { db, rootPage, pageSize: read.pageSize };
  };
  { // (i) the four bytes straddle the page end.
    const { db, rootPage, pageSize } = build();
    const view = new DataView(db.buffer, db.byteOffset, db.length);
    view.setUint16((rootPage - 1) * pageSize + 12, pageSize - 2, false); // the first cell pointer
    assert.throws(() => reader.readDatabase(db).readTable("main"), /cell pointer is outside the page/);
  }
  { // (ii) a pointer at or above the page size, still fitting 16 bits.
    const { db, rootPage, pageSize } = build();
    const view = new DataView(db.buffer, db.byteOffset, db.length);
    view.setUint16((rootPage - 1) * pageSize + 12, 65535, false);
    assert.throws(() => reader.readDatabase(db).readTable("main"), /cell pointer is outside the page/);
  }
});

// Moves a table b-tree page's cell content down by `shift` bytes into
// the unallocated gap, adjusting the cell pointers and the content-area
// field: the writer packs cells to the very end of the page, where a
// reserved region would then sit.
const shiftCellsDown = (db, pageNumber, shift) => {
  const view = new DataView(db.buffer, db.byteOffset, db.length);
  const pageSize = view.getUint16(16, false);
  const base = (pageNumber - 1) * pageSize;
  const start = pageNumber === 1 ? 100 : 0;
  const type = db[base + start];
  assert.ok(type === 0x05 || type === 0x0d, "a table b-tree page");
  const pointerBase = start + (type === 0x05 ? 12 : 8);
  const cellCount = view.getUint16(base + start + 3, false);
  const contentStart = view.getUint16(base + start + 5, false);
  assert.ok(pointerBase + 2 * cellCount <= contentStart - shift, "the cells move into the unallocated gap");
  db.copyWithin(base + contentStart - shift, base + contentStart, base + pageSize);
  for (let i = 0; i < cellCount; i++) {
    const at = base + pointerBase + 2 * i;
    view.setUint16(at, view.getUint16(at, false) - shift, false);
  }
  view.setUint16(base + start + 5, contentStart - shift, false);
};

// The interior-pointer bound is the page's usable size (the page size minus
// the reserved bytes), not the page length: a pointer whose four bytes end
// inside the page but past the usable size reads the reserved region, which
// SQLite never reads as cell content. (Pins existing behaviour: the reader
// already checks against the usable size.)
test("the interior cell pointer bound is the usable size, not the page length", () => {
  const { reader } = loadModules();
  const db = makeDb(BIG_ROWS);
  const read = reader.readDatabase(db);
  const rootPage = read.schema.find((row) => row.type === "table" && row.name === "main").rootPage;
  assert.equal(db[(rootPage - 1) * read.pageSize], 0x05, "the `main` root is an interior page");
  // The leaf cells must move too: every table page's cells end at the usable size.
  for (let page = 1; page <= db.length / read.pageSize; page++) {
    const base = (page - 1) * read.pageSize;
    const start = page === 1 ? 100 : 0;
    const type = db[base + start];
    if (type === 0x05 || type === 0x0d) shiftCellsDown(db, page, 8);
  }
  db[20] = 8; // reserved bytes per page: the usable size is pageSize - 8
  assert.deepEqual(readMainHex(db), BIG_ROWS.map(([key, value]) => [hex(key), hex(value)]), "the file still reads every row");
  const view = new DataView(db.buffer, db.byteOffset, db.length);
  view.setUint16((rootPage - 1) * read.pageSize + 12, read.pageSize - 10, false); // the first cell pointer
  assert.throws(() => reader.readDatabase(db).readTable("main"), /cell pointer is outside the page/);
});

// A leading byte-order mark is text (U+FEFF), not an encoding flag: the
// decoder must not drop it, or EF BB BF + "table" would equal "table".
test("decodeRecord keeps a leading byte-order mark as U+FEFF", () => {
  const { reader } = loadModules();
  const values = reader.decodeRecord(Uint8Array.of(2, 21, 0xef, 0xbb, 0xbf, 0x61)); // one four-byte TEXT column
  assert.equal(values.length, 1);
  assert.equal(values[0].length, 2);
  assert.ok(values[0].startsWith("\ufeff"));
});

const assertExactReadError = (fn, message) => {
  assert.throws(fn, (error) => {
    assert.equal(error.message, message);
    return true;
  });
};

// The writer always uses 4096-byte pages. These fixtures build the SQLite
// header, leaf pages, cells and records directly for the other page sizes.
const handHeader = (pageSize, pageCount) => {
  const db = new Uint8Array(pageSize * pageCount);
  const view = new DataView(db.buffer, db.byteOffset, db.length);
  db.set(new TextEncoder().encode("SQLite format 3\0"), 0);
  view.setUint16(16, pageSize === 65536 ? 1 : pageSize, false);
  db[18] = 1;
  db[19] = 1;
  db[20] = 0;
  db[21] = 64;
  db[22] = 32;
  db[23] = 32;
  view.setUint32(28, pageCount, false);
  db[100] = 0x0d;
  return db;
};

const handLeaf = (db, pageSize, pageNumber, cells) => {
  const view = new DataView(db.buffer, db.byteOffset, db.length);
  const base = (pageNumber - 1) * pageSize;
  const start = pageNumber === 1 ? 100 : 0;
  db[base + start] = 0x0d;
  view.setUint16(base + start + 3, cells.length, false);
  let content = pageSize;
  for (let i = cells.length - 1; i >= 0; i--) {
    content -= cells[i].length;
    db.set(cells[i], base + content);
    view.setUint16(base + start + 8 + 2 * i, content, false);
  }
  // A zero content-area offset represents 65536 in a 65536-byte page.
  view.setUint16(base + start + 5, content === 65536 ? 0 : content, false);
};

// Every record and payload length in these fixtures has a one-byte varint.
const handRecord = (types, body) =>
  Uint8Array.from([types.length + 1, ...types, ...body]);
const handCell = (payload, rowid = [1]) =>
  Uint8Array.from([payload.length, ...rowid, ...payload]);

const HAND_MAIN_SQL = "CREATE TABLE main(key,value)";
const HAND_MAIN_ROW = [["036b6579", "0178"]];

const handSchemaCell = () => {
  const text = (value) => Array.from(new TextEncoder().encode(value));
  const sql = text(HAND_MAIN_SQL);
  return handCell(handRecord(
    [23, 21, 21, 1, 13 + 2 * sql.length],
    [...text("table"), ...text("main"), ...text("main"), 2, ...sql],
  ));
};

const makeHandDb = (pageSize, { table = false, rowid = [1] } = {}) => {
  const db = handHeader(pageSize, table ? 2 : 1);
  if (!table) {
    handLeaf(db, pageSize, 1, []);
    return db;
  }
  handLeaf(db, pageSize, 1, [handSchemaCell()]);
  // Header length 3, four- and two-byte BLOB serial types, then the row.
  const payload = Uint8Array.of(3, 20, 16, 0x03, 0x6b, 0x65, 0x79, 0x01, 0x78);
  handLeaf(db, pageSize, 2, [handCell(payload, rowid)]);
  return db;
};

test("refuses non-power-of-two page sizes even when the file contains whole pages", () => {
  const { reader } = loadModules();
  const cases = [
    [513, 513],
    [513, 1026],
    [768, 1536],
    [1000, 1000],
    [1000, 2000],
    [4097, 4097],
    [65535, 65535],
  ];
  for (const [pageSize, length] of cases) {
    const db = handHeader(pageSize, length / pageSize);
    assert.equal(db.length, length);
    assert.equal(db.length % pageSize, 0);
    assertExactReadError(
      () => reader.readDatabase(db),
      `sqlite read: unsupported page size ${pageSize}`,
    );
  }
});

test("reads hand-built databases with 65536-byte pages", () => {
  const { reader } = loadModules();
  const emptyBytes = makeHandDb(65536);
  assert.equal(emptyBytes.length, 65536);
  const empty = reader.readDatabase(emptyBytes);
  assert.equal(empty.pageSize, 65536);
  assert.equal(empty.pageCount, 1);
  assert.deepEqual(empty.schema, []);

  const db = makeHandDb(65536, { table: true });
  assert.equal(db.length, 2 * 65536);
  const read = reader.readDatabase(db);
  assert.equal(read.pageSize, 65536);
  assert.equal(read.pageCount, 2);
  assert.deepEqual(
    read.readTable("main").map(([key, value]) => [hex(key), hex(value)]),
    HAND_MAIN_ROW,
  );
});

test("reads hand-built databases with 512-byte pages", () => {
  const { reader } = loadModules();
  const emptyBytes = makeHandDb(512);
  assert.equal(emptyBytes.length, 512);
  const empty = reader.readDatabase(emptyBytes);
  assert.equal(empty.pageSize, 512);
  assert.equal(empty.pageCount, 1);
  assert.deepEqual(empty.schema, []);

  const db = makeHandDb(512, { table: true });
  assert.equal(db.length, 1024);
  const read = reader.readDatabase(db);
  assert.equal(read.pageSize, 512);
  assert.equal(read.pageCount, 2);
  assert.deepEqual(
    read.readTable("main").map(([key, value]) => [hex(key), hex(value)]),
    HAND_MAIN_ROW,
  );
});

test("refuses 511 bytes but accepts the 512-byte minimum", () => {
  const { reader } = loadModules();
  const valid = makeHandDb(512);
  const truncated = valid.slice(0, 511);
  assert.equal(truncated.length, 511);
  assertExactReadError(
    () => reader.readDatabase(truncated),
    "sqlite read: file too small for a database header",
  );
  const read = reader.readDatabase(valid);
  assert.equal(read.pageSize, 512);
  assert.equal(read.pageCount, 1);
  assert.deepEqual(read.schema, []);
});

test("readDatabase accepts Uint8Array and Buffer bytes only", () => {
  const { reader } = loadModules();
  const valid = makeHandDb(512);
  const invalid = [
    Array.from(valid),
    valid.buffer,
    new Uint8ClampedArray(valid),
    new Int8Array(valid),
    new DataView(valid.buffer, valid.byteOffset, valid.length),
    "SQLite format 3\0",
    null,
    undefined,
  ];
  for (const value of invalid) {
    assertExactReadError(
      () => reader.readDatabase(value),
      "sqlite read: expected a byte array",
    );
  }
  const buffered = reader.readDatabase(Buffer.from(valid));
  assert.equal(buffered.pageSize, 512);
  assert.equal(buffered.pageCount, 1);
  assert.deepEqual(buffered.schema, []);
});

test("reads real SQLite files with 512- and 65536-byte pages", { skip: !PYTHON_SQLITE }, () => {
  const dir = mkdtempSync(join(tmpdir(), "entropylab-sqliteread-"));
  try {
    for (const pageSize of [512, 65536]) {
      const file = join(dir, `pages-${pageSize}.db`);
      execFileSync("python3", [
        "-c",
        `
import sqlite3, sys
con = sqlite3.connect(sys.argv[1])
con.execute("PRAGMA page_size=" + sys.argv[2])
con.execute("CREATE TABLE main(key BLOB PRIMARY KEY NOT NULL, value BLOB NOT NULL)")
con.execute("INSERT INTO main VALUES (x'036b6579', x'0178')")
con.commit()
con.close()
`,
        file,
        String(pageSize),
      ]);
      const db = new Uint8Array(readFileSync(file));
      const read = loadModules().reader.readDatabase(db);
      assert.equal(read.pageSize, pageSize);
      assert.equal(read.pageCount, db.length / pageSize);
      assert.deepEqual(readMainHex(db), HAND_MAIN_ROW);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("decodeRecord keeps serial types 8 and 9 as zero and one columns", () => {
  const { reader } = loadModules();
  const cases = [
    [Uint8Array.of(2, 8), [0]],
    [Uint8Array.of(2, 9), [1]],
    [Uint8Array.of(3, 8, 9), [0, 1]],
    [Uint8Array.of(3, 9, 8), [1, 0]],
    [Uint8Array.of(5, 1, 8, 9, 1, 0x05, 0x07), [5, 0, 1, 7]],
  ];
  for (const [payload, expected] of cases) {
    const values = reader.decodeRecord(payload);
    assert.equal(values.length, expected.length);
    assert.deepEqual(values, expected);
  }
});

test("decodeRecord preserves eight-byte integers at the Number boundary", () => {
  const { reader } = loadModules();
  const cases = [
    ["001fffffffffffff", 9007199254740991, "number"],
    ["ffe0000000000001", -9007199254740991, "number"],
    ["0020000000000000", 9007199254740992n, "bigint"],
    ["ffe0000000000000", -9007199254740992n, "bigint"],
    ["7fffffffffffffff", 9223372036854775807n, "bigint"],
    ["8000000000000000", -9223372036854775808n, "bigint"],
  ];
  for (const [body, expected, kind] of cases) {
    const values = reader.decodeRecord(fromHex(`0206${body}`));
    assert.equal(values.length, 1);
    assert.equal(typeof values[0], kind);
    assert.equal(values[0], expected);
  }
});

test("decodeRecord refuses invalid UTF-8 and preserves a BOM in a name", () => {
  const { reader } = loadModules();
  assert.throws(
    () => reader.decodeRecord(Uint8Array.of(2, 17, 0xc3, 0x28)),
    (error) => {
      assert.ok(error instanceof TypeError);
      return true;
    },
  );
  const values = reader.decodeRecord(
    Uint8Array.of(2, 27, 0xef, 0xbb, 0xbf, 0x6d, 0x61, 0x69, 0x6e),
  );
  assert.equal(values.length, 1);
  assert.equal(values[0], "\ufeffmain");
  assert.notEqual(values[0], "main");
});

test("readVarint and table cells handle nine-byte varints", () => {
  const { reader } = loadModules();
  const nine = fromHex("ff".repeat(9));
  assert.deepEqual(reader.readVarint(nine, 0), {
    value: (1n << 64n) - 1n,
    next: 9,
  });
  const db = makeHandDb(512, { table: true, rowid: nine });
  const read = reader.readDatabase(db);
  assert.deepEqual(
    read.readTable("main").map(([key, value]) => [hex(key), hex(value)]),
    HAND_MAIN_ROW,
  );
});

test("decodeRecord distinguishes empty BLOB and empty TEXT columns", () => {
  const { reader } = loadModules();
  const blob = reader.decodeRecord(Uint8Array.of(2, 12));
  assert.equal(blob.length, 1);
  assert.ok(blob[0] instanceof Uint8Array);
  assert.equal(blob[0].length, 0);
  assert.deepEqual(blob[0], new Uint8Array(0));
  assert.deepEqual(reader.decodeRecord(Uint8Array.of(2, 13)), [""]);
  const both = reader.decodeRecord(Uint8Array.of(3, 12, 13));
  assert.equal(both.length, 2);
  assert.deepEqual(both, [new Uint8Array(0), ""]);
});

test("decodeRecord reports truncated varints and header overruns exactly", () => {
  const { reader } = loadModules();
  assertExactReadError(
    () => reader.decodeRecord(Uint8Array.of(0x81)),
    "sqlite read: truncated varint",
  );
  assertExactReadError(
    () => reader.decodeRecord(Uint8Array.of(0x03, 0x81)),
    "sqlite read: record header overruns payload",
  );
});

{
  const { reader } = loadModules();
  const S = 512;
  const SQL = "CREATE TABLE main(key BLOB, value BLOB)";
  const EXPECTED_ROW = [["aabbcc", "0102"]];
  const view = (file) => new DataView(file.buffer, file.byteOffset, file.length);
  const text = (value) => Array.from(new TextEncoder().encode(value));
  const refuse = (fn, message) => {
    assert.throws(fn, (error) => error.message === message);
  };

  const header = (pages, reserved = 0) => {
    const file = new Uint8Array(S * pages);
    file.set(text("SQLite format 3\0"), 0);
    view(file).setUint16(16, S, false);
    file[18] = 1;
    file[19] = 1;
    file[20] = reserved;
    file[21] = 64;
    file[22] = 32;
    file[23] = 32;
    view(file).setUint32(28, pages, false);
    return file;
  };

  const leaf = (file, pageNumber, cell, reserved = 0) => {
    const base = (pageNumber - 1) * S;
    const start = pageNumber === 1 ? 100 : 0;
    const content = cell === null ? S - reserved : S - reserved - cell.length;
    file[base + start] = 0x0d;
    view(file).setUint16(base + start + 3, cell === null ? 0 : 1, false);
    view(file).setUint16(base + start + 5, content, false);
    if (cell !== null) {
      file.set(cell, base + content);
      view(file).setUint16(base + start + 8, content, false);
    }
  };

  const schemaCell = (rootType = 1, rootBytes = [2]) => {
    const record = [
      6, 23, 21, 21, rootType, 91,
      ...text("table"), ...text("main"), ...text("main"),
      ...rootBytes, ...text(SQL),
    ];
    return Uint8Array.from([record.length, 1, ...record]);
  };

  const rowCell = Uint8Array.of(8, 1, 3, 18, 16, 0xaa, 0xbb, 0xcc, 0x01, 0x02);

  const emptyDatabase = (reserved = 0) => {
    const file = header(1, reserved);
    leaf(file, 1, null, reserved);
    return file;
  };

  const oneTableDatabase = (pages = 2, { reserved = 0, rootType = 1, rootBytes = [2] } = {}) => {
    const file = header(pages, reserved);
    leaf(file, 1, schemaCell(rootType, rootBytes), reserved);
    for (let page = 2; page <= pages; page++) leaf(file, page, rowCell, reserved);
    return file;
  };

  const interiorDatabase = (rightmostChild) => {
    const file = oneTableDatabase(3);
    file.fill(0, S, 2 * S);
    file[S] = 0x05;
    view(file).setUint16(S + 5, S, false);
    view(file).setUint32(S + 8, rightmostChild, false);
    return file;
  };

  const assertMainRow = (opened) => {
    assert.deepEqual(
      opened.readTable("main").map(([key, value]) => [hex(key), hex(value)]),
      EXPECTED_ROW,
    );
  };

  const refuseTable = (file, message) => {
    const opened = reader.readDatabase(file);
    refuse(() => opened.readTable("main"), message);
  };

  test("header file format versions accept 1 and 2 and refuse every other value", () => {
    const fixtures = [
      ["table", () => oneTableDatabase(2)],
      ["empty", () => emptyDatabase()],
    ];
    for (const [kind, make] of fixtures) {
      for (const [writeVersion, readVersion] of [[1, 1], [1, 2], [2, 1], [2, 2]]) {
        const file = make();
        file[18] = writeVersion;
        file[19] = readVersion;
        const opened = reader.readDatabase(file);
        assert.equal(opened.writeVersion, writeVersion);
        assert.equal(opened.readVersion, readVersion);
        if (kind === "table") assertMainRow(opened);
        else assert.deepEqual(opened.schema, []);
      }
      for (const [writeVersion, readVersion] of [[0, 1], [1, 0], [3, 1], [1, 3], [0, 0], [3, 3]]) {
        const file = make();
        file[18] = writeVersion;
        file[19] = readVersion;
        refuse(
          () => reader.readDatabase(file),
          `sqlite read: unsupported file format versions ${writeVersion}/${readVersion}`,
        );
      }
    }
  });

  test("header payload fractions must be exactly 64, 32 and 32", () => {
    for (const fractions of [
      [63, 32, 32],
      [65, 32, 32],
      [64, 31, 32],
      [64, 33, 32],
      [64, 32, 31],
      [64, 32, 33],
    ]) {
      const file = oneTableDatabase(2);
      file.set(fractions, 21);
      refuse(
        () => reader.readDatabase(file),
        "sqlite read: unexpected payload fractions (corrupt header)",
      );
    }
    const file = oneTableDatabase(2);
    file.set([64, 32, 32], 21);
    assertMainRow(reader.readDatabase(file));
  });

  test("header page count is bounded by the file and used only when nonzero with matching change counters", () => {
    for (const pages of [2, 3]) {
      assert.equal(reader.readDatabase(oneTableDatabase(pages)).pageCount, pages);
    }
    const empty = reader.readDatabase(emptyDatabase());
    assert.equal(empty.pageCount, 1);
    assert.deepEqual(empty.schema, []);

    // Both counters are zero and equal, so the nonzero header count is used.
    const counted = oneTableDatabase(2);
    view(counted).setUint32(28, 1, false);
    const countedOpen = reader.readDatabase(counted);
    assert.equal(countedOpen.pageCount, 1);
    refuse(
      () => countedOpen.readTable("main"),
      "sqlite read: page 2 is outside the file",
    );

    // The same header count is stale when the change counters differ.
    const stale = oneTableDatabase(2);
    view(stale).setUint32(28, 1, false);
    view(stale).setUint32(24, 1, false);
    const staleOpen = reader.readDatabase(stale);
    assert.equal(staleOpen.pageCount, 2);
    assertMainRow(staleOpen);

    // Zero never replaces the file's count; a count equal to the file still reads.
    for (const count of [0, 2]) {
      const file = oneTableDatabase(2);
      view(file).setUint32(28, count, false);
      const opened = reader.readDatabase(file);
      assert.equal(opened.pageCount, 2);
      assertMainRow(opened);
    }
    for (const count of [3, 0xffffffff]) {
      const file = oneTableDatabase(2);
      view(file).setUint32(28, count, false);
      refuse(
        () => reader.readDatabase(file),
        "sqlite read: header page count exceeds the file",
      );
    }

    for (const count of [0, 1]) {
      const file = emptyDatabase();
      view(file).setUint32(28, count, false);
      const opened = reader.readDatabase(file);
      assert.equal(opened.pageCount, 1);
      assert.deepEqual(opened.schema, []);
    }
    const tooMany = emptyDatabase();
    view(tooMany).setUint32(28, 2, false);
    refuse(
      () => reader.readDatabase(tooMany),
      "sqlite read: header page count exceeds the file",
    );
  });

  test("header page count ignores an unreferenced tail but bounds b-tree children", () => {
    const setCounters = (file, changeCounter, versionValidFor) => {
      view(file).setUint32(24, changeCounter, false);
      view(file).setUint32(92, versionValidFor, false);
    };
    const countedTail = () => {
      const file = oneTableDatabase(3);
      view(file).setUint32(28, 2, false);
      setCounters(file, 0x01020304, 0x01020304);
      return file;
    };

    // Page 3 is present but unreferenced, so the counted two-page database opens.
    const opened = reader.readDatabase(countedTail());
    assert.equal(opened.pageCount, 2);
    assertMainRow(opened);

    for (const [changeCounter, versionValidFor] of [
      [0x01020304, 0x01020305], // only the last byte differs
      [0x01020304, 0x02020304], // only the first byte differs
    ]) {
      const file = oneTableDatabase(3, { rootBytes: [3] });
      view(file).setUint32(28, 2, false);
      setCounters(file, changeCounter, versionValidFor);
      const fallback = reader.readDatabase(file);
      assert.equal(fallback.pageCount, 3);
      assertMainRow(fallback);
    }

    // The same counted-out page is refused when an interior page references it.
    const file = interiorDatabase(3);
    view(file).setUint32(28, 2, false);
    setCounters(file, 0x01020304, 0x01020304);
    const countedTree = reader.readDatabase(file);
    assert.equal(countedTree.pageCount, 2);
    refuse(
      () => countedTree.readTable("main"),
      "sqlite read: page 3 is outside the file",
    );
  });

  test("b-tree: 32 reserved bytes do not lower the 84-cell limit", () => {
    const file = oneTableDatabase(2, { reserved: 32 });
    const data = view(file);
    const content = data.getUint16(S + 5, false);
    data.setUint16(S + 3, 84, false);
    for (let i = 0; i < 85; i++) {
      data.setUint16(S + 8 + 2 * i, content, false);
    }
    const rows = reader.readDatabase(file).readTable("main")
      .map(([key, value]) => [hex(key), hex(value)]);
    assert.deepEqual(rows, Array.from({ length: 84 }, () => EXPECTED_ROW[0]));

    data.setUint16(S + 3, 85, false);
    refuseTable(file, "sqlite read: more cells than a page can hold (corrupt page)");
  });

  test("b-tree: an interior cell key must end inside the usable size", () => {
    const fileWithKey = (key) => {
      const file = header(4, 32);
      leaf(file, 1, schemaCell(), 32);
      leaf(file, 3, rowCell, 32);
      leaf(file, 4, null, 32);
      const cell = Uint8Array.of(0, 0, 0, 3, key);
      const content = S - 32 - cell.length;
      file[S] = 0x05;
      view(file).setUint16(S + 3, 1, false);
      view(file).setUint16(S + 5, content, false);
      view(file).setUint32(S + 8, 4, false);
      view(file).setUint16(S + 12, content, false);
      file.set(cell, S + content);
      return file;
    };

    assertMainRow(reader.readDatabase(fileWithKey(1)));
    refuseTable(fileWithKey(0x81), "sqlite read: truncated varint");
  });

  test("b-tree: a leaf cell ending exactly at the usable size is read", () => {
    const file = oneTableDatabase(2, { reserved: 32 });
    for (let page = 1; page <= 2; page++) {
      file.fill(0xee, (page - 1) * S + S - 32, page * S);
    }
    assert.equal(view(file).getUint16(S + 8, false) + rowCell.length, S - 32);
    assertMainRow(reader.readDatabase(file));
  });

  test("b-tree: leaf cells must not use the reserved bytes", () => {
    const usable = S - 32;
    const fileAt = (offset, cell = rowCell) => {
      const file = oneTableDatabase(2, { reserved: 32 });
      file.fill(0xee, S + usable, 2 * S);
      file.set(cell, S + offset);
      view(file).setUint16(S + 5, offset, false);
      view(file).setUint16(S + 8, offset, false);
      return file;
    };

    // A whole row at 490..499 lies only in the reserved bytes.
    refuseTable(fileAt(490), "sqlite read: truncated varint");

    // Starting one byte later puts only the last payload byte in the tail.
    refuseTable(
      fileAt(usable - rowCell.length + 1),
      "sqlite read: record payload came up short",
    );

    // The payload length starts at 479 and continues at 480.
    refuseTable(
      fileAt(usable - 1, Uint8Array.of(0x81, 0x00, 1)),
      "sqlite read: truncated varint",
    );
  });

  test("header reserved space leaves at least 480 usable bytes per page", () => {
    for (const reserved of [0, 31, 32]) {
      const empty = reader.readDatabase(emptyDatabase(reserved));
      assert.equal(empty.pageCount, 1);
      assert.deepEqual(empty.schema, []);
      assertMainRow(reader.readDatabase(oneTableDatabase(2, { reserved })));
    }
    for (const reserved of [33, 255]) {
      refuse(
        () => reader.readDatabase(emptyDatabase(reserved)),
        "sqlite read: too much reserved space per page",
      );
      refuse(
        () => reader.readDatabase(oneTableDatabase(2, { reserved })),
        "sqlite read: too much reserved space per page",
      );
    }
  });

  test("header user version and application id are big-endian 32-bit values", () => {
    const file = oneTableDatabase(2);
    file.set([0x00, 0x00, 0x01, 0x02], 60);
    file.set([0x0a, 0x0b, 0x0c, 0x0d], 68);
    const opened = reader.readDatabase(file);
    assert.equal(opened.userVersion, 258);
    assert.equal(opened.applicationId, 168496141);
    assertMainRow(opened);

    const highByte = oneTableDatabase(2);
    highByte.set([0x01, 0x00, 0x00, 0x00], 60);
    assert.equal(reader.readDatabase(highByte).userVersion, 16777216);
  });

  test("table page numbers are checked when the b-tree is walked", () => {
    refuseTable(
      oneTableDatabase(2, { rootType: 8, rootBytes: [] }),
      "sqlite read: page 0 is outside the file",
    );
    refuseTable(
      oneTableDatabase(2, { rootType: 1, rootBytes: [0] }),
      "sqlite read: page 0 is outside the file",
    );
    refuseTable(
      oneTableDatabase(2, { rootType: 1, rootBytes: [3] }),
      "sqlite read: page 3 is outside the file",
    );

    assertMainRow(reader.readDatabase(oneTableDatabase(3, { rootBytes: [3] })));
    refuseTable(
      oneTableDatabase(3, { rootType: 1, rootBytes: [4] }),
      "sqlite read: page 4 is outside the file",
    );
    refuseTable(
      oneTableDatabase(2, { rootType: 2, rootBytes: [1, 44] }),
      "sqlite read: page 300 is outside the file",
    );

    assertMainRow(reader.readDatabase(interiorDatabase(3)));
    refuseTable(interiorDatabase(0), "sqlite read: page 0 is outside the file");
    refuseTable(interiorDatabase(4), "sqlite read: page 4 is outside the file");
    refuseTable(
      interiorDatabase(0xffffffff),
      "sqlite read: page 4294967295 is outside the file",
    );
    refuseTable(
      interiorDatabase(2),
      "sqlite read: b-tree page visited twice (corrupt tree)",
    );

    refuse(
      () => reader.readDatabase(oneTableDatabase(2, { rootType: 1, rootBytes: [255] })),
      "sqlite read: schema row has no integer root page",
    );
  });

  test("page sizes below the 512-byte minimum are refused", () => {
    for (const [encoded, message] of [
      [[0x01, 0x00], "sqlite read: unsupported page size 256"],
      [[0x00, 0x00], "sqlite read: unsupported page size 0"],
    ]) {
      const file = emptyDatabase();
      assert.equal(file.length, S);
      file.set(encoded, 16);
      refuse(() => reader.readDatabase(file), message);
    }
  });
}

{
  const { reader } = loadModules();
  const SQL = "CREATE TABLE main(key BLOB, value BLOB)";
  const text = (value) => Array.from(new TextEncoder().encode(value));
  const view = (file) => new DataView(file.buffer, file.byteOffset, file.length);

  const varint = (value) => {
    const groups = [];
    do {
      groups.unshift(value % 128);
      value = Math.floor(value / 128);
    } while (value > 0);
    return groups.map((byte, index) =>
      index + 1 < groups.length ? byte | 0x80 : byte,
    );
  };

  const header = (S, R, pages) => {
    const file = new Uint8Array(S * pages);
    file.set(text("SQLite format 3\0"), 0);
    view(file).setUint16(16, S, false);
    file[18] = 1;
    file[19] = 1;
    file[20] = R;
    file[21] = 64;
    file[22] = 32;
    file[23] = 32;
    view(file).setUint32(28, pages, false);
    return file;
  };

  const leaf = (file, S, R, pageNumber, cell) => {
    const U = S - R;
    const base = (pageNumber - 1) * S;
    const start = pageNumber === 1 ? 100 : 0;
    const offset = U - cell.length;
    file[base + start] = 0x0d;
    view(file).setUint16(base + start + 3, 1, false);
    view(file).setUint16(base + start + 5, offset, false);
    view(file).setUint16(base + start + 8, offset, false);
    file.set(cell, base + offset);
    if (R > 0) file.fill(0xee, base + U, base + S);
  };

  const schemaCell = () => {
    const record = [
      6, 23, 21, 21, 1, 91,
      ...text("table"), ...text("main"), ...text("main"),
      2, ...text(SQL),
    ];
    return Uint8Array.from([record.length, 1, ...record]);
  };

  const makeOverflowFile = (S, R, N) => {
    const U = S - R;
    const maxLocal = U - 35;
    const minLocal = Math.floor((U - 12) * 32 / 255) - 23;
    const per = U - 4;
    const value = new Uint8Array(N);
    for (let i = 0; i < N; i++) value[i] = (i * 7 + 3) & 0xff;
    const valueType = varint(12 + 2 * N);
    const record = Uint8Array.from([
      2 + valueType.length, 18, ...valueType,
      0xaa, 0xbb, 0xcc, ...value,
    ]);
    const P = record.length;
    let local = P;
    let overflowPages = 0;
    let lastOverflowBytes = 0;
    let cell;
    if (P <= maxLocal) {
      cell = Uint8Array.from([...varint(P), 1, ...record]);
    } else {
      local = minLocal + ((P - minLocal) % per);
      if (local > maxLocal) local = minLocal;
      const remaining = P - local;
      overflowPages = Math.ceil(remaining / per);
      lastOverflowBytes = remaining - (overflowPages - 1) * per;
      cell = Uint8Array.from([
        ...varint(P), 1, ...record.subarray(0, local), 0, 0, 0, 3,
      ]);
    }

    const file = header(S, R, 2 + overflowPages);
    leaf(file, S, R, 1, schemaCell());
    leaf(file, S, R, 2, cell);
    let offset = local;
    for (let i = 0; i < overflowPages; i++) {
      const pageNumber = 3 + i;
      const base = (pageNumber - 1) * S;
      const next = i + 1 < overflowPages ? pageNumber + 1 : 0;
      view(file).setUint32(base, next, false);
      const end = Math.min(offset + per, P);
      file.set(record.subarray(offset, end), base + 4);
      offset = end;
      if (R > 0) file.fill(0xee, base + U, base + S);
    }
    return { file, value, P, local, overflowPages, lastOverflowBytes };
  };

  const readRows = (file) =>
    reader.readDatabase(file).readTable("main").map(([key, value]) => [hex(key), hex(value)]);

  const assertRow = (file, value) => {
    assert.deepEqual(readRows(file), [["aabbcc", hex(value)]]);
  };

  const assertCase = (S, R, N, shape) => {
    const built = makeOverflowFile(S, R, N);
    assert.deepEqual(
      [
        [built.P, built.local, built.overflowPages, built.lastOverflowBytes],
        readRows(built.file),
      ],
      [shape, [["aabbcc", hex(built.value)]]],
      `S=${S}, R=${R}, N=${N}`,
    );
  };

  const refuse = (file, message) => {
    assert.throws(
      () => reader.readDatabase(file).readTable("main"),
      (error) => error.message === message,
    );
  };

  test("overflow: a record is split between the leaf and its chain exactly as SQLite splits it", () => {
    const cases = [
      [512, 0, 470, [477, 477, 0, 0]],
      [512, 0, 471, [478, 39, 1, 439]],
      [512, 0, 513, [520, 39, 1, 481]],
      [512, 0, 540, [547, 39, 1, 508]],
      [512, 0, 593, [600, 92, 1, 508]],
      [512, 0, 978, [985, 477, 1, 508]],
      [512, 0, 1093, [1100, 84, 2, 508]],
      [512, 0, 1493, [1500, 39, 3, 445]],
      [4096, 0, 4055, [4062, 489, 1, 3573]],
      [4096, 0, 4500, [4507, 489, 1, 4018]],
      [4096, 0, 9000, [9008, 824, 2, 4092]],
    ];
    for (const [S, R, N, shape] of cases) assertCase(S, R, N, shape);
  });

  test("overflow: reserved bytes at the end of a page are never read as record bytes", () => {
    const cases = [
      [512, 32, 1193, [1200, 248, 2, 476]],
      [512, 32, 924, [931, 35, 2, 420]],
    ];
    for (const [S, R, N, shape] of cases) assertCase(S, R, N, shape);
  });

  test("overflow: a damaged chain is refused in the reader's own words", () => {
    const base = makeOverflowFile(512, 0, 1093);
    const leafPointer = 1020;
    const page3Next = 1024;
    const page4Next = 1536;
    const cases = [
      [page3Next, 0, "sqlite read: overflow chain ended early"],
      [leafPointer, 0, "sqlite read: overflow chain ended early"],
      [page3Next, 3, "sqlite read: overflow chain loops"],
      [page3Next, 2, "sqlite read: overflow chain loops"],
      [leafPointer, 2, "sqlite read: overflow chain loops"],
      [leafPointer, 99, "sqlite read: page 99 is outside the file"],
      [page3Next, 99, "sqlite read: page 99 is outside the file"],
    ];
    for (const [offset, next, message] of cases) {
      const file = base.file.slice();
      view(file).setUint32(offset, next, false);
      refuse(file, message);
    }

    const file = base.file.slice();
    view(file).setUint32(page4Next, 3, false);
    assertRow(file, base.value);
  });

  test("header page count refuses an overflow page beyond the counted database", () => {
    const { file } = makeOverflowFile(512, 0, 471);
    assert.equal(file.length, 1536);
    view(file).setUint32(28, 2, false);
    view(file).setUint32(24, 0x01020304, false);
    view(file).setUint32(92, 0x01020304, false);

    const opened = reader.readDatabase(file);
    assert.equal(opened.pageCount, 2);
    assert.throws(
      () => opened.readTable("main"),
      (error) => error.message === "sqlite read: page 3 is outside the file",
    );
  });

  test("overflow: an overflow pointer crossing the usable size is refused", () => {
    const { file, value } = makeOverflowFile(512, 32, 924);
    assertRow(file, value);
    const data = view(file);
    const start = data.getUint16(512 + 8, false);
    const cell = file.slice(512 + start, 512 + 480);
    assert.equal(start + cell.length, 480);

    // Shift the cell one byte later so its overflow pointer ends at 481.
    file.set(cell, 512 + start + 1);
    data.setUint16(512 + 5, start + 1, false);
    data.setUint16(512 + 8, start + 1, false);
    refuse(file, "sqlite read: truncated overflow pointer");
  });

  test("overflow: a leaf cell's own limits are refused in the reader's own words", () => {
    const filler = (n) => Array.from({ length: n }, (_, i) => (i * 5 + 1) & 0xff);
    const twoPageFile = (cell) => {
      const file = header(512, 0, 2);
      leaf(file, 512, 0, 1, schemaCell());
      leaf(file, 512, 0, 2, Uint8Array.from(cell));
      return file;
    };
    const cases = [
      [
        [0xa0, 0x80, 0x80, 0x01, 1, ...filler(39), 0, 0, 0, 0],
        "sqlite read: record payload 67108865 exceeds the safety limit",
      ],
      [
        [0xa0, 0x80, 0x80, 0x00, 1, ...filler(39), 0, 0, 0, 0],
        "sqlite read: overflow chain ended early",
      ],
      [
        [0x83, 0x5e, 1, ...filler(39)],
        "sqlite read: truncated overflow pointer",
      ],
      [
        [100, 1, ...filler(8)],
        "sqlite read: record payload came up short",
      ],
    ];
    for (const [cell, message] of cases) refuse(twoPageFile(cell), message);
  });
}

{
  const { reader } = loadModules();
  const PAGE = 512;
  const ROW_A = Uint8Array.of(9, 1, 3, 18, 18, 0xaa, 0xbb, 0xcc, 1, 2, 3);
  const ROW_B = Uint8Array.of(9, 2, 3, 18, 18, 0xdd, 0xee, 0xff, 4, 5, 6);
  const EXPECTED_ROWS = [["aabbcc", "010203"], ["ddeeff", "040506"]];
  const text = (value) => new TextEncoder().encode(value);
  const view = (file) => new DataView(file.buffer, file.byteOffset, file.length);
  const asHex = (rows) => rows.map((row) => row.map((value) => hex(value)));
  const refuse = (fn, message) => {
    assert.throws(fn, (error) => error.message === message);
  };

  const header = (pages) => {
    const file = new Uint8Array(PAGE * pages);
    file.set(text("SQLite format 3\0"), 0);
    view(file).setUint16(16, PAGE, false);
    file[18] = 1;
    file[19] = 1;
    file[20] = 0;
    file[21] = 64;
    file[22] = 32;
    file[23] = 32;
    view(file).setUint32(28, pages, false);
    return file;
  };

  const leaf = (file, pageNumber, cells) => {
    const base = (pageNumber - 1) * PAGE;
    const start = pageNumber === 1 ? 100 : 0;
    const data = view(file);
    file[base + start] = 0x0d;
    data.setUint16(base + start + 3, cells.length, false);
    let content = PAGE;
    for (let i = 0; i < cells.length; i++) {
      content -= cells[i].length;
      file.set(cells[i], base + content);
      data.setUint16(base + start + 8 + 2 * i, content, false);
    }
    data.setUint16(base + start + 5, content, false);
  };

  const interior = (file, pageNumber, cells, rightmostChild) => {
    const base = (pageNumber - 1) * PAGE;
    const start = pageNumber === 1 ? 100 : 0;
    const data = view(file);
    file[base + start] = 0x05;
    data.setUint16(base + start + 3, cells.length, false);
    data.setUint32(base + start + 8, rightmostChild, false);
    let content = PAGE;
    for (let i = 0; i < cells.length; i++) {
      content -= cells[i].length;
      file.set(cells[i], base + content);
      data.setUint16(base + start + 12 + 2 * i, content, false);
    }
    data.setUint16(base + start + 5, content, false);
  };

  const interiorCell = (child, key) => {
    const cell = new Uint8Array(5);
    new DataView(cell.buffer).setUint32(0, child, false);
    cell[4] = key;
    return cell;
  };

  const schemaCell = (name, rootPage, rowid) => {
    const nameBytes = text(name);
    const sqlBytes = text(`CREATE TABLE ${name}(key BLOB, value BLOB)`);
    const record = Uint8Array.from([
      6, 23, 13 + 2 * nameBytes.length, 13 + 2 * nameBytes.length, 1,
      13 + 2 * sqlBytes.length,
      ...text("table"), ...nameBytes, ...nameBytes, rootPage, ...sqlBytes,
    ]);
    return Uint8Array.from([record.length, rowid, ...record]);
  };

  const mainSchema = (pages) => {
    const file = header(pages);
    leaf(file, 1, [schemaCell("main", 2, 1)]);
    return file;
  };

  const refuseTable = (file, message) => {
    refuse(() => reader.readDatabase(file).readTable("main"), message);
  };

  test("b-tree: a page listed twice is refused in the reader's own words", () => {
    const control = mainSchema(4);
    interior(control, 2, [interiorCell(3, 1)], 4);
    leaf(control, 3, [ROW_A]);
    leaf(control, 4, [ROW_B]);
    assert.deepEqual(
      asHex(reader.readDatabase(control).readTable("main")),
      EXPECTED_ROWS,
    );

    const repeated = mainSchema(3);
    interior(repeated, 2, [interiorCell(3, 1)], 3);
    leaf(repeated, 3, [ROW_A]);
    refuseTable(repeated, "sqlite read: b-tree page visited twice (corrupt tree)");
  });

  test("b-tree: a cell pointer array longer than its page is refused in the reader's own words", () => {
    const message = "sqlite read: more cells than a page can hold (corrupt page)";

    const twoPages = mainSchema(2);
    leaf(twoPages, 2, [ROW_A]);
    view(twoPages).setUint16(PAGE + 3, 253, false);
    refuseTable(twoPages, message);

    const threePages = mainSchema(3);
    leaf(threePages, 2, [ROW_A]);
    leaf(threePages, 3, [ROW_B]);
    view(threePages).setUint16(PAGE + 3, 253, false);
    refuseTable(threePages, message);

    const schemaPage = mainSchema(2);
    leaf(schemaPage, 2, [ROW_A]);
    view(schemaPage).setUint16(103, 203, false);
    refuse(() => reader.readDatabase(schemaPage), message);
  });

  test("b-tree: a schema spread over an interior root page is read, and an empty table has no rows", () => {
    const file = header(5);
    interior(file, 1, [interiorCell(2, 1)], 3);
    leaf(file, 2, [schemaCell("main", 4, 1)]);
    leaf(file, 3, [schemaCell("other", 5, 2)]);
    leaf(file, 4, [ROW_A, ROW_B]);
    leaf(file, 5, []);

    const opened = reader.readDatabase(file);
    assert.deepEqual(
      opened.schema.map(({ name, rootPage }) => [name, rootPage]),
      [["main", 4], ["other", 5]],
    );
    assert.deepEqual(asHex(opened.readTable("main")), EXPECTED_ROWS);
    assert.deepEqual(opened.readTable("other"), []);
  });

  test("b-tree: interior pages and page 1 allow 84 cells and refuse 85", () => {
    const message = "sqlite read: more cells than a page can hold (corrupt page)";

    const file = mainSchema(768);
    for (let page = 3; page <= 87; page++) leaf(file, page, [ROW_A]);
    leaf(file, 768, [ROW_A]);
    const data = view(file);
    file[PAGE] = 0x05;
    data.setUint16(PAGE + 3, 84, false);
    data.setUint16(PAGE + 5, 179, false);
    data.setUint32(PAGE + 8, 87, false);

    // The pointer at offset 1 reads child 84. Eighty-two cells start at 179,
    // four bytes apart, and use the next cell's leading zero as their key;
    // the last key is the zero at 507. The last pointer is 256, whose low
    // byte is also the first zero at 179.
    data.setUint16(PAGE + 12, 1, false);
    const children = [];
    for (let child = 3; child <= 86; child++) {
      if (child !== 84) children.push(child);
    }
    assert.equal(children.length, 83);
    const chainChildren = children.slice(0, 82);
    // With child 3 in slot 19, the overlapping cell at 256 is 00 00 03 00:
    // child 768, followed by its zero key at 260.
    [chainChildren[0], chainChildren[19]] = [chainChildren[19], chainChildren[0]];
    for (let i = 0; i < chainChildren.length; i++) {
      data.setUint16(PAGE + 14 + 2 * i, 179 + 4 * i, false);
    }
    data.setUint16(PAGE + 14 + 2 * chainChildren.length, 256, false);
    for (let i = 0; i < chainChildren.length; i++) {
      data.setUint32(PAGE + 179 + 4 * i, chainChildren[i], false);
    }
    assert.deepEqual(
      asHex(reader.readDatabase(file).readTable("main")),
      Array.from({ length: 85 }, () => EXPECTED_ROWS[0]),
    );

    data.setUint16(PAGE + 3, 85, false);
    refuseTable(file, message);

    // Repeated pointers to the real schema cell produce 84 schema entries. The
    // unused pages keep the aggregate-record-size guard from firing first.
    const schemaFile = mainSchema(64);
    leaf(schemaFile, 2, [ROW_A]);
    const schemaData = view(schemaFile);
    const schemaCellAt = schemaData.getUint16(105, false);
    schemaData.setUint16(103, 84, false);
    for (let i = 0; i < 85; i++) {
      schemaData.setUint16(108 + 2 * i, schemaCellAt, false);
    }
    const opened = reader.readDatabase(schemaFile);
    assert.equal(opened.schema.length, 84);
    assert.deepEqual(asHex(opened.readTable("main")), [EXPECTED_ROWS[0]]);

    schemaData.setUint16(103, 85, false);
    refuse(() => reader.readDatabase(schemaFile), message);
  });

  test("b-tree: a 4096-byte page allows 681 cells and refuses 682", () => {
    const db = makeHandDb(4096, { table: true });
    const data = new DataView(db.buffer, db.byteOffset, db.length);
    const content = data.getUint16(4096 + 5, false);
    data.setUint16(4096 + 3, 681, false);
    for (let i = 0; i < 682; i++) {
      data.setUint16(4096 + 8 + 2 * i, content, false);
    }
    const rows = reader.readDatabase(db).readTable("main")
      .map(([key, value]) => [hex(key), hex(value)]);
    assert.deepEqual(rows, Array.from({ length: 681 }, () => HAND_MAIN_ROW[0]));

    data.setUint16(4096 + 3, 682, false);
    refuse(
      () => reader.readDatabase(db).readTable("main"),
      "sqlite read: more cells than a page can hold (corrupt page)",
    );
  });

  test("b-tree: each limit sits exactly where the reader's check puts it", () => {
    const fileWithInteriorCell = (cell) => {
      const file = mainSchema(4);
      interior(file, 2, [cell], 4);
      leaf(file, 3, [ROW_A]);
      leaf(file, 4, [ROW_B]);
      return file;
    };

    { // (a) A complete interior cell ends exactly at the page end.
      const file = fileWithInteriorCell(interiorCell(3, 1));
      assert.deepEqual(
        asHex(reader.readDatabase(file).readTable("main")),
        EXPECTED_ROWS,
      );
    }

    { // The same cell without its key is damaged.
      const file = fileWithInteriorCell(Uint8Array.of(0, 0, 0, 3));
      refuseTable(file, "sqlite read: truncated varint");
    }

    { // The key's continuation byte would be past the page end.
      const file = fileWithInteriorCell(Uint8Array.of(0, 0, 0, 3, 0x81));
      refuseTable(file, "sqlite read: truncated varint");
    }

    { // (b) 64 records of sixteen bytes total exactly the 1024-byte file.
      const file = mainSchema(2);
      const cell = Uint8Array.of(
        16, 1, 2, 40,
        1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14,
      );
      leaf(file, 2, [cell]);
      const data = view(file);
      const content = data.getUint16(PAGE + 5, false);
      data.setUint16(PAGE + 3, 64, false);
      for (let i = 0; i < 65; i++) {
        data.setUint16(PAGE + 8 + 2 * i, content, false);
      }
      const rows = reader.readDatabase(file).readTable("main");
      assert.deepEqual(
        asHex(rows),
        Array.from({ length: 64 }, () => ["0102030405060708090a0b0c0d0e"]),
      );

      data.setUint16(PAGE + 3, 65, false);
      refuseTable(file, "sqlite read: the records are larger than the file (corrupt page)");
    }

    { // (c) 84 cells are read and 85 exceed the page-cell limit.
      const file = mainSchema(2);
      leaf(file, 2, [ROW_A]);
      const data = view(file);
      const content = data.getUint16(PAGE + 5, false);
      data.setUint16(PAGE + 3, 84, false);
      for (let i = 0; i < 85; i++) {
        data.setUint16(PAGE + 8 + 2 * i, content, false);
      }
      const rows = reader.readDatabase(file).readTable("main");
      assert.deepEqual(
        asHex(rows),
        Array.from({ length: 84 }, () => EXPECTED_ROWS[0]),
      );

      data.setUint16(PAGE + 3, 85, false);
      refuseTable(file, "sqlite read: more cells than a page can hold (corrupt page)");
    }
  });

  const schemaCellFromColumns = (columns, rowid = 1) => {
    const record = Uint8Array.from([
      1 + columns.length,
      ...columns.map(([serialType]) => serialType),
      ...columns.flatMap(([, body]) => [...body]),
    ]);
    return Uint8Array.from([record.length, rowid, ...record]);
  };

  const schemaColumns = (type, name, tableName, rootPage, sql = [0, []]) => {
    const typeBytes = text(type);
    const nameBytes = text(name);
    const tableNameBytes = text(tableName);
    return [
      [13 + 2 * typeBytes.length, typeBytes],
      [13 + 2 * nameBytes.length, nameBytes],
      [13 + 2 * tableNameBytes.length, tableNameBytes],
      rootPage,
      sql,
    ];
  };

  test("b-tree: a schema row must have five columns", () => {
    const file = mainSchema(2);
    const columns = schemaColumns(
      "table", "main", "main", [1, Uint8Array.of(2)],
    );
    leaf(file, 1, [schemaCellFromColumns(columns)]);
    leaf(file, 2, [ROW_A]);
    const open = () => reader.readDatabase(file).readTable("main");
    assert.deepEqual(asHex(open()), [EXPECTED_ROWS[0]]);

    leaf(file, 1, [schemaCellFromColumns([...columns, [0, []]])]);
    refuse(open, "sqlite read: malformed schema row");
  });

  test("b-tree: a schema row's SQL is text or NULL", () => {
    const file = mainSchema(2);
    const rootPage = [1, Uint8Array.of(2)];
    const columns = (sql = [0, []]) =>
      schemaColumns("table", "main", "main", rootPage, sql);
    leaf(file, 1, [schemaCellFromColumns(columns())]);
    leaf(file, 2, [ROW_A]);
    const open = () => reader.readDatabase(file).readTable("main");
    assert.deepEqual(asHex(open()), [EXPECTED_ROWS[0]]);

    const blob = Uint8Array.of(0x51, 0x4c);
    for (const sql of [
      [12 + 2 * blob.length, blob],
      [1, Uint8Array.of(1)],
    ]) {
      leaf(file, 1, [schemaCellFromColumns(columns(sql))]);
      refuse(open, "sqlite read: malformed schema row");
    }
  });

  test("b-tree: a REAL root page is refused", () => {
    const realRootPage = (value) => {
      const body = new Uint8Array(8);
      new DataView(body.buffer).setFloat64(0, value, false);
      return [7, body];
    };
    const file = mainSchema(2);
    leaf(file, 2, [ROW_A]);
    const open = () => reader.readDatabase(file).readTable("main");

    leaf(file, 1, [schemaCellFromColumns(schemaColumns(
      "table", "main", "main", realRootPage(2.5),
    ))]);
    refuse(open, "sqlite read: schema row has no integer root page");

    leaf(file, 1, [schemaCellFromColumns(schemaColumns(
      "table", "main", "main", realRootPage(2),
    ))]);
    refuse(open, "sqlite read: schema row has no integer root page");
  });

  test("b-tree: serial types 8 and 9 are integer root pages", () => {
    for (const [serialType, expected] of [[8, 0], [9, 1]]) {
      const file = mainSchema(2);
      leaf(file, 1, [schemaCellFromColumns(schemaColumns(
        "index", "main", "main", [serialType, []],
      ))]);
      assert.equal(reader.readDatabase(file).schema[0].rootPage, expected);
    }
  });

  test("b-tree: a table is found by its type and its name", () => {
    const file = mainSchema(3);
    leaf(file, 2, [ROW_A]);
    leaf(file, 3, [ROW_B]);
    leaf(file, 1, [
      schemaCellFromColumns(schemaColumns(
        "index", "main", "main", [1, Uint8Array.of(3)],
      ), 1),
      schemaCellFromColumns(schemaColumns(
        "table", "main", "main", [1, Uint8Array.of(2)],
      ), 2),
      schemaCellFromColumns(schemaColumns(
        "index", "lookup", "main", [1, Uint8Array.of(3)],
      ), 3),
    ]);

    const database = reader.readDatabase(file);
    assert.deepEqual(asHex(database.readTable("main")), [EXPECTED_ROWS[0]]);
    refuse(
      () => database.readTable("lookup"),
      "sqlite read: no table named lookup",
    );
    refuse(
      () => database.readTable("absent"),
      "sqlite read: no table named absent",
    );
  });
}
