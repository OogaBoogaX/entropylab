// Tests for src/js/core-wallet.js (Bitcoin Core wallet.dat inspection,
// verification, and extension) using Node's built-in test runner.
//
// The ground truth is the same Bitcoin Core v28.3.0 fixture set the export
// suite uses (test/wallet-export-reference.mjs): the exact `main` table rows
// of real Core wallets. The reader side (src/js/sqlite-reader.js) and the
// rebuild path are additionally cross-checked against Python's sqlite3.
// Run with `npm test`.
import { test } from "node:test";
import assert from "node:assert/strict";
import { canonicalizeWatchDescriptor } from "../src/js/core-importdescriptors.js";
import {
  REF_ACCOUNT_TPUB,
  REF_CREATION_TIME,
  REF_PRIVATE_DESCRIPTORS,
  REF_PRIVATE_RECORDS,
  REF_PUBLIC_DESCRIPTORS,
  REF_WATCH_ONLY_RECORDS,
} from "./wallet-export-reference.mjs";
import {
  GENERATED_MASTER_FINGERPRINT,
  GENERATED_ROOT_TPRV,
  GENERATED_ROWS,
  GENERATED_SEED,
  buildGeneratedUnitRecords,
  buildGeneratedWalletRecords,
  derForSecret,
} from "./core-generated-fixture.mjs";
import { CORE_ENCRYPTED_CACHE } from "./core-created-descriptors.mjs";
import {
  PYTHON_SQLITE,
  b58checkDecode,
  b58checkEncode,
  bytesToHex,
  deps,
  descriptorChecksum,
  hdDeriveHardened,
  hdMasterFromSeed,
  hexToBytes,
  publicKeyForPrivate,
  read,
  ripemd160,
  serializeExtendedKey,
  sha256,
  sqliteReadBack,
} from "./wallet-export-harness.mjs";

const loadModule = () =>
  new Function(
    `${read("src/js/sqlite-writer.js")}\n${read("src/js/sqlite-reader.js")}\n${read("src/js/wallet-export.js")}\n${read("src/js/core-wallet.js")}\nreturn { writer: hodlSqliteWriter, reader: hodlSqliteReader, export: hodlWalletExport, core: hodlCoreWallet };`,
  )();

// The full dep set the app injects: the export's record deps plus descriptor
// canonicalization and extended-key neutering, all from the harness's
// independent reference crypto.
const neuterExtendedKey = (text) => {
  const raw = b58checkDecode(text.trim());
  if (raw.length !== 78 || raw[45] !== 0) throw new Error("not a private extended key");
  const version = /^(?:tprv|uprv|vprv)/.test(text.trim()) ? 0x043587cf : 0x0488b21e;
  const body = Uint8Array.from([
    (version >>> 24) & 255, (version >>> 16) & 255, (version >>> 8) & 255, version & 255,
    raw[4], ...raw.slice(5, 45), ...publicKeyForPrivate(raw.slice(46, 78)),
  ]);
  return b58checkEncode(body);
};
const coreDeps = {
  ...deps,
  canonicalizeDescriptor: (descriptor) =>
    canonicalizeWatchDescriptor(descriptor, { decode: b58checkDecode, encode: b58checkEncode }),
  neuterExtendedKey,
};

const MAIN_SQL = "CREATE TABLE main(key BLOB PRIMARY KEY NOT NULL, value BLOB NOT NULL)";
const REGTEST_APP_ID = 0xfabfb5da;

// A wallet.dat file from ground-truth Core rows.
const dbFromRecords = (records, applicationId = REGTEST_APP_ID) =>
  loadModule().writer.createDatabase({
    applicationId,
    tables: [{ name: "main", sql: MAIN_SQL, primaryKey: 0, rows: records.map(([key, value]) => [hexToBytes(key), hexToBytes(value)]) }],
  });

const parseRecords = (records, applicationId) => loadModule().core.parseWalletDat(dbFromRecords(records, applicationId));

// A fresh account descriptor (m/84'/1'/9') that is not in the reference
// wallets, in public and private form.
const EXTRA_ACCOUNT = (() => {
  const master = hdMasterFromSeed(new Uint8Array(32).fill(9));
  let node = master;
  for (const index of [84, 1, 9]) node = hdDeriveHardened(node, index);
  const tpub = serializeExtendedKey(node, 0x043587cf, false);
  const tprv = serializeExtendedKey(node, 0x04358394, true); // tprv version bytes
  const publicBody = `wpkh([aaaa0009/84h/1h/9h]${tpub}/0/*)`;
  const privateBody = `wpkh([aaaa0009/84h/1h/9h]${tprv}/0/*)`;
  return {
    public: `${publicBody}#${descriptorChecksum(publicBody)}`,
    private: `${privateBody}#${descriptorChecksum(privateBody)}`,
  };
})();

const tones = (checks) => checks.map((check) => check.tone);
const badChecks = (checks) => checks.filter((check) => check.tone === "bad");

test("never generates network traffic", () => {
  for (const src of [read("src/js/core-wallet.js"), read("src/js/sqlite-reader.js"), read("src/js/core-wallet-ui.js")]) {
    assert.doesNotMatch(src, /\bfetch\b|XMLHttpRequest|WebSocket|RTCPeerConnection|sendBeacon|WebTransport/);
  }
});

test("the build and the shell register the module and the tab", () => {
  const build = read("scripts/build.mjs");
  const template = read("src/index.html");
  assert.match(build, /core-wallet\.js/);
  assert.match(build, /JS_CORE_WALLET/);
  assert.match(template, /\/\*@@JS_CORE_WALLET@@\*\//);
  const app = read("src/js/app.js");
  assert.match(app, /import \{ (?:\w+, )*initCoreWallet(?:, \w+)* \} from "\.\/core-wallet-ui\.js"/);
  assert.match(app, /initCoreWallet\(\{ deps: hodlWalletDatDeps\(\), onImportIntoStation: hodlCoreImportIntoStation, copiedIcon: hodlCopiedIconMarkup, copyIcon: hodlClipboardIconMarkup \}\)/);
});

test("parses a real Core watch-only wallet and verifies clean", () => {
  const { core } = loadModule();
  const doc = parseRecords(REF_WATCH_ONLY_RECORDS);
  assert.equal(doc.network, "regtest");
  assert.equal(doc.meta.version, 280300);
  assert.equal(doc.meta.minversion, 169900);
  assert.deepEqual(core.flagNames(doc.meta.flags), ["disable private keys", "blank", "descriptors"]);
  assert.equal(doc.descriptors.length, 8);
  assert.equal(doc.meta.actives.length, 8);
  assert.equal(doc.others.length, 0);
  // Every descriptor grouped its cache and active records.
  for (const entry of doc.descriptors) {
    assert.equal(entry.caches.length, 1);
    assert.equal(entry.keys.length, 0);
    assert.ok(entry.active, "descriptor must be the active spk for its type");
    assert.ok(REF_PUBLIC_DESCRIPTORS.includes(entry.descriptor));
  }
  const checks = core.verifyWalletDoc(doc, coreDeps);
  assert.deepEqual(badChecks(checks), [], JSON.stringify(badChecks(checks), null, 2));
  assert.deepEqual([...new Set(tones(checks))], ["ok"]);
});

test("parses a real Core private wallet: key records verify and stay grouped", () => {
  const { core } = loadModule();
  const doc = parseRecords(REF_PRIVATE_RECORDS);
  assert.deepEqual(core.flagNames(doc.meta.flags), ["blank", "descriptors"]);
  assert.equal(doc.descriptors.length, 8);
  for (const entry of doc.descriptors) assert.equal(entry.keys.length, 1, "each descriptor carries one key record");
  const checks = core.verifyWalletDoc(doc, coreDeps);
  assert.deepEqual(badChecks(checks), [], JSON.stringify(badChecks(checks), null, 2));
  assert.ok(checks.some((check) => check.label === "Private key record" && check.tone === "ok"));
});

test("round-trips: parse → rebuild re-reads to the same records", () => {
  const { core } = loadModule();
  const doc = parseRecords(REF_WATCH_ONLY_RECORDS);
  const rebuilt = core.buildWalletDat(doc);
  const reparsed = core.parseWalletDat(rebuilt);
  assert.deepEqual(
    reparsed.rows.map(([key, value]) => [bytesToHex(key), bytesToHex(value)]),
    doc.rows.map(([key, value]) => [bytesToHex(key), bytesToHex(value)]),
  );
  assert.deepEqual(badChecks(core.verifyWalletDoc(reparsed, coreDeps)), []);
});

test("rebuilt files pass the real SQLite library", { skip: !PYTHON_SQLITE }, () => {
  const { core } = loadModule();
  const doc = parseRecords(REF_PRIVATE_RECORDS);
  const report = sqliteReadBack(core.buildWalletDat(doc));
  assert.equal(report.integrity, "ok");
  assert.equal(report.app_id, REGTEST_APP_ID);
  assert.deepEqual(
    [...report.rows].sort(),
    REF_PRIVATE_RECORDS.map(([key, value]) => [key, value]).sort(),
  );
});

test("rejects non-SQLite and non-wallet files with clear errors", () => {
  const { core } = loadModule();
  assert.throws(() => core.parseWalletDat(new Uint8Array(8192)), /bad magic/);
  // A SQLite database without the wallet's main table is not a wallet.
  const empty = loadModule().writer.createDatabase({
    applicationId: 0,
    tables: [{ name: "other", sql: "CREATE TABLE other(x)", rows: [[1]] }],
  });
  assert.throws(() => core.parseWalletDat(empty), /no `main` table/);
});

// A wallet.dat file with a second table next to `main`.
const dbWithExtraTable = () =>
  loadModule().writer.createDatabase({
    applicationId: REGTEST_APP_ID,
    tables: [
      { name: "main", sql: MAIN_SQL, primaryKey: 0, rows: REF_WATCH_ONLY_RECORDS.map(([key, value]) => [hexToBytes(key), hexToBytes(value)]) },
      { name: "extra", sql: "CREATE TABLE extra(x)", rows: [[1]] },
    ],
  });

// The same file with the extra table's schema row re-typed, same length,
// from "table" to "index" in the file bytes: an index row that carries SQL
// text, which the automatic index of a primary key never does. (The writer
// only emits an index row together with its table, so the row is patched.)
const dbWithExtraIndexRow = () => {
  const bytes = dbWithExtraTable();
  const needle = new TextEncoder().encode("tableextraextra"); // the extra row's type, name and table name
  const at = [];
  for (let i = 0; i + needle.length <= bytes.length; i++) {
    if (needle.every((byte, j) => bytes[i + j] === byte)) at.push(i);
  }
  assert.equal(at.length, 1, "the extra table's schema record appears exactly once");
  bytes.set(new TextEncoder().encode("index"), at[0]);
  return bytes;
};

// A genuine Core wallet's schema is exactly two rows: the `main` table and
// the automatic index of its primary key. A file whose schema holds more is
// not the file the wallet software ends up using (a trigger there would run
// on the next write to `main`), so it is refused.
test("refuses a wallet file whose schema holds a second table next to `main`", () => {
  const { core } = loadModule();
  assert.throws(() => core.parseWalletDat(dbWithExtraTable()), /holds more than the `main` table/);
});

// The extra row need not be a table: an index row that is not the automatic
// index (this one carries SQL text) is refused the same way.
test("refuses a wallet file whose extra schema row is not the automatic index", () => {
  const { core } = loadModule();
  assert.throws(() => core.parseWalletDat(dbWithExtraIndexRow()), /holds more than the `main` table/);
});

// The two refusal tests above build a schema of THREE rows (`main`, its
// automatic index, one extra row), so the `rest.length !== 1` half of the
// schema check refuses them no matter what the automatic-index predicate
// says: replacing its body with `() => true` passes the whole file. The
// tests below each build a file with exactly TWO schema rows, so the single
// extra row is the only thing left to refuse on, and each first asserts the
// file's shape through the reader, so a helper that silently builds
// something else fails the test instead of passing for the wrong reason.

// The schema rows of a built file, as [type, name, tableName, sql] tuples.
const schemaRows = (bytes) =>
  loadModule().reader.readDatabase(bytes).schema.map((row) => [row.type, row.name, row.tableName, row.sql]);

// The file offsets of the `main` schema row's rootpage serial-type byte and
// body byte in a writer-built wallet file. The row is the first cell on
// page 1; the asserts pin the record shape the patch relies on (the TEXT
// serial types of "table", "main", "main", then the one-byte integer
// type 1, whose body byte is the root page number).
const mainRootPageOffsets = (bytes) => {
  const { reader } = loadModule();
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.length);
  assert.equal(bytes[100], 0x0d, "page 1 is a single leaf page");
  const cellAt = view.getUint16(108, false); // the first cell pointer on page 1
  const payloadLength = reader.readVarint(bytes, cellAt);
  const rowid = reader.readVarint(bytes, payloadLength.next);
  const recordAt = rowid.next;
  const headerLength = reader.readVarint(bytes, recordAt);
  const headerAt = headerLength.next;
  const headerEnd = recordAt + Number(headerLength.value);
  assert.deepEqual([...bytes.subarray(headerAt, headerAt + 4)], [23, 21, 21, 1], 'the serial types of "table", "main", "main" and the one-byte root page');
  const rootPageBodyAt = headerEnd + 5 + 4 + 4; // after the bodies of "table", "main", "main"
  assert.equal(bytes[rootPageBodyAt], 2, "the writer roots the first table at page 2");
  return { rootPageTypeAt: headerAt + 3, rootPageBodyAt };
};

// A wallet.dat file whose schema is exactly two rows: `main` and one extra
// row. sqlite-writer.js writes the automatic index row
// (sqlite_autoindex_<name>_1, with null sql) only for a table given
// `primaryKey`: the index tree is built inside `if (table.primaryKey !==
// undefined && table.primaryKey !== null)` and its schema row is pushed
// only when that tree exists. So a `main` table passed without `primaryKey`
// (same definition text, same rows) has no automatic index, and one extra
// table next to it makes exactly two schema rows.
const dbMainPlusExtraRow = () =>
  loadModule().writer.createDatabase({
    applicationId: REGTEST_APP_ID,
    tables: [
      { name: "main", sql: MAIN_SQL, rows: REF_WATCH_ONLY_RECORDS.map(([key, value]) => [hexToBytes(key), hexToBytes(value)]) },
      { name: "extra", sql: "CREATE TABLE extra(x)", rows: [[1]] },
    ],
  });

// The same `main` table alone: a schema of exactly one row.
const dbMainOnly = () =>
  loadModule().writer.createDatabase({
    applicationId: REGTEST_APP_ID,
    tables: [{ name: "main", sql: MAIN_SQL, rows: REF_WATCH_ONLY_RECORDS.map(([key, value]) => [hexToBytes(key), hexToBytes(value)]) }],
  });

// Overwrites part of the one occurrence of `needle` in `bytes` with `patch`
// (which must fit inside the needle's span, so the file's byte length and
// every record length prefix in it still hold), in the style of
// dbWithExtraIndexRow: the needle must occur exactly once.
const patchOnce = (bytes, needle, at, patch) => {
  const needleBytes = new TextEncoder().encode(needle);
  const patchBytes = new TextEncoder().encode(patch);
  assert.ok(at + patchBytes.length <= needleBytes.length, "the patch replaces same-length text inside the needle");
  const found = [];
  for (let i = 0; i + needleBytes.length <= bytes.length; i++) {
    if (needleBytes.every((byte, j) => bytes[i + j] === byte)) found.push(i);
  }
  assert.equal(found.length, 1, `"${needle}" appears exactly once in the file`);
  bytes.set(patchBytes, found[0] + at);
  return bytes;
};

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

// The only other row is a second table.
test("refuses a wallet file whose only other schema row is a second table", () => {
  const { core } = loadModule();
  const bytes = dbMainPlusExtraRow();
  assert.deepEqual(schemaRows(bytes), [
    ["table", "main", "main", MAIN_SQL],
    ["table", "extra", "extra", "CREATE TABLE extra(x)"],
  ]);
  assert.throws(() => core.parseWalletDat(bytes), /holds more than the `main` table/);
});

// The only other row is an index row that carries SQL text (the extra row
// re-typed from "table" to "index", same length); the automatic index of a
// primary key never carries SQL text (SQLite stores none for it).
test("refuses a wallet file whose only other schema row is an index row with SQL text", () => {
  const { core } = loadModule();
  const bytes = patchOnce(dbMainPlusExtraRow(), "tableextraextra", 0, "index");
  assert.deepEqual(schemaRows(bytes), [
    ["table", "main", "main", MAIN_SQL],
    ["index", "extra", "extra", "CREATE TABLE extra(x)"],
  ]);
  assert.throws(() => core.parseWalletDat(bytes), /holds more than the `main` table/);
});

// The only other row is the automatic index row with one character of its
// name changed (same length): type, table name and null sql all match, the
// name does not.
test("refuses a wallet file whose only other schema row is the automatic index under another name", () => {
  const { core } = loadModule();
  const bytes = patchOnce(dbFromRecords(REF_WATCH_ONLY_RECORDS), "sqlite_autoindex_main_1", 22, "2");
  assert.deepEqual(schemaRows(bytes), [
    ["table", "main", "main", MAIN_SQL],
    ["index", "sqlite_autoindex_main_2", "main", null],
  ]);
  assert.throws(() => core.parseWalletDat(bytes), /holds more than the `main` table/);
});

// The only other row is the automatic index row with its table name changed
// from "main" to "nain" (same length): type, name and null sql all match,
// the table name does not. (The needle spans the row's name and table name,
// which sit next to each other in the record body.)
test("refuses a wallet file whose only other schema row is the automatic index on another table", () => {
  const { core } = loadModule();
  const bytes = patchOnce(dbFromRecords(REF_WATCH_ONLY_RECORDS), "sqlite_autoindex_main_1main", 23, "nain");
  assert.deepEqual(schemaRows(bytes), [
    ["table", "main", "main", MAIN_SQL],
    ["index", "sqlite_autoindex_main_1", "nain", null],
  ]);
  assert.throws(() => core.parseWalletDat(bytes), /holds more than the `main` table/);
});

// The only other row is the automatic index row re-typed from "index" to
// "table" (the same-length choice: "view" is too short and "trigger" too
// long for the five bytes): name, table name and null sql all match, the
// type does not.
test("refuses a wallet file whose only other schema row is the automatic index entry under another type", () => {
  const { core } = loadModule();
  const bytes = patchOnce(dbFromRecords(REF_WATCH_ONLY_RECORDS), "indexsqlite_autoindex_main_1", 0, "table");
  assert.deepEqual(schemaRows(bytes), [
    ["table", "main", "main", MAIN_SQL],
    ["table", "sqlite_autoindex_main_1", "main", null],
  ]);
  assert.throws(() => core.parseWalletDat(bytes), /holds more than the `main` table/);
});

// The negative edge: a `main` table built without `primaryKey` keeps the
// PRIMARY KEY text in its definition but has no automatic index row, so its
// schema is the single `main` row. A genuine Core wallet always has the
// index; without a primary key Core's INSERT or REPLACE adds duplicates
// instead of replacing, so the file is refused.
test("refuses a wallet file whose only schema row is the `main` table", () => {
  const { core } = loadModule();
  const bytes = dbMainOnly();
  assert.deepEqual(schemaRows(bytes), [["table", "main", "main", MAIN_SQL]]);
  assert.throws(() => core.parseWalletDat(bytes), /has no primary-key index/);
});

// A padded payload-length varint reads as the same length under both the
// reader's and SQLite's varint loops (a zero leading group changes
// nothing), so only its form marks it as crafted: the reader must refuse
// it. Here on the `main` table's root leaf.
test("refuses a wallet file whose `main` root leaf carries a padded payload length", () => {
  const { core, reader } = loadModule();
  const bytes = dbFromRecords(REF_WATCH_ONLY_RECORDS);
  const db = reader.readDatabase(bytes);
  const rootPage = db.schema.find((row) => row.type === "table" && row.name === "main").rootPage;
  assert.equal(bytes[(rootPage - 1) * db.pageSize], 0x0d, "the `main` root is a single leaf page");
  assert.equal(core.parseWalletDat(bytes).descriptors.length, 8, "the unpatched file parses");
  rewriteLeafCell(bytes, rootPage, -1, (cell) => {
    const padded = new Uint8Array(cell.length + 1);
    padded[0] = 0x80;
    padded.set(cell, 1);
    return padded;
  });
  assert.throws(() => core.parseWalletDat(bytes), /shortest form/);
});

// The same patch on the schema page, whose first cell is the `main` row.
test("refuses a wallet file whose schema row for `main` carries a padded payload length", () => {
  const { core, reader } = loadModule();
  const bytes = dbFromRecords(REF_WATCH_ONLY_RECORDS);
  assert.equal(reader.readDatabase(bytes).schema[0].name, "main", "the schema page's first cell is the `main` row");
  assert.equal(core.parseWalletDat(bytes).descriptors.length, 8, "the unpatched file parses");
  rewriteLeafCell(bytes, 1, 0, (cell) => {
    const padded = new Uint8Array(cell.length + 1);
    padded[0] = 0x80;
    padded.set(cell, 1);
    return padded;
  });
  assert.throws(() => core.parseWalletDat(bytes), /shortest form/);
});

// A rootpage stored as a BLOB reads as a page number under SQLite's own
// conversion (the byte x'32' is the text digit "2", page 2) but as the byte
// value 50 under Number(): one file, two wallets. The reader must refuse a
// rootpage that is not a stored integer.
test("refuses a wallet file whose `main` rootpage is stored as a BLOB", () => {
  const { core } = loadModule();
  const bytes = dbFromRecords(REF_WATCH_ONLY_RECORDS);
  assert.equal(core.parseWalletDat(bytes).descriptors.length, 8, "the unpatched file parses");
  const { rootPageTypeAt, rootPageBodyAt } = mainRootPageOffsets(bytes);
  bytes[rootPageTypeAt] = 14; // a one-byte BLOB, same length as the integer type 1
  bytes[rootPageBodyAt] = 0x32;
  assert.throws(() => core.parseWalletDat(bytes), /schema row has no integer root page/);
});

// Two schema rows can both be named `main`: the reader's find picks the
// first, but the second is still a row that is not the automatic index, so
// the file is refused like any other extra row. This file has no automatic
// index row (`main` is built without primaryKey), so it shows only that the
// second row is refused -- a filter that dropped every row named `main`
// would refuse it too; the next test pins that the filter removes only the
// one row object the find returned.
test("refuses a wallet file whose schema holds two rows named `main`", () => {
  const { core } = loadModule();
  const bytes = loadModule().writer.createDatabase({
    applicationId: REGTEST_APP_ID,
    tables: [
      { name: "main", sql: MAIN_SQL, rows: REF_WATCH_ONLY_RECORDS.map(([key, value]) => [hexToBytes(key), hexToBytes(value)]) },
      { name: "nain", sql: "CREATE TABLE nain(x)", rows: [[1]] },
    ],
  });
  const patched = patchOnce(bytes, "tablenainnain", 5, "mainmain");
  assert.deepEqual(schemaRows(patched), [
    ["table", "main", "main", MAIN_SQL],
    ["table", "main", "main", "CREATE TABLE nain(x)"],
  ]);
  assert.throws(() => core.parseWalletDat(patched), /holds more than the `main` table/);
});

// The same shape with the automatic index present (three schema rows): a
// filter that removed every row named `main` instead of only the found row
// object would leave exactly the automatic index and accept the file.
test("refuses a wallet file with a second row named `main` next to the automatic index", () => {
  const { core } = loadModule();
  const bytes = loadModule().writer.createDatabase({
    applicationId: REGTEST_APP_ID,
    tables: [
      { name: "main", sql: MAIN_SQL, primaryKey: 0, rows: REF_WATCH_ONLY_RECORDS.map(([key, value]) => [hexToBytes(key), hexToBytes(value)]) },
      { name: "nain", sql: "CREATE TABLE nain(x)", rows: [[1]] },
    ],
  });
  const patched = patchOnce(bytes, "tablenainnain", 5, "mainmain");
  assert.deepEqual(schemaRows(patched), [
    ["table", "main", "main", MAIN_SQL],
    ["index", "sqlite_autoindex_main_1", "main", null],
    ["table", "main", "main", "CREATE TABLE nain(x)"],
  ]);
  assert.throws(() => core.parseWalletDat(patched), /holds more than the `main` table/);
});

// The positive side of the contract: the helper-built wallet and the tab's
// own written file both carry exactly `main` plus its automatic index, and
// both are still accepted.
test("accepts a wallet whose schema is exactly `main` and its automatic index", () => {
  const { core, reader } = loadModule();
  const doc = parseRecords(REF_WATCH_ONLY_RECORDS);
  assert.equal(doc.descriptors.length, 8);
  const rebuilt = core.buildWalletDat(doc);
  assert.deepEqual(
    reader.readDatabase(rebuilt).schema.map((row) => [row.type, row.name, row.sql === null]),
    [["table", "main", false], ["index", "sqlite_autoindex_main_1", true]],
  );
  const reparsed = core.parseWalletDat(rebuilt);
  assert.equal(reparsed.descriptors.length, 8);
  assert.deepEqual(badChecks(core.verifyWalletDoc(reparsed, coreDeps)), []);
});

// A wallet.dat file from the real Core watch-only rows, but with a custom
// `main` table definition text (the writer stores it verbatim in
// sqlite_master). swap stores each row value-then-key instead of key-then-value.
const dbWithSql = (sql, { swap = false, primaryKey = 0 } = {}) =>
  loadModule().writer.createDatabase({
    applicationId: REGTEST_APP_ID,
    tables: [{
      name: "main",
      sql,
      primaryKey,
      rows: REF_WATCH_ONLY_RECORDS.map(([key, value]) => {
        const pair = [hexToBytes(key), hexToBytes(value)];
        return swap ? [pair[1], pair[0]] : pair;
      }),
    }],
  });

test("refuses a main table whose declared columns are not key then value", () => {
  const { core } = loadModule();
  // The file from the fault description: the definition declares value first
  // and key second, and the rows are stored in that same order.
  assert.throws(
    () => core.parseWalletDat(dbWithSql(
      "CREATE TABLE main(value BLOB NOT NULL, key BLOB PRIMARY KEY NOT NULL)",
      { swap: true, primaryKey: 1 },
    )),
    /not key\/value BLOBs/,
  );
  // The same swapped definition with the rows stored key-then-value.
  assert.throws(
    () => core.parseWalletDat(dbWithSql(
      "CREATE TABLE main(value BLOB NOT NULL, key BLOB PRIMARY KEY NOT NULL)",
    )),
    /not key\/value BLOBs/,
  );
  // The key column under another name is not the wallet's key column.
  assert.throws(
    () => core.parseWalletDat(dbWithSql(
      "CREATE TABLE main(k BLOB PRIMARY KEY NOT NULL, value BLOB NOT NULL)",
    )),
    /not key\/value BLOBs/,
  );
  // A third declared column is not the wallet's two-column table. (The writer
  // stores the definition verbatim and encodes rows as given, so it builds
  // this file with two-column rows.)
  assert.throws(
    () => core.parseWalletDat(dbWithSql(
      "CREATE TABLE main(key BLOB PRIMARY KEY NOT NULL, value BLOB NOT NULL, extra BLOB)",
    )),
    /not key\/value BLOBs/,
  );
  // No readable CREATE TABLE statement at all.
  assert.throws(
    () => core.parseWalletDat(dbWithSql("main")),
    /not key\/value BLOBs/,
  );
});

// Definitions the helper could read differently from SQLite must be
// refused outright: SQLite treats comments as white space, counts only
// 0x09-0x0D and 0x20 as white space, and reads every character above
// 0x7F as part of a name.
test("refuses main table definitions the parser could read differently from SQLite", () => {
  const { core } = loadModule();
  // The reviewer's file: SQLite ignores the comment, so its columns are
  // value then key, and the rows are stored in that same order.
  assert.throws(
    () => core.parseWalletDat(dbWithSql(
      "CREATE TABLE main/*(key BLOB,value BLOB)*/(value BLOB,key BLOB)",
      { swap: true, primaryKey: 1 },
    )),
    /not key\/value BLOBs/,
  );
  // The same definition with the rows stored key-then-value.
  assert.throws(
    () => core.parseWalletDat(dbWithSql(
      "CREATE TABLE main/*(key BLOB,value BLOB)*/(value BLOB,key BLOB)",
    )),
    /not key\/value BLOBs/,
  );
  // A line comment SQLite would strip from the tail.
  assert.throws(
    () => core.parseWalletDat(dbWithSql(
      "CREATE TABLE main(key BLOB, value BLOB) -- (value BLOB, key BLOB)",
    )),
    /not key\/value BLOBs/,
  );
  // No CREATE TABLE statement head at all.
  assert.throws(
    () => core.parseWalletDat(dbWithSql("(key BLOB, value BLOB)")),
    /not key\/value BLOBs/,
  );
  // CREATE TABLE without a table name.
  assert.throws(
    () => core.parseWalletDat(dbWithSql("CREATE TABLE (key BLOB, value BLOB)")),
    /not key\/value BLOBs/,
  );
  // U+00A0 is not white space to SQLite, so the first column is not "key".
  assert.throws(
    () => core.parseWalletDat(dbWithSql("CREATE TABLE main(\u00a0key BLOB, value BLOB)")),
    /not key\/value BLOBs/,
  );
  // U+00E9 is part of the name to SQLite, so the first column is not "key".
  assert.throws(
    () => core.parseWalletDat(dbWithSql("CREATE TABLE main(key\u00e9 BLOB, value BLOB)")),
    /not key\/value BLOBs/,
  );
  // Text after the column list.
  assert.throws(
    () => core.parseWalletDat(dbWithSql(
      "CREATE TABLE main(key BLOB, value BLOB)(value BLOB, key BLOB)",
    )),
    /not key\/value BLOBs/,
  );
  // Not a CREATE TABLE statement.
  assert.throws(
    () => core.parseWalletDat(dbWithSql("CREATE INDEX main(key BLOB, value BLOB)")),
    /not key\/value BLOBs/,
  );
});

test("accepts main table definitions that declare key then value", () => {
  const reference = parseRecords(REF_WATCH_ONLY_RECORDS);
  assert.equal(reference.descriptors.length, 8);
  assert.ok(REF_PUBLIC_DESCRIPTORS.includes(reference.descriptors[0].descriptor));
  const variants = [
    'create table "main" ("key" BLOB PRIMARY KEY NOT NULL, "value" BLOB NOT NULL)',
    "CREATE TABLE main(KEY BLOB NOT NULL, VALUE BLOB NOT NULL, PRIMARY KEY(KEY))",
    "CREATE TABLE IF NOT EXISTS main (key BLOB PRIMARY KEY NOT NULL, value BLOB NOT NULL)",
    "CREATE TABLE `main`(key BLOB NOT NULL,value BLOB NOT NULL)\n",
    MAIN_SQL,
  ];
  for (const sql of variants) {
    const doc = loadModule().core.parseWalletDat(dbWithSql(sql));
    assert.equal(doc.rows.length, reference.rows.length);
    assert.equal(doc.descriptors.length, reference.descriptors.length);
    assert.equal(doc.descriptors[0].descriptor, reference.descriptors[0].descriptor);
  }
});

// The column reader trims SQLite's white space (0x09-0x0D and 0x20) from
// both ends of each column part. The index-walking trim must read exactly
// as the anchored replaces it replaced: same columns, same order, same
// refusals.
test("the column reader's trim reads white space around names exactly as before", () => {
  const { core } = loadModule();
  const reference = parseRecords(REF_WATCH_ONLY_RECORDS);
  // Tabs, newlines, vertical tabs, form feeds, carriage returns and spaces
  // before and after the names: the wallet still reads as key then value.
  const accepted = [
    "CREATE TABLE main(\tkey\tBLOB PRIMARY KEY NOT NULL,\nvalue\nBLOB NOT NULL)",
    "CREATE TABLE main(\fkey BLOB PRIMARY KEY NOT NULL\r,\rvalue BLOB NOT NULL\v)",
    "CREATE TABLE main( \t\r\n key BLOB PRIMARY KEY NOT NULL , value BLOB NOT NULL \n\t)",
    "\tCREATE TABLE main(key BLOB PRIMARY KEY NOT NULL, value BLOB NOT NULL)\n",
    "CREATE TABLE main(key   BLOB   PRIMARY   KEY   NOT   NULL,   value   BLOB   NOT   NULL)",
  ];
  for (const sql of accepted) {
    const doc = core.parseWalletDat(dbWithSql(sql));
    assert.equal(doc.rows.length, reference.rows.length, sql);
    assert.equal(doc.descriptors.length, reference.descriptors.length, sql);
    assert.equal(doc.descriptors[0].descriptor, reference.descriptors[0].descriptor, sql);
  }
  // White space around the names does not change the column order: value
  // then key is still refused.
  assert.throws(
    () => core.parseWalletDat(dbWithSql("CREATE TABLE main(\tvalue\tBLOB NOT NULL,\nkey\nBLOB PRIMARY KEY NOT NULL)")),
    /not key\/value BLOBs/,
  );
  // A part that is white space alone trims to nothing, and an empty part
  // refuses the file.
  assert.throws(
    () => core.parseWalletDat(dbWithSql("CREATE TABLE main(key BLOB PRIMARY KEY NOT NULL, value BLOB NOT NULL, \t\r\n )")),
    /not key\/value BLOBs/,
  );
  // U+00A0 is not SQLite white space: the statement fails the reader's
  // character check (above 0x7E) before the trim runs, exactly as on the base.
  assert.throws(
    () => core.parseWalletDat(dbWithSql("CREATE TABLE main(key BLOB PRIMARY KEY NOT NULL, value\u00a0BLOB NOT NULL)")),
    /not key\/value BLOBs/,
  );
});

// The writer stores the table definition in a single-page schema record,
// so a definition with a 60,000-space run cannot be built into a wallet
// file (renderPage runs out of page). The reader is not an exported name,
// so the cost test evaluates the module with one added line that hands the
// reader out; the shipped module's exports are unchanged.
const loadTableColumns = () => {
  const marker = "  // Parses a wallet.dat file into the editable document.";
  const source = read("src/js/core-wallet.js");
  assert.ok(source.includes(marker), "the column reader still sits next to parseWalletDat");
  let tableColumns = null;
  new Function(
    "expose",
    `${read("src/js/sqlite-writer.js")}\n${read("src/js/sqlite-reader.js")}\n${read("src/js/wallet-export.js")}\n${source.replace(marker, `  expose(tableColumns);\n${marker}`)}`,
  )((fn) => { tableColumns = fn; });
  return tableColumns;
};

// The same definition with six spaces reads the second column as "value";
// with 60,000 spaces it must read the same way, without the quadratic
// rescan the unanchored trailing replace performed (several seconds at
// this length on the base).
test("a long white-space run inside a column part is trimmed in linear time", () => {
  const tableColumns = loadTableColumns();
  const shape = (spaces) => `CREATE TABLE main(key BLOB PRIMARY KEY NOT NULL, value${spaces}BLOB NOT NULL)`;
  assert.deepEqual(tableColumns(shape(" ".repeat(6))), ["key", "value"]);
  const start = performance.now();
  const columns = tableColumns(shape(" ".repeat(60000)));
  const elapsed = performance.now() - start;
  assert.deepEqual(columns, ["key", "value"], "the second column still reads as value");
  assert.ok(elapsed < 1000, `reading the definition took ${elapsed} ms`);
});

test("detects a tampered descriptor (checksum and id both trip)", () => {
  const { core } = loadModule();
  // Flip one character inside the first descriptor string of the
  // ground-truth rows; the container stays valid, the claims do not.
  const records = REF_WATCH_ONLY_RECORDS.map(([key, value]) => [key, value]);
  const row = records.find(([key]) => key.startsWith("1077616c6c657464657363726970746f72")); // "walletdescriptor"
  const value = hexToBytes(row[1]);
  const at = value.indexOf(0x2f); // a '/' inside the descriptor text
  value[at] = 0x2f === value[at] ? 0x3a : 0x2f;
  row[1] = bytesToHex(value);
  const doc = parseRecords(records);
  const checks = core.verifyWalletDoc(doc, coreDeps);
  const bad = badChecks(checks);
  assert.ok(bad.length >= 2, `expected checksum and id failures, got ${JSON.stringify(bad)}`);
  assert.ok(bad.some((check) => check.label === "Descriptor checksum"));
  assert.ok(bad.some((check) => check.label === "Descriptor id"));
});

test("detects a wrong cache parent (Core would watch the wrong subtree)", () => {
  const { core } = loadModule();
  const records = REF_WATCH_ONLY_RECORDS.map(([key, value]) => [key, value]);
  const cache = records.find(([key]) => key.startsWith("1577616c6c657464657363726970746f726361636865")); // "walletdescriptorcache"
  const value = hexToBytes(cache[1]);
  value[value.length - 1] ^= 0x01; // corrupt the cached pubkey
  cache[1] = bytesToHex(value);
  const doc = parseRecords(records);
  const bad = badChecks(core.verifyWalletDoc(doc, coreDeps));
  assert.ok(bad.some((check) => check.label === "Descriptor cache"), JSON.stringify(bad));
});

// --- cache records numbered the way Bitcoin Core numbers key expressions ---
//
// Core gives every key expression of a descriptor the next key_exp_index in
// parse order (a raw hex key, an x-only key, a WIF key and an extended key
// alike), and only extended keys write a cache record, under their own
// index. In wsh(multi(1,<raw key>,<tpub>/0/*)) the tpub's parent is
// therefore cached under provider 1, not 0.
const RAW_PUBKEY = "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
const u32leHex = (value) => {
  const bytes = new Uint8Array(4);
  new DataView(bytes.buffer).setUint32(0, value >>> 0, true);
  return bytesToHex(bytes);
};
// The DescriptorID Core recomputes at load: sha256 of the compat form with
// its checksum, as the module's own record builder computes it.
const descriptorId = (body) => {
  const compat = loadModule().export.toCompatForm(body);
  return bytesToHex(sha256(new TextEncoder().encode(`${compat}#${descriptorChecksum(compat)}`)));
};
// A walletdescriptor row for an ASCII descriptor: streamString, then
// creation time 0, next index 0, range [0, 1000].
const descriptorRecord = (body) => {
  const descriptor = `${body}#${descriptorChecksum(body)}`;
  const text = Buffer.from(descriptor, "utf8").toString("hex");
  assert.ok(descriptor.length <= 0xffff, "a one- or three-byte CompactSize length");
  const length = descriptor.length < 253
    ? descriptor.length.toString(16).padStart(2, "0")
    : "fd" + u32leHex(descriptor.length).slice(0, 4);
  const value = length + text + "0000000000000000" + "00000000" + "00000000" + "e8030000";
  return ["10" + "77616c6c657464657363726970746f72" + descriptorId(body), value];
};
// A walletdescriptorcache row: a serialized node under a provider number.
const cacheRecord = (id, keyExpIndex, nodeHex) => [
  "15" + "77616c6c657464657363726970746f726361636865" + id + u32leHex(keyExpIndex),
  (nodeHex.length / 2).toString(16).padStart(2, "0") + nodeHex,
];

const corePathRecordPrefix = (name) => {
  const bytes = new TextEncoder().encode(name);
  return bytesToHex(Uint8Array.from([bytes.length, ...bytes]));
};
const corePathDescriptorWithId = (descriptor, id) => {
  const text = Buffer.from(descriptor, "utf8").toString("hex");
  const length = descriptor.length < 253
    ? descriptor.length.toString(16).padStart(2, "0")
    : "fd" + u32leHex(descriptor.length).slice(0, 4);
  return [corePathRecordPrefix("walletdescriptor") + id, length + text + "0000000000000000" + "00000000" + "00000000" + "e8030000"];
};
const corePathRawDescriptor = (body) => {
  const descriptor = `${body}#${descriptorChecksum(body)}`;
  return corePathDescriptorWithId(descriptor, bytesToHex(sha256(new TextEncoder().encode(descriptor))));
};
const corePathRowName = (row) => {
  const key = hexToBytes(row[0]);
  return new TextDecoder().decode(key.slice(1, 1 + key[0]));
};
const corePathMetaRecords = REF_WATCH_ONLY_RECORDS.filter((row) =>
  ["version", "minversion", "flags", "bestblock", "bestblock_nomerkle"].includes(corePathRowName(row)));
const corePathGeneratedRecords = (options) =>
  buildGeneratedWalletRecords(options).map(([key, value]) => [bytesToHex(key), bytesToHex(value)]);
const corePathLastHardened = (id, keyExpIndex, nodeHex) => [
  corePathRecordPrefix("walletdescriptorlhcache") + id + u32leHex(keyExpIndex),
  (nodeHex.length / 2).toString(16).padStart(2, "0") + nodeHex,
];
const corePathEncryptedKey = (id, pubkeyHex) => [
  corePathRecordPrefix("walletdescriptorckey") + id + "21" + pubkeyHex,
  "30" + "00".repeat(48),
];
const corePathPrivateKey = (id, secret) => {
  const pubkey = publicKeyForPrivate(secret);
  const der = derForSecret(secret);
  const keyHash = sha256(sha256(Uint8Array.from([...pubkey, ...der])));
  return [
    corePathRecordPrefix("walletdescriptorkey") + id + "21" + bytesToHex(pubkey),
    "d6" + bytesToHex(der) + bytesToHex(keyHash),
  ];
};
const corePathMkey = ["046d6b657901000000", "30" + "aa".repeat(48) + "08" + "bb".repeat(8) + "00000000" + "a0860100" + "00"];
const corePathRootBody = (xpub) => b58checkDecode(xpub).slice(4);
const corePathParent = (xpub, steps, secret = null) => coreDeps.derivePathBodies(corePathRootBody(xpub), steps, secret).parent;
const corePathFlipBody = (row, bodyIndex) => {
  const value = hexToBytes(row[1]);
  value[bodyIndex + 1] ^= 1;
  return [row[0], bytesToHex(value)];
};
const corePathFlipKey = (rows, key, bodyIndex) => {
  const copy = rows.map(([rowKey, value]) => [rowKey, value]);
  const at = copy.findIndex(([rowKey]) => rowKey === key);
  assert.ok(at >= 0, "the record to tamper with exists");
  copy[at] = corePathFlipBody(copy[at], bodyIndex);
  return copy;
};
const corePathCacheLines = (checks) => checks.filter((check) => check.label === "Descriptor cache");
const corePathOwnCacheLines = (checks, body) => corePathCacheLines(checks).filter((check) => check.detail.startsWith(body.slice(0, 21)));

test("a cache record under Core's key expression index verifies when a raw key precedes the xpub", () => {
  const { core } = loadModule();
  const body = `wsh(multi(1,${RAW_PUBKEY},${REF_ACCOUNT_TPUB}/0/*))`;
  const id = descriptorId(body);
  const parent = bytesToHex(coreDeps.deriveBranchBody(REF_ACCOUNT_TPUB, 0));
  const records = [...REF_WATCH_ONLY_RECORDS, descriptorRecord(body), cacheRecord(id, 1, parent)];
  const checks = core.verifyWalletDoc(parseRecords(records), coreDeps);
  assert.deepEqual(badChecks(checks), [], JSON.stringify(badChecks(checks), null, 2));
  assert.ok(
    checks.some((check) => check.tone === "ok" && check.label === "Descriptor cache" && /cache 1 matches/.test(check.detail)),
    JSON.stringify(checks.filter((check) => check.label === "Descriptor cache")),
  );
});

test("a wrong parent under Core's index is reported even with the right parent under the tool's old index", () => {
  const { core } = loadModule();
  const body = `wsh(multi(1,${RAW_PUBKEY},${REF_ACCOUNT_TPUB}/0/*))`;
  const id = descriptorId(body);
  const parent = bytesToHex(coreDeps.deriveBranchBody(REF_ACCOUNT_TPUB, 0));
  const wrong = hexToBytes(parent);
  wrong[wrong.length - 1] ^= 0x01; // not the descriptor's wildcard parent
  const records = [
    ...REF_WATCH_ONLY_RECORDS,
    descriptorRecord(body),
    cacheRecord(id, 0, parent), // a decoy: the right parent, but not at the key's index
    cacheRecord(id, 1, bytesToHex(wrong)),
  ];
  const bad = badChecks(core.verifyWalletDoc(parseRecords(records), coreDeps));
  assert.ok(bad.some((check) => check.label === "Descriptor cache"), JSON.stringify(bad));
});

test("a cache record under a provider number the descriptor does not use is reported", () => {
  const { core } = loadModule();
  const descriptorRow = REF_WATCH_ONLY_RECORDS.find(([key]) => key.startsWith("1077616c6c657464657363726970746f72")); // "walletdescriptor"
  const id = descriptorRow[0].slice(-64);
  const cachePrefix = "1577616c6c657464657363726970746f726361636865" + id; // "walletdescriptorcache" + id
  const genuine = REF_WATCH_ONLY_RECORDS.find(([key]) => key.startsWith(cachePrefix));
  assert.ok(genuine, "the descriptor has its cache record");
  const extra = [cachePrefix + "07000000", genuine[1]]; // provider 7: no such key expression
  const bad = badChecks(core.verifyWalletDoc(parseRecords([...REF_WATCH_ONLY_RECORDS, extra]), coreDeps));
  assert.ok(bad.some((check) => check.label === "Descriptor cache" && /provider 7, which is not an extended key/.test(check.detail)), JSON.stringify(bad));
});

test("a descriptor whose cache numbering this tool does not model refuses its caches instead of warning", () => {
  const { core } = loadModule();
  const otherTpub = EXTRA_ACCOUNT.public.match(/tpub[1-9A-HJ-NP-Za-km-z]{90,}/)[0];
  const body = `tr(musig(${REF_ACCOUNT_TPUB},${otherTpub})/0/*)`;
  const id = descriptorId(body);
  const parent = bytesToHex(coreDeps.deriveBranchBody(REF_ACCOUNT_TPUB, 0));
  const records = [...REF_WATCH_ONLY_RECORDS, descriptorRecord(body), cacheRecord(id, 0, parent)];
  const cacheChecks = core.verifyWalletDoc(parseRecords(records), coreDeps).filter((check) => check.label === "Descriptor cache");
  const unmodeled = cacheChecks.filter((check) => check.tone === "bad" && /cache numbering this tool does not model/.test(check.detail) && /cannot be checked/.test(check.detail));
  assert.equal(unmodeled.length, 1, JSON.stringify(cacheChecks));
  assert.equal(cacheChecks.filter((check) => check.tone === "bad").length, 1, "the unmodelled descriptor fails closed exactly once");
  assert.equal(cacheChecks.filter((check) => check.tone === "ok").length, 8, "only the eight reference descriptors' caches verify");
  assert.ok(!cacheChecks.some((check) => check.tone === "warn" && /cache numbering this tool does not model/.test(check.detail)), JSON.stringify(cacheChecks));
});

test("an unmodelled descriptor with a wrong cache parent is refused, not only warned about", () => {
  const { core } = loadModule();
  const body = `tr(${REF_ACCOUNT_TPUB}/0/*,pk(musig(${RAW_PUBKEY},${RAW_PUBKEY})))`;
  const id = descriptorId(body);
  const wrong = coreDeps.deriveBranchBody(REF_ACCOUNT_TPUB, 0).slice();
  wrong[wrong.length - 1] ^= 0x01; // still 74 bytes, but not the wildcard parent
  assert.equal(wrong.length, 74, "the wrong cache body has the serialized node size");
  const records = [...REF_WATCH_ONLY_RECORDS, descriptorRecord(body), cacheRecord(id, 0, bytesToHex(wrong))];
  const checks = core.verifyWalletDoc(parseRecords(records), coreDeps);
  const unmodeled = badChecks(checks).filter((check) => check.label === "Descriptor cache" && /cache numbering this tool does not model/.test(check.detail) && /cannot be checked/.test(check.detail));
  assert.equal(unmodeled.length, 1, JSON.stringify(checks.filter((check) => check.label === "Descriptor cache")));
});

test("a musig() of plain keys without cache records has nothing to check", () => {
  const { core } = loadModule();
  const body = `tr(musig(${RAW_PUBKEY},${"03" + RAW_PUBKEY.slice(2)}))`;
  const records = [...REF_WATCH_ONLY_RECORDS, descriptorRecord(body)];
  const checks = core.verifyWalletDoc(parseRecords(records), coreDeps);
  assert.deepEqual(badChecks(checks), [], JSON.stringify(checks, null, 2));
  assert.ok(!checks.some((check) => /cache numbering this tool does not model/.test(check.detail)), JSON.stringify(checks));
});

test("a musig() of plain keys with a cache record or a last-hardened record is still refused", () => {
  const { core } = loadModule();
  const body = `tr(musig(${RAW_PUBKEY},${"03" + RAW_PUBKEY.slice(2)}))`;
  const id = descriptorId(body);
  const records = [...REF_WATCH_ONLY_RECORDS, descriptorRecord(body)];
  const extras = [
    cacheRecord(id, 0, "00".repeat(74)),
    corePathLastHardened(id, 0, "00".repeat(74)),
  ];
  for (const extra of extras) {
    const checks = core.verifyWalletDoc(parseRecords([...records, extra]), coreDeps);
    const cacheLines = checks.filter((check) => check.label === "Descriptor cache");
    const bad = badChecks(cacheLines);
    assert.equal(bad.length, 1, JSON.stringify(cacheLines));
    assert.match(bad[0].detail, /cache numbering this tool does not model/);
    assert.match(bad[0].detail, /cannot be checked/);
  }
});

test("a musig() of plain keys with a derivation is refused even without a cache record", () => {
  const { core } = loadModule();
  const other = "03" + RAW_PUBKEY.slice(2);
  for (const body of [
    `tr(musig(${RAW_PUBKEY},${other})/0/*)`,
    `tr(musig(${RAW_PUBKEY},${other})/<0;1>/*)`,
    `tr(${RAW_PUBKEY},pk(musig(${RAW_PUBKEY},${other})/0/*))`,
  ]) {
    const checks = core.verifyWalletDoc(parseRecords([...REF_WATCH_ONLY_RECORDS, descriptorRecord(body)]), coreDeps);
    const bad = badChecks(checks);
    assert.equal(bad.length, 1, JSON.stringify(bad));
    assert.equal(bad[0].label, "Descriptor cache");
    assert.match(bad[0].detail, /cache numbering this tool does not model/);
  }
});

test("a musig() of extended keys without cache records is refused by the shape line alone", () => {
  const { core } = loadModule();
  const otherTpub = EXTRA_ACCOUNT.public.match(/tpub[1-9A-HJ-NP-Za-km-z]{90,}/)[0];
  const body = `tr(musig(${REF_ACCOUNT_TPUB},${otherTpub}))`;
  const checks = core.verifyWalletDoc(parseRecords([...REF_WATCH_ONLY_RECORDS, descriptorRecord(body)]), coreDeps);
  const bad = badChecks(checks);
  assert.equal(bad.length, 1, JSON.stringify(bad));
  assert.match(bad[0].detail, /cache numbering this tool does not model/);
  assert.ok(!checks.some((check) => /undefined|has no cache record/.test(check.detail)), JSON.stringify(bad));
});

test("a key the cache-numbering walk misses makes the descriptor's cache records fail closed", () => {
  const { core } = loadModule();
  const body = `wpkh( ${REF_ACCOUNT_TPUB}/0/*)`;
  const id = descriptorId(body);
  const parent = bytesToHex(coreDeps.deriveBranchBody(REF_ACCOUNT_TPUB, 0));
  const records = [...REF_WATCH_ONLY_RECORDS, descriptorRecord(body), cacheRecord(id, 0, parent)];
  const checks = core.verifyWalletDoc(parseRecords(records), coreDeps);
  // Its checksum, id and network checks pass, so this is the cache refusal.
  assert.deepEqual(badChecks(checks).filter((check) => check.label !== "Descriptor cache"), [], JSON.stringify(badChecks(checks), null, 2));
  const unmodeled = badChecks(checks).filter((check) => check.label === "Descriptor cache" && /cache numbering this tool does not model/.test(check.detail) && /cannot be checked/.test(check.detail));
  assert.equal(unmodeled.length, 1, JSON.stringify(checks.filter((check) => check.label === "Descriptor cache")));
});

test("a hardened branch step is not verified against the unhardened child", () => {
  const { core } = loadModule();
  const body = `wpkh(${REF_ACCOUNT_TPUB}/0h/*)`;
  const id = descriptorId(body);
  const unhardened = coreDeps.deriveBranchBody(REF_ACCOUNT_TPUB, 0);
  const arbitrary = unhardened.slice();
  arbitrary[arbitrary.length - 1] ^= 0x01;
  assert.equal(arbitrary.length, 74, "the arbitrary cache body has the serialized node size");
  const verifyCache = (node) => {
    const records = [...REF_WATCH_ONLY_RECORDS, descriptorRecord(body), cacheRecord(id, 0, bytesToHex(node))];
    const checks = core.verifyWalletDoc(parseRecords(records), coreDeps);
    const cacheChecks = checks.filter((check) => check.label === "Descriptor cache");
    return {
      own: cacheChecks.filter((check) => check.detail.startsWith(body.slice(0, 21))),
      cacheChecks,
    };
  };
  for (const node of [unhardened, arbitrary]) {
    const { own, cacheChecks } = verifyCache(node);
    assert.equal(own.length, 1, JSON.stringify(cacheChecks));
    assert.equal(own[0].tone, "bad", JSON.stringify(own));
    assert.match(own[0].detail, /sits behind a hardened step/);
    assert.ok(!own.some((check) => check.tone === "ok" || check.tone === "warn"), JSON.stringify(own));
    assert.equal(cacheChecks.filter((check) => check.tone === "ok").length, 8, "only the eight reference descriptors' caches verify");
  }
  const { own } = verifyCache(unhardened.slice(0, 73));
  assert.ok(
    own.length === 1 && own[0].tone === "bad" &&
      /not a 74-byte serialized node/.test(own[0].detail) &&
      !/sits behind a hardened step/.test(own[0].detail),
    JSON.stringify(own),
  );
});

test("generated wallet cache parents are recomputed through every fixed step", () => {
  const { core } = loadModule();
  const checks = core.verifyWalletDoc(parseRecords(GENERATED_ROWS), coreDeps);
  const lines = corePathCacheLines(checks);
  assert.equal(lines.length, 6);
  assert.ok(lines.every((check) => check.tone === "ok"), JSON.stringify(lines));
  assert.equal(lines.filter((check) => check.tone === "warn").length, 0);
  assert.deepEqual(badChecks(checks), [], JSON.stringify(badChecks(checks), null, 2));
});

test("generated last hardened cache records verify too", () => {
  const { core } = loadModule();
  const checks = core.verifyWalletDoc(parseRecords(corePathGeneratedRecords({ lastHardened: true })), coreDeps);
  const lines = corePathCacheLines(checks);
  assert.equal(lines.length, 12);
  assert.ok(lines.every((check) => check.tone === "ok"), JSON.stringify(lines));
  assert.equal(lines.filter((check) => /last hardened key/.test(check.detail)).length, 6);
  assert.deepEqual(badChecks(checks), [], JSON.stringify(badChecks(checks), null, 2));
});

test("generated cache tampering is detected for every node field", () => {
  const { core } = loadModule();
  const base = corePathGeneratedRecords({ lastHardened: true });
  const cacheIndexes = base.map(([key], index) => key.startsWith(corePathRecordPrefix("walletdescriptorcache")) ? index : -1).filter((index) => index >= 0);
  const swapped = base.map(([key, value]) => [key, value]);
  const firstValue = swapped[cacheIndexes[0]][1];
  swapped[cacheIndexes[0]][1] = swapped[cacheIndexes[1]][1];
  swapped[cacheIndexes[1]][1] = firstValue;
  assert.ok(badChecks(core.verifyWalletDoc(parseRecords(swapped), coreDeps)).some((check) => check.label === "Descriptor cache"));

  const other = buildGeneratedUnitRecords(new Uint8Array(32).fill(77), { lastHardened: true })
    .map(([key, value]) => [bytesToHex(key), bytesToHex(value)]);
  const otherParent = other.find(([key]) => key.startsWith(corePathRecordPrefix("walletdescriptorcache")));
  const replaced = base.map(([key, value]) => [key, value]);
  replaced[cacheIndexes[0]][1] = otherParent[1];
  assert.ok(badChecks(core.verifyWalletDoc(parseRecords(replaced), coreDeps)).some((check) => check.label === "Descriptor cache"));

  for (const bodyIndex of [0, 1, 5, 9, 41]) {
    const rows = corePathFlipKey(base, base[cacheIndexes[0]][0], bodyIndex);
    const bad = badChecks(core.verifyWalletDoc(parseRecords(rows), coreDeps));
    assert.ok(bad.some((check) => check.label === "Descriptor cache" && /wildcard parent/.test(check.detail)), `cache byte ${bodyIndex}`);
  }
  const otherLast = other.find(([key]) => key.startsWith(corePathRecordPrefix("walletdescriptorlhcache")));
  const lastRows = base.map(([key, value]) => [key, value]);
  const lastAt = lastRows.findIndex(([key]) => key.startsWith(corePathRecordPrefix("walletdescriptorlhcache")));
  lastRows[lastAt][1] = otherLast[1];
  assert.ok(badChecks(core.verifyWalletDoc(parseRecords(lastRows), coreDeps)).some((check) => /last hardened key 0 is not/.test(check.detail)));
});

test("removing generated key records makes every hardened cache fail closed", () => {
  const { core } = loadModule();
  const rows = GENERATED_ROWS.filter(([key]) => !key.startsWith(corePathRecordPrefix("walletdescriptorkey")));
  const lines = corePathCacheLines(core.verifyWalletDoc(parseRecords(rows), coreDeps));
  assert.equal(lines.length, 6);
  assert.ok(lines.every((check) => check.tone === "bad" && /sits behind a hardened step/.test(check.detail)), JSON.stringify(lines));
  assert.ok(!lines.some((check) => check.tone === "ok" || check.tone === "warn"));
});

test("a key record with the right pubkey but the wrong secret cannot verify a cache", () => {
  const { core } = loadModule();
  const rows = GENERATED_ROWS.map(([key, value]) => [key, value]);
  const at = rows.findIndex(([key]) => key.startsWith(corePathRecordPrefix("walletdescriptorkey")));
  const otherDer = bytesToHex(derForSecret(new Uint8Array(32).fill(7)));
  const pubkey = hexToBytes(rows[at][0].slice(-66));
  const keyHash = sha256(sha256(Uint8Array.from([...pubkey, ...hexToBytes(otherDer)])));
  rows[at][1] = rows[at][1].slice(0, 2) + otherDer + bytesToHex(keyHash);
  const checks = core.verifyWalletDoc(parseRecords(rows), coreDeps);
  const lines = corePathCacheLines(checks);
  assert.equal(lines.length, 6, JSON.stringify(lines));
  const bad = lines.filter((check) => check.tone === "bad");
  assert.equal(bad.length, 1, JSON.stringify(lines));
  assert.match(bad[0].detail, /sits behind a hardened step/);
  assert.equal(lines.filter((check) => check.tone === "ok").length, 5, JSON.stringify(lines));
});

test("a file that needs too many key derivations is refused, not computed", () => {
  const { core } = loadModule();
  const doc = parseRecords(corePathMetaRecords);
  const ids = [];
  // Small scratch databases stay within the writer's one-level B-tree limit.
  for (let first = 0; first < 3000; first += 50) {
    const records = [];
    for (let i = first; i < Math.min(first + 50, 3000); i++) {
      const body = `wpkh(${REF_ACCOUNT_TPUB}/${i}/1/2/3/4/5/6/7/8/9/10/11/12/13/14/15/*)`;
      const descriptor = `${body}#${descriptorChecksum(body)}`;
      const id = bytesToHex(sha256(new TextEncoder().encode(descriptor)));
      ids.push(id);
      records.push(corePathDescriptorWithId(descriptor, id), cacheRecord(id, 0, "00".repeat(74)));
    }
    const part = parseRecords(records);
    doc.rows.push(...part.rows);
    doc.records.push(...part.records);
    doc.descriptors.push(...part.descriptors);
  }
  const order = new Map(ids.map((id, index) => [id, index]));
  doc.descriptors.sort((a, b) => order.get(a.id) - order.get(b.id));
  let derivedSteps = 0;
  const derivePathBodies = (rootBody, steps) => {
    derivedSteps += steps.length;
    return { parent: new Uint8Array(74), lastHardened: null };
  };
  const checks = core.verifyWalletDoc(doc, { ...coreDeps, derivePathBodies });
  const lines = corePathCacheLines(checks);
  assert.equal(lines.length, 3000);
  assert.ok(derivedSteps <= 50000, `derived ${derivedSteps} steps`);
  const last = lines[lines.length - 1];
  assert.equal(last.tone, "bad");
  assert.match(last.detail, /too many key derivations/);
  assert.doesNotMatch(lines[0].detail, /too many key derivations/);
});

test("the budget covers a wallet of many descriptors", () => {
  const { core } = loadModule();
  const doc = parseRecords(corePathMetaRecords);
  const ids = [];
  // Small scratch databases stay within the writer's one-level B-tree limit.
  for (let first = 0; first < 700; first += 50) {
    const records = [];
    for (let i = first; i < Math.min(first + 50, 700); i++) {
      const body = `wpkh(${REF_ACCOUNT_TPUB}/${i}/1/2/3/4/5/6/7/8/9/10/11/12/13/14/15/*)`;
      const descriptor = `${body}#${descriptorChecksum(body)}`;
      const id = bytesToHex(sha256(new TextEncoder().encode(descriptor)));
      ids.push(id);
      records.push(corePathDescriptorWithId(descriptor, id), cacheRecord(id, 0, "00".repeat(74)));
    }
    const part = parseRecords(records);
    doc.rows.push(...part.rows);
    doc.records.push(...part.records);
    doc.descriptors.push(...part.descriptors);
  }
  const order = new Map(ids.map((id, index) => [id, index]));
  doc.descriptors.sort((a, b) => order.get(a.id) - order.get(b.id));
  let derivedSteps = 0;
  const derivePathBodies = (rootBody, steps) => {
    derivedSteps += steps.length;
    return { parent: new Uint8Array(74), lastHardened: null };
  };
  const checks = core.verifyWalletDoc(doc, { ...coreDeps, derivePathBodies });
  const lines = corePathCacheLines(checks);
  assert.equal(lines.length, 700);
  for (const line of lines) {
    assert.doesNotMatch(line.detail, /too many key derivations/);
  }
});

test("a hardened provider past the budget does not read its private key", () => {
  const { core } = loadModule();
  const doc = parseRecords(corePathMetaRecords);
  // Small scratch databases stay within the writer's one-level B-tree limit.
  // At 17 units each, 2941 fillers leave three units; the target needs five.
  for (let first = 0; first < 2941; first += 50) {
    const records = [];
    for (let i = first; i < Math.min(first + 50, 2941); i++) {
      const body = `wpkh(${REF_ACCOUNT_TPUB}/${i}/1/2/3/4/5/6/7/8/9/10/11/12/13/14/15/*)`;
      const descriptor = `${body}#${descriptorChecksum(body)}`;
      const id = bytesToHex(sha256(new TextEncoder().encode(descriptor)));
      records.push(corePathDescriptorWithId(descriptor, id), cacheRecord(id, 0, "00".repeat(74)));
    }
    const part = parseRecords(records);
    doc.rows.push(...part.rows);
    doc.records.push(...part.records);
    doc.descriptors.push(...part.descriptors);
  }
  const secret = b58checkDecode(GENERATED_ROOT_TPRV).slice(46, 78);
  const body = `wpkh(${neuterExtendedKey(GENERATED_ROOT_TPRV)}/0h/1/2/3/*)`;
  const descriptorRow = descriptorRecord(body);
  const id = descriptorRow[0].slice(-64);
  const target = parseRecords([
    descriptorRow,
    cacheRecord(id, 0, "00".repeat(74)),
    corePathPrivateKey(id, secret),
  ]);
  doc.rows.push(...target.rows);
  doc.records.push(...target.records);
  doc.descriptors.push(...target.descriptors);
  let publicKeyCalls = 0;
  const countingPublicKeyForPrivate = (key) => {
    publicKeyCalls++;
    return publicKeyForPrivate(key);
  };
  const derivePathBodies = (rootBody, steps) => ({
    parent: new Uint8Array(74),
    lastHardened: steps.some((step) => step >= 0x80000000) ? new Uint8Array(74) : null,
  });
  const checks = core.verifyWalletDoc(doc, {
    ...coreDeps,
    derivePathBodies,
    publicKeyForPrivate: countingPublicKeyForPrivate,
  });
  // The key record makes one later call; a provider secret lookup would make two.
  assert.equal(publicKeyCalls, 1);
  const lines = corePathCacheLines(checks);
  const last = lines[lines.length - 1];
  assert.equal(last.tone, "bad");
  assert.match(last.detail, /too many key derivations/);
});

test("private key records past the budget are refused without elliptic-curve work", () => {
  const { core } = loadModule();
  const doc = parseRecords(corePathMetaRecords);
  // Small scratch databases stay within the writer's one-level B-tree limit.
  // At 17 units each, 2941 fillers leave three units for six key records.
  for (let first = 0; first < 2941; first += 50) {
    const records = [];
    for (let i = first; i < Math.min(first + 50, 2941); i++) {
      const body = `wpkh(${REF_ACCOUNT_TPUB}/${i}/1/2/3/4/5/6/7/8/9/10/11/12/13/14/15/*)`;
      const descriptor = `${body}#${descriptorChecksum(body)}`;
      const id = bytesToHex(sha256(new TextEncoder().encode(descriptor)));
      records.push(corePathDescriptorWithId(descriptor, id), cacheRecord(id, 0, "00".repeat(74)));
    }
    const part = parseRecords(records);
    doc.rows.push(...part.rows);
    doc.records.push(...part.records);
    doc.descriptors.push(...part.descriptors);
  }
  const body = `wpkh(${neuterExtendedKey(GENERATED_ROOT_TPRV)}/0h/1/2/3/*)`;
  const descriptorRow = descriptorRecord(body);
  const id = descriptorRow[0].slice(-64);
  const keyRecords = [];
  for (let i = 1; i <= 6; i++) {
    const secret = new Uint8Array(32);
    secret[31] = i;
    keyRecords.push(corePathPrivateKey(id, secret));
  }
  const target = parseRecords([descriptorRow, ...keyRecords]);
  doc.rows.push(...target.rows);
  doc.records.push(...target.records);
  doc.descriptors.push(...target.descriptors);
  let publicKeyCalls = 0;
  const countingPublicKeyForPrivate = (key) => {
    publicKeyCalls++;
    return publicKeyForPrivate(key);
  };
  const derivePathBodies = (rootBody, steps) => ({
    parent: new Uint8Array(74),
    lastHardened: steps.some((step) => step >= 0x80000000) ? new Uint8Array(74) : null,
  });
  const checks = core.verifyWalletDoc(doc, {
    ...coreDeps,
    derivePathBodies,
    publicKeyForPrivate: countingPublicKeyForPrivate,
  });
  assert.equal(publicKeyCalls, 3);
  const lines = checks.filter((check) => check.label === "Private key record").slice(-6);
  assert.equal(lines.length, 6, JSON.stringify(lines));
  assert.equal(lines.filter((check) => check.tone === "ok").length, 3, JSON.stringify(lines));
  const refused = lines.filter((check) => check.tone === "bad");
  assert.equal(refused.length, 3, JSON.stringify(lines));
  for (const line of refused) {
    assert.match(line.detail, /too many key derivations/);
  }
});

const noKey = (checks) => corePathCacheLines(checks).filter((check) => check.tone === "bad" && /sits behind a hardened step and the file holds no private key for it/.test(check.detail)).length;

test("the encrypted-key look-up does not walk every record for every provider", () => {
  const { core } = loadModule();
  const keyText = neuterExtendedKey(GENERATED_ROOT_TPRV);
  const body = "wsh(multi(1," + Array.from({ length: 3000 }, (_, i) => keyText + "/" + i + "h/*").join(",") + "))";
  const placeholderBody = "wsh(multi(1," + keyText + "/0h/*))";
  const records = [...corePathMetaRecords, descriptorRecord(placeholderBody), corePathMkey];
  const doc = parseRecords(records);
  const entry = doc.descriptors.find((item) => item.id === descriptorId(placeholderBody));
  assert.ok(entry);
  // The test writer cannot store a row this large: parse a small row, then
  // give the entry the large descriptor and one cache record per provider.
  entry.descriptor = body + "#" + descriptorChecksum(body);
  entry.id = descriptorId(body);
  for (let i = 0; i < 3000; i++) entry.caches.push({ keyExpIndex: i, body: new Uint8Array(74) });
  const verifyDeps = {
    ...coreDeps,
    derivePathBodies: () => ({ parent: new Uint8Array(74), lastHardened: new Uint8Array(74) }),
  };
  const plainStarted = Date.now();
  const plainChecks = core.verifyWalletDoc(doc, verifyDeps);
  const plain = Date.now() - plainStarted;
  const providerPubkey = b58checkDecode(keyText).slice(45, 78);
  entry.encryptedPubkeys ??= [];
  for (let i = 0; entry.encryptedPubkeys.length < 15000; i++) {
    const copy = providerPubkey.slice();
    copy[31] = i >> 8;
    copy[32] = i & 255;
    if (copy[31] === providerPubkey[31] && copy[32] === providerPubkey[32]) continue;
    entry.encryptedPubkeys.push(copy);
  }
  const loadedStarted = Date.now();
  const checks = core.verifyWalletDoc(doc, verifyDeps);
  const loaded = Date.now() - loadedStarted;
  assert.ok(loaded - plain < 3000, "the look-up walked every record for every provider");
  assert.equal(noKey(plainChecks), 3000);
  assert.equal(noKey(checks), 3000);
});

test("the key-record look-up does not walk every record for every provider", () => {
  const { core } = loadModule();
  const keyText = neuterExtendedKey(GENERATED_ROOT_TPRV);
  const body = "wsh(multi(1," + Array.from({ length: 3000 }, (_, i) => keyText + "/" + i + "h/*").join(",") + "))";
  const placeholderBody = "wsh(multi(1," + keyText + "/0h/*))";
  const records = [...corePathMetaRecords, descriptorRecord(placeholderBody)];
  const doc = parseRecords(records);
  const entry = doc.descriptors.find((item) => item.id === descriptorId(placeholderBody));
  assert.ok(entry);
  // The test writer cannot store a row this large: parse a small row, then
  // give the entry the large descriptor and one cache record per provider.
  entry.descriptor = body + "#" + descriptorChecksum(body);
  entry.id = descriptorId(body);
  for (let i = 0; i < 3000; i++) entry.caches.push({ keyExpIndex: i, body: new Uint8Array(74) });
  const verifyDeps = {
    ...coreDeps,
    derivePathBodies: () => ({ parent: new Uint8Array(74), lastHardened: new Uint8Array(74) }),
  };
  const plainStarted = Date.now();
  const plainChecks = core.verifyWalletDoc(doc, verifyDeps);
  const plain = Date.now() - plainStarted;
  const providerPubkey = b58checkDecode(keyText).slice(45, 78);
  const shaped = new Uint8Array(214); shaped[0] = 0x30; shaped[6] = 0x04; shaped[7] = 0x20;
  for (let i = 0; entry.keys.length < 15000; i++) {
    const copy = providerPubkey.slice();
    copy[31] = i >> 8;
    copy[32] = i & 255;
    if (copy[31] === providerPubkey[31] && copy[32] === providerPubkey[32]) continue;
    entry.keys.push({ pubkey: copy, der: shaped, keyHash: new Uint8Array(32) });
  }
  let publicKeyCalls = 0;
  const loadedStarted = Date.now();
  const checks = core.verifyWalletDoc(doc, {
    ...verifyDeps,
    publicKeyForPrivate: () => {
      publicKeyCalls++;
      return new Uint8Array(33);
    },
  });
  const loaded = Date.now() - loadedStarted;
  assert.ok(loaded - plain < 3000, "the look-up walked every record for every provider");
  assert.equal(noKey(plainChecks), 3000);
  assert.equal(noKey(checks), 3000);
  assert.equal(publicKeyCalls, 15000, "one check for each record, none for each provider");
});

test("encrypted generated caches use the last hardened record and warn without plaintext keys", () => {
  const { core } = loadModule();
  const rows = [...corePathGeneratedRecords({ encrypted: true, lastHardened: true }), corePathMkey];
  const checks = core.verifyWalletDoc(parseRecords(rows), coreDeps);
  const lines = corePathCacheLines(checks);
  assert.equal(lines.length, 6);
  assert.ok(lines.every((check) => check.tone === "warn" && /is encrypted in this file/.test(check.detail)), JSON.stringify(lines));
  assert.deepEqual(badChecks(checks), [], JSON.stringify(badChecks(checks), null, 2));

  const parentKey = rows.find(([key]) => key.startsWith(corePathRecordPrefix("walletdescriptorcache")))[0];
  const lastKey = rows.find(([key]) => key.startsWith(corePathRecordPrefix("walletdescriptorlhcache")))[0];
  for (const changed of [
    corePathFlipKey(rows, parentKey, 41),
    corePathFlipKey(rows, lastKey, 0),
    corePathFlipKey(rows, lastKey, 5),
  ]) {
    assert.ok(badChecks(core.verifyWalletDoc(parseRecords(changed), coreDeps)).some((check) => /does not agree/.test(check.detail)));
  }
  const noMkey = rows.filter(([key]) => !key.startsWith(corePathRecordPrefix("mkey")));
  assert.ok(badChecks(core.verifyWalletDoc(parseRecords(noMkey), coreDeps)).some((check) => /sits behind a hardened step/.test(check.detail)));
  const noLast = rows.filter(([key]) => !key.startsWith(corePathRecordPrefix("walletdescriptorlhcache")));
  const noLastLines = corePathCacheLines(core.verifyWalletDoc(parseRecords(noLast), coreDeps));
  assert.ok(noLastLines.every((check) => check.tone === "warn" && /is encrypted in this file/.test(check.detail)));
});

test("the real Core encrypted cache records agree and detect flipped bits", () => {
  const { core } = loadModule();
  const body = CORE_ENCRYPTED_CACHE.descriptor.split("#")[0];
  const parentRow = cacheRecord(CORE_ENCRYPTED_CACHE.id, 0, CORE_ENCRYPTED_CACHE.parent);
  const lastRow = corePathLastHardened(CORE_ENCRYPTED_CACHE.id, 0, CORE_ENCRYPTED_CACHE.lastHardened);
  const rows = [
    ...REF_WATCH_ONLY_RECORDS,
    corePathDescriptorWithId(CORE_ENCRYPTED_CACHE.descriptor, CORE_ENCRYPTED_CACHE.id),
    parentRow,
    lastRow,
    corePathEncryptedKey(CORE_ENCRYPTED_CACHE.id, CORE_ENCRYPTED_CACHE.rootPubkey),
    corePathMkey,
  ];
  const own = corePathOwnCacheLines(core.verifyWalletDoc(parseRecords(rows), coreDeps), body);
  assert.equal(own.length, 1);
  assert.equal(own[0].tone, "warn");
  assert.match(own[0].detail, /is encrypted in this file/);
  for (const changed of [corePathFlipKey(rows, parentRow[0], 41), corePathFlipKey(rows, lastRow[0], 9)]) {
    const lines = corePathOwnCacheLines(core.verifyWalletDoc(parseRecords(changed), coreDeps), body);
    assert.ok(lines.some((check) => check.tone === "bad" && /does not agree/.test(check.detail)), JSON.stringify(lines));
  }
});

test("a signing wallet cannot move one descriptor onto the encrypted route", () => {
  const { core } = loadModule();
  const prefix = corePathRecordPrefix("walletdescriptorkey");
  const keyRow = GENERATED_ROWS.find(([key]) => key.startsWith(prefix));
  assert.ok(keyRow, "the fixture has a plain key record");
  const id = keyRow[0].slice(prefix.length, prefix.length + 64);
  const pubkey = keyRow[0].slice(-66);
  const rows = GENERATED_ROWS.filter(([key]) => key !== keyRow[0]);
  rows.push(corePathEncryptedKey(id, pubkey), corePathMkey);
  const checks = core.verifyWalletDoc(parseRecords(rows), coreDeps);
  const walletKeys = checks.find((check) => check.label === "Wallet keys");
  assert.ok(walletKeys, "the mixed key records are reported");
  assert.equal(walletKeys.tone, "bad");
  assert.match(walletKeys.detail, /both plain and encrypted/);

  const encryptedRows = [...corePathGeneratedRecords({ encrypted: true, lastHardened: true }), corePathMkey];
  const encryptedChecks = core.verifyWalletDoc(parseRecords(encryptedRows), coreDeps);
  assert.ok(!encryptedChecks.some((check) => check.label === "Wallet keys"));
  assert.deepEqual(badChecks(encryptedChecks), [], JSON.stringify(badChecks(encryptedChecks), null, 2));
});

test("encrypted key and master key records must decode before they select the encrypted route", () => {
  const { core } = loadModule();
  const rows = [...corePathGeneratedRecords({ encrypted: true, lastHardened: true }), corePathMkey];
  const assertBrokenMasterKey = (brokenRows) => {
    const checks = core.verifyWalletDoc(parseRecords(brokenRows), coreDeps);
    assert.ok(checks.some((check) => check.label === "Undecodable record" && check.tone === "bad"), JSON.stringify(checks));
    const lines = corePathCacheLines(checks);
    assert.equal(lines.length, 6, JSON.stringify(lines));
    assert.ok(lines.every((check) => check.tone === "bad"), JSON.stringify(lines));
    assert.ok(!lines.some((check) => check.tone === "warn"));
  };
  assertBrokenMasterKey(rows.map(([key, value]) => [key, key === corePathMkey[0] ? "00" : value]));
  assertBrokenMasterKey(rows.map(([key, value]) => [key === corePathMkey[0] ? "046d6b6579" : key, value]));

  const ckeyAt = rows.findIndex(([key]) => key.startsWith(corePathRecordPrefix("walletdescriptorckey")));
  assert.ok(ckeyAt >= 0, "the fixture has an encrypted key record");
  const brokenCkey = rows.map(([key, value]) => [key, value]);
  brokenCkey[ckeyAt][1] = "00";
  const ckeyChecks = core.verifyWalletDoc(parseRecords(brokenCkey), coreDeps);
  assert.ok(ckeyChecks.some((check) => check.label === "Undecodable record" && check.tone === "bad"));
  assert.ok(corePathCacheLines(ckeyChecks).some((check) => check.tone === "bad"), JSON.stringify(ckeyChecks));

  const descriptorRow = rows.find(([key]) => key.startsWith(corePathRecordPrefix("walletdescriptor")));
  assert.ok(descriptorRow, "the fixture has a descriptor");
  const id = descriptorRow[0].slice(-64);
  const uncompressedCkey = [
    corePathRecordPrefix("walletdescriptorckey") + id + "41" + "04" + "00".repeat(64),
    "30" + "00".repeat(48),
  ];
  const uncompressedChecks = core.verifyWalletDoc(parseRecords([...rows, uncompressedCkey]), coreDeps);
  assert.ok(!uncompressedChecks.some((check) => check.label === "Undecodable record"), JSON.stringify(uncompressedChecks));
});

test("an encrypted key record with a public key of another length than 33 or 65 bytes is refused", () => {
  const { core } = loadModule();
  const rows = [...corePathGeneratedRecords({ encrypted: true, lastHardened: true }), corePathMkey];
  const descriptorRow = rows.find(([key]) => key.startsWith(corePathRecordPrefix("walletdescriptor")));
  assert.ok(descriptorRow, "the fixture has a descriptor");
  const id = descriptorRow[0].slice(-64);
  const undecodable = (lengthByte, body) => {
    const row = [corePathRecordPrefix("walletdescriptorckey") + id + lengthByte + body, "30" + "00".repeat(48)];
    return core.verifyWalletDoc(parseRecords([...rows, row]), coreDeps).filter((check) => check.label === "Undecodable record");
  };
  assert.deepEqual(undecodable("21", "02" + "11".repeat(32)), [], "33 bytes are taken");
  assert.deepEqual(undecodable("41", "04" + "00".repeat(64)), [], "65 bytes are taken");
  const wrong = [
    ["20", "02" + "11".repeat(31)],
    ["22", "02" + "11".repeat(33)],
    ["40", "04" + "00".repeat(63)],
    ["42", "04" + "00".repeat(65)],
    ["01", "02"],
    ["00", ""],
  ];
  for (const [lengthByte, body] of wrong) {
    const lines = undecodable(lengthByte, body);
    assert.equal(lines.length, 1, lengthByte + ": " + JSON.stringify(lines));
    assert.equal(lines[0].tone, "bad", lengthByte);
    assert.match(lines[0].detail, /walletdescriptorckey key length mismatch/, lengthByte);
  }
});

test("a last hardened record and its parent with the same wrong depth are refused", () => {
  const { core } = loadModule();
  const rows = [...corePathGeneratedRecords({ encrypted: true, lastHardened: true }), corePathMkey];
  const lastHardenedPrefix = corePathRecordPrefix("walletdescriptorlhcache");
  const lastHardened = rows.find(([key]) => key.startsWith(lastHardenedPrefix));
  assert.ok(lastHardened, "the fixture has a last hardened record");
  const id = lastHardened[0].slice(lastHardenedPrefix.length, lastHardenedPrefix.length + 64);
  const parent = rows.find(([key]) => key.startsWith(corePathRecordPrefix("walletdescriptorcache") + id));
  assert.ok(parent, "the fixture has the parent cache record with the same id");
  const bumpDepth = (source, rowKey) => {
    const copy = source.map(([key, value]) => [key, value]);
    const at = copy.findIndex(([key]) => key === rowKey);
    assert.ok(at >= 0, "the record whose depth changes exists");
    const value = hexToBytes(copy[at][1]);
    value[1] += 1;
    copy[at][1] = bytesToHex(value);
    return copy;
  };
  for (const [label, keys] of [
    ["both records", [lastHardened[0], parent[0]]],
    ["last hardened record only", [lastHardened[0]]],
    ["parent cache record only", [parent[0]]],
  ]) {
    let changed = rows;
    for (const key of keys) changed = bumpDepth(changed, key);
    const lines = corePathCacheLines(core.verifyWalletDoc(parseRecords(changed), coreDeps));
    assert.equal(lines.length, 6, label + ": " + JSON.stringify(lines));
    const bad = lines.filter((check) => check.tone === "bad");
    assert.equal(bad.length, 1, label + ": " + JSON.stringify(lines));
    assert.match(bad[0].detail, /does not agree with the file's last hardened key/, label);
    assert.equal(lines.filter((check) => check.tone === "warn").length, 5, label + ": " + JSON.stringify(lines));
  }
});

test("the encrypted route needs an encrypted key record of the provider's own key", () => {
  const { core } = loadModule();
  const rows = [...corePathGeneratedRecords({ encrypted: true, lastHardened: true }), corePathMkey];
  const prefix = corePathRecordPrefix("walletdescriptorckey");
  let changedKeys = 0;
  const changed = rows.map(([key, value]) => {
    if (!key.startsWith(prefix)) return [key, value];
    changedKeys += 1;
    return [key.slice(0, -66) + "02" + "11".repeat(32), value];
  });
  assert.equal(changedKeys, 6, "all six encrypted key records change");
  const lines = corePathCacheLines(core.verifyWalletDoc(parseRecords(changed), coreDeps));
  assert.equal(lines.length, 6, JSON.stringify(lines));
  assert.ok(lines.every((check) => check.tone === "bad" && /sits behind a hardened step and the file holds no private key for it/.test(check.detail)), JSON.stringify(lines));
  assert.ok(!lines.some((check) => check.tone === "warn"), JSON.stringify(lines));
});

test("a key decoder that returns a plain list fails every cache line", () => {
  const { core } = loadModule();
  const listDeps = { ...coreDeps, base58Decode: (text) => Array.from(coreDeps.base58Decode(text)) };
  const encryptedRows = [...corePathGeneratedRecords({ encrypted: true, lastHardened: true }), corePathMkey];
  const plainRows = corePathGeneratedRecords({ lastHardened: true });
  for (const rows of [encryptedRows, plainRows]) {
    const lines = corePathCacheLines(core.verifyWalletDoc(parseRecords(rows), listDeps));
    assert.equal(lines.length, 6, JSON.stringify(lines));
    assert.ok(lines.every((check) => check.tone === "bad" && /could not be recomputed from the descriptor's key/.test(check.detail)), JSON.stringify(lines));
  }
  const usual = corePathCacheLines(core.verifyWalletDoc(parseRecords(encryptedRows), coreDeps));
  assert.equal(usual.length, 6);
  assert.ok(usual.every((check) => check.tone === "warn"), "the usual decoder still gives the six warnings");
});

test("each rule of the master key record is checked on its own", () => {
  const { core } = loadModule();
  const rows = [...corePathGeneratedRecords({ encrypted: true, lastHardened: true }), corePathMkey];
  const crypted = "30" + "aa".repeat(48);
  const salt = "08" + "bb".repeat(8);
  const method = "00000000";
  const rounds = "a0860100";
  const parameters = "00";
  const mkeyValue = crypted + salt + method + rounds + parameters;
  assert.equal(mkeyValue, corePathMkey[1], "the named parts reproduce the fixture");
  const cases = [
    ["3-byte id", "046d6b6579" + "010000", mkeyValue],
    ["5-byte id", "046d6b6579" + "0100000000", mkeyValue],
    ["47-byte crypted key", corePathMkey[0], "2f" + "aa".repeat(47) + salt + method + rounds + parameters],
    ["49-byte crypted key", corePathMkey[0], "31" + "aa".repeat(49) + salt + method + rounds + parameters],
    ["7-byte salt", corePathMkey[0], crypted + "07" + "bb".repeat(7) + method + rounds + parameters],
    ["9-byte salt", corePathMkey[0], crypted + "09" + "bb".repeat(9) + method + rounds + parameters],
    ["method 1", corePathMkey[0], crypted + salt + "01000000" + rounds + parameters],
    ["rounds 0", corePathMkey[0], crypted + salt + method + "00000000" + parameters],
    ["extra byte", corePathMkey[0], mkeyValue + "00"],
    ["missing parameter byte", corePathMkey[0], crypted + salt + method + rounds + "01"],
  ];
  for (const [label, key, value] of cases) {
    const changed = rows.map(([rowKey, rowValue]) => rowKey === corePathMkey[0] ? [key, value] : [rowKey, rowValue]);
    const checks = core.verifyWalletDoc(parseRecords(changed), coreDeps);
    assert.ok(checks.some((check) => check.label === "Undecodable record" && check.tone === "bad"), label + ": " + JSON.stringify(checks));
    const lines = corePathCacheLines(checks);
    assert.equal(lines.length, 6, label + ": " + JSON.stringify(lines));
    assert.ok(lines.every((check) => check.tone === "bad"), label + ": " + JSON.stringify(lines));
    assert.ok(!lines.some((check) => check.tone === "warn"), label + ": a warning survived");
  }

  const acceptedValue = crypted + salt + method + rounds + "01cc";
  const acceptedRows = rows.map(([key, value]) => [key, key === corePathMkey[0] ? acceptedValue : value]);
  const acceptedChecks = core.verifyWalletDoc(parseRecords(acceptedRows), coreDeps);
  assert.ok(!acceptedChecks.some((check) => check.label === "Undecodable record"), JSON.stringify(acceptedChecks));
  const acceptedLines = corePathCacheLines(acceptedChecks);
  assert.equal(acceptedLines.length, 6, JSON.stringify(acceptedLines));
  assert.ok(acceptedLines.every((check) => check.tone === "warn"), JSON.stringify(acceptedLines));
  assert.deepEqual(badChecks(acceptedChecks), [], JSON.stringify(badChecks(acceptedChecks), null, 2));
});

test("an encrypted key record must hold whole cipher blocks and nothing else", () => {
  const { core } = loadModule();
  const rows = [...corePathGeneratedRecords({ encrypted: true, lastHardened: true }), corePathMkey];
  const ckeyAt = rows.findIndex(([key]) => key.startsWith(corePathRecordPrefix("walletdescriptorckey")));
  assert.ok(ckeyAt >= 0, "the fixture has an encrypted key record");
  const ckeyKey = rows[ckeyAt][0];
  for (const [label, brokenValue] of [
    ["24 byte payload", "18" + "00".repeat(24)],
    ["47 byte payload", "30" + "00".repeat(47)],
    ["49 byte payload", "30" + "00".repeat(49)],
  ]) {
    const changed = rows.map(([key, value]) => [key, key === ckeyKey ? brokenValue : value]);
    const checks = core.verifyWalletDoc(parseRecords(changed), coreDeps);
    assert.ok(checks.some((check) => check.label === "Undecodable record" && check.tone === "bad"), label + ": " + JSON.stringify(checks));
    const lines = corePathCacheLines(checks);
    assert.equal(lines.length, 6, label + ": " + JSON.stringify(lines));
    const bad = lines.filter((check) => check.tone === "bad");
    assert.equal(bad.length, 1, label + ": " + JSON.stringify(lines));
    assert.match(bad[0].detail, /sits behind a hardened step/, label);
    assert.equal(lines.filter((check) => check.tone === "warn").length, 5, label + ": " + JSON.stringify(lines));
  }
});

test("malformed cache and key values are undecodable records, not attached entries", async (t) => {
  const { core } = loadModule();
  const descriptorRow = GENERATED_ROWS.find(([key]) => key.startsWith(corePathRecordPrefix("walletdescriptor")));
  assert.ok(descriptorRow, "the fixture has a descriptor");
  const id = descriptorRow[0].slice(-64);
  const malformedValue = "4b" + "00".repeat(74);
  const undecodable = (checks) => checks.some((check) => check.label === "Undecodable record" && check.tone === "bad");

  const lastRows = [...GENERATED_ROWS, [
    corePathRecordPrefix("walletdescriptorlhcache") + id + u32leHex(7),
    malformedValue,
  ]];
  const lastDoc = parseRecords(lastRows);
  assert.ok(lastDoc.descriptors.every((entry) => entry.lastHardened.every((item) => item.body instanceof Uint8Array)));
  assert.ok(undecodable(core.verifyWalletDoc(lastDoc, coreDeps)));
  const { out } = await loadReport(t, lastRows);
  assert.match(out.innerHTML, /data-core-checks/);

  const cacheRows = [...GENERATED_ROWS, [
    corePathRecordPrefix("walletdescriptorcache") + id + u32leHex(8),
    malformedValue,
  ]];
  const cacheDoc = parseRecords(cacheRows);
  assert.ok(cacheDoc.descriptors.every((entry) => entry.caches.every((item) => item.body instanceof Uint8Array)));
  assert.ok(undecodable(core.verifyWalletDoc(cacheDoc, coreDeps)));

  const cutKey = corePathPrivateKey(id, new Uint8Array(32).fill(7));
  cutKey[1] = cutKey[1].slice(0, -2);
  const keyDoc = parseRecords([...GENERATED_ROWS, cutKey]);
  assert.ok(keyDoc.descriptors.every((entry) => entry.keys.every((item) => item.der instanceof Uint8Array && item.keyHash instanceof Uint8Array)));
  assert.ok(undecodable(core.verifyWalletDoc(keyDoc, coreDeps)));
});

test("a descriptor with more than one hash mark is refused", () => {
  const { core } = loadModule();
  const a = REF_ACCOUNT_TPUB;
  let account = hdMasterFromSeed(GENERATED_SEED);
  for (const index of [84, 1, 0]) account = hdDeriveHardened(account, index);
  const b = serializeExtendedKey(account, 0x043587cf, false);
  assert.notEqual(a, b);
  const body = `wpkh(${a}/0/*)#wpkh(${b}/0/*)`;
  const row = descriptorRecord(body);
  const id = row[0].slice(-64);
  const parent = bytesToHex(corePathParent(a, [0]));
  const doc = parseRecords([...corePathMetaRecords, row, cacheRecord(id, 0, parent)]);
  const checks = core.verifyWalletDoc(doc, coreDeps);
  const checksum = checks.find((check) => check.label === "Descriptor checksum");
  assert.ok(checksum, JSON.stringify(checks));
  assert.equal(checksum.tone, "bad");
  assert.match(checksum.detail, /more than one/);
  assert.notEqual(doc.descriptors[0].shownPublic, true);
});

test("an unconfirmed key cache never reads as all checks passed", async (t) => {
  const { core } = loadModule();
  const encryptedRows = [...corePathGeneratedRecords({ encrypted: true, lastHardened: true }), corePathMkey];
  const checks = core.verifyWalletDoc(parseRecords(encryptedRows), coreDeps);
  assert.ok(corePathCacheLines(checks).some((check) => check.tone === "warn"));
  for (const check of checks) {
    assert.equal(check.unconfirmed === true, check.label === "Descriptor cache" && check.tone === "warn", JSON.stringify(check));
  }
  await t.test("encrypted wallet report", async (t) => {
    const { out } = await loadReport(t, encryptedRows);
    assert.match(out.innerHTML, /NOT FULLY CHECKED/);
    assert.doesNotMatch(out.innerHTML, /ALL CHECKS PASSED/);
  });
  await t.test("plain wallet report", async (t) => {
    const { out } = await loadReport(t, GENERATED_ROWS);
    assert.match(out.innerHTML, /ALL CHECKS PASSED/);
    assert.doesNotMatch(out.innerHTML, /NOT FULLY/);
  });
});

test("public cache derivation covers empty, fixed, and wildcard paths", () => {
  const { core } = loadModule();
  const cases = [
    ["", [], [0]],
    ["/0/5", [0, 5], [0, 6]],
    ["/*", [], [0]],
    ["/0/0/*", [0, 0], [0, 1]],
    ["/1/2/3/*", [1, 2, 3], [1, 2, 4]],
  ];
  for (const [tail, steps, wrongSteps] of cases) {
    const body = `wpkh(${REF_ACCOUNT_TPUB}${tail})`;
    const id = descriptorId(body);
    const parent = bytesToHex(corePathParent(REF_ACCOUNT_TPUB, steps));
    const good = corePathOwnCacheLines(core.verifyWalletDoc(parseRecords([...REF_WATCH_ONLY_RECORDS, descriptorRecord(body), cacheRecord(id, 0, parent)]), coreDeps), body);
    assert.equal(good.length, 1, body);
    assert.equal(good[0].tone, "ok", body);
    const wrong = bytesToHex(corePathParent(REF_ACCOUNT_TPUB, wrongSteps));
    const bad = corePathOwnCacheLines(core.verifyWalletDoc(parseRecords([...REF_WATCH_ONLY_RECORDS, descriptorRecord(body), cacheRecord(id, 0, wrong)]), coreDeps), body);
    assert.equal(bad.length, 1, body);
    assert.equal(bad[0].tone, "bad", body);
  }
});

test("last hardened records are refused for public providers and unknown numbers", () => {
  const { core } = loadModule();
  const body = `wpkh(${REF_ACCOUNT_TPUB}/0/*)`;
  const id = descriptorId(body);
  const parent = bytesToHex(corePathParent(REF_ACCOUNT_TPUB, [0]));
  const base = [...corePathMetaRecords, descriptorRecord(body), cacheRecord(id, 0, parent)];
  const noHardened = corePathCacheLines(core.verifyWalletDoc(parseRecords([...base, corePathLastHardened(id, 0, parent)]), coreDeps));
  assert.ok(noHardened.some((check) => check.tone === "bad" && /last hardened key for provider 0/.test(check.detail)));
  const unknown = corePathCacheLines(core.verifyWalletDoc(parseRecords([...base, corePathLastHardened(id, 7, parent)]), coreDeps));
  assert.ok(unknown.some((check) => check.tone === "bad" && /last hardened key for provider 7/.test(check.detail)));
});

test("cache key expression numbers are collected in one walk", () => {
  const source = read("src/js/core-wallet.js");
  assert.match(source, /cacheKeyExpIndexes\(/);
  assert.doesNotMatch(source, /cacheKeyExpIndex\(/);
});

test("a seventeen-step plain path is checked against its cache parent", () => {
  const { core } = loadModule();
  const steps = Array.from({ length: 17 }, (_, index) => index);
  const body = `wpkh(${REF_ACCOUNT_TPUB}/${steps.join("/")}/*)`;
  const descriptorRow = corePathRawDescriptor(body);
  const id = descriptorRow[0].slice(-64);
  const parent = corePathParent(REF_ACCOUNT_TPUB, steps);
  const rows = [...corePathMetaRecords, descriptorRow, cacheRecord(id, 0, bytesToHex(parent))];
  const good = corePathCacheLines(core.verifyWalletDoc(parseRecords(rows), coreDeps));
  assert.equal(good.length, 1);
  assert.equal(good[0].tone, "ok");
  const wrongParent = Uint8Array.from(parent);
  wrongParent[0] ^= 1;
  const wrongRows = [...corePathMetaRecords, descriptorRow, cacheRecord(id, 0, bytesToHex(wrongParent))];
  const wrong = corePathCacheLines(core.verifyWalletDoc(parseRecords(wrongRows), coreDeps));
  assert.equal(wrong.length, 1);
  assert.equal(wrong[0].tone, "bad");
  assert.match(wrong[0].detail, /wildcard parent/);
});

test("path shapes Core never writes have exactly one bad cache line", () => {
  const { core } = loadModule();
  const shapes = ["/<0;1>/*", " /0/*", "/00/*", "/0H/*", "/2147483648/*", "/0/*h"];
  for (const shape of shapes) {
    const body = `wpkh(${REF_ACCOUNT_TPUB}${shape})`;
    const descriptorRow = corePathRawDescriptor(body);
    const id = descriptorRow[0].slice(-64);
    const rows = [...corePathMetaRecords, descriptorRow, cacheRecord(id, 0, bytesToHex(corePathRootBody(REF_ACCOUNT_TPUB)))];
    const lines = corePathCacheLines(core.verifyWalletDoc(parseRecords(rows), coreDeps));
    assert.equal(lines.length, 1, body);
    assert.equal(lines[0].tone, "bad", body);
    assert.match(lines[0].detail, shape === "/0/*h" ? /ends in a hardened wildcard/ : /has a key path Bitcoin Core does not write/);
  }
});

test("a multisig needs a private key only for its hardened provider", () => {
  const { core } = loadModule();
  const masterA = hdMasterFromSeed(new Uint8Array(32).fill(31));
  const masterB = hdMasterFromSeed(new Uint8Array(32).fill(32));
  const a = serializeExtendedKey(masterA, 0x043587cf, false);
  const b = serializeExtendedKey(masterB, 0x043587cf, false);
  const body = `wsh(sortedmulti(1,${a}/48h/0/*,${b}/0/*))`;
  const id = descriptorId(body);
  const parentA = bytesToHex(corePathParent(a, [0x80000000 + 48, 0], masterA.secret));
  const parentB = bytesToHex(corePathParent(b, [0]));
  const base = [...corePathMetaRecords, descriptorRecord(body), cacheRecord(id, 0, parentA), cacheRecord(id, 1, parentB)];
  const withA = corePathCacheLines(core.verifyWalletDoc(parseRecords([...base, corePathPrivateKey(id, masterA.secret)]), coreDeps));
  assert.equal(withA.length, 2);
  assert.ok(withA.every((check) => check.tone === "ok"), JSON.stringify(withA));
  const withB = corePathCacheLines(core.verifyWalletDoc(parseRecords([...base, corePathPrivateKey(id, masterB.secret)]), coreDeps));
  assert.ok(withB.some((check) => /cache 0 /.test(check.detail) && check.tone === "bad" && /sits behind a hardened step/.test(check.detail)));
  assert.ok(withB.some((check) => /cache 1 /.test(check.detail) && check.tone === "ok"));
});

test("a missing parent behind a hardened step is reported as missing", () => {
  const { core } = loadModule();
  const master = hdMasterFromSeed(new Uint8Array(32).fill(41));
  const a = serializeExtendedKey(master, 0x043587cf, false);
  const body = `wpkh(${a}/48h/0/*)`;
  const id = descriptorId(body);
  const rows = [...corePathMetaRecords, descriptorRecord(body), corePathPrivateKey(id, master.secret)];
  const lines = corePathCacheLines(core.verifyWalletDoc(parseRecords(rows), coreDeps));
  assert.equal(lines.length, 1);
  assert.equal(lines[0].tone, "bad");
  assert.match(lines[0].detail, /has no cache record/);
});

test("a derived-key cache record with a 40 byte tail is refused", () => {
  const { core } = loadModule();
  const body = `wpkh(${REF_ACCOUNT_TPUB}/0/*)`;
  const id = descriptorId(body);
  const good = cacheRecord(id, 0, bytesToHex(corePathParent(REF_ACCOUNT_TPUB, [0])));
  const malformed = [good[0] + "00000000", good[1]];
  const bad = badChecks(core.verifyWalletDoc(parseRecords([...corePathMetaRecords, descriptorRecord(body), good, malformed]), coreDeps));
  assert.ok(bad.some((check) => /walletdescriptorcache key must end in id \+ key index/.test(check.detail)), JSON.stringify(bad));
});

test("a last-hardened cache record with a 40 byte tail is refused", () => {
  const { core } = loadModule();
  const body = `wpkh(${REF_ACCOUNT_TPUB}/0/*)`;
  const id = descriptorId(body);
  const good = cacheRecord(id, 0, bytesToHex(corePathParent(REF_ACCOUNT_TPUB, [0])));
  const lastHardened = corePathLastHardened(id, 0, "00".repeat(74));
  const malformed = [lastHardened[0] + "00000000", lastHardened[1]];
  const bad = badChecks(core.verifyWalletDoc(parseRecords([...corePathMetaRecords, descriptorRecord(body), good, malformed]), coreDeps));
  assert.ok(bad.some((check) => /walletdescriptorlhcache key must end in id \+ key index/.test(check.detail)), JSON.stringify(bad));
});

test("a private extended key in descriptor text is bad without printing the key", () => {
  const { core } = loadModule();
  const body = EXTRA_ACCOUNT.private.split("#")[0];
  const checks = core.verifyWalletDoc(parseRecords([...corePathMetaRecords, corePathRawDescriptor(body)]), coreDeps);
  const line = checks.find((check) => check.label === "Descriptor key");
  assert.ok(line && line.tone === "bad", JSON.stringify(checks));
  const secretText = body.match(/tprv[1-9A-HJ-NP-Za-km-z]+/)[0];
  assert.ok(!line.detail.includes(secretText));
});

test("recent Core version records without minversion are accepted", () => {
  const { core } = loadModule();
  const withoutMin = REF_WATCH_ONLY_RECORDS.filter(([key]) => !key.startsWith(corePathRecordPrefix("minversion")));
  const checks = core.verifyWalletDoc(parseRecords(withoutMin), coreDeps);
  const client = checks.find((check) => check.label === "Client version");
  assert.equal(client.tone, "ok");
  assert.match(client.detail, /no minversion record \(recent Bitcoin Core versions do not write one\)/);
  const low = REF_WATCH_ONLY_RECORDS.map(([key, value]) => [key, key.startsWith(corePathRecordPrefix("version")) ? "00000000" : value]);
  assert.ok(badChecks(core.verifyWalletDoc(parseRecords(low), coreDeps)).some((check) => check.label === "Client version" && /below minversion/.test(check.detail)));
});

test("ckey records mark encryption for imports and private descriptor appends", () => {
  const { core } = loadModule();
  assert.equal(core.isEncryptedKeyRecord({ name: "walletdescriptorckey" }), true);
  assert.equal(core.isEncryptedKeyRecord({ name: "walletdescriptorcryptedkey" }), true);
  assert.equal(core.isEncryptedKeyRecord({ name: "walletdescriptorkey" }), false);
  const descriptorRow = REF_PRIVATE_RECORDS.find(([key]) => key.startsWith(corePathRecordPrefix("walletdescriptor")));
  const id = descriptorRow[0].slice(-64);
  const pubkey = bytesToHex(b58checkDecode(REF_ACCOUNT_TPUB).slice(45));
  const doc = parseRecords([...REF_PRIVATE_RECORDS, corePathEncryptedKey(id, pubkey)]);
  const unit = core.unitFromDescriptor(EXTRA_ACCOUNT.private, { internal: false }, coreDeps);
  assert.throws(() => core.appendDescriptorRows(doc, unit, coreDeps, REF_CREATION_TIME), /encrypted/);
  assert.equal(core.stationImports(doc, coreDeps).reason, "encrypted");
});

test("detects an active record whose type does not match the descriptor wrapper", () => {
  const { core } = loadModule();
  const doc = parseRecords(REF_WATCH_ONLY_RECORDS);
  const entry = doc.descriptors.find((item) => item.active && item.functions.join(":") === "wpkh" && !item.active.internal);
  assert.ok(entry, "fixture has an active native-SegWit receive descriptor");
  entry.active.type = 3; // filed as Taproot
  assert.ok(badChecks(core.verifyWalletDoc(doc, coreDeps)).some((check) => /marked type 3 but its wrapper is type 2/.test(check.detail)));
});

test("detects an active record filed on the wrong chain", () => {
  const { core } = loadModule();
  const doc = parseRecords(REF_WATCH_ONLY_RECORDS);
  const entry = doc.descriptors.find((item) => item.active && !item.active.internal && /\/0\/\*\)/.test(item.descriptor));
  assert.ok(entry, "fixture has an active receive branch");
  entry.active.internal = true;
  assert.ok(badChecks(core.verifyWalletDoc(doc, coreDeps)).some((check) => /filed as internal but its branch is receive/.test(check.detail)));
});

test("checks every active record that names one descriptor, not only the last", () => {
  const { core } = loadModule();
  const records = REF_WATCH_ONLY_RECORDS.map(([key, value]) => [key, value]);
  const change = parseRecords(records).descriptors.find((item) => item.functions.join(":") === "wpkh" && /\/1\/\*\)/.test(item.descriptor));
  assert.ok(change, "fixture has a native-SegWit change descriptor");
  // Receive pointer for type 2 now names the change descriptor, which its
  // own internal pointer also names: one record is wrong whichever is read.
  const external = records.find(([key]) => key === "1161637469766565787465726e616c73706b02"); // activeexternalspk type 2
  external[1] = change.id;
  const bad = badChecks(core.verifyWalletDoc(parseRecords(records), coreDeps)).map((check) => check.detail);
  assert.ok(bad.some((line) => /filed as external but its branch is change/.test(line)), JSON.stringify(bad));
  assert.ok(bad.some((line) => /named by 2 active records/.test(line)), JSON.stringify(bad));
});

test("descriptor key versions must belong to the wallet's network", () => {
  const { core } = loadModule();
  // Core decodes an extended key against the chain's own base58 prefixes:
  // tpub on every test chain, xpub on mainnet; anything else fails to load.
  const regtest = core.verifyWalletDoc(parseRecords(REF_WATCH_ONLY_RECORDS), coreDeps);
  assert.ok(regtest.some((check) => check.tone === "ok" && check.label === "Descriptor network"));
  assert.ok(!regtest.some((check) => check.tone === "bad" && check.label === "Descriptor network"));
  const signet = core.verifyWalletDoc(parseRecords(REF_WATCH_ONLY_RECORDS, 0x0a03cf40), coreDeps);
  assert.ok(!signet.some((check) => check.tone === "bad" && check.label === "Descriptor network"), "tpub is right on signet too");
  const mainnet = core.verifyWalletDoc(parseRecords(REF_WATCH_ONLY_RECORDS, 0xf9beb4d9), coreDeps);
  assert.equal(mainnet.filter((check) => check.tone === "bad" && check.label === "Descriptor network").length, 8, "every tpub descriptor in a mainnet file");
});

test("a descriptor with a character outside Core's charset yields checks, not a throw", () => {
  const { core } = loadModule();
  const doc = parseRecords(REF_WATCH_ONLY_RECORDS);
  doc.descriptors[0].descriptor = doc.descriptors[0].descriptor.replace("#", "!#");
  // The app's checksum implementation throws on a character outside Core's
  // charset; model that instead of the harness's permissive reference.
  const strict = { ...coreDeps, checksum: (body) => { if (body.includes("!")) throw new Error("bad character");
    return coreDeps.checksum(body); } };
  const bad = badChecks(core.verifyWalletDoc(doc, strict)).map((check) => check.detail);
  assert.ok(bad.some((line) => /checksum mismatch/.test(line)));
  assert.ok(bad.some((line) => /cannot be recomputed/.test(line)));
});

test("detects duplicate descriptor ids and duplicate active slots", () => {
  const { core } = loadModule();
  const doc = parseRecords(REF_WATCH_ONLY_RECORDS);
  doc.descriptors.push({ ...doc.descriptors[0] });
  doc.meta.actives.push({ ...doc.meta.actives[0] });
  const bad = badChecks(core.verifyWalletDoc(doc, coreDeps)).map((check) => check.detail);
  assert.ok(bad.some((line) => /duplicate walletdescriptor id/.test(line)));
  assert.ok(bad.some((line) => /more than one /.test(line)));
});

test("detects an active record pointing at a missing descriptor", () => {
  const { core } = loadModule();
  const records = REF_WATCH_ONLY_RECORDS.map(([key, value]) => [key, value]);
  const active = records.find(([key]) => key === "1161637469766565787465726e616c73706b00"); // activeexternalspk type 0
  active[1] = "00".repeat(32);
  const doc = parseRecords(records);
  const bad = badChecks(core.verifyWalletDoc(doc, coreDeps));
  assert.ok(bad.some((check) => check.label === "Active scriptPubKey"), JSON.stringify(bad));
});

test("flags record corruption as undecodable instead of losing the record", () => {
  const { core } = loadModule();
  const records = REF_WATCH_ONLY_RECORDS.map(([key, value]) => [key, value]);
  const version = records.find(([key]) => key === "0776657273696f6e");
  version[1] = "ff"; // u32le truncated to one byte
  const doc = parseRecords(records);
  assert.equal(doc.meta.version, undefined);
  assert.equal(doc.others.length, 1);
  assert.equal(doc.others[0].name, "version");
  assert.ok(doc.others[0].error);
  const bad = badChecks(core.verifyWalletDoc(doc, coreDeps));
  assert.ok(bad.some((check) => check.label === "Undecodable record"));
  // The raw row survives for the rebuild, untouched.
  assert.ok(doc.rows.some(([key]) => bytesToHex(key) === "0776657273696f6e"));
});

test("unitFromDescriptor shapes a watch-only unit like the export does", () => {
  const { core } = loadModule();
  const unit = core.unitFromDescriptor(EXTRA_ACCOUNT.public, { internal: false, active: true }, coreDeps);
  assert.equal(unit.type, 2); // wpkh
  assert.equal(unit.internal, false);
  assert.equal(unit.multiKey, false);
  assert.equal(unit.privateDescriptor, null);
  assert.equal(unit.descriptor, EXTRA_ACCOUNT.public);
  assert.deepEqual([unit.nextIndex, unit.rangeStart, unit.rangeEnd], [0, 0, 1000]);
});

test("unitFromDescriptor neuters a private descriptor and keeps the secret", () => {
  const { core } = loadModule();
  const unit = core.unitFromDescriptor(EXTRA_ACCOUNT.private, { internal: true, active: false }, coreDeps);
  assert.equal(unit.privateDescriptor, EXTRA_ACCOUNT.private);
  assert.equal(unit.descriptor, EXTRA_ACCOUNT.public, "the stored form is the neutered public descriptor");
  assert.ok(!unit.descriptor.includes("tprv"));
  assert.equal(unit.internal, true);
});

test("unitFromDescriptor rewrites SLIP-132 keys and rejects bad input", () => {
  const { core } = loadModule();
  // Re-version the account key bytes as SLIP-132 vpub (0x045f1cf6) instead of
  // tpub — a prefix swap alone would break the Base58Check checksum.
  const raw = b58checkDecode(REF_ACCOUNT_TPUB);
  const vpubKey = b58checkEncode(Uint8Array.from([0x04, 0x5f, 0x1c, 0xf6, ...raw.slice(4)]));
  const vpubBody = `pkh([420c9ea3/44h/1h/0h]${vpubKey}/0/*)`;
  const unit = core.unitFromDescriptor(vpubBody, { internal: false }, coreDeps);
  assert.ok(unit.descriptor.includes("tpub"), "vpub must be re-versioned to tpub");
  assert.ok(unit.descriptor.includes("#"), "checksum must be appended");
  assert.throws(() => core.unitFromDescriptor("wpkh(xpub123/0)", {}, coreDeps), /wildcard/);
  assert.throws(() => core.unitFromDescriptor("   ", {}, coreDeps), /Paste a descriptor/);
  // combo() has no OutputType; Core would not activate it either.
  const combo = `combo(${REF_ACCOUNT_TPUB}/0/*)`;
  assert.throws(() => core.unitFromDescriptor(combo, {}, coreDeps), /Unsupported descriptor function/);
  // More than one extended private key is the multisig private case.
  assert.throws(
    () => core.unitFromDescriptor(`wsh(sortedmulti(${EXTRA_ACCOUNT.private.slice(0, -9)},${EXTRA_ACCOUNT.private.slice(0, -9)}/0/*)`, {}, coreDeps),
    /Multisig/,
  );
});

test("unitFromDescriptor refuses a path step Core would normalize out of the stored text", () => {
  const { core } = loadModule();
  // "/00/*" parses in Core but its DescriptorID is recomputed from the
  // normalized "/0/*", so a file storing the raw text fails load.
  const zero = `wpkh([420c9ea3/84h/1h/0h]${REF_ACCOUNT_TPUB}/00/*)`;
  assert.throws(() => core.unitFromDescriptor(zero, {}, coreDeps), /leading zero|path step/);
  // A step at 2^31 is beyond Core's parser.
  const huge = `wpkh([420c9ea3/84h/1h/0h]${REF_ACCOUNT_TPUB}/2147483648/*)`;
  assert.throws(() => core.unitFromDescriptor(huge, {}, coreDeps), /path shape/);
});

test("an encrypted wallet refuses a private descriptor that would land in plaintext", () => {
  const { core } = loadModule();
  const crypted = ["1a77616c6c657464657363726970746f72637279707465646b6579" + "00".repeat(32) + "21" + "02".repeat(33), "f0" + "01".repeat(48)];
  const doc = parseRecords([...REF_PRIVATE_RECORDS, crypted]);
  const unit = core.unitFromDescriptor(EXTRA_ACCOUNT.private, { internal: false }, coreDeps);
  assert.throws(() => core.appendDescriptorRows(doc, unit, coreDeps, REF_CREATION_TIME), /encrypted/);
  // A wallet created blank and then encrypted holds only its master key record
  // (mkey, nID 1), no crypted descriptor key yet: it is encrypted all the same.
  const mkey = ["046d6b6579" + "01000000", "30" + "aa".repeat(48) + "08" + "bb".repeat(8) + "00000000" + "a0860100" + "00"];
  const blankEncrypted = parseRecords([...REF_PRIVATE_RECORDS, mkey]);
  assert.throws(() => core.appendDescriptorRows(blankEncrypted, unit, coreDeps, REF_CREATION_TIME), /encrypted/);
  // Its watch-only form still goes in, as the refusal tells the user to do.
  const watch = core.unitFromDescriptor(EXTRA_ACCOUNT.public, { internal: false }, coreDeps);
  assert.ok(!watch.privateDescriptor);
  assert.doesNotThrow(() => core.appendDescriptorRows(parseRecords([...REF_PRIVATE_RECORDS, mkey]), watch, coreDeps, REF_CREATION_TIME));
});

test("an out-of-range key secret reports a check instead of aborting verification", () => {
  const { core } = loadModule();
  const rows = REF_PRIVATE_RECORDS.map(([key, value]) => [key, value]);
  const keyPrefix = "1377616c6c657464657363726970746f726b6579";
  const record = rows.find(([key]) => key.startsWith(keyPrefix));
  const value = hexToBytes(record[1]);
  value.fill(0, 1 + 8, 1 + 40); // zero the 32-byte secret, keep the DER shape
  record[1] = bytesToHex(value);
  const doc = parseRecords(rows);
  const checks = core.verifyWalletDoc(doc, coreDeps);
  assert.ok(checks.some((item) => item.tone === "bad" && /not a valid secp256k1 private key/.test(item.detail)));
});

test("a malformed key record reports a check instead of aborting the whole verification", () => {
  const { core } = loadModule();
  const rows = REF_PRIVATE_RECORDS.map(([key, value]) => [key, value]);
  const keyPrefix = "1377616c6c657464657363726970746f726b6579";
  const record = rows.find(([key]) => key.startsWith(keyPrefix));
  // compactSize(3) + three bytes + the 32-byte record hash: too short to
  // carry the 32-byte secret the verifier reads.
  record[1] = "03abcdef" + "00".repeat(32);
  const doc = parseRecords(rows);
  const checks = core.verifyWalletDoc(doc, coreDeps);
  assert.ok(checks.some((item) => item.tone === "bad" && /expected DER/.test(item.detail)), "the short key record must be a bad check");
});

test("adding a descriptor appends records, rebuilds, and re-verifies clean", () => {
  const { core } = loadModule();
  const doc = parseRecords(REF_WATCH_ONLY_RECORDS);
  const unit = core.unitFromDescriptor(EXTRA_ACCOUNT.public, { internal: false, active: false }, coreDeps);
  const rows = core.appendDescriptorRows(doc, unit, coreDeps, REF_CREATION_TIME);
  const reparsed = core.parseWalletDat(core.buildWalletDat(doc, rows));
  assert.equal(reparsed.descriptors.length, 9);
  const added = reparsed.descriptors.find((entry) => entry.descriptor === unit.descriptor);
  assert.ok(added, "the new descriptor must be in the rebuilt wallet");
  assert.equal(added.active, null, "inactive descriptors get no active record");
  assert.equal(reparsed.meta.actives.length, 8, "existing active records are untouched");
  assert.deepEqual(badChecks(core.verifyWalletDoc(reparsed, coreDeps)), []);
});

test("an active addition replaces the previous active record for its type", () => {
  const { core } = loadModule();
  const doc = parseRecords(REF_WATCH_ONLY_RECORDS);
  const before = doc.meta.actives.find((active) => !active.internal && active.type === 2);
  const unit = core.unitFromDescriptor(EXTRA_ACCOUNT.public, { internal: false, active: true }, coreDeps);
  const rows = core.appendDescriptorRows(doc, unit, coreDeps, REF_CREATION_TIME);
  const reparsed = core.parseWalletDat(core.buildWalletDat(doc, rows));
  assert.equal(reparsed.meta.actives.length, 8, "replacement, not duplication");
  const after = reparsed.meta.actives.find((active) => !active.internal && active.type === 2);
  assert.notEqual(after.id, before.id);
  const added = reparsed.descriptors.find((entry) => entry.descriptor === unit.descriptor);
  assert.deepEqual(after.id, added.id);
  assert.deepEqual(badChecks(core.verifyWalletDoc(reparsed, coreDeps)), []);
});

test("adding the same descriptor twice is refused, as Core refuses it", () => {
  const { core } = loadModule();
  const doc = parseRecords(REF_WATCH_ONLY_RECORDS);
  const unit = core.unitFromDescriptor(REF_PUBLIC_DESCRIPTORS[0], { internal: false }, coreDeps);
  assert.throws(() => core.appendDescriptorRows(doc, unit, coreDeps, REF_CREATION_TIME), /already in this wallet/);
});

test("an added descriptor's keys must belong to the wallet's chain", () => {
  const { core } = loadModule();
  // BIP32 test vector 1 master keys (mainnet xpub/xprv versions).
  const xpub = "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8";
  const xprv = "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi";
  assert.equal(neuterExtendedKey(xprv), xpub, "the vector pair");
  const mainnetUnit = core.unitFromDescriptor(`wpkh(${xpub}/0/*)`, {}, coreDeps);
  const testUnit = core.unitFromDescriptor(EXTRA_ACCOUNT.public, {}, coreDeps);
  // Core decodes keys with the chain's own prefixes, so a foreign one would
  // make the rebuilt file fail to load: refused on every test chain…
  for (const applicationId of [REGTEST_APP_ID, 0x0a03cf40]) {
    const doc = parseRecords(REF_WATCH_ONLY_RECORDS, applicationId);
    assert.throws(() => core.appendDescriptorRows(doc, mainnetUnit, coreDeps, REF_CREATION_TIME), /network/);
    assert.ok(core.appendDescriptorRows(doc, testUnit, coreDeps, REF_CREATION_TIME).length > doc.rows.length);
  }
  // …and the other way round on mainnet.
  const mainnet = parseRecords(REF_WATCH_ONLY_RECORDS, 0xf9beb4d9);
  assert.throws(() => core.appendDescriptorRows(mainnet, testUnit, coreDeps, REF_CREATION_TIME), /network/);
  assert.ok(core.appendDescriptorRows(mainnet, mainnetUnit, coreDeps, REF_CREATION_TIME).length > mainnet.rows.length);
  // A private descriptor is checked too (its stored form is the neutered xpub).
  const signing = parseRecords(REF_PRIVATE_RECORDS);
  const privateUnit = core.unitFromDescriptor(`wpkh(${xprv}/0/*)`, {}, coreDeps);
  assert.throws(() => core.appendDescriptorRows(signing, privateUnit, coreDeps, REF_CREATION_TIME), /network/);
  // A file whose chain is unknown has no prefix a key could match.
  const unknown = parseRecords(REF_WATCH_ONLY_RECORDS, 0x12345678);
  assert.equal(unknown.network, null);
  assert.throws(() => core.appendDescriptorRows(unknown, testUnit, coreDeps, REF_CREATION_TIME), /network/);
});

test("a private descriptor joins a signing wallet and verifies", () => {
  const { core } = loadModule();
  const doc = parseRecords(REF_PRIVATE_RECORDS);
  const unit = core.unitFromDescriptor(EXTRA_ACCOUNT.private, { internal: false, active: false }, coreDeps);
  const rows = core.appendDescriptorRows(doc, unit, coreDeps, REF_CREATION_TIME);
  const reparsed = core.parseWalletDat(core.buildWalletDat(doc, rows));
  const added = reparsed.descriptors.find((entry) => entry.descriptor === unit.descriptor);
  assert.ok(added);
  assert.equal(added.keys.length, 1, "the neutered descriptor gets its key record");
  assert.deepEqual(badChecks(core.verifyWalletDoc(reparsed, coreDeps)), []);
});

test("a one-key multisig wrapper is still treated as a multisig shape", () => {
  const { core } = loadModule();
  const doc = parseRecords(REF_PRIVATE_RECORDS);
  const descriptor = `wsh(multi(1,${REF_ACCOUNT_TPUB}/0/*))`;
  const unit = core.unitFromDescriptor(descriptor, { internal: false }, coreDeps);
  assert.equal(unit.multiKey, true, "one key, still the multi shape");
  assert.equal(unit.type, 2);
  const rows = core.appendDescriptorRows(doc, unit, coreDeps, REF_CREATION_TIME);
  const reparsed = core.parseWalletDat(core.buildWalletDat(doc, rows));
  assert.deepEqual(badChecks(core.verifyWalletDoc(reparsed, coreDeps)), []);
});

test("a multisig active record's output type is checked against its wrapper", () => {
  const { core } = loadModule();
  // Core's OutputType for each multisig wrapper: sh = LEGACY (0),
  // sh(wsh) = P2SH_SEGWIT (1), wsh = BECH32 (2).
  for (const [descriptor, type] of [
    [`sh(multi(1,${REF_ACCOUNT_TPUB}/0/*))`, 0],
    [`sh(wsh(sortedmulti(1,${REF_ACCOUNT_TPUB}/0/*)))`, 1],
    [`wsh(multi(1,${REF_ACCOUNT_TPUB}/0/*))`, 2],
  ]) {
    const doc = parseRecords(REF_WATCH_ONLY_RECORDS);
    const unit = core.unitFromDescriptor(descriptor, { internal: false, active: true }, coreDeps);
    assert.equal(unit.type, type);
    const reparsed = core.parseWalletDat(core.buildWalletDat(doc, core.appendDescriptorRows(doc, unit, coreDeps, REF_CREATION_TIME)));
    assert.deepEqual(badChecks(core.verifyWalletDoc(reparsed, coreDeps)), [], descriptor);
    const added = reparsed.descriptors.find((entry) => entry.descriptor === unit.descriptor);
    added.active.type = 3; // filed as Taproot
    assert.ok(badChecks(core.verifyWalletDoc(reparsed, coreDeps)).some((check) => new RegExp(`marked type 3 but its wrapper is type ${type}`).test(check.detail)), descriptor);
  }
});

test("a multisig descriptor's single xprv is found in a later slot, not the first xpub", () => {
  const { core } = loadModule();
  const doc = parseRecords(REF_PRIVATE_RECORDS);
  const privKey = EXTRA_ACCOUNT.private.match(/tprv[1-9A-HJ-NP-Za-km-z]{90,}/)[0];
  const descriptor = `wsh(sortedmulti(1,${REF_ACCOUNT_TPUB}/0/*,${privKey}/0/*))`;
  const unit = core.unitFromDescriptor(descriptor, { internal: false }, coreDeps);
  assert.ok(!unit.descriptor.includes("tprv"), "the stored form is neutered");
  const rows = core.appendDescriptorRows(doc, unit, coreDeps, REF_CREATION_TIME);
  const reparsed = core.parseWalletDat(core.buildWalletDat(doc, rows));
  const added = reparsed.descriptors.find((entry) => entry.descriptor === unit.descriptor);
  assert.ok(added);
  assert.equal(added.keys.length, 1, "one key record for the one xprv");
  const expectedPubkey = publicKeyForPrivate(b58checkDecode(privKey).slice(46, 78));
  assert.deepEqual(added.keys[0].pubkey, expectedPubkey, "the record belongs to the xprv, not the first xpub");
  assert.deepEqual(badChecks(core.verifyWalletDoc(reparsed, coreDeps)), []);
});

test("a watch-only wallet refuses a private descriptor, like Core", () => {
  const { core } = loadModule();
  const doc = parseRecords(REF_WATCH_ONLY_RECORDS);
  const unit = core.unitFromDescriptor(EXTRA_ACCOUNT.private, { internal: false }, coreDeps);
  assert.throws(() => core.appendDescriptorRows(doc, unit, coreDeps, REF_CREATION_TIME), /disable-private-keys/);
});

test("unknown record types survive a rebuild byte-for-byte", () => {
  const { core } = loadModule();
  const extra = ["07707572706f7365", "0102"]; // a made-up "purpose"-shaped record
  const doc = parseRecords([...REF_WATCH_ONLY_RECORDS, extra]);
  assert.equal(doc.others.length, 1);
  const reparsed = core.parseWalletDat(core.buildWalletDat(doc));
  assert.ok(reparsed.rows.some(([key, value]) => bytesToHex(key) === extra[0] && bytesToHex(value) === extra[1]));
});

// A record name is a byte string Bitcoin Core compares byte-for-byte, so a
// leading EF BB BF is part of the name, not a mark to strip: a key of
// CompactSize(19) || EF BB BF || "walletdescriptor" || a 32-byte id is not
// a walletdescriptor record to Core, and the tab must not file it as one
// either. The mark stays in the decoded name as U+FEFF and the record is
// handled like any record of unrecognized type.
test("a record name that starts with a byte-order mark is not a Core record name", () => {
  const reference = parseRecords(REF_WATCH_ONLY_RECORDS);
  assert.equal(reference.descriptors.length, 8);
  // The value of one of the reference walletdescriptor records.
  const descriptorValue = REF_WATCH_ONLY_RECORDS.find(([key]) => key.startsWith("1077616c6c657464657363726970746f72"))[1];
  const marked = ["13" + "efbbbf" + "77616c6c657464657363726970746f72" + "11".repeat(32), descriptorValue];
  const doc = parseRecords([...REF_WATCH_ONLY_RECORDS, marked]);
  assert.equal(doc.descriptors.length, 8, "the marked record is not a walletdescriptor record");
  assert.ok(!doc.descriptors.some((entry) => entry.id === "11".repeat(32)));
  assert.equal(doc.others.length, 1, "the record is handled like any record of unrecognized type");
  const record = doc.others.find((candidate) => bytesToHex(candidate.key) === marked[0]);
  assert.ok(record, "the record is kept with the others");
  assert.equal(record.name, "\ufeffwalletdescriptor");
  // Control: the same row without the three mark bytes decodes to the plain
  // name, so what changed the name above is the mark, not the row's shape.
  const plain = ["10" + "77616c6c657464657363726970746f72" + "11".repeat(32), descriptorValue];
  const control = parseRecords([...REF_WATCH_ONLY_RECORDS, plain]);
  assert.equal(control.records.find((candidate) => bytesToHex(candidate.key) === plain[0]).name, "walletdescriptor");
});

// Bitcoin Core's ReadCompactSize throws "non-canonical ReadCompactSize()"
// when a value is written in a longer form than it needs (serialize.h), so
// Core never reads a record key that starts fd 10 00 + "walletdescriptor"
// as that record. The tab must not file it as one either: the name fails to
// decode and the row is a record of unrecognized type.
test("a record key whose name length is a longer-than-needed CompactSize is not a Core record", () => {
  const descriptorValue = REF_WATCH_ONLY_RECORDS.find(([key]) => key.startsWith("1077616c6c657464657363726970746f72"))[1]; // a "walletdescriptor" value
  for (const prefix of ["fd1000", "fe10000000"]) {
    const crafted = [prefix + "77616c6c657464657363726970746f72" + "11".repeat(32), descriptorValue];
    const doc = parseRecords([...REF_WATCH_ONLY_RECORDS, crafted]);
    assert.equal(doc.descriptors.length, 8, `the ${prefix} key is not a walletdescriptor record`);
    assert.ok(!doc.descriptors.some((entry) => entry.id === "11".repeat(32)));
    const record = doc.others.find((candidate) => bytesToHex(candidate.key) === crafted[0]);
    assert.ok(record, "the row is kept with the others");
    assert.equal(record.name, null);
  }
});

// The shadow file from the fault description: one descriptor's canonical
// walletdescriptorcache record carries another descriptor's cache value,
// and a row placed before it carries the same key with the name length in
// the longer fd 15 00 form and the right cache value. Core never reads the
// longer-form row as that record, so Core watches the wrong subtree; the
// tab must not let the longer-form row hide that from the wrong-parent
// check.
test("a longer-form cache key cannot shadow a wrong canonical cache record", () => {
  const { core } = loadModule();
  const records = REF_WATCH_ONLY_RECORDS.map(([key, value]) => [key, value]);
  const caches = records.filter(([key]) => key.startsWith("1577616c6c657464657363726970746f726361636865")); // "walletdescriptorcache"
  assert.ok(caches.length >= 2, "the fixture has cache records to swap");
  const [first, second] = caches;
  const rightValue = first[1];
  first[1] = second[1]; // the canonical record now carries another descriptor's cache value
  const withoutShadow = badChecks(core.verifyWalletDoc(parseRecords(records), coreDeps));
  assert.ok(withoutShadow.some((check) => check.label === "Descriptor cache"), "the wrong parent is reported on its own");
  assert.ok(first[0].startsWith("15"), "the canonical name length is the one-byte form");
  const shadow = ["fd1500" + first[0].slice(2), rightValue];
  const at = records.indexOf(first);
  const shadowed = [...records.slice(0, at), shadow, ...records.slice(at)];
  const withShadow = badChecks(core.verifyWalletDoc(parseRecords(shadowed), coreDeps));
  assert.ok(withShadow.some((check) => check.label === "Descriptor cache"), "the longer-form row must not hide the wrong parent");
});

// The same longer form inside a record value: a walletdescriptor value
// whose descriptor-string length is rewritten from its one-byte form to the
// fd xx 00 form. Core refuses the value, so the record is undecodable.
test("a walletdescriptor value whose string length is a longer-than-needed CompactSize is undecodable", () => {
  const { core } = loadModule();
  const records = REF_WATCH_ONLY_RECORDS.map(([key, value]) => [key, value]);
  const row = records.find(([key]) => key.startsWith("1077616c6c657464657363726970746f72")); // "walletdescriptor"
  const value = hexToBytes(row[1]);
  assert.ok(value[0] < 253, "the descriptor-string length is the one-byte form");
  row[1] = bytesToHex(Uint8Array.from([0xfd, value[0], 0x00, ...value.subarray(1)]));
  const doc = parseRecords(records);
  assert.equal(doc.descriptors.length, 7, "the record is not among the descriptors");
  const record = doc.records.find((candidate) => bytesToHex(candidate.key) === row[0]);
  assert.ok(record.error, "the record carries an error");
  const bad = badChecks(core.verifyWalletDoc(doc, coreDeps));
  assert.ok(bad.some((check) => check.label === "Undecodable record"), "the record is reported as undecodable");
});

// The canonical three-byte form still reads: a 253-byte name needs fd fd 00.
test("a 253-byte record name in the canonical fd fd 00 form still reads", () => {
  const name = "q".repeat(253);
  const key = "fdfd00" + Buffer.from(name).toString("hex");
  const doc = parseRecords([...REF_WATCH_ONLY_RECORDS, [key, "00"]]);
  assert.equal(doc.descriptors.length, 8, "the reference descriptors are untouched");
  const record = doc.records.find((candidate) => bytesToHex(candidate.key) === key);
  assert.equal(record.error, null);
  assert.equal(record.name, name);
  assert.equal(record.name.length, 253);
});

// Two rows of `main` with byte-identical keys: the table's primary key
// forbids them in a genuine wallet, and the tab does not walk the index, so
// with two such rows the tab and SQLite could each use a different one. The
// file is built with a near-duplicate key (the writer writes the rows it is
// given) and patched to an exact duplicate.
test("refuses a wallet file where two rows of the `main` table share one key", () => {
  const { core, reader } = loadModule();
  const version = REF_WATCH_ONLY_RECORDS.find(([key]) => key === "0776657273696f6e");
  assert.ok(version, "the reference wallet has a version record");
  const nearKey = "0776657273696f6f"; // the version key's length, one byte different
  const bytes = dbFromRecords([...REF_WATCH_ONLY_RECORDS, [nearKey, version[1]]]);
  const needle = [...hexToBytes(nearKey), ...hexToBytes(version[1])];
  const found = [];
  for (let i = 0; i + needle.length <= bytes.length; i++) {
    if (needle.every((byte, j) => bytes[i + j] === byte)) found.push(i);
  }
  assert.equal(found.length, 1, "the extra row's key and value occur exactly once");
  bytes.set(hexToBytes(version[0]), found[0]);
  const keys = reader.readDatabase(bytes).readTable("main").map(([key]) => bytesToHex(key));
  assert.equal(keys.filter((key) => key === version[0]).length, 2, "two rows now have equal keys");
  assert.throws(() => core.parseWalletDat(bytes), /share one key/);
});

// --- Key Station import (stationImports) -------------------------------------
// Contract: import is offered only for secrets that provably ARE the node the
// descriptor's embedded extended key names (its pubkey field matches the key
// record's pubkey both ways), reassembled into a depth-0 root or depth-3
// account xprv in the wallet's own network family. Watch-only wallets,
// encrypted wallets (walletdescriptorcryptedkey), and secrets whose records
// cannot be tied to that node must be refused, never guessed.

// stationImports needs base58 encode and hash160 on top of the core deps;
// both come from the harness's independent reference crypto here.
const importDeps = {
  ...coreDeps,
  base58Encode: b58checkEncode,
  // Full HASH160, exactly as the app's has160 dep returns; the module takes
  // the BIP32 fingerprint head itself.
  hash160: (bytes) => ripemd160(sha256(bytes)),
};
const parseHex = (records) => loadModule().core.parseWalletDat(
  dbFromRecords(records.map(([key, value]) => [bytesToHex(hexToBytes(key)), bytesToHex(hexToBytes(value))])),
);

// Red team 2026-11-09: a wallet Bitcoin Core creates keeps its hardened path
// steps after the key, and its DescriptorID hashes the compat form in which
// those steps are written with '. The verifier rewrote only [origin] steps,
// so every such wallet failed "Descriptor id", and one failed check locks
// both the import and the download in the page. The fixture's ids follow
// Core's rule (pinned by real records in test/core-created-descriptors.mjs).
test("a Core-generated wallet passes every Descriptor id check", () => {
  const { core } = loadModule();
  const checks = core.verifyWalletDoc(parseHex(GENERATED_ROWS), coreDeps);
  const ids = checks.filter((check) => check.label === "Descriptor id");
  assert.equal(ids.length, 6, "one id check per generated descriptor");
  assert.deepEqual(ids.filter((check) => check.tone !== "ok"), [], "every id is the one Core computes");
  assert.deepEqual(badChecks(checks).filter((check) => check.label === "Descriptor id"), []);
});

// The browser suite carries its own copy of the generated rows. A fixture
// change that is not copied there leaves the browser test on stale records.
test("the browser suite embeds the same generated wallet rows", () => {
  const html = read("test/browser-suite.html");
  const marker = "const generatedRows = ";
  const start = html.indexOf(marker);
  assert.ok(start > 0, "the browser suite defines generatedRows");
  const literal = html.slice(start + marker.length, html.indexOf(";\n", start));
  assert.deepEqual(JSON.parse(literal), GENERATED_ROWS, "regenerate the literal as the header of test/core-generated-fixture.mjs describes");
});

test("a Core-generated wallet imports as exactly one root key", () => {
  const { core } = loadModule();
  const doc = parseHex(GENERATED_ROWS);
  const result = core.stationImports(doc, importDeps);
  assert.equal(result.reason, null);
  assert.equal(result.skipped, 0);
  assert.equal(result.imports.length, 1, "six descriptors share one master key");
  const [item] = result.imports;
  assert.equal(item.kind, "root");
  assert.equal(item.script, null, "a root import covers every script type");
  assert.equal(item.internal, true);
  assert.equal(item.external, true);
  // Ground truth: GENERATED_ROOT_TPRV is the harness-serialized BIP32 root of
  // the fixed fixture seed — assembly must reproduce it byte for byte.
  assert.equal(item.xprv, GENERATED_ROOT_TPRV);
  assert.equal(item.fingerprint, GENERATED_MASTER_FINGERPRINT);
  assert.equal(item.fingerprint.length, 8, "the displayed fingerprint is the BIP32 4-byte head");
});

test("the import scan does key work only for the record that names the descriptor's key", () => {
  const { core } = loadModule();
  const doc = parseHex(GENERATED_ROWS);
  const expectedCalls = doc.descriptors.filter((entry) => entry.keys.length).length;
  const entry = doc.descriptors.find((entry) => entry.keys.length);
  const genuine = entry.keys[0];
  for (const mask of [1, 2, 3, 4, 5]) {
    const changed = new Uint8Array(genuine.pubkey);
    changed[changed.length - 1] ^= mask;
    entry.keys.push({ ...genuine, pubkey: changed });
  }
  let calls = 0;
  const countingDeps = {
    ...importDeps,
    publicKeyForPrivate: (secret) => {
      calls++;
      return importDeps.publicKeyForPrivate(secret);
    },
  };
  const result = core.stationImports(doc, countingDeps);
  assert.equal(calls, expectedCalls);
  assert.equal(result.skipped, 5);
  assert.equal(result.imports.length, 1);
  assert.equal(result.imports[0].xprv, GENERATED_ROOT_TPRV);
});

test("the import scan stops its key work at the limit", () => {
  const { core } = loadModule();
  const doc = parseHex(GENERATED_ROWS);
  const e = doc.descriptors.find((entry) => entry.keys.length);
  for (let i = 0; i < 10001; i++) doc.descriptors.push(e);
  const scanned = doc.descriptors.reduce((total, entry) => total + entry.keys.length, 0);
  let calls = 0;
  const result = core.stationImports(doc, {
    ...importDeps,
    publicKeyForPrivate: () => {
      calls++;
      return e.keys[0].pubkey;
    },
    base58Encode: () => GENERATED_ROOT_TPRV,
    hash160: () => new Uint8Array(20),
  });
  assert.equal(calls, 10000);
  assert.equal(result.imports.length, 1);
  assert.equal(result.skipped, scanned - 10000);
});

test("the import scan reads a text full of brackets in linear time", () => {
  const { core } = loadModule();
  const scan = (count) => {
    const doc = parseHex(GENERATED_ROWS);
    const entry = doc.descriptors.find((entry) => entry.keys.length && entry.descriptor.startsWith("wpkh("));
    assert.ok(entry, "the generated wallet has a private wpkh descriptor");
    entry.descriptor = entry.descriptor.replace(/tpub[1-9A-HJ-NP-Za-km-z]{90,}/, (key) => "[".repeat(count) + key);
    const started = Date.now();
    const result = core.stationImports(doc, importDeps);
    const elapsed = Date.now() - started;
    assert.equal(result.imports.length, 1);
    return elapsed;
  };
  const base = scan(1000);
  const loaded = scan(200000);
  assert.ok(loaded - base < 3000, "the scan grew with the number of brackets");
});

test("an origin with a second opening bracket is not importable", () => {
  const { core } = loadModule();
  const doc = parseHex(GENERATED_ROWS);
  const entry = doc.descriptors.find((entry) => entry.keys.length && entry.descriptor.startsWith("wpkh("));
  assert.ok(entry, "the generated wallet has a private wpkh descriptor");
  entry.descriptor = entry.descriptor.replace(/tpub[1-9A-HJ-NP-Za-km-z]{90,}/, (key) => "[00000000[" + GENERATED_MASTER_FINGERPRINT + "]" + key);
  doc.descriptors = [entry];
  const result = core.stationImports(doc, importDeps);
  assert.equal(result.imports.length, 0);
  assert.equal(result.skipped, entry.keys.length);
});

test("import and verification zero their secret temporaries", () => {
  const { core } = loadModule();
  const doc = parseHex(GENERATED_ROWS);
  const seen = [];
  const spy = (fn) => (bytes) => { seen.push(bytes); return fn(bytes); };
  const spied = { ...importDeps, publicKeyForPrivate: spy(importDeps.publicKeyForPrivate), base58Encode: spy(importDeps.base58Encode) };
  const result = core.stationImports(doc, spied);
  assert.equal(result.imports[0].xprv, GENERATED_ROOT_TPRV, "the key is assembled before its buffers are wiped");
  core.verifyWalletDoc(doc, spied);
  assert.ok(seen.length > 0);
  for (const bytes of seen) assert.ok(bytes.every((byte) => byte === 0), "a secret or xprv buffer was left populated");
  // The parsed records themselves stay intact: they are the wallet's data.
  assert.ok(doc.descriptors.some((entry) => entry.keys.some((key) => key.der.some((byte) => byte !== 0))));
});

test("a private key record that does not open its public key leaves no secret behind", () => {
  const { core } = loadModule();
  const prefix = corePathRecordPrefix("walletdescriptorkey");
  const keyRow = GENERATED_ROWS.find(([key]) => key.startsWith(prefix));
  assert.ok(keyRow, "the fixture has a private key record");
  const changedValue = hexToBytes(keyRow[1]);
  changedValue.fill(7, 9, 41);
  const changedRows = GENERATED_ROWS.map(([key, value]) => [key, key === keyRow[0] ? bytesToHex(changedValue) : value]);
  for (const [label, shouldThrow] of [["real public key", false], ["throwing spy", true]]) {
    const seen = [];
    let sawTampered = false;
    const spy = (bytes) => {
      seen.push(bytes);
      const isTampered = bytes.length === 32 && bytes.every((byte) => byte === 7);
      if (isTampered) {
        sawTampered = true;
        if (shouldThrow) throw new Error("no key");
      }
      return coreDeps.publicKeyForPrivate(bytes);
    };
    const checks = core.verifyWalletDoc(parseRecords(changedRows), { ...coreDeps, publicKeyForPrivate: spy });
    assert.ok(seen.length > 0, label + ": the spy was called");
    assert.ok(sawTampered, label + ": the changed secret reached the spy");
    for (const bytes of seen) assert.ok(bytes.every((byte) => byte === 0), label + ": a secret buffer was left populated");
    assert.ok(checks.some((check) => check.label === "Private key record" && check.tone === "bad"), label + ": " + JSON.stringify(checks));
    const cacheLines = corePathCacheLines(checks);
    assert.ok(cacheLines.some((check) => check.tone === "bad" && /sits behind a hardened step and the file holds no private key for it/.test(check.detail)), label + ": " + JSON.stringify(cacheLines));
  }
});

test("an imported account-key wallet imports as one account xprv per script type", () => {
  const { core } = loadModule();
  const doc = parseRecords(REF_PRIVATE_RECORDS);
  const result = core.stationImports(doc, importDeps);
  assert.equal(result.reason, null);
  assert.equal(result.skipped, 0);
  assert.equal(result.imports.length, 4, "one import per (account key, script type)");
  // Ground truth: the reference wallet's descriptors publish the account tprv
  // itself; the assembled key must equal it exactly, script-mapped.
  const refTprv = REF_PRIVATE_DESCRIPTORS[0].match(/(tprv[1-9A-HJ-NP-Za-km-z]{90,})/)[1];
  const scripts = ["bip44", "bip49", "bip84", "bip86"];
  for (const item of result.imports) {
    assert.equal(item.kind, "account");
    assert.equal(item.xprv, refTprv);
    assert.ok(scripts.includes(item.script));
    assert.equal(item.internal, true);
    assert.equal(item.external, true);
    // node fingerprint = the account key's HASH160 — independently computed
    // from the reference account xpub's pubkey.
    assert.equal(item.fingerprint, bytesToHex(ripemd160(sha256(b58checkDecode(REF_ACCOUNT_TPUB).slice(45, 78))).subarray(0, 4)));
    assert.equal(item.fingerprint.length, 8);
  }
  assert.deepEqual(result.imports.map((item) => item.script).sort(), scripts);
});

test("an import carries the wallet's chain and the origin's account and fingerprint", () => {
  const { core } = loadModule();
  // A root import from a regtest wallet: the chain is regtest (bcrt1…), not
  // just the tprv family; no origin, account 0' is the path Key Station uses.
  const [root] = core.stationImports(parseHex(GENERATED_ROWS), importDeps).imports;
  assert.equal(root.network, "regtest");
  assert.equal(root.account, 0);
  assert.equal(root.originFingerprint, null);
  // An account import: the origin [420c9ea3/<purpose>h/1h/0h] claims a master
  // fingerprint the account key cannot prove, and names the account.
  const signet = core.stationImports(parseRecords(REF_PRIVATE_RECORDS, 0x0a03cf40), importDeps).imports;
  assert.equal(signet.length, 4);
  for (const item of signet) {
    assert.equal(item.network, "signet");
    assert.equal(item.account, 0);
    assert.equal(item.originFingerprint, "420c9ea3");
  }
  // Account 5' in the origin still imports (the key is the account node),
  // and the item names account 5, not the 0' default.
  const doc = parseRecords(REF_PRIVATE_RECORDS);
  for (const entry of doc.descriptors) entry.descriptor = entry.descriptor.replace(/\/1h\/0h\]/, "/1h/5h]");
  const fifth = core.stationImports(doc, importDeps).imports;
  assert.equal(fifth.length, 4);
  for (const item of fifth) assert.equal(item.account, 5);
});

test("a tr(NUMS, multi_a) script-path key is not imported as BIP86 key-path", () => {
  const { core } = loadModule();
  const nums = "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0";
  const privKey = EXTRA_ACCOUNT.private.match(/tprv[1-9A-HJ-NP-Za-km-z]{90,}/)[0];
  const unit = core.unitFromDescriptor(`tr(${nums},multi_a(1,${privKey}/0/*))`, {}, coreDeps);
  const doc = parseRecords(REF_PRIVATE_RECORDS);
  const rows = core.appendDescriptorRows(doc, unit, coreDeps, REF_CREATION_TIME);
  const reparsed = core.parseWalletDat(core.buildWalletDat(doc, rows));
  const result = core.stationImports(reparsed, importDeps);
  assert.equal(result.imports.length, 4, "only the four account key-path imports remain");
  assert.ok(result.skipped >= 1, "the script-path key is counted as skipped");
});

test("a watch-only wallet has nothing to import", () => {
  const { core } = loadModule();
  const doc = parseRecords(REF_WATCH_ONLY_RECORDS);
  const result = core.stationImports(doc, importDeps);
  assert.equal(result.reason, "no-private-keys");
  assert.deepEqual(result.imports, []);
});

test("an encrypted Core wallet is refused, not guessed at", () => {
  const { core } = loadModule();
  // Any walletdescriptorcryptedkey record marks an encrypted wallet: its
  // secrets are not in the file in usable form. The name is 26 characters
  // (0x1a); the payload shape is irrelevant to the refusal.
  const crypted = ["1a77616c6c657464657363726970746f72637279707465646b6579" + "00".repeat(32) + "21" + "02".repeat(33), "f0" + "01".repeat(48)];
  const doc = parseHex([...GENERATED_ROWS, crypted]);
  const result = core.stationImports(doc, importDeps);
  assert.equal(result.reason, "encrypted");
  assert.deepEqual(result.imports, []);
  // So does a master key record (mkey) alone, as in a wallet encrypted while
  // it held no descriptor key yet.
  const mkey = ["046d6b6579" + "01000000", "30" + "aa".repeat(48) + "08" + "bb".repeat(8) + "00000000" + "a0860100" + "00"];
  const blank = core.stationImports(parseHex([...GENERATED_ROWS, mkey]), importDeps);
  assert.equal(blank.reason, "encrypted");
  assert.deepEqual(blank.imports, []);
});

test("a master key with a short path (not the standard account path) is refused", () => {
  const { core } = loadModule();
  const doc = parseHex(GENERATED_ROWS);
  // Core would watch m/0/i; Key Station derives m/84'/1'/0'/0/i.
  for (const entry of doc.descriptors) entry.descriptor = entry.descriptor.replace(/\/(?:44|84|86)h\/1h\/0h\/([01])\/\*\)/, "/$1/*)");
  const result = core.stationImports(doc, importDeps);
  assert.equal(result.reason, "unsupported-key-records");
  assert.deepEqual(result.imports, []);
  assert.equal(result.skipped, 6);
});

test("a master key on a non-zero account is refused", () => {
  const { core } = loadModule();
  const doc = parseHex(GENERATED_ROWS);
  // Key Station always derives account 0'; this watches m/…/5h/….
  for (const entry of doc.descriptors) entry.descriptor = entry.descriptor.replace("/1h/0h/", "/1h/5h/");
  const result = core.stationImports(doc, importDeps);
  assert.equal(result.imports.length, 0);
  assert.equal(result.skipped, 6);
});

test("an account key with an extra path step is refused", () => {
  const { core } = loadModule();
  const doc = parseRecords(REF_PRIVATE_RECORDS);
  // account/7/0/i; Key Station would derive account/0/i.
  for (const entry of doc.descriptors) entry.descriptor = entry.descriptor.replace(/\/([01])\/\*\)/, "/7/$1/*)");
  const result = core.stationImports(doc, importDeps);
  assert.equal(result.imports.length, 0);
  assert.equal(result.skipped, 8);
});

test("an account key origin whose purpose disagrees with the script is refused", () => {
  const { core } = loadModule();
  const doc = parseRecords(REF_PRIVATE_RECORDS);
  for (const entry of doc.descriptors) entry.descriptor = entry.descriptor.replace("/44h/1h/0h", "/84h/1h/0h");
  const result = core.stationImports(doc, importDeps);
  // The two bip44 descriptors are refused; the other three scripts still import.
  assert.equal(result.imports.length, 3);
  assert.equal(result.skipped, 2);
});

test("key records whose secrets do not match their own pubkeys are refused", () => {
  const { core } = loadModule();
  const rows = GENERATED_ROWS.map(([key, value]) => [key, value]);
  const keyPrefix = "1377616c6c657464657363726970746f726b6579"; // streamString("walletdescriptorkey")
  const records = rows.filter(([key]) => key.startsWith(keyPrefix));
  assert.ok(records.length > 1, "fixture wallet has key records to tamper");
  // value = compactSize(214) || der(214) || hash; flip one secret byte in
  // every record (the sole shared secret no longer proves itself anywhere).
  for (const record of records) {
    const value = hexToBytes(record[1]);
    value[1 + 8] ^= 0x01;
    record[1] = bytesToHex(value);
  }
  const doc = parseHex(rows);
  const result = core.stationImports(doc, importDeps);
  assert.equal(result.reason, "unsupported-key-records");
  assert.deepEqual(result.imports, []);
});

test("a tampered secret record is skipped, while the proven copies still import", () => {
  const { core } = loadModule();
  const rows = GENERATED_ROWS.map(([key, value]) => [key, value]);
  const keyPrefix = "1377616c6c657464657363726970746f726b6579"; // streamString("walletdescriptorkey")
  const record = rows.find(([key]) => key.startsWith(keyPrefix));
  const value = hexToBytes(record[1]);
  value[1 + 8] ^= 0x01;
  record[1] = bytesToHex(value);
  const doc = parseHex(rows);
  const result = core.stationImports(doc, importDeps);
  // The other key records still prove the same master key; the corrupt one
  // drops out and is counted.
  assert.equal(result.reason, null);
  assert.equal(result.skipped, 1);
  assert.equal(result.imports.length, 1);
  assert.equal(result.imports[0].xprv, GENERATED_ROOT_TPRV);
});

test("a record naming a node the descriptor's embedded key is not is refused", () => {
  const { core } = loadModule();
  // A copy of the generated wallet whose descriptors embed a DIFFERENT
  // wallet's root tpub: the key records still carry the fixture's secret, so
  // the assembled node would be someone else's account — refuse.
  const other = sha256(new TextEncoder().encode("entropylab core-wallet import fixture other"));
  const otherTpub = serializeExtendedKey(hdMasterFromSeed(other), 0x043587cf, false);
  const records = [
    ...GENERATED_ROWS.slice(0, 5),
    ...buildGeneratedUnitRecords(GENERATED_SEED, { embeddedTpub: otherTpub }).map(([key, value]) => [bytesToHex(key), bytesToHex(value)]),
  ];
  const doc = parseHex(records);
  const result = core.stationImports(doc, importDeps);
  assert.equal(result.reason, "unsupported-key-records");
  assert.deepEqual(result.imports, []);
});

// --- Core Wallet UI (src/js/core-wallet-ui.js) ------------------------------
// The UI module is an ES module; strip its imports and provide the app's
// helpers so the handlers can be exercised against a minimal fake DOM.

const loadCoreWalletUi = (hasCoreWallet = true) => {
  const source = read("src/js/core-wallet-ui.js")
    .replace(/^import .*$/gm, "")
    .replace(/^export /gm, "");
  const t = (text, params) => text.replace(/\{(\w+)\}/g, (_, key) => params?.[key] ?? `{${key}}`);
  const tAttr = t;
  const tHtml = t;
  // A private cell is marked, so a test can tell where its copy would go.
  const expandableHtml = (text, options = {}) => (options.privateValue ? `[private]${text}[/private]` : text);
  const initExpandable = () => {};
  const hodlCoreWallet = hasCoreWallet ? loadModule().core : undefined;
  const factory = new Function(
    "t", "tAttr", "tHtml", "expandableHtml", "initExpandable", "hodlCoreWallet", "base58checkDecode",
    `${source}\nreturn { initCoreWallet, descriptorHoldsSecret };`,
  );
  return factory(t, tAttr, tHtml, expandableHtml, initExpandable, hodlCoreWallet, b58checkDecode);
};

const makeFakeElement = (id) => ({
  id,
  value: "",
  checked: false,
  hidden: false,
  disabled: false,
  textContent: "",
  innerHTML: "",
  dataset: {},
  files: [],
  listeners: {},
  addEventListener(type, handler) { this.listeners[type] = handler; },
  setAttribute(name, value) { this[name] = value; },
  querySelectorAll() { return this.buttons ?? []; },
});

const setupCoreWalletUi = (hasCoreWallet) => {
  const originalDocument = globalThis.document;
  const originalAddEventListener = globalThis.addEventListener;
  const ids = [
    "core-upload", "core-file", "core-download", "core-wipe", "core-error",
    "core-out", "core-reveal", "core-add", "core-add-text", "core-add-internal",
    "core-add-active", "core-add-go",
  ];
  const elements = Object.fromEntries(ids.map((id) => [id, makeFakeElement(id)]));
  const documentListeners = {};
  globalThis.document = {
    getElementById: (id) => elements[id] ?? null,
    addEventListener: (type, handler) => { documentListeners[type] = handler; },
  };
  globalThis.addEventListener = () => {};
  const { initCoreWallet } = loadCoreWalletUi(hasCoreWallet);
  const imported = [];
  initCoreWallet({
    deps: importDeps,
    onImportIntoStation: (item) => imported.push(item),
    copyIcon: "",
    copiedIcon: "",
  });
  const cleanup = () => {
    globalThis.document = originalDocument;
    globalThis.addEventListener = originalAddEventListener;
  };
  return { elements, documentListeners, imported, cleanup };
};

test("hodl:conceal clears a pasted private descriptor but leaves a watch-only one", (t) => {
  const { elements, documentListeners, cleanup } = setupCoreWalletUi();
  t.after(cleanup);
  const addText = elements["core-add-text"];
  const xprv = "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi";
  const yprv = "Yprv" + xprv.slice(4);
  const xpub = "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8";
  addText.value = xprv;
  documentListeners["hodl:conceal"]();
  assert.equal(addText.value, "", "a pasted xprv must be cleared on conceal");
  addText.value = yprv;
  documentListeners["hodl:conceal"]();
  assert.equal(addText.value, "", "a pasted Yprv must be cleared on conceal");
  addText.value = xpub;
  documentListeners["hodl:conceal"]();
  assert.equal(addText.value, xpub, "a watch-only xpub is harmless and stays");
  // A checksum must match, as in the report (MiniMax, round 14).
  const body = `wpkh(${xpub}/0/*)`;
  const sum = coreDeps.checksum(body);
  addText.value = `${body}#${sum}`;
  documentListeners["hodl:conceal"]();
  assert.equal(addText.value, `${body}#${sum}`, "a watch-only descriptor under its checksum stays");
  addText.value = `${body}#${sum[0] === "q" ? "p" : "q"}${sum.slice(1)}`;
  documentListeners["hodl:conceal"]();
  assert.equal(addText.value, "", "a descriptor under a checksum that does not match must be cleared on conceal");
});

test("hodl:conceal while the page is still loading does not throw", (t) => {
  const { elements, documentListeners, cleanup } = setupCoreWalletUi(false);
  t.after(cleanup);
  const addText = elements["core-add-text"];
  assert.doesNotThrow(() => documentListeners["hodl:conceal"]());
  assert.equal(addText.value, "");
  addText.value = "still loading";
  assert.doesNotThrow(() => documentListeners["hodl:conceal"]());
  assert.equal(addText.value, "");
});

test("a failed verification refuses the import handler even if the button is clicked", async (t) => {
  const { elements, imported, cleanup } = setupCoreWalletUi();
  t.after(cleanup);
  const out = elements["core-out"];
  out.buttons = [0, 1, 2, 3].map((index) => {
    const button = makeFakeElement(`import-${index}`);
    button.dataset.coreImportGo = String(index);
    return button;
  });
  const records = REF_PRIVATE_RECORDS.map(([key, value]) => [key, value]);
  const version = records.find(([key]) => key === "0776657273696f6e");
  version[1] = "ff"; // u32le truncated to one byte
  const bytes = dbFromRecords(records);
  const file = elements["core-file"];
  file.files = [{ size: bytes.length, arrayBuffer: async () => bytes.slice().buffer }];
  file.listeners.change();
  await new Promise((resolve) => setTimeout(resolve, 0));
  out.buttons[0].listeners.click();
  assert.equal(imported.length, 0, "a failed document must not import");
  // Copy is asserted for presence only (AGENTS.md): the refusal shows a message.
  assert.ok(elements["core-error"].textContent.trim(), "a refused import shows a message");
});

// A descriptor record Core wrote is public (its keys sit in walletdescriptorkey
// records), but the file can come from anywhere: a descriptor is public only
// when the reader can read it with Core's grammar and finds only public keys
// in it; anything else is private (#1347: K3.1 rounds 8 and 12, Astra rounds
// 9, 13 and 14, GLM round 13). Fail closed.
test("a descriptor is public only in a public form; anything else is private", () => {
  const { descriptorHoldsSecret } = loadCoreWalletUi();
  const xpub = "xpub6CUGRUonZSQ4TWtTMmzXdrXDtypWKiKrhko4egpiMZbpiaQL2jkwSB1icqYh2cfDfVxdx4df189oLKnC5fSwqPfgyP3hooxujYzAu3fDVmz";
  const xprv = "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi";
  const wif = "L1aW4aubDFB7yfras2S1mN3bqg9nwySY8nkoLmJebSLD5BWv3ENZ";
  assert.equal(wif.length, 52);
  assert.equal(descriptorHoldsSecret(`wpkh([d34db33f/84h/0h/0h]${xpub}/0/*)#abcdefgh`), false);
  assert.equal(descriptorHoldsSecret(`pkh(02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5)`), false);
  assert.equal(descriptorHoldsSecret(`wpkh(${xprv}/84h/0h/0h/0/*)`), true);
  assert.equal(descriptorHoldsSecret(`sh(wpkh(${wif}))`), true);
  assert.equal(descriptorHoldsSecret(`pk(5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ)`), true, "an uncompressed-key WIF (51 characters)");
  // Public forms Core writes or imports.
  // A valid tpub (the old fixture failed its own Base58Check checksum, which
  // the reader now requires; K3.1, round 15).
  const tpub = "tpubD6NzVbkrYhZ4XgiXtGrdW5XDAPFCL9h7we1vwNCpn8tGbBcgfVYjXyhWo4E1xkh56hjod1RhGjxbaTLV3X4FyWuejifB9jusQ46QzG87VKp";
  assert.equal(descriptorHoldsSecret(`tr([d34db33f/86h/1h/0h]${tpub}/<0;1>/*)#abcdefgh`), false, "a multipath tpub descriptor");
  assert.equal(descriptorHoldsSecret(`wsh(sortedmulti(2,[d34db33f/48h/0h/0h/2h]${xpub}/0/*,02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5))`), false, "a multisig");
  assert.equal(descriptorHoldsSecret("wsh(and_v(v:pk(02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5),older(144)))"), false, "a miniscript policy");
  assert.equal(descriptorHoldsSecret(`pkh(04${"ab".repeat(64)})`), false, "an uncompressed hex pubkey");
  // Everything else fails closed.
  assert.equal(descriptorHoldsSecret(`wpkh(${"11".repeat(32)})`), true, "a raw 32-byte hex key (K3.1, round 12)");
  assert.equal(descriptorHoldsSecret(`tr(${"11".repeat(32)})`), true, "an x-only key cannot be told from a raw secret");
  assert.equal(descriptorHoldsSecret("wpkh(abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about)"), true, "words");
  assert.equal(descriptorHoldsSecret(`raw(${"11".repeat(32)})`), true, "raw() can hold anything");
  assert.equal(descriptorHoldsSecret("addr(bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq)"), true, "addr() is not a key form");
  assert.equal(descriptorHoldsSecret(`wsh(sha256(${"11".repeat(32)}))`), true, "a hash body is 32 raw bytes");
  assert.equal(descriptorHoldsSecret(`pkh(02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5)#${wif}`), true, "a checksum suffix is 8 characters");
  assert.equal(descriptorHoldsSecret(""), false, "an empty field holds nothing");
  // Each token must sit where the grammar puts it (GLM, round 13).
  const pubkey = "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
  assert.equal(descriptorHoldsSecret("deadbeef/".repeat(7) + "deadbeef"), true, "8-hex chunks are not fingerprints (GLM's repro)");
  assert.equal(descriptorHoldsSecret(`wpkh(${"deadbeef/".repeat(7)}deadbeef)`), true, "a fingerprint sits right after [");
  assert.equal(descriptorHoldsSecret(`wpkh([d34db33f/deadbeef/cafebabe]${xpub}/0/*)`), true, "a second fingerprint in a key origin");
  assert.equal(descriptorHoldsSecret(`wsh(and_v(v,pk(${pubkey})))`), true, "a wrapper sits before :");
  assert.equal(descriptorHoldsSecret(`wpkh(pk,${pubkey})`), true, "a function sits before (");
  assert.equal(descriptorHoldsSecret(`wpkh(${pubkey}/${pubkey})`), true, "a key sits after (, ',', { or ]");
  assert.equal(descriptorHoldsSecret("144"), true, "a number sits inside a function");
  assert.equal(descriptorHoldsSecret("wpkh(00010203/04050607/08090a0b/0c0d0e0f)"), true, "Astra's segmented entropy (round 13)");
  assert.equal(descriptorHoldsSecret("wpkh(00010203/04050607/08090801/02030405)"), true, "digit-only chunks are not a number argument");
  assert.equal(descriptorHoldsSecret(`wpkh([d34db33f/2147483648]${xpub}/0/*)`), true, "a path step Core refuses (2^31)");
  assert.equal(descriptorHoldsSecret(`wpkh([d34db33f/2147483647h]${xpub}/0/*)`), false, "the largest path step");
  assert.equal(descriptorHoldsSecret(`wsh(or_i(0,and_v(v:pk(${pubkey}),after(1234567))))`), false, "number arguments");
  assert.equal(descriptorHoldsSecret(xpub), false, "a bare xpub");
  assert.equal(descriptorHoldsSecret(`${xpub}/0/*`), false, "a bare xpub with a path");
  assert.equal(descriptorHoldsSecret(`wpkh([12345678/84h/0h/0h]${xpub}/0/*)`), false, "an all-digit fingerprint");
  assert.equal(descriptorHoldsSecret(`tr(${xpub}/0/*,{pk(${pubkey}),pk([d34db33f/1]${xpub}/1/*)})`), false, "a script tree");
  assert.equal(descriptorHoldsSecret(`tr(${xpub}/0/*,{pk(${"11".repeat(32)}),pk(${pubkey})})`), true, "an x-only leaf key stays private");
  // Each argument must be the kind Core's function takes (Astra, round 14).
  assert.equal(descriptorHoldsSecret("wpkh(00010203,04050607,08090801,02030405,06070809,01020304,05060708,09010203)"), true, "numbers where wpkh() takes a key (Astra's repro)");
  assert.equal(descriptorHoldsSecret(`multi(1,${pubkey},1234567890)`), true, "a number where multi() takes a key");
  assert.equal(descriptorHoldsSecret(`multi(3,${pubkey},${pubkey})`), true, "a threshold above its count");
  assert.equal(descriptorHoldsSecret(`multi(0,${pubkey})`), true, "a threshold of 0");
  assert.equal(descriptorHoldsSecret(`wsh(and_v(v:pk(${pubkey}),older(2147483648)))`), true, "a lock time Core refuses (2^31)");
  assert.equal(descriptorHoldsSecret(`wsh(and_v(v:pk(${pubkey}),older(0144)))`), true, "a number with a leading zero");
  assert.equal(descriptorHoldsSecret("older(144)"), true, "a miniscript fragment outside wsh() or tr()");
  assert.equal(descriptorHoldsSecret(`wpkh(${pubkey}/0)`), true, "a path after a hex key");
  assert.equal(descriptorHoldsSecret("wpkh(/1/2/3)"), true, "path steps without a key");
  assert.equal(descriptorHoldsSecret(`pkh(${xpub}/<0;1>/<2;3>)`), true, "two multipath steps");
  assert.equal(descriptorHoldsSecret(`wpkh([d34db33f/84H]${xpub}/0/*)`), true, "a step marked H, which Core does not read");
  assert.equal(descriptorHoldsSecret(`wsh(and_v(v:sortedmulti(1,${pubkey}),older(1)))`), true, "sortedmulti() inside a fragment");
  assert.equal(descriptorHoldsSecret(`wpkh(04${"ab".repeat(64)})`), true, "an uncompressed key in segwit");
  assert.equal(descriptorHoldsSecret(`tr(${xpub}/0/*,multi(1,${pubkey}))`), true, "multi() in a tr() leaf");
  assert.equal(descriptorHoldsSecret(`wsh(${`and_v(v:pk(${pubkey}),`.repeat(50)}1${")".repeat(50)})`), false, "nested fragments");
  assert.equal(descriptorHoldsSecret(`wsh(${"and_v(1,".repeat(100000)}1${")".repeat(100000)})`), true, "nesting too deep to read fails closed");
  assert.equal(descriptorHoldsSecret(`pkh(${pubkey})${"00".repeat(32)}`), true, "bytes after the descriptor");
  const ui = read("src/js/core-wallet-ui.js");
  assert.match(ui, /export const descriptorHoldsSecret = \(text\) => !hodlCoreWallet\.descriptorIsPublic\(text, base58checkDecode\);/, "the report uses the reader's rule");
  assert.match(ui, /push\(tHtml\("Descriptor"\), fileValueHtml\(entry\.descriptor, \{[^\n]*isPublic: entry\.shownPublic === true \}\)\);/, "the Descriptor cell is public only when the verification vouched for it");
  assert.match(ui, /const privateHex = \(bytes, label\) => fileValueHtml\(bytesToHex\(bytes\), \{ label, bytes: bytes\.length \}\);/, "an undecoded record's bytes are never public");
  assert.match(ui, /privateHex\(record\.value, tHtml\("Record value \(hex\)"\)\)/);
  assert.match(ui, /privateHex\(record\.key, tHtml\("Record key \(hex\)"\)\)/);
  assert.match(ui, /const fileValueHtml = \(text, \{ label, isPublic = false, bytes \} = \{\}\) => \(isPublic\n\s*\? expandableHtml\(text, \{ label \}\)\n\s*: reveal\.checked\n\s*\? expandableHtml\(text, \{ label, privateValue: true \}\)/, "a value not vouched for is redacted until revealed and a private value when shown");
});

// An outside reference for the rule above: descriptors from Bitcoin Core's
// own tests (src/test/descriptor_tests.cpp, read 2026-11-01). Its public forms
// read as public, its forms with private keys as private, and the forms it
// refuses to parse as private (DeepSeek red team, round 14: the rule's tests
// should not only restate the rule).
test("Bitcoin Core's descriptor test vectors read as Core reads them", () => {
  const { descriptorHoldsSecret } = loadCoreWalletUi();
  const publicForms = [
    "combo([01234567]xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL)",
    "multi(1,03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd,04a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd5b8dec5235a0fa8722476c7709c02559e3aa73aa03918ba2d492eea75abea235)",
    "pkh([deadbeef/1/2'/3/4']03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd)",
    "rawtr([5a61ff8e/86h/1h/0h]xpub6DtZpc9PRL2B6pwoNGysmHAaBofDmWv5S6KQEKKGPKhf5fV62ywDtSziSApYVK3JnYY5KUSgiCwiXW5wtd8z7LNBxT9Mu5sEro8itdGfTeA/1/*)#vwgx7hj9",
    "sh(wpkh(xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8/10/20/30/40/*'))",
    "sh(wsh(thresh(2,ndv:after(1000),a:and_n(multi(1,xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL,xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y/0),n:older(2)))))",
    "tr(xpub6CY33ZvKuS63kwDnpNCCo5YrrgkUXgdUKdCVhd4Dru5gCB3z8wGnqFiUP98Za5pYSYF5KmvBHTY3Ra8FAJGggzBjuHS69WzN8gscPupuZwK/<2;3>,l:pk(xpub6E9a95u27Qqa13XEz62FUgaFMWzHnHrb54dWfMHU7K9A33eDccvUkbu1sHYoByHAgJdR326rWqn9pGZgZHz1afDprW5gGwS4gUX8Ri6aGPZ))",
    "wsh(or_d(pk([2557c640/48h/1h/0h/2h]xpub6ArU6mnJDxmynaVKLV8FiFDaA9bVUw6efLEqt99qGK6B4QVWiNjc21JNFKkXNjgT8NCUmpFpSSBrYFtWEAqGirbqT4J1bRFpWyAnYdzmZUm/<0;1>/*),and_v(v:pkh([00aabb22/48h/1h/0h/2h]xpub6ArU6mnJDxmyogzqia2fdnD3gWHvfDtZAHdmKx4ccJwUBZd3rpgQM9qgmPAn1mqT2yh81uvGGohMkg3fNLoXZzn7sRo4a1X3KnCAVot2yuS/<0;1>/*),older(2))))",
    "wsh(thresh(1,pk(xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL),a:pkh(xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y/0)))",
  ];
  const privateForms = [
    "pkh([deadbeef/1/2'/3/4']L4rK1yDtCWekvXuE6oXD9jCYfFNV2cWRpVuPLBcCU2z8TrisoyY1)",
    "sh(wpkh(xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi/10/20/30/40/*'))",
    "combo(5KYZdUEo39z3FPrtuX2QbbwGnNP5zTd7yyr2SC1j299sBCnWjss)",
  ];
  const unparsable = [
    "pkh([deadbeef]/1/2'/3/4']03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd)",
    "pkh(deadbeef/1/2h/3/4h]03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd)",
    "pkh(xpub661MyMwAqRbcFW31YEwpkMuc5THy2PSt5bDMsktWQcFF8syAmRUapSCGu8ED9W6oDMSgv6Zz8idoc4a6mr8BDzTJY47LJhkJ8UB7WEGuduB/2147483648)",
    "pkh(xpub661MyMwAqRbcFW31YEwpkMuc5THy2PSt5bDMsktWQcFF8syAmRUapSCGu8ED9W6oDMSgv6Zz8idoc4a6mr8BDzTJY47LJhkJ8UB7WEGuduB/<0;1>/<2;3>)",
    "multi(0,03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd,04a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd5b8dec5235a0fa8722476c7709c02559e3aa73aa03918ba2d492eea75abea235)",
    "multi(3,03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd,04a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd5b8dec5235a0fa8722476c7709c02559e3aa73aa03918ba2d492eea75abea235)",
    "multi(a,03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd,04a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd5b8dec5235a0fa8722476c7709c02559e3aa73aa03918ba2d492eea75abea235)",
    "sh(sh(pk(03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd)))",
    "sh(combo(03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd))",
    "sh(tr(03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd))",
    "sh(wpkh(04a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd5b8dec5235a0fa8722476c7709c02559e3aa73aa03918ba2d492eea75abea235))",
    "tr(03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd,multi(1,032707170c71d8f75e4ca4e3fce870b9409dcaf12b051d3bcadff74747fa7619c0))",
    "multi_a(1,03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd)",
    "combo([012345678]xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL)",
  ];
  for (const descriptor of publicForms) assert.equal(descriptorHoldsSecret(descriptor), false, descriptor);
  for (const descriptor of privateForms) assert.equal(descriptorHoldsSecret(descriptor), true, descriptor);
  for (const descriptor of unparsable) assert.equal(descriptorHoldsSecret(descriptor), true, descriptor);
});

// A descriptor that carries a key is private DOM like the key records
// (Astra, round 9): redacted until revealed, hidden again on hodl:conceal,
// and private in the expand window while shown.
test("a key-bearing descriptor is redacted until revealed and concealed again on hodl:conceal", async (t) => {
  const { elements, documentListeners, cleanup } = setupCoreWalletUi();
  t.after(cleanup);
  const xprv = "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi";
  const records = REF_WATCH_ONLY_RECORDS.map(([key, value]) => [key, value]);
  const row = records.find(([key]) => key.startsWith("1077616c6c657464657363726970746f72")); // "walletdescriptor"
  const text = Buffer.from(row[1], "hex").toString("latin1");
  assert.match(text, /tpub[1-9A-HJ-NP-Za-km-z]{107}/);
  const secret = text.replace(/tpub[1-9A-HJ-NP-Za-km-z]{107}/, xprv); // same length: the record's size prefix holds
  row[1] = Buffer.from(secret, "latin1").toString("hex");
  const bytes = dbFromRecords(records);
  const file = elements["core-file"], out = elements["core-out"], reveal = elements["core-reveal"];
  file.files = [{ size: bytes.length, arrayBuffer: async () => bytes.slice().buffer }];
  file.listeners.change();
  await new Promise((resolve) => setTimeout(resolve, 0));
  assert.equal(elements["core-error"].textContent, "", "the crafted file must still load");
  assert.ok(out.innerHTML.includes("[420c9ea3/44h/1h/0h]"), "the report did not render the watch-only descriptors");
  assert.ok(!out.innerHTML.includes(xprv), "a key-bearing descriptor is shown while nothing is revealed");
  reveal.checked = true;
  reveal.listeners.change();
  assert.ok(out.innerHTML.includes(`[private]pkh([420c9ea3/44h/1h/0h]${xprv}`), "a revealed key-bearing descriptor must be a private value");
  documentListeners["hodl:conceal"]();
  assert.equal(reveal.checked, false, "conceal must turn reveal off");
  assert.ok(!out.innerHTML.includes(xprv), "a key-bearing descriptor is shown after conceal");
});

// An undecoded record can hold anything (K3.1, round 9): its value is private
// DOM like the key records, redacted until revealed and hidden again on
// hodl:conceal (Astra, round 10), and a private value in the expand window;
// so are its key bytes (round 11). A type name Bitcoin Core writes is public.
test("an undecoded record's key bytes and value are private DOM; a type name Core writes is public", async (t) => {
  const { elements, documentListeners, cleanup } = setupCoreWalletUi();
  t.after(cleanup);
  const wifHex = Buffer.from("L1aW4aubDFB7yfras2S1mN3bqg9nwySY8nkoLmJebSLD5BWv3ENZ").toString("hex");
  const entropyHex = "000102030405060708090a0b0c0d0e0f"; // short enough to be shown inline, were it shown
  const bytes = dbFromRecords([...REF_WATCH_ONLY_RECORDS, ["027478", wifHex], ["046e616d65", entropyHex]]); // "tx" and "name" records, which the reader does not decode
  const file = elements["core-file"], out = elements["core-out"], reveal = elements["core-reveal"];
  file.files = [{ size: bytes.length, arrayBuffer: async () => bytes.slice().buffer }];
  file.listeners.change();
  await new Promise((resolve) => setTimeout(resolve, 0));
  assert.equal(elements["core-error"].textContent, "", "the file must load");
  assert.ok(!out.innerHTML.includes(wifHex) && !out.innerHTML.includes(entropyHex), "an undecoded value is shown while nothing is revealed");
  // The key bytes can carry anything too (K3.1, round 11): only the decoded
  // type name is public.
  assert.ok(!out.innerHTML.includes("027478") && !out.innerHTML.includes("046e616d65"), "an undecoded record's key bytes are shown while nothing is revealed");
  assert.ok(out.innerHTML.includes(">tx<") && out.innerHTML.includes(">name<"), "a type name Bitcoin Core writes must be shown");
  reveal.checked = true;
  reveal.listeners.change();
  assert.ok(out.innerHTML.includes(`[private]${wifHex}[/private]`), "a revealed record value must be a private value");
  assert.ok(out.innerHTML.includes(`[private]${entropyHex}[/private]`), "a short revealed record value must be a private value too");
  assert.ok(out.innerHTML.includes("[private]027478[/private]"), "a revealed record key must be a private value");
  documentListeners["hodl:conceal"]();
  assert.equal(reveal.checked, false, "conceal must turn reveal off");
  assert.ok(!out.innerHTML.includes(wifHex) && !out.innerHTML.includes(entropyHex) && !out.innerHTML.includes("027478"), "an undecoded value or key is shown after conceal");
});

// A record key can carry key material as well as a value (K3.1, round 11):
// a key that embeds a WIF appears nowhere while nothing is revealed.
test("an undecoded record's key bytes never show while nothing is revealed", async (t) => {
  const { elements, cleanup } = setupCoreWalletUi();
  t.after(cleanup);
  const wif = "L1aW4aubDFB7yfras2S1mN3bqg9nwySY8nkoLmJebSLD5BWv3ENZ";
  const keyHex = "046e6f7465" + Buffer.from(wif).toString("hex");
  const bytes = dbFromRecords([...REF_WATCH_ONLY_RECORDS, [keyHex, "00"]]);
  const file = elements["core-file"], out = elements["core-out"];
  file.files = [{ size: bytes.length, arrayBuffer: async () => bytes.slice().buffer }];
  file.listeners.change();
  await new Promise((resolve) => setTimeout(resolve, 0));
  assert.equal(elements["core-error"].textContent, "", "the file must load");
  assert.equal(elements["core-reveal"].checked, false);
  assert.ok(!out.innerHTML.includes(keyHex) && !out.innerHTML.includes(Buffer.from(wif).toString("hex").slice(0, 32)), "a record key's bytes are shown while nothing is revealed");
});

// A cache parent is public only when the verification recomputed it from the
// descriptor's own public key (GLM, round 11): any other body is unknown
// bytes, private DOM until revealed.
test("a cache parent is public when verified and private DOM otherwise", async (t) => {
  const load = async (records) => {
    const { elements, documentListeners, cleanup } = setupCoreWalletUi();
    t.after(cleanup);
    const bytes = dbFromRecords(records);
    const file = elements["core-file"];
    file.files = [{ size: bytes.length, arrayBuffer: async () => bytes.slice().buffer }];
    file.listeners.change();
    await new Promise((resolve) => setTimeout(resolve, 0));
    assert.equal(elements["core-error"].textContent, "", "the file must load");
    return { elements, documentListeners };
  };
  const cacheRow = (records) => records.find(([key]) => key.startsWith("1577616c6c657464657363726970746f726361636865")); // "walletdescriptorcache"
  const genuine = REF_WATCH_ONLY_RECORDS.map(([key, value]) => [key, value]);
  const genuineBody = bytesToHex(hexToBytes(cacheRow(genuine)[1]).subarray(-74)); // the serialized node is the value's tail
  const shown = await load(genuine);
  assert.ok(shown.elements["core-out"].innerHTML.includes(genuineBody) && !shown.elements["core-out"].innerHTML.includes(`[private]${genuineBody}`), "a verified cache parent is public while nothing is revealed");
  const crafted = REF_WATCH_ONLY_RECORDS.map(([key, value]) => [key, value]);
  const value = hexToBytes(cacheRow(crafted)[1]);
  value[value.length - 1] ^= 0x01; // not the descriptor's parent any more
  cacheRow(crafted)[1] = bytesToHex(value);
  const craftedBody = bytesToHex(value.subarray(-74));
  const hidden = await load(crafted);
  const out = hidden.elements["core-out"], reveal = hidden.elements["core-reveal"];
  assert.ok(!out.innerHTML.includes(craftedBody), "an unverified cache parent is shown while nothing is revealed");
  reveal.checked = true;
  reveal.listeners.change();
  assert.ok(out.innerHTML.includes(`[private]${craftedBody}[/private]`), "a revealed unverified cache parent must be a private value");
  hidden.documentListeners["hodl:conceal"]();
  assert.ok(!out.innerHTML.includes(craftedBody), "an unverified cache parent is shown after conceal");
});

// Shared by the round 13 tests: load a record list into a fresh report.
const loadReport = async (t, records) => {
  const { elements, documentListeners, cleanup } = setupCoreWalletUi();
  t.after(cleanup);
  const bytes = dbFromRecords(records);
  const file = elements["core-file"];
  file.files = [{ size: bytes.length, arrayBuffer: async () => bytes.slice().buffer }];
  file.listeners.change();
  await new Promise((resolve) => setTimeout(resolve, 0));
  assert.equal(elements["core-error"].textContent, "", "the file must load");
  return { out: elements["core-out"], reveal: elements["core-reveal"], conceal: documentListeners["hodl:conceal"] };
};

// A record's type name is whatever the file put in its key: a name Bitcoin
// Core does not write is private, in the table and in the verification lines
// (Kimi and K3.1, round 12).
test("a record type name Core does not write is private, also in the verification lines", async (t) => {
  const wif = "L1aW4aubDFB7yfras2S1mN3bqg9nwySY8nkoLmJebSLD5BWv3ENZ";
  const keyHex = "34" + Buffer.from(wif).toString("hex"); // CompactSize 52: the name is the WIF
  const { out, reveal, conceal } = await loadReport(t, [...REF_WATCH_ONLY_RECORDS, [keyHex, "00"]]);
  assert.ok(!out.innerHTML.includes(wif), "a made-up type name is shown while nothing is revealed");
  reveal.checked = true;
  reveal.listeners.change();
  assert.ok(out.innerHTML.includes(`[private]${wif}[/private]`), "a revealed made-up type name must be a private value");
  conceal();
  assert.ok(!out.innerHTML.includes(wif), "a made-up type name is shown after conceal");
  // An orphaned key record whose name is made up is reported without it.
  const { core } = loadModule();
  const doc = parseRecords([...REF_WATCH_ONLY_RECORDS, [keyHex, "00"]]);
  const record = doc.records.find((candidate) => candidate.name === wif);
  const badCount = (checks) => checks.filter((check) => check.tone === "bad").length;
  const before = badCount(core.verifyWalletDoc(doc, coreDeps));
  record.orphan = true;
  record.error = "unexpected key tail";
  const checks = core.verifyWalletDoc(doc, coreDeps);
  // Copy is not pinned (AGENTS.md; GLM, round 14): the record gets its two
  // lines, and neither names it.
  assert.equal(badCount(checks), before + 2, "the orphaned, undecodable record is reported");
  const lines = checks.map((check) => `${check.label} ${check.detail}`).join("\n");
  assert.ok(!lines.includes(wif), "a verification line names a record by a made-up name");
});

// The pubkey beside a private key record is public once the verification
// derived it from that record's own private key; any other bytes are private
// (Astra, round 12).
test("a key record's pubkey is public only when it matches its private key", async (t) => {
  const genuine = REF_PRIVATE_RECORDS.map(([key, value]) => [key, value]);
  const keyRow = genuine.find(([key]) => key.startsWith("1377616c6c657464657363726970746f726b6579")); // "walletdescriptorkey"
  const genuinePubkey = Buffer.from(keyRow[0], "hex").subarray(-33).toString("hex");
  const shown = await loadReport(t, genuine);
  assert.ok(shown.out.innerHTML.includes(genuinePubkey) && !shown.out.innerHTML.includes(`[private]${genuinePubkey}`), "a verified pubkey is public while nothing is revealed");
  const wif = "Kzyv4uF39d4Jrw2W7UryTHwZr1zQVNk4dAFyqE6BuMrMh1Za7uhp";
  const crafted = REF_PRIVATE_RECORDS.map(([key, value]) => [key, value]);
  const row = crafted.find(([key]) => key.startsWith("1377616c6c657464657363726970746f726b6579"));
  const key = Buffer.from(row[0], "hex");
  row[0] = Buffer.concat([key.subarray(0, 52), Buffer.from([52]), Buffer.from(wif)]).toString("hex"); // Astra's repro
  const { out } = await loadReport(t, crafted);
  assert.ok(!out.innerHTML.includes(Buffer.from(wif).toString("hex")), "unverified pubkey bytes are shown while nothing is revealed");
});

// A descriptor id is 32 bytes from the record key: public once recomputed
// from the descriptor's text, private otherwise.
test("a descriptor id is public only when it is the recomputed DescriptorID", async (t) => {
  const genuine = REF_WATCH_ONLY_RECORDS.map(([key, value]) => [key, value]);
  const row = genuine.find(([key]) => key.startsWith("1077616c6c657464657363726970746f72")); // length 16, "walletdescriptor", then the id
  const genuineId = Buffer.from(row[0], "hex").subarray(-32).toString("hex");
  const shown = await loadReport(t, genuine);
  assert.ok(shown.out.innerHTML.includes(genuineId), "a verified descriptor id is public");
  const secret = "11".repeat(32);
  const crafted = REF_WATCH_ONLY_RECORDS.map(([key, value]) => [key, value]);
  const craftedRow = crafted.find(([key]) => key === row[0]);
  craftedRow[0] = row[0].slice(0, -64) + secret;
  const { out, reveal } = await loadReport(t, crafted);
  assert.ok(!out.innerHTML.includes(secret), "an id that is not the recomputed DescriptorID is shown while nothing is revealed");
  reveal.checked = true;
  reveal.listeners.change();
  assert.ok(out.innerHTML.includes(`[private]${secret}[/private]`), "a revealed unverified id must be a private value");
});

// A descriptor's checksum suffix is eight free characters unless it matches:
// the report shows a descriptor with reveal off only when it does (DeepSeek
// red team, round 13), and the verification lines then name it by place.
test("a descriptor is public only under a checksum that matches", async (t) => {
  const genuine = REF_WATCH_ONLY_RECORDS.map(([key, value]) => [key, value]);
  const row = genuine.find(([key]) => key.startsWith("1077616c6c657464657363726970746f72")); // "walletdescriptor"
  const descriptor = Buffer.from(row[1], "hex").toString("latin1").match(/[a-z]+\([\x21-\x7e]*#[0-9a-z]{8}/)[0];
  const shown = await loadReport(t, genuine);
  assert.ok(shown.out.innerHTML.includes(descriptor) && !shown.out.innerHTML.includes(`[private]${descriptor}`), "a genuine descriptor is public while nothing is revealed");
  const sum = descriptor.slice(-8);
  const craftedDescriptor = descriptor.slice(0, -8) + (sum[0] === "q" ? "p" : "q") + sum.slice(1);
  const crafted = REF_WATCH_ONLY_RECORDS.map(([key, value]) => [key, key === row[0] ? value.replace(Buffer.from(descriptor).toString("hex"), Buffer.from(craftedDescriptor).toString("hex")) : value]);
  assert.notEqual(crafted.find(([key]) => key === row[0])[1], row[1]);
  const { out, reveal, conceal } = await loadReport(t, crafted);
  assert.ok(!out.innerHTML.includes(craftedDescriptor), "a descriptor whose checksum does not match is shown while nothing is revealed");
  reveal.checked = true;
  reveal.listeners.change();
  assert.ok(out.innerHTML.includes(`[private]${craftedDescriptor}[/private]`), "a revealed unverified descriptor must be a private value");
  conceal();
  assert.ok(!out.innerHTML.includes(craftedDescriptor), "an unverified descriptor is shown after conceal");
  const { core } = loadModule();
  const failed = core.verifyWalletDoc(parseRecords(crafted), coreDeps).filter((check) => check.tone === "bad");
  // Copy is not pinned (AGENTS.md; GLM, round 14): one line fails, and it
  // names the descriptor by its place.
  assert.equal(failed.length, 1, "the checksum mismatch is reported");
  const line = `${failed[0].label} ${failed[0].detail}`;
  assert.match(line, /#\d+/, "the failed line names the descriptor by its place");
  assert.ok(!line.includes(craftedDescriptor.slice(0, 21)), "a verification line names an unverified descriptor by its text");
});

// A descriptor Core's grammar does not read is private even under a checksum
// that matches: Astra's round-14 repro, numbers where wpkh() takes a key.
test("a descriptor Core does not read is private under a matching checksum", async (t) => {
  const body = "wpkh(00010203,04050607,08090801,02030405,06070809,01020304,05060708,09010203)";
  const descriptor = Buffer.from(`${body}#${coreDeps.checksum(body)}`);
  const records = REF_WATCH_ONLY_RECORDS.map(([key, value]) => [key, value]);
  const row = records.find(([key]) => key.startsWith("1077616c6c657464657363726970746f72")); // "walletdescriptor"
  const old = Buffer.from(row[1], "hex");
  assert.ok(old[0] < 253 && descriptor.length < 253, "one-byte CompactSize length prefixes");
  row[1] = Buffer.concat([Buffer.from([descriptor.length]), descriptor, old.subarray(1 + old[0])]).toString("hex");
  const { out, reveal, conceal } = await loadReport(t, records);
  assert.equal(reveal.checked, false);
  assert.ok(!out.innerHTML.includes(body), "a descriptor Core does not read is shown while nothing is revealed");
  reveal.checked = true;
  reveal.listeners.change();
  assert.ok(out.innerHTML.includes(`[private]${body}#`), "a revealed unread descriptor must be a private value");
  conceal();
  assert.ok(!out.innerHTML.includes(body), "a descriptor Core does not read is shown after conceal");
});

// A block-locator hash is public when it is a block hash on its face: the
// genesis block, or proof-of-work zeros off regtest.
test("block-locator hashes are public only when they are block hashes on their face", async (t) => {
  const { core } = loadModule();
  const regtestGenesis = "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206";
  assert.equal(core.locatorHashPublic("regtest", regtestGenesis), true);
  assert.equal(core.locatorHashPublic("regtest", "11".repeat(32)), false, "regtest has no proof of work to read");
  assert.equal(core.locatorHashPublic("mainnet", "00000000000000000002a7c4c1e48d76c5a37902165a270156b7a8d72728a054"), true, "a mainnet block");
  assert.equal(core.locatorHashPublic("mainnet", "11".repeat(32)), false, "32 bytes without proof of work");
  assert.equal(core.locatorHashPublic("mainnet", "00000001" + "ff".repeat(28)), false, "above mainnet's proof-of-work limit (Astra, round 13: 20 zero bits passed)");
  assert.equal(core.locatorHashPublic("testnet", "000000000933ea01ad0ee984209779baaec3ced90fa3f408719526f8d77f4943"), true, "testnet's genesis");
  assert.equal(core.locatorHashPublic("signet", "00000377ae" + "00".repeat(27)), true, "signet's limit itself");
  assert.equal(core.locatorHashPublic("signet", "00000377af" + "00".repeat(27)), false, "above signet's limit");
  assert.equal(core.locatorHashPublic("mainnet", "00000000000000000002A7C4C1E48D76C5A37902165A270156B7A8D72728A054"), false, "only lowercase hex, as the reader writes it");
  assert.equal(core.locatorHashPublic(null, regtestGenesis), false, "an unknown network vouches for nothing");
  const secret = "11".repeat(32);
  const locator = (hash) => `00000000${"01"}${Buffer.from(hash, "hex").reverse().toString("hex")}`; // version 0, one hash
  const bestblockKey = "12" + Buffer.from("bestblock_nomerkle").toString("hex");
  assert.ok(REF_WATCH_ONLY_RECORDS.some(([key]) => key === bestblockKey), "the reference wallet has a bestblock_nomerkle record");
  const crafted = REF_WATCH_ONLY_RECORDS.filter(([key]) => key !== bestblockKey).concat([[bestblockKey, locator(secret)]]);
  const { out, reveal } = await loadReport(t, crafted);
  assert.ok(!out.innerHTML.includes(secret), "a locator hash without proof of work is shown while nothing is revealed");
  reveal.checked = true;
  reveal.listeners.change();
  assert.ok(out.innerHTML.includes(`[private]${secret}[/private]`), "a revealed unproven locator must be a private value");
});

// The redacted row counts a descriptor's bytes through a UTF-8 copy; that
// copy is zeroed once counted (K3.1, round 10).
test("counting a redacted descriptor's bytes leaves no unzeroed copy of it", async (t) => {
  const { elements, cleanup } = setupCoreWalletUi();
  t.after(cleanup);
  const xprv = "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi";
  const records = REF_WATCH_ONLY_RECORDS.map(([key, value]) => [key, value]);
  const row = records.find(([key]) => key.startsWith("1077616c6c657464657363726970746f72")); // "walletdescriptor"
  const text = Buffer.from(row[1], "hex").toString("latin1");
  row[1] = Buffer.from(text.replace(/tpub[1-9A-HJ-NP-Za-km-z]{107}/, xprv), "latin1").toString("hex");
  const bytes = dbFromRecords(records);
  // Every UTF-8 encoding made from here on is kept, to check it was zeroed.
  const OriginalTextEncoder = globalThis.TextEncoder;
  const encoded = [];
  globalThis.TextEncoder = class extends OriginalTextEncoder {
    encode(text) { const bytes = super.encode(text); encoded.push(bytes); return bytes; }
  };
  t.after(() => { globalThis.TextEncoder = OriginalTextEncoder; });
  const file = elements["core-file"], out = elements["core-out"];
  file.files = [{ size: bytes.length, arrayBuffer: async () => bytes.slice().buffer }];
  file.listeners.change();
  await new Promise((resolve) => setTimeout(resolve, 0));
  assert.equal(elements["core-error"].textContent, "", "the crafted file must load");
  assert.ok(!out.innerHTML.includes(xprv), "the key-bearing descriptor must be redacted");
  const copies = encoded.filter((array) => array.length >= xprv.length);
  assert.ok(copies.length > 0, "the redacted row counts the descriptor's bytes through a UTF-8 copy");
  for (const copy of copies) assert.ok(copy.every((byte) => byte === 0), "a copy made to count the descriptor's bytes was not zeroed");
});

// The verification lines name each descriptor by its first characters; for
// a key-bearing one (a crafted file) those characters are the key's, and the
// lines show while the descriptor is redacted (Astra, round 11). Such a
// descriptor is named by its place instead; a public one keeps its text.
test("the verification lines never show a key-bearing descriptor's text", async (t) => {
  const { elements, documentListeners, cleanup } = setupCoreWalletUi();
  t.after(cleanup);
  const wif = "L1aW4aubDFB7yfras2S1mN3bqg9nwySY8nkoLmJebSLD5BWv3ENZ";
  const body = `wpkh(${wif})`;
  const descriptor = Buffer.from(`${body}#${coreDeps.checksum(body)}`);
  const records = REF_WATCH_ONLY_RECORDS.map(([key, value]) => [key, value]);
  const row = records.find(([key]) => key.startsWith("1077616c6c657464657363726970746f72")); // "walletdescriptor"
  const old = Buffer.from(row[1], "hex");
  assert.ok(old[0] < 253 && descriptor.length < 253, "one-byte CompactSize length prefixes");
  row[1] = Buffer.concat([Buffer.from([descriptor.length]), descriptor, old.subarray(1 + old[0])]).toString("hex");
  const bytes = dbFromRecords(records);
  const file = elements["core-file"], out = elements["core-out"], reveal = elements["core-reveal"];
  file.files = [{ size: bytes.length, arrayBuffer: async () => bytes.slice().buffer }];
  file.listeners.change();
  await new Promise((resolve) => setTimeout(resolve, 0));
  assert.equal(elements["core-error"].textContent, "", "the crafted file must load");
  assert.equal(reveal.checked, false);
  assert.ok(!out.innerHTML.includes(wif.slice(0, 16)), "a key-bearing descriptor's first characters are shown while nothing is revealed");
  // Copy is not pinned (AGENTS.md; GLM, round 14): every check is listed.
  const listed = out.innerHTML.match(/<li data-tone="/g) ?? [];
  assert.equal(listed.length, loadModule().core.verifyWalletDoc(parseRecords(records), coreDeps).length, "the descriptor's checks are still listed");
  assert.ok(out.innerHTML.includes("pkh([420c9ea3/44h/1h/0h"), "a public descriptor is still named by its text");
  reveal.checked = true;
  reveal.listeners.change();
  assert.ok(out.innerHTML.includes(`[private]${body}#`), "the revealed descriptor is a private value");
  documentListeners["hodl:conceal"]();
  assert.ok(!out.innerHTML.includes(wif.slice(0, 16)), "a key-bearing descriptor's first characters are shown after conceal");
});

// K3.1 (round 15): an "xpub" followed by the right number of Base58
// characters had the shape of an extended public key without being one; two
// WIFs after "xpub" read as public and showed unredacted. An extended key now
// counts as public only when it decodes as one.
test("an xpub-shaped token that does not decode as an extended public key is private", () => {
  const { descriptorHoldsSecret } = loadCoreWalletUi();
  const a = "L1aW4aubDFB7yfras2S1mN3bqg9nwySY8nkoLmJebSLD5BWv3ENZ";
  const b = "Kzyv4uF39d4Jrw2W7UryTHwZr1zQVNk4dAFyqE6BuMrMh1Za7uhp";
  assert.equal(descriptorHoldsSecret(`wpkh(xpub${a}${b})`), true, "K3.1's repro: two WIFs after xpub");
  assert.equal(descriptorHoldsSecret(`xpub${a}${b}`), true, "the bare value too (the Core add field)");
  const xpub = "xpub6CUGRUonZSQ4TWtTMmzXdrXDtypWKiKrhko4egpiMZbpiaQL2jkwSB1icqYh2cfDfVxdx4df189oLKnC5fSwqPfgyP3hooxujYzAu3fDVmz";
  assert.equal(descriptorHoldsSecret(`wpkh(${xpub}/0/*)`), false, "a real xpub stays public");
  const flipped = xpub.slice(0, 60) + (xpub[60] === "a" ? "b" : "a") + xpub.slice(61);
  assert.equal(descriptorHoldsSecret(`wpkh(${flipped}/0/*)`), true, "one changed character fails the checksum");
  const { core } = loadModule();
  assert.equal(core.descriptorIsPublic(`wpkh(${xpub}/0/*)`), false, "without a decoder no extended key is vouched for");
  assert.equal(core.descriptorIsPublic(`wpkh(${xpub}/0/*)`, b58checkDecode), true);
});

// K3.1, GLM (#1347 round 16): rawtr() is a Taproot output key, which Core never
// takes uncompressed; only a top-level or sh() script may hold one.
test("descriptorIsPublic refuses an uncompressed key in rawtr()", () => {
  const { core } = loadModule();
  const uncompressed = "04" + "ab".repeat(64), compressed = "02" + "ab".repeat(32);
  assert.equal(core.descriptorIsPublic(`rawtr(${uncompressed})`), false);
  assert.equal(core.descriptorIsPublic(`rawtr(${compressed})`), true);
  assert.equal(core.descriptorIsPublic(`pk(${uncompressed})`), true);
  assert.equal(core.descriptorIsPublic(`wpkh(${uncompressed})`), false);
});

// K3.1 (round 15): the DescriptorID input (the whole descriptor, which a
// crafted file can make key-bearing) was zeroed only when hashing succeeded.
test("the descriptor id's UTF-8 copy is zeroed even when hashing throws", (t) => {
  const wif = "L1aW4aubDFB7yfras2S1mN3bqg9nwySY8nkoLmJebSLD5BWv3ENZ";
  const body = `wpkh(${wif})`;
  const idText = `${body}#${coreDeps.checksum(body)}`;
  const descriptor = Buffer.from(idText);
  const records = REF_WATCH_ONLY_RECORDS.map(([key, value]) => [key, value]);
  const row = records.find(([key]) => key.startsWith("1077616c6c657464657363726970746f72")); // "walletdescriptor"
  const old = Buffer.from(row[1], "hex");
  assert.ok(old[0] < 253 && descriptor.length < 253, "one-byte CompactSize length prefixes");
  row[1] = Buffer.concat([Buffer.from([descriptor.length]), descriptor, old.subarray(1 + old[0])]).toString("hex");
  const doc = parseHex(records);
  const OriginalTextEncoder = globalThis.TextEncoder;
  const encoded = [];
  globalThis.TextEncoder = class extends OriginalTextEncoder {
    encode(text) { const bytes = super.encode(text); encoded.push({ text, bytes }); return bytes; }
  };
  t.after(() => { globalThis.TextEncoder = OriginalTextEncoder; });
  const failing = { ...coreDeps, sha256: (input) => {
    if (Buffer.from(input).toString("latin1").includes(wif)) throw new Error("hash failure");
    return coreDeps.sha256(input);
  } };
  const { core } = loadModule();
  core.verifyWalletDoc(doc, failing);
  globalThis.TextEncoder = OriginalTextEncoder;
  const copies = encoded.filter((entry) => entry.text === idText);
  assert.ok(copies.length > 0, "the descriptor id is hashed from a UTF-8 copy");
  for (const { bytes } of copies) assert.ok(bytes.every((byte) => byte === 0), "the copy was not zeroed after the hash threw");
});
