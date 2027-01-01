import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createCipheriv, createHash, createHmac, pbkdf2Sync } from "node:crypto";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  NONCE_HISTORY_ENCRYPTED_FORMAT,
  NONCE_HISTORY_ENCRYPTED_MAX_TEXT,
  NONCE_HISTORY_MAX_RECORDS,
  compareNonceHistory,
  decryptNonceHistory,
  encryptNonceHistory,
  isEncryptedNonceHistory,
  mergeNonceHistory,
  nonceHistoryRecord,
  parseNonceHistory,
  schnorrNonceHistoryRecord,
  serializeNonceHistory,
} from "../src/js/nonce-history.js";
import {
  JOURNAL_ITERATIONS,
  deriveJournalKeys,
  deriveNonceHistoryKeys,
  openBytesWithKeys,
  sealBytesWithKeys,
  sealExport,
} from "../src/js/journal.js";
import { loadAppFunctions } from "./app-slice-harness.mjs";

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const read = (path) => readFileSync(join(root, path), "utf8");
const bytes = (hex) => Uint8Array.from(hex.match(/../g) || [], (pair) => parseInt(pair, 16));
const passphrase = "a long unique nonce history passphrase";

function records() {
  return [
    nonceHistoryRecord({ checkedAt: "2026-09-10T20:15:30.000Z", masterFingerprint: "a1b2c3d4", pubkey: bytes(`02${"11".repeat(32)}`), r: bytes("33".repeat(32)), sighash: bytes("44".repeat(32)), valid: true }),
    nonceHistoryRecord({ checkedAt: "2026-09-11T08:00:00.000Z", masterFingerprint: "a1b2c3d4", pubkey: bytes(`03${"22".repeat(32)}`), r: bytes("55".repeat(32)), sighash: bytes("66".repeat(32)), valid: false }),
  ];
}

test("an encrypted nonce history round-trips to the same records", async () => {
  const source = records();
  const text = await encryptNonceHistory(source, passphrase);
  assert.equal(JSON.parse(text).format, NONCE_HISTORY_ENCRYPTED_FORMAT);
  assert.deepEqual(await decryptNonceHistory(text, passphrase), parseNonceHistory(serializeNonceHistory(source)));
});

test("a history at the record cap encrypts to a file the reader accepts (GLM)", async () => {
  const many = Array.from({ length: NONCE_HISTORY_MAX_RECORDS }, (_, i) => {
    const r = new Uint8Array(32), sighash = new Uint8Array(32);
    new DataView(r.buffer).setUint32(0, i + 1);
    new DataView(sighash.buffer).setUint32(4, i + 1);
    return nonceHistoryRecord({ checkedAt: "2026-09-10T20:15:30.000Z", masterFingerprint: "a1b2c3d4", pubkey: bytes(`02${"11".repeat(32)}`), r, sighash, valid: true });
  });
  const text = await encryptNonceHistory(many, passphrase);
  assert.ok(text.length <= NONCE_HISTORY_ENCRYPTED_MAX_TEXT);
  assert.equal(isEncryptedNonceHistory(text), true);
  assert.equal((await decryptNonceHistory(text, passphrase)).length, NONCE_HISTORY_MAX_RECORDS);
});

test("the encrypted file carries no r value, fingerprint or record field name", async () => {
  const source = records();
  const text = await encryptNonceHistory(source, passphrase);
  for (const record of source) {
    assert.equal(text.includes(record.r), false);
    assert.equal(text.includes(record.r.toUpperCase()), false);
    assert.equal(text.includes(record.masterFingerprint), false);
  }
  assert.equal(text.includes("masterFingerprint"), false);
});

test("a wrong passphrase, a flipped ciphertext byte and a bad outer field are refused", async () => {
  const text = await encryptNonceHistory(records(), passphrase);
  await assert.rejects(decryptNonceHistory(text, "another long unique passphrase"), (error) => error.code === "NONCE_HISTORY_WRONG_KEY");
  const parsed = JSON.parse(text);
  const damaged = { ...parsed, ciphertext: (parsed.ciphertext[0] === "0" ? "1" : "0") + parsed.ciphertext.slice(1) };
  await assert.rejects(decryptNonceHistory(JSON.stringify(damaged), passphrase), (error) => error.code === "NONCE_HISTORY_WRONG_KEY");
  for (const bad of [{ version: 2 }, { format: "other" }, { kdf: "scrypt" }, { cipher: "AES-128-GCM" }, { iv: "00" }, { ciphertext: "" }]) {
    await assert.rejects(decryptNonceHistory(JSON.stringify({ ...parsed, ...bad }), passphrase), (error) => error.code === "NONCE_HISTORY_BAD_FILE");
  }
});

test("the nonce history key is separate from the Journal key", async () => {
  const plaintext = serializeNonceHistory(records());
  const nonceKeys = await deriveNonceHistoryKeys(passphrase);
  const journalKeys = await deriveJournalKeys(passphrase);
  const nonce = await sealBytesWithKeys(plaintext, nonceKeys);
  const journal = await sealBytesWithKeys(plaintext, journalKeys);
  assert.notDeepEqual(nonce.ciphertext, journal.ciphertext);
  await assert.rejects(openBytesWithKeys(nonce, journalKeys), (error) => error.code === "NONCE_HISTORY_WRONG_KEY");
});

test("the same records and passphrase give byte-identical text; another passphrase does not", async () => {
  const first = await encryptNonceHistory(records(), passphrase);
  const second = await encryptNonceHistory(records(), passphrase);
  assert.equal(first, second);
  assert.notEqual(first, await encryptNonceHistory(records(), "another long unique passphrase"));
});

test("the nonce history and journal sources call no random-number generator", () => {
  for (const path of ["src/js/nonce-history.js", "src/js/nonce-history-confirm.js", "src/js/journal.js"]) {
    const source = read(path);
    assert.equal(source.includes("getRandomValues"), false, path);
    assert.equal(source.includes("Math.random"), false, path);
  }
});

test("an empty nonce history passphrase is refused", async () => {
  await assert.rejects(deriveNonceHistoryKeys(""), /passphrase/i);
  await assert.rejects(deriveNonceHistoryKeys(null), /passphrase/i);
});

test("an older plain nonce history still parses and is not mistaken for encrypted", () => {
  const text = serializeNonceHistory(records());
  assert.equal(isEncryptedNonceHistory(text), false);
  assert.deepEqual(parseNonceHistory(text), parseNonceHistory(serializeNonceHistory(records())));
});

// The Journal's sealed bytes are a pure function of the password and content:
// PBKDF2-SHA-256 (600,000 rounds) over a salt of SHA-256(prefix + password),
// split into an AES-256-GCM key and an HMAC-SHA-256 key, with the IV taken
// from the HMAC of the plaintext. This reference is written from that
// description with node:crypto, not from journal.js, so it pins the shared
// helper refactor to the same bytes the old sealPlainText produced.
function referenceSeal(plainText, password, iterations, prefix = "entropylab-journal-salt-v1:") {
  const salt = createHash("sha256").update(prefix + password, "utf8").digest();
  const master = pbkdf2Sync(Buffer.from(password, "utf8"), salt, iterations, 64, "sha256");
  const plain = Buffer.from(plainText, "utf8");
  const iv = createHmac("sha256", master.subarray(32)).update(plain).digest().subarray(0, 12);
  const cipher = createCipheriv("aes-256-gcm", master.subarray(0, 32), iv);
  const ciphertext = Buffer.concat([cipher.update(plain), cipher.final(), cipher.getAuthTag()]);
  return { iv: iv.toString("hex"), ciphertext: ciphertext.toString("hex") };
}

test("the Journal seal is unchanged by the shared-helper refactor", async () => {
  const keys = await deriveJournalKeys(passphrase);
  const file = await sealExport("notebook", "hello", keys);
  const expected = referenceSeal(JSON.stringify({ entropylabJournalExport: 1, kind: "notebook", content: "hello" }), passphrase, JOURNAL_ITERATIONS);
  assert.equal(file.iv, expected.iv);
  assert.equal(file.ciphertext, expected.ciphertext);
});

test("the encrypted nonce history matches an independent node:crypto reference (GLM)", async () => {
  // The same construction under the nonce history's own salt prefix, so a
  // silent change to the format's bytes breaks this test, not saved files.
  const source = records();
  const file = JSON.parse(await encryptNonceHistory(source, passphrase));
  const expected = referenceSeal(serializeNonceHistory(source), passphrase, 600000, "entropylab-nonce-history-salt-v1:");
  assert.equal(file.iterations, 600000);
  assert.equal(file.iv, expected.iv);
  assert.equal(file.ciphertext, expected.ciphertext);
});

test("the encrypted file holds exactly its seven outer fields (red team N4)", async () => {
  const file = JSON.parse(await encryptNonceHistory(records(), passphrase));
  assert.deepEqual(Object.keys(file).sort(), ["cipher", "ciphertext", "format", "iterations", "iv", "kdf", "version"]);
});

test("an encrypted file with an extra outer field is refused (GLM)", async () => {
  const file = JSON.parse(await encryptNonceHistory(records(), passphrase));
  await assert.rejects(decryptNonceHistory(JSON.stringify({ ...file, extra: 1 }), passphrase), (error) => error.code === "NONCE_HISTORY_BAD_FILE");
  const { kdf, ...missing } = file;
  await assert.rejects(decryptNonceHistory(JSON.stringify(missing), passphrase), (error) => error.code === "NONCE_HISTORY_BAD_FILE");
});

test("a file that picks its own PBKDF2 cost is refused before any derivation (MiniMax)", async () => {
  const file = JSON.parse(await encryptNonceHistory(records(), passphrase));
  for (const iterations of [10000000, 600001, 599999, 1]) {
    await assert.rejects(decryptNonceHistory(JSON.stringify({ ...file, iterations }), passphrase), (error) => error.code === "NONCE_HISTORY_BAD_FILE");
  }
});

test("an import that finishes after Clear or End Session merges nothing (GLM)", () => {
  const app = read("src/js/app.js");
  const clear = app.slice(app.indexOf("function hodlPsbtClearNonceHistory("), app.indexOf("\n}", app.indexOf("function hodlPsbtClearNonceHistory(")));
  assert.match(clear, /hodlPsbtNonceHistoryGeneration \+= 1;/);
  const start = app.indexOf('historyFile.addEventListener("change"');
  const handler = app.slice(start, app.indexOf('document.getElementById("psbt-nonce-history-download")', start));
  assert.match(handler, /const generation = hodlPsbtNonceHistoryGeneration;\s*\(async/);
  const merges = [...handler.matchAll(/hodlPsbtNonceHistory = mergeNonceHistory\(/g)];
  assert.equal(merges.length, 2);
  for (const merge of merges) {
    assert.match(handler.slice(0, merge.index), /if \(generation !== hodlPsbtNonceHistoryGeneration\) return;\s*$/);
  }
  // No passphrase dialog for a file that finished reading after the wipe (Kimi).
  assert.match(handler, /const text = await chosen\.text\(\);\s*if \(generation !== hodlPsbtNonceHistoryGeneration\) return;/);
  // A download is not saved after a wipe during its dialog or its encryption
  // (GLM, MiniMax): the guard is taken before the dialog opens.
  const downloadStart = app.indexOf('document.getElementById("psbt-nonce-history-download").onclick');
  const download = app.slice(downloadStart, app.indexOf('document.getElementById("psbt-nonce-history-clear")', downloadStart));
  assert.match(download, /if \(generation !== hodlPsbtNonceHistoryGeneration\) return;\s*hodlDownloadBytes\(/);
  assert.ok(download.indexOf("generation = hodlPsbtNonceHistoryGeneration") < download.indexOf("hodlNonceHistoryConfirm().open("), "the guard is taken before the dialog");
  assert.match(download, /if \(passphrase === null \|\| generation !== hodlPsbtNonceHistoryGeneration\) return;/);
  assert.match(download, /\{ count: records\.length \}/);
});

test("End Session empties the nonce history", async () => {
  const stubs = {
    hodlPsbtWipeMem: () => {},
    hodlPsbtRetireAuditUploads: () => {},
    hodlPsbtRetireRbfUploads: () => {},
    hodlNote: () => "",
    hodlClearStationPassphrase: () => {},
    hodlSetPsbtError: () => {},
    hodlSetNonceError: () => {},
    hodlPaintPsbtSession: () => {},
    hodlRefreshStationKeyPickers: () => {},
    hodlSyncPsbtControls: () => {},
    hodlPsbtResetNonceInspection: () => {},
    hodlPsbtSyncNonceHistoryControls: () => {},
    hodlPsbtRenderNonceHistoryComparison: () => {},
  };
  const app = await loadAppFunctions(["hodlEndPsbtSession", "hodlPsbtNonceHistory"], { stubs, settable: ["hodlPsbtNonceHistory"] });
  const previous = globalThis.document;
  globalThis.document = { getElementById: () => null };
  try {
    app.__set.hodlPsbtNonceHistory([{ r: "aa" }, { r: "bb" }]);
    assert.equal(app.hodlPsbtNonceHistory.length, 2);
    app.hodlEndPsbtSession();
    assert.deepEqual(app.hodlPsbtNonceHistory, []);
  } finally {
    globalThis.document = previous;
  }
});

// A field read as hex must be a string: a pattern test coerces an array to its
// text, so ["<64 hex>"] passed and then missed every lookup by r (red-team
// sweep 0eed735, nonce-history #2).
test("a history record whose hex fields are arrays is refused", () => {
  const text = serializeNonceHistory([nonceHistoryRecord({ checkedAt: "2026-09-10T20:15:30.000Z", masterFingerprint: "a1b2c3d4", pubkey: bytes(`02${"11".repeat(32)}`), r: bytes("33".repeat(32)), sighash: bytes("44".repeat(32)), valid: true })]);
  assert.equal(parseNonceHistory(text).length, 1, "the record as written parses");
  for (const field of ["r", "keyTag", "messageTag", "masterFingerprint"]) {
    const file = JSON.parse(text);
    file.records[0][field] = [file.records[0][field]];
    assert.throws(() => parseNonceHistory(JSON.stringify(file)), `${field} as an array`);
  }
});

test("Taproot history v2", async (t) => {
  const { compareNonceHistory, compareSchnorrNonceHistory, schnorrNonceHistoryRecord } = await import("../src/js/nonce-history.js");
  assert.equal(typeof schnorrNonceHistoryRecord, "function", "BIP340 nonce history records are supported");
  assert.equal(typeof compareSchnorrNonceHistory, "function", "BIP340 nonce histories can be compared");

  const checkedAt = "2026-09-10T20:15:30.000Z";
  const pubkey = new Uint8Array(32).fill(0x11);
  const otherPubkey = new Uint8Array(32).fill(0x22);
  const r = new Uint8Array(32).fill(0x33);
  const s = new Uint8Array(32).fill(0x44);
  const otherS = new Uint8Array(32).fill(0x55);
  const context = new Uint8Array(32).fill(0x66);
  const makeSchnorr = (overrides = {}) => schnorrNonceHistoryRecord({ checkedAt, pubkey, r, s, context, valid: true, ...overrides });
  const makeEcdsa = (overrides = {}) => nonceHistoryRecord({
    checkedAt,
    pubkey: bytes(`02${"11".repeat(32)}`),
    r,
    sighash: bytes("77".repeat(32)),
    valid: true,
    ...overrides,
  });
  const keyed = makeSchnorr();
  const prior = makeSchnorr({ s: otherS });
  const ecdsa = makeEcdsa();

  await t.test("BIP340 records and normalization", () => {
    assert.equal(keyed.scheme, "bip340");
    assert.match(keyed.keyTag, /^[0-9a-f]{64}$/);
    assert.equal(keyed.verified, true);
    const keyless = makeSchnorr({ pubkey: null, valid: true });
    assert.equal(keyless.keyTag, null);
    assert.equal(keyless.verified, false);
    assert.throws(() => makeSchnorr({ pubkey: new Uint8Array(33).fill(1) }), /32-byte x-only keys/);

    const bip340 = {
      checkedAt,
      masterFingerprint: null,
      keyTag: "11".repeat(32),
      r: "33".repeat(32),
      sTag: "44".repeat(32),
      messageTag: null,
      verified: true,
      scheme: "bip340",
    };
    const missingSTag = { ...bip340 };
    delete missingSTag.sTag;
    assert.throws(() => serializeNonceHistory([missingSTag]), /s tags/);
    assert.throws(() => serializeNonceHistory([{ ...ecdsa, sTag: bip340.sTag }]), /unsupported fields/);
    assert.throws(() => serializeNonceHistory([{ ...bip340, scheme: "foo" }]), /scheme/);
    assert.throws(() => serializeNonceHistory([{ ...bip340, keyTag: null }]), /cannot be verified/);
    assert.throws(() => serializeNonceHistory([{ ...bip340, r: [bip340.r] }]), /r values/);
  });

  await t.test("Schnorr nonce comparison", () => {
    const same = compareSchnorrNonceHistory([keyed], [prior]);
    assert.equal(same.matches.length, 1);
    assert.equal(same.matches[0].keys, "same");
    assert.equal(same.matches[0].present.sTag, keyed.sTag);
    assert.equal(same.matches[0].prior.sTag, prior.sTag);

    const unknown = compareSchnorrNonceHistory([keyed], [makeSchnorr({ pubkey: null, s: otherS })]);
    assert.equal(unknown.matches.length, 1);
    assert.equal(unknown.matches[0].keys, "unknown");

    const different = compareSchnorrNonceHistory([keyed], [makeSchnorr({ pubkey: otherPubkey, s: otherS })]);
    assert.equal(different.matches.length, 1);
    assert.equal(different.matches[0].keys, "different");

    assert.deepEqual(compareSchnorrNonceHistory([keyed], [makeSchnorr({ pubkey: null })]), { matches: [] });
    assert.deepEqual(compareSchnorrNonceHistory([keyed], [makeSchnorr({ r: new Uint8Array(32).fill(0x88), s: otherS })]), { matches: [] });
    assert.deepEqual(compareSchnorrNonceHistory([ecdsa], [prior]), { matches: [] });
    assert.deepEqual(compareSchnorrNonceHistory([keyed], [ecdsa]), { matches: [] });
  });

  await t.test("the ECDSA comparator ignores BIP340 records", () => {
    const empty = { reused: [], possible: [], crossKey: [] };
    assert.deepEqual(compareNonceHistory([ecdsa], [keyed]), empty);
    assert.deepEqual(compareNonceHistory([keyed], [ecdsa]), empty);
  });

  await t.test("version 1 and version 2 round trips", () => {
    const ecdsaOnly = records();
    const version1Text = serializeNonceHistory(ecdsaOnly);
    const version1 = JSON.parse(version1Text);
    assert.equal(version1.version, 1);
    assert.ok(version1.records.every((record) => !("scheme" in record)));
    assert.deepEqual(parseNonceHistory(version1Text), ecdsaOnly);

    const mixed = [ecdsaOnly[0], keyed];
    const version2Text = serializeNonceHistory(mixed);
    const version2 = JSON.parse(version2Text);
    assert.equal(version2.version, 2);
    assert.deepEqual(version2.records.map((record) => record.scheme), ["ecdsa", "bip340"]);
    assert.deepEqual(parseNonceHistory(version2Text, { allowV2: true }), mixed);

    const handWritten = {
      format: "entropylab-nonce-history",
      version: 1,
      records: [{
        checkedAt,
        masterFingerprint: null,
        keyTag: "aa".repeat(32),
        r: "bb".repeat(32),
        messageTag: null,
        verified: false,
      }],
    };
    const loaded = parseNonceHistory(JSON.stringify(handWritten));
    assert.equal(loaded.length, 1);
    assert.equal(loaded[0].scheme, "ecdsa");
    assert.throws(() => parseNonceHistory(JSON.stringify({ ...handWritten, version: 3 })), /Unsupported nonce history format or version/);
    const withScheme = { ...handWritten.records[0], scheme: "ecdsa" };
    assert.throws(() => parseNonceHistory(JSON.stringify({ ...handWritten, records: [withScheme] })), /scheme/);
  });

  await t.test("the Schnorr candidate-pair limit", () => {
    const sAt = (index) => {
      const value = new Uint8Array(32).fill(0x77);
      value[0] = index % 256;
      value[1] = Math.floor(index / 256);
      return value;
    };
    const present = Array.from({ length: 182 }, (_, index) => makeSchnorr({ s: sAt(index) }));
    const historical = Array.from({ length: 182 }, (_, index) => makeSchnorr({ s: sAt(index + 182) }));
    assert.throws(
      () => compareSchnorrNonceHistory(present, historical),
      /Nonce comparison limit exceeded: too many signatures share the same r value\./,
    );
  });
});

test("version 2 nonce history files load only with the preview option (round 22)", async () => {
  // Rock's reader accepted only version 1 and refused everything else with
  // "Unsupported nonce history format or version."; a release build must
  // keep that rule so a Taproot-only v2 file cannot load and then be
  // reported as a clean ECDSA history that was never compared.
  const tapRecord = {
    checkedAt: "2026-09-10T20:15:30.000Z",
    masterFingerprint: null,
    keyTag: "11".repeat(32),
    r: "33".repeat(32),
    sTag: "44".repeat(32),
    messageTag: null,
    verified: true,
    scheme: "bip340",
  };
  const v2Text = JSON.stringify({ format: "entropylab-nonce-history", version: 2, records: [tapRecord] }) + "\n";
  assert.throws(() => parseNonceHistory(v2Text), /Unsupported nonce history format or version\./);
  assert.deepEqual(parseNonceHistory(v2Text, { allowV2: true }), [tapRecord]);
  // A version 1 file parses either way.
  const v1Text = serializeNonceHistory(records());
  assert.equal(JSON.parse(v1Text).version, 1);
  assert.deepEqual(parseNonceHistory(v1Text), records());
  assert.deepEqual(parseNonceHistory(v1Text, { allowV2: true }), records());
  // An encrypted version 2 file is refused the same way without the option.
  const encrypted = await encryptNonceHistory([tapRecord], passphrase);
  await assert.rejects(decryptNonceHistory(encrypted, passphrase), /Unsupported nonce history format or version\./);
  assert.deepEqual(await decryptNonceHistory(encrypted, passphrase, { allowV2: true }), [tapRecord]);
});

test("compareNonceItems compares each pair once and skips identical signatures", async (t) => {
  const { compareNonceItems, schnorrNonceHistoryRecord } = await import("../src/js/nonce-history.js");
  assert.equal(typeof compareNonceItems, "function", "items can be compared without recording history");
  const checkedAt = "2026-09-10T20:15:30.000Z";
  const context = new Uint8Array(32).fill(0x66);
  const pubkey = bytes(`02${"11".repeat(32)}`);
  const fill = (value) => new Uint8Array(32).fill(value);
  const ecdsa = (r, message) => nonceHistoryRecord({ checkedAt, pubkey, r: fill(r), sighash: fill(message), valid: true });
  const taproot = (r, s, valid = true) => schnorrNonceHistoryRecord({ checkedAt, pubkey: fill(0x11), r: fill(r), s: fill(s), context, valid });

  await t.test("(a) the same ECDSA key and r with different verified messages is reused", () => {
    const result = compareNonceItems([
      { n: 1, records: [ecdsa(0x33, 0x44)] },
      { n: 2, records: [ecdsa(0x33, 0x55)] },
    ]);
    assert.deepEqual(result.ecdsa, [{ a: 1, b: 2, kind: "reused" }]);
    assert.deepEqual(result.taproot, []);
    assert.deepEqual(result.crossScheme, []);
  });

  await t.test("(b) the same ECDSA signature in both items is not reuse", () => {
    const result = compareNonceItems([
      { n: 1, records: [ecdsa(0x33, 0x44)] },
      { n: 2, records: [ecdsa(0x33, 0x44)] },
    ]);
    assert.deepEqual(result.ecdsa, []);
  });

  await t.test("(c) shared Taproot R with a different s is a match, but an identical signature is not", () => {
    const differentS = compareNonceItems([
      { n: 1, records: [taproot(0x33, 0x44)] },
      { n: 2, records: [taproot(0x33, 0x55)] },
    ]);
    assert.deepEqual(differentS.taproot, [{ a: 1, b: 2, verified: true }]);
    const identical = compareNonceItems([
      { n: 1, records: [taproot(0x33, 0x44)] },
      { n: 2, records: [taproot(0x33, 0x44)] },
    ]);
    assert.deepEqual(identical.taproot, []);
    const oneUnverified = compareNonceItems([
      { n: 1, records: [taproot(0x33, 0x44)] },
      { n: 2, records: [taproot(0x33, 0x55, false)] },
    ]);
    assert.deepEqual(oneUnverified.taproot, [{ a: 1, b: 2, verified: false }]);
  });

  await t.test("(d) a cross-scheme match names the item holding the Taproot record", () => {
    const result = compareNonceItems([
      { n: 1, records: [ecdsa(0x33, 0x44)] },
      { n: 2, records: [ecdsa(0x70, 0x71)] },
      { n: 3, records: [taproot(0x33, 0x55)] },
    ]);
    assert.deepEqual(result.crossScheme, [{ taproot: 3, ecdsa: 1, verified: true }]);
  });

  await t.test("(e) only the pairs that actually share a nonce are returned", () => {
    const result = compareNonceItems([
      { n: 1, records: [ecdsa(0x33, 0x11)] },
      { n: 2, records: [ecdsa(0x33, 0x22), ecdsa(0x55, 0x33)] },
      { n: 3, records: [ecdsa(0x55, 0x44)] },
    ]);
    assert.deepEqual(result.ecdsa, [
      { a: 1, b: 2, kind: "reused" },
      { a: 2, b: 3, kind: "reused" },
    ]);
  });

  await t.test("(f) more than 20 items is refused", () => {
    const items = Array.from({ length: 21 }, (_, index) => ({ n: index + 1, records: [] }));
    assert.throws(() => compareNonceItems(items), /20/);
  });

  await t.test("(g) cross-scheme matches in both directions name both Taproot holders", () => {
    const result = compareNonceItems([
      { n: 1, records: [ecdsa(0x33, 0x44), taproot(0x55, 0x66)] },
      { n: 2, records: [ecdsa(0x55, 0x77), taproot(0x33, 0x88)] },
    ]);
    assert.deepEqual(result.crossScheme, [
      { taproot: 1, ecdsa: 2, verified: true },
      { taproot: 2, ecdsa: 1, verified: true },
    ]);
  });

  await t.test("(h) cross-scheme verification is computed for each direction", () => {
    const result = compareNonceItems([
      { n: 1, records: [ecdsa(0x33, 0x44), taproot(0x55, 0x66, false)] },
      { n: 2, records: [ecdsa(0x55, 0x77), taproot(0x33, 0x88, true)] },
    ]);
    assert.deepEqual(result.crossScheme, [
      { taproot: 1, ecdsa: 2, verified: false },
      { taproot: 2, ecdsa: 1, verified: true },
    ]);
  });
});

{
  const T = "2026-01-02T03:04:05.000Z", T2 = "2026-02-02T03:04:05.000Z";
  const fill = (n, len) => new Uint8Array(len).fill(n);
  const pk = (n) => { const b = fill(n, 33); b[0] = 2; return b; };
  const ecdsa = (k, r, m, valid = true, extra = {}) => nonceHistoryRecord({ checkedAt: T, pubkey: pk(k), r: fill(r, 32), sighash: fill(m, 32), valid, ...extra });
  const tap = (k, r, s, c = 9, valid = true, extra = {}) => schnorrNonceHistoryRecord({ checkedAt: T, pubkey: k === null ? null : fill(k, 32), r: fill(r, 32), s: fill(s, 32), context: fill(c, 4), valid, ...extra });
  const emptyComparison = () => ({ reused: [], possible: [], crossKey: [] });

  test("ECDSA history identity includes the key, r and message", () => {
    assert.equal(mergeNonceHistory([ecdsa(1, 1, 1)], [ecdsa(1, 1, 1)]).length, 1);
    assert.equal(mergeNonceHistory([ecdsa(1, 1, 1), ecdsa(2, 1, 1)]).length, 2);
    assert.equal(mergeNonceHistory([ecdsa(1, 1, 1), ecdsa(1, 2, 1)]).length, 2);
    assert.equal(mergeNonceHistory([ecdsa(1, 1, 1), ecdsa(1, 1, 2)]).length, 2);
  });

  test("Taproot history identity includes the scheme, key, r and s but not the context", () => {
    assert.equal(mergeNonceHistory([tap(1, 1, 1), tap(1, 1, 1)]).length, 1);
    assert.equal(mergeNonceHistory([tap(1, 1, 1), tap(2, 1, 1)]).length, 2);
    assert.equal(mergeNonceHistory([tap(1, 1, 1), tap(1, 2, 1)]).length, 2);
    assert.equal(mergeNonceHistory([tap(1, 1, 1), tap(1, 1, 2)]).length, 2);
    assert.equal(mergeNonceHistory([tap(1, 1, 1, 9), tap(1, 1, 1, 8)]).length, 1);
    assert.equal(mergeNonceHistory([tap(null, 1, 1), tap(null, 1, 1)]).length, 1);
    assert.equal(mergeNonceHistory([tap(null, 1, 1), tap(1, 1, 1)]).length, 2);
    assert.equal(mergeNonceHistory([ecdsa(1, 1, 1), tap(1, 1, 1)]).length, 2);
  });

  test("ECDSA comparison searches all earlier records under one r", () => {
    {
      const present = ecdsa(1, 7, 2);
      const sameKey = ecdsa(1, 7, 1);
      const otherKey = ecdsa(2, 7, 3);
      assert.deepEqual(compareNonceHistory([present], [sameKey, otherKey]), {
        reused: [[present, sameKey]],
        possible: [],
        crossKey: [[present, otherKey]],
      });
    }
    {
      const present = ecdsa(1, 7, 2);
      const first = ecdsa(1, 7, 1);
      const sameMessage = ecdsa(1, 7, 2);
      assert.deepEqual(compareNonceHistory([present], [first, sameMessage]), {
        reused: [[present, first]],
        possible: [],
        crossKey: [],
      });
    }
  });

  test("ECDSA comparison names the exact pairs and avoids non-findings", () => {
    {
      const present = ecdsa(1, 7, 2);
      const first = ecdsa(2, 7, 3);
      const second = ecdsa(2, 7, 4);
      assert.deepEqual(compareNonceHistory([present], [first, second]), {
        reused: [],
        possible: [],
        crossKey: [[present, first]],
      });
    }

    assert.deepEqual(
      compareNonceHistory([ecdsa(1, 7, 2)], [ecdsa(1, 7, 2)]),
      emptyComparison(),
    );

    {
      const present = ecdsa(1, 7, 2);
      const prior = ecdsa(1, 7, 1, false);
      assert.deepEqual(compareNonceHistory([present], [prior]), {
        reused: [],
        possible: [[present, prior]],
        crossKey: [],
      });
    }
    {
      const present = ecdsa(1, 7, 2, false);
      const prior = ecdsa(1, 7, 1);
      assert.deepEqual(compareNonceHistory([present], [prior]), {
        reused: [],
        possible: [[present, prior]],
        crossKey: [],
      });
    }

    assert.deepEqual(
      compareNonceHistory([ecdsa(1, 8, 2)], [ecdsa(1, 7, 1)]),
      emptyComparison(),
    );
    assert.deepEqual(
      compareNonceHistory([tap(1, 7, 2)], [tap(1, 7, 1)]),
      emptyComparison(),
    );
  });

  test("merging a repeated record preserves verification", () => {
    const verified = ecdsa(1, 1, 1, true);
    const unverified = ecdsa(1, 1, 1, false, { checkedAt: T2 });
    for (const merged of [
      mergeNonceHistory([verified], [unverified]),
      mergeNonceHistory([unverified], [verified]),
    ]) {
      assert.equal(merged.length, 1);
      assert.equal(merged[0].verified, true);
    }

    const merged = mergeNonceHistory(
      [ecdsa(1, 1, 1, false)],
      [ecdsa(1, 1, 1, false, { checkedAt: T2 })],
    );
    assert.equal(merged.length, 1);
    assert.equal(merged[0].verified, false);
  });

  const tag = (label, bytes) => createHash("sha256").update(Buffer.concat([Buffer.from("EntropyLab nonce history " + label + " v1\0", "utf8"), Buffer.from(bytes)])).digest("hex");

  test("merging a repeated record keeps the earliest date and reconciles fingerprints", () => {
    const d = (checkedAt) => ecdsa(1, 1, 1, true, { checkedAt });
    for (const group of [
      [d(T), d(T2)],
      [d(T2), d(T)],
    ]) {
      const merged = mergeNonceHistory(group);
      assert.equal(merged.length, 1);
      assert.equal(merged[0].checkedAt, T);
    }

    const f = (masterFingerprint) => ecdsa(1, 1, 1, true, { masterFingerprint });
    for (const [first, second, expected] of [
      [null, "aabbccdd", "aabbccdd"],
      ["aabbccdd", null, "aabbccdd"],
      ["aabbccdd", "aabbccdd", "aabbccdd"],
      ["aabbccdd", "11223344", null],
      [null, null, null],
    ]) {
      const merged = mergeNonceHistory([f(first), f(second)]);
      assert.equal(merged.length, 1);
      assert.equal(merged[0].masterFingerprint, expected);
    }
  });

  test("merging enforces the 10,000-record cap across all groups", () => {
    const raw = (i) => ({
      checkedAt: T,
      masterFingerprint: null,
      keyTag: "11".repeat(32),
      r: i.toString(16).padStart(64, "0"),
      messageTag: "22".repeat(32),
      verified: false,
    });
    const many = (n) => Array.from({ length: n }, (_, i) => raw(i));

    assert.equal(mergeNonceHistory(many(10000)).length, 10000);
    assert.throws(() => mergeNonceHistory(many(10001)), Error);
    assert.equal(mergeNonceHistory(many(10000), [raw(0)]).length, 10000);
    assert.throws(() => mergeNonceHistory(many(10000), [raw(10000)]), Error);
    assert.throws(() => mergeNonceHistory({ 0: raw(0), length: 1 }), Error);
    assert.deepEqual(mergeNonceHistory(), []);
  });

  test("nonce history records use the specified tagged SHA-256 identities", () => {
    const e = ecdsa(1, 5, 6);
    assert.equal(e.keyTag, tag("key", pk(1)));
    assert.equal(e.messageTag, tag("message", fill(6, 32)));
    assert.equal(e.r, "05".repeat(32));
    assert.equal(e.scheme, "ecdsa");
    assert.equal(Object.prototype.hasOwnProperty.call(e, "sTag"), false);

    const c = nonceHistoryRecord({ checkedAt: T, pubkey: pk(1), r: fill(5, 32), context: fill(9, 4), valid: true });
    assert.equal(c.messageTag, tag("context", fill(9, 4)));
    assert.equal(c.verified, false);

    const t = tap(3, 5, 6, 9);
    assert.equal(t.keyTag, tag("xonly key", fill(3, 32)));
    assert.equal(t.sTag, tag("schnorr s", fill(6, 32)));
    assert.equal(t.messageTag, tag("context", fill(9, 4)));
    assert.equal(t.scheme, "bip340");
    assert.equal(t.verified, true);
  });

  test("ECDSA nonce history records check input sizes and types", () => {
    const base = () => ({ checkedAt: T, pubkey: pk(1), r: fill(5, 32), sighash: fill(6, 32), valid: true });
    const key = (prefix, length = 33) => {
      const value = fill(1, length);
      value[0] = prefix;
      return value;
    };

    assert.equal(nonceHistoryRecord(base()).verified, true);
    for (const extra of [
      { pubkey: key(2, 32) },
      { pubkey: key(2, 34) },
      { pubkey: key(4) },
      { pubkey: Array.from(pk(1)) },
      { r: fill(5, 31) },
      { r: fill(5, 33) },
      { r: Array.from(fill(5, 32)) },
      { sighash: fill(6, 31) },
      { sighash: fill(6, 33) },
      { sighash: new Uint8Array() },
    ]) {
      assert.throws(() => nonceHistoryRecord({ ...base(), ...extra }), Error);
    }

    for (const sighash of [
      Array.from(fill(6, 32)),
      "06".repeat(32),
      6,
      false,
      new ArrayBuffer(32),
    ]) {
      assert.throws(
        () => nonceHistoryRecord({ ...base(), sighash, context: fill(9, 4) }),
        new Error("Nonce history message digests must be 32 bytes."),
      );
    }

    const emptyContext = base();
    delete emptyContext.sighash;
    emptyContext.context = new Uint8Array();
    assert.throws(() => nonceHistoryRecord(emptyContext), Error);
    assert.throws(() => nonceHistoryRecord(), Error);

    assert.equal(nonceHistoryRecord({ ...base(), pubkey: key(3) }).verified, true);

    const noSighash = base();
    delete noSighash.sighash;
    for (const input of [
      { ...base(), sighash: new Uint8Array(), context: fill(9, 4) },
      { ...noSighash, context: fill(9, 4) },
      { ...base(), sighash: null, context: fill(9, 4) },
      { ...base(), sighash: undefined, context: fill(9, 4) },
    ]) {
      const record = nonceHistoryRecord(input);
      assert.equal(record.messageTag, tag("context", fill(9, 4)));
      assert.equal(record.verified, false);
    }

    for (const valid of ["yes", 1, false]) {
      assert.equal(nonceHistoryRecord({ ...base(), valid }).verified, false);
    }
  });

  test("BIP340 nonce history records check input sizes and types", () => {
    const base = () => ({ checkedAt: T, pubkey: fill(3, 32), r: fill(5, 32), s: fill(6, 32), context: fill(9, 4), valid: true });
    const start = schnorrNonceHistoryRecord(base());
    assert.equal(start.verified, true);
    assert.match(start.keyTag, /^[0-9a-f]{64}$/);

    for (const extra of [
      { pubkey: fill(3, 33) },
      { pubkey: fill(3, 31) },
      { pubkey: Array.from(fill(3, 32)) },
      { r: fill(5, 31) },
      { r: Array.from(fill(5, 32)) },
      { s: fill(6, 31) },
      { s: fill(6, 33) },
      { s: Array.from(fill(6, 32)) },
      { context: new Uint8Array() },
      { context: Array.from(fill(9, 4)) },
    ]) {
      assert.throws(() => schnorrNonceHistoryRecord({ ...base(), ...extra }), Error);
    }

    const missingContext = base();
    delete missingContext.context;
    assert.throws(() => schnorrNonceHistoryRecord(missingContext), Error);
    assert.throws(() => schnorrNonceHistoryRecord(), Error);

    for (const pubkey of [null, undefined, new Uint8Array()]) {
      const record = schnorrNonceHistoryRecord({ ...base(), pubkey });
      assert.equal(record.keyTag, null);
      assert.equal(record.verified, false);
    }
    assert.equal(schnorrNonceHistoryRecord({ ...base(), valid: "yes" }).verified, false);
  });
}
