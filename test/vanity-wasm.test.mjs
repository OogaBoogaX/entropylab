// Tests for the vanity grinder: the WASM module (src/js/vanity-wasm-b64.js,
// built from vanity-wasm/), the pool helpers (src/js/vanity.js), and the
// shipped worker source (src/js/vanity-worker.js) executed under
// node:worker_threads. Run with `npm test` (part of the default and CI
// suites).
//
// Assurance comes from independent re-derivation: every candidate is
// recomputed from the same words, passphrase, and path with @scure/bip39,
// @scure/bip32, and @scure/btc-signer and matched against the record the WASM
// produced, so the counter → passphrase (or account index) → seed → path →
// address chain is checked at each hop. Nothing here is secret; the mnemonic
// is the BIP39 test vector and the counters are fixed test inputs.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { Worker } from "node:worker_threads";
import vm from "node:vm";
import { mnemonicToSeedSync } from "@scure/bip39";
import { mnemonicToEntropy, bip39English } from "../src/js/bip39.js";
import { HDKey } from "@scure/bip32";
import { bech32m } from "@scure/base";
import { NETWORK, p2pkh, p2sh, p2tr, p2wpkh } from "@scure/btc-signer";
import { VANITY_WASM_B64 } from "../src/js/vanity-wasm-b64.js";
import { VANITY_WORKER_SOURCE } from "../src/js/vanity-worker.js";
import { loadAppFunctions } from "./app-slice-harness.mjs";
import { collectSources } from "../scripts/i18n-sources.mjs";
import {
  VANITY_ALPHABET,
  VANITY_BENCHMARK_SAMPLES,
  VANITY_HARDENED,
  VANITY_MAX_INDEX,
  VANITY_MAX_MNEMONIC_LEN,
  VANITY_MAX_SALT_LEN,
  VANITY_METHODS,
  VANITY_SCRIPTS,
  VanityGrinder,
  estimateVanityWork,
  validateVanityIndexRange,
  validateVanityMnemonic,
  validateVanityPassphrase,
  validateVanityPrefix,
  validateVanityRange,
  vanityBenchmark,
  vanityAddressFromRecord,
  vanityBuckets,
  vanityPathIndexes,
  vanityPathString,
} from "../src/js/vanity.js";

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const H = VANITY_HARDENED;
const MNEMONIC = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const PASSPHRASE = "TREZOR";
const encoder = new TextEncoder();

// Independent derivation: the BIP39 seed and BIP32 path via scure, the
// address encoders via @scure/btc-signer (or bech32m for Silent Payments).
const masterFor = (passphrase) => HDKey.fromMasterSeed(mnemonicToSeedSync(MNEMONIC, passphrase));
const addressFor = (node, script) => {
  const pubkey = node.publicKey;
  if (script === "p2sh-p2wpkh") return p2sh(p2wpkh(pubkey, NETWORK), NETWORK).address;
  if (script === "p2wpkh") return p2wpkh(pubkey, NETWORK).address;
  if (script === "p2tr") return p2tr(pubkey.slice(1), undefined, NETWORK).address;
  return p2pkh(pubkey, NETWORK).address;
};
// BIP-352: scan m/352'/0'/account'/1'/0, spend m/352'/0'/account'/0'/0.
const silentPaymentFor = (master, account) => {
  const payload = new Uint8Array(66);
  payload.set(master.derive(`m/352'/0'/${account}'/1'/0`).publicKey, 0);
  payload.set(master.derive(`m/352'/0'/${account}'/0'/0`).publicKey, 33);
  return bech32m.encode("sp", [0, ...bech32m.toWords(payload)], 1023);
};
const expectedAddress = (passphrase, script, path = "m/84'/0'/0'/0/0") => {
  const master = masterFor(passphrase);
  return script === "sp" ? silentPaymentFor(master, 0) : addressFor(master.derive(path), script);
};
const nodeBytes = (node) => {
  const bytes = new Uint8Array(64);
  bytes.set(node.privateKey, 0);
  bytes.set(node.chainCode, 32);
  return bytes;
};

// ── Direct WASM bindings ────────────────────────────────────────────────────

const wasmBytes = (() => {
  const binary = atob(VANITY_WASM_B64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
})();
const wasm = new WebAssembly.Instance(new WebAssembly.Module(wasmBytes), {}).exports;
const heap = () => new Uint8Array(wasm.memory.buffer);
const RECORD_LEN = 106;
const NO_SLOT = 0xffffffff;

// Runs one vanity_grind call and decodes the out buffer into records.
// Defaults describe a passphrase grind over the test mnemonic at
// m/84'/0'/0'/0/0.
const grind = ({ mode = 0, key = encoder.encode(MNEMONIC), salt = encoder.encode(PASSPHRASE), path = [84 + H, H, H, 0, 0], counterSlot = NO_SLOT, prefix, passLen = mode === 0 ? 1 : 0, start = 0n, count, script = "p2wpkh", recordCap = 1 << 12, outCap = null }) => {
  const prefixBytes = encoder.encode(prefix);
  const prefixPtr = wasm.vanity_alloc(Math.max(1, prefixBytes.length));
  heap().set(prefixBytes, prefixPtr);
  const keyPtr = wasm.vanity_alloc(Math.max(1, key.length));
  heap().set(key, keyPtr);
  const saltPtr = wasm.vanity_alloc(Math.max(1, salt.length));
  heap().set(salt, saltPtr);
  const pathPtr = wasm.vanity_alloc(Math.max(4, path.length * 4));
  const pathView = new DataView(wasm.memory.buffer, pathPtr, Math.max(4, path.length * 4));
  path.forEach((value, i) => pathView.setUint32(i * 4, value >>> 0, true));
  const cap = outCap ?? 12 + RECORD_LEN * recordCap;
  const outPtr = wasm.vanity_alloc(cap);
  try {
    const status = wasm.vanity_grind(mode, keyPtr, key.length, saltPtr, salt.length, pathPtr, path.length, counterSlot, prefixPtr, prefixBytes.length, passLen, BigInt(start), BigInt(count), outPtr, cap, VANITY_SCRIPTS[script].code);
    // On invalid arguments (-1) the WASM writes nothing to the out buffer, so
    // there is no header to decode.
    if (status === -1) return { status, processed: 0n, matches: 0, records: [] };
    const header = new DataView(wasm.memory.buffer, outPtr, 12);
    const processed = header.getBigUint64(0, true);
    const matches = header.getUint32(8, true);
    const records = [];
    for (let i = 0; i < matches; i++) {
      const at = outPtr + 12 + i * RECORD_LEN;
      records.push({
        counter: new DataView(wasm.memory.buffer, at, 8).getBigUint64(0, true),
        passphrase: new TextDecoder().decode(heap().slice(at + 8, at + 8 + passLen)),
        payload: heap().slice(at + 40, at + 106),
      });
    }
    return { status, processed, matches, records };
  } finally {
    wasm.vanity_free(prefixPtr, Math.max(1, prefixBytes.length));
    wasm.vanity_free(keyPtr, Math.max(1, key.length));
    wasm.vanity_free(saltPtr, Math.max(1, salt.length));
    wasm.vanity_free(pathPtr, Math.max(4, path.length * 4));
    wasm.vanity_free(outPtr, cap);
  }
};

test("vanity_free zeroes and vanity_alloc zero-fills; the grind leaves no seed or mnemonic behind (issues #327, #356)", () => {
  // Allocator hygiene: freed buffers are wiped and fresh ones start at zero.
  const ptr = wasm.vanity_alloc(64);
  heap().fill(0x5a, ptr, ptr + 64);
  wasm.vanity_free(ptr, 64);
  assert.deepEqual([...heap().slice(ptr, ptr + 64)], new Array(64).fill(0), "freed buffer was not wiped");
  const fresh = wasm.vanity_alloc(64);
  assert.deepEqual([...heap().slice(fresh, fresh + 64)], new Array(64).fill(0), "fresh buffer was not zero-filled");
  wasm.vanity_free(fresh, 64);
  // A passphrase grind over the whole 1-character odometer (prefix "b" matches
  // every bc1q address): the candidate seeds and the mnemonic are working
  // secrets of the loop and must not survive it.
  const run = grind({ prefix: "b", count: 62n, passLen: 1 });
  assert.equal(run.processed, 62n);
  const memory = () => Buffer.from(heap().buffer);
  for (const candidate of ["a", "9", "z"]) {
    const seed = Buffer.from(mnemonicToSeedSync(MNEMONIC, PASSPHRASE + candidate));
    assert.equal(memory().indexOf(seed), -1, `the candidate seed for ${JSON.stringify(candidate)} survived the grind`);
  }
  const mnemonicBytes = Buffer.from(new TextEncoder().encode(MNEMONIC));
  assert.equal(memory().indexOf(mnemonicBytes), -1, "the mnemonic survived the grind (freed key buffer was not wiped)");
});

test("grind wipes the actual final child and fixed parent, not copies (#423, #425)", () => {
  const parent = masterFor(PASSPHRASE);
  const path = [84 + H, H, H, 0, 0];
  const assertGone = (node, label) => {
    const memory = Buffer.from(heap().buffer);
    // Check the complete retained Node and both components independently.
    assert.equal(memory.indexOf(Buffer.from(nodeBytes(node))), -1, label + " node survived");
    assert.equal(memory.indexOf(Buffer.from(node.privateKey)), -1, label + " private key survived");
    assert.equal(memory.indexOf(Buffer.from(node.chainCode)), -1, label + " chain code survived");
  };
  grind({ prefix: "b", count: 1n, path });
  assertGone(masterFor(PASSPHRASE + "a").derive("m/84'/0'/0'/0/0"), "passphrase final child");
  grind({ mode: 1, key: nodeBytes(parent), salt: new Uint8Array(), prefix: "b",
    path, counterSlot: 2, count: 1n });
  assertGone(parent, "fixed parent");
  assertGone(parent.derive("m/84'/0'/0'/0/0"), "derivation final child");
  for (const recordCap of [0, 1]) {
    grind({ mode: 1, key: nodeBytes(parent), salt: new Uint8Array(), prefix: "sp",
      path: [352 + H, H, H], counterSlot: 2, count: 1n, script: "sp", recordCap });
    assertGone(parent, "SP fixed parent");
    assertGone(parent.derive("m/352'/0'/0'"), "SP account");
    assertGone(parent.derive("m/352'/0'/0'/1'/0"), "SP scan");
    assertGone(parent.derive("m/352'/0'/0'/0'/0"), "SP spend");
  }
});

test("pool resume stops at the first gap, regardless of later completed work", () => {
  for (const amounts of [[2n, 8n], [5n, 10n], [10n, 3n], [10n, 10n], [0n, 0n]]) {
    const workers = [];
    let result;
    const grinder = new VanityGrinder({ onDone: value => { result = value; } }, () => {
      const worker = { postMessage() {}, terminate() {} };
      workers.push(worker);
      return { worker };
    });
    grinder.start({ method: "passphrase", script: "p2wpkh", prefix: "bc1q",
      start: 40n, count: 20n, workers: 2, passLen: 2, mnemonic: MNEMONIC,
      passphrase: PASSPHRASE, path: [84 + H, H, H, 0, 0] });
    // Reverse completion order: the last report must not hide an earlier stop.
    workers[1].onmessage({ data: { type: "done", done: amounts[1], stopped: amounts[1] < 10n } });
    workers[0].onmessage({ data: { type: "done", done: amounts[0], stopped: amounts[0] < 10n } });
    assert.equal(result.done, amounts[0] + amounts[1]);
    assert.equal(result.nextStart, amounts[0] < 10n ? 40n + amounts[0] : 50n + amounts[1]);
    assert.equal(result.stopped, amounts.some(amount => amount < 10n));
  }
});

test("committed vanity WASM artifact is intact (sha256 in module header matches payload)", () => {
  const source = readFileSync(join(root, "src/js/vanity-wasm-b64.js"), "utf8");
  const declared = source.match(/wasm sha256: ([0-9a-f]{64})/);
  assert.ok(declared, "module header carries the wasm sha256");
  const b64 = source.match(/export const VANITY_WASM_B64 =\s*"([A-Za-z0-9+/=]+)";/);
  assert.ok(b64, "module exports the base64 payload");
  const actual = createHash("sha256").update(Buffer.from(b64[1], "base64")).digest("hex");
  assert.equal(actual, declared[1]);
});

test("committed vanity WASM carries no build-host paths (remapped at build time)", () => {
  const payload = Buffer.from(VANITY_WASM_B64, "base64").toString("latin1");
  for (const banned of ["/home/", "/Users/", ".cargo/", ".rustup/"]) {
    assert.equal(payload.includes(banned), false, `build fingerprints the build host: ${banned}`);
  }
});

test("passphrase grind: counter → odometer → BIP39 passphrase → path address, for every address type", () => {
  // Counter 0 is "a", counter 61 is "9", counter 1000 (2 characters) is "qi".
  const vectors = [
    { counter: 0n, passLen: 1, odometer: "a" },
    { counter: 61n, passLen: 1, odometer: "9" },
    { counter: 1000n, passLen: 2, odometer: "qi" },
  ];
  for (const script of Object.keys(VANITY_SCRIPTS)) {
    const meta = VANITY_SCRIPTS[script];
    // Silent Payments take the account path; the engine appends scan/spend.
    const path = script === "sp" ? [352 + H, H, H] : [84 + H, H, H, 0, 0];
    for (const vector of vectors) {
      const expected = expectedAddress(PASSPHRASE + vector.odometer, script);
      const run = grind({ path, prefix: expected.slice(0, meta.prefix.length + 1), passLen: vector.passLen, start: vector.counter, count: 1n, script });
      assert.equal(run.status, 0, `${script} counter ${vector.counter}`);
      assert.equal(run.processed, 1n);
      assert.equal(run.matches, 1, `${script} counter ${vector.counter} matches its own prefix`);
      const record = run.records[0];
      assert.equal(record.counter, vector.counter);
      assert.equal(record.passphrase, vector.odometer);
      assert.equal(vanityAddressFromRecord(record, script), expected, `${script} ${vector.odometer}`);
    }
  }
});

test("the full 1-character space grinds in odometer order over a-zA-Z0-9", () => {
  // Prefix "1" matches every mainnet P2PKH address, so all 62 come back.
  const run = grind({ prefix: "1", passLen: 1, count: 62n, script: "p2pkh" });
  assert.equal(run.status, 0);
  assert.equal(run.processed, 62n);
  assert.equal(run.matches, 62);
  for (let i = 0; i < 62; i++) {
    assert.equal(run.records[i].counter, BigInt(i));
    assert.equal(run.records[i].passphrase, VANITY_ALPHABET[i], `counter ${i} is alphabet[${i}]`);
    assert.equal(vanityAddressFromRecord(run.records[i], "p2pkh"), expectedAddress(PASSPHRASE + VANITY_ALPHABET[i], "p2pkh"));
  }
});

test("the starting passphrase prefixes every candidate verbatim; an empty one leaves the bare counter string", () => {
  const bare = grind({ salt: new Uint8Array(0), prefix: "bc1q", passLen: 1, count: 1n });
  assert.equal(bare.matches, 1);
  assert.equal(vanityAddressFromRecord(bare.records[0], "p2wpkh"), expectedAddress("a", "p2wpkh"));
  // NFKD text with multi-byte characters is just bytes to the engine.
  const accented = "cörrect hörse".normalize("NFKD");
  const salted = grind({ salt: encoder.encode(accented), prefix: "bc1q", passLen: 1, count: 1n });
  assert.equal(salted.matches, 1);
  assert.equal(vanityAddressFromRecord(salted.records[0], "p2wpkh"), expectedAddress(accented + "a", "p2wpkh"));
  assert.notEqual(vanityAddressFromRecord(salted.records[0], "p2wpkh"), vanityAddressFromRecord(bare.records[0], "p2wpkh"), "the passphrase re-keys the candidate");
});

test("derivation grind: the counter is the account index below the parent node, hardened bit preserved", () => {
  const master = masterFor(PASSPHRASE);
  const parent = master.derive("m/84'/0'");
  // Hardened account slot: m/84'/0'/n'/0/0.
  const hardened = grind({ mode: 1, key: nodeBytes(parent), salt: new Uint8Array(0), path: [H, 0, 0], counterSlot: 0, prefix: "bc1q", count: 10n });
  assert.equal(hardened.status, 0);
  assert.equal(hardened.processed, 10n);
  assert.equal(hardened.matches, 10, "bc1q matches every P2WPKH address");
  for (const record of hardened.records) {
    assert.equal(record.passphrase, "", "the derivation grind carries no odometer string");
    assert.equal(vanityAddressFromRecord(record, "p2wpkh"), addressFor(master.derive(`m/84'/0'/${record.counter}'/0/0`), "p2wpkh"), `account ${record.counter}'`);
  }
  // Unhardened account slot: m/84'/0'/n/0/0.
  const plain = grind({ mode: 1, key: nodeBytes(parent), salt: new Uint8Array(0), path: [0, 0, 0], counterSlot: 0, prefix: "bc1q", start: 5n, count: 3n });
  assert.equal(plain.matches, 3);
  for (const record of plain.records) {
    assert.equal(vanityAddressFromRecord(record, "p2wpkh"), addressFor(master.derive(`m/84'/0'/${record.counter}/0/0`), "p2wpkh"), `account ${record.counter}`);
  }
  // The slot can sit deeper in the path (here: the address index).
  const deep = grind({ mode: 1, key: nodeBytes(master.derive("m/86'/0'/0'/0")), salt: new Uint8Array(0), path: [0], counterSlot: 0, prefix: "bc1p", count: 4n, script: "p2tr" });
  assert.equal(deep.matches, 4);
  for (const record of deep.records) {
    assert.equal(vanityAddressFromRecord(record, "p2tr"), addressFor(master.derive(`m/86'/0'/0'/0/${record.counter}`), "p2tr"));
  }
});

test("silent payment codes: scan and spend keys per BIP-352, bech32m over 66 bytes", () => {
  const master = masterFor(PASSPHRASE);
  const run = grind({ mode: 1, key: nodeBytes(master.derive("m/352'/0'")), salt: new Uint8Array(0), path: [H], counterSlot: 0, prefix: "sp1qq", count: 5n, script: "sp" });
  assert.equal(run.status, 0);
  assert.equal(run.matches, 5, "sp1qq matches every Silent Payment code");
  for (const record of run.records) {
    const expected = silentPaymentFor(master, Number(record.counter));
    assert.equal(expected.length, 116);
    assert.equal(vanityAddressFromRecord(record, "sp"), expected, `account ${record.counter}'`);
    assert.ok(VANITY_SCRIPTS.sp.firstFree.includes(expected[5]), "the sixth character is the scan key's parity character");
  }
  // Prefix matching reaches past the parity character.
  const wanted = silentPaymentFor(master, 3).slice(0, 8);
  const filtered = grind({ mode: 1, key: nodeBytes(master.derive("m/352'/0'")), salt: new Uint8Array(0), path: [H], counterSlot: 0, prefix: wanted, count: 5n, script: "sp" });
  assert.ok(filtered.records.some((record) => record.counter === 3n));
  for (const record of filtered.records) assert.ok(vanityAddressFromRecord(record, "sp").startsWith(wanted));
});

test("a contiguous bucket split is disjoint and equals the full range", () => {
  // Account indexes 0..199 split at 100 and compared with the single-run
  // result — the property that makes worker buckets correct.
  const parent = nodeBytes(masterFor(PASSPHRASE).derive("m/84'/0'"));
  const options = { mode: 1, key: parent, salt: new Uint8Array(0), path: [H, 0, 0], counterSlot: 0, prefix: "bc1q" };
  const full = grind({ ...options, count: 200n });
  const left = grind({ ...options, count: 100n });
  const right = grind({ ...options, start: 100n, count: 100n });
  const joined = [...left.records, ...right.records];
  assert.equal(full.matches, 200);
  assert.equal(joined.length, full.matches);
  for (let i = 0; i < joined.length; i++) {
    assert.equal(joined[i].counter, full.records[i].counter);
    assert.deepEqual(joined[i].payload, full.records[i].payload);
  }
});

test("prefix filtering returns only matching addresses", () => {
  const parent = nodeBytes(masterFor(PASSPHRASE).derive("m/84'/0'"));
  const options = { mode: 1, key: parent, salt: new Uint8Array(0), path: [H, 0, 0], counterSlot: 0 };
  const all = grind({ ...options, prefix: "bc1q", count: 64n });
  const wanted = vanityAddressFromRecord(all.records[7], "p2wpkh").slice(0, 5);
  const filtered = grind({ ...options, prefix: wanted, count: 64n });
  assert.ok(filtered.matches >= 1 && filtered.matches < 64);
  for (const record of filtered.records) assert.ok(vanityAddressFromRecord(record, "p2wpkh").startsWith(wanted));
  assert.ok(filtered.records.some((record) => record.counter === all.records[7].counter));
  const impossible = grind({ ...options, prefix: "bc1qb", count: 64n });
  assert.equal(impossible.status, 0);
  assert.equal(impossible.matches, 0);
});

test("vanity_grind rejects invalid arguments", () => {
  const parent = nodeBytes(masterFor(PASSPHRASE).derive("m/84'/0'"));
  assert.equal(grind({ mode: 2, prefix: "1", count: 1n }).status, -1, "unknown mode");
  assert.equal(grind({ prefix: "1", passLen: 0, count: 1n }).status, -1, "passphrase grind with pass length 0");
  assert.equal(grind({ prefix: "1", passLen: 33, count: 1n }).status, -1, "pass length beyond 32");
  assert.equal(grind({ prefix: "", count: 1n }).status, -1, "empty prefix");
  assert.equal(grind({ prefix: "1", path: [], count: 1n }).status, -1, "empty path");
  assert.equal(grind({ prefix: "1", path: new Array(17).fill(0), count: 1n }).status, -1, "path beyond 16 components");
  assert.equal(grind({ prefix: "1", counterSlot: 0, count: 1n }).status, -1, "passphrase grind with a counter slot");
  assert.equal(grind({ prefix: "1", key: new Uint8Array(0), count: 1n }).status, -1, "empty mnemonic");
  assert.equal(grind({ prefix: "1", key: new Uint8Array(VANITY_MAX_MNEMONIC_LEN + 1), count: 1n }).status, -1, "mnemonic beyond 1024 bytes");
  assert.equal(grind({ prefix: "1", salt: new Uint8Array(VANITY_MAX_SALT_LEN + 1), count: 1n }).status, -1, "starting passphrase beyond 256 bytes");
  assert.equal(grind({ prefix: "1", salt: new Uint8Array(VANITY_MAX_SALT_LEN).fill(120), count: 1n }).status, 0, "256-byte starting passphrase accepted");
  assert.equal(grind({ mode: 1, key: parent.slice(0, 63), salt: new Uint8Array(0), path: [H], counterSlot: 0, prefix: "1", count: 1n }).status, -1, "node must be 64 bytes");
  assert.equal(grind({ mode: 1, key: parent, salt: new Uint8Array(0), path: [H, 0, 0], counterSlot: 3, prefix: "1", count: 1n }).status, -1, "counter slot outside the path");
  assert.equal(grind({ mode: 1, key: parent, path: [H, 0, 0], counterSlot: 0, prefix: "1", count: 1n }).status, -1, "derivation grind with a starting passphrase");
  assert.equal(grind({ mode: 1, key: parent, salt: new Uint8Array(0), path: [H, 0, 0], counterSlot: 0, passLen: 1, prefix: "1", count: 1n }).status, -1, "derivation grind with an odometer length");
  // An out buffer too small even for the 12-byte header is invalid.
  assert.equal(grind({ prefix: "1", count: 1n, outCap: 8 }).status, -1, "out buffer below the header");
  // A record area too small for every match stops early with -2 and reports
  // how far it got, so the caller can resume at start + processed.
  const tight = grind({ mode: 1, key: parent, salt: new Uint8Array(0), path: [H, 0, 0], counterSlot: 0, prefix: "bc1q", count: 64n, recordCap: 10 });
  assert.equal(tight.status, -2);
  assert.equal(tight.matches, 10);
  assert.equal(tight.processed, 10n);
  // The derivation grind stops at the last BIP32 index.
  const edge = grind({ mode: 1, key: parent, salt: new Uint8Array(0), path: [H, 0, 0], counterSlot: 0, prefix: "bc1q", start: BigInt(VANITY_MAX_INDEX) - 1n, count: 10n });
  assert.equal(edge.status, 0);
  assert.equal(edge.processed, 2n, "only two indexes remain before 2^31");
});

// ── Pool helpers (src/js/vanity.js) ─────────────────────────────────────────

test("vanityBuckets partitions the range without overlap or gap", () => {
  for (const [start, count, workers] of [[0n, 3844n, 3], [10n, 1000n, 7], [0n, 5n, 8], [123n, 1n, 4], [0n, 62n ** 4n, 16]]) {
    const buckets = vanityBuckets(start, count, workers);
    assert.ok(buckets.length >= 1 && buckets.length <= workers);
    let cursor = start;
    for (const bucket of buckets) {
      assert.equal(bucket.start, cursor, "buckets are contiguous");
      assert.ok(bucket.count > 0n, "no empty buckets");
      cursor += bucket.count;
    }
    assert.equal(cursor, start + count, "buckets cover the whole range");
  }
});

test("validateVanityPrefix enforces the selected address type's prefix", () => {
  assert.equal(validateVanityPrefix("1Love", "p2pkh"), "1Love");
  assert.equal(validateVanityPrefix("3Nesting", "p2sh-p2wpkh"), "3Nesting");
  assert.equal(validateVanityPrefix("BC1QW0RD", "p2wpkh"), "bc1qw0rd");
  assert.equal(validateVanityPrefix("bc1prrr", "p2tr"), "bc1prrr");
  assert.equal(validateVanityPrefix("SP1QQG", "sp"), "sp1qqg");
  assert.throws(() => validateVanityPrefix("Love", "p2pkh"), /start with/);
  assert.throws(() => validateVanityPrefix("1", "p2pkh"), /alone matches every/);
  assert.throws(() => validateVanityPrefix("10", "p2pkh"), /Base58/); // 0 is not base58
  assert.throws(() => validateVanityPrefix("1O", "p2pkh"), /Base58/);
  assert.throws(() => validateVanityPrefix("3".repeat(35), "p2sh-p2wpkh"), /longer than a whole/);
  assert.throws(() => validateVanityPrefix("bc1q", "p2wpkh"), /alone matches every/);
  assert.throws(() => validateVanityPrefix("bc1qi", "p2wpkh"), /Bech32/); // i is not bech32 data
  assert.throws(() => validateVanityPrefix("bc1q" + "q".repeat(39), "p2wpkh"), /longer than a whole/);
  assert.throws(() => validateVanityPrefix("bc1p" + "q".repeat(59), "p2tr"), /longer than a whole/);
  // Silent Payments: "sp1qq" is fixed and the next character is one of the
  // eight parity characters.
  assert.throws(() => validateVanityPrefix("sp1qq", "sp"), /alone matches every/);
  assert.throws(() => validateVanityPrefix("sp1qqa", "sp"), /parity/);
  assert.throws(() => validateVanityPrefix("sp1qz", "sp"), /start with/);
  assert.throws(() => validateVanityPrefix("sp1qq" + "g".repeat(112), "sp"), /longer than a whole/);
});

test("validateVanityRange bounds the counter to the passphrase space (u64)", () => {
  assert.deepEqual(validateVanityRange(1, 0n, 62n), { passLen: 1, start: 0n, count: 62n });
  assert.throws(() => validateVanityRange(1, 61n, 2n), /runs past the 1-character space/); // 61 + 2 > 62^1
  assert.throws(() => validateVanityRange(0, 0n, 1n), /length is 1 to 32/);
  assert.throws(() => validateVanityRange(33, 0n, 1n), /length is 1 to 32/);
  assert.throws(() => validateVanityRange(8, 0n, 0n), /at least one candidate/);
  assert.throws(() => validateVanityRange(8, -1n, 1n), /zero or more/);
  // 62^11 exceeds u64::MAX, so the 64-bit counter is the binding limit.
  assert.deepEqual(validateVanityRange(11, 0n, (1n << 64n) - 1n).count, (1n << 64n) - 1n);
  assert.throws(() => validateVanityRange(11, 0n, 1n << 64n), /64-bit counter/);
});

test("a prefix with one bad character among good ones is refused", () => {
  const rows = [
    { label: "p2wpkh trailing b", script: "p2wpkh", prefix: "bc1qqb", control: "bc1qqq" },
    { label: "p2wpkh leading b", script: "p2wpkh", prefix: "bc1qbq", control: "bc1qqq" },
    { label: "p2pkh trailing zero", script: "p2pkh", prefix: "1A0", control: "1AA" },
    { label: "p2pkh leading zero", script: "p2pkh", prefix: "10A", control: "1AA" },
    { label: "p2tr trailing 1", script: "p2tr", prefix: "bc1pq1", control: "bc1pqq" },
    { label: "sp trailing b", script: "sp", prefix: "sp1qqgb", control: "sp1qqgq" },
  ];
  for (const row of rows) {
    assert.throws(() => validateVanityPrefix(row.prefix, row.script), undefined, row.label);
    assert.equal(validateVanityPrefix(row.control, row.script), row.control, `${row.label} control`);
  }
  assert.equal(validateVanityPrefix(" bc1qq "), "bc1qq", "surrounding spaces");
  for (const row of [
    { label: "undefined prefix", prefix: undefined },
    { label: "null prefix", prefix: null },
  ]) {
    assert.throws(() => validateVanityPrefix(row.prefix), undefined, row.label);
  }
});

test("the longest inputs are accepted", () => {
  const longestPrefix = "bc1" + "q".repeat(33) + "9e75rs";
  assert.equal(validateVanityPrefix(longestPrefix), longestPrefix, "42-character p2wpkh prefix");
  assert.throws(() => validateVanityPrefix(longestPrefix + "q"), undefined, "43-character p2wpkh prefix");

  const longestMnemonic = "x".repeat(VANITY_MAX_MNEMONIC_LEN);
  assert.equal(validateVanityMnemonic(longestMnemonic), longestMnemonic, "mnemonic at the byte limit");
  assert.throws(() => validateVanityMnemonic(longestMnemonic + "x"), undefined, "mnemonic one byte over the limit");
  assert.throws(() => validateVanityMnemonic(undefined), undefined, "undefined mnemonic");
  assert.equal(validateVanityPassphrase(undefined), "", "undefined passphrase");

  assert.deepEqual(
    validateVanityRange(32, 0n, 1n),
    { passLen: 32, start: 0n, count: 1n },
    "32-character passphrase range",
  );
  assert.throws(() => validateVanityRange(33, 0n, 1n), undefined, "33-character passphrase range");
});

test("a derivation path is read exactly", () => {
  const accepted = [
    { label: "zero index", path: "m/0", indexes: [0] },
    { label: "largest unhardened index", path: "m/2147483647", indexes: [2147483647] },
    { label: "largest hardened index", path: "m/2147483647'", indexes: [4294967295] },
    { label: "surrounding spaces", path: " m/1 ", indexes: [1] },
    { label: "sixteen components", path: "m" + "/1".repeat(16), indexes: Array(16).fill(1) },
  ];
  for (const row of accepted) {
    assert.deepEqual(vanityPathIndexes(row.path), row.indexes, row.label);
  }

  const refused = [
    { label: "missing first slash", path: "m84/0" },
    { label: "trailing slash", path: "m/84'/" },
    { label: "suffix after hardened marker", path: "m/84'x/0" },
    { label: "non-numeric component", path: "m/x84'/0" },
    { label: "negative index", path: "m/-1" },
    { label: "prefix before m", path: "am/5" },
    { label: "missing m", path: "/5m" },
    { label: "empty component", path: "m//1" },
    { label: "two hardened markers", path: "m/1''" },
    { label: "fractional index", path: "m/1.5" },
    { label: "space inside component", path: "m/ 1" },
    { label: "undefined path", path: undefined },
    { label: "null path", path: null },
  ];
  for (const row of refused) {
    assert.throws(() => vanityPathIndexes(row.path), undefined, row.label);
  }
});

test("the buckets hold every candidate once", () => {
  assert.deepEqual(
    vanityBuckets(10n, 7n, 3),
    [
      { start: 10n, count: 3n },
      { start: 13n, count: 2n },
      { start: 15n, count: 2n },
    ],
    "three uneven buckets",
  );

  for (const row of [
    { label: "zero workers", workers: 0 },
    { label: "negative workers", workers: -1 },
    { label: "NaN workers", workers: NaN },
  ]) {
    assert.deepEqual(vanityBuckets(10n, 7n, row.workers), [{ start: 10n, count: 7n }], row.label);
  }

  const buckets = vanityBuckets(0n, 100n, 100);
  assert.equal(buckets.length, 64, "100 workers capped at 64");
  assert.equal(buckets.reduce((sum, bucket) => sum + bucket.count, 0n), 100n);
  assert.equal(buckets[0].start, 0n);
  for (let i = 1; i < buckets.length; i++) {
    const previous = buckets[i - 1];
    assert.equal(buckets[i].start, previous.start + previous.count);
  }
  assert.deepEqual(
    vanityBuckets(10n, 2n, 5),
    [
      { start: 10n, count: 1n },
      { start: 11n, count: 1n },
    ],
    "five workers for two candidates",
  );
});

test("validateVanityIndexRange bounds the account index to 2^31", () => {
  assert.deepEqual(validateVanityIndexRange(0n, 100n), { start: 0n, count: 100n });
  assert.deepEqual(validateVanityIndexRange(BigInt(VANITY_MAX_INDEX), 1n), { start: BigInt(VANITY_MAX_INDEX), count: 1n });
  assert.throws(() => validateVanityIndexRange(-1n, 1n), /zero or more/);
  assert.throws(() => validateVanityIndexRange(0n, 0n), /at least one account/);
  assert.throws(() => validateVanityIndexRange(BigInt(VANITY_MAX_INDEX) + 1n, 1n), /beyond the BIP32 index range/);
  assert.throws(() => validateVanityIndexRange(BigInt(VANITY_MAX_INDEX), 2n), /runs past the last BIP32 account/);
});

test("validateVanityPassphrase and validateVanityMnemonic bound the WASM buffers and normalize NFKD", () => {
  assert.equal(validateVanityPassphrase(""), "");
  assert.equal(validateVanityPassphrase("correct horse battery staple"), "correct horse battery staple");
  assert.equal(validateVanityPassphrase("é"), "é", "NFKD as BIP39 requires");
  assert.equal(validateVanityPassphrase("x".repeat(VANITY_MAX_SALT_LEN)), "x".repeat(VANITY_MAX_SALT_LEN));
  assert.throws(() => validateVanityPassphrase("x".repeat(VANITY_MAX_SALT_LEN + 1)), /256-byte vanity limit/);
  // The limit is UTF-8 bytes, not characters.
  assert.throws(() => validateVanityPassphrase("…".repeat(86)), /256-byte vanity limit/);
  assert.equal(validateVanityMnemonic(` ${MNEMONIC} `), MNEMONIC);
  assert.throws(() => validateVanityMnemonic(""), /no mnemonic/);
  assert.throws(() => validateVanityMnemonic("x".repeat(VANITY_MAX_MNEMONIC_LEN + 1)), /1024-byte vanity limit/);
});

test("vanityPathIndexes and vanityPathString round-trip BIP32 paths", () => {
  assert.deepEqual(vanityPathIndexes("m/84'/0'/0'"), [84 + H, H, H]);
  assert.deepEqual(vanityPathIndexes("m/84h/0H/3'/1/7"), [84 + H, H, 3 + H, 1, 7]);
  assert.deepEqual(vanityPathIndexes("m"), []);
  assert.equal(vanityPathString([84 + H, H, 3 + H, 1, 7]), "m/84'/0'/3'/1/7");
  assert.equal(vanityPathString(vanityPathIndexes("m/352'/0'/5'")), "m/352'/0'/5'");
  assert.throws(() => vanityPathIndexes("84'/0'"), /start with m/);
  assert.throws(() => vanityPathIndexes("m/x"), /whole number/);
  assert.throws(() => vanityPathIndexes("m/2147483648"), /whole number/);
  assert.throws(() => vanityPathIndexes("m" + "/0".repeat(17)), /at most 16/);
});

test("estimateVanityWork uses the selected address alphabet", () => {
  assert.equal(estimateVanityWork("1a", "p2pkh"), 1354n);
  assert.equal(estimateVanityWork("1ab", "p2pkh"), 78509n);
  assert.equal(estimateVanityWork("1abc", "p2pkh"), 4553521n);
  assert.equal(estimateVanityWork("bc1qz", "p2wpkh"), 32n);
  assert.equal(estimateVanityWork("bc1qzz", "p2wpkh"), 1024n);
  assert.equal(estimateVanityWork("bc1pz", "p2tr"), 32n);
  // The Silent Payment parity character has eight values, not 32.
  assert.equal(estimateVanityWork("sp1qqg", "sp"), 8n);
  assert.equal(estimateVanityWork("sp1qqgz", "sp"), 256n);
  assert.equal(estimateVanityWork("sp1qq", "sp"), 1n);
  // All 160 bits of the hash, and nothing for the checksum behind them.
  assert.equal(estimateVanityWork("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", "p2wpkh"), 2n ** 160n);
});

function fakePool(callbacks = {}) {
  const workers = [];
  const log = [];
  const loggedCallbacks = {};
  for (const name of ["onProgress", "onMatch", "onDone", "onError"]) {
    loggedCallbacks[name] = (argument) => {
      log.push([name, argument]);
      callbacks[name]?.(argument);
    };
  }
  const grinder = new VanityGrinder(loggedCallbacks, () => {
    const worker = {
      posted: [],
      terminated: false,
      onmessage: null,
      onerror: null,
      postMessage(message, transfer) {
        this.posted.push([message, transfer]);
      },
      terminate() {
        this.terminated = true;
      },
      say(data) {
        this.onmessage({ data });
      },
      breakDown(message) {
        this.onerror({ message });
      },
    };
    workers.push(worker);
    return { worker, url: null };
  });
  return { grinder, workers, log };
}

function runOptions(extra = {}) {
  return {
    method: "derivation",
    script: "p2wpkh",
    prefix: "bc1qq",
    start: 0n,
    count: 100n,
    workers: 2,
    passphrase: "secret",
    path: [0],
    node: new Uint8Array(64).fill(7),
    counterSlot: 0,
    pathPrefix: [],
    ...extra,
  };
}

test("a worker that reports an error ends the run once", () => {
  const check = (report, expected, withoutMessage = false) => {
    const { grinder, workers, log } = fakePool();
    grinder.start(runOptions());
    for (const worker of workers) worker.say({ type: "ready" });
    if (withoutMessage) {
      report(workers[0]);
    } else {
      report(workers[0], "broken");
    }
    report(workers[1], "later");
    assert.deepEqual(log.map(([name]) => name), ["onError", "onDone"]);
    if (expected === undefined) {
      assert.equal(typeof log[0][1], "string");
      assert.ok(log[0][1].length > 0);
    } else {
      assert.equal(log[0][1], expected);
    }
    assert.equal(log[1][1].stopped, true);
    assert.equal(grinder.running, false);
    assert.ok(workers.every((worker) => worker.terminated));
  };
  check((worker, message) => worker.say({ type: "error", message }), "broken");
  check((worker, message) => worker.breakDown(message), "broken");
  check((worker, message) => worker.breakDown(message), undefined, true);
});

test("a worker that is ready only after stop() is terminated without the job", () => {
  const { grinder, workers, log } = fakePool();
  grinder.start(runOptions());
  workers[0].say({ type: "ready" });
  grinder.stop();
  workers[1].say({ type: "ready" });
  assert.equal(workers[1].terminated, true);
  assert.equal(
    workers[1].posted.some(([message]) => message.type === "grind"),
    false,
  );
  assert.deepEqual(log, []);
  workers[0].say({ type: "done", done: 50n, stopped: false });
  assert.deepEqual(log.map(([name]) => name), ["onDone"]);
  assert.equal(log[0][1].stopped, true);
  assert.equal(log[0][1].done, 50n);
  assert.equal(log[0][1].total, 100n);
});

test("stop() tells every worker", () => {
  const { grinder, workers } = fakePool();
  grinder.start(runOptions());
  for (const worker of workers) worker.say({ type: "ready" });
  grinder.stop();
  for (const worker of workers) {
    assert.deepEqual(worker.posted.at(-1)[0], { type: "stop" });
  }
});

test("a second start() ends the first run, and its late messages are ignored", () => {
  const sendLateMessages = (worker) => {
    const posted = worker.posted.length;
    worker.say({ type: "progress", done: 9n, matches: [] });
    worker.say({ type: "done", done: 50n, stopped: false });
    worker.say({ type: "error", message: "late" });
    worker.say({ type: "ready" });
    assert.equal(worker.posted.length, posted);
  };
  {
    const { grinder, workers, log } = fakePool();
    grinder.start(runOptions());
    const oldWorkers = [...workers];
    for (const worker of oldWorkers) worker.say({ type: "ready" });
    grinder.start(runOptions());
    assert.equal(workers.length, 4);
    assert.ok(oldWorkers.every((worker) => worker.terminated));
    sendLateMessages(oldWorkers[0]);
    assert.deepEqual(log, []);
  }
  {
    const { grinder, workers, log } = fakePool();
    grinder.start(runOptions());
    for (const worker of workers) worker.say({ type: "ready" });
    grinder.cancel();
    assert.ok(workers.every((worker) => worker.terminated));
    sendLateMessages(workers[0]);
    assert.deepEqual(log, []);
  }
  {
    const { grinder, workers, log } = fakePool();
    grinder.start(runOptions());
    for (const worker of workers) worker.say({ type: "ready" });
    workers[0].say({ type: "error", message: "broken" });
    assert.deepEqual(log.map(([name]) => name), ["onError", "onDone"]);
    const entries = log.length;
    sendLateMessages(workers[0]);
    assert.equal(log.length, entries);
    assert.equal(log.at(-1)[0], "onDone");
  }
});

test("the derivation grind sends no passphrase to the workers", () => {
  const startJobs = (options) => {
    const { grinder, workers } = fakePool();
    grinder.start(options);
    for (const worker of workers) worker.say({ type: "ready" });
    return workers.map((worker) => {
      const [message, transfer] = worker.posted.at(-1);
      assert.equal(message.type, "grind");
      assert.equal(transfer.length, 2);
      assert.equal(transfer[0], message.key);
      assert.equal(transfer[1], message.salt);
      return message;
    });
  };
  const assertPrivateBuffers = (jobs) => {
    assert.notEqual(jobs[0].key, jobs[1].key);
    assert.notEqual(jobs[0].salt, jobs[1].salt);
  };
  const options = runOptions();
  const derivationJobs = startJobs(options);
  for (const job of derivationJobs) {
    assert.equal(job.salt.byteLength, 0);
    assert.deepEqual(new Uint8Array(job.key), options.node);
  }
  assertPrivateBuffers(derivationJobs);

  const encoder = new TextEncoder();
  const passphraseJobs = startJobs(runOptions({
    method: "passphrase",
    mnemonic: "words",
    passphrase: "secret",
    passLen: 2,
  }));
  for (const job of passphraseJobs) {
    assert.deepEqual(new Uint8Array(job.salt), encoder.encode("secret"));
    assert.deepEqual(new Uint8Array(job.key), encoder.encode("words"));
  }
  assertPrivateBuffers(passphraseJobs);
});

test("progress carries what is done, the total and the rate", () => {
  const { grinder, workers, log } = fakePool();
  grinder.start(runOptions());
  for (const worker of workers) worker.say({ type: "ready" });
  workers[0].say({ type: "progress", done: 10n, matches: [] });
  workers[1].say({ type: "progress", done: 15n, matches: [] });
  const updates = log.filter(([name]) => name === "onProgress");
  assert.equal(updates.length, 2);
  const progress = updates.at(-1)[1];
  assert.equal(progress.done, 25n);
  assert.equal(progress.total, 100n);
  assert.ok(Number.isFinite(progress.rate));
  assert.ok(progress.rate >= 0);
});

test("the buckets cover the run", () => {
  const { grinder, workers, log } = fakePool();
  grinder.start(runOptions({ start: 5n, count: 101n }));
  for (const worker of workers) worker.say({ type: "ready" });
  const jobs = workers.map((worker) => worker.posted.at(-1)[0]);
  assert.deepEqual(
    jobs.map(({ start, count }) => ({ start, count })),
    [
      { start: 5n, count: 51n },
      { start: 56n, count: 50n },
    ],
  );
  workers[0].say({ type: "done", done: 51n, stopped: false });
  assert.deepEqual(log, []);
  workers[1].say({ type: "done", done: 50n, stopped: false });
  assert.deepEqual(log.map(([name]) => name), ["onDone"]);
  assert.equal(log[0][1].stopped, false);
  assert.equal(log[0][1].done, 101n);
  assert.equal(log[0][1].nextStart, 106n);
  assert.equal(grinder.running, false);
});

test("a stop or a cancel does not reach into the next run", () => {
  const { grinder, workers } = fakePool();

  grinder.start(runOptions());
  grinder.stop();
  grinder.start(runOptions());
  assert.equal(workers.length, 4, "the second start creates two new workers");
  workers[2].say({ type: "ready" });
  workers[3].say({ type: "ready" });
  for (let index = 2; index < 4; index += 1) {
    assert.ok(
      workers[index].posted.some(([message]) => message.type === "grind"),
      `worker ${index} is not blocked by the previous run's stop`,
    );
  }

  grinder.cancel();
  assert.equal(grinder.running, false, "cancel marks the grinder as not running");

  grinder.start(runOptions());
  assert.equal(workers.length, 6, "the third start creates two new workers");
  const earlierCounts = workers.slice(0, 4).map((worker) => worker.posted.length);
  grinder.stop();

  for (let index = 0; index < earlierCounts.length; index += 1) {
    assert.equal(
      workers[index].posted.length,
      earlierCounts[index],
      `the last stop does not message earlier worker ${index}`,
    );
  }
  for (let index = 4; index < 6; index += 1) {
    assert.deepEqual(
      workers[index].posted.at(-1)?.[0],
      { type: "stop" },
      `the last message to current worker ${index} is stop`,
    );
  }
});

test("the end of a run is told once, and the run is over by then", () => {
  const runningAtDone = [];
  const pool = fakePool({
    onDone: () => {
      runningAtDone.push(pool.grinder.running);
    },
  });

  pool.grinder.start(runOptions());
  pool.workers[0].say({ type: "ready" });
  pool.workers[1].say({ type: "ready" });
  pool.workers[0].say({ type: "done", done: 50n, stopped: false });
  pool.workers[1].say({ type: "done", done: 50n, stopped: false });
  pool.workers[0].say({ type: "error", message: "late" });

  const completions = pool.log.filter(([name]) => name === "onDone");
  assert.equal(completions.length, 1, "a late worker error does not finish the run again");
  assert.equal(completions[0][1].stopped, false, "the natural completion is not marked stopped");
  assert.deepEqual(runningAtDone, [false], "running is false before onDone is called");
});

test("the pool zeroes its own key and salt", () => {
  const mnemonic = "w".repeat(64);
  const passphrase = "correct horse";
  const keyText = new TextEncoder().encode(mnemonic);
  const saltText = new TextEncoder().encode(passphrase);
  const seen = new Set();
  const originalSlice = Uint8Array.prototype.slice;
  const startPool = () => {
    const pool = fakePool();
    pool.grinder.start(runOptions({
      method: "passphrase",
      mnemonic,
      passphrase,
      passLen: 2,
    }));
    return pool;
  };

  Uint8Array.prototype.slice = function () {
    if (this.length === 64 || this.length === saltText.length) {
      seen.add(this);
    }
    return Reflect.apply(originalSlice, this, arguments);
  };

  try {
    const first = startPool();
    first.workers[0].say({ type: "ready" });
    first.workers[1].say({ type: "ready" });

    assert.equal(seen.size, 2, "ready workers slice only the pool key and salt");
    const firstArrays = [...seen];
    const firstKey = firstArrays.find((array) => array.length === 64);
    const firstSalt = firstArrays.find((array) => array.length === saltText.length);
    assert.ok(firstKey && firstSalt, "the observed arrays have the key and salt lengths");
    assert.ok(firstKey.every((byte) => byte === 0), "the pool key is zeroed after both workers are ready");
    assert.ok(firstSalt.every((byte) => byte === 0), "the pool salt is zeroed after both workers are ready");

    for (const [index, worker] of first.workers.entries()) {
      const posted = worker.posted.find(([message]) => message.type === "grind");
      assert.ok(posted, `worker ${index} has a grind message`);
      const [message] = posted;
      assert.deepEqual(new Uint8Array(message.key), keyText, `worker ${index}'s key copy survives the pool wipe`);
      assert.deepEqual(new Uint8Array(message.salt), saltText, `worker ${index}'s salt copy survives the pool wipe`);
    }

    seen.clear();
    const second = startPool();
    second.workers[0].say({ type: "ready" });

    assert.equal(seen.size, 2, "one ready worker still slices only the pool key and salt");
    const secondArrays = [...seen];
    const secondKey = secondArrays.find((array) => array.length === 64);
    const secondSalt = secondArrays.find((array) => array.length === saltText.length);
    assert.ok(secondKey && secondSalt, "the second run observes its own key and salt");
    assert.deepEqual(secondKey, keyText, "the key remains intact for the second worker");
    assert.deepEqual(secondSalt, saltText, "the salt remains intact for the second worker");

    second.grinder.cancel();
    assert.ok(secondKey.every((byte) => byte === 0), "cancel zeroes the pool key");
    assert.ok(secondSalt.every((byte) => byte === 0), "cancel zeroes the pool salt");
  } finally {
    delete Uint8Array.prototype.slice;
  }
});

test("the Base58 estimate counts the addresses that really start with the prefix", () => {
  // Computed outside this project; the short ones also compared with a random sample.
  const cases = [
    ["1A", "p2pkh", 23n],
    ["1Q", "p2pkh", 66n],
    ["1R", "p2pkh", 1354n],
    ["11", "p2pkh", 256n],
    ["111", "p2pkh", 65536n],
    ["11a", "p2pkh", 78509n],
    ["1Love", "p2pkh", 4476343n],
    ["3A", "p2sh-p2wpkh", 23n],
    ["3Q", "p2sh-p2wpkh", 23n],
    ["3R", "p2sh-p2wpkh", 836n],
    ["3R2", "p2sh-p2wpkh", 2186n],
    ["3R2c", "p2sh-p2wpkh", 86484n],
    ["31", "p2sh-p2wpkh", 75n],
    ["31h", "p2sh-p2wpkh", 1375n],
    ["31h1", "p2sh-p2wpkh", 1021642n],
    ["32", "p2sh-p2wpkh", 23n],
    ["1".repeat(20), "p2pkh", 2n ** 152n],
    ["1".repeat(21), "p2pkh", 2n ** 160n],
    ["1A1zP1eP5QGefi2DMPTfTL5SLm", "p2pkh", 48185079203814675355368594267128779784904307n],
    ["1A1zP1eP5QGefi2DMPTfTL5SLmv7", "p2pkh", 146150163733090291820368483271628301965593254298n],
    ["3R2cuenjG5nFubqX9Wzuukdin2Yf", "p2sh-p2wpkh", 2n ** 159n],
  ];
  for (const [prefix, script, expected] of cases) {
    assert.equal(estimateVanityWork(prefix, script), expected, prefix);
  }
});

test("a prefix no Base58 address can have is refused", () => {
  const refused = [
    ["3S", "p2sh-p2wpkh"],
    ["3z", "p2sh-p2wpkh"],
    ["3R3", "p2sh-p2wpkh"],
    ["3R2d", "p2sh-p2wpkh"],
    ["31g", "p2sh-p2wpkh"],
    ["311", "p2sh-p2wpkh"],
    ["1R" + "1".repeat(32), "p2pkh"],
    ["1".repeat(26), "p2pkh"],
    ["1".repeat(22), "p2pkh"],
    ["1".repeat(25), "p2pkh"],
    ["1".repeat(25) + "2", "p2pkh"],
    ["1".repeat(21) + "5", "p2pkh"],
    ["1Q" + "1".repeat(32), "p2pkh"],
    // Real addresses with a wrong last character.
    ["1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb", "p2pkh"],
    ["3R2cuenjG5nFubqX9Wzuukdin2YfBbQ6Kx", "p2sh-p2wpkh"],
    ["31h1vYVSYuKP6AhS86fbRdMw9XHieotbSS", "p2sh-p2wpkh"],
  ];
  for (const [prefix, script] of refused) {
    assert.throws(() => validateVanityPrefix(prefix, script), { code: "impossible-prefix" }, prefix);
  }

  const accepted = [
    ["3R2c", "p2sh-p2wpkh"],
    ["31h1", "p2sh-p2wpkh"],
    ["3R", "p2sh-p2wpkh"],
    ["1R", "p2pkh"],
  ];
  for (const [prefix, script] of accepted) {
    assert.equal(validateVanityPrefix(prefix, script), prefix);
  }

  // The hashes of the first and last of each type are all 00 and all ff.
  const addresses = [
    ["1111111111111111111114oLvT2", "p2pkh"],
    ["1QLbz7JHiBTspS962RLKV8GndWFwi5j6Qr", "p2pkh"],
    ["1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", "p2pkh"],
    ["31h1vYVSYuKP6AhS86fbRdMw9XHieotbST", "p2sh-p2wpkh"],
    ["3R2cuenjG5nFubqX9Wzuukdin2YfBbQ6Kw", "p2sh-p2wpkh"],
  ];
  for (const [address, script] of addresses) {
    for (let length = 2; length <= address.length; length++) {
      const prefix = address.slice(0, length);
      assert.equal(validateVanityPrefix(prefix, script), prefix, prefix);
    }
    assert.equal(estimateVanityWork(address, script), 2n ** 160n);
  }
});

test("a bech32 prefix with a wrong checksum or padding is refused", () => {
  // From BIP 173, BIP 350 and BIP 352; the last one is the hash of 20 zero bytes.
  const addresses = [
    ["bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", "p2wpkh"],
    ["bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0", "p2tr"],
    ["sp1qqgste7k9hx0qftg6qmwlkqtwuy6cycyavzmzj85c6qdfhjdpdjtdgqjuexzk6murw56suy3e0rd2cgqvycxttddwsvgxe2usfpxumr70xc9pkqwv", "sp"],
    ["bc1" + "q".repeat(33) + "9e75rs", "p2wpkh"],
  ];
  for (const [address, script] of addresses) {
    for (let length = VANITY_SCRIPTS[script].prefix.length + 1; length <= address.length; length++) {
      const prefix = address.slice(0, length);
      assert.equal(validateVanityPrefix(prefix, script), prefix, prefix);
    }
    for (let index = address.length - 6; index < address.length; index++) {
      const wrong = address[index] === "q" ? "p" : "q";
      for (const text of [
        address.slice(0, index) + wrong,
        address.slice(0, index) + wrong + address.slice(index + 1),
      ]) {
        assert.throws(() => validateVanityPrefix(text, script), { code: "impossible-prefix" }, text);
      }
    }
    assert.equal(estimateVanityWork(address, script), estimateVanityWork(address.slice(0, -6), script));
  }

  // The last data character carries padding bits that are always zero.
  const padded = [
    ["bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vp", "p2tr"],
    ["sp1qqgste7k9hx0qftg6qmwlkqtwuy6cycyavzmzj85c6qdfhjdpdjtdgqjuexzk6murw56suy3e0rd2cgqvycxttddwsvgxe2usfpxumr70xp", "sp"],
  ];
  for (const [text, script] of padded) {
    assert.throws(() => validateVanityPrefix(text, script), { code: "impossible-prefix" }, text);
  }
  assert.throws(
    () => validateVanityPrefix("bc1q" + "q".repeat(38), "p2wpkh"),
    { code: "impossible-prefix" },
  );
});

test("the method and script tables match the WASM contract", () => {
  assert.deepEqual(Object.keys(VANITY_METHODS), ["passphrase", "derivation"]);
  assert.equal(VANITY_METHODS.passphrase.mode, 0);
  assert.equal(VANITY_METHODS.derivation.mode, 1);
  assert.deepEqual(Object.values(VANITY_SCRIPTS).map((meta) => meta.code), [0, 1, 2, 3, 4]);
  assert.equal(VANITY_SCRIPTS.sp.max, 116);
});

// ── Worker protocol (the shipped source, under node:worker_threads) ─────────

// node:worker_threads has no `self`; the prelude adapts the Web Worker
// surface the shipped source expects, so the identical string is what runs.
const NODE_WORKER_PRELUDE = `
const { parentPort } = require("worker_threads");
globalThis.self = globalThis;
globalThis.postMessage = (message) => parentPort.postMessage(message);
parentPort.on("message", (data) => globalThis.self.onmessage({ data }));
`;

class NodeWebWorkerAdapter {
  constructor() {
    this.inner = new Worker(NODE_WORKER_PRELUDE + VANITY_WORKER_SOURCE, { eval: true });
    this.onmessage = null;
    this.onerror = null;
    this.inner.on("message", (data) => this.onmessage?.({ data }));
    this.inner.on("error", (error) => this.onerror?.(error));
  }
  postMessage(message, transfer) {
    this.inner.postMessage(message, transfer);
  }
  terminate() {
    return this.inner.terminate();
  }
}
const nodeSpawn = () => ({ worker: new NodeWebWorkerAdapter(), url: null });

const initWorker = () => new Promise((resolve, reject) => {
  const worker = new NodeWebWorkerAdapter();
  worker.onmessage = (event) => {
    if (event.data?.type === "ready") resolve(worker);
  };
  worker.onerror = (error) => reject(error);
  const copy = wasmBytes.slice().buffer;
  worker.postMessage({ type: "init", wasm: copy }, [copy]);
});

const awaitDone = (events, timeout = 60000) => new Promise((resolve, reject) => {
  const timer = setTimeout(() => reject(new Error("worker never finished")), timeout);
  const poll = setInterval(() => {
    const last = events.findLast((message) => message.type === "done" || message.type === "error");
    if (last) {
      clearInterval(poll);
      clearTimeout(timer);
      resolve(last);
    }
  }, 10);
});

test("worker source: init, passphrase grind, progress, done — with matching hits", async () => {
  const worker = await initWorker();
  try {
    const events = [];
    worker.onmessage = (event) => events.push(event.data);
    worker.postMessage({ type: "grind", mode: 0, key: encoder.encode(MNEMONIC), salt: encoder.encode(PASSPHRASE), path: [84 + H, H, H, 0, 0], counterSlot: NO_SLOT, prefix: "bc1q", passLen: 1, start: 0n, count: 62n, script: 2 });
    const done = await awaitDone(events);
    assert.equal(done.type, "done");
    assert.equal(done.done, 62n);
    assert.equal(done.stopped, false);
    const matches = events.filter((message) => message.type === "progress").flatMap((message) => message.matches);
    assert.equal(matches.length, 62);
    assert.equal(matches[0].passphrase, "a");
    assert.equal(matches[0].payload.length, 66);
    assert.equal(vanityAddressFromRecord(matches[0], "p2wpkh"), expectedAddress(PASSPHRASE + "a", "p2wpkh"));
    assert.ok(events.some((message) => message.type === "progress" && message.done === 62n));
    // An over-long starting passphrase is rejected with an error, never ground.
    const errors = [];
    worker.onmessage = (event) => errors.push(event.data);
    worker.postMessage({ type: "grind", mode: 0, key: encoder.encode(MNEMONIC), salt: new Uint8Array(257), path: [84 + H, H, H, 0, 0], prefix: "bc1q", passLen: 1, start: 0n, count: 1n, script: 2 });
    const failure = await awaitDone(errors);
    assert.equal(failure.type, "error");
    assert.match(failure.message, /passphrase/);
  } finally {
    await worker.terminate();
  }
});

test("worker source: the derivation grind takes a node and a counter slot", async () => {
  const worker = await initWorker();
  try {
    const master = masterFor(PASSPHRASE);
    const events = [];
    worker.onmessage = (event) => events.push(event.data);
    worker.postMessage({ type: "grind", mode: 1, key: nodeBytes(master.derive("m/352'/0'")), path: [H], counterSlot: 0, prefix: "sp1qq", start: 0n, count: 4n, script: 4 });
    const done = await awaitDone(events);
    assert.equal(done.type, "done");
    assert.equal(done.done, 4n);
    const matches = events.filter((message) => message.type === "progress").flatMap((message) => message.matches);
    assert.equal(matches.length, 4);
    for (const match of matches) {
      assert.equal(match.passphrase, "");
      assert.equal(vanityAddressFromRecord(match, "sp"), silentPaymentFor(master, Number(match.counter)));
    }
    // A malformed path is an error, never a grind.
    const errors = [];
    worker.onmessage = (event) => errors.push(event.data);
    worker.postMessage({ type: "grind", mode: 1, key: nodeBytes(master.derive("m/84'/0'")), path: [], counterSlot: 0, prefix: "bc1q", start: 0n, count: 1n, script: 2 });
    const failure = await awaitDone(errors);
    assert.equal(failure.type, "error");
    assert.match(failure.message, /path/);
  } finally {
    await worker.terminate();
  }
});

test("worker source: stop ends the run cooperatively", async () => {
  const worker = await initWorker();
  try {
    const events = [];
    worker.onmessage = (event) => {
      events.push(event.data);
      if (event.data?.type === "progress") worker.postMessage({ type: "stop" });
    };
    worker.postMessage({ type: "grind", mode: 1, key: nodeBytes(masterFor(PASSPHRASE).derive("m/84'/0'")), path: [H, 0, 0], counterSlot: 0, prefix: "bc1qzzzzzz", start: 0n, count: 20000000n, script: 2 });
    const done = await awaitDone(events);
    assert.equal(done.type, "done");
    assert.equal(done.stopped, true);
    assert.ok(done.done < 20000000n, `stop landed early (done=${done.done})`);
  } finally {
    await worker.terminate();
  }
});

test("VanityGrinder pool aggregates derivation-grind buckets across workers", async () => {
  const master = masterFor(PASSPHRASE);
  const matches = [];
  let progressEvents = 0;
  const result = await new Promise((resolve, reject) => {
    const grinder = new VanityGrinder({
      onMatch: (match) => matches.push(match),
      onProgress: () => {
        progressEvents += 1;
      },
      onDone: resolve,
      onError: (message) => reject(new Error(message)),
    }, nodeSpawn);
    grinder.start({ method: "derivation", script: "p2wpkh", prefix: "bc1q", start: 0n, count: 300n, workers: 3, passphrase: PASSPHRASE, node: nodeBytes(master.derive("m/84'/0'")), path: [H, 0, 0], counterSlot: 0, pathPrefix: [84 + H, H] });
  });
  assert.equal(result.done, 300n);
  assert.equal(result.stopped, false);
  assert.equal(result.found, 300);
  assert.equal(matches.length, 300);
  assert.ok(progressEvents >= 3, "every worker reported progress");
  const hit = matches.find((match) => match.counter === 7n);
  assert.equal(hit.index, 7);
  assert.equal(hit.passphrase, PASSPHRASE, "the derivation grind reports the fixed passphrase");
  assert.equal(hit.path, "m/84'/0'/7'/0/0");
  assert.equal(hit.address, addressFor(master.derive("m/84'/0'/7'/0/0"), "p2wpkh"));
});

test("VanityGrinder pool passes the selected script type to workers", async () => {
  const master = masterFor(PASSPHRASE);
  const expected = addressFor(master.derive("m/86'/0'/2'/0/0"), "p2tr");
  const matches = [];
  const result = await new Promise((resolve, reject) => {
    const grinder = new VanityGrinder({
      onMatch: (match) => matches.push(match),
      onDone: resolve,
      onError: (message) => reject(new Error(message)),
    }, nodeSpawn);
    grinder.start({ method: "derivation", script: "p2tr", prefix: expected.slice(0, 6), start: 0n, count: 8n, workers: 2, node: nodeBytes(master.derive("m/86'/0'")), path: [H, 0, 0], counterSlot: 0, pathPrefix: [86 + H, H] });
  });
  assert.equal(result.done, 8n);
  const hit = matches.find((match) => match.counter === 2n);
  assert.equal(hit.address, expected);
  assert.equal(hit.path, "m/86'/0'/2'/0/0");
});

// Issue #389: a Stop requested while workers were still initializing used to
// lose the race — the readiness handler then posted the grind job (with the
// mnemonic) anyway, and the worker reset stopRequested and ground the whole
// range, reporting stopped: false.
test("VanityGrinder pool: stop before worker readiness never dispatches key material", async () => {
  const spawns = [];
  const recordingSpawn = () => {
    const worker = new NodeWebWorkerAdapter();
    const record = { types: [] };
    const post = worker.postMessage.bind(worker);
    worker.postMessage = (message, transfer) => {
      record.types.push(message?.type);
      return post(message, transfer);
    };
    spawns.push(record);
    return { worker, url: null };
  };
  const result = await new Promise((resolve, reject) => {
    const grinder = new VanityGrinder({
      onDone: resolve,
      onError: (message) => reject(new Error(message)),
    }, recordingSpawn);
    grinder.start({ method: "passphrase", script: "p2wpkh", prefix: "bc1q", start: 0n, count: 16n, workers: 2, passLen: 1, mnemonic: MNEMONIC, passphrase: PASSPHRASE, path: [84 + H, H, H, 0, 0] });
    // The workers' WASM instantiation is asynchronous, so this stop lands
    // before either has posted "ready".
    grinder.stop();
    assert.equal(grinder.running, true, "the run settles via onDone, not before it");
  });
  assert.equal(result.stopped, true);
  assert.equal(result.done, 0n, "no candidate was ground");
  assert.equal(result.found, 0);
  assert.ok(spawns.length >= 2, "both workers spawned");
  for (const record of spawns) assert.ok(!record.types.includes("grind"), "no worker ever received the grind job carrying the mnemonic");
});

// A spawn failure mid-loop must end the run there: no further spawn attempts,
// and no worker — spawned before the failure and torn down, or hypothetically
// after it — ever receives the grind job (which carries the key material, by
// then zeroed) or delivers a match afterwards.
test("VanityGrinder pool: a mid-loop spawn failure stops the run — no more spawns, no grind jobs, no matches", () => {
  const spawns = [];
  let attempts = 0;
  const failingSpawn = () => {
    attempts += 1;
    if (attempts === 2) throw new Error("worker spawn blocked");
    const record = { types: [], terminated: false, worker: null };
    record.worker = {
      onmessage: null,
      onerror: null,
      postMessage: (message) => { record.types.push(message?.type); },
      terminate: () => { record.terminated = true; },
    };
    spawns.push(record);
    return { worker: record.worker, url: null };
  };
  const errors = [];
  const matches = [];
  const dones = [];
  const grinder = new VanityGrinder({
    onError: (message) => errors.push(message),
    onMatch: (match) => matches.push(match),
    onDone: (result) => dones.push(result),
  }, failingSpawn);
  grinder.start({ method: "passphrase", script: "p2wpkh", prefix: "bc1q", start: 0n, count: 16n, workers: 3, passLen: 1, mnemonic: MNEMONIC, passphrase: PASSPHRASE, path: [84 + H, H, H, 0, 0] });
  assert.equal(attempts, 2, "the spawn loop stops at the failed worker");
  assert.equal(errors.length, 1, "the failure is reported once");
  assert.equal(dones.length, 1);
  assert.equal(dones[0].stopped, true);
  assert.equal(spawns.length, 1, "only the pre-failure worker exists");
  assert.equal(spawns[0].terminated, true, "the pre-failure worker is terminated");
  // A late "ready" or "progress" from the torn-down worker must not be answered
  // with the grind job nor surface a match.
  spawns[0].worker.onmessage?.({ data: { type: "ready" } });
  spawns[0].worker.onmessage?.({ data: { type: "progress", done: 1n, matches: [{ counter: 0n, passphrase: "a", payload: new Uint8Array(66) }] } });
  for (const record of spawns) assert.ok(!record.types.includes("grind"), "no worker ever received the grind job");
  assert.equal(matches.length, 0, "no match is delivered after the failure");
});

test("VanityGrinder pool runs the passphrase grind and reports the full candidate passphrase", async () => {
  // A found passphrase reads as the starting passphrase followed by the
  // counter odometer string, on the key's own path.
  const matches = [];
  const result = await new Promise((resolve, reject) => {
    const grinder = new VanityGrinder({
      onMatch: (match) => matches.push(match),
      onDone: resolve,
      onError: (message) => reject(new Error(message)),
    }, nodeSpawn);
    grinder.start({ method: "passphrase", script: "p2pkh", prefix: "1", start: 0n, count: 62n, workers: 3, passLen: 1, mnemonic: MNEMONIC, passphrase: PASSPHRASE, path: [44 + H, H, H, 0, 0] });
  });
  assert.equal(result.done, 62n);
  assert.equal(result.stopped, false);
  const hit = matches.find((match) => match.counter === 0n);
  assert.equal(hit.passphrase, PASSPHRASE + "a");
  assert.equal(hit.index, null);
  assert.equal(hit.path, "m/44'/0'/0'/0/0");
  assert.equal(hit.address, expectedAddress(PASSPHRASE + "a", "p2pkh", "m/44'/0'/0'/0/0"));
  for (const match of matches) {
    assert.ok(match.passphrase.startsWith(PASSPHRASE));
    assert.equal(match.address, expectedAddress(match.passphrase, "p2pkh", "m/44'/0'/0'/0/0"));
  }
});

test("worker source: chunks adapt so progress arrives early and often", async () => {
  // The passphrase grind is PBKDF2-heavy, so the first chunk is tiny and the
  // rest are sized to a fraction of a second each: a 200-candidate range must
  // report progress several times rather than once at the end.
  const worker = await initWorker();
  try {
    const events = [];
    worker.onmessage = (event) => events.push(event.data);
    worker.postMessage({ type: "grind", mode: 0, key: encoder.encode(MNEMONIC), salt: encoder.encode(PASSPHRASE), path: [84 + H, H, H, 0, 0], counterSlot: NO_SLOT, prefix: "bc1qzzzzzzzz", passLen: 2, start: 0n, count: 200n, script: 2 });
    const done = await awaitDone(events);
    assert.equal(done.type, "done");
    assert.equal(done.done, 200n);
    const progress = events.filter((message) => message.type === "progress");
    assert.ok(progress.length >= 3, `progress reported ${progress.length} times`);
    assert.ok(progress[0].done <= 16n, `the first chunk is small (${progress[0].done})`);
    assert.equal(progress.at(-1).done, 200n);
  } finally {
    await worker.terminate();
  }
});

test("vanityBenchmark samples every method on fixed constants and reports candidates per second", async () => {
  assert.deepEqual(Object.keys(VANITY_BENCHMARK_SAMPLES), ["passphrase", "derivation", "sp"]);
  const rates = await vanityBenchmark(nodeSpawn);
  for (const name of Object.keys(VANITY_BENCHMARK_SAMPLES)) {
    assert.ok(Number.isFinite(rates[name]) && rates[name] > 0, `${name} rate is positive (${rates[name]})`);
  }
  // Stretching a seed per candidate is far slower than three child steps.
  assert.ok(rates.passphrase < rates.derivation, "the passphrase grind is the slow one");
  // The sample never touches session material: the constants live in the
  // module, not in the caller's arguments.
  const vanityJs = readFileSync(join(root, "src/js/vanity.js"), "utf8");
  assert.match(vanityJs, /const BENCHMARK_MNEMONIC = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";/);
  assert.match(vanityJs, /const BENCHMARK_NODE = Uint8Array\.from\(\{ length: 64 \}, \(_, i\) => \(i < 32 \? 1 : 2\)\);/);
  assert.match(vanityJs, /export function vanityBenchmark\(spawn = spawnBlobWorker\) \{/);
});

// Security contract (#399 F3, audit B5): applying a singlesig vanity match
// must save and select the searched script at the searched path, even when
// the source key had a different selected script; a changed source path is
// still refused. Silent Payment matches must not change the source's
// singlesig script selection. Update key additionally fails closed before
// anything is written when the source key no longer carries the identity the
// grind snapshot (its master fingerprint — editing the words or passphrase
// changes it), and when the match's recorded address does not equal the
// address independently re-derived from the key's own words or root at the
// match's concrete path.
// The real Apply Match and Calculate Key controllers call the real wallet
// builder; only form/commit plumbing is replaced. Expected addresses use the
// independent @scure derivation above, not an output copied from the app.
const applyScriptIds = { p2pkh: "bip44", "p2sh-p2wpkh": "bip49", p2wpkh: "bip84", p2tr: "bip86" };
// The master fingerprint Update key anchors a run to, as the app records it.
const applyFingerprintOf = (words, passphrase) => (HDKey.fromMasterSeed(mnemonicToSeedSync(words, passphrase)).fingerprint >>> 0).toString(16).padStart(8, "0");
// The address an honest match records: the derivation grind substitutes the
// found account into the path, and a Silent Payment code covers the match's
// account scan and spend keys (BIP-352).
const applyRecordedAddress = (method, script) => {
  const passphrase = method === "passphrase" ? PASSPHRASE + "a" : PASSPHRASE, account = method === "derivation" ? 3 : 0;
  return script === "sp" ? silentPaymentFor(masterFor(passphrase), account) : expectedAddress(passphrase, script, `m/84'/0'/${account}'/0/0`);
};
// The real pieces these harnesses run. The match verifier is loaded
// optionally: pre-fix sources ship no such function, and their apply path
// then runs unverified — the defect the refusal tests pin.
const applyApiPromise = (async () => {
  const inert = new Proxy(function () {}, { get: (_, key) => key === Symbol.toPrimitive ? () => "" : key === "then" ? undefined : inert, apply: () => inert, construct: () => inert });
  Object.assign(globalThis, { __ENTROPYLAB_TEST_HOOKS__: false, document: inert, window: inert });
  try {
    const api = await loadAppFunctions(["hodlMnemonicWalletWithProgress", "hodlScriptDefinition", "hodlScriptTypes"]);
    let verifyMatch = null;
    try {
      ({ hodlVanityMatchAddress: verifyMatch } = await loadAppFunctions(["hodlVanityMatchAddress"]));
    } catch {
      // Pre-fix sources ship no such function; their apply path runs
      // unverified, which is the defect the refusal tests pin.
    }
    return { ...api, hodlVanityMatchAddress: verifyMatch };
  } finally {
    delete globalThis.document;
    delete globalThis.window;
  }
})();
// One Update key scenario: a key tab for the test mnemonic with the grind's
// snapshot of its fingerprint, and one match recording `address`.
async function vanityApplyHarness({ method, script, address = applyRecordedAddress(method, script) }) {
  const api = await applyApiPromise;
  const app = readFileSync(join(root, "src/js/app.js"), "utf8");
  const extract = name => {
    const match = app.match(new RegExp(`^(?:async )?function ${name}\\([^]*?^}`, "m"));
    assert.ok(match, name);
    return match[0];
  };
  const passphrase = method === "passphrase" ? PASSPHRASE + "a" : PASSPHRASE, index = method === "derivation" ? 3 : null;
  const fingerprint = applyFingerprintOf(MNEMONIC, PASSPHRASE);
  const source = { id: 7, name: "Vanity source", accountId: "bip84", fields: { script: "bip84", pass: PASSPHRASE, purpose: "84'", account: "0'", derivationAccountPath: "m/84'/0'/0'" }, result: { masterIdentity: "before", masterFingerprint: fingerprint, entropy: mnemonicToEntropy(MNEMONIC, bip39English) } };
  const lab = { isLab: true, fields: {} }, runPath = script === "sp" ? [352 + H, H, H] : [84 + H, H, H, 0, 0];
  const run = { sourceKind: "key", sourceId: source.id, sourceLabel: source.name, sourceFingerprint: fingerprint, method, script, passphrase: PASSPHRASE, path: runPath, pathText: vanityPathString(runPath), accountHardened: true };
  const match = { passphrase, index, address, savedTo: "" }, elements = { "calc-card": { hidden: false }, "vanity-error": { textContent: "" } };
  const context = vm.createContext({
    Uint8Array, ArrayBuffer, TextEncoder, TextDecoder,
    VANITY_MAX_INDEX: 0x7fffffff,
    document: { getElementById: id => elements[id] || null },
    hodlKeys: [lab, source], hodlActiveKey: 1, hodlActiveDerivation: null, hodlDerivationGeneration: 0,
    hodlKeyManagerPending: [], hodlJournalGeneration: 0,
    hodlWalletResult: source.result, hodlCommittedResults: new Set(), hodlWalletDatBirthday: "genesis",
    hodlKeyMode: "seed", hodlTargetWordCount: 12, hodlSeedMethod: "words", hodlNetworkChoice: "mainnet",
    // Secure entry stays off here; its wiring is covered in secure-entry-wiring.test.mjs.
    hodlSecureSeedActive: () => false, hodlSecureEntryHasData: () => false, hodlSecureEntryDropKey() {},
    hodlSecureSeedApplies: () => false, hodlSecureEntryBackupRefusal: () => null, hodlSecureKeyOf: () => null, hodlSecureEntryHeld: () => false,
    hodlRenderSecureEntryControl() {}, hodlSeedPicker: null, hodlMountSeedPicker() {},
    hodlSecureDiceActive: () => false, hodlSecureDiceApplies: () => false, hodlSecureDicePad: null, hodlMountSecureDicePad() {},
    hodlVanityMatches: [match], hodlVanityRun: run, hodlVanityApplying: false,
    hodlWorkspace: "vanity", hodlSpSource: "", hodlBip85Source: "", hodlPsbtSource: "", hodlOutEl: { innerHTML: "" },
    hodlScriptTypes: api.hodlScriptTypes, hodlScriptDefinition: api.hodlScriptDefinition,
    hodlVanityPlan: () => ({ node: null, pathPrefix: [], path: runPath }),
    hodlVanityMatchAddress: api.hodlVanityMatchAddress || (() => { throw new Error("the match verifier is not wired"); }),
    hodlTText: (text, values) => String(text).replace(/\{(\w+)\}/g, (mark, key) => String(values?.[key] ?? mark)),
    hodlFillLabFromKey: state => { context.hodlKeys[0] = { ...state, isLab: true, fields: { ...state.fields }, result: null }; return 0; },
    hodlStoredPassphraseBytes: value => encoder.encode(value),
    hodlRestoreKey() {}, hodlRenderKeyTabs() {}, hodlRenderVanityOut() {}, hodlVanitySyncControls() {},
    hodlVanityKeyLabel: state => state.name, hodlVanitySetStatus() {}, hodlVanitySyncSource() {},
    hodlDisposeDroppedWallets() {}, hodlPickSpSessionKey() {}, hodlPickBip85SessionKey() {},
    hodlSetWorkspaceError: (_, spec) => { if (spec) throw new Error(spec.raw || spec.message || "derive failed"); },
    hodlErrorSpecFrom: error => ({ raw: error.message }), hodlAssertDerivationActive() {},
    HodlDerivationCancelledError: class extends Error {},
    hodlNetworkFamily: value => value, hodlPassphraseBip39Enabled: () => false,
    hodlReadAddressWindow: () => ({ start: 0, range: 1 }), hodlReadBranchWindow: () => ({ start: 0, range: 1 }),
    hodlPassphraseFieldBytes: () => Uint8Array.from(context.hodlKeys[context.hodlActiveKey].fields.pass),
    hodlSelectedScriptType: () => context.hodlKeys[context.hodlActiveKey].accountId,
    hodlSelectedSeedInput: () => ({ value: MNEMONIC, extended: false }),
    hodlValidateTargetMnemonic: value => ({ ok: true, words: value.split(" ") }), hodlThrowIfFailed() {},
    hodlReadDerivationPlan: () => {
      const fields = context.hodlKeys[context.hodlActiveKey].fields, account = Number(fields.account.replace("'", ""));
      return { network: "mainnet", coinType: 0, purpose: 84, accountIndex: account, accountPath: `m/84'/0'/${account}'`, originPath: `84h/0h/${account}h`, hardening: { purpose: true, coinType: true, account: true, branch: false, address: false } };
    },
    hodlMnemonicWalletWithProgress: api.hodlMnemonicWalletWithProgress,
    hodlConfirmKeyFingerprint: async () => true,
    hodlSetSelectedScriptType: id => { const state = context.hodlKeys[context.hodlActiveKey]; state.accountId = id; state.fields.script = id; },
    hodlCaptureKey: () => { context.hodlKeys[context.hodlActiveKey].result = context.hodlWalletResult; },
    hodlCommitDerivedKey: () => { const draft = context.hodlKeys[0]; Object.assign(source, { fields: draft.fields, accountId: draft.accountId, result: draft.result }); context.hodlKeys[0] = lab; context.hodlActiveKey = 1; },
    hodlJournalLog() {}, hodlSnapshotKeySummary() {}, hodlJournalCaptureDerivedKey() {}, hodlFocusWalletResult() {},
    hodlDeriveWithProgress: (_, derive) => derive({ setTotal() {}, step() {} }),
    hodlVanityErrorNote: null,
  });
  // The station's real error line: refusals land in #vanity-error as text.
  vm.runInContext(["hodlNote", "hodlFormatNote", "hodlError", "hodlSetVanityError", "hodlCalculateKey", "hodlThrowIfPassphraseRefused", "hodlVanityFarPathWarning", "hodlVanityApplyMatch", "hodlVanityMarkSaved", "hodlVanityKeySignature", "hodlVanityMatchSaved"].map(extract).join("\n"), context);
  return { context, elements, match, source, run };
}

test("Vanity Update Key names the saved match, then an off-standard path, then a far one", async () => {
  const apply = async (method, editRun = () => {}) => {
    const { context, elements, run } = await vanityApplyHarness({ method, script: "p2wpkh" });
    editRun(run);
    let status;
    context.hodlVanitySetStatus = value => { status = value; };
    await context.hodlVanityApplyMatch(0);
    assert.equal(elements["vanity-error"].textContent, "");
    assert.ok(status, "Update Key set a status");
    return status;
  };

  const passphrase = await apply("passphrase");
  assert.equal(Array.isArray(passphrase), false);
  assert.ok(passphrase.key.startsWith("Saved to key {key}: "));

  const derivation = await apply("derivation");
  assert.equal(derivation.length, 2);
  assert.ok(derivation[0].key.startsWith("Saved to key {key}: "));
  assert.ok(derivation[1].key.startsWith("Farther than many wallets look when restoring"));
  assert.equal(derivation[1].vars.account, 3);
  assert.equal(derivation[1].vars.index, 0);

  const offStandard = await apply("derivation", run => { run.nonStandardPath = true; });
  assert.equal(offStandard.length, 3);
  assert.ok(offStandard[0].key.startsWith("Saved to key {key}: "));
  assert.ok(offStandard[1].key.startsWith("This match is not on the standard path"));
  assert.ok(offStandard[2].key.startsWith("Farther than many wallets look when restoring"));
  assert.equal(offStandard[2].vars.account, 3);
  assert.equal(offStandard[2].vars.index, 0);

  const { context, elements, run } = await vanityApplyHarness({ method: "derivation", script: "p2wpkh" });
  run.nonStandardPath = true;
  run.sourceKind = "bip85";
  let childStatus;
  context.hodlVanitySetStatus = value => { childStatus = value; };
  await context.hodlVanityApplyMatch(0);
  assert.equal(elements["vanity-error"].textContent, "A BIP-85 child is fixed by its parent and index. Copy the match instead of changing the child.");
  assert.equal(childStatus, undefined);
});
test("Vanity Update Key preserves the searched script and path across initial purpose matching", async () => {
  for (const method of ["passphrase", "derivation"]) for (const script of [...Object.keys(applyScriptIds), "sp"]) {
    const passphrase = method === "passphrase" ? PASSPHRASE + "a" : PASSPHRASE, index = method === "derivation" ? 3 : null;
    const { context, elements, match, source } = await vanityApplyHarness({ method, script });
    await context.hodlVanityApplyMatch(0);
    const where = `${method}, ${script}`;
    assert.equal(elements["vanity-error"].textContent, "", where);
    assert.ok(match.savedTo, where);
    if (script === "sp") {
      assert.equal(source.accountId, "bip84", `${where}: changed the unrelated singlesig selection`);
      assert.equal(source.result.rootNode.publicExtendedKey, masterFor(passphrase).publicExtendedKey);
    } else {
      const account = source.result.accounts.find(item => item.def.id === applyScriptIds[script]), path = `m/84'/0'/${index ?? 0}'/0/0`;
      assert.equal(account.receive[0].address, expectedAddress(passphrase, script, path), `${where}: saved a different address from the match`);
      assert.equal(account.receive[0].path, path, where);
      assert.equal(source.accountId, applyScriptIds[script], `${where}: did not select the saved script`);
      assert.equal(source.fields.script, applyScriptIds[script], where);
      assert.equal(source.result.purposeMatch === true, script === "p2wpkh", where);
    }
  }
});
test("Vanity Update Key passes the source key's own network into the update", async () => {
  const { context, source } = await vanityApplyHarness({ method: "passphrase", script: "p2wpkh" });
  let call;
  context.hodlCalculateKey = async (progress, action, options) => {
    call = { action, options };
    return false;
  };
  context.hodlDeriveWithProgress = (_, derive) => {
    source.result.network = "regtest";
    return derive({ setTotal() {}, step() {} });
  };
  await context.hodlVanityApplyMatch(0);
  assert.equal(call?.action, "update");
  assert.equal(call?.options?.networkChoice, "regtest");
});

// Audit B5: a match record whose address does not correspond to its own
// counter/passphrase (a worker-side record/payload mismatch) must not be
// written to the key. The refusal happens before anything is written.
test("Vanity Update Key refuses a match whose recorded address the key does not derive (B5)", async () => {
  for (const method of ["passphrase", "derivation"]) {
    // The recorded address belongs to a different passphrase: valid, but not
    // what this match's counter/passphrase derives.
    const wrong = expectedAddress(PASSPHRASE + "z", "p2wpkh", method === "derivation" ? "m/84'/0'/3'/0/0" : undefined);
    const { context, elements, match, source } = await vanityApplyHarness({ method, script: "p2wpkh", address: wrong });
    await context.hodlVanityApplyMatch(0);
    const where = `${method}: an inconsistent match record`;
    assert.notEqual(elements["vanity-error"].textContent, "", `${where} raised no refusal`);
    assert.equal(match.savedTo, "", `${where} was reported saved`);
    assert.equal(source.fields.pass, PASSPHRASE, `${where} still wrote the match's passphrase`);
    assert.equal(source.result.masterIdentity, "before", `${where} replaced the key's wallet`);
  }
});
// Audit B5: the grind survives navigation, so the source key can be edited
// while it runs; the run is anchored to the key's master fingerprint at
// start, and applying onto a changed key is refused before anything is
// written — the path-components check cannot see a words edit.
test("Vanity Update Key refuses once the source key has changed since the grind started (B5)", async () => {
  const changedWords = Array(23).fill("abandon").join(" ") + " art";
  for (const method of ["passphrase", "derivation"]) {
    const { context, elements, match, source } = await vanityApplyHarness({ method, script: "p2wpkh" });
    // The mid-grind edit: other words, so another key — entropy and master
    // fingerprint change together, and the fingerprint is the anchor.
    source.result.entropy = mnemonicToEntropy(changedWords, bip39English);
    source.result.masterFingerprint = applyFingerprintOf(changedWords, PASSPHRASE);
    await context.hodlVanityApplyMatch(0);
    const where = `${method}: a match applied onto a re-keyed key`;
    assert.notEqual(elements["vanity-error"].textContent, "", `${where} raised no refusal`);
    assert.equal(match.savedTo, "", `${where} was reported saved`);
    assert.equal(source.fields.pass, PASSPHRASE, `${where} still wrote the match's passphrase`);
    assert.equal(source.result.masterIdentity, "before", `${where} replaced the key's wallet`);
  }
});
// Companion to the B5 anchor: a passphrase grind's first Update key writes a
// new passphrase, so the key's master fingerprint changes to the identity the
// run just wrote — the run must re-anchor to it, or every further honest
// match from the same run is refused (#859 review). An edit made after the
// apply moves the fingerprint again and must still be refused.
test("Vanity Update Key applies a second honest match from the same run, and still refuses a later edit (B5)", async () => {
  for (const method of ["passphrase", "derivation"]) {
    const { context, elements, match, source } = await vanityApplyHarness({ method, script: "p2wpkh" });
    const secondPass = PASSPHRASE + "b";
    const second = method === "passphrase"
      ? { passphrase: secondPass, index: null, address: expectedAddress(secondPass, "p2wpkh", "m/84'/0'/0'/0/0"), savedTo: "" }
      : { passphrase: PASSPHRASE, index: 4, address: expectedAddress(PASSPHRASE, "p2wpkh", "m/84'/0'/4'/0/0"), savedTo: "" };
    context.hodlVanityMatches.push(second);
    await context.hodlVanityApplyMatch(0);
    const first = `${method}: the first match`;
    assert.equal(elements["vanity-error"].textContent, "", first);
    assert.ok(match.savedTo, `${first} was not saved`);
    elements["vanity-error"].textContent = "";
    await context.hodlVanityApplyMatch(1);
    assert.equal(elements["vanity-error"].textContent, "", `${method}: the second honest match`);
    assert.ok(second.savedTo, `${method}: the second honest match was refused`);
    assert.equal(match.savedTo, "", method + ": applying the second match must unsave the first");
    if (method === "passphrase") {
      // An edit after the apply moves the key off the re-anchored identity.
      source.result.masterFingerprint = "00000000";
      const third = { passphrase: secondPass, index: null, address: second.address, savedTo: "" };
      context.hodlVanityMatches.push(third);
      elements["vanity-error"].textContent = "";
      await context.hodlVanityApplyMatch(2);
      assert.notEqual(elements["vanity-error"].textContent, "", `${method}: a match applied onto a re-keyed key after the re-anchor raised no refusal`);
      assert.equal(third.savedTo, "", `${method}: the post-edit match was reported saved`);
    }
  }
});

// Audit L10: the PSBT session is loaded by key id ("key:{id}") but the vanity
// apply refreshed only the SP and BIP-85 sessions, so an updated key left the
// PSBT station holding the OLD seed while its session line kept naming the
// key. The apply must reload the PSBT session too — and if the key's new
// shape has no session material, fall back to inspect-only instead of
// aborting the apply.
test("Vanity Update Key reloads a PSBT session loaded from the updated key (audit L10)", async () => {
  const { context, elements, source } = await vanityApplyHarness({ method: "passphrase", script: "p2wpkh" });
  context.hodlPsbtSource = "key:7";
  const reloaded = [];
  context.hodlUseActiveKeyForPsbt = (state) => reloaded.push(state);
  await context.hodlVanityApplyMatch(0);
  assert.equal(elements["vanity-error"].textContent, "", "the apply failed");
  assert.deepEqual(reloaded, [source], "the PSBT session was not reloaded from the updated key");
});
test("Vanity Update Key leaves the PSBT session inspect-only when the key has no session material (audit L10)", async () => {
  const { context, elements, match } = await vanityApplyHarness({ method: "passphrase", script: "p2wpkh" });
  context.hodlPsbtSource = "key:7";
  context.hodlUseActiveKeyForPsbt = () => { throw new Error("no session material"); };
  let wiped = 0;
  context.hodlPsbtWipeMem = () => { wiped += 1; };
  context.hodlPaintPsbtSession = () => {};
  context.hodlSyncPsbtControls = () => {};
  await context.hodlVanityApplyMatch(0);
  assert.equal(elements["vanity-error"].textContent, "", "the session reload failure must not abort the apply");
  assert.ok(match.savedTo, "the match was not saved");
  assert.equal(wiped, 1, "the stale session must be wiped to inspect-only");
});

// The chunk loop yields with setTimeout, outside onmessage's try/catch. If a
// later chunk throws (WASM trap, allocation failure), the worker used to die
// silently with the mnemonic/node still in its persistent buffers. The
// deferred chunk must wipe those buffers and report the error instead.
test("a deferred grind chunk that throws wipes the key buffers and reports", async () => {
  const posted = [];
  const buffer = new ArrayBuffer(1 << 16);
  const allocations = [];
  let next = 16;
  let calls = 0;
  const exports = {
    memory: { buffer },
    vanity_alloc(size) {
      const at = next;
      allocations.push({ at, size });
      next += size + 8;
      return at;
    },
    vanity_grind(_mode, _keyPtr, _keyLen, _saltPtr, _saltLen, _pathPtr, _pathLen, _slot, _prefixPtr, _prefixLen, _passLen, _cursor, chunk, outPtr) {
      calls += 1;
      if (calls === 2) throw new Error("grind failed");
      const header = new DataView(buffer, outPtr, 12);
      header.setBigUint64(0, BigInt(chunk), true); // a full chunk: keep looping
      header.setUint32(8, 0, true); // no records
      return 0;
    },
  };
  const context = vm.createContext({
    TextEncoder, TextDecoder, setTimeout, clearTimeout,
    self: {},
    postMessage: (message) => posted.push(message),
    WebAssembly: { instantiate: () => Promise.resolve({ instance: { exports } }) },
  });
  vm.runInContext(VANITY_WORKER_SOURCE, context);
  context.self.onmessage({ data: { type: "init", wasm: new ArrayBuffer(0) } });
  await new Promise((resolve) => setTimeout(resolve, 0));
  const message = vm.runInContext(
    `({ type: "grind", mode: 0, key: new Uint8Array([1, 2, 3]), salt: new Uint8Array([4, 5]), path: [0], count: 64, start: 0, prefix: "bc1q", passLen: 1, script: 0 })`,
    context,
  );
  context.self.onmessage({ data: message });
  await new Promise((resolve) => setTimeout(resolve, 20));
  const error = posted.find((entry) => entry.type === "error");
  assert.equal(error?.message, "grind failed", "the deferred failure was not reported");
  assert.equal(calls, 2, "the second chunk did not run");
  const [, salt, key] = allocations;
  const bytes = new Uint8Array(buffer);
  assert.ok(bytes.slice(salt.at, salt.at + salt.size).every((byte) => byte === 0), "the starting passphrase was left in the worker heap");
  assert.ok(bytes.slice(key.at, key.at + key.size).every((byte) => byte === 0), "the mnemonic/node bytes were left in the worker heap");
});

// A counter field reads only the digits a counter limit can need: a pasted run
// of digits reached BigInt whole on every keystroke (red-team sweep 0eed735,
// part12 #4). Every limit is below 10^20, so a longer number is refused the
// same way the first out-of-range one is.
test("a very long vanity counter is refused without BigInt reading every digit", async () => {
  const values = {}, lengths = [];
  let method = "derivation";
  const { hodlVanityParseFields } = await loadAppFunctions(["hodlVanityParseFields"], { stubs: {
    document: { getElementById: (id) => ({ value: values[id] ?? "" }) },
    hodlVanityMethod: () => method,
    hodlVanityScriptId: () => "p2wpkh",
    hodlVanityPrefixValue: () => "bc1qa",
    BigInt: (text) => { lengths.push(String(text).length); return BigInt(text); },
  } });
  const errorFor = (start, count) => {
    Object.assign(values, method === "derivation" ? { "vanity-account-start": start, "vanity-account-count": count } : { "vanity-start": start, "vanity-count": count });
    try {
      hodlVanityParseFields();
    } catch (error) {
      assert.ok(!(error instanceof TypeError) && !(error instanceof ReferenceError), String(error));
      return error.message;
    }
    return null;
  };
  const million = 1_000_000;
  for (const kind of ["derivation", "passphrase"]) {
    method = kind;
    values["vanity-length"] = "8";
    Object.assign(values, kind === "derivation" ? { "vanity-account-start": "0".repeat(million) + "5", "vanity-account-count": "1" } : { "vanity-start": "0".repeat(million) + "5", "vanity-count": "1" });
    assert.equal(hodlVanityParseFields().start, 5n, `${kind}: leading zeros keep the value`);
    const firstTooLarge = kind === "derivation" ? "2147483648" : String(62n ** 8n);
    assert.ok(errorFor(firstTooLarge, "1"), `${kind}: the first start past the limit is refused`);
    assert.equal(errorFor("9".repeat(million), "1"), errorFor(firstTooLarge, "1"), `${kind}: a million-digit start is refused the same way`);
    assert.equal(errorFor("0", "9".repeat(million)), errorFor("0", firstTooLarge + "0"), `${kind}: a million-digit range is refused the same way`);
  }
  assert.ok(Math.max(...lengths) <= 21, `BigInt read at most 21 characters, not ${Math.max(...lengths)}`);
  method = "derivation";
  assert.equal(errorFor("2147483647", "1"), null, "the last account index still parses");
  assert.equal(hodlVanityParseFields().start, 2147483647n);
});

// For passphrases of 12 characters or more the counter space (62^n) passes
// 10^20, but every limit is capped at the 64-bit counter, which is below it,
// so the 10^20 a 21-digit counter is read as is still refused (#1477 r2 gate,
// GLM).
test("a 21-digit vanity counter is refused for long passphrases too", async () => {
  const values = { "vanity-length": "12", "vanity-count": "1" };
  const { hodlVanityParseFields } = await loadAppFunctions(["hodlVanityParseFields"], { stubs: {
    document: { getElementById: (id) => ({ value: values[id] ?? "" }) },
    hodlVanityMethod: () => "passphrase",
    hodlVanityScriptId: () => "p2wpkh",
    hodlVanityPrefixValue: () => "bc1qa",
  } });
  const errorFor = (start, count = "1") => {
    Object.assign(values, { "vanity-start": start, "vanity-count": count });
    try {
      hodlVanityParseFields();
    } catch (error) {
      return error.message;
    }
    return null;
  };
  const top = String((1n << 64n) - 1n);
  for (const length of ["12", "20"]) {
    values["vanity-length"] = length;
    assert.ok(errorFor(top), `length ${length}: the 64-bit top is refused`);
    assert.equal(errorFor("1" + "0".repeat(20)), errorFor(top), `length ${length}: a 21-digit start is refused the same way`);
    assert.equal(errorFor("0", "9".repeat(25)), errorFor("0", top + "0"), `length ${length}: a 25-digit range is refused the same way`);
  }
});

test("the Vanity key chip refuses selecting a refused key and still releases one", async () => {
  const previous = globalThis.hodlFileLock;
  globalThis.hodlFileLock = { fileRefusal: () => "online lock refusal" };
  try {
    const errors = [];
    let cancels = 0, method = "passphrase";
    const api = await loadAppFunctions(["hodlPickVanitySessionKey"], {
      stubs: {
        hodlError: (text) => new Error(String(text)),
        hodlErrorSpecFrom: (error) => ({ raw: String(error?.message ?? error) }),
        hodlSetVanityError: (spec) => errors.push(spec),
        hodlVanityCancel: () => { cancels += 1; },
        hodlVanityClearResults: () => {},
        hodlVanitySyncSource: () => {},
        hodlRefreshStationKeyPickers: () => {},
        hodlVanityMethod: () => method,
        hodlResultHasSeed: (result) => Boolean(result?.entropy),
      },
      settable: ["hodlVanitySource"],
    });
    const refused = { id: 4, name: "Refused", fields: { pass: "" }, result: { passphraseUsed: true, entropy: new Uint8Array(16) }, passphraseRefused: true };
    const plain = { id: 5, name: "Plain", fields: { pass: "" }, result: { passphraseUsed: false } };
    // The source itself is module state; a pick that goes ahead always
    // cancels the running grind first, so the cancel count shows the outcome.
    api.__set.hodlVanitySource("");
    api.hodlPickVanitySessionKey(refused);
    assert.equal(cancels, 0, "a refused key was selected");
    assert.equal(errors.at(-1)?.raw, "online lock refusal");
    errors.length = 0;
    api.hodlPickVanitySessionKey(plain);
    assert.equal(cancels, 1, "an intentionally blank, unrefused key was not selected");
    assert.equal(errors.filter(Boolean).length, 0);
    // A refused key already selected (refused after it was picked) can be released.
    api.__set.hodlVanitySource("key:4");
    api.hodlPickVanitySessionKey(refused);
    assert.equal(cancels, 2, "the refused key could not be released");
    assert.equal(errors.filter(Boolean).length, 0, "releasing showed a refusal");
    // Every grind ends in Update key, which re-derives from the stored
    // passphrase: a kept root does not make the key selectable for any method.
    method = "derivation";
    api.__set.hodlVanitySource("");
    api.hodlPickVanitySessionKey({ ...refused, id: 6, result: { ...refused.result, rootNode: {} } });
    assert.equal(cancels, 2, "a refused key with a kept root was selected for the derivation grind");
  } finally {
    if (previous === undefined) delete globalThis.hodlFileLock;
    else globalThis.hodlFileLock = previous;
  }
});

test("vanity planning refuses a refused or lost passphrase before building a root", async () => {
  const appSource = readFileSync(join(root, "src/js/app.js"), "utf8");
  const guards = ["hodlKeyPassphraseUnusable", "hodlThrowIfKeyPassphraseUnusable"]
    .filter((name) => appSource.includes(`function ${name}(`));
  const previous = globalThis.hodlFileLock;
  globalThis.hodlFileLock = { fileRefusal: () => "online lock refusal" };
  try {
    let roots = 0;
    const parent = {
      hasPrivateKey: true,
      privateKey: new Uint8Array(32).fill(7),
      chainCode: new Uint8Array(32).fill(8),
      wipePrivateData() {},
    };
    const sessionRoot = { derive: () => parent, wipePrivateData() {} };
    const api = await loadAppFunctions(["hodlVanityPlan", ...guards], {
      stubs: {
        hodlError: (text) => new Error(String(text)),
        hodlVanityKeyLabel: (state) => state.name,
        hodlPassphraseText: (value) => typeof value === "string" ? value : new TextDecoder().decode(value || new Uint8Array()),
        hodlResultHasSeed: () => true,
        hodlResultHasRoot: () => false,
        hodlSeedSessionRoot: (_result, passphrase) => {
          roots += 1;
          assert.equal(passphrase, "");
          return sessionRoot;
        },
      },
    });
    const fields = () => ({
      derivationAccountPath: "m/84'/0'/0'",
      branchStart: 0,
      addressStart: 0,
      branchHarden: false,
      addressHarden: false,
      pass: "",
    });
    const state = (overrides = {}) => ({
      id: 7,
      name: "Vanity source",
      fields: fields(),
      result: { masterFingerprint: "73c5da0a", passphraseUsed: false },
      ...overrides,
    });
    assert.throws(() => api.hodlVanityPlan(state({ passphraseRefused: true }), "derivation", "p2wpkh"), /online lock refusal/);
    assert.equal(roots, 0, "a refused key reached the session-root builder");
    // The passphrase grind starts from the stored passphrase without building
    // a root: it must refuse the same keys.
    assert.throws(() => api.hodlVanityPlan(state({ passphraseRefused: true }), "passphrase", "p2wpkh"), /online lock refusal/,
      "a refused key's emptied passphrase started a passphrase grind");
    assert.throws(() => api.hodlVanityPlan(state({
      fields: { ...fields(), pass: new Uint8Array(0) },
      result: { masterFingerprint: "73c5da0a", passphraseUsed: true },
    }), "passphrase", "p2wpkh"), /online lock refusal/, "a lost passphrase started a passphrase grind");
    assert.throws(() => api.hodlVanityPlan(state({
      fields: { ...fields(), pass: new Uint8Array(0) },
      result: { masterFingerprint: "73c5da0a", passphraseUsed: true },
    }), "derivation", "p2wpkh"), /online lock refusal/);
    assert.equal(roots, 0, "a lost passphrase was used as the grind's blank starting passphrase");
    assert.throws(() => api.hodlVanityPlan(state({ passphraseRefused: true, result: { masterFingerprint: "73c5da0a", rootNode: {} } }), "passphrase", "p2wpkh"),
      /online lock refusal/, "a kept root let the passphrase grind extend an emptied passphrase");
    // Update key re-derives from the stored passphrase, so a kept root does not
    // make a refused key safe to grind by derivation either.
    assert.throws(() => api.hodlVanityPlan(state({ passphraseRefused: true, result: { masterFingerprint: "73c5da0a", rootNode: {} } }), "derivation", "p2wpkh"),
      /online lock refusal/, "a kept root let a derivation grind start whose Update key would re-derive blank");
    assert.equal(roots, 0);
    const plan = api.hodlVanityPlan(state(), "derivation", "p2wpkh");
    assert.equal(roots, 1, "an intentionally empty, unrefused passphrase must still plan");
    assert.equal(plan.passphrase, "");
    assert.equal(plan.node.length, 64);
  } finally {
    if (previous === undefined) delete globalThis.hodlFileLock;
    else globalThis.hodlFileLock = previous;
  }
});

// The non-standard-path flag: the pure classifier decides from the script id
// and the whole run path (hardened bits included), for either method.
// Expected values are the contract's own rules, written out by hand — the
// type's own BIP-44/49/84/86 purpose, coin type 0' or 1', a hardened account,
// branch 0 or 1, and an unhardened index; Silent Payments require purpose
// 352' (BIP-352) and judge the first three steps. Account numbers and address
// indexes are "far", not off standard.
test("hodlVanityPathIsNonStandard flags off-standard paths, not merely far ones", async () => {
  const { hodlVanityPathIsNonStandard } = await loadAppFunctions(["hodlVanityPathIsNonStandard"]);
  // Each address type on its own purpose, coin type 0', account 0', branch 0, index 0.
  assert.equal(hodlVanityPathIsNonStandard("p2wpkh", [84 + H, H, H, 0, 0]), false);
  assert.equal(hodlVanityPathIsNonStandard("p2tr", [86 + H, H, H, 0, 0]), false);
  assert.equal(hodlVanityPathIsNonStandard("p2pkh", [44 + H, H, H, 0, 0]), false);
  assert.equal(hodlVanityPathIsNonStandard("p2sh-p2wpkh", [49 + H, H, H, 0, 0]), false);
  // Test networks use coin type 1'; branch 1 and index 19 are also scanned.
  assert.equal(hodlVanityPathIsNonStandard("p2wpkh", [84 + H, 1 + H, H, 0, 0]), false);
  assert.equal(hodlVanityPathIsNonStandard("p2wpkh", [84 + H, H, H, 1, 19]), false);
  // A Taproot match sitting on the Native SegWit purpose.
  assert.equal(hodlVanityPathIsNonStandard("p2tr", [84 + H, H, H, 0, 0]), true);
  // Account 1 is far, not off standard; a lost hardened mark is off standard.
  assert.equal(hodlVanityPathIsNonStandard("p2wpkh", [84 + H, H, 1 + H, 0, 0]), false);
  assert.equal(hodlVanityPathIsNonStandard("p2wpkh", [84, H, H, 0, 0]), true);
  assert.equal(hodlVanityPathIsNonStandard("p2wpkh", [84 + H, H, 0, 0, 0]), true);
  // Coin type, branch, and index hardening take part in the decision.
  assert.equal(hodlVanityPathIsNonStandard("p2wpkh", [84 + H, 0, H, 0, 0]), true);
  assert.equal(hodlVanityPathIsNonStandard("p2wpkh", [84 + H, 2 + H, H, 0, 0]), true);
  assert.equal(hodlVanityPathIsNonStandard("p2wpkh", [84 + H, H, H, 7, 0]), true);
  assert.equal(hodlVanityPathIsNonStandard("p2wpkh", [84 + H, H, H, H, 0]), true);
  assert.equal(hodlVanityPathIsNonStandard("p2wpkh", [84 + H, H, H, 0, 5000]), false);
  assert.equal(hodlVanityPathIsNonStandard("p2wpkh", [84 + H, H, H, 0, 19]), false);
  assert.equal(hodlVanityPathIsNonStandard("p2wpkh", [84 + H, H, H, 0, 20]), false);
  assert.equal(hodlVanityPathIsNonStandard("p2wpkh", [84 + H, H, H, 0, 0x80000000]), true);
  assert.equal(hodlVanityPathIsNonStandard("p2wpkh", [84 + H, H, H, 0, 0x80000005]), true);
  assert.equal(hodlVanityPathIsNonStandard("p2wpkh", [84 + H, H, H, 0, 0x7fffffff]), false);
  // Every component must be an integer from 0 to 0xffffffff.
  assert.equal(hodlVanityPathIsNonStandard("p2wpkh", [0x100000000 + 84 + H, H, H, 0, 0]), true);
  assert.equal(hodlVanityPathIsNonStandard("p2wpkh", [84 + H, 0x100000000 + H, H, 0, 0]), true);
  assert.equal(hodlVanityPathIsNonStandard("p2wpkh", [84 + H, H, 0x100000000 + H, 0, 0]), true);
  assert.equal(hodlVanityPathIsNonStandard("p2wpkh", [84 + H, H, H, 0x100000000, 0]), true);
  assert.equal(hodlVanityPathIsNonStandard("p2wpkh", [84 + H, H, H, 0, 0x100000000]), true);
  assert.equal(hodlVanityPathIsNonStandard("p2wpkh", [84 + H, H, H, 0, -1]), true);
  assert.equal(hodlVanityPathIsNonStandard("p2wpkh", [84 + H, H, H, 0, 0.5]), true);
  assert.equal(hodlVanityPathIsNonStandard("p2wpkh", [84 + H, H, H, 0, "0"]), true);
  assert.equal(hodlVanityPathIsNonStandard("p2wpkh", [84 + H, H, NaN, 0, 0]), true);
  assert.equal(hodlVanityPathIsNonStandard("p2wpkh", [84 + H, H, 0xffffffff, 0, 0]), false);
  // An address path must have exactly five steps.
  assert.equal(hodlVanityPathIsNonStandard("p2wpkh", [84 + H, H, H, 0, 0, 0]), true);
  assert.equal(hodlVanityPathIsNonStandard("p2wpkh", [84 + H, H, H]), true);
  // Silent Payments require purpose 352' and judge three steps; a longer path
  // is allowed.
  assert.equal(hodlVanityPathIsNonStandard("sp", [352 + H, H, H]), false);
  assert.equal(hodlVanityPathIsNonStandard("sp", [352 + H, H, 3 + H]), false);
  assert.equal(hodlVanityPathIsNonStandard("sp", [352 + H, 0, H]), true);
  assert.equal(hodlVanityPathIsNonStandard("sp", [352 + H, H, H, 0, 0]), false);
  assert.equal(hodlVanityPathIsNonStandard("sp", [84 + H, H, H]), true);
  assert.equal(hodlVanityPathIsNonStandard("sp", [351 + H, H, H]), true);
  assert.equal(hodlVanityPathIsNonStandard("sp", [353 + H, H, H]), true);
  assert.equal(hodlVanityPathIsNonStandard("sp", [352, H, H]), true);
  assert.equal(hodlVanityPathIsNonStandard("sp", [352 + H, 1 + H, H]), false);
  assert.equal(hodlVanityPathIsNonStandard("sp", [352 + H, 2 + H, H]), true);
  assert.equal(hodlVanityPathIsNonStandard("sp", [352 + H, H, 0]), true);
  assert.equal(hodlVanityPathIsNonStandard("sp", [0x100000000 + 352 + H, H, H]), true);
  assert.equal(hodlVanityPathIsNonStandard("sp", [352 + H, H, 0x100000000 + H]), true);
  assert.equal(hodlVanityPathIsNonStandard("sp", [352 + H, H, H, 0x100000000]), true);
  assert.equal(hodlVanityPathIsNonStandard("sp", [352 + H, H]), true);
  assert.equal(hodlVanityPathIsNonStandard("sp", [352 + H, H, H, -1]), true);
  // Unknown type or malformed path: say more, not less.
  assert.equal(hodlVanityPathIsNonStandard("p2unknown", [84 + H, H, H, 0, 0]), true);
  assert.equal(hodlVanityPathIsNonStandard("constructor", [84 + H, H, H, 0, 0]), true);
  assert.equal(hodlVanityPathIsNonStandard("toString", [84 + H, H, H, 0, 0]), true);
  assert.equal(hodlVanityPathIsNonStandard("__proto__", [84 + H, H, H, 0, 0]), true);
  assert.equal(hodlVanityPathIsNonStandard(undefined, [84 + H, H, H, 0, 0]), true);
  assert.equal(hodlVanityPathIsNonStandard("p2wpkh", [84 + H, H]), true);
});

test("the vanity results far-path note follows the listed matches and the run path", async () => {
  const { hodlVanityFarPathWarning, hodlVanityResultsFarPathNotes } = await loadAppFunctions(["hodlVanityFarPathWarning", "hodlVanityResultsFarPathNotes"], { stubs: {
    hodlNote: (key, values) => ({ key, values }),
  } });
  const farKey = "Farther than many wallets look when restoring";
  const run = (method, path, script = "p2wpkh", sourceKind = "key") => ({ method, path, script, sourceKind });
  const standard = [84 + H, H, H, 0, 0];
  const far = [84 + H, H, H, 0, 5000];

  // An account search looks at its listed matches, not at other found rows.
  assert.equal(hodlVanityResultsFarPathNotes(run("derivation", standard), [{ index: 0 }]).length, 0);
  const accounts = hodlVanityResultsFarPathNotes(run("derivation", standard), [{ index: 0 }, { index: 3 }]);
  assert.equal(accounts.length, 1);
  assert.ok(accounts[0].key.startsWith("Matches in account 1 or higher"));
  assert.equal(accounts[0].values, undefined);

  const farZero = hodlVanityResultsFarPathNotes(run("derivation", far), [{ index: 0 }]);
  assert.equal(farZero.length, 1);
  assert.ok(farZero[0].key.startsWith(farKey));
  assert.equal(farZero[0].values.account, 0);
  assert.equal(farZero[0].values.index, 5000);

  const accountSearchIndexTwenty = hodlVanityResultsFarPathNotes(run("derivation", [84 + H, H, H, 0, 20]), [{ index: 0 }]);
  assert.equal(accountSearchIndexTwenty.length, 1);
  assert.ok(accountSearchIndexTwenty[0].key.startsWith(farKey));
  assert.equal(accountSearchIndexTwenty[0].values.account, 0);
  assert.equal(accountSearchIndexTwenty[0].values.index, 20);
  assert.equal(hodlVanityResultsFarPathNotes(run("derivation", [84 + H, H, H, 0, 19]), [{ index: 0 }]).length, 0);

  const customSearchNotes = hodlVanityResultsFarPathNotes(run("derivation", [84 + H, H, H, 7, 0, 20]), [{ index: 0 }]);
  assert.equal(customSearchNotes.length, 1);
  assert.ok(customSearchNotes[0].key.startsWith(farKey));
  assert.equal(customSearchNotes[0].values.account, 0);
  assert.equal(customSearchNotes[0].values.index, 20);
  assert.equal(hodlVanityResultsFarPathNotes(run("derivation", [84 + H, H, H, 7, 20, 0]), [{ index: 0 }]).length, 0);
  assert.equal(hodlVanityResultsFarPathNotes(run("derivation", [84 + H, H, H, 20]), [{ index: 0 }]).length, 0);
  assert.equal(hodlVanityResultsFarPathNotes(run("derivation", [84 + H, H, H, 20]), [{ index: 3 }]).length, 1);

  const farAccounts = hodlVanityResultsFarPathNotes(run("derivation", far), [{ index: 7 }, { index: 3 }]);
  assert.equal(farAccounts.length, 2);
  assert.ok(farAccounts[0].key.startsWith(farKey));
  assert.equal(farAccounts[0].values.account, 3);
  assert.equal(farAccounts[0].values.index, 5000);
  assert.ok(farAccounts[1].key.startsWith("Matches in account 1 or higher"));
  assert.equal(farAccounts[1].values, undefined);
  assert.equal(hodlVanityResultsFarPathNotes(run("derivation", far), []).length, 0);

  const silentAccounts = hodlVanityResultsFarPathNotes(run("derivation", [352 + H, H, H], "sp"), [{ index: 3 }]);
  assert.equal(silentAccounts.length, 1);
  assert.ok(silentAccounts[0].key.startsWith("Matches in account 1 or higher"));
  assert.equal(silentAccounts[0].values, undefined);

  // A BIP-85 child gets neither account-search nor passphrase far notes.
  assert.equal(hodlVanityResultsFarPathNotes(run("derivation", far, "p2wpkh", "bip85"), [{ index: 3 }]).length, 0);
  assert.equal(hodlVanityResultsFarPathNotes(run("passphrase", [84 + H, H, 1 + H, 0, 0], "p2wpkh", "bip85"), []).length, 0);
  assert.ok(!hodlVanityFarPathWarning(run("passphrase", far, "p2wpkh", "bip85")));
  const directKeyFar = hodlVanityFarPathWarning(run("passphrase", far, "p2wpkh", "key"));
  assert.ok(directKeyFar.key.startsWith(farKey));
  assert.equal(directKeyFar.values.account, 0);
  assert.equal(directKeyFar.values.index, 5000);

  // A passphrase search uses its own path: account 1 and index 20 are far,
  // while index 19 on account 0 remains inside the usual restore window.
  const accountOne = hodlVanityResultsFarPathNotes(run("passphrase", [84 + H, H, 1 + H, 0, 0]), []);
  assert.equal(accountOne.length, 1);
  assert.ok(accountOne[0].key.startsWith(farKey));
  assert.equal(accountOne[0].values.account, 1);
  assert.equal(accountOne[0].values.index, 0);
  const indexTwenty = hodlVanityResultsFarPathNotes(run("passphrase", [84 + H, H, H, 0, 20]), []);
  assert.equal(indexTwenty.length, 1);
  assert.ok(indexTwenty[0].key.startsWith(farKey));
  assert.equal(indexTwenty[0].values.account, 0);
  assert.equal(indexTwenty[0].values.index, 20);
  assert.equal(hodlVanityResultsFarPathNotes(run("passphrase", [84 + H, H, H, 0, 19]), []).length, 0);

  const customPathNotes = hodlVanityResultsFarPathNotes(run("passphrase", [84 + H, H, H, 7, 0, 20]), []);
  assert.equal(customPathNotes.length, 1);
  assert.ok(customPathNotes[0].key.startsWith(farKey));
  assert.equal(customPathNotes[0].values.account, 0);
  assert.equal(customPathNotes[0].values.index, 20);
  assert.equal(hodlVanityResultsFarPathNotes(run("passphrase", [84 + H, H, H, 7, 20, 0]), []).length, 0);
  assert.equal(hodlVanityResultsFarPathNotes(run("passphrase", [84 + H, H, H, 7, 0, 19]), []).length, 0);
  assert.equal(hodlVanityResultsFarPathNotes(run("passphrase", [84 + H, H, H, 20]), []).length, 0);

  // Silent Payments have no address index in the run path or note values.
  const silent = hodlVanityResultsFarPathNotes(run("passphrase", [352 + H, H, 3 + H], "sp"), []);
  assert.equal(silent.length, 1);
  assert.ok(silent[0].key.startsWith(farKey));
  assert.equal(silent[0].values.account, 3);
  assert.equal(silent[0].values.index, undefined);

  // Update Key reports the account of the match actually saved.
  const matchThree = hodlVanityFarPathWarning(run("derivation", standard), { index: 3 });
  assert.ok(matchThree.key.startsWith(farKey));
  assert.equal(matchThree.values.account, 3);
  assert.equal(matchThree.values.index, 0);
  assert.equal(hodlVanityFarPathWarning(run("derivation", standard), { index: 0 }), null);
});

test("Vanity Update Key status formats one, two, and three notes and re-formats the whole list", () => {
  const app = readFileSync(join(root, "src/js/app.js"), "utf8");
  const extract = name => {
    const match = app.match(new RegExp(`^function ${name}\\([^]*?^}`, "m"));
    assert.ok(match, name);
    return match[0];
  };
  const status = { textContent: "" };
  let locale = "en";
  let formatted = [];
  const context = vm.createContext({
    document: { getElementById: id => id === "vanity-status" ? status : null },
    hodlVanityStatusNote: null,
    hodlVanityErrorNote: null,
    hodlFormatNote: note => {
      formatted.push(note);
      return `${locale}:${note.key}`;
    },
    hodlVanitySyncScriptNote() {},
    hodlVanitySyncSource() {},
    hodlRenderVanityOut() {},
    hodlSetVanityError() {},
  });
  vm.runInContext(["hodlVanitySetStatus", "hodlRefreshVanityLocale"].map(extract).join("\n"), context);
  const saved = { key: "saved", values: { key: "K" } };
  const offStandard = { key: "off-standard" };
  const far = { key: "far", values: { account: 1, index: 20 } };

  context.hodlVanitySetStatus(saved);
  assert.equal(context.hodlVanityStatusNote, saved, "a single note is retained as given");
  assert.equal(status.textContent, "en:saved");

  const two = [saved, offStandard];
  context.hodlVanitySetStatus(two);
  assert.equal(context.hodlVanityStatusNote, two, "the note list is retained as given");
  assert.equal(status.textContent, "en:saved en:off-standard");

  const three = [saved, offStandard, far];
  context.hodlVanitySetStatus(three);
  assert.equal(context.hodlVanityStatusNote, three);
  assert.equal(status.textContent, "en:saved en:off-standard en:far");
  assert.deepEqual(context.hodlVanityStatusNote[2].values, { account: 1, index: 20 });
  assert.deepEqual(formatted.slice(-3), three, "each note is formatted separately");

  locale = "fr";
  formatted = [];
  context.hodlRefreshVanityLocale();
  assert.deepEqual(formatted, three, "a language switch formats every retained note again");
  assert.equal(status.textContent, "fr:saved fr:off-standard fr:far");
});

test("the masked vanity passphrase text cannot be selected", () => {
  const css = readFileSync(join(root, "src/css/styles.css"), "utf8");
  const rule = css.match(/\.vanity-pass-text\s*\{[^}]*\}/);
  assert.ok(rule, "the masked passphrase rule is missing");
  assert.match(rule[0], /user-select: none; -webkit-user-select: none;/);
});

// Source checks: each note reaches the screen only under its own gate.
test("the vanity path notes are gated in the results and the Update Key status", () => {
  const app = readFileSync(join(root, "src/js/app.js"), "utf8");
  // The flag is computed once, when the run record is built, from the same
  // script, account path, and method the run snapshots.
  assert.match(app, /nonStandardPath: hodlVanityPathIsNonStandard\(inputs\.script, /, "the run record carries the flag");
  // The results emit the off-standard paragraph only under the flag, and the
  // far paragraph has its own data hook directly after it.
  assert.match(app, /run\.nonStandardPath && run\.sourceKind !== "bip85"[^;]*data-vanity-path-note/, "the results note is gated on the flag");
  assert.match(app, /farPathNotes\.map\(\(note\) => `<p [^>]*data-vanity-far-note>\$\{hodlEscapeHtml\(hodlFormatNote\(note\)\)\}<\/p>/, "each far note gets its own escaped paragraph hook");
  assert.match(app, /\$\{description\}<\/p>\s*\$\{pathNote\}\s*\$\{farNote\}/, "the path paragraphs follow the description in order");
  // The saved sentence no longer contains a path warning. Whole notes are
  // appended after it and passed to the status formatter as one list.
  const savedNote = app.match(/let savedNote = hodlNote\(match\.index !== null[^]*?from: run\.sourceLabel/);
  assert.ok(savedNote, "the Update Key saved note is built inside the translating call");
  assert.doesNotMatch(savedNote[0], /run\.nonStandardPath/, "the saved sentence still selects a warning variant");
  assert.match(app, /if \(run\.nonStandardPath\) statusNotes\.push\(hodlNote\(/, "the off-standard note is separate");
  assert.match(app, /let farNote = hodlVanityFarPathWarning\(run, match\);\s*if \(farNote\) statusNotes\.push\(farNote\);/, "the far note is separate and follows it");
  assert.match(app, /hodlVanitySetStatus\(statusNotes\.length === 1 \? savedNote : statusNotes\);/, "the status receives the saved note and all applicable warnings");
});

// The catalog collector (scripts/i18n-sources.mjs) sees only string literals
// inside a translating call's first argument: the four Update Key saved
// sentences must stay inside hodlNote(...), or the next catalog sync drops
// their translations. Path warnings are separate whole notes.
test("the four vanity Update Key saved sentences reach the i18n source collector", async () => {
  const collected = await collectSources(root);
  const sources = collected instanceof Map ? [...collected.keys()] : [...collected];
  const prefix = "Saved to key {key}: ";
  const sentences = sources.filter((source) => typeof source === "string" && source.startsWith(prefix));
  assert.equal(sentences.length, 4, "every Update Key saved sentence is collected for translation");
  assert.ok(sources.includes("Saved to key {key}"), "the short 'Saved to key' title is collected too");
});

