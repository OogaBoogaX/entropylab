// The signer availability report module, alone: real HDKey roots, scripts and
// entries built by hand. Expected values come from the BIPs and from the
// fixture generator's published keys, never from the code under test.
// Run with `npm test`.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { HDKey } from "../src/js/hdkey.js";
import { hash160, sha256 } from "../src/js/hashes.js";
import { mnemonicToSeedSync } from "../src/js/bip39.js";
import { secp256k1 } from "../src/js/secp256k1.js";
import { psbtSignerReport, signerReportPolicy, signerReportFallbackPaths, SIGNER_REPORT_GAP } from "../src/js/psbt-signer-report.js";

const bytes = (...values) => Uint8Array.from(values);
const concat = (...parts) => {
  const out = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
};
const hex = (text) => Uint8Array.from(text.match(/../g).map((pair) => Number.parseInt(pair, 16)));
const toHex = (value) => Buffer.from(value).toString("hex");
const entry = (type, keydata = new Uint8Array(), val = new Uint8Array()) => ({ type, keydata, val });
const push = (key) => concat(bytes(0x21), key);
const multisig = (m, keys) => concat(bytes(0x50 + m), ...keys.map(push), bytes(0x50 + keys.length, 0xae));
const p2wsh = (script) => concat(bytes(0x00, 0x20), sha256(script));
const p2sh = (script) => concat(bytes(0xa9, 0x14), hash160(script), bytes(0x87));
const p2wpkh = (pubkey) => concat(bytes(0x00, 0x14), hash160(pubkey));
const p2pkh = (pubkey) => concat(bytes(0x76, 0xa9, 0x14), hash160(pubkey), bytes(0x88, 0xac));
const bip32 = (fingerprint, path) => {
  const val = new Uint8Array(4 + 4 * path.length);
  new DataView(val.buffer).setUint32(0, fingerprint >>> 0);
  path.forEach((step, i) => new DataView(val.buffer).setUint32(4 + 4 * i, step >>> 0, true));
  return val;
};
const HARD = 0x80000000;

const rootA = HDKey.fromMasterSeed(new Uint8Array(32).fill(1));
const rootB = HDKey.fromMasterSeed(new Uint8Array(32).fill(2));
const rootC = HDKey.fromMasterSeed(new Uint8Array(32).fill(3));
const cosigner = (root) => {
  const node = root.derive("m/48'/0'/0'/2'/0/0");
  const pubkey = node.publicKey;
  node.wipePrivateData();
  return pubkey;
};
const pkA = cosigner(rootA), pkB = cosigner(rootB), pkC = cosigner(rootC);
const COSIGNER_PATH = [48 + HARD, HARD, HARD, 2 + HARD, 0, 0];
const source = (id, root, label = id) => ({ id, label, private: true, node: root });

const witnessScript = multisig(2, [pkA, pkB, pkC]);
const p2wshPrevout = { script: p2wsh(witnessScript), amount: 100000n };
const declared = (pubkey, fingerprint, path) => entry(6, pubkey, bip32(fingerprint, path));
const multiInput = (extra = []) => ({ entries: [entry(5, new Uint8Array(), witnessScript), ...extra], prevout: p2wshPrevout, prevoutConflict: false });
const bip45Input = (root, path) => {
  const node = root.derive(path);
  const pubkey = node.publicKey;
  node.wipePrivateData();
  const unrelatedKey = new Uint8Array(32).fill(42);
  const unrelated = secp256k1.getPublicKey(unrelatedKey, true);
  unrelatedKey.fill(0);
  const redeem = multisig(2, [pubkey, unrelated]);
  return { entries: [entry(4, new Uint8Array(), redeem)], prevout: { script: p2sh(redeem), amount: 1000n }, prevoutConflict: false };
};

for (const [path, label] of [
  ["m/45'/0/0/0", "m/45h/0/0/0"],
  ["m/45'/1/1/3", "m/45h/1/1/3"],
]) {
  test(`BIP-45 fallback covers ${path} through the cosigner level`, () => {
    const report = psbtSignerReport({ inputs: [bip45Input(rootA, path)], sources: [source("a", rootA)], network: "mainnet" });
    const row = report.inputs[0];
    assert.equal(row.state, "short", "the unrelated second key is still absent");
    assert.equal(row.canAdd, 1);
    assert.deepEqual(row.signers.map((signer) => ({ id: signer.id, path: signer.path })), [{ id: "a", path: label }]);
    assert.equal(report.exhausted, false);
    assert.ok(report.searched.paths.includes("m/45h/0-14"));
  });
}

test("BIP-45 fallback does not cover cosigner 15", () => {
  const report = psbtSignerReport({ inputs: [bip45Input(rootA, "m/45'/15/0/0")], sources: [source("a", rootA)], network: "mainnet" });
  assert.equal(report.inputs[0].state, "short");
  assert.equal(report.inputs[0].canAdd, 0);
  assert.deepEqual(report.inputs[0].signers, []);
  assert.equal(report.exhausted, false);
});

test("twelve private roots leave a single-sig fallback within the shared budget", () => {
  const roots = Array.from({ length: 12 }, (_, i) => HDKey.fromMasterSeed(new Uint8Array(32).fill(i + 11)));
  try {
    const leaf = roots[11].derive("m/84'/0'/0'/0/0");
    const pubkey = leaf.publicKey;
    leaf.wipePrivateData();
    const report = psbtSignerReport({
      inputs: [{ entries: [], prevout: { script: p2wpkh(pubkey), amount: 1000n }, prevoutConflict: false }],
      sources: roots.map((node, i) => source(`root-${i + 1}`, node)),
      network: "mainnet",
    });
    assert.equal(report.inputs[0].state, "ready");
    assert.equal(report.inputs[0].reason, null);
    assert.deepEqual(report.inputs[0].signers.map((signer) => ({ id: signer.id, path: signer.path })), [{ id: "root-12", path: "m/84h/0h/0h/0/0" }]);
    assert.equal(report.exhausted, false);
    assert.ok(!report.searched.paths.includes("m/45h/0-14"));
  } finally {
    for (const root of roots) root.wipePrivateData();
  }
});

test("a watch-only root skips every hardened fallback path, including BIP-45", () => {
  const watch = rootA.neutered();
  const deriveChild = watch.deriveChild;
  let derivations = 0;
  watch.deriveChild = function (index) {
    derivations++;
    return deriveChild.call(this, index);
  };
  const report = psbtSignerReport({
    inputs: [bip45Input(rootA, "m/45'/0/0/0")],
    sources: [{ id: "w", label: "watch", private: false, node: watch }],
    network: "mainnet",
  });
  assert.equal(derivations, 0);
  assert.equal(report.inputs[0].state, "short");
  assert.deepEqual(report.inputs[0].signers, []);
  assert.deepEqual(report.inputs[0].watchers, []);
  assert.deepEqual(report.searched.paths, []);
  assert.equal(report.exhausted, false);
});

test("2-of-3 P2WSH with declared paths: one, two and three signers", () => {
  const input = multiInput([declared(pkA, rootA.fingerprint, COSIGNER_PATH), declared(pkB, rootB.fingerprint, COSIGNER_PATH), declared(pkC, rootC.fingerprint, COSIGNER_PATH)]);
  const one = psbtSignerReport({ inputs: [input], sources: [source("a", rootA)], network: "mainnet" });
  assert.equal(one.inputs[0].state, "short");
  assert.equal(one.inputs[0].signed + one.inputs[0].canAdd, 1);
  const two = psbtSignerReport({ inputs: [input], sources: [source("a", rootA), source("b", rootB)], network: "mainnet" });
  assert.equal(two.inputs[0].state, "ready");
  assert.equal(two.inputs[0].all, false);
  const three = psbtSignerReport({ inputs: [input], sources: [source("a", rootA), source("b", rootB), source("c", rootC)], network: "mainnet" });
  assert.equal(three.inputs[0].state, "ready");
  assert.equal(three.inputs[0].all, true);
  // The same key loaded twice never adds a signer.
  const twice = psbtSignerReport({ inputs: [input], sources: [source("a", rootA), source("a2", rootA)], network: "mainnet" });
  assert.equal(twice.inputs[0].state, "short");
  assert.equal(twice.inputs[0].signed + twice.inputs[0].canAdd, 1);
  assert.deepEqual(twice.inputs[0].signers.map((signer) => signer.id).sort(), ["a", "a2"]);
});

test("wrong fingerprints in the file fall back to the searched paths", () => {
  const input = multiInput([declared(pkA, 0xdeadbeef, COSIGNER_PATH), declared(pkB, 0xdeadbeef, COSIGNER_PATH)]);
  const report = psbtSignerReport({ inputs: [input], sources: [source("a", rootA), source("b", rootB)], network: "mainnet" });
  assert.equal(report.inputs[0].state, "ready");
  assert.deepEqual(report.inputs[0].signers.map((signer) => signer.path).sort(), ["m/48h/0h/0h/2h/0/0", "m/48h/0h/0h/2h/0/0"]);
  // Index 25 is past the gap: not found, and the budget is not exhausted.
  const deep = rootA.derive("m/48'/0'/0'/2'/0/25");
  const deepPubkey = deep.publicKey;
  deep.wipePrivateData();
  const beyond = psbtSignerReport({ inputs: [{ entries: [entry(5, new Uint8Array(), multisig(1, [deepPubkey]))], prevout: { script: p2wsh(multisig(1, [deepPubkey])), amount: 1000n }, prevoutConflict: false }], sources: [source("a", rootA)], network: "mainnet" });
  assert.equal(beyond.inputs[0].state, "short");
  assert.equal(beyond.exhausted, false);
});

test("purpose is never tied to script type: a 44 key signs a P2WPKH input", () => {
  const node = rootA.derive("m/44'/0'/0'/0/3");
  const pubkey = node.publicKey;
  node.wipePrivateData();
  const report = psbtSignerReport({ inputs: [{ entries: [], prevout: { script: p2wpkh(pubkey), amount: 1000n }, prevoutConflict: false }], sources: [source("a", rootA)], network: "mainnet" });
  assert.equal(report.inputs[0].state, "ready");
  assert.equal(report.inputs[0].signers[0].path, "m/44h/0h/0h/0/3");
});

test("the published BIP39 anchor signs its BIP-84 P2WPKH input", () => {
  const seed = mnemonicToSeedSync("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about", "");
  const root = HDKey.fromMasterSeed(seed);
  assert.equal(root.fingerprint, 0x73c5da0a);
  const node = root.derive("m/84'/0'/0'/0/0");
  assert.equal(toHex(node.publicKey), "0330d54fd0dd420a6e5f8d3624f5f3482cae350f79d5f0753bf5beef9c2d91af3c");
  const pubkey = node.publicKey;
  node.wipePrivateData();
  const report = psbtSignerReport({ inputs: [{ entries: [], prevout: { script: p2wpkh(pubkey), amount: 1000n }, prevoutConflict: false }], sources: [source("a", root)], network: "mainnet" });
  assert.equal(report.inputs[0].state, "ready");
  assert.equal(report.inputs[0].signers[0].path, "m/84h/0h/0h/0/0");
  root.wipePrivateData();
});

test("policy edge cases: uncompressed keys, and the P2SH shapes", async () => {
  const uncompressed = rootA.derive("m/44'/0'/0'/0/0");
  const uncompressedPubkey = uncompressed.publicKey.toBytes ? uncompressed.publicKey : null;
  uncompressed.wipePrivateData();
  // A single-key source carrying both encodings signs a P2PKH input.
  const priv = new Uint8Array(32).fill(7);
  const { secp256k1 } = await import("../src/js/secp256k1.js");
  const compressedKey = secp256k1.getPublicKey(priv, true), uncompressedKey = secp256k1.getPublicKey(priv, false);
  const single = { id: "s", label: "s", private: true, pubkeys: [compressedKey, uncompressedKey] };
  const p2pkhReport = psbtSignerReport({ inputs: [{ entries: [], prevout: { script: p2pkh(uncompressedKey), amount: 1000n }, prevoutConflict: false }], sources: [single], network: "mainnet" });
  assert.equal(p2pkhReport.inputs[0].state, "ready");
  // A P2WPKH input takes compressed keys only.
  const witnessReport = psbtSignerReport({ inputs: [{ entries: [], prevout: { script: p2wpkh(uncompressedKey), amount: 1000n }, prevoutConflict: false }], sources: [single], network: "mainnet" });
  assert.equal(witnessReport.inputs[0].state, "short");
  // The three P2SH shapes classify with the right script, m and n.
  const redeem = p2wpkh(compressedKey);
  assert.equal(signerReportPolicy({ entries: [entry(4, new Uint8Array(), redeem)], prevout: { script: p2sh(redeem), amount: 1n } }).script, "p2sh-p2wpkh");
  const bare = multisig(2, [pkA, pkB, pkC]);
  const barePolicy = signerReportPolicy({ entries: [entry(4, new Uint8Array(), bare)], prevout: { script: p2sh(bare), amount: 1n } });
  assert.deepEqual([barePolicy.script, barePolicy.m, barePolicy.n], ["p2sh", 2, 3]);
  const nested = signerReportPolicy({ entries: [entry(4, new Uint8Array(), p2wsh(bare)), entry(5, new Uint8Array(), bare)], prevout: { script: p2sh(p2wsh(bare)), amount: 1n } });
  assert.deepEqual([nested.script, nested.m, nested.n], ["p2sh-p2wsh", 2, 3]);
});

test("policy errors are refused, never guessed", () => {
  const bare = multisig(2, [pkA, pkB, pkC]);
  assert.deepEqual(signerReportPolicy({ entries: [], prevout: { script: p2wsh(bare), amount: 1n } }), { kind: "unknown", reason: "no-script" });
  assert.deepEqual(signerReportPolicy({ entries: [entry(5, new Uint8Array(), multisig(2, [pkA, pkB]))], prevout: { script: p2wsh(bare), amount: 1n } }), { kind: "unknown", reason: "script-mismatch" });
  const repeated = multisig(2, [pkA, pkA, pkB]);
  assert.deepEqual(signerReportPolicy({ entries: [entry(5, new Uint8Array(), repeated)], prevout: { script: p2wsh(repeated), amount: 1n } }), { kind: "unsupported", reason: "repeated-keys" });
  assert.deepEqual(signerReportPolicy({ entries: [], prevout: { script: concat(bytes(0x51, 0x20), new Uint8Array(32)), amount: 1n } }), { kind: "unsupported", reason: "taproot" });
  assert.deepEqual(signerReportPolicy({ entries: [], prevout: { script: bytes(0x6a, 0x01, 0x00), amount: 1n } }), { kind: "unsupported", reason: "script-type" });
  assert.deepEqual(signerReportPolicy({ entries: [], prevout: null, prevoutConflict: false }), { kind: "unknown", reason: "no-prevout" });
  assert.deepEqual(signerReportPolicy({ entries: [], prevout: null, prevoutConflict: true }), { kind: "unknown", reason: "prevout-conflict" });
  assert.deepEqual(signerReportPolicy({ entries: [entry(8, new Uint8Array(), bytes(0x00))], prevout: p2wshPrevout, prevoutConflict: false, finalCheck: "valid" }), { kind: "finalized" });
});

test("only an undeclared sighash or SIGHASH_ALL can be ready", () => {
  const node = rootA.derive("m/84'/0'/0'/0/0");
  const pubkey = node.publicKey;
  node.wipePrivateData();
  const declaredKey = declared(pubkey, rootA.fingerprint, [84 + HARD, HARD, HARD, 0, 0]);
  const prevout = { script: p2wpkh(pubkey), amount: 1000n };
  const sighash = (value) => entry(3, new Uint8Array(), bytes(...value));
  const makeReport = (entries) => psbtSignerReport({ inputs: [{ entries, prevout, prevoutConflict: false }], sources: [source("a", rootA)], network: "mainnet" });
  for (const value of [[4, 0, 0, 0], [2, 0, 0, 0], [3, 0, 0, 0], [0x81, 0, 0, 0], [1, 0, 0]]) {
    const row = makeReport([declaredKey, sighash(value)]).inputs[0];
    assert.equal(row.state, "unsupported", value.join(","));
    assert.equal(row.reason, "sighash", value.join(","));
  }
  assert.equal(makeReport([declaredKey, sighash([1, 0, 0, 0])]).inputs[0].state, "ready");
  assert.equal(makeReport([declaredKey]).inputs[0].state, "ready");
  const multi = psbtSignerReport({
    inputs: [multiInput([declared(pkA, rootA.fingerprint, COSIGNER_PATH), declared(pkB, rootB.fingerprint, COSIGNER_PATH), sighash([2, 0, 0, 0])])],
    sources: [source("a", rootA), source("b", rootB)],
    network: "mainnet",
  });
  assert.equal(multi.inputs[0].state, "unsupported");
  assert.equal(multi.inputs[0].reason, "sighash");
});

test("a partial signature's own non-ALL sighash is unsupported without a declared sighash", () => {
  const node = rootA.derive("m/84'/0'/0'/0/0");
  const pubkey = node.publicKey;
  node.wipePrivateData();
  const declaredKey = declared(pubkey, rootA.fingerprint, [84 + HARD, HARD, HARD, 0, 0]);
  const prevout = { script: p2wpkh(pubkey), amount: 1000n };
  const makeReport = (sighash) => psbtSignerReport({
    inputs: [{ entries: [declaredKey, entry(2, pkB, bytes(0x30, 0x00, sighash))], prevout, prevoutConflict: false }],
    sources: [source("a", rootA)],
    network: "mainnet",
  });
  for (const sighash of [0x02, 0x03, 0x81]) {
    const row = makeReport(sighash).inputs[0];
    assert.equal(row.state, "unsupported", sighash.toString(16));
    assert.equal(row.reason, "sighash", sighash.toString(16));
  }
  const all = makeReport(0x01).inputs[0];
  assert.equal(all.state, "ready");
  assert.deepEqual(all.signers.map((signer) => signer.id), ["a"]);

  const multi = psbtSignerReport({
    inputs: [multiInput([
      declared(pkA, rootA.fingerprint, COSIGNER_PATH),
      declared(pkB, rootB.fingerprint, COSIGNER_PATH),
      declared(pkC, rootC.fingerprint, COSIGNER_PATH),
      entry(2, pkC, bytes(0x30, 0x00, 0x83)),
    ])],
    sources: [source("a", rootA), source("b", rootB), source("c", rootC)],
    network: "mainnet",
  });
  assert.equal(multi.inputs[0].state, "unsupported");
  assert.equal(multi.inputs[0].reason, "sighash");
});

test("final entries require a value and never hide a prevout conflict", () => {
  const pubkey = pkA;
  const signature = bytes(0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x01);
  const finalWitness = concat(bytes(0x02, signature.length), signature, bytes(pubkey.length), pubkey);
  const prevout = { script: p2wpkh(pubkey), amount: 1000n };
  const finalized = { entries: [entry(8, new Uint8Array(), finalWitness)], prevout, prevoutConflict: false, finalCheck: "valid" };
  assert.deepEqual(signerReportPolicy(finalized), { kind: "finalized" });
  assert.deepEqual(signerReportPolicy({ ...finalized, finalCheck: "invalid" }), { kind: "unknown", reason: "final-invalid" });
  assert.deepEqual(signerReportPolicy({ ...finalized, finalCheck: "unchecked" }), { kind: "unknown", reason: "final-unchecked" });
  assert.deepEqual(signerReportPolicy({ ...finalized, finalCheck: undefined }), { kind: "unknown", reason: "final-unchecked" });
  const conflict = psbtSignerReport({ inputs: [{ ...finalized, prevoutConflict: true }], sources: [], network: "mainnet" });
  assert.equal(conflict.inputs[0].state, "unknown");
  assert.equal(conflict.inputs[0].reason, "prevout-conflict");
  assert.equal(conflict.summary.done, 0);
  const empty = signerReportPolicy({ entries: [entry(8)], prevout, prevoutConflict: false });
  assert.equal(empty.kind, "single");
  const unreadable = { ...finalized, finalUnreadable: true };
  assert.deepEqual(signerReportPolicy(unreadable), { kind: "unsupported", reason: "final-unreadable" });
  assert.deepEqual(signerReportPolicy({ ...unreadable, prevoutConflict: true }), { kind: "unknown", reason: "prevout-conflict" });
});

test("a verified final input rejects a conflicting sighash declaration", () => {
  const prevout = { script: p2wpkh(pkA), amount: 1000n };
  const final = entry(8, new Uint8Array(), bytes(0x00));
  const withDeclaration = (value) => ({
    entries: [final, entry(3, new Uint8Array(), bytes(...value))],
    prevout,
    prevoutConflict: false,
    finalCheck: "valid",
  });
  assert.deepEqual(signerReportPolicy(withDeclaration([2, 0, 0])), { kind: "unknown", reason: "sighash" });
  assert.deepEqual(signerReportPolicy(withDeclaration([2, 0, 0, 0])), { kind: "unknown", reason: "sighash" });
  assert.deepEqual(signerReportPolicy(withDeclaration([1, 0, 0, 0])), { kind: "finalized" });
  assert.deepEqual(signerReportPolicy({ entries: [final], prevout, prevoutConflict: false, finalCheck: "valid" }), { kind: "finalized" });
});

test("unreadable final data is unsupported and never counts as already signed", async () => {
  const { loadAppFunctions } = await import("./app-slice-harness.mjs");
  const { hodlParsePsbt, hodlSignerReportInputs } = await loadAppFunctions(["hodlParsePsbt", "hodlSignerReportInputs", "hodlSignerReportFinalSetup", "hodlSignerReportVerifier", "hodlWitnessStackItems", "hodlScriptPushes"], {
    stubs: { Uint8Array, hodlHash160: hash160, hodlSha256: sha256 },
  });
  const fixture = Uint8Array.from(Buffer.from(readFileSync(new URL("./fixtures/psbt/mixed-many-inputs.b64", import.meta.url), "utf8").trim(), "base64"));
  const collect = (change) => {
    const psbt = hodlParsePsbt(fixture);
    const entries = psbt.inputs[4];
    const at = entries.findIndex((item) => item.type === 8 && item.keydata.length === 0);
    assert.ok(at >= 0, "fixture: input 4 has a final witness");
    change(entries, at);
    const input = hodlSignerReportInputs(psbt)[4];
    const report = psbtSignerReport({ inputs: [input], sources: [], network: "mainnet" });
    return { input, row: report.inputs[0], summary: report.summary };
  };
  const valid = collect(() => {});
  assert.equal(valid.row.state, "finalized");
  assert.equal(valid.summary.done, 1);
  // The valid fixture is already pinned as finalized. BIP-144 witness items
  // and Bitcoin script pushes have explicit lengths, so trailing or truncated
  // bytes are not decodable final data.
  for (const [label, change] of [
    ["trailing witness bytes", (entries, at) => { entries[at].val = concat(entries[at].val, bytes(0x00)); }],
    ["a truncated witness item", (entries, at) => { entries[at].val = entries[at].val.slice(0, -1); }],
    ["a truncated final scriptSig push", (entries, at) => { entries[at] = entry(7, new Uint8Array(), bytes(0x01)); }],
  ]) {
    const result = collect(change);
    assert.equal(result.row.state, "unsupported", label);
    assert.equal(result.row.reason, "final-unreadable", label);
    assert.equal(result.summary.done, 0, label);
    assert.equal(result.summary.unknown, 1, label);
    assert.equal(result.input.finalUnreadable, true, label);
  }
  assert.equal(valid.input.finalUnreadable, false);
});

test("HD public points also match their uncompressed legacy encoding", () => {
  const node = rootA.derive("m/44'/0'/0'/0/0");
  const uncompressed = secp256k1.Point.fromBytes(node.publicKey).toBytes(false);
  node.wipePrivateData();
  const path = [44 + HARD, HARD, HARD, 0, 0];
  const prevout = { script: p2pkh(uncompressed), amount: 1000n };
  const declaredReport = psbtSignerReport({
    inputs: [{ entries: [declared(uncompressed, rootA.fingerprint, path)], prevout, prevoutConflict: false }],
    sources: [source("a", rootA)],
    network: "mainnet",
  });
  assert.equal(declaredReport.inputs[0].state, "ready");
  const fallbackReport = psbtSignerReport({ inputs: [{ entries: [], prevout, prevoutConflict: false }], sources: [source("a", rootA)], network: "mainnet" });
  assert.equal(fallbackReport.inputs[0].state, "ready");
  assert.equal(fallbackReport.inputs[0].signers[0].path, "m/44h/0h/0h/0/0");
  const witnessPrevout = { script: p2wpkh(uncompressed), amount: 1000n };
  for (const entries of [[declared(uncompressed, rootA.fingerprint, path)], []]) {
    const witnessReport = psbtSignerReport({ inputs: [{ entries, prevout: witnessPrevout, prevoutConflict: false }], sources: [source("a", rootA)], network: "mainnet" });
    assert.equal(witnessReport.inputs[0].state, "short");
  }
});

test("a bare P2SH redeem script over 520 bytes can never be spent", () => {
  const keys = Array.from({ length: 16 }, (_, i) => {
    const key = new Uint8Array(32);
    key[31] = i + 1;
    return secp256k1.getPublicKey(key, true);
  });
  const redeem = multisig(1, keys);
  assert.equal(redeem.length, 547);
  const prevout = { script: p2sh(redeem), amount: 1000n };
  assert.deepEqual(signerReportPolicy({ entries: [entry(4, new Uint8Array(), redeem)], prevout, prevoutConflict: false, prevoutVerified: true }), { kind: "unspendable", reason: "redeem-too-large" });
  assert.deepEqual(signerReportPolicy({ entries: [entry(4, new Uint8Array(), redeem)], prevout, prevoutConflict: false }), { kind: "unknown", reason: "redeem-too-large" });
  // The size check runs only after the redeem script hashes to the coin's script.
  const other = multisig(2, keys);
  assert.ok(other.length > 520);
  assert.deepEqual(signerReportPolicy({ entries: [entry(4, new Uint8Array(), other)], prevout, prevoutConflict: false, prevoutVerified: true }), { kind: "unknown", reason: "script-mismatch" });
  // A P2SH multisig at or under 520 bytes still classifies.
  const small = multisig(2, [pkA, pkB, pkC]);
  assert.deepEqual(signerReportPolicy({ entries: [entry(4, new Uint8Array(), small)], prevout: { script: p2sh(small), amount: 1n }, prevoutConflict: false, prevoutVerified: true }), { kind: "multi", script: "p2sh", m: 2, n: 3, keys: [pkA, pkB, pkC] });
  const report = psbtSignerReport({ inputs: [{ entries: [entry(4, new Uint8Array(), redeem)], prevout, prevoutConflict: false, prevoutVerified: true }], sources: [], network: "mainnet" });
  assert.equal(report.inputs[0].state, "unspendable");
  assert.equal(report.summary.never, 1);
  assert.equal(report.summary.unknown, 0);
  const unknown = psbtSignerReport({ inputs: [{ entries: [entry(4, new Uint8Array(), redeem)], prevout, prevoutConflict: false }], sources: [], network: "mainnet" });
  assert.equal(unknown.inputs[0].state, "unknown");
  assert.equal(unknown.inputs[0].reason, "redeem-too-large");
});

test("#1407: a real fingerprint is not proof of signing ability", () => {
  const script = multisig(1, [pkB]);
  const input = { entries: [entry(5, new Uint8Array(), script), declared(pkB, rootA.fingerprint, COSIGNER_PATH)], prevout: { script: p2wsh(script), amount: 1000n }, prevoutConflict: false };
  const report = psbtSignerReport({ inputs: [input], sources: [source("a", rootA)], network: "mainnet" });
  assert.equal(report.inputs[0].state, "short");
  assert.deepEqual(report.inputs[0].signers, []);
});

test("#1407: a depth > 0 node matches only the last two non-hardened declared steps", () => {
  const account = rootA.derive("m/84'/0'/0'");
  const watch = account.neutered();
  const branch = account.deriveChild(5);
  const leaf = branch.deriveChild(7);
  const pubkey = leaf.publicKey;
  leaf.wipePrivateData();
  branch.wipePrivateData();
  account.wipePrivateData();
  const path = [84 + HARD, HARD, HARD, 5, 7];
  const input = { entries: [declared(pubkey, rootA.fingerprint, path)], prevout: { script: p2wpkh(pubkey), amount: 1000n }, prevoutConflict: false };
  const publicSource = { id: "w", label: "watch", private: false, node: watch };
  const watchReport = psbtSignerReport({ inputs: [input], sources: [publicSource], network: "mainnet" });
  assert.equal(watchReport.inputs[0].state, "short");
  assert.equal(watchReport.inputs[0].watchOnly, 1);
  assert.deepEqual(watchReport.inputs[0].watchers.map((watcher) => watcher.label), ["watch"]);
  const accountSource = { id: "acc", label: "account", private: true, account: true, node: rootA.derive("m/84'/0'/0'") };
  const accountReport = psbtSignerReport({ inputs: [input], sources: [accountSource], network: "mainnet" });
  assert.equal(accountReport.inputs[0].state, "short");
  assert.deepEqual(accountReport.inputs[0].signers, []);
  assert.deepEqual(accountReport.inputs[0].accounts.map((entry) => entry.id), ["acc"]);
  assert.equal(accountReport.inputs[0].accountMatch, 1);
  accountSource.node.wipePrivateData();
  // A hardened step among the last two gives no match from a depth > 0 node.
  const hardened = { entries: [declared(pubkey, rootA.fingerprint, [84 + HARD, HARD, HARD, 5 + HARD, 7])], prevout: input.prevout, prevoutConflict: false };
  const hardenedReport = psbtSignerReport({ inputs: [hardened], sources: [publicSource], network: "mainnet" });
  assert.equal(hardenedReport.inputs[0].state, "short");
  assert.equal(hardenedReport.inputs[0].watchOnly, 0);
});

test("an account-level xpub stays watch-only and only a private account node is an account match", () => {
  const account = rootA.derive("m/84'/0'/0'");
  const xpub = account.neutered();
  const branch = account.deriveChild(1);
  const leaf = branch.deriveChild(5);
  const pubkey = leaf.publicKey;
  leaf.wipePrivateData();
  branch.wipePrivateData();
  account.wipePrivateData();
  assert.equal(xpub.depth, 3);
  const input = {
    entries: [declared(pubkey, rootA.fingerprint, [84 + HARD, HARD, HARD, 1, 5])],
    prevout: { script: p2wpkh(pubkey), amount: 1000n },
    prevoutConflict: false,
  };
  const watchReport = psbtSignerReport({
    inputs: [input],
    sources: [{ id: "xpub", label: "account xpub", private: false, account: true, node: xpub }],
    network: "mainnet",
  });
  const watchRow = watchReport.inputs[0];
  assert.equal(watchRow.state, "short");
  assert.equal(watchRow.accountMatch, 0);
  assert.deepEqual(watchRow.accounts, []);
  assert.equal(watchRow.watchOnly, 1);
  assert.deepEqual(watchRow.watchers.map((entry) => entry.id), ["xpub"]);
  assert.deepEqual(watchRow.signers, []);

  const privateAccount = rootA.derive("m/84'/0'/0'");
  const accountReport = psbtSignerReport({
    inputs: [input],
    sources: [{ id: "acc", label: "private account", private: true, account: true, node: privateAccount }],
    network: "mainnet",
  });
  const accountRow = accountReport.inputs[0];
  assert.equal(accountRow.state, "short");
  assert.equal(accountRow.accountMatch, 1);
  assert.deepEqual(accountRow.accounts.map((entry) => entry.id), ["acc"]);
  assert.equal(accountRow.watchOnly, 0);
  assert.deepEqual(accountRow.watchers, []);
  assert.deepEqual(accountRow.signers, []);
  privateAccount.wipePrivateData();
});

test("an account-level key never counts toward ready, all or the signers", () => {
  const script = multisig(1, [pkA, pkB]);
  const input = { entries: [entry(5, new Uint8Array(), script), declared(pkA, rootA.fingerprint, COSIGNER_PATH), declared(pkB, rootB.fingerprint, COSIGNER_PATH)], prevout: { script: p2wsh(script), amount: 1000n }, prevoutConflict: false };
  const account = { id: "acc", label: "account", private: true, account: true, node: rootB.derive("m/48'/0'/0'/2'") };
  const report = psbtSignerReport({ inputs: [input], sources: [source("a", rootA), account], network: "mainnet" });
  assert.equal(report.inputs[0].state, "ready");
  assert.equal(report.inputs[0].all, false);
  assert.deepEqual(report.inputs[0].signers.map((signer) => signer.id), ["a"]);
  assert.deepEqual(report.inputs[0].accounts.map((entry) => entry.id), ["acc"]);
  account.node.wipePrivateData();
});

test("a slot with an account-level match is never also watch-only", () => {
  const account = rootA.derive("m/84'/0'/0'");
  const watch = account.neutered();
  const node = rootA.derive("m/84'/0'/0'/0/1");
  const pubkey = node.publicKey;
  node.wipePrivateData();
  const input = { entries: [declared(pubkey, rootA.fingerprint, [84 + HARD, HARD, HARD, 0, 1])], prevout: { script: p2wpkh(pubkey), amount: 1000n }, prevoutConflict: false };
  const accountSource = { id: "acc", label: "account", private: true, account: true, node: account };
  const publicSource = { id: "w", label: "watch", private: false, node: watch };
  const report = psbtSignerReport({ inputs: [input], sources: [accountSource, publicSource], network: "mainnet" });
  const row = report.inputs[0];
  assert.deepEqual(row.accounts.map((entry) => entry.id), ["acc"]);
  assert.equal(row.accountMatch, 1);
  assert.equal(row.watchOnly, 0);
  assert.deepEqual(row.watchers, []);
  assert.deepEqual(row.signers, []);
  assert.equal(row.state, "short");
  account.wipePrivateData();
});

test("a slot already signed by a loaded key counts once", () => {
  const signature = bytes(0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x01);
  const input = multiInput([declared(pkA, rootA.fingerprint, COSIGNER_PATH), declared(pkB, rootB.fingerprint, COSIGNER_PATH), entry(2, pkA, signature)]);
  const report = psbtSignerReport({ inputs: [input], sources: [source("a", rootA), source("b", rootB)], network: "mainnet", verify: () => true });
  assert.equal(report.inputs[0].signed, 1);
  assert.equal(report.inputs[0].canAdd, 1);
  assert.equal(report.inputs[0].signed + report.inputs[0].canAdd, 2);
  assert.equal(report.inputs[0].state, "ready");
});

test("partial signatures are counted once, from the verifier's own answer", () => {
  const input = multiInput([entry(2, pkA, bytes(0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x01))]);
  const calls = [];
  const verify = (index, pubkey, signature) => { calls.push(toHex(pubkey)); return true; };
  const report = psbtSignerReport({ inputs: [input], sources: [source("b", rootB)], network: "mainnet", verify });
  assert.equal(report.inputs[0].signed, 1);
  assert.equal(report.inputs[0].state, "ready");
  assert.equal(calls.length, 1, "one check per (input, policy key)");
  // A false answer is invalid and counts nowhere.
  const invalid = psbtSignerReport({ inputs: [input], sources: [], network: "mainnet", verify: () => false });
  assert.equal(invalid.inputs[0].invalid, 1);
  assert.equal(invalid.inputs[0].state, "short");
  // An unchecked answer with no private key for that slot is unknown.
  const unchecked = psbtSignerReport({ inputs: [input], sources: [source("b", rootB)], network: "mainnet", verify: () => null });
  assert.equal(unchecked.inputs[0].state, "unknown");
  assert.equal(unchecked.inputs[0].reason, "unchecked-signatures");
});

test("watch-only matches are kept apart from usable private keys", () => {
  const account = rootA.derive("m/84'/0'/0'");
  const watch = account.neutered();
  account.wipePrivateData();
  const node = rootA.derive("m/84'/0'/0'/0/1");
  const pubkey = node.publicKey;
  node.wipePrivateData();
  const input = { entries: [], prevout: { script: p2wpkh(pubkey), amount: 1000n }, prevoutConflict: false };
  const publicSource = { id: "w", label: "watch", private: false, node: watch };
  const short = psbtSignerReport({ inputs: [input], sources: [publicSource], network: "mainnet" });
  assert.equal(short.inputs[0].state, "short");
  assert.equal(short.inputs[0].watchOnly, 1);
  assert.deepEqual(short.inputs[0].watchers.map((watcher) => watcher.label), ["watch"]);
  const ready = psbtSignerReport({ inputs: [input], sources: [publicSource, source("a", rootA)], network: "mainnet" });
  assert.equal(ready.inputs[0].state, "ready");
  // A public root with a hardened declared path matches nothing and throws nothing.
  const hardened = psbtSignerReport({ inputs: [{ entries: [declared(pubkey, rootA.fingerprint, [84 + HARD, HARD, HARD, 0, 1])], prevout: input.prevout, prevoutConflict: false }], sources: [{ id: "w", label: "watch", private: false, node: rootA.neutered() }], network: "mainnet" });
  assert.equal(hardened.inputs[0].state, "short");
});

test("the derivation budget bounds the report and says so", () => {
  const node = rootA.derive("m/84'/0'/0'/0/0");
  const pubkey = node.publicKey;
  node.wipePrivateData();
  const report = psbtSignerReport({ inputs: [{ entries: [], prevout: { script: p2wpkh(pubkey), amount: 1000n }, prevoutConflict: false }], sources: [source("a", rootA)], network: "mainnet", budget: 5 });
  assert.equal(report.inputs[0].state, "unknown");
  assert.equal(report.inputs[0].reason, "budget");
  assert.equal(report.exhausted, true);
  assert.deepEqual(report.searched.paths, []);
});

test("the summary counts every input and adds up to the total", () => {
  const finalized = { entries: [entry(8, new Uint8Array(), bytes(0x00))], prevout: null, prevoutConflict: false, finalCheck: "valid" };
  const taproot = { entries: [], prevout: { script: concat(bytes(0x51, 0x20), new Uint8Array(32)), amount: 1n }, prevoutConflict: false };
  const keys = Array.from({ length: 16 }, (_, i) => {
    const key = new Uint8Array(32);
    key[31] = i + 1;
    return secp256k1.getPublicKey(key, true);
  });
  const redeem = multisig(1, keys);
  const unspendable = { entries: [entry(4, new Uint8Array(), redeem)], prevout: { script: p2sh(redeem), amount: 1000n }, prevoutConflict: false, prevoutVerified: true };
  const shortInput = { entries: [], prevout: { script: p2wpkh(secp256k1.getPublicKey(new Uint8Array(32).fill(42), true)), amount: 1000n }, prevoutConflict: false };
  const report = psbtSignerReport({ inputs: [multiInput(), finalized, taproot, unspendable, shortInput], sources: [source("a", rootA), source("b", rootB), source("c", rootC)], network: "mainnet" });
  assert.equal(report.summary.total, 5);
  assert.equal(report.summary.ready, 1);
  assert.equal(report.summary.done, 1);
  assert.equal(report.summary.short, 1);
  assert.equal(report.summary.unknown, 1);
  assert.equal(report.summary.never, 1);
  assert.equal(report.summary.ready + report.summary.done + report.summary.short + report.summary.unknown + report.summary.never, report.summary.total);
});

test("signerReportFallbackPaths names the accounts in order, with the coin type", () => {
  assert.deepEqual(signerReportFallbackPaths("mainnet").map((entry) => entry.label), [
    "m/44h/0h/0h", "m/49h/0h/0h", "m/84h/0h/0h", "m/48h/0h/0h/1h", "m/48h/0h/0h/2h", "m/87h/0h/0h",
  ]);
  assert.deepEqual(signerReportFallbackPaths("testnet").map((entry) => entry.label), [
    "m/44h/1h/0h", "m/49h/1h/0h", "m/84h/1h/0h", "m/48h/1h/0h/1h", "m/48h/1h/0h/2h", "m/87h/1h/0h",
  ]);
  assert.deepEqual(signerReportFallbackPaths("mainnet")[0].path, [44 + HARD, HARD, HARD]);
  assert.equal(SIGNER_REPORT_GAP, 20);
});

test("every node the report derives is wiped, and the source roots are not", () => {
  const created = [];
  const deriveChild = HDKey.prototype.deriveChild;
  const wipe = HDKey.prototype.wipePrivateData;
  HDKey.prototype.deriveChild = function (index) {
    const node = deriveChild.call(this, index);
    created.push(node);
    return node;
  };
  HDKey.prototype.wipePrivateData = function () {
    return wipe.call(this);
  };
  try {
    psbtSignerReport({ inputs: [multiInput([declared(pkA, rootA.fingerprint, COSIGNER_PATH)])], sources: [source("a", rootA)], network: "mainnet" });
  } finally {
    HDKey.prototype.deriveChild = deriveChild;
    HDKey.prototype.wipePrivateData = wipe;
  }
  assert.ok(created.length > 0, "the report derived nodes");
  for (const [i, node] of created.entries()) assert.equal(node.hasPrivateKey, false, `derived node ${i} still holds its private key`);
  assert.equal(rootA.hasPrivateKey, true, "the caller's root is not the report's to wipe");
});

test("a budget that runs out part-way through wipes every derived node", () => {
  const unrelatedKey = new Uint8Array(32).fill(42);
  const unrelated = secp256k1.getPublicKey(unrelatedKey, true);
  unrelatedKey.fill(0);
  const input = { entries: [], prevout: { script: p2wpkh(unrelated), amount: 1000n }, prevoutConflict: false };
  const created = [];
  const deriveChild = HDKey.prototype.deriveChild;
  HDKey.prototype.deriveChild = function (index) {
    const node = deriveChild.call(this, index);
    created.push(node);
    return node;
  };
  try {
    for (let budget = 1; budget <= 60; budget++) {
      created.length = 0;
      psbtSignerReport({ inputs: [input], sources: [source("a", rootA)], network: "mainnet", budget });
      for (const [i, node] of created.entries()) assert.equal(node.hasPrivateKey, false, `budget ${budget}: derived node ${i} still holds its private key`);
      assert.equal(rootA.hasPrivateKey, true, `budget ${budget}: the caller's root is not the report's to wipe`);
    }
  } finally {
    HDKey.prototype.deriveChild = deriveChild;
  }
});

test("the searched paths are listed only after a fallback scan actually ran", () => {
  const unrelatedKey = new Uint8Array(32).fill(42);
  const unrelated = secp256k1.getPublicKey(unrelatedKey, true);
  unrelatedKey.fill(0);
  const input = { entries: [], prevout: { script: p2wpkh(unrelated), amount: 1000n }, prevoutConflict: false };
  const watch = rootA.neutered();
  const watchReport = psbtSignerReport({ inputs: [input], sources: [{ id: "w", label: "watch", private: false, node: watch }], network: "mainnet" });
  assert.deepEqual(watchReport.searched.paths, []);
  const privateReport = psbtSignerReport({ inputs: [input], sources: [source("a", rootA)], network: "mainnet" });
  assert.deepEqual(privateReport.searched.paths, signerReportFallbackPaths("mainnet").map((entry) => entry.label));
  assert.equal(privateReport.searched.paths.length, 6);
  assert.ok(!privateReport.searched.paths.includes("m/45h/0-14"));
  assert.ok(!privateReport.searched.paths.includes("m/45h"));
  const taproot = psbtSignerReport({
    inputs: [{ entries: [], prevout: { script: concat(bytes(0x51, 0x20), new Uint8Array(32)), amount: 1n }, prevoutConflict: false }],
    sources: [source("a", rootA)],
    network: "mainnet",
  });
  assert.deepEqual(taproot.searched.paths, []);
  const matched = rootA.derive("m/84'/0'/0'/0/0");
  const pubkey = matched.publicKey;
  matched.wipePrivateData();
  const declaredOnly = psbtSignerReport({
    inputs: [{ entries: [declared(pubkey, rootA.fingerprint, [84 + HARD, HARD, HARD, 0, 0])], prevout: { script: p2wpkh(pubkey), amount: 1000n }, prevoutConflict: false }],
    sources: [source("a", rootA)],
    network: "mainnet",
  });
  assert.equal(declaredOnly.inputs[0].state, "ready");
  assert.deepEqual(declaredOnly.searched.paths, []);
  const account = rootA.derive("m/84'/0'/0'");
  const accountReport = psbtSignerReport({ inputs: [input], sources: [{ id: "acc", label: "account", private: true, account: true, node: account }], network: "mainnet" });
  assert.deepEqual(accountReport.searched.paths, []);
  account.wipePrivateData();
});

test("the report never reads the privateKey getter", () => {
  const copies = [];
  const original = Object.getOwnPropertyDescriptor(HDKey.prototype, "privateKey");
  Object.defineProperty(HDKey.prototype, "privateKey", {
    configurable: true,
    get() {
      const copy = original.get.call(this);
      if (copy) copies.push(copy);
      return copy;
    },
  });
  try {
    psbtSignerReport({ inputs: [multiInput([declared(pkA, rootA.fingerprint, COSIGNER_PATH)])], sources: [source("a", rootA)], network: "mainnet" });
  } finally {
    Object.defineProperty(HDKey.prototype, "privateKey", original);
  }
  assert.equal(copies.length, 0, "the report must never read privateKey");
});

test("the module is pure: no private fields, no network, no dynamic import", () => {
  const text = readFileSync(new URL("../src/js/psbt-signer-report.js", import.meta.url), "utf8");
  for (const forbidden of ["privateKey", "privateExtendedKey", "fetch(", "XMLHttpRequest", "WebSocket", "import("]) {
    assert.ok(!text.includes(forbidden), `the module must not contain ${forbidden}`);
  }
});
