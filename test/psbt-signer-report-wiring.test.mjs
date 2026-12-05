// The signer availability report's wiring in app.js: preview only, read only,
// and placed just above the privacy signals.
// Run with `npm test`.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { HDKey } from "../src/js/hdkey.js";
import { sha256 } from "../src/js/hashes.js";
import { hex } from "../src/js/coders.js";
import { loadAppFunctions } from "./app-slice-harness.mjs";

const source = readFileSync(new URL("../src/js/app.js", import.meta.url), "utf8");
const bodyOf = (name) => {
  const start = source.indexOf("function " + name + "(");
  assert.ok(start >= 0, name + " is defined");
  const end = source.indexOf("\nfunction ", start + 1);
  return source.slice(start, end < 0 ? source.length : end);
};
const fixture = (name) => Uint8Array.from(Buffer.from(readFileSync(new URL(`./fixtures/psbt/${name}.b64`, import.meta.url), "utf8").trim(), "base64"));

test("app.js imports the pure report module exactly once", () => {
  const imports = source.match(/^import .* from "\.\/psbt-signer-report\.js";$/gm) ?? [];
  assert.equal(imports.length, 1);
  assert.match(imports[0], /psbtSignerReport/);
  assert.match(imports[0], /SIGNER_REPORT_ROW_LIMIT/);
});

test("the section returns before reading any key in a release build", () => {
  const body = bodyOf("hodlSignerReportSection");
  assert.match(body, /^function hodlSignerReportSection\(psbt, network\) \{\n  if \(!PREVIEW\) return "";/);
  assert.match(body, /finally \{[\s\S]*wipePrivateData\(\)/);
});

test("hodlRenderPsbt computes the report in its own try, after the nonce view returns, and places it above privacy", () => {
  const body = bodyOf("hodlRenderPsbt");
  const lines = body.split("\n");
  const calls = lines.filter((line) => line.includes("hodlSignerReportSection"));
  assert.equal(calls.length, 1);
  assert.match(calls[0], /^\s*try \{ signerReport = hodlSignerReportSection\(psbt, network\); \} catch \{\}$/);
  const nonce = body.indexOf('if (view === "nonce") return');
  assert.ok(nonce >= 0 && nonce < body.indexOf("hodlSignerReportSection"));
  assert.match(body, /return \(view === "inspect" \? html : html\.concat\(nonceHtml\)\)\.concat\(signerReport, privacy\)\.join\(""\);/);
});

test("hodlRenderRawTx does not mention the report", () => {
  assert.doesNotMatch(bodyOf("hodlRenderRawTx"), /hodlSignerReportSection|signerReport/);
});

test("a release build computes nothing", async () => {
  const app = await loadAppFunctions(["hodlSignerReportSection"], { stubs: { PREVIEW: false, hodlSignerReportSources: () => { throw new Error("must not run"); } } });
  assert.equal(app.hodlSignerReportSection({ inputs: [] }, "mainnet"), "");
});

test("a preview build with no sources renders nothing", async () => {
  const app = await loadAppFunctions(["hodlSignerReportSection"], { stubs: { PREVIEW: true, hodlSignerReportSources: () => [] } });
  assert.equal(app.hodlSignerReportSection({ inputs: [] }, "mainnet"), "");
});

test("a preview build renders one row per input and wipes the source node once", async () => {
  const root = HDKey.fromMasterSeed(new Uint8Array(32).fill(9));
  let wipes = 0;
  const node = {
    get depth() { return root.depth; },
    get fingerprint() { return root.fingerprint; },
    get publicKey() { return root.publicKey; },
    get chainCode() { return root.chainCode; },
    get hasPrivateKey() { return root.hasPrivateKey; },
    deriveChild: (index) => root.deriveChild(index),
    wipePrivateData() { wipes += 1; },
  };
  const app = await loadAppFunctions(["hodlSignerReportSection"], {
    stubs: {
      PREVIEW: true,
      hodlSignerReportSources: (sources) => { sources.push({ id: "1", label: "Key 1", private: true, node }); return sources; },
    },
  });
  const psbt = app.hodlSignerReportSection === undefined ? null : null;
  const parsed = await loadAppFunctions(["hodlParsePsbt"]);
  const html = app.hodlSignerReportSection(parsed.hodlParsePsbt(fixture("multisig-2of3-p2wsh")), "mainnet");
  assert.match(html, /data-signer-report/);
  assert.equal((html.match(/data-signer-report-input=/g) || []).length, 2);
  assert.equal(wipes, 1);
  root.wipePrivateData();
});

test("hodlSignerReportSources skips lab keys and never hands out private bytes", async () => {
  const root = HDKey.fromMasterSeed(new Uint8Array(32).fill(5));
  const account = root.derive("m/84'/0'/0'");
  const xpub = account.neutered().publicExtendedKey;
  account.wipePrivateData();
  const singleKey = new Uint8Array(32).fill(6);
  const app = await loadAppFunctions(["hodlSignerReportSources"], {
    stubs: {
      hodlKeys: [
        { id: 0, isLab: true, result: { kind: "hd", rootNode: root } },
        { id: 1, name: "Key 1", number: 1, isLab: false, fields: {}, result: { kind: "single", privateKey: singleKey } },
        { id: 2, name: "Key 2", number: 2, isLab: false, fields: {}, result: { kind: "hd", rootNode: root } },
        { id: 3, name: "Key 3", number: 3, isLab: false, fields: {}, result: { kind: "hd", importedPublicKey: true, accounts: [{ genericPublic: xpub }] } },
      ],
      hodlBip85Children: [],
    },
  });
  const sources = app.hodlSignerReportSources([]);
  assert.deepEqual(sources.map((entry) => entry.id), ["1", "2", "3"]);
  const single = sources[0];
  assert.equal(single.private, true);
  assert.equal(single.node, undefined);
  assert.equal(single.pubkeys.length, 2);
  assert.ok(singleKey.every((byte) => byte === 6), "the state's own private key bytes are unchanged");
  assert.notEqual(sources[1].node, root, "the report gets its own copy of the root");
  assert.equal(sources[2].private, false);
  assert.equal(sources[2].node.depth, 3);
  for (const entry of sources) try { entry.node?.wipePrivateData(); } catch {}
  root.wipePrivateData();
});

test("the signer report carries no DRAFT markers", () => {
  for (const name of ["hodlSignerReportReasonText", "hodlSignerReportHtml"]) {
    assert.doesNotMatch(bodyOf(name), /DRAFT \(owner OK pending\)/);
  }
});

test("the signer report's reason text", async () => {
  const app = await loadAppFunctions(["hodlSignerReportReasonText"], { stubs: { hodlTText: (text) => text } });
  for (const reason of ["no-prevout", "prevout-conflict", "no-script", "script-mismatch", "unchecked-signatures", "budget", "redeem-too-large"]) {
    const text = app.hodlSignerReportReasonText(reason);
    assert.equal(typeof text, "string");
    assert.ok(text.length > 0, reason);
  }
  assert.equal(app.hodlSignerReportReasonText("unknown-code"), "");
});

test("the unspendable row carries its state as a data hook", async () => {
  const app = await loadAppFunctions(["hodlSignerReportHtml"], {
    stubs: {
      hodlT: (text) => text,
      hodlSignerReportReasonText: () => "",
    },
  });
  const html = app.hodlSignerReportHtml({
    inputs: [{
      index: 0, state: "unspendable", reason: "redeem-too-large", script: null, m: 0, n: 0, all: false,
      signed: 0, invalid: 0, unchecked: 0, canAdd: 0, watchOnly: 0, signers: [], watchers: [], accounts: [], accountMatch: 0,
    }],
    summary: { total: 1, ready: 0, done: 0, short: 0, unknown: 0, never: 1 },
    searched: { paths: [], gap: 20 },
  });
  assert.match(html, /data-signer-report-state=["']unspendable["']/);
});

test("the searched-paths line appears only when paths were searched", async () => {
  const app = await loadAppFunctions(["hodlSignerReportHtml"], {
    stubs: {
      hodlT: (text) => text,
      hodlSignerReportReasonText: () => "",
    },
  });
  const report = {
    inputs: [],
    summary: { total: 0, ready: 0, done: 0, short: 0, unknown: 0, never: 0 },
    searched: { paths: [], gap: 20 },
  };
  const none = app.hodlSignerReportHtml(report);
  assert.doesNotMatch(none, /data-signer-report-searched/);
  const some = app.hodlSignerReportHtml({ ...report, searched: { paths: ["m/84h/0h/0h"], gap: 20 } });
  assert.match(some, /data-signer-report-searched/);
});

test("only the imported-private branch marks a source as account-level", () => {
  const body = bodyOf("hodlSignerReportSources");
  const branches = body.split("} else if (");
  const imported = branches.filter((part) => part.includes("hodlResultHasImportedPrivate"));
  assert.equal(imported.length, 1);
  assert.match(imported[0], /account: true/);
  for (const part of branches) if (!part.includes("hodlResultHasImportedPrivate")) assert.doesNotMatch(part, /account: true/);
});

test("prevoutVerified follows the non-witness UTXO", () => {
  const body = bodyOf("hodlSignerReportInputs");
  const trueLines = body.split("\n").filter((line) => line.includes("prevoutVerified: true"));
  assert.ok(trueLines.length > 0);
  for (const line of trueLines) assert.match(line, /nonWitnessUtxo/);
  assert.match(body, /prevoutVerified: false/);
});

// Slice the new inventory helper only when the source has it. Before the
// fix, the PREVIEW assertions therefore fail because inventory edits leave
// the stamp unchanged, not because a function is missing from the harness.
async function loadInventoryHarness(preview, keys, extraStubs = {}, options = {}) {
  const card = { go: "psbt-go", text: "psbt-text", fields: [] };
  const stubs = {
    hodlSignerInventoryPreview: preview,
    hodlKeys: keys,
    hodlBip85Children: [],
    hodlBip85SessionKeyState: () => null,
    hodlSignerInventoryResultSerials: new WeakMap(),
    hodlSignerInventoryResultSerial: { value: 0 },
    hodlStationPassphraseStamp: () => "",
    hodlPsbtKeyFields: new Set(["psbt-key", "nonce-key"]),
    hodlPsbtSessionSpec: null,
    hodlHex: hex,
    hodlSha256: sha256,
    hodlPsbtInspected: {},
    hodlPsbtCards: [card],
    hodlPsbtClearSignerAudit: () => {},
    hodlSyncPsbtControls: () => {},
    document: { getElementById: () => null },
    ...extraStubs,
  };
  const names = ["hodlPsbtRunStamp", "hodlPsbtCardEdited"];
  if (source.includes("function hodlSignerInventoryStamp(")) names.push("hodlSignerInventoryStamp");
  const app = await loadAppFunctions(names, { stubs, ...options });
  return { app, card };
}

test("PREVIEW run stamps follow the signer inventory without serializing its secrets", async () => {
  const name = "key-name-do-not-serialize-7f3a";
  const fingerprint = "fingerprint-do-not-serialize-9b2c";
  const passphrase = "passphrase-do-not-serialize-4d8e";
  const keys = [{
    id: 1,
    name,
    fingerprint,
    fields: { pass: passphrase },
    result: { kind: "single", masterFingerprint: fingerprint },
  }];
  const { app, card } = await loadInventoryHarness(true, keys);
  const initial = app.hodlPsbtRunStamp(card);
  assert.equal(app.hodlPsbtRunStamp(card), initial, "an unchanged inventory has a stable stamp");
  for (const secret of [name, fingerprint, passphrase]) assert.ok(!initial.includes(secret));

  keys[0].result = { kind: "single", masterFingerprint: fingerprint };
  const replaced = app.hodlPsbtRunStamp(card);
  assert.notEqual(replaced, initial, "replacing the result object changes the stamp");

  keys[0].fields.pass = "a different passphrase";
  const passChanged = app.hodlPsbtRunStamp(card);
  assert.notEqual(passChanged, replaced, "changing the passphrase changes the stamp");

  keys.length = 0;
  assert.notEqual(app.hodlPsbtRunStamp(card), passChanged, "removing the key changes the stamp");
});

test("PREVIEW inventory stamps use passphrase identity, never its contents", async () => {
  const passphrase = Uint8Array.from([104, 117, 110, 116, 101, 114, 50]);
  const keys = [{ id: 1, fields: { pass: passphrase }, result: { kind: "single" } }];
  const { app } = await loadInventoryHarness(true, keys);
  const initial = app.hodlSignerInventoryStamp();
  assert.equal(app.hodlSignerInventoryStamp(), initial, "an unchanged passphrase object has a stable stamp");
  const digest = hex.encode(sha256(passphrase));
  for (const secret of ["hunter2", "104,117", digest]) {
    assert.ok(!initial.includes(secret), "the stamp carries neither the passphrase nor a digest of it");
  }
  keys[0].fields.pass = Uint8Array.from(passphrase);
  const replaced = app.hodlSignerInventoryStamp();
  assert.notEqual(replaced, initial, "a new array with the same bytes still changes the stamp");
  keys[0].fields.pass = "";
  assert.notEqual(app.hodlSignerInventoryStamp(), replaced, "clearing the passphrase changes the stamp");
});

test("hodlSignerInventoryStamp never encodes or hashes a passphrase", async () => {
  const keys = [{ id: 1, fields: { pass: Uint8Array.from([1, 2, 3]) }, result: { kind: "single" } }];
  let hashCalls = 0;
  const { app } = await loadInventoryHarness(true, keys, {
    hodlSha256: () => {
      hashCalls += 1;
      throw new Error("the inventory stamp must not hash a passphrase");
    },
  });
  const RealTextEncoder = globalThis.TextEncoder;
  let textEncoderCalls = 0;
  globalThis.TextEncoder = class extends RealTextEncoder {
    constructor(...args) {
      super(...args);
      textEncoderCalls += 1;
    }
  };
  try {
    assert.doesNotThrow(() => app.hodlSignerInventoryStamp());
    assert.equal(hashCalls, 0);
    assert.equal(textEncoderCalls, 0);
  } finally {
    globalThis.TextEncoder = RealTextEncoder;
  }
});

test("release run stamps are identical across signer inventory changes", async () => {
  const keys = [{ id: 1, fields: { pass: "" }, result: { kind: "single" } }];
  const { app, card } = await loadInventoryHarness(false, keys);
  const initial = app.hodlPsbtRunStamp(card);
  keys[0].fields.pass = "changed in a release build";
  keys[0].result = { kind: "hd" };
  keys.push({ id: 2, fields: { pass: "" }, result: { kind: "single" } });
  assert.equal(app.hodlPsbtRunStamp(card), initial);
  keys.length = 0;
  assert.equal(app.hodlPsbtRunStamp(card), initial);
});

test("hodlPsbtCardEdited clears #psbt-out after a PREVIEW inventory change", async () => {
  const keys = [{ id: 1, fields: { pass: "" }, result: { kind: "single" } }];
  const output = {
    childElementCount: 1,
    replaceChildren() { this.childElementCount = 0; },
  };
  const inspected = {};
  const { app, card } = await loadInventoryHarness(true, keys, {
    document: { getElementById: (id) => id === "psbt-out" ? output : null },
    hodlPsbtInspected: inspected,
  }, { settable: ["hodlPsbtLast"] });
  app.__set.hodlPsbtLast({});
  inspected["psbt-go"] = app.hodlPsbtRunStamp(card);
  app.hodlPsbtCardEdited();
  assert.equal(output.childElementCount, 1, "an unchanged inventory keeps the result");
  keys[0].result = { kind: "single" };
  app.hodlPsbtCardEdited();
  assert.equal(output.childElementCount, 0, "a result made with another inventory is cleared");
});

test("hodlStorePassphrase keeps an identical byte array and wipes every discarded copy", async () => {
  let next;
  const { hodlStorePassphrase } = await loadAppFunctions(["hodlStorePassphrase"], {
    stubs: { hodlPassphraseFieldBytes: () => next },
  });
  const state = { fields: { pass: Uint8Array.from([19, 23, 29]) } };
  const stored = state.fields.pass;

  next = Uint8Array.from(stored);
  hodlStorePassphrase(state);
  assert.equal(state.fields.pass, stored, "identical bytes keep the stored array and its serial");
  assert.deepEqual([...stored], [19, 23, 29], "the stored passphrase is unchanged");
  assert.deepEqual([...next], [0, 0, 0], "the duplicate field copy is wiped");

  for (const [replacement, expected] of [
    [Uint8Array.from([19, 23, 31]), [19, 23, 31]],
    [Uint8Array.from([19, 23, 29, 31]), [19, 23, 29, 31]],
  ]) {
    const previous = state.fields.pass;
    next = replacement;
    hodlStorePassphrase(state);
    assert.equal(state.fields.pass, replacement, "changed bytes install the new array");
    assert.deepEqual([...previous], new Array(previous.length).fill(0), "the replaced array is wiped");
    assert.deepEqual([...state.fields.pass], expected, "the replacement passphrase is preserved");
  }

  const empty = { fields: { pass: "" } };
  const fromEmpty = Uint8Array.from([37, 41]);
  next = fromEmpty;
  hodlStorePassphrase(empty);
  assert.equal(empty.fields.pass, fromEmpty, "an empty stored value still accepts field bytes");
  assert.deepEqual([...fromEmpty], [37, 41]);

  const previous = empty.fields.pass;
  next = "";
  hodlStorePassphrase(empty);
  assert.equal(empty.fields.pass, "", "an empty field still clears the stored value");
  assert.deepEqual([...previous], [0, 0], "the cleared passphrase is wiped");
});

test("an unchanged passphrase capture keeps the signer inventory stamp", async () => {
  const pass = Uint8Array.from([19, 23]);
  const keys = [{ id: 1, fields: { pass }, result: { kind: "single" } }];
  let next;
  const { app } = await loadInventoryHarness(true, keys);
  const store = await loadAppFunctions(["hodlStorePassphrase"], {
    stubs: { hodlPassphraseFieldBytes: () => next },
  });
  const initial = app.hodlSignerInventoryStamp();

  next = Uint8Array.from(pass);
  store.hodlStorePassphrase(keys[0]);
  assert.equal(app.hodlSignerInventoryStamp(), initial, "the same bytes keep the same stamp");
  assert.equal(keys[0].fields.pass, pass, "the capture kept the original array");

  next = Uint8Array.from([19, 29]);
  store.hodlStorePassphrase(keys[0]);
  assert.notEqual(app.hodlSignerInventoryStamp(), initial, "a real passphrase edit still changes the stamp");
});
