// The signer availability report's wiring in app.js: preview only, read only,
// and placed just above the privacy signals.
// Run with `npm test`.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { HDKey } from "../src/js/hdkey.js";
import { sha256 } from "../src/js/hashes.js";
import { hex } from "../src/js/coders.js";
import { tHtml } from "../src/js/i18n.js";
import { loadAppFunctions } from "./app-slice-harness.mjs";

const source = readFileSync(new URL("../src/js/app.js", import.meta.url), "utf8");
const bodyOf = (name) => {
  const start = source.indexOf("function " + name + "(");
  assert.ok(start >= 0, name + " is defined");
  const end = source.indexOf("\nfunction ", start + 1);
  return source.slice(start, end < 0 ? source.length : end);
};
const fixture = (name) => Uint8Array.from(Buffer.from(readFileSync(new URL(`./fixtures/psbt/${name}.b64`, import.meta.url), "utf8").trim(), "base64"));

const inventorySectionOptions = (stubs) => ({
  stubs: {
    hodlKeys: [],
    hodlBip85Children: [],
    hodlBip85SessionKeyState: () => null,
    hodlSignerInventoryResultSerials: new WeakMap(),
    hodlSignerInventoryResultSerial: { value: 0 },
    ...stubs,
  },
  settable: source.includes("var hodlPsbtSignerInventoryShown;") ? ["hodlPsbtSignerInventoryShown"] : [],
});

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
  const app = await loadAppFunctions(["hodlSignerReportSection"], inventorySectionOptions({ PREVIEW: false, hodlSignerReportSources: () => { throw new Error("must not run"); } }));
  assert.equal(app.hodlSignerReportSection({ inputs: [] }, "mainnet"), "");
});

test("a preview build with no sources renders nothing", async () => {
  const app = await loadAppFunctions(["hodlSignerReportSection"], inventorySectionOptions({ PREVIEW: true, hodlSignerReportSources: () => [] }));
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
  const app = await loadAppFunctions(["hodlSignerReportSection"], inventorySectionOptions({
    PREVIEW: true,
    hodlSignerReportSources: (sources) => { sources.push({ id: "1", label: "Key 1", private: true, node }); return sources; },
  }));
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
  const moduleText = readFileSync(new URL("../src/js/psbt-signer-report.js", import.meta.url), "utf8");
  const reasons = new Set([...moduleText.matchAll(/\b(?:reason|error): "([^"]+)"/g)].map((match) => match[1]));
  reasons.add("final-invalid");
  reasons.add("final-unchecked");
  for (const reason of reasons) {
    const text = app.hodlSignerReportReasonText(reason);
    assert.equal(typeof text, "string");
    assert.ok(text.length > 0, reason);
  }
  const fallback = app.hodlSignerReportReasonText("unknown-code");
  assert.equal(typeof fallback, "string");
  assert.ok(fallback.length > 0);
  const { collectSources } = await import("../scripts/i18n-sources.mjs");
  const extracted = await collectSources(process.cwd());
  assert.ok(extracted.has(fallback), "the fallback must be extracted as a literal translation source");
  for (const reason of ["final-unreadable", "sighash", "taproot", "script-type", "repeated-keys", "final-invalid", "final-unchecked"]) {
    const text = app.hodlSignerReportReasonText(reason);
    assert.equal(typeof text, "string");
    assert.ok(text.length > 0, reason);
    assert.notEqual(text, fallback, `${reason} must not fall through to the fallback`);
    assert.ok(extracted.has(text), `${reason} must be extracted as a literal translation source`);
  }
});

test("unsupported signer report rows render their reason", async () => {
  const app = await loadAppFunctions(["hodlSignerReportHtml", "hodlSignerReportReasonText"], {
    stubs: {
      hodlT: tHtml,
      hodlTText: (text) => text,
    },
  });
  const render = (reason) => app.hodlSignerReportHtml({
    inputs: [{
      index: 0, state: "unsupported", reason, script: null, m: 0, n: 0, all: false,
      signed: 0, invalid: 0, unchecked: 0, canAdd: 0, watchOnly: 0, signers: [], watchers: [], accounts: [], accountMatch: 0,
    }],
    summary: { total: 1, ready: 0, done: 0, short: 0, unknown: 1, never: 0 },
    searched: { paths: [], gap: 20 },
  });
  const notCovered = tHtml("Not covered by this report yet.");
  for (const reason of ["taproot", "sighash"]) {
    const html = render(reason);
    const reasonText = app.hodlSignerReportReasonText(reason);
    assert.ok(html.includes(tHtml("{reason}", { reason: reasonText })), reason);
    assert.equal(html.includes(notCovered), false, reason);
  }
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

test("a loaded key label is escaped in the signer report HTML", async () => {
  const app = await loadAppFunctions(["hodlSignerReportHtml"], {
    stubs: {
      hodlT: tHtml,
      hodlSignerReportReasonText: () => "",
    },
  });
  const render = (label) => app.hodlSignerReportHtml({
    inputs: [{
      index: 0, state: "ready", reason: null, script: "p2wpkh", m: 1, n: 1, all: true,
      signed: 0, invalid: 0, unchecked: 0, canAdd: 1, watchOnly: 0,
      signers: [{ id: "1", label, path: "m/84h/0h/0h/1/5" }], watchers: [], accounts: [], accountMatch: 0,
    }],
    summary: { total: 1, ready: 1, done: 0, short: 0, unknown: 0, never: 0 },
    searched: { paths: [], gap: 20 },
  });
  const html = render("<img src=x onerror=alert(1)>");
  assert.equal(html.includes("<img"), false);
  assert.ok(html.includes("&lt;img"));

  const ampersand = render("A&B");
  assert.ok(ampersand.includes("A&amp;B"));
  assert.equal(ampersand.includes("&amp;amp;"), false);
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
  const body = bodyOf("hodlSignerReportInputs") + (source.includes("function hodlSignerReportInputsUnchecked(") ? bodyOf("hodlSignerReportInputsUnchecked") : "");
  const trueLines = body.split("\n").filter((line) => line.includes("prevoutVerified: true"));
  assert.ok(trueLines.length > 0);
  for (const line of trueLines) assert.match(line, /nonWitnessUtxo/);
  assert.match(body, /prevoutVerified: false/);
});

// Slice the new inventory helper only when the source has it. Before the
// fix, the PREVIEW assertions therefore fail because inventory edits leave
// the stamp unchanged, not because a function is missing from the harness.
// The retirement helper is conditional for the same reason: the tool-switch
// assertions must fail on the old clearing behaviour, not on a missing slice.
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
    hodlWorkspace: "psbt",
    hodlPsbtTool: "inspector",
    document: { getElementById: () => null },
    ...extraStubs,
  };
  const names = ["hodlPsbtRunStamp", "hodlPsbtCardEdited", "hodlSyncPsbtTool"];
  if (source.includes("function hodlSignerInventoryStamp(")) names.push("hodlSignerInventoryStamp");
  if (source.includes("function hodlSignerInventoryCheck(")) names.push("hodlSignerInventoryCheck");
  if (source.includes("function hodlPsbtRetireResult(")) names.push("hodlPsbtRetireResult");
  const settable = new Set(["hodlPsbtLast", ...(options.settable ?? [])]);
  if (source.includes("var hodlPsbtSignerInventoryShown;")) settable.add("hodlPsbtSignerInventoryShown");
  const app = await loadAppFunctions(names, { stubs, ...options, settable: [...settable] });
  return { app, card };
}

async function loadToolSwitchHarness(preview, keys, { stamped = false } = {}) {
  const output = {
    childElementCount: 1,
    replacements: 0,
    replaceChildren() {
      this.childElementCount = 0;
      this.replacements += 1;
    },
  };
  const inspected = {};
  const calls = { cleared: 0, synced: 0 };
  const { app, card } = await loadInventoryHarness(preview, keys, {
    document: { getElementById: (id) => (id === "psbt-out" ? output : null) },
    hodlPsbtInspected: inspected,
    hodlPsbtClearSignerAudit: () => { calls.cleared += 1; },
    hodlSyncPsbtControls: () => { calls.synced += 1; },
  });
  app.__set.hodlPsbtLast({ uploaded: true });
  if (stamped) inspected["psbt-go"] = app.hodlPsbtRunStamp(card);
  if (app.__set.hodlPsbtSignerInventoryShown) app.__set.hodlPsbtSignerInventoryShown(app.hodlSignerInventoryStamp());
  return { app, output, inspected, calls };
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
  for (const secret of [name, passphrase]) assert.ok(!initial.includes(secret));
  assert.ok(app.hodlSignerInventoryStamp().includes(fingerprint), "the report's public fingerprint label is part of the inventory stamp");

  keys[0].result = { kind: "single", masterFingerprint: fingerprint };
  const replaced = app.hodlPsbtRunStamp(card);
  assert.notEqual(replaced, initial, "replacing the result object changes the stamp");

  keys[0].fields.pass = "a different passphrase";
  const passChanged = app.hodlPsbtRunStamp(card);
  assert.notEqual(passChanged, replaced, "changing the passphrase changes the stamp");

  keys.length = 0;
  assert.notEqual(app.hodlPsbtRunStamp(card), passChanged, "removing the key changes the stamp");
});

test("PREVIEW inventory changes stamp only the PSBT card, not the nonce card", async () => {
  const keys = [{ id: 1, fields: { pass: "" }, result: { kind: "single" } }];
  const psbtCard = { go: "psbt-go", text: "psbt-text", fields: [] };
  const nonceCard = { go: "nonce-go", text: "nonce-text", fields: [] };
  const { app } = await loadInventoryHarness(true, keys, { hodlPsbtCards: [psbtCard, nonceCard] });
  const psbtBefore = app.hodlPsbtRunStamp(psbtCard);
  const nonceBefore = app.hodlPsbtRunStamp(nonceCard);
  keys.push({ id: 2, fields: { pass: "" }, result: { kind: "single" } });
  assert.equal(app.hodlPsbtRunStamp(nonceCard), nonceBefore, "an unrelated key does not re-enable Inspect Nonces");
  assert.notEqual(app.hodlPsbtRunStamp(psbtCard), psbtBefore);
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

test("release tool switches keep an upload-style result with no run stamp", async () => {
  const keys = [{ id: 1, number: 1, name: "Key 1", fields: { pass: "" }, result: { kind: "single" } }];
  const { app, output, calls } = await loadToolSwitchHarness(false, keys);
  app.hodlSyncPsbtTool();
  assert.equal(output.replacements, 0, "an upload is not an edit of the Inspector card");
  assert.equal(output.childElementCount, 1, "the uploaded result stays on screen");
  assert.equal(calls.cleared, 0);
  assert.equal(calls.synced, 1, "only the ordinary control sync runs");
});

test("release tool switches keep a stamped result after the inventory changes", async () => {
  const keys = [{ id: 1, number: 1, name: "Key 1", fields: { pass: "" }, result: { kind: "single" } }];
  const { app, output, inspected, calls } = await loadToolSwitchHarness(false, keys, { stamped: true });
  const stamp = inspected["psbt-go"];
  keys[0].result = { kind: "single" };
  app.hodlSyncPsbtTool();
  assert.equal(output.replacements, 0);
  assert.equal(output.childElementCount, 1);
  assert.equal(inspected["psbt-go"], stamp, "the run stamp is left alone");
  assert.equal(calls.cleared, 0);
});

test("preview tool switches keep an upload-style result while the inventory is unchanged", async () => {
  const keys = [{ id: 1, number: 1, name: "Key 1", fields: { pass: "" }, result: { kind: "single" } }];
  const { app, output, calls } = await loadToolSwitchHarness(true, keys);
  app.hodlSyncPsbtTool();
  assert.equal(output.replacements, 0);
  assert.equal(output.childElementCount, 1, "the upload survives with the inventory it was rendered with");
  assert.equal(calls.cleared, 0);
  assert.equal(calls.synced, 1);
});

for (const [label, change] of [
  ["a key is removed", (keys) => { keys.length = 0; }],
  ["a key's result is replaced", (keys) => { keys[0].result = { kind: "single" }; }],
]) {
  test(`preview tool switches retire an upload-style result after ${label}`, async () => {
    const keys = [{ id: 1, number: 1, name: "Key 1", fields: { pass: "" }, result: { kind: "single" } }];
    const { app, output, calls } = await loadToolSwitchHarness(true, keys);
    change(keys);
    app.hodlSyncPsbtTool();
    assert.equal(output.replacements, 1);
    assert.equal(output.childElementCount, 0, "the result from the previous inventory is gone");
    assert.equal(calls.cleared, 1);
  });
}

test("renaming a fingerprintless single key changes the inventory stamp", async () => {
  const keys = [{ id: 1, number: 1, name: "Alpha", fields: { pass: "" }, result: { kind: "single" } }];
  const { app } = await loadInventoryHarness(true, keys);
  const initial = app.hodlSignerInventoryStamp();
  keys[0].name = "Bravo"; // Same length: the label itself, not its length, is inventoried.
  assert.notEqual(app.hodlSignerInventoryStamp(), initial);
});

test("renaming a key with a master fingerprint keeps the inventory stamp", async () => {
  const keys = [{ id: 1, number: 1, name: "Alpha", fields: { pass: "" }, result: { kind: "single", masterFingerprint: "aabbccdd" } }];
  const { app } = await loadInventoryHarness(true, keys);
  const initial = app.hodlSignerInventoryStamp();
  keys[0].name = "Bravo";
  assert.equal(app.hodlSignerInventoryStamp(), initial, "the report label is still the fingerprint");
});

test("a report-less preview render records the empty inventory for a later tool switch", async () => {
  const keys = [];
  const output = {
    childElementCount: 1,
    replacements: 0,
    replaceChildren() {
      this.childElementCount = 0;
      this.replacements += 1;
    },
  };
  let cleared = 0;
  const names = ["hodlSignerReportSection", "hodlSignerInventoryStamp", "hodlSyncPsbtTool"];
  if (source.includes("function hodlSignerInventoryCheck(")) names.push("hodlSignerInventoryCheck");
  if (source.includes("function hodlPsbtRetireResult(")) names.push("hodlPsbtRetireResult");
  const app = await loadAppFunctions(names, {
    stubs: {
      PREVIEW: true,
      hodlSignerReportSources: () => [],
      // Isolate the shown-inventory provenance from the old unconditional
      // card-edit call, which is covered by the tool-switch tests above.
      hodlPsbtCardEdited: () => {},
      hodlSignerInventoryPreview: true,
      hodlKeys: keys,
      hodlBip85Children: [],
      hodlBip85SessionKeyState: () => null,
      hodlSignerInventoryResultSerials: new WeakMap(),
      hodlSignerInventoryResultSerial: { value: 0 },
      hodlWorkspace: "psbt",
      hodlPsbtTool: "inspector",
      hodlPsbtInspected: {},
      hodlPsbtClearSignerAudit: () => { cleared += 1; },
      hodlSyncPsbtControls: () => {},
      document: { getElementById: (id) => (id === "psbt-out" ? output : null) },
    },
    settable: ["hodlPsbtLast", ...(source.includes("var hodlPsbtSignerInventoryShown;") ? ["hodlPsbtSignerInventoryShown"] : [])],
  });
  app.__set.hodlPsbtLast({});
  assert.equal(app.hodlSignerReportSection({ inputs: [] }, "mainnet"), "");
  keys.push({ id: 1, number: 1, name: "Key 1", fields: { pass: "" }, result: { kind: "single" } });
  app.hodlSyncPsbtTool();
  assert.equal(output.replacements, 1, "a key added after a report-less render retires its result");
  assert.equal(cleared, 1);
});

test("hodlRunPsbt resets the shown signer inventory before rendering", () => {
  // A full hodlRunPsbt slice would require the whole Inspector run stack, so
  // this structural check pins its opening wiring before the render try block.
  const body = bodyOf("hodlRunPsbt");
  const opening = body.slice(0, body.indexOf("  try {"));
  assert.match(opening, /hodlPsbtLast = null;\n  hodlPsbtSignerInventoryShown = undefined;\n  output\.innerHTML = "";/);
});

test("preview signer inventory checks retire a shown result after the inventory changes", async () => {
  const keys = [{ id: 1, number: 1, name: "Key 1", fields: { pass: "" }, result: { kind: "single" } }];
  const { app, output, calls } = await loadToolSwitchHarness(true, keys);
  keys[0].result = { kind: "single" };
  // Before the helper exists this optional call does nothing, just like a key
  // commit on the old source: the assertion fails on the stale shown result.
  app.hodlSignerInventoryCheck?.();
  assert.equal(output.replacements, 1);
  assert.equal(output.childElementCount, 0);
  assert.equal(calls.cleared, 1);
});

test("preview signer inventory checks keep a shown result while the inventory is unchanged", async () => {
  const keys = [{ id: 1, number: 1, name: "Key 1", fields: { pass: "" }, result: { kind: "single" } }];
  const { app, output, calls } = await loadToolSwitchHarness(true, keys);
  app.hodlSignerInventoryCheck?.();
  assert.equal(output.replacements, 0);
  assert.equal(output.childElementCount, 1);
  assert.equal(calls.cleared, 0);
});

test("release signer inventory checks never retire a shown result", async () => {
  const keys = [{ id: 1, number: 1, name: "Key 1", fields: { pass: "" }, result: { kind: "single" } }];
  const { app, output, calls } = await loadToolSwitchHarness(false, keys);
  keys[0].result = { kind: "single" };
  app.hodlSignerInventoryCheck?.();
  assert.equal(output.replacements, 0);
  assert.equal(output.childElementCount, 1);
  assert.equal(calls.cleared, 0);
});

test("key tab rendering ends with the shared signer inventory check", () => {
  // Structural check permitted by #1413: commit, delete and rename all end in
  // hodlRenderKeyTabs; the behavioral cases above exercise the helper itself.
  assert.match(bodyOf("hodlRenderKeyTabs"), /hodlRefreshJournalKeyPicker\(\);\n  hodlSignerInventoryCheck\(\);\n\}$/);
  assert.match(bodyOf("hodlSyncPsbtTool"), /if \(visible\) \{ hodlSignerInventoryCheck\(\); hodlSyncPsbtControls\(\); \}/);
});

test("preview tool switches leave #psbt-out alone when the run has no shown inventory", async () => {
  const keys = [{ id: 1, number: 1, name: "Key 1", fields: { pass: "" }, result: { kind: "single" } }];
  const { app, output, calls } = await loadToolSwitchHarness(true, keys);
  // Undefined is the state a raw-transaction run must leave: its result was
  // never stamped by the signer report.
  app.__set.hodlPsbtSignerInventoryShown(undefined);
  keys[0].result = { kind: "single" };
  app.hodlSyncPsbtTool();
  assert.equal(output.replacements, 0, "#psbt-out is not cleared");
  assert.equal(output.childElementCount, 1, "the raw-transaction result stays on screen");
  assert.equal(calls.cleared, 0);
  assert.equal(calls.synced, 1, "only the ordinary control sync runs");
});
