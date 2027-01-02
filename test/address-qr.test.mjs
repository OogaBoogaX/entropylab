// Tests for the pure half of src/js/address-qr.js — the per-row QR button
// markup. initAddressQr is DOM-bound and covered by the browser suite
// (test/browser-suite.html), which drives a row button through the overlay.
// Run with `npm test` (part of the default and CI suites).
import { test, mock } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { addressQrButtonHtml, addressQrPngTextLines, initAddressQr, watchOnlyQrButtonHtml } from "../src/js/address-qr.js";
import * as clipboard from "../src/js/clipboard.js";
import { WATCH_ONLY_QR_STATIC_MAX_CHARS, hodlUrDecodeWatchOnly, watchOnlyQrFrames } from "../src/js/psbt-ur.js";
import { MiniDocument, MiniElement } from "./mini-dom.mjs";
import { psbtDiffHtml } from "../src/js/psbt-editor.js";
import { hodlInitLn, hodlLnSetWorkerFactory } from "../src/js/lightning.js";
import { mountSeedQrCheck } from "../src/js/seedqr-check.js";
import { loadAppFunctions } from "./app-slice-harness.mjs";
import { VANITY_SCRIPTS } from "../src/js/vanity.js";

const ADDRESS = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";

test("vanity saved labels move to the last applied match", async () => {
  const { hodlVanityMarkSaved } = await loadAppFunctions(["hodlVanityMarkSaved"]);
  const a = { savedTo: "" }, b = { savedTo: "" };
  hodlVanityMarkSaved([a, b], a, "Key A");
  hodlVanityMarkSaved([a, b], b, "Key B");
  assert.equal(a.savedTo, "", "applying B must clear A's saved label");
  assert.equal(b.savedTo, "Key B");
  hodlVanityMarkSaved([a, b], a, "Key A");
  assert.equal(a.savedTo, "Key A");
  assert.equal(b.savedTo, "", "reapplying A must clear B's saved label");
  const only = { savedTo: "" };
  hodlVanityMarkSaved([only], only, "Only key");
  assert.equal(only.savedTo, "Only key");
});

test("a far-path note is escaped in the Vanity results", async () => {
  const H = 0x80000000;
  const matches = [{ address: ADDRESS, index: 5, savedTo: "" }];
  const vanityOut = {
    innerHTML: "",
    querySelectorAll: () => [],
    style: { setProperty() {}, removeProperty() {} },
    addEventListener() {},
  };
  const vanityHeading = {};
  const slice = await loadAppFunctions(["hodlRenderVanityOut"], {
    stubs: {
      hodlKeys: [],
      PREVIEW: false,
      hodlVanityMatches: matches,
      hodlVanityRun: {
        method: "derivation",
        script: "p2wpkh",
        sourceKind: "key",
        accountHardened: true,
        path: [84 + H, H, H, 0, 0],
      },
      hodlVanityMethod: () => "derivation",
      hodlFormatNote: () => "<i>far</i>",
      hodlSyncWorkspaceCounts: () => {},
      document: {
        getElementById: (id) => id === "vanity-out" ? vanityOut : id === "vanity-matches-heading" ? vanityHeading : null,
      },
    },
  });
  slice.hodlRenderVanityOut();
  const farNote = vanityOut.innerHTML.match(/<p[^>]*data-vanity-far-note[^>]*>([^]*?)<\/p>/);
  assert.ok(farNote, "the far-path note was not rendered");
  assert.equal(farNote[1], "&lt;i&gt;far&lt;/i&gt;");
  assert.ok(!vanityOut.innerHTML.includes("<i>far"), "the far-path note was rendered as HTML");
});

test("a vanity match is saved only while its key keeps the saved derivation", async () => {
  // Key Station keeps these settings on fields; the result carries the
  // fingerprint, not script/path/account duplicates.
  const key = {
    id: 7,
    isLab: false,
    accountId: "bip84",
    fields: {
      script: "bip84",
      network: "mainnet",
      coinType: 0,
      derivationAccountPath: "m/84'/0'/0'",
      account: "0'",
      accountHarden: true,
      branchStart: 0,
      branchHarden: false,
      addressStart: 0,
      addressHarden: false,
    },
    result: { masterFingerprint: "fp-a" },
  };
  const match = { savedTo: "", address: ADDRESS };
  const other = { savedTo: "Key A", savedKeyId: 7, savedSignature: "stale" };
  const marker = await loadAppFunctions(["hodlVanityMarkSaved", "hodlVanityKeySignature"]);
  marker.hodlVanityMarkSaved([match, other], match, "Key A", key);
  assert.equal(match.savedKeyId, key.id, "the committed key's identity was not recorded");

  const keys = [key], matches = [], listeners = new Map();
  const vanityOut = {
    innerHTML: "",
    style: { removeProperty() {} },
    addEventListener(type, listener) { listeners.set(type, listener); },
  };
  const vanityHeading = {};
  const slice = await loadAppFunctions(["hodlVanityMatchSaved", "hodlVanityKeySignature", "hodlRenderVanityOut"], {
    stubs: {
      hodlKeys: keys,
      hodlVanityMatches: matches,
      hodlVanityRun: { method: "derivation", sourceKind: "key" },
      hodlVanityMethod: () => "derivation",
      hodlSyncWorkspaceCounts: () => {},
      document: {
        getElementById: (id) => id === "vanity-out" ? vanityOut : id === "vanity-matches-heading" ? vanityHeading : null,
      },
    },
  });
  const { hodlVanityMatchSaved } = slice;
  assert.equal(hodlVanityMatchSaved(match), true, "the real key shape is not saved to its unchanged key");
  assert.ok(match.savedSignature, "the apply-time key signature was not recorded");
  assert.deepEqual(
    [other.savedTo, other.savedKeyId, other.savedSignature],
    ["", null, ""],
    "saving one match must clear another match's complete saved state",
  );

  // Render with no rows so the early-return path is covered too. The match is
  // then added without another render, as happens when its key is edited.
  slice.hodlRenderVanityOut();
  matches.push(match);
  const target = {
    dataset: { addressQr: ADDRESS },
    removeAttribute(name) { if (name === "data-address-qr-note") delete this.dataset.addressQrNote; },
  };
  const beforeOpen = listeners.get("address-qr:before-open");

  key.fields = { ...key.fields, account: "1'" };
  assert.equal(hodlVanityMatchSaved(match), false, "an account change left the match marked saved");
  beforeOpen?.({ detail: { target } });
  assert.ok(target.dataset.addressQrNote, "an edited key left the QR's data-address-qr-note missing or empty");
  key.fields = { ...key.fields, account: "0'" };
  assert.equal(hodlVanityMatchSaved(match), true);
  beforeOpen?.({ detail: { target } });
  assert.equal(target.dataset.addressQrNote, undefined, "a saved match kept its backup warning");
  key.fields = { ...key.fields, derivationAccountPath: "m/84'/0'/1'" };
  assert.equal(hodlVanityMatchSaved(match), false, "a derivation-path change left the match marked saved");
  key.fields = { ...key.fields, derivationAccountPath: "m/84'/0'/0'" };
  assert.equal(hodlVanityMatchSaved(match), true);
  key.fields = { ...key.fields, network: "testnet" };
  assert.equal(hodlVanityMatchSaved(match), false, "a network change left the match marked saved");
  key.fields = { ...key.fields, network: "mainnet" };
  assert.equal(hodlVanityMatchSaved(match), true);
  keys.length = 0;
  assert.equal(hodlVanityMatchSaved(match), false, "removing the key left the match marked saved");
});

test("a cancelled vanity update cannot mark its match saved on the active key", async () => {
  const errors = [];
  const noop = () => {};
  let slice;
  const source = { id: 1, isLab: false, name: "Key A", result: { masterFingerprint: "fp-a" }, fields: {} };
  const other = { id: 2, isLab: false, name: "Key B", result: { masterFingerprint: "fp-b" }, fields: {} };
  const lab = { isLab: true, result: null, fields: {} };
  const match = { savedTo: "", passphrase: "new passphrase", index: null, address: ADDRESS };
  const run = {
    sourceKind: "mnemonic",
    sourceId: source.id,
    sourceLabel: "Key A",
    sourceFingerprint: "fp-a",
    method: "passphrase",
    script: "p2wpkh",
    path: [],
    pathText: "",
    accountHardened: false,
  };
  const keys = [source, other, lab];
  const matches = [match];
  const stubs = {
    hodlSetVanityError: (error) => { errors.push(error); },
    hodlVanityMatchSaved: () => false,
    hodlVanityKeyLabel: (state) => state.name,
    hodlActiveDerivation: null,
    hodlVanityPlan: () => ({ pathPrefix: [], path: [] }),
    hodlDisplayDerivationPath: (text) => text,
    hodlVanityMatchAddress: () => ADDRESS,
    hodlErrorSpecFrom: (exception) => exception.message,
    hodlError: (message) => new Error(message),
    hodlRenderVanityOut: noop,
    hodlVanitySyncControls: noop,
    hodlFillLabFromKey: () => 2,
    hodlStoredPassphraseBytes: (value) => value,
    hodlScriptTypes: [],
    hodlRenderKeyTabs: noop,
    hodlRestoreKey: noop,
    hodlWorkspace: "vanity",
    hodlDeriveWithProgress: async () => { slice.__set.hodlActiveKey(1); },
    hodlCalculateKey: noop,
    hodlSpSource: "",
    hodlBip85Source: "",
    hodlPsbtSource: "",
    hodlPickSpSessionKey: noop,
    hodlPickBip85SessionKey: noop,
    hodlUseActiveKeyForPsbt: noop,
    hodlPsbtWipeMem: noop,
    hodlPaintPsbtSession: noop,
    hodlSyncPsbtControls: noop,
    hodlVanitySetStatus: noop,
    hodlNote: (text, values) => ({ note: true, values }),
    hodlDisposeDroppedWallets: noop,
    hodlVanityMatches: matches,
    hodlVanityRun: run,
    hodlKeys: keys,
  };
  const saved = Object.getOwnPropertyDescriptor(globalThis, "document");
  const document = new MiniDocument();
  const calcCard = document.createElement("div");
  document.getElementById = () => calcCard;
  Object.defineProperty(globalThis, "document", { configurable: true, value: document });
  try {
    slice = await loadAppFunctions(["hodlVanityApplyMatch"], {
      stubs,
      settable: ["hodlVanityApplying", "hodlActiveKey"],
    });
    slice.__set.hodlActiveKey(0);
    slice.__set.hodlVanityApplying(false);
    await slice.hodlVanityApplyMatch(0);
    assert.equal(match.savedTo, "", "a cancelled update must leave the match unsaved");
    assert.equal(run.sourceFingerprint, "fp-a", "a cancelled update moved the run's fingerprint anchor");
    const reported = errors.filter(Boolean);
    assert.equal(reported.length, 1, "the cancelled update was not reported exactly once");
    assert.equal(reported[0]?.values?.key, run.sourceLabel, "the cancelled update reported the wrong key");
  } finally {
    if (saved) Object.defineProperty(globalThis, "document", saved);
    else delete globalThis.document;
  }
});

test("the vanity note says why a prefix can never match", async () => {
  let script = "p2sh-p2wpkh";
  const calls = [];
  const elements = {
    "vanity-estimate": { textContent: "", hidden: true },
    "vanity-prefix": { value: "" },
  };
  const stubs = {
    document: { getElementById: (id) => elements[id] ?? null },
    hodlVanityScriptId: () => script,
    hodlVanityScript: () => VANITY_SCRIPTS[script],
    hodlVanityMethod: () => "derivation",
    hodlVanityExpectedRate: () => 0,
    hodlVanityBenchPending: false,
    hodlVanityRunning: false,
    hodlTText: (key, vars) => { calls.push({ key, vars }); return key; },
    hodlVanityFormatCount: String,
  };
  const { hodlVanityEstimate } = await loadAppFunctions(["hodlVanityEstimate"], { stubs });
  const note = elements["vanity-estimate"];
  const run = (nextScript, typed) => {
    script = nextScript;
    elements["vanity-prefix"].value = typed;
    note.textContent = "";
    note.hidden = true;
    calls.length = 0;
    hodlVanityEstimate();
  };
  const rows = [
    ["p2sh-p2wpkh", "S", "refused", "range"],
    ["p2sh-p2wpkh", "R3", "refused", "range"],
    ["p2sh-p2wpkh", "S" + "1".repeat(26), "refused", "range"],
    // Inside the range, with a checksum that fits no address.
    ["p2sh-p2wpkh", "A" + "1".repeat(27), "refused"],
    ["p2sh-p2wpkh", "1h1vYVSYuKP6AhS86fbRdMw9XHieotbSU", "refused"],
    ["p2pkh", "1".repeat(21), "refused"],
    ["p2pkh", "R" + "1".repeat(32), "refused"],
    ["p2sh-p2wpkh", "A", "estimate"],
    ["p2pkh", "a", "estimate"],
    ["p2sh-p2wpkh", "", "nothing"],
  ];
  const refusedCalls = [];
  let estimateKey;
  for (const [nextScript, typed, state, reason] of rows) {
    run(nextScript, typed);
    if (state === "refused") {
      assert.equal(note.hidden, false);
      assert.notEqual(note.textContent, "");
      const call = calls[calls.length - 1];
      assert.ok(call);
      assert.equal(call.vars.type, VANITY_SCRIPTS[script].label);
      assert.equal(call.vars.prefix, VANITY_SCRIPTS[script].prefix + typed);
      assert.equal(Boolean(call.vars.first && call.vars.last), reason === "range", typed);
      refusedCalls.push(call);
    } else if (state === "estimate") {
      assert.equal(note.hidden, false);
      const estimate = calls.find((call) => call.vars?.prefix && call.vars?.count);
      assert.ok(estimate);
      estimateKey = estimate.key;
    } else {
      assert.equal(note.hidden, true);
      assert.equal(note.textContent, "");
    }
  }
  assert.ok(estimateKey);
  for (const call of refusedCalls) {
    assert.notEqual(call.key, estimateKey);
  }
  run("p2sh-p2wpkh", "S");
  assert.equal(note.hidden, false);
  elements["vanity-prefix"].value = "";
  hodlVanityEstimate();
  assert.equal(note.hidden, true);
  assert.equal(note.textContent, "");
});

test("an empty address renders no button", () => {
  assert.equal(addressQrButtonHtml(""), "");
  assert.equal(addressQrButtonHtml(null), "");
  assert.equal(addressQrButtonHtml(undefined), "");
});

test("the button carries the address and label in data attributes", () => {
  const html = addressQrButtonHtml(ADDRESS, "Address #3");
  assert.match(html, /^<button type="button" class="addr-qr no-print" /);
  assert.ok(html.includes(`data-address-qr="${ADDRESS}"`), "address missing from the button");
  assert.ok(html.includes(`data-address-qr-label="Address #3"`), "label missing from the button");
  assert.ok(html.includes('aria-label="Show QR code for Address #3"'), "aria-label missing");
  assert.ok(html.endsWith(">QR</button>"), "button text missing");
});

test("a missing label falls back to the address itself", () => {
  const html = addressQrButtonHtml(ADDRESS);
  assert.ok(html.includes(`data-address-qr-label="${ADDRESS}"`));
});

test("markup from a hostile value stays inert", () => {
  const hostile = `"><img src=x onerror=alert(1)>`;
  const html = addressQrButtonHtml(hostile, 'key "quoted"');
  assert.ok(!html.includes("<img"), "unescaped markup in button");
  assert.ok(html.includes("&lt;img"), "value was not escaped");
  assert.ok(html.includes("key &quot;quoted&quot;"), "label was not escaped");
});

test("a payload can ask the overlay for an animated sequence", () => {
  // A PSBT is larger than one code can hold, so its button opts in; an
  // address does not, and must not gain the attribute by default.
  assert.ok(!addressQrButtonHtml(ADDRESS, "Address #3").includes("data-address-qr-animate"), "an address asked to animate");
  const psbt = addressQrButtonHtml("cHNidP8BAHE", "Edited PSBT (base64)", { animate: "psbt" });
  assert.ok(psbt.includes('data-address-qr-animate="psbt"'), "the PSBT button does not ask for a sequence");
  // The kind is attribute data like any other: it escapes.
  assert.ok(addressQrButtonHtml("x", "y", { animate: '"><img src=x>' }).includes("&quot;&gt;&lt;img"), "animate kind was not escaped");
});

test("the button carries an escaped address kind and field note", () => {
  const html = addressQrButtonHtml(ADDRESS, "Match 1", { kind: "address", note: `Not saved <yet> "quoted" & 'safe'` });
  assert.ok(html.includes('data-address-qr-kind="address"'));
  assert.ok(html.includes('data-address-qr-note="Not saved &lt;yet&gt; &quot;quoted&quot; &amp; &#39;safe&#39;"'));
  assert.ok(!addressQrButtonHtml(ADDRESS, "Match 1", { kind: "address" }).includes("data-address-qr-note"));
  const hostile = addressQrButtonHtml(ADDRESS, "Match 1", { kind: 'address"><img src=x>', note: '"><img src=x>' });
  assert.ok(!hostile.includes("<img"), "kind or note injected markup");
});

test("the PNG caption wraps every character and refuses an overflow", () => {
  const first = "a".repeat(48), second = "b".repeat(48);
  assert.deepEqual(addressQrPngTextLines(first + second + "c"), [first, second, "c"]);
  assert.equal(addressQrPngTextLines("x".repeat(384)).length, 8);
  assert.equal(addressQrPngTextLines("x".repeat(385)), null, "an overlong caption must be refused, not cut");
  assert.equal(addressQrPngTextLines(""), null);
});

test("canCopyImage requires the image clipboard and PNG support", () => {
  const saved = Object.fromEntries(["navigator", "ClipboardItem"].map((key) => [key, Object.getOwnPropertyDescriptor(globalThis, key)]));
  const define = (key, value) => Object.defineProperty(globalThis, key, { configurable: true, value });
  const write = async () => {};
  class PngItem {
    static supports(type) { return type === "image/png"; }
  }
  try {
    assert.equal(typeof clipboard.canCopyImage, "function", "clipboard.js exports the capability check");
    define("ClipboardItem", PngItem);
    define("navigator", { clipboard: { write } });
    assert.equal(clipboard.canCopyImage(), true);
    define("navigator", { clipboard: {} });
    assert.equal(clipboard.canCopyImage(), false, "writeText alone cannot copy an image");
    define("navigator", { clipboard: { write } });
    define("ClipboardItem", class { static supports() { return false; } });
    assert.equal(clipboard.canCopyImage(), false, "an explicit PNG refusal hides the action");
    define("ClipboardItem", class { static supports() { throw new Error("denied"); } });
    assert.equal(clipboard.canCopyImage(), false, "a throwing capability check fails closed");
    define("ClipboardItem", undefined);
    assert.equal(clipboard.canCopyImage(), false);
    define("ClipboardItem", PngItem);
    define("navigator", undefined);
    assert.equal(clipboard.canCopyImage(), false);
  } finally {
    for (const [key, descriptor] of Object.entries(saved)) {
      if (descriptor) Object.defineProperty(globalThis, key, descriptor);
      else delete globalThis[key];
    }
  }
});

test("copyImage writes one PNG item and propagates a refused write", async () => {
  const saved = Object.fromEntries(["navigator", "ClipboardItem"].map((key) => [key, Object.getOwnPropertyDescriptor(globalThis, key)]));
  const define = (key, value) => Object.defineProperty(globalThis, key, { configurable: true, value });
  const writes = [];
  let refusal = null;
  class ImageItem {
    static supports(type) { return type === "image/png"; }
    constructor(items) { this.items = items; }
  }
  try {
    assert.equal(typeof clipboard.copyImage, "function", "clipboard.js exports the image writer");
    define("ClipboardItem", ImageItem);
    define("navigator", { clipboard: { write: async (items) => {
      writes.push(items);
      if (refusal) throw refusal;
    } } });
    const blob = { marker: "PNG bytes" };
    await clipboard.copyImage(blob);
    assert.equal(writes.length, 1);
    assert.equal(writes[0].length, 1, "exactly one clipboard item is written");
    assert.ok(writes[0][0] instanceof ImageItem);
    assert.deepEqual(writes[0][0].items, { "image/png": blob });
    refusal = new Error("clipboard refused");
    await assert.rejects(clipboard.copyImage(blob), /clipboard refused/);
  } finally {
    for (const [key, descriptor] of Object.entries(saved)) {
      if (descriptor) Object.defineProperty(globalThis, key, descriptor);
      else delete globalThis[key];
    }
  }
});

// The overlay is a body-level sibling of every wiped view, and the payloads
// it carries can be an edited PSBT (base64) — key material if the PSBT holds
// an xprv. Once the dialog goes out of scope it must keep none of it.
// (Behavioral checks live in test/browser-suite.html; these pin the wiring.)
test("closing the overlay releases the address text and title", () => {
  const module = readFileSync(new URL("../src/js/address-qr.js", import.meta.url), "utf8");
  const close = module.slice(module.indexOf("const close = () => {"), module.indexOf("const open = (target) => {"));
  assert.match(close, /text\.textContent = ""/, "close() must clear #addr-qr-address");
  assert.match(close, /title\.textContent = ""/, "close() must clear #addr-qr-title");
  assert.match(close, /note\.textContent = ""/, "close() must clear #addr-qr-note");
  assert.match(close, /image\.replaceChildren\(\)/, "close() must drop the rendered QR");
});

test("pagehide and persisted pageshow release the overlay contents", () => {
  const module = readFileSync(new URL("../src/js/address-qr.js", import.meta.url), "utf8");
  assert.match(module, /addEventListener\("pagehide"/, "the overlay must release on pagehide");
  assert.match(module, /event\.persisted/, "a bfcache restore must release too");
  const teardown = module.slice(module.indexOf("const teardown = () => {") >= 0 ? module.indexOf("const teardown = () => {") : -1, module.indexOf("addEventListener(\"pagehide\""));
  assert.match(teardown, /text\.textContent = ""/, "the teardown must clear the address text");
  assert.match(teardown, /title\.textContent = ""/, "the teardown must clear the title");
  assert.match(teardown, /payload = ""/, "the teardown must drop the payload");
});

// Security contract: a PSBT (whose proprietary fields may carry private
// keys) copies only through the copy button; text/image clicks must be
// inert. Public address previews retain their existing copy interactions.
const PSBT = readFileSync(new URL("fixtures/psbt/p2wpkh-1in-2out.b64", import.meta.url), "utf8").trim();
const settle = () => new Promise((resolve) => setImmediate(resolve));

async function withOverlay(run, { fallback = false, frames = null, renderQr = () => "<svg></svg>", imageActions = false, imageClipboard = false } = {}) {
  const saved = Object.fromEntries(["document", "navigator", "addEventListener", "ClipboardItem"].map((key) => [key, Object.getOwnPropertyDescriptor(globalThis, key)]));
  const document = new MiniDocument(), writes = [], listeners = new WeakMap();
  const listen = function (type, callback) {
    if (!listeners.has(this)) listeners.set(this, new Map());
    const own = listeners.get(this);
    if (!own.has(type)) own.set(type, []);
    own.get(type).push(callback);
  };
  mock.method(MiniElement.prototype, "addEventListener", listen);
  mock.method(MiniElement.prototype, "focus", function () { document.activeElement = this; });
  Object.defineProperty(MiniElement.prototype, "contains", { configurable: true, value(node) {
    for (; node; node = node.parentElement) if (node === this) return true;
    return false;
  } });
  document.addEventListener = listen;
  document.execCommand = () => { writes.push(document.querySelector("textarea")?.value); return true; };
  const clipboard = { writeText: async (text) => { writes.push(text); } };
  if (imageClipboard) clipboard.write = async (items) => { writes.push(items); };
  Object.defineProperty(globalThis, "document", { configurable: true, value: document });
  Object.defineProperty(globalThis, "navigator", { configurable: true, value: fallback ? {} : { clipboard } });
  Object.defineProperty(globalThis, "ClipboardItem", { configurable: true, value: imageClipboard ? class {
    static supports(type) { return type === "image/png"; }
  } : undefined });
  Object.defineProperty(globalThis, "addEventListener", { configurable: true, value: (type, callback) => listen.call(globalThis, type, callback) });
  mock.timers.enable({ apis: ["setTimeout", "setInterval"] });
  const fire = (node, type, event) => { for (const listener of listeners.get(node)?.get(type) || []) listener(event); };
  const click = async (node) => {
    // Dispatch even on a disabled readout: the handler must reject a direct
    // synthetic click as well as the browser's normal user interaction.
    fire(node, "click", { target: node });
    fire(document, "click", { target: node });
    await settle();
  };
  initAddressQr(renderQr, { copy: () => "<svg></svg>", copied: () => "<svg></svg>" }, { frames, imageActions });
  const open = async (value, animate = "", options = {}) => {
    const host = document.createElement("div");
    host.innerHTML = addressQrButtonHtml(value, "Fixture", { animate, ...options });
    document.body.append(host);
    const button = host.querySelector("button");
    if (options.beforeOpen) {
      button.addEventListener("address-qr:before-open", options.beforeOpen);
      button.dispatchEvent = (event) => { fire(button, event.type, event); return true; };
    }
    await click(button);
  };
  try { await run({ document, writes, click, open }); }
  finally {
    fire(globalThis, "pagehide", {});
    mock.timers.reset();
    mock.restoreAll();
    delete MiniElement.prototype.contains;
    for (const [key, descriptor] of Object.entries(saved)) {
      if (descriptor) Object.defineProperty(globalThis, key, descriptor);
      else delete globalThis[key];
    }
  }
}

test("PSBT QR readouts and images do not copy when clicked", () => withOverlay(async ({ document, writes, click, open }) => {
  await open(PSBT, "psbt");
  await click(document.getElementById("addr-qr-address"));
  await click(document.getElementById("addr-qr-image"));
  assert.deepEqual(writes, []);
}));

for (const fallback of [false, true]) {
  test(`the PSBT copy button copies the full payload${fallback ? " through the fallback" : ""}`, () => withOverlay(async ({ document, writes, click, open }) => {
    await open(PSBT, "psbt");
    const button = document.getElementById("addr-qr-copy");
    await click(button);
    assert.deepEqual(writes, [PSBT], "the full PSBT is copied even if the readout is abbreviated");
    assert.equal(document.querySelector("textarea"), null);
  }, { fallback }));
}

test("the QR copy button stays before Close in the actions row across reopenings", () => withOverlay(async ({ document, click, open }) => {
  const copyButton = document.getElementById("addr-qr-copy");
  const closeButton = document.getElementById("addr-qr-close");
  const actions = closeButton.parentElement;
  for (const [value, kind] of [[ADDRESS, ""], [PSBT, "psbt"], [ADDRESS, ""]]) {
    await open(value, kind);
    assert.deepEqual([...actions.children].map((button) => button.id), [copyButton.id, closeButton.id]);
    await click(closeButton);
  }
}));

test("a target can refresh its note synchronously before the dialog opens", () => withOverlay(async ({ document, open }) => {
  let eventSeen;
  await open(ADDRESS, "", {
    kind: "address",
    note: "Stale note",
    beforeOpen: (event) => {
      eventSeen = event;
      event.detail.target.dataset.addressQrNote = "Fresh backup warning";
    },
  });
  assert.equal(document.getElementById("addr-qr-note").textContent, "Fresh backup warning");
  assert.equal(eventSeen?.bubbles, true);
  assert.equal(eventSeen?.cancelable, false);
}));

test("address image actions show their note and reset on close", () => withOverlay(async ({ document, click, open }) => {
  await open(ADDRESS, "", { kind: "address", note: "Not saved yet." });
  const copyImage = document.getElementById("addr-qr-copy-image"), save = document.getElementById("addr-qr-save");
  assert.equal(copyImage.hidden, false);
  assert.equal(save.hidden, false);
  assert.equal(save.disabled, false);
  assert.equal(document.getElementById("addr-qr-note").textContent, "Not saved yet.");
  await click(document.getElementById("addr-qr-close"));
  assert.equal(document.getElementById("addr-qr-note").textContent, "");
  assert.equal(copyImage.hidden, true);
  assert.equal(save.hidden, true);
}, { imageActions: true, imageClipboard: true }));

test("image actions stay hidden without an explicit static address kind", () => withOverlay(async ({ document, click, open }) => {
  const copyImage = document.getElementById("addr-qr-copy-image"), save = document.getElementById("addr-qr-save");
  for (const [value, animate, options] of [
    [PSBT, "psbt", {}],
    [ADDRESS, "psbt", { kind: "address" }],
    [ADDRESS, "", {}],
    [ADDRESS, "", { kind: "watch" }],
  ]) {
    await open(value, animate, options);
    assert.equal(copyImage.hidden, true);
    assert.equal(save.hidden, true);
    await click(document.getElementById("addr-qr-close"));
  }
}, { imageActions: true, imageClipboard: true }));

const withPngHarness = async (run, { pngBlob = { marker: "PNG bytes" }, imageClipboard = false, deferPng = false } = {}) => {
  const saved = Object.fromEntries(["Image", "URL"].map((key) => [key, Object.getOwnPropertyDescriptor(globalThis, key)]));
  const clicks = [], revoked = [], pendingPng = [];
  class FakeImage {
    set src(value) { this.onload?.(); }
  }
  Object.defineProperty(globalThis, "Image", { configurable: true, value: FakeImage });
  Object.defineProperty(globalThis, "URL", { configurable: true, value: {
    createObjectURL: () => "blob:address-qr",
    revokeObjectURL: (url) => { revoked.push(url); },
  } });
  try {
    await withOverlay(async ({ document, open, click, writes }) => {
      const createElement = document.createElement.bind(document);
      document.createElement = (tagName) => {
        const element = createElement(tagName);
        if (tagName === "canvas") {
          element.getContext = () => ({
            fillRect() {},
            drawImage() {},
            measureText: () => ({ width: 0 }),
            fillText() {},
          });
          element.toBlob = (callback) => {
            if (deferPng) pendingPng.push(callback);
            else callback(pngBlob);
          };
        }
        if (tagName === "a") element.click = () => { clicks.push(element.href); };
        return element;
      };
      await run({
        document, open, click, writes, clicks, revoked, pendingPng,
        setPngBlob: (blob) => { pngBlob = blob; },
      });
    }, { imageActions: true, imageClipboard });
  } finally {
    for (const [key, descriptor] of Object.entries(saved)) {
      if (descriptor) Object.defineProperty(globalThis, key, descriptor);
      else delete globalThis[key];
    }
  }
};

test("Save PNG remains available when image clipboard writes are unsupported", () => withOverlay(async ({ document, open }) => {
  await open(ADDRESS, "", { kind: "address" });
  assert.equal(document.getElementById("addr-qr-copy-image").hidden, true);
  assert.equal(document.getElementById("addr-qr-save").hidden, false);
}, { imageActions: true }));

test("Save PNG revokes its object URL after the download click task", () => withPngHarness(async ({ document, open, click, clicks, revoked }) => {
  await open(ADDRESS, "", { kind: "address" });
  await click(document.getElementById("addr-qr-save"));
  assert.deepEqual(clicks, ["blob:address-qr"]);
  assert.deepEqual(revoked, [], "the object URL was revoked in the click task");
  mock.timers.tick(999);
  assert.deepEqual(revoked, []);
  mock.timers.tick(1);
  assert.deepEqual(revoked, ["blob:address-qr"]);
  assert.equal(document.getElementById("addr-qr-note").textContent, "");
}));

test("a failed Save PNG shows the save-failure note", () => withPngHarness(async ({ document, open, click, clicks, revoked }) => {
  await open(ADDRESS, "", { kind: "address" });
  const note = document.getElementById("addr-qr-note");
  assert.equal(note.textContent, "");
  await click(document.getElementById("addr-qr-save"));
  assert.equal(note.getAttribute("data-address-qr-failure"), "save");
  assert.notEqual(note.textContent, "", "the failure did not change the note");
  assert.deepEqual(clicks, []);
  assert.deepEqual(revoked, []);
}, { pngBlob: null }));

test("a failed Save PNG keeps an unsaved match's warning", () => withPngHarness(async ({ document, open, click }) => {
  const warning = "Write down this match before funding its address.";
  await open(ADDRESS, "", { kind: "address", note: warning });
  const note = document.getElementById("addr-qr-note");
  await click(document.getElementById("addr-qr-save"));
  assert.ok(note.textContent.startsWith(warning), "the save failure replaced the unsaved-match warning");
  assert.ok(note.textContent.length > warning.length, "the save failure was not added to the warning");
  assert.equal(note.getAttribute("data-address-qr-failure"), "save");
}, { pngBlob: null }));

test("a failed image copy keeps an unsaved match's warning", () => withPngHarness(async ({ document, open, click }) => {
  const warning = "Write down this match before funding its address.";
  await open(ADDRESS, "", { kind: "address", note: warning });
  const note = document.getElementById("addr-qr-note");
  await click(document.getElementById("addr-qr-copy-image"));
  assert.ok(note.textContent.startsWith(warning), "the copy failure replaced the unsaved-match warning");
  assert.ok(note.textContent.length > warning.length, "the copy failure was not added to the warning");
  assert.equal(note.getAttribute("data-address-qr-failure"), "copy");
}, { pngBlob: null, imageClipboard: true }));

test("a successful image copy clears an earlier copy failure", () => withPngHarness(async ({ document, open, click, writes, setPngBlob }) => {
  const warning = "Write down this match before funding its address.";
  await open(ADDRESS, "", { kind: "address", note: warning });
  const note = document.getElementById("addr-qr-note");
  setPngBlob(null);
  await click(document.getElementById("addr-qr-copy-image"));
  assert.equal(note.getAttribute("data-address-qr-failure"), "copy");
  setPngBlob({ marker: "PNG bytes" });
  await click(document.getElementById("addr-qr-copy-image"));
  assert.equal(writes.length, 1, "the retry did not copy the image");
  assert.equal(note.getAttribute("data-address-qr-failure"), null);
  assert.equal(note.textContent, warning, "the successful copy did not restore the dialog's note");
}, { imageClipboard: true }));

test("a successful PNG save clears an earlier save failure", () => withPngHarness(async ({ document, open, click, clicks, setPngBlob }) => {
  await open(ADDRESS, "", { kind: "address" });
  const note = document.getElementById("addr-qr-note");
  setPngBlob(null);
  await click(document.getElementById("addr-qr-save"));
  assert.equal(note.getAttribute("data-address-qr-failure"), "save");
  setPngBlob({ marker: "PNG bytes" });
  await click(document.getElementById("addr-qr-save"));
  assert.deepEqual(clicks, ["blob:address-qr"], "the retry did not download the PNG");
  assert.equal(note.getAttribute("data-address-qr-failure"), null);
  assert.equal(note.textContent, "", "the successful save left the failure note behind");
}));

test("a PNG copy from an earlier opening cannot finish after the same address reopens", () => withPngHarness(async ({ document, open, click, writes, pendingPng }) => {
  await open(ADDRESS, "", { kind: "address" });
  await click(document.getElementById("addr-qr-copy-image"));
  assert.equal(pendingPng.length, 1, "the PNG build did not remain pending");
  await click(document.getElementById("addr-qr-close"));
  await open(ADDRESS, "", { kind: "address", note: "Reopened dialog" });
  pendingPng.shift()({ marker: "PNG bytes" });
  await settle();
  assert.deepEqual(writes, [], "the dismissed dialog's export reached the clipboard");
  assert.equal(document.getElementById("addr-qr-note").textContent, "Reopened dialog");
}, { imageClipboard: true, deferPng: true }));

test("preview exports share one row and Close sits alone in the following row", () => withOverlay(async ({ document, open }) => {
  await open(ADDRESS, "", { kind: "address" });
  const copy = document.getElementById("addr-qr-copy"), copyImage = document.getElementById("addr-qr-copy-image");
  const save = document.getElementById("addr-qr-save"), close = document.getElementById("addr-qr-close");
  const exportRow = copy.parentElement;
  assert.equal(copyImage.parentElement, exportRow);
  assert.equal(save.parentElement, exportRow);
  assert.deepEqual([...exportRow.children].map((control) => control.id), [copy.id, copyImage.id, save.id]);
  const closeContainer = close.parentElement;
  assert.deepEqual([...closeContainer.children].map((control) => control.id), [close.id]);
  const closeRow = closeContainer.parentElement;
  assert.equal(closeRow.parentElement, exportRow.parentElement);
  const cardChildren = [...exportRow.parentElement.children];
  assert.equal(cardChildren.indexOf(closeRow), cardChildren.indexOf(exportRow) + 1);
}, { imageActions: true, imageClipboard: true }));

test("image action controls are absent when the option is off", () => withOverlay(async ({ document, open }) => {
  await open(ADDRESS, "", { kind: "address" });
  assert.equal(document.getElementById("addr-qr-copy-image"), null);
  assert.equal(document.getElementById("addr-qr-save"), null);
  const copy = document.getElementById("addr-qr-copy"), close = document.getElementById("addr-qr-close");
  assert.equal(close.parentElement, copy.parentElement);
  assert.deepEqual([...copy.parentElement.children].map((control) => control.id), [copy.id, close.id]);
}));

test("returning to a public address restores text and QR-image copying", () => withOverlay(async ({ document, writes, click, open }) => {
  await open(PSBT, "psbt");
  await click(document.getElementById("addr-qr-close"));
  await open(ADDRESS);
  for (const id of ["addr-qr-address", "addr-qr-image", "addr-qr-copy"]) await click(document.getElementById(id));
  assert.deepEqual(writes, [ADDRESS, ADDRESS, ADDRESS]);
}));

test("closing a private QR preview makes its clipboard inert", () => withOverlay(async ({ document, writes, click, open }) => {
  await open(PSBT, "psbt");
  const button = document.getElementById("addr-qr-copy");
  await click(document.getElementById("addr-qr-close"));
  await click(button);
  assert.deepEqual(writes, []);
}));

// End to end for a watch-only descriptor (review 5644223329): the button comes
// from the field builder's watchOnlyQrButtonHtml, a click goes through the
// real overlay handler, and the frames come from psbt-ur.js, as app.js wires
// them (hodlPsbtQrFrames hands kind "watch" to watchOnlyQrFrames).
const WATCH_KEY = (i) => `[73c5da0a/48h/0h/${i}h/2h]xpub6CUGRUonZSQ4TWtTMmzXdrXDtypWKiKrhko4egpiMZbpiaQL2jkwSB1icqYh2cfDfVxdx4df189oLKnC8fRrjw7A9f/0/*`;
const watchHarness = () => {
  const asked = [], drawn = [];
  return {
    asked, drawn,
    frames: (value, kind) => { asked.push(kind); return kind === "watch" ? watchOnlyQrFrames(value) : null; },
    renderQr: (value) => { drawn.push(value); return "<svg></svg>"; },
  };
};
const openWatch = async (document, click, value) => {
  const host = document.createElement("div");
  host.innerHTML = watchOnlyQrButtonHtml(value, "Watch-only wallet descriptor");
  document.body.append(host);
  const button = host.querySelector("button");
  if (button) await click(button);
  return button;
};

test("a long watch-only descriptor animates its UR parts through the overlay", () => {
  const spy = watchHarness();
  const descriptor = `wsh(sortedmulti(2,${Array.from({ length: 10 }, (_, i) => WATCH_KEY(i)).join(",")}))`;
  assert.ok(descriptor.length > WATCH_ONLY_QR_STATIC_MAX_CHARS, "fixture must overflow one QR");
  return withOverlay(async ({ document, click }) => {
    assert.ok(await openWatch(document, click, descriptor), "a public descriptor got no QR button");
    assert.deepEqual(spy.asked, ["watch"], "the overlay did not ask for watch frames");
    const parts = watchOnlyQrFrames(descriptor);
    assert.ok(parts.length > 1);
    mock.timers.tick(600 * (parts.length - 1));
    assert.deepEqual(spy.drawn, parts, "the overlay did not cycle every UR part");
    assert.equal(hodlUrDecodeWatchOnly(spy.drawn.join("\n")), descriptor);
  }, { frames: spy.frames, renderQr: spy.renderQr });
});

test("a short watch-only descriptor stays one static QR of its text", () => {
  const spy = watchHarness();
  const descriptor = `wpkh(${WATCH_KEY(0)})`;
  return withOverlay(async ({ document, click }) => {
    const button = await openWatch(document, click, descriptor);
    assert.ok(button && !button.hasAttribute("data-address-qr-animate"), "a short descriptor asked to animate");
    assert.deepEqual(spy.asked, [], "a static QR asked for frames");
    mock.timers.tick(1200);
    assert.deepEqual(spy.drawn, [descriptor]);
  }, { frames: spy.frames, renderQr: spy.renderQr });
});

test("a watch-only field with private key material offers no QR button", () => {
  const spy = watchHarness();
  return withOverlay(async ({ document, click }) => {
    for (const text of ["wpkh(L4rK1yDtCWekvXuE6oXD9jCYfFNV2cWRpVuPLBcCU2z8TrisoyY1)", `wpkh(${"0".repeat(63)}1)`]) {
      assert.equal(await openWatch(document, click, text), null, "private material got a QR button");
    }
    assert.deepEqual(spy.asked, []);
    assert.deepEqual(spy.drawn, []);
  }, { frames: spy.frames, renderQr: spy.renderQr });
});

// Independent fixtures: the Bitcoin genesis output and BIP-84's first
// receiving address. The remaining well-known address is only render input.
const GENESIS_ADDRESS = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa";
const GENESIS_SCRIPT = "76a91462e907b15cbf27d5425399ebf6f0fb50ebb88f1888ac";
const BIP84_ADDRESS = "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu";
const SEEDQR_ADDRESSES = [
  GENESIS_ADDRESS,
  "1BoatSLRHtKNngkdXEeobR76b53LETtpyT",
  BIP84_ADDRESS,
];

const withGlobal = (name, value, run) => {
  const had = Object.prototype.hasOwnProperty.call(globalThis, name);
  const previous = globalThis[name];
  try {
    if (value === undefined) Reflect.deleteProperty(globalThis, name);
    else globalThis[name] = value;
    return run();
  } finally {
    if (had) globalThis[name] = previous;
    else Reflect.deleteProperty(globalThis, name);
  }
};
const withPreview = (enabled, run) => withGlobal("__ENTROPYLAB_PREVIEW__", enabled, run);

const assertAddressQr = (html, address) => {
  assert.ok(html.includes(`data-address-qr="${address}"`), "the QR must carry the complete underlying address");
  assert.ok(html.includes('data-address-qr-kind="address"'), "the button must be an address QR");
};

test("preview-only address QR buttons follow the build flag", () => {
  const options = { kind: "address", previewOnly: true };
  assert.equal(withPreview(undefined, () => addressQrButtonHtml(ADDRESS, "Address", options)), "");
  assertAddressQr(withPreview(true, () => addressQrButtonHtml(ADDRESS, "Address", options)), ADDRESS);
  for (const enabled of [undefined, true]) {
    const html = withPreview(enabled, () => addressQrButtonHtml(ADDRESS, "Address", { kind: "address" }));
    assertAddressQr(html, ADDRESS);
  }
});

// A deliberately small DOM for the two existing mount/render entry points.
// It does not parse innerHTML, which is sufficient because these tests inspect
// the rendered markup rather than querying elements created inside it.
class FakeNode {
  constructor(tagName, ownerDocument) {
    this.tagName = tagName.toUpperCase();
    this.ownerDocument = ownerDocument;
    this.children = [];
    this.attributes = new Map();
    this.listeners = new Map();
    this.dataset = {};
    this.style = { setProperty() {} };
    this.value = "";
    this.id = "";
    this.className = "";
    this.hidden = false;
    this.disabled = false;
    this.checked = false;
    this._text = "";
    this._html = "";
  }
  set textContent(value) {
    this._text = String(value ?? "");
    this._html = "";
    this.children = [];
  }
  get textContent() {
    return this._text + this.children.map((child) => child.textContent).join("");
  }
  set innerHTML(value) {
    this._html = String(value ?? "");
    this._text = "";
    this.children = [];
  }
  get innerHTML() {
    return this._html;
  }
  setAttribute(name, value) {
    const text = String(value);
    this.attributes.set(name, text);
    if (name === "id") this.id = text;
  }
  getAttribute(name) {
    return this.attributes.has(name) ? this.attributes.get(name) : null;
  }
  removeAttribute(name) {
    this.attributes.delete(name);
  }
  appendChild(child) {
    child.parentElement = this;
    this.children.push(child);
    return child;
  }
  append(...children) {
    for (const child of children) this.appendChild(child);
  }
  replaceChildren(...children) {
    this.children = [];
    this._text = "";
    this._html = "";
    this.append(...children);
  }
  addEventListener(type, listener) {
    if (!this.listeners.has(type)) this.listeners.set(type, []);
    this.listeners.get(type).push(listener);
  }
  removeEventListener(type, listener) {
    const listeners = this.listeners.get(type) || [];
    this.listeners.set(type, listeners.filter((candidate) => candidate !== listener));
  }
  dispatchEvent(event) {
    try {
      if (!event.target) Object.defineProperty(event, "target", { configurable: true, value: this });
    } catch {
      // A plain event-like object already has a writable target.
    }
    for (const listener of this.listeners.get(event.type) || []) listener.call(this, event);
    return true;
  }
  querySelectorAll(selector) {
    const match = /^\[([^\]]+)\]$/.exec(selector);
    if (!match) return [];
    const attribute = match[1], found = [];
    const visit = (node) => {
      for (const child of node.children) {
        if (child.getAttribute(attribute) !== null) found.push(child);
        visit(child);
      }
    };
    visit(this);
    return found;
  }
}

class FakeDocument {
  constructor() {
    this.nodes = [];
    this.listeners = new Map();
    this.defaultView = {
      matchMedia: () => ({ matches: false }),
      addEventListener() {},
      removeEventListener() {},
    };
  }
  createElement(tagName) {
    const node = new FakeNode(tagName, this);
    this.nodes.push(node);
    return node;
  }
  getElementById(id) {
    return this.nodes.find((node) => node.id === id) || null;
  }
  addEventListener(type, listener) {
    if (!this.listeners.has(type)) this.listeners.set(type, []);
    this.listeners.get(type).push(listener);
  }
  removeEventListener(type, listener) {
    const listeners = this.listeners.get(type) || [];
    this.listeners.set(type, listeners.filter((candidate) => candidate !== listener));
  }
}

const addElement = (doc, id, value = "") => {
  const node = doc.createElement("div");
  node.id = id;
  node.value = value;
  return node;
};
const markupOf = (node) => `${node._html}${node._text}${node.children.map(markupOf).join("")}`;

test("PSBT editor address QRs are preview-only and carry the decoded address", () => {
  const render = () => {
    const before = { tx: { outputs: [{ asm: "" }] } };
    const after = { tx: { outputs: [{ asm: "" }] } };
    const diff = {
      equal: false,
      transactionChanged: true,
      signingChanged: false,
      metadataChanged: false,
      changes: [{
        category: "transaction",
        kind: "changed",
        scope: "output",
        index: 0,
        field: "scriptPubKey",
        before: "6a00",
        after: GENESIS_SCRIPT,
      }],
    };
    return psbtDiffHtml(diff, before, after, "mainnet");
  };

  // Before the fix this renders the genesis address but no QR button.
  assertAddressQr(withPreview(true, render), GENESIS_ADDRESS);
  const release = withPreview(undefined, render);
  assert.ok(release.includes(GENESIS_ADDRESS), "the release address readout must remain");
  assert.ok(!release.includes("data-address-qr"), "release markup must not gain an address QR");
});

test("CLN receive-address QRs use the full address and disappear outside preview", () => {
  const doc = new FakeDocument();
  addElement(doc, "ln-out");
  addElement(doc, "ln-error");
  addElement(doc, "ln-session");
  addElement(doc, "ln-go");
  addElement(doc, "ln-wipe");
  addElement(doc, "ln-format", "cln-hsm");
  addElement(doc, "ln-seed", "abandon");
  addElement(doc, "ln-pass");

  const result = {
    format: "cln-hsm",
    nodePubKey: "02".repeat(33),
    path: "m/84'/0'/0'",
    network: "mainnet",
    descriptors: [],
    addresses: [BIP84_ADDRESS],
  };
  const worker = {
    onmessage: null,
    onerror: null,
    postMessage(data) {
      if (data.type === "derive") this.onmessage?.({ data: { type: "derived", run: data.run, result } });
    },
    terminate() {},
  };
  hodlLnSetWorkerFactory(() => ({ worker, url: null }));
  const inDom = (run) => withGlobal("document", doc, () => withGlobal("window", doc.defaultView, run));
  inDom(() => hodlInitLn({ pageNetwork: () => "mainnet" }));
  const render = (enabled) => inDom(() => withPreview(enabled, () => {
    doc.getElementById("ln-go").onclick();
    return doc.getElementById("ln-out").innerHTML;
  }));

  // The fake worker answers through the module's existing derive/render path.
  assertAddressQr(render(true), BIP84_ADDRESS);
  const release = render(undefined);
  assert.ok(release.includes(BIP84_ADDRESS), "the release address readout must remain");
  assert.ok(!release.includes("data-address-qr"), "release markup must not gain an address QR");
});

test("SeedQR check uses the supplied address table only in preview", () => {
  const render = (enabled) => withPreview(enabled, () => {
    const doc = new FakeDocument();
    const host = doc.createElement("div");
    let calls = 0, rows = null;
    const panel = mountSeedQrCheck(host, {
      derive: () => ({ fingerprint: "00000000", addresses: SEEDQR_ADDRESSES }),
      network: () => "mainnet",
      doc,
      win: doc.defaultView,
      addressTableHtml: (tableRows) => {
        calls += 1;
        rows = tableRows;
        return tableRows.map((row) => addressQrButtonHtml(row.address, `Address ${row.index}`, { kind: "address" })).join("");
      },
    });
    try {
      // All-ones 128-bit entropy (zoo ×11, wrong) is a valid CompactSeedQR
      // fixture; all-digit hex is refused as a likely truncated Standard SeedQR.
      doc.getElementById("seedqr-check-text").value = "f".repeat(32);
      doc.getElementById("seedqr-check-text-run").onclick();
      return { html: markupOf(host), calls, rows };
    } finally {
      panel.destroy();
    }
  });

  const preview = render(true);
  for (const address of SEEDQR_ADDRESSES) assertAddressQr(preview.html, address);
  assert.equal(preview.calls, 1);
  assert.deepEqual(preview.rows.map((row) => row.path), [
    "m/84'/0'/0'/0/0",
    "m/84'/0'/0'/0/1",
    "m/84'/0'/0'/0/2",
  ]);

  const release = render(undefined);
  assert.equal(release.calls, 0, "release must retain the default list");
  assert.ok(!release.html.includes("data-address-qr"));
  for (const address of SEEDQR_ADDRESSES) assert.ok(release.html.includes(address));
});
