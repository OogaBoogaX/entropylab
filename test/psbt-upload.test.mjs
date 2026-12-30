// Upload support for the PSBT editor. Wallets (Sparrow, Coldcard, …) save a
// PSBT as a binary .psbt file that starts with the "psbt\xff" magic, while a
// "copy PSBT" export saved to disk is base64 (or hex) text.
// psbtBytesFromUpload accepts both: it sniffs the magic first, then falls
// back to the paste-box text rules, so a Sparrow binary loads as-is and a
// text export never needs re-encoding by hand. Run with `npm test`.
import { test } from "node:test";
import assert from "node:assert/strict";
import vm from "node:vm";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { psbtBytesFromText, psbtBytesFromUpload } from "../src/js/psbt-editor.js";
import { psbtInspectDoc } from "../src/js/psbt-wasm.js";

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const read = (path) => readFileSync(join(root, path), "utf8");

// A real editor fixture doubles as the "Sparrow binary": the decoded bytes
// of the .b64 file are exactly what Sparrow writes into a .psbt file.
const fixtureB64 = read("test/fixtures/psbt/p2wpkh-1in-2out.b64").trim();
const fixtureBytes = Uint8Array.from(atob(fixtureB64), (char) => char.charCodeAt(0));
const fixtureHex = [...fixtureBytes].map((byte) => byte.toString(16).padStart(2, "0")).join("");

test("a binary .psbt upload (Sparrow) passes through untouched and parses", () => {
  assert.deepEqual(psbtBytesFromUpload(fixtureBytes), fixtureBytes);
  const doc = psbtInspectDoc(psbtBytesFromUpload(fixtureBytes));
  assert.equal(doc.psbtVersion, 0);
  assert.ok(doc.tx.inputs.length >= 1, "fixture should carry inputs");
});

test("a base64 text export saved to disk decodes like the paste box", () => {
  assert.deepEqual(psbtBytesFromUpload(new TextEncoder().encode(fixtureB64)), fixtureBytes);
  assert.deepEqual(psbtBytesFromUpload(new TextEncoder().encode(`\n ${fixtureB64} \n`)), fixtureBytes);
});

test("a hex text file decodes like the paste box", () => {
  assert.deepEqual(psbtBytesFromUpload(new TextEncoder().encode(fixtureHex)), fixtureBytes);
  assert.deepEqual(psbtBytesFromUpload(new TextEncoder().encode(fixtureHex.toUpperCase())), fixtureBytes);
});

test("a UTF-8 BOM ahead of a text export is stripped by the text decode", () => {
  const bom = Uint8Array.of(0xef, 0xbb, 0xbf);
  const body = new TextEncoder().encode(fixtureB64);
  const bytes = new Uint8Array(bom.length + body.length);
  bytes.set(bom);
  bytes.set(body, bom.length);
  assert.deepEqual(psbtBytesFromUpload(bytes), fixtureBytes);
});

test("upload rejects what the paste box rejects, with its messages", () => {
  assert.throws(() => psbtBytesFromUpload(new Uint8Array()), /Choose a PSBT file/);
  assert.throws(() => psbtBytesFromUpload(new TextEncoder().encode("not a psbt at all")), /base64 or hex/);
  assert.throws(() => psbtBytesFromUpload(new Uint8Array(5e6 + 1)), /too large/);
  // A binary file without the magic is not assumed to be a PSBT.
  const corrupt = fixtureBytes.slice();
  corrupt[0] = 0x00;
  assert.throws(() => psbtBytesFromUpload(corrupt), /base64 or hex/);
});

test("upload and paste routes agree on the same PSBT", () => {
  assert.deepEqual(psbtBytesFromUpload(fixtureBytes), psbtBytesFromText(fixtureB64));
});

test("both markups carry the upload control, and the editor wires it", () => {
  const editor = read("src/js/psbt-editor.js");
  for (const markup of [read("src/shell.html")]) {
    assert.match(markup, /<button class="btn secondary" id="psbted-upload" type="button">/);
    assert.match(markup, /<input type="file" id="psbted-file" /);
  }
  assert.match(editor, /getElementById\("psbted-file"\)|\$\("psbted-file"\)/);
  assert.match(editor, /getElementById\("psbted-upload"\)|\$\("psbted-upload"\)/);
  assert.match(editor, /psbtBytesFromUpload\(upload\)/);
});

test("the PSBT / Nonce inspector also uploads and downloads the file", () => {
  const shell = read("src/shell.html");
  const app = read("src/js/app.js");
  assert.match(shell, /<button class="btn secondary" id="psbt-upload" type="button">Upload \.psbt File<\/button>/);
  assert.match(shell, /<input type="file" id="psbt-file" accept="\.psbt,\.txn,\.txt,\.hex" hidden>/);
  assert.match(shell, /<button class="btn secondary" id="psbt-download" type="button"[^>]*>Download \.psbt<\/button>/);
  assert.match(app, /import \{[^}]*psbtBytesFromUpload[^}]*\} from "\.\/psbt-editor\.js"/);
  assert.match(app, /getElementById\("psbt-upload"\)/);
  assert.match(app, /getElementById\("psbt-file"\)/);
  assert.match(app, /getElementById\("psbt-download"\)/);
  assert.match(app, /hodlPsbtInspectorBytesFromUpload\(upload\)/);
  assert.match(app, /hodlBytesToB64\(bytes\)/);
  assert.match(app, /"inspected\.psbt"/);
  assert.match(app, /"inspected\.txn"/);
  assert.match(app, /Paste or upload a PSBT or raw transaction first/);
  assert.match(app, /"psbt-upload": \["psbt", "upload", "psbt-file"\]/);
  assert.match(app, /"psbt-download": \["psbt", "download", "inspected-psbt"\]/);
});

test("the result panel offers a binary .psbt download", () => {
  const editor = read("src/js/psbt-editor.js");
  assert.match(editor, /id="psbted-download"/);
  assert.match(editor, /new Blob\(\[resultBytes\]/);
  assert.match(editor, /link\.download = "edited\.psbt"/);
});

test("editor rejects an oversized selected file before reading it", async () => {
  const { initPsbtEditor } = await import("../src/js/psbt-editor.js");
  const elements = new Map();
  const element = (id) => {
    if (!elements.has(id)) elements.set(id, {
      value: "", textContent: "", innerHTML: "", dataset: {}, files: [],
      addEventListener(type, fn) { this[`on${type}`] = fn; },
      setAttribute() {}, querySelectorAll() { return []; },
    });
    return elements.get(id);
  };
  const previousDocument = globalThis.document, previousWindow = globalThis.window;
  globalThis.window = { addEventListener() {} };
  globalThis.document = { getElementById: element, addEventListener() {}, dispatchEvent() {} };
  try {
    initPsbtEditor();
    let reads = 0;
    element("psbted-file").files = [{ size: 5e6 + 1, arrayBuffer: async () => { reads++; return new ArrayBuffer(0); } }];
    element("psbted-file").onchange();
    await new Promise((resolve) => setTimeout(resolve, 0));
    assert.equal(reads, 0, "oversized file must not be read");
    assert.ok(element("psbted-error").textContent);
    element("psbted-file").files = [{ size: 5e6, arrayBuffer: async () => { reads++; return fixtureBytes.buffer; } }];
    element("psbted-file").onchange();
    await new Promise((resolve) => setTimeout(resolve, 0));
    assert.equal(reads, 1, "a file at the limit must be read");
    assert.equal(element("psbted-text").value, fixtureB64);
  } finally { globalThis.document = previousDocument; globalThis.window = previousWindow; }
});

// The inspector's own file handlers and session end, run against a small DOM.
// The counters are what the tests read: inspections run and errors shown.
const inspectorHarness = () => {
  const source = read("src/js/app.js");
  const handlers = source.slice(source.indexOf('  const nonceFile = document.getElementById("nonce-file");'), source.indexOf('  // The sent PSBT for the signer audit'));
  const end = source.slice(source.indexOf("function hodlEndPsbtSession()"), source.indexOf("\n// The Nonce Inspector", source.indexOf("function hodlEndPsbtSession()")));
  const retire = source.match(/function hodlPsbtRetireInspectorUploads\(\) \{[^}]*\}/)?.[0] || "";
  const nonceRetire = source.match(/function hodlNonceRetireResult\(\) \{[^}]*\}/)?.[0] || "";
  // The handlers stamp an upload's run through the same go-click a button
  // press uses, so the real click functions are sliced in too: re-typing them
  // here would let the test drift from app.js. Fail loudly if they move.
  const psbtGoClick = source.match(/function hodlPsbtGoClick\(\) \{[\s\S]*?\n\}/)?.[0];
  const nonceGoClick = source.match(/function hodlNonceGoClick\(\) \{[^}]*\}/)?.[0];
  assert.ok(psbtGoClick, "hodlPsbtGoClick declaration not found in app.js");
  assert.ok(nonceGoClick, "hodlNonceGoClick declaration not found in app.js");
  const elements = new Map();
  const get = (id) => {
    if (!elements.has(id)) elements.set(id, {
      value: "", innerHTML: "", files: [],
      addEventListener(type, fn) { this[`on${type}`] = fn; },
      replaceChildren() { this.innerHTML = ""; },
      querySelector() { return null; },
      get childElementCount() { return this.innerHTML ? 1 : 0; },
      classList: { toggle() {} },
    });
    return elements.get(id);
  };
  const counters = { errors: 0, runs: 0, marked: [] };
  const ctx = vm.createContext({
    document: { getElementById: get }, Uint8Array,
    hodlPsbtInspectorBytesFromUpload: (bytes) => bytes,
    hodlBytesToB64: (bytes) => Buffer.from(bytes).toString("base64"),
    hodlAskBlankPassphrase: () => false,
    hodlRunPsbt: () => ++counters.runs, hodlRunNonce: () => ++counters.runs,
    hodlMarkPsbtInspected: (id) => counters.marked.push(id),
    hodlSetPsbtError: (e) => { if (e) counters.errors++; }, hodlSetNonceError: (e) => { if (e) counters.errors++; },
    hodlSyncPsbtControls() {}, hodlPsbtWipeMem() {}, hodlPsbtClearNonceHistory() {},
    hodlPsbtRetireAuditUploads() {}, hodlPsbtRetireRbfUploads() {},
    hodlPsbtInspectorUploadGeneration: 0, hodlBlankPassphraseConfirm: null, hodlInspectorPassphraseUsed: false,
    hodlBlankPassphraseAnswered: false,
    hodlBlankPassphraseAsking: null,
    hodlNonceQrCapture: null, hodlNonceHistoryConfirmDialog: null,
    hodlNote: () => ({}), hodlClearStationPassphrase() {}, hodlPaintPsbtSession() {}, hodlRefreshStationKeyPickers() {},
  });
  vm.runInContext(`${psbtGoClick}\n${nonceGoClick}\n${retire}\n${nonceRetire}\n${handlers}\n${end}`, ctx);
  return { ctx, get, counters };
};

// "Clear Capture" must retire the whole nonce result with its run stamp:
// onClear empties the transcript box and routes through
// hodlNonceRetireResult, which clears the stored run, the report pane, the
// "nonce-go" stamp and syncs the controls. Pinned by source so the wiring
// cannot drift back to clearing only part of it.
test("the QR capture's Clear retires the nonce result through hodlNonceRetireResult", () => {
  const source = read("src/js/app.js");
  const onClear = source.match(/onClear: \(\) => \{\s*document\.getElementById\("psbt-ax-transcript"\)[^}]*\}/)?.[0];
  assert.ok(onClear, "the QR capture's onClear callback was not found in app.js");
  assert.match(onClear, /hodlNonceRetireResult\(\)/, "onClear does not retire the result with its run stamp");
  assert.doesNotMatch(onClear, /hodlNonceLast\s*=/, "onClear still clears the stored run itself");
  assert.doesNotMatch(onClear, /nonce-out/, "onClear still writes the report pane itself");
});

test("pending inspector imports cannot restore a cleared session", async () => {
  for (const prefix of ["psbt", "nonce"]) {
    for (const reject of [false, true]) {
      const { ctx, get, counters } = inspectorHarness();
      let resolve, rejectRead;
      get(`${prefix}-file`).files = [{ arrayBuffer: async () => Uint8Array.of(4, 5).buffer }];
      get(`${prefix}-file`).onchange();
      await new Promise((done) => setTimeout(done, 0));
      assert.equal(get(`${prefix}-text`).value, "BAU=");
      assert.equal(counters.runs, 1);
      ctx.hodlEndPsbtSession();
      counters.runs = 0;
      get(`${prefix}-file`).files = [{ arrayBuffer: () => new Promise((yes, no) => { resolve = yes; rejectRead = no; }) }];
      get(`${prefix}-file`).onchange();
      ctx.hodlEndPsbtSession();
      if (reject) rejectRead(new Error("synthetic read failure")); else resolve(Uint8Array.of(1, 2, 3).buffer);
      await new Promise((done) => setTimeout(done, 0));
      assert.equal(get(`${prefix}-text`).value, "", `${prefix}: stale import restored data`);
      assert.equal(counters.runs, 0, `${prefix}: stale import ran inspection`);
      assert.equal(counters.errors, 0, `${prefix}: stale import showed an error`);
    }
  }
});

test("inspector rejects an oversized selected file before reading it", async () => {
  for (const prefix of ["psbt", "nonce"]) {
    const { get, counters } = inspectorHarness();
    let reads = 0;
    get(`${prefix}-file`).files = [{ size: 5e6 + 1, arrayBuffer: async () => { reads++; return new ArrayBuffer(0); } }];
    get(`${prefix}-file`).onchange();
    await new Promise((done) => setTimeout(done, 0));
    assert.equal(reads, 0, `${prefix}: oversized file must not be read`);
    assert.equal(counters.errors, 1, `${prefix}: oversized file showed no error`);
    assert.equal(counters.runs, 0, `${prefix}: oversized file ran inspection`);
    assert.deepEqual(counters.marked, [], `${prefix}: oversized file stamped a run`);
    get(`${prefix}-file`).files = [{ size: 5e6, arrayBuffer: async () => { reads++; return Uint8Array.of(4, 5).buffer; } }];
    get(`${prefix}-file`).onchange();
    await new Promise((done) => setTimeout(done, 0));
    assert.equal(reads, 1, `${prefix}: a file at the limit must be read`);
    assert.equal(get(`${prefix}-text`).value, "BAU=");
    assert.equal(counters.runs, 1);
    assert.deepEqual(counters.marked, [`${prefix}-go`], `${prefix}: upload did not stamp its run through the go click`);
  }
});

test("inspector uploads wait for a due blank-passphrase decision", async () => {
  const words = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
  const dueHarness = (prefix, armed) => {
    const harness = inspectorHarness();
    const questions = [];
    let asks = 0, syncs = 0, psbtRetirements = 0, nonceRetirements = 0;
    const previousNonce = { earlier: true };
    harness.ctx.hodlInspectorPassphraseUsed = armed;
    harness.ctx.hodlSyncPsbtControls = () => { syncs++; };
    harness.ctx.hodlPsbtRetireResult = () => { psbtRetirements++; };
    harness.ctx.hodlPsbtResetNonceInspection = () => { nonceRetirements++; };
    harness.ctx.hodlNonceLast = previousNonce;
    harness.ctx.hodlPsbtInspected = { "psbt-go": "stamp:psbt", "nonce-go": "stamp:nonce" };
    harness.get("nonce-out").innerHTML = "previous result";
    harness.ctx.hodlAskBlankPassphrase = (card, run) => {
      asks += 1;
      if (!harness.ctx.hodlInspectorPassphraseUsed) return false;
      if (harness.ctx.hodlBlankPassphraseAnswered) return false;
      if (harness.get(`${card}-key`).value !== words || harness.get(`${card}-pass`).value !== "") return false;
      questions.push({ card, answer: (proceed) => {
        if (!proceed) return;
        // Continue answers the question around the callback, so the go
        // click's own hodlAskBlankPassphrase call returns false, exactly
        // like the real question's wrapper around run().
        harness.ctx.hodlBlankPassphraseAnswered = true;
        try { run(); } finally { harness.ctx.hodlBlankPassphraseAnswered = false; }
      } });
      return true;
    };
    harness.get(`${prefix}-key`).value = words;
    harness.get(`${prefix}-pass`).value = "";
    return {
      ...harness, questions, previousNonce,
      inspected: () => harness.ctx.hodlPsbtInspected,
      asks: () => asks,
      syncs: () => syncs,
      psbtRetirements: () => psbtRetirements,
      nonceRetirements: () => nonceRetirements,
    };
  };
  const upload = async (harness, prefix) => {
    harness.get(`${prefix}-file`).files = [{ size: 2, arrayBuffer: async () => Uint8Array.of(4, 5).buffer }];
    harness.get(`${prefix}-file`).onchange();
    await new Promise((done) => setTimeout(done, 0));
  };
  for (const prefix of ["psbt", "nonce"]) {
    for (const proceed of [false, true]) {
      const harness = dueHarness(prefix, true);
      await upload(harness, prefix);
      assert.equal(harness.questions.length, 1, `${prefix}: the upload did not ask`);
      assert.equal(harness.questions[0].card, prefix);
      assert.equal(harness.counters.runs, 0, `${prefix}: the upload ran before its answer`);
      assert.equal(harness.get(`${prefix}-text`).value, "BAU=", `${prefix}: the uploaded text did not stay in the payload box`);
      if (prefix === "nonce") {
        assert.equal(harness.ctx.hodlNonceLast, null, "nonce: the asked upload kept the previous run");
        assert.equal(harness.get("nonce-out").innerHTML, "", "nonce: the asked upload kept the previous result");
        assert.equal(harness.nonceRetirements(), 1, "nonce: the asked upload did not retire its result exactly once");
        assert.equal("nonce-go" in harness.inspected(), false, "nonce: the asked upload kept the Nonce run stamp");
        assert.equal(harness.inspected()["psbt-go"], "stamp:psbt", "nonce: the asked upload changed the PSBT run stamp");
        assert.ok(harness.syncs() >= 1, "nonce: retiring the result did not sync the inspector controls");
      } else {
        assert.equal(harness.psbtRetirements(), 1, "psbt: the asked upload did not retire its result exactly once");
        assert.equal(harness.inspected()["nonce-go"], "stamp:nonce", "psbt: the asked upload dropped the Nonce run stamp");
      }
      assert.equal(harness.asks(), 1, `${prefix}: the upload did not ask exactly once`);
      assert.deepEqual(harness.counters.marked, [], `${prefix}: the asked upload stamped a run before its answer`);
      const beforeAnswer = harness.syncs();
      harness.questions[0].answer(proceed);
      await Promise.resolve();
      assert.equal(harness.counters.runs, proceed ? 1 : 0, `${prefix}: the answer ran the wrong number of inspections`);
      assert.equal(harness.get(`${prefix}-text`).value, "BAU=", `${prefix}: the answer changed the uploaded payload`);
      assert.equal(harness.syncs(), beforeAnswer + (proceed ? 1 : 0), `${prefix}: Continue did not refresh the buttons exactly once`);
      assert.equal(harness.asks(), proceed ? 2 : 1, `${prefix}: Continue did not re-ask inside the go click exactly once`);
      assert.deepEqual(harness.counters.marked, proceed ? [`${prefix}-go`] : [], `${prefix}: Continue did not stamp its run through the go click`);
    }
    const quiet = dueHarness(prefix, false);
    await upload(quiet, prefix);
    assert.equal(quiet.questions.length, 0, `${prefix}: an upload with no question due asked`);
    assert.equal(quiet.counters.runs, 1, `${prefix}: an upload with no question due did not run as before`);
    assert.equal(quiet.get(`${prefix}-text`).value, "BAU=");
    assert.equal(quiet.psbtRetirements(), 0, `${prefix}: an upload with no question due retired the PSBT result itself`);
    assert.equal(quiet.nonceRetirements(), 0, `${prefix}: an upload with no question due retired the Nonce result itself`);
    assert.equal(quiet.ctx.hodlNonceLast, quiet.previousNonce, `${prefix}: an upload with no question due cleared the stored Nonce run itself`);
    assert.equal(quiet.get("nonce-out").innerHTML, "previous result", `${prefix}: an upload with no question due cleared the Nonce output itself`);
    assert.equal(quiet.asks(), 2, `${prefix}: an upload with no question due did not ask through the go click`);
    assert.deepEqual(quiet.counters.marked, [`${prefix}-go`], `${prefix}: an upload with no question due did not stamp its run through the go click`);
    assert.equal(quiet.inspected()["psbt-go"], "stamp:psbt", `${prefix}: an upload with no question due changed the PSBT run stamp`);
    assert.equal(quiet.inspected()["nonce-go"], "stamp:nonce", `${prefix}: an upload with no question due changed the Nonce run stamp`);
  }
});

test("an inspector upload finishing behind an open question neither runs nor stamps", async () => {
  for (const prefix of ["psbt", "nonce"]) {
    const { ctx, get, counters } = inspectorHarness();
    const skipped = [];
    ctx.hodlBlankPassphraseConfirm = { isOpen: () => true };
    ctx.hodlInspectorUploadSkipped = (card) => skipped.push(card);
    get(`${prefix}-file`).files = [{ size: 2, arrayBuffer: async () => Uint8Array.of(4, 5).buffer }];
    get(`${prefix}-file`).onchange();
    await new Promise((done) => setTimeout(done, 0));
    assert.equal(get(`${prefix}-text`).value, "BAU=", `${prefix}: the uploaded text did not stay in the payload box`);
    assert.deepEqual(skipped, [prefix], `${prefix}: the open question did not route the upload to the skip path`);
    assert.equal(counters.runs, 0, `${prefix}: the skipped upload ran an inspection`);
    assert.deepEqual(counters.marked, [], `${prefix}: the skipped upload stamped a run`);
  }
});

const inspectorSeedWords = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

test("inspector message setters mirror and clear the upload-skip attribute", () => {
  const source = read("src/js/app.js");
  const loadSetter = (name) => {
    const start = source.indexOf(`function ${name}(spec) {`);
    assert.ok(start >= 0, name);
    const end = source.indexOf("\n}", start);
    assert.ok(end > start, name);
    return source.slice(start, end + 2);
  };
  for (const [name, id] of [["hodlSetPsbtError", "psbt-error"], ["hodlSetNonceError", "nonce-error"]]) {
    const calls = [], attributes = new Map();
    let element = {
      textContent: "",
      setAttribute(attribute, value) {
        calls.push(["set", attribute, String(value)]);
        attributes.set(attribute, String(value));
      },
      removeAttribute(attribute) {
        calls.push(["remove", attribute]);
        attributes.delete(attribute);
      },
    };
    const ctx = vm.createContext({
      document: { getElementById: (wanted) => wanted === id ? element : null },
      hodlTText: (key) => key,
      hodlPsbtErrorSpec: null,
      hodlNonceErrorSpec: null,
    });
    vm.runInContext(loadSetter(name), ctx);
    ctx[name]({ raw: "x", skipped: "upload" });
    assert.equal(attributes.get("data-inspect-skipped"), "upload", name);
    ctx[name](null);
    assert.equal(attributes.has("data-inspect-skipped"), false, `${name}: null did not clear the mark`);
    ctx[name]({ raw: "x" });
    assert.equal(attributes.has("data-inspect-skipped"), false, `${name}: an ordinary message restored the mark`);
    assert.deepEqual(calls, [
      ["set", "data-inspect-skipped", "upload"],
      ["remove", "data-inspect-skipped"],
      ["remove", "data-inspect-skipped"],
    ]);
    element = { textContent: "" };
    assert.doesNotThrow(() => {
      ctx[name]({ raw: "x", skipped: "upload" });
      ctx[name](null);
      ctx[name]({ raw: "x" });
    }, `${name}: an element without attribute methods must not throw`);
  }
});

// Run the real question module around a minimal modal. The tests can therefore
// observe replacement, cancellation and Continue without a browser DOM.
const realBlankPassphraseQuestion = () => {
  const source = read("src/js/blank-passphrase-confirm.js")
    .replace(/^import .*$/gm, "")
    .replaceAll("export const ", "const ");
  const elements = new Map();
  let open = false, openings = 0;
  const overlay = {
    querySelector(selector) {
      if (!elements.has(selector)) elements.set(selector, {
        textContent: "",
        addEventListener(type, fn) { this[`on${type}`] = fn; },
      });
      return elements.get(selector);
    },
  };
  const context = vm.createContext({
    document: { getElementById: () => null },
    t: (text) => text,
    createModal: () => ({
      overlay,
      show() { open = true; openings += 1; },
      hide() { open = false; },
      isOpen: () => open,
    }),
  });
  vm.runInContext(`${source}\nthis.question = initBlankPassphraseConfirm();`, context);
  const answers = [];
  const openQuestion = context.question.open;
  context.question.open = (...args) => {
    const decision = openQuestion(...args);
    decision.then((answer) => answers.push(answer));
    return decision;
  };
  return {
    question: context.question,
    answers,
    openings: () => openings,
    proceed: () => elements.get("#blank-passphrase-continue").onclick(),
  };
};

const blankPassphraseRaceHarness = ({ realPsbtRetire = false } = {}) => {
  const harness = inspectorHarness();
  const { ctx, get } = harness;
  const source = read("src/js/app.js");
  const cards = source.match(/var hodlPsbtCards = \[[\s\S]*?\n\];/)?.[0];
  const ask = source.slice(
    source.indexOf("function hodlInspectorKeyIsHex(text)"),
    source.indexOf("function hodlPsbtGoClick()"),
  );
  const psbtClick = source.match(/function hodlPsbtGoClick\(\) \{[\s\S]*?\n\}/)?.[0];
  const nonceClick = source.match(/function hodlNonceGoClick\(\) \{[\s\S]*?\n\}/)?.[0];
  assert.ok(cards && ask && psbtClick && nonceClick, "the real blank-passphrase handlers were not found");
  vm.runInContext(`${cards}\n${ask}\n${psbtClick}\n${nonceClick}`, ctx);

  let retirePsbt = null, syncPsbtControls = null;
  if (realPsbtRetire) {
    const syncControls = source.match(/function hodlSyncPsbtControls\(\) \{[\s\S]*?\n\}/)?.[0];
    const clearSignerAudit = source.match(/function hodlPsbtClearSignerAudit\(\) \{[\s\S]*?\n\}/)?.[0];
    const retireResult = source.match(/function hodlPsbtRetireResult\(\) \{[\s\S]*?\n\}/)?.[0];
    assert.ok(syncControls && clearSignerAudit && retireResult, "the real PSBT retirement functions were not found");
    vm.runInContext(`${syncControls}\n${clearSignerAudit}\n${retireResult}`, ctx);
    retirePsbt = ctx.hodlPsbtRetireResult;
    syncPsbtControls = ctx.hodlSyncPsbtControls;
    ctx.hodlPsbtClearRbfVerdict = () => {};
    ctx.hodlSetButtonEnabled = () => {};
    ctx.hodlPsbtBytes = () => new Uint8Array([1]);
    ctx.hodlPsbtRunStamp = () => "stamp:current";
    ctx.hodlPsbtPriv = null;
    ctx.hodlPsbtHd = null;
    ctx.hodlPsbtSessionSpec = { key: "test session" };
    ctx.hodlPsbtNonceHistory = [];
    ctx.hodlPsbtLast = { earlier: true };
    ctx.hodlPsbtSignerInventoryShown = "shown";
  }

  const dialog = realBlankPassphraseQuestion();
  const runs = { psbt: 0, nonce: 0 };
  const messages = { psbt: undefined, nonce: undefined };
  const messageCalls = { psbt: 0, nonce: 0 };
  const order = [];
  const retireNonce = ctx.hodlNonceRetireResult;
  let psbtRetirements = 0, nonceRetirements = 0, syncs = 0;
  ctx.hodlBlankPassphraseConfirm = dialog.question;
  ctx.hodlInspectorPassphraseUsed = true;
  ctx.hodlBlankPassphraseAnswered = false;
  ctx.hodlBlankPassphraseAsking = null;
  ctx.hodlSignerInventoryPreview = false;
  ctx.hodlSignerInventoryStamp = () => "";
  ctx.TextEncoder = TextEncoder;
  ctx.hodlSha256 = (bytes) => bytes;
  ctx.hodlHex = { encode: (bytes) => Buffer.from(bytes).toString("hex") };
  ctx.hodlValidateMnemonic = (text) => ({ ok: text === inspectorSeedWords });
  ctx.hodlStationPassphraseBytes = (id) => get(id).value ? new TextEncoder().encode(get(id).value) : "";
  ctx.hodlRunPsbt = () => { runs.psbt += 1; return true; };
  ctx.hodlRunNonce = () => { runs.nonce += 1; return true; };
  ctx.hodlMarkPsbtInspected = () => {};
  const setMessage = (card, spec) => {
    if (spec) harness.counters.errors += 1;
    messages[card] = spec;
    messageCalls[card] += 1;
    order.push({ card, kind: "message", spec });
  };
  ctx.hodlSetPsbtError = (spec) => setMessage("psbt", spec);
  ctx.hodlSetNonceError = (spec) => setMessage("nonce", spec);
  ctx.hodlPsbtRetireResult = () => {
    psbtRetirements += 1;
    order.push({ card: "psbt", kind: "retire" });
    if (realPsbtRetire) retirePsbt();
    else get("psbt-out").innerHTML = "";
  };
  ctx.hodlNonceRetireResult = () => {
    nonceRetirements += 1;
    order.push({ card: "nonce", kind: "retire" });
    retireNonce();
  };
  ctx.hodlPsbtResetNonceInspection = () => {};
  ctx.hodlPsbtInspected = { "psbt-go": "stamp:psbt", "nonce-go": "stamp:nonce" };
  ctx.hodlNonceLast = { earlier: true };
  ctx.hodlSyncPsbtControls = () => {
    syncs += 1;
    if (realPsbtRetire) syncPsbtControls();
  };
  get("psbt-out").innerHTML = "previous result";
  get("nonce-out").innerHTML = "previous result";

  const pendingUpload = (prefix) => {
    let resolve;
    get(`${prefix}-file`).files = [{
      size: 2,
      arrayBuffer: () => new Promise((done) => { resolve = done; }),
    }];
    get(`${prefix}-file`).onchange();
    return async () => {
      resolve(Uint8Array.of(4, 5).buffer);
      await new Promise((done) => setTimeout(done, 0));
    };
  };
  return {
    ...harness, dialog, runs, pendingUpload, messages, messageCalls, order,
    psbtRetirements: () => psbtRetirements,
    nonceRetirements: () => nonceRetirements,
    syncs: () => syncs,
  };
};

test("a PSBT read finishing during its own question goes back, and a fresh Continue runs once", async () => {
  const harness = blankPassphraseRaceHarness();
  const finish = harness.pendingUpload("psbt");
  harness.get("psbt-key").value = inspectorSeedWords;
  harness.get("psbt-pass").value = "";
  harness.get("psbt-text").value = "pasted transaction";
  harness.ctx.hodlPsbtGoClick();
  assert.equal(harness.dialog.question.isOpen(), true);
  assert.equal(harness.runs.psbt, 0);

  await finish();
  assert.equal(harness.dialog.question.isOpen(), false);
  assert.deepEqual(harness.dialog.answers, [false], "the pending decision was not ended as go back");
  assert.equal(harness.dialog.openings(), 1, "the upload asked again");
  assert.equal(harness.runs.psbt, 0, "the finished read answered the pending Inspect");
  assert.equal(harness.runs.nonce, 0);
  assert.equal(harness.get("psbt-text").value, "BAU=");
  assert.equal(harness.psbtRetirements(), 1);
  assert.equal(harness.get("psbt-out").innerHTML, "");
  assert.ok(harness.syncs() >= 1, "the finished upload did not sync the controls");

  harness.ctx.hodlPsbtGoClick();
  assert.equal(harness.dialog.question.isOpen(), true);
  assert.equal(harness.dialog.openings(), 2);
  harness.dialog.proceed();
  await Promise.resolve();
  await Promise.resolve();
  assert.equal(harness.runs.psbt, 1, "Continue did not run the fresh Inspect exactly once");
  assert.equal(harness.runs.nonce, 0);
  assert.equal(harness.dialog.question.isOpen(), false);
  assert.deepEqual(harness.dialog.answers, [false, true]);
  assert.equal(harness.get("psbt-text").value, "BAU=");
});

test("a Nonce read finishing during a PSBT question closes it without either inspector running", async () => {
  for (const nonceKey of [inspectorSeedWords, ""]) {
    const harness = blankPassphraseRaceHarness();
    const finish = harness.pendingUpload("nonce");
    harness.get("psbt-key").value = inspectorSeedWords;
    harness.get("psbt-pass").value = "";
    harness.get("psbt-text").value = "pasted transaction";
    harness.get("nonce-key").value = nonceKey;
    harness.get("nonce-pass").value = "";
    harness.ctx.hodlPsbtGoClick();
    assert.equal(harness.dialog.question.isOpen(), true);

    await finish();
    assert.equal(harness.dialog.question.isOpen(), false);
    assert.deepEqual(harness.dialog.answers, [false]);
    assert.equal(harness.dialog.openings(), 1, "the Nonce upload replaced or repeated the PSBT question");
    assert.equal(harness.runs.psbt, 0);
    assert.equal(harness.runs.nonce, 0, nonceKey ? "the Nonce upload ran its inspection" : "an empty Nonce key box ran behind the dialog");
    assert.equal(harness.get("nonce-text").value, "BAU=");
  }
});

test("a PSBT read finishing during a Nonce question closes it without either inspector running", async () => {
  for (const psbtKey of [inspectorSeedWords, ""]) {
    const harness = blankPassphraseRaceHarness();
    const finish = harness.pendingUpload("psbt");
    harness.get("nonce-key").value = inspectorSeedWords;
    harness.get("nonce-pass").value = "";
    harness.get("nonce-text").value = "pasted transaction";
    harness.get("psbt-key").value = psbtKey;
    harness.get("psbt-pass").value = "";
    harness.ctx.hodlNonceGoClick();
    assert.equal(harness.dialog.question.isOpen(), true);

    await finish();
    assert.equal(harness.dialog.question.isOpen(), false);
    assert.deepEqual(harness.dialog.answers, [false]);
    assert.equal(harness.dialog.openings(), 1, "the PSBT upload replaced or repeated the Nonce question");
    assert.equal(harness.runs.psbt, 0, psbtKey ? "the PSBT upload ran its inspection" : "an empty PSBT key box ran behind the dialog");
    assert.equal(harness.runs.nonce, 0);
    assert.equal(harness.get("psbt-text").value, "BAU=");
  }
});

const assertRaceUploadSkipped = (harness, card) => {
  assert.equal(harness.messages[card]?.skipped, "upload", `${card}: the skipped inspection was not marked`);
  const retire = harness.order.findIndex((event) => event.card === card && event.kind === "retire");
  const message = harness.order.findIndex((event) => event.card === card && event.kind === "message" && event.spec?.skipped === "upload");
  assert.ok(retire >= 0, `${card}: the result was not retired`);
  assert.ok(message > retire, `${card}: the message preceded the result retirement`);
};

test("a PSBT upload behind its question really clears the result, stored run and stamp", async () => {
  const harness = blankPassphraseRaceHarness({ realPsbtRetire: true });
  const finish = harness.pendingUpload("psbt");
  harness.get("psbt-key").value = inspectorSeedWords;
  harness.get("psbt-pass").value = "";
  harness.get("psbt-text").value = "pasted transaction";
  assert.ok(harness.ctx.hodlPsbtLast, "fixture: an earlier run is stored");
  harness.ctx.hodlPsbtGoClick();
  assert.equal(harness.dialog.question.isOpen(), true);
  await finish();
  assertRaceUploadSkipped(harness, "psbt");
  assert.equal(harness.get("psbt-out").innerHTML, "");
  assert.equal(harness.ctx.hodlPsbtLast, null);
  assert.equal("psbt-go" in harness.ctx.hodlPsbtInspected, false);
  assert.equal(harness.ctx.hodlPsbtInspected["nonce-go"], "stamp:nonce");
  assert.equal(harness.runs.psbt, 0);
  assert.equal(harness.runs.nonce, 0);
});

test("a Nonce read finishing during a PSBT question retires and marks both cards", async () => {
  const harness = blankPassphraseRaceHarness();
  const finish = harness.pendingUpload("nonce");
  harness.get("psbt-key").value = inspectorSeedWords;
  harness.get("psbt-pass").value = "";
  harness.get("psbt-text").value = "pasted transaction";
  harness.ctx.hodlPsbtGoClick();
  await finish();
  assertRaceUploadSkipped(harness, "psbt");
  assertRaceUploadSkipped(harness, "nonce");
  assert.equal(harness.psbtRetirements(), 1);
  assert.equal(harness.nonceRetirements(), 1);
  assert.equal(harness.runs.psbt, 0);
  assert.equal(harness.runs.nonce, 0);
});

test("a PSBT read finishing during a Nonce question retires and marks both cards", async () => {
  const harness = blankPassphraseRaceHarness();
  const finish = harness.pendingUpload("psbt");
  harness.get("nonce-key").value = inspectorSeedWords;
  harness.get("nonce-pass").value = "";
  harness.get("nonce-text").value = "pasted transaction";
  harness.ctx.hodlNonceGoClick();
  await finish();
  assertRaceUploadSkipped(harness, "psbt");
  assertRaceUploadSkipped(harness, "nonce");
  assert.equal(harness.psbtRetirements(), 1);
  assert.equal(harness.nonceRetirements(), 1);
  assert.equal(harness.runs.psbt, 0);
  assert.equal(harness.runs.nonce, 0);
});

test("a PSBT read finishing during its own question marks only the PSBT card", async () => {
  const harness = blankPassphraseRaceHarness();
  const finish = harness.pendingUpload("psbt");
  harness.get("psbt-key").value = inspectorSeedWords;
  harness.get("psbt-pass").value = "";
  harness.get("psbt-text").value = "pasted transaction";
  harness.ctx.hodlPsbtGoClick();
  await finish();
  assertRaceUploadSkipped(harness, "psbt");
  assert.equal(harness.psbtRetirements(), 1);
  assert.equal(harness.nonceRetirements(), 0);
  assert.equal(harness.messageCalls.nonce, 0, "the other card's message was touched");
  assert.equal(harness.runs.psbt, 0);
  assert.equal(harness.runs.nonce, 0);
});

test("a read finishing with no question open runs normally without a skip mark", async () => {
  const harness = blankPassphraseRaceHarness();
  const finish = harness.pendingUpload("psbt");
  await finish();
  assert.equal(harness.runs.psbt, 1);
  assert.equal(harness.runs.nonce, 0);
  assert.equal(harness.dialog.openings(), 0);
  assert.equal(harness.order.some((event) => event.spec?.skipped), false);
});

test("a cancelled later question clears the asking card before an ordinary upload", async () => {
  const harness = blankPassphraseRaceHarness();
  const finishNonce = harness.pendingUpload("nonce");
  harness.get("psbt-key").value = inspectorSeedWords;
  harness.get("psbt-pass").value = "";
  harness.get("psbt-text").value = "pasted transaction";
  harness.ctx.hodlPsbtGoClick();
  const firstAsking = harness.ctx.hodlBlankPassphraseAsking;
  await finishNonce();
  assertRaceUploadSkipped(harness, "psbt");
  assertRaceUploadSkipped(harness, "nonce");

  harness.get("nonce-key").value = inspectorSeedWords;
  harness.get("nonce-pass").value = "";
  harness.ctx.hodlNonceGoClick();
  assert.equal(harness.dialog.question.isOpen(), true);
  assert.equal(harness.ctx.hodlBlankPassphraseAsking?.card, "nonce");
  assert.notEqual(harness.ctx.hodlBlankPassphraseAsking, firstAsking, "the later question reused the earlier asking mark");
  harness.dialog.question.close();
  await Promise.resolve();
  await Promise.resolve();
  assert.equal(harness.ctx.hodlBlankPassphraseAsking, null);

  harness.get("psbt-key").value = "";
  const finishPsbt = harness.pendingUpload("psbt");
  await finishPsbt();
  assert.equal(harness.runs.psbt, 1, "the ordinary PSBT upload did not run");
  assert.equal(harness.dialog.openings(), 2, "the ordinary upload opened another question");
});

test("editor Clear retires a pending file read and its error", async () => {
  const { initPsbtEditor } = await import("../src/js/psbt-editor.js");
  for (const reject of [false, true]) {
    const elements = new Map();
    const element = (id) => {
      if (!elements.has(id)) elements.set(id, { value: "", textContent: "", innerHTML: "", dataset: {}, files: [],
        addEventListener(type, fn) { this[`on${type}`] = fn; }, setAttribute() {}, querySelectorAll() { return []; } });
      return elements.get(id);
    };
    const previousDocument = globalThis.document, previousWindow = globalThis.window;
    globalThis.document = { getElementById: element, addEventListener() {}, dispatchEvent() {} };
    globalThis.window = { addEventListener() {} };
    try {
      initPsbtEditor();
      let resolve, rejectRead;
      element("psbted-file").files = [{ size: 6, arrayBuffer: () => new Promise((yes, no) => { resolve = yes; rejectRead = no; }) }];
      element("psbted-file").onchange();
      await new Promise((done) => setTimeout(done, 0));
      element("psbted-wipe").onclick();
      if (reject) rejectRead(new Error("synthetic read failure"));
      else resolve(Uint8Array.of(0x70, 0x73, 0x62, 0x74, 0xff, 0).buffer);
      await new Promise((done) => setTimeout(done, 0));
      assert.equal(element("psbted-text").value, "");
      assert.equal(element("psbted-error").textContent, "");
    } finally { globalThis.document = previousDocument; globalThis.window = previousWindow; }
  }
});

test("editor Clear before WASM readiness prevents the retired file read", async () => {
  let ready;
  globalThis.__psbtTestReady = new Promise((resolve) => { ready = resolve; });
  let editor = read("src/js/psbt-editor.js");
  const fakeWasm = 'export const psbtWasmReady = globalThis.__psbtTestReady; export const psbtInspectDoc = () => ({}); export const psbtBuildBytes = () => new Uint8Array();';
  editor = editor.replace('"./psbt-wasm.js"', JSON.stringify(`data:text/javascript,${encodeURIComponent(fakeWasm)}`));
  editor = editor.replace(/from "\.\/([\w.-]+)"/g, (_, path) => `from ${JSON.stringify(new URL(`../src/js/${path}`, import.meta.url).href)}`);
  const { initPsbtEditor } = await import(`data:text/javascript;base64,${Buffer.from(editor).toString("base64")}`);
  const elements = new Map();
  const element = (id) => {
    if (!elements.has(id)) elements.set(id, { value: "", textContent: "", innerHTML: "", dataset: {}, files: [],
      addEventListener(type, fn) { this[`on${type}`] = fn; }, setAttribute() {}, querySelectorAll() { return []; } });
    return elements.get(id);
  };
  const previousDocument = globalThis.document, previousWindow = globalThis.window;
  globalThis.document = { getElementById: element, addEventListener() {}, dispatchEvent() {} };
  globalThis.window = { addEventListener() {} };
  try {
    initPsbtEditor();
    let reads = 0;
    element("psbted-file").files = [{ size: 6, arrayBuffer: async () => { reads++; return new ArrayBuffer(6); } }];
    element("psbted-file").onchange();
    element("psbted-wipe").onclick();
    ready();
    await new Promise((done) => setTimeout(done, 0));
    assert.equal(reads, 0);
    assert.equal(element("psbted-text").value, "");
    assert.equal(element("psbted-error").textContent, "");
  } finally {
    globalThis.document = previousDocument;
    globalThis.window = previousWindow;
    delete globalThis.__psbtTestReady;
  }
});
