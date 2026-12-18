import { test } from "node:test";
import assert from "node:assert/strict";
import { nonceHistoryRecord } from "../src/js/nonce-history.js";
import { loadAppFunctions } from "./app-slice-harness.mjs";

const encoder = new TextEncoder();
const decoder = new TextDecoder();
const fill = (value) => new Uint8Array(32).fill(value);
const pubkey = Uint8Array.of(0x02, ...fill(0x11));
const WRAPPED = "cHNidP8AAQID\ncHNidP8AAQID\ncHNidP8AAQID";
const interpolate = (text, vars = {}) => String(text).replace(/\{(\w+)\}/g, (match, key) => (Object.hasOwn(vars, key) ? String(vars[key]) : match));
const ecdsa = (r, message) => ({ input: 0, pubkey, r: fill(r), sighash: fill(message), valid: true });
const taproot = (r, s) => ({ input: 0, pubkey: fill(0x22), r: fill(r), s: fill(s), valid: false });
const taprootWithVerification = (r, s, verified) => ({ ...taproot(r, s), valid: verified, verified });

function defaultValues(line) {
  const seed = [...line].reduce((total, char) => total + char.charCodeAt(0), 0) % 200 + 1;
  return { rValues: [ecdsa(seed, seed % 200 + 1)], schnorrRecords: [], verdict: "clean" };
}

// The parsers and renderers are seams, not reimplementations under test. The
// whole paste accepts only one item or the wrapped fixture; individual lines
// accept psbt-N / tx-N. Renderers supply fixed signature values through the
// real collect option and return inert markers.
async function makeHarness(options = {}) {
  const fields = {
    "nonce-text": { value: "" },
    "nonce-key": { value: "" },
    "nonce-pass": { value: "" },
    "psbt-ax-transcript": { value: "" },
    "nonce-out": { innerHTML: "" },
    "nonce-error": { textContent: "" },
    "psbt-nonce-history-result": { innerHTML: "" },
  };
  const state = { values: new Map(), renders: [], journal: [], error: null };
  const throwOnRender = options.throwOnRender;
  const render = (kind) => (parsed, sourceTag, checkedAt, view, options) => {
    state.renders.push({ kind, line: parsed.line, checkedAt, view, options });
    if (parsed.line === throwOnRender) throw new Error("fixture render failure");
    if (typeof options?.collect === "function") {
      const values = state.values.get(parsed.line) ?? defaultValues(parsed.line);
      // Parsing the same line twice yields distinct record objects, as in the real renderers.
      const rValues = values.rValues.map((value) => ({ ...value }));
      const schnorrRecords = values.schnorrRecords.map((value) => ({ ...value }));
      options.collect({ kind, rValues, schnorrRecords, verdict: values.verdict, sourceTag });
    }
    return `<p data-rendered="${kind}"></p>`;
  };
  const app = await loadAppFunctions([
    "hodlRunNonce", "hodlPsbtNonceHistory", "hodlPsbtNonceVerdict", "hodlPsbtNonceHistoryVerdict", "hodlNonceLast",
  ], {
    stubs: {
      hodlNoncePreview: options.preview ?? true,
      ...(options.itemCalls ? { hodlRunNonceItems: (lines) => { options.itemCalls.push(lines.length); } } : {}),
      document: { getElementById: (id) => fields[id] ?? null },
      hodlSetNonceError: (spec) => {
        state.error = spec;
        fields["nonce-error"].textContent = !spec ? "" : spec.key ? interpolate(spec.key, spec.vars) : spec.raw || "";
      },
      hodlPsbtBytes: (raw) => {
        const text = String(raw).trim();
        if (text === WRAPPED) return encoder.encode("wrapped-single");
        if (/^(?:psbt|tx)-[a-z0-9]+$/i.test(text)) return encoder.encode(text);
        throw new Error("fixture parse refusal");
      },
      isPsbtMagic: (bytes) => !decoder.decode(bytes).startsWith("tx-"),
      hodlParsePsbt: (bytes) => ({ line: decoder.decode(bytes) }),
      parseRawTx: (bytes) => ({ line: decoder.decode(bytes) }),
      hodlSha256: (bytes) => new Uint8Array(bytes),
      hodlInspectorNetwork: () => "mainnet",
      hodlRenderPsbt: render("psbt"),
      hodlRenderRawTx: render("transaction"),
      hodlPaintPsbtSession: () => {},
      hodlLoadPsbtKey: () => { throw new Error("no key should be loaded"); },
      hodlStationPassphraseBytes: () => null,
      hodlClearStationPassphrase: () => {},
      hodlPsbtSyncNonceHistoryControls: () => {},
      hodlScheduleJournalStateRefresh: () => {},
      hodlJournalLog: (...entry) => state.journal.push(entry),
      hodlT: interpolate,
      hodlTText: interpolate,
      hodlTAttr: (text) => text,
    },
    settable: [
      "hodlPsbtNonceHistory", "hodlPsbtCurrentNonceRecords", "hodlPsbtNonceHistoryVerdict",
      "hodlPsbtNonceVerdict", "hodlPsbtNonceVerdictKind", "hodlPsbtNonceInspected", "hodlNonceLast",
    ],
  });
  return {
    app,
    fields,
    state,
    run(text, transcript = "") {
      fields["nonce-text"].value = text;
      fields["psbt-ax-transcript"].value = transcript;
      app.hodlRunNonce();
      return fields["nonce-out"].innerHTML;
    },
  };
}

test("(1) one valid item keeps today's single-item path", async () => {
  const harness = await makeHarness();
  const html = harness.run("psbt-one");
  assert.doesNotMatch(html, /data-nonce-across|data-nonce-item/);
  assert.match(html, /data-rendered="psbt"/);
  assert.equal(harness.state.renders.length, 1);
  assert.notEqual(harness.app.hodlNonceLast, null);
  assert.deepEqual(harness.state.journal.filter((entry) => entry[0] === "inspect-nonces"), [["inspect-nonces", "psbt", "psbt"]]);
});

test("(2) two readable lines get an Across section and numbered item sections", async () => {
  const harness = await makeHarness();
  const html = harness.run("psbt-one\ntx-two");
  assert.match(html, /data-nonce-across/);
  assert.match(html, /data-nonce-item="1"/);
  assert.match(html, /data-nonce-item="2"/);
  assert.match(html, /Item 1 of 2 · PSBT/);
  assert.match(html, /Item 2 of 2 · transaction/);
  assert.equal(harness.app.hodlNonceLast, null);
  assert.deepEqual(harness.state.journal, [["inspect-nonces", "batch", "psbt"]]);
});

test("(3) a wrapped single PSBT still takes the whole-paste path", async () => {
  const harness = await makeHarness();
  const html = harness.run(WRAPPED);
  assert.doesNotMatch(html, /data-nonce-across|data-nonce-item/);
  assert.equal(harness.state.renders.length, 1);
  assert.equal(harness.state.renders[0].line, "wrapped-single");
});

test("(4) 21 lines are refused before rendering or recording history", async () => {
  const harness = await makeHarness();
  const before = harness.app.hodlPsbtNonceHistory.length;
  const text = Array.from({ length: 21 }, (_, index) => `psbt-${index + 1}`).join("\n");
  const html = harness.run(text);
  assert.equal(html, "");
  assert.doesNotMatch(html, /data-nonce-across/);
  assert.deepEqual(harness.state.error, { key: "Paste at most 20 items at once." });
  assert.equal(harness.state.renders.length, 0);
  assert.equal(harness.app.hodlPsbtNonceHistory.length, before);
  assert.deepEqual(harness.state.journal, [["inspect-error", "batch", "psbt"]]);
});

test("(5) a Jade transcript with several items is refused without recording history", async () => {
  const harness = await makeHarness();
  const before = harness.app.hodlPsbtNonceHistory.length;
  const html = harness.run("psbt-one\npsbt-two", "a non-empty transcript");
  assert.equal(html, "");
  assert.deepEqual(harness.state.error, { key: "A Jade transcript belongs to one signing. Paste one item when you add a transcript." });
  assert.equal(harness.state.renders.length, 0);
  assert.equal(harness.app.hodlPsbtNonceHistory.length, before);
  assert.deepEqual(harness.state.journal, [["inspect-error", "batch", "psbt"]]);
});

test("(6) an unreadable middle line keeps its line number and prevents a clean result", async () => {
  const harness = await makeHarness();
  const html = harness.run("psbt-one\ndo-not-echo-this-line\ntx-three");
  assert.match(html, /data-nonce-item-error="2"/);
  assert.equal((html.match(/data-nonce-item-hint/g) || []).length, 1);
  assert.match(html, /data-nonce-across-clean="incomplete"/);
  assert.doesNotMatch(html, /data-nonce-across-clean="clean"/);
  assert.notEqual(harness.app.hodlPsbtNonceVerdict, "clean");
  assert.notEqual(harness.app.hodlPsbtNonceHistoryVerdict, "clean");
  assert.equal(html.includes("do-not-echo-this-line"), false, "the unreadable line is never echoed");
});

test("(6b) a batch with no readable items shows the single-item error", async () => {
  const itemCalls = [];
  const harness = await makeHarness({ itemCalls });
  harness.run("bad-one");
  const singleText = harness.fields["nonce-error"].textContent;
  assert.ok(harness.state.error);
  assert.notEqual(singleText, "");
  harness.state.error = null;
  harness.fields["nonce-error"].textContent = "";
  harness.run("bad-one\nbad-two");
  assert.deepEqual(itemCalls, []);
  assert.ok(harness.state.error);
  assert.equal(harness.fields["nonce-error"].textContent, singleText);
  assert.equal(harness.fields["nonce-out"].innerHTML, "");
  assert.equal(harness.state.renders.length, 0);
});

test("(6c) a batch with one readable line still takes the multi-item path", async () => {
  const itemCalls = [];
  const reached = await makeHarness({ itemCalls });
  reached.run("psbt-one\nbad-two");
  assert.deepEqual(itemCalls, [2]);
  const harness = await makeHarness();
  const html = harness.run("psbt-one\nbad-two");
  assert.match(html, /data-nonce-item="1"/);
  assert.match(html, /data-nonce-item-error="2"/);
  assert.equal(harness.app.hodlNonceLast, null);
});

test("(7) a Taproot R shared between items with different s is reuse", async () => {
  const harness = await makeHarness();
  harness.state.values.set("psbt-one", { rValues: [], schnorrRecords: [taproot(0x33, 0x44)], verdict: "clean" });
  harness.state.values.set("psbt-two", { rValues: [], schnorrRecords: [taproot(0x33, 0x55)], verdict: "clean" });
  const html = harness.run("psbt-one\npsbt-two");
  assert.match(html, /data-nonce-across-finding="taproot"/);
  assert.equal(harness.app.hodlPsbtNonceVerdict, "reuse");
  assert.doesNotMatch(html, /data-nonce-across-clean=/);
});

test("(7b) two verified Taproot records make the between-items finding firm", async () => {
  const harness = await makeHarness();
  harness.state.values.set("psbt-one", { rValues: [], schnorrRecords: [taprootWithVerification(0x33, 0x44, true)], verdict: "clean" });
  harness.state.values.set("psbt-two", { rValues: [], schnorrRecords: [taprootWithVerification(0x33, 0x55, true)], verdict: "clean" });
  const html = harness.run("psbt-one\npsbt-two");
  assert.match(html, /data-nonce-across-finding="taproot" data-nonce-verified="both"/);
  assert.match(html, /Both signatures verify: treat every key that made them as exposed/);
  assert.equal(harness.app.hodlPsbtNonceVerdict, "reuse");
});

test("(7c) an unchecked Taproot record keeps the between-items finding conditional", async () => {
  const harness = await makeHarness();
  harness.state.values.set("psbt-one", { rValues: [], schnorrRecords: [taprootWithVerification(0x33, 0x44, true)], verdict: "clean" });
  harness.state.values.set("psbt-two", { rValues: [], schnorrRecords: [taprootWithVerification(0x33, 0x55, null)], verdict: "clean" });
  const html = harness.run("psbt-one\npsbt-two");
  assert.match(html, /data-nonce-across-finding="taproot"/);
  assert.doesNotMatch(html, /data-nonce-verified/);
  assert.match(html, /Not verified by this tool/);
});

test("(7d) cross-scheme findings require verification on both sides for firm wording", async () => {
  const harness = await makeHarness();
  harness.state.values.set("psbt-one", { rValues: [], schnorrRecords: [taprootWithVerification(0x33, 0x44, true)], verdict: "clean" });
  harness.state.values.set("psbt-two", { rValues: [ecdsa(0x33, 0x51)], schnorrRecords: [], verdict: "clean" });
  const html = harness.run("psbt-one\npsbt-two");
  assert.match(html, /data-nonce-across-finding="cross-scheme" data-nonce-verified="both"/);
  assert.match(html, /Both signatures verify, but that does not prove one wallet made both/);

  const unchecked = await makeHarness();
  unchecked.state.values.set("psbt-one", { rValues: [], schnorrRecords: [taprootWithVerification(0x33, 0x44, null)], verdict: "clean" });
  unchecked.state.values.set("psbt-two", { rValues: [ecdsa(0x33, 0x51)], schnorrRecords: [], verdict: "clean" });
  const conditional = unchecked.run("psbt-one\npsbt-two");
  assert.match(conditional, /data-nonce-across-finding="cross-scheme"/);
  assert.doesNotMatch(conditional, /data-nonce-verified/);
  assert.match(conditional, /Not verified by this tool/);

  // The other side: a verified Taproot signature with an ECDSA signature the
  // tool could not verify keeps the conditional wording too (review of 2d-b).
  const ecdsaUnchecked = await makeHarness();
  ecdsaUnchecked.state.values.set("psbt-one", { rValues: [], schnorrRecords: [taprootWithVerification(0x33, 0x44, true)], verdict: "clean" });
  ecdsaUnchecked.state.values.set("psbt-two", { rValues: [{ ...ecdsa(0x33, 0x51), valid: null }], schnorrRecords: [], verdict: "clean" });
  const ecdsaConditional = ecdsaUnchecked.run("psbt-one\npsbt-two");
  assert.match(ecdsaConditional, /data-nonce-across-finding="cross-scheme"/);
  assert.doesNotMatch(ecdsaConditional, /data-nonce-verified/);
  assert.match(ecdsaConditional, /Not verified by this tool/);
});

// Kimi K3: two verified Taproot signatures under different x-only keys share
// an R without exposing each other, so the firm same-key wording must not
// appear; the same-key verified case keeps it.
test("(7e) verified Taproot signatures under different keys keep the conditional wording", async () => {
  const harness = await makeHarness();
  harness.state.values.set("psbt-one", { rValues: [], schnorrRecords: [taprootWithVerification(0x33, 0x44, true)], verdict: "clean" });
  harness.state.values.set("psbt-two", { rValues: [], schnorrRecords: [{ ...taprootWithVerification(0x33, 0x55, true), pubkey: fill(0x66) }], verdict: "clean" });
  const html = harness.run("psbt-one\npsbt-two");
  assert.match(html, /data-nonce-across-finding="taproot" data-nonce-keys="different"/);
  assert.doesNotMatch(html, /data-nonce-verified/);
  assert.doesNotMatch(html, /Move the funds now to a wallet made from a new seed/);
  assert.match(html, /Both signatures verify, but that does not prove one wallet made both/);
  assert.equal(harness.app.hodlPsbtNonceVerdict, "reuse");
  const sameKey = await makeHarness();
  sameKey.state.values.set("psbt-one", { rValues: [], schnorrRecords: [taprootWithVerification(0x33, 0x44, true)], verdict: "clean" });
  sameKey.state.values.set("psbt-two", { rValues: [], schnorrRecords: [taprootWithVerification(0x33, 0x55, true)], verdict: "clean" });
  const firm = sameKey.run("psbt-one\npsbt-two");
  assert.match(firm, /data-nonce-across-finding="taproot" data-nonce-verified="both"/);
  assert.match(firm, /Move the funds now to a wallet made from a new seed/);
});

test("(8) the same item pasted twice has too few distinct signatures for a cross-item clean check", async () => {
  const harness = await makeHarness();
  harness.state.values.set("psbt-one", {
    rValues: [{ ...ecdsa(0x31, 0x51), s: fill(0x41) }],
    schnorrRecords: [],
    verdict: "clean",
  });
  const html = harness.run("psbt-one\npsbt-one");
  assert.doesNotMatch(html, /data-nonce-across-finding=/);
  assert.match(html, /data-nonce-across-clean="too-few"/);
});

test("(9) history is compared as it stood before the run, excluding the run's own records", async () => {
  const harness = await makeHarness();
  const earlier = "2026-09-10T20:15:30.000Z";
  harness.app.__set.hodlPsbtNonceHistory([nonceHistoryRecord({
    checkedAt: earlier, pubkey, r: fill(0x33), sighash: fill(0x88), valid: true,
  })]);
  harness.state.values.set("psbt-one", { rValues: [ecdsa(0x70, 0x71)], schnorrRecords: [], verdict: "clean" });
  harness.state.values.set("psbt-two", { rValues: [ecdsa(0x33, 0x99)], schnorrRecords: [], verdict: "clean" });
  const paste = "psbt-one\npsbt-two";
  harness.run(paste);
  assert.equal(harness.app.hodlPsbtNonceHistoryVerdict, "reuse");
  // These items reuse r inside this run, but that r is absent from the
  // history as it stood before the run.
  harness.state.values.set("psbt-three", { rValues: [ecdsa(0x61, 0x62)], schnorrRecords: [], verdict: "clean" });
  harness.state.values.set("psbt-four", { rValues: [ecdsa(0x61, 0x63)], schnorrRecords: [], verdict: "clean" });
  const html = harness.run("psbt-three\npsbt-four");
  assert.match(html, /data-nonce-across-finding="ecdsa"/);
  assert.notEqual(harness.app.hodlPsbtNonceHistoryVerdict, "reuse");
});

test("(10) fewer than two signature-bearing items cannot produce a cross-item clean check", async () => {
  const harness = await makeHarness();
  harness.state.values.set("psbt-two", { rValues: [], schnorrRecords: [], verdict: "incomplete" });
  const html = harness.run("psbt-one\npsbt-two");
  assert.match(html, /data-nonce-across-clean="too-few"/);
});

test("the Across section shows every finding without a hidden-matches note", async () => {
  const harness = await makeHarness();
  const lines = Array.from({ length: 7 }, (_, index) => `psbt-${index + 1}`);
  lines.forEach((line, index) => harness.state.values.set(line, {
    rValues: [], schnorrRecords: [taproot(0x33, 0x40 + index)], verdict: "clean",
  }));
  const html = harness.run(lines.join("\n"));
  assert.equal((html.match(/data-nonce-across-finding="taproot"/g) || []).length, 21);
  assert.doesNotMatch(html, /more matches between items are not shown\./);
  assert.doesNotMatch(html, /data-nonce-across-truncated/);
});

// GLM review of part 3: a PSBT and its finalized transaction carry the same
// ECDSA signature under two different message tags.
test("(12) the same ECDSA signature in a PSBT and its finalized transaction is not a finding", async () => {
  const harness = await makeHarness();
  const signed = { input: 0, pubkey, r: fill(0x31), s: fill(0x41), sighash: fill(0x51), valid: true };
  const finalized = { input: 0, pubkey, r: fill(0x31), s: fill(0x41), sighash: null, valid: null };
  harness.state.values.set("psbt-one", { rValues: [signed], schnorrRecords: [], verdict: "clean" });
  harness.state.values.set("tx-one", { rValues: [finalized], schnorrRecords: [], verdict: "clean" });
  const html = harness.run("psbt-one\ntx-one");
  assert.doesNotMatch(html, /data-nonce-across-finding=/);
  assert.match(html, /data-nonce-across-clean="too-few"/);
});

test("(12b) a missing s does not make a finalized value the same signature", async () => {
  const harness = await makeHarness();
  const signed = { input: 0, pubkey, r: fill(0x31), s: fill(0x41), sighash: fill(0x51), valid: true };
  const finalized = { input: 0, pubkey, r: fill(0x31), s: undefined, sighash: null, valid: null };
  harness.state.values.set("psbt-one", { rValues: [signed], schnorrRecords: [], verdict: "clean" });
  harness.state.values.set("tx-one", { rValues: [finalized], schnorrRecords: [], verdict: "clean" });
  const html = harness.run("psbt-one\ntx-one");
  assert.match(html, /data-nonce-across-finding="ecdsa"/);
  assert.doesNotMatch(html, /data-nonce-across-clean="clean"/);
});

test("(13) the same key and r with a different s across items is still reported", async () => {
  const harness = await makeHarness();
  harness.state.values.set("psbt-one", { rValues: [{ input: 0, pubkey, r: fill(0x31), s: fill(0x41), sighash: fill(0x51), valid: true }], schnorrRecords: [], verdict: "clean" });
  harness.state.values.set("tx-one", { rValues: [{ input: 0, pubkey, r: fill(0x31), s: fill(0x42), sighash: null, valid: null }], schnorrRecords: [], verdict: "clean" });
  const html = harness.run("psbt-one\ntx-one");
  assert.match(html, /data-nonce-across-finding="ecdsa"/);
  assert.notEqual(harness.app.hodlPsbtNonceVerdict, "clean");
});

test("(14) a paste over the size limit is refused before rendering", async () => {
  const harness = await makeHarness();
  const html = harness.run(["psbt-" + "a".repeat(3.6e6), "psbt-" + "b".repeat(3.6e6)].join("\n"));
  assert.equal(html, "");
  assert.ok(harness.state.error);
  assert.notEqual(harness.fields["nonce-error"].textContent, "");
  assert.equal(harness.state.renders.length, 0);
});

test("(14b) an over-size paste is refused before splitting it into lines", async () => {
  const harness = await makeHarness();
  harness.run("psbt-one\ntx-two" + "\n".repeat(7000001));
  assert.equal(harness.state.renders.length, 0);
  assert.notEqual(harness.fields["nonce-error"].textContent, "");
  assert.equal(harness.fields["nonce-out"].innerHTML, "");
});

test("(15) more than 10,000 signatures between items is not compared and not clean", async () => {
  const harness = await makeHarness();
  const many = (base) => Array.from({ length: 5001 }, (_, index) => ({ input: index, pubkey, r: Uint8Array.from({ length: 32 }, (_, at) => at < 2 ? (index >> (8 * at)) & 0xff : base), sighash: fill(0x51), valid: true }));
  harness.state.values.set("psbt-one", { rValues: many(0x61), schnorrRecords: [], verdict: "clean" });
  harness.state.values.set("psbt-two", { rValues: many(0x62), schnorrRecords: [], verdict: "clean" });
  const html = harness.run("psbt-one\npsbt-two");
  assert.match(html, /data-nonce-across-clean="incomplete"/);
  assert.match(html, /A nonce may be shared/);
  assert.doesNotMatch(html, /data-nonce-across-clean="clean"/);
  assert.notEqual(harness.app.hodlPsbtNonceVerdict, "clean");
});

// GLM review of part 3: R1 rests on the real parsers refusing two items
// joined into one blob (hodlPsbtBytes drops line breaks). Checked with the
// real parsers, not the seams above.
const REAL_PSBT_HEX = "70736274ff0100a00200000002ab0949a08c5af7c49b8212f417e2f15ab3f5c33dcf153821a8139f877a5b7be40000000000feffffffab0949a08c5af7c49b8212f417e2f15ab3f5c33dcf153821a8139f877a5b7be40100000000feffffff02603bea0b000000001976a914768a40bbd740cbe81d988e71de2a4d5c71396b1d88ac8e240000000000001976a9146f4620b553fa095e721b9ee0efe9fa039cca459788ac000000000001076a47304402204759661797c01b036b25928948686218347d89864b719e1f7fcf57d1e511658702205309eabf56aa4d8891ffd111fdf1336f3a29da866d7f8486d75546ceedaf93190121035cdc61fc7ba971c0b501a646a2a83b102cb43881217ca682dc86e2d73fa882920001012000e1f5050000000017a9143545e6e33b832c47050f24d3eeb93c9c03948bc787010416001485d13537f2e265405a34dbafa9e3dda01fb82308000000";
test("(16) two real PSBTs or transactions one per line never read as one item", async () => {
  const real = await loadAppFunctions(["hodlPsbtBytes", "hodlParsePsbt"], { stubs: { document: { getElementById: () => null } } });
  const { parseRawTx } = await import("../src/js/tx.js");
  const b64 = Buffer.from(REAL_PSBT_HEX, "hex").toString("base64");
  assert.ok(real.hodlParsePsbt(real.hodlPsbtBytes(b64)), "fixture: one PSBT parses");
  for (const text of [b64 + "\n" + b64, REAL_PSBT_HEX + "\n" + REAL_PSBT_HEX]) {
    assert.throws(() => real.hodlParsePsbt(real.hodlPsbtBytes(text)));
  }
  // A real signed transaction (BIP47 notification vector), no guard: the
  // check must run (DeepSeek red team of part 3).
  const txHex = "010000000186f411ab1c8e70ae8a0795ab7a6757aea6e4d5ae1826fc7b8f00c597d500609c010000006b483045022100ac8c6dbc482c79e86c18928a8b364923c774bfdbd852059f6b3778f2319b59a7022029d7cc5724e2f41ab1fcfc0ba5a0d4f57ca76f72f19530ba97c860c70a6bf0a801210272d83d8a1fa323feab1c085157a0791b46eba34afb8bfbfaeb3a3fcc3f2c9ad8ffffffff0210270000000000001976a9148066a8e7ee82e5c5b9b7dc1765038340dc5420a988ac1027000000000000536a4c50010002063e4eb95e62791b06c50e1a3a942e1ecaaa9afbbeb324d16ae6821e091611fa96c0cf048f607fe51a0327f5e2528979311c78cb2de0d682c61e1180fc3d543b0000000000000000000000000000000000";
  assert.ok(parseRawTx(real.hodlPsbtBytes(txHex)), "fixture: one transaction parses");
  assert.throws(() => parseRawTx(real.hodlPsbtBytes(txHex + "\n" + txHex)));
  assert.throws(() => real.hodlParsePsbt(real.hodlPsbtBytes(b64 + "\n" + txHex)));
});

// Kimi K3 red team of part 3.
test("(17) the same key, r and s under two different verified digests is still compared", async () => {
  const harness = await makeHarness();
  harness.state.values.set("psbt-one", { rValues: [{ input: 0, pubkey, r: fill(0x31), s: fill(0x41), sighash: fill(0x51), valid: true }], schnorrRecords: [], verdict: "clean" });
  harness.state.values.set("psbt-two", { rValues: [{ input: 0, pubkey, r: fill(0x31), s: fill(0x41), sighash: fill(0x52), valid: true }], schnorrRecords: [], verdict: "clean" });
  const html = harness.run("psbt-one\npsbt-two");
  assert.match(html, /data-nonce-across-finding="ecdsa"/);
  assert.doesNotMatch(html, /data-nonce-across-clean="clean"/);
});

test("(18) an item that left signatures unchecked keeps the Across result from being clean", async () => {
  const harness = await makeHarness();
  harness.state.values.set("psbt-one", { rValues: [ecdsa(0x31, 0x51)], schnorrRecords: [], verdict: "incomplete" });
  harness.state.values.set("psbt-two", { rValues: [ecdsa(0x32, 0x52)], schnorrRecords: [], verdict: "clean" });
  const html = harness.run("psbt-one\npsbt-two");
  assert.match(html, /data-nonce-across-clean="incomplete"/);
  assert.doesNotMatch(html, /data-nonce-across-clean="clean"/);
});

test("(19) a finalized copy of an earlier item's signature is recorded in history once", async () => {
  const harness = await makeHarness();
  harness.state.values.set("psbt-one", { rValues: [{ input: 0, pubkey, r: fill(0x31), s: fill(0x41), sighash: fill(0x51), valid: true }], schnorrRecords: [], verdict: "clean" });
  harness.state.values.set("tx-one", { rValues: [{ input: 0, pubkey, r: fill(0x31), s: fill(0x41), sighash: null, valid: null }], schnorrRecords: [], verdict: "clean" });
  harness.run("psbt-one\ntx-one");
  assert.equal(harness.app.hodlPsbtNonceHistory.length, 1);
});

test("(20) one item's record failure does not discard the other items' history", async () => {
  const harness = await makeHarness();
  harness.state.values.set("psbt-one", { rValues: [ecdsa(0x31, 0x51)], schnorrRecords: [], verdict: "clean" });
  harness.state.values.set("psbt-two", {
    rValues: [{ ...ecdsa(0x32, 0x52), pubkey: Uint8Array.of(0x04, ...new Uint8Array(64).fill(0x11)) }],
    schnorrRecords: [],
    verdict: "clean",
  });
  harness.state.values.set("psbt-three", { rValues: [ecdsa(0x33, 0x53)], schnorrRecords: [], verdict: "clean" });
  harness.run("psbt-one\npsbt-two\npsbt-three");
  assert.equal(harness.app.hodlPsbtNonceHistory.length, 2);
  assert.deepEqual(harness.app.hodlPsbtNonceHistory.map((record) => record.r).sort(), ["31".repeat(32), "33".repeat(32)]);
  assert.equal(harness.fields["nonce-error"].textContent, "");
  assert.notEqual(harness.app.hodlPsbtNonceHistoryVerdict, "clean");
});

// Kimi K3: an item's own reuse finding must not sit beside a green
// between-items all-clear.
test("(21) an item's own reuse finding suppresses the between-items all-clear", async () => {
  const harness = await makeHarness();
  harness.state.values.set("psbt-one", { rValues: [ecdsa(0x31, 0x51), ecdsa(0x31, 0x52)], schnorrRecords: [], verdict: "reuse" });
  harness.state.values.set("psbt-two", { rValues: [ecdsa(0x61, 0x62)], schnorrRecords: [], verdict: "clean" });
  const html = harness.run("psbt-one\npsbt-two");
  assert.doesNotMatch(html, /data-nonce-across-clean="clean"/);
  assert.match(html, /data-nonce-across-count=/);
});

// DeepSeek red team X2: an item's own cross-key, possible or invalid finding
// must not sit beside a green between-items all-clear either.
test("(22) any item finding, not only reuse, suppresses the between-items all-clear", async () => {
  const findings = {
    "cross-key": [ecdsa(0x31, 0x51), { ...ecdsa(0x31, 0x52), pubkey: Uint8Array.of(0x03, ...fill(0x99)) }],
    possible: [{ ...ecdsa(0x31, 0x51), valid: null }],
    invalid: [ecdsa(0x31, 0x51)],
  };
  for (const [verdict, rValues] of Object.entries(findings)) {
    const harness = await makeHarness();
    harness.state.values.set("psbt-one", { rValues, schnorrRecords: [], verdict });
    harness.state.values.set("psbt-two", { rValues: [ecdsa(0x61, 0x62)], schnorrRecords: [], verdict: "clean" });
    const html = harness.run("psbt-one\npsbt-two");
    assert.doesNotMatch(html, /data-nonce-across-clean="clean"/, verdict);
    assert.match(html, /data-nonce-across-count="1"/, verdict);
  }
});

// Kimi K3 (round 9): the verified copy of a signature is the copy compared
// between items; an earlier unverified copy must not drop it. Item 1 shares
// item 3's digest tag, so before the fix nothing is compared at all.
test("(23) a later verified copy is compared, not dropped for an earlier unverified copy", async () => {
  const harness = await makeHarness();
  const signature = (s, sighash, valid) => ({ input: 0, pubkey, r: fill(0x31), s: fill(s), sighash: fill(sighash), valid });
  harness.state.values.set("psbt-one", { rValues: [signature(0x41, 0x53, null)], schnorrRecords: [], verdict: "clean" });
  harness.state.values.set("psbt-two", { rValues: [signature(0x41, 0x52, true)], schnorrRecords: [], verdict: "clean" });
  harness.state.values.set("psbt-three", { rValues: [signature(0x42, 0x53, true)], schnorrRecords: [], verdict: "clean" });
  const html = harness.run("psbt-one\npsbt-two\npsbt-three");
  assert.match(html, /class="psbt-bad" data-nonce-across-finding="ecdsa"/);
  assert.doesNotMatch(html, /data-nonce-across-clean="clean"/);
  assert.equal(harness.app.hodlPsbtNonceVerdict, "reuse");
});

// GLM review of 519bb796: a paste with many shared nonces between items
// must not render one paragraph per finding. Items 1-11 share one Taproot
// R (55 findings, all problems); item 11 also carries a verified ECDSA
// record whose r is shared with item 12 only. That pair's finding is a
// warning, so it sits after the 50 shown problems and item 12 appears in
// no shown finding, only in the truncation paragraph.
test("(24) more than 50 between-items findings are capped and every affected item is still named", async () => {
  const harness = await makeHarness();
  const lines = Array.from({ length: 11 }, (_, index) => `psbt-${index + 1}`);
  lines.forEach((line, index) => harness.state.values.set(line, {
    rValues: [], schnorrRecords: [taproot(0x33, 0x40 + index)], verdict: "clean",
  }));
  harness.state.values.set("psbt-11", {
    rValues: [{ input: 0, pubkey, r: fill(0x50), s: fill(0x61), sighash: fill(0x71), valid: true }],
    schnorrRecords: [taproot(0x33, 0x4a)], verdict: "clean",
  });
  harness.state.values.set("psbt-12", {
    rValues: [{ input: 0, pubkey, r: fill(0x50), s: fill(0x62), sighash: null, valid: null }],
    schnorrRecords: [], verdict: "clean",
  });
  const html = harness.run(lines.concat("psbt-12").join("\n"));
  assert.equal((html.match(/data-nonce-across-finding="taproot"/g) || []).length, 50);
  assert.equal((html.match(/data-nonce-across-finding="ecdsa"/g) || []).length, 0);
  assert.equal((html.match(/data-nonce-across-truncated="6"/g) || []).length, 1);
  const shown = html.match(/<p [^>]*data-nonce-across-finding="[^"]*"[^>]*>.*?<\/p>/g) || [];
  assert.equal(shown.length, 50);
  assert.equal(shown.some((paragraph) => paragraph.includes("12")), false, "item 12 appears in no shown finding");
  assert.ok(html.indexOf("data-nonce-across-truncated") > html.lastIndexOf("data-nonce-across-finding"), "the truncation paragraph follows the shown findings");
  const note = /<p class="psbt-bad" data-nonce-across-truncated="6">([\s\S]*?)<\/p>/.exec(html);
  assert.ok(note, "the truncation paragraph is styled as a problem");
  assert.match(note[1], /: 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12\./);
  assert.equal(harness.app.hodlPsbtNonceVerdict, "reuse");
});

// The cap boundary: exactly 50 findings (45 among items 1-10 plus 5 from
// the smaller R groups {11,12,13}, {11,14} and {12,14}) are all shown.
test("(25) exactly 50 between-items findings are all shown with no truncation paragraph", async () => {
  const harness = await makeHarness();
  const lines = Array.from({ length: 10 }, (_, index) => `psbt-${index + 1}`);
  lines.forEach((line, index) => harness.state.values.set(line, {
    rValues: [], schnorrRecords: [taproot(0x33, 0x40 + index)], verdict: "clean",
  }));
  harness.state.values.set("psbt-11", { rValues: [], schnorrRecords: [taproot(0x34, 0x61), taproot(0x35, 0x62)], verdict: "clean" });
  harness.state.values.set("psbt-12", { rValues: [], schnorrRecords: [taproot(0x34, 0x63), taproot(0x36, 0x64)], verdict: "clean" });
  harness.state.values.set("psbt-13", { rValues: [], schnorrRecords: [taproot(0x34, 0x65)], verdict: "clean" });
  harness.state.values.set("psbt-14", { rValues: [], schnorrRecords: [taproot(0x35, 0x66), taproot(0x36, 0x67)], verdict: "clean" });
  const html = harness.run(lines.concat(["psbt-11", "psbt-12", "psbt-13", "psbt-14"]).join("\n"));
  assert.equal((html.match(/data-nonce-across-finding="taproot"/g) || []).length, 50);
  assert.doesNotMatch(html, /data-nonce-across-truncated/);
  assert.equal(harness.app.hodlPsbtNonceVerdict, "reuse");
});

// Kimi K3 (round 23): a failed paste is scanned line by line and the scan
// stops at 21, so a paste of millions of junk lines never builds a
// multi-million-entry array. Round 25 (Kimi K3): no line of it parses, so
// the whole-paste error is shown and the item runner is never reached.
test("(26) a huge junk paste is refused without reaching the item runner", async () => {
  const itemCalls = [];
  const harness = await makeHarness({ itemCalls });
  const html = harness.run("!\n".repeat(100000));
  assert.equal(html, "");
  assert.deepEqual(itemCalls, []);
  assert.ok(harness.state.error);
  assert.notEqual(harness.fields["nonce-error"].textContent, "");
  assert.doesNotMatch(harness.fields["nonce-error"].textContent, /Paste at most 20 items/);
  assert.equal(harness.state.renders.length, 0);
});

// Round 25: the fallback reaches the item runner only when some line
// parses, so the first line here is readable and the rest are junk.
test("(26b) the fallback hands the item runner at most 21 lines", async () => {
  const itemCalls = [];
  const harness = await makeHarness({ itemCalls });
  harness.run("psbt-1\n" + "!\n".repeat(100000));
  assert.deepEqual(itemCalls, [21]);
});

test("(26c) with the preview off a failed paste rethrows without reaching the item runner", async () => {
  const itemCalls = [];
  const harness = await makeHarness({ preview: false, itemCalls });
  harness.run("!\n".repeat(100000));
  assert.deepEqual(itemCalls, []);
  assert.ok(harness.state.error);
  assert.notEqual(harness.fields["nonce-error"].textContent, "");
  assert.doesNotMatch(harness.fields["nonce-error"].textContent, /Paste at most 20 items/);
});

// Kimi K3 (round 26): the copy kept for the between-items comparison must
// come from an item whose records built. Item 1 holds S plus a signature
// whose pubkey makes record building fail (the mechanism of test (20));
// item 2 holds S only; item 3 holds T, same key and r as S with a different
// s (the reuse shape of test (13)). Before the fix item 1's copy of S won
// the dedup slot, item 2's healthy copy was dropped as a duplicate and
// item 1 contributed no records, so S was never compared with T.
test("(27) a healthy item's copy is kept over a records-failed item's copy", async () => {
  const harness = await makeHarness();
  const signature = (s, sighash) => ({ input: 0, pubkey, r: fill(0x31), s: fill(s), sighash: fill(sighash), valid: true });
  const junk = { input: 1, pubkey: Uint8Array.of(0x04, ...new Uint8Array(64).fill(0x11)), r: fill(0x21), s: fill(0x71), sighash: fill(0x72), valid: true };
  harness.state.values.set("psbt-one", { rValues: [signature(0x41, 0x51), junk], schnorrRecords: [], verdict: "clean" });
  harness.state.values.set("psbt-two", { rValues: [signature(0x41, 0x51)], schnorrRecords: [], verdict: "clean" });
  harness.state.values.set("psbt-three", { rValues: [signature(0x42, 0x52)], schnorrRecords: [], verdict: "clean" });
  const html = harness.run("psbt-one\npsbt-two\npsbt-three");
  assert.match(html, /data-nonce-across-finding="ecdsa"/);
  assert.equal(harness.app.hodlPsbtNonceVerdict, "reuse");
});

// Kimi K3 (round 27): a batch with unreadable lines or failed records must
// not leave a green history all-clear on screen beside the downgraded
// "incomplete" verdict.
test("(28) an unreadable line keeps the Taproot history all-clear off screen", async () => {
  const harness = await makeHarness();
  // Earlier Taproot history at a different R, seeded through the same
  // recording path the run under test uses.
  harness.state.values.set("psbt-a", { rValues: [], schnorrRecords: [taproot(0x99, 0x98)], verdict: "clean" });
  harness.state.values.set("psbt-b", { rValues: [], schnorrRecords: [taproot(0x98, 0x97)], verdict: "clean" });
  harness.run("psbt-a\npsbt-b");
  assert.equal(harness.app.hodlPsbtNonceHistory.length, 2, "fixture: the earlier Taproot history was recorded");
  harness.state.values.set("psbt-one", { rValues: [], schnorrRecords: [taproot(0x33, 0x44)], verdict: "clean" });
  harness.run("psbt-one\nbad-two");
  const history = harness.fields["psbt-nonce-history-result"].innerHTML;
  assert.doesNotMatch(history, /data-nonce-history-finding="taproot-clean"/);
  assert.equal(harness.app.hodlPsbtNonceHistoryVerdict, "incomplete");
});

test("(29) an unreadable line keeps the ECDSA history all-clear off screen", async () => {
  const harness = await makeHarness();
  const earlier = "2026-09-10T20:15:30.000Z";
  harness.app.__set.hodlPsbtNonceHistory([nonceHistoryRecord({
    checkedAt: earlier, pubkey, r: fill(0x33), sighash: fill(0x88), valid: true,
  })]);
  harness.state.values.set("psbt-one", { rValues: [ecdsa(0x70, 0x71)], schnorrRecords: [], verdict: "clean" });
  harness.run("psbt-one\nbad-two");
  const history = harness.fields["psbt-nonce-history-result"].innerHTML;
  assert.doesNotMatch(history, /class="psbt-ok"/);
  assert.equal(harness.app.hodlPsbtNonceHistoryVerdict, "incomplete");
});

test("(30) a fully readable batch keeps its history all-clear and clean verdict", async () => {
  const harness = await makeHarness();
  const earlier = "2026-09-10T20:15:30.000Z";
  harness.app.__set.hodlPsbtNonceHistory([nonceHistoryRecord({
    checkedAt: earlier, pubkey, r: fill(0x33), sighash: fill(0x88), valid: true,
  })]);
  harness.state.values.set("psbt-one", { rValues: [ecdsa(0x70, 0x71)], schnorrRecords: [], verdict: "clean" });
  harness.state.values.set("psbt-two", { rValues: [ecdsa(0x72, 0x73)], schnorrRecords: [], verdict: "clean" });
  harness.run("psbt-one\npsbt-two");
  const history = harness.fields["psbt-nonce-history-result"].innerHTML;
  assert.match(history, /class="psbt-ok"/);
  assert.equal(harness.app.hodlPsbtNonceHistoryVerdict, "clean");
});

// GLM review of 19ee0519 (round 28): a batch the comparators refuse to
// compare between items is as incomplete as one with an unreadable line,
// so the green history all-clear must not survive beside it either.
// GLM's suggested shape (20 items x 200 shared R values) leaves only 20
// candidates per value, which the comparators pair off without refusing,
// so the pile is concentrated instead: two items whose signatures all sit
// on one R, 9998 records in total. That stays under the 10000-record cap,
// so the history merge still succeeds and the refusal can only come from
// the comparators' candidate limit. Each item is itself a reuse finding
// (one R across thousands of its own signatures) — the realistic way one
// value gathers that many candidates; the item findings do not suppress
// the history all-clear, only the batch's incomplete flag does.
test("(31) a batch over the between-items candidate limit keeps the Taproot history all-clear off screen", async () => {
  const harness = await makeHarness();
  // Earlier Taproot history at a different R, seeded through the same
  // recording path the run under test uses.
  harness.state.values.set("psbt-a", { rValues: [], schnorrRecords: [taproot(0xe0, 0xdf)], verdict: "clean" });
  harness.state.values.set("psbt-b", { rValues: [], schnorrRecords: [taproot(0xe1, 0xde)], verdict: "clean" });
  harness.run("psbt-a\npsbt-b");
  assert.equal(harness.app.hodlPsbtNonceHistory.length, 2, "fixture: the earlier Taproot history was recorded");
  // Two items, 4999 records each, every record on the same R with its own
  // s so dedup keeps them all: 9998 candidates on one value.
  const pile = (item) => Array.from({ length: 4999 }, (_, i) => ({
    input: i, pubkey: fill(0x22), r: fill(0x42),
    s: Uint8Array.from([item + 1, i >> 8, i & 0xff, ...Array(29).fill(0x40)]),
    valid: false,
  }));
  harness.state.values.set("psbt-one", { rValues: [], schnorrRecords: pile(0), verdict: "reuse" });
  harness.state.values.set("psbt-two", { rValues: [], schnorrRecords: pile(1), verdict: "reuse" });
  const html = harness.run("psbt-one\npsbt-two");
  assert.match(html, /data-nonce-across-clean="incomplete"/);
  const history = harness.fields["psbt-nonce-history-result"].innerHTML;
  assert.doesNotMatch(history, /data-nonce-history-finding="taproot-clean"/);
  assert.equal(harness.app.hodlPsbtNonceHistoryVerdict, "incomplete");
});

test("(32) a render failure counts as unreadable and does not abort the batch", async () => {
  const harness = await makeHarness({ throwOnRender: "psbt-two" });
  const html = harness.run("psbt-one\npsbt-two\ntx-three");
  assert.deepEqual(harness.state.renders.map((render) => render.line), ["psbt-one", "psbt-two", "tx-three"]);
  assert.equal((html.match(/data-rendered=/g) || []).length, 2);
  assert.match(html, /data-nonce-item="1"/);
  assert.doesNotMatch(html, /data-nonce-item="2"/);
  // The failed item keeps its own error section, without the single-line
  // hint, which is only about parsing (CodeRabbit on #1741).
  assert.match(html, /data-nonce-item-error="2"/);
  assert.doesNotMatch(html, /data-nonce-item-hint/);
  assert.match(html, /data-nonce-item="3"/);
  assert.match(html, /data-nonce-across-count="1"/);
  assert.match(html, /data-nonce-across-clean="incomplete"/);
  assert.equal(harness.app.hodlPsbtNonceVerdict, "incomplete");
});

test("(33) the same Taproot-only item pasted twice has too few distinct signatures", async () => {
  const harness = await makeHarness();
  harness.state.values.set("psbt-one", { rValues: [], schnorrRecords: [taproot(0x33, 0x44)], verdict: "clean" });
  const html = harness.run("psbt-one\npsbt-one");
  assert.doesNotMatch(html, /data-nonce-across-finding=/);
  assert.match(html, /data-nonce-across-clean="too-few"/);
  assert.doesNotMatch(html, /data-nonce-across-clean="clean"/);
});

test("(34) the same loose ECDSA item pasted twice has too few distinct signatures", async () => {
  const harness = await makeHarness();
  harness.state.values.set("tx-one", {
    rValues: [{ ...ecdsa(0x31, 0x51), s: null }],
    schnorrRecords: [],
    verdict: "clean",
  });
  const html = harness.run("tx-one\ntx-one");
  assert.doesNotMatch(html, /data-nonce-across-finding=/);
  assert.match(html, /data-nonce-across-clean="too-few"/);
  assert.doesNotMatch(html, /data-nonce-across-clean="clean"/);
});

test("(35) two items with different Taproot signatures still get a clean across check", async () => {
  const harness = await makeHarness();
  harness.state.values.set("psbt-one", { rValues: [], schnorrRecords: [taproot(0x33, 0x44)], verdict: "clean" });
  harness.state.values.set("psbt-two", { rValues: [], schnorrRecords: [taproot(0x34, 0x45)], verdict: "clean" });
  const html = harness.run("psbt-one\npsbt-two");
  assert.doesNotMatch(html, /data-nonce-across-finding=/);
  assert.match(html, /data-nonce-across-clean="clean"/);
});
