import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { schnorr, secp256k1 } from "@noble/curves/secp256k1.js";
import { loadAppFunctions } from "./app-slice-harness.mjs";

const pubkey = Uint8Array.from(Buffer.from("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798", "hex"));
// Readable DER r/s with SIGHASH_ALL, deliberately without prevouts: these
// fixtures establish a possible repeat, not a verified signature/key leak.
const signature = (r) => Uint8Array.of(0x30, 6, 2, 1, r, 2, 1, 1, 1);
const recorded = [];
const seedWords = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
// A valid 15-word phrase spelled with the letters a to f alone: 64 of them,
// so it looks like a hex key without its spaces.
const hexLetterWords = "fee add decade beef fade beef feed dad decade decade fee fade face beef decade";
const app = await loadAppFunctions(["hodlRenderPsbt", "hodlRenderRawTx"], { stubs: {
  hodlNoncePreview: true,
  document: { getElementById: () => null },
  hodlSessionOwnership: () => new Map(),
  hodlRenderOutputHtml: () => "",
  hodlOwnershipWarning: () => "",
  hodlPublicInlineHtml: (text) => text,
  hodlPsbtReferenceVerdict: () => ({ state: "incomplete" }),
  hodlPrivForPub: () => null,
  hodlPrivFromPath: () => null,
  hodlPsbtMasterFingerprint: () => null,
  // Comparator fixtures, not verification fixtures: standard key-path
  // records carry a verified result. Unchecked coverage has its own
  // application harness; finalized script-path records stay unattributed.
  hodlPsbtTaprootVerification: (psbt) => {
    const xonly = Buffer.from(tapKey).toString("hex");
    return { complete: true, entries: psbt.inputs.flatMap((_, index) => [
      { index, kind: "key", xonly, leafHash: null, valid: true },
      { index, kind: "final-key", xonly, leafHash: null, valid: true },
    ]) };
  },
  hodlPsbtRecordNonceInspection: (kind, records, tag, verdict) => recorded.push({ kind, records, verdict }),
} });

function fixture(nonces) {
  const tx = {
    version: 2, locktime: 0, segwit: false,
    inputs: nonces.map((r, vout) => ({
      txid: new Uint8Array(32).fill(0x11), vout, sequence: 0xffffffff,
      scriptSig: Uint8Array.of(9, ...signature(r), 33, ...pubkey),
    })),
    outputs: [{ amount: 1000n, script: Uint8Array.of(0x51) }],
  };
  const psbt = {
    tx: { ...tx, inputs: tx.inputs.map((input) => ({ ...input, scriptSig: new Uint8Array() })) },
    inputs: nonces.map((r) => [{ type: 2, keydata: pubkey, val: signature(r) }]),
    outputs: [[]],
  };
  return { tx, psbt };
}

for (const kind of ["psbt", "transaction"]) test(`${kind} nonce report cannot contradict a repeated-r warning with a clean line`, () => {
  // Contract: same-key repeated r must warn and must never also say no r was
  // repeated; distinct readable r values may report no repeated r.
  const render = (nonces) => {
    const { tx, psbt } = fixture(nonces);
    return kind === "psbt" ? app.hodlRenderPsbt(psbt, undefined, undefined, "nonce") : app.hodlRenderRawTx(tx, undefined, undefined, "nonce");
  };
  const distinct = render([1, 2]);
  assert.match(distinct, /No repeated ECDSA nonce/);
  const repeated = render([1, 1]);
  assert.equal(recorded.at(-1).verdict, "possible");
  // This safety-critical substring pins the absence of a false assurance,
  // without asserting styles, markup, or the full user-facing sentence.
  assert.doesNotMatch(repeated, /No repeated ECDSA nonce/);
});

test("both inspectors clear prior output and report collision-budget refusal without recording a verdict", async () => {
  // Coverage of the existing error contract: real renderers/comparator with
  // only input acquisition and unrelated UI/session services substituted.
  const fields = new Map();
  const element = (id) => {
    if (!fields.has(id)) fields.set(id, { value: "", innerHTML: "" });
    return fields.get(id);
  };
  const errors = [], events = [];
  let kind = "psbt";
  const { tx, psbt } = fixture(Array(257).fill(1));
  const handlers = await loadAppFunctions(["hodlRunPsbt", "hodlRunNonce"], { stubs: {
    hodlNoncePreview: true,
    document: { getElementById: element },
    hodlSetPsbtError: (error) => errors.push(error),
    hodlSetNonceError: (error) => errors.push(error),
    hodlPsbtResetNonceInspection: () => {},
    hodlPaintPsbtSession: () => {},
    hodlLoadPsbtKey: () => {},
    hodlStationPassphraseBytes: () => null,
    hodlClearStationPassphrase: () => {},
    hodlPsbtBytes: () => new Uint8Array(),
    isPsbtMagic: () => kind === "psbt",
    hodlParsePsbt: () => psbt,
    parseRawTx: () => tx,
    // Stubbed so the loader does not pull tx.js's whole import line (which
    // also declares isPsbtMagic) in for the RBF check's serializeTx call.
    serializeTx: () => new Uint8Array(),
    hodlRenderPsbt: app.hodlRenderPsbt,
    hodlRenderRawTx: app.hodlRenderRawTx,
    hodlJournalLog: (event) => events.push(event),
  } });
  for (kind of ["psbt", "transaction"]) for (const station of ["psbt", "nonce"]) {
    element(`${station}-out`).innerHTML = "prior result";
    const recordsBefore = recorded.length;
    handlers[station === "psbt" ? "hodlRunPsbt" : "hodlRunNonce"]();
    assert.equal(element(`${station}-out`).innerHTML, "");
    assert.match(errors.at(-1).raw, /nonce comparison limit/i);
    assert.equal(events.at(-1), "inspect-error");
    assert.equal(recorded.length, recordsBefore);
  }
});

test("a language switch paints both inspectors' last runs again, with the inputs those runs read", async () => {
  // The inspector output is built from filled-in strings no catalog key
  // matches, so the static sweep cannot carry it across a switch; the last
  // run is painted again. It must be the same analysis: the run's network
  // and Jade transcript, not whatever the page holds now, and no second
  // nonce-history record. A session change drops the stored runs, so a
  // switch can never re-read a PSBT under another key.
  const outputs = { "psbt-out": { innerHTML: "inspect result" }, "nonce-out": { innerHTML: "nonce result" } };
  const calls = [];
  const refresh = await loadAppFunctions(["hodlRefreshPsbtLocale", "hodlPsbtWipeMem"], { settable: ["hodlPsbtLast", "hodlNonceLast"], stubs: {
    document: { getElementById: (id) => outputs[id] ?? null },
    hodlPaintPsbtSession: () => {},
    hodlPaintPsbtKeyNotes: () => {},
    hodlSetPsbtError: () => {},
    hodlSetNonceError: () => {},
    hodlPsbtSyncNonceHistoryControls: () => {},
    hodlPsbtResetNonceInspection: () => {},
    hodlRenderPsbt: (...args) => (calls.push(["psbt", ...args]), "repainted psbt " + args[3]),
    hodlRenderRawTx: (...args) => (calls.push(["transaction", ...args]), "repainted transaction " + args[3]),
  } });
  const psbt = { psbt: true }, tx = { tx: true }, tag = new Uint8Array([1]);
  refresh.__set.hodlPsbtLast({ kind: "psbt", parsed: psbt, sourceTag: tag, checkedAt: "t1", network: "testnet" });
  refresh.__set.hodlNonceLast({ kind: "transaction", parsed: tx, sourceTag: tag, checkedAt: "t2", network: "signet", transcript: "" });
  refresh.hodlRefreshPsbtLocale();
  assert.equal(outputs["psbt-out"].innerHTML, "repainted psbt inspect");
  assert.equal(outputs["nonce-out"].innerHTML, "repainted transaction nonce");
  assert.deepEqual(calls, [
    ["psbt", psbt, tag, "t1", "inspect", { network: "testnet", transcript: undefined, record: false }],
    ["transaction", tx, tag, "t2", "nonce", { network: "signet", transcript: "", record: false }],
  ]);

  refresh.hodlPsbtWipeMem();
  outputs["psbt-out"].innerHTML = outputs["nonce-out"].innerHTML = "kept";
  refresh.hodlRefreshPsbtLocale();
  assert.equal(calls.length, 2, "a wiped session leaves nothing to paint again");
  assert.equal(outputs["psbt-out"].innerHTML, "kept");
});

test("every line the inspectors write goes through the translator", async () => {
  // A marking translator stands in for a page language: what is left outside
  // its marks once the markup is stripped is English no language reaches.
  // Data stays as it is: hex (txids, r values, sequence), amounts, the BTC
  // unit, and the "script …" form an address takes for a bare script.
  const mark = (key, vars) => "⟦" + key.replace(/\{(\w+)\}/g, (whole, name) => (vars?.[name] == null ? whole : String(vars[name]))) + "⟧";
  const pseudo = await loadAppFunctions(["hodlRenderPsbt", "hodlRenderRawTx"], { stubs: {
    hodlNoncePreview: true,
    document: { getElementById: () => null },
    hodlT: mark,
    hodlTText: mark,
    hodlTAttr: mark,
    hodlSessionOwnership: () => new Map(),
    hodlPublicInlineHtml: (text) => text,
    hodlPsbtReferenceVerdict: () => ({ state: "complete" }),
    hodlPrivForPub: () => null,
    hodlPrivFromPath: () => null,
    hodlPsbtMasterFingerprint: () => null,
    hodlPsbtRecordNonceInspection: () => {},
  } });
  const english = (html) => html.replace(/<[^>]*>/g, " ").replace(/⟦[^⟧]*⟧/g, " ").split(/[\s·:()#,]+/)
    .filter((word) => /[A-Za-z]/.test(word) && !/^(?:BTC|script|0x[0-9a-f]+|[0-9a-f]+)$/.test(word));
  for (const nonces of [[1, 2], [1, 1], [1]]) {
    const { tx, psbt } = fixture(nonces);
    for (const view of ["inspect", "nonce", "all"]) {
      assert.deepEqual(english(pseudo.hodlRenderPsbt(psbt, undefined, undefined, view)), [], `PSBT ${view} view, r values ${nonces}`);
      assert.deepEqual(english(pseudo.hodlRenderRawTx(tx, undefined, undefined, view)), [], `transaction ${view} view, r values ${nonces}`);
    }
  }
});

// "Show more" in the Inspector (the owner, 2026-10-22).
test("a raw transaction in the Inspector shows 2,000 inputs, then a Show-more button naming the rest", () => {
  const tx = {
    version: 2, locktime: 0, segwit: false,
    inputs: Array.from({ length: 2100 }, (_, vout) => ({ txid: new Uint8Array(32).fill(0x11), vout, scriptSig: new Uint8Array(), sequence: 0xffffffff })),
    outputs: [{ amount: 1000n, script: Uint8Array.of(0x51) }],
  };
  const limits = { inputs: 2000, outputs: 2000, step: 2000, format: (n) => n.toLocaleString("en-US") };
  const html = app.hodlRenderRawTx(tx, undefined, undefined, "inspect", { network: "mainnet", limits });
  assert.equal((html.match(/<strong>Input \d+<\/strong>/g) || []).length, 2000);
  assert.ok(html.includes("100 more inputs not shown, still included in this transaction."));
  assert.match(html, /<button[^>]*data-psbt-more='inputs'[^>]*>Show 100 more inputs<\/button>/);
  const all = app.hodlRenderRawTx(tx, undefined, undefined, "inspect", { network: "mainnet", limits: { ...limits, inputs: 4000 } });
  assert.equal((all.match(/<strong>Input \d+<\/strong>/g) || []).length, 2100);
  assert.doesNotMatch(all, /data-psbt-more/);
});

test("a Show-more click grows that list by one step, paints the last run again and moves focus to the next button", async () => {
  const renders = [];
  let focused = null, html = "";
  const next = { focus: () => { focused = "next"; } };
  const output = {
    set innerHTML(value) { html = value; },
    get innerHTML() { return html; },
    querySelector: (selector) => (selector === "[data-psbt-more='inputs']" && html.includes("more") ? next : null),
    hasAttribute: () => false,
    setAttribute: () => {},
    focus: () => { focused = "output"; },
  };
  const last = { kind: "psbt", parsed: { psbt: true }, sourceTag: new Uint8Array(1), checkedAt: "t1", network: "testnet", limits: { inputs: 2000, outputs: 2000, step: 2000 } };
  const ui = await loadAppFunctions(["hodlPsbtShowMore"], { stubs: {
    document: { getElementById: (id) => (id === "psbt-out" ? output : null) },
    hodlPsbtLast: last,
    hodlRenderPsbt: (...args) => { renders.push(args); return renders.length === 1 ? "…and 1 more" : "done"; },
    hodlRenderRawTx: () => { throw new Error("not a transaction"); },
  } });
  const click = (kind) => ui.hodlPsbtShowMore({ target: { closest: () => ({ dataset: { psbtMore: kind } }) } });
  click("inputs");
  assert.deepEqual(renders[0].slice(2, 4), ["t1", "inspect"]);
  assert.deepEqual({ ...renders[0][4].limits }, { inputs: 4000, outputs: 2000, step: 2000 }, "inputs grew by one step; outputs did not");
  assert.equal(renders[0][4].network, "testnet");
  assert.equal(focused, "next", "focus moves to the list's next button");
  click("inputs");
  assert.equal(renders[1][4].limits.inputs, 6000);
  assert.equal(focused, "output", "with the list complete, focus moves to the output");
  ui.hodlPsbtShowMore({ target: { closest: () => null } });
  assert.equal(renders.length, 2, "a click elsewhere in the output paints nothing");
});

test("appending raw-transaction inputs gives exactly the page a full render of the grown window gives", () => {
  const tx = {
    version: 2, locktime: 0, segwit: false,
    inputs: Array.from({ length: 4100 }, (_, vout) => ({ txid: new Uint8Array(32).fill(0x11), vout, scriptSig: new Uint8Array(), sequence: 0xffffffff })),
    outputs: [{ amount: 1000n, script: Uint8Array.of(0x51) }],
  };
  const limits = { inputs: 4000, outputs: 2000, step: 2000, format: (n) => n.toLocaleString("en-US") };
  const opts = (extra) => ({ network: "mainnet", limits: { ...limits, inputs: 2000 }, ...extra });
  const page = app.hodlRenderRawTx(tx, undefined, undefined, "inspect", opts());
  const before = app.hodlRenderRawTx(tx, undefined, undefined, "inspect", opts({ only: { kind: "inputs", from: 2000 } }));
  const part = app.hodlRenderRawTx(tx, undefined, undefined, "inspect", { network: "mainnet", limits, only: { kind: "inputs", from: 2000 } });
  const open = "<div data-psbt-tail='inputs'>", old = open + before.tail + "</div>";
  assert.equal(page.split(old).length, 2);
  assert.equal((part.chunk.match(/<strong>Input \d+<\/strong>/g) || []).length, 2000);
  assert.equal(page.replace(old, part.chunk + open + part.tail + "</div>"), app.hodlRenderRawTx(tx, undefined, undefined, "inspect", { network: "mainnet", limits }));
});

test("a Show-more click inserts only the new block above the list's tail, or repaints when the render declines", async () => {
  let html = "full page", focused = null;
  const inserted = [], renders = [];
  const tail = { innerHTML: "old tail", insertAdjacentHTML: (where, text) => inserted.push([where, text]) };
  const output = {
    set innerHTML(value) { html = value; },
    get innerHTML() { return html; },
    querySelector: (selector) => (selector === "[data-psbt-tail='inputs']" ? tail : selector === "[data-psbt-more='inputs']" ? { focus: () => { focused = "next"; } } : null),
    hasAttribute: () => true,
    setAttribute: () => {},
    focus: () => { focused = "output"; },
  };
  let decline = false;
  const ui = await loadAppFunctions(["hodlPsbtShowMore"], { stubs: {
    document: { getElementById: (id) => (id === "psbt-out" ? output : null) },
    hodlPsbtLast: { kind: "psbt", parsed: {}, sourceTag: new Uint8Array(1), checkedAt: "t1", network: "mainnet", limits: { inputs: 2000, outputs: 2000, step: 2000 } },
    hodlRenderPsbt: (...args) => { renders.push(args[4]); return args[4].only ? (decline ? null : { chunk: "<new block>", tail: "<new tail>" }) : "repainted"; },
    hodlRenderRawTx: () => { throw new Error("not a transaction"); },
  } });
  const click = () => ui.hodlPsbtShowMore({ target: { closest: () => ({ dataset: { psbtMore: "inputs" } }) } });
  click();
  assert.deepEqual(renders[0].only, { kind: "inputs", from: 2000 }, "only the block past the 2,000 already shown");
  assert.equal(renders[0].limits.inputs, 4000);
  assert.deepEqual(inserted, [["beforebegin", "<new block>"]], "inserted above the tail");
  assert.equal(tail.innerHTML, "<new tail>");
  assert.equal(html, "full page", "the rest of the page is untouched");
  assert.equal(focused, "next");
  decline = true;
  click();
  assert.deepEqual(renders[1].only, { kind: "inputs", from: 4000 });
  assert.equal(renders[2].only, undefined, "a declined block repaints the whole run");
  assert.equal(html, "repainted");
});

// --- BIP340 (Taproot/Schnorr) nonce reuse ----------------------------------
// Genuine BIP340 signatures built with @noble/curves. The nonce is fixed to a
// chosen k so two different messages are signed with the same R — the key
// leak the inspector must catch (s1 - s2 = (e1 - e2)*d reveals the key).
const curveN = secp256k1.Point.CURVE().n;
const bytesToNum = (bytes) => BigInt("0x" + Buffer.from(bytes).toString("hex"));
const numToBytes = (value) => Uint8Array.from(Buffer.from(value.toString(16).padStart(64, "0"), "hex"));
const signWithNonce = (message, secret, k) => {
  // BIP340 with a fixed nonce: R = k*G, e is the tagged challenge hash,
  // s = k + e*d mod n. The key and the nonce are negated when P or R has an
  // odd y; trying both parities and keeping the signature that verifies
  // avoids depending on point decoding.
  const px = schnorr.getPublicKey(numToBytes(secret));
  const rx = schnorr.getPublicKey(numToBytes(k));
  const e = bytesToNum(schnorr.utils.taggedHash("BIP0340/challenge", rx, px, message)) % curveN;
  for (const d of [secret, curveN - secret]) {
    for (const kEven of [k, curveN - k]) {
      const sig = Uint8Array.from([...rx, ...numToBytes((kEven + e * d) % curveN)]);
      if (schnorr.verify(sig, message, px)) return sig;
    }
  }
  throw new Error("no parity combination produced a valid signature");
};
const tapSecret = bytesToNum(new Uint8Array(32).fill(0x42));
const tapKey = schnorr.getPublicKey(numToBytes(tapSecret)); // x-only output key Q
const tapMsgA = new Uint8Array(32).fill(0x01);
const tapMsgB = new Uint8Array(32).fill(0x02);
const tapSigA = signWithNonce(tapMsgA, tapSecret, bytesToNum(new Uint8Array(32).fill(0xaa)));
const tapSigB = signWithNonce(tapMsgB, tapSecret, bytesToNum(new Uint8Array(32).fill(0xaa))); // same k as A: same R
const tapSigC = signWithNonce(tapMsgA, tapSecret, bytesToNum(new Uint8Array(32).fill(0xbb))); // different k: different R
const p2trScript = Uint8Array.from([0x51, 0x20, ...tapKey]); // OP_1 PUSH32 <Q>
const witnessUtxoEntry = () => {
  // PSBT_IN_WITNESS_UTXO: the previous output, amount then script (BIP-174).
  const val = new Uint8Array(8 + 1 + p2trScript.length);
  new DataView(val.buffer).setBigUint64(0, 1000n, true);
  val[8] = p2trScript.length;
  val.set(p2trScript, 9);
  return { type: 1, keydata: new Uint8Array(), val };
};
const tapKeySigEntry = (val) => ({ type: 19, keydata: new Uint8Array(), val });
const witnessStack = (items) => Uint8Array.from([items.length, ...items.flatMap((item) => [item.length, ...item])]);
const tapPsbt = (inputEntries) => ({
  tx: {
    version: 2, locktime: 0, segwit: false,
    inputs: inputEntries.map((_, vout) => ({ txid: new Uint8Array(32).fill(0x11), vout, sequence: 0xffffffff, scriptSig: new Uint8Array() })),
    outputs: [{ amount: 1000n, script: Uint8Array.of(0x51) }],
  },
  inputs: inputEntries,
  outputs: [[]],
});

test("two key-path signatures sharing R under one key are a key leak: warning, summary problem, reuse verdict", () => {
  // The fixtures are genuine: both signatures verify, and the forced shared
  // nonce makes them share R while signing different messages.
  assert.ok(schnorr.verify(tapSigA, tapMsgA, tapKey) && schnorr.verify(tapSigB, tapMsgB, tapKey), "fixtures are genuine BIP340 signatures");
  assert.deepEqual(tapSigA.slice(0, 32), tapSigB.slice(0, 32), "forced nonce reuse: both signatures share R");
  const psbt = tapPsbt([
    [witnessUtxoEntry(), tapKeySigEntry(tapSigA)],
    [witnessUtxoEntry(), tapKeySigEntry(tapSigB)],
  ]);
  const html = app.hodlRenderPsbt(psbt, undefined, undefined, "all");
  assert.match(html, /Reused Schnorr nonce detected for the same key/);
  assert.match(html, /Two Taproot signatures reuse a nonce under the same key/);
  assert.doesNotMatch(html, /No repeated BIP340 nonces/, "a reuse warning must never come with a clean line");
  assert.equal(recorded.at(-1).verdict, "reuse");
});

test("two key-path signatures with different R are a clean result", () => {
  assert.notDeepEqual(tapSigA.slice(0, 32), tapSigC.slice(0, 32));
  const psbt = tapPsbt([
    [witnessUtxoEntry(), tapKeySigEntry(tapSigA)],
    [witnessUtxoEntry(), tapKeySigEntry(tapSigC)],
  ]);
  const html = app.hodlRenderPsbt(psbt, undefined, undefined, "all");
  assert.match(html, /No repeated BIP340 nonces were found among them/);
  assert.doesNotMatch(html, /Reused Schnorr nonce/);
  assert.equal(recorded.at(-1).verdict, "clean");
});

test("a key-path signature whose previous output is not in the file is incomplete, never clean", () => {
  const psbt = tapPsbt([
    [witnessUtxoEntry(), tapKeySigEntry(tapSigA)],
    [tapKeySigEntry(tapSigC)], // no witness UTXO: the key Q is missing (C's own R, so only the key is in question)
  ]);
  const html = app.hodlRenderPsbt(psbt, undefined, undefined, "all");
  assert.match(html, /Some could not be checked for a repeated nonce/);
  assert.doesNotMatch(html, /No repeated BIP340 nonces/);
  assert.equal(recorded.at(-1).verdict, "incomplete");
});

test("key path and script path signatures on one input under one key with one R are reuse", () => {
  const leafHash = new Uint8Array(32).fill(0x77);
  const psbt = tapPsbt([
    [witnessUtxoEntry(), tapKeySigEntry(tapSigA), { type: 20, keydata: Uint8Array.from([...tapKey, ...leafHash]), val: tapSigB }],
  ]);
  const html = app.hodlRenderPsbt(psbt, undefined, undefined, "all");
  assert.match(html, /Reused Schnorr nonce detected for the same key/);
  assert.equal(recorded.at(-1).verdict, "reuse");
});

test("a finalized P2TR key-path input joins the nonce comparison", () => {
  const psbt = tapPsbt([
    [witnessUtxoEntry(), { type: 8, keydata: new Uint8Array(), val: witnessStack([tapSigA]) }],
    [witnessUtxoEntry(), tapKeySigEntry(tapSigB)],
  ]);
  const html = app.hodlRenderPsbt(psbt, undefined, undefined, "all");
  assert.match(html, /Reused Schnorr nonce detected for the same key/);
  assert.equal(recorded.at(-1).verdict, "reuse");
});

test("a crafted PSBT with 20,000 same-R Taproot signatures is refused by the comparison cap", () => {
  const entries = [witnessUtxoEntry()];
  for (let count = 0; count < 20000; count++) entries.push(tapKeySigEntry(tapSigA));
  const before = recorded.length;
  assert.throws(() => app.hodlRenderPsbt(tapPsbt([entries]), undefined, undefined, "all"), /Nonce comparison limit exceeded/);
  assert.equal(recorded.length, before, "a refused inspection records no verdict");
});

test("the analysis summary row reports Schnorr reuse as a problem, ECDSA reuse text first", async () => {
  const { hodlPsbtNonceCheck } = await loadAppFunctions(["hodlPsbtNonceCheck"]);
  const sameKey = Object.assign([{}, {}], { sameKey: true });
  const schnorrOnly = hodlPsbtNonceCheck([], [], false, [sameKey]);
  assert.equal(schnorrOnly.state, "problem");
  assert.match(schnorrOnly.detail, /Two Taproot signatures reuse a nonce under the same key/);
  const crossKey = hodlPsbtNonceCheck([], [], false, [[{}, {}]]);
  assert.equal(crossKey.state, "problem");
  assert.match(crossKey.detail, /Two Taproot signatures share a nonce under different keys/, "a pair not marked same-key is cross-key");
  const both = hodlPsbtNonceCheck([{}], [], false, [sameKey]);
  assert.equal(both.state, "problem");
  assert.match(both.detail, /repeated ECDSA nonce/, "ECDSA reuse text wins when both exist");
  assert.equal(hodlPsbtNonceCheck([], [], false, []).state, "complete", "no Schnorr records, no change");
  // #1721's keysKnown distinction and cross-scheme finding are preview-gated
  // in app.js; the same cases run with the flag on.
  const preview = await loadAppFunctions(["hodlPsbtNonceCheck"], { stubs: { hodlNoncePreview: true } });
  const knownCrossKey = preview.hodlPsbtNonceCheck([], [], false, [Object.assign([{}, {}], { keysKnown: true })]);
  assert.equal(knownCrossKey.state, "problem");
  assert.match(knownCrossKey.detail, /Two Taproot signatures share a nonce under different keys/, "a pair with both keys known and not the same is cross-key");
  const unknownKey = preview.hodlPsbtNonceCheck([], [], false, [[{}, {}]]);
  assert.equal(unknownKey.state, "problem");
  assert.match(unknownKey.detail, /at least one signer is unknown/, "a pair without both keys never claims the keys differ");
  const crossScheme = preview.hodlPsbtNonceCheck([], [], false, [], 2, 2, "", "", [{ ecdsaInput: 0, taprootInput: 1 }]);
  assert.equal(crossScheme.state, "problem", "a Taproot R equal to an ECDSA r is never a complete result");
});

test("hodlSchnorrReuseHtml names every kind of Taproot reuse present in the file", async () => {
  // One file can hold more than one kind of pair: a same-key pair must not
  // hide an unknown-signer or different-key pair that shares an R elsewhere.
  // The unknown/different split is #1721's preview-gated behaviour in app.js.
  const { hodlSchnorrReuseHtml } = await loadAppFunctions(["hodlSchnorrReuseHtml"], { stubs: { hodlNoncePreview: true } });
  const pair = (props) => Object.assign([{ input: 0, verified: true }, { input: 1, verified: true }], props);
  const same = pair({ sameKey: true, keysKnown: true });
  const unknown = pair({});
  const different = pair({ keysKnown: true });
  const paragraphs = (html) => html.match(/<p class='psbt-bad'/g) || [];
  const mixed = hodlSchnorrReuseHtml([same, unknown]);
  assert.match(mixed, /data-nonce-finding='taproot-same' data-nonce-verified='both'/);
  assert.match(mixed, /data-nonce-finding='taproot-unknown'/);
  assert.equal(paragraphs(mixed).length, 2, "one paragraph per kind present");
  const all = hodlSchnorrReuseHtml([same, unknown, different]);
  assert.equal(paragraphs(all).length, 3, "one paragraph per kind present");
  assert.ok(all.indexOf("taproot-same") < all.indexOf("taproot-unknown") && all.indexOf("taproot-unknown") < all.indexOf("taproot-different"), "same, then unknown, then different");
  for (const [pairs, finding] of [[same, "taproot-same"], [unknown, "taproot-unknown"], [different, "taproot-different"]]) {
    const html = hodlSchnorrReuseHtml([pairs]);
    assert.equal(paragraphs(html).length, 1, "a single-kind input still gives exactly one paragraph");
    assert.match(html, new RegExp("data-nonce-finding='" + finding + "'"));
  }
});

test("the same Taproot signature copied onto two inputs is not reported as a key leak", () => {
  const psbt = tapPsbt([
    [witnessUtxoEntry(), tapKeySigEntry(tapSigA)],
    [witnessUtxoEntry(), tapKeySigEntry(tapSigA)],
  ]);
  const html = app.hodlRenderPsbt(psbt, undefined, undefined, "all");
  assert.doesNotMatch(html, /Reused Schnorr nonce/);
  assert.match(html, /No repeated BIP340 nonces were found among them/);
  assert.notEqual(recorded.at(-1).verdict, "reuse");
});

// DeepSeek's red-team of #1051 (c6ad892). F1 (mixed families) is tested in
// psbt-codeseparator.test.mjs, whose control PSBT has two checked ECDSA
// signatures.

test("a single Taproot signature is not read as clean (F5)", () => {
  const html = app.hodlRenderPsbt(tapPsbt([[witnessUtxoEntry(), tapKeySigEntry(tapSigA)]]), undefined, undefined, "all");
  assert.match(html, /Only one Taproot signature is present, so nonce reuse cannot be judged from this file alone/);
  assert.doesNotMatch(html, /No repeated BIP340 nonces/);
  assert.equal(recorded.at(-1).verdict, "incomplete");
});

test("a final witness beside a 0x13 is compared too, and an identical copy counts once (F2)", () => {
  // Input 0 keeps a 0x13 (C) beside a different final witness (A); A and
  // input 1's B share R under one key.
  const hidden = app.hodlRenderPsbt(tapPsbt([
    [witnessUtxoEntry(), tapKeySigEntry(tapSigC), { type: 8, keydata: new Uint8Array(), val: witnessStack([tapSigA]) }],
    [witnessUtxoEntry(), tapKeySigEntry(tapSigB)],
  ]), undefined, undefined, "all");
  assert.match(hidden, /Reused Schnorr nonce detected for the same key/);
  assert.equal(recorded.at(-1).verdict, "reuse");
  // The same signature in the 0x13 and the final witness is one signature.
  const copied = app.hodlRenderPsbt(tapPsbt([
    [witnessUtxoEntry(), tapKeySigEntry(tapSigA), { type: 8, keydata: new Uint8Array(), val: witnessStack([tapSigA]) }],
    [witnessUtxoEntry(), tapKeySigEntry(tapSigC)],
  ]), undefined, undefined, "all");
  assert.match(copied, /This PSBT also contains 2 Taproot \/ Schnorr signature\(s\)/);
  assert.match(copied, /No repeated BIP340 nonces were found among them/);
  assert.equal(recorded.at(-1).verdict, "clean");
});

test("the completed nonce line names the signatures that were compared (F4)", async () => {
  const { hodlPsbtNonceCheck } = await loadAppFunctions(["hodlPsbtNonceCheck"]);
  assert.match(hodlPsbtNonceCheck([], [], false, [], 0, 2).detail, /^All Taproot signatures in this PSBT/);
  assert.match(hodlPsbtNonceCheck([], [], false, [], 2, 2).detail, /^All ECDSA and Taproot signatures in this PSBT/);
  assert.match(hodlPsbtNonceCheck([], [], false, [], 2, 0).detail, /^All ECDSA signatures in this PSBT/);
  assert.match(hodlPsbtNonceCheck([], [], false).detail, /^All ECDSA signatures in this PSBT/, "callers without counts keep the ECDSA line");
});

// --- finalized script path, raw transactions (#1051 round 3) ---------------
const leafKey = new Uint8Array(32).fill(0x44);
const pkLeaf = Uint8Array.of(0x20, ...leafKey, 0xac);
const controlBlock = Uint8Array.of(0xc0, ...new Uint8Array(32).fill(0x55));
const rawSig = (r, s) => Uint8Array.of(...new Uint8Array(32).fill(r), ...new Uint8Array(32).fill(s));
const finalScriptPath = (sig) => ({ type: 8, keydata: new Uint8Array(), val: witnessStack([sig, pkLeaf, controlBlock]) });

test("finalized script-path signatures join the comparison: a shared R under the leaf key is reuse", () => {
  const reuse = app.hodlRenderPsbt(tapPsbt([[witnessUtxoEntry(), finalScriptPath(rawSig(0xa1, 0x01))], [witnessUtxoEntry(), finalScriptPath(rawSig(0xa1, 0x02))]]), undefined, undefined, "all");
  assert.match(reuse, /Reused Schnorr nonce detected for the same key/);
  assert.equal(recorded.at(-1).verdict, "reuse");
  const distinct = app.hodlRenderPsbt(tapPsbt([[witnessUtxoEntry(), finalScriptPath(rawSig(0xa1, 0x01))], [witnessUtxoEntry(), finalScriptPath(rawSig(0xb2, 0x02))]]), undefined, undefined, "all");
  assert.doesNotMatch(distinct, /No repeated BIP340 nonces were found among them/);
  assert.equal(recorded.at(-1).verdict, "incomplete", "unchecked finalized script-path coverage is not clean");
});

test("a finalized Taproot spend the check cannot read is an unchecked Taproot input, not an ECDSA one", () => {
  const unknownLeaf = { type: 8, keydata: new Uint8Array(), val: witnessStack([rawSig(0xa1, 0x01), Uint8Array.of(0x51), controlBlock]) };
  const html = app.hodlRenderPsbt(tapPsbt([[witnessUtxoEntry(), unknownLeaf], [witnessUtxoEntry(), tapKeySigEntry(tapSigA)], [witnessUtxoEntry(), tapKeySigEntry(tapSigC)]]), undefined, undefined, "all");
  assert.match(html, /Some finalized Taproot inputs could not be read/);
  assert.doesNotMatch(html, /Some ECDSA signatures could not be inspected/);
  assert.doesNotMatch(html, /No repeated BIP340 nonces/);
  assert.equal(recorded.at(-1).verdict, "incomplete");
});

test("a Taproot signature starting 0x30 is not mistaken for an uninspected ECDSA signature", () => {
  // hodlFinalSigs' DER test is a first byte of 0x30 and a length up to 73,
  // which a 64-byte Schnorr signature passes one time in 256.
  const keyPath = (sig) => ({ type: 8, keydata: new Uint8Array(), val: witnessStack([sig]) });
  const html = app.hodlRenderPsbt(tapPsbt([[witnessUtxoEntry(), keyPath(rawSig(0x30, 0x01))], [witnessUtxoEntry(), keyPath(rawSig(0x31, 0x02))]]), undefined, undefined, "all");
  assert.doesNotMatch(html, /Some ECDSA signatures could not be inspected/);
  assert.equal(recorded.at(-1).verdict, "clean");
});

test("a 0x13 or 0x14 field with malformed keydata counts as incomplete, never dropped (Kimi K3's review)", () => {
  const html = app.hodlRenderPsbt(tapPsbt([
    [witnessUtxoEntry(), tapKeySigEntry(tapSigA), { type: 19, keydata: Uint8Array.of(0xaa), val: tapSigB }],
    [witnessUtxoEntry(), tapKeySigEntry(tapSigC)],
  ]), undefined, undefined, "all");
  assert.doesNotMatch(html, /No repeated BIP340 nonces/);
  assert.equal(recorded.at(-1).verdict, "incomplete");
  app.hodlRenderPsbt(tapPsbt([[witnessUtxoEntry(), tapKeySigEntry(tapSigA), { type: 20, keydata: new Uint8Array(31), val: tapSigB }], [witnessUtxoEntry(), tapKeySigEntry(tapSigC)]]), undefined, undefined, "all");
  assert.equal(recorded.at(-1).verdict, "incomplete", "a 0x14 whose keydata is not key + leaf hash");
});

const rawTx = (witnesses, legacy = []) => ({
  version: 2, locktime: 0, segwit: true,
  inputs: [
    ...legacy.map((r, vout) => ({ txid: new Uint8Array(32).fill(0x11), vout, sequence: 0xffffffff, scriptSig: Uint8Array.of(9, ...signature(r), 33, ...pubkey), witness: [] })),
    ...witnesses.map((witness, k) => ({ txid: new Uint8Array(32).fill(0x22), vout: k, sequence: 0xffffffff, scriptSig: new Uint8Array(), witness })),
  ],
  outputs: [{ amount: 1000n, script: Uint8Array.of(0x51) }],
});
// Minimal DER encoding of a 64-byte r||s pair, so a legacy input can carry
// an ECDSA signature whose r equals a Taproot R (cross-scheme fixture).
const derEncode = (compact) => {
  const integer = (bytes) => {
    let start = 0;
    while (start < bytes.length - 1 && bytes[start] === 0 && bytes[start + 1] < 0x80) start++;
    let raw = bytes.slice(start);
    if (raw[0] >= 0x80) raw = Uint8Array.of(0, ...raw);
    return Uint8Array.of(0x02, raw.length, ...raw);
  };
  const body = Uint8Array.of(...integer(compact.slice(0, 32)), ...integer(compact.slice(32)));
  return Uint8Array.of(0x30, body.length, ...body);
};

test("raw transaction: one-item 64-byte witnesses sharing R are unchecked, not reuse", async () => {
  assert.deepEqual(tapSigA.slice(0, 32), tapSigB.slice(0, 32), "fixture: equal first 32 bytes");
  const collected = [];
  const html = app.hodlRenderRawTx(rawTx([[tapSigA], [tapSigB]]), undefined, undefined, "nonce", { collect: (payload) => collected.push(payload) });
  assert.doesNotMatch(html, /data-nonce-finding=/);
  assert.equal(collected.length, 1);
  assert.deepEqual(collected[0].schnorrRecords, []);
  assert.equal(collected[0].taprootUnread, 2);
  assert.equal(collected[0].verdict, "incomplete");

  const release = await loadAppFunctions(["hodlRenderRawTx"], { stubs: {
    hodlNoncePreview: false,
    document: { getElementById: () => null },
    hodlSessionOwnership: () => new Map(),
    hodlRenderOutputHtml: () => "",
    hodlOwnershipWarning: () => "",
    hodlPublicInlineHtml: (text) => text,
    hodlPsbtReferenceVerdict: () => ({ state: "incomplete" }),
    hodlPrivForPub: () => null,
    hodlPrivFromPath: () => null,
    hodlPsbtMasterFingerprint: () => null,
    hodlPsbtRecordNonceInspection: () => {},
  } });
  const releaseCollected = [];
  const releaseHtml = release.hodlRenderRawTx(rawTx([[tapSigA], [tapSigB]]), undefined, undefined, "nonce", { collect: (payload) => releaseCollected.push(payload) });
  assert.doesNotMatch(releaseHtml, /data-nonce-finding=/);
  assert.equal(releaseCollected.length, 1);
  assert.deepEqual(releaseCollected[0].schnorrRecords, []);
  assert.equal(releaseCollected[0].taprootUnread, 2);
  assert.equal(releaseCollected[0].verdict, "incomplete", "rock's release behaviour is unchanged");
});

test("raw transaction: one-item 64-byte witnesses with different R are unchecked, not clean", () => {
  const html = app.hodlRenderRawTx(rawTx([[tapSigA], [tapSigC]]), undefined, undefined, "nonce");
  assert.doesNotMatch(html, /data-nonce-finding=/);
  assert.doesNotMatch(html, /data-nonce-limit="biased"/);
  assert.equal(recorded.at(-1).verdict, "incomplete");
});

test("raw transaction: an identical one-item witness on two inputs is still unchecked", () => {
  const html = app.hodlRenderRawTx(rawTx([[tapSigA], [tapSigA]]), undefined, undefined, "nonce");
  assert.doesNotMatch(html, /data-nonce-finding=/);
  assert.equal(recorded.at(-1).verdict, "incomplete");
});

test("raw transaction: a one-item witness with an annex is unchecked too", () => {
  const html = app.hodlRenderRawTx(rawTx([[tapSigA, Uint8Array.of(0x50, 0x01)], [tapSigB]]), undefined, undefined, "nonce");
  assert.doesNotMatch(html, /data-nonce-finding=/);
  assert.equal(recorded.at(-1).verdict, "incomplete");
});

test("raw transaction: script-path signatures are compared; a shared R under the leaf key is reuse", () => {
  const reuse = app.hodlRenderRawTx(rawTx([[rawSig(0xa1, 0x01), pkLeaf, controlBlock], [rawSig(0xa1, 0x02), pkLeaf, controlBlock]]), undefined, undefined, "nonce");
  assert.match(reuse, /Reused Schnorr nonce detected for the same key/);
  assert.equal(recorded.at(-1).verdict, "reuse");
  const distinct = app.hodlRenderRawTx(rawTx([[rawSig(0xa1, 0x01), pkLeaf, controlBlock], [rawSig(0xb2, 0x02), pkLeaf, controlBlock]]), undefined, undefined, "nonce");
  assert.match(distinct, /This transaction also contains 2 Taproot \/ Schnorr signature\(s\)\. No repeated BIP340 nonces/);
  assert.equal(recorded.at(-1).verdict, "clean");
  app.hodlRenderRawTx(rawTx([[rawSig(0xa1, 0x01), pkLeaf, controlBlock]]), undefined, undefined, "nonce");
  assert.equal(recorded.at(-1).verdict, "incomplete", "one script-path signature cannot be judged");
});

test("a single one-item Taproot-shaped witness is unchecked, so two clean ECDSA signatures are not a clean result", () => {
  app.hodlRenderRawTx(rawTx([], [1, 2]), undefined, undefined, "nonce");
  assert.equal(recorded.at(-1).verdict, "clean", "control: two distinct ECDSA signatures");
  const collected = [];
  const html = app.hodlRenderRawTx(rawTx([[rawSig(0xa1, 0x01)]], [1, 2]), undefined, undefined, "nonce", { collect: (payload) => collected.push(payload) });
  assert.doesNotMatch(html, /data-nonce-finding=/);
  assert.deepEqual(collected[0].schnorrRecords, []);
  assert.equal(collected[0].taprootUnread, 1);
  assert.equal(collected[0].verdict, "incomplete");
});

// Kimi K3 (round 9): the muted one-Taproot-signature line must not sit
// beside a cross-scheme finding.
test("raw transaction: a cross-scheme finding suppresses the one-Taproot-signature cannot-be-judged line", () => {
  const ecdsaDer = Uint8Array.of(...derEncode(rawSig(0x31, 0x22)), 0x01);
  const tx = {
    version: 2, locktime: 0, segwit: true,
    inputs: [
      { txid: new Uint8Array(32).fill(0x11), vout: 0, sequence: 0xffffffff, scriptSig: Uint8Array.of(ecdsaDer.length, ...ecdsaDer, 33, ...pubkey), witness: [] },
      { txid: new Uint8Array(32).fill(0x22), vout: 1, sequence: 0xffffffff, scriptSig: new Uint8Array(), witness: [rawSig(0x31, 0x01), pkLeaf, controlBlock] },
    ],
    outputs: [{ amount: 1000n, script: Uint8Array.of(0x51) }],
  };
  const html = app.hodlRenderRawTx(tx, undefined, undefined, "nonce");
  assert.match(html, /data-nonce-finding="cross-scheme"/);
  assert.doesNotMatch(html, /nonce reuse cannot be judged/);
  assert.equal(recorded.at(-1).verdict, "reuse");
});

// DeepSeek: the green ECDSA line ignored Taproot reuse, so it could sit
// directly above the red Taproot reuse warning in one report.
test("distinct ECDSA r values do not draw an ECDSA all-clear beside a Taproot reuse warning", () => {
  const ecdsaInput = (r) => [{ type: 2, keydata: pubkey, val: signature(r) }];
  const psbt = tapPsbt([
    ecdsaInput(1),
    ecdsaInput(2),
    [witnessUtxoEntry(), tapKeySigEntry(tapSigA)],
    [witnessUtxoEntry(), tapKeySigEntry(tapSigB)],
  ]);
  const html = app.hodlRenderPsbt(psbt, undefined, undefined, "all");
  assert.match(html, /Reused Schnorr nonce detected for the same key/);
  assert.doesNotMatch(html, /No repeated ECDSA nonce/);
  assert.equal(recorded.at(-1).verdict, "reuse");
  const txHtml = app.hodlRenderRawTx(rawTx([[rawSig(0xa1, 0x01), pkLeaf, controlBlock], [rawSig(0xa1, 0x02), pkLeaf, controlBlock]], [1, 2]), undefined, undefined, "nonce");
  assert.match(txHtml, /Reused Schnorr nonce detected for the same key/);
  assert.doesNotMatch(txHtml, /No repeated ECDSA nonce/);
});

// Nemotron 3 Ultra's review of #1051 (7e87de9): Taproot signatures are keyed
// by the input's resolved previous output, not the witness UTXO alone.
test("a P2TR input whose previous output is only in its non-witness UTXO is keyed from it", async () => {
  const { createHash } = await import("node:crypto");
  const sha256d = (bytes) => new Uint8Array(createHash("sha256").update(createHash("sha256").update(bytes).digest()).digest());
  const le64 = (value) => { const bytes = new Uint8Array(8); new DataView(bytes.buffer).setBigUint64(0, value, true); return bytes; };
  const prevTx = (amount) => Uint8Array.of(2, 0, 0, 0, 1, ...new Uint8Array(32), 0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 1, ...le64(amount), 34, 0x51, 0x20, ...tapKey, 0, 0, 0, 0);
  const prevs = [prevTx(1000n), prevTx(2000n)];
  const psbt = {
    tx: { version: 2, locktime: 0, segwit: false, inputs: prevs.map((prev) => ({ txid: sha256d(prev), vout: 0, sequence: 0xffffffff, scriptSig: new Uint8Array() })), outputs: [{ amount: 1000n, script: Uint8Array.of(0x51) }] },
    inputs: [[{ type: 0, keydata: new Uint8Array(), val: prevs[0] }, tapKeySigEntry(tapSigA)], [{ type: 0, keydata: new Uint8Array(), val: prevs[1] }, tapKeySigEntry(tapSigB)]],
    outputs: [[]],
  };
  const html = app.hodlRenderPsbt(psbt, undefined, undefined, "all");
  assert.match(html, /Reused Schnorr nonce detected for the same key/);
  assert.equal(recorded.at(-1).verdict, "reuse");
});

test("a finalized key-path input with no previous output is an unchecked Taproot input, not an ECDSA one", () => {
  const keyPathOnly = { type: 8, keydata: new Uint8Array(), val: witnessStack([tapSigA]) };
  const html = app.hodlRenderPsbt(tapPsbt([[keyPathOnly], [witnessUtxoEntry(), tapKeySigEntry(tapSigB)], [witnessUtxoEntry(), tapKeySigEntry(tapSigC)]]), undefined, undefined, "all");
  assert.match(html, /Some finalized Taproot inputs could not be read/);
  assert.doesNotMatch(html, /Some ECDSA signatures could not be inspected/);
  assert.equal(recorded.at(-1).verdict, "incomplete");
});

// DeepSeek's red-team of #1051 (89360c2), F1/F2: a real Taproot output key
// is the tweaked internal key, so a key-path signature (under Q) and a
// script-path signature (under P) never share a key, yet a shared nonce
// leaks P's secret: s1 - s2 = (e1 - e2)*d + e1*t with t public.
test("a key-path signature under the tweaked output key and a script-path signature under its internal key that share R are reuse", () => {
  const P = tapKey;
  const leaf = Uint8Array.of(0x20, ...P, 0xac);
  const leafHash = schnorr.utils.taggedHash("TapLeaf", Uint8Array.of(0xc0, leaf.length, ...leaf));
  const t = bytesToNum(schnorr.utils.taggedHash("TapTweak", P, leafHash)) % curveN;
  const dEven = secp256k1.getPublicKey(numToBytes(tapSecret), true)[0] === 0x03 ? curveN - tapSecret : tapSecret;
  const q = (dEven + t) % curveN;
  const Q = schnorr.getPublicKey(numToBytes(q));
  assert.notDeepEqual(Q, P, "a real output key is the tweaked internal key");
  const k = bytesToNum(new Uint8Array(32).fill(0xcc));
  const keyPathSig = signWithNonce(tapMsgA, q, k);
  const scriptPathSig = signWithNonce(tapMsgB, tapSecret, k);
  assert.ok(schnorr.verify(keyPathSig, tapMsgA, Q) && schnorr.verify(scriptPathSig, tapMsgB, P), "both signatures are genuine");
  assert.deepEqual(keyPathSig.slice(0, 32), scriptPathSig.slice(0, 32), "one nonce, one R");
  const utxoQ = () => {
    const val = new Uint8Array(8 + 1 + 34);
    new DataView(val.buffer).setBigUint64(0, 1000n, true);
    val.set([34, 0x51, 0x20, ...Q], 8);
    return { type: 1, keydata: new Uint8Array(), val };
  };
  const html = app.hodlRenderPsbt(tapPsbt([
    [utxoQ(), tapKeySigEntry(keyPathSig)],
    [utxoQ(), { type: 20, keydata: Uint8Array.of(...P, ...leafHash), val: scriptPathSig }],
  ]), undefined, undefined, "all");
  assert.match(html, /Reused Schnorr nonce across different keys/);
  assert.match(html, /Two Taproot signatures share a nonce under different keys/);
  assert.doesNotMatch(html, /No repeated BIP340 nonces/);
  assert.equal(recorded.at(-1).verdict, "reuse");
});

test("a keyless key-path signature that shares R with another is still reported", () => {
  const html = app.hodlRenderPsbt(tapPsbt([[witnessUtxoEntry(), tapKeySigEntry(tapSigA)], [tapKeySigEntry(tapSigB)]]), undefined, undefined, "all");
  assert.match(html, /Reused Schnorr nonce, signer unknown/);
  assert.match(html, /at least one signer is unknown/, "the summary row must not claim the keys differ");
  assert.doesNotMatch(html, /share a nonce under different keys/);
  assert.equal(recorded.at(-1).verdict, "reuse");
});

// Kimi K3's review of #1031 (3fba4cd).
test("a Show-more click whose render throws keeps the window where the page is", async () => {
  const last = { kind: "psbt", parsed: {}, sourceTag: new Uint8Array(1), checkedAt: "t1", network: "mainnet", limits: { inputs: 2000, outputs: 2000, step: 2000 } };
  const output = { innerHTML: "", querySelector: () => null, hasAttribute: () => true, setAttribute: () => {}, focus: () => {} };
  const ui = await loadAppFunctions(["hodlPsbtShowMore"], { stubs: {
    document: { getElementById: (id) => (id === "psbt-out" ? output : null) },
    hodlPsbtLast: last,
    hodlRenderPsbt: () => { throw new Error("render failed"); },
    hodlRenderRawTx: () => { throw new Error("not a transaction"); },
  } });
  assert.throws(() => ui.hodlPsbtShowMore({ target: { closest: () => ({ dataset: { psbtMore: "inputs" } }) } }), /render failed/);
  assert.equal(last.limits.inputs, 2000, "the window did not grow past what the page shows");
});

test("the Show-more count falls back to plain digits when the locale tag is malformed", async () => {
  const { hodlFormatCount } = await loadAppFunctions(["hodlFormatCount"], { stubs: { hodlGetLocale: () => "en_US" } });
  assert.equal(hodlFormatCount(2000), "2000");
  const good = await loadAppFunctions(["hodlFormatCount"], { stubs: { hodlGetLocale: () => "en" } });
  assert.equal(good.hodlFormatCount(2000), "2,000");
});

test("when the other list's tail refresh throws after the block is in, the window has grown with the page", async () => {
  // Muse Spark's review of #1052: the block is inserted by the first render;
  // a throw in the second (the other tail) must not leave the window behind.
  const last = { kind: "psbt", parsed: {}, sourceTag: new Uint8Array(1), checkedAt: "t1", network: "mainnet", limits: { inputs: 2000, outputs: 2000, step: 2000 } };
  const tail = { innerHTML: "old", insertAdjacentHTML: () => {} };
  const output = { innerHTML: "", querySelector: (selector) => (selector.includes("data-psbt-tail") ? tail : null), hasAttribute: () => true, setAttribute: () => {}, focus: () => {} };
  let calls = 0;
  const ui = await loadAppFunctions(["hodlPsbtShowMore"], { stubs: {
    document: { getElementById: (id) => (id === "psbt-out" ? output : null) },
    hodlPsbtLast: last,
    hodlRenderPsbt: () => { if (++calls === 1) return { chunk: "<block>", tail: "<tail>" }; throw new Error("tail render failed"); },
    hodlRenderRawTx: () => { throw new Error("not a transaction"); },
  } });
  assert.throws(() => ui.hodlPsbtShowMore({ target: { closest: () => ({ dataset: { psbtMore: "inputs" } }) } }), /tail render failed/);
  assert.equal(last.limits.inputs, 4000, "the inserted block's window is kept");
});

test("a refused PSBT passphrase is not loaded as a blank one, and the station clear resolves it", async () => {
  const previous = globalThis.hodlFileLock;
  const refusal = "online lock refusal";
  const continued = "stop after key load";
  const manual = seedWords;
  const fields = new Map();
  const element = (id) => {
    if (!fields.has(id)) fields.set(id, { value: "", innerHTML: "" });
    return fields.get(id);
  };
  const errors = [], loads = [], resolved = [];
  let refused = false, passphraseReads = 0;
  globalThis.hodlFileLock = {
    passphraseRefused: (id) => refused && id === "psbt-pass",
    fileRefusal: () => refusal,
    resolvePassphraseRefusal: (id) => {
      resolved.push(id);
      if (id === "psbt-pass") refused = false;
    },
  };
  try {
    const handlers = await loadAppFunctions(["hodlRunPsbt", "hodlClearStationPassphrase", "hodlStationKeyReadsPassphrase"], { stubs: {
      hodlNoncePreview: true,
      document: { getElementById: element },
      hodlSetPsbtError: (error) => errors.push(error),
      hodlSetNonceError: () => {},
      hodlPsbtResetNonceInspection: () => {},
      hodlPaintPsbtSession: () => {},
      hodlLoadPsbtKey: (key, pass) => { loads.push([key, pass]); throw new Error(continued); },
      hodlStationPassphraseBytes: () => { passphraseReads += 1; return ""; },
      hodlParseExtendedKey: () => { throw new Error("not an extended key"); },
      hodlPsbtBytes: () => new Uint8Array(),
      isPsbtMagic: () => false,
      hodlParsePsbt: () => ({}),
      parseRawTx: () => ({}),
      serializeTx: () => new Uint8Array(),
      hodlRenderPsbt: () => "",
      hodlRenderRawTx: () => "",
      hodlJournalLog: () => {},
      hodlError: (text) => new Error(String(text)),
    } });
    element("psbt-key").value = manual;

    // Control: an allowed empty passphrase reaches the loader as before.
    handlers.hodlRunPsbt();
    assert.deepEqual(loads, [[manual, ""]]);
    assert.equal(passphraseReads, 1);
    assert.equal(errors.at(-1).raw, continued);

    refused = true;
    errors.length = 0;
    handlers.hodlRunPsbt();
    assert.equal(loads.length, 1, "a refused passphrase reached the key loader");
    assert.equal(passphraseReads, 1, "the refused vault was read as a blank passphrase");
    assert.equal(errors.at(-1).raw, refusal);

    handlers.hodlClearStationPassphrase("psbt-pass");
    assert.deepEqual(resolved, ["psbt-pass"]);
    handlers.hodlRunPsbt();
    assert.equal(loads.length, 2, "the station's own clear did not unblock the action");
    assert.deepEqual(loads[1], [manual, ""], "the intentionally empty passphrase did not keep its existing meaning");
  } finally {
    if (previous === undefined) delete globalThis.hodlFileLock;
    else globalThis.hodlFileLock = previous;
  }
});

test("the BIP-47, Silent Payments and Nonce key loaders refuse a refused passphrase, not read it as blank", async () => {
  const previous = globalThis.hodlFileLock;
  const refusal = "online lock refusal";
  const manual = seedWords;
  const fields = new Map();
  const element = (id) => {
    if (!fields.has(id)) fields.set(id, { value: "", innerHTML: "" });
    return fields.get(id);
  };
  const loads = [], reads = [], nonceErrors = [];
  let refusedId = null;
  globalThis.hodlFileLock = {
    passphraseRefused: (id) => id === refusedId,
    fileRefusal: () => refusal,
  };
  try {
    const app = await loadAppFunctions(["hodlBip47EnsureHd", "hodlSpEnsureHd", "hodlRunNonce", "hodlStationKeyReadsPassphrase"], { stubs: {
      hodlNoncePreview: true,
      document: { getElementById: element },
      hodlStationPassphraseBytes: (id) => { reads.push(id); return ""; },
      hodlParseExtendedKey: () => { throw new Error("not an extended key"); },
      hodlBip47LoadKey: (key, pass) => loads.push(["bip47", key, pass]),
      hodlSpLoadKey: (key, pass) => loads.push(["sp", key, pass]),
      hodlLoadPsbtKey: (key, pass) => { loads.push(["nonce", key, pass]); throw new Error("stop after key load"); },
      hodlRefreshStationKeyPickers: () => {},
      hodlNodeHasPrivateKey: () => true,
      hodlPaintSpSession: () => {},
      hodlSetNonceError: (spec) => nonceErrors.push(spec),
      hodlPsbtResetNonceInspection: () => {},
      hodlPaintPsbtSession: () => {},
      hodlClearStationPassphrase: () => {},
      hodlJournalLog: () => {},
      hodlError: (text) => new Error(String(text)),
    } });
    for (const id of ["bip47-key", "sp-key", "nonce-key"]) element(id).value = manual;
    const loaders = [
      ["bip47", "bip47-pass", () => app.hodlBip47EnsureHd()],
      ["sp", "sp-pass", () => app.hodlSpEnsureHd()],
    ];
    for (const [tool, id, run] of loaders) {
      refusedId = id;
      loads.length = 0; reads.length = 0;
      assert.throws(run, (error) => error.message === refusal, `${tool}: a refused passphrase did not refuse`);
      assert.deepEqual(loads, [], `${tool}: the key was loaded with a refused passphrase`);
      assert.deepEqual(reads, [], `${tool}: the refused vault was read as a blank passphrase`);
      refusedId = null;
      run();
      assert.deepEqual(loads, [[tool, manual, ""]], `${tool}: an allowed empty passphrase lost its meaning`);
    }
    refusedId = "nonce-pass";
    loads.length = 0; reads.length = 0;
    app.hodlRunNonce();
    assert.deepEqual(loads, [], "nonce: the key was loaded with a refused passphrase");
    assert.deepEqual(reads, [], "nonce: the refused vault was read as a blank passphrase");
    assert.equal(nonceErrors.at(-1)?.raw, refusal);
    refusedId = null;
    app.hodlRunNonce();
    assert.deepEqual(loads, [["nonce", manual, ""]]);
  } finally {
    if (previous === undefined) delete globalThis.hodlFileLock;
    else globalThis.hodlFileLock = previous;
  }
});

test("station tools bypass the refusal only for key forms that do not read a passphrase", async () => {
  const previous = globalThis.hodlFileLock;
  const refusal = "online lock refusal";
  const continued = "stop after key load";
  const loaderFailure = "loader rejected key";
  const wif = "5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ";
  const hex = "01".repeat(32);
  // BIP32 test vector 1's root private key.
  const xprv = "xprv9s21ZrQH143K3GJpoapnV8SFfukcVBSfeCficPSGfubmSFDxo1kuHnLisriDvSnRRuL2Qrg5ggqHKNVpxR86QEC8w35uxmGoggxtQTPvfUu";
  const spacedXprv = xprv.slice(0, 24) + " \n" + xprv.slice(24);
  assert.match(hexLetterWords.replaceAll(" ", ""), /^[0-9a-f]{64}$/);
  const fields = new Map();
  const element = (id) => {
    if (!fields.has(id)) fields.set(id, { value: "", innerHTML: "" });
    return fields.get(id);
  };
  const loads = [], errors = [];
  let refusedId = null, parsedNodes = 0, wipedNodes = 0;
  globalThis.hodlFileLock = {
    passphraseRefused: (id) => id === refusedId,
    fileRefusal: () => refusal,
  };
  try {
    const tools = await loadAppFunctions(["hodlRunPsbt", "hodlRunNonce", "hodlBip47EnsureHd", "hodlSpEnsureHd", "hodlStationKeyReadsPassphrase"], { stubs: {
      hodlNoncePreview: true,
      document: { getElementById: element },
      hodlSetPsbtError: (error) => errors.push(error),
      hodlSetNonceError: (error) => errors.push(error),
      hodlPsbtResetNonceInspection: () => {},
      hodlPaintPsbtSession: () => {},
      hodlStationPassphraseBytes: () => "",
      hodlParseExtendedKey: (text) => {
        if (text === xprv) {
          parsedNodes += 1;
          return { isPrivate: true, node: { depth: 0, wipePrivateData: () => { wipedNodes += 1; } } };
        }
        throw new Error("not an extended key");
      },
      hodlLoadPsbtKey: (key, pass) => { loads.push([key, pass]); throw new Error(continued); },
      hodlBip47LoadKey: (key, pass) => {
        loads.push(["bip47", key, pass]);
        if (key === wif) throw new Error(loaderFailure);
      },
      hodlSpLoadKey: (key, pass) => {
        loads.push(["sp", key, pass]);
        if (key === wif) throw new Error(loaderFailure);
      },
      hodlRefreshStationKeyPickers: () => {},
      hodlNodeHasPrivateKey: () => true,
      hodlPaintSpSession: () => {},
      hodlClearStationPassphrase: () => {},
      hodlJournalLog: () => {},
      hodlError: (text) => new Error(String(text)),
    } });
    for (const [station, passId, run] of [
      ["psbt", "psbt-pass", () => tools.hodlRunPsbt()],
      ["nonce", "nonce-pass", () => tools.hodlRunNonce()],
    ]) {
      refusedId = passId;
      for (const [label, key] of [
        ["WIF", `  ${wif}\n`],
        ["64-hex", `0x${hex.slice(0, 32)}\n${hex.slice(32)}`],
        ["xprv", xprv],
      ]) {
        element(`${station}-key`).value = key;
        loads.length = 0; errors.length = 0;
        run();
        assert.equal(loads.length, 1, `${station}: ${label} did not reach the key loader`);
        assert.equal(errors.at(-1)?.raw, continued, `${station}: ${label} got the passphrase refusal`);
      }
      for (const words of [seedWords, hexLetterWords]) {
        element(`${station}-key`).value = words;
        loads.length = 0; errors.length = 0;
        run();
        assert.deepEqual(loads, [], `${station}: seed words were loaded while refused`);
        assert.equal(errors.at(-1)?.raw, refusal);
      }
    }
    for (const [tool, passId, ensure] of [
      ["bip47", "bip47-pass", () => tools.hodlBip47EnsureHd()],
      ["sp", "sp-pass", () => tools.hodlSpEnsureHd()],
    ]) {
      refusedId = passId;
      element(`${tool}-key`).value = spacedXprv;
      loads.length = 0;
      ensure();
      assert.deepEqual(loads, [[tool, spacedXprv, ""]], `${tool}: a whitespace-stripped xprv was refused`);

      element(`${tool}-key`).value = wif;
      loads.length = 0;
      assert.throws(ensure, (error) => error.message === loaderFailure, `${tool}: WIF did not get the loader's own error`);
      assert.deepEqual(loads, [[tool, wif, ""]]);

      for (const words of [seedWords, hexLetterWords]) {
        element(`${tool}-key`).value = words;
        loads.length = 0;
        assert.throws(ensure, (error) => error.message === refusal, `${tool}: seed words did not refuse`);
        assert.deepEqual(loads, [], `${tool}: seed words reached the loader while refused`);
      }
    }
    // Every loader is stubbed here, so each parsed node is the check's own.
    assert.ok(parsedNodes >= 4, "the extended-key check never ran");
    assert.equal(wipedNodes, parsedNodes, "the check left a parsed private key in memory");
  } finally {
    if (previous === undefined) delete globalThis.hodlFileLock;
    else globalThis.hodlFileLock = previous;
  }
});

test("loading a key that uses no passphrase does not lift the refusal for seed words typed next", async () => {
  const previous = globalThis.hodlFileLock;
  const refusal = "online lock refusal";
  const hex = "01".repeat(32);
  const fields = new Map(), refused = new Set(), loads = [], errors = [];
  const element = (id) => {
    if (!fields.has(id)) fields.set(id, { value: "", innerHTML: "" });
    return fields.get(id);
  };
  globalThis.hodlFileLock = {
    passphraseRefused: (id) => refused.has(id),
    markPassphraseRefused: (id) => { refused.add(id); },
    resolvePassphraseRefusal: (id) => { refused.delete(id); },
    fileRefusal: () => refusal,
  };
  try {
    const handlers = await loadAppFunctions(["hodlRunPsbt", "hodlRunNonce", "hodlClearStationPassphrase"], { stubs: {
      hodlNoncePreview: true,
      document: { getElementById: element },
      hodlSetPsbtError: (error) => errors.push(error),
      hodlSetNonceError: (error) => errors.push(error),
      hodlPsbtResetNonceInspection: () => {},
      hodlPaintPsbtSession: () => {},
      hodlStationPassphraseBytes: () => "",
      hodlParseExtendedKey: () => { throw new Error("not an extended key"); },
      hodlLoadPsbtKey: (key, pass) => { loads.push([key, pass]); },
      hodlPsbtBytes: () => { throw new Error("bad payload"); },
      hodlJournalLog: () => {},
      hodlError: (text) => new Error(String(text)),
    } });
    for (const [station, run] of [["psbt", () => handlers.hodlRunPsbt()], ["nonce", () => handlers.hodlRunNonce()]]) {
      const key = element(`${station}-key`), pass = element(`${station}-pass`), id = `${station}-pass`;
      loads.length = 0; errors.length = 0;
      refused.add(id);
      key.value = hex;
      run();
      assert.deepEqual(loads, [[hex, ""]], `${station}: the hex key did not load`);
      assert.equal(key.value, "");
      assert.equal(refused.has(id), true, `${station}: loading a hex key lifted the refusal`);
      key.value = seedWords;
      run();
      assert.equal(loads.length, 1, `${station}: seed words loaded with a blank passphrase`);
      assert.equal(errors.at(-1)?.raw, refusal);
      // The station's own clear still makes a blank passphrase a choice.
      handlers.hodlClearStationPassphrase(id);
      run();
      assert.deepEqual(loads[1], [seedWords, ""]);
      // Without a refusal, a typed passphrase is emptied after the load as before.
      key.value = hex; pass.value = "TREZOR";
      run();
      assert.equal(pass.value, "", `${station}: the passphrase stayed in its box`);
      assert.equal(refused.has(id), false, `${station}: an ordinary load marked the box refused`);
    }
  } finally {
    if (previous === undefined) delete globalThis.hodlFileLock;
    else globalThis.hodlFileLock = previous;
  }
});

test("Silent Payments wipes an account key it rejects", async () => {
  let wiped = 0;
  const node = { depth: 3, wipePrivateData: () => { wiped += 1; } };
  const { hodlSpLoadKey } = await loadAppFunctions(["hodlSpLoadKey"], { stubs: {
    hodlSpWipeKeys: () => {},
    hodlParseExtendedKey: () => ({ isPrivate: true, node, prefix: "xprv" }),
  } });
  assert.throws(() => hodlSpLoadKey("xprv9s21ZrQH143K3GJpoapnV8SFfukcVBSfeCficPSGfubmSFDxo1kuHnLisriDvSnRRuL2Qrg5ggqHKNVpxR86QEC8w35uxmGoggxtQTPvfUu", ""), /depth 0/);
  assert.equal(wiped, 1, "the rejected account key stayed in memory");
});

test("refused inspection runs are not stamped, but ordinary failed runs still are", async () => {
  const previous = globalThis.hodlFileLock;
  const inspected = {};
  const fields = new Map();
  const element = (id) => {
    if (!fields.has(id)) fields.set(id, { value: "", innerHTML: "" });
    return fields.get(id);
  };
  let refused = true;
  globalThis.hodlFileLock = {
    passphraseRefused: (id) => refused && (id === "psbt-pass" || id === "nonce-pass"),
    fileRefusal: () => "online lock refusal",
  };
  try {
    const handlers = await loadAppFunctions(["hodlRunPsbt", "hodlRunNonce", "hodlPsbtGoClick", "hodlNonceGoClick", "hodlMarkPsbtInspected", "hodlStationKeyReadsPassphrase"], { stubs: {
      hodlNoncePreview: true,
      document: { getElementById: element },
      hodlPsbtInspected: inspected,
      hodlPsbtCards: [{ go: "psbt-go" }, { go: "nonce-go" }],
      hodlPsbtRunStamp: (card) => "stamp:" + card.go,
      hodlSetPsbtError: () => {},
      hodlSetNonceError: () => {},
      hodlPsbtResetNonceInspection: () => {},
      hodlPaintPsbtSession: () => {},
      hodlStationPassphraseBytes: () => "",
      hodlParseExtendedKey: () => { throw new Error("not an extended key"); },
      hodlLoadPsbtKey: () => { throw new Error("unexpected key load"); },
      hodlClearStationPassphrase: () => {},
      hodlPsbtBytes: () => { throw new Error("bad payload"); },
      hodlRefreshStationKeyPickers: () => {},
      hodlSyncPsbtControls: () => {},
      hodlJournalLog: () => {},
      hodlError: (text) => new Error(String(text)),
    } });
    element("psbt-key").value = seedWords;
    element("nonce-key").value = seedWords;
    handlers.hodlPsbtGoClick();
    handlers.hodlNonceGoClick();
    assert.deepEqual(inspected, {}, "a passphrase refusal recorded a run stamp");

    // A refused run clears the last result, so an earlier run's stamp must go
    // too: otherwise taking the words out again leaves Inspect disabled.
    inspected["psbt-go"] = "stamp:earlier";
    inspected["nonce-go"] = "stamp:earlier";
    handlers.hodlPsbtGoClick();
    handlers.hodlNonceGoClick();
    assert.deepEqual(inspected, {}, "a passphrase refusal kept an earlier run's stamp");
    // A file upload calls the run itself, not the button's handler.
    inspected["psbt-go"] = "stamp:earlier";
    inspected["nonce-go"] = "stamp:earlier";
    handlers.hodlRunPsbt();
    handlers.hodlRunNonce();
    assert.deepEqual(inspected, {}, "an upload's refused run kept an earlier run's stamp");

    refused = false;
    element("psbt-key").value = "";
    element("nonce-key").value = "";
    element("psbt-text").value = "bad payload";
    element("nonce-text").value = "bad payload";
    handlers.hodlPsbtGoClick();
    handlers.hodlNonceGoClick();
    assert.deepEqual(inspected, {
      "psbt-go": "stamp:psbt-go",
      "nonce-go": "stamp:nonce-go",
    }, "ordinary failed runs keep their existing stamps");
  } finally {
    if (previous === undefined) delete globalThis.hodlFileLock;
    else globalThis.hodlFileLock = previous;
  }
});

// Both inspectors share one session key. These slices keep the real loaders,
// click handlers, run stamps and control sync; only payload acquisition,
// rendering and unrelated station services are substituted.
const sessionHexA = "01".repeat(32), sessionHexB = "02".repeat(32);
const freshSessionInspectors = async () => {
  const fields = new Map();
  const notices = { psbt: null, nonce: null };
  const renders = [];
  const signerInventory = { calls: 0, value: "inventory:0", throws: false };
  const el = (id) => {
    if (!fields.has(id)) {
      const element = {
        id, value: "", _h: "", disabled: false, hidden: false, textContent: "",
        dataset: {},
        classList: { toggle() {}, add() {}, remove() {} },
        setAttribute() {}, getAttribute() { return null; },
        querySelector() { return null; }, querySelectorAll() { return []; },
        replaceChildren() { this._h = ""; },
        get childElementCount() { return this._h ? 1 : 0; },
        get innerHTML() { return this._h; },
        set innerHTML(value) { this._h = value; },
      };
      fields.set(id, element);
    }
    return fields.get(id);
  };
  let app;
  const blankPassphrase = {
    asks: [], pending: null, closes: [],
    open(field) {
      blankPassphrase.asks.push(field);
      let resolve;
      const decision = new Promise((done) => { resolve = done; });
      blankPassphrase.pending = { resolve, decision };
      return decision;
    },
    close(options) {
      blankPassphrase.closes.push(options);
      const pending = blankPassphrase.pending;
      if (!pending) return;
      blankPassphrase.pending = null;
      pending.resolve(false);
    },
  };
  const bytes = (value) => value ? new TextEncoder().encode(value) : "";
  const who = () => app.hodlPsbtPriv ? "single:" + app.hodlPsbtPriv[0].toString(16).padStart(2, "0")
    : app.hodlPsbtHd ? "hd:" + app.hodlPsbtHd.fingerprint.toString(16) : "none";
  app = await loadAppFunctions([
    "hodlPsbtGoClick", "hodlNonceGoClick", "hodlRunPsbt", "hodlRunNonce",
    "hodlAskBlankPassphrase", "hodlInspectorKeyIsHex", "hodlEndPsbtSession",
    "hodlLoadPsbtKey", "hodlPsbtWipeMem", "hodlUseActiveKeyForPsbt", "hodlPickPsbtSessionKey",
    "hodlSyncPsbtControls", "hodlPsbtRunStamp", "hodlMarkPsbtInspected",
    "hodlPsbtRetireResult", "hodlNonceRetireResult", "hodlPsbtClearSignerAudit", "hodlPsbtClearRbfVerdict",
    "hodlPsbtPriv", "hodlPsbtHd", "hodlPsbtSessionText", "hodlPsbtInspected",
    "hodlPsbtCards", "hodlPsbtLast", "hodlNonceLast", "hodlInspectorPassphraseUsed",
  ], { settable: ["hodlBlankPassphraseAnswered", "hodlBlankPassphraseAsking", "hodlSignerInventoryPreview"], stubs: {
    document: { getElementById: el, querySelectorAll: () => [] },
    hodlSetPsbtError: (spec) => {
      notices.psbt = spec;
      el("psbt-error").textContent = spec ? spec.raw || spec.key || "" : "";
    },
    hodlSetNonceError: (spec) => {
      notices.nonce = spec;
      el("nonce-error").textContent = spec ? spec.raw || spec.key || "" : "";
    },
    hodlNote: (key, vars) => vars == null ? { key } : { key, vars },
    hodlBlankPassphraseConfirm: blankPassphrase,
    hodlNonceQrCapture: null,
    hodlNonceHistoryConfirmDialog: null,
    hodlPsbtClearNonceHistory() {},
    hodlPsbtRetireAuditUploads() {},
    hodlPsbtRetireRbfUploads() {},
    hodlPsbtRetireInspectorUploads() {},
    hodlRefreshStationKeyPickers() {},
    hodlJournalLog() {},
    hodlStationPassphraseBytes: (id) => bytes(el(id).value),
    hodlClearStationPassphrase: (id) => { el(id).value = ""; },
    hodlPsbtBytes: (text) => {
      if (!text) throw new Error("empty");
      return new Uint8Array([0x70, 0x73, 0x62, 0x74, 0xff, 0]);
    },
    hodlParsePsbt: () => ({}),
    hodlInspectorNetwork: () => "mainnet",
    hodlRenderPsbt: (_parsed, _tag, _checkedAt, view) => {
      renders.push(view);
      return view + ":" + who();
    },
    hodlPsbtPrependSignerAudit: () => null,
    hodlPsbtPrependRbfCheck() {},
    hodlPsbtSyncNonceHistoryControls() {},
    hodlPsbtResetNonceInspection() {},
    hodlSignerInventoryStamp: () => {
      signerInventory.calls += 1;
      if (signerInventory.throws) throw new Error("signer inventory stamp failed");
      return signerInventory.value;
    },
    hodlThrowIfSessionPassphraseUnusable() {},
    hodlResultHasSeed: (result) => Boolean(result.sessionRoot),
    hodlSeedSessionRoot: (result) => result.sessionRoot,
    hodlResultHasSingleKey: (result) => Boolean(result.privateBytes),
    hodlSinglePrivateKey: (result) => Uint8Array.from(result.privateBytes),
  } });
  el("psbt-text").value = el("nonce-text").value = "payload";
  return {
    app, el, who, blank: blankPassphrase, signerInventory, notices, renders,
    answer: async (value) => {
      const pending = blankPassphrase.pending;
      assert.ok(pending, "a blank-passphrase decision is pending");
      blankPassphrase.pending = null;
      pending.resolve(value);
      await pending.decision;
      await Promise.resolve();
    },
    psbt: (key = "", pass = "") => {
      el("psbt-key").value = key;
      el("psbt-pass").value = pass;
      app.hodlPsbtGoClick();
    },
    nonce: (key = "", pass = "") => {
      el("nonce-key").value = key;
      el("nonce-pass").value = pass;
      app.hodlNonceGoClick();
    },
    pickState: (state) => app.hodlPickPsbtSessionKey(state),
    pickSeed: (root, pass) => app.hodlPickPsbtSessionKey({
      id: "picked-seed", name: "", fields: { pass },
      result: { kind: "hd", network: "mainnet", sessionRoot: root },
    }),
    pick: (hex) => app.hodlPickPsbtSessionKey({
      id: "picked", name: "", fields: { pass: "" },
      result: { kind: "single", network: "mainnet", privateBytes: Uint8Array.from(Buffer.from(hex, "hex")) },
    }),
  };
};

const inspectorCardState = (t, card) => ({
  output: t.el(`${card}-out`).innerHTML,
  stamp: t.app.hodlPsbtInspected[`${card}-go`],
  last: card === "psbt" ? t.app.hodlPsbtLast : t.app.hodlNonceLast,
  notice: t.notices[card],
});
const assertInspectorCardUnchanged = (t, card, before) => {
  const after = inspectorCardState(t, card);
  assert.equal(after.output, before.output, `${card}: the output changed`);
  assert.equal(after.stamp, before.stamp, `${card}: the run stamp changed`);
  assert.equal(after.last, before.last, `${card}: the stored run changed`);
  assert.equal(after.notice, before.notice, `${card}: the notice changed`);
};
const assertInspectorSkipped = (t, card, reason) => {
  assert.equal(t.el(`${card}-out`).innerHTML, "", `${card}: the skipped inspection kept its result`);
  assert.equal(t.app.hodlPsbtInspected[`${card}-go`], undefined, `${card}: the skipped inspection kept its run stamp`);
  assert.equal(card === "psbt" ? t.app.hodlPsbtLast : t.app.hodlNonceLast, null, `${card}: the skipped inspection kept its stored run`);
  const notice = t.notices[card];
  assert.equal(notice?.skipped, reason, `${card}: wrong skip reason`);
  assert.ok(typeof notice?.key === "string" && notice.key.length > 0, `${card}: the skip notice has no translation key`);
};

const pickedSeedRoot = async (pass = "") => {
  // An independent real session root keeps the picked-seed fixture on the
  // same HD-session path without sharing the donor's session state.
  const donor = await freshSessionInspectors();
  donor.psbt(seedWords, pass);
  return donor.app.hodlPsbtHd;
};

test("a seed pick with a passphrase asks before a typed blank-passphrase load", async () => {
  const t = await freshSessionInspectors();
  t.pickSeed(await pickedSeedRoot("one"), "one");
  assert.match(t.who(), /^hd:/, "fixture: the picked seed loaded");
  const before = {
    who: t.who(), output: t.el("psbt-out").innerHTML,
    last: t.app.hodlPsbtLast, stamp: t.app.hodlPsbtInspected["psbt-go"],
  };
  t.psbt(seedWords);
  assert.equal(t.blank.asks.length, 1);
  assert.equal(t.blank.asks[0], t.el("psbt-pass"));
  assert.equal(t.who(), before.who);
  assert.equal(t.el("psbt-out").innerHTML, before.output);
  assert.equal(t.app.hodlPsbtLast, before.last);
  assert.equal(t.app.hodlPsbtInspected["psbt-go"], before.stamp);
  assert.equal(t.el("psbt-key").value, seedWords);
  await t.answer(false);
});

test("a seed pick without a passphrase disarms the question left by a typed passphrase load", async () => {
  const t = await freshSessionInspectors();
  t.psbt(seedWords, "one");
  assert.equal(t.app.hodlInspectorPassphraseUsed, true, "fixture: the typed load armed the question");
  t.pickSeed(await pickedSeedRoot(), "");
  t.psbt(seedWords);
  assert.equal(t.blank.asks.length, 0);
  assert.equal(t.app.hodlInspectorPassphraseUsed, false);
  assert.equal(t.el("psbt-key").value, "", "the blank typed load completed");
  assert.match(t.el("psbt-out").innerHTML, /^inspect:hd:/);
});

test("a single-key pick does not change an armed blank-passphrase question", async () => {
  const t = await freshSessionInspectors();
  t.psbt(seedWords, "one");
  t.pick(sessionHexB);
  assert.equal(t.app.hodlInspectorPassphraseUsed, true);
  t.psbt(seedWords);
  assert.equal(t.blank.asks.length, 1);
  await t.answer(false);
  assert.equal(t.app.hodlInspectorPassphraseUsed, true);
});

test("a pick with no result leaves the blank-passphrase flag exactly as it was", async () => {
  const unarmed = await freshSessionInspectors();
  unarmed.pickState({ id: "empty", name: "", fields: { pass: "one" } });
  assert.equal(unarmed.app.hodlInspectorPassphraseUsed, false);

  const armed = await freshSessionInspectors();
  armed.psbt(seedWords, "one");
  const wallet = armed.who();
  armed.pickState({ id: "empty", name: "", fields: { pass: "" } });
  assert.equal(armed.app.hodlInspectorPassphraseUsed, true);
  assert.equal(armed.who(), wallet, "the refused pick replaced the loaded session");
});

test("a picked seed passphrase is reduced to a boolean length check", async () => {
  const t = await freshSessionInspectors();
  const pass = new TextEncoder().encode("one");
  t.pickSeed(await pickedSeedRoot("one"), pass);
  assert.equal(t.app.hodlInspectorPassphraseUsed, true);
  assert.equal(typeof t.app.hodlInspectorPassphraseUsed, "boolean");
  const source = readFileSync(new URL("../src/js/app.js", import.meta.url), "utf8");
  assert.ok(source.includes('if (result.kind === "hd" && hodlResultHasSeed(result)) hodlInspectorPassphraseUsed = Boolean(state.fields.pass && state.fields.pass.length);'), "the picked passphrase is read only for its length");
});

test("a 64-hex key spelled as seed words does not arm the blank-passphrase question", async () => {
  for (const station of ["psbt", "nonce"]) {
    const t = await freshSessionInspectors();
    t[station](hexLetterWords, "one");
    assert.match(t.who(), /^single:/, `${station}: the all-hex phrase did not load as a single private key`);
    assert.equal(t.app.hodlInspectorPassphraseUsed, false, `${station}: a raw private key armed the seed-word question`);
    t[station](seedWords);
    assert.equal(t.blank.asks.length, 0, `${station}: a raw private key armed the next blank-passphrase question`);
  }
});

test("a 64-hex key spelled as seed words does not answer or disarm an armed question", async () => {
  for (const station of ["psbt", "nonce"]) {
    const t = await freshSessionInspectors();
    t[station](seedWords, "one");
    assert.equal(t.app.hodlInspectorPassphraseUsed, true, `${station}: the fixture did not arm the question`);
    t[station](hexLetterWords);
    assert.equal(t.blank.asks.length, 0, `${station}: the all-hex phrase was asked about`);
    assert.match(t.who(), /^single:/, `${station}: the all-hex phrase did not load as a single private key`);
    assert.equal(t.app.hodlInspectorPassphraseUsed, true, `${station}: a raw private key disarmed the question`);
    t[station](seedWords);
    assert.equal(t.blank.asks.length, 1, `${station}: the next blank-passphrase load was not asked about`);
    await t.answer(false);
  }
});

test("blank passphrase after passphrase seed words does not load or stamp before the answer, and going back changes nothing", async () => {
  const t = await freshSessionInspectors();
  t.psbt(seedWords, "one");
  const before = {
    who: t.who(), output: t.el("psbt-out").innerHTML,
    stamp: t.app.hodlPsbtInspected["psbt-go"], last: t.app.hodlPsbtLast,
  };
  assert.notEqual(before.stamp, undefined, "fixture: the first run is stamped");
  t.el("psbt-key").value = seedWords;
  t.el("psbt-pass").value = "";
  t.app.hodlPsbtGoClick();
  assert.equal(t.blank.asks.length, 1);
  assert.equal(t.blank.asks[0], t.el("psbt-pass"));
  const assertUnchanged = () => {
    assert.equal(t.who(), before.who);
    assert.equal(t.el("psbt-out").innerHTML, before.output);
    assert.equal(t.app.hodlPsbtLast, before.last);
    assert.equal(t.app.hodlPsbtInspected["psbt-go"], before.stamp);
    assert.equal(t.el("psbt-key").value, seedWords);
  };
  assertUnchanged();
  await t.answer(false);
  assertUnchanged();
  assert.equal(t.app.hodlInspectorPassphraseUsed, true);
});

test("Continue loads and stamps the no-passphrase wallet, and a later no-passphrase load is not asked about", async () => {
  const t = await freshSessionInspectors();
  t.psbt(seedWords, "one");
  const passphraseWallet = t.who();
  t.app.hodlPsbtInspected["psbt-go"] = "before-confirmation";
  t.psbt(seedWords);
  assert.equal(t.blank.asks.length, 1);
  assert.equal(t.app.hodlPsbtInspected["psbt-go"], "before-confirmation");
  await t.answer(true);
  assert.match(t.who(), /^hd:/);
  assert.notEqual(t.who(), passphraseWallet, "BIP39 without the passphrase selects another root");
  assert.match(t.el("psbt-out").innerHTML, /^inspect:hd:/);
  assert.notEqual(t.app.hodlPsbtInspected["psbt-go"], undefined);
  assert.notEqual(t.app.hodlPsbtInspected["psbt-go"], "before-confirmation");
  assert.equal(t.el("psbt-go").disabled, true);
  assert.equal(t.app.hodlInspectorPassphraseUsed, false);
  t.psbt(seedWords);
  assert.equal(t.blank.asks.length, 1, "the no-passphrase load must not arm another question");
});

test("a load that fails after Continue keeps the blank-passphrase question armed", async () => {
  const t = await freshSessionInspectors();
  t.psbt(seedWords, "one");
  t.psbt(seedWords);
  assert.equal(t.blank.asks.length, 1);
  const previous = globalThis.hodlFileLock;
  globalThis.hodlFileLock = {
    passphraseRefused: (id) => id === "psbt-pass",
    fileRefusal: () => "online lock refusal",
  };
  try {
    // The lock engages while the question is open, so Continue's run is
    // refused before the loader can record a successful load.
    await t.answer(true);
  } finally {
    if (previous === undefined) delete globalThis.hodlFileLock;
    else globalThis.hodlFileLock = previous;
  }
  t.psbt(seedWords);
  assert.equal(t.blank.asks.length, 2, "a failed confirmed load disarmed the next question");
  await t.answer(false);
});

test("the blank-passphrase question follows the typed seed words across both inspector cards", async () => {
  for (const [first, second] of [["psbt", "nonce"], ["nonce", "psbt"]]) {
    const t = await freshSessionInspectors();
    t[first](seedWords, "one");
    const firstWallet = t.who(), firstOutput = t.el(`${first}-out`).innerHTML;
    t[second](seedWords);
    assert.equal(t.blank.asks.length, 1, `${first} to ${second}`);
    assert.equal(t.who(), firstWallet);
    assert.equal(t.el(`${first}-out`).innerHTML, firstOutput);
    assert.equal(t.el(`${second}-out`).innerHTML, "");
    assert.equal(t.app.hodlPsbtInspected[`${second}-go`], undefined);
    await t.answer(true);
    const view = second === "psbt" ? "inspect" : "nonce";
    assert.match(t.el(`${second}-out`).innerHTML, new RegExp(`^${view}:hd:`));
    assert.notEqual(t.who(), firstWallet);
    assert.notEqual(t.app.hodlPsbtInspected[`${second}-go`], undefined);
    assert.equal(t.el(`${second}-go`).disabled, true);
  }
});

test("first loads, seed words with a passphrase, and words after a no-passphrase load are not asked about", async () => {
  const noPassphrase = await freshSessionInspectors();
  noPassphrase.psbt(seedWords);
  noPassphrase.psbt(seedWords);
  assert.equal(noPassphrase.blank.asks.length, 0);
  const withPassphrase = await freshSessionInspectors();
  withPassphrase.psbt(seedWords, "one");
  withPassphrase.psbt(seedWords, "two");
  assert.equal(withPassphrase.blank.asks.length, 0);
});

test("WIF, hex and xprv loads are not asked about and do not disarm the seed-word question", async () => {
  const cases = [
    ["WIF", "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn"],
    ["hex", sessionHexA],
    // BIP32 test vector 1, master private key for seed 000102030405060708090a0b0c0d0e0f.
    ["xprv", "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi"],
  ];
  for (const [name, key] of cases) {
    const t = await freshSessionInspectors();
    t.psbt(seedWords, "one");
    t.psbt(key);
    assert.equal(t.blank.asks.length, 0, name);
    assert.equal(t.el("psbt-key").value, "", `${name}: fixture key loaded`);
    assert.equal(t.app.hodlInspectorPassphraseUsed, true, `${name} changed the seed-word flag`);
    t.psbt(seedWords);
    assert.equal(t.blank.asks.length, 1, `${name} disarmed the next blank-passphrase question`);
    await t.answer(false);
  }
});

test("bad seed words keep the loader's own error instead of opening the question", async () => {
  const t = await freshSessionInspectors();
  t.psbt(seedWords, "one");
  const badWords = seedWords.replace(/about$/, "abandon");
  t.psbt(badWords);
  assert.equal(t.blank.asks.length, 0);
  assert.equal(t.el("psbt-key").value, badWords, "a failed load must not clear the typed words");
  assert.equal(t.who(), "none", "the loader reached its own failed-key path");
  assert.equal(t.el("psbt-out").innerHTML, "");
  assert.ok(t.el("psbt-error").textContent || t.el("psbt-error").innerHTML, "the loader's error is shown");
});

test("a refused passphrase box takes the online lock's path instead of opening the question", async () => {
  const t = await freshSessionInspectors();
  t.psbt(seedWords, "one");
  const previous = globalThis.hodlFileLock;
  let refusals = 0;
  globalThis.hodlFileLock = {
    passphraseRefused: (id) => id === "psbt-pass",
    fileRefusal: () => { refusals++; return "offline lock refusal"; },
  };
  try {
    t.psbt(seedWords);
    assert.equal(t.blank.asks.length, 0);
    assert.equal(refusals, 1, "the loader did not obtain its own refusal message");
    assert.equal(t.el("psbt-key").value, seedWords);
  } finally {
    if (previous === undefined) delete globalThis.hodlFileLock;
    else globalThis.hodlFileLock = previous;
  }
});

test("editing the words or passphrase while the question is open makes Continue load nothing", async () => {
  const t = await freshSessionInspectors();
  t.psbt(seedWords, "one");
  const wallet = t.who(), other = inspectorCardState(t, "nonce");
  const renders = t.renders.length;
  t.psbt(seedWords);
  t.el("psbt-key").value = seedWords + " ";
  await t.answer(true);
  assert.equal(t.who(), wallet);
  assert.equal(t.renders.length, renders);
  assertInspectorSkipped(t, "psbt", "changed");
  assertInspectorCardUnchanged(t, "nonce", other);
  assert.equal(t.el("psbt-key").value, seedWords + " ");
  t.el("psbt-key").value = seedWords;
  t.el("psbt-pass").value = "";
  t.app.hodlPsbtGoClick();
  assert.equal(t.blank.asks.length, 2);
  t.el("psbt-pass").value = "changed";
  await t.answer(true);
  assert.equal(t.who(), wallet);
  assert.equal(t.renders.length, renders);
  assertInspectorSkipped(t, "psbt", "changed");
  assertInspectorCardUnchanged(t, "nonce", other);
  assert.equal(t.el("psbt-key").value, seedWords);
  assert.equal(t.el("psbt-pass").value, "changed");
  assert.equal(t.app.hodlInspectorPassphraseUsed, true);
});

test("editing the payload while the question is open makes Continue load nothing", async () => {
  for (const station of ["psbt", "nonce"]) {
    const t = await freshSessionInspectors();
    t[station](seedWords, "one");
    const otherCard = station === "psbt" ? "nonce" : "psbt";
    const before = {
      who: t.who(),
      other: inspectorCardState(t, otherCard),
      renders: t.renders.length,
    };
    t[station](seedWords);
    assert.equal(t.blank.asks.length, 1, `${station}: the fixture did not open the question`);
    t.el(`${station}-text`).value = "changed while the question was open";
    await t.answer(true);
    assert.equal(t.who(), before.who, `${station}: Continue loaded another key`);
    assert.equal(t.renders.length, before.renders, `${station}: Continue rendered another inspection`);
    assertInspectorSkipped(t, station, "changed");
    assertInspectorCardUnchanged(t, otherCard, before.other);
    assert.equal(t.el(`${station}-key`).value, seedWords, `${station}: a key load cleared the typed words`);
    assert.equal(t.el(`${station}-text`).value, "changed while the question was open");
    assert.equal(t.app.hodlInspectorPassphraseUsed, true, `${station}: the refused Continue disarmed the question`);
  }
});

const openBlankPassphraseInputCheck = async (station, values = {}, signerInventoryPreview = false) => {
  const t = await freshSessionInspectors();
  t.app.__set.hodlSignerInventoryPreview(signerInventoryPreview);
  t[station](seedWords, "one");
  for (const [id, value] of Object.entries(values)) t.el(id).value = value;
  t.el(`${station}-key`).value = seedWords;
  t.el(`${station}-pass`).value = "";
  t.signerInventory.calls = 0;
  let runs = 0;
  assert.equal(t.app.hodlAskBlankPassphrase(station, () => { runs += 1; }), true, `${station}: the fixture did not open the question`);
  return { t, runs: () => runs };
};

test("a changed preview signer inventory makes PSBT Continue load nothing", async () => {
  const { t, runs } = await openBlankPassphraseInputCheck("psbt", {}, true);
  const calls = t.signerInventory.calls;
  const wallet = t.who(), other = inspectorCardState(t, "nonce");
  t.signerInventory.value = "inventory:changed";
  await t.answer(true);
  assert.equal(runs(), 0, "Continue ran after the signer inventory changed");
  assert.ok(t.signerInventory.calls >= calls + 1, "Continue did not take a fresh signer inventory stamp");
  assert.equal(t.who(), wallet);
  assertInspectorSkipped(t, "psbt", "changed");
  assertInspectorCardUnchanged(t, "nonce", other);
  assert.equal(t.app.hodlInspectorPassphraseUsed, true);
});

test("an unchanged preview signer inventory lets PSBT Continue run once", async () => {
  const { t, runs } = await openBlankPassphraseInputCheck("psbt", {}, true);
  await t.answer(true);
  assert.equal(runs(), 1, "an unchanged signer inventory blocked Continue");
});

test("a changed signer inventory does not block Nonce Continue or get read", async () => {
  const { t, runs } = await openBlankPassphraseInputCheck("nonce", {}, true);
  t.signerInventory.value = "inventory:changed";
  await t.answer(true);
  assert.equal(runs(), 1, "the Nonce card read an input its run does not use");
  assert.equal(t.signerInventory.calls, 0, "the Nonce card read the signer inventory");
});

test("a changed signer inventory does not block Continue with the preview off", async () => {
  const { t, runs } = await openBlankPassphraseInputCheck("psbt");
  t.signerInventory.value = "inventory:changed";
  await t.answer(true);
  assert.equal(runs(), 1, "the release behaviour changed");
  assert.equal(t.signerInventory.calls, 0, "the preview-only stamp was read with the preview off");
});

test("a signer inventory stamp failure at Continue runs nothing and does not escape", async () => {
  const { t, runs } = await openBlankPassphraseInputCheck("psbt", {}, true);
  const wallet = t.who(), other = inspectorCardState(t, "nonce");
  t.signerInventory.throws = true;
  await t.answer(true);
  assert.equal(runs(), 0, "Continue ran without a readable signer inventory stamp");
  assert.ok(t.signerInventory.calls >= 2, "Continue did not try to take a fresh signer inventory stamp");
  assert.equal(t.who(), wallet);
  assertInspectorSkipped(t, "psbt", "signers");
  assertInspectorCardUnchanged(t, "nonce", other);
  assert.equal(t.app.hodlInspectorPassphraseUsed, true);
});

const clickBlankPassphraseWithInventoryFailure = async () => {
  const t = await freshSessionInspectors();
  t.app.__set.hodlSignerInventoryPreview(true);
  t.psbt(seedWords, "one");
  const before = {
    who: t.who(), asks: t.blank.asks.length, output: t.el("psbt-out").innerHTML,
    stamp: t.app.hodlPsbtInspected["psbt-go"],
  };
  t.signerInventory.calls = 0;
  t.signerInventory.throws = true;
  t.psbt(seedWords);
  return { t, before };
};

test("a signer inventory stamp failure before the PSBT question still asks and loads nothing", async () => {
  const { t, before } = await clickBlankPassphraseWithInventoryFailure();
  assert.equal(t.blank.asks.length, before.asks + 1, "an opening stamp failure skipped the question");
  assert.equal(t.blank.asks.at(-1), t.el("psbt-pass"));
  assert.equal(t.who(), before.who, "the click loaded the no-passphrase wallet without an answer");
  assert.equal(t.el("psbt-out").innerHTML, before.output);
  assert.equal(t.app.hodlPsbtInspected["psbt-go"], before.stamp);
  await t.answer(false);
});

test("a later readable signer inventory does not forgive an opening stamp failure", async () => {
  const { t, before } = await clickBlankPassphraseWithInventoryFailure();
  assert.equal(t.blank.asks.length, before.asks + 1, "an opening stamp failure skipped the question");
  const other = inspectorCardState(t, "nonce");
  t.signerInventory.throws = false;
  await t.answer(true);
  assert.equal(t.who(), before.who, "Continue ran after the opening stamp failure");
  assertInspectorSkipped(t, "psbt", "signers");
  assertInspectorCardUnchanged(t, "nonce", other);
  assert.equal(t.el("psbt-key").value, seedWords, "a key load cleared the typed words");
  assert.equal(t.app.hodlInspectorPassphraseUsed, true);
});

test("cancelling after an opening signer inventory stamp failure runs nothing and asks again later", async () => {
  const { t, before } = await clickBlankPassphraseWithInventoryFailure();
  assert.equal(t.blank.asks.length, before.asks + 1, "an opening stamp failure skipped the question");
  await t.answer(false);
  assert.equal(t.who(), before.who);
  assert.equal(t.el("psbt-out").innerHTML, before.output);
  assert.equal(t.app.hodlPsbtInspected["psbt-go"], before.stamp);
  t.signerInventory.throws = false;
  t.app.hodlPsbtGoClick();
  assert.equal(t.blank.asks.length, before.asks + 2, "a later ordinary click did not ask again");
  assert.equal(t.who(), before.who);
  await t.answer(false);
});

test("a signer inventory stamp failure does not block Nonce Continue or get read", async () => {
  const t = await freshSessionInspectors();
  t.app.__set.hodlSignerInventoryPreview(true);
  t.nonce(seedWords, "one");
  t.el("nonce-key").value = seedWords;
  t.el("nonce-pass").value = "";
  t.signerInventory.calls = 0;
  t.signerInventory.throws = true;
  let runs = 0;
  assert.equal(t.app.hodlAskBlankPassphrase("nonce", () => { runs += 1; }), true, "the Nonce question did not open");
  assert.equal(t.blank.asks.length, 1);
  await t.answer(true);
  assert.equal(runs, 1, "Nonce Continue did not run exactly once");
  assert.equal(t.signerInventory.calls, 0, "the Nonce card read the signer inventory");
});

for (const [station, id] of [
  ["psbt", "psbt-audit-before"],
  ["psbt", "psbt-rbf-original"],
  ["nonce", "psbt-ax-transcript"],
]) {
  test(`Continue refuses a ${id} change made while the blank-passphrase question is open`, async () => {
    const { t, runs } = await openBlankPassphraseInputCheck(station);
    const wallet = t.who();
    const otherCard = station === "psbt" ? "nonce" : "psbt";
    const other = inspectorCardState(t, otherCard);
    t.el(id).value = "finished upload";
    await t.answer(true);
    assert.equal(runs(), 0, `${id}: Continue ran an inspection the user was not asked about`);
    assert.equal(t.who(), wallet, `${id}: Continue loaded another key`);
    assertInspectorSkipped(t, station, "changed");
    assertInspectorCardUnchanged(t, otherCard, other);
    assert.equal(t.el(id).value, "finished upload");
    assert.equal(t.app.hodlInspectorPassphraseUsed, true);
  });
}

test("Continue runs once on either card when every inspection input is unchanged", async () => {
  for (const station of ["psbt", "nonce"]) {
    const { t, runs } = await openBlankPassphraseInputCheck(station);
    await t.answer(true);
    assert.equal(runs(), 1, `${station}: Continue did not run exactly once`);
    assert.equal(t.notices[station], null, `${station}: Continue left a skipped notice`);
  }
});

for (const [label, initial, changed] of [
  [
    "swapped audit values",
    { "psbt-audit-before": "ab", "psbt-rbf-original": "" },
    { "psbt-audit-before": "", "psbt-rbf-original": "ab" },
  ],
  [
    "audit text split differently",
    { "psbt-audit-before": "ab", "psbt-rbf-original": "" },
    { "psbt-audit-before": "a", "psbt-rbf-original": "b" },
  ],
]) {
  test(`Continue refuses ${label} while the blank-passphrase question is open`, async () => {
    const { t, runs } = await openBlankPassphraseInputCheck("psbt", initial);
    const wallet = t.who(), other = inspectorCardState(t, "nonce");
    for (const [id, value] of Object.entries(changed)) t.el(id).value = value;
    await t.answer(true);
    assert.equal(runs(), 0, `${label}: Continue ran the inspection`);
    assert.equal(t.who(), wallet, `${label}: Continue loaded another key`);
    assertInspectorSkipped(t, "psbt", "changed");
    assertInspectorCardUnchanged(t, "nonce", other);
    assert.equal(t.app.hodlInspectorPassphraseUsed, true);
  });
}

test("a changed PSBT input marks the skipped Continue and a later Continue runs once", async () => {
  const { t, runs } = await openBlankPassphraseInputCheck("psbt");
  const wallet = t.who(), other = inspectorCardState(t, "nonce");
  const renders = t.renders.length;
  t.el("psbt-audit-before").value = "changed while the question was open";
  await t.answer(true);
  assert.equal(runs(), 0);
  assert.equal(t.renders.length, renders);
  assert.equal(t.who(), wallet);
  assertInspectorSkipped(t, "psbt", "changed");
  assertInspectorCardUnchanged(t, "nonce", other);
  assert.equal(t.app.hodlInspectorPassphraseUsed, true);

  t.app.hodlPsbtGoClick();
  assert.equal(t.blank.asks.length, 2, "the later ordinary click did not ask again");
  await t.answer(true);
  assert.equal(t.renders.length, renders + 1, "the later Continue did not run exactly one inspection");
  assert.equal(t.notices.psbt, null, "the successful run did not clear the skip notice");
  assert.match(t.el("psbt-out").innerHTML, /^inspect:hd:/);
  assert.notEqual(t.app.hodlPsbtInspected["psbt-go"], undefined);
});

test("a changed Nonce input marks only the Nonce card and a later Continue runs once", async () => {
  const { t, runs } = await openBlankPassphraseInputCheck("nonce");
  const wallet = t.who(), other = inspectorCardState(t, "psbt");
  const renders = t.renders.length;
  t.el("psbt-ax-transcript").value = "changed while the question was open";
  await t.answer(true);
  assert.equal(runs(), 0);
  assert.equal(t.renders.length, renders);
  assert.equal(t.who(), wallet);
  assertInspectorSkipped(t, "nonce", "changed");
  assertInspectorCardUnchanged(t, "psbt", other);
  assert.equal(t.app.hodlInspectorPassphraseUsed, true);

  t.app.hodlNonceGoClick();
  assert.equal(t.blank.asks.length, 2, "the later ordinary click did not ask again");
  await t.answer(true);
  assert.equal(t.renders.length, renders + 1, "the later Continue did not run exactly one inspection");
  assert.equal(t.notices.nonce, null, "the successful run did not clear the skip notice");
  assert.match(t.el("nonce-out").innerHTML, /^nonce:hd:/);
});

test("an opening signer inventory failure retires and marks a confirmed Continue", async () => {
  const { t, before } = await clickBlankPassphraseWithInventoryFailure();
  const other = inspectorCardState(t, "nonce");
  const renders = t.renders.length;
  await t.answer(true);
  assert.equal(t.renders.length, renders);
  assert.equal(t.who(), before.who);
  assertInspectorSkipped(t, "psbt", "signers");
  assertInspectorCardUnchanged(t, "nonce", other);
  assert.equal(t.el("psbt-key").value, seedWords);
  assert.equal(t.app.hodlInspectorPassphraseUsed, true);
});

test("a signer inventory failure only at Continue retires and marks the PSBT card", async () => {
  const { t, runs } = await openBlankPassphraseInputCheck("psbt", {}, true);
  const wallet = t.who(), other = inspectorCardState(t, "nonce");
  t.signerInventory.throws = true;
  await t.answer(true);
  assert.equal(runs(), 0);
  assert.equal(t.who(), wallet);
  assertInspectorSkipped(t, "psbt", "signers");
  assertInspectorCardUnchanged(t, "nonce", other);
  assert.equal(t.app.hodlInspectorPassphraseUsed, true);
});

test("a different signer inventory at Continue retires and marks the PSBT card", async () => {
  const { t, runs } = await openBlankPassphraseInputCheck("psbt", {}, true);
  const wallet = t.who(), other = inspectorCardState(t, "nonce");
  t.signerInventory.value = "inventory:different";
  await t.answer(true);
  assert.equal(runs(), 0);
  assert.equal(t.who(), wallet);
  assertInspectorSkipped(t, "psbt", "changed");
  assertInspectorCardUnchanged(t, "nonce", other);
  assert.equal(t.app.hodlInspectorPassphraseUsed, true);
});

test("going back after an input change keeps the earlier result and shows no skip notice", async () => {
  const { t, runs } = await openBlankPassphraseInputCheck("psbt");
  const before = inspectorCardState(t, "psbt"), other = inspectorCardState(t, "nonce");
  const renders = t.renders.length;
  t.el("psbt-audit-before").value = "changed while the question was open";
  await t.answer(false);
  assert.equal(runs(), 0);
  assert.equal(t.renders.length, renders);
  assertInspectorCardUnchanged(t, "psbt", before);
  assertInspectorCardUnchanged(t, "nonce", other);
  assert.equal(t.notices.psbt, null);
  assert.equal(t.app.hodlInspectorPassphraseUsed, true);
});

test("changed-input and signer-inventory skip notices have three distinct keys", async () => {
  const keys = [];
  const psbt = await openBlankPassphraseInputCheck("psbt");
  psbt.t.el("psbt-audit-before").value = "changed";
  await psbt.t.answer(true);
  keys.push(psbt.t.notices.psbt?.key);

  const nonce = await openBlankPassphraseInputCheck("nonce");
  nonce.t.el("psbt-ax-transcript").value = "changed";
  await nonce.t.answer(true);
  keys.push(nonce.t.notices.nonce?.key);

  const signers = await openBlankPassphraseInputCheck("psbt", {}, true);
  signers.t.signerInventory.throws = true;
  await signers.t.answer(true);
  keys.push(signers.t.notices.psbt?.key);

  for (const key of keys) assert.ok(typeof key === "string" && key.length > 0);
  assert.equal(new Set(keys).size, 3);
});

test("End session closes the question and switches it off", async () => {
  const t = await freshSessionInspectors();
  t.psbt(seedWords, "one");
  t.psbt(seedWords);
  assert.equal(t.blank.asks.length, 1);
  t.app.hodlEndPsbtSession();
  await Promise.resolve();
  await Promise.resolve();
  assert.equal(t.app.hodlInspectorPassphraseUsed, false);
  assert.deepEqual(t.blank.closes, [{ restoreFocus: false }]);
  assert.equal(t.el("psbt-key").value, "");
  t.el("psbt-text").value = "payload";
  t.psbt(seedWords);
  assert.equal(t.blank.asks.length, 1, "the ended session armed another question");
  assert.match(t.el("psbt-out").innerHTML, /^inspect:hd:/);
});

test("a Nonce run with a new hex key clears the PSBT result and re-arms PSBT Inspect", async () => {
  const t = await freshSessionInspectors();
  t.psbt(sessionHexA);
  assert.equal(t.el("psbt-out").innerHTML, "inspect:single:01");
  t.nonce(sessionHexB);
  assert.equal(t.el("psbt-out").innerHTML, "");
  assert.equal(t.el("psbt-go").disabled, false);
  assert.equal(t.el("nonce-out").innerHTML, "nonce:single:02");
  assert.equal(t.el("nonce-go").disabled, true);
  assert.equal(t.app.hodlPsbtInspected["psbt-go"], undefined);
});

test("a PSBT run with a new hex key clears the Nonce result and re-arms Nonce Inspect", async () => {
  const t = await freshSessionInspectors();
  t.nonce(sessionHexA);
  assert.equal(t.el("nonce-out").innerHTML, "nonce:single:01");
  t.psbt(sessionHexB);
  assert.equal(t.el("nonce-out").innerHTML, "");
  assert.equal(t.el("nonce-go").disabled, false);
  assert.equal(t.el("psbt-out").innerHTML, "inspect:single:02");
  assert.equal(t.el("psbt-go").disabled, true);
  assert.equal(t.app.hodlPsbtInspected["nonce-go"], undefined);
});

test("equal session descriptions from two passphrases do not preserve the other card's result or stamp", async () => {
  const t = await freshSessionInspectors();
  t.psbt(seedWords, "one");
  const first = t.who();
  assert.match(first, /^hd:/);
  t.nonce(seedWords, "two");
  assert.match(t.who(), /^hd:/);
  assert.notEqual(t.who(), first, "fixture: the passphrases select different roots");
  assert.equal(t.el("psbt-out").innerHTML, "");
  assert.equal(t.el("psbt-go").disabled, false);
  assert.match(t.el("nonce-out").innerHTML, /^nonce:hd:/);
  assert.equal(t.el("nonce-go").disabled, true);
  assert.equal(t.app.hodlPsbtInspected["psbt-go"], undefined);
});

test("a bad-checksum WIF drops the old session and clears the other card's result", async () => {
  const t = await freshSessionInspectors();
  const validWif = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn";
  // Same WIF shape, but the changed final character invalidates its checksum.
  const badWif = validWif.slice(0, -1) + "m";
  t.psbt(sessionHexA);
  t.nonce(badWif);
  assert.equal(t.who(), "none", "the failed typed load dropped the old key");
  assert.equal(t.el("psbt-out").innerHTML, "");
  assert.equal(t.el("nonce-out").innerHTML, "");
  assert.equal(t.el("psbt-go").disabled, false);
  assert.equal(t.app.hodlPsbtInspected["psbt-go"], undefined);
});

test("hodlPickPsbtSessionKey clears both cards' results and stamps", async () => {
  const t = await freshSessionInspectors();
  t.psbt(sessionHexA);
  t.nonce();
  assert.equal(t.el("psbt-out").innerHTML, "inspect:single:01");
  assert.equal(t.el("nonce-out").innerHTML, "nonce:single:01");
  t.pick(sessionHexB);
  assert.equal(t.who(), "single:02");
  assert.equal(t.el("psbt-out").innerHTML, "");
  assert.equal(t.el("nonce-out").innerHTML, "");
  assert.equal(t.app.hodlPsbtInspected["psbt-go"], undefined);
  assert.equal(t.app.hodlPsbtInspected["nonce-go"], undefined);
  assert.equal(t.el("psbt-go").disabled, false);
  assert.equal(t.el("nonce-go").disabled, false);
  assert.equal(t.el("psbt-text").value, "payload");
  assert.equal(t.el("nonce-text").value, "payload");
});

test("a run with no typed key keeps the other card's current-session result", async () => {
  const t = await freshSessionInspectors();
  t.psbt(sessionHexA);
  t.nonce(sessionHexB);
  assert.equal(t.el("psbt-out").innerHTML, "", "the key change retired the old-key result first");
  const kept = t.el("nonce-out").innerHTML;
  assert.equal(kept, "nonce:single:02");
  t.psbt();
  assert.equal(t.el("psbt-out").innerHTML, "inspect:single:02");
  assert.equal(t.el("nonce-out").innerHTML, kept);
  assert.equal(t.el("nonce-go").disabled, true, "the unchanged current-session run keeps its stamp");
});

test("a key change clears the PSBT result even when its audit cleanup fails, and forgets the stored runs", async () => {
  const t = await freshSessionInspectors();
  t.psbt(sessionHexA);
  t.nonce();
  assert.ok(t.app.hodlPsbtLast && t.app.hodlNonceLast, "fixture: both runs are stored");
  // The signer audit and RBF cleanup read the output through these.
  t.el("psbt-out").querySelector = t.el("psbt-out").replaceChildren = () => { throw new Error("cleanup failed"); };
  t.app.hodlPsbtWipeMem();
  assert.equal(t.el("psbt-out").innerHTML, "", "the old key's result stayed on screen");
  assert.equal(t.el("nonce-out").innerHTML, "");
  assert.equal(t.app.hodlPsbtLast, null);
  assert.equal(t.app.hodlNonceLast, null);
  // Not every caller refreshes the buttons after a key change.
  assert.equal(t.el("psbt-go").disabled, false, "PSBT Inspect stayed off after its result was cleared");
  assert.equal(t.el("nonce-go").disabled, false, "Nonce Inspect stayed off after its result was cleared");
});

test("hodlPsbtWipeMem wipes the key when retiring the results throws", async () => {
  const t = await freshSessionInspectors();
  t.psbt(sessionHexA);
  const held = t.app.hodlPsbtPriv;
  assert.ok(held.some((byte) => byte !== 0), "fixture: a key is loaded");
  t.nonce();
  assert.equal(t.el("nonce-out").innerHTML, "nonce:single:01");
  let attempts = 0;
  Object.defineProperty(t.el("psbt-out"), "innerHTML", { get: () => "", set() {
    attempts += 1;
    throw new Error("retire failed");
  } });
  // The button refresh that follows fails as well.
  t.el("psbt-go").setAttribute = () => { throw new Error("refresh failed"); };
  assert.doesNotThrow(() => t.app.hodlPsbtWipeMem());
  assert.equal(attempts, 1, "the session wipe attempted to retire the rendered result");
  assert.equal(t.app.hodlPsbtInspected["psbt-go"], undefined, "a page error kept the old run's stamp");
  assert.equal(t.el("nonce-out").innerHTML, "", "an error in one card kept the other card's result");
  assert.equal(t.app.hodlPsbtInspected["nonce-go"], undefined);
  assert.ok(held.every((byte) => byte === 0), "the key's own bytes were not erased");
  assert.equal(t.app.hodlPsbtPriv, null);
  assert.equal(t.app.hodlPsbtHd, null);
  assert.equal(t.who(), "none");
});
