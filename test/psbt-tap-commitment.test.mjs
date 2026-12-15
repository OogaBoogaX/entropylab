// The PSBT Inspector's step-by-step Taproot commitment view (#1674, follow-up
// to #418): the psbt-wasm verifier's trace of each finalized script-path
// spend (doc.taprootCommitments), its rendering, and its wiring into the
// Inspector.
//
// Contract: the trace is the verifier's own control-block check, so its
// verdict equals the problem list's verdict for the same input in every
// case, and its intermediate values (TapLeaf hash, merkle root, TapTweak,
// tweaked output key, parity) are BIP-341's published ones; the view renders
// that trace collapsed, escaped, and only in preview builds.
//
// Expected values are BIP-341's wallet test vectors (scriptPubKey section,
// test/fixtures/bip341/) and BIP-352 vector 19's NUMS spends, never output of
// the code under test. Hooks are data-* attributes; copy is not asserted.
// Run with `npm test`.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { psbtInspectDoc, psbtWasmReady } from "../src/js/psbt-wasm.js";
import { tapCommitmentOmittedHtml, tapCommitmentStepsHtml } from "../src/js/psbt-tap-commitment-view.js";
import { loadAppFunctions } from "./app-slice-harness.mjs";

await psbtWasmReady;

const fixture = (name) => JSON.parse(readFileSync(new URL(`./fixtures/${name}`, import.meta.url), "utf8"));
const BIP341 = fixture("bip341/wallet-test-vectors.json");
const BIP352 = fixture("bip352-send-and-receive.json");
const NUMS_H = "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0";

const unhex = (hex) => Uint8Array.from(Buffer.from(hex, "hex"));
const compact = (n) => (n < 0xfd ? [n] : [0xfd, n & 255, n >> 8]);
const withLength = (bytes) => [...compact(bytes.length), ...bytes];

// A PSBT (v0) whose `count` inputs (prevouts 11…11:0, :1, …) are each a
// finalized P2TR spend of `outputKeyHex` with final witness `items`: witness
// UTXO plus PSBT_IN_FINAL_SCRIPTWITNESS, one 1000-sat OP_TRUE output.
// `trailing` bytes follow the serialized witness inside its field.
const scriptPathPsbt = (outputKeyHex, items, count = 1, trailing = []) => {
  const inputs = Array.from({ length: count }, (_, vout) => [...new Array(32).fill(0x11), vout, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff]);
  const tx = [2, 0, 0, 0, ...compact(count), ...inputs.flat(), 1, 0xe8, 0x03, 0, 0, 0, 0, 0, 0, 1, 0x51, 0, 0, 0, 0];
  const utxo = [0x50, 0xc3, 0, 0, 0, 0, 0, 0, ...withLength([0x51, 0x20, ...unhex(outputKeyHex)])];
  const witness = [...compact(items.length), ...items.flatMap((item) => withLength([...item])), ...trailing];
  const inputMap = [1, 1, ...withLength(utxo), 1, 8, ...withLength(witness), 0];
  return Uint8Array.from([
    0x70, 0x73, 0x62, 0x74, 0xff,
    1, 0, ...withLength(tx), 0,
    ...Array.from({ length: count }, () => inputMap).flat(),
    0,
  ]);
};

// The problem list's control-block verdict for input 0: the existing check.
const checkFails = (doc) => doc.problems.some((p) => p.scope === "input 0" && p.code === "final_witness_bad" && p.severity === "error");

const tracedDoc = (bytes) => psbtInspectDoc(bytes, { taprootCommitments: true });

test("requesting steps changes only the optional trace data, even on a failed check", () => {
  const vector = BIP341.scriptPubKey[1];
  const script = unhex(leavesOf(vector.given.scriptTree)[0].script);
  for (const valid of [true, false]) {
    const control = unhex(vector.expected.scriptPathControlBlocks[0]);
    if (!valid) control[0] ^= 1;
    const bytes = scriptPathPsbt(vector.intermediary.tweakedPubkey, [script, control]);
    const plain = psbtInspectDoc(bytes);
    assert.equal(checkFails(plain), !valid);
    assert.equal(Object.hasOwn(plain, "taprootCommitments"), false);
    const { taprootCommitments, taprootCommitmentsOmitted, ...rest } = tracedDoc(bytes);
    assert.deepEqual(rest, plain);
    assert.equal(taprootCommitmentsOmitted, 0);
    assert.equal(taprootCommitments[0].verified, valid);
  }
});

const inspect = (outputKeyHex, items) => {
  const doc = tracedDoc(scriptPathPsbt(outputKeyHex, items));
  assert.equal(doc.taprootCommitments.length, 1, "one script-path spend, one trace");
  const [trace] = doc.taprootCommitments;
  assert.equal(trace.input, 0);
  assert.equal(trace.verified, !checkFails(doc), "the trace and the problem list agree");
  return { doc, trace };
};

const leavesOf = (tree) => (tree === null ? [] : Array.isArray(tree) ? tree.flatMap(leavesOf) : [tree]).sort((a, b) => a.id - b.id);

const withPreview = (enabled, run) => {
  const had = Object.hasOwn(globalThis, "__ENTROPYLAB_PREVIEW__");
  const previous = globalThis.__ENTROPYLAB_PREVIEW__;
  try {
    if (enabled === undefined) delete globalThis.__ENTROPYLAB_PREVIEW__;
    else globalThis.__ENTROPYLAB_PREVIEW__ = enabled;
    return run();
  } finally {
    if (had) globalThis.__ENTROPYLAB_PREVIEW__ = previous;
    else delete globalThis.__ENTROPYLAB_PREVIEW__;
  }
};

// The step kinds a rendered view lists, in order (data-tap-step hooks).
const stepKinds = (html) => [...html.matchAll(/data-tap-step='([a-z-]+)'/g)].map((match) => match[1]);
const detailsTag = (html) => html.match(/^<details\b[^>]*>/)?.[0] ?? "";

// Every published script-path spend: 11 tapscript leaves verify, vector 3's
// 0xfa leaf is refused by the verifier before any hashing.
const publishedSpends = () => BIP341.scriptPubKey.flatMap((vector, n) => {
  const controls = vector.expected.scriptPathControlBlocks;
  if (!controls) return [];
  return leavesOf(vector.given.scriptTree).map((leaf, i) => ({ n, vector, leaf, control: controls[i] }));
});

test("the verifier's trace reproduces every published BIP-341 script-path value", () => {
  let verified = 0, refused = 0;
  for (const { n, vector, leaf, control } of publishedSpends()) {
    const what = `vector ${n} leaf ${leaf.id}`;
    const outputKey = vector.intermediary.tweakedPubkey;
    const { doc, trace } = inspect(outputKey, [unhex(leaf.script), unhex(control)]);
    assert.equal(trace.internalKey, vector.given.internalPubkey, what);
    assert.equal(trace.leafVersion, leaf.leafVersion, what);
    assert.equal(trace.outputKey, outputKey, what);
    assert.equal(trace.controlBlockBytes, control.length / 2, what);
    if (leaf.leafVersion !== 0xc0) {
      refused++;
      assert.equal(trace.verified, false, what);
      assert.equal(trace.outcome, "leaf_version_unsupported", what);
      assert.equal(trace.leafHash, null, what);
      continue;
    }
    verified++;
    assert.equal(trace.verified, true, what);
    assert.equal(doc.errorCount, 0, what);
    assert.equal(trace.leafHash, vector.intermediary.leafHashes[leaf.id], what);
    assert.equal(trace.merkleRoot, vector.intermediary.merkleRoot, what);
    assert.equal(trace.tweak, vector.intermediary.tweak, what);
    assert.equal(trace.tweakedKey, outputKey, what);
    // The published control byte carries the output key's parity bit.
    const parity = parseInt(control.slice(0, 2), 16) & 1 ? "odd" : "even";
    assert.equal(trace.tweakedParity, parity, what);
    assert.equal(trace.controlParity, parity, what);
    // One TapBranch step per control-block node, in order, from the leaf
    // hash to the root, each ordered lexicographically (BIP-341).
    const nodes = control.slice(66).match(/.{64}/g) ?? [];
    assert.deepEqual(trace.branches.map((step) => step.sibling), nodes, what);
    trace.branches.forEach((step, i) => {
      assert.equal(step.node, i === 0 ? trace.leafHash : trace.branches[i - 1].parent, what);
      assert.equal(step.nodeFirst, step.node < step.sibling, what);
    });
    assert.equal(trace.branches.at(-1)?.parent ?? trace.leafHash, vector.intermediary.merkleRoot, what);
    assert.equal(trace.numsInternalKey, false, what);
  }
  assert.deepEqual([verified, refused], [11, 1]);
});

test("every tampered spend fails in the trace exactly when the existing check fails", () => {
  const vector = BIP341.scriptPubKey[5];
  const outputKey = vector.intermediary.tweakedPubkey;
  const script = unhex(leavesOf(vector.given.scriptTree)[1].script);
  const control = unhex(vector.expected.scriptPathControlBlocks[1]);
  const edit = (bytes, change) => { const copy = Uint8Array.from(bytes); change(copy); return copy; };
  const G = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
  const depth = (nodes) => Uint8Array.from([...control.slice(0, 33), ...new Array(32 * nodes).fill(0x11)]);
  const cases = [
    ["wrong sibling", outputKey, script, edit(control, (c) => { c[33] ^= 1; }), "key_mismatch"],
    ["wrong parity bit", outputKey, script, edit(control, (c) => { c[0] ^= 1; }), "parity_mismatch"],
    ["wrong leaf version", outputKey, script, edit(control, (c) => { c[0] = 0xc2 | (c[0] & 1); }), "leaf_version_unsupported"],
    ["tampered script", outputKey, edit(script, (s) => { s[1] ^= 1; }), control, "key_mismatch"],
    ["wrong internal key", outputKey, script, edit(control, (c) => c.set(unhex(G), 1)), "key_mismatch"],
    ["wrong output key", G, script, control, "key_mismatch"],
    ["128-node path", outputKey, script, depth(128), "key_mismatch"],
    ["129-node path (over BIP-341's limit)", outputKey, script, depth(129), "control_block_undecodable"],
    ["short control block", outputKey, script, control.slice(0, 34), "control_block_undecodable"],
  ];
  for (const [what, key, leafScript, block, outcome] of cases) {
    const { doc, trace } = inspect(key, [leafScript, block]);
    assert.equal(trace.verified, false, what);
    assert.equal(trace.outcome, outcome, what);
    assert.ok(checkFails(doc), `${what}: the existing check fails too`);
    const html = withPreview(true, () => tapCommitmentStepsHtml(trace));
    assert.match(detailsTag(html), /data-tap-verdict='failed'/, what);
    assert.equal(stepKinds(html).at(-1), "verdict", what);
  }
  // The parity case: the x coordinate matches, only the bit differs.
  const { trace } = inspect(outputKey, [script, edit(control, (c) => { c[0] ^= 1; })]);
  assert.equal(trace.tweakedKey, outputKey);
  assert.notEqual(trace.tweakedParity, trace.controlParity);
});

test("BIP-352's NUMS spends are traced against their prevouts, parity included", () => {
  const vector = BIP352.find((item) => item.comment.includes("NUMS point"));
  let seen = 0;
  for (const vin of vector.sending[0].given.vin) {
    const raw = unhex(vin.txinwitness);
    // Witness serialization: count, then length-prefixed items (all short).
    const items = [];
    for (let at = 1, n = 0; n < raw[0]; n++) { items.push(raw.slice(at + 1, at + 1 + raw[at])); at += 1 + raw[at]; }
    const annex = items.length >= 2 && items.at(-1)[0] === 0x50 ? 1 : 0;
    const stack = items.slice(0, items.length - annex);
    if (stack.length < 2 || stack.at(-1).length !== 33 || Buffer.from(stack.at(-1).slice(1)).toString("hex") !== NUMS_H) continue;
    seen++;
    const outputKey = vin.prevout.scriptPubKey.hex.slice(4);
    const { trace } = inspect(outputKey, items);
    assert.equal(trace.internalKey, NUMS_H);
    assert.equal(trace.numsInternalKey, true);
    assert.equal(trace.tweakedKey, outputKey, "the x coordinate commits to the published prevout");
    // Exactly one parity bit proves the spend: flipping it flips the verdict
    // in the trace and in the existing check alike.
    const flipped = items.map((item) => Uint8Array.from(item));
    flipped[stack.length - 1][0] ^= 1;
    const other = inspect(outputKey, flipped).trace;
    assert.equal(other.verified, !trace.verified);
    assert.equal((trace.verified ? other : trace).outcome, "parity_mismatch");
    const html = withPreview(true, () => tapCommitmentStepsHtml(trace));
    assert.ok(stepKinds(html).includes("internal-key"));
    // The NUMS conclusion appears only under a verified proof.
    for (const shown of [trace, other]) {
      const rendered = withPreview(true, () => tapCommitmentStepsHtml(shown));
      assert.equal(/data-tap-nums/.test(rendered), shown.verified, "the NUMS note follows the verdict");
    }
  }
  assert.equal(seen, 2);
});

test("a NUMS point in a mismatched block cannot establish the output’s spend paths", () => {
  const { trace } = inspect(BIP341.scriptPubKey[1].intermediary.tweakedPubkey, [unhex("51"), unhex("c0" + NUMS_H)]);
  assert.equal(trace.outcome, "key_mismatch");
  assert.equal(trace.numsInternalKey, true);
  const html = withPreview(true, () => tapCommitmentStepsHtml(trace));
  assert.doesNotMatch(html, /data-tap-nums/, "a failed proof draws no NUMS conclusion");
  assert.ok(html.includes(NUMS_H));
});

test("the view renders the trace's steps in chain order, collapsed, ending in its verdict", () => {
  for (const { vector, leaf, control } of publishedSpends()) {
    const { trace } = inspect(vector.intermediary.tweakedPubkey, [unhex(leaf.script), unhex(control)]);
    const html = withPreview(true, () => tapCommitmentStepsHtml(trace));
    const tag = detailsTag(html);
    assert.ok(tag, "a disclosure block");
    assert.doesNotMatch(tag, /\sopen\b/, "collapsed by default");
    assert.match(tag, /data-tap-commitment='0'/);
    assert.match(tag, new RegExp(`data-tap-verdict='${trace.verified ? "verified" : "failed"}'`));
    const expected = trace.verified
      ? ["leaf", ...trace.branches.map(() => "branch"), "root", "internal-key", "tweak", "tweaked-key", "claimed-key", "parity", "verdict"]
      : ["internal-key", "claimed-key", "parity", "verdict"];
    assert.deepEqual(stepKinds(html), expected);
    for (const hexValue of [trace.leafHash, trace.merkleRoot, trace.tweak, trace.tweakedKey, ...trace.branches.flatMap((b) => [b.sibling, b.parent])]) {
      if (hexValue) assert.ok(html.includes(hexValue), "each value is shown");
    }
  }
});

test("the view is preview-only and never an HTML sink", () => {
  const { trace } = inspect(BIP341.scriptPubKey[1].intermediary.tweakedPubkey, [
    unhex(leavesOf(BIP341.scriptPubKey[1].given.scriptTree)[0].script),
    unhex(BIP341.scriptPubKey[1].expected.scriptPathControlBlocks[0]),
  ]);
  assert.equal(withPreview(undefined, () => tapCommitmentStepsHtml(trace)), "", "a release build renders nothing");
  assert.equal(withPreview(false, () => tapCommitmentStepsHtml(trace)), "");
  assert.equal(withPreview(undefined, () => tapCommitmentOmittedHtml()), "");
  assert.match(withPreview(true, () => tapCommitmentOmittedHtml()), /data-tap-commitment-omitted/);
  const hostile = "<img src=x onerror=alert(1)>";
  const html = withPreview(true, () => tapCommitmentStepsHtml({
    ...trace, verified: false, outcome: "key_mismatch", leafHash: hostile, merkleRoot: hostile, tweak: hostile, internalKey: hostile,
    tweakedKey: hostile, outputKey: hostile + "'", branches: [{ node: hostile, sibling: hostile, parent: hostile, nodeFirst: true }],
  }));
  assert.ok(!html.includes("<img"), "values are escaped");
  // A forged "verified" field that is not exactly true never paints as verified.
  assert.match(detailsTag(withPreview(true, () => tapCommitmentStepsHtml({ ...trace, verified: "true" }))), /data-tap-verdict='failed'/);
});

test("a final witness with trailing bytes never yields a verified trace", () => {
  const vector = BIP341.scriptPubKey[1];
  const items = [unhex(leavesOf(vector.given.scriptTree)[0].script), unhex(vector.expected.scriptPathControlBlocks[0])];
  const canonical = tracedDoc(scriptPathPsbt(vector.intermediary.tweakedPubkey, items));
  assert.equal(canonical.taprootCommitments[0].verified, true, "the canonical witness verifies");
  const padded = tracedDoc(scriptPathPsbt(vector.intermediary.tweakedPubkey, items, 1, [0]));
  assert.ok(padded.problems.some((p) => p.scope === "input 0" && p.code === "field_decode"), "the field itself is refused");
  assert.equal(padded.taprootCommitments.some((trace) => trace.verified), false, "a partly read witness must never look verified");
});

test("the verifier caps the trace list and counts the rest", () => {
  // 70 script-path inputs: all checked, 64 traced (the problem-list cap).
  const vector = BIP341.scriptPubKey[1];
  const items = [unhex(leavesOf(vector.given.scriptTree)[0].script), unhex(vector.expected.scriptPathControlBlocks[0])];
  const many = tracedDoc(scriptPathPsbt(vector.intermediary.tweakedPubkey, items, 70));
  assert.equal(many.errorCount, 0);
  assert.equal(many.taprootCommitments.length, 64);
  assert.equal(many.taprootCommitmentsOmitted, 6);
  assert.deepEqual(many.taprootCommitments.map((trace) => trace.input), Array.from({ length: 64 }, (_, i) => i));
  assert.ok(many.taprootCommitments.every((trace) => trace.verified));
});

// ── Inspector wiring ─────────────────────────────────────────────────────────

const inertDom = new Proxy(function () {}, { get: (target, key) => (key === Symbol.toPrimitive ? () => "" : key === "then" ? undefined : inertDom), apply: () => inertDom, construct: () => inertDom });
// The app slice reads document/window while it loads and renders. They are
// installed around each use rather than for the whole file: a file-level
// after() hook can run before tests registered after a top-level await (Node
// 22), which removed them mid-file in CI.
const DOM_GLOBALS = { __ENTROPYLAB_TEST_HOOKS__: false, document: inertDom, window: inertDom };
const withDom = async (run) => {
  const saved = Object.keys(DOM_GLOBALS).map((key) => [key, Object.hasOwn(globalThis, key), globalThis[key]]);
  Object.assign(globalThis, DOM_GLOBALS);
  try {
    return await run();
  } finally {
    for (const [key, had, value] of saved) {
      if (had) globalThis[key] = value;
      else delete globalThis[key];
    }
  }
};
const app = await withDom(() => loadAppFunctions(["hodlRenderPsbt", "hodlParsePsbt", "hodlPsbtWipeMem", "hodlPsbtExpandTapTrace", "hodlFinalIsTapScriptPath"], {
  settable: ["hodlPsbtNonceHistory", "hodlPsbtLast"],
  stubs: { hodlSessionOwnership: () => new Map(), hodlPsbtAnalysisSummary: () => "" },
}));
const render = (bytes) => withDom(() => {
  app.__set.hodlPsbtNonceHistory([]);
  try {
    return app.hodlRenderPsbt(app.hodlParsePsbt(bytes), new Uint8Array(), "2026-01-01T00:00:00.000Z", "inspect");
  } finally {
    app.hodlPsbtWipeMem();
  }
});

test("the Inspector shows each script-path input's own trace under it, in preview builds only", async () => {
  const vector = BIP341.scriptPubKey[5];
  const outputKey = vector.intermediary.tweakedPubkey;
  const script = unhex(leavesOf(vector.given.scriptTree)[1].script);
  const control = unhex(vector.expected.scriptPathControlBlocks[1]);
  const good = scriptPathPsbt(outputKey, [script, control]);
  const bad = scriptPathPsbt(outputKey, [script, Uint8Array.from(control, (byte, i) => (i === 40 ? byte ^ 1 : byte))]);

  const shown = await withPreview(true, () => render(good));
  const block = shown.match(/<details\b[^>]*data-tap-commitment='0'[^>]*>/g) ?? [];
  assert.equal(block.length, 1, "one view, for input 0");
  assert.match(block[0], /data-tap-verdict='verified'/);
  assert.ok(shown.indexOf("data-tap-commitment='0'") > shown.indexOf("data-psbt-inputs"), "inside the inputs section");

  assert.deepEqual(stepKinds(shown), [], "details are built only on first expansion");
  const failed = await withPreview(true, () => render(bad));
  assert.match(failed, /data-tap-commitment='0'[^>]*data-tap-verdict='failed'/);
  assert.match(failed, /<details\b[^>]*data-psbt-inputs[^>]*data-problem='true'/, "a failed commitment opens the inputs block");

  assert.doesNotMatch(await withPreview(undefined, () => render(good)), /data-tap-commitment/, "release builds show nothing");
});

test("the display-limit note marks only script-path spends past the trace cap", async () => {
  // 66 script-path inputs (64 traced, 2 past the cap) then one key-path
  // input. A key-path spend has no control block, so it never gets a trace
  // and must never get the note that its commitment "was still checked".
  const vector = BIP341.scriptPubKey[1];
  const outputKey = vector.intermediary.tweakedPubkey;
  const scriptPath = [unhex(leavesOf(vector.given.scriptTree)[0].script), unhex(vector.expected.scriptPathControlBlocks[0])];
  const keyPath = [new Uint8Array(64).fill(1)];
  const many = scriptPathPsbt(outputKey, scriptPath, 67);
  // Swap the last input map's final witness for the one-item key-path stack.
  const witnessOf = (items) => [...compact(items.length), ...items.flatMap((item) => withLength([...item]))];
  const oldTail = Uint8Array.from([1, 8, ...withLength(witnessOf(scriptPath)), 0, 0]);
  const newTail = Uint8Array.from([1, 8, ...withLength(witnessOf(keyPath)), 0, 0]);
  const head = many.slice(0, many.length - oldTail.length);
  assert.deepEqual(many.slice(head.length), oldTail, "the last input map ends with the script-path witness");
  const doc = tracedDoc(Uint8Array.from([...head, ...newTail]));
  assert.equal(doc.taprootCommitments.length, 64);
  assert.equal(doc.taprootCommitmentsOmitted, 2, "the key-path input is not a traced spend");
  const shown = await withPreview(true, () => render(Uint8Array.from([...head, ...newTail])));
  assert.equal((shown.match(/data-tap-commitment='\d+'/g) ?? []).length, 64);
  assert.equal((shown.match(/data-tap-commitment-omitted/g) ?? []).length, 2, "one note per omitted script-path spend, none for the key-path input");
});

test("the display-limit note covers a script-path spend of more than 100 witness items", async () => {
  // 64 traced spends, then one whose stack is 99 filler items, the script
  // and the control block: the verifier counts it as omitted, so the
  // Inspector owes it the note.
  const vector = BIP341.scriptPubKey[1];
  const outputKey = vector.intermediary.tweakedPubkey;
  const scriptPath = [unhex(leavesOf(vector.given.scriptTree)[0].script), unhex(vector.expected.scriptPathControlBlocks[0])];
  const large = [...Array.from({ length: 99 }, () => Uint8Array.of(1)), ...scriptPath];
  assert.equal(large.length, 101);
  const many = scriptPathPsbt(outputKey, scriptPath, 65);
  const witnessOf = (items) => [...compact(items.length), ...items.flatMap((item) => withLength([...item]))];
  const oldTail = Uint8Array.from([1, 8, ...withLength(witnessOf(scriptPath)), 0, 0]);
  const head = many.slice(0, many.length - oldTail.length);
  assert.deepEqual(many.slice(head.length), oldTail);
  const bytes = Uint8Array.from([...head, 1, 8, ...withLength(witnessOf(large)), 0, 0]);
  const doc = tracedDoc(bytes);
  assert.equal(doc.taprootCommitments.length, 64);
  assert.equal(doc.taprootCommitmentsOmitted, 1, "the verifier checked the 101-item spend");
  const shown = await withPreview(true, () => render(bytes));
  assert.equal((shown.match(/data-tap-commitment-omitted/g) ?? []).length, 1, "the omitted spend gets its note");
});

test("an open disclosure renders its cached trace once and ignores retired results", async () => {
  const { vector, leaf, control } = publishedSpends()[0];
  const { trace } = inspect(vector.intermediary.tweakedPubkey, [unhex(leaf.script), unhex(control)]);
  const writes = [];
  const body = { childNodes: writes, set innerHTML(html) { writes.push(html); } };
  const target = { open: false, dataset: { tapCommitment: "0" }, querySelector: () => body };
  const expand = () => withPreview(true, () => app.hodlPsbtExpandTapTrace({ target, currentTarget: { contains: (node) => node === target } }));
  app.__set.hodlPsbtLast({ parsed: { referenceVerdict: { tapCommitments: new Map([[0, trace]]) } } });
  try {
    expand();
    assert.equal(writes.length, 0);
    target.open = true;
    expand();
    expand();
    assert.equal(writes.length, 1);
    assert.ok(writes[0].includes(vector.intermediary.merkleRoot));
  } finally {
    app.__set.hodlPsbtLast(null);
  }
  // A changed session key wipes the cached run while the result stays on
  // screen: a trace opened afterwards says so instead of staying empty, and
  // never shows the cleared trace.
  app.__set.hodlPsbtLast({ parsed: { referenceVerdict: { tapCommitments: new Map([[0, trace]]) } } });
  await withDom(() => app.hodlPsbtWipeMem());
  writes.length = 0;
  expand();
  expand();
  assert.equal(writes.length, 1);
  assert.match(writes[0], /data-tap-retired/);
  assert.ok(!writes[0].includes(vector.intermediary.merkleRoot));
});

test("script-path classification reads any stack size without copying its items", () => {
  // BIP-341: a script-path spend leaves at least two items once an annex
  // (a last item starting 0x50, when there are two or more) is removed.
  class NoCopy extends Uint8Array {
    slice() { throw new Error("copied a witness item"); }
    subarray() { throw new Error("copied a witness item"); }
  }
  const witness = (items, trailing = []) => NoCopy.from([...compact(items.length), ...items.flatMap((item) => withLength([...item])), ...trailing]);
  const prevout = { script: Uint8Array.from([0x51, 0x20, ...new Array(32).fill(7)]) };
  const classify = (val) => app.hodlFinalIsTapScriptPath([{ type: 8, keydata: new Uint8Array(), val }], prevout);
  const filler = (n) => Array.from({ length: n }, () => Uint8Array.of(1));
  const control = Uint8Array.from([0xc0, ...new Array(32).fill(2)]);
  assert.equal(classify(witness([...filler(99), Uint8Array.of(0x51), control])), true, "101 items");
  assert.equal(classify(witness([Uint8Array.of(0x51), control])), true, "two items");
  assert.equal(classify(witness([new Uint8Array(64).fill(1)])), false, "key path");
  assert.equal(classify(witness([new Uint8Array(64).fill(1), Uint8Array.of(0x50, 1)])), false, "key path with an annex");
  assert.equal(classify(witness([Uint8Array.of(0x51), control, Uint8Array.of(0x50)])), true, "script path with an annex");
  assert.equal(classify(witness([Uint8Array.of(0x51), control], [0])), false, "trailing bytes");
  assert.equal(classify(NoCopy.from([3, 1, 0x51])), false, "truncated");
  assert.equal(classify(NoCopy.from([0xfe, 0xff, 0xff, 0xff, 0x0f])), false, "a huge count with no items");
});
