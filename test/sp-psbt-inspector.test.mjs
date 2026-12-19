// Published inputs and expected results pinned in sp-psbt-check.test.mjs.
// Never read the vectors' supplementary wallet data.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { MiniDocument } from "./mini-dom.mjs";
import { loadAppFunctions } from "./app-slice-harness.mjs";
import { applyPreviewBlocks } from "../scripts/preview-blocks.mjs";

const read = (file) => readFileSync(new URL(file, import.meta.url), "utf8");
const vectors = JSON.parse(read("./fixtures/bip375/bip375-test-vectors.json"));
const valid = Object.values(vectors.valid).flat();
const invalid = Object.values(vectors.invalid).flat();
const pick = (rows, part) => rows.find((v) => v.description.includes(part)).psbt;
const globalShare = pick(valid, "two inputs single-signer using global");
const mismatch = pick(invalid, "does not match derived sp output");
const pending = pick(valid, "one sp output with no ECDH shares");
const ordinary = read("./fixtures/psbt/p2wpkh-1in-2out.b64").trim();
// Minimal BIP370 transaction without BIP375 fields.
const v2 = "70736274ff01fb040200000001020402000000010401010105010100010e20" + "11".repeat(32)
  + "010f04000000000001030801000000000000000104015100";
const shell = read("../src/shell.html");
const doc = new MiniDocument();
const el = (id) => doc.getElementById("psbt-" + id);
const out = () => el("out");
const verdict = () => out().querySelector("[data-sp-verdict]")?.getAttribute("data-sp-verdict");
let keyReads = 0, network = "mainnet";
const app = await loadAppFunctions(["hodlRunPsbt", "hodlRefreshPsbtLocale", "hodlPsbtRetireResult", "hodlPsbtSpNetworkChanged"], {
  stubs: {
    document: doc, hodlInspectorNetwork: () => network, hodlPaintPsbtSession() {},
    hodlLoadPsbtKey() { keyReads++; }, hodlStationPassphraseBytes: () => null, hodlClearStationPassphrase() {},
    hodlJournalLog() {}, hodlPaintPsbtKeyNotes() {}, hodlPsbtSyncNonceHistoryControls() {},
    hodlPsbtClearSignerAudit() {}, hodlSyncPsbtControls() {},
    hodlPsbtPrependSignerAudit() {}, hodlPsbtPrependRbfCheck() {},
    hodlRenderRawTx: () => "", hodlSetNonceError() {},
  },
});
function run(text, preview = true, key = "") {
  globalThis.__ENTROPYLAB_PREVIEW__ = preview;
  doc.body.innerHTML = applyPreviewBlocks(shell, preview);
  el("text").value = text;
  el("key").value = key;
  app.hodlRunPsbt();
}
test.after(() => { delete globalThis.__ENTROPYLAB_PREVIEW__; });

test("the real Inspect action displays a keyless report, retains it on repaint and retires it on edits", () => {
  run(globalShare, true, "unused");
  assert.equal(verdict(), "ok", el("error").textContent);
  assert.equal(keyReads, 0);
  assert.equal(out().querySelectorAll("[data-sp-proof]").length, 1);
  assert.equal(out().querySelector("[data-sp-proof]").getAttribute("data-sp-scope"), "global");
  assert.ok(out().querySelector("[data-sp-output] [data-sp-recipient]").textContent.startsWith("sp1"));
  // Both input maps supply NON_WITNESS_UTXO. The pending vector below
  // supplies only WITNESS_UTXO and must instead carry the warning.
  assert.equal(out().querySelector("[data-sp-prevouts]"), null);
  app.hodlRefreshPsbtLocale();
  assert.equal(verdict(), "ok");
  app.hodlPsbtRetireResult();
  app.hodlRefreshPsbtLocale();
  assert.equal(verdict(), undefined);
});

test("changing networks retires the previous address before checking the same PSBT again", () => {
  run(globalShare);
  network = "testnet";
  try {
    app.hodlPsbtSpNetworkChanged();
    assert.equal(verdict(), undefined);
    app.hodlRefreshPsbtLocale();
    assert.equal(verdict(), undefined);
    app.hodlRunPsbt();
    assert.ok(out().querySelector("[data-sp-recipient]").textContent.startsWith("tsp1"));
  } finally {
    network = "mainnet";
  }
});

test("output mismatches, missing scripts and invalid proofs stay distinct in the Inspector", () => {
  run(Buffer.from(mismatch, "base64").toString("hex"));
  assert.equal(verdict(), "fail");
  assert.ok(out().querySelector('[data-sp-problem="output-mismatch"]'));
  assert.ok(out().querySelector('[data-sp-comparison="mismatch"]'));
  app.hodlRefreshPsbtLocale();
  assert.equal(verdict(), "fail");
  run(pending);
  assert.equal(verdict(), "incomplete");
  assert.ok(out().querySelector('[data-sp-comparison="missing"]'));
  assert.ok(out().querySelector("[data-sp-prevouts]"));
  for (const source of ["PSBT_IN_SP_DLEQ", "PSBT_GLOBAL_SP_DLEQ"]) {
    run(pick(invalid, "invalid proof in " + source));
    assert.equal(verdict(), "fail");
    assert.ok(out().querySelector('[data-sp-proof="invalid"]'));
    assert.equal(out().querySelector('[data-sp-comparison="match"]'), null);
  }
});

test("BIP375 label zero survives, ordinary outputs are counted and proofs keep their real scope", () => {
  run(pick(valid, "label=0 convention"));
  assert.equal(out().querySelectorAll("[data-sp-output]").length, 2);
  assert.equal(out().querySelectorAll("[data-sp-label]").length, 1);
  assert.equal(out().querySelector("[data-sp-label]").getAttribute("data-sp-label"), "0");
  run(pick(valid, "two inputs single-signer using per-input"));
  assert.deepEqual(Array.from(out().querySelectorAll("[data-sp-proof]"), (p) => p.getAttribute("data-sp-scope")), ["0", "1"]);
  run(pick(valid, "two mixed outputs"));
  assert.equal(out().querySelector("[data-sp-other]").getAttribute("data-sp-other"), "1");
});

test("the Inspector enforces Bitcoin Core's output money range including ordinary change", () => {
  // BIP375 mixed-output vector. Change only the two PSBT_OUT_AMOUNT
  // values, leaving the shares, proofs, and scripts intact.
  const bytes = Buffer.from(pick(valid, "two mixed outputs"), "base64");
  const fields = [...bytes.toString("hex").matchAll(/010308(.{16})/g)];
  assert.deepEqual(fields.map((m) => m[1]), ["a086010000000000", "70f3050000000000"]);
  const inspect = (payment, change) => {
    bytes.writeBigInt64LE(payment, fields[0].index / 2 + 3);
    bytes.writeBigInt64LE(change, fields[1].index / 2 + 3);
    run(bytes.toString("base64"));
  };
  const max = 2_100_000_000_000_000n;
  inspect(max, 0n);
  assert.equal(verdict(), "ok");
  for (const [payment, change] of [[-1n, 0n], [max + 1n, 0n], [max, 1n], [1n, -1n]]) {
    inspect(payment, change);
    assert.equal(verdict(), "fail", `payment ${payment}, change ${change}`);
    assert.ok(out().querySelector('[data-sp-problem="output-amount-range"]'));
    assert.equal(out().querySelector("[data-sp-output]"), null);
  }
});

test("proofs identify outputs by scan key rather than by share position or label", () => {
  run(pick(valid, "three sp outputs (same scan key) - output 0 uses label=1"));
  for (const proof of out().querySelectorAll("[data-sp-proof]")) {
    assert.equal(proof.getAttribute("data-sp-outputs"), "0,1,2");
  }
  assert.ok(out().querySelector("[data-sp-proof]"));
  run(pick(valid, "three sp outputs (different scan keys)"));
  const groups = Array.from(out().querySelectorAll("[data-sp-proof]"), (p) => p.getAttribute("data-sp-outputs"));
  assert.deepEqual(groups.sort(), ["0", "1", "2"]);
});

test("proof fields without any Silent Payment output cannot yield a script match", () => {
  // Copy the published global pair to a v2 transaction with an ordinary
  // output. Its input key is unavailable, so the proof cannot establish a match.
  const source = Buffer.from(globalShare, "base64");
  const globals = [];
  for (let at = 5; source[at]; ) {
    const end = at + 1 + source[at];
    const next = end + 1 + source[end];
    if ([7, 8].includes(source[at + 1])) globals.push(source.subarray(at, next));
    at = next;
  }
  assert.equal(globals.length, 2);
  const raw = Buffer.from(v2, "hex");
  run(Buffer.concat([raw.subarray(0, 5), ...globals, raw.subarray(5)]).toString("base64"));
  assert.equal(verdict(), "fail");
  assert.equal(out().querySelector("[data-sp-output]"), null);
  assert.ok(out().querySelector('[data-sp-proof="unchecked"]'));
});

test("release and ordinary v2 stay out of the preview path; v0 SP fields block the normal answer", () => {
  run(globalShare, false);
  assert.equal(verdict(), undefined);
  assert.ok(el("error").textContent);
  run(v2);
  assert.equal(verdict(), undefined);
  assert.ok(el("error").textContent);
  run(ordinary);
  assert.equal(verdict(), undefined);
  assert.ok(out().querySelector("[data-psbt-answer]"), el("error").textContent);
  const raw = Buffer.from(ordinary, "base64");
  const withGlobalProof = Buffer.concat([raw.subarray(0, 5), Buffer.from("01080101", "hex"), raw.subarray(5)]);
  run(withGlobalProof.toString("base64"));
  assert.equal(verdict(), "fail", el("error").textContent);
  assert.equal(out().querySelector("[data-psbt-answer]").getAttribute("data-psbt-analysis-overall"), "problem");
  run(ordinary);
  assert.equal(verdict(), undefined);
});

test("BIP375 vectors give only scoped successes and never green for partial or rejected PSBTs", async () => {
  const { inspectSilentPaymentPsbt } = await import("../src/js/sp-psbt-check.js");
  for (const { description, psbt } of valid) {
    const report = inspectSilentPaymentPsbt(Uint8Array.from(Buffer.from(psbt, "base64")));
    // The excluded P2SH multisig input supplies a proof but no 0x06 or
    // 0x16 public keys. The script matches, yet proof coverage is partial
    // (see the keyless ineligible input case in sp-psbt-check.test.mjs).
    const excluded = description.includes("per-input ECDH shares - only eligible inputs contribute shares (P2SH excluded)");
    if (excluded) {
      assert.deepEqual(report.proofs.map((p) => [p.input, p.status]), [[0, "verified"], [1, "unchecked"]]);
      assert.equal(report.outputs[0].matches, true);
    }
    const expected = excluded || description.includes("PSBT_OUT_SCRIPT field is not set") ? "incomplete" : "ok";
    assert.equal(report.overall, expected, description);
    if (expected === "ok") {
      assert.ok(report.outputs.length && report.outputs.every((o) => o.matches === true && o.actualScript === o.expectedScript));
      assert.ok(report.proofs.length && report.proofs.every((p) => p.status === "verified"));
    }
  }
  for (const { description, psbt } of invalid) {
    assert.equal(inspectSilentPaymentPsbt(Uint8Array.from(Buffer.from(psbt, "base64"))).overall, "fail", description);
  }
  assert.equal(inspectSilentPaymentPsbt(Buffer.from(v2, "hex")).applies, false);
  const large = new Uint8Array(262145);
  large.set(Buffer.from(globalShare, "base64"));
  assert.equal(inspectSilentPaymentPsbt(large).overall, "incomplete");
  // Declared maps beyond the preview budget must stop before any loop.
  const over = Buffer.from(v2.replace("01040101", "010403fd0101"), "hex");
  assert.equal(inspectSilentPaymentPsbt(over).problems[0].code, "inspection-limit");
});

test("v0 detection uses the correct field numbers for each map", async () => {
  const { hasSilentPaymentFields } = await import("../src/js/sp-psbt-check.js");
  const fields = (...types) => types.map((type) => ({ type }));
  assert.equal(hasSilentPaymentFields(fields(9, 10), [fields(7, 8)], [fields(7, 8, 29, 30)]), false);
  for (const type of [7, 8]) assert.ok(hasSilentPaymentFields(fields(type), [], []));
  for (const type of [29, 30]) assert.ok(hasSilentPaymentFields([], [[], fields(type)], []));
  for (const type of [9, 10]) assert.ok(hasSilentPaymentFields([], [], [[], fields(type)]));
});

test("rule violations are visible without expanding technical details", () => {
  for (const [description, code] of [["segwit version greater than 1 in transaction", "future-segwit-input"],
    ["non-SIGHASH_ALL signature on input with", "sighash-not-all"], ["signed before every", "signed-before-sp-output"],
    ["missing PSBT_GLOBAL_SP_DLEQ", "missing-dleq-proof"]]) {
    run(pick(invalid, description));
    assert.equal(verdict(), "fail");
    const problem = out().querySelector('[data-sp-problem="' + code + '"]');
    assert.ok(problem, code);
    assert.equal(problem.closest("details"), null);
  }
  run(Buffer.from(globalShare, "base64").subarray(0, -1).toString("base64"));
  assert.equal(verdict(), "fail");
  assert.equal(out().querySelector("[data-sp-output]"), null);
});
