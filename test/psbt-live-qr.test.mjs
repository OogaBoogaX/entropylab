// Live editing + QR output in the PSBT editor. Every keystroke rebuilds
// through rust-bitcoin (the Re-serialize button is gone); the result panel
// always carries the current build as base64/hex and as a QR — one static
// code for small PSBTs, an animated ur:crypto-psbt sequence for larger ones.
// The plan logic (psbtQrPlan) is pure and tested here; the DOM wiring is
// asserted at source level and exercised end-to-end by the browser suite.
// Run with `npm test` (part of the default suite).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { psbtQrPlan, PSBT_QR_STATIC_MAX_BYTES } from "../src/js/psbt-editor.js";
import { psbtBuildBytes, psbtInspectDoc } from "../src/js/psbt-wasm.js";
import { hodlUrDecodePsbt } from "../src/js/psbt-ur.js";

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const read = (path) => readFileSync(join(root, path), "utf8");

const fixtureBytes = (name) => Uint8Array.from(atob(read(`test/fixtures/psbt/${name}`).trim()), (char) => char.charCodeAt(0));

test("a small PSBT plans a single static QR carrying its base64", () => {
  const bytes = fixtureBytes("p2wpkh-1in-2out.b64");
  assert.ok(bytes.length <= PSBT_QR_STATIC_MAX_BYTES, "fixture should fit the static path");
  const plan = psbtQrPlan(bytes);
  assert.equal(plan.mode, "static");
  assert.equal(plan.text, Buffer.from(bytes).toString("base64"));
});

test("a larger PSBT plans an animated UR crypto-psbt sequence", () => {
  const bytes = fixtureBytes("mixed-many-inputs.b64");
  assert.ok(bytes.length > PSBT_QR_STATIC_MAX_BYTES, "fixture should need fragments");
  const plan = psbtQrPlan(bytes);
  assert.equal(plan.mode, "ur");
  assert.ok(plan.parts.length > 1, "expected several fragments");
  for (const part of plan.parts) assert.match(part, /^UR:CRYPTO-PSBT\/\d+-\d+\/[A-Z2-9]+$/);
});

test("the uppercased UR fragments round-trip to the exact PSBT bytes", () => {
  const bytes = fixtureBytes("mixed-many-inputs.b64");
  const plan = psbtQrPlan(bytes);
  // Sparrow-style uppercase fragments: the decoder lowercases first, so the
  // denser alphanumeric QR encoding loses nothing.
  const decoded = hodlUrDecodePsbt(plan.parts.join("\n"));
  assert.deepEqual(decoded.psbt, bytes);
  assert.equal(decoded.parts, plan.parts.length);
});

test("the static/animated threshold is a hard byte count", () => {
  assert.equal(psbtQrPlan(new Uint8Array(PSBT_QR_STATIC_MAX_BYTES)).mode, "static");
  const over = psbtQrPlan(new Uint8Array(PSBT_QR_STATIC_MAX_BYTES + 1));
  assert.equal(over.mode, "ur");
  assert.ok(over.parts.length > 1);
});

test("the editor is live: no Re-serialize button, rebuild on every input event", () => {
  const editor = read("src/js/psbt-editor.js");
  assert.doesNotMatch(editor, /psbted-build" type="button"|id="psbted-build"/);
  assert.doesNotMatch(editor, /\$\("psbted-build"\)/);
  // Every field-edit handler runs the live rebuild.
  const handlers = editor.match(/addEventListener\("input"[\s\S]*?liveRebuild\(\);/g) || [];
  assert.ok(handlers.length >= 8, `expected live rebuild on every field handler, found ${handlers.length}`);
  assert.match(editor, /rebuild\(\{ restoreFocus: true \}\)/);
  // A failed keystroke keeps the fields and flags the last valid build.
  assert.match(editor, /stale = resultBytes !== null;/);
  assert.match(editor, /markResultStale\(\)/);
  // Loading builds immediately, so the result and QR appear without a click.
  assert.match(editor, /resultBytes = null;\s*\n\s*stale = false;\s*\n[\s\S]*?rebuild\(\);/);
});

test("stale builds disable every export boundary, not just the styling (issue #320)", () => {
  const editor = read("src/js/psbt-editor.js");
  // renderResult gates copy/download and both readouts.
  assert.match(editor, /const gated = stale \? " disabled" : ""/);
  for (const id of ["psbted-copy-b64", "psbted-copy-hex", "psbted-download"]) {
    assert.ok(editor.includes(`id="${id}"`) || editor.includes(`id: "${id}"`), `${id} must exist in markup or the shared control builder`);
  }
  assert.match(editor, /if \(stale\) return;/); // no handlers run while stale
  // The keystroke path applies the same gating to the already-rendered panel.
  // Only the controls can be disabled; the readouts are emptied below, which
  // is the boundary that matters for a div that cannot be disabled at all.
  assert.match(editor, /for \(const id of \["psbted-copy-b64", "psbted-copy-hex", "psbted-download"\]\)/);
  assert.match(editor, /for \(const id of \["psbted-result-b64", "psbted-result-hex"\]\)/);
  // And the byte text itself leaves the screen in both paths: disabling was
  // never a boundary, since Firefox lets a disabled, readonly field's content
  // be selected and copied.
  assert.match(editor, /\$\{stale \? "" : escapeHtml\(b64\)\}/);
  assert.match(editor, /\$\{stale \? "" : escapeHtml\(hex\)\}/);
  assert.match(editor, /area\.value = ""/);
  // value= alone leaves the bytes in the DOM: textContent (defaultValue)
  // must go too, so no copy of the stale bytes stays in the document.
  assert.match(editor, /area\.textContent = ""/);
  // Disabled only blocks user activation — a synthetic dispatchEvent still
  // fires a disabled button's handlers, so every export handler guards on
  // stale itself instead of trusting the attribute.
  const guarded = editor.match(/\$\("psbted-(?:copy-b64|copy-hex|download)"\)\.onclick = \(\) => \{\s*\n\s*if \(stale\) return;/g) || [];
  assert.equal(guarded.length, 3, "every export handler must refuse to run while stale");
});

test("the rebuild verdict names the gate that actually ran: rust-bitcoin for v0, the BIP-370 reader for v2 (issue #358)", () => {
  // rust-bitcoin's Psbt type is v0-only, so for a v2 build rustBitcoinError
  // is null because the check never ran — the result line must not credit it.
  const v2 = psbtInspectDoc(psbtBuildBytes({
    tx: { version: 2, locktime: 0, inputs: [{ txid: "22".repeat(32), vout: 0, scriptSig: "", sequence: "4294967295" }], outputs: [{ value: 1000, scriptPubKey: "51" }] },
    globals: [{ key: "fb", value: "02000000" }],
    inputs: [[]], outputs: [[]],
  }));
  assert.equal(v2.psbtVersion, 2);
  assert.equal(v2.rustBitcoinError, null);
  const editor = read("src/js/psbt-editor.js");
  assert.match(editor, /doc\.psbtVersion === 2\s*\?\s*"Rebuilt PSBT v2 round-trips through EntropyLab's own BIP-370 reader \(rust-bitcoin checks v0 only\)"\s*:\s*"Rebuilt PSBT parses under rust-bitcoin"/);
});

test("a PSBT too large for one code is scanned as a UR sequence, not truncated", () => {
  // The plan itself is pinned above; this is the wiring that carries it to
  // the shared overlay after the inline QR block was removed.
  const editor = read("src/js/psbt-editor.js");
  for (const label of ["Edited PSBT (base64)", "Edited PSBT (hex)"]) {
    assert.ok(
      editor.includes(`addressQrButtonHtml(${label.includes("base64") ? "b64" : "hex"}, "${label}", { animate: "psbt" })`),
      `${label} does not ask the overlay for a sequence`,
    );
  }
  // No size gate on the button any more: the sequence covers any size, and a
  // missing button would be a silent export failure.
  assert.doesNotMatch(editor, /QR_LIMIT/);

  const app = read("src/js/app.js");
  assert.match(app, /hodlInitAddressQr\(hodlQrSvg, \{ copy: hodlClipboardIconMarkup, copied: hodlCopiedIconMarkup \}, \{ frames: hodlPsbtQrFrames, imageActions: PREVIEW \}\)/);
  assert.match(app, /plan\.mode === "ur" \? plan\.parts : null/);

  const overlay = read("src/js/address-qr.js");
  assert.match(overlay, /frameTimer = setInterval\(draw, 600\)/);
  assert.match(overlay, /clearInterval\(frameTimer\)/);
});
