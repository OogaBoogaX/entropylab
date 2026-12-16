import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

// PR #1721 round 16, wording panel: nonce findings must say what was actually
// verified (previous outputs listed in the PSBT, signature validity, same key,
// the user's own wallet) before telling the user a key is exposed, and must
// keep the move-funds guidance for an unverified match made by the user's own
// wallet. Only safety-critical wording is pinned, via stable substrings of the
// changed sentences; ids and data-* hooks are untouched by this change.
const appWording = [
  ["A Taproot signature does not verify against the previous outputs this PSBT lists. Open the Nonce Inspector to see which one.",
   "A Taproot signature does not verify for this transaction."],
  ["Input {n}: this Taproot signature does not verify against the previous outputs this PSBT lists. The PSBT may list a wrong previous output",
   "Input {n}: this Taproot signature does not verify for this transaction."],
  ["No shared nonce was found between the {total} pasted items.",
   "No nonce is shared between the {total} pasted items."],
  ["Signer unknown: if both are valid and came from the same address, that key is exposed.",
   "Signer unknown: if both came from the same address, that key is exposed."],
  ["The keys differ, but related keys leak too: if your wallet made both, treat both as exposed.",
   "The keys differ, but related keys leak too: treat both as exposed."],
  ["The same R value appears on two Taproot signatures from the same key for different messages, and both signatures verify.",
   "The same R value appears on two Taproot signatures that sign different messages, and both signatures verify."],
  ["This Taproot signature uses the same nonce (R) as one recorded on {checkedAt}.",
   "This Taproot signature uses the same nonce (R) as one recorded on {checkedAt}, with a different s."],
  ["With only one Taproot signature, Taproot-to-Taproot nonce reuse cannot be judged from this file alone.",
   // The PSBT path keeps "Only one Taproot signature is present, so nonce
   // reuse cannot be judged from this file alone." — pinned in rendered PSBT
   // output by the F5 test in psbt-nonce-render.test.mjs — so only the
   // raw-transaction sentence was replaced and no superseded string can be
   // pinned for this entry.
   null],
  ["If both are genuine and the same key made both, anyone can compute that private key. If your wallet made both, stop signing with that device and move the funds, using a different wallet or fixed firmware, to a wallet made from a new seed.",
   "If both spent from the same address, anyone can compute that address's private key: stop signing with that device and move the funds now, using a different wallet or fixed firmware, to a wallet made from a new seed."],
  ["Two Taproot signatures share a nonce, and at least one signer is unknown. If both are valid and spent from the same address, its private key is exposed.",
   "Two Taproot signatures share a nonce, and at least one signer is unknown. If they spent from the same address, its private key is exposed."],
];

test("nonce findings state what was verified before claiming exposure", () => {
  const appSrc = readFileSync(new URL("../src/js/app.js", import.meta.url), "utf8");
  for (const [updated, superseded] of appWording) {
    assert.ok(appSrc.includes(updated), "app.js is missing the updated wording: " + updated);
    if (superseded) assert.ok(!appSrc.includes(superseded), "app.js still carries the superseded wording: " + superseded);
  }
});

test("nonce-taproot lesson separates verified reuse from an unverified match", async () => {
  const guideSrc = readFileSync(new URL("../src/js/feature-guide-content.js", import.meta.url), "utf8");
  assert.ok(guideSrc.includes("If a verified reused nonce is reported, treat that wallet's keys as exposed"),
    "lesson is missing the verified-reuse wording");
  assert.ok(guideSrc.includes("If the match is not verified but your wallet made both signatures, do the same"),
    "lesson is missing the unverified-match wording");
  assert.ok(!guideSrc.includes("If a reused nonce is reported, treat that wallet's keys as exposed"),
    "lesson still carries the superseded wording");

  globalThis.__ENTROPYLAB_PREVIEW__ = true;
  try {
    const { featureGuideLessons } = await import("../src/js/feature-guide-content.js");
    const lesson = featureGuideLessons().find((entry) => entry.id === "nonce");
    assert.ok(lesson, "nonce lesson exists");
    const taprootStep = lesson.steps.find((s) => s.id === "nonce-taproot");
    assert.ok(taprootStep, "preview-gated nonce-taproot step is exposed when the preview flag is set");
    assert.match(taprootStep.check, /If a verified reused nonce is reported/);
    assert.match(taprootStep.check, /If the match is not verified but your wallet made both signatures, do the same/);
  } finally {
    delete globalThis.__ENTROPYLAB_PREVIEW__;
  }
});
