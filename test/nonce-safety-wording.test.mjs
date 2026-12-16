import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

// PR #1721 round 19: nonce findings must say what was actually verified
// (previous outputs listed in the PSBT, signature validity, same key, the
// user's own wallet) before telling the user a key is exposed, and must keep
// the stop-signing and move-funds guidance. Per AGENTS.md, safety-critical
// wording is pinned only by short stable substrings, never whole sentences;
// every substring below is part of a sentence this suite pinned in full
// before round 19, so its presence in app.js is already pinned behaviour.
// ids and data-* hooks are untouched by this change.
const appWording = [
  "previous outputs this PSBT lists",
  "No shared nonce was found",
  "if both are valid",
  "treat both as exposed",
  "both signatures verify",
  "same nonce (R) as one recorded",
  "stop signing with that device",
  "its private key is exposed",
];

test("nonce findings state what was verified before claiming exposure", () => {
  const appSrc = readFileSync(new URL("../src/js/app.js", import.meta.url), "utf8");
  for (const substring of appWording) {
    assert.ok(appSrc.includes(substring), "app.js is missing the safety wording: " + substring);
  }
});

test("nonce-taproot lesson separates verified reuse from an unverified match", async () => {
  const guideSrc = readFileSync(new URL("../src/js/feature-guide-content.js", import.meta.url), "utf8");
  assert.ok(guideSrc.includes("treat that wallet's keys as exposed"),
    "lesson is missing the verified-reuse wording");
  assert.ok(guideSrc.includes("your wallet made both signatures"),
    "lesson is missing the unverified-match wording");

  globalThis.__ENTROPYLAB_PREVIEW__ = true;
  try {
    const { featureGuideLessons } = await import("../src/js/feature-guide-content.js");
    const lesson = featureGuideLessons().find((entry) => entry.id === "nonce");
    assert.ok(lesson, "nonce lesson exists");
    const taprootStep = lesson.steps.find((s) => s.id === "nonce-taproot");
    assert.ok(taprootStep, "preview-gated nonce-taproot step is exposed when the preview flag is set");
    assert.match(taprootStep.check, /verified reused nonce/);
    assert.match(taprootStep.check, /your wallet made both signatures/);
  } finally {
    delete globalThis.__ENTROPYLAB_PREVIEW__;
  }
});
