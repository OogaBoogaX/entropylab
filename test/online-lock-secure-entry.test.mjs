import { test } from "node:test";
import assert from "node:assert/strict";
import { loadAppFunctions } from "./app-slice-harness.mjs";
import { createSecureSession, sessionGet } from "../src/js/secure-entry.js";
import { wordlist } from "../src/js/bip39-english.js";

const wordIndex = new Map(wordlist.map((word, index) => [word, index]));
const twelveWords = Array(11).fill(wordlist[0]).concat(wordlist[2]).join(" ");
const wordsKey = () => ({ id: 1, mode: "seed", seedMethod: "words", targetWords: 12, fields: { seed: twelveWords }, globalSync: false, globalSyncBitCount: 0, globalSyncSource: "" });

async function withToggle({ lock, on = false, preview = false, dialog, startingKeys }, run) {
  const previousDocument = globalThis.document;
  const previousLock = globalThis.hodlFileLock;
  const hadPreview = Object.prototype.hasOwnProperty.call(globalThis, "__ENTROPYLAB_PREVIEW__");
  const previousPreview = globalThis.__ENTROPYLAB_PREVIEW__;
  globalThis.document = { getElementById: () => null };
  if (lock === undefined) delete globalThis.hodlFileLock;
  else globalThis.hodlFileLock = lock;
  if (preview) globalThis.__ENTROPYLAB_PREVIEW__ = true;
  else delete globalThis.__ENTROPYLAB_PREVIEW__;
  try {
    const calls = { capture: 0, render: 0 };
    const session = createSecureSession();
    const keys = startingKeys ?? [{ id: 1, mode: "seed", seedMethod: "words", fields: { seed: "" }, globalSync: true, globalSyncBitCount: 5, globalSyncSource: "x" }];
    const mod = await loadAppFunctions(["hodlSecureEntryToggle", "hodlSecureEntryOn", "hodlSecureKeyOf"], {
      stubs: {
        // Leave the secure-entry imports themselves real. Supplying them as
        // stubs as well makes the slice declare those imported names twice.
        hodlSecureEntryDialog: async () => dialog ?? ({ open: async () => null }),
        hodlCaptureKey: () => { calls.capture += 1; },
        hodlRenderSecureEntryControl: () => { calls.render += 1; },
        hodlSetMode: () => {},
        hodlSyncKeyClearButton: () => {},
        hodlSyncDeriveButton: () => {},
        hodlQueueMasterFingerprintPreview: () => {},
        hodlNormalizeSeedMethod: (value) => value === "numbers" ? "numbers" : "words",
        hodlBip39WordIndex: wordIndex,
        hodlBip39Wordlist: wordlist,
        hodlKeyMode: "seed",
      },
      settable: ["hodlSecureEntryOn", "hodlSecureSession", "hodlKeys"],
    });
    mod.__set.hodlSecureSession(session);
    mod.__set.hodlKeys(keys);
    mod.__set.hodlSecureEntryOn(on);
    if (on) session.on = true;
    await run({ mod, session, calls });
  } finally {
    if (previousLock === undefined) delete globalThis.hodlFileLock;
    else globalThis.hodlFileLock = previousLock;
    if (hadPreview) globalThis.__ENTROPYLAB_PREVIEW__ = previousPreview;
    else delete globalThis.__ENTROPYLAB_PREVIEW__;
    globalThis.document = previousDocument;
  }
}

test("a refusing online lock blocks Secure entry before capture", async () => {
  await withToggle({ lock: { secureEntryAllowed: () => false } }, async ({ mod, session, calls }) => {
    await mod.hodlSecureEntryToggle(true);
    assert.equal(mod.hodlSecureEntryOn, false, "Secure entry turned on while refused");
    assert.equal(session.on, false, "the secure session turned on while refused");
    assert.equal(calls.capture, 0, "the key was captured before the refusal");
    assert.equal(calls.render, 1, "the refusal did not redraw the control exactly once");
  });
});

test("an allowing online lock still lets Secure entry turn on", async () => {
  await withToggle({ lock: { secureEntryAllowed: () => true } }, async ({ mod, session, calls }) => {
    await mod.hodlSecureEntryToggle(true);
    assert.equal(mod.hodlSecureEntryOn, true);
    assert.equal(session.on, true);
    assert.equal(calls.capture, 1);
  });
});

test("Secure entry still turns on with no online lock", async () => {
  await withToggle({ lock: undefined }, async ({ mod, session, calls }) => {
    await mod.hodlSecureEntryToggle(true);
    assert.equal(mod.hodlSecureEntryOn, true);
    assert.equal(session.on, true);
    assert.equal(calls.capture, 1);
  });
});

for (const [label, lock] of [
  ["is missing", undefined],
  ["has no secureEntryAllowed method", {}],
  ["has a throwing secureEntryAllowed method", { secureEntryAllowed: () => { throw new Error("lock failed"); } }],
]) {
  test(`a preview build refuses Secure entry when the online lock ${label}`, async () => {
    await withToggle({ lock, preview: true }, async ({ mod, session, calls }) => {
      await assert.doesNotReject(() => mod.hodlSecureEntryToggle(true));
      assert.equal(mod.hodlSecureEntryOn, false, "Secure entry turned on while refused");
      assert.equal(session.on, false, "the secure session turned on while refused");
      assert.equal(calls.capture, 0, "the key was captured before the refusal");
      assert.equal(calls.render, 1, "the refusal did not redraw the control exactly once");
    });
  });
}

test("a preview build allows Secure entry on an explicit true from the lock", async () => {
  await withToggle({ lock: { secureEntryAllowed: () => true }, preview: true }, async ({ mod, session, calls }) => {
    await mod.hodlSecureEntryToggle(true);
    assert.equal(mod.hodlSecureEntryOn, true);
    assert.equal(session.on, true);
    assert.equal(calls.capture, 1);
  });
});

test("a refusing online lock never blocks turning Secure entry off", async () => {
  await withToggle({ lock: { secureEntryAllowed: () => false }, on: true }, async ({ mod, calls }) => {
    await mod.hodlSecureEntryToggle(false);
    assert.equal(calls.capture, 1, "the turn-off was stopped before capturing the key");
  });
});

test("a lock refusal during the dialog cancels Secure entry Keep", async () => {
  let allowed = true;
  const keys = [wordsKey()];
  await withToggle({
    lock: { secureEntryAllowed: () => allowed },
    startingKeys: keys,
    dialog: { open: async () => { allowed = false; return "keep"; } },
  }, async ({ mod, session }) => {
    await mod.hodlSecureEntryToggle(true);
    const keyId = mod.hodlSecureKeyOf(keys[0]);
    assert.equal(mod.hodlSecureEntryOn, false, "Secure entry turned on after the lock started refusing");
    assert.equal(session.on, false, "the secure session turned on after the lock started refusing");
    assert.equal(sessionGet(session, keyId, "seed") ?? null, null, "the discarded plan left a secure entry");
    assert.equal(keys[0].fields.seed, twelveWords, "the toggle cleared the key's words");
  });
});

test("a lock refusal during the dialog cancels Secure entry Clear", async () => {
  let allowed = true;
  const keys = [wordsKey()];
  await withToggle({
    lock: { secureEntryAllowed: () => allowed },
    startingKeys: keys,
    dialog: { open: async () => { allowed = false; return "clear"; } },
  }, async ({ mod, session }) => {
    await mod.hodlSecureEntryToggle(true);
    const keyId = mod.hodlSecureKeyOf(keys[0]);
    assert.equal(keys[0].fields.seed, twelveWords, "the toggle cleared the key's words after the refusal");
    assert.equal(mod.hodlSecureEntryOn, false, "Secure entry turned on after the lock started refusing");
    assert.equal(session.on, false, "the secure session turned on after the lock started refusing");
    assert.equal(sessionGet(session, keyId, "seed") ?? null, null, "the discarded plan left a secure entry");
  });
});

test("an allowing lock after the dialog still commits Secure entry Keep", async () => {
  const keys = [wordsKey()];
  await withToggle({
    lock: { secureEntryAllowed: () => true },
    startingKeys: keys,
    dialog: { open: async () => "keep" },
  }, async ({ mod, session }) => {
    await mod.hodlSecureEntryToggle(true);
    const keyId = mod.hodlSecureKeyOf(keys[0]);
    assert.equal(mod.hodlSecureEntryOn, true);
    assert.equal(session.on, true);
    assert.ok(sessionGet(session, keyId, "seed"), "the kept words were not committed");
    assert.equal(keys[0].fields.seed, "");
  });
});

test("a dialog cancel leaves Secure entry off and the key unchanged", async () => {
  const keys = [wordsKey()];
  await withToggle({
    lock: { secureEntryAllowed: () => true },
    startingKeys: keys,
    dialog: { open: async () => null },
  }, async ({ mod, session }) => {
    await mod.hodlSecureEntryToggle(true);
    const keyId = mod.hodlSecureKeyOf(keys[0]);
    assert.equal(mod.hodlSecureEntryOn, false);
    assert.equal(session.on, false);
    assert.equal(sessionGet(session, keyId, "seed") ?? null, null);
    assert.equal(keys[0].fields.seed, twelveWords);
  });
});
