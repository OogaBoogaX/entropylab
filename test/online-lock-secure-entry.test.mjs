import { test } from "node:test";
import assert from "node:assert/strict";
import { loadAppFunctions } from "./app-slice-harness.mjs";
import { createSecureSession } from "../src/js/secure-entry.js";
import { wordlist } from "../src/js/bip39-english.js";

const wordIndex = new Map(wordlist.map((word, index) => [word, index]));

async function withToggle({ lock, on = false }, run) {
  const previousDocument = globalThis.document;
  const previousLock = globalThis.hodlFileLock;
  globalThis.document = { getElementById: () => null };
  if (lock === undefined) delete globalThis.hodlFileLock;
  else globalThis.hodlFileLock = lock;
  try {
    const calls = { capture: 0, render: 0 };
    const session = createSecureSession();
    const keys = [{ id: 1, mode: "seed", seedMethod: "words", fields: { seed: "" }, globalSync: true, globalSyncBitCount: 5, globalSyncSource: "x" }];
    const mod = await loadAppFunctions(["hodlSecureEntryToggle", "hodlSecureEntryOn"], {
      stubs: {
        // Leave the secure-entry imports themselves real. Supplying them as
        // stubs as well makes the slice declare those imported names twice.
        hodlSecureEntryDialog: async () => ({ open: async () => null }),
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

test("a refusing online lock never blocks turning Secure entry off", async () => {
  await withToggle({ lock: { secureEntryAllowed: () => false }, on: true }, async ({ mod, calls }) => {
    await mod.hodlSecureEntryToggle(false);
    assert.equal(calls.capture, 1, "the turn-off was stopped before capturing the key");
  });
});
