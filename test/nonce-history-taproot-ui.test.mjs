import { test } from "node:test";
import assert from "node:assert/strict";
import { nonceHistoryRecord, schnorrNonceHistoryRecord } from "../src/js/nonce-history.js";
import { loadAppFunctions } from "./app-slice-harness.mjs";

const earlier = "2026-09-10T20:15:30.000Z";
const later = "2026-09-11T08:00:00.000Z";
const sourceTag = new TextEncoder().encode("tx");
const bytes = (fill) => new Uint8Array(32).fill(fill);
const finding = (html) => [...html.matchAll(/data-nonce-history-finding="([a-z-]+)"/g)].map((match) => match[1]);

test("Taproot signatures are recorded and compared in nonce history", async (t) => {
  const result = { innerHTML: "" };
  const controlErrors = [];
  const previousDocument = globalThis.document;
  globalThis.document = { getElementById: () => result };
  try {
    const app = await loadAppFunctions(["hodlPsbtRecordNonceInspection", "hodlPsbtNonceHistoryVerdict"], {
      stubs: {
        hodlNoncePreview: true,
        hodlPsbtSyncNonceHistoryControls: (message, isError) => { if (isError) controlErrors.push(message); },
      },
      settable: ["hodlPsbtNonceHistory", "hodlPsbtCurrentNonceRecords", "hodlPsbtNonceHistoryVerdict"],
    });
    const reset = () => {
      app.__set.hodlPsbtNonceHistory([]);
      app.__set.hodlPsbtCurrentNonceRecords([]);
      // Each case must set the verdict itself, never inherit the last one
      // (DeepSeek red team).
      app.__set.hodlPsbtNonceHistoryVerdict("unset");
      result.innerHTML = "";
      controlErrors.length = 0;
    };
    const schnorr = (overrides = {}) => ({ input: 0, pubkey: bytes(0x11), r: bytes(0x33), s: bytes(0x44), ...overrides });
    const inspect = (checkedAt, schnorrValues) => {
      app.hodlPsbtRecordNonceInspection("transaction", [], sourceTag, "clean", checkedAt, schnorrValues);
    };
    const inspectEcdsa = (checkedAt, valid = true) => {
      const pubkey = new Uint8Array(33).fill(0x11);
      pubkey[0] = 0x02;
      app.hodlPsbtRecordNonceInspection("transaction", [{ input: 0, pubkey, r: bytes(0x33), sighash: bytes(0x88), valid }], sourceTag, "clean", checkedAt);
    };

    await t.test("the same key and R with a different s exposes the key", () => {
      reset();
      inspect(earlier, [schnorr()]);
      inspect(later, [schnorr({ s: bytes(0x55) })]);
      assert.deepEqual(finding(result.innerHTML), ["taproot-same"]);
      assert.match(result.innerHTML, /Not verified by this tool/);
      assert.equal(app.hodlPsbtNonceHistoryVerdict, "reuse");
    });

    await t.test("two verified Taproot signatures make the same-key history finding firm", () => {
      reset();
      inspect(earlier, [schnorr({ valid: true, verified: true })]);
      inspect(later, [schnorr({ s: bytes(0x55), valid: true, verified: true })]);
      assert.deepEqual(finding(result.innerHTML), ["taproot-same"]);
      assert.match(result.innerHTML, /data-nonce-history-finding="taproot-same" data-nonce-verified="both"/);
      assert.match(result.innerHTML, /Both signatures verify and are from the same key/);
      assert.equal(app.hodlPsbtNonceHistoryVerdict, "reuse");
    });

    await t.test("a loaded verified Taproot prior does not firm the same-key finding", () => {
      reset();
      const r = bytes(0x61);
      app.__set.hodlPsbtNonceHistory([schnorrNonceHistoryRecord({
        checkedAt: earlier,
        pubkey: bytes(0x11),
        r,
        s: bytes(0x44),
        context: new TextEncoder().encode("loaded history"),
        valid: true,
      })]);
      inspect(later, [schnorr({ r, s: bytes(0x55), valid: true, verified: true })]);
      assert.deepEqual(finding(result.innerHTML), ["taproot-same"]);
      assert.doesNotMatch(result.innerHTML, /data-nonce-verified="both"/);
      assert.equal(app.hodlPsbtNonceHistoryVerdict, "reuse");
    });

    // CodeRabbit on #1742: a loaded signature that is verified again in this
    // session (same key, R and s; different source context) merges into the
    // loaded record, which keeps the file's message tag. The session check
    // uses the history's own identity, so it still counts as checked now.
    await t.test("a loaded Taproot signature verified again in this session firms a later finding", () => {
      reset();
      const r = bytes(0x63);
      app.__set.hodlPsbtNonceHistory([schnorrNonceHistoryRecord({
        checkedAt: earlier,
        pubkey: bytes(0x11),
        r,
        s: bytes(0x44),
        context: new TextEncoder().encode("loaded history"),
        valid: true,
      })]);
      inspect(earlier, [schnorr({ r, s: bytes(0x44), valid: true, verified: true })]);
      inspect(later, [schnorr({ r, s: bytes(0x55), valid: true, verified: true })]);
      assert.deepEqual(finding(result.innerHTML), ["taproot-same"]);
      assert.match(result.innerHTML, /data-nonce-verified="both"/);
      assert.equal(app.hodlPsbtNonceHistoryVerdict, "reuse");
    });

    await t.test("a loaded verified ECDSA prior does not firm the cross-scheme finding", () => {
      reset();
      const pubkey = new Uint8Array(33).fill(0x11);
      pubkey[0] = 0x02;
      const r = bytes(0x62);
      app.__set.hodlPsbtNonceHistory([nonceHistoryRecord({
        checkedAt: earlier, pubkey, r, sighash: bytes(0x88), valid: true,
      })]);
      inspect(later, [schnorr({ r, valid: true, verified: true })]);
      assert.deepEqual(finding(result.innerHTML), ["cross-scheme"]);
      assert.doesNotMatch(result.innerHTML, /data-nonce-verified="both"/);
      assert.equal(app.hodlPsbtNonceHistoryVerdict, "reuse");
    });

    await t.test("an unverified prior Taproot record keeps the conditional finding", () => {
      reset();
      inspect(earlier, [schnorr({ valid: false, verified: false })]);
      inspect(later, [schnorr({ s: bytes(0x55), valid: true, verified: true })]);
      assert.deepEqual(finding(result.innerHTML), ["taproot-same"]);
      assert.doesNotMatch(result.innerHTML, /data-nonce-verified/);
      assert.match(result.innerHTML, /Not verified by this tool/);
      assert.equal(app.hodlPsbtNonceHistoryVerdict, "reuse");
    });

    await t.test("a later both-verified match supplies the firm finding and its timestamp", () => {
      reset();
      const verifiedPrior = "2026-09-10T21:15:30.000Z";
      inspect(earlier, [schnorr({ valid: false, verified: false })]);
      inspect(verifiedPrior, [schnorr({ s: bytes(0x55), valid: true, verified: true })]);
      inspect(later, [schnorr({ s: bytes(0x66), valid: true, verified: true })]);
      assert.deepEqual(finding(result.innerHTML), ["taproot-same"]);
      assert.match(result.innerHTML, /data-nonce-history-finding="taproot-same" data-nonce-verified="both"/);
      assert.ok(result.innerHTML.includes(verifiedPrior), "the verified match supplies checkedAt");
      assert.equal(result.innerHTML.includes(earlier), false, "the first unverified match does not supply checkedAt");
    });

    await t.test("a current Taproot R matching an earlier ECDSA r is cross-scheme reuse", () => {
      reset();
      inspectEcdsa(earlier);
      inspect(later, [schnorr()]);
      assert.ok(finding(result.innerHTML).includes("cross-scheme"));
      assert.doesNotMatch(result.innerHTML, /class="psbt-ok"/, "no all-clear line beside a cross-scheme finding");
      assert.equal(app.hodlPsbtNonceHistoryVerdict, "reuse");
    });

    await t.test("a current ECDSA r matching an earlier Taproot R is cross-scheme reuse", () => {
      reset();
      inspect(earlier, [schnorr()]);
      inspectEcdsa(later);
      assert.ok(finding(result.innerHTML).includes("cross-scheme"));
      assert.doesNotMatch(result.innerHTML, /class="psbt-ok"/, "no all-clear line beside a cross-scheme finding");
      assert.equal(app.hodlPsbtNonceHistoryVerdict, "reuse");
    });

    await t.test("cross-scheme history wording is firm only when both signatures verified", () => {
      reset();
      inspectEcdsa(earlier);
      inspect(later, [schnorr({ valid: true, verified: true })]);
      assert.ok(finding(result.innerHTML).includes("cross-scheme"));
      assert.match(result.innerHTML, /data-nonce-history-finding="cross-scheme" data-nonce-verified="both"/);
      assert.match(result.innerHTML, /Both signatures verify, but that does not prove one wallet made both/);
      assert.equal(app.hodlPsbtNonceHistoryVerdict, "reuse");

      reset();
      inspectEcdsa(earlier, false);
      inspect(later, [schnorr({ valid: true, verified: true })]);
      assert.ok(finding(result.innerHTML).includes("cross-scheme"));
      assert.doesNotMatch(result.innerHTML, /data-nonce-verified/);
      assert.match(result.innerHTML, /Not verified by this tool/);
    });

    await t.test("an unknown key makes the same-R match unknown", () => {
      reset();
      inspect(earlier, [schnorr({ pubkey: new Uint8Array(0) })]);
      inspect(later, [schnorr({ s: bytes(0x55) })]);
      assert.deepEqual(finding(result.innerHTML), ["taproot-unknown"]);
      assert.equal(app.hodlPsbtNonceHistoryVerdict, "possible");
    });

    await t.test("different keys with the same R are flagged", () => {
      reset();
      inspect(earlier, [schnorr()]);
      inspect(later, [schnorr({ pubkey: bytes(0x22), s: bytes(0x55) })]);
      assert.deepEqual(finding(result.innerHTML), ["taproot-different"]);
      assert.equal(app.hodlPsbtNonceHistoryVerdict, "cross-key");
    });

    await t.test("the same signature seen again is not a match, and is not counted as earlier history", () => {
      reset();
      // The distinct prior is verified so this keeps testing same-signature
      // deduplication rather than Q2's unverified-prior block.
      inspect(earlier, [schnorr(), schnorr({ input: 1, r: bytes(0x66), s: bytes(0x67), valid: true, verified: true })]);
      inspect(later, [schnorr()]);
      assert.deepEqual(finding(result.innerHTML), ["taproot-clean"]);
      assert.match(result.innerHTML, /any of the 1 Taproot signature/);
      assert.equal(app.hodlPsbtNonceHistoryVerdict, "clean");
    });

    await t.test("Taproot signatures with no earlier Taproot records are not a clean result", () => {
      reset();
      const pubkey = new Uint8Array(33).fill(0x11);
      pubkey[0] = 0x02;
      app.hodlPsbtRecordNonceInspection("transaction", [{ input: 0, pubkey, r: bytes(0x77), sighash: bytes(0x88), valid: true }], sourceTag, "clean", earlier);
      inspect(later, [schnorr()]);
      assert.deepEqual(finding(result.innerHTML), ["taproot-none"]);
      assert.equal(app.hodlPsbtNonceHistoryVerdict, "incomplete");
    });

    await t.test("a Taproot entry without r or s is skipped, not an error", () => {
      reset();
      inspect(earlier, [schnorr({ r: null }), schnorr({ s: new Uint8Array(31) })]);
      assert.deepEqual(controlErrors, []);
      assert.equal(app.hodlPsbtNonceHistoryVerdict, "incomplete");
      assert.deepEqual(finding(result.innerHTML), []);
    });

    await t.test("an ECDSA inspection with only Taproot history shows no Taproot line and is not clean", () => {
      reset();
      inspect(earlier, [schnorr()]);
      const pubkey = new Uint8Array(33).fill(0x11);
      pubkey[0] = 0x02;
      app.hodlPsbtRecordNonceInspection("transaction", [{ input: 0, pubkey, r: bytes(0x77), sighash: bytes(0x88), valid: true }], sourceTag, "clean", later);
      assert.deepEqual(finding(result.innerHTML), ["ecdsa-none"]);
      assert.equal(app.hodlPsbtNonceHistoryVerdict, "incomplete", "zero earlier ECDSA records is not a clean comparison");
    });

    await t.test("the same R and s under two different known keys is still reported", () => {
      reset();
      inspect(earlier, [schnorr()]);
      inspect(later, [schnorr({ pubkey: bytes(0x22) })]);
      assert.deepEqual(finding(result.innerHTML), ["taproot-different"]);
      assert.equal(app.hodlPsbtNonceHistoryVerdict, "cross-key");
    });

    await t.test("the same R and s with one key unknown is the same signature", () => {
      reset();
      // Verified earlier records: an unverified one under any key would
      // withhold the all-clear beside a keyless current signature (Q2).
      inspect(earlier, [schnorr({ valid: true, verified: true }), schnorr({ input: 1, r: bytes(0x66), s: bytes(0x67), valid: true, verified: true })]);
      inspect(later, [schnorr({ pubkey: new Uint8Array(0) })]);
      assert.deepEqual(finding(result.innerHTML), ["taproot-clean"]);
      assert.equal(app.hodlPsbtNonceHistoryVerdict, "clean");
    });

    await t.test("an unreadable Taproot signature keeps the history result from being clean", () => {
      reset();
      const pubkey = new Uint8Array(33).fill(0x11);
      pubkey[0] = 0x02;
      const ecdsa = (r) => [{ input: 0, pubkey, r: bytes(r), sighash: bytes(0x88), valid: true }];
      app.hodlPsbtRecordNonceInspection("transaction", ecdsa(0x70), sourceTag, "clean", earlier);
      app.hodlPsbtRecordNonceInspection("transaction", ecdsa(0x71), sourceTag, "clean", later, [schnorr({ r: null })]);
      assert.deepEqual(controlErrors, []);
      assert.equal(app.hodlPsbtNonceHistoryVerdict, "incomplete");
      app.hodlPsbtRecordNonceInspection("transaction", ecdsa(0x72), sourceTag, "clean", later);
      assert.equal(app.hodlPsbtNonceHistoryVerdict, "clean", "the same history without the unreadable signature is clean");
    });

    await t.test("a Taproot witness the render could not read at all keeps the history result from clean", () => {
      reset();
      // The history holds a second, distinct Taproot record, so re-inspecting
      // the same signature cannot empty the earlier Taproot records: without
      // it, the verdict would read incomplete for lack of comparable history,
      // not for the unreadable witness.
      inspect(earlier, [schnorr(), schnorr({ input: 1, r: bytes(0x66), s: bytes(0x67), valid: true, verified: true })]);
      app.hodlPsbtRecordNonceInspection("transaction", [], sourceTag, "clean", later, [schnorr()], 1);
      assert.deepEqual(controlErrors, []);
      assert.equal(app.hodlPsbtNonceHistoryVerdict, "incomplete", "the witness the render could not read is not a clean comparison");
      app.hodlPsbtRecordNonceInspection("transaction", [], sourceTag, "clean", later, [schnorr()]);
      assert.equal(app.hodlPsbtNonceHistoryVerdict, "clean", "the same inspection with the witness readable is clean");
    });

    await t.test("no ECDSA all-clear line beside a Taproot finding", () => {
      reset();
      const pubkey = new Uint8Array(33).fill(0x11);
      pubkey[0] = 0x02;
      app.hodlPsbtRecordNonceInspection("transaction", [{ input: 0, pubkey, r: bytes(0x70), sighash: bytes(0x88), valid: true }], sourceTag, "clean", earlier, [schnorr()]);
      app.hodlPsbtRecordNonceInspection("transaction", [{ input: 0, pubkey, r: bytes(0x71), sighash: bytes(0x88), valid: true }], sourceTag, "clean", later, [schnorr({ s: bytes(0x55) })]);
      assert.deepEqual(finding(result.innerHTML), ["taproot-same"]);
      assert.doesNotMatch(result.innerHTML, /class="psbt-ok"/);
    });

    await t.test("no green Taproot all-clear line beside an ECDSA reuse finding", () => {
      reset();
      const pubkey = new Uint8Array(33).fill(0x11);
      pubkey[0] = 0x02;
      const ecdsa = (sighash) => [{ input: 0, pubkey, r: bytes(0x33), sighash, valid: true }];
      app.hodlPsbtRecordNonceInspection("transaction", ecdsa(bytes(0x88)), sourceTag, "clean", earlier, [schnorr({ r: bytes(0x66), s: bytes(0x67) })]);
      app.hodlPsbtRecordNonceInspection("transaction", ecdsa(bytes(0x99)), sourceTag, "clean", later, [schnorr({ r: bytes(0x77), s: bytes(0x78) })]);
      assert.match(result.innerHTML, /Cross-session nonce reuse detected/);
      assert.doesNotMatch(result.innerHTML, /class="psbt-ok"/, "no green all-clear line beside the ECDSA finding");
      assert.equal(finding(result.innerHTML).includes("taproot-clean"), false);
      assert.equal(app.hodlPsbtNonceHistoryVerdict, "reuse");
    });

    await t.test("a complete inspection keeps both all-clear lines and a clean verdict", () => {
      reset();
      inspectEcdsa(earlier);
      inspect(earlier, [schnorr({ r: bytes(0x66), s: bytes(0x67), valid: true, verified: true })]);
      const pubkey = new Uint8Array(33).fill(0x11);
      pubkey[0] = 0x02;
      app.hodlPsbtRecordNonceInspection("transaction", [{ input: 0, pubkey, r: bytes(0x70), sighash: bytes(0x88), valid: true }], sourceTag, "clean", later, [schnorr({ r: bytes(0x71), s: bytes(0x72) })]);
      assert.deepEqual(finding(result.innerHTML), ["ecdsa-clean", "taproot-clean"], "the ECDSA and Taproot all-clear lines both stay");
      assert.equal(app.hodlPsbtNonceHistoryVerdict, "clean");
    });
  } finally {
    globalThis.document = previousDocument;
  }
});

test("Release builds ignore the inspectionIncomplete parameter", async () => {
  const result = { innerHTML: "" };
  const previousDocument = globalThis.document;
  globalThis.document = { getElementById: () => result };
  try {
    const app = await loadAppFunctions(["hodlPsbtRecordNonceInspection", "hodlPsbtNonceHistoryVerdict"], {
      stubs: {
        hodlNoncePreview: false,
        hodlPsbtSyncNonceHistoryControls: () => {},
      },
      settable: ["hodlPsbtNonceHistory", "hodlPsbtCurrentNonceRecords", "hodlPsbtNonceHistoryVerdict"],
    });
    app.__set.hodlPsbtNonceHistory([]);
    app.__set.hodlPsbtCurrentNonceRecords([]);
    app.__set.hodlPsbtNonceHistoryVerdict("unset");
    result.innerHTML = "";
    const pubkey = new Uint8Array(33).fill(0x11);
    pubkey[0] = 0x02;
    const record = (r) => [{ input: 0, pubkey, r: bytes(r), sighash: bytes(0x88), valid: true }];
    app.hodlPsbtRecordNonceInspection("transaction", record(0x33), sourceTag, "clean", earlier);
    app.hodlPsbtRecordNonceInspection("transaction", record(0x70), sourceTag, "clean", later, [{ input: 0, pubkey: bytes(0x11), r: bytes(0x71), s: bytes(0x72) }], 1, true);
    assert.match(result.innerHTML, /class="psbt-ok"/);
    assert.equal(app.hodlPsbtNonceHistoryVerdict, "clean");
  } finally {
    globalThis.document = previousDocument;
  }
});

test("Nonce history all-clears fail closed without suppressing findings", async (t) => {
  const result = { innerHTML: "" };
  const previousDocument = globalThis.document;
  globalThis.document = { getElementById: () => result };
  try {
    const load = async (previewMode) => {
      const app = await loadAppFunctions(["hodlPsbtRecordNonceInspection", "hodlPsbtNonceHistoryVerdict"], {
        stubs: {
          hodlNoncePreview: previewMode,
          hodlPsbtSyncNonceHistoryControls: () => {},
        },
        settable: ["hodlPsbtNonceHistory", "hodlPsbtCurrentNonceRecords", "hodlPsbtNonceHistoryVerdict"],
      });
      const reset = () => {
        app.__set.hodlPsbtNonceHistory([]);
        app.__set.hodlPsbtCurrentNonceRecords([]);
        app.__set.hodlPsbtNonceHistoryVerdict("unset");
        result.innerHTML = "";
      };
      const inspectEcdsa = (checkedAt, { r = 0x33, sighash = 0x88, valid = true, key = 0x11, strictDer } = {}) => {
        const pubkey = new Uint8Array(33).fill(key);
        pubkey[0] = 0x02;
        // strictDer is set only by the PSBT renderer; left out, as for a raw
        // transaction, the record has no such field.
        const value = { input: 0, pubkey, r: bytes(r), sighash: bytes(sighash), valid };
        if (strictDer !== undefined) value.strictDer = strictDer;
        app.hodlPsbtRecordNonceInspection("transaction", [value], sourceTag, "clean", checkedAt);
      };
      const inspectTaproot = (checkedAt, overrides = {}) => {
        app.hodlPsbtRecordNonceInspection("transaction", [], sourceTag, "clean", checkedAt, [{
          input: 0,
          pubkey: bytes(0x11),
          r: bytes(0x33),
          s: bytes(0x44),
          valid: true,
          verified: true,
          ...overrides,
        }]);
      };
      return { app, reset, inspectEcdsa, inspectTaproot };
    };
    const preview = await load(true);
    const release = await load(false);

    await t.test("release: an invalid current ECDSA signature withholds the all-clear", () => {
      release.reset();
      release.inspectEcdsa(earlier);
      release.inspectEcdsa(later, { r: 0x70, valid: false });
      assert.equal(release.app.hodlPsbtNonceHistoryVerdict, "incomplete");
      assert.equal(finding(result.innerHTML).includes("ecdsa-clean"), false);

      release.reset();
      release.inspectEcdsa(earlier);
      release.inspectEcdsa(later, { r: 0x70 });
      assert.ok(finding(result.innerHTML).includes("ecdsa-clean"));
      assert.equal(release.app.hodlPsbtNonceHistoryVerdict, "clean");
    });

    await t.test("release: an unchecked current ECDSA signature keeps rock's all-clear", () => {
      // Only a signature that fails counts (panel Q1); an unchecked one
      // (valid null, e.g. every raw-transaction signature) is unchanged.
      release.reset();
      release.inspectEcdsa(earlier);
      release.inspectEcdsa(later, { r: 0x70, valid: null });
      assert.ok(finding(result.innerHTML).includes("ecdsa-clean"));
      assert.equal(release.app.hodlPsbtNonceHistoryVerdict, "clean");
    });

    for (const [name, mode] of [["release", release], ["preview", preview]]) {
      await t.test(`${name}: a non-strict DER current ECDSA signature withholds the all-clear (panel 12-18)`, () => {
        mode.reset();
        mode.inspectEcdsa(earlier);
        mode.inspectEcdsa(later, { r: 0x70, valid: null, strictDer: false });
        assert.equal(finding(result.innerHTML).includes("ecdsa-clean"), false);
        assert.equal(mode.app.hodlPsbtNonceHistoryVerdict, "incomplete");
        // Control: the same signature in strict DER keeps the all-clear.
        mode.reset();
        mode.inspectEcdsa(earlier);
        mode.inspectEcdsa(later, { r: 0x70, valid: null, strictDer: true });
        assert.ok(finding(result.innerHTML).includes("ecdsa-clean"));
        assert.equal(mode.app.hodlPsbtNonceHistoryVerdict, "clean");
      });
    }

    await t.test("preview: an invalid current ECDSA signature withholds the all-clear", () => {
      preview.reset();
      preview.inspectEcdsa(earlier);
      preview.inspectEcdsa(later, { r: 0x70, valid: false });
      assert.equal(finding(result.innerHTML).includes("ecdsa-clean"), false);
      // Incomplete because of the current signature, not history: no reason line.
      assert.equal(finding(result.innerHTML).includes("unverified-blocked"), false);
      assert.equal(preview.app.hodlPsbtNonceHistoryVerdict, "incomplete");

      preview.reset();
      preview.inspectEcdsa(earlier);
      preview.inspectEcdsa(later, { r: 0x70 });
      assert.ok(finding(result.innerHTML).includes("ecdsa-clean"));
      assert.equal(preview.app.hodlPsbtNonceHistoryVerdict, "clean");
    });

    await t.test("preview: an invalid current ECDSA signature also withholds the Taproot line", () => {
      // Without the coverage flag hodlRenderPsbt passes, the history
      // comparison itself still withholds taproot-clean (Kimi K3, #1749).
      const pubkey = new Uint8Array(33).fill(0x11);
      pubkey[0] = 0x02;
      preview.reset();
      preview.app.hodlPsbtRecordNonceInspection("transaction", [{ input: 0, pubkey, r: bytes(0x33), sighash: bytes(0x88), valid: true }], sourceTag, "clean", earlier, [{ input: 1, pubkey: bytes(0x11), r: bytes(0x34), s: bytes(0x44), valid: true, verified: true }]);
      preview.app.hodlPsbtRecordNonceInspection("transaction", [{ input: 0, pubkey, r: bytes(0x70), sighash: bytes(0x88), valid: false }], sourceTag, "clean", later, [{ input: 1, pubkey: bytes(0x11), r: bytes(0x71), s: bytes(0x72), valid: true, verified: true }]);
      assert.equal(finding(result.innerHTML).includes("taproot-clean"), false);
      assert.equal(finding(result.innerHTML).includes("ecdsa-clean"), false);
      assert.equal(preview.app.hodlPsbtNonceHistoryVerdict, "incomplete");
    });

    await t.test("preview: an unverified ECDSA prior blocks only a possible matching key", () => {
      preview.reset();
      preview.inspectEcdsa(earlier, { valid: false });
      preview.inspectEcdsa(later, { r: 0x70 });
      assert.equal(finding(result.innerHTML).includes("ecdsa-clean"), false);
      // The muted reason line says why (panel 12-17, Q3).
      assert.ok(finding(result.innerHTML).includes("unverified-blocked"));
      assert.equal(preview.app.hodlPsbtNonceHistoryVerdict, "incomplete");

      // An unchecked record (valid null, as from a raw transaction) under the
      // same key blocks too; under an unrelated key it does not.
      preview.reset();
      preview.inspectEcdsa(earlier, { valid: null });
      preview.inspectEcdsa(later, { r: 0x70 });
      assert.equal(preview.app.hodlPsbtNonceHistoryVerdict, "incomplete");

      preview.reset();
      preview.inspectEcdsa(earlier, { valid: null, key: 0x22 });
      preview.inspectEcdsa(later, { r: 0x70 });
      assert.ok(finding(result.innerHTML).includes("ecdsa-clean"));
      assert.equal(preview.app.hodlPsbtNonceHistoryVerdict, "clean");

      preview.reset();
      preview.inspectEcdsa(earlier, { valid: false, key: 0x22 });
      preview.inspectEcdsa(later, { r: 0x70 });
      assert.ok(finding(result.innerHTML).includes("ecdsa-clean"));
      assert.equal(finding(result.innerHTML).includes("unverified-blocked"), false);
      assert.equal(preview.app.hodlPsbtNonceHistoryVerdict, "clean");
    });

    await t.test("preview: a block for one kind withholds both green lines", () => {
      // Round 27's rule: no green line beside an "incomplete" verdict.
      const pubkey = new Uint8Array(33).fill(0x11);
      pubkey[0] = 0x02;
      const ecdsa = (r) => [{ input: 0, pubkey, r: bytes(r), sighash: bytes(0x88), valid: true }];
      preview.reset();
      preview.app.hodlPsbtRecordNonceInspection("transaction", ecdsa(0x33), sourceTag, "clean", earlier, [{ input: 1, pubkey: new Uint8Array(0), r: bytes(0x34), s: bytes(0x44), valid: false, verified: false }]);
      preview.app.hodlPsbtRecordNonceInspection("transaction", ecdsa(0x70), sourceTag, "clean", later, [{ input: 1, pubkey: bytes(0x11), r: bytes(0x71), s: bytes(0x72), valid: true, verified: true }]);
      assert.equal(finding(result.innerHTML).includes("taproot-clean"), false);
      assert.equal(finding(result.innerHTML).includes("ecdsa-clean"), false);
      assert.equal(preview.app.hodlPsbtNonceHistoryVerdict, "incomplete");

      // And the other way: an unverified same-key ECDSA record withholds the
      // Taproot line too.
      preview.reset();
      preview.app.hodlPsbtRecordNonceInspection("transaction", [{ ...ecdsa(0x33)[0], valid: false }], sourceTag, "clean", earlier, [{ input: 1, pubkey: bytes(0x11), r: bytes(0x34), s: bytes(0x44), valid: true, verified: true }]);
      preview.app.hodlPsbtRecordNonceInspection("transaction", ecdsa(0x70), sourceTag, "clean", later, [{ input: 1, pubkey: bytes(0x11), r: bytes(0x71), s: bytes(0x72), valid: true, verified: true }]);
      assert.equal(finding(result.innerHTML).includes("taproot-clean"), false);
      assert.equal(finding(result.innerHTML).includes("ecdsa-clean"), false);
      assert.equal(preview.app.hodlPsbtNonceHistoryVerdict, "incomplete");
    });

    await t.test("preview: an unverified Taproot prior blocks only a possible matching key", () => {
      preview.reset();
      preview.inspectTaproot(earlier, { pubkey: new Uint8Array(0), valid: false, verified: false });
      preview.inspectTaproot(later, { r: bytes(0x70), s: bytes(0x72) });
      assert.equal(finding(result.innerHTML).includes("taproot-clean"), false);
      assert.ok(finding(result.innerHTML).includes("unverified-blocked"));
      assert.equal(preview.app.hodlPsbtNonceHistoryVerdict, "incomplete");

      preview.reset();
      preview.inspectTaproot(earlier, { pubkey: bytes(0x22), valid: false, verified: false });
      preview.inspectTaproot(later, { r: bytes(0x70), s: bytes(0x72) });
      assert.ok(finding(result.innerHTML).includes("taproot-clean"));
      assert.equal(finding(result.innerHTML).includes("unverified-blocked"), false);
      assert.equal(preview.app.hodlPsbtNonceHistoryVerdict, "clean");
    });

    await t.test("preview: a current Taproot signature with no key is blocked by any unverified Taproot prior", () => {
      // A keyless current signature could be under the prior's key.
      preview.reset();
      preview.inspectTaproot(earlier, { pubkey: bytes(0x22), valid: false, verified: false });
      preview.inspectTaproot(later, { pubkey: new Uint8Array(0), r: bytes(0x70), s: bytes(0x72), valid: null, verified: false });
      assert.equal(finding(result.innerHTML).includes("taproot-clean"), false);
      assert.equal(preview.app.hodlPsbtNonceHistoryVerdict, "incomplete");
    });

    await t.test("release: an unverified same-key ECDSA prior does not block", () => {
      release.reset();
      release.inspectEcdsa(earlier, { valid: false });
      release.inspectEcdsa(later, { r: 0x70 });
      assert.ok(finding(result.innerHTML).includes("ecdsa-clean"));
      assert.equal(finding(result.innerHTML).includes("unverified-blocked"), false, "the reason line is preview-only");
      assert.equal(release.app.hodlPsbtNonceHistoryVerdict, "clean");
    });

    await t.test("preview: the reason line is not shown beside a finding", () => {
      const pubkey = new Uint8Array(33).fill(0x11);
      pubkey[0] = 0x02;
      // An ECDSA finding: the unverified same-key record shares r with the
      // current signature (different digest), and also blocks.
      preview.reset();
      preview.app.hodlPsbtRecordNonceInspection("transaction", [{ input: 0, pubkey, r: bytes(0x33), sighash: bytes(0x88), valid: false }], sourceTag, "clean", earlier);
      preview.app.hodlPsbtRecordNonceInspection("transaction", [{ input: 0, pubkey, r: bytes(0x33), sighash: bytes(0x99), valid: true }], sourceTag, "clean", later);
      // ECDSA history findings carry no data hook; the verdict names them.
      assert.ok(["reuse", "possible"].includes(preview.app.hodlPsbtNonceHistoryVerdict), "an ECDSA finding is reported");
      assert.equal(finding(result.innerHTML).includes("unverified-blocked"), false);

      // A cross-scheme finding: the current Taproot R equals the unverified
      // same-key ECDSA record's r, which also blocks.
      preview.reset();
      preview.app.hodlPsbtRecordNonceInspection("transaction", [{ input: 0, pubkey, r: bytes(0x33), sighash: bytes(0x88), valid: false }], sourceTag, "clean", earlier);
      preview.app.hodlPsbtRecordNonceInspection("transaction", [{ input: 0, pubkey, r: bytes(0x70), sighash: bytes(0x88), valid: true }], sourceTag, "clean", later, [{ input: 1, pubkey: bytes(0x11), r: bytes(0x33), s: bytes(0x44), valid: true, verified: true }]);
      assert.ok(finding(result.innerHTML).includes("cross-scheme"));
      assert.equal(finding(result.innerHTML).includes("unverified-blocked"), false);
    });

    await t.test("an invalid current ECDSA signature does not suppress a reuse finding", () => {
      preview.reset();
      const pubkey = new Uint8Array(33).fill(0x11);
      pubkey[0] = 0x02;
      const r = bytes(0x33);
      preview.app.hodlPsbtRecordNonceInspection("transaction", [{ input: 0, pubkey, r, sighash: bytes(0x88), valid: true }], sourceTag, "clean", earlier, [{ input: 1, pubkey: bytes(0x11), r, s: bytes(0x44), valid: true, verified: true }]);
      preview.app.hodlPsbtRecordNonceInspection("transaction", [{ input: 0, pubkey, r, sighash: bytes(0x99), valid: false }], sourceTag, "clean", later);
      // The same-key/r ECDSA pair and the existing cross-scheme data-* hook
      // pin the reuse finding without relying on copy or CSS.
      assert.ok(finding(result.innerHTML).includes("cross-scheme"));
      assert.equal(preview.app.hodlPsbtNonceHistoryVerdict, "reuse");
    });
  } finally {
    globalThis.document = previousDocument;
  }
});
