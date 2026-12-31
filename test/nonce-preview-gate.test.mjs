// Release gate for the Nonce Inspector features added in PR #1721. With the
// preview flag off (the signed release build) the Nonce Inspector must
// behave like the prior release: no Taproot signature verification (so no
// invalid finding can appear), no Taproot (bip340) nonce history records of
// its own, no raw key-path Taproot comparison and no cross-scheme
// comparison. Preview builds keep every #1721 feature. Every case runs the
// real app functions through the app-slice harness: the release side leaves
// __ENTROPYLAB_PREVIEW__ undeclared exactly as a release build does, so
// app.js's own flag folding must turn the feature off, and the preview side
// turns hodlNoncePreview on the way the #1721 suites do.
// Run with `npm test` (part of the default and CI suites).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { schnorr, secp256k1 } from "@noble/curves/secp256k1.js";
import { hash160 } from "../src/js/hashes.js";
import { hodlCompareSchnorrNonces } from "../src/js/psbt-schnorr.js";
import { loadAppFunctions } from "./app-slice-harness.mjs";

const shellSource = readFileSync(new URL("../src/shell.html", import.meta.url), "utf8");

const recorded = [];
// The release side of every case: no stub for hodlNoncePreview, so app.js's
// own declaration folds the flag to false exactly as a release build does.

const fill = (value) => new Uint8Array(32).fill(value);
const pubkey = Uint8Array.from(Buffer.from("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798", "hex"));
const hexOf = (bytes) => Buffer.from(bytes).toString("hex");
const rawSig = (r, s) => Uint8Array.of(...fill(r), ...fill(s));

// Genuine BIP340 signatures built with @noble/curves, as in
// psbt-nonce-render.test.mjs: the nonce is fixed to a chosen k so two
// different messages are signed with the same R.
const curveN = secp256k1.Point.CURVE().n;
const bytesToNum = (bytes) => BigInt("0x" + Buffer.from(bytes).toString("hex"));
const numToBytes = (value) => Uint8Array.from(Buffer.from(value.toString(16).padStart(64, "0"), "hex"));
const signWithNonce = (message, secret, k) => {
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
const tapSecret = bytesToNum(fill(0x42));
const tapSigA = signWithNonce(fill(0x01), tapSecret, bytesToNum(fill(0xaa)));
const tapSigB = signWithNonce(fill(0x02), tapSecret, bytesToNum(fill(0xaa))); // same k as A: same R

// PSBT fixtures as in nonce-taproot-verify.test.mjs: the app objects carry
// no raw bytes, so a case that needs the verification path stubs only the
// WASM seam (psbtInspectDoc / hodlPsbtTaprootVerify), never the gate.
const witnessUtxoEntry = (script, amount = 1000n) => {
  const val = new Uint8Array(8 + 1 + script.length);
  new DataView(val.buffer).setBigUint64(0, amount, true);
  val[8] = script.length;
  val.set(script, 9);
  return { type: 1, keydata: new Uint8Array(), val };
};
const p2trScript = (key) => Uint8Array.of(0x51, 0x20, ...key);
const tapUtxoEntry = (key) => witnessUtxoEntry(p2trScript(key));
const tapKeySigEntry = (val) => ({ type: 19, keydata: new Uint8Array(), val });
const appTapKey = schnorr.getPublicKey(fill(0x42));
const keyEntry = (index, key, valid, kind = "key") => ({ index, kind, xonly: hexOf(key), leafHash: null, valid });
const appTapPsbt = (inputEntries) => ({
  tx: {
    version: 2, locktime: 0, segwit: false,
    inputs: inputEntries.map((_, vout) => ({ txid: fill(0x11), vout, sequence: 0xffffffff, scriptSig: new Uint8Array() })),
    outputs: [{ amount: 1000n, script: Uint8Array.of(0x51) }],
  },
  inputs: inputEntries,
  outputs: [[]],
});

// Raw-transaction fixtures as in psbt-nonce-render.test.mjs.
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
const pkLeaf = Uint8Array.of(0x20, ...fill(0x44), 0xac);
const controlBlock = Uint8Array.of(0xc0, ...fill(0x55));
const rawTx = (witnesses) => ({
  version: 2, locktime: 0, segwit: true,
  inputs: witnesses.map((witness, vout) => ({ txid: fill(0x22), vout, sequence: 0xffffffff, scriptSig: new Uint8Array(), witness })),
  outputs: [{ amount: 1000n, script: Uint8Array.of(0x51) }],
});
// A legacy ECDSA input whose r equals a Taproot script-path R.
const crossSchemeRawTx = () => {
  const ecdsaDer = Uint8Array.of(...derEncode(rawSig(0x31, 0x22)), 0x01);
  return {
    version: 2, locktime: 0, segwit: true,
    inputs: [
      { txid: fill(0x11), vout: 0, sequence: 0xffffffff, scriptSig: Uint8Array.of(ecdsaDer.length, ...ecdsaDer, 33, ...pubkey), witness: [] },
      { txid: fill(0x22), vout: 1, sequence: 0xffffffff, scriptSig: new Uint8Array(), witness: [rawSig(0x31, 0x01), pkLeaf, controlBlock] },
    ],
    outputs: [{ amount: 1000n, script: Uint8Array.of(0x51) }],
  };
};

// The renderers with only input acquisition and unrelated UI/session
// services substituted, as psbt-nonce-render.test.mjs loads them.
async function loadRenderers(on) {
  // hodlSighashProblems and hodlSighashLabel are named so the raw-transaction
  // sighash policy rows call the app's real functions (the harness reference
  // walk pulls them in regardless); they are never stubbed.
  return loadAppFunctions(["hodlRenderPsbt", "hodlRenderRawTx", "hodlSighashProblems", "hodlSighashLabel"], {
    stubs: {
      ...(on ? { hodlNoncePreview: true } : {}),
      document: { getElementById: () => null },
      hodlSessionOwnership: () => new Map(),
      hodlRenderOutputHtml: () => "",
      hodlOwnershipWarning: () => "",
      hodlPublicInlineHtml: (text) => text,
      hodlPsbtReferenceVerdict: () => ({ state: "incomplete" }),
      hodlPrivForPub: () => null,
      hodlPrivFromPath: () => null,
      hodlPsbtMasterFingerprint: () => null,
      hodlPsbtRecordNonceInspection: (kind, records, tag, verdict) => recorded.push({ kind, records, verdict }),
    },
  });
}

test("(a) the release build draws no raw key-path Taproot finding and never calls it clean", async () => {
  const off = await loadRenderers(false);
  const offHtml = off.hodlRenderRawTx(rawTx([[tapSigA], [tapSigB]]), undefined, undefined, "nonce");
  assert.doesNotMatch(offHtml, /data-nonce-finding=["']taproot-unknown["']/, "with the flag off the raw key-path comparison must not run");
  assert.doesNotMatch(offHtml, /Reused Schnorr nonce/, "with the flag off no Schnorr reuse warning can appear");
  assert.notEqual(recorded.at(-1).verdict, "clean", "key-path witnesses the release build cannot read must keep the verdict from claiming clean");

  // Panel 12-16 (Q3, after CodeRabbit's review of #1721): a raw transaction
  // has no previous outputs, so a one-item 64-byte witness may be a P2WSH
  // script rather than a Taproot signature. The preview now treats it as the
  // release build does: unchecked, never compared, never clean.
  const on = await loadRenderers(true);
  const onHtml = on.hodlRenderRawTx(rawTx([[tapSigA], [tapSigB]]), undefined, undefined, "nonce");
  assert.doesNotMatch(onHtml, /data-nonce-finding=["']taproot-unknown["']/, "with the flag on a raw key-path witness is not compared either");
  assert.notEqual(recorded.at(-1).verdict, "clean", "with the flag on the unchecked witnesses keep the verdict from claiming clean");
});

test("(b) the release build never runs Taproot signature verification", async () => {
  const calls = [];
  // A verifier that fails every Taproot signature it is given.
  const verifier = () => { calls.push(1); return { complete: true, entries: [keyEntry(0, appTapKey, false)] }; };
  const off = await loadAppFunctions(["hodlPsbtTaprootVerification"], {
    stubs: { psbtInspectDoc: (raw) => ({ raw }), hodlPsbtTaprootVerify: verifier },
  });
  const psbt = { raw: new Uint8Array([1]) };
  assert.equal(off.hodlPsbtTaprootVerification(psbt), null, "with the flag off the result must stay as when psbt.raw is absent");
  assert.equal(psbt.taprootVerification, null, "the flag-off result is cached like an absent raw transaction");
  assert.equal(calls.length, 0, "with the flag off the verifier must not run at all");

  const on = await loadAppFunctions(["hodlPsbtTaprootVerification"], {
    stubs: { hodlNoncePreview: true, psbtInspectDoc: (raw) => ({ raw }), hodlPsbtTaprootVerify: verifier },
  });
  assert.ok(on.hodlPsbtTaprootVerification({ raw: new Uint8Array([1]) }), "with the flag on the verification result is kept");
  assert.equal(calls.length, 1, "with the flag on the verifier runs");
});

test("(b) a PSBT render with the flag off names no signature invalid", async () => {
  const make = (on) => loadAppFunctions(["hodlRenderPsbt"], {
    stubs: {
      ...(on ? { hodlNoncePreview: true } : {}),
      document: { getElementById: () => null },
      hodlSessionOwnership: () => new Map(),
      hodlRenderOutputHtml: () => "",
      hodlOwnershipWarning: () => "",
      hodlPublicInlineHtml: (text) => text,
      hodlPsbtReferenceVerdict: () => ({ state: "incomplete" }),
      hodlPrivForPub: () => null,
      hodlPrivFromPath: () => null,
      hodlPsbtMasterFingerprint: () => null,
      hodlPsbtRecordNonceInspection: (kind, records, tag, verdict) => recorded.push({ kind, verdict }),
      psbtInspectDoc: (raw) => ({ raw }),
      hodlPsbtTaprootVerify: () => ({ complete: true, entries: [keyEntry(0, appTapKey, false), keyEntry(1, appTapKey, true)] }),
    },
  });
  const fixture = () => {
    const psbt = appTapPsbt([
      [tapUtxoEntry(appTapKey), tapKeySigEntry(rawSig(0xa1, 0x01))],
      [tapUtxoEntry(appTapKey), tapKeySigEntry(rawSig(0xa2, 0x02))],
    ]);
    psbt.raw = new Uint8Array([1]);
    return psbt;
  };
  const off = await make(false);
  assert.doesNotMatch(off.hodlRenderPsbt(fixture(), undefined, undefined, "all"), /data-nonce-invalid/, "with the flag off no signature is named invalid");
  const on = await make(true);
  assert.match(on.hodlRenderPsbt(fixture(), undefined, undefined, "all"), /data-nonce-invalid=["']0["']/, "with the flag on the failed signature is named");
});

test("(c) the release build draws no cross-scheme finding from a raw transaction", async () => {
  const off = await loadRenderers(false);
  assert.doesNotMatch(off.hodlRenderRawTx(crossSchemeRawTx(), undefined, undefined, "nonce"), /data-nonce-finding=["']cross-scheme["']/, "with the flag off the cross-scheme comparison must not run");
  const on = await loadRenderers(true);
  assert.match(on.hodlRenderRawTx(crossSchemeRawTx(), undefined, undefined, "nonce"), /data-nonce-finding=["']cross-scheme["']/, "with the flag on an ECDSA r equal to a Taproot R is reported");
});

// (r) A keyless ECDSA signature still has a readable r. It joins the
// cross-scheme comparison only in preview builds, but never joins rValues or
// the keyed nonce history.
const crossSchemeOtherPubkey = Uint8Array.from(Buffer.from("02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5", "hex"));
const crossSchemeMultisigScript = Uint8Array.of(0x52, 0x21, ...pubkey, 0x21, ...crossSchemeOtherPubkey, 0x52, 0xae);
const crossSchemeEcdsaSig = Uint8Array.of(...derEncode(rawSig(0x31, 0x22)), 0x01);
// Two candidate keys and no witness UTXO leave the ECDSA signature keyless.
const crossSchemeKeylessPsbt = (tapR) => appTapPsbt([
  [{
    type: 7,
    keydata: new Uint8Array(),
    val: Uint8Array.of(
      crossSchemeEcdsaSig.length, ...crossSchemeEcdsaSig,
      33, ...pubkey,
      33, ...crossSchemeOtherPubkey,
    ),
  }],
  [tapUtxoEntry(appTapKey), tapKeySigEntry(rawSig(tapR, 0x01))],
]);
const crossSchemeKeylessRawTx = (tapR) => rawTx([
  [new Uint8Array(), crossSchemeEcdsaSig, crossSchemeMultisigScript],
  [rawSig(tapR, 0x01), pkLeaf, controlBlock],
]);

for (const [label, render] of [
  ["PSBT", (app, tapR) => app.hodlRenderPsbt(crossSchemeKeylessPsbt(tapR), undefined, undefined, "nonce")],
  ["raw transaction", (app, tapR) => app.hodlRenderRawTx(crossSchemeKeylessRawTx(tapR), undefined, undefined, "nonce")],
]) {
  test(`(r) a keyless ECDSA r joins the cross-scheme comparison in the ${label} view`, async () => {
    const on = await loadRenderers(true);
    const html = render(on, 0x31);
    assert.match(html, /data-nonce-finding=["']cross-scheme["']/, `the ${label} view reports the shared nonce`);
    assert.doesNotMatch(html, /data-nonce-verified/, `the ${label} finding does not claim verification`);
    const inspection = recorded.at(-1);
    assert.equal(inspection.verdict, "reuse", `the ${label} view records reuse`);
    assert.deepEqual(inspection.records, [], `the ${label} keyless record stays out of nonce history`);

    assert.doesNotMatch(render(on, 0x32), /data-nonce-finding=["']cross-scheme["']/, `a different Taproot R earns no ${label} finding`);
    const off = await loadRenderers(false);
    assert.doesNotMatch(render(off, 0x31), /data-nonce-finding=["']cross-scheme["']/, `the release ${label} view does not run the comparison`);
  });
}

test("(d) the release build records no Taproot (bip340) nonce history of its own", async () => {
  const make = (on) => loadAppFunctions(["hodlPsbtRecordNonceInspection", "hodlPsbtCurrentNonceRecords", "hodlPsbtCurrentTaprootSkipped"], {
    stubs: {
      ...(on ? { hodlNoncePreview: true } : {}),
      document: { getElementById: () => null },
      hodlPsbtSyncNonceHistoryControls: () => {},
      hodlPsbtRenderNonceHistoryComparison: () => {},
    },
  });
  const tapValue = { input: 0, pubkey: fill(0x22), r: fill(0x33), s: fill(0x44), verified: true };
  const run = (app) => app.hodlPsbtRecordNonceInspection("nonce", [], new Uint8Array(36).fill(0x66), "clean", "2026-01-01T00:00:00.000Z", [tapValue], 1);

  const off = await make(false);
  run(off);
  assert.equal(off.hodlPsbtCurrentNonceRecords.filter((record) => record.scheme === "bip340").length, 0, "with the flag off no new history record has scheme bip340");
  assert.equal(off.hodlPsbtCurrentTaprootSkipped, 0, "with the flag off no Taproot signature is counted as skipped");

  const on = await make(true);
  run(on);
  assert.equal(on.hodlPsbtCurrentNonceRecords.filter((record) => record.scheme === "bip340").length, 1, "with the flag on the Taproot value is recorded");
  assert.equal(on.hodlPsbtCurrentTaprootSkipped, 1, "with the flag on an unread Taproot signature still counts");
});

test("the nonce intro keeps the release text and gates the new note behind preview markers", () => {
  const RELEASE_NOTE = '<p class="muted tool-intro-note" data-nonce-intro="release">Paste a PSBT or a signed transaction. Every ECDSA signature’s nonce is compared for reuse — the sign of a bad or leaking hardware wallet. Add a key to check RFC 6979, or a Jade transcript to verify anti-exfil.</p>';
  assert.ok(shellSource.includes(RELEASE_NOTE), "the release build must show the old nonce intro note");
  const intro = shellSource.indexOf('id="nonce-tool-intro"');
  assert.ok(intro >= 0, "the nonce tool intro is missing from src/shell.html");
  assert.ok(shellSource.indexOf(RELEASE_NOTE) < intro || (shellSource.indexOf(RELEASE_NOTE) > intro && shellSource.indexOf(RELEASE_NOTE) < shellSource.indexOf("<!-- preview -->", intro)), "the release note must sit before the preview block, outside it");
  const open = shellSource.indexOf("<!-- preview -->", intro);
  const close = shellSource.indexOf("<!-- /preview -->", open);
  assert.ok(open > intro && close > open, "the new intro note must sit inside a preview block");
  const nextIntro = shellSource.indexOf('id="', intro + 1);
  assert.ok(nextIntro === -1 || close < nextIntro, "the preview block must close within the nonce intro");
  const block = shellSource.slice(open, close);
  assert.ok(block.includes("Paste up to 20 PSBTs or signed transactions"), "the preview note must carry the new text");
  assert.ok(!block.includes('data-nonce-intro="release"'), "the release note must stay outside the preview block");
});

test("(e) the release build runs no multi-item paste", async () => {
  // A two-line paste of two PSBTs is not one PSBT: the release build must
  // refuse it exactly as the prior release did (no per-item sections, no
  // across-items comparison, no history record); only a preview build
  // splits the paste into items.
  const encoder = new TextEncoder();
  const decoder = new TextDecoder();
  const interpolate = (text, vars = {}) => String(text).replace(/\{(\w+)\}/g, (match, key) => (Object.hasOwn(vars, key) ? String(vars[key]) : match));
  const fields = {
    "nonce-text": { value: "" },
    "nonce-key": { value: "" },
    "nonce-pass": { value: "" },
    "psbt-ax-transcript": { value: "" },
    "nonce-out": { innerHTML: "" },
    "nonce-error": { textContent: "" },
    "psbt-nonce-history-result": { innerHTML: "" },
  };
  const history = [];
  const itemValues = new Map([["psbt-one", 0x31], ["psbt-two", 0x41]].map(([line, base]) => [line, {
    rValues: [0, 1].map((input) => ({ input, pubkey, r: fill(base + input), s: fill(base + 0x10 + input), sighash: fill(base + 0x20 + input), valid: true })),
    schnorrRecords: [],
    verdict: "clean",
  }]));
  const make = (on) => loadAppFunctions(["hodlRunNonce", "hodlPsbtNonceHistory", "hodlPsbtNonceVerdict", "hodlPsbtNonceHistoryVerdict", "hodlNonceLast", "hodlPsbtCurrentNonceRecords"], {
    stubs: {
      ...(on ? { hodlNoncePreview: true } : {}),
      document: { getElementById: (id) => fields[id] ?? null },
      hodlSetNonceError: (spec) => { fields["nonce-error"].textContent = !spec ? "" : spec.key ? spec.key : spec.raw || ""; },
      hodlPsbtResetNonceInspection: () => {},
      hodlPsbtBytes: (raw) => {
        const text = String(raw).trim();
        if (/\s/.test(text)) throw new Error("not a single PSBT");
        return encoder.encode(text);
      },
      isPsbtMagic: () => true,
      hodlParsePsbt: (bytes) => ({ line: decoder.decode(bytes) }),
      parseRawTx: () => { throw new Error("PSBT-only fixture"); },
      hodlSha256: (bytes) => new Uint8Array(bytes),
      hodlInspectorNetwork: () => "mainnet",
      hodlRenderPsbt: (parsed, sourceTag, checkedAt, view, options) => {
        if (typeof options?.collect === "function") {
          const values = itemValues.get(parsed.line);
          assert.ok(values, "fixture values for " + parsed.line);
          options.collect({ kind: "psbt", rValues: values.rValues, schnorrRecords: values.schnorrRecords, verdict: values.verdict, sourceTag, incomplete: false });
        }
        return "<p data-rendered='psbt'></p>";
      },
      hodlRenderRawTx: () => { throw new Error("PSBT-only fixture"); },
      hodlPaintPsbtSession: () => {},
      hodlLoadPsbtKey: () => {},
      hodlStationPassphraseBytes: () => null,
      hodlClearStationPassphrase: () => {},
      hodlPsbtSyncNonceHistoryControls: () => {},
      hodlPsbtRecordNonceInspection: (...args) => history.push(args),
      hodlScheduleJournalStateRefresh: () => {},
      hodlJournalLog: () => {},
      hodlT: interpolate,
      hodlTText: interpolate,
      hodlTAttr: (text) => text,
    },
    settable: ["hodlPsbtNonceHistory", "hodlPsbtCurrentNonceRecords", "hodlPsbtNonceHistoryVerdict", "hodlPsbtNonceVerdict", "hodlPsbtNonceVerdictKind", "hodlPsbtNonceInspected", "hodlNonceLast"],
  });
  const paste = "psbt-one\npsbt-two";

  const off = await make(false);
  fields["nonce-text"].value = paste;
  off.hodlRunNonce();
  assert.doesNotMatch(fields["nonce-out"].innerHTML, /data-nonce-item/, "with the flag off no per-item section is rendered");
  assert.doesNotMatch(fields["nonce-out"].innerHTML, /Across the pasted items/, "with the flag off no across-items section is rendered");
  assert.equal(history.length, 0, "with the flag off no history is recorded");
  assert.equal((off.hodlPsbtCurrentNonceRecords || []).length, 0, "with the flag off the record store stays empty");
  assert.notEqual(fields["nonce-error"].textContent, "", "the release build refuses the two-line paste outright");

  const on = await make(true);
  fields["nonce-text"].value = paste;
  fields["nonce-out"].innerHTML = "";
  fields["nonce-error"].textContent = "";
  on.hodlRunNonce();
  assert.equal((fields["nonce-out"].innerHTML.match(/data-nonce-item(?![\w-])/g) || []).length, 2, "with the flag on both pasted items are rendered");
});

test("(f) equal R and s under two different known keys is reuse only with the preview option", () => {
  const eq = (a, b) => a.length === b.length && a.every((byte, at) => byte === b[at]);
  const crossKey = [
    { pubkey: fill(0x71), r: fill(0x33), s: fill(0x44) },
    { pubkey: fill(0x72), r: fill(0x33), s: fill(0x44) },
  ];
  assert.equal(hodlCompareSchnorrNonces(crossKey, eq).reused.length, 0, "without the option rock's rule skips the pair as the same signature twice");
  assert.equal(hodlCompareSchnorrNonces(crossKey, eq, {}).reused.length, 0, "an empty options object keeps rock's rule");
  const reused = hodlCompareSchnorrNonces(crossKey, eq, { crossKeySameS: true }).reused;
  assert.equal(reused.length, 1, "with crossKeySameS the pair is reported");
  assert.equal(reused[0].sameKey, false, "the reported pair names different keys");
  const sameKey = [
    { pubkey: fill(0x71), r: fill(0x33), s: fill(0x44) },
    { pubkey: fill(0x71), r: fill(0x33), s: fill(0x44) },
  ];
  assert.equal(hodlCompareSchnorrNonces(sameKey, eq, { crossKeySameS: true }).reused.length, 0, "the same signature twice is never reuse");
});

test("(g) hodlSchnorrReuseHtml with the flag off returns rock's output exactly", async () => {
  const identity = (text) => text;
  const load = (on) => loadAppFunctions(["hodlSchnorrReuseHtml"], {
    stubs: { ...(on ? { hodlNoncePreview: true } : {}), hodlT: identity },
  });
  const pair = (sameKey, keysKnown) => Object.assign([{ input: 0 }, { input: 3 }], { sameKey, keysKnown });
  // Rock's function, built the way rock builds it: this is a
  // release-identity check, so exact output is the point.
  const rockHtml = (pairs) => pairs.some((p) => p.sameKey)
    ? "<p class='psbt-bad'><strong>Reused Schnorr nonce detected for the same key.</strong> The same R value appears on two Taproot signatures that sign different messages. If both signatures are valid, the private key can be recovered. Do not broadcast this transaction.</p>"
    : "<p class='psbt-bad'><strong>Reused Schnorr nonce across different keys.</strong> The same R value appears on Taproot signatures under different keys, so their nonce was reused. If the keys are related, as a Taproot output key is to its internal key or as keys from one wallet are, the private key can be recovered. Do not broadcast this transaction.</p>";
  const off = await load(false);
  assert.equal(off.hodlSchnorrReuseHtml([pair(true, true)]), rockHtml([pair(true, true)]), "a same-key pair gets rock's paragraph, byte for byte");
  assert.equal(off.hodlSchnorrReuseHtml([pair(false, false)]), rockHtml([pair(false, false)]), "a keyless pair gets rock's different-keys paragraph, byte for byte");
  const on = await load(true);
  assert.match(on.hodlSchnorrReuseHtml([pair(false, false)]), /data-nonce-finding=["']taproot-unknown["']/, "with the flag on the keyless pair gets the signer-unknown paragraph");
});

test("(h) the release build keeps rock's green ECDSA line beside a Taproot reuse finding in a PSBT", async () => {
  // Two clean ECDSA partial signatures (same key, different r) beside two
  // Taproot key-path signatures that share R under one key: rock showed the
  // green ECDSA all-clear beside the Taproot warning, and the release build
  // must too. Only a preview build suppresses the green line.
  const ecdsaSig = (r, s) => ({ type: 2, keydata: pubkey, val: Uint8Array.of(...derEncode(rawSig(r, s)), 0x01) });
  const fixture = () => appTapPsbt([
    [ecdsaSig(0x51, 0x12)],
    [ecdsaSig(0x52, 0x13)],
    [tapUtxoEntry(appTapKey), tapKeySigEntry(rawSig(0xa1, 0x01))],
    [tapUtxoEntry(appTapKey), tapKeySigEntry(rawSig(0xa1, 0x02))],
  ]);
  const make = (on) => loadAppFunctions(["hodlRenderPsbt"], {
    stubs: {
      ...(on ? { hodlNoncePreview: true } : {}),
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
      psbtInspectDoc: (raw) => ({ raw }),
      hodlPsbtTaprootVerify: () => ({ complete: true, entries: [] }),
    },
  });
  const GREEN = "No repeated ECDSA nonce r values were found for the same public key in this PSBT.";
  const off = await make(false);
  const offHtml = off.hodlRenderPsbt(fixture(), undefined, undefined, "nonce");
  assert.ok(offHtml.includes(GREEN), "with the flag off rock's green ECDSA line stays beside the Taproot finding");
  assert.ok(offHtml.includes("Reused Schnorr nonce detected for the same key."), "with the flag off rock's Taproot reuse warning is shown");
  const on = await make(true);
  const onHtml = on.hodlRenderPsbt(fixture(), undefined, undefined, "nonce");
  assert.ok(!onHtml.includes(GREEN), "with the flag on the green line stays suppressed beside the Taproot finding");
  assert.match(onHtml, /data-nonce-finding=["']taproot-same["']/, "with the flag on the preview Taproot finding is shown");
});

test("(i) the release build keeps rock's green ECDSA line beside a Taproot reuse finding in a raw transaction", async () => {
  const ecdsaScriptSig = (r, s) => {
    const der = Uint8Array.of(...derEncode(rawSig(r, s)), 0x01);
    return Uint8Array.of(der.length, ...der, 33, ...pubkey);
  };
  const tx = {
    version: 2, locktime: 0, segwit: true,
    inputs: [
      { txid: fill(0x11), vout: 0, sequence: 0xffffffff, scriptSig: ecdsaScriptSig(0x51, 0x12), witness: [] },
      { txid: fill(0x12), vout: 1, sequence: 0xffffffff, scriptSig: ecdsaScriptSig(0x52, 0x13), witness: [] },
      { txid: fill(0x22), vout: 2, sequence: 0xffffffff, scriptSig: new Uint8Array(), witness: [rawSig(0xa1, 0x01), pkLeaf, controlBlock] },
      { txid: fill(0x23), vout: 3, sequence: 0xffffffff, scriptSig: new Uint8Array(), witness: [rawSig(0xa1, 0x02), pkLeaf, controlBlock] },
    ],
    outputs: [{ amount: 1000n, script: Uint8Array.of(0x51) }],
  };
  const GREEN = "No repeated ECDSA nonce r values were found for the same public key in this transaction.";
  const off = await loadRenderers(false);
  const offHtml = off.hodlRenderRawTx(tx, undefined, undefined, "nonce");
  assert.ok(offHtml.includes(GREEN), "with the flag off rock's green ECDSA line stays beside the Taproot finding");
  assert.ok(offHtml.includes("Reused Schnorr nonce detected for the same key."), "with the flag off rock's Taproot reuse warning is shown");
  const on = await loadRenderers(true);
  const onHtml = on.hodlRenderRawTx(tx, undefined, undefined, "nonce");
  assert.ok(!onHtml.includes(GREEN), "with the flag on the green line stays suppressed beside the Taproot finding");
  assert.match(onHtml, /data-nonce-finding=["']taproot-same["']/, "with the flag on the preview Taproot finding is shown");
});

test("(j) the release build still policy-checks a final witness whose sighash byte differs from the field's", async () => {
  // #1479 (Gemini): a PSBT field can carry the same r and s as the final
  // witness behind a harmless sighash byte while the broadcast witness
  // hides a SIGHASH_NONE suffix. BIP341 commits to the sighash type, so
  // equal r and s with a different byte is a different signature, and rock
  // compares the bytes in every build: the witness keeps its own policy
  // check. Round 20 gated the comparison, so the release build folded the
  // witness into the field and the SIGHASH_NONE byte escaped the policy
  // check entirely.
  const ALL = 0x01;
  const NONE = 0x02;
  const shared = rawSig(0xa1, 0x71);
  // BIP-174 PSBT_IN_FINAL_SCRIPTWITNESS: varint item count, then per item
  // a varint length and the bytes. One 65-byte key-path signature whose
  // suffix byte may differ from the matching field's.
  const finalWitness = (suffix) => ({
    type: 8,
    keydata: new Uint8Array(),
    val: Uint8Array.of(0x01, shared.length + 1, ...shared, suffix),
  });
  const fixture = (fieldSuffix, witnessSuffix) => appTapPsbt([[
    tapUtxoEntry(appTapKey),
    tapKeySigEntry(Uint8Array.of(...shared, fieldSuffix)),
    finalWitness(witnessSuffix),
  ]]);
  const make = (on) => loadAppFunctions(["hodlRenderPsbt"], {
    stubs: {
      ...(on ? { hodlNoncePreview: true } : {}),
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
      psbtInspectDoc: (raw) => ({ raw }),
      hodlPsbtTaprootVerify: () => ({ complete: true, entries: [] }),
    },
  });
  const render = async (on, fieldSuffix, witnessSuffix) => {
    const app = await make(on);
    return ["nonce", "all"].map((view) => app.hodlRenderPsbt(fixture(fieldSuffix, witnessSuffix), undefined, undefined, view)).join("");
  };
  assert.doesNotMatch(await render(false, ALL, ALL), /SIGHASH_NONE/, "a witness whose sighash byte matches the field's stays a duplicate of it: the restored check must not over-fire");
  assert.match(await render(true, ALL, NONE), /SIGHASH_NONE/, "with the flag on the witness's own sighash byte is policy-checked (keeps the fixture honest)");
  assert.match(await render(false, ALL, NONE), /SIGHASH_NONE/, "with the flag off the final witness's SIGHASH_NONE byte must still be policy-checked, not folded into the field's harmless byte");
});

test("(l) failed ECDSA verification withholds the in-PSBT green line in release and preview", async () => {
  const ecdsaSig = (r, s) => ({ type: 2, keydata: pubkey, val: Uint8Array.of(...derEncode(rawSig(r, s)), 0x01) });
  const p2wpkhUtxo = () => witnessUtxoEntry(Uint8Array.of(0x00, 0x14, ...hash160(pubkey)));
  const fixture = (checked) => appTapPsbt([
    [...(checked ? [p2wpkhUtxo()] : []), ecdsaSig(0x51, 0x12)],
    [...(checked ? [p2wpkhUtxo()] : []), ecdsaSig(0x52, 0x13)],
  ]);
  const make = (on) => loadAppFunctions(["hodlRenderPsbt"], {
    stubs: {
      ...(on ? { hodlNoncePreview: true } : {}),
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
      psbtInspectDoc: (raw) => ({ raw }),
      hodlPsbtTaprootVerify: () => ({ complete: true, entries: [] }),
    },
  });
  const render = async (on, checked) => {
    const app = await make(on);
    const values = [];
    const html = app.hodlRenderPsbt(fixture(checked), undefined, undefined, "nonce", { collect: (value) => values.push(value) });
    assert.equal(values.length, 1, "the PSBT nonce result is collected once");
    return { html, result: values[0] };
  };
  const GREEN = "No repeated ECDSA nonce r values were found for the same public key in this PSBT.";
  for (const on of [false, true]) {
    const { html, result } = await render(on, true);
    const build = on ? "preview" : "release";
    assert.deepEqual(result.rValues.map((value) => value.valid), [false, false], "both checked random signatures fail verification");
    assert.ok(!html.includes(GREEN), `the ${build} build shows no green line beside failed ECDSA verification`);
    assert.match(html, /does not verify against the reconstructed input digest/, `the ${build} build shows the verification failure`);
    // A failed signature is a finding: verdict "invalid" and a problem row
    // naming it, in both builds (panel 12-17, 5/5).
    assert.equal(result.verdict, "invalid", `the ${build} nonce verdict names the failed signature`);
    assert.equal(result.coverageIncomplete, true, `the ${build} build records the coverage as incomplete`);
  }
  // One failed signature is a problem, not "nothing to compare": the summary
  // row keeps counting it (DeepSeek V4.1 Flash, #1750).
  const single = () => appTapPsbt([[p2wpkhUtxo(), ecdsaSig(0x51, 0x12)]]);
  for (const on of [false, true]) {
    const app = await make(on);
    const failed = app.hodlRenderPsbt(single());
    assert.match(failed, /data-psbt-check-state=["']problem["']/, "one failed signature makes the nonce row a problem");
    assert.match(failed, /An ECDSA signature does not verify against the reconstructed input digest\. Open the Nonce Inspector to see which one\./, "the summary row names the failed ECDSA signature");
    assert.doesNotMatch(failed, /data-incomplete-reason=["']nothing-to-compare["']/, "one failed signature still counts");
  }
  const control = await render(false, false);
  assert.deepEqual(control.result.rValues.map((value) => value.valid), [null, null], "without witness UTXOs the signatures remain unchecked");
  assert.ok(control.html.includes(GREEN), "unchecked signatures keep the release green line");
});

test("(l2) when an ECDSA and a Taproot signature both fail, the nonce row names both", async () => {
  const make = (on) => loadAppFunctions(["hodlPsbtNonceCheck"], { stubs: on ? { hodlNoncePreview: true } : {} });
  for (const on of [false, true]) {
    const app = await make(on);
    const both = app.hodlPsbtNonceCheck([], [], true, [], 2, 1, "", "", [], 1, true);
    assert.equal(both.state, "problem");
    assert.match(both.detail, /An ECDSA signature does not verify/, "the ECDSA failure is named");
    assert.match(both.detail, /A Taproot signature does not verify/, "the Taproot failure is named too");
    const ecdsaOnly = app.hodlPsbtNonceCheck([], [], true, [], 2, 0, "", "", [], 0, true);
    assert.equal(ecdsaOnly.state, "problem");
    assert.doesNotMatch(ecdsaOnly.detail, /Taproot/, "no Taproot text without a Taproot failure");
    assert.doesNotMatch(ecdsaOnly.detail, /possible repeated/, "no possible-reuse text without one");
    // A possible reuse beside a failed signature stays named (GLM 5.3, #1756).
    const withPossible = app.hodlPsbtNonceCheck([], [{}], true, [], 2, 0, "", "", [], 0, true);
    assert.equal(withPossible.state, "problem");
    assert.match(withPossible.detail, /possible repeated ECDSA nonce/, "the possible reuse is still named");
    assert.match(withPossible.detail, /An ECDSA signature does not verify/, "and so is the failed signature");
  }
});

test("(k) the release build loads no version 2 nonce history file", () => {
  // Round 22: rock's reader accepted only version 1, so with the preview
  // flag off a version 2 (bip340) file must be refused, not loaded and
  // then reported as a clean ECDSA history over records that were never
  // compared. Both load calls in the upload handler gate version 2 on the
  // preview flag, and no call anywhere in app.js reads a history without
  // the gate. The handler is an anonymous event listener the app-slice
  // harness cannot load, so this pins the source, as the GLM test in
  // nonce-history.test.mjs does for the same handler.
  const app = readFileSync(new URL("../src/js/app.js", import.meta.url), "utf8");
  const start = app.indexOf('historyFile.addEventListener("change"');
  assert.ok(start >= 0, "the nonce history upload handler is present");
  const handler = app.slice(start, app.indexOf('document.getElementById("psbt-nonce-history-download")', start));
  assert.match(handler, /decryptNonceHistory\(text, passphrase, \{ allowV2: hodlNoncePreview \}\)/, "the encrypted load gates version 2 on the preview flag");
  assert.match(handler, /parseNonceHistory\(text, \{ allowV2: hodlNoncePreview \}\)/, "the plain load gates version 2 on the preview flag");
  const ungated = [...app.matchAll(/(?:parseNonceHistory|decryptNonceHistory)\(([^()]*)\)/g)].filter((call) => !call[1].includes("allowV2"));
  assert.deepEqual(ungated.map((call) => call[0]), [], "every nonce history load in app.js passes the allowV2 gate");
});

const nonStrictDerEncode = (compact) => {
  const strict = derEncode(compact);
  // These fixtures have a 32-byte r below 0x80, so the added zero is
  // unnecessary padding: BIP66 rejects it, but the loose reader keeps r.
  return Uint8Array.of(0x30, strict[1] + 1, 0x02, 0x21, 0x00, ...strict.slice(4));
};
const nonStrictDerPsbt = (nonStrict) => {
  const ecdsaSig = (r, s, padR = false) => {
    const der = padR ? nonStrictDerEncode(rawSig(r, s)) : derEncode(rawSig(r, s));
    return { type: 2, keydata: pubkey, val: Uint8Array.of(...der, 0x01) };
  };
  return appTapPsbt([
    [ecdsaSig(0x51, 0x12)],
    [ecdsaSig(0x52, 0x13, nonStrict)],
  ]);
};

test("(m) non-strict DER withholds the ECDSA all-clear in release and preview", async () => {
  const make = (on) => loadAppFunctions(["hodlRenderPsbt"], {
    stubs: {
      ...(on ? { hodlNoncePreview: true } : {}),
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
      psbtInspectDoc: (raw) => ({ raw }),
      hodlPsbtTaprootVerify: () => ({ complete: true, entries: [] }),
    },
  });
  const render = async (on, nonStrict) => {
    const app = await make(on);
    const values = [];
    const html = app.hodlRenderPsbt(nonStrictDerPsbt(nonStrict), undefined, undefined, "all", { collect: (value) => values.push(value) });
    return { html, result: values[0] };
  };
  const GREEN = "No repeated ECDSA nonce r values were found for the same public key in this PSBT.";
  for (const on of [false, true]) {
    const { html, result } = await render(on, true);
    const build = on ? "preview" : "release";
    assert.match(html, /Signature is not strict DER/, `the ${build} fixture takes the loose-r branch`);
    assert.ok(!html.includes(GREEN), `the ${build} build shows no green line beside a non-strict signature`);
    // The fixture has no keys or witness UTXOs, so the verdict, the summary
    // row and the recorded coverage read incomplete with or without this
    // change: here the green line is what discriminates (checked against the
    // all-strict control below). The history all-clear is discriminated in
    // test/nonce-history-taproot-ui.test.mjs. GLM 5.3, DeepSeek Flash on #1766.
    assert.equal(result.verdict, "incomplete", `the ${build} nonce verdict is incomplete`);
    assert.equal(result.incomplete, true, `the ${build} inspection is collected as incomplete`);
    assert.equal(result.coverageIncomplete, true, `the ${build} coverage is recorded as incomplete`);
  }
  // (m-control): without witness UTXOs both strict signatures remain
  // unchecked, exactly as in test (l)'s control, and keep today's green line.
  for (const on of [false, true]) {
    const control = await render(on, false);
    const build = on ? "preview" : "release";
    assert.deepEqual(control.result.rValues.map((value) => value.valid), [null, null], `the ${build} control signatures remain unchecked`);
    assert.ok(control.html.includes(GREEN), `the ${build} all-strict control keeps the green line`);
  }
});

// (n) The raw-transaction report must name every extracted ECDSA signature
// whose appended sighash byte is not SIGHASH_ALL: with NONE, SINGLE or
// ANYONECANPAY the signature commits to less than the report shows, and the
// PSBT path already warns through hodlSighashProblems. The flag bytes are
// the consensus literals (Bitcoin Core script/interpreter.h: 0x01 ALL,
// 0x02 NONE, 0x03 SINGLE, 0x80 ANYONECANPAY), so the expected rows are
// independent of the code under test.
const sigScriptSig = (sig) => Uint8Array.of(sig.length, ...sig, 33, ...pubkey);
// A one-input legacy transaction whose scriptSig is `<DER + flag byte>
// <pubkey>`; a null flag leaves the DER bare (no appended byte).
const sighashFlagTx = (flag) => {
  const der = derEncode(rawSig(0x31, 0x22));
  const sig = flag === null ? der : Uint8Array.of(...der, flag);
  return {
    version: 2, locktime: 0, segwit: false,
    inputs: [{ txid: fill(0x11), vout: 0, sequence: 0xffffffff, scriptSig: sigScriptSig(sig), witness: [] }],
    outputs: [{ amount: 1000n, script: Uint8Array.of(0x51) }],
  };
};
const sighashInputRows = (html) => html.match(/data-sighash-input=["']\d+["']/g) || [];

test("(n) the raw-transaction report names every signature whose sighash flag is not ALL", async () => {
  const off = await loadRenderers(false);
  const render = (tx, view = "inspect") => off.hodlRenderRawTx(tx, undefined, undefined, view);

  // 1. SIGHASH_ALL (0x01) commits to everything shown: no row at all.
  const all = render(sighashFlagTx(0x01));
  assert.equal(sighashInputRows(all).length, 0, "a SIGHASH_ALL signature earns no policy row");

  // 2. SIGHASH_NONE (0x02): exactly one row, naming input 0 and the 0x2 policy.
  const none = render(sighashFlagTx(0x02));
  assert.equal(sighashInputRows(none).length, 1, "a SIGHASH_NONE signature earns exactly one policy row");
  assert.match(none, /data-sighash-input=["']0["']/, "the row names input 0");
  assert.ok(none.includes("0x2"), "the row names the 0x2 policy");

  // 3. SIGHASH_SINGLE | ANYONECANPAY (0x83): one row, input 0, 0x83.
  const singleAnyone = render(sighashFlagTx(0x83));
  assert.equal(sighashInputRows(singleAnyone).length, 1, "a 0x83 signature earns exactly one policy row");
  assert.match(singleAnyone, /data-sighash-input=["']0["']/, "the row names input 0");
  assert.ok(singleAnyone.includes("0x83"), "the row names the 0x83 policy");

  // 4. SIGHASH_ALL | ANYONECANPAY (0x81) is not exact ALL either.
  const allAnyone = render(sighashFlagTx(0x81));
  assert.equal(sighashInputRows(allAnyone).length, 1, "a 0x81 signature earns exactly one policy row");
  assert.match(allAnyone, /data-sighash-input=["']0["']/, "the row names input 0");
  assert.ok(allAnyone.includes("0x81"), "the row names the 0x81 policy");

  // 5. The byte is read from the witness too: input 0 signs ALL in its
  // scriptSig, input 1 signs SIGHASH_SINGLE (0x03) in its witness.
  const witnessSig = Uint8Array.of(...derEncode(rawSig(0x33, 0x24)), 0x03);
  const twoInputs = {
    version: 2, locktime: 0, segwit: true,
    inputs: [
      { txid: fill(0x11), vout: 0, sequence: 0xffffffff, scriptSig: sigScriptSig(Uint8Array.of(...derEncode(rawSig(0x31, 0x22)), 0x01)), witness: [] },
      { txid: fill(0x12), vout: 1, sequence: 0xffffffff, scriptSig: new Uint8Array(), witness: [witnessSig, pubkey] },
    ],
    outputs: [{ amount: 1000n, script: Uint8Array.of(0x51) }],
  };
  const witnessHtml = render(twoInputs);
  assert.equal(sighashInputRows(witnessHtml).length, 1, "only the non-ALL input earns a row");
  assert.match(witnessHtml, /data-sighash-input=["']1["']/, "the row names input 1, read from the witness");

  // 6. Two signatures in one input behind the same flag collapse to one row.
  const dupe = Uint8Array.of(...derEncode(rawSig(0x35, 0x26)), 0x02);
  const dupeTx = {
    version: 2, locktime: 0, segwit: false,
    inputs: [{ txid: fill(0x11), vout: 0, sequence: 0xffffffff, scriptSig: Uint8Array.of(dupe.length, ...dupe, dupe.length, ...dupe, 33, ...pubkey), witness: [] }],
    outputs: [{ amount: 1000n, script: Uint8Array.of(0x51) }],
  };
  assert.equal(sighashInputRows(render(dupeTx)).length, 1, "two signatures with the same (input, flag) pair earn one row");

  // 7. A bare DER signature has no appended byte: the policy is unknown, and
  // an unknown byte adds nothing (it is not assumed to be ALL).
  assert.equal(sighashInputRows(render(sighashFlagTx(null))).length, 0, "a signature with no sighash byte earns no row");

  // 8. The "nonce" view shows nonce rows only, never the policy rows.
  assert.equal(sighashInputRows(render(sighashFlagTx(0x02), "nonce")).length, 0, "the nonce view carries no policy rows");
});

// (o) Round 2: the raw-transaction sighash rows must stay linear in the
// number of signatures (a Set, never a nested scan over the rows) and must
// cover Taproot signatures. A script-path spend's keys are named in its
// leaf, so those rows are certain and merge with the ECDSA rows; a one-item
// 64/65-byte witness is probably a key-path signature but could be a P2WSH
// witness script (a raw transaction carries no previous outputs), so its
// row is marked maybe. The flag bytes are the consensus literals (Bitcoin
// Core script/interpreter.h: 0x01 ALL, 0x02 NONE, 0x03 SINGLE, 0x80
// ANYONECANPAY; BIP341 for the 64-byte DEFAULT form), so the expected rows
// are independent of the code under test.
const schnorrSig = (flag) => {
  const sig64 = rawSig(0xaa, 0xbb);
  return flag === null ? sig64 : Uint8Array.of(...sig64, flag);
};
const ecdsaSigWithFlag = (flag, compact = rawSig(0x31, 0x22)) => Uint8Array.of(...derEncode(compact), flag);
const sighashRowAt = (html, n) => html.search(new RegExp("data-sighash-input=[\"']" + n + "[\"']"));

test("(o) the raw-transaction sighash rows are linear and cover Taproot signatures", async () => {
  const off = await loadRenderers(false);
  const render = (tx, view = "inspect") => off.hodlRenderRawTx(tx, undefined, undefined, view);

  // 9. Two inputs, each with one ECDSA signature flagged 0x02: one row per
  // input (distinct by input, not collapsed into one).
  const twoFlaggedInputs = {
    version: 2, locktime: 0, segwit: false,
    inputs: [0, 1].map((vout) => ({ txid: fill(0x11 + vout), vout, sequence: 0xffffffff, scriptSig: sigScriptSig(ecdsaSigWithFlag(0x02)), witness: [] })),
    outputs: [{ amount: 1000n, script: Uint8Array.of(0x51) }],
  };
  const nine = render(twoFlaggedInputs);
  assert.equal(sighashInputRows(nine).length, 2, "two flagged inputs earn two rows");
  assert.match(nine, /data-sighash-input=["']0["']/, "input 0 is named");
  assert.match(nine, /data-sighash-input=["']1["']/, "input 1 is named");

  // 10. One input with two ECDSA signatures flagged 0x02 and 0x83: two
  // rows, both for input 0 (distinct by byte on one input).
  const sigNone = ecdsaSigWithFlag(0x02), sigSingleAnyone = ecdsaSigWithFlag(0x83);
  const twoBytesOneInput = {
    version: 2, locktime: 0, segwit: false,
    inputs: [{ txid: fill(0x11), vout: 0, sequence: 0xffffffff, scriptSig: Uint8Array.of(sigNone.length, ...sigNone, sigSingleAnyone.length, ...sigSingleAnyone, 33, ...pubkey), witness: [] }],
    outputs: [{ amount: 1000n, script: Uint8Array.of(0x51) }],
  };
  const ten = render(twoBytesOneInput);
  const tenRows = sighashInputRows(ten);
  assert.equal(tenRows.length, 2, "two distinct bytes on one input earn two rows");
  assert.ok(tenRows.every((row) => /["']0["']$/.test(row)), "both rows name input 0");
  assert.ok(ten.includes("0x2"), "the 0x2 policy is named");
  assert.ok(ten.includes("0x83"), "the 0x83 policy is named");

  // 11. Script path, witness [sig, pk() leaf, control block]: the 65-byte
  // signature flagged 0x83 earns one certain row; the 64-byte form
  // (SIGHASH_DEFAULT) and the 0x01 byte earn none.
  const scriptPathTx = (sig) => rawTx([[sig, pkLeaf, controlBlock]]);
  const eleven = render(scriptPathTx(schnorrSig(0x83)));
  assert.equal(sighashInputRows(eleven).length, 1, "a script-path 0x83 signature earns exactly one row");
  assert.match(eleven, /data-sighash-input=["']0["']/, "the row names input 0");
  assert.doesNotMatch(eleven, /data-sighash-maybe/, "a script-path row is certain, never maybe");
  assert.ok(eleven.includes("0x83"), "the 0x83 policy is named");
  assert.equal(sighashInputRows(render(scriptPathTx(schnorrSig(null)))).length, 0, "a 64-byte script-path signature (SIGHASH_DEFAULT) earns no row");
  assert.equal(sighashInputRows(render(scriptPathTx(schnorrSig(0x01)))).length, 0, "a script-path SIGHASH_ALL signature earns no row");

  // 12. Key shape, witness [sig] and an empty scriptSig: the 65-byte
  // signature flagged 0x02 earns exactly one maybe row; the 64-byte form,
  // the 0x01 byte and the undefined 0x04 byte earn none; an annex as a
  // second item does not hide the signature.
  const keyShapeTx = (witness) => rawTx([witness]);
  const twelve = render(keyShapeTx([schnorrSig(0x02)]));
  assert.equal(sighashInputRows(twelve).length, 1, "a key-shape 0x02 signature earns exactly one row");
  assert.match(twelve, /data-sighash-input=["']0["']/, "the row names input 0");
  assert.match(twelve, /data-sighash-maybe/, "a one-item witness is only maybe a key-path signature");
  assert.ok(twelve.includes("0x2"), "the 0x2 policy is named");
  assert.equal(sighashInputRows(render(keyShapeTx([schnorrSig(null)]))).length, 0, "a 64-byte key-shape signature earns no row");
  assert.equal(sighashInputRows(render(keyShapeTx([schnorrSig(0x01)]))).length, 0, "a key-shape SIGHASH_ALL signature earns no row");
  assert.equal(sighashInputRows(render(keyShapeTx([schnorrSig(0x04)]))).length, 0, "an undefined sighash byte is refused, not flagged");
  assert.equal(sighashInputRows(render(keyShapeTx([schnorrSig(0x02), Uint8Array.of(0x50, 0x00)]))).length, 1, "an annex does not hide the signature");

  // 13. Mixed order: input 0 key-shape 0x02, input 1 ECDSA ALL (no row),
  // input 2 ECDSA SINGLE: two rows, input 0's row before input 2's.
  const mixedTx = {
    version: 2, locktime: 0, segwit: true,
    inputs: [
      { txid: fill(0x11), vout: 0, sequence: 0xffffffff, scriptSig: new Uint8Array(), witness: [schnorrSig(0x02)] },
      { txid: fill(0x12), vout: 1, sequence: 0xffffffff, scriptSig: sigScriptSig(ecdsaSigWithFlag(0x01)), witness: [] },
      { txid: fill(0x13), vout: 2, sequence: 0xffffffff, scriptSig: sigScriptSig(ecdsaSigWithFlag(0x03)), witness: [] },
    ],
    outputs: [{ amount: 1000n, script: Uint8Array.of(0x51) }],
  };
  const thirteen = render(mixedTx);
  assert.equal(sighashInputRows(thirteen).length, 2, "only inputs 0 and 2 earn rows");
  assert.ok(sighashRowAt(thirteen, 0) >= 0 && sighashRowAt(thirteen, 0) < sighashRowAt(thirteen, 2), "the input 0 row comes before the input 2 row");

  // 14. Size: 3,000 inputs, each one ECDSA signature flagged 0x02 with a
  // distinct r (a shared r would hit the nonce comparison limit, which is
  // not what this case measures). The cap is read from the report's own
  // elision note, never hard-coded; no timing assertion.
  const bigSig = (i) => {
    const r = fill(0x31);
    r[30] = (i >> 8) & 0xff;
    r[31] = i & 0xff;
    return ecdsaSigWithFlag(0x02, Uint8Array.of(...r, ...fill(0x22)));
  };
  const bigTx = {
    version: 2, locktime: 0, segwit: false,
    inputs: Array.from({ length: 3000 }, (_, vout) => ({ txid: fill(0x11), vout, sequence: 0xffffffff, scriptSig: sigScriptSig(bigSig(vout)), witness: [] })),
    outputs: [{ amount: 1000n, script: Uint8Array.of(0x51) }],
  };
  const fourteen = render(bigTx);
  const fourteenRows = sighashInputRows(fourteen);
  assert.ok(fourteenRows.length >= 1, "at least one row survives the cap");
  assert.ok(fourteenRows.length <= 3000, "no more rows than inputs");
  const elided = fourteen.match(/and (\d+) more warnings/);
  if (elided) assert.equal(fourteenRows.length + Number(elided[1]), 3000, "the rendered rows plus the elided count account for every input");
  else assert.equal(fourteenRows.length, 3000, "without an elision note every input's row is present");

  // 15. hodlSighashProblems is unchanged by the helper move: with a null
  // declared policy each byte earns exactly one sentence, and the sentence
  // contains the label hodlSighashLabel returns.
  for (const byte of [0x02, 0x03, 0x81, 0x82, 0x83, 0x04]) {
    const problems = off.hodlSighashProblems(null, byte);
    assert.equal(problems.length, 1, "one sentence for 0x" + byte.toString(16));
    assert.ok(problems[0].includes(off.hodlSighashLabel(byte)), "the sentence names the label for 0x" + byte.toString(16));
  }
});

// (p) Round 3: a script-path spend whose leaf hodlTapScriptPathSigs cannot
// attribute — anything but pk()/multi_a, or a multi_a whose witness item
// count does not fit — still gets one hedged row per distinct non-default
// policy byte on a 65-byte witness item below the leaf. The row is hedged
// (data-sighash-maybe='script') because a raw transaction has no previous
// outputs, so a 65-byte item under an unknown leaf need not be a signature;
// only the defined non-default bytes are reported. Those bytes are the
// consensus literals (Bitcoin Core script/interpreter.h: 0x02 NONE, 0x03
// SINGLE, 0x80 ANYONECANPAY; BIP341 for the Taproot forms), so the expected
// rows are independent of the code under test.
const timelockLeaf = Uint8Array.of(0xb1, 0x75, 0x20, ...fill(0x44), 0xac);
const scriptMaybeRows = (html) => html.match(/data-sighash-maybe=["']script["']/g) || [];

test("(p) the raw-transaction sighash rows cover unattributable Taproot script-path spends", async () => {
  const off = await loadRenderers(false);
  const render = (tx, view = "inspect") => off.hodlRenderRawTx(tx, undefined, undefined, view);
  const timelockTx = (witness) => rawTx([witness]);

  // 16. Timelock leaf, witness [sig(0x82), leaf, control block]: exactly one
  // row for the input, hedged as a script-path possibility.
  const sixteen = render(timelockTx([schnorrSig(0x82), timelockLeaf, controlBlock]));
  assert.equal(sighashInputRows(sixteen).length, 1, "a 65-byte item ending 0x82 under an unattributable leaf earns exactly one row");
  assert.match(sixteen, /data-sighash-maybe=["']script["']/, "the row is hedged as a script-path possibility");
  assert.match(sixteen, /data-sighash-input=["']0["']/, "the row names input 0");

  // 17. A 64-byte signature (SIGHASH_DEFAULT), the 0x01 byte and a 65-byte
  // item ending 0x00 earn no row: DEFAULT and ALL commit to everything
  // shown, and an appended 0x00 is not a defined Taproot suffix.
  assert.equal(sighashInputRows(render(timelockTx([schnorrSig(null), timelockLeaf, controlBlock]))).length, 0, "a 64-byte item earns no row");
  assert.equal(sighashInputRows(render(timelockTx([schnorrSig(0x01), timelockLeaf, controlBlock]))).length, 0, "a SIGHASH_ALL byte earns no row");
  assert.equal(sighashInputRows(render(timelockTx([schnorrSig(0x00), timelockLeaf, controlBlock]))).length, 0, "a 65-byte item ending 0x00 earns no row");

  // 18. Items ending 0x82, 0x83 and 0x82 again: exactly two rows, one per
  // distinct byte.
  const eighteen = render(timelockTx([schnorrSig(0x82), schnorrSig(0x83), schnorrSig(0x82), timelockLeaf, controlBlock]));
  assert.equal(sighashInputRows(eighteen).length, 2, "two distinct bytes earn two rows; the duplicate collapses");
  assert.ok(eighteen.includes("0x82"), "the 0x82 policy is named");
  assert.ok(eighteen.includes("0x83"), "the 0x83 policy is named");

  // 19. A 65-byte item ending 0x04 (an undefined policy) earns no row:
  // under an unknown leaf the item need not be a signature, so only the
  // defined non-default policies are reported.
  assert.equal(sighashInputRows(render(timelockTx([schnorrSig(0x04), timelockLeaf, controlBlock]))).length, 0, "an undefined sighash byte is refused, not flagged");

  // 20. A pk() leaf with the same 0x82 signature is attributable: exactly
  // one certain row, and no hedged row beside it.
  const twenty = render(rawTx([[schnorrSig(0x82), pkLeaf, controlBlock]]));
  assert.equal(sighashInputRows(twenty).length, 1, "an attributable script-path signature earns exactly one row");
  assert.doesNotMatch(twenty, /data-sighash-maybe/, "the certain row carries no maybe attribute and no second hedged row appears");

  // 21. An annex after the control block changes nothing: the annex is
  // dropped before anything else is read, so even a 65-byte annex ending in
  // a flag byte is never scanned as a signature. The fixture's control block
  // cannot be that 65-byte item: a taproot control block is 33 + 32m bytes
  // (BIP341, m <= 128) and this one has m = 0, so it is 33 bytes; a 65-byte
  // control block (m = 1) would still sit last after the annex drop and is
  // excluded by position, never scanned. The annex ends in 0x83, a byte no
  // item below the leaf carries, so a scanned annex would add a second row
  // rather than collapse into the signature's 0x82 row.
  const annex65 = Uint8Array.of(0x50, ...new Uint8Array(63).fill(0x77), 0x83);
  const twentyOne = render(timelockTx([schnorrSig(0x82), timelockLeaf, controlBlock, annex65]));
  assert.equal(sighashInputRows(twentyOne).length, 1, "the annex earns no row of its own");
  assert.equal(scriptMaybeRows(twentyOne).length, 1, "the single row is the hedged script row");
  assert.match(twentyOne, /data-sighash-input=["']0["']/, "the row names input 0");
  // A 65-byte leaf under the same annex: with the annex dropped the leaf is
  // excluded by position, so exactly one hedged row survives, for the
  // signature's 0x82. If the annex drop is removed the leaf sits among the
  // scanned items and its trailing 0x83 earns a second row.
  const leaf65 = Uint8Array.of(0xb1, 0x75, 0x20, ...new Uint8Array(61).fill(0x44), 0x83);
  const twentyOneLeaf = render(timelockTx([schnorrSig(0x82), leaf65, controlBlock, annex65]));
  assert.equal(sighashInputRows(twentyOneLeaf).length, 1, "the 65-byte leaf is excluded by position with the annex dropped");
  assert.equal(scriptMaybeRows(twentyOneLeaf).length, 1, "the single row is the hedged script row");
  assert.ok(twentyOneLeaf.includes("0x82"), "the row names the signature's 0x82 policy");

  // 22. Mixed transaction: input 0 key-shape 0x83 (bare maybe), input 1 the
  // timelock leaf with 0x82 (script maybe), input 2 pk() with 0x81
  // (certain): three rows in input order.
  const twentyTwo = render({
    version: 2, locktime: 0, segwit: true,
    inputs: [
      { txid: fill(0x11), vout: 0, sequence: 0xffffffff, scriptSig: new Uint8Array(), witness: [schnorrSig(0x83)] },
      { txid: fill(0x12), vout: 1, sequence: 0xffffffff, scriptSig: new Uint8Array(), witness: [schnorrSig(0x82), timelockLeaf, controlBlock] },
      { txid: fill(0x13), vout: 2, sequence: 0xffffffff, scriptSig: new Uint8Array(), witness: [schnorrSig(0x81), pkLeaf, controlBlock] },
    ],
    outputs: [{ amount: 1000n, script: Uint8Array.of(0x51) }],
  });
  assert.equal(sighashInputRows(twentyTwo).length, 3, "each input earns exactly one row");
  assert.ok(sighashRowAt(twentyTwo, 0) >= 0 && sighashRowAt(twentyTwo, 0) < sighashRowAt(twentyTwo, 1) && sighashRowAt(twentyTwo, 1) < sighashRowAt(twentyTwo, 2), "the rows render in input order");
  assert.match(twentyTwo, /data-sighash-input=["']0["'] data-sighash-maybe>/, "input 0 keeps the bare key-path maybe attribute");
  assert.match(twentyTwo, /data-sighash-input=["']1["'] data-sighash-maybe=["']script["']/, "input 1 carries the script maybe attribute");
  assert.match(twentyTwo, /data-sighash-input=["']2["']>/, "input 2's certain row carries no maybe attribute");
  assert.equal(scriptMaybeRows(twentyTwo).length, 1, "only the unattributable leaf is hedged as script");

  // 23. Linear work: 50,000 identical 65-byte items below the timelock leaf
  // collapse into one row through the Set, and the render stays fast.
  const bigWitness = [...Array.from({ length: 50000 }, () => schnorrSig(0x82)), timelockLeaf, controlBlock];
  const started = Date.now();
  const twentyThree = render(timelockTx(bigWitness));
  assert.ok(Date.now() - started <= 5000, "50,000 witness items render within 5,000 ms");
  assert.equal(sighashInputRows(twentyThree).length, 1, "50,000 identical items earn exactly one row");
});

// (q) This round: a multisig ECDSA signature has no key push after it, so
// the raw-transaction report read no key for it and dropped it before any r
// comparison — two signatures sharing an r in one transaction were never
// reported, and the release history line could read clean over them. The r
// is readable without the key: such pairs must be reported as "signer
// unknown", and the uninspected coverage must withhold the history
// all-clear in both builds. The fixtures are P2WSH-style multisig witnesses
// [empty, sig, witnessScript]: the item after the signature is the script,
// not a key, so the signature is read without one (each case asserts the
// amber coverage line to prove it).
const multisigScript = Uint8Array.of(0x52, 0x21, ...pubkey, 0x21, ...pubkey, 0x52, 0xae);
const keylessWitness = (r, s) => [new Uint8Array(), Uint8Array.of(...derEncode(rawSig(r, s)), 0x01), multisigScript];
const keylessTx = (witnesses) => ({
  version: 2, locktime: 0, segwit: true,
  inputs: witnesses.map((witness, vout) => ({ txid: fill(0x30 + vout), vout, sequence: 0xffffffff, scriptSig: new Uint8Array(), witness })),
  outputs: [{ amount: 1000n, script: Uint8Array.of(0x51) }],
});
const UNKNOWN = "data-nonce-finding='ecdsa-unknown'";
const AMBER = "Some ECDSA signatures could not be inspected.";
const GREEN_RAW = "No repeated ECDSA nonce r values were found";

test("(q) two keyless signatures in two inputs with the same r are reported, signer unknown", async () => {
  const tx = keylessTx([keylessWitness(0x61, 0x11), keylessWitness(0x61, 0x12)]);
  for (const on of [false, true]) {
    const app = await loadRenderers(on);
    const build = on ? "preview" : "release";
    const html = app.hodlRenderRawTx(tx, undefined, undefined, "nonce");
    assert.ok(html.includes(UNKNOWN), `the ${build} build reports the shared r with the signer unknown`);
    assert.ok(html.includes("inputs 0 and 1"), `the ${build} finding names both inputs`);
    assert.ok(html.includes(AMBER), `the ${build} fixture really was read without keys`);
    assert.ok(!html.includes(GREEN_RAW), `the ${build} build shows no green line beside the finding`);
    assert.equal(recorded.at(-1).verdict, "possible", `the ${build} recorded verdict is possible`);
  }
});

test("(q) one keyed and one keyless signature with the same r are reported", async () => {
  const tx = {
    version: 2, locktime: 0, segwit: true,
    inputs: [
      { txid: fill(0x31), vout: 0, sequence: 0xffffffff, scriptSig: sigScriptSig(Uint8Array.of(...derEncode(rawSig(0x62, 0x21)), 0x01)), witness: [] },
      { txid: fill(0x32), vout: 1, sequence: 0xffffffff, scriptSig: new Uint8Array(), witness: keylessWitness(0x62, 0x22) },
    ],
    outputs: [{ amount: 1000n, script: Uint8Array.of(0x51) }],
  };
  for (const on of [false, true]) {
    const app = await loadRenderers(on);
    const build = on ? "preview" : "release";
    const html = app.hodlRenderRawTx(tx, undefined, undefined, "nonce");
    assert.ok(html.includes(UNKNOWN), `the ${build} build reports the keyed/keyless pair`);
    assert.ok(html.includes("inputs 0 and 1"), `the ${build} finding names both inputs`);
    assert.equal(recorded.at(-1).verdict, "possible", `the ${build} recorded verdict is possible`);
  }
});

test("(q) keyless signatures with different r earn no finding", async () => {
  const app = await loadRenderers(false);
  const html = app.hodlRenderRawTx(keylessTx([keylessWitness(0x63, 0x31), keylessWitness(0x64, 0x32)]), undefined, undefined, "nonce");
  assert.ok(!html.includes(UNKNOWN), "different r values earn no signer-unknown finding");
  assert.ok(html.includes(AMBER), "the keyless signatures still count as uninspected");
});

test("(q) the same signature twice in one input is not a pair", async () => {
  const sig = Uint8Array.of(...derEncode(rawSig(0x65, 0x41)), 0x01);
  const app = await loadRenderers(false);
  const html = app.hodlRenderRawTx(keylessTx([[new Uint8Array(), sig, sig, multisigScript]]), undefined, undefined, "nonce");
  assert.ok(!html.includes(UNKNOWN), "one signature present twice is not reported");
  assert.ok(html.includes(AMBER), "both copies still count as uninspected");
});

test("(q) hodlKeylessNonceMatches returns only pairs a keyless record sits in, inside the shared budget", async () => {
  const app = await loadAppFunctions(["hodlKeylessNonceMatches"], { stubs: {} });
  const keyed = (input, r, s) => ({ input, r: fill(r), s: fill(s), pubkey });
  const keyless = (input, r, s) => ({ input, r: fill(r), s: fill(s) });
  assert.deepEqual(app.hodlKeylessNonceMatches([keyed(0, 0x71, 0x01), keyed(1, 0x71, 0x02)], []), [], "keyed-with-keyed pairs are not returned");
  assert.equal(app.hodlKeylessNonceMatches([keyed(0, 0x72, 0x01)], [keyless(1, 0x72, 0x02)]).length, 1, "a keyed and a keyless record with the same r pair up");
  assert.deepEqual(app.hodlKeylessNonceMatches([], [keyless(0, 0x73, 0x01), keyless(0, 0x73, 0x01)]), [], "the same signature twice in one input is skipped");
  assert.equal(app.hodlKeylessNonceMatches([], [keyless(0, 0x74, 0x01), keyless(0, 0x74, 0x02)]).length, 1, "the same input and r with a different s is reported");
  assert.equal(app.hodlKeylessNonceMatches([], [{ input: 0, r: fill(0x77), s: null }, keyless(0, 0x77, 0x01)]).length, 1, "a null s is never treated as equal");
  // The budget counts only pairs a keyless record sits in: 300 keyed records
  // sharing one r are 44,850 keyed-keyed pairs, over the limit, yet count as
  // zero here and neither throw nor return.
  const manyKeyed = Array.from({ length: 300 }, (_, input) => keyed(input, 0x75, 0x01));
  assert.deepEqual(app.hodlKeylessNonceMatches(manyKeyed, []), [], "keyed-only groups stay outside the budget and the result");
  // 300 keyless records sharing one r are 44,850 counted pairs: the same
  // refusal as hodlCompareNonces, message included.
  const manyKeyless = Array.from({ length: 300 }, (_, input) => keyless(input, 0x76, 0x01));
  assert.throws(() => app.hodlKeylessNonceMatches([], manyKeyless), /Nonce comparison limit exceeded: too many signatures share the same r value\./, "passing the shared pair budget throws the shared message");
});

test("(q) an uninspected ECDSA signature withholds the release history all-clear", async () => {
  const historyOut = { innerHTML: "" };
  const make = () => loadAppFunctions(["hodlPsbtRecordNonceInspection", "hodlPsbtRenderNonceHistoryComparison", "hodlPsbtNonceHistoryVerdict"], {
    stubs: {
      document: { getElementById: (id) => (id === "psbt-nonce-history-result" ? historyOut : null) },
      hodlPsbtSyncNonceHistoryControls: () => {},
    },
  });
  const keyedRecord = (r, s) => ({ input: 0, r: fill(r), hex: hexOf(fill(r)), pubkey, masterFingerprint: null, sighash: null, valid: null, s: fill(s) });
  const checkedAt = "2026-01-01T00:00:00.000Z";
  const CLEAN = 'data-nonce-history-finding="ecdsa-clean"';

  // One earlier ECDSA history record, recorded the real way; then an
  // inspection that left one ECDSA signature uninspected.
  const app = await make();
  app.hodlPsbtRecordNonceInspection("transaction", [keyedRecord(0x81, 0x01)], fill(0x91), "clean", checkedAt);
  app.hodlPsbtRecordNonceInspection("transaction", [keyedRecord(0x82, 0x02)], fill(0x92), "incomplete", checkedAt, [], 0, false, true);
  app.hodlPsbtRenderNonceHistoryComparison();
  assert.ok(!historyOut.innerHTML.includes(CLEAN), "an uninspected ECDSA signature withholds the history all-clear");
  assert.equal(app.hodlPsbtNonceHistoryVerdict, "incomplete", "the history verdict is incomplete");

  // Control: the same two inspections with every ECDSA signature inspected
  // keep the green line.
  historyOut.innerHTML = "";
  const control = await make();
  control.hodlPsbtRecordNonceInspection("transaction", [keyedRecord(0x81, 0x01)], fill(0x91), "clean", checkedAt);
  control.hodlPsbtRecordNonceInspection("transaction", [keyedRecord(0x82, 0x02)], fill(0x92), "clean", checkedAt, [], 0, false, false);
  control.hodlPsbtRenderNonceHistoryComparison();
  assert.ok(historyOut.innerHTML.includes(CLEAN), "a fully inspected transaction keeps the history all-clear");
  assert.equal(control.hodlPsbtNonceHistoryVerdict, "clean", "the control history verdict is clean");
});

test("(q) hodlRenderRawTx passes the keyless coverage down as ecdsaUninspected", async () => {
  const calls = [];
  const app = await loadAppFunctions(["hodlRenderRawTx", "hodlSighashProblems", "hodlSighashLabel"], {
    stubs: {
      document: { getElementById: () => null },
      hodlSessionOwnership: () => new Map(),
      hodlRenderOutputHtml: () => "",
      hodlOwnershipWarning: () => "",
      hodlPublicInlineHtml: (text) => text,
      hodlPsbtReferenceVerdict: () => ({ state: "incomplete" }),
      hodlPrivForPub: () => null,
      hodlPrivFromPath: () => null,
      hodlPsbtMasterFingerprint: () => null,
      hodlPsbtRecordNonceInspection: (...args) => calls.push(args),
    },
  });
  const mixed = {
    version: 2, locktime: 0, segwit: true,
    inputs: [
      { txid: fill(0x33), vout: 0, sequence: 0xffffffff, scriptSig: sigScriptSig(Uint8Array.of(...derEncode(rawSig(0x83, 0x51)), 0x01)), witness: [] },
      { txid: fill(0x34), vout: 1, sequence: 0xffffffff, scriptSig: new Uint8Array(), witness: keylessWitness(0x84, 0x52) },
    ],
    outputs: [{ amount: 1000n, script: Uint8Array.of(0x51) }],
  };
  app.hodlRenderRawTx(mixed, undefined, undefined, "nonce");
  assert.equal(calls.at(-1)[8], true, "a transaction with a keyless signature records ecdsaUninspected true");
  const keyedOnly = {
    version: 2, locktime: 0, segwit: true,
    inputs: [
      { txid: fill(0x35), vout: 0, sequence: 0xffffffff, scriptSig: sigScriptSig(Uint8Array.of(...derEncode(rawSig(0x85, 0x53)), 0x01)), witness: [] },
      { txid: fill(0x36), vout: 1, sequence: 0xffffffff, scriptSig: sigScriptSig(Uint8Array.of(...derEncode(rawSig(0x86, 0x54)), 0x01)), witness: [] },
    ],
    outputs: [{ amount: 1000n, script: Uint8Array.of(0x51) }],
  };
  app.hodlRenderRawTx(keyedOnly, undefined, undefined, "nonce");
  assert.equal(calls.at(-1)[8], false, "a fully keyed transaction records ecdsaUninspected false");
});
