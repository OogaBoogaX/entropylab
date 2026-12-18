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
  return loadAppFunctions(["hodlRenderPsbt", "hodlRenderRawTx"], {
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
