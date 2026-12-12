// The Key Station's extended-key scan (#1672): a Scan QR panel inside the seed
// form, next to the text field that already takes a pasted extended key. It is
// preview-only, and it loads a scanned key only through the field's own
// extended-key parser, so it never takes what the typed field would refuse.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { base58check } from "@scure/base";
import { loadAppFunctions } from "./app-slice-harness.mjs";

const app = readFileSync(new URL("../src/js/app.js", import.meta.url), "utf8");

const functionBody = (name) => {
  const start = app.indexOf(`function ${name}(`);
  assert.ok(start >= 0, `${name} is missing`);
  const open = app.indexOf("{", start);
  let depth = 0;
  for (let i = open; i < app.length; i += 1) {
    if (app[i] === "{") depth += 1;
    else if (app[i] === "}") {
      depth -= 1;
      if (depth === 0) return app.slice(start, i + 1);
    }
  }
  throw new Error(`${name} has no end`);
};

// BIP-32 test vector 1, master xprv/xpub. The other fixtures re-wrap its
// payload with @scure/base's base58check (an independent encoder) under
// version bytes SLIP-132 publishes.
const TV1_XPRV = "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi";
const TV1_XPUB = "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8";
const b58c = base58check((bytes) => new Uint8Array(createHash("sha256").update(bytes).digest()));
const reversion = (text, version) => {
  const body = Uint8Array.from(b58c.decode(text));
  new DataView(body.buffer).setUint32(0, version, false);
  return b58c.encode(body);
};
// A private key of zero is outside BIP-32's range [1, n-1]: the key is
// well-formed base58check under the xprv version, but no wallet can use it.
const zeroKey = () => {
  const body = Uint8Array.from(b58c.decode(TV1_XPRV));
  body.fill(0, 46, 78);
  return b58c.encode(body);
};
const bytesOf = (text) => Uint8Array.from(text, (character) => character.charCodeAt(0));

const loadXkeyScan = async ({ mode = "seed", method = "words", field = true, stubs = {} } = {}) => {
  const input = { value: "", events: [], dispatchEvent(event) { this.events.push(event); return true; } };
  const calls = { invalidated: 0, previews: [] };
  const mod = await loadAppFunctions(["hodlXkeyScanLoad", "hodlXkeyScanReplaces", "hodlXkeyScanBeforeOpen"], {
    stubs: {
      hodlXkeyScanAllowed: () => true,
      hodlKeyMode: mode,
      hodlSeedMethod: method,
      document: { getElementById: (id) => (id === "seed" && field ? input : null) },
      hodlInvalidateLiveKeyResult: () => { calls.invalidated += 1; },
      hodlQueueMasterFingerprintPreview: (delay) => calls.previews.push(delay),
      ...stubs,
    },
  });
  return { mod, input, calls };
};

test("a scanned single-signature key goes into the seed field through its input path", async () => {
  for (const text of [TV1_XPRV, TV1_XPUB, reversion(TV1_XPUB, 0x04b24746), reversion(TV1_XPRV, 0x04358394)]) {
    const { mod, input, calls } = await loadXkeyScan();
    mod.hodlXkeyScanLoad(bytesOf(text));
    assert.equal(input.value, text);
    assert.equal(input.events.length, 1, "the field's own input handlers must run, as for a paste");
    assert.equal(input.events[0].type, "input");
    assert.equal(calls.invalidated, 1, "the result derived from the old text is dropped");
    assert.deepEqual(calls.previews, [0]);
  }
});

test("the field's own parser refuses what the classifier cannot see, and nothing is loaded", async () => {
  const refused = {
    "multisig Zpub (the field says: use Multi Signature)": reversion(TV1_XPUB, 0x02aa7ed3),
    "a private key of zero": zeroKey(),
    "bad checksum": TV1_XPUB.slice(0, -1) + "9",
    "not base58check at all": "not a key",
  };
  for (const [name, text] of Object.entries(refused)) {
    const { mod, input, calls } = await loadXkeyScan();
    input.value = "typed words";
    assert.throws(() => mod.hodlXkeyScanLoad(bytesOf(text)), Error, name);
    assert.equal(input.value, "typed words", `${name}: the field changed`);
    assert.equal(input.events.length, 0, name);
    assert.equal(calls.invalidated, 0, name);
  }
});

test("the load refuses without the seed text field, and refuses non-ASCII bytes", async () => {
  for (const options of [{ field: false }, { mode: "key" }, { method: "numbers" }]) {
    const { mod, input } = await loadXkeyScan(options);
    assert.throws(() => mod.hodlXkeyScanLoad(bytesOf(TV1_XPUB)), Error, JSON.stringify(options));
    assert.equal(input.value, "");
  }
  const { mod, input } = await loadXkeyScan();
  const wide = bytesOf(TV1_XPUB);
  wide[5] = 0xc3;
  assert.throws(() => mod.hodlXkeyScanLoad(wide));
  assert.throws(() => mod.hodlXkeyScanLoad("xpub"));
  assert.equal(input.value, "");
});

test("the panel opens only on the seed text field and reports text it would replace", async () => {
  const on = await loadXkeyScan();
  assert.equal(on.mod.hodlXkeyScanBeforeOpen(), true);
  assert.equal(on.mod.hodlXkeyScanReplaces(), false);
  on.input.value = "  \n";
  assert.equal(on.mod.hodlXkeyScanReplaces(), false);
  on.input.value = "abandon";
  assert.equal(on.mod.hodlXkeyScanReplaces(), true);
  for (const options of [{ field: false }, { mode: "key" }, { method: "numbers" }]) {
    const off = await loadXkeyScan(options);
    assert.equal(off.mod.hodlXkeyScanBeforeOpen(), false, JSON.stringify(options));
  }
});

// Preview-only, the way other new features ship: a release build folds the
// flag, so the host is never rendered and the panel never mounted.
test("the host renders only in a preview build, and the bind does nothing in a release", async () => {
  const release = await loadAppFunctions(["hodlXkeyScanHostMarkup"], { stubs: { __ENTROPYLAB_PREVIEW__: false } });
  assert.equal(release.hodlXkeyScanHostMarkup(), "");
  const preview = await loadAppFunctions(["hodlXkeyScanHostMarkup"], { stubs: { __ENTROPYLAB_PREVIEW__: true } });
  assert.match(preview.hodlXkeyScanHostMarkup(), /^<div id="xkey-scan-host"><\/div>$/);
  let lookups = 0;
  const bind = await loadAppFunctions(["hodlBindXkeyScan"], {
    stubs: {
      __ENTROPYLAB_PREVIEW__: false,
      document: { getElementById: () => { lookups += 1; return null; } },
      hodlKeyMode: "seed",
      hodlSeedMethod: "words",
      hodlPrivateValue: () => "",
      hodlInvalidateLiveKeyResult: () => {},
      hodlQueueMasterFingerprintPreview: () => {},
    },
  });
  bind.hodlBindXkeyScan();
  assert.equal(lookups, 0, "a release build must not look for the host");
});

test("the seed text form renders the host; the Secure entry word picker does not", () => {
  const render = functionBody("hodlRenderKeyForm");
  // Once, right after the seed scan host: the text template, where #seed is.
  assert.equal(render.split("${hodlXkeyScanHostMarkup()}").length - 1, 1);
  const at = render.indexOf("${hodlSeedScanHostMarkup()}${hodlXkeyScanHostMarkup()}");
  assert.ok(at >= 0, "the host follows the seed scan host");
  assert.ok(render.lastIndexOf('<textarea id="seed"', at) > render.lastIndexOf('<div id="seed-picker-host">', at), "the host is in the text-field template, not the word picker's");
  assert.match(render, /hodlXkeyScan\?\.destroy\(\)/);
});

test("hodlBindXkeyScan mounts the shared panel in xkey mode with the field's load", () => {
  const body = functionBody("hodlBindXkeyScan");
  assert.match(body, /accept: "xkey"/);
  assert.match(body, /idPrefix: "xkey-scan"/);
  assert.match(body, /onKey: hodlXkeyScanLoad/);
  assert.match(body, /beforeOpen: hodlXkeyScanBeforeOpen/);
  assert.match(body, /replacesKey: hodlXkeyScanReplaces/);
  assert.ok(body.indexOf("__ENTROPYLAB_PREVIEW__") < body.indexOf('import("./qr-key-scan.js")'), "the preview check comes before the import");
  assert.match(functionBody("hodlBindKeyFields"), /hodlBindXkeyScan\(\);/);
});

test("End Session destroys the extended-key panel before the decoders retire, then remounts it", () => {
  const wipeStart = app.indexOf("let clearSecretFields = () => {");
  assert.ok(wipeStart >= 0, "clearSecretFields is missing");
  const wipe = app.slice(wipeStart, app.indexOf("\n  };", wipeStart));
  const destroyAt = wipe.indexOf("try { hodlXkeyScan?.destroy(); } catch {}");
  const retireAt = wipe.indexOf("hodlKeyScanModule?.retireQrDecoders()");
  const remountAt = wipe.indexOf("try { hodlBindXkeyScan(); } catch {}");
  assert.ok(destroyAt >= 0 && retireAt > destroyAt && remountAt > retireAt);
  assert.match(wipe, /hodlXkeyScan = null;/);
});

test("a locked field cannot start scanning or be overwritten on Continue", async () => {
  let allowed = true;
  const { mod, input, calls } = await loadXkeyScan({ stubs: { hodlXkeyScanAllowed: () => allowed } });
  input.value = "existing draft";
  assert.equal(mod.hodlXkeyScanBeforeOpen(), true);
  input.readOnly = true;
  assert.equal(mod.hodlXkeyScanBeforeOpen(), false);
  assert.throws(() => mod.hodlXkeyScanLoad(bytesOf(TV1_XPUB)));
  input.readOnly = false;
  allowed = false;
  assert.equal(mod.hodlXkeyScanBeforeOpen(), false);
  assert.throws(() => mod.hodlXkeyScanLoad(bytesOf(TV1_XPRV)));
  assert.equal(input.value, "existing draft");
  assert.equal(calls.invalidated, 0);
  assert.deepEqual(calls.previews, []);
});

test("a field cleared by an input listener cannot report a successful import", async () => {
  const { mod, input, calls } = await loadXkeyScan();
  input.dispatchEvent = () => { input.value = ""; return true; };
  assert.throws(() => mod.hodlXkeyScanLoad(bytesOf(TV1_XPRV)));
  assert.deepEqual(calls.previews, []);
});

test("opening a scanner closes the other scanner on the shared seed form", async () => {
  const closed = [];
  const page = await loadAppFunctions(["hodlXkeyScanBeforeOpen", "hodlSeedScanBeforeOpen"], {
    stubs: {
      hodlKeyMode: "seed", hodlSeedMethod: "words", hodlXkeyScanAllowed: () => true,
      document: { getElementById: () => ({}) },
      hodlSecureSeedActive: () => true, hodlSecureEntryToggle: () => {},
      hodlSeedScan: { close: () => closed.push("seed") },
      hodlXkeyScan: { close: () => closed.push("xkey") },
    },
  });
  assert.equal(page.hodlXkeyScanBeforeOpen(), true);
  assert.equal(await page.hodlSeedScanBeforeOpen(), true);
  assert.deepEqual(closed, ["seed", "xkey"]);
});
