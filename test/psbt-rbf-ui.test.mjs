// Tests for the RBF fee-bump check in the PSBT Inspector: the
// hodlPsbtPrependRbfCheck wiring in src/js/app.js over the real
// checkRbfReplacement from src/js/psbt-rbf-check.js. The screen defends
// against Electrum GHSA-6jp4-8v48-cc5v — a malicious server handing the
// wallet a modified "unconfirmed" transaction so the fee bump signs the
// attacker's version — so it must fail closed, never green, on anything it
// cannot prove.
// Run with: node --test test/psbt-rbf-ui.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import vm from "node:vm";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { checkRbfReplacement } from "../src/js/psbt-rbf-check.js";
import { hex as hodlHex } from "../src/js/coders.js";
import { serializeTx as realSerializeTx, parseRawTx as realParseRawTx } from "../src/js/tx.js";
import { psbtBytesFromUpload as realPsbtBytesFromUpload } from "../src/js/psbt-editor.js";
import { applyPreviewBlocks } from "../scripts/preview-blocks.mjs";

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const read = (path) => readFileSync(join(root, path), "utf8");
const app = read("src/js/app.js");
const shell = read("src/shell.html");

// --- Independent boundary doubles ---------------------------------------
// The extracted app functions reach the inspector's parsers and hashers as
// free variables. These doubles are written straight from BIP-174 and the
// Bitcoin transaction serialization rules, so the app's normalization is
// graded against the specifications, not against the app's own parsing.
const sha256 = (bytes) => new Uint8Array(createHash("sha256").update(bytes).digest());
const bytesToHex = (bytes) => [...bytes].map((byte) => byte.toString(16).padStart(2, "0")).join("");
const bytesFromHex = (hex) => new Uint8Array(hex.match(/../g).map((pair) => parseInt(pair, 16)));
const read32 = (bytes, at) => (bytes[at] | bytes[at + 1] << 8 | bytes[at + 2] << 16 | bytes[at + 3] << 24) >>> 0;
const concat = (...parts) => {
  const out = new Uint8Array(parts.reduce((total, part) => total + part.length, 0));
  let at = 0;
  for (const part of parts) {
    out.set(part, at);
    at += part.length;
  }
  return out;
};
const le32 = (value) => Uint8Array.of(value & 255, value >> 8 & 255, value >> 16 & 255, value >>> 24);
const le64 = (value) => {
  const bytes = new Uint8Array(8);
  new DataView(bytes.buffer).setBigUint64(0, BigInt(value), true);
  return bytes;
};
const writeVarint = (value) => {
  if (value < 0xfd) return Uint8Array.of(value);
  if (value <= 0xffff) return Uint8Array.of(0xfd, value & 255, value >> 8);
  throw new Error("test builder: varint too large");
};
const readVarint = (bytes, at) => {
  const first = bytes[at];
  if (first < 0xfd) return [first, at + 1];
  if (first === 0xfd) return [bytes[at + 1] | bytes[at + 2] << 8, at + 3];
  throw new Error("test double: varint too large");
};

// Canonical non-witness transaction builder (the form BIP-174 requires for
// the unsigned transaction, and the form a txid commits to).
const buildRawTx = ({ version = 2, locktime = 0, inputs, outputs }) => concat(
  le32(version),
  writeVarint(inputs.length),
  ...inputs.map((input) => concat(input.txid, le32(input.vout), writeVarint(0), le32(input.sequence ?? 0xfffffffd))),
  writeVarint(outputs.length),
  ...outputs.map((output) => concat(le64(output.amount), writeVarint(output.script.length), output.script)),
  le32(locktime),
);

// Witness-tolerant parser, in the shape the inspector's parser reports:
// input txids keep wire byte order, output amounts are bigints.
const parseRawTx = (bytes) => {
  let at = 0;
  const version = read32(bytes, at);
  at += 4;
  const segwit = bytes[at] === 0 && bytes[at + 1] !== 0;
  if (segwit) at += 2;
  let inputCount;
  [inputCount, at] = readVarint(bytes, at);
  const inputs = [];
  for (let i = 0; i < inputCount; i++) {
    const txid = bytes.slice(at, at + 32);
    at += 32;
    const vout = read32(bytes, at);
    at += 4;
    let scriptLength;
    [scriptLength, at] = readVarint(bytes, at);
    const script = bytes.slice(at, at + scriptLength);
    at += scriptLength;
    const sequence = read32(bytes, at);
    at += 4;
    inputs.push({ txid, vout, script, sequence, witness: [] });
  }
  let outputCount;
  [outputCount, at] = readVarint(bytes, at);
  const outputs = [];
  for (let i = 0; i < outputCount; i++) {
    const amount = new DataView(bytes.buffer, bytes.byteOffset + at, 8).getBigUint64(0, true);
    at += 8;
    let scriptLength;
    [scriptLength, at] = readVarint(bytes, at);
    const script = bytes.slice(at, at + scriptLength);
    at += scriptLength;
    outputs.push({ amount, script });
  }
  if (segwit) {
    for (let i = 0; i < inputCount; i++) {
      let itemCount;
      [itemCount, at] = readVarint(bytes, at);
      for (let j = 0; j < itemCount; j++) {
        let length;
        [length, at] = readVarint(bytes, at);
        inputs[i].witness.push(bytes.slice(at, at + length));
        at += length;
      }
    }
  }
  const locktime = read32(bytes, at);
  at += 4;
  if (at !== bytes.length) throw new Error("test double: trailing bytes");
  return { version, inputs, outputs, locktime };
};

// Canonical serializer; withWitness=false is the serialization a txid
// commits to (BIP-144: no marker, flag or witness stacks).
const serializeTx = (tx, withWitness) => {
  const segwit = withWitness === true && tx.inputs.some((input) => (input.witness || []).length > 0);
  const parts = [le32(tx.version)];
  if (segwit) parts.push(Uint8Array.of(0, 1));
  parts.push(writeVarint(tx.inputs.length));
  for (const input of tx.inputs) {
    parts.push(concat(input.txid, le32(input.vout), writeVarint(input.script.length), input.script, le32(input.sequence)));
  }
  parts.push(writeVarint(tx.outputs.length));
  for (const output of tx.outputs) {
    parts.push(concat(le64(output.amount), writeVarint(output.script.length), output.script));
  }
  if (segwit) {
    for (const input of tx.inputs) {
      parts.push(writeVarint(input.witness.length));
      for (const item of input.witness) parts.push(writeVarint(item.length), item);
    }
  }
  parts.push(le32(tx.locktime));
  return concat(...parts);
};

// Minimal BIP-174 PSBT builder and parser; entries are {type, keydata, val}
// exactly as the inspector's hodlParsePsbt reports them.
const PSBT_MAGIC = Uint8Array.of(0x70, 0x73, 0x62, 0x74, 0xff);
const isPsbtMagic = (bytes) => bytes.length >= 5 && PSBT_MAGIC.every((byte, index) => bytes[index] === byte);
const psbtEntry = (type, val, keydata = new Uint8Array(0)) => ({ type, keydata, val });
const writeMap = (entries) => concat(
  ...entries.map((entry) => concat(writeVarint(1 + entry.keydata.length), Uint8Array.of(entry.type), entry.keydata, writeVarint(entry.val.length), entry.val)),
  Uint8Array.of(0),
);
const buildPsbt = (unsignedTxBytes, inputMaps, outputMaps) => {
  const tx = parseRawTx(unsignedTxBytes);
  const maps = (given, count) => given ?? Array.from({ length: count }, () => []);
  return concat(
    PSBT_MAGIC,
    writeMap([psbtEntry(0, unsignedTxBytes)]),
    ...maps(inputMaps, tx.inputs.length).map(writeMap),
    ...maps(outputMaps, tx.outputs.length).map(writeMap),
  );
};
const readMap = (bytes, at) => {
  const entries = [];
  for (;;) {
    let keyLength;
    [keyLength, at] = readVarint(bytes, at);
    if (keyLength === 0) return { entries, next: at };
    const type = bytes[at];
    const keydata = bytes.slice(at + 1, at + keyLength);
    at += keyLength;
    let valLength;
    [valLength, at] = readVarint(bytes, at);
    const val = bytes.slice(at, at + valLength);
    at += valLength;
    entries.push({ type, keydata, val });
  }
};
const parsePsbt = (bytes) => {
  if (!isPsbtMagic(bytes)) throw new Error("test double: not a PSBT");
  let at = 5;
  const global = readMap(bytes, at);
  at = global.next;
  const unsigned = global.entries.filter((entry) => entry.type === 0 && entry.keydata.length === 0);
  if (unsigned.length !== 1) throw new Error("test double: exactly one unsigned transaction");
  const tx = parseRawTx(unsigned[0].val);
  const inputs = [];
  const outputs = [];
  for (let i = 0; i < tx.inputs.length; i++) {
    const map = readMap(bytes, at);
    at = map.next;
    inputs.push(map.entries);
  }
  for (let i = 0; i < tx.outputs.length; i++) {
    const map = readMap(bytes, at);
    at = map.next;
    outputs.push(map.entries);
  }
  if (at !== bytes.length) throw new Error("test double: trailing bytes");
  return { tx, global: global.entries, inputs, outputs, raw: bytes };
};

// The inspector's text intake accepts hex or base64; the double keeps that
// contract (hex wins on an even-length hex paste, else base64).
const psbtBytesFromText = (raw) => {
  const compact = String(raw).trim().replace(/\s/g, "");
  if (!compact) throw new Error("test double: empty");
  if (/^[0-9a-fA-F]+$/.test(compact) && compact.length % 2 === 0) return bytesFromHex(compact.toLowerCase());
  const bytes = new Uint8Array(Buffer.from(compact, "base64"));
  if (bytes.length === 0) throw new Error("test double: not base64");
  return bytes;
};
const b64 = (bytes) => Buffer.from(bytes).toString("base64");

const escapeHtml = (text) => String(text).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
const interpolate = (text, params) => text.replace(/\{([a-z]+)\}/g, (whole, name) => {
  if (!params || !(name in params)) throw new Error(`missing interpolation ${name} in "${text}"`);
  return String(params[name]);
});
// hodlT is the HTML-escaping translator, hodlTText the plain-text one: the
// doubles keep that split, so a line routed through the wrong one shows.
const hodlT = (text, params) => escapeHtml(interpolate(text, params));
const hodlTText = (text, params) => interpolate(text, params);

// --- Harness: extract the app functions, run them against the doubles ---
const extract = (name) => {
  const match = app.match(new RegExp(`^function ${name}\\([^]*?^}`, "m"));
  assert.ok(match, `src/js/app.js defines ${name}`);
  return match[0];
};

const rbfHarness = (sessionScripts = [], { hodlT: translate = hodlT } = {}) => {
  const session = new Map(sessionScripts.map((hex) => [hex, true]));
  const elements = { "psbt-rbf-original": { value: "" } };
  const context = vm.createContext({
    hodlT: translate,
    hodlTText,
    bytesToHex,
    hodlHex,
    hodlSha256: sha256,
    hodlR32: read32,
    serializeTx: realSerializeTx,
    parseRawTx: realParseRawTx,
    hodlParsePsbt: parsePsbt,
    isPsbtMagic,
    hodlPsbtBytesFromText: psbtBytesFromText,
    hodlCheckRbfReplacement: checkRbfReplacement,
    hodlSessionOwnership: () => session,
    matchOwnership: (map, script) => ({ state: map.has(bytesToHex(script)) ? "ours" : "theirs" }),
    document: { getElementById: (id) => elements[id] ?? null },
    hodlPsbtInsertOverall: () => {},
  });
  for (const name of [
    "hodlPsbtRbfAmount",
    "hodlPsbtRbfBtc",
    "hodlPsbtRbfShowScript",
    "hodlPsbtRbfNormalizeTx",
    "hodlPsbtRbfNormalizePsbt",
    "hodlPsbtRbfItemLine",
    "hodlPsbtRbfNote",
    "hodlPsbtPaintRbf",
    "hodlPsbtPrependRbfCheck",
  ]) {
    vm.runInContext(extract(name), context);
  }
  return { context, elements };
};

const fakeOutput = (initial = "") => ({
  html: initial,
  insertAdjacentHTML(position, html) {
    assert.equal(position, "afterbegin", "the RBF note is always prepended");
    this.html = html + this.html;
  },
});

const runRbf = ({ session = [], originalText, replacementBytes, kind = "psbt", outputHtml = "" }) => {
  const { context, elements } = rbfHarness(session);
  elements["psbt-rbf-original"].value = originalText;
  const output = fakeOutput(outputHtml);
  const result = context.hodlPsbtPrependRbfCheck(output, replacementBytes, kind, "mainnet");
  return { result, html: output.html, context };
};

// --- Fixtures ------------------------------------------------------------
const TXID_A = bytesFromHex("aa".repeat(32));
const TXID_B = bytesFromHex("bb".repeat(32));
const OURS = bytesFromHex(`0014${"11".repeat(20)}`);
const THEIRS = bytesFromHex(`0014${"22".repeat(20)}`);
const ATTACKER = bytesFromHex(`0014${"33".repeat(20)}`);
const OURS_HEX = bytesToHex(OURS);
const THEIRS_HEX = bytesToHex(THEIRS);

const psbtPair = (originalOutputs, replacementOutputs) => ({
  original: buildPsbt(buildRawTx({ inputs: [{ txid: TXID_A, vout: 0 }], outputs: originalOutputs })),
  replacement: buildPsbt(buildRawTx({ inputs: [{ txid: TXID_A, vout: 0 }], outputs: replacementOutputs })),
});

const CLEAN = psbtPair(
  [{ amount: 100000n, script: THEIRS }, { amount: 50000n, script: OURS }],
  [{ amount: 100000n, script: THEIRS }, { amount: 49000n, script: OURS }],
);

test("a clean bump with a session key is green and carries the standing caveat", () => {
  const { result, html } = runRbf({ session: [OURS_HEX], originalText: b64(CLEAN.original), replacementBytes: CLEAN.replacement });
  assert.equal(result.verdict, "green");
  assert.match(html, /data-rbf-verdict="green"/);
  assert.match(html, /Payments preserved; fee increased\./);
  assert.match(html, /data-rbf-item="change-decreased"/);
  assert.match(html, /This compares the supplied transactions\. It does not confirm that the network will accept the replacement\./);
});

test("the Electrum attack — a recipient swapped for an attacker output — is red with payment-removed", () => {
  const { original, replacement } = psbtPair(
    [{ amount: 100000n, script: THEIRS }, { amount: 50000n, script: OURS }],
    [{ amount: 100000n, script: ATTACKER }, { amount: 49000n, script: OURS }],
  );
  const { result, html } = runRbf({ session: [OURS_HEX], originalText: b64(original), replacementBytes: replacement });
  assert.equal(result.verdict, "red");
  assert.match(html, /data-rbf-verdict="red"/);
  assert.match(html, /A payment was changed or removed\./);
  assert.match(html, /data-rbf-item="payment-removed"/);
  assert.match(html, /0\.00100000 BTC/, "amounts render in BTC with 8 decimals");
  assert.match(html, /This compares the supplied transactions\./, "the standing caveat shows even on red");
});

test("a change decrease beside a new underivable output is a redirected change (red)", () => {
  const { original, replacement } = psbtPair(
    [{ amount: 100000n, script: THEIRS }, { amount: 50000n, script: OURS }],
    [{ amount: 100000n, script: THEIRS }, { amount: 40000n, script: OURS }, { amount: 9000n, script: ATTACKER }],
  );
  const { result, html } = runRbf({ session: [OURS_HEX], originalText: b64(original), replacementBytes: replacement });
  assert.equal(result.verdict, "red");
  assert.ok(result.items.some((item) => item.code === "change-redirected"));
  assert.match(html, /data-rbf-item="change-redirected"/);
  assert.match(html, /Your change was redirected: your own output went down or disappeared while a new output this key cannot derive appeared\./);
});

test("with no session key a decrease is amber and asks the user to confirm their change", () => {
  const { result, html } = runRbf({ session: [], originalText: b64(CLEAN.original), replacementBytes: CLEAN.replacement });
  assert.equal(result.verdict, "amber");
  assert.match(html, /data-rbf-verdict="amber"/);
  assert.match(html, /Additional review needed\./);
  assert.match(html, /data-rbf-item="output-decreased-unverified"/);
  assert.match(html, /One output decreased\. Check that it is your change\./);
});

test("a raw-transaction original gives null, unverified input amounts", () => {
  const { context } = rbfHarness();
  const raw = buildRawTx({ inputs: [{ txid: TXID_A, vout: 1 }], outputs: [{ amount: 42000n, script: THEIRS }] });
  const normalized = context.hodlPsbtRbfNormalizeTx(parseRawTx(raw));
  assert.equal(normalized.inputs.length, 1);
  assert.equal(normalized.inputs[0].amount, null);
  assert.equal(normalized.inputs[0].amountVerified, false);
  assert.equal(normalized.inputs[0].sighash, null);
  assert.equal(normalized.outputs[0].amount, 42000n);
  assert.equal(normalized.outputs[0].script, THEIRS_HEX);
});

test("a non_witness_utxo amount is verified only when the recomputed txid matches the outpoint", () => {
  const { context } = rbfHarness();
  const buildPrev = (amount) => buildRawTx({ inputs: [{ txid: TXID_B, vout: 0 }], outputs: [{ amount, script: OURS }] });
  const prevTx = buildPrev(77000n);
  const prevTxid = sha256(sha256(serializeTx(parseRawTx(prevTx), false)));
  const unsigned = buildRawTx({ inputs: [{ txid: prevTxid, vout: 0 }], outputs: [{ amount: 76000n, script: THEIRS }] });
  const normalize = (prevBytes) => context.hodlPsbtRbfNormalizePsbt(parsePsbt(buildPsbt(unsigned, [[psbtEntry(0, prevBytes)]])));
  const verified = normalize(prevTx);
  assert.equal(verified.inputs[0].amount, 77000n);
  assert.equal(verified.inputs[0].amountVerified, true);
  const tampered = normalize(buildPrev(78000n));
  assert.equal(tampered.inputs[0].amount, 78000n, "the claimed amount is still read");
  assert.equal(tampered.inputs[0].amountVerified, false, "but a swapped previous transaction does not verify");
});

test("a bare witness_utxo amount is read but stays unverified", () => {
  const { context } = rbfHarness();
  const witnessUtxo = concat(le64(66000n), writeVarint(OURS.length), OURS);
  const unsigned = buildRawTx({ inputs: [{ txid: TXID_A, vout: 2 }], outputs: [{ amount: 65000n, script: THEIRS }] });
  const normalized = context.hodlPsbtRbfNormalizePsbt(parsePsbt(buildPsbt(unsigned, [[psbtEntry(1, witnessUtxo)]])));
  assert.equal(normalized.inputs[0].amount, 66000n);
  assert.equal(normalized.inputs[0].amountVerified, false);
});

test("a PSBT sighash-type entry is carried into the comparison", () => {
  const { context } = rbfHarness();
  const unsigned = buildRawTx({ inputs: [{ txid: TXID_A, vout: 0 }], outputs: [{ amount: 1000n, script: THEIRS }] });
  const normalized = context.hodlPsbtRbfNormalizePsbt(parsePsbt(buildPsbt(unsigned, [[psbtEntry(3, le32(1))]])));
  assert.equal(normalized.inputs[0].sighash, 1);
});

test("the verdict renders above the signer audit and the inspection", () => {
  const audit = "<div data-signer-audit>audit</div>";
  const inspection = "<div data-inspection>inspection</div>";
  const { html } = runRbf({ session: [OURS_HEX], originalText: b64(CLEAN.original), replacementBytes: CLEAN.replacement, outputHtml: audit + inspection });
  assert.ok(html.indexOf("data-rbf-verdict") >= 0, "the verdict rendered");
  assert.ok(html.indexOf("data-rbf-verdict") < html.indexOf("data-signer-audit"), "the RBF verdict sits above the signer audit");
  assert.ok(html.indexOf("data-signer-audit") < html.indexOf("data-inspection"), "the audit stays above the inspection");
  const runStart = app.indexOf("function hodlRunPsbt(");
  const run = app.slice(runStart, app.indexOf("\nfunction ", runStart));
  assert.ok(run.indexOf("hodlPsbtPrependSignerAudit(") < run.indexOf("hodlPsbtPrependRbfCheck("), "the run prepends the audit first so the RBF note lands above it");
});

test("an empty original field renders nothing", () => {
  const { context } = rbfHarness([OURS_HEX]);
  const output = fakeOutput("<div>inspection</div>");
  const result = context.hodlPsbtPrependRbfCheck(output, CLEAN.replacement, "psbt", "mainnet");
  assert.equal(result, null);
  assert.equal(output.html, "<div>inspection</div>");
});

test("inspecting a raw transaction instead of the bump PSBT is amber, never green", () => {
  const rawReplacement = buildRawTx({ inputs: [{ txid: TXID_A, vout: 0 }], outputs: [{ amount: 100000n, script: THEIRS }, { amount: 49000n, script: OURS }] });
  const { result, html } = runRbf({ session: [OURS_HEX], originalText: b64(CLEAN.original), replacementBytes: rawReplacement, kind: "transaction" });
  assert.equal(result, null);
  assert.match(html, /data-rbf-verdict="amber"/);
  assert.match(html, /Inspect the fee-bump PSBT, not a raw transaction\./);
  assert.match(html, /This compares the supplied transactions\./);
});

test("an unreadable original fails closed to amber, never green", () => {
  const { result, html } = runRbf({ session: [OURS_HEX], originalText: "02000000", replacementBytes: CLEAN.replacement });
  assert.equal(result, null);
  assert.match(html, /data-rbf-verdict="amber"/);
  assert.match(html, /The original transaction could not be read\./);
});

test("no shared inputs is neutral and says it is not a direct replacement", () => {
  const original = buildPsbt(buildRawTx({ inputs: [{ txid: TXID_A, vout: 0 }], outputs: [{ amount: 100000n, script: THEIRS }] }));
  const replacement = buildPsbt(buildRawTx({ inputs: [{ txid: TXID_B, vout: 1 }], outputs: [{ amount: 99000n, script: THEIRS }] }));
  const { result, html } = runRbf({ session: [OURS_HEX], originalText: b64(original), replacementBytes: replacement });
  assert.equal(result.verdict, "neutral");
  assert.match(html, /data-rbf-verdict="neutral"/);
  assert.match(html, /No shared inputs\./);
  assert.match(html, /This does not directly replace the supplied transaction\./);
  assert.match(html, /This compares the supplied transactions\./);
});

test("scripts render as addresses when they decode for the network, else as hex", () => {
  const { context } = rbfHarness();
  context.addressFromScript = (script, network) => {
    assert.equal(network, "mainnet");
    return bytesToHex(script) === OURS_HEX ? "bc1qexample" : null;
  };
  assert.equal(context.hodlPsbtRbfShowScript(OURS_HEX, "mainnet"), "bc1qexample");
  assert.equal(context.hodlPsbtRbfShowScript(THEIRS_HEX, "mainnet"), THEIRS_HEX, "a script the decoder cannot place stays hex");
  context.addressFromScript = () => {
    throw new Error("not an address");
  };
  assert.equal(context.hodlPsbtRbfShowScript(OURS_HEX, "mainnet"), OURS_HEX, "a decoder failure falls back to hex");
});

test("the screen and its wiring ship in every build", () => {
  const runStart = app.indexOf("function hodlRunPsbt(");
  const run = app.slice(runStart, app.indexOf("\nfunction ", runStart));
  const callAt = run.indexOf("hodlPsbtPrependRbfCheck(");
  assert.ok(callAt >= 0, "the call in hodlRunPsbt exists");
  assert.doesNotMatch(run.slice(Math.max(0, callAt - 200), callAt), /__ENTROPYLAB_PREVIEW__/, "the call in hodlRunPsbt is ungated");
  const uploadAt = app.indexOf('const rbfFile = document.getElementById("psbt-rbf-file");');
  assert.ok(uploadAt >= 0, "the upload wiring exists");
  assert.doesNotMatch(app.slice(Math.max(0, uploadAt - 200), uploadAt), /__ENTROPYLAB_PREVIEW__/, "the upload wiring is ungated");
  assert.match(app, /document\.getElementById\("psbt-rbf-original"\)\?\.addEventListener\("input", hodlPsbtClearRbfVerdict\)/, "editing the original retires the verdict");
  const optionsAt = shell.indexOf('id="psbt-rbf-options"');
  assert.ok(optionsAt > 0, "the RBF options block exists in the shell");
  const before = shell.slice(0, optionsAt);
  const open = before.lastIndexOf("<!-- preview -->");
  const close = before.lastIndexOf("<!-- /preview -->");
  assert.ok(open === -1 || open < close, "no preview marker opens the block");
  const release = applyPreviewBlocks(shell, false);
  assert.match(release, /id="psbt-rbf-options"/, "a release build keeps the RBF section");
  for (const id of ["psbt-rbf-original", "psbt-rbf-upload", "psbt-rbf-file"]) {
    assert.match(release, new RegExp(`id="${id}"`), `a release build keeps #${id}`);
  }
  assert.match(release, /<summary>Check a fee bump \(RBF\) \(optional\)<\/summary>/);
});

test("the RBF upload fills #psbt-rbf-original from a File-like object with arrayBuffer()", async () => {
  const elements = { "psbt-rbf-original": { value: "" } };
  let cleared = 0;
  // Uint8Array is the test realm's: the real psbtBytesFromUpload checks
  // `instanceof Uint8Array`, and a vm-realm array would fail that check for
  // a reason that has nothing to do with the app.
  const context = vm.createContext({
    hodlPsbtRbfUploadGeneration: 0,
    document: { getElementById: (id) => elements[id] || null },
    hodlBytesToB64: (bytes) => Buffer.from(bytes).toString("base64"),
    hodlSetPsbtError: () => {},
    psbtBytesFromUpload: realPsbtBytesFromUpload,
    hodlPsbtClearRbfVerdict: () => { cleared += 1; },
    Uint8Array,
  });
  vm.runInContext(extract("hodlPsbtLoadRbfUpload"), context);
  const bytes = Uint8Array.of(0x70, 0x73, 0x62, 0x74, 0xff, 0x00);
  context.hodlPsbtLoadRbfUpload({ arrayBuffer: async () => bytes.buffer });
  await new Promise((resolve) => setTimeout(resolve, 0));
  assert.equal(elements["psbt-rbf-original"].value, Buffer.from(bytes).toString("base64"));
  assert.equal(cleared, 1, "the upload retires a shown verdict");
});

test("a later RBF-original pick wins over an earlier read that finishes last", async () => {
  const elements = { "psbt-rbf-original": { value: "" } };
  const context = vm.createContext({
    hodlPsbtRbfUploadGeneration: 0,
    document: { getElementById: (id) => elements[id] || null },
    hodlBytesToB64: (bytes) => Buffer.from(bytes).toString("base64"),
    hodlSetPsbtError: () => {},
    psbtBytesFromUpload: realPsbtBytesFromUpload,
    hodlPsbtClearRbfVerdict: () => {},
    Uint8Array,
  });
  vm.runInContext(extract("hodlPsbtLoadRbfUpload"), context);
  let releaseA;
  const slowA = { arrayBuffer: () => new Promise((resolve) => { releaseA = () => resolve(Uint8Array.of(0x70, 0x73, 0x62, 0x74, 0xff, 0xaa).buffer); }) };
  const fastB = { arrayBuffer: async () => Uint8Array.of(0x70, 0x73, 0x62, 0x74, 0xff, 0xbb).buffer };
  context.hodlPsbtLoadRbfUpload(slowA);
  context.hodlPsbtLoadRbfUpload(fastB);
  await new Promise((resolve) => setTimeout(resolve, 0));
  assert.equal(elements["psbt-rbf-original"].value, Buffer.from([0x70, 0x73, 0x62, 0x74, 0xff, 0xbb]).toString("base64"));
  releaseA();
  await new Promise((resolve) => setTimeout(resolve, 0));
  assert.equal(elements["psbt-rbf-original"].value, Buffer.from([0x70, 0x73, 0x62, 0x74, 0xff, 0xbb]).toString("base64"), "the stale read does not overwrite the newer pick");
});

test("an oversized RBF-original file is refused before it is read", async () => {
  const elements = { "psbt-rbf-original": { value: "" } };
  const errors = [];
  const context = vm.createContext({
    hodlPsbtRbfUploadGeneration: 0,
    document: { getElementById: (id) => elements[id] || null },
    hodlBytesToB64: (bytes) => Buffer.from(bytes).toString("base64"),
    hodlSetPsbtError: (spec) => { errors.push(spec); },
    psbtBytesFromUpload: realPsbtBytesFromUpload,
    hodlPsbtClearRbfVerdict: () => {},
    Uint8Array,
  });
  vm.runInContext(extract("hodlPsbtLoadRbfUpload"), context);
  let reads = 0;
  context.hodlPsbtLoadRbfUpload({ size: 5e6 + 1, arrayBuffer: async () => { reads++; return new ArrayBuffer(0); } });
  await new Promise((resolve) => setTimeout(resolve, 0));
  assert.equal(reads, 0, "an oversized file must not be read into memory");
  assert.equal(errors.length, 1, "the refusal is shown");
  assert.equal(elements["psbt-rbf-original"].value, "");
  const bytes = Uint8Array.of(0x70, 0x73, 0x62, 0x74, 0xff, 0x00);
  context.hodlPsbtLoadRbfUpload({ size: 5e6, arrayBuffer: async () => { reads++; return bytes.buffer; } });
  await new Promise((resolve) => setTimeout(resolve, 0));
  assert.equal(reads, 1, "a file at the limit is read");
  assert.equal(elements["psbt-rbf-original"].value, Buffer.from(bytes).toString("base64"));
});

test("editing the RBF original retires the rendered verdict", () => {
  let removed = 0;
  const verdict = { remove: () => { removed += 1; } };
  const out = { querySelector: (selector) => (selector === "[data-rbf-verdict]" ? verdict : null) };
  let synced = 0;
  const context = vm.createContext({
    document: { getElementById: (id) => (id === "psbt-out" ? out : null) },
    hodlPsbtLast: null,
    hodlPsbtInsertOverall: () => {},
    hodlPsbtInspected: { "psbt-go": "stamp", "nonce-go": "other" },
    hodlSyncPsbtControls: () => { synced += 1; },
  });
  vm.runInContext(extract("hodlPsbtClearRbfVerdict"), context);
  context.hodlPsbtClearRbfVerdict();
  assert.equal(removed, 1);
  // The retired verdict can be computed again: an edit that is undone leaves
  // the run stamp matching, so the stamp goes and the input sync decides.
  assert.equal("psbt-go" in context.hodlPsbtInspected, false, "the Inspector's run stamp is forgotten");
  assert.equal(context.hodlPsbtInspected["nonce-go"], "other", "the other card's stamp is untouched");
  assert.equal(synced, 1, "the controls are synced once");
});

test("retiring the signer audit also retires the RBF verdict", () => {
  let cleared = 0;
  const context = vm.createContext({
    document: { getElementById: () => null },
    hodlPsbtLast: null,
    hodlPsbtInspected: {},
    hodlSyncPsbtControls: () => {},
    hodlPsbtClearRbfVerdict: () => { cleared += 1; },
  });
  vm.runInContext(extract("hodlPsbtClearSignerAudit"), context);
  context.hodlPsbtClearSignerAudit();
  assert.equal(cleared, 1, "the verdict goes even when no audit section is on screen");
});

test("finding lines are HTML-escaped, never raw text", () => {
  const { context } = rbfHarness();
  context.addressFromScript = () => '<img src=x onerror="alert(1)">';
  const line = context.hodlPsbtRbfItemLine({ code: "payment-removed", script: THEIRS_HEX, before: 100000n }, "mainnet");
  assert.doesNotMatch(line, /<img/);
  assert.match(line, /&lt;img/);
});

test("a replacement PSBT that does not normalize is amber without blaming the original", () => {
  const { result, html } = runRbf({ session: [OURS_HEX], originalText: b64(CLEAN.original), replacementBytes: Uint8Array.of(0x70, 0x73, 0x62, 0x74, 0xff, 0x00) });
  assert.equal(result, null);
  assert.match(html, /data-rbf-verdict="amber"/);
  assert.doesNotMatch(html, /The original transaction could not be read\./);
});

// --- the verdict survives a repaint --------------------------------------

// A fake #psbt-out that holds the note it was given, so a repaint is graded
// on the markup it leaves behind.
const noteOutput = (initial = "") => {
  let note = "";
  const output = {
    html: initial,
    insertAdjacentHTML(position, html) {
      assert.equal(position, "afterbegin", "the RBF note is always prepended");
      note = html;
      this.html = html + this.html;
    },
    querySelector(selector) {
      if (selector !== "[data-rbf-verdict]" || !note) return null;
      return { remove() { output.html = output.html.replace(note, ""); note = ""; } };
    },
  };
  return output;
};

const redPair = () => psbtPair(
  [{ amount: 100000n, script: THEIRS }, { amount: 50000n, script: OURS }],
  [{ amount: 100000n, script: ATTACKER }, { amount: 49000n, script: OURS }],
);

test("the RBF verdict is recorded language-neutrally, in the painted order", () => {
  const { original, replacement } = redPair();
  const { context, elements } = rbfHarness([OURS_HEX]);
  elements["psbt-rbf-original"].value = b64(original);
  const output = noteOutput();
  const keep = {};
  const result = context.hodlPsbtPrependRbfCheck(output, replacement, "psbt", "mainnet", keep);
  assert.equal(result.verdict, "red");
  assert.equal(keep.rbf.verdict, "red");
  const painted = [...output.html.matchAll(/data-rbf-item="([^"]+)"/g)].map((match) => match[1]);
  assert.ok(painted.length > 0, "fixture: the note carries item lines");
  assert.deepEqual(Array.from(keep.rbf.entries, (entry) => entry.code), painted);
  assert.ok(Array.from(keep.rbf.entries).every((entry) => entry.item && entry.item.code === entry.code), "each entry keeps its item");
});

test("an empty original records no verdict and paints nothing", () => {
  const { context } = rbfHarness();
  const output = noteOutput("<div>inspection</div>");
  const keep = { rbf: { verdict: "red", entries: [] } };
  const result = context.hodlPsbtPrependRbfCheck(output, CLEAN.replacement, "psbt", "mainnet", keep);
  assert.equal(result, null);
  assert.equal(keep.rbf, null);
  assert.equal(output.html, "<div>inspection</div>");
});

test("repainting the record reproduces the first paint, and painting twice leaves one note", () => {
  const { original, replacement } = redPair();
  const { context, elements } = rbfHarness([OURS_HEX]);
  elements["psbt-rbf-original"].value = b64(original);
  const output = noteOutput();
  const keep = {};
  context.hodlPsbtPrependRbfCheck(output, replacement, "psbt", "mainnet", keep);
  const first = output.html;
  const fresh = noteOutput();
  context.hodlPsbtPaintRbf(fresh, keep.rbf, "mainnet");
  assert.equal(fresh.html, first, "the repaint is byte-identical to the first paint");
  context.hodlPsbtPaintRbf(fresh, keep.rbf, "mainnet");
  assert.equal((fresh.html.match(/data-rbf-verdict=/g) || []).length, 1, "one note, not two");
});

test("the record holds no translated text: a repaint re-translates every line", () => {
  const marked = (text, params) => "«" + hodlT(text, params) + "»";
  const { original, replacement } = redPair();
  const { context, elements } = rbfHarness([OURS_HEX], { hodlT: marked });
  elements["psbt-rbf-original"].value = b64(original);
  const output = noteOutput();
  const keep = {};
  context.hodlPsbtPrependRbfCheck(output, replacement, "psbt", "mainnet", keep);
  const strings = [];
  const walk = (value) => {
    if (typeof value === "string") strings.push(value);
    else if (value && typeof value === "object") for (const key of Object.keys(value)) walk(value[key]);
  };
  walk(keep.rbf);
  assert.ok(!strings.some((text) => text.includes("«")), "the record holds no translated text");
  const fresh = noteOutput();
  context.hodlPsbtPaintRbf(fresh, keep.rbf, "mainnet");
  assert.match(fresh.html, /«A payment was changed or removed\.»/);
  assert.match(fresh.html, /«A payment of 0\.00100000 BTC to /);
});

test("a raw-transaction replacement records the fixed amber entry and repaints it", () => {
  const rawReplacement = buildRawTx({ inputs: [{ txid: TXID_A, vout: 0 }], outputs: [{ amount: 100000n, script: THEIRS }, { amount: 49000n, script: OURS }] });
  const { context, elements } = rbfHarness([OURS_HEX]);
  elements["psbt-rbf-original"].value = b64(CLEAN.original);
  const output = noteOutput();
  const keep = {};
  context.hodlPsbtPrependRbfCheck(output, rawReplacement, "transaction", "mainnet", keep);
  assert.equal(keep.rbf.verdict, "amber");
  assert.equal(keep.rbf.entries.length, 1);
  assert.equal(keep.rbf.entries[0].code, "replacement-raw");
  assert.equal(keep.rbf.entries[0].item, null);
  const fresh = noteOutput();
  context.hodlPsbtPaintRbf(fresh, keep.rbf, "mainnet");
  assert.equal(fresh.html, output.html);
});

test("an unreadable original records the fixed amber entry and repaints it", () => {
  const { context, elements } = rbfHarness([OURS_HEX]);
  elements["psbt-rbf-original"].value = "02000000";
  const output = noteOutput();
  const keep = {};
  context.hodlPsbtPrependRbfCheck(output, CLEAN.replacement, "psbt", "mainnet", keep);
  assert.equal(keep.rbf.verdict, "amber");
  assert.equal(keep.rbf.entries.length, 1);
  assert.equal(keep.rbf.entries[0].code, "original-unreadable");
  assert.equal(keep.rbf.entries[0].item, null);
  const fresh = noteOutput();
  context.hodlPsbtPaintRbf(fresh, keep.rbf, "mainnet");
  assert.equal(fresh.html, output.html);
});

test("the run stores the RBF record for a repaint", () => {
  const runStart = app.indexOf("function hodlRunPsbt(");
  const run = app.slice(runStart, app.indexOf("\nfunction ", runStart));
  assert.match(run, /hodlPsbtLast = \{[^}]*\brbf:/, "hodlRunPsbt stores the RBF record in hodlPsbtLast");
});

test("retiring the RBF verdict retires the record and recomputes the overall line", () => {
  let removed = 0, overall = 0;
  const verdict = { remove: () => { removed += 1; } };
  const out = { querySelector: (selector) => (selector === "[data-rbf-verdict]" ? verdict : null) };
  const context = vm.createContext({
    document: { getElementById: (id) => (id === "psbt-out" ? out : null) },
    hodlPsbtLast: { rbf: { verdict: "red", entries: [] } },
    hodlPsbtInsertOverall: () => { overall += 1; },
    hodlPsbtInspected: { "psbt-go": "stamp" },
    hodlSyncPsbtControls: () => {},
  });
  vm.runInContext(extract("hodlPsbtClearRbfVerdict"), context);
  context.hodlPsbtClearRbfVerdict();
  assert.equal(removed, 1, "the note is removed");
  assert.equal(context.hodlPsbtLast.rbf, null, "the record is retired");
  assert.equal(overall, 1, "the overall line is recomputed");

  // No #psbt-out: nothing throws, the record is still retired, and a record
  // with no note on screen still counts as a retired verdict.
  let missingSynced = 0;
  const missing = vm.createContext({
    document: { getElementById: () => null },
    hodlPsbtLast: { rbf: { verdict: "red", entries: [] } },
    hodlPsbtInsertOverall: () => { throw new Error("must not run without #psbt-out"); },
    hodlPsbtInspected: { "psbt-go": "stamp" },
    hodlSyncPsbtControls: () => { missingSynced += 1; },
  });
  vm.runInContext(extract("hodlPsbtClearRbfVerdict"), missing);
  missing.hodlPsbtClearRbfVerdict();
  assert.equal(missing.hodlPsbtLast.rbf, null);
  assert.equal("psbt-go" in missing.hodlPsbtInspected, false);
  assert.equal(missingSynced, 1);

  // No cached run and no note: nothing was retired, so nothing throws, the
  // run stamp stays and Inspect is not re-enabled by typing in the field.
  const none = vm.createContext({
    document: { getElementById: () => null },
    hodlPsbtLast: null,
    hodlPsbtInsertOverall: () => { throw new Error("must not run without #psbt-out"); },
    hodlPsbtInspected: { "psbt-go": "stamp" },
    hodlSyncPsbtControls: () => { throw new Error("nothing was retired: the controls must not be synced"); },
  });
  vm.runInContext(extract("hodlPsbtClearRbfVerdict"), none);
  none.hodlPsbtClearRbfVerdict();
  assert.equal(none.hodlPsbtInspected["psbt-go"], "stamp");
});

test("retiring a verdict never turns the Overall line more favourable without a new Inspect", () => {
  // The Overall line on screen counted the verdict; the double for
  // hodlPsbtInsertOverall replaces it with the state the line would have
  // without the verdict, as the real function does.
  const retire = (shown, without) => {
    const makeLine = (state) => ({ dataset: { psbtOverallState: state }, removed: false, remove() { this.removed = true; } });
    let line = makeLine(shown);
    const out = {
      querySelector: (selector) => {
        if (selector === "[data-rbf-verdict]") return { remove() {} };
        if (selector === "[data-psbt-overall]") return line && !line.removed ? line : null;
        return null;
      },
    };
    const context = vm.createContext({
      document: { getElementById: (id) => (id === "psbt-out" ? out : null) },
      hodlPsbtLast: { rbf: { verdict: "red", entries: [] } },
      hodlPsbtInsertOverall: () => { line = makeLine(without); },
      hodlPsbtInspected: { "psbt-go": "stamp" },
      hodlSyncPsbtControls: () => {},
    });
    vm.runInContext(extract("hodlPsbtClearRbfVerdict"), context);
    context.hodlPsbtClearRbfVerdict();
    const held = context.hodlPsbtLast.overallHeld;
    if (line.removed) return "removed, held " + held;
    return held ? line.dataset.psbtOverallState + ", held " + held : line.dataset.psbtOverallState;
  };
  // A red or amber verdict over a passing audit: the line goes, it does not turn green.
  assert.equal(retire("bad", "ok"), "removed, held bad", "do-not-broadcast never becomes no-problems by an edit");
  assert.equal(retire("warn", "ok"), "removed, held warn", "a warning never becomes no-problems by an edit");
  assert.equal(retire("bad", "warn"), "removed, held bad", "do-not-broadcast never becomes a mere warning by an edit");
  // ("held bad"/"held warn": the run remembers the state that was on screen, so a
  // repaint does not bring a milder line back.)
  // The audit itself still says so: the line stays as it was.
  assert.equal(retire("bad", "bad"), "bad");
  assert.equal(retire("warn", "warn"), "warn");
  // A green or neutral verdict never changed the line: it stays.
  assert.equal(retire("ok", "ok"), "ok");
});

test("a repaint over an existing inspection puts the note on top, as the first paint does", () => {
  const { context } = rbfHarness([OURS_HEX]);
  const output = noteOutput("<div data-psbt-answer>answer</div><div data-audit-section>audit</div><div>inspection</div>");
  context.hodlPsbtPaintRbf(output, { verdict: "red", entries: [] }, "mainnet");
  const at = (hook) => output.html.indexOf(hook);
  assert.ok(at('data-rbf-verdict="red"') >= 0, "the note is painted");
  assert.ok(at('data-rbf-verdict="red"') < at("data-psbt-answer"), "the note comes before the answer block");
  assert.ok(at("data-psbt-answer") < at("data-audit-section"), "the answer block still comes before the audit");
  assert.ok(output.html.endsWith("<div data-psbt-answer>answer</div><div data-audit-section>audit</div><div>inspection</div>"), "nothing after it moved");
});

test("the Overall line is handed the verdict even when the note cannot be painted", () => {
  const { context } = rbfHarness([OURS_HEX]);
  const handed = [];
  context.hodlPsbtInsertOverall = (output, stored) => { handed.push(stored); };
  context.hodlPsbtPaintRbf(noteOutput(), { verdict: "red", entries: [] }, "mainnet");
  assert.deepEqual(handed, ["red"], "a normal paint hands the verdict over");
  const broken = { querySelector: () => null, insertAdjacentHTML() { throw new Error("paint failed"); } };
  assert.throws(() => context.hodlPsbtPaintRbf(broken, { verdict: "red", entries: [] }, "mainnet"), /paint failed/);
  assert.deepEqual(handed, ["red", "red"], "a failed paint still hands the verdict over");
});

test("a line that cannot be written never takes the verdict with it, and never leaves green", () => {
  const { context } = rbfHarness([OURS_HEX]);
  context.hodlPsbtRbfItemLine = () => { throw new Error("line failed"); };
  const red = noteOutput();
  context.hodlPsbtPaintRbf(red, { verdict: "red", entries: [{ code: "payment-removed", item: { code: "payment-removed" } }] }, "mainnet");
  assert.match(red.html, /data-rbf-verdict="red"/, "a red verdict is still painted");
  assert.doesNotMatch(red.html, /data-rbf-item=/, "without the list it could not write");
  const green = noteOutput();
  const greenRecord = { verdict: "green", entries: [{ code: "fee-increased", item: { code: "fee-increased" } }] };
  context.hodlPsbtPaintRbf(green, greenRecord, "mainnet");
  assert.match(green.html, /data-rbf-verdict="amber"/, "a green verdict whose lines fail is shown amber");
  assert.doesNotMatch(green.html, /data-rbf-verdict="green"/);
  // The record keeps the downgrade: a later repaint whose lines can be
  // written does not bring the green note back without a new Inspect.
  assert.equal(greenRecord.verdict, "amber");
  context.hodlPsbtRbfItemLine = () => "a line";
  const again = noteOutput();
  context.hodlPsbtPaintRbf(again, greenRecord, "mainnet");
  assert.match(again.html, /data-rbf-verdict="amber"/, "the repaint stays amber");
  assert.doesNotMatch(again.html, /data-rbf-verdict="green"/);
});

// --- an edit that changes nothing retires nothing ------------------------

test("the check hands over the trimmed original, and the run stores it", () => {
  const { original, replacement } = redPair();
  const { context, elements } = rbfHarness([OURS_HEX]);
  elements["psbt-rbf-original"].value = "  " + b64(original) + "\n";
  const keep = {};
  context.hodlPsbtPrependRbfCheck(noteOutput(), replacement, "psbt", "mainnet", keep);
  assert.equal(keep.original, b64(original), "the text the verdict was computed from, trimmed");
  const empty = rbfHarness();
  const none = { original: "stale" };
  empty.context.hodlPsbtPrependRbfCheck(noteOutput(), CLEAN.replacement, "psbt", "mainnet", none);
  assert.equal(none.original, "", "no original, nothing to compare against");
  const runStart = app.indexOf("function hodlRunPsbt(");
  const run = app.slice(runStart, app.indexOf("\nfunction ", runStart));
  assert.match(run, /hodlPsbtLast = \{[^}]*\brbfOriginal:/, "hodlRunPsbt stores the inspected original with the run");
});

test("typing that leaves the original as inspected keeps the verdict; a real edit retires it", () => {
  const retireWith = (event, { rbf = { verdict: "red", entries: [] } } = {}) => {
    let removed = 0, synced = 0;
    const note = { remove: () => { removed += 1; } };
    const out = { querySelector: (selector) => (selector === "[data-rbf-verdict]" ? note : null) };
    const context = vm.createContext({
      document: { getElementById: (id) => (id === "psbt-out" ? out : null) },
      hodlPsbtLast: { rbf, rbfOriginal: "ORIGINAL" },
      hodlPsbtInsertOverall: () => {},
      hodlPsbtInspected: { "psbt-go": "stamp" },
      hodlSyncPsbtControls: () => { synced += 1; },
    });
    vm.runInContext(extract("hodlPsbtClearRbfVerdict"), context);
    context.hodlPsbtClearRbfVerdict(event);
    return { removed, synced, record: context.hodlPsbtLast.rbf, stamp: context.hodlPsbtInspected["psbt-go"] };
  };
  const field = (value) => ({ target: { id: "psbt-rbf-original", value } });

  // A trailing space, a line break, leading blanks: the same transactions.
  for (const value of ["ORIGINAL", "ORIGINAL ", "\n ORIGINAL\n"]) {
    const kept = retireWith(field(value));
    assert.equal(kept.removed, 0, "the note stays for " + JSON.stringify(value));
    assert.notEqual(kept.record, null, "the record stays");
    assert.equal(kept.stamp, "stamp", "the run stamp stays: nothing changed");
    assert.equal(kept.synced, 0);
  }

  // Any other text is a different original: the verdict goes.
  for (const value of ["ORIGINALX", "ORIGINA", "", "original"]) {
    const gone = retireWith(field(value));
    assert.equal(gone.removed, 1, "the note is retired for " + JSON.stringify(value));
    assert.equal(gone.record, null);
    assert.equal(gone.stamp, undefined, "Inspect can run again");
  }

  // Every other caller retires without looking at the field: an upload, an
  // edit elsewhere in the card (called with no event), another field's event.
  assert.equal(retireWith(undefined).removed, 1);
  assert.equal(retireWith({ target: { id: "psbt-text", value: "ORIGINAL" } }).removed, 1);

  // With no record left, the same text does not hold a leftover note on screen.
  assert.equal(retireWith(field("ORIGINAL"), { rbf: null }).removed, 1);
});

// --- the card's input listener: keep while the stamp matches, clear once it differs ---

test("an Inspector edit that leaves the fields as inspected clears nothing", () => {
  const output = { childElementCount: 2, replaced: 0, replaceChildren() { this.replaced += 1; } };
  let cleared = 0, synced = 0;
  const context = vm.createContext({
    document: { getElementById: (id) => (id === "psbt-out" ? output : null) },
    hodlPsbtInspected: { "psbt-go": "STAMP" },
    hodlPsbtLast: { audit: { report: { verdict: "fail" } } },
    hodlPsbtCards: [{ go: "psbt-go" }],
    hodlPsbtRunStamp: () => "STAMP",
    hodlPsbtClearSignerAudit: () => { cleared += 1; },
    hodlSyncPsbtControls: () => { synced += 1; },
  });
  vm.runInContext(extract("hodlPsbtCardEdited"), context);
  context.hodlPsbtCardEdited();
  assert.equal(cleared, 0, "the verdicts stay");
  assert.equal(output.replaced, 0, "the result stays on screen");
  assert.notEqual(context.hodlPsbtLast, null, "the cached run stays");
  assert.equal(context.hodlPsbtInspected["psbt-go"], "STAMP", "the run stamp stays");
  assert.equal(synced, 0, "the controls are not synced: nothing changed");
});

test("an Inspector edit that changes the fields clears the whole result", () => {
  const output = { childElementCount: 2, replaced: 0, replaceChildren() { this.replaced += 1; } };
  let cleared = 0, synced = 0;
  const context = vm.createContext({
    document: { getElementById: (id) => (id === "psbt-out" ? output : null) },
    hodlPsbtInspected: { "psbt-go": "STAMP", "nonce-go": "OTHER" },
    hodlPsbtLast: { audit: { report: { verdict: "fail" } } },
    hodlPsbtCards: [{ go: "psbt-go" }],
    hodlPsbtRunStamp: () => "DIFFERENT",
    hodlPsbtClearSignerAudit: () => { cleared += 1; },
    hodlSyncPsbtControls: () => { synced += 1; },
  });
  vm.runInContext(extract("hodlPsbtCardEdited"), context);
  context.hodlPsbtCardEdited();
  assert.equal(cleared, 1, "the audit and fee-bump verdicts are retired");
  assert.equal(output.replaced, 1, "the whole result is emptied");
  assert.equal(context.hodlPsbtLast, null, "the cached run is dropped");
  assert.equal("psbt-go" in context.hodlPsbtInspected, false, "the run stamp is forgotten");
  assert.equal(context.hodlPsbtInspected["nonce-go"], "OTHER", "the other card's stamp is untouched");
  assert.equal(synced, 1, "the controls are synced once");
});

test("a result on screen with no run stamp is cleared too", () => {
  for (const shown of [{ childElementCount: 3 }, { childElementCount: 0, last: { audit: {} } }]) {
    const output = { childElementCount: shown.childElementCount, replaced: 0, replaceChildren() { this.replaced += 1; } };
    let cleared = 0, synced = 0;
    const context = vm.createContext({
      document: { getElementById: (id) => (id === "psbt-out" ? output : null) },
      hodlPsbtInspected: {},
      hodlPsbtLast: shown.last ?? null,
      hodlPsbtCards: [{ go: "psbt-go" }],
      hodlPsbtRunStamp: () => { throw new Error("nothing was inspected: the stamp must not be read"); },
      hodlPsbtClearSignerAudit: () => { cleared += 1; },
      hodlSyncPsbtControls: () => { synced += 1; },
    });
    vm.runInContext(extract("hodlPsbtCardEdited"), context);
    context.hodlPsbtCardEdited();
    assert.equal(cleared, 1, "the verdicts are retired");
    assert.equal(output.replaced, 1, "the result is emptied");
    assert.equal(context.hodlPsbtLast, null, "the cached run is dropped");
    assert.equal(synced, 1, "the controls are synced once");
  }
});

test("an edit with nothing inspected and nothing on screen does nothing", () => {
  const output = { childElementCount: 0, replaced: 0, replaceChildren() { this.replaced += 1; } };
  let cleared = 0, synced = 0;
  const context = vm.createContext({
    document: { getElementById: (id) => (id === "psbt-out" ? output : null) },
    hodlPsbtInspected: {},
    hodlPsbtLast: null,
    hodlPsbtCards: [{ go: "psbt-go" }],
    hodlPsbtRunStamp: () => { throw new Error("nothing was inspected: the stamp must not be read"); },
    hodlPsbtClearSignerAudit: () => { cleared += 1; },
    hodlSyncPsbtControls: () => { synced += 1; },
  });
  vm.runInContext(extract("hodlPsbtCardEdited"), context);
  context.hodlPsbtCardEdited();
  assert.equal(cleared, 0, "nothing is retired");
  assert.equal(output.replaced, 0, "nothing is emptied");
  assert.equal(synced, 0, "the controls are not synced");
});

test("a Nonce Inspector edit that leaves the fields as inspected clears nothing", () => {
  const output = { childElementCount: 2, replaced: 0, replaceChildren() { this.replaced += 1; } };
  let reset = 0, synced = 0;
  const context = vm.createContext({
    document: { getElementById: (id) => (id === "nonce-out" ? output : null) },
    hodlPsbtInspected: { "nonce-go": "STAMP" },
    hodlNonceLast: { kind: "psbt" },
    hodlPsbtCards: [{ go: "nonce-go" }],
    hodlPsbtRunStamp: () => "STAMP",
    hodlPsbtResetNonceInspection: () => { reset += 1; },
    hodlSyncPsbtControls: () => { synced += 1; },
  });
  vm.runInContext(extract("hodlNonceCardEdited"), context);
  context.hodlNonceCardEdited();
  assert.equal(reset, 0, "the nonce verdicts stay");
  assert.equal(output.replaced, 0, "the report stays on screen");
  assert.notEqual(context.hodlNonceLast, null, "the cached run stays");
  assert.equal(context.hodlPsbtInspected["nonce-go"], "STAMP", "the run stamp stays");
  assert.equal(synced, 0, "the controls are not synced: nothing changed");
});

test("a Nonce Inspector edit that changes the fields clears the whole report", () => {
  const output = { childElementCount: 2, replaced: 0, replaceChildren() { this.replaced += 1; } };
  let reset = 0, synced = 0;
  const context = vm.createContext({
    document: { getElementById: (id) => (id === "nonce-out" ? output : null) },
    hodlPsbtInspected: { "psbt-go": "OTHER", "nonce-go": "STAMP" },
    hodlNonceLast: { kind: "psbt" },
    hodlPsbtCards: [{ go: "nonce-go" }],
    hodlPsbtRunStamp: () => "DIFFERENT",
    hodlPsbtResetNonceInspection: () => { reset += 1; },
    hodlSyncPsbtControls: () => { synced += 1; },
  });
  vm.runInContext(extract("hodlNonceCardEdited"), context);
  context.hodlNonceCardEdited();
  assert.equal(output.replaced, 1, "the whole report is emptied");
  assert.equal(context.hodlNonceLast, null, "the cached run is dropped");
  assert.equal("nonce-go" in context.hodlPsbtInspected, false, "the run stamp is forgotten");
  assert.equal(context.hodlPsbtInspected["psbt-go"], "OTHER", "the Inspector's stamp is untouched");
  assert.equal(reset, 1, "the nonce inspection state is reset once");
  assert.equal(synced, 1, "the controls are synced once");
});

test("a nonce report on screen with no run stamp is cleared too", () => {
  for (const shown of [{ childElementCount: 3 }, { childElementCount: 0, last: { kind: "psbt" } }]) {
    const output = { childElementCount: shown.childElementCount, replaced: 0, replaceChildren() { this.replaced += 1; } };
    let reset = 0, synced = 0;
    const context = vm.createContext({
      document: { getElementById: (id) => (id === "nonce-out" ? output : null) },
      hodlPsbtInspected: {},
      hodlNonceLast: shown.last ?? null,
      hodlPsbtCards: [{ go: "nonce-go" }],
      hodlPsbtRunStamp: () => { throw new Error("nothing was inspected: the stamp must not be read"); },
      hodlPsbtResetNonceInspection: () => { reset += 1; },
      hodlSyncPsbtControls: () => { synced += 1; },
    });
    vm.runInContext(extract("hodlNonceCardEdited"), context);
    context.hodlNonceCardEdited();
    assert.equal(output.replaced, 1, "the report is emptied");
    assert.equal(context.hodlNonceLast, null, "the cached run is dropped");
    assert.equal(reset, 1, "the nonce inspection state is reset once");
    assert.equal(synced, 1, "the controls are synced once");
  }
});

test("a nonce edit with nothing inspected and nothing on screen does nothing", () => {
  const output = { childElementCount: 0, replaced: 0, replaceChildren() { this.replaced += 1; } };
  let reset = 0, synced = 0;
  const context = vm.createContext({
    document: { getElementById: (id) => (id === "nonce-out" ? output : null) },
    hodlPsbtInspected: {},
    hodlNonceLast: null,
    hodlPsbtCards: [{ go: "nonce-go" }],
    hodlPsbtRunStamp: () => { throw new Error("nothing was inspected: the stamp must not be read"); },
    hodlPsbtResetNonceInspection: () => { reset += 1; },
    hodlSyncPsbtControls: () => { synced += 1; },
  });
  vm.runInContext(extract("hodlNonceCardEdited"), context);
  context.hodlNonceCardEdited();
  assert.equal(reset, 0, "nothing is reset");
  assert.equal(output.replaced, 0, "nothing is emptied");
  assert.equal(synced, 0, "the controls are not synced");
});

test("the Inspector card's input listener clears the result only once the fields differ", () => {
  assert.match(app, /document\.getElementById\("psbt-card"\)\.addEventListener\("input", hodlPsbtCardEdited\);/);
  assert.doesNotMatch(app, /document\.getElementById\("psbt-card"\)\.addEventListener\("input", hodlPsbtClearSignerAudit\);/);
});

test("the note's address lookup uses the function app.js imports", () => {
  const start = app.indexOf("function hodlPsbtRbfShowScript(");
  const body = app.slice(start, app.indexOf("\nfunction ", start));
  const called = body.match(/let address = (\w+)\(/)[1];
  // Until 1.1.0 this called a name that existed only in this test's
  // harness, so the shipped page always fell back to the script hex.
  assert.ok(new RegExp("import \\{[^}]*\\b" + called + "\\b[^}]*\\} from \"\\./addresses\\.js\"").test(app), called + " is imported from addresses.js");
});

// --- the note prints the fee increase and the added inputs' total --------

// A replacement that adds one input next to the shared one; the added
// input's amount is proven by its full previous transaction
// (non_witness_utxo), the only proof the check accepts.
const addedInputBump = () => {
  const prevTx = buildRawTx({ inputs: [{ txid: TXID_B, vout: 0 }], outputs: [{ amount: 100000n, script: OURS }] });
  const prevTxid = sha256(sha256(serializeTx(parseRawTx(prevTx), false)));
  const unsigned = buildRawTx({
    inputs: [{ txid: TXID_A, vout: 0 }, { txid: prevTxid, vout: 0 }],
    outputs: [{ amount: 100000n, script: THEIRS }, { amount: 49000n, script: OURS }],
  });
  return { prevTx, unsigned };
};

test("a clean bump's note prints the fee increase and no added-inputs total", () => {
  const { result, html } = runRbf({ session: [OURS_HEX], originalText: b64(CLEAN.original), replacementBytes: CLEAN.replacement });
  assert.equal(result.verdict, "green");
  // Worked out from the fixture's own amounts: the inputs are shared, so
  // (inputs - outputs) grows by the original's output total minus the
  // replacement's.
  const increase = (100000n + 50000n) - (100000n + 49000n);
  assert.equal(increase, 1000n, "fixture arithmetic");
  assert.match(html, new RegExp(`data-rbf-fee-increase="${increase}"`));
  assert.doesNotMatch(html, /data-rbf-added-total/);
});

test("an added-input bump whose value goes to the fee is amber and prints its totals", () => {
  const { prevTx, unsigned } = addedInputBump();
  const replacement = buildPsbt(unsigned, [[], [psbtEntry(0, prevTx)]]);
  const { result, html } = runRbf({ session: [OURS_HEX], originalText: b64(CLEAN.original), replacementBytes: replacement });
  assert.equal(result.verdict, "amber");
  assert.deepEqual(Array.from(result.items, (item) => item.code), ["input-added", "change-decreased", "added-value-to-fee"]);
  // The added coin is worth 100,000 sats and the change drops by 1,000, so
  // the fee rises by the coin plus the drop.
  const increase = 100000n + (100000n + 50000n) - (100000n + 49000n);
  const added = 100000n;
  assert.equal(increase, 101000n, "fixture arithmetic");
  assert.equal(result.feeIncrease.sats, increase);
  assert.equal(result.addedTotal, added);
  assert.match(html, /data-rbf-verdict="amber"/);
  assert.match(html, /data-rbf-item="added-value-to-fee"/);
  assert.match(html, new RegExp(`data-rbf-fee-increase="${increase}"`));
  assert.match(html, new RegExp(`data-rbf-added-total="${added}"`));
});

test("a bump whose fee cannot be completed prints no fee increase", () => {
  const { unsigned } = addedInputBump();
  const witnessUtxo = concat(le64(100000n), writeVarint(OURS.length), OURS);
  const replacement = buildPsbt(unsigned, [[], [psbtEntry(1, witnessUtxo)]]);
  const { result, html } = runRbf({ session: [OURS_HEX], originalText: b64(CLEAN.original), replacementBytes: replacement });
  assert.equal(result.verdict, "amber");
  assert.ok(result.items.some((item) => item.code === "fee-incomplete"), "fixture: a bare witness_utxo claim leaves the fee incomplete");
  assert.ok(!result.items.some((item) => item.code === "added-value-to-fee"));
  assert.doesNotMatch(html, /data-rbf-item="added-value-to-fee"/);
  assert.doesNotMatch(html, /data-rbf-fee-increase/);
  assert.doesNotMatch(html, /data-rbf-added-total/);
});

test("a replacement that does not raise the fee prints no fee increase", () => {
  const { original, replacement } = psbtPair(
    [{ amount: 100000n, script: THEIRS }, { amount: 50000n, script: OURS }],
    [{ amount: 100000n, script: THEIRS }, { amount: 50000n, script: OURS }],
  );
  const { result, html } = runRbf({ session: [OURS_HEX], originalText: b64(original), replacementBytes: replacement });
  assert.equal(result.verdict, "amber");
  assert.ok(result.items.some((item) => item.code === "fee-not-increased"), "fixture: the fee did not increase");
  assert.doesNotMatch(html, /data-rbf-fee-increase/);
});

test("a stored added-value-to-fee verdict repaints after a reload and a language switch", () => {
  const { prevTx, unsigned } = addedInputBump();
  const replacement = buildPsbt(unsigned, [[], [psbtEntry(0, prevTx)]]);
  const { context, elements } = rbfHarness([OURS_HEX]);
  elements["psbt-rbf-original"].value = b64(CLEAN.original);
  const output = noteOutput();
  const keep = {};
  context.hodlPsbtPrependRbfCheck(output, replacement, "psbt", "mainnet", keep);
  assert.equal(keep.rbf.verdict, "amber");
  assert.ok(keep.rbf.entries.some((entry) => entry.code === "added-value-to-fee" && entry.item && entry.item.code === entry.code), "the new finding is stored language-neutrally");

  const sameLanguage = noteOutput();
  context.hodlPsbtPaintRbf(sameLanguage, keep.rbf, "mainnet");
  assert.equal(sameLanguage.html, output.html, "the repaint is byte-identical to the first paint");

  // A fresh harness stands for a reload; its marked translator stands for a
  // language switch. The stored item, not stored translated text, is painted.
  const marked = (text, params) => "«" + hodlT(text, params) + "»";
  const reloaded = rbfHarness([OURS_HEX], { hodlT: marked });
  const fresh = noteOutput();
  reloaded.context.hodlPsbtPaintRbf(fresh, keep.rbf, "mainnet");
  assert.match(fresh.html, /data-rbf-verdict="amber"/);
  assert.match(fresh.html, /data-rbf-fee-increase="101000"/);
  assert.match(fresh.html, /data-rbf-added-total="100000"/);
  const line = fresh.html.match(/<li data-rbf-item="added-value-to-fee">([^<]*)<\/li>/);
  assert.ok(line, "the stored code is painted again");
  assert.ok(line[1].startsWith("«") && line[1].endsWith("»"), "the line is translated at paint time");
  assert.ok(line[1].length > 2, "the line has text between the translator's marks");
});

test("the fee paragraph validates its numbers before printing them", () => {
  const { context } = rbfHarness();
  for (const fee of [{ sats: "12<3", added: null }, { sats: 5, added: null }]) {
    assert.doesNotMatch(context.hodlPsbtRbfNote("green", [], fee), /data-rbf-fee-increase/);
  }
  const note = context.hodlPsbtRbfNote("green", [], { sats: "1000", added: "1<0" });
  assert.match(note, /data-rbf-fee-increase="1000"/);
  assert.doesNotMatch(note, /data-rbf-added-total/);
});
