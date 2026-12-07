// Watch-only descriptor QR payload and multisig key-origin parsing.
// Run with `npm test`.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, unlinkSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const app = readFileSync(join(root, "src/js/app.js"), "utf8");
function specText(value) {
  if (value == null || value === "") return "";
  if (typeof value === "string") return value;
  if (value && typeof value.key === "string") {
    // English-as-key: the spec key is already the English text.
    let text = value.key;
    if (value.vars) text = text.replace(/\{(\w+)\}/g, (_, n) => (value.vars[n] == null ? `{${n}}` : String(value.vars[n])));
    return text;
  }
  return String(value);
}

function extract(startNeedle, endNeedle) {
  const start = app.indexOf(startNeedle);
  const end = app.indexOf(endNeedle, start);
  if (start < 0 || end < 0) throw new Error(`extract failed: ${startNeedle}`);
  return app.slice(start, end);
}

function loadFunction(name) {
  const start = app.indexOf(`function ${name}(`);
  if (start < 0) throw new Error(`missing ${name}`);
  let depth = 0;
  for (let i = app.indexOf("{", start); i < app.length; i++) {
    if (app[i] === "{") depth++;
    else if (app[i] === "}" && --depth === 0) return app.slice(start, i + 1);
  }
  throw new Error(`unterminated ${name}`);
}

const INPUT_CHARSET =
  "0123456789()[],'/*abcdefgh@:$%{}IJKLMNOPQRSTUVWXYZ&+-.;<=>?!^_|~ijklmnopqrstuvwxyzABCDEFGH`JKLMNOPQRSTUVWXYZ";
const CHECKSUM_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

function descsumPolymod(symbols) {
  const GEN = [0xf5dee143af, 0x119f81b3da, 0x1010f5c26, 0x1d077e62e, 0x1077d1d3ea];
  let chk = 1n;
  for (const value of symbols) {
    const top = chk >> 35n;
    chk = ((chk & 0x7ffffffffn) << 5n) ^ BigInt(value);
    for (let i = 0; i < 5; i++) if ((top >> BigInt(i)) & 1n) chk ^= BigInt(GEN[i]);
  }
  return chk;
}

function descsumExpand(s) {
  const groups = [];
  const symbols = [];
  for (const character of s) {
    const index = INPUT_CHARSET.indexOf(character);
    if (index < 0) throw new Error(`Invalid descriptor character: ${character}`);
    symbols.push(index & 31);
    groups.push(index >> 5);
    if (groups.length === 3) {
      symbols.push(groups[0] * 9 + groups[1] * 3 + groups[2]);
      groups.length = 0;
    }
  }
  if (groups.length === 1) symbols.push(groups[0]);
  else if (groups.length === 2) symbols.push(groups[0] * 9 + groups[1] * 3);
  return symbols;
}

function independentChecksum(body) {
  const symbols = descsumExpand(body).concat([0, 0, 0, 0, 0, 0, 0, 0]);
  const polymod = descsumPolymod(symbols) ^ 1n;
  let checksum = "";
  for (let i = 0; i < 8; i++) checksum += CHECKSUM_CHARSET[Number((polymod >> BigInt(5 * (7 - i))) & 31n)];
  return checksum;
}

function loadSlice(startNeedle, endNeedle, extra) {
  const path = join(root, "test", `.descriptor-slice-${Math.random().toString(16).slice(2)}.mjs`);
  writeFileSync(path, `${extra ?? ""}\n${extract(startNeedle, endNeedle)}\n`);
  return path;
}

const originPath = loadSlice(
  "function hodlFilterXpub",
  "// The descriptor import panel imports a whole multisig descriptor at once",
  `import { readFileSync } from "node:fs";
function hodlT(key, vars) {
  let text = key;
  if (vars) text = text.replace(/\\{(\\w+)\\}/g, (_, n) => (vars[n] == null ? "{" + n + "}" : String(vars[n])));
  return text;
}
function hodlNote(key, vars) { return vars == null ? { key } : { key, vars }; }
function hodlError(key, vars) {
  const err = new Error(hodlT(key, vars));
  err.hodlSpec = vars == null ? { key } : { key, vars };
  return err;
}
const hodlMaxPurpose = 2147483647;
const hodlCoinTypeFromNetwork = (network) => network === 'mainnet' ? 0 : 1;
${loadFunction("hodlStripDescriptorChecksum")}
function hodlParseExtendedKey(key) { return { xkey: key, depth: 0, node: { depth: 0 } }; }
export { hodlFilterXpub, hodlNormalizeOriginPath, hodlParseKeyOrigin, hodlDescriptorKeyExpressions, hodlParseMultisigCosigner, hodlOriginPathIndexes, hodlOriginMatchesParsedKey, hodlMultisigPurposeIndex, hodlOriginScriptError, hodlMultisigAccountNumber, hodlSummarizeMultisigAccounts, hodlMultisigAccountWarning, hodlMultisigOriginScriptKind, hodlMultisigScriptEvidence, hodlSummarizeMultisigScriptKinds };`,
);
const {
  hodlFilterXpub,
  hodlNormalizeOriginPath,
  hodlParseKeyOrigin,
  hodlDescriptorKeyExpressions,
  hodlParseMultisigCosigner,
  hodlOriginPathIndexes,
  hodlOriginMatchesParsedKey,
  hodlMultisigPurposeIndex,
  hodlOriginScriptError,
  hodlMultisigAccountNumber,
  hodlSummarizeMultisigAccounts,
  hodlMultisigAccountWarning,
  hodlMultisigOriginScriptKind,
  hodlMultisigScriptEvidence,
  hodlSummarizeMultisigScriptKinds,
} = await import(pathToFileURL(originPath).href);
unlinkSync(originPath);

const msigBranchPrelude = `
let hodlTestBranchWindow = { start: 0, range: 2 };
function hodlReadBranchWindow() { return hodlTestBranchWindow; }
function hodlTText(key, vars) {
  let text = key;
  if (vars) text = text.replace(/\\{(\\w+)\\}/g, (_, n) => (vars[n] == null ? "{" + n + "}" : String(vars[n])));
  return text;
}
function setHodlTestBranchWindow(start, range) { hodlTestBranchWindow = { start, range }; }
function hodlMsigKeyParts() { return {}; }
export { hodlMsigBranchWindowError, setHodlTestBranchWindow };
`;
const msigBranchPath = loadSlice(
  "function hodlMsigBranchWindowError",
  "function hodlMsigPathComponentLabel",
  msigBranchPrelude,
);
const { hodlMsigBranchWindowError, setHodlTestBranchWindow } = await import(pathToFileURL(msigBranchPath).href);
unlinkSync(msigBranchPath);


const checksumPrelude = `
const INPUT_CHARSET = ${JSON.stringify(INPUT_CHARSET)};
const CHECKSUM_CHARSET = ${JSON.stringify(CHECKSUM_CHARSET)};
${descsumPolymod.toString()}
${descsumExpand.toString()}
${independentChecksum.toString()}
function hodlDescriptorWithChecksum(body){return body+"#"+independentChecksum(body)}
export { hodlStripDescriptorChecksum, hodlWatchOnlyMultipathDescriptor, hodlDescriptorWithChecksum };
`;
const multipathPath = loadSlice(
  "function hodlStripDescriptorChecksum",
  "function hodlDescriptorQrSvg",
  checksumPrelude,
);
const { hodlWatchOnlyMultipathDescriptor, hodlDescriptorWithChecksum } = await import(pathToFileURL(multipathPath).href);
unlinkSync(multipathPath);
test("filter keeps descriptor origin punctuation", () => {
  const raw = "[73c5da0a/48h/1h/0h/2h]tpubABC";
  assert.equal(hodlFilterXpub(raw), raw);
  assert.equal(hodlFilterXpub("[73c5da0a/48'/1'/0'/2']tpubABC"), "[73c5da0a/48'/1'/0'/2']tpubABC");
  // A trailing wildcard survives the field filter so the parser can see it.
  assert.equal(hodlFilterXpub(`${raw}/0/*`), `${raw}/0/*`);
});

test("origin parse normalizes apostrophes and strips /0/*", () => {
  assert.equal(hodlNormalizeOriginPath("m/48'/1'/0'/2'"), "48h/1h/0h/2h");
  const parsed = hodlParseKeyOrigin(
    "[73c5da0a/48h/1h/0h/2h]tpubDFH9dgzveyD8zTbPUFuLrGmCydNvxehyNdUXKJAQN8x4aZ4j6UZqGfnqFrD4NqyaTVGKbvEW54tsvPTK2UoSbCC1PJY8iCNiwTL3RWZEheQ/0/*",
  );
  assert.equal(parsed.origin.fingerprint, "73c5da0a");
  assert.equal(parsed.origin.path, "48h/1h/0h/2h");
  assert.match(parsed.key, /^tpubDFH9/);
  assert.equal(hodlParseKeyOrigin("tpubABC").origin, null);
});

test("origin parse tolerates branch wildcards and lone trailing slashes as decoration", () => {
  const body = "[73c5da0a/48h/1h/0h/2h]tpubDFH9dgzveyD8zTbPUFuLrGmCydNvxehyNdUXKJAQN8x4aZ4j6UZqGfnqFrD4NqyaTVGKbvEW54tsvPTK2UoSbCC1PJY8iCNiwTL3RWZEheQ";
  const bare = hodlParseKeyOrigin(body);
  for (const suffix of ["/0/*", "/<0;1>/*", "/", "/0/*/"]) {
    const parsed = hodlParseKeyOrigin(body + suffix);
    assert.equal(parsed.key, bare.key, `suffix ${suffix} was not fully stripped`);
    assert.deepEqual(parsed.origin, bare.origin, `suffix ${suffix} changed the origin`);
    assert.equal(parsed.derivationPath, "", `suffix ${suffix} must not become a derivation path`);
  }
});

test("origin parse honors a trailing numeric path, with or without decoration", () => {
  const body = "[73c5da0a/48h/1h/0h/2h]tpubDFH9dgzveyD8zTbPUFuLrGmCydNvxehyNdUXKJAQN8x4aZ4j6UZqGfnqFrD4NqyaTVGKbvEW54tsvPTK2UoSbCC1PJY8iCNiwTL3RWZEheQ";
  assert.equal(hodlParseKeyOrigin(body + "/0/1/0").derivationPath, "0/1/0");
  // A trailing slash alone is decoration; the path ahead of it still applies.
  assert.equal(hodlParseKeyOrigin(body + "/0/1/0/").derivationPath, "0/1/0");
  // A wildcard path is read the way the descriptor importer reads it: the
  // last plain step ahead of the wildcard is the branch and the steps before
  // it the signer's fixed path — xpub…/1/0/* is branch 0 below /1, not a
  // fixed /1/0 with the form's own branch added underneath.
  assert.equal(hodlParseKeyOrigin(body + "/1/0/*").derivationPath, "1");
  assert.equal(hodlParseKeyOrigin(body + "/1/0/*").branch, 0);
  assert.equal(hodlParseKeyOrigin(body + "/0/0/20/*").derivationPath, "0/0");
  assert.equal(hodlParseKeyOrigin(body + "/0/0/20/*").branch, 20);
  // A multipath step supplies the branches itself; the fixed path is what
  // precedes it.
  assert.equal(hodlParseKeyOrigin(body + "/0/0/20/<0;1>/*").derivationPath, "0/0/20");
  assert.equal(hodlParseKeyOrigin(body + "/0/0/20/<0;1>/*").branch, null);
  assert.deepEqual(hodlParseKeyOrigin(body + "/0/0/20/<0;1>/*").branches, [0, 1]);
  assert.deepEqual(hodlParseKeyOrigin(body + "/<2;3>/*").branches, [2, 3]);
  assert.deepEqual(hodlParseKeyOrigin(body + "/<0;1>/*").branches, [0, 1]);
  assert.equal(hodlParseKeyOrigin(body + "/5/*").branches, null);
  // A sole step ahead of the wildcard is that branch: /5/* is branch 5 with
  // no fixed path, /0/* and /1/* are the receive and change branches.
  assert.equal(hodlParseKeyOrigin(body + "/5/*").derivationPath, "");
  assert.equal(hodlParseKeyOrigin(body + "/5/*").branch, 5);
  assert.equal(hodlParseKeyOrigin(body + "/0/*").derivationPath, "");
  assert.equal(hodlParseKeyOrigin(body + "/0/*").branch, 0);
  assert.equal(hodlParseKeyOrigin(body + "/1/*").branch, 1);
  // Without a wildcard nothing is a branch: a manually appended child path
  // is honored in full, and a hardened last step stays in the path where
  // the unhardened-path check refuses it instead of being dropped.
  assert.equal(hodlParseKeyOrigin(body + "/0/1/0").branch, null);
  assert.equal(hodlParseKeyOrigin(body + "/0/1h/*").derivationPath, "0/1h");
  assert.equal(hodlParseKeyOrigin(body + "/0/1h/*").branch, null);
  // BIP45 keeps its cosigner step ahead of the branch: key/0/<branch>/*.
  const bip45 = "[73c5da0a/45h]tpubDFH9dgzveyD8zTbPUFuLrGmCydNvxehyNdUXKJAQN8x4aZ4j6UZqGfnqFrD4NqyaTVGKbvEW54tsvPTK2UoSbCC1PJY8iCNiwTL3RWZEheQ";
  assert.equal(hodlParseKeyOrigin(bip45 + "/0/0/*").derivationPath, "");
  assert.equal(hodlParseKeyOrigin(bip45 + "/0/0/*").branch, 0);
  assert.equal(hodlParseKeyOrigin(bip45 + "/0/1/*").branch, 1);
  assert.throws(() => hodlParseKeyOrigin(bip45 + "/3/0/*"), /BIP45/);
  // Malformed shapes fail loudly instead of being mangled.
  assert.throws(() => hodlParseKeyOrigin(body + "/0/*/1"), /wildcard/);
  assert.throws(() => hodlParseKeyOrigin(body + "/0/foo/1"), /Trailing path steps/);
  assert.throws(() => hodlParseKeyOrigin(body + "/0/1/<0;1>/<2;3>"), /Only one multipath/);
  assert.throws(() => hodlParseKeyOrigin(body + "/0/<0;1>/2"), /must be the last trailing path step/);
});

test("the co-signer card, not the origin, decides whether the BIP45 cosigner step is read", () => {
  const text = "[73c5da0a/45h]xpubABC/0/0/*";
  const custom = hodlParseMultisigCosigner(text, "custom");
  assert.equal(custom.derivationPath, "0");
  assert.equal(custom.branch, 0);
  assert.equal(hodlParseMultisigCosigner(text, "bip45").derivationPath, "");
  assert.equal(hodlParseMultisigCosigner(text, "bip45").branch, 0);
  assert.equal(hodlParseMultisigCosigner(text).derivationPath, "");
  assert.equal(hodlParseMultisigCosigner(text).branch, 0);

  const fixed = hodlParseMultisigCosigner("[73c5da0a/45h]xpubABC/3/0/*", "custom");
  assert.equal(fixed.derivationPath, "3");
  assert.equal(fixed.branch, 0);
  assert.throws(() => hodlParseMultisigCosigner("[73c5da0a/45h]xpubABC/3/0/*", "bip45"), /BIP45/);

  const cardBip45 = hodlParseMultisigCosigner("[73c5da0a/48h/0h/0h/2h]xpubABC/0/0/*", "bip45");
  assert.equal(cardBip45.derivationPath, "");
  assert.equal(cardBip45.branch, 0);
});

const BIP45_VECTOR_KEY = "[4ba43603/45h]xpub68Sk9CE4iDfkycqLqvfH9fYkidbuzPzwnasaazMtJQeR3iNVFFqgtaiECtKbs29FXzordUi1ANqogtZQ9WbgLjer3RuEAWpYjCkGyKdo7Ft";
const hodlMsigDescriptorKeyText = new Function(
  "hodlParseMultisigCosigner",
  `${loadFunction("hodlMsigDescriptorKeyText")}\nreturn hodlMsigDescriptorKeyText;`,
)(hodlParseMultisigCosigner);

test("a co-signer field refuses a descriptor key expression read only in part", () => {
  assert.throws(
    () => hodlParseMultisigCosigner(`sh(wpkh(${BIP45_VECTOR_KEY}/0//0/*))`, "bip45"),
    /Part of this descriptor's key expression could not be read\./,
  );
});

test("BIP45 origin parse keeps public steps and still requires plain cosigner 0", () => {
  const multipath = hodlParseKeyOrigin(`${BIP45_VECTOR_KEY}/0/0/<0;1>/*`);
  assert.equal(multipath.derivationPath, "0");
  assert.deepEqual(multipath.branches, [0, 1]);

  const single = hodlParseKeyOrigin(`${BIP45_VECTOR_KEY}/5/0/0/*`);
  assert.equal(single.derivationPath, "5");
  assert.equal(single.branch, 0);

  for (const tail of ["/3/0/*", "/2147483647/0/*", "/0h/0/*", "/0/*", "/1/2/1/*"]) {
    assert.throws(() => hodlParseKeyOrigin(`${BIP45_VECTOR_KEY}${tail}`), /BIP45/, tail);
  }
});

test("BIP45 row parsing agrees with descriptor import on public steps and branches", () => {
  for (const tail of ["/0/<0;1>/*", "/0/0/<0;1>/*", "/7/0/1/*", "/0/0/20/*"]) {
    const expression = `${BIP45_VECTOR_KEY}${tail}`;
    const parsed = hodlParseKeyOrigin(expression);
    const imported = hodlMsigDescriptorKeyText(expression, 0);
    const importedPath = imported.key.slice(BIP45_VECTOR_KEY.length).replace(/^\//, "");
    const parsedBranch = parsed.branch === null ? parsed.branches.join(";") : String(parsed.branch);
    assert.equal(parsed.derivationPath, importedPath, tail);
    assert.equal(parsedBranch, imported.branch, tail);
  }
  const emptyStep = `${BIP45_VECTOR_KEY}/7//0/0/*`;
  assert.throws(() => hodlParseKeyOrigin(emptyStep), /empty step \(\/\/\)/);
  assert.throws(() => hodlMsigDescriptorKeyText(emptyStep, 0));
});

test("co-signer branch window refuses multipath branches outside it", () => {
  const body = "[73c5da0a/48h/1h/0h/2h]tpubDFH9dgzveyD8zTbPUFuLrGmCydNvxehyNdUXKJAQN8x4aZ4j6UZqGfnqFrD4NqyaTVGKbvEW54tsvPTK2UoSbCC1PJY8iCNiwTL3RWZEheQ";
  const outside = hodlParseKeyOrigin(body + "/<2;3>/*");
  assert.match(specText(hodlMsigBranchWindowError(null, outside)), /branches 2 and 3.*0-1/);
  assert.equal(hodlMsigBranchWindowError(null, hodlParseKeyOrigin(body + "/<0;1>/*")), "");
  setHodlTestBranchWindow(2, 2);
  assert.equal(hodlMsigBranchWindowError(null, outside), "");
  setHodlTestBranchWindow(0, 2);
  assert.match(specText(hodlMsigBranchWindowError(null, hodlParseKeyOrigin(body + "/5/*"))), /branch 5/);
});

test("co-signer branch window requires multipath branches in window order", () => {
  const parsed = (branches) => ({ branches });
  const single = (branch) => ({ branch });
  setHodlTestBranchWindow(0, 2);
  assert.equal(hodlMsigBranchWindowError(null, parsed([0, 1])), "");
  assert.match(specText(hodlMsigBranchWindowError(null, parsed([1, 0]))), /branches 1 and 0 in that order/);
  assert.match(specText(hodlMsigBranchWindowError(null, parsed([2, 3]))), /branches 2 and 3 in that order/);
  setHodlTestBranchWindow(2, 2);
  assert.equal(hodlMsigBranchWindowError(null, parsed([2, 3])), "");
  assert.match(specText(hodlMsigBranchWindowError(null, parsed([3, 2]))), /branches 3 and 2 in that order/);
  setHodlTestBranchWindow(0, 3);
  assert.match(specText(hodlMsigBranchWindowError(null, parsed([0, 1]))), /branches 0 and 1 in that order/);
  assert.equal(hodlMsigBranchWindowError(null, parsed([0, 1, 2])), "");
  setHodlTestBranchWindow(0, 2);
  assert.equal(
    specText(hodlMsigBranchWindowError(null, parsed([1, 0]))),
    "This key's descriptor uses branches 1 and 0 in that order; the form derives branches 0-1 in order. Change the branch window or import the full descriptor.",
  );
  // A malformed list the parser never produces is refused, not waved through.
  assert.match(specText(hodlMsigBranchWindowError(null, { branches: [] })), /in that order/);
  assert.match(specText(hodlMsigBranchWindowError(null, { branches: [0, NaN] })), /in that order/);
  // A plain single-branch key follows the same rule: branch 1 is inside
  // but does not fill the window, and branch 5 is outside it.
  assert.match(specText(hodlMsigBranchWindowError(null, single(1))), /uses only branch 1; the form derives branches 0-1/);
  assert.match(specText(hodlMsigBranchWindowError(null, single(5))), /branch 5, outside the form's branch window 0-1/);
});

test("co-signer branch window requires one declared branch to fill it", () => {
  const body = "[73c5da0a/48h/1h/0h/2h]tpubABC";
  const parse = (tail) => hodlParseKeyOrigin(body + tail);
  const onlyBranch = (branch, from, to) =>
    `This key's descriptor uses only branch ${branch}; the form derives branches ${from}-${to}. Set the branch window to branch ${branch} only, or import the full descriptor.`;
  setHodlTestBranchWindow(0, 2);
  const zero = parse("/0/*"), multipathZero = parse("/<0>/*");
  const zeroMessage = onlyBranch(0, 0, 1);
  assert.equal(specText(hodlMsigBranchWindowError(null, zero)), zeroMessage);
  assert.equal(specText(hodlMsigBranchWindowError(null, multipathZero)), zeroMessage);
  setHodlTestBranchWindow(0, 1);
  assert.equal(hodlMsigBranchWindowError(null, zero), "");
  assert.equal(hodlMsigBranchWindowError(null, multipathZero), "");
  setHodlTestBranchWindow(1, 1);
  assert.equal(hodlMsigBranchWindowError(null, parse("/1/*")), "");
  setHodlTestBranchWindow(0, 2);
  assert.equal(specText(hodlMsigBranchWindowError(null, parse("/1/*"))), onlyBranch(1, 0, 1));
  assert.equal(
    specText(hodlMsigBranchWindowError(null, parse("/5/*"))),
    "This key's descriptor uses branch 5, outside the form's branch window 0-1. Change the branch window or import the full descriptor.",
  );
  assert.equal(hodlMsigBranchWindowError(null, parse("")), "");
  setHodlTestBranchWindow(7, 3);
  assert.equal(hodlMsigBranchWindowError(null, parse("")), "");
  setHodlTestBranchWindow(0, 2);
  assert.equal(hodlMsigBranchWindowError(null, parse("/<0;1>/*")), "");
});

// The wildcard tail a pasted key declares stays in the key field, so the
// declaration is read from the row's own parse on every sync, rebuild and
// restore; a key with no wildcard keeps its bare key.
const msigSyncPrelude = `
${loadFunction("hodlNormalizeOriginPath")}
${loadFunction("hodlParseKeyTail")}
${loadFunction("hodlParseKeyOrigin")}
${loadFunction("hodlMsigKeyParts")}
${loadFunction("hodlMsigFieldParts")}
${loadFunction("hodlMsigWildcardTail")}
${loadFunction("hodlMsigBranchWindowError")}
${loadFunction("hodlMsigRowValue")}
function hodlError(key, vars) { return new Error(typeof key === "string" ? key : key.key); }
let hodlTestDescriptorExpressions = null;
function hodlDescriptorKeyExpressions() { return hodlTestDescriptorExpressions; }
function setHodlTestDescriptorExpressions(value) { hodlTestDescriptorExpressions = value; }
let hodlTestBranchWindow = { start: 0, range: 2 };
function hodlReadBranchWindow() { return hodlTestBranchWindow; }
function setHodlTestBranchWindow(start, range) { hodlTestBranchWindow = { start, range }; }
let hodlTestMsigRows = [];
function setHodlTestMsigRows(rows) { hodlTestMsigRows = rows; }
const document = { querySelectorAll(selector) { return selector === "#msig-keys .msig-key-row" ? hodlTestMsigRows : []; } };
function hodlTText(key, vars) {
  let text = key;
  if (vars) text = text.replace(/\\{(\\w+)\\}/g, (_, n) => (vars[n] == null ? "{" + n + "}" : String(vars[n])));
  return text;
}
function hodlDefaultMsigFullPath() { return "48h/0h/0h/2h"; }
function hodlParseCustomDerivationPath(value) {
  return { path: String(value ?? ""), components: String(value ?? "").split("/").filter((step) => step !== "").map((step) => {
    let match = step.match(/^(\\d+)([hH']?)$/);
    return match ? { index: Number(match[1]), hardened: Boolean(match[2]) } : { index: step, hardened: false };
  }) };
}
function hodlMsigRowSpec(row) {
  let selected = row?.querySelector("[data-msig-spec]")?.value;
  if (selected) return selected;
  if (row?.dataset?.msigAppliedSpec) return row.dataset.msigAppliedSpec;
  let pathField = String(row?.querySelector(".msig-full-path")?.value || "");
  if (/^45(?:h|')?$/.test(pathField)) return "bip45";
  let text = row?.querySelector("textarea")?.value || "", originPath = "";
  if (text.startsWith("[")) originPath = text.slice(1).split("]")[0].split("/").slice(1).join("/");
  return /^45(?:h|')?$/.test(originPath) ? "bip45" : "custom";
}
function hodlOriginPathComponent(index, hardened) { return String(index) + (hardened ? "h" : ""); }
function hodlMsigFullPath(parsed) { return parsed.derivationPath ? parsed.origin.path + "/" + parsed.derivationPath : parsed.origin.path; }
function hodlRenderMsigPathComponents() {}
// The fixture tpub is a BIP48 account key at depth 4; the real parser reads
// that depth from the key itself, so a bare key's depth is set per test. A
// key with a tail fails exactly where the real decoder fails: base58check
// has no "/" or "*".
let hodlTestBareKeyDepth = 4;
function setHodlTestBareKeyDepth(depth) { hodlTestBareKeyDepth = depth; }
function hodlParseMultisigCosigner(raw, spec) {
  let parts = hodlParseKeyOrigin(raw, spec == null ? undefined : spec === "bip45");
  if (parts.key.includes("/") || parts.key.includes("*")) throw new Error("Invalid extended key.");
  let depth = parts.origin ? parts.origin.path.split("/").length : hodlTestBareKeyDepth;
  return { origin: parts.origin, xkey: parts.key, derivationPath: parts.derivationPath, branch: parts.branch, branches: parts.branches, bareWildcard: parts.bareWildcard, depth, node: { depth } };
}
export { hodlSyncMsigRowPathFromKey, hodlMsigRowValue, hodlMsigKeyParts, hodlMsigFieldParts, hodlMsigBranchWindowError, setHodlTestBranchWindow, setHodlTestBareKeyDepth, setHodlTestMsigRows, setHodlTestDescriptorExpressions };
`;
const msigSyncPath = loadSlice("function hodlSyncMsigRowPathFromKey", "function hodlApplyMsigRowPath", msigSyncPrelude);
const {
  hodlSyncMsigRowPathFromKey,
  hodlMsigRowValue,
  hodlMsigKeyParts,
  hodlMsigFieldParts,
  hodlMsigBranchWindowError: hodlMsigSyncBranchWindowError,
  setHodlTestBranchWindow: setHodlTestSyncBranchWindow,
  setHodlTestBareKeyDepth: setHodlTestSyncBareKeyDepth,
  setHodlTestMsigRows,
  setHodlTestDescriptorExpressions,
} = await import(pathToFileURL(msigSyncPath).href);
unlinkSync(msigSyncPath);

const msigApplyPrelude = `${msigSyncPrelude.replace(/export \{[^}]+\};\s*$/, "")}
let hodlTestRederivedKey = "";
function hodlRederiveMsigRowKey() { return hodlTestRederivedKey; }
function setHodlTestRederivedKey(value) { hodlTestRederivedKey = value; }
export { hodlApplyMsigRowPath, setHodlTestRederivedKey, setHodlTestBareKeyDepth };
`;
const msigApplyPath = loadSlice("function hodlApplyMsigRowPath", "function hodlPickMsigSessionKey", msigApplyPrelude);
const { hodlApplyMsigRowPath, setHodlTestRederivedKey, setHodlTestBareKeyDepth: setHodlTestApplyBareKeyDepth } = await import(pathToFileURL(msigApplyPath).href);
unlinkSync(msigApplyPath);

const msigSpecPrelude = `${msigSyncPrelude.replace(/export \{[^}]+\};\s*$/, "")}
${loadFunction("hodlSyncMsigRowPathFromKey")}
let hodlTestSpecPath = "";
function setHodlTestSpecPath(value) { hodlTestSpecPath = value; }
function hodlSyncMsigRowSpec(row) { row.dataset.msigAppliedSpec = hodlMsigRowSpec(row); }
function hodlMsigRowSpecPath() { return hodlTestSpecPath; }
let hodlTestSpecRederivedKey = "";
function hodlRederiveMsigRowKey() { return hodlTestSpecRederivedKey; }
function setHodlTestSpecRederivedKey(value) { hodlTestSpecRederivedKey = value; }
let hodlTestPathApplied = 0;
function hodlApplyMsigRowPath() { hodlTestPathApplied += 1; }
function hodlTestPathAppliedCount() { return hodlTestPathApplied; }
function hodlUpdateMsigScriptDetection() {}
function hodlCheckXpub() {}
function hodlInvalidateMsig() {}
function hodlSyncMsigClearButton() {}
export { hodlApplyMsigRowSpec, setHodlTestSpecPath, setHodlTestSpecRederivedKey, hodlTestPathAppliedCount, setHodlTestBareKeyDepth };
`;
const msigSpecPath = loadSlice("function hodlApplyMsigRowSpec", "function hodlDefaultMsigFullPath", msigSpecPrelude);
const { hodlApplyMsigRowSpec, setHodlTestSpecPath, setHodlTestSpecRederivedKey, hodlTestPathAppliedCount, setHodlTestBareKeyDepth: setHodlTestSpecBareKeyDepth } = await import(pathToFileURL(msigSpecPath).href);
unlinkSync(msigSpecPath);

function msigSyncRow(value) {
  const field = (initial) => ({
    value: initial ?? "",
    attributes: {},
    classList: { add() {}, remove() {}, toggle() {} },
    setAttribute(name, value) { this.attributes[name] = String(value); },
    getAttribute(name) { return this.attributes[name] ?? null; },
    dispatchEvent() {},
  });
  const row = {
    dataset: {},
    key: field(value),
    fingerprint: field(""),
    path: field(""),
    help: { textContent: "" },
    spec: field(""),
    querySelector(selector) {
      if (selector === "textarea") return row.key;
      if (selector === "[data-msig-spec]") return row.spec;
      if (selector === ".msig-master-fingerprint") return row.fingerprint;
      if (selector === ".msig-full-path") return row.path;
      if (selector === ".msig-full-path-help") return row.help;
      return null;
    },
  };
  return row;
}
const MSIG_SYNC_ORIGIN = "[73c5da0a/48h/1h/0h/2h]";
const MSIG_SYNC_KEY = `${MSIG_SYNC_ORIGIN}tpubDFH9dgzveyD8zTbPUFuLrGmCydNvxehyNdUXKJAQN8x4aZ4j6UZqGfnqFrD4NqyaTVGKbvEW54tsvPTK2UoSbCC1PJY8iCNiwTL3RWZEheQ`;
const MSIG_SYNC_BARE = MSIG_SYNC_KEY.slice(MSIG_SYNC_ORIGIN.length);

test("a pasted branch stays in the key field and the row value through every sync", () => {
  setHodlTestSyncBranchWindow(0, 1);
  const row = msigSyncRow(`${MSIG_SYNC_KEY}/0/*`);
  hodlSyncMsigRowPathFromKey(row);
  assert.equal(row.key.value, `${MSIG_SYNC_BARE}/0/*`, "the key field keeps the declared branch");
  assert.equal(row.fingerprint.value, "73c5da0a", "the origin moved to the fingerprint field");
  assert.equal(row.path.value, "48h/1h/0h/2h", "the origin moved to the path field");
  assert.equal(hodlMsigSyncBranchWindowError(row, hodlMsigKeyParts(row.key.value)), "", "branch 0 is inside the window");
  assert.ok(hodlMsigRowValue(row).endsWith(`${MSIG_SYNC_BARE}/0/*`), "the row value carries the branch");
  // A no-op edit, a fingerprint edit or a rebuild runs the same sync again.
  hodlSyncMsigRowPathFromKey(row);
  assert.equal(row.key.value, `${MSIG_SYNC_BARE}/0/*`, "the second sync writes the same text back");
  assert.equal(row.fingerprint.value, "73c5da0a", "the second sync leaves the fingerprint alone");
  assert.equal(row.path.value, "48h/1h/0h/2h", "the second sync leaves the path alone");
  assert.equal(hodlMsigSyncBranchWindowError(row, hodlMsigKeyParts(row.key.value)), "");
});

test("a branch outside the window stays refused after the next sync", () => {
  setHodlTestSyncBranchWindow(0, 1);
  const row = msigSyncRow(`${MSIG_SYNC_KEY}/0/*`);
  hodlSyncMsigRowPathFromKey(row);
  assert.equal(hodlMsigSyncBranchWindowError(row, hodlMsigKeyParts(row.key.value)), "");
  setHodlTestSyncBranchWindow(5, 2);
  assert.match(specText(hodlMsigSyncBranchWindowError(row, hodlMsigKeyParts(row.key.value))), /branch 0, outside the form's branch window 5-6/);
  // The declaration lives in the key field, so the next sync cannot lose it.
  hodlSyncMsigRowPathFromKey(row);
  assert.equal(row.key.value, `${MSIG_SYNC_BARE}/0/*`);
  assert.match(specText(hodlMsigSyncBranchWindowError(row, hodlMsigKeyParts(row.key.value))), /branch 0, outside the form's branch window 5-6/);
  setHodlTestSyncBranchWindow(0, 1);
  assert.equal(hodlMsigSyncBranchWindowError(row, hodlMsigKeyParts(row.key.value)), "");
});

test("fixed child steps stay in the full-path field and the row value", () => {
  setHodlTestSyncBranchWindow(0, 2);
  const row = msigSyncRow(`${MSIG_SYNC_KEY}/1/0/*`);
  hodlSyncMsigRowPathFromKey(row);
  assert.equal(row.key.value, `${MSIG_SYNC_BARE}/0/*`, "the branch stays in the key field");
  assert.equal(row.path.value, "48h/1h/0h/2h/1", "the fixed step before the branch stays in the path field");
  assert.ok(hodlMsigRowValue(row).endsWith(`${MSIG_SYNC_BARE}/1/0/*`), "the row value carries the fixed step and the branch");
});

test("a multipath branch stays in the key field and is refused outside the window", () => {
  setHodlTestSyncBranchWindow(0, 2);
  const row = msigSyncRow(`${MSIG_SYNC_KEY}/<0;1>/*`);
  hodlSyncMsigRowPathFromKey(row);
  assert.equal(row.key.value, `${MSIG_SYNC_BARE}/<0;1>/*`);
  assert.equal(hodlMsigSyncBranchWindowError(row, hodlMsigKeyParts(row.key.value)), "");
  assert.ok(hodlMsigRowValue(row).endsWith(`${MSIG_SYNC_BARE}/<0;1>/*`));
  setHodlTestSyncBranchWindow(2, 2);
  assert.match(specText(hodlMsigSyncBranchWindowError(row, hodlMsigKeyParts(row.key.value))), /branches 0 and 1 in that order/);
});

test("a bare wildcard stays in the key field and is refused with directions", () => {
  assert.equal(hodlParseKeyOrigin(`${MSIG_SYNC_KEY}/*`).bareWildcard, true);
  assert.equal(hodlParseKeyOrigin(`${MSIG_SYNC_KEY}/0/*`).bareWildcard, false);
  assert.equal(hodlParseKeyOrigin(`${MSIG_SYNC_KEY}/<0;1>/*`).bareWildcard, false);
  assert.equal(hodlParseKeyOrigin(MSIG_SYNC_KEY).bareWildcard, false);
  setHodlTestSyncBranchWindow(0, 1);
  const row = msigSyncRow(`${MSIG_SYNC_KEY}/*`);
  hodlSyncMsigRowPathFromKey(row);
  assert.equal(row.key.value, `${MSIG_SYNC_BARE}/*`);
  const message = "This key's descriptor derives addresses directly below the key (/*), with no branch step; the form always adds a branch. Import the full descriptor instead.";
  assert.equal(specText(hodlMsigSyncBranchWindowError(row, hodlMsigKeyParts(row.key.value))), message);
  // A tolerated double slash reads as branch 0, exactly like the parser.
  const doubled = msigSyncRow(`${MSIG_SYNC_KEY}/0//*`);
  hodlSyncMsigRowPathFromKey(doubled);
  assert.equal(doubled.key.value, `${MSIG_SYNC_BARE}/0/*`);
  assert.equal(hodlMsigSyncBranchWindowError(doubled, hodlMsigKeyParts(doubled.key.value)), "");
});

test("a key with no wildcard keeps its bare key", () => {
  setHodlTestSyncBranchWindow(0, 2);
  for (const [pasted, path] of [[MSIG_SYNC_KEY, "48h/1h/0h/2h"], [`${MSIG_SYNC_KEY}/0/2`, "48h/1h/0h/2h/0/2"]]) {
    const row = msigSyncRow(pasted);
    hodlSyncMsigRowPathFromKey(row);
    assert.equal(row.key.value, MSIG_SYNC_BARE, pasted);
    assert.equal(row.path.value, path, pasted);
    assert.equal(hodlMsigSyncBranchWindowError(row, hodlMsigKeyParts(row.key.value)), "", pasted);
  }
});

test("a synced wildcard row round-trips through the co-signer parse on every sync", () => {
  for (const tail of ["/0/*", "/<0;1>/*"]) {
    setHodlTestSyncBranchWindow(0, tail === "/0/*" ? 1 : 2);
    const row = msigSyncRow(`${MSIG_SYNC_KEY}${tail}`);
    hodlSyncMsigRowPathFromKey(row);
    assert.equal(row.key.value, `${MSIG_SYNC_BARE}${tail}`, "the first sync keeps the declared branch");
    const fingerprint = row.fingerprint.value, path = row.path.value;
    hodlSyncMsigRowPathFromKey(row);
    assert.equal(row.key.value, `${MSIG_SYNC_BARE}${tail}`, "the second sync writes the same text back");
    assert.equal(row.fingerprint.value, fingerprint, "the second sync leaves the fingerprint alone");
    assert.equal(row.path.value, path, "the second sync leaves the path alone");
    assert.equal(hodlMsigRowValue(row, true), `${MSIG_SYNC_KEY}${tail}`, "the row value rebuilds the origin-bearing key");
  }
});

test("a BIP45 row keeps its cosigner step through the sync and the rebuild", () => {
  setHodlTestSyncBranchWindow(0, 2);
  setHodlTestSyncBareKeyDepth(1);
  try {
    for (const [tail, stripped, rebuilt, declaration] of [
      ["/0/0/*", "/0/*", "/0/0/*", { branch: 0 }],
      ["/0/<0;1>/*", "/<0;1>/*", "/0/<0;1>/*", { branches: [0, 1] }],
    ]) {
      setHodlTestSyncBranchWindow(0, declaration.branch != null ? 1 : 2);
      const row = msigSyncRow(`[73c5da0a/45h]${MSIG_SYNC_BARE}${tail}`);
      hodlSyncMsigRowPathFromKey(row);
      assert.equal(row.key.value, `${MSIG_SYNC_BARE}${tail}`, "the sync keeps the cosigner step in the key field");
      assert.equal(row.path.value, "45h", "the 45h origin moved to the path field");
      // The stripped text alone is not a BIP45 key the parser accepts.
      assert.throws(() => hodlParseKeyOrigin(`[73c5da0a/45h]${MSIG_SYNC_BARE}${stripped}`), /BIP45/, tail);
      const value = hodlMsigRowValue(row, true);
      assert.equal(value, `[73c5da0a/45h]${MSIG_SYNC_BARE}${rebuilt}`, "the rebuilt value re-adds cosigner step 0");
      // A second sync writes the same text back.
      hodlSyncMsigRowPathFromKey(row);
      assert.equal(row.key.value, `${MSIG_SYNC_BARE}${tail}`, "the second sync writes the same text back");
      assert.equal(row.path.value, "45h", "the second sync leaves the path alone");
      // The app's own parser reads the rebuilt value back to the same
      // declaration: cosigner 0, then the branch (or the branch multipath).
      const reparsed = hodlParseKeyOrigin(value);
      assert.equal(reparsed.origin.path, "45h", tail);
      assert.equal(reparsed.derivationPath, "", tail);
      if (declaration.branch != null) assert.equal(reparsed.branch, declaration.branch, tail);
      else assert.deepEqual(reparsed.branches, declaration.branches, tail);
    }
  } finally {
    setHodlTestSyncBareKeyDepth(4);
  }
});

test("an originless key with fixed steps is refused, not silently re-pathed", () => {
  setHodlTestSyncBranchWindow(0, 1);
  const row = msigSyncRow(`${MSIG_SYNC_BARE}/1/0/*`);
  row.fingerprint.value = "73c5da0a";
  row.path.value = "48h/1h/0h/2h";
  assert.throws(() => hodlMsigRowValue(row, true), /An extended key without an origin cannot include fixed steps/);
  hodlSyncMsigRowPathFromKey(row);
  assert.equal(row.key.value, `${MSIG_SYNC_BARE}/1/0/*`, "the sync leaves the key field untouched");
  assert.equal(row.path.value, "48h/1h/0h/2h", "the sync leaves the path field untouched");
});

test("a typed bare tail on a BIP45 row is refused, not promoted to cosigner 0", () => {
  setHodlTestSyncBranchWindow(0, 2);
  setHodlTestSyncBareKeyDepth(1);
  try {
    for (const tail of ["/0/*", "/<0;1>/*", "/2147483647/0/*"]) {
      const row = msigSyncRow(`${MSIG_SYNC_BARE}${tail}`);
      row.fingerprint.value = "73c5da0a";
      row.path.value = "45h";
      assert.throws(() => hodlMsigRowValue(row, true), /BIP45/, tail);
    }
  } finally {
    setHodlTestSyncBareKeyDepth(4);
  }
});

test("editing the path field after a paste cannot change which wallet the key text names", () => {
  setHodlTestSyncBranchWindow(0, 1);
  setHodlTestSyncBareKeyDepth(1);
  try {
    const toBip45 = msigSyncRow(`${MSIG_SYNC_KEY}/0/*`);
    hodlSyncMsigRowPathFromKey(toBip45);
    assert.equal(toBip45.key.value, `${MSIG_SYNC_BARE}/0/*`);
    toBip45.path.value = "45h";
    assert.throws(() => hodlMsigRowValue(toBip45, true), /BIP45/);
    const toFixed = msigSyncRow(`[73c5da0a/45h]${MSIG_SYNC_BARE}/0/0/*`);
    hodlSyncMsigRowPathFromKey(toFixed);
    assert.equal(toFixed.key.value, `${MSIG_SYNC_BARE}/0/0/*`);
    toFixed.path.value = "44h";
    assert.throws(() => hodlMsigRowValue(toFixed, true), /An extended key without an origin cannot include fixed steps/);
  } finally {
    setHodlTestSyncBareKeyDepth(4);
  }
});

test("hodlMsigKeyParts reads a BIP45 tail with the parser's own rule", () => {
  assert.equal(hodlMsigKeyParts("KEY/0/0/*", true).key, "KEY");
  assert.equal(hodlMsigKeyParts("KEY/0/0/*", true).derivationPath, "");
  assert.equal(hodlMsigKeyParts("KEY/0/0/*", true).branch, 0);
  assert.deepEqual(hodlMsigKeyParts("KEY/0/<0;1>/*", true).branches, [0, 1]);
  for (const tail of ["/0/*", "/<0;1>/*", "/3/0/*", "/2147483647/0/*"]) {
    assert.throws(() => hodlMsigKeyParts(`KEY${tail}`, true), /BIP45/, tail);
  }
  // Without the flag the tail is read as a plain branch, as before.
  assert.equal(hodlMsigKeyParts("KEY/0/*").branch, 0);
  assert.equal(hodlMsigKeyParts("KEY/1/0/*").derivationPath, "1");
});

test("hodlMsigKeyParts reads a wildcard tail from key text with no origin", () => {
  assert.equal(hodlMsigKeyParts("KEY").key, "KEY");
  assert.equal(hodlMsigKeyParts("KEY").branch, null);
  assert.equal(hodlMsigKeyParts("KEY/0/*").key, "KEY");
  assert.equal(hodlMsigKeyParts("KEY/0/*").branch, 0);
  assert.deepEqual(hodlMsigKeyParts("KEY/<0;1>/*").branches, [0, 1]);
  assert.equal(hodlMsigKeyParts("KEY/*").bareWildcard, true);
  assert.equal(hodlMsigKeyParts("KEY/1/0/*").derivationPath, "1");
  assert.equal(hodlMsigKeyParts("KEY/1/0/*").branch, 0);
});

test("hodlParseKeyOrigin still splits an origin and leaves an originless tail alone", () => {
  const origin = { fingerprint: "73c5da0a", path: "48h/1h/0h/2h" };
  const body = "[73c5da0a/48h/1h/0h/2h]KEY";
  assert.deepEqual(hodlParseKeyOrigin(body), { origin, key: "KEY", derivationPath: "", branch: null, branches: null, bareWildcard: false });
  assert.deepEqual(hodlParseKeyOrigin(`${body}/0/*`), { origin, key: "KEY", derivationPath: "", branch: 0, branches: null, bareWildcard: false });
  assert.deepEqual(hodlParseKeyOrigin(`${body}/<0;1>/*`), { origin, key: "KEY", derivationPath: "", branch: null, branches: [0, 1], bareWildcard: false });
  assert.deepEqual(hodlParseKeyOrigin(`${body}/*`), { origin, key: "KEY", derivationPath: "", branch: null, branches: null, bareWildcard: true });
  assert.deepEqual(hodlParseKeyOrigin(`${body}/1/0/*`), { origin, key: "KEY", derivationPath: "1", branch: 0, branches: null, bareWildcard: false });
  assert.deepEqual(hodlParseKeyOrigin("KEY/0/*"), { origin: null, key: "KEY/0/*" });
});

test("placeholder fingerprint 00000000 is rejected", () => {
  assert.throws(
    () => hodlParseKeyOrigin("[00000000/48h/1h/0h/2h]tpubABC"),
    /00000000/,
  );
});

test("origin path must match key depth and script", () => {
  const origin = { fingerprint: "73c5da0a", path: "48h/1h/0h/2h" };
  const mock = { depth: 4, childNumber: 0x80000002 };
  assert.equal(hodlOriginMatchesParsedKey(origin, mock), "");
  assert.match(specText(hodlOriginMatchesParsedKey({ fingerprint: "73c5da0a", path: "48h/1h/0h" }, mock)), /steps/);
  assert.equal(hodlOriginScriptError(origin, "p2wsh", "testnet", 48), "");
  assert.equal(hodlOriginScriptError({ fingerprint: "73c5da0a", path: "48h/0h/0h/2h" }, "p2wsh", "mainnet", 48), "");
  assert.match(specText(hodlOriginScriptError({ fingerprint: "73c5da0a", path: "48h/0h/0h/2h" }, "p2wsh", "testnet", 48)), /1h/);
  assert.equal(hodlOriginMatchesParsedKey({ fingerprint: "73c5da0a", path: "45h" }, { depth: 1, childNumber: 0x8000002d }), "");
  assert.equal(hodlOriginScriptError({ fingerprint: "73c5da0a", path: "45h" }, "p2sh", "mainnet", 45), "");
  // A BIP45 card holds the depth-1 purpose key only; anything deeper is a
  // Custom path (which warns), and a wrong purpose is refused.
  assert.match(specText(hodlOriginScriptError({ fingerprint: "73c5da0a", path: "45h/0" }, "p2sh", "mainnet", 45)), /without an account/);
  assert.match(specText(hodlOriginScriptError({ fingerprint: "73c5da0a", path: "46h/0" }, "p2sh", "mainnet", 45)), /45h/);
  const bip87 = { fingerprint: "73c5da0a", path: "87h/0h/7h" };
  assert.equal(hodlOriginMatchesParsedKey(bip87, { depth: 3, childNumber: 0x80000007 }), "");
  assert.match(
    specText(hodlOriginScriptError({ fingerprint: "73c5da0a", path: "45h" }, "p2sh", "mainnet", 87)),
    /87h/,
  );
  assert.equal(hodlOriginScriptError({ fingerprint: "73c5da0a", path: "86h/0h/0h" }, "p2tr", "mainnet", 86), "");
  assert.equal(hodlOriginScriptError({ fingerprint: "73c5da0a", path: "69420h/0h/0h" }, "p2tr", "mainnet", 69420), "");
  assert.equal(hodlOriginScriptError({ fingerprint: "73c5da0a", path: "48h/69420h/0h/2h" }, "p2wsh", "mainnet", 48, 69420), "");
  assert.match(specText(hodlOriginScriptError({ fingerprint: "73c5da0a", path: "48h/0h/0h/2h" }, "p2wsh", "mainnet", 48, 69420)), /selected coin type/);
  assert.match(specText(hodlOriginScriptError({ fingerprint: "73c5da0a", path: "84h/0h/0h" }, "p2tr", "mainnet", 86)), /selected Purpose is 86h/);
  // A spec card holds the account key itself: neither above nor below it.
  assert.match(specText(hodlOriginScriptError({ fingerprint: "73c5da0a", path: "86h/0h/0h/0h" }, "p2tr", "mainnet", 86)), /purpose, coin type, and account/);
  assert.match(specText(hodlOriginScriptError({ fingerprint: "73c5da0a", path: "86h/0h" }, "p2tr", "mainnet", 86)), /purpose, coin type, and account/);
  assert.match(specText(hodlOriginScriptError({ fingerprint: "73c5da0a", path: "86h/1h/0h" }, "p2tr", "mainnet", 86)), /0h/);
  assert.equal(hodlOriginPathIndexes("48h/1h/0h/2h").at(-1), 0x80000002);
});
test("multisig account is derived from BIP48 and BIP87 origins", () => {
  assert.equal(hodlMultisigAccountNumber({ path: "48h/0h/7h/2h" }, "p2wsh", 48), 7);
  assert.equal(hodlMultisigAccountNumber({ path: "48h/0h/3h/1h" }, "p2sh-p2wsh", 48), 3);
  assert.equal(hodlMultisigAccountNumber({ path: "87h/0h/9h" }, "p2sh", 87), 9);
  assert.equal(hodlMultisigAccountNumber({ path: "86h/0h/4h" }, "p2tr", 86), 4);
  assert.equal(hodlMultisigAccountNumber({ path: "45h" }, "p2sh", 45), null);
  assert.throws(
    () => hodlMultisigAccountNumber({ path: "48h/0h/7/2h" }, "p2wsh", 48),
    /must be hardened/,
  );
  assert.match(specText(hodlOriginScriptError({ path: "48h/0h/7/2h" }, "p2wsh", "mainnet", 48)), /must be hardened/);
});

test("multisig account summary reports mismatched accounts as mixed", () => {
  const matching = hodlSummarizeMultisigAccounts([4, 4, 4]);
  assert.deepEqual(matching, { account: 4, accounts: [4], consistent: true, mixed: false });
  assert.equal(hodlMultisigAccountWarning(matching), "");

  const mixed = hodlSummarizeMultisigAccounts([7, 2, 7, 4]);
  assert.deepEqual(mixed, { account: null, accounts: [2, 4, 7], consistent: false, mixed: true });
  assert.match(specText(hodlMultisigAccountWarning(mixed)), /do not match \(2, 4, 7\).*shown as Mixed/);
});

test("multisig script type is inferred from SLIP-132 prefixes and key origins", () => {
  assert.equal(hodlMultisigOriginScriptKind({ path: "45h" }), "p2sh");
  // Purpose 87 is the Taproot default as well, and BIP87 account keys are
  // script-agnostic, so a bare 87h origin must not select a script type.
  assert.equal(hodlMultisigOriginScriptKind({ path: "87h/0h/0h" }), null);
  assert.equal(hodlMultisigOriginScriptKind({ path: "48h/0h/0h/1h" }), "p2sh-p2wsh");
  assert.equal(hodlMultisigOriginScriptKind({ path: "48h/0h/0h/2h" }), "p2wsh");
  assert.equal(hodlMultisigOriginScriptKind({ path: "86h/0h/0h" }), "p2tr");
  assert.equal(hodlMultisigOriginScriptKind({ path: "48h/0h/0h/3h" }), null);
  // The singlesig BIPs map to their multisig script type at account depth;
  // an unrecognized purpose selects nothing and stays custom.
  assert.equal(hodlMultisigOriginScriptKind({ path: "84h/0h/0h" }), "p2wsh");
  assert.equal(hodlMultisigOriginScriptKind({ path: "49h/0h/0h" }), "p2sh-p2wsh");
  assert.equal(hodlMultisigOriginScriptKind({ path: "44h/0h/0h" }), "p2sh");
  assert.equal(hodlMultisigOriginScriptKind({ path: "84h/0h/0h/2h" }), null);
  assert.equal(hodlMultisigOriginScriptKind({ path: "69420h/0h/0h" }), null);
  // A single step is BIP45's purpose key only at 45; any other single step,
  // such as a custom m/0h, selects no script type.
  assert.equal(hodlMultisigOriginScriptKind({ path: "45" }), "p2sh");
  assert.equal(hodlMultisigOriginScriptKind({ path: "0h" }), null);
  assert.equal(hodlMultisigOriginScriptKind({ path: "46h" }), null);
  assert.equal(hodlMultisigPurposeIndex({ path: "45h" }), 45);
  assert.equal(hodlMultisigPurposeIndex({ path: "69420h/0h/0h/2h" }), 69420);
  assert.equal(hodlMultisigPurposeIndex({ path: "48/0h/0h/2h" }), 48);
  assert.equal(
    hodlOriginScriptError(
      { path: "48/0/0/2h" },
      "p2wsh",
      "mainnet",
      48,
      0,
      { purpose: false, coinType: false, account: false, address: false },
    ),
    "",
  );

  assert.deepEqual(
    hodlMultisigScriptEvidence({ scope: "multisig", family: "y", origin: { path: "48h/0h/0h/1h" } }),
    { prefixKind: "p2sh-p2wsh", originKind: "p2sh-p2wsh" },
  );
  assert.deepEqual(
    hodlMultisigScriptEvidence({ scope: "multisig", family: "z", origin: { path: "48h/0h/0h/1h" } }),
    { prefixKind: "p2wsh", originKind: "p2sh-p2wsh" },
  );
  assert.deepEqual(
    hodlMultisigScriptEvidence({ scope: "singlesig", family: "x", origin: { path: "87h/0h/0h" } }),
    { prefixKind: null, originKind: null },
  );

  assert.deepEqual(hodlSummarizeMultisigScriptKinds(["p2wsh", "p2wsh"]), {
    kind: "p2wsh",
    kinds: ["p2wsh"],
    mixed: false,
  });
  assert.deepEqual(hodlSummarizeMultisigScriptKinds(["p2wsh", "p2sh-p2wsh"]), {
    kind: "mixed",
    kinds: ["p2wsh", "p2sh-p2wsh"],
    mixed: true,
  });
});

test("BIP389 multipath recomputes the checksum", () => {
  const body =
    "wpkh([73c5da0a/84h/1h/0h]tpubDC5FSn4cz1dG9u1ytfDkCUmpJdbive4LmiYBiShpJcCshz45L7Ab3UyQwKDgEQb7b4yQ4Nv68wS4TibDkS1PYtzTszwrX2k4t5mGx8fS3x3/0/*)";
  const receive = hodlDescriptorWithChecksum(body);
  assert.equal(receive, `${body}#${independentChecksum(body)}`);
  const wallet = hodlWatchOnlyMultipathDescriptor(receive);
  assert.match(wallet, /\/<0;1>\/\*/);
  assert.equal(wallet.includes("/0/*"), false);
  assert.equal(wallet, `${wallet.slice(0, wallet.lastIndexOf("#"))}#${independentChecksum(wallet.slice(0, wallet.lastIndexOf("#")))}`);
});

test("BIP45 multipath keeps the co-signer branch before receive and change", () => {
  const body = "sh(sortedmulti(2,[73c5da0a/45h]xpubABC/0/0/*,[b8688df1/45h]xpubDEF/0/0/*))";
  const wallet = hodlWatchOnlyMultipathDescriptor(hodlDescriptorWithChecksum(body));
  assert.match(wallet, /\[73c5da0a\/45h\]xpubABC\/0\/<0;1>\/\*/);
  assert.match(wallet, /\[b8688df1\/45h\]xpubDEF\/0\/<0;1>\/\*/);
  assert.equal(wallet.includes("/0/0/*"), false);
});

test("BIP87 multipath uses its account key's receive and change branches", () => {
  const body = "sh(sortedmulti(1,[73c5da0a/87h/0h/4h]xpubABC/0/*))";
  const wallet = hodlWatchOnlyMultipathDescriptor(hodlDescriptorWithChecksum(body));
  assert.match(wallet, /\[73c5da0a\/87h\/0h\/4h\]xpubABC\/<0;1>\/\*/);
  assert.equal(wallet.includes("/0/0/*"), false);
});

test("originated 2-of-3 payload keeps fingerprints and fits a static QR", () => {
  const receive =
    "wsh(sortedmulti(2,[73c5da0a/48h/1h/0h/2h]tpubDFH9dgzveyD8zTbPUFuLrGmCydNvxehyNdUXKJAQN8x4aZ4j6UZqGfnqFrD4NqyaTVGKbvEW54tsvPTK2UoSbCC1PJY8iCNiwTL3RWZEheQ/0/*,[b8688df1/48h/1h/0h/2h]tpubDEfobrrtptRTbKf4gysDhoabneABDTAcdj3Vbn4XwPsLE2pmqpizSPRG6zHsbAMuiSgWmWPsYCLHTKTPpyrGJ5rAoTpKoQNZcxodiPf2tSJ/0/*,[3f635a63/48h/1h/0h/2h]tpubDFPtPArj4GzBEFHohegg1Xatrc1Fi9oSox5LzuSRX91miwQxuUrEpBxpvDRsmZYJKYFhgdK3UStsjC8JKXfUbMinjFqiEM4uNwzVaCaHpys/0/*))";
  const wallet = hodlWatchOnlyMultipathDescriptor(hodlDescriptorWithChecksum(receive));
  assert.match(wallet, /\[73c5da0a\/48h\/1h\/0h\/2h\]/);
  assert.match(wallet, /\[b8688df1\/48h\/1h\/0h\/2h\]/);
  assert.match(wallet, /\[3f635a63\/48h\/1h\/0h\/2h\]/);
  assert.equal((wallet.match(/\/<0;1>\/\*/g) || []).length, 3);
  assert.equal(wallet.includes("/0/*"), false);
  assert.ok(wallet.length < 1000);
  assert.equal(wallet.slice(-8), independentChecksum(wallet.slice(0, wallet.lastIndexOf("#"))));
});

test("taproot watch-only descriptor uses NUMS internal key and sortedmulti_a", () => {
  const body =
    "tr(50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0,sortedmulti_a(2,[73c5da0a/86h/0h/0h]xpubABC/0/*,[b8688df1/86h/0h/0h]xpubDEF/0/*))";
  const wallet = hodlWatchOnlyMultipathDescriptor(hodlDescriptorWithChecksum(body));
  assert.match(wallet, /^tr\(50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0,sortedmulti_a\(/);
  assert.match(wallet, /\[73c5da0a\/86h\/0h\/0h\]xpubABC\/<0;1>\/\*/);
  assert.match(wallet, /\[b8688df1\/86h\/0h\/0h\]xpubDEF\/<0;1>\/\*/);
  assert.equal(wallet.includes("/0/*"), false);
  assert.equal(wallet.slice(-8), independentChecksum(wallet.slice(0, wallet.lastIndexOf("#"))));
});

test("BIP48 script-path taproot origins keep the 3h leaf before receive and change", () => {
  const body =
    "tr(50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0,sortedmulti_a(1,[73c5da0a/48h/0h/0h/3h]xpubABC/0/*))";
  const wallet = hodlWatchOnlyMultipathDescriptor(hodlDescriptorWithChecksum(body));
  assert.match(wallet, /\[73c5da0a\/48h\/0h\/0h\/3h\]xpubABC\/<0;1>\/\*/);
});

test("listed-order watch-only descriptor keeps multi() key order", () => {
  const body =
    "wsh(multi(2,[73c5da0a/48h/1h/0h/2h]tpubABC/0/*,[b8688df1/48h/1h/0h/2h]tpubDEF/0/*))";
  const wallet = hodlWatchOnlyMultipathDescriptor(hodlDescriptorWithChecksum(body));
  assert.match(wallet, /wsh\(multi\(2,/);
  assert.match(wallet, /\[73c5da0a\/48h\/1h\/0h\/2h\]tpubABC\/<0;1>\/\*/);
  assert.match(wallet, /\[b8688df1\/48h\/1h\/0h\/2h\]tpubDEF\/<0;1>\/\*/);
  assert.equal(wallet.includes("sortedmulti"), false);
});

test("listed-order taproot descriptor keeps multi_a() key order", () => {
  const body =
    "tr(50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0,multi_a(2,[73c5da0a/86h/0h/0h]xpubABC/0/*,[b8688df1/86h/0h/0h]xpubDEF/0/*))";
  const wallet = hodlWatchOnlyMultipathDescriptor(hodlDescriptorWithChecksum(body));
  assert.match(wallet, /multi_a\(2,/);
  assert.equal(wallet.includes("sortedmulti_a"), false);
  assert.match(wallet, /\[73c5da0a\/86h\/0h\/0h\]xpubABC\/<0;1>\/\*/);
});

test("a path edit on a retained wildcard tail keeps the key and updates the origin", () => {
  setHodlTestSyncBranchWindow(0, 2);
  setHodlTestRederivedKey("");
  const row = msigSyncRow(`${MSIG_SYNC_BARE}/<0;1>/*`);
  row.fingerprint.value = "73c5da0a";
  row.path.value = "48h/0h/1h/2h";
  hodlApplyMsigRowPath(row, false);
  assert.equal(row.path.getAttribute("aria-invalid"), "false");
  assert.equal(row.dataset.msigOrigin, "48h/0h/1h/2h");
  assert.equal(row.key.value, `${MSIG_SYNC_BARE}/<0;1>/*`);
});

test("a spec re-apply keeps a pasted key's own origin", () => {
  const row = msigSyncRow(`${MSIG_SYNC_BARE}/0/*`);
  row.fingerprint.value = "73c5da0a";
  row.path.value = "48h/0h/0h/2h";
  setHodlTestSpecPath("87h/0h/0h");
  const applied = hodlTestPathAppliedCount();
  hodlApplyMsigRowSpec(row);
  assert.equal(row.path.value, "48h/0h/0h/2h", "the pasted origin path is kept");
  assert.equal(row.key.value, `${MSIG_SYNC_BARE}/0/*`, "the key field is unchanged");
  assert.equal(hodlTestPathAppliedCount(), applied, "the spec does not re-apply the path");
  const empty = msigSyncRow("");
  empty.path.value = "48h/0h/0h/2h";
  hodlApplyMsigRowSpec(empty);
  assert.equal(empty.path.value, "87h/0h/0h", "an empty card moves to the spec path");
  assert.equal(hodlTestPathAppliedCount(), applied + 1, "the empty card re-applies the path once");
});

test("a failed BIP45 source parse keeps a pasted key's public step", () => {
  setHodlTestSpecBareKeyDepth(3);
  setHodlTestSpecRederivedKey("");
  try {
    const text = `${MSIG_SYNC_BARE}/<0;1>/*`;
    const row = msigSyncRow(text);
    row.fingerprint.value = "63969fb2";
    row.path.value = "87h/0h/0h/7";
    row.spec.value = "bip87";
    setHodlTestSpecPath("87h/0h/0h");
    const applied = hodlTestPathAppliedCount();
    hodlApplyMsigRowSpec(row, "bip45");
    assert.equal(row.path.value, "87h/0h/0h/7", "the destination spec dropped the pasted public step");
    assert.equal(row.key.value, text, "the key text changed");
    assert.equal(hodlTestPathAppliedCount(), applied, "the destination path was re-applied");
  } finally {
    setHodlTestSpecBareKeyDepth(4);
  }
});

test("a failed BIP45 source parse keeps a pasted key's origin", () => {
  setHodlTestSpecBareKeyDepth(3);
  setHodlTestSpecRederivedKey("");
  try {
    const row = msigSyncRow(`${MSIG_SYNC_BARE}/<0;1>/*`);
    row.fingerprint.value = "63969fb2";
    row.path.value = "87h/0h/0h";
    row.spec.value = "bip44";
    setHodlTestSpecPath("44h/0h/0h");
    const applied = hodlTestPathAppliedCount();
    hodlApplyMsigRowSpec(row, "bip45");
    assert.equal(row.path.value, "87h/0h/0h", "the destination spec rewrote the pasted origin");
    assert.equal(hodlTestPathAppliedCount(), applied, "the destination path was re-applied");
  } finally {
    setHodlTestSpecBareKeyDepth(4);
  }
});

test("a spec switch moves a re-derived session key and its path field together", () => {
  setHodlTestSpecRederivedKey("tpubSECONDKEY");
  try {
    const row = msigSyncRow(`[73c5da0a/48h/0h/0h/2h]${MSIG_SYNC_BARE}/0/*`);
    row.path.value = "48h/0h/0h/2h";
    row.dataset.msigAppliedSpec = "custom";
    row.spec.value = "bip87";
    setHodlTestSpecPath("87h/0h/0h");
    const applied = hodlTestPathAppliedCount();
    hodlApplyMsigRowSpec(row);
    assert.equal(row.key.value, "tpubSECONDKEY/0/*", "the key field holds the re-derived session key");
    assert.equal(row.path.value, "87h/0h/0h", "the path field follows the key to the destination spec path");
    assert.equal(hodlTestPathAppliedCount(), applied + 1, "the destination path is applied once");
  } finally {
    setHodlTestSpecRederivedKey("");
  }
});

test("a spec switch re-reads the retained tail under the source spec", () => {
  setHodlTestSpecRederivedKey("tpubSECONDKEY");
  try {
    const toBip45 = msigSyncRow(`${MSIG_SYNC_BARE}/<0;1>/*`);
    toBip45.fingerprint.value = "73c5da0a";
    toBip45.path.value = "48h/0h/0h/2h";
    setHodlTestSpecPath("45h");
    const applied = hodlTestPathAppliedCount();
    hodlApplyMsigRowSpec(toBip45);
    assert.equal(toBip45.key.value, "tpubSECONDKEY/0/<0;1>/*", "the BIP45 cosigner step is added for the destination spec");
    assert.equal(toBip45.path.value, "45h");
    assert.equal(hodlTestPathAppliedCount(), applied + 1, "the re-derived row re-applies its path");

    const toBip48 = msigSyncRow(`${MSIG_SYNC_BARE}/0/<0;1>/*`);
    toBip48.fingerprint.value = "73c5da0a";
    toBip48.path.value = "45h";
    setHodlTestSpecPath("48h/0h/0h/2h");
    hodlApplyMsigRowSpec(toBip48);
    assert.equal(toBip48.key.value, "tpubSECONDKEY/<0;1>/*", "the BIP45 cosigner step is dropped for the destination spec");
    assert.equal(toBip48.path.value, "48h/0h/0h/2h");
  } finally {
    setHodlTestSpecRederivedKey("");
  }
});

test("a Custom row at purpose 45 refuses originless fixed steps", () => {
  setHodlTestMsigRows([]);
  setHodlTestSyncBranchWindow(0, 1);
  setHodlTestSyncBareKeyDepth(1);
  try {
    const row = msigSyncRow(`${MSIG_SYNC_BARE}/0/0/*`);
    row.fingerprint.value = "73c5da0a";
    row.path.value = "45h";
    row.spec.value = "custom";
    assert.throws(() => hodlMsigRowValue(row, true), /An extended key without an origin cannot include fixed steps/);
    hodlSyncMsigRowPathFromKey(row);
    assert.equal(row.key.value, `${MSIG_SYNC_BARE}/0/0/*`, "the refused key text is left untouched");
  } finally {
    setHodlTestSyncBareKeyDepth(4);
  }
});

test("a Custom row keeps fixed steps after a purpose-45 origin", () => {
  setHodlTestMsigRows([]);
  setHodlTestSyncBranchWindow(0, 1);
  setHodlTestSyncBareKeyDepth(1);
  try {
    const text = `[73c5da0a/45h]${MSIG_SYNC_BARE}/0/0/*`;
    const row = msigSyncRow(text);
    row.spec.value = "custom";
    const { parts, bip45 } = hodlMsigFieldParts(row, text, "custom");
    assert.equal(bip45, false);
    assert.equal(parts.derivationPath, "0", "the first /0 is a fixed step, not a cosigner step");
    assert.equal(parts.branch, 0);
    hodlSyncMsigRowPathFromKey(row);
    assert.equal(row.key.value, `${MSIG_SYNC_BARE}/0/*`);
    assert.equal(row.path.value, "45h/0", "the fixed step moves to the path field");
    assert.equal(hodlMsigRowValue(row, true), text, "the rebuilt key token keeps /0/0/*");

    const bip45Row = msigSyncRow(text);
    bip45Row.spec.value = "bip45";
    const bip45Parts = hodlMsigFieldParts(bip45Row, text, "bip45");
    assert.equal(bip45Parts.bip45, true);
    assert.equal(bip45Parts.parts.derivationPath, "", "BIP45 still reads the cosigner step");
    assert.equal(bip45Parts.parts.branch, 0);
  } finally {
    setHodlTestSyncBareKeyDepth(4);
  }
});



test("a BIP45 to Custom switch re-splits an origin-bearing key", () => {
  setHodlTestMsigRows([]);
  setHodlTestSyncBranchWindow(0, 1);
  setHodlTestSyncBareKeyDepth(1);
  try {
    const text = `[73c5da0a/45h]${MSIG_SYNC_BARE}/3/0/*`;
    const row = msigSyncRow(text);
    row.path.value = "45h";
    row.dataset.msigAppliedSpec = "bip45";
    assert.throws(() => hodlMsigFieldParts(row, text, "bip45"), /BIP45/);
    hodlSyncMsigRowPathFromKey(row);
    assert.equal(row.key.value, text, "the refused key text is left untouched");
    assert.equal(row.fingerprint.value, "", "the refused origin stays in the key text");
    assert.equal(row.path.value, "45h", "the refused paste leaves the path alone");

    row.spec.value = "custom";
    setHodlTestSpecPath("");
    hodlApplyMsigRowSpec(row);
    assert.equal(row.fingerprint.value, "73c5da0a");
    assert.equal(row.path.value, "45h/3");
    assert.equal(row.key.value, `${MSIG_SYNC_BARE}/0/*`);
    assert.equal(hodlMsigRowValue(row, true), text);
  } finally {
    setHodlTestSyncBareKeyDepth(4);
  }
});

test("a BIP45 to Custom switch moves the retained cosigner step into the path", () => {
  setHodlTestMsigRows([]);
  setHodlTestSyncBranchWindow(0, 2);
  setHodlTestSyncBareKeyDepth(1);
  setHodlTestSpecBareKeyDepth(1);
  setHodlTestSpecRederivedKey("");
  try {
    for (const [fixedStep, expectedPath] of [["", "45h/0"], ["/5", "45h/5/0"]]) {
      const text = `[73c5da0a/45h]${MSIG_SYNC_BARE}${fixedStep}/0/<0;1>/*`;
      const row = msigSyncRow(text);
      row.spec.value = "bip45";
      row.dataset.msigAppliedSpec = "bip45";
      hodlSyncMsigRowPathFromKey(row);
      row.spec.value = "custom";
      setHodlTestSpecPath("");
      hodlApplyMsigRowSpec(row);
      assert.equal(row.key.value, `${MSIG_SYNC_BARE}/<0;1>/*`);
      assert.equal(row.path.value, expectedPath);
      assert.equal(hodlMsigRowValue(row, true), text);
    }
  } finally {
    setHodlTestSyncBareKeyDepth(4);
    setHodlTestSpecBareKeyDepth(4);
  }
});

test("a Custom back to BIP45 switch re-spells a pasted BIP45 key", () => {
  setHodlTestMsigRows([]);
  setHodlTestSyncBranchWindow(0, 2);
  setHodlTestSyncBareKeyDepth(1);
  setHodlTestSpecBareKeyDepth(1);
  setHodlTestSpecRederivedKey("");
  try {
    const text = `[73c5da0a/45h]${MSIG_SYNC_BARE}/0/<0;1>/*`;
    const row = msigSyncRow(text);
    row.spec.value = "bip45";
    row.dataset.msigAppliedSpec = "bip45";
    hodlSyncMsigRowPathFromKey(row);
    row.spec.value = "custom";
    setHodlTestSpecPath("");
    hodlApplyMsigRowSpec(row);
    assert.equal(row.key.value, `${MSIG_SYNC_BARE}/<0;1>/*`);
    assert.equal(row.path.value, "45h/0");

    row.spec.value = "bip45";
    setHodlTestSpecPath("45h");
    hodlApplyMsigRowSpec(row, "custom");
    assert.equal(row.key.value, `${MSIG_SYNC_BARE}/0/<0;1>/*`);
    assert.equal(row.path.value, "45h");
    assert.equal(hodlMsigRowValue(row, true), text);
  } finally {
    setHodlTestSyncBareKeyDepth(4);
    setHodlTestSpecBareKeyDepth(4);
  }
});

test("a Custom back to BIP45 switch keeps a pasted key's public step", () => {
  setHodlTestMsigRows([]);
  setHodlTestSyncBranchWindow(0, 2);
  setHodlTestSyncBareKeyDepth(1);
  setHodlTestSpecBareKeyDepth(1);
  setHodlTestSpecRederivedKey("");
  try {
    const text = `[73c5da0a/45h]${MSIG_SYNC_BARE}/5/0/<0;1>/*`;
    const row = msigSyncRow(text);
    row.spec.value = "bip45";
    row.dataset.msigAppliedSpec = "bip45";
    hodlSyncMsigRowPathFromKey(row);
    row.spec.value = "custom";
    setHodlTestSpecPath("");
    hodlApplyMsigRowSpec(row);
    assert.equal(row.key.value, `${MSIG_SYNC_BARE}/<0;1>/*`);
    assert.equal(row.path.value, "45h/5/0");

    row.spec.value = "bip45";
    setHodlTestSpecPath("45h");
    hodlApplyMsigRowSpec(row, "custom");
    assert.equal(row.key.value, `${MSIG_SYNC_BARE}/0/<0;1>/*`);
    assert.equal(row.path.value, "45h/5");
    assert.equal(hodlMsigRowValue(row, true), text);
  } finally {
    setHodlTestSyncBareKeyDepth(4);
    setHodlTestSpecBareKeyDepth(4);
  }
});

test("a Custom row without a cosigner step 0 is not re-spelled as BIP45", () => {
  setHodlTestMsigRows([]);
  setHodlTestSyncBranchWindow(0, 2);
  setHodlTestSyncBareKeyDepth(1);
  setHodlTestSpecBareKeyDepth(1);
  setHodlTestSpecRederivedKey("");
  try {
    const raw = `${MSIG_SYNC_BARE}/<0;1>/*`;
    const row = msigSyncRow(raw);
    row.fingerprint.value = "73c5da0a";
    row.path.value = "45h/5";
    row.spec.value = "custom";
    row.dataset.msigAppliedSpec = "custom";
    row.spec.value = "bip45";
    setHodlTestSpecPath("45h");
    hodlApplyMsigRowSpec(row, "custom");
    assert.equal(row.key.value, raw);
    assert.equal(row.path.value, "45h/5");
    assert.throws(() => hodlMsigRowValue(row, true), /BIP45/);
  } finally {
    setHodlTestSyncBareKeyDepth(4);
    setHodlTestSpecBareKeyDepth(4);
  }
});

test("a Custom row with another origin is not re-spelled as BIP45", () => {
  setHodlTestMsigRows([]);
  setHodlTestSyncBranchWindow(0, 2);
  setHodlTestSyncBareKeyDepth(3);
  setHodlTestSpecBareKeyDepth(3);
  setHodlTestSpecRederivedKey("");
  try {
    const raw = `${MSIG_SYNC_BARE}/<0;1>/*`;
    const row = msigSyncRow(raw);
    row.fingerprint.value = "73c5da0a";
    row.path.value = "87h/0h/0h/0";
    row.spec.value = "custom";
    row.dataset.msigAppliedSpec = "custom";
    row.spec.value = "bip45";
    setHodlTestSpecPath("45h");
    hodlApplyMsigRowSpec(row, "custom");
    assert.equal(row.key.value, raw);
    assert.equal(row.path.value, "87h/0h/0h/0");
  } finally {
    setHodlTestSyncBareKeyDepth(4);
    setHodlTestSpecBareKeyDepth(4);
  }
});

test("a BIP45 to Custom switch cannot complete a short origin with the cosigner step", () => {
  setHodlTestMsigRows([]);
  setHodlTestSyncBranchWindow(0, 2);
  setHodlTestSyncBareKeyDepth(2);
  setHodlTestSpecBareKeyDepth(2);
  setHodlTestSpecRederivedKey("");
  try {
    const text = `${MSIG_SYNC_BARE}/0/<0;1>/*`;
    const row = msigSyncRow(text);
    row.fingerprint.value = "73c5da0a";
    row.path.value = "45h";
    row.spec.value = "bip45";
    row.dataset.msigAppliedSpec = "bip45";
    assert.throws(() => hodlMsigRowValue(row, true), /needs at least 2 path steps/);
    row.spec.value = "custom";
    setHodlTestSpecPath("");
    hodlApplyMsigRowSpec(row);
    assert.equal(row.key.value, text, "a short origin is not completed with a public child step");
    assert.equal(row.path.value, "45h", "the refused path is left alone");
    assert.throws(() => hodlMsigRowValue(row, true));
  } finally {
    setHodlTestSyncBareKeyDepth(4);
    setHodlTestSpecBareKeyDepth(4);
  }
});

test("a non-strict row read carries the origin when BIP45 refuses a pasted tail", () => {
  setHodlTestMsigRows([]);
  setHodlTestSyncBranchWindow(0, 2);
  setHodlTestSyncBareKeyDepth(3);
  try {
    const row = msigSyncRow(`${MSIG_SYNC_BARE}/<0;1>/*`);
    row.fingerprint.value = "63969fb2";
    row.path.value = "87h/0h/0h";
    row.spec.value = "bip45";
    row.dataset.msigAppliedSpec = "bip45";
    const captured = hodlMsigRowValue(row, false);
    assert.equal(captured, `[63969fb2/87h/0h/0h]${MSIG_SYNC_BARE}/<0;1>/*`);
    assert.throws(() => hodlMsigRowValue(row, true), /BIP45/);
    const rebuilt = msigSyncRow(captured);
    rebuilt.spec.value = "bip87";
    hodlSyncMsigRowPathFromKey(rebuilt);
    assert.equal(rebuilt.fingerprint.value, "63969fb2");
    assert.equal(rebuilt.path.value, "87h/0h/0h");
    assert.equal(rebuilt.key.value, `${MSIG_SYNC_BARE}/<0;1>/*`);
  } finally {
    setHodlTestSyncBareKeyDepth(4);
  }
});

test("a non-strict rebuild restores a BIP45 origin deeper than the key", () => {
  setHodlTestMsigRows([]);
  setHodlTestSyncBranchWindow(0, 2);
  setHodlTestSyncBareKeyDepth(1);
  try {
    const raw = `${MSIG_SYNC_BARE}/<0;1>/*`;
    const row = msigSyncRow(raw);
    row.fingerprint.value = "4ba43603";
    row.path.value = "45h/0";
    row.spec.value = "bip45";
    row.dataset.msigAppliedSpec = "bip45";
    assert.throws(() => hodlMsigRowValue(row, true), /BIP45/);
    assert.equal(hodlMsigRowValue(row, false), `[4ba43603/45h]${MSIG_SYNC_BARE}/0/<0;1>/*`);
    row.path.value = "45h/0h";
    assert.equal(hodlMsigRowValue(row, false), raw, "a hardened child is not rebuilt");
  } finally {
    setHodlTestSyncBareKeyDepth(4);
  }
});

test("a non-strict deeper-path rebuild leaves a bare wildcard unchanged", () => {
  setHodlTestMsigRows([]);
  setHodlTestSyncBranchWindow(0, 2);
  setHodlTestSyncBareKeyDepth(1);
  try {
    const raw = `${MSIG_SYNC_BARE}/*`;
    const row = msigSyncRow(raw);
    row.fingerprint.value = "4ba43603";
    row.path.value = "45h/0";
    row.spec.value = "bip45";
    row.dataset.msigAppliedSpec = "bip45";
    assert.equal(hodlMsigRowValue(row, false), raw);
  } finally {
    setHodlTestSyncBareKeyDepth(4);
  }
});

test("a non-strict deeper-path rebuild leaves descriptor text unchanged", () => {
  setHodlTestMsigRows([]);
  setHodlTestSyncBranchWindow(0, 2);
  setHodlTestSyncBareKeyDepth(1);
  setHodlTestDescriptorExpressions([{ expression: `${MSIG_SYNC_BARE}/0/*` }]);
  try {
    const raw = `wsh(multi(1,${MSIG_SYNC_BARE}/0/*))`;
    const row = msigSyncRow(raw);
    row.fingerprint.value = "4ba43603";
    row.path.value = "45h/0";
    row.spec.value = "bip45";
    row.dataset.msigAppliedSpec = "bip45";
    assert.equal(hodlMsigRowValue(row, false), raw);
  } finally {
    setHodlTestSyncBareKeyDepth(4);
    setHodlTestDescriptorExpressions(null);
  }
});

test("a non-strict equal-depth rebuild leaves descriptor text unchanged", () => {
  setHodlTestMsigRows([]);
  setHodlTestSyncBranchWindow(0, 2);
  setHodlTestSyncBareKeyDepth(3);
  setHodlTestDescriptorExpressions([{ expression: `${MSIG_SYNC_BARE}/<0;1>/*` }]);
  try {
    const raw = `sh(wpkh(${MSIG_SYNC_BARE}/<0;1>/*))`;
    const row = msigSyncRow(raw);
    row.fingerprint.value = "63969fb2";
    row.path.value = "87h/0h/0h";
    row.spec.value = "bip45";
    row.dataset.msigAppliedSpec = "bip45";
    assert.throws(() => hodlMsigRowValue(row, true), /BIP45/);
    assert.equal(hodlMsigRowValue(row, false), raw);
  } finally {
    setHodlTestSyncBareKeyDepth(4);
    setHodlTestDescriptorExpressions(null);
  }
});

test("a non-strict rebuild does not promote fixed steps into an origin", () => {
  setHodlTestMsigRows([]);
  setHodlTestSyncBranchWindow(0, 1);
  setHodlTestSyncBareKeyDepth(3);
  try {
    const raw = `${MSIG_SYNC_BARE}/7/0/*`;
    const row = msigSyncRow(raw);
    row.fingerprint.value = "73c5da0a";
    row.path.value = "48h/0h/0h";
    row.spec.value = "custom";
    assert.throws(() => hodlMsigRowValue(row, true), /An extended key without an origin cannot include fixed steps/);
    const captured = hodlMsigRowValue(row, false);
    assert.equal(captured, raw, "a refused row is captured without a synthetic origin");
    const rebuilt = msigSyncRow(captured);
    rebuilt.spec.value = "custom";
    hodlSyncMsigRowPathFromKey(rebuilt);
    assert.equal(rebuilt.key.value, raw, "the rebuild keeps the fixed steps in the key text");
    assert.throws(() => hodlMsigRowValue(rebuilt, true), /An extended key without an origin cannot include fixed steps/);
  } finally {
    setHodlTestSyncBareKeyDepth(4);
  }
});

test("a non-strict row read does not truncate path steps beyond the key depth", () => {
  setHodlTestMsigRows([]);
  setHodlTestSyncBranchWindow(0, 2);
  setHodlTestSyncBareKeyDepth(3);
  try {
    const raw = `${MSIG_SYNC_BARE}/<0;1>/*`;
    const row = msigSyncRow(raw);
    row.fingerprint.value = "63969fb2";
    row.path.value = "48h/0h/0h/2h";
    row.spec.value = "bip45";
    row.dataset.msigAppliedSpec = "bip45";
    assert.equal(hodlMsigRowValue(row, false), raw);
    assert.throws(() => hodlMsigRowValue(row, true), /BIP45/);
  } finally {
    setHodlTestSyncBareKeyDepth(4);
  }
});

test("a BIP45 to BIP87 switch keeps a re-split origin's fixed step", () => {
  setHodlTestMsigRows([]);
  setHodlTestSyncBranchWindow(0, 1);
  setHodlTestSyncBareKeyDepth(3);
  try {
    const text = `[73c5da0a/87h/0h/4h]${MSIG_SYNC_BARE}/3/0/*`;
    const row = msigSyncRow(text);
    row.path.value = "45h";
    row.dataset.msigAppliedSpec = "bip45";
    row.spec.value = "bip87";
    setHodlTestSpecPath("87h/0h/4h");
    hodlApplyMsigRowSpec(row);
    assert.equal(row.fingerprint.value, "73c5da0a");
    assert.equal(row.key.value, `${MSIG_SYNC_BARE}/0/*`);
    assert.equal(row.path.value, "87h/0h/4h/3", "the spec path does not overwrite the key's own path");
    assert.equal(hodlMsigRowValue(row, true), text, "the rebuilt key keeps the pasted /3 fixed step");
  } finally {
    setHodlTestSyncBareKeyDepth(4);
  }
});

test("a spec switch leaves an originless key with fixed steps untouched", () => {
  setHodlTestSpecRederivedKey("tpubSECONDKEY");
  try {
    const row = msigSyncRow(`${MSIG_SYNC_BARE}/1/0/*`);
    row.fingerprint.value = "73c5da0a";
    row.path.value = "48h/0h/0h/2h";
    setHodlTestSpecPath("87h/0h/0h");
    const applied = hodlTestPathAppliedCount();
    hodlApplyMsigRowSpec(row);
    assert.equal(row.key.value, `${MSIG_SYNC_BARE}/1/0/*`, "the fixed step is not dropped");
    assert.equal(row.path.value, "48h/0h/0h/2h", "the path is left alone");
    assert.equal(hodlTestPathAppliedCount(), applied, "the path is not re-applied");
  } finally {
    setHodlTestSpecRederivedKey("");
  }
});

test("a session re-derivation keeps the retained wildcard tail", () => {
  setHodlTestSyncBranchWindow(0, 2);
  const K2 = "tpubSECONDKEY";
  for (const tail of ["/<0;1>/*", "/0/*"]) {
    setHodlTestRederivedKey(K2);
    const row = msigSyncRow(`${MSIG_SYNC_BARE}${tail}`);
    row.fingerprint.value = "73c5da0a";
    row.path.value = "48h/0h/1h/2h";
    hodlApplyMsigRowPath(row, false);
    assert.equal(row.key.value, `${K2}${tail}`, tail);
    assert.equal(row.path.getAttribute("aria-invalid"), "false", tail);
  }
  setHodlTestRederivedKey(K2);
  for (const tail of ["/<0;1>/*", "/0/*"]) {
    const originRow = msigSyncRow(`[73c5da0a/48h/0h/0h/2h]${MSIG_SYNC_BARE}${tail}`);
    originRow.fingerprint.value = "73c5da0a";
    originRow.path.value = "48h/0h/1h/2h";
    hodlApplyMsigRowPath(originRow, false);
    assert.equal(originRow.key.value, `${K2}${tail}`, `origin-bearing ${tail}`);
    assert.equal(originRow.path.getAttribute("aria-invalid"), "false", tail);
  }
});

test("a BIP45 session re-derivation on an origin-bearing row keeps the cosigner step", () => {
  setHodlTestSyncBranchWindow(0, 2);
  setHodlTestApplyBareKeyDepth(1);
  try {
    setHodlTestRederivedKey("tpubSECONDKEY");
    const row = msigSyncRow(`[73c5da0a/45h]${MSIG_SYNC_BARE}/0/0/*`);
    row.fingerprint.value = "73c5da0a";
    row.path.value = "45h";
    hodlApplyMsigRowPath(row, false);
    assert.equal(row.key.value, "tpubSECONDKEY/0/0/*", "the cosigner step is kept and exactly one /0 is added");
    assert.equal(row.path.getAttribute("aria-invalid"), "false");
  } finally {
    setHodlTestApplyBareKeyDepth(4);
  }
});

test("a BIP45 session re-derivation keeps the cosigner step and adds one /0", () => {
  setHodlTestSyncBranchWindow(0, 1);
  // Each loadSlice is its own module: the depth the apply slice reads and the
  // depth the row-value slice reads are separate closures, so set both.
  setHodlTestSyncBareKeyDepth(1);
  setHodlTestApplyBareKeyDepth(1);
  try {
    setHodlTestRederivedKey("tpubSECONDKEY");
    const row = msigSyncRow(`${MSIG_SYNC_BARE}/0/0/*`);
    row.fingerprint.value = "73c5da0a";
    row.path.value = "45h";
    hodlApplyMsigRowPath(row, false);
    assert.equal(row.key.value, "tpubSECONDKEY/0/0/*", "the cosigner step is kept and exactly one /0 is added");
    assert.equal(row.path.getAttribute("aria-invalid"), "false");
    assert.equal(hodlMsigRowValue(row, true), `[73c5da0a/45h]tpubSECONDKEY/0/0/*`);
  } finally {
    setHodlTestSyncBareKeyDepth(4);
    setHodlTestApplyBareKeyDepth(4);
  }
});

test("a row whose path edit failed cannot be exported", () => {
  setHodlTestSyncBranchWindow(0, 2);
  const row = msigSyncRow(`${MSIG_SYNC_BARE}/<0;1>/*`);
  row.fingerprint.value = "73c5da0a";
  row.path.value = "48h/0h/0h/2h";
  row.path.setAttribute("aria-invalid", "true");
  assert.throws(() => hodlMsigRowValue(row, true));
});

test("an unhardened 45 origin round-trips through the sync and the rebuild", () => {
  setHodlTestSyncBranchWindow(0, 1);
  setHodlTestSyncBareKeyDepth(1);
  try {
    const row = msigSyncRow(`[73c5da0a/45]${MSIG_SYNC_BARE}/0/0/*`);
    hodlSyncMsigRowPathFromKey(row);
    assert.equal(row.key.value, `${MSIG_SYNC_BARE}/0/0/*`);
    assert.equal(row.path.value, "45");
    assert.equal(hodlMsigRowValue(row, true), `[73c5da0a/45]${MSIG_SYNC_BARE}/0/0/*`);
  } finally {
    setHodlTestSyncBareKeyDepth(4);
  }
});

test("an originless key with fixed steps is refused by the path edit", () => {
  setHodlTestSyncBranchWindow(0, 2);
  setHodlTestRederivedKey("");
  const row = msigSyncRow(`${MSIG_SYNC_BARE}/1/0/*`);
  row.fingerprint.value = "73c5da0a";
  row.path.value = "48h/0h/0h/2h";
  hodlApplyMsigRowPath(row, false);
  assert.equal(row.path.getAttribute("aria-invalid"), "true");
});

test("co-signer rows that declare different branches are refused", () => {
  setHodlTestSyncBranchWindow(0, 1);
  const rowA = msigSyncRow(`${MSIG_SYNC_BARE}/0/*`);
  rowA.fingerprint.value = "73c5da0a";
  rowA.path.value = "48h/0h/0h/2h";
  const rowB = msigSyncRow(`${MSIG_SYNC_BARE}/1/*`);
  rowB.fingerprint.value = "73c5da0a";
  rowB.path.value = "48h/0h/0h/2h";
  setHodlTestMsigRows([rowA, rowB]);
  assert.throws(() => hodlMsigRowValue(rowA, true));
  rowB.key.value = `${MSIG_SYNC_BARE}/0/*`;
  assert.doesNotThrow(() => hodlMsigRowValue(rowA, true));
  rowB.key.value = MSIG_SYNC_BARE;
  assert.doesNotThrow(() => hodlMsigRowValue(rowA, true));
  setHodlTestMsigRows([]);
});

test("co-signer rows that declare the same branch in different spellings are accepted", () => {
  setHodlTestSyncBranchWindow(0, 1);
  const rowA = msigSyncRow(`${MSIG_SYNC_BARE}/0/*`);
  rowA.fingerprint.value = "73c5da0a";
  rowA.path.value = "48h/0h/0h/2h";
  const rowB = msigSyncRow(`${MSIG_SYNC_BARE}/<0>/*`);
  rowB.fingerprint.value = "73c5da0a";
  rowB.path.value = "48h/0h/0h/2h";
  setHodlTestMsigRows([rowA, rowB]);
  // /0/* and /<0>/* are the same branch: the descriptor importer canonicalizes
  // them the same way, so the cross-row check must compare branch values, not
  // the tail text.
  assert.doesNotThrow(() => hodlMsigRowValue(rowA, true));
  rowB.key.value = `${MSIG_SYNC_BARE}/1/*`;
  assert.throws(() => hodlMsigRowValue(rowA, true), /different branches/);
  rowA.key.value = `${MSIG_SYNC_BARE}/<1;0>/*`;
  rowB.key.value = `${MSIG_SYNC_BARE}/<0;1>/*`;
  assert.throws(() => hodlMsigRowValue(rowA, true), /different branches/);
  rowA.key.value = `${MSIG_SYNC_BARE}/<0;1>/*`;
  setHodlTestSyncBranchWindow(0, 2);
  assert.doesNotThrow(() => hodlMsigRowValue(rowA, true));
  setHodlTestMsigRows([]);
});

test("Calculate re-checks a row's declared branch against the current window", () => {
  setHodlTestMsigRows([]);
  setHodlTestSyncBranchWindow(5, 1);
  const row = msigSyncRow(`${MSIG_SYNC_BARE}/5/*`);
  row.fingerprint.value = "73c5da0a";
  row.path.value = "48h/0h/0h/2h";
  assert.doesNotThrow(() => hodlMsigRowValue(row, true), "branch 5 is inside the window the row was edited at");
  // The window can change after the row was edited (a restore or a
  // programmatic set); Calculate must re-check the declaration against the
  // CURRENT window instead of deriving branches 0-1 for a key that names 5.
  setHodlTestSyncBranchWindow(0, 2);
  assert.throws(() => hodlMsigRowValue(row, true), /branch 5, outside the form's branch window 0-1/);
});

test("a refused branch survives a capture and rebuild", () => {
  setHodlTestSyncBranchWindow(0, 2);
  const row = msigSyncRow(`[73c5da0a/48h/0h/0h/2h]${MSIG_SYNC_BARE}/5/*`);
  const captured = hodlMsigRowValue(row, false);
  assert.ok(captured.endsWith(`${MSIG_SYNC_BARE}/5/*`));
  const rebuilt = msigSyncRow(captured);
  hodlSyncMsigRowPathFromKey(rebuilt);
  assert.equal(rebuilt.key.value, `${MSIG_SYNC_BARE}/5/*`);
  assert.match(specText(hodlMsigSyncBranchWindowError(rebuilt, hodlMsigKeyParts(rebuilt.key.value))), /branch 5/);
});

test("an originless bare wildcard with an extra path child stays refused", () => {
  setHodlTestSyncBranchWindow(0, 2);
  const row = msigSyncRow(`${MSIG_SYNC_BARE}/*`);
  row.fingerprint.value = "73c5da0a";
  row.path.value = "48h/0h/0h/2h/1";
  const captured = hodlMsigRowValue(row, false);
  assert.ok(captured.endsWith(`${MSIG_SYNC_BARE}/*`), captured);
  assert.equal(captured.includes(`${MSIG_SYNC_BARE}/1/*`), false);
  const rebuilt = msigSyncRow(captured);
  hodlSyncMsigRowPathFromKey(rebuilt);
  assert.equal(rebuilt.key.value, `${MSIG_SYNC_BARE}/*`);
  assert.match(specText(hodlMsigSyncBranchWindowError(rebuilt, hodlMsigKeyParts(rebuilt.key.value))), /no branch step/);
});

test("a Custom co-signer card reads a descriptor tail without BIP45 cosigner stripping", () => {
  const expression = "[73c5da0a/45h]xpubABC/0/0/*";
  setHodlTestDescriptorExpressions([{ expression }]);
  try {
    const row = msigSyncRow(`wsh(${expression})`);
    const { parts } = hodlMsigFieldParts(row, row.key.value, "custom");
    assert.equal(parts.derivationPath, "0");
    assert.equal(parts.branch, 0);
  } finally {
    setHodlTestDescriptorExpressions(null);
  }
});

test("only a single-step 45 origin or path field auto-selects BIP45", () => {
  const purposeText = `${BIP45_VECTOR_KEY}/0/0/*`;
  const purpose = hodlMsigFieldParts(msigSyncRow(purposeText), purposeText);
  assert.equal(purpose.bip45, true);
  assert.equal(purpose.parts.derivationPath, "", "the depth-1 BIP45 key still loses cosigner step 0");
  assert.equal(purpose.parts.branch, 0);

  const row = msigSyncRow(`${MSIG_SYNC_BARE}/0/<0;1>/*`);
  row.path.value = "45h/0";
  const custom = hodlMsigFieldParts(row, row.key.value);
  assert.equal(custom.bip45, false);
  assert.equal(custom.parts.derivationPath, "0", "a multi-step 45 path does not consume a cosigner step");
  assert.deepEqual(custom.parts.branches, [0, 1]);
  row.path.value = "45h";
  assert.equal(hodlMsigFieldParts(row, row.key.value).bip45, true);
});

test("a depth-2 45h origin round-trips as Custom on a fresh row", () => {
  setHodlTestMsigRows([]);
  setHodlTestSyncBranchWindow(0, 2);
  setHodlTestSyncBareKeyDepth(2);
  try {
    const text = `[73c5da0a/45h/0]${MSIG_SYNC_BARE}/<0;1>/*`;
    const row = msigSyncRow(text);
    const field = hodlMsigFieldParts(row, text);
    assert.equal(field.bip45, false);
    assert.equal(field.parts.derivationPath, "");
    assert.deepEqual(field.parts.branches, [0, 1]);
    hodlSyncMsigRowPathFromKey(row);
    assert.equal(row.key.value, `${MSIG_SYNC_BARE}/<0;1>/*`);
    assert.equal(row.path.value, "45h/0");
    assert.equal(hodlMsigRowValue(row, true), text);
  } finally {
    setHodlTestSyncBareKeyDepth(4);
    setHodlTestMsigRows([]);
  }
});

test("a BIP45 co-signer card reads a non-45 origin's cosigner step once", () => {
  const text = "[73c5da0a/48h/0h/0h/2h]xpubABC/0/0/*";
  const row = msigSyncRow(text);
  const { parts, bip45 } = hodlMsigFieldParts(row, text, "bip45");
  assert.equal(bip45, true);
  assert.equal(parts.derivationPath, "");
  assert.equal(parts.branch, 0);
});

test("a programmatic spec switch keeps the source tail parse after the dataset changes", () => {
  setHodlTestSpecRederivedKey("tpubSECONDKEY");
  try {
    const row = msigSyncRow(`${MSIG_SYNC_BARE}/0/<0;1>/*`);
    row.fingerprint.value = "73c5da0a";
    row.path.value = "45h";
    row.dataset.msigAppliedSpec = "bip45";
    row.spec.value = "bip87";
    // The programmatic sync records the destination before apply runs.
    row.dataset.msigAppliedSpec = "bip87";
    setHodlTestSpecPath("87h/0h/0h");
    hodlApplyMsigRowSpec(row, "bip45");
    assert.equal(row.key.value, "tpubSECONDKEY/<0;1>/*");
    assert.equal(row.path.value, "87h/0h/0h");
  } finally {
    setHodlTestSpecRederivedKey("");
  }
});

test("the key input re-reads the arrived text after its origin changes the row spec", () => {
  const source = extract(
    '    ta.oninput = () => {\n      ta.value = hodlFilterXpub(ta.value);',
    "    pathInput.addEventListener",
  );
  const arrivedText = "[4ba43603/45h]xpub68Sk9CE4iDfkycqLqvfH9fYkidbuzPzwnasaazMtJQeR3iNVFFqgtaiECtKbs29FXzordUi1ANqogtZQ9WbgLjer3RuEAWpYjCkGyKdo7Ft/0/<0;1>/*";
  const bareKey = arrivedText.match(/\]([^/]+)/)[1];
  const ta = { value: arrivedText };
  const row = { dataset: {}, spec: "bip48" };
  const syncs = [];
  let kind = "p2wsh";
  const noop = () => {};
  const oninput = new Function(
    "ta",
    "row",
    "document",
    "hodlFilterXpub",
    "hodlMsigKeyParts",
    "hodlMsigRowSpec",
    "hodlSyncMsigRowPathFromKey",
    "hodlUpdateMsigScriptDetection",
    "hodlMsigSpecFromOrigin",
    "hodlScriptKind",
    "hodlSyncMsigRowSpec",
    "hodlCheckXpub",
    "hodlInvalidateMsig",
    "hodlRefreshMsigSessionPickers",
    "hodlSyncMsigDescriptorImport",
    `${source}\nreturn ta.oninput;`,
  )(
    ta,
    row,
    { querySelectorAll: () => [] },
    (value) => value,
    () => ({ origin: { fingerprint: "4ba43603", path: "45h" } }),
    () => row.spec,
    () => {
      syncs.push({ spec: row.spec, text: ta.value });
      ta.value = bareKey + (row.spec === "bip45" ? "/0/<0;1>/*" : "/<0;1>/*");
    },
    () => {
      kind = "p2sh";
    },
    (origin, detectedKind) => {
      assert.equal(origin.path, "45h");
      assert.equal(detectedKind, "p2sh");
      return "bip45";
    },
    () => kind,
    (target, id) => {
      target.spec = id;
      target.dataset.msigAppliedSpec = id;
    },
    noop,
    noop,
    noop,
    noop,
  );
  oninput();
  assert.deepEqual(syncs, [
    { spec: "bip48", text: arrivedText },
    { spec: "bip45", text: arrivedText },
  ]);
  assert.equal(ta.value, `${bareKey}/0/<0;1>/*`);
});

test("co-signer key parts explain descriptors with zero or multiple keys", () => {
  try {
    setHodlTestDescriptorExpressions([]);
    assert.throws(() => hodlMsigKeyParts("wsh()"), /does not contain an extended public key/);
    setHodlTestDescriptorExpressions([{ expression: "xpubA" }, { expression: "xpubB" }]);
    assert.throws(() => hodlMsigKeyParts("wsh(sortedmulti(2,xpubA,xpubB))"), /lists 2 co-signer keys/);
  } finally {
    setHodlTestDescriptorExpressions(null);
  }
});

test("descriptor key boundaries skip only spaces and tabs", () => {
  const key = `[73c5da0a/48h/0h/0h/2h]${MSIG_SYNC_BARE}`;
  const second = `[b8688df1/48h/0h/0h/2h]${MSIG_SYNC_BARE}`;
  const spaced = `wsh(sortedmulti(2,${key}/0/*, ${second}/0/*))`;
  const expressions = hodlDescriptorKeyExpressions(spaced);
  assert.equal(expressions.length, 2);
  assert.ok(expressions.every((expression) => expression.complete), "the space after the comma is a key boundary");
  // The row slice stubs its scanner; feed it the real scan so two readable
  // keys produce the quorum error rather than an unreadable-expression error.
  setHodlTestDescriptorExpressions(expressions);
  try {
    assert.throws(() => hodlMsigKeyParts(spaced), /lists 2 co-signer keys/);
  } finally {
    setHodlTestDescriptorExpressions(null);
  }

  for (const whitespace of [" ", "\t"]) {
    const parsed = hodlParseMultisigCosigner(`wsh(${whitespace}${key}/<0;1>/*${whitespace})`);
    assert.equal(parsed.origin.fingerprint, "73c5da0a");
    assert.equal(parsed.origin.path, "48h/0h/0h/2h");
    assert.deepEqual(parsed.branches, [0, 1]);
  }
  for (const text of [
    `wsh([4ba43603/48h/0h/9h/2h ]${MSIG_SYNC_BARE}/<0;1>/*)`,
    `sh(wpkh([4ba4360/45h]${MSIG_SYNC_BARE}/0/0/*))`,
    `wsh(\n${key}/<0;1>/*)`,
  ]) {
    assert.throws(() => hodlParseMultisigCosigner(text), /Part of this descriptor's key expression could not be read\./, text);
  }
});
