// BIP-93 Codex32 MS1 calculator. Vectors are the published BIP-93 strings.
// Checksum completion appends a checksum; it does not substitute characters
// to hunt for a transcription error. No fresh share set is generated.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  completeCodex32Checksum,
  deriveCodex32Share,
  hodlInitCodex32,
  hodlCodex32Retranslate,
  hodlCodex32Wipe,
  parseCodex32,
  recoverCodex32Secret,
} from "../src/js/codex32.js";
import { collectSources, normalize } from "../scripts/i18n-sources.mjs";

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const read = (path) => readFileSync(join(root, path), "utf8");

const v1 = "ms10testsxxxxxxxxxxxxxxxxxxxxxxxxxx4nzvca9cmczlw";
const shareA = "MS12NAMEA320ZYXWVUTSRQPNMLKJHGFEDCAXRPP870HKKQRM";
const shareC = "MS12NAMECACDEFGHJKLMNPQRSTUVWXYZ023FTR2GDZMPY6PN";
const shareD = "ms12namedll4f8jlh4e5vdvuldlfxu2jhdnlsm97xvenrxeg";
const secret2 = "ms12names6xqguzttxkeqnjsjzv4jv3nz5k3kwgsphuh6evw";
const secret3 = "ms13cashsllhdmn9m42vcsamx24zrxgs3qqjzqud4m0d6nln";
const cashA = "ms13casha320zyxwvutsrqpnmlkjhgfedca2a8d0zehn8a0t";
const cashC = "ms13cashcacdefghjklmnpqrstuvwxyz023949xq35my48dr";
const cashD = "ms13cashd0wsedstcdcts64cd7wvy4m90lm28w4ffupqs7rm";
const cashE = "ms13casheekgpemxzshcrmqhaydlp6yhms3ws7320xyxsar9";
const cashF = "ms13cashf8jh6sdrkpyrsp5ut94pj8ktehhw2hfvyrj48704";
const v4 = "ms10leetsllhdmn9m42vcsamx24zrxgs3qrl7ahwvhw4fnzrhve25gvezzyqqtum9pgv99ycma";
const v5 = "MS100C8VSM32ZXFGUHPCHTLUPZRY9X8GF2TVDW0S3JN54KHCE6MUA7LQPZYGSFJD6AN074RXVCEMLH8WU3TK925ACDEFGHJKLMNPQRSTUVWXY06FHPV80UNDVARHRAK";

test("BIP-93 unshared secrets decode to the published master seeds", () => {
  const cases = [
    [v1, "318c6318c6318c6318c6318c6318c631"],
    [secret3, "ffeeddccbbaa99887766554433221100"],
    [v4, "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100"],
    [v5, "dc5423251cb87175ff8110c8531d0952d8d73e1194e95b5f19d6f9df7c01111104c9baecdfea8cccc677fb9ddc8aec5553b86e528bcadfdcc201c17c638c47e9"],

  ];
  for (const [codex, seed] of cases) {
    const parsed = parseCodex32(codex);
    assert.equal(parsed.index, "s");
    assert.equal(parsed.masterSeedHex, seed);
  }
});

test("unsupported 20-, 24-, and 28-byte BIP-93 seeds and payloads are rejected", () => {
  const cases = [
    ["ms10seedsqqqsyqcyq5rqwzqfpg9scrgwpugpzysn9vaqzzvs20xnl", "000102030405060708090a0b0c0d0e0f10111213"],
    ["ms10seedsyqsjygeyy5nzw2pf9g4jctfw9ucrzv3nxs6nvdau84gz0632s0xs", "202122232425262728292a2b2c2d2e2f3031323334353637"],
    ["ms10seedsgpq5ys6yg4rywjzfff95cn2wfag9z5jn2324v46ct9d9hrcduqw8c3lccl", "404142434445464748494a4b4c4d4e4f505152535455565758595a5b"],
  ];
  for (const [codex] of cases) {
    assert.throws(() => parseCodex32(codex), /supported/);
    assert.throws(() => completeCodex32Checksum(codex), /MS1/);
    assert.throws(() => completeCodex32Checksum(codex.slice(0, -13)), /MS1|Checksum/);
  }
});

test("mistyped complete 128-bit seeds never become longer valid seeds", () => {
  const typo = "ms10testsxxxxxxxxxxxqxxxxxxxxxxxxxx4nzvca9cmczlw";
  assert.equal(typo.length, 48);
  assert.throws(() => parseCodex32(typo), /Checksum/);
  assert.throws(() => completeCodex32Checksum(typo), /Checksum/);
  for (const complete of [v1, v4, v5.toLowerCase(), shareA.toLowerCase()]) {
    for (let i = 9; i < complete.length; i++) {
      const typo = complete.slice(0, i) + (complete[i] === "q" ? "p" : "q") + complete.slice(i + 1);
      assert.throws(() => completeCodex32Checksum(typo), /Checksum/, `position ${i}`);
    }
  }
});

test("Calculate Checksum appends the BIP-93 checksum and leaves a valid string unchanged", () => {
  assert.equal(completeCodex32Checksum(v1.slice(0, -13), 16), v1);
  assert.equal(completeCodex32Checksum(v4.slice(0, -13), 32), v4);
  assert.equal(completeCodex32Checksum(v5.slice(0, -15), 64).toLowerCase(), v5.toLowerCase());
  assert.equal(completeCodex32Checksum(v1.toUpperCase()), v1);
});

test("checksum completion requires the user's supported seed size instead of inferring ambiguous input", () => {
  const unsupported24 = "ms10seedsyqsjygeyy5nzw2pf9g4jctfw9ucrzv3nxs6nvdau84gz0632s0xs";
  const typo = unsupported24.slice(0, -1) + "q";
  assert.equal(typo.length, 61);
  assert.throws(() => completeCodex32Checksum(typo), /seed size/i);
  assert.throws(() => completeCodex32Checksum(typo, 24), /seed size/i);
  assert.throws(() => completeCodex32Checksum(typo, 16), /length/i);
  assert.throws(() => completeCodex32Checksum(unsupported24, 32), /supported/i);
  for (const [complete, width, size] of [[v1, 13, 16], [v4, 13, 32], [v5.toLowerCase(), 15, 64]]) {
    const payload = complete.slice(0, -width);
    assert.throws(() => completeCodex32Checksum(payload), /seed size/i);
    assert.equal(completeCodex32Checksum(payload, size), complete);
    assert.throws(() => completeCodex32Checksum(payload, size === 16 ? 32 : 16), /length/i);
  }
});

test("checksum completion rejects an already-checksummed string at every bare payload length", () => {
  // Synthetic zero payloads with valid regular/long checksums. The 55-byte
  // string is 112 characters, the exact length of a bare 64-byte payload.
  for (const [symbols, checksum, size] of [
    [13, "hvn8l2r0gh8gd", 16],
    [39, "z0hdjyz64ce0p", 32],
    [88, "g3v36qfk4fmtvj7", 64],
  ]) {
    const complete = "ms10tests" + "q".repeat(symbols) + checksum;
    assert.equal(complete.length, 9 + Math.ceil(size * 8 / 5));
    assert.throws(() => completeCodex32Checksum(complete, size), /master seed length is not supported/);
  }
});

test("BIP-93 vector 3 accepts arbitrary discarded bits without changing the master seed", () => {
  const expected = "ffeeddccbbaa99887766554433221100";
  for (const variant of [
    secret3,
    "ms13cashsllhdmn9m42vcsamx24zrxgs3qpte35dvzkjpt0r",
    "ms13cashsllhdmn9m42vcsamx24zrxgs3qzfatvdwq5692k6",
    "ms13cashsllhdmn9m42vcsamx24zrxgs3qrsx6ydhed97jx2",
  ]) assert.equal(parseCodex32(variant).masterSeedHex, expected);
});

function codex32Dom(t, options) {
  const previous = globalThis.document;
  const names = [
    "shares", "index", "size", "out", "result", "readout", "reveal", "copy", "error", "run", "clear",
    "mode-checksum", "mode-recover", "mode-derive", "shares-label", "size-field", "index-field", "checksum-note",
    "set-note",
  ];
  const nodes = new Map(names.map((name) => {
    const node = Object.assign(new EventTarget(), {
      value: "",
      textContent: "",
      dataset: {},
      checked: false,
      hidden: false,
      attrs: {},
      classes: new Set(),
      toggleAttribute(name, on) { if (on) this.attrs[name] = ""; else delete this.attrs[name]; },
      setAttribute(name, value) { this.attrs[name] = value; },
      getAttribute(name) { return this.attrs[name]; },
    });
    node.classList = {
      toggle(name, on) { if (on) node.classes.add(name); else node.classes.delete(name); },
    };
    return ["codex32-" + name, node];
  }));
  const field = (name) => nodes.get("codex32-" + name);
  const click = (name) => field(name).dispatchEvent(new Event("click"));
  globalThis.document = Object.assign(new EventTarget(), { getElementById: (id) => nodes.get(id) });
  t.after(() => {
    hodlCodex32Wipe();
    globalThis.document = previous;
  });
  hodlCodex32Wipe();
  hodlInitCodex32(options);
  let sizeSyncs = 0;
  field("size").addEventListener("entropylab:sync-select", () => { sizeSyncs++; });
  const reveal = () => {
    field("reveal").checked = true;
    field("reveal").dispatchEvent(new Event("change"));
  };
  return { field, click, reveal, sizeSyncs: () => sizeSyncs };
}

test("the translation collector finds every Codex32 label", async () => {
  const sources = await collectSources(root);
  for (const label of [
    "Complete checksum",
    "Recover secret",
    "Derive share",
    "Header and payload",
    "Shares, one per line",
  ]) assert.ok(sources.has(normalize(label)), label);
});

test("the copy button keeps the English source label with an injected translator", (t) => {
  const copyText = "Copy to EntropyLab's clipboard";
  const { field } = codex32Dom(t, { translate: (text) => "T:" + text });
  assert.equal(field("run").textContent, "T:Complete checksum");
  const label = field("copy").innerHTML.match(/data-copy-label="([^"]*)"/)?.[1];
  assert.equal(label?.replace(/&(?:#39|#x27|apos);/g, "'"), copyText);
});

test("mode switching translates the run button and shares label", (t) => {
  const { field, click } = codex32Dom(t, { translate: (text) => "T:" + text });
  assert.equal(field("run").textContent, "T:Complete checksum");
  assert.equal(field("shares-label").textContent, "T:Header and payload");
  for (const [mode, runLabel, sharesLabel] of [
    ["recover", "Recover secret", "Shares, one per line"],
    ["derive", "Derive share", "Shares, one per line"],
    ["checksum", "Complete checksum", "Header and payload"],
  ]) {
    click("mode-" + mode);
    assert.equal(field("run").textContent, "T:" + runLabel);
    assert.equal(field("shares-label").textContent, "T:" + sharesLabel);
  }
});

test("a language switch retranslates the active mode and copy button in place", async (t) => {
  let locale = "es";
  const copyText = "Copy to EntropyLab's clipboard";
  const translate = (text) => text === copyText ? locale + ":copy" : locale + ":" + text;
  const { field, click } = codex32Dom(t, { translate });
  const copyLabel = () => field("copy").innerHTML.match(/data-copy-label="([^"]*)"/)?.[1];
  const initialCopyLabel = copyLabel();
  click("mode-recover");
  assert.equal(field("run").textContent, "es:Recover secret");
  locale = "fr";
  // The static sweep restores the checksum-mode labels captured at mount.
  field("run").textContent = translate("Complete checksum");
  field("shares-label").textContent = translate("Header and payload");
  const retranslate = (await import("../src/js/codex32.js")).hodlCodex32Retranslate;
  retranslate?.();
  assert.equal(field("run").textContent, "fr:Recover secret");
  assert.equal(field("shares-label").textContent, "fr:Shares, one per line");
  assert.equal(initialCopyLabel?.replace(/&(?:#39|#x27|apos);/g, "'"), copyText);
  assert.equal(copyLabel()?.replace(/&(?:#39|#x27|apos);/g, "'"), copyText);
});

test("mode switching keeps English labels when no translator is supplied", (t) => {
  const { field, click } = codex32Dom(t);
  assert.equal(field("run").textContent, "Complete checksum");
  assert.equal(field("shares-label").textContent, "Header and payload");
  for (const [mode, runLabel, sharesLabel] of [
    ["recover", "Recover secret", "Shares, one per line"],
    ["derive", "Derive share", "Shares, one per line"],
    ["checksum", "Complete checksum", "Header and payload"],
  ]) {
    click("mode-" + mode);
    assert.equal(field("run").textContent, runLabel);
    assert.equal(field("shares-label").textContent, sharesLabel);
  }
});

test("editing checksum inputs, shares, or the target immediately retires the previous result", (t) => {
  const dom = codex32Dom(t);
  const { field, click, reveal } = dom;
  for (const [name, event] of [["shares", "input"], ["index", "input"], ["size", "change"]]) {
    field("shares").value = shareA + "\n" + shareC;
    field("size").value = "32";
    click("mode-recover");
    click("run");
    assert.equal(field("out").textContent, "", "recover must not display private material by default");
    assert.equal(field("readout").hidden, true);
    reveal();
    assert.equal(field("readout").hidden, false);
    assert.equal(field("out").textContent, secret2 + "\nd1808e096b35b209ca12132b264662a5");
    field("error").textContent = "earlier validation error";
    field(name).value = name === "shares" ? "" : name === "size" ? "32" : "d";
    field(name).dispatchEvent(new Event(event));
    assert.equal(field("out").textContent, "", name);
    assert.equal(field("error").textContent, "", name);
    if (name === "shares") assert.equal(field("size").value, "", "a new payload needs a new explicit size choice");
  }
  field("shares").value = v4.slice(0, -13);
  field("size").value = "";
  click("mode-checksum");
  click("run");
  assert.equal(field("out").textContent, "");
  assert.match(field("error").textContent, /seed size/i);
  field("size").value = "32";
  click("run");
  assert.equal(field("out").textContent, "");
  reveal();
  assert.equal(field("out").textContent, v4 + "\nffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100");
  document.dispatchEvent(new Event("hodl:conceal"));
  assert.equal(field("out").textContent, "");
  assert.equal(field("reveal").checked, false);
  assert.equal(field("readout").hidden, true);
  reveal();
  assert.ok(field("out").textContent);
  field("index").value = "d";
  hodlCodex32Wipe();
  assert.equal(field("shares").value, "");
  assert.equal(field("index").value, "");
  assert.equal(field("size").value, "");
  assert.equal(field("out").textContent, "");
  assert.equal(field("result").hidden, true);
  reveal();
  assert.equal(field("out").textContent, "", "a wiped result is no longer available to reveal");
  assert.equal(dom.sizeSyncs(), 2, "input edits and Clear refresh the shared size picker");
});

test("mode switching shows the active fields, clears the result and error, and keeps the textarea", (t) => {
  const { field, click, reveal } = codex32Dom(t);
  assert.equal(field("size-field").hidden, false);
  assert.equal(field("index-field").hidden, true);
  assert.equal(field("checksum-note").hidden, false);
  assert.equal(field("set-note").hidden, true);
  assert.equal(field("mode-checksum").getAttribute("aria-pressed"), "true");
  field("shares").value = v1.slice(0, -13);
  field("size").value = "16";
  click("run");
  reveal();
  assert.ok(field("out").textContent);
  field("error").textContent = "earlier validation error";
  click("mode-recover");
  assert.equal(field("shares").value, v1.slice(0, -13), "mode switches keep the textarea");
  assert.equal(field("out").textContent, "");
  assert.equal(field("result").hidden, true);
  assert.equal(field("error").textContent, "");
  assert.equal(field("reveal").checked, false);
  assert.equal(field("size-field").hidden, true);
  assert.equal(field("index-field").hidden, true);
  assert.equal(field("checksum-note").hidden, true);
  assert.equal(field("set-note").hidden, false);
  assert.equal(field("mode-recover").getAttribute("aria-pressed"), "true");
  assert.equal(field("mode-checksum").getAttribute("aria-pressed"), "false");
  click("mode-derive");
  assert.equal(field("size-field").hidden, true);
  assert.equal(field("index-field").hidden, false);
  assert.equal(field("checksum-note").hidden, true);
  assert.equal(field("set-note").hidden, false);
  click("mode-checksum");
  assert.equal(field("size-field").hidden, false);
  assert.equal(field("index-field").hidden, true);
  assert.equal(field("checksum-note").hidden, false);
  assert.equal(field("set-note").hidden, true);
  assert.equal(field("shares").value, v1.slice(0, -13));
});

test("wiping the station restores the fresh-load checksum mode", (t) => {
  const { field, click } = codex32Dom(t);
  click("mode-derive");
  assert.equal(field("index-field").hidden, false);
  hodlCodex32Wipe();
  assert.equal(field("mode-checksum").getAttribute("aria-pressed"), "true");
  assert.equal(field("mode-derive").getAttribute("aria-pressed"), "false");
  assert.equal(field("index-field").hidden, true);
  assert.equal(field("size-field").hidden, false);
  assert.equal(field("set-note").hidden, true);
});

test("the primary button runs all three BIP-93 calculations", (t) => {
  const { field, click, reveal } = codex32Dom(t);
  field("shares").value = shareA + "\n" + shareC;
  click("run");
  assert.equal(field("error").textContent, "Complete checksum takes one header and payload.");
  field("shares").value = v1.slice(0, -13);
  field("size").value = "16";
  click("run");
  reveal();
  assert.equal(field("out").textContent, v1 + "\n318c6318c6318c6318c6318c6318c631");
  click("mode-recover");
  field("shares").value = shareA + "\n" + shareC;
  click("run");
  reveal();
  assert.equal(field("out").textContent, secret2 + "\nd1808e096b35b209ca12132b264662a5");
  click("mode-derive");
  field("index").value = "d";
  click("run");
  reveal();
  assert.equal(field("out").textContent, shareD);
});

test("choosing the current mode again keeps the result", (t) => {
  const { field, click, reveal } = codex32Dom(t);
  const expected = secret2 + "\nd1808e096b35b209ca12132b264662a5";
  field("shares").value = shareA + "\n" + shareC;
  click("mode-recover");
  click("run");
  reveal();
  assert.equal(field("out").textContent, expected);
  click("mode-recover");
  assert.equal(field("out").textContent, expected);
  assert.equal(field("result").hidden, false);
  assert.equal(field("readout").hidden, false);
  assert.equal(field("reveal").checked, true);
});

test("a calculated result shows its box before it is revealed", (t) => {
  const { field, click } = codex32Dom(t);
  assert.equal(field("result").hidden, true);
  field("shares").value = shareA + "\n" + shareC;
  click("mode-recover");
  click("run");
  assert.equal(field("result").hidden, false);
  assert.equal(field("readout").hidden, true);
  assert.equal(field("out").textContent, "");
  assert.equal(field("reveal").checked, false);
});

test("the revealed text is marked as private", (t) => {
  const { field, click, reveal } = codex32Dom(t);
  field("shares").value = shareA + "\n" + shareC;
  click("mode-recover");
  click("run");
  assert.equal(field("out").getAttribute("data-private-value"), undefined);
  reveal();
  assert.equal(field("out").getAttribute("data-private-value"), "");
  document.dispatchEvent(new Event("hodl:conceal"));
  assert.equal(field("out").getAttribute("data-private-value"), undefined);
  assert.equal(field("out").textContent, "");
});

test("an error retires the old result", (t) => {
  const { field, click, reveal } = codex32Dom(t);
  field("shares").value = shareA + "\n" + shareC;
  click("mode-recover");
  click("run");
  reveal();
  assert.equal(field("out").textContent, secret2 + "\nd1808e096b35b209ca12132b264662a5");
  field("shares").value = shareA;
  click("run");
  assert.equal(field("out").textContent, "");
  assert.equal(field("result").hidden, true);
  assert.equal(field("readout").hidden, true);
  assert.equal(field("reveal").checked, false);
  assert.match(field("error").textContent, /exactly 2/);
  field("shares").value = shareA + "\n" + shareC;
  click("run");
  assert.equal(field("error").textContent, "");
  assert.equal(field("result").hidden, false);
});

test("Clear empties the station", (t) => {
  const { field, click, reveal, sizeSyncs } = codex32Dom(t);
  const syncEvents = [];
  field("size").addEventListener("entropylab:sync-select", (event) => { syncEvents.push(event); });
  field("shares").value = shareA + "\n" + shareC;
  field("index").value = "d";
  field("size").value = "32";
  click("mode-derive");
  click("run");
  reveal();
  assert.equal(field("out").textContent, shareD);
  assert.equal(field("result").hidden, false);
  click("clear");
  assert.equal(field("shares").value, "");
  assert.equal(field("index").value, "");
  assert.equal(field("size").value, "");
  assert.equal(field("out").textContent, "");
  assert.equal(field("result").hidden, true);
  assert.equal(field("readout").hidden, true);
  assert.equal(field("reveal").checked, false);
  assert.equal(field("mode-checksum").getAttribute("aria-pressed"), "true");
  assert.equal(field("mode-recover").getAttribute("aria-pressed"), "false");
  assert.equal(field("mode-derive").getAttribute("aria-pressed"), "false");
  assert.equal(syncEvents.length, 1);
  assert.equal(syncEvents[0].bubbles, true);
  assert.equal(sizeSyncs(), 1);
});

test("a second init changes nothing", (t) => {
  const { field } = codex32Dom(t, { copyIcon: () => "FIRST" });
  const initial = field("copy").innerHTML;
  assert.match(initial, /FIRST/);
  hodlInitCodex32({ copyIcon: () => "SECOND" });
  assert.equal(field("copy").innerHTML, initial);
  assert.match(field("copy").innerHTML, /FIRST/);
  field("copy").innerHTML = "";
  hodlCodex32Retranslate();
  assert.equal(field("copy").innerHTML, initial);
  assert.match(field("copy").innerHTML, /FIRST/);
});

test("one header with blank lines around it is one header", (t) => {
  const { field, click, reveal } = codex32Dom(t);
  field("shares").value = "\n  " + v1.slice(0, -13) + "  \n   \n\t\n";
  field("size").value = "16";
  click("run");
  reveal();
  assert.equal(field("error").textContent, "");
  assert.equal(field("out").textContent.split("\n")[0], v1);
});

test("a new result wipes the bytes of the old one", (t) => {
  const { field, click } = codex32Dom(t);
  field("shares").value = shareA + "\n" + shareC;
  click("mode-recover");
  click("run");
  const expected = secret2 + "\nd1808e096b35b209ca12132b264662a5";
  const wiped = [];
  const inheritedFill = Uint8Array.prototype.fill;
  Uint8Array.prototype.fill = function (...args) {
    wiped.push({ array: this, text: new TextDecoder().decode(this) });
    return inheritedFill.apply(this, args);
  };
  try {
    click("run");
  } finally {
    delete Uint8Array.prototype.fill;
  }
  const matches = wiped.filter((entry) => entry.text === expected);
  assert.ok(matches.length > 0);
  for (const { array } of matches) {
    assert.ok(array.every((byte) => byte === 0));
  }
});

test("starting the station hides an empty result", (t) => {
  const { field } = codex32Dom(t);
  delete field("shares").dataset.codex32Ready;
  field("result").hidden = false;
  field("readout").hidden = false;
  hodlInitCodex32();
  assert.equal(field("result").hidden, true);
  assert.equal(field("readout").hidden, true);
});

test("Calculate Checksum does not substitute a character to repair a bad payload", () => {
  const flipped = v4.slice(0, 12) + (v4[12] === "x" ? "q" : "x") + v4.slice(13);
  assert.equal(flipped.length, v4.length);
  assert.throws(() => completeCodex32Checksum(flipped), /does not search for a transcription error/);
  assert.throws(() => parseCodex32(flipped), /does not search for a transcription error/);
  const bad = "ms10fauxsxxxxxxxxxxxxxxxxxxxxxxxxxxve740yyge2ghq";
  assert.throws(() => parseCodex32(bad), /checksum/i);
  assert.throws(() => completeCodex32Checksum(bad), /checksum/i);
});

test("BIP-93 recovery accepts a validated share set that includes its secret", () => {
  const expected = { codex32: secret2, masterSeedHex: "d1808e096b35b209ca12132b264662a5" };
  assert.deepEqual(recoverCodex32Secret([shareA, secret2]), expected);
  assert.deepEqual(recoverCodex32Secret([secret2.toUpperCase(), shareA]), expected);
  assert.deepEqual(recoverCodex32Secret([shareA, shareC]), expected);
  assert.throws(() => recoverCodex32Secret([secret2]), /exactly 2/);
  assert.throws(() => recoverCodex32Secret([secret2, secret2]), /index s is repeated/);
  assert.throws(() => deriveCodex32Share([shareA, secret2], "a"), /already in the set/);
  assert.equal(deriveCodex32Share([shareA, secret2], "d").codex32, shareD);
});

test("the same shares always recover the same secret and derive the same share", () => {
  assert.equal(recoverCodex32Secret([shareA, shareC]).codex32, secret2);
  assert.equal(recoverCodex32Secret([shareC, shareA]).codex32, secret2);
  assert.equal(recoverCodex32Secret([shareA, shareC]).masterSeedHex, "d1808e096b35b209ca12132b264662a5");
  assert.equal(deriveCodex32Share([shareA, shareC], "d").codex32, shareD);
  assert.equal(deriveCodex32Share([shareC, shareA], "D").codex32, shareD);
  assert.equal(deriveCodex32Share([secret3, cashA, cashC], "d").codex32, cashD);
  assert.equal(recoverCodex32Secret([cashA, cashC, cashD]).codex32, secret3);
  assert.equal(recoverCodex32Secret([cashA, cashE, cashF]).codex32, secret3);
  assert.equal(recoverCodex32Secret([cashF, cashE, cashC]).masterSeedHex, "ffeeddccbbaa99887766554433221100");
});

test("blank entries around the shares are ignored", () => {
  const expected = { codex32: secret2, masterSeedHex: "d1808e096b35b209ca12132b264662a5" };
  for (const shares of [
    ["", shareA, "  ", shareC, ""],
    ["  " + shareA + "  ", "  " + shareC + "  "],
    "\n" + shareA + "\n\n, \n" + shareC + "\n",
  ]) {
    assert.deepEqual(recoverCodex32Secret(shares), expected);
  }
  for (const shares of [null, undefined, [], ["", " "], ""]) {
    assert.throws(() => recoverCodex32Secret(shares), /Enter MS1 shares/);
  }
});

test("a set of nine shares works, the largest threshold", () => {
  const characters = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
  const indexes = ["a", "c", "d", "e", "f", "g", "h", "j", "k"];
  const nine = indexes.map((index, i) => completeCodex32Checksum(
    "ms19test" + index + characters.repeat(2).slice(i, i + 26),
    16,
  ));
  const secret = recoverCodex32Secret(nine);
  assert.ok(secret.codex32.startsWith("ms19tests"));
  const derived = deriveCodex32Share(nine, "l").codex32;
  for (let i = 0; i < nine.length; i++) {
    const replacement = nine.slice();
    replacement[i] = derived;
    assert.deepEqual(recoverCodex32Secret(replacement), secret);
  }
  assert.throws(() => recoverCodex32Secret(nine.slice(0, 8)), /exactly 9/);
});

test("shares of different sets are refused", () => {
  const thresholdThree = completeCodex32Checksum("ms13namec" + "x".repeat(26), 16);
  const longer = completeCodex32Checksum("ms12namec" + "x".repeat(52), 32);
  for (const calculate of [
    (shares) => recoverCodex32Secret(shares),
    (shares) => deriveCodex32Share(shares, "d"),
  ]) {
    assert.throws(() => calculate([shareA, thresholdThree]), /same threshold/);
    assert.throws(() => calculate([thresholdThree, shareA]), /exactly 3/);
    assert.throws(() => calculate([shareA, longer]), /same length/);
    assert.throws(() => calculate([longer, shareA]), /same length/);
  }
});

// The complete BIP-93 invalid-vector list, verbatim from the BIP text.
const invalid = [
  // Incorrect checksums.
  "ms10fauxsxxxxxxxxxxxxxxxxxxxxxxxxxxve740yyge2ghq",
  "ms10fauxsxxxxxxxxxxxxxxxxxxxxxxxxxxve740yyge2ghp",
  "ms10fauxsxxxxxxxxxxxxxxxxxxxxxxxxxxxxlk3yepcstwr",
  "ms10fauxsxxxxxxxxxxxxxxxxxxxxxxxxxxx6pgnv7jnpcsp",
  "ms10fauxsxxxxxxxxxxxxxxxxxxxxxxxxxxxx0cpvr7n4geq",
  "ms10fauxsxxxxxxxxxxxxxxxxxxxxxxxxxxxxm5252y7d3lr",
  "ms10fauxsxxxxxxxxxxxxxxxxxxxxxxxxxxxrd9sukzl05ej",
  "ms10fauxsxxxxxxxxxxxxxxxxxxxxxxxxxxxxc55srw5jrm0",
  "ms10fauxsxxxxxxxxxxxxxxxxxxxxxxxxxxxxgc7rwhtudwc",
  "ms10fauxsxxxxxxxxxxxxxxxxxxxxxxxxxxx4gy22afwghvs",
  "ms10fauxsxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxme084q0vpht7pe0",
  "ms10fauxsxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxme084q0vpht7pew",
  "ms10fauxsxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxqyadsp3nywm8a",
  "ms10fauxsxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxzvg7ar4hgaejk",
  "ms10fauxsxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxcznau0advgxqe",
  "ms10fauxsxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxch3jrc6j5040j",
  "ms10fauxsxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx52gxl6ppv40mcv",
  "ms10fauxsxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx7g4g2nhhle8fk",
  "ms10fauxsxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx63m45uj8ss4x8",
  "ms10fauxsxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxy4r708q7kg65x",
  // Wrong checksum for their data sizes.
  "ms10fauxsxxxxxxxxxxxxxxxxxxxxxxxxurfvwmdcmymdufv",
  "ms10fauxsxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxcwm4re8fs78vn",
  // Improper lengths.
  "ms10fauxsxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxwqey9rfs6smenxa",
  "ms10fauxsxxxxxxxxxxxxxxxxxxxxxxxxw0a4c70rfefn4",
  "ms10fauxsxxxxxxxxxxxxxxxxxxxxxxxxxk4pavy5n46nea",
  "ms10fauxsxxxxxxxxxxxxxxxxxxxxxxxxxxx9lrwar5zwng4w",
  "ms10fauxsxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxr335l5tv88js3",
  "ms10fauxsxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxvu7q9nz8p7dj68v",
  "ms10fauxsxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxpq6k542scdxndq3",
  "ms10fauxsxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxkmfw6jm270mz6ej",
  "ms12fauxxxxxxxxxxxxxxxxxxxxxxxxxxzhddxw99w7xws",
  "ms12fauxxxxxxxxxxxxxxxxxxxxxxxxxxxx42cux6um92rz",
  "ms12fauxxxxxxxxxxxxxxxxxxxxxxxxxxxxxarja5kqukdhy9",
  "ms12fauxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxky0ua3ha84qk8",
  "ms12fauxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx9eheesxadh2n2n9",
  "ms12fauxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx9llwmgesfulcj2z",
  "ms12fauxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx02ev7caq6n9fgkf",
  // A "0" threshold with a non-"s" index.
  "ms10fauxxxxxxxxxxxxxxxxxxxxxxxxxxxx0z26tfn0ulw3p",
  // A threshold that is not a digit.
  "ms1fauxxxxxxxxxxxxxxxxxxxxxxxxxxxxxda3kr3s0s2swg",
  // Missing the "ms" prefix and/or the "1" separator.
  "0fauxsxxxxxxxxxxxxxxxxxxxxxxxxxxuqxkk05lyf3x2",
  "10fauxsxxxxxxxxxxxxxxxxxxxxxxxxxxuqxkk05lyf3x2",
  "ms0fauxsxxxxxxxxxxxxxxxxxxxxxxxxxxuqxkk05lyf3x2",
  "m10fauxsxxxxxxxxxxxxxxxxxxxxxxxxxxuqxkk05lyf3x2",
  "s10fauxsxxxxxxxxxxxxxxxxxxxxxxxxxxuqxkk05lyf3x2",
  "0fauxsxxxxxxxxxxxxxxxxxxxxxxxxxxhkd4f70m8lgws",
  "10fauxsxxxxxxxxxxxxxxxxxxxxxxxxxxhkd4f70m8lgws",
  "m10fauxsxxxxxxxxxxxxxxxxxxxxxxxxxx8t28z74x8hs4l",
  "s10fauxsxxxxxxxxxxxxxxxxxxxxxxxxxxh9d0fhnvfyx3x",
  // Mixed upper and lower case characters.
  "Ms10fauxsxxxxxxxxxxxxxxxxxxxxxxxxxxuqxkk05lyf3x2",
  "mS10fauxsxxxxxxxxxxxxxxxxxxxxxxxxxxuqxkk05lyf3x2",
  "MS10fauxsxxxxxxxxxxxxxxxxxxxxxxxxxxuqxkk05lyf3x2",
  "ms10FAUXsxxxxxxxxxxxxxxxxxxxxxxxxxxuqxkk05lyf3x2",
  "ms10fauxSxxxxxxxxxxxxxxxxxxxxxxxxxxuqxkk05lyf3x2",
  "ms10fauxsXXXXXXXXXXXXXXXXXXXXXXXXXXuqxkk05lyf3x2",
  "ms10fauxsxxxxxxxxxxxxxxxxxxxxxxxxxxUQXKK05LYF3X2",
];

test("all 55 published BIP-93 invalid vectors are rejected", () => {
  assert.equal(invalid.length, 55);
  for (const codex of invalid) assert.throws(() => parseCodex32(codex), undefined, codex);
});

test("rejected MS1 inputs fail closed", () => {
  assert.throws(() => parseCodex32("Ms10fauxsxxxxxxxxxxxxxxxxxxxxxxxxxxuqxkk05lyf3x2"), /lowercase or all uppercase/);
  assert.throws(() => parseCodex32("cw1notaseed"), /Only MS1/);
  assert.throws(() => parseCodex32("cx1notakey"), /Only MS1/);
  assert.throws(() => completeCodex32Checksum("ms10testa" + "x".repeat(26)), /share index s/);
  assert.throws(() => parseCodex32("ms1fauxxxxxxxxxxxxxxxxxxxxxxxxxxxxxda3kr3s0s2swg"), /Threshold|length|bech32/);
  assert.throws(() => recoverCodex32Secret([cashA, cashC]), /exactly 3/);
  assert.throws(() => recoverCodex32Secret([shareA, shareA]), /repeated/);
  assert.throws(() => deriveCodex32Share([shareA, shareC], "a"), /already in the set/);
  assert.throws(() => deriveCodex32Share([shareA, shareC], "b"), /bech32/);
  assert.throws(() => deriveCodex32Share([shareA, shareC], "s"), /recovers the secret/);
  assert.throws(() => deriveCodex32Share([shareA, shareC], "S"), /recovers the secret/);
  const other = completeCodex32Checksum("ms12casha" + "x".repeat(26), 16);
  assert.throws(() => recoverCodex32Secret([shareA, other]), /identifier/);
  assert.throws(() => parseCodex32(""), /Enter an MS1/);
});

test("the calculator does not generate entropy or accept other prefixes as tools", () => {
  const source = read("src/js/codex32.js");
  assert.doesNotMatch(source, /getRandomValues|Math\.random/);
  const shell = read("src/shell.html");
  assert.match(shell, /id="codex32-card"/);
  assert.match(shell, /data-codex32-mode="checksum"/);
  const setNoteOpening = /<[a-z][a-z0-9]*\b[^>]*\sid="codex32-set-note"[^>]*>/i.exec(shell);
  assert.ok(setNoteOpening && /\shidden(?:\s|=|>)/.test(setNoteOpening[0]), "codex32-set-note must start hidden");
  const app = read("src/js/app.js");
  assert.match(app, /hodlInitCodex32\(\{/);
  assert.doesNotMatch(app, /getElementById\("codex32-card"\)\.hidden/);
  assert.match(app, /\["codex32", "codex32-card", "codex32-tool-intro"\]/);
  assert.match(app, /hodlCodex32Wipe\(\)/);
});

test("app.js scopes the Codex32 locale and End Session hooks to their owning functions", () => {
  const app = read("src/js/app.js");
  const body = (name) => {
    const declaration = new RegExp(`^(?:async )?function ${name}\\b`, "m").exec(app);
    assert.ok(declaration, `${name} must be a top-level function`);
    const tail = app.slice(declaration.index);
    const next = tail.slice(1).search(/\n(?:async )?function /);
    return next === -1 ? tail : tail.slice(0, next + 1);
  };
  assert.match(body("hodlApplyLocale"), /\bhodlCodex32Retranslate\(\)/);

  const autoClear = body("hodlInitSecretFieldAutoClear");
  const closureStart = autoClear.indexOf("let clearSecretFields = () => {");
  assert.notEqual(closureStart, -1, "End Session must define clearSecretFields");
  const closureOpen = autoClear.indexOf("{", closureStart);
  let depth = 0;
  let closureEnd = -1;
  for (let i = closureOpen; i < autoClear.length; i++) {
    if (autoClear[i] === "{") depth++;
    if (autoClear[i] === "}") {
      depth--;
      if (depth === 0) {
        closureEnd = i + 1;
        break;
      }
    }
  }
  assert.notEqual(closureEnd, -1, "clearSecretFields must have a complete body");
  const clearSecretFields = autoClear.slice(closureStart, closureEnd);
  assert.match(clearSecretFields, /\bhodlPsbtWipeMem\(\)/);
  assert.match(clearSecretFields, /\bhodlCodex32Wipe\(\)/);
});

test("release documents without Codex32 DOM do not throw or install listeners", (t) => {
  const previous = globalThis.document;
  const releaseDocument = Object.assign(new EventTarget(), { getElementById: () => null });
  const listeners = [];
  releaseDocument.addEventListener = (type) => { listeners.push(type); };
  globalThis.document = releaseDocument;
  t.after(() => { globalThis.document = previous; });
  assert.doesNotThrow(() => hodlCodex32Retranslate());
  assert.doesNotThrow(() => hodlCodex32Wipe());
  assert.doesNotThrow(() => hodlInitCodex32());
  assert.deepEqual(listeners, []);
});

test("the browser suite drives only Codex32 controls the shell has, in the preview run", () => {
  const suite = read("test/browser-suite.html");
  const shell = read("src/shell.html");
  const ids = new Set(
    [...suite.matchAll(/getElementById\("([^"]+)"\)/g)]
      .map((match) => match[1])
      .filter((id) => id.startsWith("codex32-") || id === "seedtools-codex32-tab"),
  );
  if (/getElementById\(\s*(?:"codex32-mode-"\s*\+\s*name|`codex32-mode-\$\{name\}`)\s*\)/.test(suite)) {
    for (const id of ["codex32-mode-checksum", "codex32-mode-recover", "codex32-mode-derive"]) ids.add(id);
  }
  assert.ok(ids.size > 0, "the browser suite must reference Codex32 controls");
  for (const removed of ["codex32-checksum", "codex32-recover", "codex32-derive"]) {
    assert.ok(!suite.includes(`${removed}"`), `the browser suite still drives ${removed}`);
  }
  for (const id of ids) {
    assert.ok(shell.includes(`id="${id}"`), `the browser suite drives missing element ${id}`);
  }
  const lines = suite.split("\n");
  const previewLine = lines.find((line) => line.includes("Codex32 station rejects mistyped complete seeds"));
  assert.ok(previewLine, "the preview Codex32 station test is missing");
  assert.match(previewLine, /^\s*if \(guidePreview\) await test\(/);
  const releaseLine = lines.find((line) => line.includes("the released app carries no Codex32 station"));
  assert.ok(releaseLine, "the release Codex32 absence test is missing");
  assert.match(releaseLine, /^\s*if \(!guidePreview\) await test\(/);
});

test("Codex32 mode-only field ids sit on wrappers that honour hidden", () => {
  const shell = read("src/shell.html");
  for (const [id, initiallyHidden] of [
    ["codex32-size-field", false],
    ["codex32-index-field", true],
  ]) {
    const opening = new RegExp(`<([a-z][a-z0-9]*)\\b[^>]*\\sid="${id}"[^>]*>`, "i").exec(shell);
    assert.ok(opening, `${id} is missing`);
    assert.equal(opening[1], "div", `${id} must be on its wrapper, not on the field label`);
    assert.equal(/\shidden(?:\s|=|>)/.test(opening[0]), initiallyHidden, `${id} has the wrong initial hidden state`);
  }
});
