// Secure entry 12-02: hashed-card buffer semantics and session cleanup.
import { test } from "node:test";
import assert from "node:assert/strict";
import { runInNewContext } from "node:vm";
import { readFileSync as readFileSyncR8 } from "node:fs";
import testR8 from "node:test";

// Round 8 is additive so the round-6 wiring checks and their self-tests stay
// untouched. This masker keeps template interpolation code, not template text.
const maskStringsAndCommentsR8 = (source) => {
  const out = source.split("");
  const length = source.length;
  const isLineBreak = (ch) => ch === "\n" || ch === "\r" || ch === "\u2028" || ch === "\u2029";
  const mask = (start, end) => {
    for (let i = start; i < end; i += 1) {
      if (!isLineBreak(out[i])) out[i] = " ";
    }
  };

  const regexMayStart = (slash) => {
    // A regex may be the first non-whitespace token on a line.
    let startOfLine = true;
    for (let i = slash - 1; i >= 0; i -= 1) {
      const ch = out[i];
      if (isLineBreak(ch)) break;
      if (!/\s/.test(ch)) {
        startOfLine = false;
        break;
      }
    }
    if (startOfLine) return true;

    let i = slash - 1;
    while (i >= 0 && /\s/.test(out[i])) i -= 1;
    if (i < 0) return true;
    if ("(,=:[!&|?{};".includes(out[i])) return true;
    if (/[A-Za-z_$]/.test(out[i])) {
      let start = i;
      while (start >= 0 && /[\w$]/.test(out[start])) start -= 1;
      return out.slice(start + 1, i + 1).join("") === "return";
    }
    return false;
  };

  const scanRegex = (start) => {
    let i = start + 1;
    let inClass = false;
    while (i < length) {
      const ch = source[i];
      if (ch === "\\") {
        i += 2;
        continue;
      }
      if (ch === "[") inClass = true;
      if (ch === "]") inClass = false;
      if (ch === "/" && !inClass) {
        mask(start, i + 1);
        return i + 1;
      }
      // An unterminated regex cannot be allowed to hide the following lines.
      if (isLineBreak(ch)) {
        mask(start, i);
        return i;
      }
      i += 1;
    }
    mask(start, length);
    return length;
  };

  function scanCode(start, stopAtTemplateBrace) {
    let i = start;
    let braceDepth = 0;
    while (i < length) {
      const ch = source[i];
      const next = source[i + 1];
      if (ch === "/" && next === "/") {
        let end = i + 2;
        while (end < length && !isLineBreak(source[end])) end += 1;
        mask(i, end);
        i = end;
        continue;
      }
      if (ch === "/" && next === "*") {
        const close = source.indexOf("*/", i + 2);
        const end = close < 0 ? length : close + 2;
        mask(i, end);
        i = end;
        continue;
      }
      if (ch === "\"" || ch === "'") {
        const quote = ch;
        let end = i + 1;
        while (end < length) {
          if (source[end] === "\\") {
            end += 2;
            continue;
          }
          if (source[end] === quote) {
            end += 1;
            break;
          }
          if (isLineBreak(source[end])) break;
          end += 1;
        }
        end = Math.min(end, length);
        mask(i, end);
        i = end;
        continue;
      }
      if (ch === "`") {
        i = scanTemplate(i);
        continue;
      }
      if (ch === "/" && regexMayStart(i)) {
        i = scanRegex(i);
        continue;
      }
      if (stopAtTemplateBrace && ch === "{") {
        braceDepth += 1;
        i += 1;
        continue;
      }
      if (stopAtTemplateBrace && ch === "}") {
        if (braceDepth === 0) return i;
        braceDepth -= 1;
      }
      i += 1;
    }
    return length;
  }

  function scanTemplate(start) {
    let i = start + 1;
    let literalStart = start;
    while (i < length) {
      if (source[i] === "\\") {
        i += 2;
        continue;
      }
      if (source[i] === "`") {
        mask(literalStart, i + 1);
        return i + 1;
      }
      if (source[i] === "$" && source[i + 1] === "{") {
        mask(literalStart, i);
        const end = scanCode(i + 2, true);
        if (end >= length) return length;
        // Keep the interpolation's code; only its delimiter and the following
        // literal text are masked. Nested templates are handled recursively.
        mask(end, end + 1);
        i = end + 1;
        literalStart = i;
        continue;
      }
      i += 1;
    }
    mask(literalStart, length);
    return length;
  }

  scanCode(0, false);
  return out.join("");
};

const isIdentifierPartR8 = (ch) => ch !== undefined && ch !== "" && /[A-Za-z0-9_$]/.test(ch);

const usesIdentifierR8 = (masked, name) => {
  let at = masked.indexOf(name);
  while (at >= 0) {
    const end = at + name.length;
    if (!isIdentifierPartR8(masked[at - 1]) && !isIdentifierPartR8(masked[end])) return true;
    at = masked.indexOf(name, at + 1);
  }
  return false;
};

const unimportedSecureEntryUsesR8 = (source, exportNames, importedNames) => {
  const masked = maskStringsAndCommentsR8(source);
  const missing = [];
  for (const name of exportNames) {
    if (!importedNames.has(name) && usesIdentifierR8(masked, name)) missing.push(name);
  }
  return missing;
};

const secureEntryExportsR8 = (source) => {
  const masked = maskStringsAndCommentsR8(source);
  const names = new Set();
  for (const match of masked.matchAll(/\bexport\s+(?:async\s+)?(?:function|const|let|class)\s+([A-Za-z_$][\w$]*)/g)) {
    names.add(match[1]);
  }
  for (const match of masked.matchAll(/\bexport\s*\{([^}]*)\}/g)) {
    for (const rawItem of match[1].split(",")) {
      const item = rawItem.trim();
      if (!item) continue;
      const parsed = /^([A-Za-z_$][\w$]*)(?:\s+as\s+([A-Za-z_$][\w$]*))?$/.exec(item);
      assert.ok(parsed, `Could not parse secure-entry export item: ${item}`);
      // In export { local as exported }, importers use the exported name.
      names.add(parsed[2] ?? parsed[1]);
    }
  }
  return names;
};

const secureEntryImportsR8 = (source) => {
  const imported = new Map();
  for (const match of source.matchAll(/from\s*["']\.\/secure-entry\.js["']/g)) {
    // Anchor to the nearest preceding import opener. A lazy match beginning at
    // an earlier import can otherwise consume braces and "from" clauses from
    // several statements. Repeat for every secure-entry import statement.
    const before = source.slice(0, match.index);
    let opener = null;
    for (const candidate of before.matchAll(/import\s*\{/g)) opener = candidate;
    assert.ok(opener, "Could not find the import opening a secure-entry import.");
    const openBrace = opener.index + opener[0].lastIndexOf("{");
    const closeBrace = source.indexOf("}", openBrace + 1);
    assert.ok(closeBrace > openBrace && closeBrace < match.index, "Could not find the secure-entry import's closing brace.");
    const list = source.slice(openBrace + 1, closeBrace);
    for (const rawItem of list.split(",")) {
      const item = rawItem.trim();
      if (!item) continue; // A trailing comma produces an empty item.
      const parsed = /^([A-Za-z_$][\w$]*)(?:\s+as\s+([A-Za-z_$][\w$]*))?$/.exec(item);
      assert.ok(parsed, `Could not parse secure-entry import item: ${item}`);
      imported.set(parsed[1], parsed[2] ?? parsed[1]);
    }
  }
  return imported;
};

const appSourceR8 = readFileSyncR8(new URL("../src/js/app.js", import.meta.url), "utf8");
const secureEntrySourceR8 = readFileSyncR8(new URL("../src/js/secure-entry.js", import.meta.url), "utf8");

testR8("secure-entry import parsing stays within each import statement", () => {
  const snippet = [
    'import { readFileSync } from "node:fs";',
    "import {",
    "  cardsUndo,",
    "  hash160 as hodlHash160,",
    '} from "./secure-entry.js";',
    'import { cardsPush as pushCard, } from "./secure-entry.js";',
  ].join("\n");
  assert.deepEqual([...secureEntryImportsR8(snippet).entries()], [
    ["cardsUndo", "cardsUndo"],
    ["hash160", "hodlHash160"],
    ["cardsPush", "pushCard"],
  ]);
});

testR8("every app.js secure-entry import names an actual export", () => {
  const exported = secureEntryExportsR8(secureEntrySourceR8);
  const imported = secureEntryImportsR8(appSourceR8);
  assert.ok(exported.has("cardsUndo"), "The secure-entry export scan must not be vacuous.");
  assert.ok(imported.size > 0, "The app.js secure-entry import scan must not be vacuous.");
  for (const name of imported.keys()) {
    assert.ok(exported.has(name), `app.js imports ${name} from secure-entry.js, but secure-entry.js does not export it.`);
  }
});

testR8("secure-entry use scanning sees interpolation code and code after regex literals", () => {
  const exported = new Set(["cardsUndo"]);
  const noImports = new Map();
  const templateOnly = "const view = `literal ${cardsUndo(entry)}`;";
  assert.deepEqual(unimportedSecureEntryUsesR8(templateOnly, exported, noImports), ["cardsUndo"]);

  const nestedTemplate = "const view = `outer ${ { text: `inner ${cardsUndo(entry)}` }.text }`;";
  assert.deepEqual(unimportedSecureEntryUsesR8(nestedTemplate, exported, noImports), ["cardsUndo"]);

  const regexThenUse = `const quotes = /['"]/; cardsUndo(entry);`;
  assert.deepEqual(unimportedSecureEntryUsesR8(regexThenUse, exported, noImports), ["cardsUndo"]);

  const literalOnly = "const text = \"cardsUndo\"; const view = `cardsUndo`; // cardsUndo\n/* cardsUndo */";
  assert.deepEqual(unimportedSecureEntryUsesR8(literalOnly, exported, noImports), []);
});

testR8("app.js uses no secure-entry export that it does not import", () => {
  const exported = secureEntryExportsR8(secureEntrySourceR8);
  const imported = secureEntryImportsR8(appSourceR8);
  assert.deepEqual(unimportedSecureEntryUsesR8(appSourceR8, exported, imported), []);
});
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { loadAppFunctions } from "./app-slice-harness.mjs";
import { MiniDocument } from "./mini-dom.mjs";
import {
  createSecureSession, sessionWipe, sessionSet,
  cardsEntry, cardsPush, cardsUndo, cardAt, cardsCopy,
  SUPPORTED_METHODS,
} from "../src/js/secure-entry.js";
import { sha256 as wasmSha256 } from "../src/js/hashes.js";

const root = dirname(fileURLToPath(import.meta.url));
const app = readFileSync(join(root, "..", "src", "js", "app.js"), "utf8");

// Independent of the pad module and of app.js: rank order A,2..10,J,Q,K and
// suit order spades, hearts, diamonds, clubs are the panel's stated rules.
const testCardToken = (value) => {
  const ranks = ["A", "2", "3", "4", "5", "6", "7", "8", "9", "T", "J", "Q", "K"];
  const suits = ["S", "H", "D", "C"];
  return ranks[value % 13] + suits[Math.floor(value / 13)];
};

const secureEntryStubs = {
  createSecureSession, sessionWipe, sessionSet,
  cardsEntry, cardsPush, cardsUndo, cardAt, cardsCopy,
  hodlSecureSupported: SUPPORTED_METHODS,
  hodlSecureCardsCapacity: 104,
  hodlSecureCardOrderToken: testCardToken,
};

function fnSource(name) {
  const start = app.indexOf(`function ${name}(`);
  assert.ok(start >= 0, name);
  const end = app.indexOf("\nfunction ", start + 1);
  assert.ok(end > start, name);
  return app.slice(start, end);
}

const TRANSCRIPT_25 = "As 2s 3s 4s 5s 6s 7s 8s 9s Ts Js Qs Ks Ah 2h 3h 4h 5h 6h 7h 8h 9h Th Jh Qh";

test("secure and typed hashed cards derive the same bytes in deck one and deck two", async () => {
  const mod = await loadAppFunctions([
    "hodlSecureCardsEntropyOf", "hodlSecureCardsTokensOf", "hodlSecureCardsValid",
    "hodlSecureCardsDeckRule", "hodlSecureCardsBits", "hodlCardNeeded",
    "hodlCardWithoutReplacementBits", "hodlParseCards", "hodlNormalizeCardToken",
    "hodlCardsHashInput", "hodlSecureCardsText", "hodlCardsEntropy",
  ], {
    stubs: { ...secureEntryStubs, hodlSha256: wasmSha256 },
  });
  const cases = [
    { words: 12, values: Array.from({ length: 25 }, (_, value) => value) },
    {
      words: 24,
      values: [
        ...Array.from({ length: 52 }, (_, value) => value),
        ...Array.from({ length: 8 }, (_, value) => value),
      ],
    },
  ];
  for (const { words, values } of cases) {
    const entry = cardsEntry("hashed", 104);
    for (const value of values) cardsPush(entry, value);
    const expectedText = values.map((value) => {
      const token = testCardToken(value);
      return token[0] + token.slice(1).toLowerCase();
    }).join(" ");
    const text = mod.hodlSecureCardsText(entry);
    const secure = mod.hodlSecureCardsEntropyOf(entry, words);
    const typed = mod.hodlCardsEntropy(text, words, false);
    const expected = createHash("sha256").update(expectedText, "ascii").digest().subarray(0, words === 12 ? 16 : 32);

    assert.equal(text, expectedText);
    assert.equal(secure.ok, true);
    assert.equal(typed.ok, true);
    assert.equal(Buffer.from(secure.bytes).toString("hex"), expected.toString("hex"));
    assert.equal(Buffer.from(typed.bytes).toString("hex"), expected.toString("hex"));
    assert.equal(Buffer.from(secure.bytes).toString("hex"), Buffer.from(typed.bytes).toString("hex"));
    secure.bytes.fill(0);
    typed.bytes.fill(0);
  }
});

test("secure and typed cards match Node SHA-256 with Coleman symbols off and on", async () => {
  const values = [0, 40, 22];
  const symbols = { S: "♠", H: "♥", D: "♦", C: "♣" };
  const mod = await loadAppFunctions([
    "hodlSecureCardsEntropyOf", "hodlSecureCardsTokensOf", "hodlSecureCardsValid",
    "hodlSecureCardsDeckRule", "hodlSecureCardsBits", "hodlCardNeeded",
    "hodlCardWithoutReplacementBits", "hodlParseCards", "hodlNormalizeCardToken",
    "hodlCardsHashInput", "hodlCardsEntropy",
  ], {
    stubs: { ...secureEntryStubs, hodlSha256: wasmSha256 },
    settable: ["hodlCardColemanSymbols"],
  });
  const entry = cardsEntry("hashed", 104);
  for (const value of values) cardsPush(entry, value);
  let previousHex = null;

  for (const coleman of [false, true]) {
    mod.__set.hodlCardColemanSymbols(coleman);
    const expectedText = values.map((value) => {
      const token = testCardToken(value);
      return token[0] + (coleman ? symbols[token[1]] : token[1].toLowerCase());
    }).join(" ");
    const expected = createHash("sha256").update(expectedText, "utf8").digest().subarray(0, 16);
    const secure = mod.hodlSecureCardsEntropyOf(entry, 12);
    const typed = mod.hodlCardsEntropy(expectedText, 12, coleman);
    const label = coleman ? "Coleman symbols" : "plain transcript";

    assert.equal(expectedText, coleman ? "A♠ 2♣ T♥" : "As 2c Th");
    assert.equal(secure.ok, true, label);
    assert.equal(typed.ok, true, label);
    const secureHex = Buffer.from(secure.bytes).toString("hex");
    const typedHex = Buffer.from(typed.bytes).toString("hex");
    assert.equal(secureHex, expected.toString("hex"), label);
    assert.equal(typedHex, expected.toString("hex"), label);
    assert.equal(secureHex, typedHex, label);
    if (previousHex !== null) assert.notEqual(secureHex, previousHex, "the switch changes the seed bytes");
    previousHex = secureHex;
    secure.bytes.fill(0);
    typed.bytes.fill(0);
  }
});

test("the secure cards form renders and binds the Coleman switch", () => {
  const source = fnSource("hodlRenderSecureCardsForm");
  const help = source.indexOf('id="secure-cards-help"');
  const toggle = source.indexOf('id="cards-ian-coleman"');
  const meta = source.indexOf('${hodlSeedMetaRowMarkup("cards-meta")}');
  assert.ok(help >= 0 && toggle > help && meta > toggle, "the switch follows the help line");
  const markup = '<input type="checkbox" id="cards-ian-coleman" aria-describedby="cards-ian-coleman-note" ${hodlCardColemanSymbols ? "checked" : ""} />';
  assert.ok(source.includes(markup), "the checked state comes from hodlCardColemanSymbols");
  assert.match(source, /colemanToggle\.onchange/);
  assert.match(source, /hodlCardColemanSymbols = colemanToggle\.checked/);
  assert.match(source, /state\.cardColemanSymbols = hodlCardColemanSymbols/);
  assert.match(source, /hodlSecureCardsChanged\(\)/);
});

test("the secure cards form offers both methods and locks Direct only while cards are held", async () => {
  const previous = globalThis.document;
  const doc = new MiniDocument();
  globalThis.document = doc;
  try {
    const host = doc.createElement("div");
    doc.body.append(host);
    const entry = cardsEntry("hashed", 104);
    const state = { fields: { cards: "" }, cardMethod: "hashed" };
    const mod = await loadAppFunctions([
      "hodlRenderSecureCardsForm", "hodlSyncSecureCardsLock",
      "hodlCardMethod", "hodlManualCalculationsOpen",
    ], {
      stubs: {
        hodlFormEl: host,
        hodlSecureCardsEntry: () => entry,
        hodlSecureCardsRecommendation: () => ({ count: 25, bits: 128 }),
        hodlCardNeeded: () => ({ first: 25 }),
        hodlCardColemanSymbols: false,
        hodlSeedMetaRowMarkup: () => "",
        hodlKeys: [state],
        hodlActiveKey: 0,
        hodlSecureCardsChanged: () => {},
        hodlRenderSecureCardsMeta: () => {},
        hodlMountSecureCardsPad: () => {},
        hodlBindKeyFields: () => {},
        hodlRenderPassphraseKeyboard: () => {},
        hodlInvalidateLiveKeyResult: () => {},
        hodlRenderKeyForm: () => {},
        hodlRestoreFormFields: () => {},
        hodlQueueMasterFingerprintPreview: () => {},
        hodlT: (text) => text,
      },
      settable: ["hodlCardMethod", "hodlManualCalculationsOpen"],
    });
    mod.__set.hodlCardMethod("hashed");
    mod.__set.hodlManualCalculationsOpen(true);
    const radios = () => [...host.querySelectorAll("input[name=card-method]")];
    const radio = (value) => radios().find((input) => input.getAttribute("value") === value);

    mod.hodlRenderSecureCardsForm({ words: 12 });
    assert.equal(radios().length, 2);
    assert.equal(radio("hashed").hasAttribute("checked"), true);
    assert.equal(radio("direct").hasAttribute("checked"), false);
    assert.equal(radio("direct").disabled, false);

    cardsPush(entry, 0);
    mod.hodlRenderSecureCardsForm({ words: 12 });
    assert.equal(radio("direct").disabled, true);
    assert.equal(radio("hashed").disabled, false);

    cardsUndo(entry);
    mod.hodlRenderSecureCardsForm({ words: 12 });
    const direct = radio("direct");
    assert.equal(direct.disabled, false);
    assert.equal(typeof direct.onchange, "function");
    direct.onchange();
    assert.equal(mod.hodlCardMethod, "direct");
    assert.equal(state.cardMethod, "direct");
    assert.equal(mod.hodlManualCalculationsOpen, false);
  } finally {
    globalThis.document = previous;
  }
});

test("the turn-off plan serializes cards and the commit restores the cards field", () => {
  const start = app.indexOf("} else if (!wanted && hodlSecureEntryOn) {");
  assert.ok(start >= 0, "turn-off branch");
  const end = app.indexOf("      committed = true;", start);
  assert.ok(end > start, "turn-off commit");
  const source = app.slice(start, end);
  assert.match(source, /cards: hodlSecureCardsPlainText/);
  assert.match(source, /else if \(method === "cards"\) \{\s*if \(!text\) continue;\s*state\.fields\.cards = text;/);
});

test("the cards turn-off serializer is plain text independently of cards settings", async () => {
  const entry = cardsEntry("hashed", 104);
  for (const value of [0, 40, 22]) cardsPush(entry, value);
  const empty = cardsEntry("hashed", 104);

  for (const coleman of [false, true]) {
    for (const words of [12, 24]) {
      const label = `Coleman ${coleman}, ${words} words`;
      const mod = await loadAppFunctions([
        "hodlSecureCardsPlainText", "hodlSecureCardsTokensOf",
        "hodlCardsHashInput", "hodlNormalizeCardToken",
      ], {
        stubs: {
          ...secureEntryStubs,
          hodlCardColemanSymbols: coleman,
          hodlTargetWordCount: words,
        },
      });
      assert.equal(mod.hodlSecureCardsPlainText(entry), "As 2c Th", label);
      assert.equal(mod.hodlSecureCardsPlainText(empty), "", label);
    }
  }
  assert.doesNotMatch(fnSource("hodlSecureCardsPlainText"), /hodlCardColemanSymbols|hodlTargetWordCount|hodlSecureCardsText/);
});

test("25 buffered cards hash the typed transcript and have the same without-replacement bits", async () => {
  let seenInput = null, seenDigest = null, hashedTranscript = null;
  const mod = await loadAppFunctions([
    "hodlSecureCardsEntropyOf", "hodlSecureCardsTokensOf", "hodlSecureCardsValid",
    "hodlSecureCardsDeckRule", "hodlSecureCardsBits", "hodlCardNeeded",
    "hodlCardWithoutReplacementBits", "hodlParseCards", "hodlNormalizeCardToken",
    "hodlCardsHashInput",
  ], {
    stubs: {
      ...secureEntryStubs,
      hodlSha256: (input) => {
        seenInput = input;
        hashedTranscript = Buffer.from(input).toString("utf8");
        seenDigest = wasmSha256(input);
        return seenDigest;
      },
    },
  });
  const entry = cardsEntry("hashed", 104);
  for (let value = 0; value < 25; value += 1) cardsPush(entry, value);

  const secure = mod.hodlSecureCardsEntropyOf(entry, 12);
  const typed = mod.hodlParseCards(TRANSCRIPT_25, 12);
  let expectedBits = 0;
  for (let i = 0; i < 25; i += 1) expectedBits += Math.log2(52 - i);
  const expectedDigest = createHash("sha256").update(TRANSCRIPT_25, "ascii").digest().subarray(0, 16);

  assert.equal(secure.ok, true);
  assert.equal(secure.bits, 128, "BIP39 12-word entropy length");
  assert.equal(hashedTranscript, TRANSCRIPT_25);
  assert.equal(typed.hashInput, TRANSCRIPT_25);
  assert.deepEqual(typed.invalid, []);
  assert.deepEqual(typed.duplicates, []);
  assert.equal(secure.sourceBits, expectedBits);
  assert.equal(typed.bits, expectedBits);
  assert.equal(Buffer.from(secure.bytes).toString("hex"), expectedDigest.toString("hex"));
  assert.ok(seenInput.every((byte) => byte === 0), "hash input is zeroed");
  assert.ok(seenDigest.every((byte) => byte === 0), "digest is zeroed");
});

test("the deck rule refuses repeats in deck one and starts deck two only for a two-deck target", async () => {
  const mod = await loadAppFunctions([
    "hodlSecureCardsDeckRule", "hodlCardNeeded", "hodlCardWithoutReplacementBits",
  ], { stubs: secureEntryStubs });
  assert.equal(mod.hodlCardNeeded(12).extra, 0);
  assert.ok(mod.hodlCardNeeded(24).extra > 0, "256 bits cannot come from one 52-card deal");

  const twelve = cardsEntry("hashed", 104);
  cardsPush(twelve, 0);
  assert.equal(mod.hodlSecureCardsDeckRule(twelve, 0, 12), false);
  assert.equal(mod.hodlSecureCardsDeckRule(twelve, 1, 12), true);
  for (let value = 1; value < 52; value += 1) cardsPush(twelve, value);
  assert.equal(mod.hodlSecureCardsDeckRule(twelve, 0, 12), false, "no fresh deck for 12 words");

  const twentyFour = cardsEntry("hashed", 104);
  cardsPush(twentyFour, 0);
  assert.equal(mod.hodlSecureCardsDeckRule(twentyFour, 0, 24), false);
  for (let value = 1; value < 52; value += 1) cardsPush(twentyFour, value);
  assert.equal(twentyFour.count, 52);
  assert.equal(mod.hodlSecureCardsDeckRule(twentyFour, 0, 24), true, "card 53 starts a fresh deck");
  cardsPush(twentyFour, 0);
  assert.equal(mod.hodlSecureCardsDeckRule(twentyFour, 0, 24), false, "repeat in deck two");
  assert.equal(mod.hodlSecureCardsDeckRule(twentyFour, 1, 24), true);
});

test("calculate, fingerprint and readiness try secure cards before the text field", () => {
  const readinessAt = app.indexOf("return hodlSelectedCardsEntropy(hodlTargetWordCount).ok;");
  assert.ok(readinessAt >= 0, "cards readiness");
  const readinessStart = app.lastIndexOf("\nfunction ", readinessAt);
  const readinessEnd = app.indexOf("\nfunction ", readinessAt);
  assert.ok(readinessStart >= 0 && readinessEnd > readinessAt, "cards readiness function");

  const sources = [
    fnSource("hodlCalculateKey"),
    fnSource("hodlFingerprintSource"),
    app.slice(readinessStart, readinessEnd),
  ];
  for (const source of sources) {
    const secure = source.indexOf("hodlSecureCardsApplies()");
    const typed = source.indexOf("hodlSelectedCardsEntropy");
    assert.ok(secure >= 0, "secure cards branch");
    assert.ok(typed >= 0, "typed cards fallback");
    assert.ok(secure < typed, "secure cards precede the text field");
  }
});

test("the form, mount and End Session name the pad, and session wipe zeroes its entry", () => {
  const form = app.slice(app.indexOf("function hodlRenderKeyForm() {"), app.indexOf("\nfunction ", app.indexOf("function hodlRenderKeyForm() {") + 1));
  assert.match(form, /hodlSecureCardsPad\?\.destroy\(\)/);
  assert.match(fnSource("hodlRenderSecureCardsForm"), /id="secure-cards-host"/);
  assert.equal(fnSource("hodlRenderSecureCardsForm").includes('id="cards"'), false);
  assert.match(fnSource("hodlMountSecureCardsPad"), /import\("\.\/secure-card-pad\.js"\)/);
  const end = app.slice(app.indexOf("let clearSecretFields = () => {"), app.indexOf("hodlSyncWorkspaceCounts();", app.indexOf("let clearSecretFields = () => {")));
  assert.match(end, /hodlSecureCardsPad\?\.destroy\(\)/);
  assert.match(end, /getElementById\("secure-cards-host"\)/);
  assert.ok(end.includes('try { if (document.getElementById("secure-cards-host")) hodlSetMode(hodlKeyMode); } catch {}'));

  const session = createSecureSession();
  const entry = cardsEntry("hashed", 104);
  sessionSet(session, 1, "cards", entry);
  cardsPush(entry, 0);
  cardsPush(entry, 51);
  const buffer = entry.cards;
  sessionWipe(session);
  assert.ok(buffer.every((value) => value === 0));
  assert.equal(entry.count, 0);
  assert.equal(entry.wiped, true);
  assert.equal(session.entries.size, 0);
});

test("the cards branch delegates secure-pad low-entropy warnings", () => {
  const source = fnSource("hodlLowEntropyWarning");
  const cards = source.slice(source.indexOf('if (hodlKeyMode === "cards")'));
  assert.ok(cards.includes(
    "if (hodlSecureCardsApplies()) return hodlSecureCardsLowEntropyWarning(hodlSecureCardsEntry()?.count ?? 0, hodlTargetWordCount);",
  ));
});

test("the secure-card warning fires below the recommended count and stops there", async () => {
  const mod = await loadAppFunctions(["hodlSecureCardsLowEntropyWarning"], {
    stubs: {
      hodlSeedConfig: () => ({ bits: 128, words: 12 }),
      hodlSecureCardsRecommendation: () => ({ count: 25 }),
      hodlSecureCardsBits: (count) => {
        let bits = 0;
        for (let index = 0; index < count; index += 1) bits += Math.log2(52 - index);
        return bits;
      },
      hodlNote: (_template, values) => values,
    },
  });

  const warning = mod.hodlSecureCardsLowEntropyWarning(5, 12);
  assert.ok(warning, "five cards are below the 25-card recommendation");
  assert.equal(warning.bits, "28.2");
  assert.equal(warning.recommended, 128);
  assert.equal(warning.words, 12);
  assert.deepEqual(warning.detail, { have: 5, n: 25 });
  assert.equal(mod.hodlSecureCardsLowEntropyWarning(25, 12), null);
});

test("hashed secure cards activate in preview but stay gated off in release", async () => {
  const active = async (preview, method = "hashed") => {
    const mod = await loadAppFunctions(["hodlSecureCardsActive"], {
      stubs: {
        hodlSecureEntryOn: true,
        hodlSecureSupported: { cards: false },
        hodlKeyMode: "cards",
        hodlCardMethod: method,
        __ENTROPYLAB_PREVIEW__: preview,
      },
    });
    return mod.hodlSecureCardsActive();
  };

  assert.equal(await active(true), true);
  assert.equal(await active(false), false);
  assert.equal(await active(undefined), false);
  assert.equal(await active(true, "direct"), false);
  assert.equal(await active(false, "direct"), false);
});

function maskStringsAndComments(source) {
  return source.replace(
    /\/\*[\s\S]*?\*\/|\/\/[^\r\n]*|"(?:\\[\s\S]|[^"\\])*"|'(?:\\[\s\S]|[^'\\])*'|`(?:\\[\s\S]|[^`\\])*`/g,
    (text) => text.replace(/[^\r\n]/g, " "),
  );
}

function missingSecureEntryImports(appSource) {
  const secureEntry = readFileSync(join(root, "..", "src", "js", "secure-entry.js"), "utf8");
  const importStatement = appSource.match(/import\s*\{([^}]*)\}\s*from\s*["']\.\/secure-entry\.js["'];/);
  assert.ok(importStatement, "secure-entry import");

  const imported = new Set(
    importStatement[1].split(",").map((part) => {
      const names = part.trim().split(/\s+as\s+/);
      return names[names.length - 1];
    }).filter(Boolean),
  );
  const appWithoutImport = appSource.replace(importStatement[0], "");
  const exported = [...secureEntry.matchAll(
    /^export\s+(?:class|const|function)\s+([A-Za-z_$][\w$]*)/gm,
  )].map((match) => match[1]);
  assert.ok(exported.length > 0, "secure-entry exports");

  const used = new Set(
    [...maskStringsAndComments(appWithoutImport).matchAll(/[A-Za-z_$][\w$]*/g)].map((match) => match[0]),
  );
  return exported.filter((name) => used.has(name) && !imported.has(name));
}

test("the wiring guard rejects value uses and aliased export-name uses", () => {
  const valueUse = `import { cardsPush } from "./secure-entry.js";
const options = { cardsUndo };
// sessionWipe in a comment is not a use.
const ignored = "cardAt";`;
  assert.deepEqual(missingSecureEntryImports(valueUse), ["cardsUndo"]);

  const aliasUse = `import { SUPPORTED_METHODS as hodlSecureSupported } from "./secure-entry.js";
const supported = hodlSecureSupported;
const bare = SUPPORTED_METHODS;`;
  assert.deepEqual(missingSecureEntryImports(aliasUse), ["SUPPORTED_METHODS"]);
});

test("every secure-entry export used by app.js is imported under its local name", () => {
  assert.deepEqual(missingSecureEntryImports(app), [], "used secure-entry exports must be imported");
});

test("the real held-cards helper reads the session by key and fails closed", () => {
  const session = {};
  const entry = { method: "hashed", count: 1 };
  const reads = [];
  const validations = [];
  let stored = null;
  let valid = true;
  let readError = null;
  const context = {
    hodlSecureSession: session,
    sessionGet: (...args) => {
      reads.push(args);
      if (readError) throw readError;
      return stored;
    },
    hodlSecureCardsValid: (...args) => {
      validations.push(args);
      return valid;
    },
  };
  runInNewContext(`${fnSource("hodlSecureCardsHeldValid")}\nthis.heldValid = hodlSecureCardsHeldValid;`, context);
  const heldValid = context.heldValid;

  assert.equal(heldValid(null, 12), false);
  assert.equal(reads.length, 0);
  for (const candidate of [null, { method: "hashed", count: 0 }, { method: "direct", count: 1 }]) {
    stored = candidate;
    assert.equal(heldValid("key-1", 24), false);
  }
  assert.equal(validations.length, 0);
  assert.equal(reads.length, 3);
  for (const args of reads) {
    assert.equal(args[0], session);
    assert.equal(args[1], "key-1");
    assert.equal(args[2], "cards");
  }

  stored = entry;
  assert.equal(heldValid("key-1", 24), true);
  valid = false;
  assert.equal(heldValid("key-1", 12), false);
  assert.equal(validations.length, 2);
  assert.ok(validations.every((args) => args[0] === entry));
  assert.deepEqual(validations.map((args) => args[1]), [24, 12]);

  readError = new Error("session read failed");
  assert.equal(heldValid("key-1", 24), true);
});

const loadSeedLengthControl = async ({ mode = "cards", hasWords = () => false, hasCards = () => false, secureCardsEntry = () => null, secureCardsHeldEntry = secureCardsEntry, secureCardsValid = () => true } = {}) => {
  const options = ["12", "15", "18", "21", "24"].map((value) => ({ value, disabled: false }));
  const select = { value: "12", options, dispatchEvent() {} };
  const section = { hidden: false };
  const help = { textContent: "" };
  const config = { words: 12, bits: 128, partialWords: 11 };
  const mod = await loadAppFunctions(["hodlUpdateSeedLengthControl", "hodlSecureCardsHeldValid"], {
    stubs: {
      ...secureEntryStubs,
      document: {
        getElementById: (id) => id === "seed-length" ? section : id === "seed-length-help" ? help : null,
      },
      hodlSeedConfig: () => config,
      hodlKeyMode: mode,
      hodlSeedLengthSelectEl: select,
      hodlSecureEntryOn: true,
      hodlSecureSeedHasWords: hasWords,
      hodlSecureCardsHasCards: hasCards,
      hodlSecureCardsEntry: secureCardsEntry,
      hodlSecureCardsValid: secureCardsValid,
      hodlSecureSession: {},
      sessionGet: (_session, keyId) => hasCards(keyId) ? secureCardsHeldEntry() : null,
      hodlSecureKeyOf: () => "1",
      hodlKeys: [{ id: 1 }],
      hodlActiveKey: 0,
      hodlSeedMethod: "words",
      hodlSeedZeroIndexed: false,
      hodlCardMethod: "hashed",
      hodlCardNeeded: () => ({ first: 25 }),
      hodlDirectCardFinalRadices: () => [],
      hodlEntropyFormat: "hex",
      hodlEntropyFormatConfig: () => { throw new Error("hex path used"); },
      hodlT: (text) => text,
      hodlTText: (text) => text,
      Event: class { constructor(type) { this.type = type; } },
    },
  });
  return { mod, options, help, config };
};

test("the length control locks for secure cards and releases after undo", async () => {
  const entry = cardsEntry("hashed", 104);
  cardsPush(entry, 0);
  const { mod, options, help } = await loadSeedLengthControl({
    hasCards: () => entry.count > 0,
    secureCardsHeldEntry: () => entry,
  });

  mod.hodlUpdateSeedLengthControl();
  assert.deepEqual(options.map((option) => option.disabled), [false, true, true, true, true]);
  const lockedHelp = help.textContent;

  cardsUndo(entry);
  assert.equal(entry.count, 0);
  mod.hodlUpdateSeedLengthControl();
  assert.deepEqual(options.map((option) => option.disabled), [false, false, false, false, false]);
  assert.ok(lockedHelp.startsWith(help.textContent) && lockedHelp.length > help.textContent.length);
});

test("the length control keeps the secure-words lock and gives it precedence", async () => {
  const held = { words: true, cards: false };
  const heldCards = cardsEntry("hashed", 104);
  cardsPush(heldCards, 0);
  const { mod, options, help } = await loadSeedLengthControl({
    mode: "seed",
    hasWords: () => held.words,
    hasCards: () => held.cards,
    secureCardsHeldEntry: () => heldCards,
  });

  mod.hodlUpdateSeedLengthControl();
  assert.deepEqual(options.map((option) => option.disabled), [false, true, true, true, true]);
  const wordsLockHelp = help.textContent;

  held.words = false;
  held.cards = true;
  mod.hodlUpdateSeedLengthControl();
  const cardsLockHelp = help.textContent;
  assert.notEqual(cardsLockHelp, wordsLockHelp);

  held.words = true;
  mod.hodlUpdateSeedLengthControl();
  assert.equal(help.textContent, wordsLockHelp);
  assert.notEqual(help.textContent, cardsLockHelp);
});

test("the secure-cards length lock follows held-card validity at the current length in Seed mode", async () => {
  const entry = cardsEntry("hashed", 104);
  for (let value = 0; value < 52; value += 1) cardsPush(entry, value);
  cardsPush(entry, 0);
  let held = false;
  const { mod, options, help, config } = await loadSeedLengthControl({
    mode: "seed",
    hasCards: () => held && entry.count > 0,
    // The on-screen entry is null in Seed mode; the session still holds the cards.
    secureCardsEntry: () => null,
    secureCardsHeldEntry: () => entry,
    // The deck-rule tests pin this 53-card entry as invalid at 12 and valid at 24.
    secureCardsValid: (candidate, words) => candidate === entry && words === 24,
  });

  mod.hodlUpdateSeedLengthControl();
  const plainTwelveHelp = help.textContent;
  held = true;
  mod.hodlUpdateSeedLengthControl();
  assert.deepEqual(options.map((option) => option.disabled), [false, false, false, false, false]);
  assert.equal(help.textContent, plainTwelveHelp);

  config.words = 24;
  held = false;
  mod.hodlUpdateSeedLengthControl();
  const plainTwentyFourHelp = help.textContent;
  held = true;
  mod.hodlUpdateSeedLengthControl();
  assert.deepEqual(options.map((option) => option.disabled), [true, true, true, true, false]);
  const lockedHelp = help.textContent;
  assert.ok(lockedHelp.startsWith(plainTwentyFourHelp) && lockedHelp.length > plainTwentyFourHelp.length);
});

test("the length setter refuses only cards that are valid at the current length", async () => {
  const entry = cardsEntry("hashed", 104);
  for (let value = 0; value < 52; value += 1) cardsPush(entry, value);
  cardsPush(entry, 0);
  const state = { targetWords: 12 };
  const mod = await loadAppFunctions(["hodlSetSeedLength", "hodlTargetWordCount", "hodlSecureCardsHeldValid"], {
    stubs: {
      hodlSeedLengths: { 12: { words: 12 }, 24: { words: 24 } },
      hodlSecureEntryOn: true,
      hodlSecureSeedHasWords: () => false,
      hodlSecureCardsHasCards: () => entry.count > 0,
      // Seed mode has no on-screen cards entry; the session still holds these cards.
      hodlSecureCardsEntry: () => null,
      hodlSecureCardsValid: (candidate, words) => candidate === entry && words === 24,
      hodlSecureSession: {},
      sessionGet: () => entry,
      hodlSecureKeyOf: () => "1",
      hodlKeys: [state],
      hodlActiveKey: 0,
      hodlUpdateSeedLengthControl: () => {},
      hodlQueueMasterFingerprintPreview: () => {},
      hodlStopDerivation: () => {},
      hodlCaptureKey: () => {},
      hodlInvalidateActiveKeyOutput: () => {},
      hodlRenderKeyForm: () => {},
      hodlRestoreFormFields: () => {},
    },
    settable: ["hodlTargetWordCount"],
  });
  mod.__set.hodlTargetWordCount(12);

  mod.hodlSetSeedLength(24);
  assert.equal(mod.hodlTargetWordCount, 24);
  assert.equal(state.targetWords, 24);

  mod.hodlSetSeedLength(12);
  assert.equal(mod.hodlTargetWordCount, 24);
});

test("secure card changes refresh the seed-length control", () => {
  assert.match(fnSource("hodlSecureCardsChanged"), /hodlUpdateSeedLengthControl\(\);/);
});

test("the unused secure-card text entry helper is removed", () => {
  assert.doesNotMatch(app, /hodlSecureCardsEntryFromText/);
});

const typedCardsInputHandlerSource = () => {
  const start = app.indexOf('    input.oninput = () => {\n      if (!direct) hodlCardSuit = hodlCardRank = "";');
  assert.ok(start >= 0, "typed cards input handler");
  const end = app.indexOf("\n    };", start);
  assert.ok(end > start, "typed cards input handler end");
  return app.slice(start, end + "\n    };".length);
};

const runTypedCardsInput = ({ direct = false, secure = true, hasCards = false } = {}) => {
  const input = { value: "", oninput: null };
  const state = { fields: { cards: "As" } };
  const modeCalls = [];
  const context = {
    input,
    direct,
    state,
    hodlCardSuit: "A",
    hodlCardRank: "S",
    hodlApplyFilteredInput: () => {},
    hodlFilterDirectCards: (value) => value,
    hodlFilterCards: (value) => value,
    hodlCardColemanSymbols: false,
    hodlUpdateDirectCards: () => {},
    hodlUpdateCards: () => {},
    hodlKeys: [state],
    hodlActiveKey: 0,
    hodlSecureCardsActive: () => secure && !direct,
    hodlSecureCardsHasCards: () => hasCards,
    hodlSecureKeyOf: () => "1",
    hodlSetMode: (mode) => modeCalls.push(mode),
    hodlKeyMode: "cards",
  };
  runInNewContext(`${typedCardsInputHandlerSource()}\ninput.oninput();`, context);
  return { modeCalls, state };
};

test("emptying typed hashed cards redraws the secure pad only when allowed", () => {
  const cleared = runTypedCardsInput();
  assert.deepEqual(cleared.modeCalls, ["cards"]);
  assert.equal(cleared.state.fields.cards, "");

  for (const options of [{ hasCards: true }, { secure: false }, { direct: true }]) {
    assert.deepEqual(runTypedCardsInput(options).modeCalls, []);
  }
});

test("secure card meta requires a valid transcript for green indicators", async () => {
  const entry = cardsEntry("hashed", 104);
  for (let value = 0; value < 52; value += 1) cardsPush(entry, value);
  cardsPush(entry, 0);

  let words = 12, rows = null;
  const mod = await loadAppFunctions([
    "hodlRenderSecureCardsMeta", "hodlSecureCardsTokensOf", "hodlSecureCardsValid",
    "hodlSecureCardsDeckRule", "hodlSecureCardsBits", "hodlCardNeeded",
    "hodlCardWithoutReplacementBits",
  ], {
    stubs: {
      ...secureEntryStubs,
      document: { getElementById: (id) => id === "cards-meta" ? {} : null },
      hodlSecureCardsEntry: () => entry,
      hodlSeedConfig: () => ({ words, bits: words === 12 ? 128 : 256 }),
      hodlSecureCardsRecommendation: () => ({ count: words === 12 ? 25 : 60 }),
      hodlRenderMeta: (id, rendered) => {
        assert.equal(id, "cards-meta");
        rows = rendered;
      },
      hodlMetaValue: (text, green) => ({ text, green }),
      hodlMetaToken: "",
      hodlTText: (text) => text,
    },
  });

  const render = (target) => {
    words = target;
    rows = null;
    mod.hodlRenderSecureCardsMeta();
    assert.ok(rows);
    return {
      valid: mod.hodlSecureCardsValid(entry, target),
      count: rows[0][1].text,
      green: [rows[0][1].green, rows[1][1].green],
    };
  };

  const twelve = render(12);
  assert.equal(twelve.valid, false, "a second deck is invalid for 12 words");
  assert.equal(twelve.count, "53");
  assert.deepEqual(twelve.green, [false, false]);

  const twentyFour = render(24);
  assert.equal(twentyFour.valid, true);
  assert.equal(twentyFour.count, "53");
  assert.deepEqual(twentyFour.green, [false, false]);
});
