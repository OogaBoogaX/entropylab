import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { comparePsbtDocs } from "../src/js/psbt-diff.js";
import { musig2PsbtEvidence } from "../src/js/musig2-verify.js";
import { parseEnvelopes } from "../src/js/inscription.js";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const allowlist = JSON.parse(readFileSync(join(root, "test/fixtures/spread-allowlist.json"), "utf8"));

// A possible call, including a method receiver. The argument parser below
// decides whether it has a top-level spread; every `.apply` is a site
// regardless of its receiver. Rest parameters and spreads inside nested
// array/object literals do not count. The second alternative handles a
// computed or returned callee, whose code starts at the line's statement.
const SITE = /(?<!function\s+)(?<![\w$])(?!(?:function|if|for|while|switch|catch|return|typeof|new|await)(?![\w$]))(?:[A-Za-z_$][\w$]*\s*(?:\?\.|\.)\s*)*[A-Za-z_$][\w$]*\s*(?:\?\.\s*)?\(|(?:\]|\))\s*(?:\?\.\s*)?\(/g;

const REGEX_PREFIX = "(,=:[!&|?{};+-*%^~<>";
const REGEX_WORDS = new Set([
  "return", "throw", "case", "delete", "void", "typeof", "instanceof",
  "in", "of", "new", "yield", "await", "else", "do",
]);
const readRegex = (text, start) => {
  let characterClass = false;
  for (let i = start + 1; i < text.length; i++) {
    const char = text[i];
    if (char === "\\") {
      if (i + 1 >= text.length || text[i + 1] === "\n" || text[i + 1] === "\r") return null;
      i++;
    } else if (char === "\n" || char === "\r") {
      return null;
    } else if (characterClass) {
      if (char === "]") characterClass = false;
    } else if (char === "[") {
      characterClass = true;
    } else if (char === "/") {
      i++;
      while (i < text.length && /[A-Za-z]/.test(text[i])) i++;
      return i;
    }
  }
  return null;
};

// Blank comments, strings, regexes and template text without moving any
// offsets. Template interpolations remain code, with their delimiters blanked.
// This gives the call balancer a view in which only real brackets and spreads
// remain, and identifies computed-callee matches inside literals as non-code.
const maskSource = (text) => {
  const masked = text.split("");
  const candidates = text.split("");
  const blank = (start, end, view = masked) => {
    for (let i = start; i < end; i++) {
      if (text[i] !== "\n" && text[i] !== "\r") view[i] = " ";
    }
  };
  const blankComment = (start, end) => {
    blank(start, end);
    blank(start, end, candidates);
  };
  const readString = (start) => {
    for (let i = start + 1; i < text.length; i++) {
      if (text[i] === "\\") {
        i++;
        if (text[i] === "\r" && text[i + 1] === "\n") i++;
      } else if (text[i] === text[start]) {
        return i + 1;
      } else if (text[i] === "\n" || text[i] === "\r") {
        return i;
      }
    }
    return text.length;
  };
  function readTemplate(start) {
    blank(start, start + 1);
    let rawStart = start + 1;
    let i = rawStart;
    while (i < text.length) {
      if (text[i] === "\\") {
        i += 2;
        if (text[i - 1] === "\r" && text[i] === "\n") i++;
      } else if (text[i] === "`") {
        blank(rawStart, i + 1);
        return i + 1;
      } else if (text[i] === "$" && text[i + 1] === "{") {
        blank(rawStart, i + 2);
        i = readCode(i + 2, true);
        rawStart = i;
      } else {
        i++;
      }
    }
    blank(rawStart, text.length);
    return text.length;
  }
  function readCode(start, interpolation = false) {
    let braces = 0;
    let previous = "";
    let word = "";
    let i = start;
    while (i < text.length) {
      const char = text[i];
      if (/\s/.test(char)) {
        i++;
        continue;
      }
      if (char === "/" && text[i + 1] === "/") {
        let end = i + 2;
        while (end < text.length && text[end] !== "\n" && text[end] !== "\r") end++;
        blankComment(i, end);
        i = end;
        continue;
      }
      if (char === "/" && text[i + 1] === "*") {
        const close = text.indexOf("*/", i + 2);
        const end = close === -1 ? text.length : close + 2;
        blankComment(i, end);
        i = end;
        if (close === -1) return i;
        continue;
      }
      if (char === "\"" || char === "'") {
        const end = readString(i);
        blank(i, end);
        i = end;
        previous = char;
        word = "";
        continue;
      }
      if (char === "`") {
        i = readTemplate(i);
        previous = "`";
        word = "";
        continue;
      }
      if (char === "/" && (!previous || REGEX_PREFIX.includes(previous) || REGEX_WORDS.has(word))) {
        const end = readRegex(text, i);
        if (end !== null) {
          blank(i, end);
          i = end;
          previous = "/";
          word = "";
          continue;
        }
      }
      if (interpolation && char === "}" && braces === 0) {
        blank(i, i + 1);
        return i + 1;
      }
      if (char === "{") braces++;
      else if (char === "}" && braces > 0) braces--;
      if (/[\w$]/.test(char)) {
        if (!/[\w$]/.test(previous)) word = "";
        word += char;
      } else {
        word = "";
      }
      previous = char;
      i++;
    }
    return i;
  }
  readCode(0);
  return { code: masked.join(""), candidates: candidates.join("") };
};

// Read from the opening parenthesis to its balanced closing parenthesis.
// Actual code is read through the lexical mask above, so literal brackets and
// spreads cannot affect real calls.
const readCall = (text, source, start, open) => {
  const closers = [];
  let spread = false;
  for (let i = open; i < text.length; i++) {
    const char = text[i];
    if (char === "(") closers.push(")");
    else if (char === "[") closers.push("]");
    else if (char === "{") closers.push("}");
    else if (char === ")" || char === "]" || char === "}") {
      if (char !== closers.pop()) return null;
      if (!closers.length) {
        return {
          code: source.slice(start, i + 1).replace(/\s+/g, " ").trim(),
          spread,
        };
      }
    } else if (closers.length === 1 && text.startsWith("...", i)) {
      spread = true;
    }
  }
  return null;
};

// Find candidates with comments blanked, then balance and filter them with
// the fully masked view. Both views keep the source's exact offsets.
function findSites(source, file, unreadable = []) {
  const text = source;
  const { code, candidates } = maskSource(text);
  const sites = [];
  for (const match of candidates.matchAll(SITE)) {
    const open = match.index + match[0].length - 1;
    const computed = match[0][0] === "]" || match[0][0] === ")";
    const inCode = code.slice(match.index, open).trim() !== "";
    if (!inCode) continue;
    let start = match.index;
    if (computed) {
      const lineStart = code.lastIndexOf("\n", match.index) + 1;
      start = lineStart + code.slice(lineStart, match.index).lastIndexOf(";") + 1;
    }
    const line = text.slice(0, match.index).split("\n").length;
    const call = readCall(code, text, start, open);
    if (!call) {
      unreadable.push({ file, line, code: text.slice(start, start + 80) });
      continue;
    }
    const callee = candidates.slice(match.index, open).replace(/\s+/g, "").replace(/\?\.$/, "");
    const isApply = callee.endsWith(".apply")
      || (callee === "apply" && /\.\s*$/.test(candidates.slice(0, match.index)));
    if (!call.spread && !isApply) continue;
    sites.push({ file, line, code: call.code });
  }
  return sites;
}

test("the scanner finds every spread-into-call shape and no non-site", () => {
  const sites = [
    "out.push(...items)",
    "out.push(... items)",
    "out.push(...\n  items)",
    "out.push(...[...items])",
    "Math.max(...counts.values())",
    "el.replaceChildren(...rows.map((r) => r))",
    "concat(header, ...parts)",
    "String.fromCharCode.apply(null, bytes)",
    "x.push (...items)",
    "return sha256(concatBytes(tagHash, tagHash, ...chunks));",
    "const header = concat(varint(BigInt(n + 1)), ...columns.map((c) => varint(c.type)));",
    "rows.push(\n  ...items.map(toRow),\n);",
    "fn(\n  a,\n  ...rest\n)",
    "consume([0], ...items)",
    "consume({ a: 1 }, ...items)",
    'findings.push({ side: "after" }, ...list)',
    "el.replaceChildren(first[0], ...rest)",
    "fn(a[i], ...items)",
    'fn("a;b", ...items)',
    "fn(...#items)",
    "out.push.apply(out, items)",
    "fn.apply(void 0, items)",
    "Reflect.apply(fn, null, items)",
    "el.replaceChildren?.(...items)",
    "a?.b.push(...items)",
    "handlers[kind](...items)",
    "handlers[kind]?.(...items)",
    "make(a)(...items)",
    "make(a)?.(...items)",
    "fn.apply?.(null, items)",
    "new Uint8Array(...items)",
    "new$handler(...items)",
    "return$(...items)",
    "consume /* note */ (...items);",
    "consume // note\n  (...items);",
    "rows.push( // caller's items\n  ...items,\n)",
    "fn(/* caller's items */ ...items)",
    "fn(/['\"(]/, ...items)",
    "fn(`outer ${ok ? `it's` : \"\"}`, ...items)",
  ];
  const nonSites = [
    "[...a]",
    "consume([...items])",
    "{ ...o }",
    "function f(...args) {}",
    "export function taggedHash(tag, ...chunks) {",
    "new Set([...a, ...b])",
    "hardenedPath([BIP85_PURPOSE, app, ...rest])",
    'make("input", { id: "x", ...fieldAttributes("y") })',
    "new Uint8Array([0x02, padded.length, ...padded])",
    "normalizeEntry({ ...previous, ...fields, id: previous.id })",
    "// x.push(...y)",
    "/* x.push(...y) */",
    "/*\n * x.push(...y)\n */",
    'throw new Error("unsupported: sh(wsh(...))")',
    "`unsupported: sh(wsh(...))`",
  ];
  for (const line of sites) assert.equal(findSites(line, "sample.js").length, 1, line);
  for (const line of nonSites) assert.deepEqual(findSites(line, "sample.js"), [], line);
});

test("a wrapped operator line does not hide a spread call", () => {
  const unreadable = [];
  const sites = findSites("consume(base\n  * factor, ...items);", "sample.js", unreadable);
  assert.equal(sites.length, 1);
  assert.deepEqual(unreadable, []);
});

test("the scanner reports every spread call on a line", () => {
  const sites = findSites(
    "const min = Math.min(...frac), max = Math.max(...frac);\nMath.max(...counts.values());",
    "sample.js",
  );
  assert.deepEqual(sites.map((site) => site.line), [1, 1, 2]);
});

test("a site's code is the whole collapsed call", () => {
  const sites = findSites("rows.push(\n  ...items.map(toRow),\n);", "sample.js");
  assert.equal(sites.length, 1);
  assert.equal(sites[0].code, "rows.push( ...items.map(toRow), )");
});

test("optional and computed callees keep stable call text", () => {
  const cases = [
    ["a?.b.push(...items)", "a?.b.push(...items)"],
    ["const row = handlers[kind](...items);", "const row = handlers[kind](...items)"],
    ["return make(a)(...items);", "return make(a)(...items)"],
    ["new Uint8Array(...items)", "Uint8Array(...items)"],
  ];
  for (const [source, code] of cases) {
    const sites = findSites(source, "sample.js");
    assert.equal(sites.length, 1, source);
    assert.equal(sites[0].code, code, source);
  }
});

test("the scanner collects a call it cannot read", () => {
  const unreadable = [];
  assert.deepEqual(findSites("out.push(...items", "sample.js", unreadable), []);
  assert.deepEqual(unreadable, [
    { file: "sample.js", line: 1, code: "out.push(...items" },
  ]);
});

test("spread-into-call sites are bounded or fixed", () => {
  const dir = join(root, "src/js");
  const files = readdirSync(dir).filter((name) => name.endsWith(".js") && !name.endsWith("-wasm-b64.js"));
  const sites = [];
  const unreadable = [];
  for (const name of files) {
    const file = `src/js/${name}`;
    const source = readFileSync(join(root, file), "utf8");
    sites.push(...findSites(source, file, unreadable));
  }
  assert.deepEqual(unreadable, [], `unreadable calls:\n${unreadable.map((site) => `${site.file}:${site.line} ${site.code}`).join("\n")}`);
  const unmatched = [];
  const used = new Map(allowlist.map((entry) => [entry, []]));
  for (const site of sites) {
    const matches = allowlist.filter((entry) => entry.file === site.file && site.code === entry.call);
    if (matches.length !== 1) unmatched.push({ site, matches: matches.length });
    else used.get(matches[0]).push(site);
  }
  assert.deepEqual(unmatched, [], `unmatched spread sites:\n${unmatched.map(({ site, matches }) => `${site.file}:${site.line} (${matches} allowlist matches) ${site.code}`).join("\n")}`);
  // Identical calls may share an entry only when it declares their exact
  // count. Otherwise a second call covered by one entry would pass silently.
  const ambiguous = allowlist.filter((entry) => {
    const count = used.get(entry).length;
    return entry.count === undefined ? count > 1 : count > 0 && count !== entry.count;
  });
  assert.deepEqual(ambiguous, [], `allowlist entries matching the wrong number of sites:\n${ambiguous.map((entry) => `${entry.file}: ${entry.call}`).join("\n")}`);
  const stale = allowlist.filter((entry) => used.get(entry).length === 0);
  assert.deepEqual(stale, [], `stale allowlist entries:\n${stale.map((entry) => `${entry.file}: ${entry.call}`).join("\n")}`);
});

test("psbt-diff compares a 200,000-pair global map without spreading it into one call", () => {
  const before = { globals: [], inputs: [], outputs: [], tx: { inputs: [], outputs: [] } };
  const after = {
    globals: Array.from({ length: 200000 }, (_, index) => ({ key: `fc${index.toString(16).padStart(8, "0")}`, value: "00" })),
    inputs: [],
    outputs: [],
    tx: { inputs: [], outputs: [] },
  };
  const result = comparePsbtDocs(before, after);
  assert.equal(result.changes.length, 200000);
  assert.equal(result.metadataChanged, true);
});

test("musig2-verify maps a nested 200,000-pair collection without spreading it into one call", () => {
  const pairs = Array.from({ length: 200000 }, () => ({ key: "ff", value: "00" }));
  // The pairs sit two containers deep, so mapPairs' recursive `pairs.push`
  // path (not just its leaf collect) runs on 200,000 items.
  const doc = { inputs: [{ nested: [{ deeper: [pairs] }] }], outputs: [] };
  assert.deepEqual(musig2PsbtEvidence(doc), []);
});

test("musig2-verify records 200,000 participant fields without spreading them into one call", () => {
  // One record per PSBT_IN_MUSIG2_PARTICIPANT_PUBKEYS field: the aggregation
  // budget does not bound the number of records, so the push must not spread.
  const fields = Array.from({ length: 200000 }, (_, index) => ({
    key: `1a${index.toString(16).padStart(4, "0")}`,
    value: "00".repeat(33),
  }));
  const records = musig2PsbtEvidence({ inputs: [fields], outputs: [] });
  assert.equal(records.length, 200000);
});

test("inscription parses a 200,000-chunk body without spreading it into one call", () => {
  const script = [0x00, 0x63, 0x03, 0x6f, 0x72, 0x64, 0x00];
  for (let i = 0; i < 200000; i++) script.push(0x01, 0x00);
  script.push(0x68);
  const { envelopes, error } = parseEnvelopes(Uint8Array.from(script));
  assert.equal(error, null);
  assert.equal(envelopes.length, 1);
  assert.equal(envelopes[0].bodyBytes, 200000);
});

test("sqlite-reader overflow concat is covered by the spread scan", () => {
  // src/js/sqlite-reader.js is a classic script (no module export), and a
  // 200,000-page overflow chain would need ~100 MB of file, so the scan above
  // is the guard that concat(...chunks) is gone and concat(chunks) is used.
  const source = readFileSync(join(root, "src/js/sqlite-reader.js"), "utf8");
  assert.equal(/concat\(\s*\.\.\./.test(source), false);
  assert.equal(source.includes("concat(chunks)"), true);
});
