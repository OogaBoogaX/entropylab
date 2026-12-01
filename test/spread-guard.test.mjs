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
// array/object literals do not count.
const SITE = /(?<!function\s+)(?<![\w$])(?!(?:function|if|for|while|switch|catch|return|typeof|new|await)\b)(?:[A-Za-z_$][\w$]*\s*\.\s*)*[A-Za-z_$][\w$]*\s*\(/g;

// Read from the opening parenthesis to its balanced closing parenthesis.
// Strings and template literals are skipped so their brackets, semicolons and
// spread-like contents cannot affect the parse.
const readCall = (text, start, open) => {
  const closers = [];
  let spread = false;
  for (let i = open; i < text.length; i++) {
    const char = text[i];
    if (char === "\"" || char === "'" || char === "`") {
      const quote = char;
      for (i++; i < text.length; i++) {
        if (text[i] === "\\") i++;
        else if (text[i] === quote) break;
      }
      continue;
    }
    if (char === "(") closers.push(")");
    else if (char === "[") closers.push("]");
    else if (char === "{") closers.push("}");
    else if (char === ")" || char === "]" || char === "}") {
      if (char !== closers.pop()) return null;
      if (!closers.length) {
        return {
          code: text.slice(start, i + 1).replace(/\s+/g, " ").trim(),
          spread,
        };
      }
    } else if (closers.length === 1 && text.startsWith("...", i)
      && /[A-Za-z_$(#]/.test(text[i + 3] || "")) {
      spread = true;
    }
  }
  return null;
};

// Comment-only lines are blanked (line numbering kept) so a commented-out
// call is not a site, then the whole file is scanned so a call wrapped across
// lines is seen.
const COMMENT_ONLY = /^\s*(?:\/\/|\/\*|\*)/;
function findSites(source, file) {
  const text = source.split("\n").map((line) => (COMMENT_ONLY.test(line) ? "" : line)).join("\n");
  const sites = [];
  for (const match of text.matchAll(SITE)) {
    const open = match.index + match[0].length - 1;
    const call = readCall(text, match.index, open);
    if (!call) continue;
    const callee = text.slice(match.index, open).replace(/\s+/g, "");
    if (!call.spread && !callee.endsWith(".apply")) continue;
    const line = text.slice(0, match.index).split("\n").length;
    sites.push({ file, line, code: call.code });
  }
  return sites;
}

test("the scanner finds every spread-into-call shape and no non-site", () => {
  const sites = [
    "out.push(...items)",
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
  ];
  const nonSites = [
    "[...a]",
    "{ ...o }",
    "function f(...args) {}",
    "export function taggedHash(tag, ...chunks) {",
    "new Set([...a, ...b])",
    "hardenedPath([BIP85_PURPOSE, app, ...rest])",
    'make("input", { id: "x", ...fieldAttributes("y") })',
    "new Uint8Array([0x02, padded.length, ...padded])",
    "normalizeEntry({ ...previous, ...fields, id: previous.id })",
    "// x.push(...y)",
  ];
  for (const line of sites) assert.equal(findSites(line, "sample.js").length, 1, line);
  for (const line of nonSites) assert.deepEqual(findSites(line, "sample.js"), [], line);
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

test("spread-into-call sites are bounded or fixed", () => {
  const dir = join(root, "src/js");
  const files = readdirSync(dir).filter((name) => name.endsWith(".js") && !name.endsWith("-wasm-b64.js"));
  const sites = [];
  for (const name of files) {
    const file = `src/js/${name}`;
    const source = readFileSync(join(root, file), "utf8");
    sites.push(...findSites(source, file));
  }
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
