import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { comparePsbtDocs } from "../src/js/psbt-diff.js";
import { musig2PsbtEvidence } from "../src/js/musig2-verify.js";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const allowlist = JSON.parse(readFileSync(join(root, "test/fixtures/spread-allowlist.json"), "utf8"));

// A spread into a call, or a `.apply` whose receiver is a builtin: the shapes
// that can exceed an engine's argument limit. `[^;]*?[(,]` steps over nested
// calls before the spread, so `concat(varint(BigInt(n + 1)), ...parts)` counts.
const SITE = /\b(?:replaceChildren|append|prepend|push|unshift|splice|concat|max|min|fromCharCode|fromCodePoint)\((?:[^;]*?[(,]\s*)?\.\.\.[A-Za-z_$(]|\.apply\(\s*(?:null|undefined|String|Math|this)\s*,/;

// One site per raw source line, no masking: a quote, backtick or regex
// anywhere earlier on the line cannot swallow the site after it.
function findSites(source, file) {
  const sites = [];
  const lines = source.split("\n");
  for (let index = 0; index < lines.length; index++) {
    const code = lines[index].trim();
    if (code.startsWith("//") || code.startsWith("/*") || code.startsWith("*")) continue;
    if (SITE.test(lines[index])) sites.push({ file, line: index + 1, code });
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
    "`${parts.push(...more)}`",
    "const header = concat(varint(BigInt(n + 1)), ...columns.map((column) => varint(column.type)));",
  ];
  const nonSites = [
    "[...a]",
    "{ ...o }",
    "function f(...args) {}",
    "new Set([...a, ...b])",
    "const x = [...list].sort();",
    "// x.push(...y)",
  ];
  for (const line of sites) assert.equal(findSites(line, "sample.js").length, 1, line);
  for (const line of nonSites) assert.deepEqual(findSites(line, "sample.js"), [], line);
  // A regex at statement position after `)` used to be lexed as a division, so
  // the quote inside it opened a phantom string that blanked the rest of the
  // file up to the next quote, hiding every site in between (wallet-export.js).
  assert.equal(findSites("if (ok) /['\"]/.test(s);\nout.push(...items);", "sample.js").length, 1);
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
  const used = new Set();
  for (const site of sites) {
    const matches = allowlist.filter((entry) => entry.file === site.file && site.code.includes(entry.contains));
    if (matches.length !== 1) unmatched.push({ site, matches: matches.length });
    else used.add(matches[0]);
  }
  assert.deepEqual(unmatched, [], `unmatched spread sites:\n${unmatched.map(({ site, matches }) => `${site.file}:${site.line} (${matches} allowlist matches) ${site.code}`).join("\n")}`);
  const stale = allowlist.filter((entry) => !used.has(entry));
  assert.deepEqual(stale, [], `stale allowlist entries:\n${stale.map((entry) => `${entry.file}: ${entry.contains}`).join("\n")}`);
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
  const doc = { inputs: [{ nested: [pairs] }], outputs: [] };
  assert.deepEqual(musig2PsbtEvidence(doc), []);
});

test("sqlite-reader overflow concat is covered by the spread scan", () => {
  // src/js/sqlite-reader.js is a classic script (no module export), and a
  // 200,000-page overflow chain would need ~100 MB of file, so the scan above
  // is the guard that concat(...chunks) is gone and concat(chunks) is used.
  const source = readFileSync(join(root, "src/js/sqlite-reader.js"), "utf8");
  assert.equal(/concat\(\s*\.\.\./.test(source), false);
  assert.equal(source.includes("concat(chunks)"), true);
});
