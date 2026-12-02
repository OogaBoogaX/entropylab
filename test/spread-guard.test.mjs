import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { parse } from "acorn";
import { comparePsbtDocs } from "../src/js/psbt-diff.js";
import { musig2PsbtEvidence } from "../src/js/musig2-verify.js";
import { parseEnvelopes } from "../src/js/inscription.js";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const allowlist = JSON.parse(readFileSync(join(root, "test/fixtures/spread-allowlist.json"), "utf8"));

// Parse instead of masking: only real call nodes can become sites. Starting
// at the callee preserves the call text used by the allowlist (and excludes
// `new`, as the old scanner did).
function findSites(source, file, unreadable = []) {
  let ast;
  try {
    ast = parse(source, {
      ecmaVersion: "latest",
      sourceType: "module",
      allowHashBang: true,
      locations: true,
    });
  } catch (error) {
    unreadable.push({ file, line: error.loc?.line ?? 1, code: error.message });
    return [];
  }
  const sites = [];
  const walk = (node) => {
    if (!node || typeof node !== "object") return;
    if (node.type === "CallExpression" || node.type === "NewExpression") {
      const spread = node.arguments.some((argument) => argument.type === "SpreadElement");
      // .apply is the other spread-into-call form guarded by this test.
      const apply = node.callee.type === "MemberExpression"
        && (node.callee.computed
          ? (node.callee.property.type === "Literal"
            && node.callee.property.value === "apply")
            || (node.callee.property.type === "TemplateLiteral"
              && node.callee.property.expressions.length === 0
              && node.callee.property.quasis[0].value.cooked === "apply")
          : node.callee.property.type === "Identifier"
            && node.callee.property.name === "apply");
      if (spread || apply) {
        // The old scanner reported a non-computed member on a returned callee
        // from the property onward; the allowlist pins that call text.
        const startNode = node.callee.type === "MemberExpression"
          && !node.callee.computed
          && node.callee.object.type === "CallExpression"
          ? node.callee.property
          : node.callee;
        sites.push({
          file,
          line: startNode.loc.start.line,
          code: source.slice(startNode.start, node.end).replace(/\s+/g, " ").trim(),
        });
      }
    }
    for (const value of Object.values(node)) {
      if (Array.isArray(value)) {
        for (const child of value) walk(child);
      } else if (value && typeof value === "object") {
        walk(value);
      }
    }
  };
  walk(ast);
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
    "function f() { return sha256(concatBytes(tagHash, tagHash, ...chunks)); }",
    "const header = concat(varint(BigInt(n + 1)), ...columns.map((c) => varint(c.type)));",
    "rows.push(\n  ...items.map(toRow),\n);",
    "fn(\n  a,\n  ...rest\n)",
    "consume([0], ...items)",
    "consume({ a: 1 }, ...items)",
    'findings.push({ side: "after" }, ...list)',
    "el.replaceChildren(first[0], ...rest)",
    "fn(a[i], ...items)",
    'fn("a;b", ...items)',
    "class C { #items; m() { fn(...this.#items); } }",
    "out.push.apply(out, items)",
    "fn.apply(void 0, items)",
    'fn["apply"](null, items)',
    'fn[`apply`](null, items)',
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
    "({ ...o })",
    "function f(...args) {}",
    "export function taggedHash(tag, ...chunks) {}",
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
  for (const line of nonSites) {
    const unreadable = [];
    assert.deepEqual(findSites(line, "sample.js", unreadable), [], line);
    assert.deepEqual(unreadable, [], line);
  }
});

test("the AST distinguishes call spreads from other spread syntax", () => {
  for (const source of ["new C(...args)", "obj?.m(...xs)"]) {
    assert.equal(findSites(source, "sample.js").length, 1, source);
  }
  for (const source of ["[...a]", "({ ...o })", "function f(...rest) {}"]) {
    const unreadable = [];
    assert.deepEqual(findSites(source, "sample.js", unreadable), [], source);
    assert.deepEqual(unreadable, [], source);
  }
});

test("template, regex and comment text cannot create a site", () => {
  const sources = [
    "const t = `f(...x)`;",
    "const r = /f(...x)/;",
    "// f(...x)\n/* f(...x) */",
  ];
  for (const source of sources) {
    const unreadable = [];
    assert.deepEqual(findSites(source, "sample.js", unreadable), [], source);
    assert.deepEqual(unreadable, [], source);
  }
});

test("an identifier named of does not make division start a regex", () => {
  const source = "let of = 4; let r = of / 2; out.push(...items)";
  assert.equal(findSites(source, "sample.js").length, 1);
  // The second division closes the old scanner's bogus regex, exposing the
  // hidden call; without it the old reader rejects the unclosed regex instead.
  assert.equal(findSites(`${source}; let q = 8 / 2;`, "sample.js").length, 1);
});

test("a for-of head still treats its iterable as a regex", () => {
  const unreadable = [];
  assert.deepEqual(findSites("for (const m of /a/g.exec(s)) fn(m)", "sample.js", unreadable), []);
  assert.deepEqual(unreadable, []);
  assert.deepEqual(findSites("for (const m of /fn(...fake)/g.exec(s)) fn(m)", "sample.js"), []);
});

test("a for-await-of head still treats its iterable as a regex", () => {
  const unreadable = [];
  assert.deepEqual(findSites("async function f() { for await (const m of /fn(...fake)/g.exec(s)) fn(m) }", "sample.js", unreadable), []);
  assert.deepEqual(unreadable, []);
  assert.equal(findSites("async function f() { for await (const m of /x=/g.exec(s)) fn(...items) / 2; }", "sample.js", unreadable).length, 1);
  assert.deepEqual(unreadable, []);
});

test("in before a regex inside a template interpolation keeps the call visible", () => {
  const unreadable = [];
  assert.equal(
    findSites("const t = `${x in /}/.test(fn(...items))}`;", "sample.js", unreadable).length,
    1,
  );
  assert.deepEqual(unreadable, []);
});

test("method rest parameters are not sites", () => {
  const unreadable = [];
  assert.deepEqual(findSites("({ add(...items) {} })", "sample.js", unreadable), []);
  assert.deepEqual(unreadable, []);
});

test("a labeled block is a block, not an object literal", () => {
  const unreadable = [];
  assert.deepEqual(
    findSites("label: { if (a) /fn(...fake)/.test(s); }", "sample.js", unreadable),
    [],
  );
  assert.deepEqual(unreadable, []);
});

test("the round-13b labeled-block examples keep later calls visible", () => {
  const sources = [
    "label: { if (raw) /[`]/.test(raw); out.push(...items); }",
    "const t = `${() => { label: { if (a) /}}/.test(s); } fn(...items); }}`;",
  ];
  for (const source of sources) {
    const unreadable = [];
    assert.equal(findSites(source, "sample.js", unreadable).length, 1, source);
    assert.deepEqual(unreadable, [], source);
  }
});

test("a case clause block is a block, not an object literal", () => {
  const source = "switch (x) { case 1: { if (a) /`/.test(s); } } out.push(...items);";
  const unreadable = [];
  assert.equal(findSites(source, "sample.js", unreadable).length, 1);
  assert.deepEqual(unreadable, []);
});

test("an object property value after a colon stays an object literal", () => {
  const source = "const o = { a: { if: 1 } }; out.push(...items) / 2;";
  const unreadable = [];
  assert.equal(findSites(source, "sample.js", unreadable).length, 1);
  assert.deepEqual(unreadable, []);
});

test("calls followed by blocks are not declarations", () => {
  const sources = [
    "class A extends mix(...items) {}",
    "out.push(...items)\n{ }",
    "out.push.apply(out, items)\n{ }",
  ];
  for (const source of sources) assert.equal(findSites(source, "sample.js").length, 1, source);
});

test("a regex can start a braceless control-statement body", () => {
  const sources = [
    "if (raw) /['\"]/.test(raw); out.push(...items);",
    "if (raw) /[`]/.test(raw);\nout.push(...items);",
    "while (raw) /['\"]/.test(raw); out.push(...items);",
    "for (;raw;) /['\"]/.test(raw); out.push(...items);",
  ];
  for (const source of sources) {
    const unreadable = [];
    assert.equal(findSites(source, "sample.js", unreadable).length, 1, source);
    assert.deepEqual(unreadable, [], source);
  }
});

test("division after properties and postfix updates is not a regex", () => {
  const sources = [
    "const share = stats.in / Math.max(...counts); // ratio",
    "const step = i++ / Math.max(...counts); // ratio",
    "const step = i-- / Math.max(...counts); // ratio",
    "a++ / 2; out.push(...items)",
  ];
  for (const source of sources) {
    const unreadable = [];
    assert.equal(findSites(source, "sample.js", unreadable).length, 1, source);
    assert.deepEqual(unreadable, [], source);
  }
});

test("property-named control words do not turn division into a regex", () => {
  const sources = [
    "const r = stats.for(a) / b + fn(...items) / 2;",
    "opts.if(x) / a + fn(...items) / b",
    "cfg.while(x) / a + fn(...items) / b",
    "obj.if(x) / 2; out.push(...items) / 1",
  ];
  for (const source of sources) {
    const unreadable = [];
    assert.equal(findSites(source, "sample.js", unreadable).length, 1, source);
    assert.deepEqual(unreadable, [], source);
  }
});

test("postfix updates on bracketed and called members are division", () => {
  const sources = [
    "a[b]++ / 2 / fn(...items)",
    "f().x++ / 2 / fn(...items)",
    "a[b]++ / 2; out.push(...items) / 1",
  ];
  for (const source of sources) {
    const unreadable = [];
    assert.equal(findSites(source, "sample.js", unreadable).length, 1, source);
    assert.deepEqual(unreadable, [], source);
  }
});

test("division after an expression cannot hide a later spread call", () => {
  const leftContexts = [
    "x",
    "x++",
    "a[b]++",
    "f()",
    "obj.if(y)",
    "obj.for(y)",
    "obj.while(y)",
    '"s"',
    "1",
  ];
  for (const left of leftContexts) {
    const source = `${left} / 2; out.push(...items) / 1;`;
    const unreadable = [];
    assert.equal(findSites(source, "sample.js", unreadable).length, 1, source);
    assert.deepEqual(unreadable, [], source);
  }
});

test("if heads blank regex bodies, not fake calls", () => {
  const unreadable = [];
  assert.deepEqual(findSites("if (x) /fn(...fake)/.test(s)", "sample.js", unreadable), []);
  assert.deepEqual(unreadable, []);
  assert.equal(
    findSites("if (x) /fn(...fake)/.test(s); out.push(...items)", "sample.js", unreadable).length,
    1,
  );
  assert.deepEqual(unreadable, []);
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
    ["const row = handlers[kind](...items);", "handlers[kind](...items)"],
    ["make(a)(...items)", "make(a)(...items)"],
    ["new Uint8Array(...items)", "Uint8Array(...items)"],
    ['hodlElement("#" + id).replaceChildren(...nodes)', "replaceChildren(...nodes)"],
  ];
  for (const [source, code] of cases) {
    const sites = findSites(source, "sample.js");
    assert.equal(sites.length, 1, source);
    assert.equal(sites[0].code, code, source);
  }
});

test("a file that fails to parse is reported as unreadable", () => {
  const unreadable = [];
  assert.deepEqual(findSites("out.push(...items", "sample.js", unreadable), []);
  assert.equal(unreadable.length, 1);
  assert.equal(unreadable[0].file, "sample.js");
  assert.equal(unreadable[0].line, 1);
  assert.match(unreadable[0].code, /^Unexpected token /);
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
