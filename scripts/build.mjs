// EntropyLab build script.
//
// Inlines the sources from src/ into a single self-contained entropylab.html
// at the repository root. The file is a generated artifact (gitignored); CI
// rebuilds it for every test run, deploys it with Pages, and commits it back
// to rock after each merge so the file stays downloadable. The Pages workflow
// copies it to a deployment-only index.html so both / and /entropylab.html
// serve the same application. The output is byte-for-byte reproducible from
// the sources, the version resolved by scripts/version.mjs, and the last
// commit that changed a build input (stamped into the footer; see build-commit.mjs).
//
// The browser test harness builds a staging variant with
// `--test-hooks --out <dir>`: it compiles in the suite's test bridge (see
// src/js/app.js) and writes the files outside the repository root. The
// release build leaves the flag off, so no test code reaches entropylab.html.
import { lstatSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";
import { buildCommit } from "./build-commit.mjs";
import { resolveVersion } from "./version.mjs";
import { applyPreviewBlocks, previewHtmlPlugin } from "./preview-blocks.mjs";
import { checkPreviewWarning } from "./preview-warning-check.mjs";

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const SRC = join(root, "src");

const testHooks = process.argv.includes("--test-hooks");
const preview = process.argv.includes("--preview");
const outFlag = process.argv.indexOf("--out");
if (outFlag !== -1 && !process.argv[outFlag + 1]) throw new Error("--out requires a directory");
const outDir = outFlag === -1 ? root : resolve(root, process.argv[outFlag + 1]);
if (testHooks && outDir === root) {
  throw new Error("--test-hooks requires --out outside the repository root: the release artifact ships no test code");
}
if (preview && outDir === root) {
  throw new Error("--preview requires --out outside the repository root: the release artifact ships no unreleased features");
}
// Unreleased features merge hidden, in two mechanisms. JavaScript gates on the
// __ENTROPYLAB_PREVIEW__ define below: esbuild folds it to false in a release
// build and drops the dead branch. Markup gates on the <!-- preview --> /
// <!-- /preview --> comment blocks that applyPreviewBlocks strips from the
// shell. The preview site (preview.entropylab.online) deploys a --preview
// build, so every merged feature is reachable there; releases and every other
// artifact are release builds.

// Build inputs are committed files. readFileSync and esbuild both follow a
// symbolic link (or a Windows junction), so a committed link would pull a
// file from outside the checkout into the artifact. Refuse any link among
// the inputs before one is read (red-team sweep 0eed735, build #5). --clean
// builds nothing, so it still removes the generated files from such a tree
// (#1477 r5 gate, DeepSeek).
const refuseLinks = (path) => {
  const stats = lstatSync(path);
  if (stats.isSymbolicLink()) throw new Error(`Build input is a symbolic link: ${relative(root, path)}`);
  if (stats.isDirectory()) for (const name of readdirSync(path)) refuseLinks(join(path, name));
};
if (!process.argv.includes("--clean")) {
  // scripts/ too: the build imports its modules and inlines what the
  // worker-source ones return (#1477 r9 gate, DeepSeek).
  for (const input of ["src", "assets", "scripts", "manifest.webmanifest", "package.json"]) refuseLinks(join(root, input));
}

const read = (path) => readFileSync(join(SRC, path), "utf8");
const appFile = "entropylab.html";
const workerFile = "service-worker.js";
const generated = () =>
  [appFile, workerFile, ...readdirSync(root).filter((name) =>
    /^entropylab-\d+(?:\.\d+)*\.html$/.test(name)
  )];

if (process.argv.includes("--clean")) {
  for (const name of generated()) rmSync(join(root, name), { force: true });
  console.log("Removed generated files (entropylab.html, service-worker.js, entropylab-*.html)");
  process.exit(0);
}

// Development declarations derive their patch from first-parent PR merges.
// A clean release uses its declared patch and the signed release revision.
const resolved = resolveVersion(root);
const { version } = resolved;

// Rock builds carry "-dev" (#1406); a release tag never does.
if (!/^\d+(?:\.\d+)*(?:-dev)?$/.test(version)) {
  throw new Error(`Invalid version in package.json: ${version}`);
}

// The footer identifies the exact source revision the build was cut from: the
// last commit that changed a build input. A build from a snapshot without git
// metadata stamps "unknown"; a shallow clone is refused.
const commit = buildCommit(root, { mode: resolved.dev ? "development" : "release" });
if (!/^(?:[0-9a-f]{40}|unknown)$/.test(commit)) {
  throw new Error(`Unexpected git commit id: ${commit}`);
}
if (commit !== "unknown" && commit !== resolved.commit) {
  if (resolved.dev) throw new Error("The development version and footer commit disagree");
  throw new Error(`rock's content is not the release commit; the dev bump must land before building the release (build inputs last changed in ${commit}, the release commit is ${resolved.commit})`);
}

// Both templates that reach the artifact take the same preview-block pass.
const template = applyPreviewBlocks(read("index.html"), preview);
// The page body lives once in shell.html: it is injected into index.html for
// first paint / no-JS and imported by app.js (esbuild text loader) for the
// boot render, so the two can never drift.
const shell = applyPreviewBlocks(read("shell.html"), preview);
const workerTemplate = read("service-worker.js");
const css = read("css/styles.css");
// The stylesheet is inlined into a <style> element as it is: a "</style"
// would end it and turn the rest into page markup (#1477 r2 gate, Kimi).
if (/<\/style/i.test(css)) throw new Error("src/css/styles.css holds </style, which would end the page's inlined <style> element");
// The header logo is inlined as SVG markup so the downloaded file shows it
// without reaching for assets/ (which only exists on the hosted site). The
// empty span is replaced in the template and in the runtime header template.
// The SVG lands raw in the page, whose CSP allows inline script, and inside a
// JS string literal in the bundle (a template literal today; esbuild picks the
// quote). A list of what to refuse kept missing shapes the HTML parser still
// reads: a handler after "/" or straight after a quoted value, javascript:
// split by a tab, and HTML elements such as <meta http-equiv=refresh> or
// <div>, which the parser lifts out of the SVG into the page, where the CSP
// does not stop a redirect (red-team sweep 0eed735, build #1; #1477 gate:
// Kimi, GLM, MiniMax, DeepSeek). So the logo is checked against what it may
// hold: plain shape elements with double-quoted presentation attributes, and
// none of &, <!--, a backtick, ${, a backslash or ' (which the string
// literal would read).
const SVG_ELEMENTS = new Set(["svg", "g", "path", "circle", "ellipse", "rect", "line", "polyline", "polygon", "title"]);
const SVG_ATTRIBUTES = new Set(["xmlns", "viewBox", "width", "height", "d", "fill", "fill-rule", "fill-opacity", "clip-rule", "stroke", "stroke-width", "stroke-linecap", "stroke-linejoin", "stroke-miterlimit", "stroke-opacity", "opacity", "transform", "x", "y", "cx", "cy", "r", "rx", "ry", "x1", "y1", "x2", "y2", "points"]);
// The logo must also be one balanced <svg> element with nothing after it: an
// element left open, or one after the closing tag, lands in the page's HTML,
// where a <title> swallows the rest of the page as text (#1477 r4 gate, Kimi).
const svgProblem = (svg) => {
  // A line break is refused too: it would end the bundle string the logo is
  // spliced into if esbuild ever wrote the shell with quotes, not backticks.
  // The logos are one line (#1477 r9 gate, DeepSeek).
  if (/&|<!--|`|\$\{|\\|'|[\r\n]/.test(svg)) return "an &, <!--, a backtick, ${, a backslash, ' or a line break";
  // The root is written "<svg " with its attributes after a space: the build
  // adds the logo's class and ARIA attributes there, so another root shape
  // (a bare <svg>, a line break after the name) shipped without them
  // (#1477 r8 gate, GLM).
  if (!svg.startsWith("<svg ")) return "a root other than \"<svg \" and its attributes";
  // Tags are read with HTML's whitespace (tab, LF, FF, CR, space), not
  // JavaScript's \s: HTML reads a U+00A0 as part of the tag name, so
  // "</title\u00a0>" closes nothing (#1477 r7 gate, Kimi).
  let problem = null, rootClosed = false;
  const open = [];
  const rest = svg.replace(/<(\/?)([A-Za-z][\w:-]*)((?:[\t\n\f\r ]+[A-Za-z][\w:-]*="[^"<>]*")*)[\t\n\f\r ]*(\/?)>/g, (tag, close, element, attributes, selfClosing) => {
    if (!SVG_ELEMENTS.has(element)) problem ??= `the element <${element}>`;
    // A <title> is an HTML integration point: markup inside it is parsed as
    // HTML, where a nested <title> reads the rest as text and a self-closing
    // tag stays open, so the logo's root never closes (#1477 r6 gate, Kimi).
    // A title holds text only.
    if (open.at(-1) === "title" && !(close && element === "title")) problem ??= "markup inside a <title>";
    for (const [, attribute] of attributes.matchAll(/[\t\n\f\r ]([A-Za-z][\w:-]*)=/g)) {
      if (close || !SVG_ATTRIBUTES.has(attribute)) problem ??= `the attribute ${attribute}`;
    }
    if (rootClosed) problem ??= "markup after the closing </svg>";
    else if (close) {
      if (open.pop() !== element) problem ??= `an unbalanced </${element}>`;
      if (!open.length) rootClosed = true;
    } else if (!selfClosing) {
      if (element === "svg" && open.length) problem ??= "a nested <svg>";
      open.push(element);
    } else if (!open.length) problem ??= "a self-closing root";
    return "";
  });
  if (problem) return problem;
  if (/[<>]/.test(rest)) return "markup that is not a plain element with double-quoted attributes";
  // Text after the root lands in the page too (#1477 r5 gate, Kimi).
  if (rootClosed && !svg.endsWith("</svg>")) return "text after the closing </svg>";
  return open.length || !rootClosed ? `an unclosed <${open.at(-1) ?? "svg"}>` : null;
};
const logoSvg = (name) => {
  const svg = read(`assets/${name}.svg`).trim();
  const problem = svgProblem(svg);
  if (problem) {
    throw new Error(`src/assets/${name}.svg holds ${problem}; the inlined logo may hold only ${[...SVG_ELEMENTS].join(", ")} elements with presentation attributes`);
  }
  return svg.replace("<svg ", `<svg class="site-${name}" aria-hidden="true" focusable="false" `);
};
const siteLogoSpan = '<span class="site-logo" aria-hidden="true"></span>';
const siteLogo = `<span class="site-logo" aria-hidden="true">${logoSvg("logo-dark")}${logoSvg("logo-light")}</span>`;
// Inlined from the same files the site publishes, so the downloaded document
// and the hosted tab icon can never drift apart. The SVG icon is listed last
// so capable browsers prefer it; the PNG stays for those that ignore SVG icons.
const favicon = readFileSync(join(root, "assets/favicon.png")).toString("base64");
const faviconSvg = read("assets/favicon.svg").trim()
  .replace(/\s+/g, " ")
  .replace(/[#<>"% ]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
// The app bundle is minified with legalComments "none", which strips the
// generated WASM module's header comment — but that module compiles in the
// MIT-licensed AEZ v5 vendored at entropylab-wasm/src/aez/ (zears 0.2.1),
// whose notice must survive into this derived artifact. esbuild's banner
// prepends it after minification, the same way the LifeHash notice survives
// via its raw-inlined file header.
const wasmAezNotice = `/*!
 * This application bundles the entropylab-wasm WebAssembly module, which
 * compiles in the AEZ v5 implementation vendored from the zears crate 0.2.1
 * (https://codeberg.org/dunj3/zears), MIT-licensed and not public domain:
 *
 *   Copyright 2025 Daniel Schadt
 *
 *   Permission is hereby granted, free of charge, to any person obtaining a
 *   copy of this software and associated documentation files (the
 *   "Software"), to deal in the Software without restriction, including
 *   without limitation the rights to use, copy, modify, merge, publish,
 *   distribute, sublicense, and/or sell copies of the Software, and to
 *   permit persons to whom the Software is furnished to do so, subject to
 *   the following conditions:
 *
 *   The above copyright notice and this permission notice shall be included
 *   in all copies or substantial portions of the Software.
 *
 *   THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
 *   OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
 *   MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
 *   IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
 *   CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT,
 *   TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE
 *   SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
 */
`;
// shell.html reaches the artifact twice: injected into index.html below and
// inlined into the app bundle by esbuild's text loader for the boot render.
// previewHtmlPlugin applies the same preview-block transform to every .html
// module esbuild loads, so a release build hides the markup in both copies.
// Plugins need the async API.
const previewHtml = previewHtmlPlugin(preview);
// The QR-capture license text goes into a JS comment ahead of the bundle: a
// "*/" would end the comment and run the rest as code, and "</script" or
// "<!--" would change where the page's script element ends (red-team sweep
// 0eed735, build #3).
const ur2License = readFileSync(join(root, "src/licenses/ur2.txt"), "utf8");
if (/\*\/|<\/script|<!--/i.test(ur2License)) {
  throw new Error("src/licenses/ur2.txt holds */, </script or <!--, which would break out of the bundle's license comment");
}
const lnWorker = await (await import("./ln-worker-source.mjs")).buildLnWorkerSource();
let lnFrame = "";
if (preview) {
  // Static srcdoc. No runtime templating, parent-provided code or network loads.
  const script = (await build({
    entryPoints: [join(SRC, "js/ln-frame.js")], bundle: true, minify: true, write: false,
    format: "iife", platform: "browser", target: "es2022", legalComments: "none",
    define: { __LN_WORKER_SOURCE__: JSON.stringify(lnWorker) },
  })).outputFiles[0].text;
  if (/<\/script|<!--/i.test(script)) throw new Error("Lightning frame bundle contains unsafe inline script markup");
  // The shared CSS already passes the closing-style guard above before either inline style is built.
  const template = read("ln-frame.html");
  for (const marker of ["/*FRAME_CSS*/", "/*FRAME_JS*/"]) {
    if (template.split(marker).length !== 2 || css.includes(marker) || script.includes(marker)) {
      throw new Error(`Lightning frame template marker ${marker} must occur exactly once and only in the template`);
    }
  }
  lnFrame = template.replace("/*FRAME_CSS*/", () => css).replace("/*FRAME_JS*/", () => script);
}
const jsMain = (await build({
  entryPoints: [join(SRC, "js/app.js")],
  bundle: true,
  minify: true,
  write: false,
  format: "iife",
  platform: "browser",
  target: "es2022",
  legalComments: "none",
  charset: "utf8",
  loader: { ".html": "text" },
  banner: { js: wasmAezNotice + "\n/*! QR capture: Foundation Devices ur2-derived fragment selection, BSD-2-Clause-Patent.\n" + ur2License + "\n*/\n" },
  plugins: [previewHtml],
  define: {
    __ENTROPYLAB_TEST_HOOKS__: testHooks ? "true" : "false", __LN_WORKER_SOURCE__: JSON.stringify(lnWorker),
    __LN_FRAME_SOURCE__: JSON.stringify(lnFrame),
    __QR_WORKER_SOURCE__: JSON.stringify(await (await import("./qr-worker-source.mjs")).buildQrWorkerSource()),
    __OTS_WORKER_SOURCE__: JSON.stringify(await (await import("./ots-worker-source.mjs")).buildOtsWorkerSource()),
    __ENTROPYLAB_PREVIEW__: preview ? "true" : "false",
  },
})).outputFiles[0].text.split(siteLogoSpan).join(siteLogo)
  // @scure/base probes TextDecoder with "A0+" and a DEL (U+007F). Its source
  // spells DEL as an escape, but esbuild writes the character itself, which
  // HTML forbids in a script. Put the escape back: the string is unchanged.
  .split(String.fromCharCode(0x7f)).join(String.fromCharCode(92) + "x7f");
const jsSqliteWriter = read("js/sqlite-writer.js");
const jsSqliteReader = read("js/sqlite-reader.js");
const jsWalletExport = read("js/wallet-export.js");
const jsCoreWallet = read("js/core-wallet.js");
const jsOnline = read("js/online.js");
const jsNetwork = read("js/network-check.js");
const jsBrowserCheck = read("js/browser-check.js");
const jsLifeHash = read("js/lifehash.js");
const jsEnhanced = read("js/enhanced-inputs.js");
const jsRepeat = read("js/repeat-inputs.js");
// The classic scripts are inlined verbatim: esbuild never sees them, so the
// preview constant would be an undefined name there and break the release
// page. Refuse it at build time; gate classic-script features from app.js.
// Nothing escapes them either, so a "</script" (or a "<!--", which changes
// where the element ends) would close their <script> element early and turn
// the rest into page markup (red-team sweep 0eed735, build #2).
for (const [name, text] of Object.entries({ jsSqliteWriter, jsSqliteReader, jsWalletExport, jsCoreWallet, jsOnline, jsNetwork, jsBrowserCheck, jsLifeHash, jsEnhanced, jsRepeat })) {
  if (text.includes("__ENTROPYLAB_PREVIEW__")) throw new Error(`${name}: classic scripts cannot use __ENTROPYLAB_PREVIEW__ (only ES modules bundled by esbuild see it)`);
  if (/<\/script|<!--/i.test(text)) throw new Error(`${name}: classic scripts are inlined into <script> elements as they are, so they cannot contain </script or <!--`);
}

let html = template
  .replace("/*@@SHELL@@*/", () => shell)
  .split(siteLogoSpan).join(siteLogo)
  .replace("/*@@FAVICON@@*/", () => favicon)
  .replace("/*@@FAVICON_SVG@@*/", () => faviconSvg)
  .replace("/*@@CSS@@*/", () => css)
  .replace("/*@@JS_MAIN@@*/", () => jsMain)
  .replace("/*@@JS_SQLITE_WRITER@@*/", () => jsSqliteWriter)
  .replace("/*@@JS_SQLITE_READER@@*/", () => jsSqliteReader)
  .replace("/*@@JS_WALLET_EXPORT@@*/", () => jsWalletExport)
  .replace("/*@@JS_CORE_WALLET@@*/", () => jsCoreWallet)
  .replace("/*@@JS_ONLINE@@*/", () => jsOnline)
  .replace("/*@@JS_NETWORK@@*/", () => jsNetwork)
  .replace("/*@@JS_BROWSER_CHECK@@*/", () => jsBrowserCheck)
  .replace("/*@@JS_LIFEHASH@@*/", () => jsLifeHash)
  .replace("/*@@JS_ENHANCED@@*/", () => jsEnhanced)
  .replace("/*@@JS_REPEAT@@*/", () => jsRepeat)
  .split("{{VERSION}}").join(version);

html = html
  .split("{{COMMIT}}").join(commit)
  .split("{{COMMIT_SHORT}}").join(commit === "unknown" ? "unknown" : commit.slice(0, 7));

// A -dev build (#1406) is an unsigned rock candidate, never a release. It keeps
// the shell's <!-- dev-build --> block, a banner with no dismiss control, and
// asks search engines not to index the page. A release build drops the block
// whole and adds nothing. The shell reaches the page twice (injected for first
// paint, bundled for the boot render), so the block must be found once in each
// copy, its markers alone on their lines: anything else fails the build rather
// than shipping a banner that boot puts back or takes away.
const devBuild = version.includes("-dev");
const devBlock = /^[ \t]*<!-- dev-build -->[ \t]*\r?\n([\s\S]*?)^[ \t]*<!-- \/dev-build -->[ \t]*\r?\n/gm;
const devMarkers = html.match(/<!-- \/?dev-build -->/g)?.length ?? 0;
const devBlocks = html.match(devBlock)?.length ?? 0;
if (devMarkers !== 4 || devBlocks !== 2) {
  throw new Error(`Expected one dev-build block in each shell copy, each marker alone on its line; found ${devBlocks} blocks and ${devMarkers} markers`);
}
html = html.replace(devBlock, (_, kept) => (devBuild ? kept : ""));
if (devBuild) {
  const charset = '<meta charset="utf-8">';
  const at = html.indexOf(charset);
  if (at === -1 || at > html.indexOf("</head>")) throw new Error("The template head has no charset meta for the robots meta to follow");
  html = `${html.slice(0, at + charset.length)}<meta name="robots" content="noindex, nofollow">${html.slice(at + charset.length)}`;
}

// The hosted service-worker URL must change whenever the self-contained app
// or its offline shell changes, even while several commits share one package
// version. Hashing the pre-token artifact avoids a self-referential digest.
const pwaVersion = createHash("sha256")
  .update(html)
  .update(readFileSync(join(root, "manifest.webmanifest")))
  .update(workerTemplate)
  .digest("hex")
  .slice(0, 16);
html = html.split("{{PWA_VERSION}}").join(pwaVersion);
const worker = workerTemplate.split("{{PWA_VERSION}}").join(pwaVersion);

for (const leftover of `${html}\n${worker}`.match(/\/\*@@|{{(?:VERSION|PWA_VERSION|COMMIT|COMMIT_SHORT)}}/g) || []) {
  throw new Error(`Unreplaced build token in output: ${leftover}`);
}
// HTML forbids control characters other than whitespace, and noncharacters,
// anywhere in a document. A dependency that starts emitting one fails the
// build here rather than shipping a page that does not conform.
for (const char of html) {
  const code = char.codePointAt(0);
  const control = (code < 0x20 && ![0x09, 0x0a, 0x0c, 0x0d].includes(code)) || (code >= 0x7f && code <= 0x9f);
  const nonCharacter = (code >= 0xfdd0 && code <= 0xfdef) || (code & 0xfffe) === 0xfffe;
  if (control || nonCharacter) throw new Error(`Code point HTML forbids in output: U+${code.toString(16).toUpperCase().padStart(4, "0")}`);
}

if (outDir === root) {
  // Remove stale generated files (e.g. versioned copies from older releases)
  for (const name of generated()) rmSync(join(root, name), { force: true });
} else {
  mkdirSync(outDir, { recursive: true });
}

// The preview build's warning must reach the artifact, and the release build
// must carry none of it. Checked on the final HTML, after every transform.
checkPreviewWarning(html, preview);
writeFileSync(join(outDir, appFile), html);
writeFileSync(join(outDir, workerFile), worker);

console.log(`Built EntropyLab v${version}${testHooks ? " (test hooks enabled; not for release)" : ""}${preview ? " (preview: unreleased features on; not for release)" : ""}`);
console.log(`  ${appFile} (${Buffer.byteLength(html, "utf8")} bytes)`);
console.log(`  ${workerFile} (${Buffer.byteLength(worker, "utf8")} bytes)`);
