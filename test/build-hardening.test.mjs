// Build and release hardening (red-team sweep 0eed735, lows). The build
// inlines committed files into one page whose CSP allows inline script, so it
// refuses input that would run or break out where it lands: a "*/" or
// "</script" in the QR-capture license banner, a "</script" in a classic
// script, script or handler markup in a logo SVG, and a symbolic link among
// the inputs. verify-site.mjs and the Pages release step refuse a published
// symbolic link. (The footer gate's half is in release-footer.test.mjs.)
// Run with `npm test` (part of the default suite).
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { execFileSync, spawnSync } from "node:child_process";
import { appendFileSync, cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const COPIED = ["src", "scripts", "assets", "manifest.webmanifest", "package.json"];
const remove = (path) => rmSync(path, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });

// These cases exercise build inputs, not the checkout's release history. Give
// each copy a temporary zero-merge repository and inject its own baseline, so
// the release package builds on development and release checkouts alike, and
// a package with the wrong patch is refused rather than accepted as a snapshot.
const releaseRepository = (dir) => {
  const path = join(dir, "package.json");
  const pkg = JSON.parse(readFileSync(path, "utf8"));
  writeFileSync(path, `${JSON.stringify({ ...pkg, version: "1.1.0" }, null, 2)}\n`);
  git(dir, "init", "--quiet");
  git(dir, "commit", "--allow-empty", "--quiet", "-m", "v1.1.0 baseline");
  const commit = git(dir, "rev-parse", "HEAD");
  const versionPath = join(dir, "scripts/version.mjs");
  const source = readFileSync(versionPath, "utf8");
  const injected = source.replace(
    /const BASELINE = \{ line: "1\.1", commit: "[0-9a-f]{40}" \};/,
    `const BASELINE = { line: "1.1", commit: "${commit}" };`,
  );
  assert.notEqual(injected, source, "the copied build must use the temporary repository's baseline");
  writeFileSync(versionPath, injected);
};

// Builds a copy of the sources after `edit(dir)` has changed it. Returns the
// build's exit status, its log, and whether it wrote a page.
const buildWith = (edit) => {
  const dir = mkdtempSync(join(tmpdir(), "entropylab-build-inputs-"));
  try {
    for (const path of COPIED) cpSync(join(root, path), join(dir, path), { recursive: true });
    symlinkSync(join(root, "node_modules"), join(dir, "node_modules"), "junction");
    releaseRepository(dir);
    edit(dir);
    const out = join(dir, "out");
    const result = spawnSync(process.execPath, [join(dir, "scripts/build.mjs"), "--out", out], { cwd: dir, encoding: "utf8" });
    const page = join(out, "entropylab.html");
    const wrote = existsSync(page);
    return { status: result.status, log: `${result.stdout}${result.stderr}`, wrote, html: wrote ? readFileSync(page, "utf8") : "" };
  } finally {
    remove(dir);
  }
};
const refused = ({ status, log, wrote }, what) => {
  assert.notEqual(status, 0, `${what}: the build must fail\n${log}`);
  assert.equal(wrote, false, `${what}: no page is written`);
};

test("an unchanged copy of the sources builds, so the refusals below are not vacuous", { timeout: 300000 }, () => {
  const { status, log, wrote } = buildWith(() => {});
  assert.equal(status, 0, log);
  assert.equal(wrote, true);
});

test("a release declaration with uncommitted build inputs builds with an unknown footer", { timeout: 300000 }, () => {
  const result = buildWith((dir) => {
    const path = join(dir, "package.json");
    const pkg = JSON.parse(readFileSync(path, "utf8"));
    writeFileSync(path, `${JSON.stringify({ ...pkg, version: "1.1.1" }, null, 2)}\n`);
  });
  assert.equal(result.status, 0, result.log);
  assert.equal(result.wrote, true);
  assert.match(result.log, /v1\.1\.1/);
  assert.match(result.html, /data-commit="unknown"/);
});

test("a license banner that would end its comment or its script fails the build", { timeout: 600000 }, () => {
  for (const text of ["*/ globalThis.ran = 1; /*", "</script><script>globalThis.ran = 1</script>", "<!-- <script>"]) {
    refused(buildWith((dir) => appendFileSync(join(dir, "src/licenses/ur2.txt"), `\n${text}\n`)), JSON.stringify(text));
  }
});

test("a classic script that would end its <script> element fails the build", { timeout: 300000 }, () => {
  refused(buildWith((dir) => appendFileSync(join(dir, "src/js/online.js"), '\nvar markup = "</script><script>globalThis.ran = 1</script>";\n')), "</script in online.js");
});

test("a logo SVG with script, a handler or template-literal characters fails the build", { timeout: 900000 }, () => {
  for (const insert of [
    "<script>globalThis.ran = 1</script>",
    '<g onload="globalThis.ran = 1"></g>',
    '<g/onload="globalThis.ran = 1"></g>',
    '<rect id="x"onclick="globalThis.ran = 1"/>',
    '<a href="java\tscript:void 0"></a>',
    '<a href="java\nscript:void 0"></a>',
    // HTML elements the parser lifts out of the SVG into the page (#1477 r3
    // gate, Kimi, GLM): a redirect and a full-page overlay.
    '<meta http-equiv="refresh" content="0;url=/elsewhere"/>',
    '<div style="position:fixed;inset:0">x</div>',
    '<image href="x.png"/>',
    '<path d="M0 0" style="fill:red"/>',
    '<path d="M0 0" fill=red/>',
    // Unbalanced markup that escapes the root (#1477 r4 gate, Kimi).
    "</svg><title>",
    "<g>",
    "</g>",
    '<svg viewBox="0 0 1 1"><path d="M0 0"/>',
    '<a href="&#106;avascript:void 0"></a>',
    "<text>it's</text>",
    '<a href="javascript:void 0"></a>',
    "<foreignObject></foreignObject>",
    "<text>`${globalThis.ran = 1}`</text>",
    "<text>\\u0041</text>",
    // Markup inside a <title>, an HTML integration point (#1477 r6 gate, Kimi).
    '<title><title/></title><path d="M0 0"/>',
    "<title><g></g></title>",
    // A U+00A0 is part of an HTML tag name, not whitespace (#1477 r7 gate, Kimi).
    '<title>x</title\u00a0><path d="M0 0"/>',
    '<path\u00a0d="M0 0"/>',
    // A line break, which a quoted bundle string can't hold (#1477 r9 gate, DeepSeek).
    "<g>\n</g>",
  ]) {
    refused(buildWith((dir) => {
      const path = join(dir, "src/assets/logo-dark.svg");
      writeFileSync(path, readFileSync(path, "utf8").replace("</svg>", `${insert}</svg>`));
    }), insert);
  }
  // Markup after the closing tag is checked too.
  refused(buildWith((dir) => {
    const path = join(dir, "src/assets/logo-dark.svg");
    writeFileSync(path, readFileSync(path, "utf8").trim() + '<meta http-equiv="refresh" content="0;url=/elsewhere">');
  }), "a meta element after </svg>");
  // And so is text (#1477 r5 gate, Kimi).
  refused(buildWith((dir) => {
    const path = join(dir, "src/assets/logo-dark.svg");
    writeFileSync(path, readFileSync(path, "utf8").trim() + "AFTER-ROOT");
  }), "text after </svg>");
  // A root other than "<svg " would ship without the class and ARIA
  // attributes the build adds (#1477 r8 gate, GLM).
  for (const root of ["<svg\n", "<svg\t"]) {
    refused(buildWith((dir) => {
      const path = join(dir, "src/assets/logo-dark.svg");
      writeFileSync(path, readFileSync(path, "utf8").replace("<svg ", root));
    }), JSON.stringify(root));
  }
  refused(buildWith((dir) => writeFileSync(join(dir, "src/assets/logo-dark.svg"), '<svg><path d="M0 0"/></svg>')), "a bare <svg>");
});

test("a logo made of the allowed shapes and attributes still builds", { timeout: 300000 }, () => {
  const { status, log, wrote } = buildWith((dir) => {
    const path = join(dir, "src/assets/logo-dark.svg");
    writeFileSync(path, readFileSync(path, "utf8").replace("</svg>", '<g transform="translate(1 1)"><circle cx="2" cy="2" r="1" fill="none" stroke="currentColor"/><title>Logo</title></g></svg>'));
  });
  assert.equal(status, 0, log);
  assert.equal(wrote, true);
});

test("a stylesheet that would end its <style> element fails the build", { timeout: 300000 }, () => {
  refused(buildWith((dir) => appendFileSync(join(dir, "src/css/styles.css"), "\n</style><script>globalThis.ran = 1</script><style>\n")), "</style in styles.css");
});

test("a symbolic link among the build inputs fails the build", { timeout: 300000 }, () => {
  const outside = mkdtempSync(join(tmpdir(), "entropylab-outside-"));
  try {
    refused(buildWith((dir) => {
      // A directory junction needs no extra rights on Windows; elsewhere it
      // is an ordinary directory link.
      cpSync(join(dir, "src/licenses"), join(outside, "licenses"), { recursive: true });
      remove(join(dir, "src/licenses"));
      symlinkSync(join(outside, "licenses"), join(dir, "src/licenses"), "junction");
    }), "src/licenses linked to a directory outside the checkout");
    // The build's own modules are walked too (#1477 r9 gate, DeepSeek).
    refused(buildWith((dir) => {
      mkdirSync(join(outside, "modules"), { recursive: true });
      symlinkSync(join(outside, "modules"), join(dir, "scripts/linked"), "junction");
    }), "a directory under scripts/ linked outside the checkout");
  } finally {
    remove(outside);
  }
});

test("--clean removes generated files from a development snapshot without git metadata", { timeout: 120000 }, () => {
  const dir = mkdtempSync(join(tmpdir(), "entropylab-clean-snapshot-"));
  try {
    for (const path of COPIED) cpSync(join(root, path), join(dir, path), { recursive: true });
    symlinkSync(join(root, "node_modules"), join(dir, "node_modules"), "junction");
    const packagePath = join(dir, "package.json");
    const pkg = JSON.parse(readFileSync(packagePath, "utf8"));
    writeFileSync(packagePath, `${JSON.stringify({ ...pkg, version: "1.1-dev" }, null, 2)}\n`);
    const generated = ["entropylab.html", "service-worker.js", "entropylab-1.1.0.html"];
    for (const name of generated) writeFileSync(join(dir, name), "generated");

    const result = spawnSync(process.execPath, [join(dir, "scripts/build.mjs"), "--clean"], { cwd: dir, encoding: "utf8" });
    assert.equal(result.status, 0, `${result.stdout}${result.stderr}`);
    for (const name of generated) assert.equal(existsSync(join(dir, name)), false, `${name} was not removed`);
  } finally {
    remove(dir);
  }
});

// --clean builds nothing, so a link among the inputs does not stop it
// removing the generated files (#1477 r5 gate, DeepSeek).
test("a clean still removes the generated files from a tree with a linked input", { timeout: 300000 }, () => {
  const dir = mkdtempSync(join(tmpdir(), "entropylab-build-clean-"));
  const outside = mkdtempSync(join(tmpdir(), "entropylab-outside-"));
  try {
    for (const path of COPIED) cpSync(join(root, path), join(dir, path), { recursive: true });
    symlinkSync(join(root, "node_modules"), join(dir, "node_modules"), "junction");
    releaseRepository(dir);
    cpSync(join(dir, "src/licenses"), join(outside, "licenses"), { recursive: true });
    remove(join(dir, "src/licenses"));
    symlinkSync(join(outside, "licenses"), join(dir, "src/licenses"), "junction");
    writeFileSync(join(dir, "entropylab.html"), "generated");
    const result = spawnSync(process.execPath, [join(dir, "scripts/build.mjs"), "--clean"], { cwd: dir, encoding: "utf8" });
    assert.equal(result.status, 0, `${result.stdout}${result.stderr}`);
    assert.equal(existsSync(join(dir, "entropylab.html")), false);
  } finally {
    remove(dir);
    remove(outside);
  }
});

// A minimal built site that scripts/verify-site.mjs accepts: the page and the
// worker share one PWA version, and every asset it lists is non-empty.
const siteFixture = () => {
  const dir = mkdtempSync(join(tmpdir(), "entropylab-verify-site-"));
  mkdirSync(join(dir, "scripts"));
  cpSync(join(root, "scripts/verify-site.mjs"), join(dir, "scripts/verify-site.mjs"));
  cpSync(join(root, "scripts/version.mjs"), join(dir, "scripts/version.mjs"));
  cpSync(join(root, "scripts/build-commit.mjs"), join(dir, "scripts/build-commit.mjs"));
  writeFileSync(join(dir, "package.json"), JSON.stringify({ version: "1.1.0" }));
  writeFileSync(join(dir, "entropylab.html"), '<script src="service-worker.js?v=0123456789abcdef"></script>');
  writeFileSync(join(dir, "service-worker.js"), 'const VERSION = "0123456789abcdef";');
  writeFileSync(join(dir, "manifest.webmanifest"), "{}");
  mkdirSync(join(dir, "assets"));
  for (const name of ["favicon.png", "entropylab-darkmode.png", "pwa-icon-180.png", "pwa-icon-192.png", "pwa-icon-512.png"]) {
    writeFileSync(join(dir, "assets", name), "png");
  }
  return dir;
};
const verifySite = (dir) => spawnSync(process.execPath, [join(dir, "scripts/verify-site.mjs")], { cwd: dir, encoding: "utf8" });

// File links need extra rights on Windows; directory junctions do not.
const fileLinks = (() => {
  const dir = mkdtempSync(join(tmpdir(), "entropylab-link-probe-"));
  try {
    writeFileSync(join(dir, "target"), "x");
    symlinkSync(join(dir, "target"), join(dir, "link"), "file");
    return true;
  } catch {
    return false;
  } finally {
    remove(dir);
  }
})();

test("the site check refuses an assets directory that is a symbolic link", () => {
  const dir = siteFixture(), outside = mkdtempSync(join(tmpdir(), "entropylab-outside-"));
  try {
    const plain = verifySite(dir);
    assert.equal(plain.status, 0, `the fixture passes as it is\n${plain.stdout}${plain.stderr}`);
    renameSync(join(dir, "assets"), join(outside, "assets"));
    symlinkSync(join(outside, "assets"), join(dir, "assets"), "junction");
    assert.notEqual(verifySite(dir).status, 0, "assets/ linked to a directory outside the site");
  } finally {
    remove(dir);
    remove(outside);
  }
});

test("the site check refuses a page, worker or manifest that is a symbolic link", { skip: !fileLinks && "file links need extra rights on this system" }, () => {
  for (const name of ["entropylab.html", "service-worker.js", "manifest.webmanifest"]) {
    const dir = siteFixture(), outside = mkdtempSync(join(tmpdir(), "entropylab-outside-"));
    try {
      renameSync(join(dir, name), join(outside, name));
      symlinkSync(join(outside, name), join(dir, name), "file");
      assert.notEqual(verifySite(dir).status, 0, `${name} linked to a file outside the site`);
    } finally {
      remove(dir);
      remove(outside);
    }
  }
});

// The run: script of a named step in a workflow, as the runner executes it.
const stepScript = (workflowPath, stepName) => {
  const text = readFileSync(join(root, workflowPath), "utf8");
  const start = text.indexOf(`      - name: ${stepName}\n`);
  assert.ok(start >= 0, `${workflowPath} has the step "${stepName}"`);
  const rest = text.slice(start + 1);
  const end = rest.search(/^      - /m);
  const script = (end >= 0 ? rest.slice(0, end) : rest).split(/\n +run: \|\n/)[1];
  assert.ok(script, `"${stepName}" runs a script`);
  return script.replace(/^ {10}/gm, "");
};
const git = (cwd, ...args) => execFileSync("git", ["-C", cwd, "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false", ...args], { encoding: "utf8" }).trim();
const shellTools = process.platform !== "win32" && ["bash", "git", "tar"].every((tool) => spawnSync(tool, ["--version"], { stdio: "ignore" }).status === 0);

test("the Pages release step refuses to publish a committed symbolic link", { skip: !shellTools && "needs bash, git and tar" }, () => {
  const temp = mkdtempSync(join(tmpdir(), "entropylab-pages-site-"));
  try {
    // A workspace whose commits carry the files the step archives; the
    // second commit adds a symbolic link under assets/.
    const workspace = join(temp, "workspace");
    mkdirSync(join(workspace, "assets"), { recursive: true });
    mkdirSync(join(workspace, "src"));
    // The step runs the default branch's worker check, so the workspace
    // carries the repository's script, and the fake page's version is the one
    // the check recomputes from this manifest and worker template.
    mkdirSync(join(workspace, "scripts"));
    cpSync(join(root, "scripts/release-worker-check.mjs"), join(workspace, "scripts/release-worker-check.mjs"));
    for (const name of ["robots.txt", "sitemap.xml", "llms.txt", "manifest.webmanifest", "assets/favicon.png"]) writeFileSync(join(workspace, name), "x\n");
    const template = 'const VERSION = "{{PWA_VERSION}}";\n';
    writeFileSync(join(workspace, "src/service-worker.js"), template);
    const preVersionPage = '<script src="service-worker.js?v={{PWA_VERSION}}"></script>';
    const version = createHash("sha256").update(preVersionPage).update("x\n").update(template).digest("hex").slice(0, 16);
    const page = preVersionPage.split("{{PWA_VERSION}}").join(version);
    git(temp, "init", "-q", workspace);
    git(workspace, "add", "-A");
    git(workspace, "commit", "-qm", "site");
    const plain = git(workspace, "rev-parse", "HEAD");
    symlinkSync("../robots.txt", join(workspace, "assets/linked.txt"));
    git(workspace, "add", "-A");
    git(workspace, "commit", "-qm", "a link");
    const linked = git(workspace, "rev-parse", "HEAD");
    // A top-level file as a link: cp would follow it and publish its target.
    git(workspace, "checkout", "-q", plain);
    rmSync(join(workspace, "manifest.webmanifest"));
    symlinkSync(join(temp, "outside.txt"), join(workspace, "manifest.webmanifest"));
    writeFileSync(join(temp, "outside.txt"), "outside the repository\n");
    git(workspace, "add", "-A");
    git(workspace, "commit", "-qm", "a top-level link");
    const topLinked = git(workspace, "rev-parse", "HEAD");

    const script = stepScript(".github/workflows/pages-release.yml", "Build the site");
    const run = (name, footerCommit) => {
      const runnerTemp = join(temp, name);
      mkdirSync(join(runnerTemp, "release"), { recursive: true });
      writeFileSync(join(runnerTemp, "release/entropylab.html"), page);
      remove(join(workspace, "_site"));
      const result = spawnSync("bash", ["-c", script], { cwd: runnerTemp, env: { ...process.env, RUNNER_TEMP: runnerTemp, GITHUB_WORKSPACE: workspace, FOOTER_COMMIT: footerCommit }, encoding: "utf8" });
      return { status: result.status, log: `${result.stdout}${result.stderr}` };
    };
    const good = run("plain", plain);
    assert.equal(good.status, 0, good.log);
    const bad = run("linked", linked);
    assert.notEqual(bad.status, 0, "a committed link must stop the site build");
    assert.match(bad.log, /title=Symbolic link::/);
    const top = run("top-linked", topLinked);
    assert.notEqual(top.status, 0, "a top-level link must stop it before cp follows it");
    assert.match(top.log, /title=Symbolic link::/);
    assert.equal(existsSync(join(workspace, "_site/manifest.webmanifest")), false, "nothing was copied");
  } finally {
    remove(temp);
  }
});

// The step must also refuse a worker template or a manifest that is not the
// one the signed page's version commits to: the version is recomputed from
// the verified page and the two archived files before anything is published.
test("the Pages release step refuses a worker or manifest the signed page was not built with", { skip: !shellTools && "needs bash, git and tar" }, () => {
  const temp = mkdtempSync(join(tmpdir(), "entropylab-pages-worker-"));
  try {
    const workspace = join(temp, "workspace");
    mkdirSync(join(workspace, "assets"), { recursive: true });
    mkdirSync(join(workspace, "src"));
    mkdirSync(join(workspace, "scripts"));
    cpSync(join(root, "scripts/release-worker-check.mjs"), join(workspace, "scripts/release-worker-check.mjs"));
    for (const name of ["robots.txt", "sitemap.xml", "llms.txt", "assets/favicon.png"]) writeFileSync(join(workspace, name), "x\n");
    const manifest = '{"name":"EntropyLab"}\n';
    writeFileSync(join(workspace, "manifest.webmanifest"), manifest);
    const template = 'const VERSION = "{{PWA_VERSION}}";\nconst CACHE = "entropylab-offline-" + VERSION;\n';
    writeFileSync(join(workspace, "src/service-worker.js"), template);
    // The page's version, computed as the build computes it: the first 16 hex
    // of SHA-256(pre-version page || manifest || worker template).
    const preVersionPage = '<script src="service-worker.js?v={{PWA_VERSION}}"></script>\n';
    const version = createHash("sha256").update(preVersionPage).update(manifest).update(template).digest("hex").slice(0, 16);
    const page = preVersionPage.split("{{PWA_VERSION}}").join(version);
    git(temp, "init", "-q", workspace);
    git(workspace, "add", "-A");
    git(workspace, "commit", "-qm", "site");
    const plain = git(workspace, "rev-parse", "HEAD");
    // One line more in the worker template than the version commits to.
    writeFileSync(join(workspace, "src/service-worker.js"), `${template}// one line the page was not built with\n`);
    git(workspace, "add", "-A");
    git(workspace, "commit", "-qm", "worker drift");
    const workerDrift = git(workspace, "rev-parse", "HEAD");
    git(workspace, "checkout", "-q", plain);
    writeFileSync(join(workspace, "manifest.webmanifest"), '{"name":"Changed"}\n');
    git(workspace, "add", "-A");
    git(workspace, "commit", "-qm", "manifest drift");
    const manifestDrift = git(workspace, "rev-parse", "HEAD");

    const script = stepScript(".github/workflows/pages-release.yml", "Build the site");
    const run = (name, footerCommit) => {
      const runnerTemp = join(temp, name);
      mkdirSync(join(runnerTemp, "release"), { recursive: true });
      writeFileSync(join(runnerTemp, "release/entropylab.html"), page);
      remove(join(workspace, "_site"));
      const result = spawnSync("bash", ["-c", script], { cwd: runnerTemp, env: { ...process.env, RUNNER_TEMP: runnerTemp, GITHUB_WORKSPACE: workspace, FOOTER_COMMIT: footerCommit }, encoding: "utf8" });
      return { status: result.status, log: `${result.stdout}${result.stderr}` };
    };
    const good = run("plain", plain);
    assert.equal(good.status, 0, good.log);
    for (const [name, commit, what] of [["worker-drift", workerDrift, "a changed worker"], ["manifest-drift", manifestDrift, "a changed manifest"]]) {
      const bad = run(name, commit);
      assert.notEqual(bad.status, 0, `${what} must stop the site build\n${bad.log}`);
      assert.match(bad.log, /title=Service worker::/, what);
      assert.equal(existsSync(join(workspace, "_site/service-worker.js")), false, `${what}: no worker is published`);
      assert.equal(existsSync(join(workspace, "_site/manifest.webmanifest")), false, `${what}: no manifest is published`);
    }
  } finally {
    remove(temp);
  }
});
