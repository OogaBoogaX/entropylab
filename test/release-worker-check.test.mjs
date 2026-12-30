// The production deploy publishes the service worker and the manifest only
// when the service-worker version the signed page embeds equals the version
// recomputed from that page, the manifest and the worker template
// (scripts/release-worker-check.mjs, wired into pages-release.yml). These
// tests pin the checker's verdicts on small strings, its command line, and
// its agreement with the real build, whose stamping it recomputes.
// Run with `npm test` (part of the default suite).
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { execFileSync, spawnSync } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { workerVersionCheck } from "../scripts/release-worker-check.mjs";

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const remove = (path) => rmSync(path, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });

// The version exactly as scripts/build.mjs computes it: the first 16 hex of
// SHA-256(pre-version page text || manifest bytes || worker template text).
const versionFor = (preVersionPage, manifestBytes, template) =>
  createHash("sha256").update(preVersionPage, "utf8").update(manifestBytes).update(template, "utf8").digest("hex").slice(0, 16);

const fixture = () => {
  const preVersionPage = '<!doctype html><script>navigator.serviceWorker.register("./service-worker.js?v={{PWA_VERSION}}");</script>\n';
  const manifest = Buffer.from('{"name":"EntropyLab","icons":[]}\n', "utf8");
  const template = 'const VERSION = "{{PWA_VERSION}}";\nconst CACHE = `entropylab-${VERSION}`;\n';
  const version = versionFor(preVersionPage, manifest, template);
  return { page: preVersionPage.split("{{PWA_VERSION}}").join(version), manifest, template, version };
};

test("a page whose version matches the manifest and the worker template is accepted", () => {
  const { page, manifest, template, version } = fixture();
  assert.deepEqual(workerVersionCheck(page, manifest, template), { version });
});

test("one changed byte in the worker template, the manifest or the page is refused", () => {
  const { page, manifest, template } = fixture();
  const changedTemplate = workerVersionCheck(page, manifest, template.replace("CACHE", "CACHED"));
  assert.match(changedTemplate.error ?? "", /does not match the manifest and worker template/, "a changed template");
  const changedManifest = workerVersionCheck(page, Buffer.from('{"name":"EntropyLab","icons":[ ]}\n', "utf8"), template);
  assert.match(changedManifest.error ?? "", /does not match the manifest and worker template/, "a changed manifest");
  const changedPage = workerVersionCheck(page.replace("register", "Register"), manifest, template);
  assert.match(changedPage.error ?? "", /does not match the manifest and worker template/, "a changed page byte outside the version");
});

test("a page with two distinct versions, no version or an uppercase version is refused", () => {
  const { page, manifest, template, version } = fixture();
  const other = version === "0000000000000000" ? "1111111111111111" : "0000000000000000";
  const two = workerVersionCheck(`${page}<script src="service-worker.js?v=${other}"></script>`, manifest, template);
  assert.equal(two.error, "the page embeds 2 distinct service-worker versions, expected exactly one");
  const none = workerVersionCheck("<!doctype html><p>no worker</p>\n", manifest, template);
  assert.equal(none.error, "the page embeds 0 distinct service-worker versions, expected exactly one");
  const upper = workerVersionCheck('<script src="service-worker.js?v=0123456789ABCDEF"></script>', manifest, template);
  assert.equal(upper.error, "the page embeds 0 distinct service-worker versions, expected exactly one");
});

test("a worker template without the version token is refused", () => {
  const { page, manifest } = fixture();
  const result = workerVersionCheck(page, manifest, 'const VERSION = "0123456789abcdef";\n');
  assert.equal(result.error, "the worker template carries no version token");
});

const SCRIPT = join(root, "scripts/release-worker-check.mjs");
const runCli = (args) => spawnSync(process.execPath, [SCRIPT, ...args], { encoding: "utf8" });

test("the command line prints the version and exits 0, and an unreadable file exits 2", () => {
  const dir = mkdtempSync(join(tmpdir(), "release-worker-check-"));
  try {
    const { page, manifest, template, version } = fixture();
    writeFileSync(join(dir, "entropylab.html"), page);
    writeFileSync(join(dir, "manifest.webmanifest"), manifest);
    writeFileSync(join(dir, "service-worker.js"), template);
    const ok = runCli([join(dir, "entropylab.html"), join(dir, "manifest.webmanifest"), join(dir, "service-worker.js")]);
    assert.equal(ok.status, 0, ok.stderr);
    assert.equal(ok.stdout.trim(), version);
    const bad = runCli([join(dir, "entropylab.html"), join(dir, "manifest.webmanifest"), join(dir, "other.js")]);
    assert.equal(bad.status, 2, "an unreadable file exits 2");
    assert.match(bad.stderr, /cannot read/);
  } finally {
    remove(dir);
  }
});

test("the command line exits 1 on a mismatch and 2 on wrong arguments", () => {
  const dir = mkdtempSync(join(tmpdir(), "release-worker-check-"));
  try {
    const { page, manifest, template } = fixture();
    writeFileSync(join(dir, "entropylab.html"), page);
    writeFileSync(join(dir, "manifest.webmanifest"), manifest);
    writeFileSync(join(dir, "service-worker.js"), `${template}// drift\n`);
    const bad = runCli([join(dir, "entropylab.html"), join(dir, "manifest.webmanifest"), join(dir, "service-worker.js")]);
    assert.equal(bad.status, 1, "a changed template exits 1");
    assert.match(bad.stderr, /does not match the manifest and worker template/);
    const usage = runCli([join(dir, "entropylab.html")]);
    assert.equal(usage.status, 2, "wrong arguments exit 2");
    assert.match(usage.stderr, /usage:/);
  } finally {
    remove(dir);
  }
});

test("a page that is not valid UTF-8 is refused", () => {
  const dir = mkdtempSync(join(tmpdir(), "release-worker-check-"));
  try {
    const { page, manifest, template } = fixture();
    writeFileSync(join(dir, "entropylab.html"), Buffer.concat([Buffer.from(page, "utf8"), Buffer.from([0xff])]));
    writeFileSync(join(dir, "manifest.webmanifest"), manifest);
    writeFileSync(join(dir, "service-worker.js"), template);
    const result = runCli([join(dir, "entropylab.html"), join(dir, "manifest.webmanifest"), join(dir, "service-worker.js")]);
    assert.equal(result.status, 1, "an invalid UTF-8 page exits 1");
    assert.match(result.stderr, /not valid UTF-8/);
  } finally {
    remove(dir);
  }
});

// The drift pin runs the repository's real build, the way
// test/build-hardening.test.mjs runs it: a copy of the sources with a
// temporary zero-merge repository, so the build stamps a known baseline. If
// the build cannot run here this test fails, it does not skip.
const COPIED = ["src", "scripts", "assets", "manifest.webmanifest", "package.json"];
const git = (cwd, ...args) => execFileSync("git", ["-C", cwd, "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false", ...args], { encoding: "utf8" }).trim();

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

test("the check agrees with the real build, and refuses a one-byte change to the worker template", { timeout: 300000 }, () => {
  const dir = mkdtempSync(join(tmpdir(), "entropylab-build-inputs-"));
  try {
    for (const path of COPIED) cpSync(join(root, path), join(dir, path), { recursive: true });
    symlinkSync(join(root, "node_modules"), join(dir, "node_modules"), "junction");
    releaseRepository(dir);
    const out = join(dir, "out");
    const built = spawnSync(process.execPath, [join(dir, "scripts/build.mjs"), "--out", out], { cwd: dir, encoding: "utf8" });
    assert.equal(built.status, 0, `the build must run in the test environment\n${built.stdout}${built.stderr}`);
    const page = readFileSync(join(out, "entropylab.html"), "utf8");
    const manifest = readFileSync(join(root, "manifest.webmanifest"));
    const template = readFileSync(join(root, "src/service-worker.js"), "utf8");
    const embedded = page.match(/service-worker\.js\?v=[0-9a-f]{16}/g);
    assert.equal(embedded?.length, 1, "the built page embeds exactly one service-worker version");
    assert.deepEqual(workerVersionCheck(page, manifest, template), { version: embedded[0].slice(-16) });
    const drifted = template.replace("{{PWA_VERSION}}", "{{PWA_VERSION}} ");
    assert.notEqual(drifted, template, "the template changed by one byte");
    const refused = workerVersionCheck(page, manifest, drifted);
    assert.match(refused.error ?? "", /does not match the manifest and worker template/);
  } finally {
    remove(dir);
  }
});
