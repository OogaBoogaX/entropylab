// The release claim "byte-for-byte reproducible from the sources" must hold
// mechanically, not aspirationally: scripts/reproduce.mjs builds the working
// tree twice from two differently shaped directory layouts and requires
// identical sha256 for entropylab.html and service-worker.js. This suite
// owns running that check as part of the default test run; the CI reproduce
// job additionally compares builds across environments (runner vs the
// pinned dev image). The throwaway release repository has its own zero-merge
// baseline, so the check does not depend on this checkout's history.
// Run with `npm test` (part of the default suite).
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const COPIED = [
  "src", "scripts", "assets", "manifest.webmanifest", "package.json", "package-lock.json",
  "entropylab-wasm/src", "entropylab-wasm/Cargo.toml", "entropylab-wasm/Cargo.lock", "entropylab-wasm/rust-toolchain.toml",
  "psbt-wasm/src", "psbt-wasm/Cargo.toml", "psbt-wasm/Cargo.lock", "psbt-wasm/rust-toolchain.toml",
  "vanity-wasm/src", "vanity-wasm/Cargo.toml", "vanity-wasm/Cargo.lock", "vanity-wasm/rust-toolchain.toml",
];

test("corrupt git metadata fails reproduce instead of taking the snapshot path", { timeout: 120000 }, () => {
  const dir = mkdtempSync(join(tmpdir(), "entropylab-repro-corrupt-git-"));
  try {
    for (const path of COPIED) cpSync(join(root, path), join(dir, path), { recursive: true });
    symlinkSync(join(root, "node_modules"), join(dir, "node_modules"), "junction");
    const packagePath = join(dir, "package.json");
    const pkg = JSON.parse(readFileSync(packagePath, "utf8"));
    writeFileSync(packagePath, `${JSON.stringify({ ...pkg, version: "1.1.0" }, null, 2)}\n`);
    writeFileSync(join(dir, ".git"), "gitdir: missing-git-directory\n");

    const result = spawnSync(process.execPath, [join(dir, "scripts", "reproduce.mjs")], { cwd: dir, encoding: "utf8" });
    const log = `${result.stdout}${result.stderr}`;
    assert.notEqual(result.status, 0, log);
    assert.doesNotMatch(log, /Reproducible:/);
  } finally {
    rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});

test("a dangling .git symlink inside a parent checkout fails reproduce", { timeout: 120000 }, (t) => {
  const parent = mkdtempSync(join(tmpdir(), "entropylab-repro-dangling-git-"));
  const dir = join(parent, "snapshot");
  try {
    mkdirSync(dir, { recursive: true });
    const git = (cwd, ...args) => execFileSync("git", [
      "-c", "user.name=test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false",
      "-c", "core.autocrlf=false", ...args,
    ], { cwd, encoding: "utf8" }).trim();
    git(parent, "init", "--quiet");
    writeFileSync(join(parent, "unrelated.txt"), "unrelated\n");
    git(parent, "add", "unrelated.txt");
    git(parent, "commit", "--quiet", "-m", "unrelated history");

    for (const path of COPIED) cpSync(join(root, path), join(dir, path), { recursive: true });
    symlinkSync(join(root, "node_modules"), join(dir, "node_modules"), "junction");
    const packagePath = join(dir, "package.json");
    const pkg = JSON.parse(readFileSync(packagePath, "utf8"));
    writeFileSync(packagePath, `${JSON.stringify({ ...pkg, version: "1.1.0" }, null, 2)}\n`);
    try {
      symlinkSync(join(parent, "missing-git-metadata"), join(dir, ".git"), "dir");
    } catch {
      t.skip("requires permission to create a symbolic link");
      return;
    }

    const result = spawnSync(process.execPath, [join(dir, "scripts", "reproduce.mjs")], { cwd: dir, encoding: "utf8" });
    const log = `${result.stdout}${result.stderr}`;
    assert.notEqual(result.status, 0, log);
    assert.doesNotMatch(log, /Reproducible:/);
  } finally {
    rmSync(parent, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});

test("the site build is byte-reproducible from two different source paths", { timeout: 120000 }, () => {
  const dir = mkdtempSync(join(tmpdir(), "entropylab-repro-test-"));
  try {
    for (const path of COPIED) cpSync(join(root, path), join(dir, path), { recursive: true });
    writeFileSync(join(dir, ".gitignore"), "node_modules\n");
    symlinkSync(join(root, "node_modules"), join(dir, "node_modules"), "junction");
    const packagePath = join(dir, "package.json");
    const pkg = JSON.parse(readFileSync(packagePath, "utf8"));
    writeFileSync(packagePath, `${JSON.stringify({ ...pkg, version: "1.1.0" }, null, 2)}\n`);
    const git = (...args) => execFileSync("git", [
      "-c", "user.name=test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false",
      "-c", "core.autocrlf=false", ...args,
    ], { cwd: dir, encoding: "utf8" }).trim();
    git("init", "--quiet");
    git("commit", "--allow-empty", "--quiet", "-m", "v1.1.0 baseline");
    const baseline = git("rev-parse", "HEAD");
    const versionPath = join(dir, "scripts/version.mjs");
    const source = readFileSync(versionPath, "utf8");
    const injected = source.replace(
      /const BASELINE = \{ line: "1\.1", commit: "[0-9a-f]{40}" \};/,
      `const BASELINE = { line: "1.1", commit: "${baseline}" };`,
    );
    assert.notEqual(injected, source, "the copied build must use the temporary repository's baseline");
    writeFileSync(versionPath, injected);
    git("add", "-A");
    git("commit", "--quiet", "-m", "sources");
    execFileSync(process.execPath, [join(dir, "scripts", "reproduce.mjs")], { cwd: dir, stdio: "inherit" });
  } finally {
    rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});

test("both stages resolve the same development version and footer from the real git history", { timeout: 120000 }, () => {
  const dir = mkdtempSync(join(tmpdir(), "entropylab-repro-development-"));
  try {
    for (const path of COPIED) cpSync(join(root, path), join(dir, path), { recursive: true });
    writeFileSync(join(dir, ".gitignore"), "node_modules\n");
    symlinkSync(join(root, "node_modules"), join(dir, "node_modules"), "junction");
    const packagePath = join(dir, "package.json");
    const pkg = JSON.parse(readFileSync(packagePath, "utf8"));
    writeFileSync(packagePath, `${JSON.stringify({ ...pkg, version: "1.1-dev" }, null, 2)}\n`);
    const git = (...args) => execFileSync("git", [
      "-c", "user.name=test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false",
      "-c", "core.autocrlf=false", ...args,
    ], { cwd: dir, encoding: "utf8" }).trim();
    git("init", "--quiet");
    git("commit", "--allow-empty", "--quiet", "-m", "v1.1.0 baseline");
    const baseline = git("rev-parse", "HEAD");
    const versionPath = join(dir, "scripts/version.mjs");
    const source = readFileSync(versionPath, "utf8");
    const injected = source.replace(
      /const BASELINE = \{ line: "1\.1", commit: "[0-9a-f]{40}" \};/,
      `const BASELINE = { line: "1.1", commit: "${baseline}" };`,
    );
    assert.notEqual(injected, source, "the copied build must use the temporary repository's baseline");
    writeFileSync(versionPath, injected);
    git("add", "-A");
    git("commit", "--quiet", "-m", "sources");

    // One input-changing PR merge gives an independently known 1.1.1-dev
    // version and makes its merge commit the expected footer revision.
    const main = git("branch", "--show-current");
    git("checkout", "--quiet", "-b", "pr-1");
    writeFileSync(join(dir, "src/reproducibility-merge.txt"), "build input\n");
    git("add", "-A");
    git("commit", "--quiet", "-m", "pr-1 work");
    git("checkout", "--quiet", main);
    git("merge", "--quiet", "--no-ff", "-m", "Merge pr-1", "pr-1");

    const result = spawnSync(process.execPath, [join(dir, "scripts", "reproduce.mjs")], { cwd: dir, encoding: "utf8" });
    const log = `${result.stdout}${result.stderr}`;
    assert.equal(result.status, 0, log);
    assert.equal(result.stdout.match(/Built EntropyLab v1\.1\.1-dev/g)?.length, 2, log);
    assert.match(result.stdout, /match  entropylab\.html/);
    assert.match(result.stdout, /match  service-worker\.js/);
  } finally {
    rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});

test("a release snapshot inside an unrelated repository uses the snapshot path", { timeout: 120000 }, () => {
  const dir = mkdtempSync(join(tmpdir(), "entropylab-repro-snapshot-"));
  try {
    const snapshot = join(dir, "snapshot");
    for (const path of COPIED) cpSync(join(root, path), join(snapshot, path), { recursive: true });
    writeFileSync(join(snapshot, ".gitignore"), "node_modules\n");
    symlinkSync(join(root, "node_modules"), join(snapshot, "node_modules"), "junction");
    const packagePath = join(snapshot, "package.json");
    const pkg = JSON.parse(readFileSync(packagePath, "utf8"));
    writeFileSync(packagePath, `${JSON.stringify({ ...pkg, version: "1.1.0" }, null, 2)}\n`);

    const git = (...args) => execFileSync("git", [
      "-c", "user.name=test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false",
      "-c", "core.autocrlf=false", ...args,
    ], { cwd: dir, encoding: "utf8" }).trim();
    git("init", "--quiet");
    writeFileSync(join(dir, "unrelated.txt"), "unrelated\n");
    git("add", "unrelated.txt");
    git("commit", "--quiet", "-m", "unrelated history");

    const result = spawnSync(process.execPath, [join(snapshot, "scripts", "reproduce.mjs")], { cwd: snapshot, encoding: "utf8" });
    const log = `${result.stdout}${result.stderr}`;
    assert.equal(result.status, 0, log);
    assert.equal(result.stdout.match(/Built EntropyLab v1\.1\.0/g)?.length, 2, log);
    assert.match(result.stdout, /match  entropylab\.html/);
    assert.match(result.stdout, /match  service-worker\.js/);
  } finally {
    rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});

test("both stages use the real git directory of a linked worktree", { timeout: 120000 }, () => {
  const dir = mkdtempSync(join(tmpdir(), "entropylab-repro-worktree-"));
  try {
    const repo = join(dir, "repo");
    const worktree = join(dir, "worktree");
    for (const path of COPIED) cpSync(join(root, path), join(repo, path), { recursive: true });
    writeFileSync(join(repo, ".gitignore"), "node_modules\n");
    symlinkSync(join(root, "node_modules"), join(repo, "node_modules"), "junction");
    const packagePath = join(repo, "package.json");
    const pkg = JSON.parse(readFileSync(packagePath, "utf8"));
    writeFileSync(packagePath, `${JSON.stringify({ ...pkg, version: "1.1-dev" }, null, 2)}\n`);
    const git = (cwd, ...args) => execFileSync("git", [
      "-c", "user.name=test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false",
      "-c", "core.autocrlf=false", ...args,
    ], { cwd, encoding: "utf8" }).trim();
    git(repo, "init", "--quiet");
    git(repo, "commit", "--allow-empty", "--quiet", "-m", "v1.1.0 baseline");
    const baseline = git(repo, "rev-parse", "HEAD");
    const versionPath = join(repo, "scripts/version.mjs");
    const source = readFileSync(versionPath, "utf8");
    const injected = source.replace(
      /const BASELINE = \{ line: "1\.1", commit: "[0-9a-f]{40}" \};/,
      `const BASELINE = { line: "1.1", commit: "${baseline}" };`,
    );
    assert.notEqual(injected, source, "the copied build must use the temporary repository's baseline");
    writeFileSync(versionPath, injected);
    git(repo, "add", "-A");
    git(repo, "commit", "--quiet", "-m", "development declaration");

    git(repo, "worktree", "add", "--quiet", "--detach", worktree, "HEAD");
    symlinkSync(join(root, "node_modules"), join(worktree, "node_modules"), "junction");
    const result = spawnSync(process.execPath, [join(worktree, "scripts", "reproduce.mjs")], { cwd: worktree, encoding: "utf8" });
    const log = `${result.stdout}${result.stderr}`;
    assert.equal(result.status, 0, log);
    assert.equal(result.stdout.match(/Built EntropyLab v1\.1\.0-dev/g)?.length, 2, log);
    assert.match(result.stdout, /match  entropylab\.html/);
    assert.match(result.stdout, /match  service-worker\.js/);
  } finally {
    rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});
