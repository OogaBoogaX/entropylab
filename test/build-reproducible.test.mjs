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
import { execFileSync } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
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
