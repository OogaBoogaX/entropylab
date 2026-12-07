// Release builds use the signed declaration and release commit, independently
// of the merge topology through which that commit reaches rock. The expected
// patch numbers below come from the PR merges constructed by each fixture.
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { cpSync, existsSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { resolveVersion } from "../scripts/version.mjs";

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const COPIED = [
  "src", "scripts", "assets", "manifest.webmanifest", "package.json", "package-lock.json",
  "entropylab-wasm/src", "entropylab-wasm/Cargo.toml", "entropylab-wasm/Cargo.lock", "entropylab-wasm/rust-toolchain.toml",
  "psbt-wasm/src", "psbt-wasm/Cargo.toml", "psbt-wasm/Cargo.lock", "psbt-wasm/rust-toolchain.toml",
  "vanity-wasm/src", "vanity-wasm/Cargo.toml", "vanity-wasm/Cargo.lock", "vanity-wasm/rust-toolchain.toml",
];

const git = (cwd, ...args) => execFileSync("git", [
  "-c", "user.name=test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false",
  "-c", "core.autocrlf=false", ...args,
], { cwd, encoding: "utf8" }).trim();

const setVersion = (repo, version) => {
  const path = join(repo, "package.json");
  const pkg = JSON.parse(readFileSync(path, "utf8"));
  writeFileSync(path, `${JSON.stringify({ ...pkg, version }, null, 2)}\n`);
};

const commit = (repo, message) => {
  git(repo, "add", "-A");
  git(repo, "commit", "-q", "-m", message);
  return git(repo, "rev-parse", "HEAD");
};

const merge = (repo, name) => {
  git(repo, "checkout", "--quiet", "-b", name);
  writeFileSync(join(repo, "src", `${name}.txt`), `${name}\n`);
  commit(repo, `${name} work`);
  git(repo, "checkout", "--quiet", "main");
  git(repo, "merge", "--quiet", "--no-ff", "-m", `Merge ${name}`, name);
  return git(repo, "rev-parse", "HEAD");
};

const buildStamp = (repo, out) => {
  const result = spawnSync(process.execPath, [join(repo, "scripts/build.mjs"), "--out", out], { cwd: repo, encoding: "utf8" });
  assert.equal(result.status, 0, result.stderr);
  const html = readFileSync(join(out, "entropylab.html"), "utf8");
  const match = html.match(/data-commit="([0-9a-f]{40}|unknown)"/);
  assert.ok(match, "the built page carries a data-commit stamp");
  return {
    html,
    worker: readFileSync(join(out, "service-worker.js"), "utf8"),
    stamp: match[1],
    stdout: result.stdout,
  };
};

const check = (repo) => spawnSync(process.execPath, [join(repo, "scripts/release-version-check.mjs")], {
  cwd: repo, encoding: "utf8",
});

const withRepo = (fn) => {
  const dir = mkdtempSync(join(tmpdir(), "entropylab-release-version-"));
  try {
    const repo = join(dir, "repo");
    for (const path of COPIED) cpSync(join(root, path), join(repo, path), { recursive: true });
    setVersion(repo, "1.1-dev");
    writeFileSync(join(repo, ".gitignore"), "node_modules\n");
    symlinkSync(join(root, "node_modules"), join(repo, "node_modules"), "junction");
    git(repo, "init", "-q", "--initial-branch=main");
    git(repo, "config", "gc.auto", "0");
    git(repo, "config", "maintenance.auto", "false");
    git(repo, "commit", "--allow-empty", "-q", "-m", "v1.1.0 baseline");
    const baselineCommit = git(repo, "rev-parse", "HEAD");
    const versionPath = join(repo, "scripts/version.mjs");
    const source = readFileSync(versionPath, "utf8");
    const injected = source.replace(
      /const BASELINE = \{ line: "1\.1", commit: "[0-9a-f]{40}" \};/,
      `const BASELINE = { line: "1.1", commit: "${baselineCommit}" };`,
    );
    assert.notEqual(injected, source, "the copied build must use the temporary repository's baseline");
    writeFileSync(versionPath, injected);
    commit(repo, "sources");
    return fn({ dir, repo, baseline: { line: "1.1", commit: baselineCommit } });
  } finally {
    rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
};

test("a release commit and signatures-only HEAD build the same release bytes and pass the ceremony check", { timeout: 300000 }, () => {
  withRepo(({ dir, repo, baseline }) => {
    merge(repo, "pr-1");
    merge(repo, "pr-2");
    git(repo, "checkout", "--quiet", "-b", "release-1.1.2");
    setVersion(repo, "1.1.2");
    const release = commit(repo, "release 1.1.2");

    const atRelease = buildStamp(repo, join(dir, "out-release"));
    assert.equal(atRelease.stamp, release);
    assert.match(atRelease.stdout, /Built EntropyLab v1\.1\.2/);

    git(repo, "checkout", "--quiet", "main");
    git(repo, "merge", "--quiet", "--no-ff", "-m", "Merge release-1.1.2", "release-1.1.2");
    const atMerge = buildStamp(repo, join(dir, "out-release-merge"));
    assert.equal(atMerge.stamp, release);
    assert.match(atMerge.stdout, /Built EntropyLab v1\.1\.2/);
    assert.equal(atMerge.html, atRelease.html);
    assert.equal(atMerge.worker, atRelease.worker);

    writeFileSync(join(repo, "SHA256SUMS.asc"), "signatures only\n");
    commit(repo, "release signatures");

    // Before the fix this build rejects 1.1.2 because the release merge counts
    // itself as a third merge. It must instead reproduce the signed release.
    const atHead = buildStamp(repo, join(dir, "out-head"));
    assert.equal(atHead.stamp, release);
    assert.match(atHead.stdout, /Built EntropyLab v1\.1\.2/);
    assert.equal(atHead.html, atRelease.html);
    assert.equal(atHead.worker, atRelease.worker);

    const checked = check(repo);
    assert.equal(checked.status, 0, checked.stderr);
    assert.equal(checked.stdout.trim(), "2", "the two PR merges on the release commit's own chain expect patch 2");

    setVersion(repo, "1.1-dev");
    commit(repo, "development declaration after the release");
    assert.equal(resolveVersion(repo, baseline).version, "1.1.3-dev", "the release merge counts in the later development declaration");
    assert.equal(check(repo).status, 2, "the ceremony check refuses a development declaration");
  });
});

test("the ceremony check counts on the release commit when its merge carries a mainline package.json edit", { timeout: 120000 }, () => {
  withRepo(({ repo }) => {
    merge(repo, "pr-1");
    merge(repo, "pr-2");
    git(repo, "checkout", "--quiet", "-b", "release-1.1.2");
    setVersion(repo, "1.1.2");
    const release = commit(repo, "release 1.1.2");

    git(repo, "checkout", "--quiet", "main");
    const packagePath = join(repo, "package.json");
    const pkg = JSON.parse(readFileSync(packagePath, "utf8"));
    writeFileSync(packagePath, `${JSON.stringify({ ...pkg, keywords: [...pkg.keywords, "mainline-edit"] }, null, 2)}\n`);
    const mainline = commit(repo, "mainline package.json edit while the release PR is open");
    git(repo, "merge", "--quiet", "--no-ff", "-m", "Merge release-1.1.2", "release-1.1.2");
    const releaseMerge = git(repo, "rev-parse", "HEAD");
    assert.deepEqual(
      git(repo, "rev-list", "--parents", "-n", "1", releaseMerge).split(/\s+/),
      [releaseMerge, mainline, release],
      "fixture: the mainline edit is the first parent and the signed release is the second",
    );
    const mergedPackage = JSON.parse(git(repo, "show", `${releaseMerge}:package.json`));
    assert.equal(mergedPackage.version, "1.1.2");
    assert.ok(mergedPackage.keywords.includes("mainline-edit"), "fixture: the merge carries the mainline package.json edit");

    const checked = check(repo);
    assert.equal(checked.status, 0, `${checked.stdout}${checked.stderr}`);
    assert.equal(checked.stdout.trim(), "2", "only the two PR merges on the release commit's own chain count");
  });
});

test("a declared patch mismatch exits 1 and prints the expected patch but still builds", { timeout: 300000 }, () => {
  withRepo(({ dir, repo }) => {
    merge(repo, "pr-1");
    merge(repo, "pr-2");
    git(repo, "checkout", "--quiet", "-b", "release-1.1.5");
    setVersion(repo, "1.1.5");
    const release = commit(repo, "release declaration with the wrong patch");

    // The old merge-count resolver refuses this build before the check can
    // report the ceremony error. A release build must use the declaration.
    const built = buildStamp(repo, join(dir, "out-wrong-patch"));
    assert.equal(built.stamp, release);
    assert.match(built.stdout, /Built EntropyLab v1\.1\.5/);

    const checked = check(repo);
    assert.equal(checked.status, 1, checked.stderr);
    assert.equal(checked.stdout.trim(), "2");
  });
});

test("build and check agree on accepting a first-parent baseline and refusing a second-parent baseline", { timeout: 300000 }, () => {
  withRepo(({ dir, repo, baseline }) => {
    setVersion(repo, "1.1.0");
    const accepted = commit(repo, "release 1.1.0");
    assert.equal(buildStamp(repo, join(dir, "out-accepted")).stamp, accepted);
    const acceptedCheck = check(repo);
    assert.equal(acceptedCheck.status, 0, acceptedCheck.stderr);
    assert.equal(acceptedCheck.stdout.trim(), "0");

    git(repo, "checkout", "--quiet", "-b", "release-1.1.3");
    git(repo, "checkout", "--quiet", "main");
    writeFileSync(join(repo, "BASELINE.md"), "later baseline\n");
    const laterBaseline = commit(repo, "later version baseline");
    const versionPath = join(repo, "scripts/version.mjs");
    const source = readFileSync(versionPath, "utf8");
    const injected = source.replace(
      `const BASELINE = { line: "1.1", commit: "${baseline.commit}" };`,
      `const BASELINE = { line: "1.1", commit: "${laterBaseline}" };`,
    );
    assert.notEqual(injected, source, "fixture: the copied build moves to the later baseline");
    writeFileSync(versionPath, injected);
    commit(repo, "use the later baseline");

    git(repo, "checkout", "--quiet", "release-1.1.3");
    git(repo, "merge", "--quiet", "--no-ff", "-m", "Bring in the later baseline", "main");
    setVersion(repo, "1.1.3");
    const release = commit(repo, "release 1.1.3");
    const firstParent = git(repo, "rev-list", "--first-parent", release).split(/\r?\n/);
    assert.ok(!firstParent.includes(laterBaseline), "fixture: the baseline arrives through the second parent");
    git(repo, "merge-base", "--is-ancestor", laterBaseline, release);

    const refused = spawnSync(process.execPath, [join(repo, "scripts/build.mjs"), "--out", join(dir, "out-refused")], {
      cwd: repo, encoding: "utf8",
    });
    assert.notEqual(refused.status, 0, "the build must refuse the second-parent baseline");
    assert.match(refused.stderr, /the release commit's first-parent history does not contain the version baseline/);
    const refusedCheck = check(repo);
    assert.equal(refusedCheck.status, 2, refusedCheck.stderr);
    assert.match(refusedCheck.stderr, /the release commit's first-parent history does not contain the version baseline/);
  });
});

test("the ceremony check keeps the release revision after a package.json-only edit", { timeout: 120000 }, () => {
  withRepo(({ repo }) => {
    merge(repo, "pr-1");
    merge(repo, "pr-2");
    git(repo, "checkout", "--quiet", "-b", "release-1.1.2");
    setVersion(repo, "1.1.2");
    const release = commit(repo, "release 1.1.2");
    git(repo, "checkout", "--quiet", "main");
    git(repo, "merge", "--quiet", "--no-ff", "-m", "Merge release-1.1.2", "release-1.1.2");

    const packagePath = join(repo, "package.json");
    const pkg = JSON.parse(readFileSync(packagePath, "utf8"));
    writeFileSync(packagePath, `${JSON.stringify({ ...pkg, description: "Changed after the release" }, null, 2)}\n`);
    const later = commit(repo, "package.json-only change after the release");
    assert.notEqual(later, release);

    const checked = check(repo);
    assert.equal(checked.status, 0, checked.stderr);
    assert.equal(checked.stdout.trim(), "2", "the later edit must not move the count to the release merge");
  });
});

test("the ceremony check refuses an uncommitted package.json declaration", { timeout: 120000 }, () => {
  withRepo(({ repo }) => {
    merge(repo, "pr-1");
    merge(repo, "pr-2");
    git(repo, "checkout", "--quiet", "-b", "release-1.1.5");
    setVersion(repo, "1.1.5");
    commit(repo, "release declaration with the wrong patch");

    // Two merges make this uncommitted declaration agree with the count even
    // though the committed release declaration does not.
    setVersion(repo, "1.1.2");
    const checked = check(repo);
    assert.equal(checked.status, 2, `${checked.stdout}${checked.stderr}`);
    assert.match(checked.stderr, /clean build inputs/);
  });
});

test("the ceremony check refuses an untracked build input", { timeout: 120000 }, () => {
  withRepo(({ repo }) => {
    merge(repo, "pr-1");
    merge(repo, "pr-2");
    git(repo, "checkout", "--quiet", "-b", "release-1.1.2");
    setVersion(repo, "1.1.2");
    commit(repo, "release 1.1.2");
    const clean = check(repo);
    assert.equal(clean.status, 0, clean.stderr);

    writeFileSync(join(repo, "src", "untracked.txt"), "untracked\n");
    const checked = check(repo);
    assert.equal(checked.status, 2, `${checked.stdout}${checked.stderr}`);
    assert.match(checked.stderr, /clean build inputs/);
  });
});

test("an input PR merged while the release PR is open trips the release-content guard", { timeout: 300000 }, () => {
  withRepo(({ dir, repo }) => {
    merge(repo, "pr-1");
    merge(repo, "pr-2");
    git(repo, "checkout", "--quiet", "-b", "release-1.1.2");
    setVersion(repo, "1.1.2");
    commit(repo, "release 1.1.2");

    git(repo, "checkout", "--quiet", "main");
    merge(repo, "pr-late-input");
    git(repo, "merge", "--quiet", "--no-ff", "-m", "Merge release-1.1.2", "release-1.1.2");

    const out = join(dir, "out-not-release-content");
    const result = spawnSync(process.execPath, [join(repo, "scripts/build.mjs"), "--out", out], { cwd: repo, encoding: "utf8" });
    assert.notEqual(result.status, 0, "rock's content is newer than the signed release commit");
    assert.match(result.stderr, /rock's content is not the release commit/);
    assert.match(result.stderr, /dev bump must land/);
    assert.equal(existsSync(join(out, "entropylab.html")), false, "no page is written");
  });
});
