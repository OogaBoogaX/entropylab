// The footer stamps the last commit that changed a build input, not HEAD.
// Contract: a commit that touches no build input (docs, the changelog,
// release signatures) must leave entropylab.html byte-identical, so the sums
// signed for a release stay valid after they land on rock; a commit that
// touches any build input must move the stamp to itself; and a build must
// refuse a shallow clone, where the lookup cannot see past the truncated
// history and would name the wrong commit.
//
// Each case builds a throwaway git repository holding a copy of the build's
// sources, so the expected commit is the one the test itself just made and
// the suite does not depend on this checkout's history (CI checkouts may be
// shallow). Run with `npm test` (part of the default suite).
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { appendFileSync, cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { BUILD_INPUTS, buildCommit } from "../scripts/build-commit.mjs";
import { resolveVersion } from "../scripts/version.mjs";

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const COPIED = [
  "src", "scripts", "assets", "robots.txt", "sitemap.xml", "llms.txt", "manifest.webmanifest",
  "package.json", "package-lock.json",
  "entropylab-wasm/src", "entropylab-wasm/Cargo.toml", "entropylab-wasm/Cargo.lock", "entropylab-wasm/rust-toolchain.toml",
  "psbt-wasm/src", "psbt-wasm/Cargo.toml", "psbt-wasm/Cargo.lock", "psbt-wasm/rust-toolchain.toml",
  "vanity-wasm/src", "vanity-wasm/Cargo.toml", "vanity-wasm/Cargo.lock", "vanity-wasm/rust-toolchain.toml",
];

const git = (cwd, ...args) => execFileSync("git", [
  "-c", "user.name=test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false",
  "-c", "core.autocrlf=false", ...args,
], { cwd, encoding: "utf8" }).trim();

const linkModules = (dir) => symlinkSync(join(root, "node_modules"), join(dir, "node_modules"), "junction");

const commit = (repo, message) => {
  git(repo, "add", "-A");
  git(repo, "commit", "-q", "-m", message);
  return git(repo, "rev-parse", "HEAD");
};

const merge = (repo, name, change) => {
  const main = git(repo, "branch", "--show-current");
  git(repo, "checkout", "--quiet", "-b", name);
  change();
  const side = commit(repo, `${name} work`);
  git(repo, "checkout", "--quiet", main);
  git(repo, "merge", "--quiet", "--no-ff", "-m", `Merge ${name}`, name);
  return { side, head: git(repo, "rev-parse", "HEAD") };
};

const build = (repo, out, ...flags) => spawnSync(process.execPath, [join(repo, "scripts/build.mjs"), "--out", out, ...flags], { cwd: repo, encoding: "utf8" });

const stampOf = (html) => {
  const match = html.match(/data-commit="([0-9a-f]{40}|unknown)"/);
  assert.ok(match, "the built page carries a data-commit stamp");
  return match[1];
};

const buildStamp = (repo, out) => {
  const result = build(repo, out);
  assert.equal(result.status, 0, result.stderr);
  const html = readFileSync(join(out, "entropylab.html"), "utf8");
  return { html, stamp: stampOf(html) };
};

const withRepo = (fn) => {
  const dir = mkdtempSync(join(tmpdir(), "entropylab-build-commit-"));
  try {
    const repo = join(dir, "repo");
    for (const path of COPIED) cpSync(join(root, path), join(repo, path), { recursive: true });
    const packagePath = join(repo, "package.json");
    const pkg = JSON.parse(readFileSync(packagePath, "utf8"));
    writeFileSync(packagePath, `${JSON.stringify({ ...pkg, version: "1.1.0" }, null, 2)}\n`);
    git(repo, "init", "-q");
    git(repo, "config", "gc.auto", "0");
    git(repo, "config", "maintenance.auto", "false");
    // node_modules is linked, not committed, so commits record the sources alone
    writeFileSync(join(repo, ".gitignore"), "node_modules\n");
    linkModules(repo);
    // Give the throwaway repository its own zero-merge release history. Only
    // its copied resolver receives the temporary baseline; the production
    // resolver and its pinned baseline remain unchanged.
    git(repo, "commit", "--allow-empty", "-q", "-m", "v1.1.0 baseline");
    const baseline = git(repo, "rev-parse", "HEAD");
    const versionPath = join(repo, "scripts/version.mjs");
    const source = readFileSync(versionPath, "utf8");
    const injected = source.replace(
      /const BASELINE = \{ line: "1\.1", commit: "[0-9a-f]{40}" \};/,
      `const BASELINE = { line: "1.1", commit: "${baseline}" };`,
    );
    assert.notEqual(injected, source, "the copied build must use the temporary repository's baseline");
    writeFileSync(versionPath, injected);
    return fn({ dir, repo, sources: commit(repo, "sources"), baseline });
  } finally {
    rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
};

test("a commit that touches no build input leaves the artifact byte-identical", { timeout: 120000 }, () => {
  withRepo(({ dir, repo, sources }) => {
    const before = buildStamp(repo, join(dir, "out-before"));
    assert.equal(before.stamp, sources);

    writeFileSync(join(repo, "CHANGELOG.md"), "# Changelog\n");
    writeFileSync(join(repo, "SHA256SUMS.asc"), "signature\n");
    const docs = commit(repo, "docs and signatures only");
    assert.notEqual(docs, sources);

    const after = buildStamp(repo, join(dir, "out-after"));
    assert.equal(after.stamp, sources, "the stamp stays on the last commit that changed a build input");
    assert.equal(after.html, before.html, "entropylab.html must not change when no build input did");
  });
});

test("a package.json-only edit after a release cannot replace its release commit", { timeout: 300000 }, () => {
  withRepo(({ dir, repo, sources }) => {
    const atRelease = buildStamp(repo, join(dir, "out-release"));
    assert.equal(atRelease.stamp, sources);

    const packagePath = join(repo, "package.json");
    const pkg = JSON.parse(readFileSync(packagePath, "utf8"));
    writeFileSync(packagePath, `${JSON.stringify({ ...pkg, description: "Changed after the release" }, null, 2)}\n`);
    const later = commit(repo, "package.json-only change after the release");
    assert.notEqual(later, sources);

    const refused = build(repo, join(dir, "out-later-package"));
    assert.notEqual(refused.status, 0, "a later package.json edit must not authenticate newer content as the release");
    assert.match(refused.stderr, /rock's content is not the release commit/);
    assert.match(refused.stderr, /dev bump must land/);
    assert.match(refused.stderr, /build inputs last changed in [0-9a-f]{40}, the release commit is [0-9a-f]{40}/);

    git(repo, "checkout", "--quiet", "--detach", sources);
    const rebuilt = buildStamp(repo, join(dir, "out-release-rebuilt"));
    assert.equal(rebuilt.stamp, sources);
    assert.equal(rebuilt.html, atRelease.html, "the commit that set the version still builds the same release");
  });
});

test("an llms.txt-only edit after a release cannot replace its release commit", { timeout: 300000 }, () => {
  withRepo(({ dir, repo, sources }) => {
    const atRelease = buildStamp(repo, join(dir, "out-release-before-llms"));
    assert.equal(atRelease.stamp, sources);

    appendFileSync(join(repo, "llms.txt"), "\n");
    const later = commit(repo, "llms.txt-only change after the release");
    assert.notEqual(later, sources);

    const refused = build(repo, join(dir, "out-later-llms"));
    assert.notEqual(refused.status, 0, "a later llms.txt edit must not authenticate newer site content as the release");
    assert.match(refused.stderr, /not the release commit/);

    git(repo, "checkout", "--quiet", "--detach", sources);
    const rebuilt = buildStamp(repo, join(dir, "out-release-rebuilt-after-llms"));
    assert.equal(rebuilt.stamp, sources);
    assert.equal(rebuilt.html, atRelease.html, "the release commit still builds the same page");
  });
});

test("a release merge carrying a mainline package.json edit cannot become the release commit", { timeout: 300000 }, () => {
  withRepo(({ dir, repo }) => {
    const main = git(repo, "branch", "--show-current");
    const packagePath = join(repo, "package.json");
    const pkg = JSON.parse(readFileSync(packagePath, "utf8"));
    writeFileSync(packagePath, `${JSON.stringify({ ...pkg, version: "1.1-dev" }, null, 2)}\n`);
    commit(repo, "development declaration");

    git(repo, "checkout", "--quiet", "-b", "release-1.1.1");
    writeFileSync(packagePath, `${JSON.stringify({ ...pkg, version: "1.1.1" }, null, 2)}\n`);
    const release = commit(repo, "release 1.1.1");

    git(repo, "checkout", "--quiet", main);
    const mainlinePackage = JSON.parse(readFileSync(packagePath, "utf8"));
    writeFileSync(packagePath, `${JSON.stringify({ ...mainlinePackage, keywords: [...mainlinePackage.keywords, "mainline-edit"] }, null, 2)}\n`);
    const mainline = commit(repo, "mainline package.json edit while the release PR is open");
    git(repo, "merge", "--quiet", "--no-ff", "-m", "Merge release-1.1.1", "release-1.1.1");
    const releaseMerge = git(repo, "rev-parse", "HEAD");
    assert.deepEqual(
      git(repo, "rev-list", "--parents", "-n", "1", releaseMerge).split(/\s+/),
      [releaseMerge, mainline, release],
      "fixture: the mainline edit is the first parent and the signed release is the second",
    );
    const mergedPackage = JSON.parse(git(repo, "show", `${releaseMerge}:package.json`));
    assert.equal(mergedPackage.version, "1.1.1");
    assert.ok(mergedPackage.keywords.includes("mainline-edit"), "fixture: the merge carries the mainline package.json edit");

    const refused = build(repo, join(dir, "out-mainline-package-edit"));
    assert.notEqual(refused.status, 0, "the merge must not authenticate content the signed release commit never had");
    assert.match(refused.stderr, /rock's content is not the release commit/);
    assert.match(refused.stderr, /dev bump must land/);

    git(repo, "checkout", "--quiet", "--detach", release);
    assert.equal(buildStamp(repo, join(dir, "out-signed-release")).stamp, release);
  });
});

test("published site files and asset additions and deletions move the stamp in both modes", () => {
  withRepo(({ repo }) => {
    const expectStamp = (changed, path) => {
      assert.equal(buildCommit(repo, { mode: "release" }), changed, `release mode: a change to ${path} must move the stamp`);
      assert.equal(buildCommit(repo, { mode: "development" }), changed, `development mode: a change to ${path} must move the stamp`);
    };
    for (const path of ["robots.txt", "sitemap.xml", "llms.txt", "assets/entropylab-social.png"]) {
      appendFileSync(join(repo, path), path.endsWith(".png") ? "\0" : "\n");
      const changed = commit(repo, `change only ${path}`);
      expectStamp(changed, path);
    }

    const addedPath = "assets/published-site-input.txt";
    writeFileSync(join(repo, addedPath), "new published asset\n");
    const added = commit(repo, "add a new published asset");
    expectStamp(added, addedPath);

    rmSync(join(repo, addedPath));
    const deleted = commit(repo, "delete the new published asset");
    expectStamp(deleted, addedPath);
  });
});

test("a commit to any build input moves the stamp to that commit", { timeout: 300000 }, () => {
  withRepo(({ dir, repo }) => {
    // Input development after a release uses a development declaration; a
    // clean release quite correctly refuses content newer than its release commit.
    const packagePath = join(repo, "package.json");
    const pkg = JSON.parse(readFileSync(packagePath, "utf8"));
    writeFileSync(packagePath, `${JSON.stringify({ ...pkg, version: "1.1-dev" }, null, 2)}\n`);
    commit(repo, "development declaration");

    // one file from each kind of input the build reads: the bundled sources,
    // the root assets it inlines, the dependency pins, and the build itself
    const touches = {
      "src/css/styles.css": "\n",
      "assets/favicon.png": "\0",
      "assets/favicon.svg": "\n",
      "assets/logo-dark.svg": "\n",
      "manifest.webmanifest": "\n",
      "package.json": "\n",
      "package-lock.json": "\n",
      "scripts/build.mjs": "\n// touched\n",
      // inputs the build imports but does not itself name as paths: a stamp
      // that ignores them names a commit the artifact was not built from
      "scripts/preview-blocks.mjs": "\n// touched\n",
      "scripts/ln-worker-source.mjs": "\n// touched\n",
      "scripts/qr-worker-source.mjs": "\n// touched\n",
      "scripts/ots-worker-source.mjs": "\n// touched\n",
      "scripts/build-wasm.mjs": "\n// touched\n",
      "psbt-wasm/src/lib.rs": "\n// touched\n",
    };
    for (const [path, suffix] of Object.entries(touches)) {
      appendFileSync(join(repo, path), suffix);
      const changed = commit(repo, `touch ${path}`);
      writeFileSync(join(repo, "NOTES.md"), `after ${path}\n`);
      commit(repo, "docs after the change");
      assert.equal(buildStamp(repo, join(dir, `out-${path.replace(/\W/g, "-")}`)).stamp, changed, `a change to ${path} must move the stamp`);
    }
  });
});

test("an artifact-only change to a generated WASM module does not move the stamp", { timeout: 120000 }, () => {
  withRepo(({ dir, repo, sources }) => {
    appendFileSync(join(repo, "src/js/psbt-wasm-b64.js"), "\n// artifact-only\n");
    const artifact = commit(repo, "artifact refresh only");
    assert.notEqual(artifact, sources);
    assert.equal(buildStamp(repo, join(dir, "out-artifact")).stamp, sources, "derived modules are not source-of-truth build inputs");
  });
});

test("a dirty build input stamps unknown instead of a trusted commit", { timeout: 120000 }, () => {
  withRepo(({ dir, repo, sources }) => {
    appendFileSync(join(repo, "src/css/styles.css"), "\n/* uncommitted */\n");
    assert.equal(buildStamp(repo, join(dir, "out-dirty")).stamp, "unknown");
  });
});

test("an untracked file under a build input stamps unknown too", { timeout: 120000 }, () => {
  withRepo(({ dir, repo, sources }) => {
    writeFileSync(join(repo, "src/css/styles.css.bak"), "/* editor backup */\n");
    assert.equal(buildStamp(repo, join(dir, "out-untracked")).stamp, "unknown", "untracked input files are not any commit either");
  });
});

test("dirty and untracked published site files stamp unknown in release mode", () => {
  withRepo(({ repo }) => {
    appendFileSync(join(repo, "robots.txt"), "\n");
    assert.equal(buildCommit(repo, { mode: "release" }), "unknown", "an uncommitted robots.txt edit is not a committed input");
    git(repo, "checkout", "--", "robots.txt");
    writeFileSync(join(repo, "assets/untracked-site-input.txt"), "untracked\n");
    assert.equal(buildCommit(repo, { mode: "release" }), "unknown", "an untracked asset is not a committed input either");
  });
});

test("an input merge advances version and footer, then a docs-only merge leaves both unchanged", { timeout: 300000 }, () => {
  withRepo(({ dir, repo, baseline }) => {
    const version = () => resolveVersion(repo, { line: "1.1", commit: baseline }).version;
    const packagePath = join(repo, "package.json");
    const pkg = JSON.parse(readFileSync(packagePath, "utf8"));
    writeFileSync(packagePath, `${JSON.stringify({ ...pkg, version: "1.1-dev" }, null, 2)}\n`);
    const development = commit(repo, "development declaration");

    const before = buildStamp(repo, join(dir, "out-development"));
    assert.equal(before.stamp, development);
    assert.equal(version(), "1.1.0-dev");

    const input = merge(repo, "pr-input", () => {
      appendFileSync(join(repo, "src/css/styles.css"), "\n/* merged build input */\n");
    });
    assert.notEqual(input.head, input.side, "fixture: the input change lands through a merge");
    const advanced = buildStamp(repo, join(dir, "out-input"));
    assert.equal(advanced.stamp, input.head, "the mainline merge, not its side-branch tip, is stamped");
    assert.equal(version(), "1.1.1-dev");
    assert.notEqual(advanced.html, before.html, "an input-changing merge advances the artifact");

    const docs = merge(repo, "pr-docs", () => {
      writeFileSync(join(repo, "NOTES.md"), "docs only\n");
    });
    assert.notEqual(docs.head, input.head, "fixture: the docs-only merge advances HEAD");
    const after = buildStamp(repo, join(dir, "out-docs"));
    assert.equal(after.stamp, input.head, "the docs-only merge does not move the footer");
    assert.equal(version(), "1.1.1-dev", "the docs-only merge does not move the version");
    assert.equal(after.html, advanced.html, "the docs-only merge leaves the artifact byte-identical");

    git(repo, "checkout", "--quiet", "--detach", input.head);
    const rebuilt = buildStamp(repo, join(dir, "out-footer"));
    assert.equal(rebuilt.stamp, input.head);
    assert.equal(rebuilt.html, after.html, "rebuilding the footer commit reproduces the development page");
  });
});

test("a build input reachable only through a merged side branch stamps the merge commit", () => {
  withRepo(({ repo }) => {
    const merged = merge(repo, "pr-side-input", () => {
      appendFileSync(join(repo, "src/css/styles.css"), "\n/* side-branch build input */\n");
    });
    assert.notEqual(merged.head, merged.side, "fixture: the side branch has a distinct merge commit");
    assert.equal(buildCommit(repo), merged.head);
  });
});

test("a build refuses a shallow clone, release and test-hook staging alike", { timeout: 120000 }, () => {
  withRepo(({ dir, repo }) => {
    writeFileSync(join(repo, "NOTES.md"), "docs\n");
    commit(repo, "docs");
    const shallow = join(dir, "shallow");
    git(dir, "clone", "-q", "--depth", "1", pathToFileURL(repo).href, shallow);
    linkModules(shallow);

    for (const flags of [[], ["--test-hooks"]]) {
      const result = build(shallow, join(dir, "out-shallow"), ...flags);
      assert.notEqual(result.status, 0, `a build (${flags.join(" ") || "release"}) must not guess the commit from truncated history`);
      assert.match(result.stderr, /shallow/);
    }
  });
});

test("a snapshot nested in another repository does not inherit its build commit", () => {
  const dir = mkdtempSync(join(tmpdir(), "entropylab-nested-snapshot-"));
  try {
    const snapshot = join(dir, "snapshot");
    mkdirSync(join(snapshot, "src"), { recursive: true });
    mkdirSync(join(dir, "src"), { recursive: true });
    writeFileSync(join(dir, "package.json"), '{"version":"0.0.0"}\n');
    writeFileSync(join(dir, "src", "parent.txt"), "parent\n");
    writeFileSync(join(snapshot, "package.json"), '{"version":"1.1.3"}\n');
    writeFileSync(join(snapshot, "src", "input.txt"), "input\n");
    git(dir, "init", "--quiet");
    commit(dir, "unrelated parent history");
    assert.equal(buildCommit(snapshot), "unknown");
  } finally {
    rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});

test("a missing explicit GIT_DIR is fatal instead of stamping unknown", () => {
  const dir = mkdtempSync(join(tmpdir(), "entropylab-build-commit-git-dir-"));
  const previousGitDir = process.env.GIT_DIR;
  const previousWorkTree = process.env.GIT_WORK_TREE;
  try {
    process.env.GIT_DIR = join(dir, "missing-git-directory");
    process.env.GIT_WORK_TREE = dir;
    assert.throws(() => buildCommit(dir));
  } finally {
    if (previousGitDir === undefined) delete process.env.GIT_DIR;
    else process.env.GIT_DIR = previousGitDir;
    if (previousWorkTree === undefined) delete process.env.GIT_WORK_TREE;
    else process.env.GIT_WORK_TREE = previousWorkTree;
    rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});

test("a snapshot builds without a git executable, but a .git entry keeps git required", { timeout: 120000 }, (t) => {
  if (process.platform === "win32") {
    t.skip("requires POSIX PATH lookup and symbolic links");
    return;
  }
  const dir = mkdtempSync(join(tmpdir(), "entropylab-no-git-"));
  try {
    const snapshot = join(dir, "snapshot");
    mkdirSync(snapshot, { recursive: true });
    for (const path of COPIED) cpSync(join(root, path), join(snapshot, path), { recursive: true });
    linkModules(snapshot);
    const packagePath = join(snapshot, "package.json");
    const pkg = JSON.parse(readFileSync(packagePath, "utf8"));
    writeFileSync(packagePath, `${JSON.stringify({ ...pkg, version: "1.1.3" }, null, 2)}\n`);

    const isolatedPath = join(dir, "isolated-path");
    mkdirSync(isolatedPath);
    try {
      symlinkSync(process.execPath, join(isolatedPath, "node"));
    } catch {
      t.skip("requires permission to create a symbolic link");
      return;
    }
    const env = { ...process.env, PATH: isolatedPath };
    for (const key of Object.keys(env)) {
      if (key !== "PATH" && key.toUpperCase() === "PATH") delete env[key];
    }
    delete env.GIT_DIR;
    delete env.GIT_WORK_TREE;
    const missingGit = spawnSync("git", ["--version"], { env });
    assert.equal(missingGit.error?.code, "ENOENT", "the isolated PATH must really hide git");
    const run = (out) => spawnSync(process.execPath, [join(snapshot, "scripts/build.mjs"), "--out", out], {
      cwd: snapshot, encoding: "utf8", env,
    });

    const out = join(dir, "out-snapshot");
    const built = run(out);
    assert.equal(built.status, 0, built.stderr);
    assert.match(built.stdout, /Built EntropyLab v1\.1\.3/);
    assert.equal(stampOf(readFileSync(join(out, "entropylab.html"), "utf8")), "unknown");

    mkdirSync(join(snapshot, ".git"));
    const withGitEntry = run(join(dir, "out-git-required"));
    assert.notEqual(withGitEntry.status, 0, "a present .git entry must not take the snapshot path when git is missing");
  } finally {
    rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});

test("a clean release and the ceremony check refuse a baseline off the release commit's first-parent chain", { timeout: 300000 }, () => {
  withRepo(({ dir, repo, baseline }) => {
    const main = git(repo, "branch", "--show-current");
    git(repo, "checkout", "--quiet", "-b", "release-1.1.3");
    git(repo, "checkout", "--quiet", main);

    writeFileSync(join(repo, "BASELINE.md"), "later baseline\n");
    const laterBaseline = commit(repo, "later version baseline");
    const versionPath = join(repo, "scripts/version.mjs");
    const source = readFileSync(versionPath, "utf8");
    const injected = source.replace(
      `const BASELINE = { line: "1.1", commit: "${baseline}" };`,
      `const BASELINE = { line: "1.1", commit: "${laterBaseline}" };`,
    );
    assert.notEqual(injected, source, "fixture: the copied build moves to the later baseline");
    writeFileSync(versionPath, injected);
    commit(repo, "use the later baseline");

    // The release receives the baseline through the second parent of this
    // merge, so it descends from the baseline without having it first-parent.
    git(repo, "checkout", "--quiet", "release-1.1.3");
    git(repo, "merge", "--quiet", "--no-ff", "-m", "Bring in the later baseline", main);
    const packagePath = join(repo, "package.json");
    const pkg = JSON.parse(readFileSync(packagePath, "utf8"));
    writeFileSync(packagePath, `${JSON.stringify({ ...pkg, version: "1.1.3" }, null, 2)}\n`);
    const release = commit(repo, "release 1.1.3");
    const firstParent = git(repo, "rev-list", "--first-parent", release).split(/\r?\n/);
    assert.ok(!firstParent.includes(laterBaseline), "fixture: the release's own first-parent chain lacks the baseline");
    git(repo, "merge-base", "--is-ancestor", laterBaseline, release);

    const refusal = /the release commit's first-parent history does not contain the version baseline/;
    const expectRefusal = (out) => {
      assert.throws(
        () => resolveVersion(repo, { line: "1.1", commit: laterBaseline }),
        refusal,
      );
      const built = build(repo, out);
      assert.notEqual(built.status, 0, "the build must refuse a baseline outside the release commit's first-parent history");
      assert.match(built.stderr, refusal);
      const checked = spawnSync(process.execPath, [join(repo, "scripts/release-version-check.mjs")], {
        cwd: repo, encoding: "utf8",
      });
      assert.equal(checked.status, 2, checked.stderr);
      assert.match(checked.stderr, refusal);
    };

    expectRefusal(join(dir, "out-release-commit"));

    git(repo, "checkout", "--quiet", main);
    git(repo, "merge", "--quiet", "--no-ff", "-m", "Merge release-1.1.3", "release-1.1.3");
    const headFirstParent = git(repo, "rev-list", "--first-parent", "HEAD").split(/\r?\n/);
    assert.ok(headFirstParent.includes(laterBaseline), "fixture: HEAD's first-parent chain contains the baseline");
    expectRefusal(join(dir, "out-release-merge"));
  });
});

// The hand-kept list drifts: an import added to the build and not to
// BUILD_INPUTS leaves the stamp naming a commit the artifact was not built
// from, while every gate only checks ancestry. Derive the build's own
// relative imports and require each to be covered, so forgetting the list
// fails here rather than at a release.
test("every relative input the build imports is a declared build input", () => {
  const covered = (file) => BUILD_INPUTS.some((input) => file === input || file.startsWith(`${input}/`));
  const source = readFileSync(join(root, "scripts/build.mjs"), "utf8");
  const imports = [...source.matchAll(/(?:from |import\()\s*"\.\/([^"]+)"/g)].map((match) => `scripts/${match[1]}`);
  assert.ok(imports.length >= 5, "fixture: the build imports its helper modules");
  for (const file of imports) assert.ok(covered(file), `${file} is imported by scripts/build.mjs but missing from BUILD_INPUTS`);
});
