// Version resolution from first-parent PR merge history (#494). The expected
// patch numbers come from the histories constructed here, not from the
// implementation under test. Uses only local temporary repositories.
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { resolveVersion } from "../scripts/version.mjs";
import { BUILD_INPUTS, buildCommit } from "../scripts/build-commit.mjs";

const git = (cwd, ...args) => execFileSync("git", [
  "-c", "user.name=EntropyLab tests",
  "-c", "user.email=tests@example.invalid",
  "-c", "commit.gpgsign=false",
  ...args,
], { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).trim();

const temporary = (t) => {
  const root = mkdtempSync(join(tmpdir(), "entropylab-version-"));
  t.after(() => rmSync(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }));
  return root;
};

const writePackage = (root, version) => {
  writeFileSync(join(root, "package.json"), `${JSON.stringify({ version }, null, 2)}\n`);
};

const commit = (root, subject) => {
  git(root, "add", "-A");
  git(root, "commit", "--allow-empty", "--quiet", "-m", subject);
  return git(root, "rev-parse", "HEAD");
};

const repository = (t) => {
  const root = temporary(t);
  git(root, "init", "--quiet", "--initial-branch=main");
  writePackage(root, "1.1-dev");
  const baselineCommit = commit(root, "v1.1.0 baseline");
  return { root, baseline: { line: "1.1", commit: baselineCommit } };
};

// A PR merge on main. The side branch's own commit is single-parent and must
// not count; --no-ff gives the mainline commit two parents even when main has
// not diverged.
const merge = (root, name, { input = true } = {}) => {
  git(root, "checkout", "--quiet", "-b", name);
  if (input) {
    mkdirSync(join(root, "src"), { recursive: true });
    writeFileSync(join(root, "src", `${name}.txt`), `${name}\n`);
  } else {
    writeFileSync(join(root, `${name}.md`), `# ${name}\n`);
  }
  commit(root, `${name} work`);
  git(root, "checkout", "--quiet", "main");
  git(root, "merge", "--quiet", "--no-ff", "-m", `Merge ${name}`, name);
  return git(root, "rev-parse", "HEAD");
};

const merges = (root, count) => {
  for (let index = 1; index <= count; index++) merge(root, `pr-${index}`);
};

test("a checkout root spelled in another case still uses its own git metadata", (t) => {
  const parent = temporary(t);
  const root = join(parent, "MixedCaseCheckout");
  mkdirSync(root);
  const otherCase = join(parent, "mixedcasecheckout");
  if (!existsSync(otherCase)) {
    t.skip("requires a case-insensitive file system");
    return;
  }
  git(root, "init", "--quiet", "--initial-branch=main");
  writePackage(root, "1.1.0");
  const head = commit(root, "v1.1.0 baseline");
  const baseline = { line: "1.1", commit: head };

  assert.deepEqual(resolveVersion(otherCase, baseline), {
    version: "1.1.0",
    line: "1.1",
    patch: 0,
    dev: false,
    commit: head,
  });
  assert.equal(buildCommit(otherCase), head);
});

test("the baseline with zero merges resolves to 1.1.0-dev", (t) => {
  const { root, baseline } = repository(t);
  assert.deepEqual(resolveVersion(root, baseline), {
    version: "1.1.0-dev",
    line: "1.1",
    patch: 0,
    dev: true,
    commit: git(root, "rev-parse", "HEAD"),
  });
});

test("three merges count and two direct mainline commits do not", (t) => {
  const { root, baseline } = repository(t);
  commit(root, "direct mainline change one");
  merges(root, 3);
  commit(root, "direct mainline change two");
  const resolved = resolveVersion(root, baseline);
  assert.equal(resolved.version, "1.1.3-dev");
  assert.equal(resolved.patch, 3);
  assert.equal(resolved.dev, true);
});

test("a merge reachable only through a side branch is not first-parent and does not count", (t) => {
  const { root, baseline } = repository(t);
  git(root, "checkout", "--quiet", "-b", "side");
  mkdirSync(join(root, "src"), { recursive: true });
  writeFileSync(join(root, "src/side.txt"), "side\n");
  commit(root, "side work");
  git(root, "checkout", "--quiet", "-b", "nested");
  commit(root, "nested work");
  git(root, "checkout", "--quiet", "side");
  git(root, "merge", "--quiet", "--no-ff", "-m", "Merge nested on side", "nested");
  git(root, "checkout", "--quiet", "main");
  commit(root, "mainline divergence");
  git(root, "merge", "--quiet", "--no-ff", "-m", "Merge side", "side");

  // Only "Merge side" is on HEAD's first-parent chain. "Merge nested on side"
  // is reachable from HEAD but must not increment the patch.
  const resolved = resolveVersion(root, baseline);
  assert.equal(resolved.version, "1.1.1-dev");
  assert.equal(resolved.patch, 1);
});

test("an input merge advances the version, but a later docs-only merge leaves it at the footer commit", (t) => {
  const { root, baseline } = repository(t);
  assert.equal(resolveVersion(root, baseline).version, "1.1.0-dev");

  const input = merge(root, "pr-input");
  assert.equal(resolveVersion(root, baseline).version, "1.1.1-dev");

  const docs = merge(root, "pr-docs", { input: false });
  assert.notEqual(docs, input, "fixture: the docs-only merge advances HEAD");
  const resolved = resolveVersion(root, baseline);
  assert.equal(resolved.version, "1.1.1-dev");
  assert.equal(resolved.patch, 1);
  assert.equal(resolved.commit, input, "the resolver and footer name the same input revision");

  // The footer remains on the input-changing merge. Resolving from that
  // revision must reproduce the same development version.
  git(root, "checkout", "--quiet", "--detach", input);
  assert.equal(resolveVersion(root, baseline).version, "1.1.1-dev");
});

test("a shallow clone is refused before its truncated history can be trusted", (t) => {
  const { root, baseline } = repository(t);
  merge(root, "pr-1");
  const cloneParent = temporary(t);
  const clone = join(cloneParent, "clone");
  git(cloneParent, "clone", "--quiet", "--depth", "1", "--no-local", pathToFileURL(root).href, clone);
  writePackage(clone, "1.1-dev");
  assert.throws(() => resolveVersion(clone, baseline), /shallow/);
});

test("a baseline reachable only through a second parent is refused", (t) => {
  const { root } = repository(t);
  git(root, "checkout", "--quiet", "-b", "side");
  const sideBaseline = commit(root, "side baseline");
  git(root, "checkout", "--quiet", "main");
  commit(root, "mainline divergence");
  git(root, "merge", "--quiet", "--no-ff", "-m", "Merge side", "side");

  // sideBaseline is an ancestor of HEAD, but not on its first-parent chain.
  assert.throws(
    () => resolveVersion(root, { line: "1.1", commit: sideBaseline }),
    /first-parent/,
  );
});

test("a clean release uses its declared patch and package.json revision without recounting merges", (t) => {
  const { root, baseline } = repository(t);
  merges(root, 2);
  writePackage(root, "1.1.5");
  const release = commit(root, "signed release declaration");
  assert.deepEqual(resolveVersion(root, baseline), {
    version: "1.1.5",
    line: "1.1",
    patch: 5,
    dev: false,
    commit: release,
  });
});

test("a dirty release matching the merge count uses its declaration with an unknown commit", (t) => {
  const { root, baseline } = repository(t);
  merges(root, 3);
  writePackage(root, "1.1.3");
  assert.deepEqual(resolveVersion(root, baseline), {
    version: "1.1.3",
    line: "1.1",
    patch: 3,
    dev: false,
    commit: "unknown",
  });
});

test("a release with an untracked build input uses its declaration without recounting merges", (t) => {
  const { root, baseline } = repository(t);
  merges(root, 2);
  writePackage(root, "1.1.3");
  commit(root, "release declaration");
  writeFileSync(join(root, "src", "untracked.txt"), "untracked\n");
  assert.deepEqual(resolveVersion(root, baseline), {
    version: "1.1.3",
    line: "1.1",
    patch: 3,
    dev: false,
    commit: "unknown",
  });
});

test("a clean release commit that does not descend from the baseline is refused even at a mainline merge", (t) => {
  const { root } = repository(t);
  git(root, "checkout", "--quiet", "-b", "release");
  git(root, "checkout", "--quiet", "main");
  writeFileSync(join(root, "baseline.txt"), "later baseline\n");
  const laterBaseline = commit(root, "later baseline");

  // HEAD's mainline has the later baseline, but the independent release
  // branch does not descend from it. HEAD ancestry must not authenticate it.
  git(root, "checkout", "--quiet", "release");
  writePackage(root, "1.1.3");
  commit(root, "release declaration");
  git(root, "checkout", "--quiet", "main");
  git(root, "merge", "--quiet", "--no-ff", "-m", "Merge release", "release");

  assert.throws(
    () => resolveVersion(root, { line: "1.1", commit: laterBaseline }),
    /the release commit's first-parent history does not contain the version baseline/,
  );
});

test("a snapshot accepts a plain release but cannot derive a development version", (t) => {
  const root = temporary(t);
  writePackage(root, "1.1.3");
  assert.deepEqual(resolveVersion(root), {
    version: "1.1.3",
    line: "1.1",
    patch: 3,
    dev: false,
    commit: "unknown",
  });
  writePackage(root, "1.1-dev");
  assert.throws(() => resolveVersion(root), /cannot derive/i);
});

test("a snapshot nested in another repository uses no parent metadata", (t) => {
  const parent = temporary(t);
  const root = join(parent, "snapshot");
  mkdirSync(root, { recursive: true });
  writePackage(root, "1.1.3");
  git(parent, "init", "--quiet", "--initial-branch=main");
  commit(parent, "unrelated parent history");

  assert.deepEqual(resolveVersion(root), {
    version: "1.1.3",
    line: "1.1",
    patch: 3,
    dev: false,
    commit: "unknown",
  });
  writePackage(root, "1.1-dev");
  assert.throws(() => resolveVersion(root), /cannot derive/i);
});

test("a dangling .git symlink cannot turn a root into a snapshot", (t) => {
  const parent = temporary(t);
  git(parent, "init", "--quiet", "--initial-branch=main");
  writeFileSync(join(parent, "parent.txt"), "parent\n");
  commit(parent, "unrelated parent history");
  const root = join(parent, "snapshot");
  mkdirSync(root);
  writePackage(root, "1.1.3");
  try {
    symlinkSync(join(parent, "missing-git-metadata"), join(root, ".git"), "dir");
  } catch {
    t.skip("requires permission to create a symbolic link");
    return;
  }

  assert.throws(() => resolveVersion(root), undefined, "version resolution must not use the parent or snapshot path");
  assert.throws(() => buildCommit(root), undefined, "the footer must not stamp unknown for a present but broken .git entry");
});

test("GIT_DIR and GIT_WORK_TREE keep staged metadata rooted at the stage", (t) => {
  const { root, baseline } = repository(t);
  mkdirSync(join(root, "src"), { recursive: true });
  writeFileSync(join(root, "src", "input.txt"), "input\n");
  const head = commit(root, "source input");
  const stage = temporary(t);
  writePackage(stage, "1.1-dev");
  mkdirSync(join(stage, "src"), { recursive: true });
  writeFileSync(join(stage, "src", "input.txt"), "input\n");
  const gitDir = git(root, "rev-parse", "--absolute-git-dir");
  const previousGitDir = process.env.GIT_DIR;
  const previousWorkTree = process.env.GIT_WORK_TREE;
  process.env.GIT_DIR = gitDir;
  process.env.GIT_WORK_TREE = stage;
  try {
    assert.deepEqual(resolveVersion(stage, baseline), {
      version: "1.1.0-dev",
      line: "1.1",
      patch: 0,
      dev: true,
      commit: head,
    });
    assert.equal(buildCommit(stage), head);
  } finally {
    if (previousGitDir === undefined) delete process.env.GIT_DIR;
    else process.env.GIT_DIR = previousGitDir;
    if (previousWorkTree === undefined) delete process.env.GIT_WORK_TREE;
    else process.env.GIT_WORK_TREE = previousWorkTree;
  }
});

test("a missing explicit GIT_DIR is fatal instead of selecting the snapshot path", (t) => {
  const root = temporary(t);
  writePackage(root, "1.1.3");
  const previousGitDir = process.env.GIT_DIR;
  const previousWorkTree = process.env.GIT_WORK_TREE;
  try {
    process.env.GIT_DIR = join(root, "missing-git-directory");
    process.env.GIT_WORK_TREE = root;
    assert.throws(() => resolveVersion(root));
  } finally {
    if (previousGitDir === undefined) delete process.env.GIT_DIR;
    else process.env.GIT_DIR = previousGitDir;
    if (previousWorkTree === undefined) delete process.env.GIT_WORK_TREE;
    else process.env.GIT_WORK_TREE = previousWorkTree;
  }
});

test("a dirty release on another release line is refused", (t) => {
  const { root, baseline } = repository(t);
  writePackage(root, "1.2.0");
  assert.throws(
    () => resolveVersion(root, baseline),
    /package\.json must declare the 1\.1 release line/,
  );
});

test("a development package on another release line is refused", (t) => {
  const { root, baseline } = repository(t);
  writePackage(root, "1.2-dev");
  assert.throws(() => resolveVersion(root, baseline), /release line/);
});

test("the version resolver is a build input", () => {
  assert.ok(BUILD_INPUTS.includes("scripts/version.mjs"), "a resolver change must move the footer's build commit");
});
