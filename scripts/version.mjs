// Resolve the displayed version from the release line in package.json and the
// PR merges on HEAD's first-parent chain. Direct pushes and merges reachable
// only through side branches never advance the patch number.
import { execFileSync } from "node:child_process";
import { lstatSync, readFileSync, realpathSync } from "node:fs";
import { join } from "node:path";
import { BUILD_INPUTS, GENERATED_WASM, dirtyBuildInputs } from "./build-commit.mjs";

const BASELINE = { line: "1.1", commit: "eb866ff9e1e0a4b280bb2deada679817c11d0894" };
const VERSION = /^\d+(?:\.\d+)*(?:-dev)?$/;
const RELEASE = /^(\d+\.\d+)\.(\d+)$/;

const releaseParts = (version) => {
  const match = RELEASE.exec(version);
  if (!match) return null;
  const patch = Number(match[2]);
  return Number.isSafeInteger(patch) ? { line: match[1], patch } : null;
};

// Validate the declaration and open only the root's own full git metadata.
// A snapshot nested in a parent checkout is returned as such, but any .git
// entry at the root itself must work and resolve to that root.
const openRepository = (root, baseline) => {
  if (
    !/^\d+(?:\.\d+)*$/.test(baseline?.line ?? "")
    || !/^[0-9a-f]{40}$/.test(baseline?.commit ?? "")
  ) {
    throw new Error("Invalid version baseline");
  }
  const declared = JSON.parse(readFileSync(join(root, "package.json"), "utf8")).version;
  if (typeof declared !== "string" || !VERSION.test(declared)) {
    throw new Error(`Invalid version in package.json: ${String(declared)}`);
  }

  const git = (...args) => execFileSync("git", args, {
    cwd: root,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
    maxBuffer: 64 * 1024 * 1024,
  }).trim();
  const ownGit = lstatSync(join(root, ".git"), { throwIfNoEntry: false }) !== undefined;
  // With neither its own metadata nor explicit staged metadata, a snapshot
  // must not require a git executable or discover a parent checkout.
  if (!ownGit && process.env.GIT_DIR === undefined) {
    return { snapshot: true, declared };
  }

  let workTree;
  try {
    workTree = git("rev-parse", "--is-inside-work-tree");
  } catch (error) {
    // A plain snapshot returned above. Own metadata and metadata explicitly
    // lent through GIT_DIR must work; none of their git failures is a snapshot.
    if (error?.status !== 128 || ownGit || process.env.GIT_DIR !== undefined) throw error;
    return { snapshot: true, declared };
  }
  if (workTree !== "true") throw new Error("Version resolution requires a git work tree");
  const topLevel = git("rev-parse", "--show-toplevel");
  if (realpathSync.native(topLevel) !== realpathSync.native(root)) {
    if (ownGit) throw new Error("The root's own .git entry does not resolve to the root's git metadata");
    if (process.env.GIT_DIR !== undefined) {
      throw new Error("The explicit GIT_DIR does not resolve to the root's git metadata");
    }
    return { snapshot: true, declared };
  }

  const shallow = git("rev-parse", "--is-shallow-repository");
  if (shallow === "true") {
    throw new Error("Cannot resolve the version in a shallow clone: fetch the full history");
  }
  if (shallow !== "false") throw new Error(`Unexpected shallow-repository answer: ${shallow}`);

  const head = git("rev-parse", "--verify", "HEAD");
  return { snapshot: false, declared, git, head };
};

const requireHeadBaseline = (git, baseline) => {
  const firstParent = git("rev-list", "--first-parent", "HEAD")
    .split(/\r?\n/)
    .filter(Boolean);
  if (!firstParent.includes(baseline.commit)) {
    throw new Error(`Version baseline ${baseline.commit} is not on HEAD's first-parent chain`);
  }
};

const requireReleaseBaseline = (git, baseline, revision) => {
  const firstParent = git("rev-list", "--first-parent", revision)
    .split(/\r?\n/)
    .filter(Boolean);
  if (!firstParent.includes(baseline.commit)) {
    throw new Error("the release commit's first-parent history does not contain the version baseline");
  }
};

const packageVersionAt = (git, revision) => {
  if (!git("ls-tree", revision, "--", "package.json")) return undefined;
  return JSON.parse(git("show", `${revision}:package.json`)).version;
};

// The release revision introduced its declaration: no parent already declares
// it. A later package.json edit that keeps the same version, or a merge that
// carries the declaration in any parent, is not a new release commit.
const releaseRevision = (git, declared) => {
  const candidates = git("log", "--format=%H", "--", "package.json")
    .split(/\r?\n/)
    .filter(Boolean);
  for (const candidate of candidates) {
    if (packageVersionAt(git, candidate) !== declared) continue;
    const commitAndParents = git("rev-list", "--parents", "-n", "1", candidate)
      .split(/\s+/)
      .filter(Boolean);
    const parents = commitAndParents.slice(1);
    if (parents.every((parent) => packageVersionAt(git, parent) !== declared)) return candidate;
  }
  throw new Error("Cannot resolve the release commit from package.json");
};

// The optional baseline lets tests construct independent repositories without
// weakening the pinned production baseline. No anomaly falls back to a default.
export function resolveVersion(root, baseline = BASELINE) {
  const context = openRepository(root, baseline);
  const { declared } = context;
  if (context.snapshot) {
    const release = releaseParts(declared);
    if (!release) {
      if (declared.endsWith("-dev")) {
        throw new Error("Cannot derive a development version without git metadata");
      }
      throw new Error("A source snapshot requires a plain X.Y.Z version in package.json");
    }
    return {
      version: declared,
      line: release.line,
      patch: release.patch,
      dev: false,
      commit: "unknown",
    };
  }

  const { git } = context;
  const { line } = baseline;
  const development = declared.endsWith("-dev");
  const release = development ? null : releaseParts(declared);

  // A release uses its declaration, not a merge count derived again at the
  // merge or tag. A release with dirty build inputs has no commit provenance,
  // so it keeps the declaration with an unknown commit. A clean release's
  // revision is the commit that set the declared version; build.mjs requires
  // the plain-log input footer to name the same commit.
  if (!development) {
    if (!release) throw new Error("A release build requires a plain X.Y.Z version in package.json");
    if (release.line !== line) throw new Error(`package.json must declare the ${line} release line`);
    if (dirtyBuildInputs(git)) {
      return { version: declared, line, patch: release.patch, dev: false, commit: "unknown" };
    }
    const revision = releaseRevision(git, declared);
    requireReleaseBaseline(git, baseline, revision);
    return { version: declared, line, patch: release.patch, dev: false, commit: revision };
  }

  requireHeadBaseline(git, baseline);

  // C is the newest first-parent commit that changed a build input. Counting
  // beyond it would let a docs-only merge change the version while the footer
  // still names C. A release commit changes package.json, so it is C itself.
  // Synthetic dirty trees with no committed build input have no merges to
  // count; their provenance still makes buildCommit stamp "unknown".
  const inputCommit = git(
    "log",
    "--first-parent",
    "-1",
    "--format=%H",
    "--",
    ...BUILD_INPUTS,
    ...GENERATED_WASM.map((path) => `:(exclude)${path}`),
  ) || baseline.commit;
  const mergeList = git(
    "rev-list",
    "--first-parent",
    "--min-parents=2",
    `${baseline.commit}..${inputCommit}`,
  );
  const patch = mergeList ? mergeList.split(/\r?\n/).filter(Boolean).length : 0;

  if (declared !== `${line}-dev`) {
    throw new Error(`package.json must declare the ${line}-dev release line`);
  }
  return { version: `${line}.${patch}-dev`, line, patch, dev: true, commit: inputCommit };
}

// The ceremony check counts on the release commit's own first-parent chain,
// which is not necessarily HEAD's chain after the release PR has been merged.
export function releaseVersionExpectation(root, baseline = BASELINE) {
  const context = openRepository(root, baseline);
  if (context.snapshot) throw new Error("The release version check requires git metadata");
  const { git } = context;
  if (dirtyBuildInputs(git)) {
    throw new Error("The release version check requires clean build inputs");
  }
  const commit = releaseRevision(git, context.declared);
  const declared = packageVersionAt(git, commit);
  if (declared.endsWith("-dev")) throw new Error("The release version check requires a release declaration");
  const release = releaseParts(declared);
  if (!release || release.line !== baseline.line) {
    throw new Error(`package.json must declare a plain ${baseline.line}.Z release`);
  }
  requireReleaseBaseline(git, baseline, commit);
  const mergeList = git(
    "rev-list",
    "--first-parent",
    "--min-parents=2",
    `${baseline.commit}..${commit}`,
  );
  const expectedPatch = mergeList ? mergeList.split(/\r?\n/).filter(Boolean).length : 0;
  return { expectedPatch, declaredPatch: release.patch, commit };
}
