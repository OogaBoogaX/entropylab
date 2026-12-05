// Resolve the displayed version from the release line in package.json and the
// PR merges on HEAD's first-parent chain. Direct pushes and merges reachable
// only through side branches never advance the patch number.
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, realpathSync } from "node:fs";
import { join } from "node:path";
import { BUILD_INPUTS, GENERATED_WASM } from "./build-commit.mjs";

const BASELINE = { line: "1.1", commit: "eb866ff9e1e0a4b280bb2deada679817c11d0894" };
const VERSION = /^\d+(?:\.\d+)*(?:-dev)?$/;
const RELEASE = /^(\d+\.\d+)\.(\d+)$/;

const releaseParts = (version) => {
  const match = RELEASE.exec(version);
  if (!match) return null;
  const patch = Number(match[2]);
  return Number.isSafeInteger(patch) ? { line: match[1], patch } : null;
};

// The optional baseline lets tests construct independent repositories without
// weakening the pinned production baseline. No anomaly falls back to a default.
export function resolveVersion(root, baseline = BASELINE) {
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

  const snapshot = () => {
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
  };

  let workTree;
  try {
    workTree = git("rev-parse", "--is-inside-work-tree");
  } catch (error) {
    // Exit 128 with no .git entry is the ordinary source-snapshot case. Git
    // being missing, corrupt metadata, and every other failure remain fatal.
    if (error?.status !== 128 || existsSync(join(root, ".git"))) throw error;
    return snapshot();
  }
  if (workTree !== "true") throw new Error("Version resolution requires a git work tree");
  // A snapshot can live inside another checkout; only its own metadata counts.
  const topLevel = git("rev-parse", "--show-toplevel");
  if (realpathSync.native(topLevel) !== realpathSync.native(root)) return snapshot();

  const shallow = git("rev-parse", "--is-shallow-repository");
  if (shallow === "true") {
    throw new Error("Cannot resolve the version in a shallow clone: fetch the full history");
  }
  if (shallow !== "false") throw new Error(`Unexpected shallow-repository answer: ${shallow}`);

  const commit = git("rev-parse", "--verify", "HEAD");
  const firstParent = git("rev-list", "--first-parent", "HEAD")
    .split(/\r?\n/)
    .filter(Boolean);
  if (!firstParent.includes(baseline.commit)) {
    throw new Error(`Version baseline ${baseline.commit} is not on HEAD's first-parent chain`);
  }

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
  const { line } = baseline;

  if (declared.endsWith("-dev")) {
    if (declared !== `${line}-dev`) {
      throw new Error(`package.json must declare the ${line}-dev release line`);
    }
    return { version: `${line}.${patch}-dev`, line, patch, dev: true, commit };
  }

  const release = releaseParts(declared);
  if (!release || release.line !== line || release.patch !== patch) {
    throw new Error("release version does not match the merge count");
  }
  return { version: declared, line, patch, dev: false, commit };
}
