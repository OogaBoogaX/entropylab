// The commit the footer stamps: the most recent commit on HEAD's first-parent
// chain that changed a build input, not HEAD. A commit that touches none of them (docs, the changelog,
// release signatures) then leaves entropylab.html byte-identical, so the sums
// signed for a release stay valid once they land on rock instead of being
// invalidated by the very commit that adds the signatures.
//
// The release site publishes robots.txt, sitemap.xml, llms.txt,
// manifest.webmanifest, assets and src/service-worker.js from the stamped
// commit. They are build inputs, so a change to one of them must move the
// stamp; otherwise the stamped commit and the tagged tree can hold different
// published files.
//
// Every file scripts/build.mjs reads lives under one of these paths; the
// dependencies esbuild bundles (and esbuild itself) are pinned by
// package-lock.json. The Rust crate sources are build inputs too: the WASM
// modules embedded in the page are compiled from them, even though the
// generated modules are committed separately by the artifact job.
import { execFileSync } from "node:child_process";
import { lstatSync, realpathSync } from "node:fs";
import { join } from "node:path";

export const BUILD_INPUTS = [
  "src",
  "assets",
  "robots.txt",
  "sitemap.xml",
  "llms.txt",
  "manifest.webmanifest",
  "package.json",
  "package-lock.json",
  "scripts/build.mjs",
  "scripts/build-commit.mjs",
  "scripts/build-wasm.mjs",
  "scripts/ln-worker-source.mjs",
  "scripts/ots-worker-source.mjs",
  "scripts/preview-blocks.mjs",
  "scripts/preview-warning-check.mjs",
  "scripts/qr-worker-source.mjs",
  "scripts/version.mjs",
  "entropylab-wasm",
  "psbt-wasm",
  "vanity-wasm",
  "qr-wasm",
];

// Generated from the Rust crates and committed by the post-merge artifact job.
// A commit that only refreshes these derived files must leave the footer's
// source-commit stamp where it is, or the published page stops being
// reproducible from the artifact commit that contains it.
export const GENERATED_WASM = [
  "src/js/entropylab-wasm-b64.js",
  "src/js/psbt-wasm-b64.js",
  "src/js/vanity-wasm-b64.js",
  "src/js/qr-wasm-b64.js",
];

export function dirtyBuildInputs(git) {
  return git("status", "--porcelain", "--", ...BUILD_INPUTS)
    .split("\n")
    .some((line) => line && !GENERATED_WASM.some((path) => line.endsWith(path)));
}

// Returns the commit id, or "unknown" for a snapshot without git metadata.
// Development mode follows HEAD's first-parent chain; release mode uses the
// plain log so a release merge stamps the signed release commit instead.
// Throws in a shallow clone: its oldest commit appears to add every file, so
// the lookup would name that commit instead of the real one.
export function buildCommit(root, { mode = "development" } = {}) {
  if (mode !== "development" && mode !== "release") throw new Error(`Unknown build-commit mode: ${mode}`);
  const git = (...args) =>
    execFileSync("git", args, { cwd: root, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim();
  // lstat also sees a dangling symlink, which existsSync would miss.
  const ownGit = lstatSync(join(root, ".git"), { throwIfNoEntry: false }) !== undefined;
  // An explicit GIT_DIR is how reproduce lends metadata to a staged tree;
  // once metadata is explicit, every git failure is fatal.
  if (!ownGit && process.env.GIT_DIR === undefined) return "unknown";
  let shallow;
  try {
    shallow = git("rev-parse", "--is-shallow-repository");
    // A snapshot can live inside another checkout; only its own metadata counts.
    const topLevel = git("rev-parse", "--show-toplevel");
    if (realpathSync.native(topLevel) !== realpathSync.native(root)) {
      if (ownGit) throw new Error("The root's own .git entry does not resolve to the root's git metadata");
      if (process.env.GIT_DIR !== undefined) {
        throw new Error("The explicit GIT_DIR does not resolve to the root's git metadata");
      }
      return "unknown";
    }
  } catch (error) {
    if (ownGit || process.env.GIT_DIR !== undefined) throw error;
    return "unknown";
  }
  if (shallow === "true") {
    throw new Error("Cannot resolve the build commit in a shallow clone: fetch the full history (actions/checkout fetch-depth: 0)");
  }
  // A dirty build input is not any commit: stamping the last committed one
  // would claim provenance the bytes do not have. Generated WASM modules are
  // excluded because CI deliberately refreshes them from the same sources.
  // Untracked files under a build input count as dirty too (an editor backup
  // under src/, say), so a local build with one stamps "unknown" — remove or
  // ignore the stray file and the stamp returns.
  let dirty;
  try {
    dirty = dirtyBuildInputs(git);
  } catch (error) {
    if (ownGit || process.env.GIT_DIR !== undefined) throw error;
    return "unknown";
  }
  if (dirty) return "unknown";
  try {
    const firstParent = mode === "development" ? ["--first-parent"] : [];
    return git("log", ...firstParent, "-1", "--format=%H", "--", ...BUILD_INPUTS, ...GENERATED_WASM.map((path) => `:(exclude)${path}`)) || "unknown";
  } catch (error) {
    if (ownGit || process.env.GIT_DIR !== undefined) throw error;
    return "unknown";
  }
}
