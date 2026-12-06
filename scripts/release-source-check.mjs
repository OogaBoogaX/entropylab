#!/usr/bin/env node
// The exact source commit a release build of a tag stamps (#1483). An
// ancestor is not enough: a tag cut before its artifact rebuild can carry a
// page built from older sources. Rebuild and signing commits may follow the
// source commit, so the footer is compared with the release-mode build-input
// lookup at the tag, not with the tag commit itself.
//
//   node scripts/release-source-check.mjs <entropylab.html> <tag-commit>
//
// On success, prints the expected full source commit. On failure, names the
// resolved footer commit and the expected commit and exits 1.
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { BUILD_INPUTS, GENERATED_WASM } from "./build-commit.mjs";
import { releaseFooter } from "./release-footer.mjs";

const git = (root, ...args) =>
  execFileSync("git", args, { cwd: root, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim();

export function expectedBuildCommit(root, ref) {
  if (git(root, "rev-parse", "--is-shallow-repository") === "true") {
    throw new Error("Cannot resolve the build commit in a shallow clone: fetch the full history (actions/checkout fetch-depth: 0)");
  }
  // Release builds deliberately do not use --first-parent (scripts/build.mjs
  // and build-commit.mjs). Generated WASM refreshes do not move the stamp.
  const commit = git(
    root,
    "log",
    "-1",
    "--format=%H",
    ref,
    "--",
    ...BUILD_INPUTS,
    ...GENERATED_WASM.map((path) => `:(exclude)${path}`),
  );
  if (!/^[0-9a-f]{40}$/.test(commit)) {
    throw new Error(`Cannot resolve the exact release build source of ${ref}: no build-input commit is reachable`);
  }
  return commit;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const file = process.argv[2];
  const tagCommit = process.argv[3];
  if (!file || !tagCommit || process.argv.length !== 4) {
    console.error("usage: node scripts/release-source-check.mjs <entropylab.html> <tag-commit>");
    process.exit(1);
  }
  const root = dirname(dirname(fileURLToPath(import.meta.url)));
  try {
    if (!/^[0-9a-f]{40}$/.test(tagCommit)) {
      throw new Error("The tag commit must be a full 40-hex commit id");
    }
    const expected = expectedBuildCommit(root, tagCommit);
    const footer = releaseFooter(readFileSync(file, "utf8"));
    if (footer.error) throw new Error(`Cannot check the release source: ${footer.error}`);
    let actual = null;
    try {
      actual = git(root, "rev-parse", "--verify", "--quiet", `${footer.commit}^{commit}`);
    } catch {
      // The mismatch below reports the unresolvable footer without guessing.
    }
    if (actual !== expected) {
      throw new Error(
        `Release source mismatch: the footer commit ${footer.commit} resolves to ${actual ?? "no commit"}, ` +
        `but the exact build source of ${tagCommit} is ${expected}`,
      );
    }
    console.log(expected);
  } catch (error) {
    console.error(error instanceof Error ? error.message : String(error));
    process.exit(1);
  }
}
