#!/usr/bin/env node
// The exact source commit a release build of a tag stamps (#1483). An
// ancestor is not enough: a tag cut before its artifact rebuild can carry a
// page built from older sources. Rebuild and signing commits may follow the
// source commit, so the footer is compared with the release-mode build-input
// lookup at the tag, not with the tag commit itself.
//
//   node scripts/release-source-check.mjs <entropylab.html> <tag-commit> [<version>]
//
// On success, prints the expected full source commit. A page mismatch exits
// 1; a configuration failure, including a shallow clone, exits 2. When the
// optional version is given, the footer must carry exactly that version.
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
  const version = process.argv[4];
  if (!file || !tagCommit || process.argv.length < 4 || process.argv.length > 5) {
    console.error("usage: node scripts/release-source-check.mjs <entropylab.html> <tag-commit> [<version>]");
    process.exit(2);
  }
  const root = dirname(dirname(fileURLToPath(import.meta.url)));
  let expected;
  try {
    if (!/^[0-9a-f]{40}$/.test(tagCommit)) {
      throw new Error("The tag commit must be a full 40-hex commit id");
    }
    expected = expectedBuildCommit(root, tagCommit);
  } catch (error) {
    console.error(error instanceof Error ? error.message : String(error));
    process.exit(2);
  }
  try {
    const footer = releaseFooter(readFileSync(file, "utf8"));
    if (footer.error) throw new Error(`Cannot check the release source: ${footer.error}`);
    if (version !== undefined && footer.version !== version) {
      throw new Error(
        `Release version mismatch: the footer version ${footer.version} does not equal the expected version ${version}`,
      );
    }
    // Do not resolve an abbreviation in the object database: that answer
    // depends on which unrelated objects happen to be present. The expected
    // full commit itself disambiguates the footer's prefix.
    if (!/^[0-9a-f]{7,40}$/.test(footer.commit) || !expected.startsWith(footer.commit)) {
      throw new Error(
        `Release source mismatch: the footer commit ${footer.commit} must be at least 7 lowercase hex characters ` +
        `and prefix the expected build source ${expected}`,
      );
    }
    console.log(expected);
  } catch (error) {
    console.error(error instanceof Error ? error.message : String(error));
    process.exit(1);
  }
}
