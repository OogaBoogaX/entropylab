#!/usr/bin/env node
// The exact source commit a release build of a tag stamps (#1483). An
// ancestor is not enough: a tag cut before its artifact rebuild can carry a
// page built from older sources. Rebuild and signing commits may follow the
// source commit, so the footer is compared with the release-mode build-input
// lookup at the tag, not with the tag commit itself. A prefix is not enough
// either: the footer's 7-digit id is 28 bits a chosen commit can grind, so
// the page's full data-commit stamp must EQUAL the expected source.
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
import { releaseDataCommit, releaseFooter } from "./release-footer.mjs";

const git = (root, ...args) =>
  execFileSync("git", args, { cwd: root, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim();

// Acceptance requires the tag's statically parsed lists and this checkout's
// lists to name one commit, the page's full data-commit stamp to equal it
// and the footer to prefix it; missing or malformed lists are refused, and
// tag-controlled module code is never executed.
// One threat is an honest stale page from a tag cut before its rebuild. The
// other is a chosen-prefix page: seven hex digits are 28 bits, so a tag
// pointed at a chosen commit could carry a page whose short footer id
// prefixes it while the deploy takes that commit's files. Requiring the
// full stamp to EQUAL the expected source makes a chosen 7-digit prefix
// useless. This cross-check covers honest build-input list changes, with
// the checkout's reviewed rules as the anchor. A hostile tag module is out
// of scope: whoever can push a tag also controls the tag's own workflow
// files.
export function parseBuildCommitLists(source) {
  const invalid = (name) => {
    throw new Error(
      `The tag's scripts/build-commit.mjs has an invalid ${name} array: ` +
      "only double-quoted strings without escapes, commas, whitespace and // line comments are allowed",
    );
  };
  const skipTrivia = (start) => {
    let at = start;
    for (;;) {
      while (at < source.length && /\s/.test(source[at])) at += 1;
      if (!source.startsWith("//", at)) return at;
      const newline = source.indexOf("\n", at + 2);
      if (newline < 0) return source.length;
      at = newline + 1;
    }
  };
  const declarations = [];
  const readList = (name, required) => {
    const marker = `export const ${name} = [`;
    const declaration = new RegExp(`^export const ${name} = \\[`, "gm");
    const match = declaration.exec(source);
    if (!match) {
      if (source.includes(marker)) invalid(name);
      if (required) throw new Error("The tag's scripts/build-commit.mjs has no BUILD_INPUTS array");
      return [];
    }
    if (declaration.exec(source)) invalid(name);
    let at = match.index + match[0].length;
    const values = [];
    for (;;) {
      at = skipTrivia(at);
      if (source.startsWith("];", at)) {
        declarations.push([match.index, at + 2]);
        return values;
      }
      if (source[at] !== "\"") invalid(name);
      at += 1;
      let value = "";
      while (source[at] !== "\"") {
        if (at >= source.length || source[at] === "\\" || source[at] === "\n" || source[at] === "\r") invalid(name);
        value += source[at];
        at += 1;
      }
      at += 1;
      values.push(value);
      at = skipTrivia(at);
      if (source[at] === ",") {
        at += 1;
        continue;
      }
      if (source.startsWith("];", at)) {
        declarations.push([match.index, at + 2]);
        return values;
      }
      invalid(name);
    }
  };
  const buildInputs = readList("BUILD_INPUTS", true);
  if (buildInputs.length === 0) {
    throw new Error("The tag's scripts/build-commit.mjs has an empty BUILD_INPUTS array");
  }
  const generatedWasm = readList("GENERATED_WASM", false);
  // Mask the declarations with non-whitespace so no allowed use can span one.
  const outsideDeclarations = source.split("");
  for (const [start, end] of declarations) {
    for (let at = start; at < end; at += 1) outsideDeclarations[at] = ";";
  }
  // Skip block comments without masking them; only a // comment that occupies
  // the whole line is masked, never a trailing comment after code.
  for (const match of source.matchAll(/\/\*[\s\S]*?(?:\*\/|(?![\s\S]))|^[^\S\r\n]*\/\/[^\r\n]*/gm)) {
    if (match[0].startsWith("/*")) continue;
    for (let at = match.index; at < match.index + match[0].length; at += 1) outsideDeclarations[at] = ";";
  }
  const moduleText = outsideDeclarations.join("");
  for (const match of moduleText.matchAll(/\b(?:BUILD_INPUTS|GENERATED_WASM)\b/g)) {
    const name = match[0];
    const at = match.index;
    const spread = at >= 3 && moduleText.slice(at - 3, at) === "...";
    const after = moduleText.slice(at + name.length);
    if (name === "BUILD_INPUTS" && spread && /^\s*[,)]/.test(after)) continue;
    if (name === "GENERATED_WASM" && spread && after.startsWith(".map(")) continue;
    if (name === "GENERATED_WASM" && after.startsWith(".some(")) continue;
    throw new Error(
      "the tag's scripts/build-commit.mjs uses BUILD_INPUTS/GENERATED_WASM in a way this check cannot verify; " +
      "re-check this release by hand",
    );
  }
  return { buildInputs, generatedWasm };
}

export function expectedBuildCommit(root, ref, buildInputs = BUILD_INPUTS, generatedWasm = GENERATED_WASM) {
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
    ...buildInputs,
    ...generatedWasm.map((path) => `:(exclude)${path}`),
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
  let tagExpected;
  let currentExpected;
  try {
    if (!/^[0-9a-f]{40}$/.test(tagCommit)) {
      throw new Error("The tag commit must be a full 40-hex commit id");
    }
    // The tag's module is text, never an import: its historical rules and the
    // checkout's reviewed rules must independently name the same source.
    const tagModule = git(root, "show", `${tagCommit}:scripts/build-commit.mjs`);
    const tagRules = parseBuildCommitLists(tagModule);
    tagExpected = expectedBuildCommit(root, tagCommit, tagRules.buildInputs, tagRules.generatedWasm);
    currentExpected = expectedBuildCommit(root, tagCommit);
  } catch (error) {
    console.error(error instanceof Error ? error.message : String(error));
    process.exit(2);
  }
  if (tagExpected !== currentExpected) {
    console.error(
      `the build-input rules changed since this tag (tag rules: ${tagExpected}, current rules: ${currentExpected}); re-check this release by hand`,
    );
    process.exit(1);
  }
  const expected = currentExpected;
  try {
    const html = readFileSync(file, "utf8");
    const footer = releaseFooter(html);
    if (footer.error) throw new Error(`Cannot check the release source: ${footer.error}`);
    if (version !== undefined && footer.version !== version) {
      throw new Error(
        `Release version mismatch: the footer version ${footer.version} does not equal the expected version ${version}`,
      );
    }
    // The deploy takes the site's unsigned files from the commit the signed
    // page names, and the footer's short id is only a 28-bit prefix of it:
    // the page's full data-commit stamp must be exactly the expected source.
    const stamp = releaseDataCommit(html);
    if (stamp.error) throw new Error(`Cannot check the release source: ${stamp.error}`);
    if (stamp.commit !== expected) {
      throw new Error(
        `Release source mismatch: the page's data-commit ${stamp.commit} does not equal the expected build source ${expected}`,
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
