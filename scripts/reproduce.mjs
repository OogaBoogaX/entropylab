// Reproducibility check for the site build: builds the working tree twice,
// from two differently shaped directory layouts, and requires byte-identical
// output. A build that embeds its own source path (or any other property of
// the staging location) fails here before it ships.
//
// Each stage is a copy of the working tree — not a git archive — so the check
// covers the tree as it stands, committed or not. The copies carry no .git.
// When the real checkout has metadata, each staged build reads it through
// GIT_DIR with GIT_WORK_TREE aimed at that stage and optional locks disabled,
// so both stages resolve the same version and footer without writing the real
// index. A snapshot without metadata keeps the existing snapshot behavior.
// The CI reproduce job additionally compares a runner build against a build
// inside the pinned dev image at the same commit.
//
// What the build consumes is copied; everything else is excluded:
// .git, node_modules (symlinked back instead), the crates' target/ dirs,
// _site/, .cache, and the generated root-level artifacts a previous build
// may have left behind.
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  cpSync, existsSync, lstatSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative, sep } from "node:path";
import { fileURLToPath } from "node:url";

const root = dirname(dirname(fileURLToPath(import.meta.url)));

const SKIP_DIR = new Set([".git", "node_modules", "target", "_site", ".cache"]);
const SKIP_ROOT_FILE = (name) =>
  /^entropylab(?:-\d+(?:\.\d+)*)?\.html$/.test(name) ||
  ["service-worker.js", "SHA256SUMS.txt", "WASM-SHA256SUMS.txt", "CID.txt", "versions.json"].includes(name);

const filter = (src) => {
  const parts = relative(root, src).split(sep);
  if (!parts[0]) return true;
  if (parts.some((part) => SKIP_DIR.has(part))) return false;
  return parts.length > 1 || !SKIP_ROOT_FILE(parts[0]);
};

if (!existsSync(join(root, "node_modules", "esbuild"))) {
  throw new Error("node_modules is missing esbuild — run `npm ci` first");
}

// Do not let the caller's environment select an unrelated repository.
const gitEnv = { ...process.env };
delete gitEnv.GIT_DIR;
delete gitEnv.GIT_WORK_TREE;

let gitDir;
// A snapshot can live inside another checkout; only its own metadata counts.
// lstat sees even a dangling .git symlink. Once any such entry exists, its own
// metadata must work and name this root, never a parent checkout or a fallback.
if (lstatSync(join(root, ".git"), { throwIfNoEntry: false }) !== undefined) {
  const topLevel = execFileSync("git", ["rev-parse", "--show-toplevel"], {
    cwd: root, encoding: "utf8", env: gitEnv, stdio: ["ignore", "pipe", "pipe"],
  }).trim();
  if (realpathSync.native(topLevel) !== realpathSync.native(root)) {
    throw new Error("The root's own .git entry does not resolve to the root's git metadata");
  }
  gitDir = execFileSync("git", ["rev-parse", "--absolute-git-dir"], {
    cwd: root, encoding: "utf8", env: gitEnv, stdio: ["ignore", "pipe", "pipe"],
  }).trim();
}

const stage = (dir) => {
  cpSync(root, dir, { recursive: true, filter });
  // "junction" needs no privilege on Windows and is a plain symlink elsewhere.
  symlinkSync(join(root, "node_modules"), join(dir, "node_modules"), "junction");
  const env = { ...process.env, GIT_OPTIONAL_LOCKS: "0" };
  if (gitDir) {
    env.GIT_DIR = gitDir;
    env.GIT_WORK_TREE = dir;
  } else {
    // Never pick up an unrelated checkout through the caller's environment.
    delete env.GIT_DIR;
    delete env.GIT_WORK_TREE;
  }
  execFileSync(process.execPath, [join(dir, "scripts", "build.mjs")], { stdio: "inherit", env });
};

const digest = (file) => createHash("sha256").update(readFileSync(file)).digest("hex");

// Two path shapes, one shallow and one deep, so a leaked absolute path or a
// length-dependent layout shows up as a digest mismatch.
const work = mkdtempSync(join(tmpdir(), "entropylab-repro-"));
const dirs = [join(work, "a"), join(work, "nested", "deeper", "b")];
try {
  for (const dir of dirs) stage(dir);
  let failed = false;
  for (const name of ["entropylab.html", "service-worker.js"]) {
    const digests = dirs.map((dir) => digest(join(dir, name)));
    const bytes = readFileSync(join(dirs[0], name)).length;
    const match = digests[0] === digests[1];
    console.log(`${match ? "match" : "MISMATCH"}  ${name} (${bytes} bytes)`);
    console.log(`  ${digests[0]}  ${dirs[0]}`);
    console.log(`  ${digests[1]}  ${dirs[1]}`);
    if (!match) failed = true;
  }
  if (failed) {
    console.error("Reproducibility check FAILED: the build depends on its staging path.");
    process.exitCode = 1;
  } else {
    console.log("Reproducible: two builds from different paths are byte-identical.");
  }
} finally {
  rmSync(work, { recursive: true, force: true });
}
