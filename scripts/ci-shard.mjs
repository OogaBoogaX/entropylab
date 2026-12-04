// Accept only the explicit test:ci list, positive shard coordinates and finite timings; refuse malformed input or incomplete or duplicate coverage.
import { readFileSync, writeFileSync } from "node:fs";
import { readdirSync as readRanDirectory, readFileSync as readRanFile, writeFileSync as writeRanStderr } from "node:fs";
import { join as joinRanPath, resolve as resolveRanPath } from "node:path";
import { fileURLToPath as ranFileURLToPath } from "node:url";

// The audit reads the suite list independently of the shard plan: a freshly
// computed, complete plan is not evidence that any particular shard ran.
const ranTestCiFiles = () => {
  const pkg = JSON.parse(readRanFile(new URL("../package.json", import.meta.url), "utf8"));
  const args = pkg.scripts["test:ci"].trim().split(/\s+/);
  if (args[0] !== "node" || args[1] !== "--test") throw new Error("test:ci must start with node --test");
  return args.slice(2);
};

export function fileTimeProblems(times) {
  if (!times || typeof times !== "object" || Array.isArray(times)) {
    return ["test/ci-file-times.json must contain an object of durations"];
  }
  const problems = [];
  for (const [file, duration] of Object.entries(times)) {
    if (typeof duration !== "number" || !Number.isFinite(duration) || duration <= 0) {
      problems.push(`${file} must have a duration that is a finite number > 0`);
    }
  }
  return problems;
}

export function parseFileTimes(text) {
  const times = JSON.parse(text);
  const problems = fileTimeProblems(times);
  if (problems.length) throw new Error(`invalid test/ci-file-times.json: ${problems.join("; ")}`);
  return times;
}

// Refuse bad weights before the planner below loads the same file. In
// particular, zero weights would leave every greedy assignment in shard 1.
parseFileTimes(readRanFile(new URL("../test/ci-file-times.json", import.meta.url), "utf8"));

export function verifyRanProblems(count, directory, expectedFiles = ranTestCiFiles()) {
  if (!Number.isInteger(count) || count < 1) return ["the shard count must be a positive integer"];
  const problems = [];
  const names = Array.from({ length: count }, (_, index) => `ci-shard-ran-${index + 1}.txt`);
  const expectedNames = new Set(names);
  let entries;
  try {
    entries = readRanDirectory(directory);
  } catch (error) {
    return [`cannot read shard run directory ${directory}: ${error.message}`];
  }
  for (const entry of entries.sort()) {
    if (!expectedNames.has(entry)) problems.push(`unknown shard file ${entry}`);
  }

  const expected = new Set(expectedFiles);
  const seen = new Map();
  for (const name of names) {
    let text;
    try {
      text = readRanFile(joinRanPath(directory, name), "utf8");
    } catch {
      problems.push(`missing shard file ${name}`);
      continue;
    }
    const rawLines = text.split(/\r?\n/);
    if (rawLines.at(-1) === "") rawLines.pop();
    const lines = rawLines.filter(Boolean);
    if (lines.length === 0) {
      problems.push(`empty shard file ${name}`);
      continue;
    }
    if (lines.length !== rawLines.length) problems.push(`empty line in shard file ${name}`);
    for (const file of lines) {
      if (!expected.has(file)) problems.push(`unknown file ${file} in ${name}`);
      if (seen.has(file)) problems.push(`duplicated file ${file} in ${seen.get(file)} and ${name}`);
      else seen.set(file, name);
    }
  }
  for (const file of expectedFiles) {
    if (!seen.has(file)) problems.push(`missing file ${file}`);
  }
  return problems;
}

// Handle the audit before the planner's existing CLI. Other arguments continue
// through the original shard and --check paths below unchanged.
const ranInvokedDirectly = process.argv[1] && resolveRanPath(process.argv[1]) === ranFileURLToPath(import.meta.url);
if (ranInvokedDirectly && process.argv[2] === "--verify-ran") {
  const args = process.argv.slice(3);
  const count = Number(args[0]);
  const problems = args.length === 2 && args[1] && Number.isInteger(count) && count > 0
    ? verifyRanProblems(count, args[1])
    : ["usage: node scripts/ci-shard.mjs --verify-ran <count> <dir>"];
  if (problems.length) {
    writeRanStderr(2, `shard run-list verification failed:\n${problems.map((problem) => `- ${problem}`).join("\n")}\n`);
    process.exit(1);
  }
  process.exit(0);
}
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const timesPath = join(root, "test/ci-file-times.json");
const usage = "usage: ci-shard.mjs <i> <n> | --check <n> | --record <tap-file>";
const readJson = (path) => JSON.parse(readFileSync(path, "utf8"));

export function testCiFiles(script) {
  const match = /^node --test\s+(.+)$/.exec(String(script ?? "").trim());
  if (!match) throw new Error("test:ci must be an explicit node --test file list");
  const files = match[1].trim().split(/\s+/);
  for (const file of files) {
    if (!/^test\/[\w.-]+\.test\.mjs$/.test(file)) throw new Error(`unexpected test:ci argument: ${file}`);
  }
  return files;
}

function positiveInteger(value, name) {
  if (!/^[1-9]\d*$/.test(value)) throw new Error(`${name} must be a positive integer`);
  const number = Number(value);
  if (!Number.isSafeInteger(number)) throw new Error(`${name} is too large`);
  return number;
}

function load() {
  const pkg = readJson(join(root, "package.json"));
  return {
    files: testCiFiles(pkg.scripts?.["test:ci"]),
    timings: readJson(timesPath),
  };
}

const compareNames = (a, b) => (a < b ? -1 : a > b ? 1 : 0);

export function planShards(files, timings, count) {
  if (!Number.isSafeInteger(count) || count < 1) throw new Error("the shard count must be a positive integer");
  if (!Array.isArray(files) || files.some((file) => typeof file !== "string")) throw new Error("the test file list must be an array of strings");
  if (!timings || typeof timings !== "object" || Array.isArray(timings)) throw new Error("ci-file-times.json must contain an object");
  const entries = Object.entries(timings);
  if (!entries.length) throw new Error("ci-file-times.json must contain at least one duration");
  for (const [, seconds] of entries) {
    if (!Number.isFinite(seconds) || seconds < 0) throw new Error("test durations must be finite, non-negative numbers");
  }
  const orderedTimes = entries.map(([, seconds]) => seconds).sort((a, b) => a - b);
  const middle = Math.floor(orderedTimes.length / 2);
  const median = orderedTimes.length % 2 ? orderedTimes[middle] : (orderedTimes[middle - 1] + orderedTimes[middle]) / 2;
  const items = files
    .map((file, index) => ({ file, index, weight: Object.hasOwn(timings, file) ? timings[file] : median }))
    .sort((a, b) => b.weight - a.weight || compareNames(a.file, b.file) || a.index - b.index);
  const shards = Array.from({ length: count }, () => ({ files: [], weight: 0 }));
  for (const item of items) {
    let lightest = 0;
    for (let shard = 1; shard < count; shard++) {
      if (shards[shard].weight < shards[lightest].weight) lightest = shard;
    }
    shards[lightest].files.push(item.file);
    shards[lightest].weight += item.weight;
  }
  return shards.map((shard) => shard.files);
}

export function coverageProblems(files, shards) {
  const expected = new Set(files);
  const counts = new Map();
  const problems = [];
  for (const shard of shards) {
    for (const file of shard) counts.set(file, (counts.get(file) ?? 0) + 1);
  }
  for (const file of expected) {
    const count = counts.get(file) ?? 0;
    if (count === 0) problems.push(`missing: ${file}`);
    else if (count > 1) problems.push(`duplicated: ${file}`);
  }
  for (const file of counts.keys()) {
    if (!expected.has(file)) problems.push(`unexpected: ${file}`);
  }
  return problems;
}

function tapFile(name, files) {
  const normalized = name.trim().replace(/\\/g, "/").replace(/^\.\//, "");
  return files.find((file) => normalized === file || normalized.endsWith(`/${file}`));
}

export function tapDurations(tap, files) {
  const durations = new Map();
  let current = null;
  const add = (file, seconds) => {
    // Share the loader's rule (fileTimeProblems): anything that is not a
    // finite number > 0 is skipped, never recorded, so a 0 ms measurement
    // cannot poison test/ci-file-times.json for every later invocation.
    // The planner weighs unrecorded files at the median.
    if (!Number.isFinite(seconds) || seconds <= 0) return;
    if (durations.has(file)) throw new Error(`duplicate TAP duration for ${file}`);
    durations.set(file, seconds);
  };
  for (const line of String(tap).split(/\r?\n/)) {
    const result = /^(?:ok|not ok) \d+ - (.+)$/.exec(line);
    if (result) {
      current = null;
      let name = result[1].trim();
      let seconds = null;
      const inline = /\s+#\s+time=([0-9]+(?:\.[0-9]+)?)(ms|s)\s*$/.exec(name);
      if (inline) {
        seconds = inline[2] === "ms" ? Number(inline[1]) / 1000 : Number(inline[1]);
        name = name.slice(0, inline.index);
      } else {
        name = name.replace(/\s+#.*$/, "");
      }
      const file = tapFile(name, files);
      if (file) {
        if (seconds === null) current = file;
        else add(file, seconds);
      }
      continue;
    }
    if (!current) continue;
    const duration = /^\s+duration_ms:\s*([0-9]+(?:\.[0-9]+)?)\s*$/.exec(line);
    if (duration) {
      add(current, Number(duration[1]) / 1000);
      current = null;
    }
  }
  return durations;
}

function record(tapPath) {
  const pkg = readJson(join(root, "package.json"));
  const files = testCiFiles(pkg.scripts?.["test:ci"]);
  const durations = tapDurations(readFileSync(resolve(root, tapPath), "utf8"), files);
  if (!durations.size) throw new Error("the TAP output contains no per-file test durations");
  const output = {};
  for (const file of files) {
    if (durations.has(file)) output[file] = durations.get(file);
  }
  const problems = fileTimeProblems(output);
  if (problems.length) throw new Error(`invalid test/ci-file-times.json: ${problems.join("; ")}`);
  writeFileSync(timesPath, `${JSON.stringify(output, null, 2)}\n`);
}

function main(argv) {
  try {
    if (argv[0] === "--record") {
      if (argv.length !== 2) throw new Error(usage);
      record(argv[1]);
      return;
    }
    if (argv.length !== 2) throw new Error(usage);
    const count = positiveInteger(argv[1], "n");
    const { files, timings } = load();
    if (argv[0] === "--check") {
      const problems = coverageProblems(files, planShards(files, timings, count));
      for (const problem of problems) console.error(problem);
      if (problems.length) process.exitCode = 1;
      return;
    }
    if (argv[0].startsWith("--")) throw new Error(usage);
    const index = positiveInteger(argv[0], "i");
    if (index > count) throw new Error("i must not exceed n");
    const shard = planShards(files, timings, count)[index - 1];
    if (shard.length) process.stdout.write(`${shard.join("\n")}\n`);
  } catch (error) {
    console.error(`ci-shard: ${error.message}`);
    process.exitCode = 1;
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2));
}
