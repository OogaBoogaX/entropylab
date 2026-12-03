// Accept only the explicit test:ci list, positive shard coordinates and finite timings; refuse malformed input or incomplete or duplicate coverage.
import { readFileSync, writeFileSync } from "node:fs";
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
    if (!Number.isFinite(seconds) || seconds < 0) throw new Error(`invalid TAP duration for ${file}`);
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
