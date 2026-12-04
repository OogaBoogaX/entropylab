import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { coverageProblems } from "../scripts/ci-shard.mjs";

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const shardScript = join(root, "scripts/ci-shard.mjs");
const pkg = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
const testCiArguments = pkg.scripts["test:ci"].trim().split(/\s+/);
const files = testCiArguments.slice(2);

const run = (...args) => spawnSync(process.execPath, [shardScript, ...args], { cwd: root, encoding: "utf8" });

function readShards() {
  const shards = [];
  for (let shard = 1; shard <= 3; shard++) {
    const result = run(String(shard), "3");
    assert.equal(result.status, 0, result.stderr || result.stdout);
    shards.push(result.stdout.split(/\r?\n/).filter(Boolean));
  }
  return shards;
}

test("the dependency-free suite split is deterministic and complete", () => {
  assert.deepEqual(testCiArguments.slice(0, 2), ["node", "--test"], "fixture: test:ci must start with node --test");
  const first = readShards();
  const second = readShards();
  assert.deepEqual(second, first);
  assert.deepEqual(first.flat().slice().sort(), files.slice().sort());
});

test("--check passes for the real package.json", () => {
  const result = run("--check", "3");
  assert.equal(result.status, 0, result.stderr || result.stdout);
});

test("--check rejects a dropped or doubled file", () => {
  const shards = readShards();
  const victim = files[0];
  assert.ok(victim, "fixture: test:ci lists at least one file");

  const dropped = shards.map((shard) => shard.filter((file) => file !== victim));
  assert.ok(
    coverageProblems(files, dropped).some((problem) => problem.includes("missing") && problem.includes(victim)),
    "dropping a file from a shard must be detected",
  );

  const doubled = shards.map((shard) => [...shard]);
  doubled[0].push(victim);
  assert.ok(
    coverageProblems(files, doubled).some((problem) => problem.includes("duplicated") && problem.includes(victim)),
    "doubling a file across the shards must be detected",
  );
});

test("shard weights differ by no more than the largest single file", () => {
  const times = JSON.parse(readFileSync(join(root, "test/ci-file-times.json"), "utf8"));
  const recorded = Object.values(times).sort((a, b) => a - b);
  assert.ok(recorded.length > 0, "fixture: at least one recorded time is needed to define the median");
  const middle = Math.floor(recorded.length / 2);
  const median = recorded.length % 2 ? recorded[middle] : (recorded[middle - 1] + recorded[middle]) / 2;
  const weight = (file) => (Object.hasOwn(times, file) ? times[file] : median);
  const totals = readShards().map((shard) => shard.reduce((total, file) => total + weight(file), 0));
  const largest = Math.max(...files.map(weight));
  const spread = Math.max(...totals) - Math.min(...totals);
  assert.ok(spread <= largest + 1e-9, `shard weights ${totals.join(", ")} have spread ${spread}, largest file ${largest}`);
});

test("the timing loader rejects a zero weight and every non-positive or non-finite duration", async (t) => {
  const home = mkdtempSync(join(tmpdir(), "ci-shard-times-"));
  t.after(() => rmSync(home, { recursive: true, force: true }));
  mkdirSync(join(home, "scripts"), { recursive: true });
  mkdirSync(join(home, "test"));
  const suites = ["test/a.test.mjs", "test/b.test.mjs", "test/c.test.mjs"];
  writeFileSync(join(home, "package.json"), JSON.stringify({ scripts: { "test:ci": `node --test ${suites.join(" ")}` } }));
  writeFileSync(join(home, "test/ci-file-times.json"), JSON.stringify({ "test/a.test.mjs": 0 }));
  for (const suite of suites) writeFileSync(join(home, suite), "");
  const script = join(home, "scripts/ci-shard.mjs");
  writeFileSync(script, readFileSync(shardScript, "utf8"));

  // This exercises the loader, not just a validator: the current planner
  // accepts the zero weight and can place every file in the first shard.
  const result = spawnSync(process.execPath, [script, "1", "3"], { cwd: home, encoding: "utf8" });
  assert.notEqual(result.status, 0, `a zero duration must be refused: ${result.stdout}${result.stderr}`);
  assert.match(`${result.stdout}${result.stderr}`, /finite number > 0/);

  const { fileTimeProblems, parseFileTimes } = await import("../scripts/ci-shard.mjs");
  assert.deepEqual(fileTimeProblems({ "test/a.test.mjs": 0.5 }), []);
  for (const duration of [0, -1, NaN, Infinity, -Infinity, "1", null, undefined]) {
    assert.ok(
      fileTimeProblems({ "test/a.test.mjs": duration }).some((problem) => problem.includes("finite number > 0")),
      `duration ${String(duration)} must be rejected`,
    );
  }
  assert.deepEqual(parseFileTimes('{"test/a.test.mjs":2}'), { "test/a.test.mjs": 2 });
  assert.throws(() => parseFileTimes('{"test/a.test.mjs":0}'), /finite number > 0/);
  assert.throws(() => parseFileTimes('{"test/a.test.mjs":1e400}'), /finite number > 0/);
});

test("tapDurations records only durations that are finite numbers > 0", async () => {
  const { tapDurations } = await import("../scripts/ci-shard.mjs");
  const suites = ["test/a.test.mjs", "test/b.test.mjs", "test/c.test.mjs"];
  const tap = [
    "TAP version 13",
    "ok 1 - test/a.test.mjs",
    "  duration_ms: 0",
    "ok 2 - test/b.test.mjs",
    "  duration_ms: 1500",
    "ok 3 - test/c.test.mjs # time=0ms",
    "1..3",
    "",
  ].join("\n");
  // A 0 ms file must be skipped, not recorded: the loader refuses 0, so
  // recording it would break every later invocation.
  assert.deepEqual([...tapDurations(tap, suites).entries()], [["test/b.test.mjs", 1.5]]);
  // A duration that overflows to Infinity is skipped by the same rule.
  const overflow = `ok 1 - test/a.test.mjs # time=${"1" + "0".repeat(400)}s\n`;
  assert.deepEqual([...tapDurations(overflow, suites).entries()], []);
});

test("--record skips a 0 ms file and refuses a record output that would hold 0", async (t) => {
  const home = mkdtempSync(join(tmpdir(), "ci-shard-record-"));
  t.after(() => rmSync(home, { recursive: true, force: true }));
  mkdirSync(join(home, "scripts"), { recursive: true });
  mkdirSync(join(home, "test"));
  const suites = ["test/a.test.mjs", "test/b.test.mjs", "test/c.test.mjs"];
  writeFileSync(join(home, "package.json"), JSON.stringify({ scripts: { "test:ci": `node --test ${suites.join(" ")}` } }));
  const times = join(home, "test/ci-file-times.json");
  writeFileSync(times, "{}");
  const script = join(home, "scripts/ci-shard.mjs");
  writeFileSync(script, readFileSync(shardScript, "utf8"));
  const tapPath = join(home, "tap.txt");
  writeFileSync(tapPath, "ok 1 - test/a.test.mjs\n  duration_ms: 0\nok 2 - test/b.test.mjs\n  duration_ms: 1500\n");

  const recorded = spawnSync(process.execPath, [script, "--record", tapPath], { cwd: home, encoding: "utf8" });
  assert.equal(recorded.status, 0, recorded.stderr || recorded.stdout);
  assert.deepEqual(JSON.parse(readFileSync(times, "utf8")), { "test/b.test.mjs": 1.5 });

  // The recorded file must keep every later invocation working: the planner
  // weighs the unrecorded 0 ms file at the median instead of failing closed.
  const planned = spawnSync(process.execPath, [script, "1", "2"], { cwd: home, encoding: "utf8" });
  assert.equal(planned.status, 0, planned.stderr || planned.stdout);

  // A record output doctored to hold 0 (what the old recorder wrote) is
  // refused by the shared rule before anything else runs.
  writeFileSync(times, JSON.stringify({ "test/a.test.mjs": 0, "test/b.test.mjs": 1.5 }));
  const refused = spawnSync(process.execPath, [script, "1", "2"], { cwd: home, encoding: "utf8" });
  assert.equal(refused.status, 1, "a zero duration must be refused");
  assert.match(`${refused.stdout}${refused.stderr}`, /finite number > 0/);
});

test("--verify-ran accepts exactly the suite and reports every run-list defect", async (t) => {
  const directory = mkdtempSync(join(tmpdir(), "ci-shard-ran-"));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  // Build the fixture directly from package.json, independently of the shard
  // planner under test. Every expected file occurs exactly once.
  const shards = [[], [], []];
  files.forEach((file, index) => shards[index % shards.length].push(file));
  const writeShards = (value) => {
    value.forEach((shard, index) => {
      writeFileSync(join(directory, `ci-shard-ran-${index + 1}.txt`), shard.length ? `${shard.join("\n")}\n` : "");
    });
  };
  writeShards(shards);

  // On the current source this fails because the audit command is absent; it
  // fails before trying to import the new core function.
  const accepted = run("--verify-ran", "3", directory);
  assert.equal(accepted.status, 0, accepted.stderr || accepted.stdout);
  const { verifyRanProblems } = await import("../scripts/ci-shard.mjs");
  assert.deepEqual(verifyRanProblems(3, directory, files), []);

  const victim = files[0];
  assert.ok(victim, "fixture: test:ci lists at least one file");
  const second = join(directory, "ci-shard-ran-2.txt");
  rmSync(second);
  assert.ok(
    verifyRanProblems(3, directory, files).some((problem) => problem.includes("missing shard file ci-shard-ran-2.txt")),
    "a missing shard list must be detected",
  );

  writeShards(shards);
  writeFileSync(second, "");
  assert.ok(
    verifyRanProblems(3, directory, files).some((problem) => problem.includes("empty shard file ci-shard-ran-2.txt")),
    "an empty shard list must be detected",
  );

  writeShards(shards.map((shard) => shard.filter((file) => file !== victim)));
  assert.ok(
    verifyRanProblems(3, directory, files).some((problem) => problem.includes("missing") && problem.includes(victim)),
    "a dropped test file must be detected",
  );

  const doubled = shards.map((shard) => [...shard]);
  doubled[1].push(victim);
  writeShards(doubled);
  assert.ok(
    verifyRanProblems(3, directory, files).some((problem) => problem.includes("duplicated") && problem.includes(victim)),
    "a duplicated test file must be detected",
  );

  const unknown = shards.map((shard) => [...shard]);
  unknown[0].push("test/not-in-test-ci.test.mjs");
  writeShards(unknown);
  assert.ok(
    verifyRanProblems(3, directory, files).some((problem) => problem.includes("unknown file test/not-in-test-ci.test.mjs")),
    "an unknown test file must be detected",
  );
  const rejected = run("--verify-ran", "3", directory);
  assert.equal(rejected.status, 1, "any run-list problem must make the CLI exit 1");
  assert.match(rejected.stderr, /unknown file test\/not-in-test-ci\.test\.mjs/);

  writeShards(shards);
  writeFileSync(join(directory, "ci-shard-ran-4.txt"), `${victim}\n`);
  assert.ok(
    verifyRanProblems(3, directory, files).some((problem) => problem.includes("unknown shard file ci-shard-ran-4.txt")),
    "an extra shard list must be detected",
  );
});
