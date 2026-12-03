import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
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
