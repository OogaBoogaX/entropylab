import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, symlinkSync, truncateSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const script = join(root, "scripts/coverage-summary.mjs");
const workflow = readFileSync(join(root, ".github/workflows/ci-cd.yml"), "utf8");
const workflowJob = (name) => workflow.match(new RegExp(`^  ${name}:\\n[\\s\\S]*?(?=^  [\\w-]+:|(?![\\s\\S]))`, "m"))?.[0] ?? "";

const temporaryDirectory = (t) => {
  const directory = mkdtempSync(join(tmpdir(), "entropylab-coverage-"));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  return directory;
};

const runSummary = (directory) => spawnSync(process.execPath, [script, directory], {
  cwd: root,
  encoding: "utf8",
});

const record = (source, lines) => [
  "TN:",
  `SF:${source}`,
  ...lines,
  "LF:999",
  "LH:999",
  "end_of_record",
].join("\n");

const writeLcov = (directory, name, records) => {
  writeFileSync(join(directory, name), `${records.join("\n")}\n`);
};

const assertNotice = (result) => {
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.signal, null);
  assert.equal(result.stderr, "");
  assert.match(result.stdout, /^Coverage summary unavailable: [^\r\n]+\n$/);
  assert.equal(result.stdout.trim().split("\n").length, 1);
};

test("coverage reporting is isolated from the required test gates", () => {
  const report = workflowJob("coverage-summary");
  assert.ok(report, "the coverage-summary job must exist");
  assert.equal((workflow.match(/^  coverage-summary:$/gm) ?? []).length, 1);
  assert.match(report, /^    runs-on: ubuntu-latest$/m);
  assert.match(report, /^    needs: \[build, setup\]$/m);
  assert.match(report, /^    timeout-minutes: 15$/m);
  assert.match(report, /^    permissions:\n      contents: read$/m);
  assert.ok(report.includes("          persist-credentials: false"));
  assert.ok(report.includes("          node-version: ${{ env.NODE_VERSION }}"));
  assert.ok(report.includes("          cache: npm"));
  assert.ok(report.includes("        run: npm ci --ignore-scripts --no-audit --no-fund"));
  assert.ok(report.includes("          name: entropylab-candidate"));
  assert.ok(report.includes('        run: echo "${{ needs.build.outputs.sha256 }}  entropylab.html" | sha256sum -c -'));
  assert.ok(report.includes('          files="$(node scripts/ci-shard.mjs 1 1)"'));
  assert.ok(report.includes('          test -n "$files"'));
  assert.ok(report.includes("          node --test --experimental-test-coverage"));
  assert.ok(report.includes("            --test-reporter=lcov --test-reporter-destination=coverage.lcov $files || true"));
  assert.ok(report.includes('          node scripts/coverage-summary.mjs . >> "$GITHUB_STEP_SUMMARY" || true'));
  assert.doesNotMatch(report, /continue-on-error/);
  for (const name of ["test-ci-shard", "test-ci"]) {
    const required = workflowJob(name);
    assert.ok(required, `${name} job is missing`);
    assert.doesNotMatch(required, /coverage|continue-on-error/i);
  }
  assert.doesNotMatch(workflow, /^    needs: \[[^\]]*coverage-summary[^\]]*\]$/m);
});

test("merges shard hits, derives counts from DA lines and filters source paths", (t) => {
  const directory = temporaryDirectory(t);
  writeLcov(directory, "coverage-1.lcov", [
    record("src/js/alpha.js", ["DA:1,1", "DA:2,0", "DA:3,0"]),
    record("src/js/beta.js", ["DA:10,0", "DA:11,1"]),
    record("test/ignored.js", ["DA:1,1"]),
    record("node_modules/src/js/ignored.js", ["DA:1,1"]),
  ]);
  writeLcov(directory, "coverage-2.lcov", [
    record(join(root, "src/js/alpha.js"), ["DA:2,4", "DA:3,0"]),
    record("src\\js\\beta.js", ["DA:10,2", "DA:11,0"]),
    record("scripts/ignored.js", ["DA:1,1"]),
    record("src/js/test/ignored.js", ["DA:1,1"]),
    record("src/js/../outside.js", ["DA:1,1"]),
  ]);

  const result = runSummary(directory);
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stderr, "");
  assert.match(result.stdout, /Total: 4\/5 lines covered \(80\.0%\)\./);
  const alpha = "| src/js/alpha.js | 2/3 | 66.7% |";
  const beta = "| src/js/beta.js | 2/2 | 100.0% |";
  assert.ok(result.stdout.includes(alpha), result.stdout);
  assert.ok(result.stdout.includes(beta), result.stdout);
  assert.ok(result.stdout.indexOf(alpha) < result.stdout.indexOf(beta), "the lowest coverage is listed first");
  assert.equal(result.stdout.includes("ignored.js"), false);
  assert.equal(result.stdout.includes("outside.js"), false);
  assert.ok(result.stdout.trimEnd().endsWith("Informational only; coverage never fails CI."));
});

test("lists only the 25 files with the lowest line coverage in ascending order", (t) => {
  const directory = temporaryDirectory(t);
  const records = [];
  const expected = [];
  for (let covered = 0; covered < 27; covered += 1) {
    const file = `src/js/rank-${String(26 - covered).padStart(2, "0")}.js`;
    const lines = Array.from({ length: 27 }, (_, index) => `DA:${index + 1},${index < covered ? 1 : 0}`);
    records.push(record(file, lines));
    expected.push(file);
  }
  writeLcov(directory, "coverage.lcov", records);

  const result = runSummary(directory);
  assert.equal(result.status, 0, result.stderr);
  const rows = result.stdout.split("\n").filter((line) => line.startsWith("| src/js/rank-"));
  assert.equal(rows.length, 25, result.stdout);
  for (let rank = 0; rank < 25; rank += 1) {
    assert.equal(rows[rank], `| ${expected[rank]} | ${rank}/27 | ${(rank * 100 / 27).toFixed(1)}% |`);
  }
  assert.equal(result.stdout.includes(expected[25]), false);
  assert.equal(result.stdout.includes(expected[26]), false);
});

test("escapes pipes and backticks in source file names", (t) => {
  const directory = temporaryDirectory(t);
  writeLcov(directory, "coverage.lcov", [
    record("src/js/pipe|back`tick.js", ["DA:1,1"]),
  ]);
  const result = runSummary(directory);
  assert.equal(result.status, 0, result.stderr);
  assert.ok(
    result.stdout.includes("| src/js/pipe\\|back\\`tick.js | 1/1 | 100.0% |"),
    result.stdout,
  );
});

test("an empty or missing directory prints a one-line notice and exits zero", (t) => {
  const directory = temporaryDirectory(t);
  for (const input of [directory, join(directory, "missing")]) {
    assertNotice(runSummary(input));
  }
});

test("a malformed lcov file prints a notice instead of a partial summary", (t) => {
  const directory = temporaryDirectory(t);
  writeLcov(directory, "good.lcov", [record("src/js/good.js", ["DA:1,1"])]);
  writeFileSync(join(directory, "bad.lcov"), "this is not lcov\n");
  assertNotice(runSummary(directory));
});

test("an lcov file over 50 MB is refused without a nonzero exit", (t) => {
  const directory = temporaryDirectory(t);
  const path = join(directory, "oversized.lcov");
  writeFileSync(path, "");
  truncateSync(path, 50 * 1024 * 1024 + 1);
  assertNotice(runSummary(directory));
});

test("symlinked lcov inputs are skipped", (t) => {
  const directory = temporaryDirectory(t);
  const target = join(directory, "target.txt");
  writeFileSync(target, `${record("src/js/linked.js", ["DA:1,1"])}\n`);
  try {
    symlinkSync(target, join(directory, "linked.lcov"));
  } catch (error) {
    t.skip(`symlinks are unavailable: ${error.code}`);
    return;
  }
  assertNotice(runSummary(directory));
});
