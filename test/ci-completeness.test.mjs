// CI completeness guard: every test suite in test/ must actually run in CI.
//
// `npm test` globs test/*.test.mjs, but CI runs the explicit file list in the
// test:ci script (plus the browser suites via test:browser). A suite that is
// added to the repo but never listed there passes locally and silently never
// gates a pull request. This check is the non-WASM analogue of the WASM gate
// in validate.test.mjs: it diffs the directory against the wiring and fails
// on any orphan or stale entry.
// Run with `npm test`.
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const read = (path) => readFileSync(join(root, path), "utf8");

const pkg = JSON.parse(read("package.json"));
const workflow = read(".github/workflows/ci-cd.yml");
const testCiShardStep = [
  "      - name: Require all three shards to pass",
  "        env:",
  "          SHARD_RESULT: ${{ needs.test-ci-shard.result }}",
  "        run: |",
  '          test "$SHARD_RESULT" = "success"',
].join("\n");
const shardRanPrintf = "          printf '%s\\n' $files > \"ci-shard-ran-${{ matrix.shard }}.txt\"";
const shardRanUploadStep = [
  "      - name: Upload the list of tests this shard ran",
  "        uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2",
  "        with:",
  "          name: ci-shard-ran-${{ matrix.os }}-${{ matrix.shard }}",
  "          path: ci-shard-ran-${{ matrix.shard }}.txt",
  "          if-no-files-found: error",
  "          retention-days: 7",
].join("\n");
const shardRanDownloadStep = [
  "      - name: Download the lists of tests the shards ran",
  "        uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2",
  "        with:",
  "          pattern: ci-shard-ran-${{ matrix.os }}-*",
  "          merge-multiple: true",
  "          path: ci-shard-ran",
].join("\n");
const shardRanVerifyStep = [
  "      - name: Verify every test file actually ran",
  "        run: node scripts/ci-shard.mjs --verify-ran 3 ci-shard-ran",
].join("\n");

// Pinned lines must match in full apart from trailing whitespace, and pinned
// blocks must stay contiguous, so an appended shell fallback cannot satisfy a guard.
function indexOfWholeLines(text, pinned) {
  const lines = text.split("\n");
  const expected = pinned.split("\n").map((line) => line.trimEnd());
  let offset = 0;
  for (let start = 0; start + expected.length <= lines.length; start++) {
    if (expected.every((line, index) => lines[start + index].trimEnd() === line)) return offset;
    offset += lines[start].length + 1;
  }
  return -1;
}

// Suites that launch a real browser have their own CI job and script: the
// test-browser-engine job prepares the runner for headless Chromium (sandbox opt-out,
// the runner's broken Edge removed) and the dependency-free test:ci gate does
// neither. Every other suite must ride the test:ci gate.
const BROWSER_SUITES = Object.freeze(["test/browser.test.mjs", "test/residue-browser.test.mjs"]);

const suitesIn = (script) => [...String(script ?? "").matchAll(/test\/[\w.-]+\.test\.mjs/g)].map((match) => match[0]);

// Returns every way the CI wiring is incomplete, so the same check can be
// exercised against doctored inputs below. A guard that cannot fail is not a
// guard.
function ciCoverageProblems(testCiScript, testBrowserScript, workflowText, filesOnDisk) {
  const problems = [];
  const wired = suitesIn(testCiScript);
  const wiredSet = new Set(wired);
  for (const file of filesOnDisk) {
    if (BROWSER_SUITES.includes(file)) continue;
    if (!wiredSet.has(file)) problems.push(`${file} is on disk but never runs in CI (missing from the test:ci script)`);
  }
  for (const name of wiredSet) {
    if (!filesOnDisk.includes(name)) problems.push(`the test:ci script references ${name}, which does not exist`);
    if (BROWSER_SUITES.includes(name)) problems.push(`${name} launches a browser; run it in test:browser, not the dependency-free test:ci gate`);
  }
  for (const name of wired) {
    if (wired.indexOf(name) !== wired.lastIndexOf(name)) problems.push(`the test:ci script runs ${name} twice`);
  }
  const browserSuites = BROWSER_SUITES.filter((suite) => filesOnDisk.includes(suite));
  for (const suite of browserSuites) {
    if (!suitesIn(testBrowserScript).includes(suite)) problems.push(`the test:browser script must run ${suite}`);
  }
  if (browserSuites.length) {
    const job = workflowText.match(/^  test-browser-engine:\n(?:.|\n)*?(?=^  [a-z-]+:|\Z)/m)?.[0] ?? "";
    if (!job) problems.push("the test-browser-engine CI job is missing");
    else {
      if (!/npm run test:browser/.test(job)) problems.push("the test-browser-engine CI job does not run the browser suites");
      if (!/engine:\s*\[firefox,\s*chrome,\s*edge\]\s*\n\s*exclude:\s*\[\{\s*os:\s*ubuntu-latest,\s*engine:\s*edge\s*\}\]/.test(job)) problems.push("the test-browser-engine CI job must list exactly firefox, chrome and edge in its engine matrix and exclude only edge on ubuntu-latest");
      if (!/BROWSER_TEST_ENGINES:\s*\$\{\{\s*matrix\.engine\s*\}\}/.test(job)) problems.push("the test-browser-engine CI job must set BROWSER_TEST_ENGINES from matrix.engine");
    }
    const aggregate = workflowText.match(/^  test-browser:\n(?:.|\n)*?(?=^  [a-z-]+:|\Z)/m)?.[0] ?? "";
    if (!aggregate) problems.push("the test-browser CI job is missing");
    else {
      if (!/needs:\s*\[test-browser-engine,\s*setup\]/.test(aggregate)) problems.push("the test-browser CI job must need test-browser-engine and setup");
      if (!/run:\s*test\s+"\$\{\{\s*needs\.test-browser-engine\.result\s*\}\}"\s*=\s*"success"/.test(aggregate)) problems.push("the test-browser CI job must require needs.test-browser-engine.result to be success");
    }
  }
  const gate = workflowText.match(/^  test-ci:\n(?:.|\n)*?(?=^  [a-z-]+:|\Z)/m)?.[0] ?? "";
  const shardGate = workflowText.match(/^  test-ci-shard:\n(?:.|\n)*?(?=^  [a-z-]+:|\Z)/m)?.[0] ?? "";
  if (!gate) problems.push("the test-ci CI job is missing");
  else {
    if (!/node scripts\/ci-shard\.mjs --check 3/.test(gate)) problems.push("the test-ci CI job does not run the shard completeness check");
    if (!shardGate) problems.push("the test-ci-shard CI job is missing");
    else {
      const shardMatrix = shardGate.match(/^        shard: \[([^\]]*)\]$/m)?.[1];
      const shards = shardMatrix ? shardMatrix.split(",").map((shard) => shard.trim()) : [];
      if (shards.join(", ") !== "1, 2, 3") problems.push("the test-ci-shard CI job matrix must be exactly shard: [1, 2, 3]");
      const shardCount = String(shards.length);
      const checkCount = shardGate.match(/node scripts\/ci-shard\.mjs --check (\d+)/)?.[1];
      const runCount = shardGate.match(
        /^          files="\$\(node scripts\/ci-shard\.mjs \$\{\{ matrix\.shard \}\} (\d+)\)"\n          test -n "\$files"\n          node --test \$files$/m,
      )?.[1];
      if (checkCount !== shardCount) problems.push("the test-ci-shard CI job does not check the shard split with its matrix size");
      if (runCount !== shardCount) {
        problems.push("the test-ci-shard CI job does not run the test:ci files through ci-shard.mjs with its matrix size");
      }
      if (!/^          test -n "\$files"$/m.test(shardGate)) {
        problems.push("the test-ci-shard CI job must refuse an empty shard");
      }
      if (indexOfWholeLines(shardGate, "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7\n        with:\n          fetch-depth: 0\n          persist-credentials: false") < 0) {
        problems.push("the test-ci-shard CI job must use the SHA-pinned checkout with full history and without persisted credentials");
      }
      if (!/^        run: npm ci --ignore-scripts --no-audit --no-fund$/m.test(shardGate)) {
        problems.push("the test-ci-shard CI job must install locked dependencies with npm ci");
      }
      if (
        !/^        uses: actions\/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8\.0\.2$/m.test(shardGate) ||
        !/^          name: entropylab-candidate$/m.test(shardGate)
      ) {
        problems.push("the test-ci-shard CI job must download the tested entropylab-candidate artifact");
      }
      if (indexOfWholeLines(shardGate, '        run: echo "${{ needs.build.outputs.sha256 }}  entropylab.html" | sha256sum -c -') < 0) {
        problems.push("the test-ci-shard CI job must verify the candidate digest");
      }
      if (/^ +(?:exclude|include):/m.test(shardGate)) problems.push("the test-ci-shard CI job may not use exclude: or include:");
      if (/^ +continue-on-error:/m.test(shardGate)) problems.push("the test-ci-shard CI job may not use continue-on-error");
      if (/^    if:/m.test(shardGate)) problems.push("the test-ci-shard CI job may not use a job-level if:");
      if (indexOfWholeLines(shardGate, `          node --test $files\n${shardRanPrintf}`) < 0) {
        problems.push("the test-ci-shard CI job must record the exact file list after its tests pass");
      }
      const ranUpload = shardGate.match(/^      - name: Upload the list of tests this shard ran\n[\s\S]*?(?=^      - |(?![\s\S]))/m)?.[0] ?? "";
      if (
        indexOfWholeLines(ranUpload, shardRanUploadStep) < 0 ||
        indexOfWholeLines(shardGate, `${shardRanPrintf}\n${shardRanUploadStep}`) < 0
      ) {
        problems.push("the test-ci-shard CI job must upload its run list with the pinned artifact action and if-no-files-found: error");
      }
      if (!ranUpload || /^        if:/m.test(ranUpload)) {
        problems.push("the shard run-list upload must keep the default success() condition");
      }
      if (!/^    timeout-minutes: 10$/m.test(shardGate)) problems.push("the test-ci-shard CI job must have a 10-minute timeout");
    }
  }
  if (gate) {
    const ranDownloadAt = indexOfWholeLines(gate, shardRanDownloadStep);
    const ranVerifyAt = indexOfWholeLines(gate, shardRanVerifyStep);
    if (ranDownloadAt < 0) {
      problems.push("the test-ci CI job must use the pinned download for the shard run lists");
    }
    if (ranVerifyAt < 0) {
      problems.push("the test-ci CI job must run --verify-ran 3 ci-shard-ran");
    }
    if (ranDownloadAt >= 0 && ranVerifyAt >= 0 && ranDownloadAt > ranVerifyAt) {
      problems.push("the test-ci CI job must download the shard run lists before verifying them");
    }
    if (!/^    if: \$\{\{ !cancelled\(\) \}\}$/m.test(gate)) {
      problems.push("the test-ci CI job must use if: ${{ !cancelled() }}");
    }
    if (/^ +continue-on-error:/m.test(gate)) {
      problems.push("the test-ci CI job may not use continue-on-error");
    }
    if (/^        if:/m.test(gate)) {
      problems.push("no step in the test-ci CI job may carry its own if:");
    }
    if (
      indexOfWholeLines(gate, testCiShardStep) < 0 ||
      !/^          test "\$SHARD_RESULT" = "success"$/m.test(gate)
    ) {
      problems.push("the test-ci CI job must fail unless needs.test-ci-shard.result is 'success'");
    }
  }
  return problems;
}

// CI checks out the tracked tree, so the guard compares the wiring against
// the tracked suites: an untracked work-in-progress suite on a developer
// machine is not CI's concern until it is added to the index.
const filesOnDisk = execFileSync("git", ["ls-files", "test/*.test.mjs"], { cwd: root, encoding: "utf8" })
  .split("\n")
  .filter(Boolean)
  .sort();

// A needs.<id>. reference is valid only in a job that directly needs id.
// Otherwise Actions evaluates the missing output as an empty string.
function needsReferenceProblems(workflowText) {
  const problems = [];
  const jobStarts = [...workflowText.matchAll(/^  ([\w-]+):$/gm)];
  for (const [index, start] of jobStarts.entries()) {
    const id = start[1];
    const job = workflowText.slice(start.index, jobStarts[index + 1]?.index ?? workflowText.length);
    const needs = new Set(
      (job.match(/^    needs: \[([^\]]*)\]$/m)?.[1] ?? "")
        .split(",")
        .map((need) => need.trim())
        .filter(Boolean),
    );
    for (const reference of job.matchAll(/\bneeds\.([\w-]+)\./g)) {
      if (!needs.has(reference[1])) problems.push(`${id} references needs.${reference[1]} but does not list it in needs`);
    }
  }
  return problems;
}

function singleLineRunProblems(workflowText) {
  const problems = [];
  for (const [index, line] of workflowText.split("\n").entries()) {
    if (/^\s+run: [^|>].*: /.test(line)) {
      problems.push(`line ${index + 1}: a single-line run contains ': '; use a block scalar (${line.trim()})`);
    }
  }
  return problems;
}

test("no single-line run value contains a YAML colon-space", () => {
  assert.deepEqual(singleLineRunProblems(workflow), []);
});

test("the single-line run guard detects a YAML colon-space", () => {
  const doctored = workflow.replace(
    "        run: npm run test:network",
    "        run: echo 'invalid: yaml' && npm run test:network",
  );
  assert.notEqual(doctored, workflow, "fixture: a single-line run must be doctored");
  assert.ok(
    singleLineRunProblems(doctored).some((problem) => problem.includes("echo 'invalid: yaml'")),
    "a single-line run containing colon-space must be detected",
  );
});

test("every needs reference names a job in that job's own needs", () => {
  assert.deepEqual(needsReferenceProblems(workflow), []);
});

test("the needs graph guard detects an undeclared job reference", () => {
  const doctored = workflow.replace(
    "        run: npm run test:network",
    '        run: echo "${{ needs.build.outputs.sha256 }}" && npm run test:network',
  );
  assert.notEqual(doctored, workflow, "fixture: the test-network job must be doctored");
  assert.ok(
    needsReferenceProblems(doctored).some((problem) => problem.includes("test-network") && problem.includes("needs.build")),
    "a needs.build reference without build in the job's needs must be detected",
  );
});

test("every test suite is wired into CI", () => {
  assert.ok(filesOnDisk.length > 30, `expected the test suite barrage, found ${filesOnDisk.length} suites`);
  assert.deepEqual(ciCoverageProblems(pkg.scripts["test:ci"], pkg.scripts["test:browser"], workflow, filesOnDisk), []);
});

test("npm test runs the full directory so local runs match CI", () => {
  assert.equal(pkg.scripts.test, "node --test test/*.test.mjs", "the test script must glob every suite in test/");
});

test("the CI completeness guard detects its own failure modes", () => {
  const script = pkg.scripts["test:ci"];
  const victim = suitesIn(script).find((name) => !BROWSER_SUITES.includes(name));
  assert.ok(victim, "fixture: test:ci lists at least one suite");
  const dropped = script.replace(` ${victim}`, "");
  assert.notEqual(dropped, script, "fixture: the suite name must appear in the script");
  assert.ok(
    ciCoverageProblems(dropped, pkg.scripts["test:browser"], workflow, filesOnDisk).some((problem) => problem.includes(victim)),
    "dropping a suite from test:ci must be detected",
  );
  const stale = `${script} test/no-such-suite.test.mjs`;
  assert.ok(
    ciCoverageProblems(stale, pkg.scripts["test:browser"], workflow, filesOnDisk).some((problem) => problem.includes("no-such-suite")),
    "a stale test:ci entry must be detected",
  );
  const doubled = `${script} ${victim}`;
  assert.ok(
    ciCoverageProblems(doubled, pkg.scripts["test:browser"], workflow, filesOnDisk).some((problem) => problem.includes("twice")),
    "a duplicate test:ci entry must be detected",
  );
  const browserScript = pkg.scripts["test:browser"];
  for (const suite of BROWSER_SUITES) {
    assert.ok(filesOnDisk.includes(suite), `fixture: ${suite} is tracked`);
    assert.ok(
      ciCoverageProblems(`${script} ${suite}`, browserScript, workflow, filesOnDisk).some((problem) => problem.includes(suite) && problem.includes("launches a browser")),
      `${suite} in the dependency-free test:ci gate must be detected`,
    );
    const unwired = browserScript.replace(` ${suite}`, "").replace(`${suite} `, "");
    assert.notEqual(unwired, browserScript, `fixture: test:browser runs ${suite}`);
    assert.ok(
      ciCoverageProblems(script, unwired, workflow, filesOnDisk).some((problem) => problem.includes(`must run ${suite}`)),
      `dropping ${suite} from test:browser must be detected`,
    );
  }
  const noBrowser = workflow.replace("npm run test:browser", "npm run test:network");
  assert.notEqual(noBrowser, workflow, "fixture: the test-browser-engine job must run the browser suites");
  assert.ok(
    ciCoverageProblems(script, browserScript, noBrowser, filesOnDisk).some((problem) => problem.includes("test-browser-engine")),
    "a test-browser-engine job that stops running the browser suites must be detected",
  );
  const noEdge = workflow.replace("engine: [firefox, chrome, edge]", "engine: [firefox, chrome]");
  assert.notEqual(noEdge, workflow, "fixture: the engine matrix must include edge");
  assert.ok(
    ciCoverageProblems(script, browserScript, noEdge, filesOnDisk).some((problem) => problem.includes("exactly firefox, chrome and edge")),
    "dropping edge from the engine matrix must be detected",
  );
  const noEdgeExclude = workflow.replace("        exclude: [{ os: ubuntu-latest, engine: edge }]\n", "");
  assert.notEqual(noEdgeExclude, workflow, "fixture: the engine matrix must exclude edge on Ubuntu");
  assert.ok(
    ciCoverageProblems(script, browserScript, noEdgeExclude, filesOnDisk).some((problem) => problem.includes("exclude only edge on ubuntu-latest")),
    "dropping the Ubuntu edge exclusion must be detected",
  );
  const noEngineSelection = workflow.replace("          BROWSER_TEST_ENGINES: ${{ matrix.engine }}\n", "");
  assert.notEqual(noEngineSelection, workflow, "fixture: the engine job must select the matrix engine");
  assert.ok(
    ciCoverageProblems(script, browserScript, noEngineSelection, filesOnDisk).some((problem) => problem.includes("BROWSER_TEST_ENGINES")),
    "deleting the engine selection must be detected",
  );
  const noAggregateResult = workflow.replace('        run: test "${{ needs.test-browser-engine.result }}" = "success"\n', "");
  assert.notEqual(noAggregateResult, workflow, "fixture: the aggregate must inspect the engine result");
  assert.ok(
    ciCoverageProblems(script, browserScript, noAggregateResult, filesOnDisk).some((problem) => problem.includes("needs.test-browser-engine.result")),
    "deleting the aggregate result comparison must be detected",
  );
  const noAggregateNeeds = workflow.replace(/^    needs: \[test-browser-engine(?:, setup)?\]\n/m, "");
  assert.notEqual(noAggregateNeeds, workflow, "fixture: the aggregate must declare its needs");
  assert.ok(
    ciCoverageProblems(script, browserScript, noAggregateNeeds, filesOnDisk).some((problem) => problem.includes("must need test-browser-engine and setup")),
    "deleting the aggregate needs line must be detected",
  );
  const noGate = workflow.replace(/^          node --test .*$/m, "          npm run test:network");
  assert.notEqual(noGate, workflow, "fixture: the shard job must run the sharded test:ci files");
  assert.ok(
    ciCoverageProblems(script, browserScript, noGate, filesOnDisk).some((problem) => problem.includes("test-ci")),
    "a shard job that stops running the test:ci files must be detected",
  );
  const emptyShard = workflow
    .replace(/^          test -n "\$files"\n/m, "")
    .replace(/^          node --test .*$/m, "          node --test $files");
  assert.notEqual(emptyShard, workflow, "fixture: the shard test step must lose its empty-list refusal");
  assert.ok(
    ciCoverageProblems(script, browserScript, emptyShard, filesOnDisk).some((problem) => problem.includes("empty shard")),
    "removing the empty-shard refusal must be detected",
  );
  const strayTestCi = noGate.replace(
    "        run: node scripts/ci-shard.mjs --check 3",
    "        run: node scripts/ci-shard.mjs --check 3\n        # npm run test:ci",
  );
  assert.notEqual(strayTestCi, noGate, "fixture: the aggregator must gain a stray test:ci mention");
  assert.ok(
    ciCoverageProblems(script, browserScript, strayTestCi, filesOnDisk).some((problem) => problem.includes("does not run the test:ci files")),
    "a stray npm run test:ci mention must not disable the shard-wiring checks",
  );
  const noShardRequirement = workflow.replace(`${testCiShardStep}\n`, "");
  assert.notEqual(noShardRequirement, workflow, "fixture: the test-ci aggregator must require shard success");
  assert.ok(
    ciCoverageProblems(script, browserScript, noShardRequirement, filesOnDisk).some((problem) => problem.includes("needs.test-ci-shard.result")),
    "deleting the shard-success requirement must be detected",
  );
  const wrongShardResult = workflow.replace(
    'test "$SHARD_RESULT" = "success"',
    'test "$SHARD_RESULT" = "failure"',
  );
  assert.notEqual(wrongShardResult, workflow, "fixture: the shard result comparison must be doctored");
  assert.ok(
    ciCoverageProblems(script, browserScript, wrongShardResult, filesOnDisk).some((problem) => problem.includes("needs.test-ci-shard.result")),
    "accepting a shard result other than success must be detected",
  );
  const ignoredShardResult = workflow.replace(
    'test "$SHARD_RESULT" = "success"',
    'test "$SHARD_RESULT" = "success" || true',
  );
  assert.notEqual(ignoredShardResult, workflow, "fixture: the shard result check must be doctored");
  assert.ok(
    ciCoverageProblems(script, browserScript, ignoredShardResult, filesOnDisk).some((problem) => problem.includes("needs.test-ci-shard.result")),
    "appending a shell fallback to the shard-success requirement must be detected",
  );
});

test("the shard execution guard detects dropped shards and broken run-list auditing", () => {
  const script = pkg.scripts["test:ci"];
  const browserScript = pkg.scripts["test:browser"];
  assert.deepEqual(
    ciCoverageProblems(script, browserScript, workflow, filesOnDisk),
    [],
    "the mutation baseline must satisfy the shard execution contract",
  );
  const expectProblem = (doctored, expected) => {
    assert.notEqual(doctored, workflow, `fixture: ${expected}`);
    const problems = ciCoverageProblems(script, browserScript, doctored, filesOnDisk);
    assert.ok(problems.some((problem) => problem.includes(expected)), `expected ${expected}; got ${problems.join("; ")}`);
  };

  expectProblem(
    workflow.replace(
      "        run: node scripts/ci-shard.mjs --verify-ran 3 ci-shard-ran",
      "        run: node scripts/ci-shard.mjs --verify-ran 3 ci-shard-ran || true",
    ),
    "--verify-ran 3 ci-shard-ran",
  );
  expectProblem(
    workflow.replace(
      "          node --test $files\n",
      "          node --test $files || true\n",
    ),
    "does not run the test:ci files",
  );
  expectProblem(
    workflow.replace(
      '          test -n "$files"\n',
      '          test -n "$files" || true\n',
    ),
    "empty shard",
  );
  expectProblem(
    workflow.replace("        shard: [1, 2, 3]\n", "        shard: [1, 2, 3]\n        exclude: [{ os: ubuntu-latest, shard: 3 }]\n"),
    "exclude: or include:",
  );
  expectProblem(
    workflow.replace("        shard: [1, 2, 3]\n", "        shard: [1, 2, 3]\n        include: [{ os: ubuntu-latest, shard: 4 }]\n"),
    "exclude: or include:",
  );
  expectProblem(
    workflow.replace(
      "      - name: Run complete CI test suite\n        run: |\n          node scripts/ci-shard.mjs --check 3",
      "      - name: Run complete CI test suite\n        continue-on-error: true\n        run: |\n          node scripts/ci-shard.mjs --check 3",
    ),
    "continue-on-error",
  );
  expectProblem(
    workflow.replace("        shard: [1, 2, 3]\n    runs-on:", "        shard: [1, 2, 3]\n    if: github.event_name == 'push'\n    runs-on:"),
    "job-level if:",
  );
  expectProblem(workflow.replace(`${shardRanPrintf}\n`, ""), "exact file list");
  expectProblem(
    workflow.replace(
      shardRanUploadStep,
      shardRanUploadStep.replace("name: ci-shard-ran-${{ matrix.os }}-${{ matrix.shard }}", "name: ci-shard-ran"),
    ),
    "pinned artifact action",
  );
  expectProblem(
    workflow.replace(shardRanUploadStep, shardRanUploadStep.replace("if-no-files-found: error", "if-no-files-found: warn")),
    "pinned artifact action",
  );
  expectProblem(workflow.replace(shardRanUploadStep, `${shardRanUploadStep}\n        if: always()`), "default success()");
  expectProblem(
    workflow.replace(shardRanDownloadStep, shardRanDownloadStep.replace("ci-shard-ran-${{ matrix.os }}-*", "ci-shard-ran-*")),
    "pinned download",
  );
  expectProblem(
    workflow.replace(shardRanDownloadStep, shardRanDownloadStep.replace("merge-multiple: true", "merge-multiple: false")),
    "pinned download",
  );
  expectProblem(workflow.replace(`${shardRanVerifyStep}\n`, ""), "--verify-ran 3 ci-shard-ran");
  expectProblem(
    workflow.replace(
      `${shardRanDownloadStep}\n${shardRanVerifyStep}`,
      `${shardRanVerifyStep}\n${shardRanDownloadStep}`,
    ),
    "before verifying",
  );
  expectProblem(
    workflow.replace(
      "        run: node scripts/ci-shard.mjs --verify-ran 3 ci-shard-ran",
      "        run: node scripts/ci-shard.mjs --verify-ran 3 ci-shard-ran\n        continue-on-error: true",
    ),
    "continue-on-error",
  );
  expectProblem(
    workflow.replace(
      '          test "$SHARD_RESULT" = "success"',
      '          test "$SHARD_RESULT" = "success"\n        continue-on-error: true',
    ),
    "continue-on-error",
  );
  expectProblem(
    workflow.replace(
      "        run: node scripts/ci-shard.mjs --verify-ran 3 ci-shard-ran",
      "        run: node scripts/ci-shard.mjs --verify-ran 3 ci-shard-ran\n        if: ${{ false }}",
    ),
    "own if:",
  );
});

test("CI cancels superseded pull request runs but never preview runs", () => {
  const workflowConcurrency = workflow.match(/^concurrency:\n(?:^[ ]+.*(?:\n|$))*/m)?.[0] ?? "";
  assert.ok(workflowConcurrency, "the workflow must define a top-level concurrency block");
  assert.ok(
    workflowConcurrency.split("\n").includes("  group: pages-${{ github.ref }}"),
    "the workflow must use a per-ref concurrency group so superseded runs can be cancelled",
  );
  assert.ok(
    workflowConcurrency.split("\n").includes("  cancel-in-progress: ${{ github.event_name == 'pull_request' }}"),
    "the workflow must cancel superseded pull request runs only",
  );

  const previewJob = workflow.match(/^  preview:\n[\s\S]*?(?=^  [\w-]+:|(?![\s\S]))/m)?.[0] ?? "";
  assert.ok(previewJob, "the preview CI job is missing");
  const previewConcurrency = previewJob.match(/^    concurrency:\n(?:^      .*(?:\n|$))*/m)?.[0] ?? "";
  assert.ok(previewConcurrency, "the preview job must define its own concurrency block");
  assert.ok(
    previewConcurrency.split("\n").includes("      cancel-in-progress: false"),
    "the preview job must never cancel an in-progress run",
  );
});
