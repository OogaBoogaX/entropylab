// The release checks (pages-release.yml, release-assets.yml) read the build
// footer through scripts/release-footer.mjs (#1406). These tests pin that
// parser to the real markup (the template in src/shell.html and the committed
// build, where the commit sits inside <code>), and run both workflows' real
// footer steps against a throwaway repository with a tag. A parser that
// stopped at the first "<" would find no commit and fail every release.
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import { BUILD_INPUTS, GENERATED_WASM } from "../scripts/build-commit.mjs";
import { releaseDataCommit, releaseFooter } from "../scripts/release-footer.mjs";
import { parseBuildCommitLists } from "../scripts/release-source-check.mjs";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (path) => readFileSync(join(root, path), "utf8");
const footerHtml = (version, commit) => `<html><span class="page-footer-build">v${version} · commit <code>${commit}</code> <img hidden></span></html>`;

// The footer as src/shell.html renders it: the short id in <code> and the
// full 40-hex build source in the footer image's data-commit. Fixtures that
// must pass the release source check need both ids; "short" overrides the
// <code> id so a fixture can name one commit in the footer and stamp
// another.
const stampedFooterHtml = (version, commit, short = commit.slice(0, 7)) => `<html><span class="page-footer-build">v${version} · commit <code>${short}</code> <img class="page-footer-lifehash" id="page-footer-lifehash" data-commit="${commit}" width="20" height="20" src="data:image/gif;base64,R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7" alt="LifeHash of the build commit" hidden></span></html>`;

test("the parser reads the footer the template renders", () => {
  const shell = read("src/shell.html");
  assert.ok(shell.includes('<span class="page-footer-build">v{{VERSION}} · commit <code>{{COMMIT_SHORT}}</code>'), "src/shell.html still renders the footer this parser reads");
  const rendered = shell.replaceAll("{{VERSION}}", "1.1.0").replaceAll("{{COMMIT_SHORT}}", "0123abc");
  assert.deepEqual(releaseFooter(rendered), { version: "1.1.0", commit: "0123abc" });
});

test("the parser reads the committed build's footer", () => {
  const footer = releaseFooter(read("entropylab.html"));
  assert.ok(!footer.error, footer.error);
  assert.match(footer.version, /^\d+\.\d+\.\d+(-dev)?$/, "a release-shaped version");
  assert.match(footer.commit, /^[0-9a-f]{7,40}$/, "a short commit");
});

test("the parser fails closed", () => {
  const good = footerHtml("1.1.0", "0123abc");
  assert.ok(releaseFooter("<html></html>").error, "no footer");
  assert.deepEqual(releaseFooter(good + good), { version: "1.1.0", commit: "0123abc" }, "copies that agree are one footer");
  assert.ok(releaseFooter(good + footerHtml("1.1.0", "4567def")).error, "copies that disagree");
  assert.ok(releaseFooter('<span class="page-footer-build">v1.1.0 · commit 0123abc</span>').error, "a commit outside <code>");
  assert.ok(releaseFooter('<span class="page-footer-build">v1.1.0 · commit <code>xyz</code>').error, "a commit that is not hex");
  // A copy the parser cannot read is an error, not skipped (red-team sweep
  // 0eed735, release-footer #1).
  assert.ok(releaseFooter(good + '<span class="page-footer-build" data-copy>v1.1.0 · commit <code>4567def</code></span>').error, "a copy with another attribute");
  assert.ok(releaseFooter(good + footerHtml("1.1.0", "4567DEF")).error, "a copy with an uppercase commit");
  assert.ok(releaseFooter(good + '<SPAN CLASS="page-footer-build">v1.1.0 · commit <code>4567def</code></SPAN>').error, "a copy in uppercase markup");
  assert.ok(releaseFooter(good + '<x-span class="page-footer-build">v9.9.9 · commit <code>4567def</code></x-span>').error, "a copy in a hyphenated element");
  assert.ok(releaseFooter(good + '<span data-x=">" class="page-footer-build">v9.9.9 · commit <code>4567def</code></span>').error, "a copy behind a quoted >");
  assert.ok(releaseFooter(good + "<span class='note page-footer-build'>v9.9.9 · commit <code>4567def</code></span>").error, "a copy with another class");
  assert.ok(releaseFooter(good + '<span class="page-footer-buil&#100;">v9.9.9 · commit <code>4567def</code></span>').error, "a class spelled with a decimal character reference");
  assert.ok(releaseFooter(good + '<span class="page-footer-buil&#x64;">v9.9.9 · commit <code>4567def</code></span>').error, "a class spelled with a hex character reference");
  assert.deepEqual(releaseFooter(good + "<style>.page-footer-build code { color: red }</style><script>document.querySelector(\".page-footer-build\")</script>"), { version: "1.1.0", commit: "0123abc" }, "CSS and JS selectors are not copies");
  assert.deepEqual(releaseFooter(good), { version: "1.1.0", commit: "0123abc" });
  assert.deepEqual(releaseFooter(footerHtml("1.1.0-dev", "0123abc")), { version: "1.1.0-dev", commit: "0123abc" });
});

// Two full 40-hex ids that share the footer's 7-digit prefix: 28 bits of
// grinding is all that separates a chosen commit from the signed one.
const stampA = "0123abcdef0123abcdef0123abcdef0123abcdef";
const stampB = "0123abcfed0123abcdef0123abcdef0123abcdef";

test("the data-commit parser reads the stamp the template renders", () => {
  const shell = read("src/shell.html");
  assert.ok(shell.includes('data-commit="{{COMMIT}}"'), "src/shell.html still stamps the footer image with the full commit");
  const rendered = shell.replaceAll("{{VERSION}}", "1.1.0").replaceAll("{{COMMIT_SHORT}}", "0123abc").replaceAll("{{COMMIT}}", stampA);
  assert.deepEqual(releaseDataCommit(rendered), { commit: stampA });
});

test("the data-commit parser reads the committed build's stamps", () => {
  const html = read("entropylab.html");
  const stamp = releaseDataCommit(html);
  assert.ok(!stamp.error, stamp.error);
  assert.match(stamp.commit, /^[0-9a-f]{40}$/, "a full commit");
  assert.equal([...html.matchAll(/data-commit="[0-9a-f]{40}"/g)].length, 2, "both footer copies carry the stamp");
  const footer = releaseFooter(html);
  assert.ok(!footer.error, footer.error);
  assert.ok(stamp.commit.startsWith(footer.commit), "the stamp starts with the footer's short id");
});

test("the data-commit parser fails closed", () => {
  const good = stampedFooterHtml("1.1.0", stampA);
  assert.deepEqual(releaseDataCommit("<html></html>"), { error: "the page carries no data-commit stamp" });
  assert.deepEqual(releaseDataCommit(good + good), { commit: stampA }, "copies that agree are one stamp");
  assert.deepEqual(releaseDataCommit(good + stampedFooterHtml("1.1.0", stampB)), { error: "the page's data-commit stamps disagree" }, "copies that disagree");
  // A stamp the parser cannot read is an error, not skipped, exactly like
  // the unreadable footer copies above.
  for (const [label, bad] of [
    ["an uppercase id", `<img data-commit="${stampA.toUpperCase()}" hidden>`],
    ["a 41-digit id", `<img data-commit="${stampA}0" hidden>`],
    ["single quotes", `<img data-commit='${stampA}' hidden>`],
    ["a non-hex id", "<img data-commit=unknown hidden>"],
    ["an entity-spelled name", `<img data-commi&#116;="${stampA}" hidden>`],
  ]) {
    assert.deepEqual(releaseDataCommit(good + bad), { error: "the page carries a data-commit stamp this parser cannot read" }, label);
  }
  assert.deepEqual(releaseDataCommit(good), { commit: stampA });
});

test("the command line prints '<version> <commit>', which the workflows split on the space", () => {
  const out = execFileSync(process.execPath, [join(root, "scripts/release-footer.mjs"), join(root, "entropylab.html")], { encoding: "utf8" }).trim();
  const footer = releaseFooter(read("entropylab.html"));
  assert.equal(out, `${footer.version} ${footer.commit}`);
  assert.equal(out.split(" ").length, 2, "exactly one space, so the workflows can split it");
});

// The run: script of a named step, as the runner would execute it.
const stepScript = (workflowPath, stepName) => {
  const text = read(workflowPath);
  const start = text.indexOf(`      - name: ${stepName}\n`);
  assert.ok(start >= 0, `${workflowPath} has the step "${stepName}"`);
  const rest = text.slice(start + 1);
  const end = rest.search(/^      - /m);
  const step = end >= 0 ? rest.slice(0, end) : rest;
  const script = step.split(/\n +run: \|\n/)[1];
  assert.ok(script, `"${stepName}" runs a script`);
  return script.replace(/^ {10}/gm, "");
};

const git = (cwd, ...args) => execFileSync("git", ["-C", cwd, "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false", ...args], { encoding: "utf8" }).trim();
const shellTools = process.platform !== "win32" && ["bash", "git"].every((tool) => spawnSync(tool, ["--version"], { stdio: "ignore" }).status === 0);

const installFooterGate = (workspace) => {
  mkdirSync(join(workspace, "scripts"), { recursive: true });
  for (const name of ["release-footer.mjs", "build-commit.mjs", "release-source-check.mjs"]) {
    const source = join(root, "scripts", name);
    // On the pre-fix checkout the new script is absent and the old workflows
    // do not invoke it, so the regression still fails for stale ancestry,
    // rather than for a missing fixture file.
    if (existsSync(source)) copyFileSync(source, join(workspace, "scripts", name));
  }
};

const commitAll = (workspace, message) => {
  git(workspace, "add", "-A");
  git(workspace, "commit", "-qm", message);
  return git(workspace, "rev-parse", "HEAD");
};

const runFooterGate = (temp, workspace, workflow, html) => {
  const runnerTemp = mkdtempSync(join(temp, "runner-"));
  mkdirSync(join(runnerTemp, "release"), { recursive: true });
  writeFileSync(join(runnerTemp, "release/entropylab.html"), html);
  const githubEnv = join(runnerTemp, "github-env");
  writeFileSync(githubEnv, "");
  const tagCommit = git(workspace, "rev-parse", "v9.9.9^{commit}");
  const script = stepScript(workflow, "Check the footer names this release");
  const result = spawnSync("bash", ["-c", script], {
    cwd: runnerTemp,
    env: { ...process.env, RUNNER_TEMP: runnerTemp, GITHUB_WORKSPACE: workspace, TAG: "v9.9.9", TAG_COMMIT: tagCommit, GITHUB_ENV: githubEnv },
    encoding: "utf8",
  });
  return { status: result.status, log: `${result.stdout}${result.stderr}`, env: readFileSync(githubEnv, "utf8") };
};

const runSourceCheck = (temp, workspace, html, tagCommit = git(workspace, "rev-parse", "v9.9.9^{commit}")) => {
  const page = join(temp, "source-check.html");
  writeFileSync(page, html);
  const result = spawnSync(process.execPath, [join(workspace, "scripts/release-source-check.mjs"), page, tagCommit, "9.9.9"], {
    cwd: workspace,
    encoding: "utf8",
  });
  return { status: result.status, stdout: result.stdout.trim(), log: `${result.stdout}${result.stderr}` };
};

// Commits carry the tag's historical rules, while the working tree again
// carries the checkout's rules, just as in the release workflows.
const restoreCheckoutRules = (workspace) => {
  copyFileSync(join(root, "scripts/build-commit.mjs"), join(workspace, "scripts/build-commit.mjs"));
};

const withFooterRepo = (fn) => {
  const temp = mkdtempSync(join(tmpdir(), "release-source-"));
  try {
    const workspace = join(temp, "workspace");
    installFooterGate(workspace);
    git(temp, "init", "-q", workspace);
    mkdirSync(join(workspace, "src"), { recursive: true });
    writeFileSync(join(workspace, "src/input.txt"), "P source\n");
    const P = commitAll(workspace, "P changes src");
    fn({ temp, workspace, P });
  } finally {
    rmSync(temp, { recursive: true, force: true });
  }
};

test("both workflows' footer steps accept the release's own footer and refuse any other", { skip: !shellTools && "needs bash and git" }, () => {
  const temp = mkdtempSync(join(tmpdir(), "release-footer-"));
  try {
    // A workspace with the gate scripts, a tagged source/rebuild pair and a
    // commit off the tag.
    const workspace = join(temp, "workspace");
    installFooterGate(workspace);
    git(temp, "init", "-q", workspace);
    mkdirSync(join(workspace, "src"), { recursive: true });
    writeFileSync(join(workspace, "src/input.txt"), "release source\n");
    const sourceCommit = commitAll(workspace, "release");
    const tagged = git(workspace, "rev-parse", "--short=7", sourceCommit);
    writeFileSync(join(workspace, "entropylab.html"), stampedFooterHtml("9.9.9", sourceCommit));
    commitAll(workspace, "Rebuild site artifact");
    git(workspace, "tag", "v9.9.9");
    // pages-release.yml's resolve step hands the footer step the tag's commit
    // through GITHUB_ENV; release-assets.yml resolves it in the step itself.
    const tagCommit = git(workspace, "rev-parse", "v9.9.9^{commit}");
    git(workspace, "checkout", "-qb", "elsewhere");
    writeFileSync(join(workspace, "other.txt"), "not in the tag's history\n");
    git(workspace, "add", "-A");
    git(workspace, "commit", "-qm", "elsewhere");
    const elsewhere = git(workspace, "rev-parse", "--short=7", "HEAD");
    git(workspace, "checkout", "-q", "v9.9.9");

    for (const [path, step] of [
      [".github/workflows/pages-release.yml", "Check the footer names this release"],
      [".github/workflows/release-assets.yml", "Check the footer names this release"],
    ]) {
      const script = stepScript(path, step);
      const run = (name, html) => {
        const runnerTemp = join(temp, `${name}-${path.split("/").pop()}`);
        mkdirSync(join(runnerTemp, "release"), { recursive: true });
        writeFileSync(join(runnerTemp, "release/entropylab.html"), html);
        const githubEnv = join(runnerTemp, "github-env");
        writeFileSync(githubEnv, "");
        const result = spawnSync("bash", ["-c", script], { cwd: runnerTemp, env: { ...process.env, RUNNER_TEMP: runnerTemp, GITHUB_WORKSPACE: workspace, TAG: "v9.9.9", TAG_COMMIT: tagCommit, GITHUB_ENV: githubEnv }, encoding: "utf8" });
        return { status: result.status, log: `${result.stdout}${result.stderr}`, env: readFileSync(githubEnv, "utf8") };
      };
      const good = run("good", stampedFooterHtml("9.9.9", sourceCommit));
      assert.equal(good.status, 0, `${path}: ${good.log}`);
      if (path.endsWith("pages-release.yml")) {
        assert.match(good.env, new RegExp(`^FOOTER_COMMIT=${sourceCommit}$`, "m"), "the footer's exact source commit is handed to the build step");
      }
      const wrongVersion = run("version", stampedFooterHtml("9.9.8", sourceCommit));
      assert.notEqual(wrongVersion.status, 0, `${path}: another version must fail`);
      assert.match(wrongVersion.log, /title=Footer version::/);
      const offTag = run("history", stampedFooterHtml("9.9.9", sourceCommit, elsewhere));
      assert.notEqual(offTag.status, 0, `${path}: a seven-character prefix of a different commit must fail`);
      assert.match(offTag.log, /title=Footer commit::/);
      assert.match(offTag.log, new RegExp(`${elsewhere}.*${sourceCommit}`), "the refusal names the footer prefix and the expected full source");
      const tooShort = run("short", footerHtml("9.9.9", tagged.slice(0, 6)));
      assert.notEqual(tooShort.status, 0, `${path}: a footer commit shorter than seven characters must fail`);
      const noFooter = run("none", "<html></html>");
      assert.notEqual(noFooter.status, 0, `${path}: a page without a footer must fail`);
      assert.match(noFooter.log, /title=Footer::/);
    }
  } finally {
    rmSync(temp, { recursive: true, force: true });
  }
});

test("both workflows require the exact release build source, not an ancestor", { skip: !shellTools && "needs bash and git" }, () => {
  const gates = [
    ".github/workflows/pages-release.yml",
    ".github/workflows/release-assets.yml",
  ];

  // v1.0.0's shape: P and S both change src, but the tag on S carries and/or
  // publishes P's older page. P is an ancestor of S, so the old gates accept
  // it; the exact release source is independently known from the graph to be S.
  withFooterRepo(({ temp, workspace, P }) => {
    writeFileSync(join(workspace, "src/input.txt"), "S source\n");
    writeFileSync(join(workspace, "entropylab.html"), stampedFooterHtml("9.9.9", P));
    const S = commitAll(workspace, "S changes src; the tree still has P's page");
    git(workspace, "tag", "v9.9.9");
    assert.equal(git(workspace, "rev-parse", "v9.9.9^{commit}"), S, "fixture: the tag is on S");

    for (const workflow of gates) {
      const stale = runFooterGate(temp, workspace, workflow, stampedFooterHtml("9.9.9", P));
      assert.notEqual(stale.status, 0, `${workflow}: the older ancestor P must not authenticate the page at tag S`);
      assert.match(stale.log, /title=Footer commit::/);
    }

    // Even a correct uploaded asset must not excuse the stale page in the
    // tag's own tree: this is the tag-before-rebuild release failure.
    for (const workflow of gates) {
      const staleTree = runFooterGate(temp, workspace, workflow, stampedFooterHtml("9.9.9", S));
      assert.notEqual(staleTree.status, 0, `${workflow}: the tag tree's older page must fail even when the uploaded asset is current`);
      assert.match(staleTree.log, /tag after the "Rebuild site artifact" commit/);
    }
  });

  // v1.1.0's shape: S changes src, R rewrites only generated files, and G
  // adds only release documentation/signatures. The tag on G must accept a
  // page naming S; equality with the tag commit would wrongly reject it.
  withFooterRepo(({ temp, workspace }) => {
    writeFileSync(join(workspace, "src/input.txt"), "S source\n");
    const S = commitAll(workspace, "S changes src");
    writeFileSync(join(workspace, "entropylab.html"), stampedFooterHtml("9.9.9", S));
    mkdirSync(join(workspace, "src/js"), { recursive: true });
    writeFileSync(join(workspace, "src/js/psbt-wasm-b64.js"), "generated module\n");
    const R = commitAll(workspace, "Rebuild site artifact");
    writeFileSync(join(workspace, "SHA256SUMS.asc"), "release signatures\n");
    const G = commitAll(workspace, "Add docs and signatures");
    git(workspace, "tag", "v9.9.9");
    assert.notEqual(R, S, "fixture: the generated rebuild is a separate commit");
    assert.equal(git(workspace, "rev-parse", "v9.9.9^{commit}"), G, "fixture: the tag is on the signing commit");

    for (const workflow of gates) {
      const accepted = runFooterGate(temp, workspace, workflow, stampedFooterHtml("9.9.9", S));
      assert.equal(accepted.status, 0, `${workflow}: ${accepted.log}`);
      if (workflow.endsWith("pages-release.yml")) {
        assert.match(accepted.env, new RegExp(`^FOOTER_COMMIT=${S}$`, "m"), "the site still comes from the signed page's source commit");
      }
    }

    // A source commit created after the tag is not its build source, even
    // though it descends from the tag and is resolvable in the repository.
    writeFileSync(join(workspace, "src/input.txt"), "source after the tag\n");
    const after = commitAll(workspace, "source change after the tag");
    for (const workflow of gates) {
      const future = runFooterGate(temp, workspace, workflow, stampedFooterHtml("9.9.9", after));
      assert.notEqual(future.status, 0, `${workflow}: a footer naming a commit after the tag must fail`);
      assert.match(future.log, /title=Footer commit::/);
    }
  });

  // The source commit alone does not authenticate the tag-tree page: its
  // version must also be exactly the release tag's version.
  withFooterRepo(({ temp, workspace }) => {
    writeFileSync(join(workspace, "src/input.txt"), "S source\n");
    const S = commitAll(workspace, "S changes src");
    writeFileSync(join(workspace, "entropylab.html"), stampedFooterHtml("9.9.9-dev", S));
    commitAll(workspace, "Rebuild site artifact");
    git(workspace, "tag", "v9.9.9");

    for (const workflow of gates) {
      const wrongTreeVersion = runFooterGate(temp, workspace, workflow, stampedFooterHtml("9.9.9", S));
      assert.notEqual(wrongTreeVersion.status, 0, `${workflow}: the tag tree's -dev version must fail the v9.9.9 release`);
      assert.match(wrongTreeVersion.log, /Release version mismatch/);
      assert.match(wrongTreeVersion.log, /9\.9\.9-dev.*9\.9\.9/);
    }
  });
});

test("the source check refuses a data-commit that only shares the footer's prefix", { skip: !shellTools && "needs bash and git" }, () => {
  // The tag's build source is S, independently known from the fixture
  // graph. The page's footer prefixes S, but its full stamp names another
  // commit with the same first seven digits: 28 bits a chosen commit can
  // always grind. The prefix-only check accepts this page.
  withFooterRepo(({ temp, workspace }) => {
    writeFileSync(join(workspace, "src/input.txt"), "S source\n");
    const S = commitAll(workspace, "S changes src");
    writeFileSync(join(workspace, "entropylab.html"), stampedFooterHtml("9.9.9", S));
    commitAll(workspace, "Rebuild site artifact");
    git(workspace, "tag", "v9.9.9");

    const forged = `${S.slice(0, 7)}${S[7] === "0" ? "1" : "0"}${S.slice(8)}`;
    const checked = runSourceCheck(temp, workspace, stampedFooterHtml("9.9.9", forged, S.slice(0, 7)));
    assert.equal(checked.status, 1, checked.log);
    assert.match(checked.log, /does not equal the expected build source/);
    assert.ok(checked.log.includes(forged), `the refusal names the page's stamp: ${checked.log}`);
    assert.ok(checked.log.includes(S), `the refusal names the expected source: ${checked.log}`);
  });
});

test("the source check refuses a missing or disagreeing data-commit stamp and accepts the right page", { skip: !shellTools && "needs bash and git" }, () => {
  withFooterRepo(({ temp, workspace }) => {
    writeFileSync(join(workspace, "src/input.txt"), "S source\n");
    const S = commitAll(workspace, "S changes src");
    writeFileSync(join(workspace, "entropylab.html"), stampedFooterHtml("9.9.9", S));
    commitAll(workspace, "Rebuild site artifact");
    git(workspace, "tag", "v9.9.9");

    const missing = runSourceCheck(temp, workspace, footerHtml("9.9.9", S.slice(0, 7)));
    assert.equal(missing.status, 1, missing.log);
    assert.match(missing.log, /the page carries no data-commit stamp/);

    const forged = `${S.slice(0, 7)}${S[7] === "0" ? "1" : "0"}${S.slice(8)}`;
    const disagreeing = runSourceCheck(temp, workspace, stampedFooterHtml("9.9.9", S) + stampedFooterHtml("9.9.9", forged, S.slice(0, 7)));
    assert.equal(disagreeing.status, 1, disagreeing.log);
    assert.match(disagreeing.log, /the page's data-commit stamps disagree/);

    const good = runSourceCheck(temp, workspace, stampedFooterHtml("9.9.9", S));
    assert.equal(good.status, 0, good.log);
    assert.equal(good.stdout, S, "the check prints the expected full commit");
  });
});

test("both workflows refuse a data-commit that only shares the footer's prefix", { skip: !shellTools && "needs bash and git" }, () => {
  withFooterRepo(({ temp, workspace }) => {
    writeFileSync(join(workspace, "src/input.txt"), "S source\n");
    const S = commitAll(workspace, "S changes src");
    writeFileSync(join(workspace, "entropylab.html"), stampedFooterHtml("9.9.9", S));
    commitAll(workspace, "Rebuild site artifact");
    git(workspace, "tag", "v9.9.9");

    const forged = `${S.slice(0, 7)}${S[7] === "0" ? "1" : "0"}${S.slice(8)}`;
    const page = stampedFooterHtml("9.9.9", forged, S.slice(0, 7));
    for (const workflow of [
      ".github/workflows/pages-release.yml",
      ".github/workflows/release-assets.yml",
    ]) {
      const refused = runFooterGate(temp, workspace, workflow, page);
      assert.notEqual(refused.status, 0, `${workflow}: a stamp that only shares the footer's prefix must fail`);
      assert.match(refused.log, /title=Footer commit::/, workflow);
      assert.match(refused.log, /does not equal the expected build source/, workflow);
    }
  });
});

test("the static tag-rule parser accepts the repository's real build-commit module", () => {
  const rules = parseBuildCommitLists(read("scripts/build-commit.mjs"));
  assert.deepEqual(rules.buildInputs, BUILD_INPUTS, "the parsed BUILD_INPUTS list matches the module's export");
  assert.deepEqual(rules.generatedWasm, GENERATED_WASM, "the parsed GENERATED_WASM list matches the module's export");
});

test("the static tag-rule parser accepts the v1.0.0 and v1.1.0 shapes", { skip: !shellTools && "needs bash and git" }, () => {
  const v100 = `export const BUILD_INPUTS = [
  // The page and its sources.
  "src",
  "scripts/build-commit.mjs",
];
`;
  const v110 = `export const BUILD_INPUTS = [
  "src", // The page and its sources.
  "scripts/build-commit.mjs",
];

export const GENERATED_WASM = [
  // Derived modules do not move the source stamp.
  "src/js/psbt-wasm-b64.js",
];
`;
  for (const [shape, rules, generated] of [
    ["v1.0.0", v100, null],
    ["v1.1.0", v110, "src/js/psbt-wasm-b64.js"],
  ]) {
    withFooterRepo(({ temp, workspace }) => {
      writeFileSync(join(workspace, "scripts/build-commit.mjs"), rules);
      writeFileSync(join(workspace, "src/input.txt"), `${shape} source\n`);
      const S = commitAll(workspace, `${shape} source and rules`);
      writeFileSync(join(workspace, "entropylab.html"), footerHtml("9.9.9", S));
      if (generated) {
        mkdirSync(join(workspace, "src/js"), { recursive: true });
        writeFileSync(join(workspace, generated), "generated module\n");
      }
      commitAll(workspace, "Rebuild site artifact");
      git(workspace, "tag", "v9.9.9");
      restoreCheckoutRules(workspace);

      // S is independently known from the fixture graph: the rebuild after it
      // changes only the page and, for v1.1.0, the excluded generated module.
      const checked = runSourceCheck(temp, workspace, stampedFooterHtml("9.9.9", S));
      assert.equal(checked.status, 0, `${shape}: ${checked.log}`);
      assert.equal(checked.stdout, S, `${shape}: both rule sets agree on S`);
    });
  }
});

test("the static tag-rule parser accepts the real allowlisted uses", { skip: !shellTools && "needs bash and git" }, () => {
  withFooterRepo(({ temp, workspace }) => {
    writeFileSync(join(workspace, "scripts/build-commit.mjs"), `export const BUILD_INPUTS = [
  "src",
  "scripts/build-commit.mjs",
];

export const GENERATED_WASM = [
  "src/js/psbt-wasm-b64.js",
];

const status = (git) => git("status", "--porcelain", "--", ...BUILD_INPUTS)
  .some((line) => line && !GENERATED_WASM.some((path) => line.endsWith(path)));
const log = (git) => git("log", "--", ...BUILD_INPUTS, ...GENERATED_WASM.map((path) => path));
`);
    writeFileSync(join(workspace, "src/input.txt"), "allowlisted uses\n");
    const S = commitAll(workspace, "allowlisted uses");
    git(workspace, "tag", "v9.9.9");
    restoreCheckoutRules(workspace);

    // The fixture graph independently makes S the last build-input commit.
    const checked = runSourceCheck(temp, workspace, stampedFooterHtml("9.9.9", S));
    assert.equal(checked.status, 0, checked.log);
    assert.equal(checked.stdout, S);
  });
});

test("the static tag-rule parser accepts a whole-line comment in the real tag module", { skip: !shellTools && "needs bash and git" }, () => {
  withFooterRepo(({ temp, workspace }) => {
    writeFileSync(
      join(workspace, "scripts/build-commit.mjs"),
      `// BUILD_INPUTS lists the release sources.\n${read("scripts/build-commit.mjs")}`,
    );
    writeFileSync(join(workspace, "src/input.txt"), "whole-line comment source\n");
    const S = commitAll(workspace, "whole-line comment");
    git(workspace, "tag", "v9.9.9");
    restoreCheckoutRules(workspace);

    // The fixture graph independently makes S the last build-input commit.
    const checked = runSourceCheck(temp, workspace, stampedFooterHtml("9.9.9", S));
    assert.equal(checked.status, 0, checked.log);
    assert.equal(checked.stdout, S);
  });
});

test("the static tag-rule parser refuses list uses outside its allowlist", { skip: !shellTools && "needs bash and git" }, () => {
  const uses = [
    ["a later push", 'BUILD_INPUTS.push("tag-only.txt");'],
    ["an alias", 'const extra = BUILD_INPUTS; extra.push("x");'],
    ["a generated-list write", "GENERATED_WASM.length = 0;"],
    ["a trailing comment", "const x = 1; // BUILD_INPUTS note"],
  ];
  for (const [label, use] of uses) {
    withFooterRepo(({ temp, workspace }) => {
      writeFileSync(join(workspace, "scripts/build-commit.mjs"), `export const BUILD_INPUTS = [
  "src",
  "scripts/build-commit.mjs",
];

export const GENERATED_WASM = [
  "src/js/psbt-wasm-b64.js",
];

${use}
`);
      writeFileSync(join(workspace, "src/input.txt"), `${label} source\n`);
      const S = commitAll(workspace, label);
      git(workspace, "tag", "v9.9.9");
      restoreCheckoutRules(workspace);

      // The old parser reads the same lists and accepts S's footer, ignoring
      // the mutation; this must instead be a configuration failure.
      const checked = runSourceCheck(temp, workspace, footerHtml("9.9.9", S));
      assert.equal(checked.status, 2, `${label}: ${checked.log}`);
      assert.match(
        checked.log,
        /the tag's scripts\/build-commit\.mjs uses BUILD_INPUTS\/GENERATED_WASM in a way this check cannot verify; re-check this release by hand/,
        label,
      );
    });
  }
});

test("the static tag-rule parser refuses malformed or missing rules", { skip: !shellTools && "needs bash and git" }, () => {
  const malformed = [
    ["a spread", "export const BUILD_INPUTS = [\n  \"src\",\n  ...OTHER,\n];\n"],
    ["an identifier entry", "export const BUILD_INPUTS = [\n  \"src\",\n  OTHER,\n];\n"],
    ["a template string", "export const BUILD_INPUTS = [\n  `src`,\n];\n"],
    ["an empty BUILD_INPUTS", "export const BUILD_INPUTS = [];\n"],
    ["a missing BUILD_INPUTS", "export const GENERATED_WASM = [\n  \"src/js/psbt-wasm-b64.js\",\n];\n"],
    ["a missing tag module", null],
  ];
  for (const [label, rules] of malformed) {
    withFooterRepo(({ temp, workspace }) => {
      if (rules === null) {
        rmSync(join(workspace, "scripts/build-commit.mjs"));
      } else {
        writeFileSync(join(workspace, "scripts/build-commit.mjs"), rules);
      }
      const S = commitAll(workspace, label);
      git(workspace, "tag", "v9.9.9");
      restoreCheckoutRules(workspace);

      // The old check ignores the tag's module and accepts this footer, so
      // each case fails before the fix for the claimed reason.
      const checked = runSourceCheck(temp, workspace, footerHtml("9.9.9", S));
      assert.equal(checked.status, 2, `${label}: ${checked.log}`);
      assert.match(checked.log, /build-commit\.mjs|BUILD_INPUTS/, label);
    });
  }
});

test("the static tag-rule parser refuses a block-commented decoy declaration", { skip: !shellTools && "needs bash and git" }, () => {
  withFooterRepo(({ temp, workspace }) => {
    writeFileSync(join(workspace, "scripts/build-commit.mjs"), `/*
export const BUILD_INPUTS = ["src", "scripts/build-commit.mjs"];
*/
export const BUILD_INPUTS=["src","scripts/build-commit.mjs","tag-only.txt"];
`);
    writeFileSync(join(workspace, "tag-only.txt"), "tag-only input\n");
    writeFileSync(join(workspace, "src/input.txt"), "decoy declaration source\n");
    const S = commitAll(workspace, "block-commented decoy declaration");
    git(workspace, "tag", "v9.9.9");
    restoreCheckoutRules(workspace);

    // The column-zero decoy is parsed as the declaration, so the real compact
    // declaration is a non-allowed use of BUILD_INPUTS.
    const checked = runSourceCheck(temp, workspace, footerHtml("9.9.9", S));
    assert.equal(checked.status, 2, checked.log);
    assert.match(checked.log, /uses BUILD_INPUTS\/GENERATED_WASM in a way this check cannot verify/);
  });
});

test("a tag module's top-level side effect is never executed", { skip: !shellTools && "needs bash and git" }, () => {
  withFooterRepo(({ temp, workspace }) => {
    const marker = join(temp, "tag-module-executed");
    writeFileSync(join(workspace, "scripts/build-commit.mjs"), `import { writeFileSync } from "node:fs";
writeFileSync(${JSON.stringify(marker)}, "tag code ran");
export const BUILD_INPUTS = [
  "src",
  "scripts/build-commit.mjs",
];
`);
    const S = commitAll(workspace, "tag module with a side effect");
    git(workspace, "tag", "v9.9.9");
    restoreCheckoutRules(workspace);

    const checked = runSourceCheck(temp, workspace, stampedFooterHtml("9.9.9", S));
    assert.equal(checked.status, 0, checked.log);
    assert.equal(existsSync(marker), false, "reading the tag's lists must not run its module");
  });
});

test("different tag and checkout rules refuse a footer naming either commit", { skip: !shellTools && "needs bash and git" }, () => {
  withFooterRepo(({ temp, workspace }) => {
    writeFileSync(join(workspace, "scripts/build-commit.mjs"), `export const BUILD_INPUTS = [
  "tag-only.txt",
];
`);
    writeFileSync(join(workspace, "tag-only.txt"), "tag rule input\n");
    const tagRulesCommit = commitAll(workspace, "tag-only input and rules");
    writeFileSync(join(workspace, "src/input.txt"), "current rules input\n");
    const currentRulesCommit = commitAll(workspace, "input only the checkout's rules track");
    git(workspace, "tag", "v9.9.9");
    restoreCheckoutRules(workspace);

    // The fixture graph independently gives tag-only.txt's last change as
    // tagRulesCommit and src's last change as currentRulesCommit.
    for (const footerCommit of [tagRulesCommit, currentRulesCommit]) {
      const checked = runSourceCheck(temp, workspace, footerHtml("9.9.9", footerCommit));
      assert.equal(checked.status, 1, `${footerCommit}: ${checked.log}`);
      assert.match(checked.log, /the build-input rules changed since this tag/);
      assert.ok(
        checked.log.includes(`tag rules: ${tagRulesCommit}, current rules: ${currentRulesCommit}`),
        `the refusal names both commits: ${checked.log}`,
      );
      assert.match(checked.log, /re-check this release by hand/);
    }
  });
});

test("both workflows print non-shallow configuration stderr without the history hint", { skip: !shellTools && "needs bash and git" }, () => {
  withFooterRepo(({ temp, workspace }) => {
    writeFileSync(join(workspace, "scripts/build-commit.mjs"), `export const BUILD_INPUTS = [
  "src",
  OTHER,
];
`);
    const S = commitAll(workspace, "malformed tag rules");
    git(workspace, "tag", "v9.9.9");
    restoreCheckoutRules(workspace);

    for (const workflow of [
      ".github/workflows/pages-release.yml",
      ".github/workflows/release-assets.yml",
    ]) {
      const refused = runFooterGate(temp, workspace, workflow, footerHtml("9.9.9", S));
      assert.notEqual(refused.status, 0, `${workflow}: malformed tag rules must fail closed`);
      assert.match(
        refused.log,
        /::error title=Footer history::release-source-check could not verify this release \(configuration\): The tag's scripts\/build-commit\.mjs has an invalid BUILD_INPUTS array:/,
        workflow,
      );
      assert.doesNotMatch(refused.log, /fetch-depth: 0/, `${workflow}: a non-shallow configuration failure must not suggest checkout history`);
      assert.doesNotMatch(refused.log, /title=Footer commit::/, workflow);
    }
  });
});

test("both workflows distinguish a shallow clone from a footer mismatch", { skip: !shellTools && "needs bash and git" }, () => {
  withFooterRepo(({ temp, workspace }) => {
    writeFileSync(join(workspace, "src/input.txt"), "S source\n");
    const S = commitAll(workspace, "S changes src");
    writeFileSync(join(workspace, "entropylab.html"), footerHtml("9.9.9", S));
    commitAll(workspace, "Rebuild site artifact");
    git(workspace, "tag", "v9.9.9");

    const shallow = join(temp, "shallow");
    git(temp, "clone", "-q", "--depth", "1", "--branch", "v9.9.9", pathToFileURL(workspace).href, shallow);
    assert.equal(git(shallow, "rev-parse", "--is-shallow-repository"), "true", "fixture: the clone is shallow");

    for (const workflow of [
      ".github/workflows/pages-release.yml",
      ".github/workflows/release-assets.yml",
    ]) {
      const refused = runFooterGate(temp, shallow, workflow, footerHtml("9.9.9", S));
      assert.notEqual(refused.status, 0, `${workflow}: a shallow clone cannot establish the exact source`);
      assert.match(
        refused.log,
        /::error title=Footer history::release-source-check could not verify this release \(configuration\): Cannot resolve the build commit in a shallow clone/,
        workflow,
      );
      assert.match(refused.log, /needs the full history: actions\/checkout fetch-depth: 0/, workflow);
      assert.doesNotMatch(refused.log, /title=Footer commit::/, "the configuration failure is not reported as a footer mismatch");
    }
  });
});
