// Issue #1406: production (entropylab.online) must show only the latest
// published, non-prerelease signed release, and a merge to rock must never
// change it. A separate -dev preview site is built from rock. These are
// text-level guards in the style of workflow-ots-supply-chain.test.mjs: they
// cannot parse YAML, but they fail the moment any of these lines move.
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { BUILD_INPUTS } from "../scripts/build-commit.mjs";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (path) => readFileSync(join(root, path), "utf8");

const workflows = readdirSync(join(root, ".github/workflows"))
  .filter((name) => /\.ya?ml$/.test(name))
  .map((name) => ({ name, text: read(`.github/workflows/${name}`) }));

const jobBlock = (workflow, name) =>
  workflow.match(new RegExp(`^  ${name}:\\n[\\s\\S]*?(?=^  [a-z0-9_-]+:\\n|(?![\\s\\S]))`, "m"))?.[0] ?? "";
const steps = (job) => job.split(/^ {6}- /m).slice(1);
// A step line that names exec or trap, or redirects, closes or merges a stream.
const STREAM_LINE = /\b(exec|trap)\b|[0-9][<>]|[<>]&|&>|\|&/;

const pagesRelease = read(".github/workflows/pages-release.yml");
const cicd = read(".github/workflows/ci-cd.yml");
const releaseAssets = read(".github/workflows/release-assets.yml");

test("only pages-release.yml deploys GitHub Pages", () => {
  for (const { name, text } of workflows) {
    if (name === "pages-release.yml") continue;
    assert.doesNotMatch(text, /actions\/deploy-pages@/, `${name} must not deploy GitHub Pages`);
    assert.doesNotMatch(text, /^\s*name: github-pages\s*$/m, `${name} must not hold the github-pages environment`);
    assert.doesNotMatch(text, /^\s*environment: github-pages\s*$/m, `${name} must not hold the github-pages environment`);
  }
});

// A `release` trigger runs the workflow file from the release's tag, so
// whoever can create a tag would choose the deploy logic. workflow_run and
// workflow_dispatch from rock run the default branch's reviewed copy, and the
// github-pages environment admits only rock.
test("pages-release.yml runs only the default branch's copy of itself", () => {
  const on = pagesRelease.match(/^on:\n([\s\S]*?)^\S/m)?.[1] ?? "";
  assert.match(on, /^ {2}workflow_run:\n {4}workflows: \[Release assets\]\n {4}types: \[completed\]$/m, "it follows a finished Release assets run");
  assert.match(on, /^ {2}workflow_dispatch:$/m, "a maintainer can run it from rock");
  assert.doesNotMatch(on, /^ {2}(release|push|pull_request|pull_request_target|schedule):/m, "no trigger runs a tag's or a branch's copy of the deploy");
  assert.doesNotMatch(pagesRelease, /github\.event\.release\b|release\.tag_name/, "nothing reads release-event context");
  assert.ok(
    pagesRelease.includes("github.event_name == 'workflow_dispatch' || (github.event.workflow_run.event == 'release' && github.event.workflow_run.conclusion == 'success')"),
    "a workflow_run deploys only after a passing Release assets run for a published release",
  );
  for (const job of ["verify", "ots"]) {
    assert.match(jobBlock(pagesRelease, job), /ref: \$\{\{ github\.event\.repository\.default_branch \}\}/, `${job} checks out the default branch, never the tag`);
  }
});

test("pages-release.yml deploys only the latest published, non-prerelease vMAJOR.MINOR.PATCH release", () => {
  const resolve = steps(jobBlock(pagesRelease, "verify")).find((step) => step.startsWith("name: Resolve the release"));
  assert.ok(resolve, "the release is resolved first");
  assert.ok(resolve.includes("grep -Eqx 'v[0-9]+\\.[0-9]+\\.[0-9]+'"), "a -dev or otherwise suffixed tag is refused");
  assert.ok(resolve.includes('--jq \'"\\(.draft) \\(.prerelease)"\''), "the release's draft and prerelease flags are read from the API");
  assert.ok(resolve.includes('[ "$STATE" != "false false" ]'), "a draft or prerelease is refused");
  assert.ok(resolve.includes('releases/latest" --jq .tag_name'), "the latest release is read");
  assert.ok(resolve.includes('[ "$LATEST" != "$TAG" ]'), "production never moves back to an older release");
  assert.ok(resolve.includes('tags?per_page=100" --paginate'), "every page of version tags is read");
  assert.ok(resolve.includes("--jq '.[].name'"), "the version tag names are read");
  assert.ok(!resolve.includes("releases?per_page"), "the list of releases is not used");
  assert.ok(resolve.includes("sort -t . -k 1.2,1n -k 2,2n -k 3,3n | tail -n 1"), "the highest version tag is selected");
  assert.ok(!resolve.includes("sort -V"), "the step avoids the GNU-only version sort");
  assert.ok(resolve.includes('[ "$NEWEST" != "$TAG" ]'), "the latest marker cannot roll production back to an older release");
  assert.ok(resolve.includes('[ "$TAG_COMMIT" != "$RUN_SHA" ]'), "the tag must still be the commit Release assets checked");
  assert.doesNotMatch(resolve.split("run: |")[1] ?? "", /\$\{\{/, "the script interpolates no expression: the tag reaches it only through env");
});

test("both release checks carry the same newest-version check", () => {
  const newestCheck = (job, name) => {
    const step = steps(jobBlock(pagesRelease, job)).find((entry) => entry.startsWith(`name: ${name}`));
    const lines = (step ?? "").split("\n");
    const start = lines.findIndex((line) => line.trim() === '# "Latest" is a marker that an account able to edit releases can point at');
    const end = lines.findIndex((line, index) => index > start && line === "          fi");
    return start >= 0 && end > start ? lines.slice(start, end + 1).join("\n") : "";
  };
  const verify = newestCheck("verify", "Resolve the release");
  const deploy = newestCheck("deploy", "Check the release again");
  assert.ok(verify, "the resolve step carries the newest-version check");
  assert.ok(deploy, "the deploy recheck carries the newest-version check");
  assert.equal(verify.split("\n").length, 9, "the check is the nine-line newest-version block");
  assert.equal(deploy, verify, "both steps run exactly the same check");
});

test("production serves only the signed HTML and files from the commit it names", () => {
  const build = steps(jobBlock(pagesRelease, "verify")).find((step) => step.startsWith("name: Build the site"));
  assert.ok(build, "the site is assembled in one step");
  assert.ok(build.includes('git -C "$GITHUB_WORKSPACE" archive "$FOOTER_COMMIT" robots.txt sitemap.xml llms.txt manifest.webmanifest assets src/service-worker.js'), "the other files come from the footer's commit");
  assert.ok(build.includes('"$STATIC/src/service-worker.js"'), "the worker source comes from the same commit");
  assert.doesNotMatch(build, /^ *cp (robots\.txt|-r assets)/m, "nothing is copied from the checkout's working tree");
  const footer = steps(jobBlock(pagesRelease, "verify")).find((step) => step.startsWith("name: Check the footer names this release"));
  assert.ok(footer.includes('node "$GITHUB_WORKSPACE/scripts/release-footer.mjs" entropylab.html'), "the footer is read by the default branch's parser");
  assert.ok(footer.includes('echo "FOOTER_COMMIT=$FOOTER_COMMIT" >> "$GITHUB_ENV"'), "the footer's commit is handed to the build");
});

test("both footer checks keep stderr out of the exact source commit", () => {
  const capture = 'EXPECTED_COMMIT=$(node "$GITHUB_WORKSPACE/scripts/release-source-check.mjs" entropylab.html "$TAG_COMMIT" "${TAG#v}" 2>"$CHECK_ERR")';
  for (const [name, workflow, job] of [
    ["pages-release.yml", pagesRelease, "verify"],
    ["release-assets.yml", releaseAssets, "check"],
  ]) {
    const footer = steps(jobBlock(workflow, job)).find((step) => step.startsWith("name: Check the footer names this release"));
    assert.ok(footer, `${name} has the footer source check`);
    assert.ok(footer.includes("CHECK_ERR=$(mktemp)"), `${name} captures checker stderr in a file`);
    assert.ok(footer.includes(capture), `${name} redirects stderr to that file, not into EXPECTED_COMMIT`);
    assert.doesNotMatch(footer, /EXPECTED_COMMIT=\$\([^\n]*2>&1\)/, `${name} does not merge stderr into the commit value`);
    const success = footer.slice(footer.indexOf(capture));
    assert.match(
      success,
      /if ! \[\[ "\$EXPECTED_COMMIT" =~ \^\[0-9a-f\]\{40\}\$ \]\]; then\n\s+echo "::error [^\n]+"\n\s+exit 1/,
      `${name} refuses a successful check whose output is not exactly 40 lowercase hex characters`,
    );
    assert.ok(footer.includes('(configuration): $(cat "$CHECK_ERR")'), `${name} reports configuration failure stderr`);
    assert.ok(footer.includes('if printf \'%s\' "$(cat "$CHECK_ERR")" | grep -q shallow; then'), `${name} matches shallow-clone diagnostics in stderr`);
    assert.ok(footer.includes('printf \'%s\\n\' "$(cat "$CHECK_ERR")" >&2'), `${name} prints mismatch diagnostics from stderr`);
  }
});

test("the tag tree's page is the signed page, and differing site files are refused and listed", () => {
  const footer = steps(jobBlock(pagesRelease, "verify")).find((step) => step.startsWith("name: Check the footer names this release"));
  assert.ok(footer, "the footer step exists");
  const cmp = 'cmp -s "$TAG_HTML" entropylab.html';
  assert.ok(footer.includes(`if ! ${cmp}; then`), "the tag tree's page must be byte-identical to the signed release page");
  assert.ok(footer.includes("::error title=Footer commit::the tag tree's entropylab.html is not the signed release page"), "a different page in the tag's tree is refused");
  const diff = 'git -C "$GITHUB_WORKSPACE" diff --quiet "$FOOTER_COMMIT" "$TAG_COMMIT" -- robots.txt sitemap.xml llms.txt manifest.webmanifest assets src/service-worker.js';
  assert.ok(footer.includes(`if ${diff}; then`), "the site files at the build source are compared with the tagged tree, under if so set -e cannot swallow the exit code");
  assert.match(
    footer,
    /diff --quiet "\$FOOTER_COMMIT" "\$TAG_COMMIT" -- robots\.txt sitemap\.xml llms\.txt manifest\.webmanifest assets src\/service-worker\.js; then\n *:\n *else\n *STATUS=\$\?\n *if \[ "\$STATUS" -eq 1 \]; then/,
    "the comparison's exit code is read on a line of its own in the failure branch, right before the -eq 1 test",
  );
  assert.ok(footer.includes('if [ "$STATUS" -eq 1 ]; then'), "exit 1 means the files differ");
  assert.ok(footer.includes("::error title=Site files::the site files at the build source $FOOTER_COMMIT differ from the tagged tree"), "a difference is refused and the error names the differing trees");
  assert.ok(!footer.includes("::warning title=Site files"), "the step has no site-file warning");
  assert.ok(footer.includes('echo "  site file list: A = published, not in the tagged tree; D = in the tagged tree, not published; M = published with other content"'), "the list is introduced by a legend that reads from the tagged tree to the published files");
  const list = `if ! git -C "$GITHUB_WORKSPACE" diff --name-status "$TAG_COMMIT" "$FOOTER_COMMIT" -- robots.txt sitemap.xml llms.txt manifest.webmanifest assets src/service-worker.js | LC_ALL=C tr -c 'A-Za-z0-9._/\\t\\n -' '?' | sed 's/^/  site file: /'; then`;
  assert.ok(footer.includes(list), "the differing paths are listed from the tagged tree to the build source, every unsafe byte of a name prints as ?, and every line is prefixed so a file name can never start a line at column one");
  assert.match(
    footer,
    /echo "::error title=Site files::the differing site files could not be listed"\n +exit 1\n/,
    "a listing that fails stops the job and says so",
  );
  assert.match(
    footer,
    /echo "::error title=Site files::the differing site files could not be listed"\n {16}exit 1\n {14}fi\n {14}exit 1\n {12}else\n {14}echo "::error title=Site files::git could not compare/,
    "a difference exits 1 after the complete listing, at the difference branch's own level",
  );
  assert.ok(footer.includes("::error title=Site files::git could not compare the site files at the build source with the tagged tree (exit $STATUS)"), "any other exit code means git could not answer and is refused as such");
  const script = footer.split("run: |")[1] ?? "";
  assert.ok(script.indexOf(cmp) > script.indexOf('release-source-check.mjs" "$TAG_HTML"'), "the byte comparison runs after the tag tree's page check");
  assert.ok(script.indexOf(diff) > script.indexOf("FOOTER_COMMIT=$EXPECTED_COMMIT"), "the site-file comparison runs after the footer commit is known");
  assert.ok(script.indexOf(diff) < script.indexOf('echo "FOOTER_COMMIT=$FOOTER_COMMIT" >> "$GITHUB_ENV"'), "the site-file comparison runs before the footer commit is handed to the build");
  assert.ok(script.indexOf("site file list: A = published") > script.indexOf("::error title=Site files::the site files at the build source"), "the legend follows the difference error");
  assert.ok(script.indexOf("site file list: A = published") < script.indexOf("diff --name-status"), "the legend precedes the list");
});

test("the stream pin flags every way a step line can touch a stream", () => {
  for (const line of [
    "exec 3>&1 2>&3",
    "builtin trap - EXIT",
    "trap '' EXIT",
    "exec 2<&-",
    "exec >/dev/null",
    'git archive "$FOOTER_COMMIT" |& tee "$RUNNER_TEMP/archive.log"',
    "git status 2>/dev/null",
    "git status 2> /dev/null",
    "git status 2>>log",
    "git status 2>&1",
    "git status >&2",
    "git status &>/dev/null",
    "git status &>>log",
    "{ git status; } 2>/dev/null",
  ]) assert.ok(STREAM_LINE.test(line), `flagged: ${line}`);
  for (const line of [
    'git archive "$FOOTER_COMMIT" | tar -x -C "$STATIC"',
    'if [ "$SITE_TREE_COUNT" != "$SITE_FILE_COUNT" ]; then',
    'cmp -s "$A" "$B" || exit 1',
    `SITE_TREE_COUNT=$(LC_ALL=C tr -cd '\\0' < "$SITE_TREE" | wc -c)`,
    'git ls-tree -r -z "$FOOTER_COMMIT" > "$SITE_TREE"',
    'echo "::error title=Site files::the site file counts differ"',
    "# tool messages stay on the error stream",
    'cp "$STATIC/robots.txt" "$SITE/" && echo done',
  ]) assert.ok(!STREAM_LINE.test(line), `not flagged: ${line}`);
});

test("the site build checks file types, counts and printable names", () => {
  const build = steps(jobBlock(pagesRelease, "verify")).find((step) => step.startsWith("name: Build the site"));
  assert.ok(build, "the site is assembled in one step");
  const buildLines = build.split("\n");
  const setIndex = buildLines.findIndex((line) => line.trim() === "set -euo pipefail");
  const execLine = `exec 2> >(LC_ALL=C tr -c 'A-Za-z0-9._/\\n -' '?' | sed 's/^/  tool message: /' >&2)`;
  const execIndex = buildLines.findIndex((line) => line.trim() === execLine);
  const archiveIndex = buildLines.findIndex((line) => line.includes('archive "$FOOTER_COMMIT"'));
  assert.ok(setIndex >= 0 && execIndex > setIndex, "the tool message redirect follows the shell settings");
  assert.ok(
    buildLines.slice(setIndex + 1, execIndex).every((line) => line.trim() === "" || line.trim().startsWith("#")),
    "only comments stand between the shell settings and the tool message redirect",
  );
  assert.ok(archiveIndex >= 0 && execIndex < archiveIndex, "the redirect is installed before the archive runs");
  assert.equal(buildLines[execIndex + 1].trim(), "TOOL_MESSAGES=$!", "the filter process is saved");
  assert.equal(
    buildLines[execIndex + 2].trim(),
    'trap \'exec 2>&-; wait "$TOOL_MESSAGES" || true\' EXIT',
    "the step waits for the filter before it ends",
  );
  assert.equal(
    buildLines.filter((line) => line.trim().startsWith("exec 2>")).length,
    1,
    "the error stream is redirected once",
  );
  assert.equal(
    buildLines.filter((line) => line.trim().startsWith("trap ")).length,
    1,
    "the step has one exit trap",
  );
  assert.ok(
    buildLines.every((line) => !line.includes("2>&1")),
    "nothing merges the error stream back into the output",
  );
  const streamLines = buildLines
    .filter((line) => STREAM_LINE.test(line))
    .map((line) => line.trim());
  assert.equal(streamLines.length, 3, `only the redirect, the trap and the checker's capture touch a stream: ${JSON.stringify(streamLines)}`);
  assert.equal(streamLines[0], execLine, "the first is the tool message redirect");
  assert.equal(streamLines[1], 'trap \'exec 2>&-; wait "$TOOL_MESSAGES" || true\' EXIT', "the second is the exit trap");
  assert.ok(
    streamLines[2].startsWith("if PWA_VERSION=$(node ") && streamLines[2].endsWith('2>"$CHECK_ERR"); then'),
    "the third is the worker checker's captured error text",
  );
  assert.ok(
    build.includes(`SITE_TREE_COUNT=$(LC_ALL=C tr -cd '\\0' < "$SITE_TREE" | wc -c)`),
    "the listed count is counted from the list file",
  );
  assert.ok(
    build.includes('[ "$TYPE" = blob ] && { [ "$MODE" = 100644 ] || [ "$MODE" = 100755 ]; }'),
    "only committed blobs with a regular file mode are accepted",
  );
  assert.match(
    build,
    /echo "::error title=Site files::the site file counts differ at the build source \$FOOTER_COMMIT \(listed \$SITE_TREE_COUNT, checked \$SITE_FILES_COUNT, extracted \$SITE_STATIC_COUNT\)"\n +exit 1\n/,
    "a count difference stops the job before anything is copied",
  );
  assert.ok(
    build.includes(`printf '  site file: %s\\n' "$(printf '%s' "$NAME" | LC_ALL=C tr -c 'A-Za-z0-9._/ -' '?')"`),
    "a bad file name prints on one line with every unsafe byte replaced",
  );
  assert.doesNotMatch(build, /-printf|head -z|sed -u/, "the step avoids GNU-only find, head and sed options");
  const linkAssignment = `LINKS=$(cd "$STATIC" && find . -type l | LC_ALL=C tr -c 'A-Za-z0-9._/\\n -' '?')`;
  assert.ok(
    build.includes(linkAssignment),
    "symbolic link names are made printable before they are listed",
  );
  assert.ok(
    build.includes('if [ "$SITE_FILES_COUNT" -ne "$SITE_TREE_COUNT" ] || [ "$SITE_FILES_COUNT" -ne "$SITE_STATIC_COUNT" ]; then'),
    "both count comparisons guard the copy",
  );
  assert.ok(
    build.includes(`SITE_STATIC_COUNT=$(find "$STATIC" -type f -print0 | LC_ALL=C tr -cd '\\0' | wc -c)`),
    "the extracted file count also works with BSD find",
  );
  assert.deepEqual(
    build.split("\n").filter((line) => line.includes("LINKS")).map((line) => line.trim()),
    [
      linkAssignment,
      'if [ -n "$LINKS" ]; then',
      `printf '%s\\n' "$LINKS" | sed 's/^/  symbolic link: /'`,
    ],
    "link names are only assigned, tested and printed with a prefix",
  );
  const empty = build.indexOf("lists no published site files");
  const different = build.indexOf("is not the committed file");
  const counts = build.indexOf("site file counts differ");
  assert.ok(empty >= 0 && different > empty && counts > different, "the empty-list, content and count refusals run in that order");
});

const archivePaths = (build) => {
  const lines = build.split("\n");
  const start = lines.findIndex((line) => line.trim().startsWith('git -C "$GITHUB_WORKSPACE" archive "$FOOTER_COMMIT"'));
  if (start < 0) return null;
  const command = [];
  for (let index = start; index < lines.length; index += 1) {
    const line = lines[index].trim();
    const continued = /\\\s*$/.test(line);
    command.push(continued ? line.replace(/\\\s*$/, "") : line);
    if (!continued) break;
  }
  const argumentsText = command.join(" ").match(/archive "\$FOOTER_COMMIT" (.*?)\s*\|/)?.[1];
  return argumentsText?.trim().split(/\s+/).filter(Boolean) ?? null;
};

test("every path the site build archives from the stamped commit is a build input", () => {
  const build = steps(jobBlock(pagesRelease, "verify")).find((step) => step.startsWith("name: Build the site"));
  assert.ok(build, "the site is assembled in one step");
  const archiveLines = build.split("\n").filter((line) => {
    const trimmed = line.trim();
    return !trimmed.startsWith("#") && /\barchive\b/.test(trimmed);
  });
  assert.equal(archiveLines.length, 1, "the step has exactly one non-comment archive command line");
  const paths = archivePaths(build);
  assert.ok(paths, "the archive command is readable");
  assert.ok(paths.length >= 6, "at least six published paths are read from the archive command");
  for (const path of paths) {
    assert.ok(
      BUILD_INPUTS.some((input) => path === input || path.startsWith(`${input}/`)),
      `${path} is archived for publication but is not covered by BUILD_INPUTS`,
    );
  }
});

test("the site-file comparison names exactly the files the site build archives", () => {
  const verify = jobBlock(pagesRelease, "verify");
  const footer = steps(verify).find((step) => step.startsWith("name: Check the footer names this release"));
  const build = steps(verify).find((step) => step.startsWith("name: Build the site"));
  assert.ok(build, "the site is assembled in one step");
  const archived = archivePaths(build);
  const compared = footer.match(/diff --quiet "\$FOOTER_COMMIT" "\$TAG_COMMIT" -- ([^\n]+?); then/)?.[1]?.trim().split(/\s+/) ?? null;
  assert.ok(archived, "the build's archive list is readable");
  assert.ok(compared, "the comparison's path list is readable");
  assert.deepEqual(compared, archived, "the comparison covers exactly the files the build archives, in the same order");
  const listed = footer.match(/diff --name-status "\$TAG_COMMIT" "\$FOOTER_COMMIT" -- ([^\n]+?) \| LC_ALL=C tr /)?.[1]?.trim().split(/\s+/) ?? null;
  assert.ok(listed, "the listing's path list is readable");
  assert.deepEqual(listed, archived, "the listing covers exactly the files the build archives, in the same order");
  const tree = build.match(/ls-tree -r -z "\$FOOTER_COMMIT" -- ([^\n]+?) > "\$SITE_TREE"/)?.[1]?.trim().split(/\s+/) ?? null;
  assert.ok(tree, "the tree listing's path list is readable");
  assert.deepEqual(tree, archived, "the tree listing covers exactly the files the build archives, in the same order");
});

// Five refusals stop the job the moment they are reported: pin each error
// line with the exit right after it, so a refusal cannot quietly turn into a
// warning or fall through to the next line.
test("the signed-page, site-file-compare and branch-recheck refusals exit right after their error lines", () => {
  const footer = steps(jobBlock(pagesRelease, "verify")).find((step) => step.startsWith("name: Check the footer names this release"));
  assert.ok(footer, "the footer step exists");
  assert.match(
    footer,
    /echo "::error title=Footer commit::the tag tree's entropylab\.html does not name the exact build source;[^\n]*\n +exit 1\n/,
    "a tag tree page that names the wrong build source stops the job",
  );
  assert.match(
    footer,
    /echo "::error title=Footer commit::\$TAG's tree has no entropylab\.html;[^\n]*\n +exit 1\n/,
    "a tag tree without the page stops the job",
  );
  assert.match(
    footer,
    /echo "::error title=Footer commit::the tag tree's entropylab\.html is not the signed release page"\n +exit 1\n/,
    "a different page in the tag's tree stops the job",
  );
  assert.match(
    footer,
    /echo "::error title=Site files::git could not compare the site files at the build source with the tagged tree \(exit \$STATUS\)"\n +exit 1\n/,
    "git failing to compare the site files stops the job",
  );
  const recheck = steps(jobBlock(pagesRelease, "deploy")).find((step) => step.startsWith("name: Check the release again"));
  assert.ok(recheck, "the release is checked again at the last moment");
  assert.match(
    recheck,
    /echo "::error title=Release tag::GitHub could not be asked whether \$TAG is still on the default branch; the job can be run again"\n +exit 1\n/,
    "an unanswered compare stops the job",
  );
});

test("pages-release.yml never builds the app and reads no repository secret", () => {
  assert.doesNotMatch(pagesRelease, /\bnpm\b/, "the release deploy must not run npm");
  assert.doesNotMatch(pagesRelease, /node scripts\/build/, "the release deploy must not run the build");
  assert.doesNotMatch(pagesRelease, /secrets\./, "the release deploy uses only github.token");
});

test("every check runs before the Pages artifact is uploaded, and the deploy is last", () => {
  const verify = jobBlock(pagesRelease, "verify");
  assert.ok(verify, "the verify job exists");
  const all = steps(verify);
  const index = (needle) => all.findIndex((step) => step.includes(needle));
  const upload = index("actions/upload-pages-artifact@");
  assert.ok(upload > 0, "the verify job uploads the Pages artifact");
  for (const [label, needle] of [
    ["checksum", "sha256sum -c SHA256SUMS.txt"],
    ["gpg status", "--status-fd 1 --verify"],
    ["footer", "scripts/release-footer.mjs"],
    ["service worker", "{{PWA_VERSION}}"],
  ]) {
    const at = index(needle);
    assert.ok(at >= 0, `the ${label} step exists`);
    assert.ok(at < upload, `the ${label} check runs before the artifact is uploaded`);
  }
  assert.match(verify, /^ {6}tag-commit: \$\{\{ steps\.release\.outputs\.tag-commit \}\}$/m, "verify passes on the commit the tag resolved to");
  const deploy = jobBlock(pagesRelease, "deploy");
  assert.match(deploy, /^ {4}needs: \[verify, ots\]$/m, "the deploy waits for the asset checks and the timestamp check");
  assert.match(deploy, /^ {6}contents: read$/m, "the deploy job may read the release API");
  const deploySteps = steps(deploy);
  assert.equal(deploySteps.length, 2, "the deploy job rechecks the release, then deploys");
  const recheck = deploySteps[0];
  assert.ok(recheck.startsWith("name: Check the release again"), "the release is checked again at the last moment");
  for (const needle of ["releases/tags/$TAG", "releases/latest", "tags?per_page=100", "commits/$TAG", "needs.verify.outputs.tag-commit"]) {
    assert.ok(recheck.includes(needle), `the recheck reads ${needle}`);
  }
  assert.doesNotMatch(recheck, /^\s*uses:/m, "the recheck runs no action");
  assert.match(deploySteps[1], /actions\/deploy-pages@368f82528645a54fb793d4d04e342629a3f51346/, "the deploy is the pinned deploy-pages action");
  assert.ok(
    pagesRelease.indexOf("actions/deploy-pages@") > pagesRelease.indexOf("actions/upload-pages-artifact@"),
    "the deploy comes after the upload",
  );
});

// The OpenTimestamps client is third-party code the repo treats as hostile
// (workflow-ots-supply-chain.test.mjs): a step boundary is not isolation, so
// it must never run in the job that assembles the bytes production serves.
test("the OpenTimestamps client runs in its own job, never beside the Pages artifact", () => {
  const verify = jobBlock(pagesRelease, "verify");
  assert.doesNotMatch(verify, /ots-requirements\.txt|\/ots\/bin\//, "the verify job neither installs nor runs the client");
  const ots = jobBlock(pagesRelease, "ots");
  assert.ok(ots, "an ots job exists");
  assert.match(ots, /^ {4}needs: \[verify\]$/m, "it starts after verify has uploaded the artifact");
  assert.ok(ots.includes('ots" info entropylab.html.ots'), "it reads the proof");
  assert.ok(ots.includes("EXPECTED: ${{ needs.verify.outputs.html-sha256 }}"), "it checks the proof against the digest verify confirmed");
  assert.ok(ots.includes("--pattern entropylab.html.ots"), "it downloads only the proof, never the HTML");
  assert.doesNotMatch(ots, /upload-pages-artifact|deploy-pages|environment:/, "it cannot publish anything");
  assert.match(jobBlock(pagesRelease, "verify"), /html-sha256=\$\(sha256sum entropylab\.html/, "verify passes on the digest of the bytes it checked");
});

test("a revoked or expired key, or an expired signature, never counts toward min-signers", () => {
  const verify = jobBlock(pagesRelease, "verify");
  assert.ok(verify.includes('$2 == "REVKEYSIG" || $2 == "EXPKEYSIG" || $2 == "EXPSIG"'), "gpg's revoked-key, expired-key and expired-signature results are excluded");
  assert.ok(verify.includes(`$2 == "r" || $2 == "e"`), "a pub record that gpg marks revoked or expired is excluded");
  assert.ok(verify.includes('SIGNERS="$GITHUB_WORKSPACE/.github/release-signers.txt"'), "the signer list is the default branch's");
  assert.ok(verify.includes('KEYFILES=("$GITHUB_WORKSPACE"/keys/*.asc)'), "the keys are the default branch's committed ones");
  assert.doesNotMatch(verify, /TAGTREE|path: trust/, "no tag tree is read for the trust policy");
  assert.doesNotMatch(verify, /--import\s+"?KEYS/, "the release's KEYS asset is never imported");
});

test("pages-release.yml serialises production deploys", () => {
  assert.match(pagesRelease, /^concurrency:\n {2}group: pages-production\n {2}cancel-in-progress: false$/m);
});

// A fingerprint as SECURITY.md writes it: ten groups of four hex digits.
const FPR = /\b[0-9A-F]{4}(?: [0-9A-F]{4}){9}\b/g;

test("release-signers.txt matches the signer list in SECURITY.md", () => {
  const security = read("SECURITY.md");
  const section = security.match(/^## Release signing keys\n([\s\S]*?)(?=^## |(?![\s\S]))/m)?.[1] ?? "";
  assert.ok(section.length > 0, "SECURITY.md documents the release signing keys");
  const active = new Set();
  const revoked = new Set();
  for (const line of section.split("\n")) {
    for (const match of line.matchAll(FPR)) {
      (line.includes("revoked") ? revoked : active).add(match[0].replace(/ /g, ""));
    }
  }
  assert.ok(active.size >= 3, "SECURITY.md lists at least three active signers");
  assert.ok(revoked.size >= 1, "SECURITY.md marks the compromised key revoked");

  const signers = read(".github/release-signers.txt");
  const rows = signers.split("\n").filter((line) => line.trim() && !line.trim().startsWith("#"));
  const minLine = rows.find((line) => /^min-signers \d+$/.test(line.trim()));
  assert.ok(minLine, "release-signers.txt declares min-signers");
  const fileActive = new Set();
  const fileRevoked = new Set();
  for (const line of rows) {
    const match = line.trim().match(/^([0-9A-F]{40}) (\S+) (active|revoked)$/);
    if (!match) continue;
    (match[3] === "revoked" ? fileRevoked : fileActive).add(match[1]);
  }
  assert.deepEqual([...fileActive].sort(), [...active].sort(), "the active signers match SECURITY.md");
  assert.deepEqual([...fileRevoked].sort(), [...revoked].sort(), "the revoked signers match SECURITY.md");
  assert.equal(Number(minLine.trim().split(" ")[1]), 3, "the release needs three good signatures");
});

test("the preview job publishes rock to the preview repository only", () => {
  const job = jobBlock(cicd, "preview");
  assert.ok(job, "ci-cd.yml has a preview job");
  assert.match(job, /^ {4}if: github\.ref == 'refs\/heads\/rock' && github\.event_name == 'push' && needs\.artifact\.outputs\.superseded != 'true'$/m, "push to rock only, and never a superseded build");
  assert.match(job, /^ {4}needs: \[[^\]]*\bartifact\]$/m, "it waits for the artifact job's superseded check");
  assert.match(job, /^ {4}environment: release$/m, "it reads a secret, so it runs in the release environment");
  assert.match(job, /^ {4}concurrency:\n {6}group: pages-preview$/m, "its own concurrency group");
  const secrets = [...job.matchAll(/secrets\.([A-Z0-9_]+)/g)].map(([, name]) => name);
  assert.deepEqual([...new Set(secrets)], ["PREVIEW_APP_PRIVATE_KEY"], "it reads only the preview App's key");
  // The org has deploy keys turned off: a short-lived token from the preview
  // GitHub App, scoped to entropylab-preview with Contents: write (owner 11-04).
  const mint = steps(job).find((step) => step.startsWith("name: Mint the preview App token\n"));
  assert.ok(mint, "the job mints the preview App token");
  assert.match(mint, /\n {8}if: vars\.PREVIEW_APP_ID != ''\n/, "no App set up, no mint");
  assert.match(mint, /\n {8}uses: actions\/create-github-app-token@[0-9a-f]{40} # v\d/, "the token action is pinned to a commit");
  assert.match(mint, /\n {10}app-id: \$\{\{ vars\.PREVIEW_APP_ID \}\}\n/);
  // The key is wired into the mint itself, not only named in the notice (DeepSeek, #1453).
  assert.match(mint, /\n {10}private-key: \$\{\{ secrets\.PREVIEW_APP_PRIVATE_KEY \}\}\n/, "the mint reads the App's private key");
  assert.match(mint, /\n {10}owner: OogaBoogaX\n {10}repositories: entropylab-preview\n {10}permission-contents: write\n/, "the token reaches the preview repository only, for contents only");
  assert.ok(job.includes('echo "::notice title=Preview not deployed::the preview App (vars.PREVIEW_APP_ID, secrets.PREVIEW_APP_PRIVATE_KEY) is not set up"'), "no token skips with a notice");
  // The token is passed in a per-command header and masked, never put in a URL.
  assert.ok(job.includes('echo "::add-mask::$BASIC"'), "the encoded credential is masked");
  assert.match(job, /git -c http\.https:\/\/github\.com\/\.extraheader="\$AUTH" clone --branch main --depth 1 https:\/\/github\.com\/OogaBoogaX\/entropylab-preview\.git /, "it clones the preview repository with the header");
  assert.match(job, /git -c http\.https:\/\/github\.com\/\.extraheader="\$AUTH" push origin HEAD:main/, "it pushes with the header");
  assert.doesNotMatch(job, /x-access-token:\$\{?PREVIEW_TOKEN\}?@|https:\/\/[^"\s]*\$PREVIEW_TOKEN/, "the token is never in a URL");
  assert.doesNotMatch(job, /PREVIEW_DEPLOY_KEY|GIT_SSH_COMMAND/, "no deploy key is left");
  assert.ok(job.includes("! -name CNAME"), "the CNAME is kept");
  assert.doesNotMatch(job, /--force/, "it never force-pushes");
  assert.doesNotMatch(job, /actions\/deploy-pages@/, "it does not deploy production");
});

// Owner rule 11-27: every merged feature is reachable on the preview site, so
// the preview job deploys a --preview build (Seed XOR, the SLIP-39 and SeedQR
// checks). The tested candidate is untouched: it is built, checked and
// uploaded exactly as before, and no other job downloads the preview build.
test("the build job builds a separate preview variant after the tested candidate", () => {
  const build = steps(jobBlock(cicd, "build"));
  const at = (needle) => build.findIndex((step) => step.includes(needle));
  const candidate = at("name: entropylab-candidate\n");
  const variant = at("name: Build the preview variant\n");
  const digest = at("name: Record the preview digest\n");
  const upload = at("name: entropylab-preview\n");
  for (const [label, index] of [["candidate upload", candidate], ["preview build", variant], ["preview digest", digest], ["preview upload", upload]]) {
    assert.ok(index >= 0, `the build job has the ${label}`);
  }
  assert.ok(candidate < variant && variant < digest && digest < upload, "the preview build comes after the candidate upload");
  assert.match(build[variant], /^ {8}run: node scripts\/build\.mjs --preview --out preview-build$/m, "the preview build goes to a directory of its own");
  assert.match(build[digest], /^ {8}id: preview-digest$/m, "the digest step is the id the job output names");
  assert.ok(build[digest].includes(`sha256=$(sha256sum preview-build/entropylab.html | cut -d' ' -f1)`), "the digest is of the preview page");
  assert.match(jobBlock(cicd, "build"), /^ {6}preview_sha256: \$\{\{ steps\.preview-digest\.outputs\.sha256 \}\}$/m, "the job shares the preview digest");
  const step = build[upload];
  assert.match(step, /^ {8}uses: actions\/upload-artifact@[0-9a-f]{40} # v\d/m, "the preview upload is pinned like the candidate's");
  assert.match(step, /^ {10}if-no-files-found: error$/m, "an empty preview upload fails the build");
  assert.match(step, /^ {10}retention-days: 7$/m, "the preview build is kept as long as the candidate");
  const paths = (step.match(/^ {10}path: \|\n((?:^ {12}[^\n]+\n)+)/m)?.[1] ?? "").trim().split("\n").map((path) => path.trim());
  assert.deepEqual(paths, ["preview-build/entropylab.html", "preview-build/service-worker.js"], "the preview artifact carries the page and its own worker");
});

test("the preview job deploys the preview build, verified against its own digest", () => {
  const preview = steps(jobBlock(cicd, "preview"));
  const step = (name) => preview.find((entry) => entry.startsWith(`name: ${name}\n`)) ?? "";
  const download = step("Download the preview build");
  assert.match(download, /^ {8}uses: actions\/download-artifact@[0-9a-f]{40} # v\d/m, "the preview build is downloaded with the pinned action");
  assert.match(download, /^ {10}name: entropylab-preview$/m, "the preview job downloads the preview artifact");
  assert.match(download, /^ {10}path: preview-build$/m, "it lands in the directory the prepare step reads");
  const verify = step("Verify the preview digest");
  assert.ok(verify.includes('echo "${{ needs.build.outputs.preview_sha256 }}  preview-build/entropylab.html" | sha256sum -c -'), "the page is verified against the digest the build recorded");
  const prepare = step("Prepare the preview site");
  assert.ok(prepare.includes("cp preview-build/entropylab.html _site/"), "the site root serves the preview build");
  assert.ok(prepare.includes("cp preview-build/entropylab.html _site/index.html"), "index.html is the preview build");
  assert.ok(prepare.includes("cp preview-build/service-worker.js _site/"), "the worker is the preview build's own");
  assert.doesNotMatch(jobBlock(cicd, "preview"), /entropylab-candidate/, "the preview job no longer deploys the tested candidate");
});

// Every step that downloads an artifact, named by the job that owns it. A job
// id is a 2-space key with no value of its own; `on:` triggers look the same
// but hold no download step.
const downloaders = (artifact) => {
  const jobs = [...cicd.matchAll(/^ {2}([a-z0-9_-]+):\n/gm)].map((match) => ({ name: match[1], at: match.index }));
  const jobAt = (offset) => jobs.filter((job) => job.at < offset).pop()?.name ?? "";
  return [...cicd.matchAll(/^ {6}- [\s\S]*?(?=^ {6}- |(?![\s\S]))/gm)]
    .filter((match) => match[0].includes("uses: actions/download-artifact@") && match[0].includes(`          name: ${artifact}\n`))
    .map((match) => jobAt(match.index));
};

test("only the preview job reads the preview build, and every candidate consumer still reads the candidate", () => {
  // Named one by one: the consumers the WASM-flow guard in validate.test.mjs
  // already requires to download the tested candidate.
  for (const name of ["artifact", "attest", "test-browser-engine", "test-browser-check", "test-ci-shard", "test-invariants", "timestamp", "verify"]) {
    assert.ok(downloaders("entropylab-candidate").includes(name), `${name} still downloads the tested candidate`);
  }
  assert.deepEqual(downloaders("entropylab-preview"), ["preview"], "only the preview job downloads the preview build");
});

// The preview is an unsigned -dev build, so it must stay out of search: the
// real "Prepare the preview site" script runs here against a checkout that
// holds every file the production site serves.
const bash = process.platform !== "win32" && spawnSync("bash", ["--version"], { stdio: "ignore" }).status === 0;

const DEV_PAGE = '<meta charset="utf-8"><meta name="robots" content="noindex, nofollow">\n<div class="beta-warning" id="dev-build-warning" role="alert"></div>\n';
const previewPrepare = (page) => {
  const prepare = steps(jobBlock(cicd, "preview")).find((step) => step.startsWith("name: Prepare the preview site\n"));
  assert.ok(prepare, "the preview job prepares its site in one step");
  const script = prepare.split(/\n +run: \|\n/)[1]?.replace(/^ {10}/gm, "");
  assert.ok(script, "the step runs a script");
  const checkout = mkdtempSync(join(tmpdir(), "preview-site-"));
  for (const name of ["robots.txt", "sitemap.xml", "llms.txt", "manifest.webmanifest"]) {
    writeFileSync(join(checkout, name), `${name}\n`);
  }
  // The job copies the page and its own worker out of the downloaded preview
  // build; the manifest and the assets still come from the checkout.
  mkdirSync(join(checkout, "preview-build"));
  writeFileSync(join(checkout, "preview-build/entropylab.html"), page);
  writeFileSync(join(checkout, "preview-build/service-worker.js"), "service-worker.js\n");
  mkdirSync(join(checkout, "assets"));
  writeFileSync(join(checkout, "assets/favicon.png"), "favicon\n");
  // As the runner runs a step: bash, stopping at the first failure.
  const result = spawnSync("bash", ["--noprofile", "--norc", "-eo", "pipefail", "-c", script], { cwd: checkout, encoding: "utf8" });
  return { checkout, result };
};

// A candidate without the dev-build banner or the noindex (a version without
// -dev on rock, once #494 numbers patches) must not reach the preview as if
// it were a release (red team, #1448).
test("the preview refuses a candidate without the dev-build banner or the noindex", { skip: !bash && "needs bash" }, () => {
  const pages = {
    "no banner": '<meta charset="utf-8"><meta name="robots" content="noindex, nofollow">\n',
    "no noindex": '<meta charset="utf-8">\n<div class="beta-warning" id="dev-build-warning" role="alert"></div>\n',
    "a release page": '<meta charset="utf-8">\n',
  };
  for (const [label, page] of Object.entries(pages)) {
    const { checkout, result } = previewPrepare(page);
    try {
      assert.notEqual(result.status, 0, `${label}: the step must fail`);
      assert.match(`${result.stdout}${result.stderr}`, /Preview guardrails/, label);
    } finally {
      rmSync(checkout, { recursive: true, force: true });
    }
  }
});

test("the preview site lets crawlers read the noindex and publishes no sitemap or llms.txt", { skip: !bash && "needs bash" }, () => {
  const { checkout, result } = previewPrepare(DEV_PAGE);
  try {
    assert.equal(result.status, 0, `${result.stdout}${result.stderr}`);
    const site = join(checkout, "_site");
    // Crawlers are let in so they read each page's noindex; no sitemap line.
    assert.equal(readFileSync(join(site, "robots.txt"), "utf8"), "User-agent: *\nAllow: /\n", "robots.txt lets crawlers read the noindex and names no sitemap");
    assert.ok(!existsSync(join(site, "sitemap.xml")), "no sitemap is published");
    assert.ok(!existsSync(join(site, "llms.txt")), "no llms.txt is published");
    // Everything else the step published before still ships.
    for (const name of ["entropylab.html", "index.html", "manifest.webmanifest", "service-worker.js", ".nojekyll", "assets/favicon.png"]) {
      assert.ok(existsSync(join(site, name)), `_site/${name} is published`);
    }
    assert.equal(readFileSync(join(site, "index.html"), "utf8"), DEV_PAGE, "the site root serves the preview build");
  } finally {
    rmSync(checkout, { recursive: true, force: true });
  }
});

test("release-assets.yml checks the footer against the tag", () => {
  const job = jobBlock(releaseAssets, "check");
  assert.ok(job, "the check job exists");
  assert.match(job, /fetch-depth: 0/, "the tag's history must be available");
  assert.match(job, /rev-parse "\$TAG\^\{commit\}"/, "the tag's commit is resolved");
  assert.match(job, /scripts\/release-footer\.mjs/, "the footer is read by the shared parser");
  assert.match(job, /TAG: \$\{\{ github\.event\.release\.tag_name \|\| inputs\.tag \}\}/, "the step knows the tag");
});

test("the deploy recomputes the page's service-worker version before it publishes the worker and the manifest", () => {
  const build = steps(jobBlock(pagesRelease, "verify")).find((step) => step.startsWith("name: Build the site"));
  assert.ok(build, "the site is assembled in one step");
  const call = 'node "$GITHUB_WORKSPACE/scripts/release-worker-check.mjs" "$RUNNER_TEMP/release/entropylab.html" "$STATIC/manifest.webmanifest" "$STATIC/src/service-worker.js"';
  assert.ok(build.includes(call), "the step recomputes the version from the verified page and the two archived files");
  assert.ok(build.indexOf(call) > build.indexOf("title=Symbolic link::"), "the check runs after the symbolic-link check");
  assert.ok(build.indexOf(call) < build.indexOf('mkdir "$SITE"'), "the check runs before anything is written to the site directory");
  assert.ok(build.indexOf(call) < build.indexOf('sed "s/{{PWA_VERSION}}'), "the check runs before the worker is generated");
  assert.ok(build.includes("::error title=Service worker::"), "a mismatch stops the deploy");
  const agree = '[ "$VERSIONS" != "$PWA_VERSION" ]';
  assert.ok(build.includes(agree), "the version grep read and the version the checker recomputed must agree");
  assert.ok(build.indexOf(agree) > build.indexOf("COUNT=$(printf"), "the comparison comes after the version count");
  assert.ok(build.indexOf(agree) < build.indexOf('sed "s/{{PWA_VERSION}}'), "the comparison comes before the worker is generated");
});

test("the site build keeps the worker checker's stderr out of the version", () => {
  const build = steps(jobBlock(pagesRelease, "verify")).find((step) => step.startsWith("name: Build the site"));
  assert.ok(build, "the site is assembled in one step");
  const capture = 'PWA_VERSION=$(node "$GITHUB_WORKSPACE/scripts/release-worker-check.mjs" "$RUNNER_TEMP/release/entropylab.html" "$STATIC/manifest.webmanifest" "$STATIC/src/service-worker.js" 2>"$CHECK_ERR")';
  assert.ok(build.includes("CHECK_ERR=$(mktemp)"), "the checker's stderr is captured in a file");
  assert.ok(build.includes(capture), "stderr goes to that file, not into PWA_VERSION");
  assert.doesNotMatch(build, /PWA_VERSION=\$\([^\n]*2>&1\)/, "stderr is never merged into the version: a runtime warning would refuse a genuine release");
  const success = build.slice(build.indexOf(capture));
  assert.match(
    success,
    /if ! \[\[ "\$PWA_VERSION" =~ \^\[0-9a-f\]\{16\}\$ \]\]; then\n\s+echo "::error [^\n]+"\n\s+exit 1/,
    "a successful check whose output is not exactly 16 lowercase hex characters is refused",
  );
  assert.ok(build.includes('::error title=Service worker::$(cat "$CHECK_ERR")'), "a failed check reports the checker's stderr");
});

test("the release tag must be on the default branch's own line of commits", () => {
  const resolve = steps(jobBlock(pagesRelease, "verify")).find((step) => step.startsWith("name: Resolve the release"));
  assert.ok(resolve, "the release is resolved first");
  assert.ok(resolve.includes("DEFAULT_BRANCH: ${{ github.event.repository.default_branch }}"), "the branch name reaches the script through env, never interpolated");
  const empty = 'if [ -z "$DEFAULT_BRANCH" ]; then';
  assert.ok(resolve.includes(empty), "an unreadable default branch name is refused before the branch is read");
  assert.ok(resolve.includes("::error title=Default branch::the workflow could not read the repository's default branch name"), "an empty branch name is named as a branch problem, not a tag problem");
  const fetch = 'git fetch --no-tags --quiet origin "+refs/heads/$DEFAULT_BRANCH:refs/remotes/origin/$DEFAULT_BRANCH"';
  assert.ok(resolve.includes(`if ! ${fetch}; then`), "the default branch is fetched explicitly and a failed fetch stops the job with its own error");
  const list = 'git rev-list --first-parent "refs/remotes/origin/$DEFAULT_BRANCH"';
  assert.ok(resolve.includes(list), "the branch's own line of commits is read");
  const member = 'grep -qxF "$TAG_COMMIT" <<<"$FIRST_PARENT"';
  assert.ok(resolve.includes(member), "the tag's commit must be on that line");
  assert.ok(resolve.includes("::error title=Release tag::$TAG is not on the default branch's own line of commits"), "a tag off the branch's own line is refused");
  const script = resolve.split("run: |")[1] ?? "";
  assert.doesNotMatch(script, /rev-list[^\n|]*\|\s*grep/, "the list is read into a variable first: under pipefail a rev-list piped into grep -q reports failure for a commit that is there");
  assert.ok(script.indexOf(empty) < script.indexOf(fetch), "the branch name is checked before the fetch");
  assert.ok(script.indexOf(list) > script.indexOf("TAG_COMMIT=$(git rev-parse"), "the check runs after the tag is resolved");
  assert.ok(script.indexOf(member) < script.indexOf('echo "tag-commit=$TAG_COMMIT" >> "$GITHUB_OUTPUT"'), "the check runs before the outputs are written");
  assert.doesNotMatch(script, /\$\{\{/, "the script interpolates no expression");
});

// The default-branch block of "Resolve the release", run for real against a
// scratch clone whose origin is a local bare repository: the gh api calls
// around it are cut away, so no network is involved. A tag on the branch's
// own first-parent line passes; a tag on a side branch or on a commit that
// reached the branch only inside a merge, an empty branch name and an
// unreachable origin are all refused.
const gitAvailable = bash && spawnSync("git", ["--version"], { stdio: "ignore" }).status === 0;

test("the first-parent check passes a tag on the default branch's own line and refuses one off it", { skip: !gitAvailable && "needs bash and git" }, () => {
  const resolve = steps(jobBlock(pagesRelease, "verify")).find((step) => step.startsWith("name: Resolve the release"));
  const script = resolve.split(/\n +run: \|\n/)[1]?.replace(/^ {10}/gm, "") ?? "";
  const lines = script.split("\n");
  const at = lines.findIndex((line) => line.startsWith('if [ -z "$DEFAULT_BRANCH" ]; then'));
  assert.ok(at >= 0, "the step checks the default branch name before it reads the branch");
  const end = lines.findIndex((line) => line.startsWith('echo "tag=$TAG"'));
  assert.ok(end > at, "the branch check runs before the outputs are written");
  const block = `${["set -euo pipefail", ...lines.slice(at, end)].join("\n")}\n`;

  const base = mkdtempSync(join(tmpdir(), "release-tag-first-parent-"));
  try {
    const git = (dir, ...args) => execFileSync("git", ["-C", dir, "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false", ...args], { encoding: "utf8" }).trim();
    const originDir = join(base, "origin.git");
    const workDir = join(base, "work");
    const cloneDir = join(base, "clone");
    execFileSync("git", ["init", "-q", "--bare", originDir]);
    execFileSync("git", ["init", "-q", workDir]);
    git(workDir, "symbolic-ref", "HEAD", "refs/heads/rock");
    writeFileSync(join(workDir, "file"), "one\n");
    git(workDir, "add", "-A");
    git(workDir, "commit", "-qm", "one");
    git(workDir, "tag", "v1.0.0");
    // A commit that reaches rock only inside a merge commit: reachable from
    // the branch, but never on the branch's own line.
    git(workDir, "checkout", "-q", "-b", "merged");
    writeFileSync(join(workDir, "file"), "two\n");
    git(workDir, "add", "-A");
    git(workDir, "commit", "-qm", "two");
    git(workDir, "tag", "v2.0.0");
    git(workDir, "checkout", "-q", "rock");
    git(workDir, "merge", "-q", "--no-ff", "-m", "merge", "merged");
    git(workDir, "tag", "v1.1.0");
    // A commit on a side branch rock never contains.
    git(workDir, "checkout", "-q", "-b", "side");
    writeFileSync(join(workDir, "file"), "three\n");
    git(workDir, "add", "-A");
    git(workDir, "commit", "-qm", "three");
    git(workDir, "tag", "v9.9.9");
    git(workDir, "checkout", "-q", "rock");
    git(workDir, "remote", "add", "origin", originDir);
    git(workDir, "push", "-q", "origin", "rock");
    // The script fetches refs/remotes/origin/rock from this origin itself.
    execFileSync("git", ["init", "-q", cloneDir]);
    git(cloneDir, "remote", "add", "origin", originDir);
    const run = (tag, branch = "rock") => {
      const commit = git(workDir, "rev-parse", `refs/tags/${tag}^{commit}`);
      return spawnSync("bash", ["--noprofile", "--norc", "-c", block], { cwd: cloneDir, env: { ...process.env, TAG: tag, TAG_COMMIT: commit, DEFAULT_BRANCH: branch }, encoding: "utf8" });
    };
    const own = run("v1.0.0");
    assert.equal(own.status, 0, `a tag on the branch's own line passes\n${own.stdout}${own.stderr}`);
    const merge = run("v1.1.0");
    assert.equal(merge.status, 0, `a tag on the merge commit itself passes\n${merge.stdout}${merge.stderr}`);
    for (const [tag, label] of [["v2.0.0", "a tag on a commit that reached the branch only inside a merge"], ["v9.9.9", "a tag on a side branch"]]) {
      const result = run(tag);
      assert.equal(result.status, 1, `${label} is refused\n${result.stdout}${result.stderr}`);
      assert.match(`${result.stdout}${result.stderr}`, /is not on the default branch's own line of commits/, label);
    }
    const empty = run("v1.0.0", "");
    assert.equal(empty.status, 1, "an empty default branch name is refused");
    assert.match(`${empty.stdout}${empty.stderr}`, /could not read the repository's default branch name/);
    assert.doesNotMatch(`${empty.stdout}${empty.stderr}`, /own line of commits/, "an empty branch name gets the branch message, not the tag message");
    git(cloneDir, "remote", "set-url", "origin", join(base, "missing.git"));
    const unreachable = run("v1.0.0");
    assert.equal(unreachable.status, 1, "an unreachable origin is refused");
    assert.match(`${unreachable.stdout}${unreachable.stderr}`, /the default branch could not be fetched/);
  } finally {
    rmSync(base, { recursive: true, force: true });
  }
});

test("the deploy checks again that the tag is still on the default branch", () => {
  const deploy = jobBlock(pagesRelease, "deploy");
  const deploySteps = steps(deploy);
  const recheck = deploySteps.find((step) => step.startsWith("name: Check the release again"));
  assert.ok(recheck, "the release is checked again at the last moment");
  assert.ok(recheck.includes("DEFAULT_BRANCH: ${{ github.event.repository.default_branch }}"), "the branch name reaches the script through env, never interpolated");
  const check = 'STATUS=$(gh api "repos/$GITHUB_REPOSITORY/compare/$TAG_COMMIT...$DEFAULT_BRANCH" --jq .status)';
  assert.ok(recheck.includes(check), "the tag commit is compared against the default branch at the last moment");
  assert.ok(recheck.includes('[ "$STATUS" != "ahead" ] && [ "$STATUS" != "identical" ]'), "only a branch that still contains the tag commit passes");
  assert.ok(recheck.includes("::error title=Release tag::$TAG is no longer on the default branch"), "a tag no longer on the default branch is refused");
  const script = recheck.split("run: |")[1] ?? "";
  assert.ok(script.indexOf(check) > script.indexOf('if [ "$SHA" != "$TAG_COMMIT" ]'), "the branch check runs after the same-commit check");
  assert.doesNotMatch(script, /\$\{\{/, "the script interpolates no expression");
  const deployAt = deploySteps.findIndex((step) => step.startsWith("name: Deploy the verified artifact"));
  assert.ok(deployAt > deploySteps.indexOf(recheck), "the deploy still comes after the recheck");
  assert.ok(recheck.includes('if [ -z "$DEFAULT_BRANCH" ]; then'), "an unreadable default branch name is refused");
  assert.ok(script.indexOf('if [ -z "$DEFAULT_BRANCH" ]; then') < script.indexOf("STATE=$(gh api"), "the branch name is checked before any API call");
  assert.ok(recheck.includes("for wait in 0 5 15"), "a failed call is retried twice, waiting 5 and then 15 seconds");
  assert.ok(recheck.includes('if [ "$wait" -gt 0 ]; then'), "the first try does not wait");
  assert.ok(recheck.includes("::error title=Release tag::GitHub could not be asked whether $TAG is still on the default branch; the job can be run again"), "three failed calls are named as such");
  assert.ok(recheck.includes('[[ "$STATUS" =~ ^[a-z]+$ ]]'), "only a lowercase answer is echoed back");
  assert.ok(recheck.includes("the compare answer was unreadable"), "any other answer is reported as unreadable, never echoed");
});

// The deploy job's whole recheck script, run for real with a stub gh and a
// stub sleep first on PATH: no network, no real gh, no waiting. The stub gh
// answers by the API path it is called with and appends every call to a log;
// the compare call fails the first FAKE_FAILS times and then answers
// FAKE_STATUS. The stub sleep returns at once and logs its argument.
const withDeployRecheck = (body) => {
  const recheck = steps(jobBlock(pagesRelease, "deploy")).find((step) => step.startsWith("name: Check the release again"));
  assert.ok(recheck, "the release is checked again at the last moment");
  const script = recheck.split(/\n +run: \|\n/)[1]?.replace(/^ {10}/gm, "");
  assert.ok(script, "the step runs a script");
  const tag = "v1.2.3";
  const commit = "0123456789abcdef0123456789abcdef01234567";
  const dir = mkdtempSync(join(tmpdir(), "deploy-recheck-"));
  try {
    const log = join(dir, "gh-calls.txt");
    const tries = join(dir, "gh-tries.txt");
    const sleepLog = join(dir, "sleep-calls.txt");
    const stub = join(dir, "gh");
    writeFileSync(stub, [
      "#!/usr/bin/env bash",
      'printf \'%s\\n\' "$*" >> "$GH_LOG"',
      'case "$2" in',
      '  *releases/tags/*) echo "false false" ;;',
      '  *releases/latest) echo "$TAG" ;;',
      '  *tags\\?per_page=100) [ "${FAKE_TAGS_FAIL:-0}" = 1 ] && exit 1; printf \'%b\' "${FAKE_TAGS-$TAG\\n}"; if [ "${FAKE_TAGS_FAIL:-0}" = partial ]; then exit 1; fi ;;',
      '  *commits/*) echo "$TAG_COMMIT" ;;',
      '  *compare/*)',
      '    N=$(cat "$GH_TRIES" 2>/dev/null || printf \'0\\n\')',
      '    N=$((N + 1))',
      '    printf \'%s\\n\' "$N" > "$GH_TRIES"',
      '    if [ "$N" -le "$FAKE_FAILS" ]; then exit 1; fi',
      '    printf \'%s\\n\' "$FAKE_STATUS"',
      "    ;;",
      "  *) exit 1 ;;",
      "esac",
      "",
    ].join("\n"));
    chmodSync(stub, 0o755);
    const sleepStub = join(dir, "sleep");
    writeFileSync(sleepStub, ["#!/usr/bin/env bash", 'printf \'%s\\n\' "$*" >> "$SLEEP_LOG"', ""].join("\n"));
    chmodSync(sleepStub, 0o755);
    const run = (status, { fails = 0, branch = "rock", tags, tagsFail } = {}) => {
      rmSync(log, { force: true });
      rmSync(tries, { force: true });
      rmSync(sleepLog, { force: true });
      const env = { ...process.env, PATH: `${dir}:${process.env.PATH}`, GH_LOG: log, GH_TRIES: tries, SLEEP_LOG: sleepLog, GITHUB_REPOSITORY: "owner/repo", TAG: tag, TAG_COMMIT: commit, DEFAULT_BRANCH: branch, FAKE_STATUS: status, FAKE_FAILS: String(fails) };
      delete env.FAKE_TAGS;
      delete env.FAKE_TAGS_FAIL;
      if (tags !== undefined) env.FAKE_TAGS = tags;
      if (tagsFail !== undefined) env.FAKE_TAGS_FAIL = String(tagsFail);
      const result = spawnSync("bash", ["--noprofile", "--norc", "-c", script], {
        cwd: dir,
        env,
        encoding: "utf8",
      });
      const calls = existsSync(log) ? readFileSync(log, "utf8") : "";
      const compareCalls = calls.split("\n").filter((line) => line.includes("compare/")).length;
      const sleeps = existsSync(sleepLog) ? readFileSync(sleepLog, "utf8").split("\n").filter(Boolean) : [];
      return { result, calls, compareCalls, sleeps };
    };
    body({ commit, run });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
};

test("the deploy's recheck deploys only while the tag stays on the default branch", { skip: !bash && "needs bash" }, () => {
  withDeployRecheck(({ commit, run }) => {
    for (const status of ["ahead", "identical"]) {
      const { result, compareCalls, sleeps } = run(status);
      assert.equal(result.status, 0, `compare status ${status}: the deploy proceeds\n${result.stdout}${result.stderr}`);
      assert.equal(compareCalls, 1, `compare status ${status}: the first answer stands`);
      assert.deepEqual(sleeps, [], "an answered call is not retried");
    }
    {
      const { result, compareCalls, sleeps } = run("ahead", { fails: 2 });
      assert.equal(result.status, 0, `two failed calls, then an answer: the deploy proceeds\n${result.stdout}${result.stderr}`);
      assert.equal(compareCalls, 3, "the call was tried three times");
      assert.deepEqual(sleeps, ["5", "15"], "the retries waited 5 and then 15 seconds");
    }
    {
      const { result, compareCalls } = run("ahead", { fails: 3 });
      assert.equal(result.status, 1, "three failed calls: the deploy is refused");
      assert.equal(compareCalls, 3, "the call was tried three times");
      assert.match(`${result.stdout}${result.stderr}`, /GitHub could not be asked whether v1\.2\.3 is still on the default branch/, "the refusal says the question could not be asked");
      assert.match(`${result.stdout}${result.stderr}`, /the job can be run again/, "the refusal says the job can be run again");
    }
    for (const status of ["behind", "diverged"]) {
      const { result, compareCalls, sleeps } = run(status);
      assert.equal(result.status, 1, `${status}: the deploy is refused`);
      assert.equal(compareCalls, 1, `${status}: an answer is not retried`);
      assert.deepEqual(sleeps, [], `${status}: an answer is not retried, so nothing waits`);
      assert.match(`${result.stdout}${result.stderr}`, new RegExp(`is no longer on the default branch \\(${status}\\)`), `${status}: the answer is named`);
    }
    {
      const { result } = run("");
      assert.equal(result.status, 1, "an empty answer: the deploy is refused");
      assert.match(`${result.stdout}${result.stderr}`, /the compare answer was unreadable/, "an empty answer is unreadable");
    }
    {
      const { result } = run("Behind by 2!");
      assert.equal(result.status, 1, "an answer with other characters: the deploy is refused");
      assert.match(`${result.stdout}${result.stderr}`, /the compare answer was unreadable/);
      assert.doesNotMatch(`${result.stdout}${result.stderr}`, /Behind by 2!/, "the answer's text is never echoed");
    }
    {
      const { result, calls } = run("ahead", { branch: "" });
      assert.equal(result.status, 1, "an empty default branch name: the deploy is refused");
      assert.match(`${result.stdout}${result.stderr}`, /could not read the repository's default branch name/);
      assert.equal(calls, "", "no API call was made");
    }
    assert.match(run("ahead").calls, new RegExp(`compare/${commit}\\.\\.\\.rock`), "gh was asked to compare the tag commit against the default branch");
  });
});

test("the deploy's recheck refuses a tag that is not the highest version tag", { skip: !bash && "needs bash" }, () => {
  withDeployRecheck(({ run }) => {
    for (const tags of [
      "v1.2.2\nv1.2.3\nv1.1.9\n",
      "v1.2.3\n",
      "v1.2.3\nv1.2.02\nv0.10.0\n",
      "v1.2.3\nnightly\nv9.9.9-rc1\nv1.2.3.1\n",
    ]) {
      const { result, compareCalls } = run("ahead", { tags });
      assert.equal(result.status, 0, `the highest version tag deploys\n${result.stdout}${result.stderr}`);
      assert.equal(compareCalls, 1, "the branch recheck still runs");
    }
    for (const [tags, message] of [
      ["v1.2.3\nv1.10.0\n", /v1\.2\.3 is not the highest version tag \(v1\.10\.0\)/],
      ["v1.2.3\nv2.0.0\n", /\(v2\.0\.0\)/],
      ["v1.2.3\nv1.2.04\n", /\(v1\.2\.04\)/],
      ["v1.2.10\nv1.2.3\n", /\(v1\.2\.10\)/],
      ["v1.2.2\nv1.1.0\n", /\(v1\.2\.2\)/],
      ["", /\(none found\)/],
    ]) {
      const { result, compareCalls } = run("ahead", { tags });
      const output = `${result.stdout}${result.stderr}`;
      assert.equal(result.status, 1, `a tag that is not the highest version tag is refused\n${output}`);
      assert.match(output, message);
      assert.match(output, /delete only that tag, and turn the rule back on at once/, "the refusal says how to recover");
      assert.equal(compareCalls, 0, "the step stopped before the compare call");
    }
    for (const tagsFail of [1, "partial"]) {
      const { result, compareCalls } = run("ahead", { tags: "v1.2.3\n", tagsFail });
      const output = `${result.stdout}${result.stderr}`;
      assert.equal(result.status, 1, `a release list that cannot be read is refused\n${output}`);
      assert.equal(compareCalls, 0, "the step stopped before the compare call");
      assert.doesNotMatch(output, /not the highest version tag/);
    }
  });
});

// The site-file comparison block of the verify job's "Check the footer names
// this release" step, cut out of the step's script for the executing tests
// below: it runs under set -euo pipefail against the scratch repository
// GITHUB_WORKSPACE points at, with FOOTER_COMMIT and TAG_COMMIT from the
// environment.
const siteFilesBlock = () => {
  const footer = steps(jobBlock(pagesRelease, "verify")).find((step) => step.startsWith("name: Check the footer names this release"));
  assert.ok(footer, "the footer step exists");
  const script = footer.split(/\n +run: \|\n/)[1]?.replace(/^ {10}/gm, "") ?? "";
  const lines = script.split("\n");
  const at = lines.findIndex((line) => line.startsWith('if git -C "$GITHUB_WORKSPACE" diff --quiet'));
  assert.ok(at >= 0, "the step compares the site files at the build source with the tagged tree");
  // The block ends at the first later fi at the if's own indentation; the
  // inner if ... fi lines are indented deeper and must not end the cut.
  const indent = lines[at].match(/^ */)[0];
  const end = lines.findIndex((line, index) => index > at && line === `${indent}fi`);
  assert.ok(end > at, "the comparison block ends with a fi at the if's indentation");
  const cut = lines.slice(at, end + 1).join("\n");
  assert.ok(cut.includes("::error title=Site files::the site files at the build source $FOOTER_COMMIT differ from the tagged tree"), "the cut block carries the difference refusal");
  assert.ok(cut.includes("| sed 's/^/  site file: /'"), "the cut block prefixes every listed line");
  assert.ok(cut.includes("::error title=Site files::git could not compare the site files at the build source with the tagged tree (exit $STATUS)"), "the cut block carries the could-not-compare refusal");
  assert.ok(cut.includes("::error title=Site files::the differing site files could not be listed"), "the cut block carries the could-not-list refusal");
  return `${["set -euo pipefail", ...lines.slice(at, end + 1)].join("\n")}\n`;
};

// A rebuild commit (only entropylab.html changes) and an unchanged tree pass
// silently; a site file the tagged tree no longer carries and a changed site
// file are refused and list the differing paths; a footer commit git cannot
// resolve is refused.
test("the site-file comparison refuses a difference and a comparison failure", { skip: !gitAvailable && "needs bash and git" }, () => {
  const block = siteFilesBlock();
  const base = mkdtempSync(join(tmpdir(), "site-files-compare-"));
  try {
    const git = (dir, ...args) => execFileSync("git", ["-C", dir, "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false", ...args], { encoding: "utf8" }).trim();
    const repoDir = join(base, "repo");
    execFileSync("git", ["init", "-q", repoDir]);
    const write = (name, content) => {
      mkdirSync(join(repoDir, dirname(name)), { recursive: true });
      writeFileSync(join(repoDir, name), content);
    };
    for (const name of ["robots.txt", "sitemap.xml", "llms.txt", "manifest.webmanifest", "assets/a.txt", "src/service-worker.js", "entropylab.html"]) {
      write(name, `${name} one\n`);
    }
    write("assets/extra.js", "extra\n");
    git(repoDir, "add", "-A");
    git(repoDir, "commit", "-qm", "one");
    const withExtra = git(repoDir, "rev-parse", "HEAD");
    // The extra file leaves the site: the tagged tree no longer carries it.
    git(repoDir, "rm", "-q", "assets/extra.js");
    git(repoDir, "commit", "-qm", "drop the extra file");
    const withoutExtra = git(repoDir, "rev-parse", "HEAD");
    write("robots.txt", "robots.txt two\n");
    git(repoDir, "add", "-A");
    git(repoDir, "commit", "-qm", "change robots.txt");
    const changedRobots = git(repoDir, "rev-parse", "HEAD");
    // What a rebuild commit does: only entropylab.html changes.
    write("entropylab.html", "entropylab.html two\n");
    git(repoDir, "add", "-A");
    git(repoDir, "commit", "-qm", "rebuild");
    const rebuild = git(repoDir, "rev-parse", "HEAD");
    const run = (footerCommit, tagCommit) =>
      spawnSync("bash", ["--noprofile", "--norc", "-c", block], {
        cwd: repoDir,
        env: { ...process.env, GITHUB_WORKSPACE: repoDir, FOOTER_COMMIT: footerCommit, TAG_COMMIT: tagCommit },
        encoding: "utf8",
      });
    {
      const result = run(changedRobots, rebuild);
      assert.equal(result.status, 0, `a rebuild commit changes only entropylab.html and passes\n${result.stdout}${result.stderr}`);
      assert.doesNotMatch(`${result.stdout}${result.stderr}`, /::warning/, "no annotation is reported");
      assert.doesNotMatch(`${result.stdout}${result.stderr}`, /::error/, "no error is reported");
    }
    {
      const result = run(rebuild, rebuild);
      assert.equal(result.status, 0, `the same commit for both passes\n${result.stdout}${result.stderr}`);
      assert.doesNotMatch(`${result.stdout}${result.stderr}`, /::warning/, "no annotation is reported");
      assert.doesNotMatch(`${result.stdout}${result.stderr}`, /::error/, "no error is reported");
    }
    {
      const result = run(withExtra, withoutExtra);
      assert.equal(result.status, 1, `a site file the tagged tree no longer carries is refused\n${result.stdout}${result.stderr}`);
      assert.match(`${result.stdout}${result.stderr}`, /::error title=Site files::the site files at the build source [0-9a-f]{40} differ from the tagged tree/, "the difference error names the build source");
      assert.match(`${result.stdout}${result.stderr}`, /^  site file: .*assets\/extra\.js/m, "the differing path is listed on a line that starts with the prefix");
      assert.doesNotMatch(`${result.stdout}${result.stderr}`, /::warning/, "no warning is reported");
      assert.doesNotMatch(`${result.stdout}${result.stderr}`, /git could not compare/, "a real difference is not reported as git failing");
    }
    {
      const result = run(withoutExtra, changedRobots);
      assert.equal(result.status, 1, `a changed site file is refused\n${result.stdout}${result.stderr}`);
      assert.match(`${result.stdout}${result.stderr}`, /::error title=Site files::the site files at the build source [0-9a-f]{40} differ from the tagged tree/, "the difference error names the build source");
      assert.match(`${result.stdout}${result.stderr}`, /^  site file: .*robots\.txt/m, "the changed path is listed on a line that starts with the prefix");
      assert.doesNotMatch(`${result.stdout}${result.stderr}`, /::warning/, "no warning is reported");
      assert.doesNotMatch(`${result.stdout}${result.stderr}`, /git could not compare/, "a real difference is not reported as git failing");
    }
    {
      const result = run("1".repeat(40), rebuild);
      assert.equal(result.status, 1, "a footer commit git cannot resolve is refused");
      assert.match(`${result.stdout}${result.stderr}`, /::error title=Site files::git could not compare the site files at the build source with the tagged tree \(exit [0-9]+\)/, "the refusal says git could not compare");
      assert.doesNotMatch(`${result.stdout}${result.stderr}`, /::warning/, "git failing is not reported as a difference");
    }
  } finally {
    rmSync(base, { recursive: true, force: true });
  }
});

// The list reads from the tagged tree to the files the deploy publishes: a
// file the build source carries and the tagged tree lacks is A, the reverse
// pair is D, a content change is M, and the legend comes with the difference
// error exactly once.
test("the site-file list reads from the tagged tree to the published files, with its legend exactly once", { skip: !gitAvailable && "needs bash and git" }, () => {
  const block = siteFilesBlock();
  const legend = "  site file list: A = published, not in the tagged tree; D = in the tagged tree, not published; M = published with other content";
  const base = mkdtempSync(join(tmpdir(), "site-files-direction-"));
  try {
    const git = (dir, ...args) => execFileSync("git", ["-C", dir, "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false", ...args], { encoding: "utf8" }).trim();
    const repoDir = join(base, "repo");
    execFileSync("git", ["init", "-q", repoDir]);
    const write = (name, content) => {
      mkdirSync(join(repoDir, dirname(name)), { recursive: true });
      writeFileSync(join(repoDir, name), content);
    };
    for (const name of ["robots.txt", "sitemap.xml", "llms.txt", "manifest.webmanifest", "assets/a.txt", "src/service-worker.js", "entropylab.html"]) {
      write(name, `${name} one\n`);
    }
    write("assets/extra.js", "extra\n");
    git(repoDir, "add", "-A");
    git(repoDir, "commit", "-qm", "one");
    const withExtra = git(repoDir, "rev-parse", "HEAD");
    git(repoDir, "rm", "-q", "assets/extra.js");
    git(repoDir, "commit", "-qm", "drop the extra file");
    const withoutExtra = git(repoDir, "rev-parse", "HEAD");
    write("robots.txt", "robots.txt two\n");
    git(repoDir, "add", "-A");
    git(repoDir, "commit", "-qm", "change robots.txt");
    const changedRobots = git(repoDir, "rev-parse", "HEAD");
    const run = (footerCommit, tagCommit) =>
      spawnSync("bash", ["--noprofile", "--norc", "-c", block], {
        cwd: repoDir,
        env: { ...process.env, GITHUB_WORKSPACE: repoDir, FOOTER_COMMIT: footerCommit, TAG_COMMIT: tagCommit },
        encoding: "utf8",
      });
    for (const [label, footerCommit, tagCommit, listed] of [
      ["the build source carries a file the tagged tree lacks", withExtra, withoutExtra, /^  site file: A\tassets\/extra\.js$/m],
      ["the tagged tree carries a file the build source lacks", withoutExtra, withExtra, /^  site file: D\tassets\/extra\.js$/m],
      ["a site file's content changed", withoutExtra, changedRobots, /^  site file: M\trobots\.txt$/m],
    ]) {
      const result = run(footerCommit, tagCommit);
      const output = `${result.stdout}${result.stderr}`;
      assert.equal(result.status, 1, `${label}: the difference is refused\n${output}`);
      assert.match(output, /::error title=Site files::the site files at the build source [0-9a-f]{40} differ from the tagged tree/, `${label}: the difference is an error`);
      assert.doesNotMatch(output, /::warning/, `${label}: no warning is reported`);
      assert.match(output, listed, `${label}: the differing path is listed with its letter`);
      assert.equal(output.split("\n").filter((line) => line === legend).length, 1, `${label}: the legend is in the output exactly once`);
    }
  } finally {
    rmSync(base, { recursive: true, force: true });
  }
});

// A file name that could begin a workflow command, or smuggle the older
// ##[...] command form into a line, reaches the log with every unsafe byte
// printed as ?: no file name can add a command to the known difference error.
test("the site-file list prints every unsafe byte of a file name as ?", { skip: !gitAvailable && "needs bash and git" }, async (t) => {
  const block = siteFilesBlock();
  const base = mkdtempSync(join(tmpdir(), "site-files-names-"));
  try {
    const git = (dir, ...args) => execFileSync("git", ["-C", dir, "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false", ...args], { encoding: "utf8" }).trim();
    const repoDir = join(base, "repo");
    execFileSync("git", ["init", "-q", repoDir]);
    const write = (name, content) => {
      mkdirSync(join(repoDir, dirname(name)), { recursive: true });
      writeFileSync(join(repoDir, name), content);
    };
    for (const name of ["robots.txt", "sitemap.xml", "llms.txt", "manifest.webmanifest", "assets/a.txt", "src/service-worker.js", "entropylab.html"]) {
      write(name, `${name} one\n`);
    }
    git(repoDir, "add", "-A");
    git(repoDir, "commit", "-qm", "one");
    const baseCommit = git(repoDir, "rev-parse", "HEAD");
    const run = (footerCommit, tagCommit) =>
      spawnSync("bash", ["--noprofile", "--norc", "-c", block], {
        cwd: repoDir,
        env: { ...process.env, GITHUB_WORKSPACE: repoDir, FOOTER_COMMIT: footerCommit, TAG_COMMIT: tagCommit },
        encoding: "utf8",
      });
    for (const name of ["assets/##[warning]x.txt", "assets/::error title=x::y.txt"]) {
      let namedCommit = null;
      try {
        git(repoDir, "reset", "-q", "--hard", baseCommit);
        write(name, "named\n");
        git(repoDir, "add", "-A");
        git(repoDir, "commit", "-qm", "add a file whose name needs sanitising");
        namedCommit = git(repoDir, "rev-parse", "HEAD");
      } catch {
        namedCommit = null;
      }
      await t.test(`a differing file named ${name} is refused, and its name reaches the log with the unsafe bytes as ?`, { skip: namedCommit === null && "the file system refuses the file name" }, () => {
        const result = run(namedCommit, baseCommit);
        const output = `${result.stdout}${result.stderr}`;
        assert.equal(result.status, 1, `the difference is refused\n${output}`);
        assert.match(output, /::error title=Site files::the site files at the build source [0-9a-f]{40} differ from the tagged tree/, "the difference is refused with the known error");
        assert.doesNotMatch(output, /##\[/, "the older command form never reaches the log");
        const errorStart = "::error title=Site files::the site files at the build source";
        const lines = output.split("\n");
        assert.equal(lines.filter((line) => line.startsWith(errorStart)).length, 1, "the known difference error is printed once");
        const remaining = lines.filter((line) => !line.startsWith(errorStart)).join("\n");
        assert.doesNotMatch(remaining, /::error|::warning/, "the known difference error is the only :: command in the output");
        const listed = output.split("\n").filter((line) => line.startsWith("  site file: "));
        assert.equal(listed.length, 1, "the one differing file is listed");
        assert.match(listed[0], /^  site file: [A-Z]\t[A-Za-z0-9._/? -]+$/, "the listed line holds only the status letter, the tab and safe bytes");
      });
    }
  } finally {
    rmSync(base, { recursive: true, force: true });
  }
});

// A listing that cannot be produced must not look like a complete one: with
// tr failing, the difference error is still printed, and the failed listing
// is an error that stops the job.
test("the site-file comparison refuses a listing it cannot produce", { skip: !gitAvailable && "needs bash and git" }, () => {
  const block = siteFilesBlock();
  const base = mkdtempSync(join(tmpdir(), "site-files-list-fails-"));
  try {
    const git = (dir, ...args) => execFileSync("git", ["-C", dir, "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false", ...args], { encoding: "utf8" }).trim();
    const repoDir = join(base, "repo");
    execFileSync("git", ["init", "-q", repoDir]);
    const write = (name, content) => {
      mkdirSync(join(repoDir, dirname(name)), { recursive: true });
      writeFileSync(join(repoDir, name), content);
    };
    for (const name of ["robots.txt", "sitemap.xml", "llms.txt", "manifest.webmanifest", "assets/a.txt", "src/service-worker.js", "entropylab.html"]) {
      write(name, `${name} one\n`);
    }
    git(repoDir, "add", "-A");
    git(repoDir, "commit", "-qm", "one");
    const oneCommit = git(repoDir, "rev-parse", "HEAD");
    write("robots.txt", "robots.txt two\n");
    git(repoDir, "add", "-A");
    git(repoDir, "commit", "-qm", "change robots.txt");
    const twoCommit = git(repoDir, "rev-parse", "HEAD");
    const bin = join(base, "bin");
    mkdirSync(bin);
    const tr = join(bin, "tr");
    writeFileSync(tr, ["#!/usr/bin/env bash", "exit 1", ""].join("\n"));
    chmodSync(tr, 0o755);
    const result = spawnSync("bash", ["--noprofile", "--norc", "-c", block], {
      cwd: repoDir,
      env: { ...process.env, PATH: `${bin}:${process.env.PATH}`, GITHUB_WORKSPACE: repoDir, FOOTER_COMMIT: twoCommit, TAG_COMMIT: oneCommit },
      encoding: "utf8",
    });
    const output = `${result.stdout}${result.stderr}`;
    assert.equal(result.status, 1, `a listing that fails stops the job\n${output}`);
    assert.match(output, /::error title=Site files::the site files at the build source [0-9a-f]{40} differ from the tagged tree/, "the difference error is still printed");
    assert.match(output, /::error title=Site files::the differing site files could not be listed/, "the failed listing is named as such");
    assert.doesNotMatch(output, /::warning/, "no warning is reported");
    assert.ok(result.stdout.indexOf("::error title=Site files::the site files at the build source") < result.stdout.indexOf("::error title=Site files::the differing site files could not be listed"), "the difference error was printed before the listing failed");
  } finally {
    rmSync(base, { recursive: true, force: true });
  }
});

test("the site-file listing keeps the comparison's order, sanitises before it prefixes, and is never swallowed or truncated", () => {
  const footer = steps(jobBlock(pagesRelease, "verify")).find((step) => step.startsWith("name: Check the footer names this release"));
  assert.ok(footer, "the footer step exists");
  const script = footer.split(/\n +run: \|\n/)[1]?.replace(/^ {10}/gm, "") ?? "";
  assert.equal(script.split("\n")[0], "set -euo pipefail", "the step's script begins with set -euo pipefail");
  const quiet = script.split("\n").find((line) => line.includes("diff --quiet")) ?? "";
  assert.ok(quiet.includes('diff --quiet "$FOOTER_COMMIT" "$TAG_COMMIT"'), "the comparison keeps the build source first, so exit 1 still means the trees differ");
  const listing = script.split("\n").find((line) => line.includes("diff --name-status")) ?? "";
  assert.ok(listing, "the listing pipeline is readable");
  assert.ok(listing.includes('diff --name-status "$TAG_COMMIT" "$FOOTER_COMMIT"'), "the listing reads from the tagged tree to the build source the deploy publishes");
  assert.doesNotMatch(listing, /\|\| true/, "a failed listing is never swallowed");
  assert.doesNotMatch(listing, /\bhead\b/, "the list is never truncated");
  const trAt = listing.indexOf("| LC_ALL=C tr ");
  assert.ok(trAt >= 0, "the listing's names are sanitised");
  assert.ok(trAt < listing.indexOf("| sed "), "tr sanitises the names before sed prefixes the lines");
});

// The worker-version capture of the verify job's "Build the site" step, run
// for real with a stub node first on PATH whose stdout, stderr and exit code
// come from the environment. A warning on the checker's stderr stays out of
// the version; a failed check reports the checker's stderr; a successful
// check whose output is not exactly 16 lowercase hex characters is refused.
test("the worker-version capture keeps stderr out of the version and refuses a bad version", { skip: !bash && "needs bash" }, () => {
  const build = steps(jobBlock(pagesRelease, "verify")).find((step) => step.startsWith("name: Build the site"));
  assert.ok(build, "the site is assembled in one step");
  const script = build.split(/\n +run: \|\n/)[1]?.replace(/^ {10}/gm, "") ?? "";
  const lines = script.split("\n");
  const at = lines.findIndex((line) => line === "CHECK_ERR=$(mktemp)");
  assert.ok(at >= 0, "the step captures the checker's stderr in a file");
  const capture = lines.findIndex((line, index) => index > at && line.startsWith("if PWA_VERSION=$("));
  assert.ok(capture > at, "the version capture follows the stderr file");
  // The block ends at the first later fi at the capture's own indentation;
  // the inner if ... fi is indented deeper and must not end the cut.
  const indent = lines[capture].match(/^ */)[0];
  const end = lines.findIndex((line, index) => index > at && line === `${indent}fi`);
  assert.ok(end > capture, "the capture block ends with a fi at the if's indentation");
  const cut = lines.slice(at, end + 1).join("\n");
  assert.ok(cut.includes("::error title=Service worker::release-worker-check returned a version that is not exactly 16 lowercase hex characters"), "the cut block carries the bad-version refusal");
  assert.ok(cut.includes('::error title=Service worker::$(cat "$CHECK_ERR")'), "the cut block carries the checker-failure refusal");
  const block = `${["set -euo pipefail", ...lines.slice(at, end + 1), 'printf \'VERSION=%s\\n\' "$PWA_VERSION"'].join("\n")}\n`;

  const base = mkdtempSync(join(tmpdir(), "worker-version-capture-"));
  try {
    const bin = join(base, "bin");
    mkdirSync(bin);
    const node = join(bin, "node");
    writeFileSync(node, [
      "#!/usr/bin/env bash",
      'printf \'%s\' "$STUB_STDOUT"',
      'printf \'%s\' "$STUB_STDERR" >&2',
      'exit "$STUB_EXIT"',
      "",
    ].join("\n"));
    chmodSync(node, 0o755);
    const workspace = join(base, "workspace");
    const runnerTemp = join(base, "runner-temp");
    const staticDir = join(base, "static");
    mkdirSync(workspace);
    mkdirSync(runnerTemp);
    mkdirSync(staticDir);
    const run = ({ stdout = "", stderr = "", exit = 0 } = {}) =>
      spawnSync("bash", ["--noprofile", "--norc", "-c", block], {
        cwd: base,
        env: { ...process.env, PATH: `${bin}:${process.env.PATH}`, GITHUB_WORKSPACE: workspace, RUNNER_TEMP: runnerTemp, STATIC: staticDir, TMPDIR: runnerTemp, STUB_STDOUT: stdout, STUB_STDERR: stderr, STUB_EXIT: String(exit) },
        encoding: "utf8",
      });
    {
      const result = run({ stdout: "0123456789abcdef", stderr: "(node:1) Warning: something harmless" });
      assert.equal(result.status, 0, `a good version passes\n${result.stdout}${result.stderr}`);
      assert.match(result.stdout, /^VERSION=0123456789abcdef$/m, "the version is the checker's stdout alone");
      assert.doesNotMatch(`${result.stdout}${result.stderr}`, /Warning/, "the checker's stderr stays in the capture file");
    }
    {
      const result = run({ exit: 1, stderr: "the worker is not the one the page names" });
      assert.equal(result.status, 1, "a failed check is refused");
      assert.match(`${result.stdout}${result.stderr}`, /::error title=Service worker::the worker is not the one the page names/, "the refusal reports the checker's stderr");
    }
    for (const [label, stdout] of [["uppercase", "0123456789ABCDEF"], ["15 characters", "0123456789abcde"], ["empty stdout", ""]]) {
      const result = run({ stdout });
      assert.equal(result.status, 1, `${label}: a version that is not exactly 16 lowercase hex characters is refused`);
      assert.match(`${result.stdout}${result.stderr}`, /::error title=Service worker::release-worker-check returned a version that is not exactly 16 lowercase hex characters/, label);
    }
  } finally {
    rmSync(base, { recursive: true, force: true });
  }
});
