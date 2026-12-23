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

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (path) => readFileSync(join(root, path), "utf8");

const workflows = readdirSync(join(root, ".github/workflows"))
  .filter((name) => /\.ya?ml$/.test(name))
  .map((name) => ({ name, text: read(`.github/workflows/${name}`) }));

const jobBlock = (workflow, name) =>
  workflow.match(new RegExp(`^  ${name}:\\n[\\s\\S]*?(?=^  [a-z0-9_-]+:\\n|(?![\\s\\S]))`, "m"))?.[0] ?? "";
const steps = (job) => job.split(/^ {6}- /m).slice(1);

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
  assert.ok(resolve.includes('[ "$TAG_COMMIT" != "$RUN_SHA" ]'), "the tag must still be the commit Release assets checked");
  assert.doesNotMatch(resolve.split("run: |")[1] ?? "", /\$\{\{/, "the script interpolates no expression: the tag reaches it only through env");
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
  for (const needle of ["releases/tags/$TAG", "releases/latest", "commits/$TAG", "needs.verify.outputs.tag-commit"]) {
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

test("the release tag must be on the default branch", () => {
  const resolve = steps(jobBlock(pagesRelease, "verify")).find((step) => step.startsWith("name: Resolve the release"));
  assert.ok(resolve, "the release is resolved first");
  assert.ok(resolve.includes("DEFAULT_BRANCH: ${{ github.event.repository.default_branch }}"), "the branch name reaches the script through env, never interpolated");
  const check = 'git merge-base --is-ancestor "$TAG_COMMIT" "refs/remotes/origin/$DEFAULT_BRANCH"';
  assert.ok(resolve.includes(check), "the tag's commit must be an ancestor of the default branch's head");
  assert.ok(resolve.includes("::error title=Release tag::$TAG is not on the default branch"), "a tag off the default branch is refused");
  const script = resolve.split("run: |")[1] ?? "";
  assert.ok(script.indexOf(check) > script.indexOf("TAG_COMMIT=$(git rev-parse"), "the check runs after the tag is resolved");
  assert.ok(script.indexOf(check) < script.indexOf('echo "tag-commit=$TAG_COMMIT" >> "$GITHUB_OUTPUT"'), "the check runs before the outputs are written");
  assert.doesNotMatch(script, /\$\{\{/, "the script interpolates no expression");
});

// The ancestor block of "Resolve the release", run for real in a temporary
// repository: the gh api calls around it are cut away, so no network is
// involved. A tag on the default branch passes; a tag on a commit the default
// branch does not contain fails.
const gitAvailable = bash && spawnSync("git", ["--version"], { stdio: "ignore" }).status === 0;

test("the ancestor check passes a tag on the default branch and refuses one off it", { skip: !gitAvailable && "needs bash and git" }, () => {
  const resolve = steps(jobBlock(pagesRelease, "verify")).find((step) => step.startsWith("name: Resolve the release"));
  const script = resolve.split(/\n +run: \|\n/)[1]?.replace(/^ {10}/gm, "") ?? "";
  const lines = script.split("\n");
  const at = lines.findIndex((line) => line.startsWith("if ! git merge-base --is-ancestor"));
  assert.ok(at >= 0, "the step has the ancestor check");
  const end = lines.findIndex((line, index) => index > at && line === "fi");
  assert.ok(end > at, "the ancestor check is a complete if block");
  const block = `${["set -euo pipefail", ...lines.slice(at, end + 1)].join("\n")}\n`;

  const dir = mkdtempSync(join(tmpdir(), "release-tag-ancestor-"));
  try {
    const git = (...args) => execFileSync("git", ["-C", dir, "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false", ...args], { encoding: "utf8" }).trim();
    git("init", "-q");
    git("symbolic-ref", "HEAD", "refs/heads/rock");
    writeFileSync(join(dir, "file"), "one\n");
    git("add", "-A");
    git("commit", "-qm", "one");
    git("tag", "v1.0.0");
    git("checkout", "-q", "-b", "side");
    writeFileSync(join(dir, "file"), "two\n");
    git("add", "-A");
    git("commit", "-qm", "two");
    git("tag", "v9.9.9");
    git("checkout", "-q", "rock");
    // The checkout the job runs leaves the default branch under this ref.
    git("update-ref", "refs/remotes/origin/rock", "rock");
    const run = (tag) => {
      const commit = git("rev-parse", `refs/tags/${tag}^{commit}`);
      return spawnSync("bash", ["--noprofile", "--norc", "-c", block], { cwd: dir, env: { ...process.env, TAG: tag, TAG_COMMIT: commit, DEFAULT_BRANCH: "rock" }, encoding: "utf8" });
    };
    const good = run("v1.0.0");
    assert.equal(good.status, 0, `a tag on the default branch passes\n${good.stdout}${good.stderr}`);
    const bad = run("v9.9.9");
    assert.equal(bad.status, 1, "a tag on a commit the default branch does not contain is refused");
    assert.match(`${bad.stdout}${bad.stderr}`, /v9\.9\.9 is not on the default branch/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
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
});

// The deploy job's whole recheck script, run for real with a stub gh first on
// PATH: no network, no real gh. The stub answers by the API path it is called
// with and appends every call to a log; the compare answer is FAKE_STATUS, or
// a failed call when FAKE_STATUS is "fail".
test("the deploy's recheck deploys only while the tag stays on the default branch", { skip: !bash && "needs bash" }, () => {
  const recheck = steps(jobBlock(pagesRelease, "deploy")).find((step) => step.startsWith("name: Check the release again"));
  assert.ok(recheck, "the release is checked again at the last moment");
  const script = recheck.split(/\n +run: \|\n/)[1]?.replace(/^ {10}/gm, "");
  assert.ok(script, "the step runs a script");
  const tag = "v1.2.3";
  const commit = "0123456789abcdef0123456789abcdef01234567";
  const dir = mkdtempSync(join(tmpdir(), "deploy-recheck-"));
  try {
    const log = join(dir, "gh-calls.txt");
    const stub = join(dir, "gh");
    writeFileSync(stub, [
      "#!/usr/bin/env bash",
      'printf \'%s\\n\' "$*" >> "$GH_LOG"',
      'case "$2" in',
      '  *releases/tags/*) echo "false false" ;;',
      '  *releases/latest) echo "$TAG" ;;',
      '  *commits/*) echo "$TAG_COMMIT" ;;',
      '  *compare/*) [ "$FAKE_STATUS" = "fail" ] && exit 1; printf \'%s\\n\' "$FAKE_STATUS" ;;',
      "  *) exit 1 ;;",
      "esac",
      "",
    ].join("\n"));
    chmodSync(stub, 0o755);
    const run = (status) =>
      spawnSync("bash", ["--noprofile", "--norc", "-c", script], {
        cwd: dir,
        env: { ...process.env, PATH: `${dir}:${process.env.PATH}`, GH_LOG: log, GITHUB_REPOSITORY: "owner/repo", TAG: tag, TAG_COMMIT: commit, DEFAULT_BRANCH: "rock", FAKE_STATUS: status },
        encoding: "utf8",
      });
    for (const status of ["ahead", "identical"]) {
      const result = run(status);
      assert.equal(result.status, 0, `compare status ${status}: the deploy proceeds\n${result.stdout}${result.stderr}`);
    }
    for (const status of ["behind", "diverged", "", "fail"]) {
      const result = run(status);
      assert.equal(result.status, 1, `compare status ${JSON.stringify(status)}: the deploy is refused\n${result.stdout}${result.stderr}`);
      assert.match(`${result.stdout}${result.stderr}`, /is no longer on the default branch/, `compare status ${JSON.stringify(status)} names the refusal`);
    }
    assert.match(readFileSync(log, "utf8"), new RegExp(`compare/${commit}\\.\\.\\.rock`), "gh was asked to compare the tag commit against the default branch");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
