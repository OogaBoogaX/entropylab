// Toolchain pins must agree across the files that carry them, or
// "reproducible build" quietly means something different depending on where
// it runs: the CI workflow's NODE_VERSION drives every GitHub job, the
// Dockerfile's ARG NODE_VERSION drives the dev image, and each crate's
// rust-toolchain.toml drives `npm run build:wasm` (the image's
// `rustup target add --toolchain` must name the same channel). This suite
// owns the agreement; the pins themselves live in those files.
// Run with `npm test` (part of the default suite).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const read = (path) => readFileSync(join(root, path), "utf8");

// The crates build-wasm compiles, derived from the build script itself so a
// crate added there without the matching pins fails here rather than
// drifting past a hard-coded list.
const buildCrates = () => [...read("scripts/build-wasm.mjs").matchAll(/^\s+dir: "([^"]+)",$/gm)].map((m) => m[1]);

test("the CI workflow and the Dockerfile pin the same exact Node version", () => {
  const workflow = read(".github/workflows/ci-cd.yml").match(/^  NODE_VERSION: "([^"]+)"$/m);
  const dockerfile = read("Dockerfile").match(/^ARG NODE_VERSION=v(.+)$/m);
  assert.ok(workflow, "ci-cd.yml carries an exact NODE_VERSION pin");
  assert.ok(dockerfile, "Dockerfile carries ARG NODE_VERSION");
  assert.equal(workflow[1], dockerfile[1]);
});

// Every workflow that runs the toolchain must pin the same exact Node version
// as ci-cd.yml: a floating major (translate.yml carried "22") makes the
// translation jobs run a different Node than the builds they feed.
test("every workflow pins the same exact Node version", () => {
  const canonical = read(".github/workflows/ci-cd.yml").match(/^  NODE_VERSION: "([^"]+)"$/m)[1];
  for (const path of [".github/workflows/translate.yml", ".github/workflows/jev-adversarial.yml"]) {
    const pin = read(path).match(/^  NODE_VERSION: "([^"]+)"$/m);
    assert.ok(pin, `${path} carries an exact NODE_VERSION pin`);
    assert.equal(pin[1], canonical, `${path} drifts from ci-cd.yml's Node pin`);
  }
});

test("all WASM crates and the dev image pin the same Rust channel", () => {
  const channels = buildCrates().map((crate) => {
    const channel = read(`${crate}/rust-toolchain.toml`).match(/^channel = "([^"]+)"$/m);
    assert.ok(channel, `${crate}/rust-toolchain.toml pins a channel`);
    return channel[1];
  });
  assert.equal(new Set(channels).size, 1, "the three crates pin one channel");
  const image = read("Dockerfile").match(/--toolchain (\S+)/);
  assert.ok(image, "Dockerfile adds the wasm target for an explicit toolchain");
  assert.equal(image[1], channels[0]);
});

// #527: the warm-up must pre-fetch every crate's dependency graph, and the
// shared CARGO_HOME must be writable by the image's default user — otherwise
// the documented `docker compose run dev npm run build:wasm` needs network
// and dies on the root-owned registry, which CI never sees (it runs as root).
// The crate list comes from build-wasm.mjs, so a crate added there without a
// warm-up fails here.
test("the dev image pre-fetches every crate and chowns the cargo home to dev", () => {
  const dockerfile = read("Dockerfile");
  const block = dockerfile.match(/RUN cd (\/warm\/\S+) \\\n[\s\S]*?cargo fetch/);
  assert.ok(block, "the image warms the cargo registry before switching to dev");
  const fetched = [block[1], ...[...dockerfile.matchAll(/&& cd (\/warm\/\S+) \\\n\s*&& cargo fetch/g)].map((m) => m[1])];
  for (const crate of buildCrates()) {
    const warmDir = dockerfile.match(new RegExp(`^COPY ${crate}/ (/warm/\\S+)/$`, "m"));
    assert.ok(warmDir, `Dockerfile copies ${crate} into the warm-up`);
    assert.ok(fetched.includes(warmDir[1]), `${crate}'s dependency graph is cargo-fetched in the warm-up`);
  }
  const chown = dockerfile.match(/^RUN chown -R dev:dev (.+?)( && .*)?$/m);
  assert.ok(chown, "the image chowns shared caches to the dev user");
  assert.match(chown[1], /\/usr\/local\/npm-cache/);
  assert.match(chown[1], /\/usr\/local\/cargo/, "CARGO_HOME is writable by dev (issue #527)");
});

test("the dev image pins linux/amd64, one Ubuntu snapshot, and exact clang", () => {
  const dockerfile = read("Dockerfile");
  assert.match(dockerfile, /^FROM --platform=linux\/amd64 ubuntu:24\.04@sha256:496754492fb28b4d3049432f2ca787449331e23fb14f0dd3fffea86bf5a93eb4$/m);
  assert.doesNotMatch(dockerfile, /sha256:69cecf4bbf72d2d44a9eef1b71fb98c7fb973d78af11399deccef19beb008ad9/, "the multi-arch index is not a clang pin");
  assert.match(dockerfile, /^ARG UBUNTU_SNAPSHOT=20260916T000000Z$/m);
  assert.match(dockerfile, /snapshot\.ubuntu\.com\/ubuntu\/\$\{UBUNTU_SNAPSHOT\}/);
  assert.match(dockerfile, /^ARG CLANG_VERSION=1:18\.0-59~exp2$/m);
  assert.match(dockerfile, /^ARG CLANG18_VERSION=1:18\.1\.3-1ubuntu1$/m);
  assert.match(dockerfile, /"clang=\$\{CLANG_VERSION\}"/);
  assert.match(dockerfile, /"clang-18=\$\{CLANG18_VERSION\}"/);
  // clang-18 pins libllvm18 and friends with `=` but only lower-bounds
  // libclang-cpp18, which the clang binary links.
  assert.match(dockerfile, /"libclang-cpp18=\$\{CLANG18_VERSION\}"/);
  assert.match(dockerfile, /snapshot="https:\/\/snapshot\.ubuntu\.com\/ubuntu\/\$\{UBUNTU_SNAPSHOT\}"/, "the snapshot is fetched over https");
  assert.doesNotMatch(dockerfile, /http:\/\/snapshot\.ubuntu\.com/, "the snapshot service is served over https");
});

test("the snapshot bootstrap skips TLS peer checks for ca-certificates only, and fails loudly", () => {
  const dockerfile = read("Dockerfile");
  // The base image has no CA bundle. Only the first index fetch and the
  // ca-certificates install may skip peer checks (apt's InRelease signature
  // check still covers both); every later apt call verifies TLS.
  const unverified = (dockerfile.match(/^.*Verify-Peer=false.*$/gm) ?? []).map((line) => line.trim());
  assert.deepEqual(unverified, [
    "apt-get -o Acquire::https::Verify-Peer=false update --error-on=any; \\",
    "apt-get -o Acquire::https::Verify-Peer=false install -y --no-install-recommends \\",
  ]);
  assert.match(dockerfile, /Verify-Peer=false install -y --no-install-recommends \\\n\s+ca-certificates; \\\n\s+apt-get update --error-on=any; \\\n/);
  assert.doesNotMatch(dockerfile, /apt\.conf/, "the bootstrap option must not persist into apt configuration");
  // Without --error-on=any a failed index fetch is only a warning, and the
  // build dies later on "Unable to locate package" (exit 100).
  assert.match(dockerfile, /^\s+apt-get update --error-on=any; \\$/m);
  // A sources file the sed does not fully rewrite must stop the build rather
  // than install from the live archive.
  assert.match(dockerfile, /pinned=\$\(grep -c "\^URIs: \$\{snapshot\}\/\*\$" "\$sources" \|\| true\)/);
  assert.match(dockerfile, /if \[ "\$uris" -eq 0 \] \|\| \[ "\$pinned" -ne "\$uris" \]; then/);
});

test("build-wasm compiles inside that image and stamps the commit time", () => {
  const workflow = read(".github/workflows/ci-cd.yml");
  const job = workflow.match(/^  build-wasm:\n[\s\S]*?(?=^  [\w-]+:)/m)?.[0] ?? "";
  assert.match(job, /platforms: linux\/amd64/);
  // A real command line inside the container script, not a mention of it.
  assert.match(job, /docker run --rm --platform linux\/amd64 [\s\S]*?entropylab-dev:local[\s\S]*?^ +npm run build:wasm$/m);
  assert.match(job, /safe\.directory \/workspace/);
  assert.doesNotMatch(job, /rm -rf/, "the runner must not delete root-owned target directories");
  const source = read("scripts/build-wasm.mjs");
  assert.match(source, /safe\.directory=\*/);
  assert.match(source, /SOURCE_DATE_EPOCH/);
  assert.match(source, /--format=%ct/);
});

test("reproduce compares a second in-image build with the bytes the candidate publishes", () => {
  const workflow = read(".github/workflows/ci-cd.yml");
  const reproduce = workflow.match(/^  reproduce:\n[\s\S]*?(?=^  [\w-]+:)/m)?.[0] ?? "";
  assert.match(reproduce, /^    needs: \[build-wasm\]/m);
  assert.match(reproduce, /name: entropylab-wasm/);
  assert.match(reproduce, /diff \/tmp\/wasm-first\.hashes \/tmp\/wasm-published\.hashes/);
  assert.match(reproduce, /--platform linux\/amd64/);
});

// upload-artifact roots a multi-file artifact at the least common ancestor of
// its paths (actions/upload-artifact, src/shared/search.ts), and
// download-artifact extracts a named artifact straight into `path`. This
// models that layout so every job that downloads the WASM modules reads them
// where they actually land, not where the upload found them.
function artifactEntries(paths) {
  const split = paths.map((path) => path.split("/"));
  let depth = 0;
  while (split.every((parts) => depth < parts.length - 1 && parts[depth] === split[0][depth])) depth += 1;
  return split.map((parts) => parts.slice(depth).join("/"));
}
const workflowJob = (workflow, name) =>
  workflow.match(new RegExp(`^  ${name}:\\n[\\s\\S]*?(?=^  [\\w-]+:|(?![\\s\\S]))`, "m"))?.[0] ?? "";
const workflowSteps = (job) => job.match(/^      - [\s\S]*?(?=^      - |(?![\s\S]))/gm) ?? [];
const artifactStep = (job, action) =>
  workflowSteps(job).find((step) => step.includes(`actions/${action}@`) && /^\s+name: entropylab-wasm$/m.test(step)) ?? "";

test("the uploaded WASM modules land where every downstream job reads them", () => {
  const workflow = read(".github/workflows/ci-cd.yml");
  const uploaded = artifactStep(workflowJob(workflow, "build-wasm"), "upload-artifact")
    .match(/path: \|\n((?: {12}\S+\n)+)/)?.[1].trim().split(/\s+/) ?? [];
  assert.deepEqual(uploaded, ["src/js/entropylab-wasm-b64.js", "src/js/psbt-wasm-b64.js", "src/js/vanity-wasm-b64.js", "src/js/qr-wasm-b64.js"]);
  const entries = artifactEntries(uploaded);
  assert.deepEqual(entries, ["entropylab-wasm-b64.js", "psbt-wasm-b64.js", "vanity-wasm-b64.js", "qr-wasm-b64.js"], "the artifact is rooted at src/js");
  const downloadDir = (name) => artifactStep(workflowJob(workflow, name), "download-artifact").match(/^\s+path: (\S+)$/m)?.[1];
  // The site build compiles from the committed modules and must not download this artifact.
  assert.equal(artifactStep(workflowJob(workflow, "build"), "download-artifact"), "", "build must not download entropylab-wasm");
  // reproduce hashes them inside the container, through the /workspace mount.
  const reproduce = workflowJob(workflow, "reproduce");
  for (const entry of entries) {
    const landed = `/workspace/${downloadDir("reproduce")}/${entry}`;
    assert.ok(reproduce.includes(`${landed} `) || reproduce.includes(`${landed}\n`), `reproduce must hash ${landed}, where the download puts it`);
  }
});

// The artifact, timestamp, and OTS jobs push directly to rock. Once rock is
// protected (required status checks for the translation gate), GITHUB_TOKEN
// pushes are rejected, so each of those jobs must push with the maintainer
// token instead — an admin bypass while enforce_admins is off. Without this,
// the release pipeline breaks the moment protection is re-applied.
test("every job that pushes to rock uses the maintainer push token", () => {
  for (const workflow of [read(".github/workflows/ci-cd.yml"), read(".github/workflows/ots-upgrade.yml")]) {
    const pushes = workflow.match(/git -c http\.https:\/\/github\.com\/\.extraheader=/g) || [];
    const rawPushes = workflow.match(/^\s+git push$/gm) || [];
    assert.equal(rawPushes.length, 0, "a bare git push to rock remains — it would be rejected under protection");
    assert.ok(pushes.length > 0, "expected at least one protected push site");
  }
});

test("the dev image verifies every remote tool download against a pinned digest", () => {
  const dockerfile = read("Dockerfile");
  assert.match(dockerfile, /^ARG NODE_SHA256=[0-9a-f]{64}$/m);
  assert.match(dockerfile, /^ARG FIREFOX_SHA512=[0-9a-f]{128}$/m);
  assert.match(dockerfile, /^ARG RUSTUP_INIT_SHA256=[0-9a-f]{64}$/m);
  assert.match(dockerfile, /echo "\$\{NODE_SHA256\}  node-\$\{NODE_VERSION\}-linux-x64\.tar\.xz" \| sha256sum -c -/);
  assert.match(dockerfile, /echo "\$\{FIREFOX_SHA512\}  firefox-\$\{FIREFOX_VERSION\}\.tar\.xz" \| sha512sum -c -/);
  assert.match(dockerfile, /echo "\$\{RUSTUP_INIT_SHA256\}  rustup-init" \| sha256sum -c -/);
  assert.doesNotMatch(dockerfile, /curl -fsS https:\/\/sh\.rustup\.rs \| sh/, "rustup is installed from a verified binary");
  // A versioned archive URL keeps the pinned hash valid across rustup
  // releases; the dist/ URL serves whatever release is current.
  assert.match(dockerfile, /^ARG RUSTUP_VERSION=\d+\.\d+\.\d+$/m);
  assert.match(dockerfile, /rustup\/archive\/\$\{RUSTUP_VERSION\}\/x86_64-unknown-linux-gnu\/rustup-init/, "rustup-init comes from the versioned archive");
  assert.doesNotMatch(dockerfile, /rustup\/dist\/x86_64-unknown-linux-gnu\/rustup-init/, "the rolling dist URL defeats the hash pin on the next rustup release");
  assert.match(dockerfile, /EB4C1BFD4F042F6DDDCCEC917721F63BD38B4796/, "the Chrome signing key fingerprint is pinned");
  // apt trusts every primary in a signed-by keyring, so the key file must
  // hold exactly one primary, not only contain the pinned one.
  assert.match(dockerfile, /\[ "\$\(gpg --show-keys --with-colons \/usr\/share\/keyrings\/google-chrome\.gpg \| grep -c '\^pub:'\)" = "1" \]/, "the Chrome keyring must contain exactly one primary key");
});

test("attestation permissions stay on the push-only job", () => {
  const workflow = read(".github/workflows/ci-cd.yml");
  const job = (name) => workflow.match(new RegExp(`^  ${name}:\\n[\\s\\S]*?(?=^  [\\w-]+:)`, "m"))?.[0] ?? "";
  const build = job("build");
  assert.ok(build, "the build job exists");
  assert.doesNotMatch(build, /id-token: write|attestations: write/, "a PR build must not hold attestation permissions");
  assert.match(build, /persist-credentials: false/, "the PR build checkout must not persist its token");
  // Every job that runs on a pull request (all but the push-only ones:
  // attest, artifact, timestamp, deploy) keeps GITHUB_TOKEN out of the
  // checkout. There is no reason for a PR-run checkout to hold it.
  const pushOnly = new Set(["attest", "artifact", "timestamp", "deploy"]);
  const jobsBlock = workflow.slice(workflow.indexOf("\njobs:"));
  for (const name of jobsBlock.match(/^  [a-z][a-z-]*(?=:\n)/gm).map((s) => s.trim())) {
    if (pushOnly.has(name)) continue;
    const block = job(name);
    const checkouts = block.split(/(?=uses: actions\/checkout@[0-9a-f]{40})/).filter((s) => s.startsWith("uses: actions/checkout@"));
    for (const checkout of checkouts) {
      assert.match(checkout, /persist-credentials: false/, `${name} must not persist the checkout token`);
    }
  }
  const attest = job("attest");
  assert.ok(attest, "a separate attestation job exists");
  assert.match(attest, /github\.ref == 'refs\/heads\/rock' && github\.event_name == 'push'/);
  assert.match(attest, /id-token: write/);
  assert.match(attest, /attestations: write/);
  assert.match(attest, /subject-path: candidate\/entropylab\.html/);
});

// The scheduled workflows hold secrets (the adversarial API key, the
// translation LLM secret, the App private key) and run unattended. Their
// checkouts persisted the job's GITHUB_TOKEN into .git/config — one more
// live credential a compromised step could read. Nothing in either workflow
// pushes with that credential (translate's publish job mints its own App
// token), so it must not survive the checkout. release-assets.yml runs pip
// install and node scripts after its checkout, and its only authenticated
// step (gh release download) takes the token through GH_TOKEN env, so the
// persisted credential buys a compromised wheel or script nothing but a
// live contents:read token — it must not survive that checkout either.
test("the scheduled and release workflows' checkouts do not persist their tokens", () => {
  for (const path of [".github/workflows/jev-adversarial.yml", ".github/workflows/translate.yml", ".github/workflows/release-assets.yml"]) {
    const blocks = read(path).split(/\n(?=      - uses: actions\/checkout@)/).slice(1)
      .map((block) => block.split(/\n(?=      - )/)[0]);
    assert.ok(blocks.length > 0, `${path} has checkout steps`);
    for (const block of blocks) assert.match(block, /persist-credentials: false/, `${path}: a checkout persists the job's token`);
  }
  // pages-release.yml names its steps, so its checkouts are found step by step.
  const pagesCheckouts = read(".github/workflows/pages-release.yml").split(/\n(?=      - )/)
    .filter((step) => /^\s+uses: actions\/checkout@/m.test(step));
  assert.ok(pagesCheckouts.length >= 2, "pages-release.yml has its checkout steps");
  for (const step of pagesCheckouts) assert.match(step, /persist-credentials: false/, "pages-release.yml: a checkout persists the job's token");
  // Dropping the persisted credential only stays safe while release-assets
  // authenticates its one gh call through env and pushes nothing itself.
  const release = read(".github/workflows/release-assets.yml");
  assert.match(release, /GH_TOKEN: \$\{\{ github\.token \}\}/, "release-assets.yml: gh must authenticate through GH_TOKEN env, not .git/config");
  assert.doesNotMatch(release, /git push/, "release-assets.yml: no step may push with the checkout's credential");
});

// The calculator page holds seeds and passphrases. Without this, Android's
// autofill framework (API 26+) may be offered the WebView's fields, so the
// WebView and everything inside it must be excluded from autofill.
test("the Android wrapper excludes the calculator WebView from autofill", () => {
  const layout = read("android/app/src/main/res/layout/activity_main.xml");
  const webview = layout.match(/<WebView[\s\S]*?\/>/)?.[0];
  assert.ok(webview, "activity_main.xml declares the WebView");
  assert.match(webview, /android:id="@\+id\/page"/);
  assert.match(webview, /android:importantForAutofill="noExcludeDescendants"/, "the WebView must exclude itself and its descendants from autofill");
});

// The wrapper has no file chooser, download listener or print bridge, so file
// import, blob downloads and print silently do nothing inside it. The README
// must say so and point to the offline HTML, and the claim must stay true:
// wiring any of those up has to update this note too.
test("the Android README documents that file import, downloads and print are unavailable", () => {
  const readme = read("android/README.md");
  const section = readme.match(/^## Not available in the wrapper\n[\s\S]*?(?=^## )/m)?.[0];
  assert.ok(section, "android/README.md has a 'Not available in the wrapper' section");
  assert.match(section, /\*\*File import\.\*\*[^\n]*<input type="file">/);
  assert.match(section, /\*\*Downloads\.\*\*[^\n]*wallet\.dat[^\n]*PSBT[^\n]*recovery-sheet/);
  assert.match(section, /\*\*Print\.\*\*/);
  assert.match(section, /use the offline HTML/);
  const activity = read("android/app/src/main/java/online/entropylab/android/MainActivity.java");
  assert.doesNotMatch(activity, /onShowFileChooser|setDownloadListener|addJavascriptInterface|PrintManager|createPrintDocumentAdapter/, "the wrapper now handles files, downloads or print; update android/README.md");
});

// The Android wrapper job runs ./gradlew and its jar after checkout, so the
// checkout must not leave GITHUB_TOKEN in .git/config, and the committed
// gradle-wrapper.jar (the program that enforces distributionSha256Sum) must be
// validated against Gradle's published checksums before it runs.
test("the Android wrapper workflow drops its token and validates the Gradle wrapper first", () => {
  const workflow = read(".github/workflows/android-wrapper.yml");
  const checkouts = workflow.split(/\n(?=      - uses: actions\/checkout@)/).slice(1).map((block) => block.split(/\n(?=      - )/)[0]);
  assert.ok(checkouts.length > 0, "android-wrapper.yml has a checkout step");
  for (const block of checkouts) assert.match(block, /persist-credentials: false/, "android-wrapper.yml: a checkout persists the job's token");
  const validate = workflow.search(/uses: gradle\/actions\/wrapper-validation@[0-9a-f]{40}/);
  const gradlew = workflow.indexOf("./gradlew");
  assert.ok(validate > 0, "the Gradle wrapper-validation action is pinned to a commit SHA");
  assert.ok(gradlew > validate, "wrapper validation runs before ./gradlew");
});

// Gradle 8.11.1 cannot run on the Java 25 default of newer hosted runners.
// Select the installed JDK 21 before either Java checks or Gradle can run.
test("the Android wrapper workflow selects JDK 21 before Java and Gradle", () => {
  const workflow = read(".github/workflows/android-wrapper.yml");
  const steps = workflowSteps(workflowJob(workflow, "apk"));
  const select = steps.findIndex((step) => step.includes("JAVA_HOME_21_X64"));
  assert.ok(select >= 0, "the workflow must select JDK 21 instead of the runner default");
  assert.ok(select < steps.findIndex((step) => step.includes("javac --release")));
  assert.ok(select < steps.findIndex((step) => step.includes("./gradlew")));
  assert.ok(steps[select].includes('test -x "${JAVA_HOME_21_X64:?JDK 21 is required}/bin/java"'), "a missing JDK must fail instead of falling back");
  assert.ok(steps[select].includes('echo "JAVA_HOME=$JAVA_HOME_21_X64" >> "$GITHUB_ENV"'), "Gradle uses JAVA_HOME");
  assert.ok(steps[select].includes('echo "$JAVA_HOME_21_X64/bin" >> "$GITHUB_PATH"'), "Java checks use PATH");
});

// The Bitcoin Core interop job downloads a real node to test the exported
// wallets and descriptors against. That binary is a supply-chain input like
// the dev image's downloads above: pinned by digest, verified with
// sha256sum -c, and never extracted — let alone run — before the hash check.
// And because a runner whose bitcoind vanished would silently skip every
// interop test, the job must set REQUIRE_BITCOIND=1 so the harness fails
// instead, and it must gate a merge like the other behavioral test jobs.
test("the Bitcoin Core interop job verifies the pinned bitcoind download before using it", () => {
  const workflow = read(".github/workflows/ci-cd.yml");
  const job = workflowJob(workflow, "test-bitcoind");
  assert.ok(job, "the test-bitcoind CI job exists");
  assert.match(job, /^    name: Bitcoin Core interop$/m);
  assert.match(job, /^      BITCOIN_CORE_VERSION: "32\.1"$/m);
  assert.match(job, /^      BITCOIN_CORE_SHA256: "61545c17c3120fb7412f896d248b11993af04ec8817aad3649c55b2afb044963"$/m);
  assert.match(job, /curl -fsSL -o "bitcoin-\$\{BITCOIN_CORE_VERSION\}-x86_64-linux-gnu\.tar\.gz" "https:\/\/bitcoincore\.org\/bin\/bitcoin-core-\$\{BITCOIN_CORE_VERSION\}\/bitcoin-\$\{BITCOIN_CORE_VERSION\}-x86_64-linux-gnu\.tar\.gz"/);
  assert.match(job, /echo "\$\{BITCOIN_CORE_SHA256\}  bitcoin-\$\{BITCOIN_CORE_VERSION\}-x86_64-linux-gnu\.tar\.gz" \| sha256sum -c -/);
  // Anchor on the step itself: the env comment above the steps also names
  // bitcoincore.org, so indexOf("bitcoincore.org") would find the comment.
  const download = job.indexOf("curl -fsSL -o \"bitcoin-");
  const verify = job.indexOf("sha256sum -c");
  const extract = job.indexOf("tar -xzf");
  const run = job.indexOf("REQUIRE_BITCOIND=1 node --test --test-concurrency=1");
  assert.ok(download !== -1 && verify > download, "the download is verified");
  assert.ok(extract > verify, "the archive is extracted only after the hash check");
  assert.ok(run > extract, "the binaries run only after the verified extraction");
  // One file at a time: concurrent --version probes flaked in CI (PR #818).
  assert.match(job, /REQUIRE_BITCOIND=1 node --test --test-concurrency=1 test\/wallet-export\.test\.mjs test\/msig-wallet-output\.test\.mjs test\/core-importdescriptors\.test\.mjs/);
  // The job gates a merge exactly like the other behavioral test gates.
  const needsOf = (name) => workflowJob(workflow, name).match(/^    needs: \[([^\]]+)\]$/m)?.[1] ?? "";
  assert.ok(needsOf("artifact").split(", ").includes("test-bitcoind"), "the artifact job must need the interop job");
  assert.ok(needsOf("preview").split(", ").includes("test-bitcoind"), "the preview deploy must need the interop job");
});
