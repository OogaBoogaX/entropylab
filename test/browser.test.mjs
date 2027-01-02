// Runs the assembled application in headless Firefox, Chrome/Chromium, and
// Microsoft Edge against a local Node.js HTTP server and validates the
// BIP39/BIP32 vectors, input sanitization, same-origin network behavior,
// hosted presentation, and recovery-sheet exports. The in-page
// instrumentation and suite live alongside this harness.
// Each engine that is installed runs the full battery; engines that are not
// are skipped with a reason (at least one must be present). Binary
// resolution: FIREFOX_BINARY / CHROME_BINARY (or CHROMIUM_BINARY) /
// EDGE_BINARY, then the usual platform locations.
// Run with `npm run test:browser` or `npm test`.
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawn, spawnSync } from "node:child_process";
import { createServer } from "node:http";
import {
  closeSync,
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readFileSync,
  realpathSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { resolveVersion } from "../scripts/version.mjs";

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const read = (path) => readFileSync(join(root, path), "utf8");
const platform = process.platform;

const resolveBinary = ({ envVars, pathNames, extraPaths }) => {
  for (const name of envVars) {
    if (process.env[name]) return process.env[name];
  }
  const tryRun = (bin) => {
    try {
      const result = spawnSync(bin, ["--version"], { stdio: "pipe" });
      if (result.status === 0) return bin;
    } catch {}
    return null;
  };
  for (const bin of pathNames) {
    const found = tryRun(bin);
    if (found) return found;
  }
  for (const p of extraPaths[platform] ?? []) {
    if (existsSync(p)) return p;
  }
  return null;
};

const engines = [
  {
    id: "firefox",
    label: "Firefox",
    kind: "firefox",
    envVars: ["FIREFOX_BINARY"],
    pathNames: ["firefox", "firefox-developer-edition"],
    extraPaths: {
      darwin: [
        "/Applications/Firefox Developer Edition.app/Contents/MacOS/firefox",
        "/Applications/Firefox.app/Contents/MacOS/firefox",
      ],
      win32: [
        "C:\\Program Files\\Firefox Developer Edition\\firefox.exe",
        "C:\\Program Files\\Mozilla Firefox\\firefox.exe",
        "C:\\Program Files (x86)\\Firefox Developer Edition\\firefox.exe",
        "C:\\Program Files (x86)\\Mozilla Firefox\\firefox.exe",
      ],
      linux: [
        "/usr/local/bin/firefox",
        "/usr/bin/firefox",
        "/usr/bin/firefox-developer-edition",
        "/snap/bin/firefox",
        "/snap/bin/firefox-developer-edition",
        "/opt/firefox/firefox",
        "/opt/firefox-developer-edition/firefox",
      ],
    },
  },
  {
    id: "chrome",
    label: "Chrome/Chromium",
    kind: "chromium",
    envVars: ["CHROME_BINARY", "CHROMIUM_BINARY"],
    pathNames: ["google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "chrome", "headless_shell"],
    extraPaths: {
      darwin: [
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        "/Applications/Chromium.app/Contents/MacOS/Chromium",
      ],
      win32: [
        "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
        "C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe",
      ],
      linux: [
        "/usr/bin/google-chrome",
        "/usr/bin/google-chrome-stable",
        "/usr/bin/chromium",
        "/usr/local/bin/chromium",
        "/snap/bin/chromium",
      ],
    },
  },
  {
    id: "edge",
    label: "Microsoft Edge",
    kind: "chromium",
    envVars: ["EDGE_BINARY"],
    pathNames: ["microsoft-edge", "microsoft-edge-stable", "msedge"],
    extraPaths: {
      darwin: ["/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"],
      win32: [
        "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
        "C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe",
      ],
      linux: [
        "/usr/bin/microsoft-edge",
        "/usr/bin/microsoft-edge-stable",
        "/opt/microsoft/msedge/msedge",
        "/snap/bin/microsoft-edge",
      ],
    },
  },
];

// CI can split the suite by engine. An explicit selection is a requirement,
// not a hint: unknown ids are rejected and a selected missing binary fails
// below instead of becoming a skip. With no selection, retain the local
// behaviour of trying every installed engine.
const selectedEngineIds = process.env.BROWSER_TEST_ENGINES === undefined
  ? null
  : new Set(process.env.BROWSER_TEST_ENGINES.split(",").map((id) => id.trim()));
if (selectedEngineIds) {
  const known = new Set(engines.map((engine) => engine.id));
  if ([...selectedEngineIds].some((id) => !known.has(id))) {
    throw new Error(`BROWSER_TEST_ENGINES must be a comma-separated list of: ${[...known].join(", ")}`);
  }
}
const activeEngines = selectedEngineIds ? engines.filter((engine) => selectedEngineIds.has(engine.id)) : engines;
for (const engine of engines) engine.binary = resolveBinary(engine);

// The two CDP checks below need a selected Chromium engine. On a split run,
// the Firefox leg skips them; the Chrome leg owns them. An explicitly
// selected Chromium engine with no binary is an error, never a skip.
const chromiumEngineFor = (t, unavailableReason) => {
  const candidates = activeEngines.filter((candidate) => candidate.kind === "chromium");
  if (selectedEngineIds && candidates.length === 0) {
    t.skip("runs in the other CI leg");
    return null;
  }
  const engine = candidates.find((candidate) => candidate.binary);
  if (!engine && !selectedEngineIds) {
    t.skip(unavailableReason);
    return null;
  }
  assert.ok(engine, "the Chromium engine selected by BROWSER_TEST_ENGINES has no binary");
  return engine;
};

// A snap-confined Firefox (the Ubuntu default: /usr/bin/firefox is a wrapper
// around /snap/bin/firefox) runs with a private /tmp mount namespace, so a
// staging area under os.tmpdir() is invisible to the browser: the profile,
// the file:// test page, and the download directory all silently miss and
// the suite times out. Unconfined builds (CI runners, docker dev images,
// mozilla.org tarballs, macOS, Windows) share the host's view of the
// filesystem.
const isSnapConfined = (bin) => {
  if (platform !== "linux" || !bin) return false;
  try {
    const onPath = bin.includes("/")
      ? bin
      : (process.env.PATH ?? "").split(":").filter(Boolean)
          .map((dir) => join(dir, bin)).find((candidate) => existsSync(candidate));
    if (!onPath) return false;
    const resolved = realpathSync(onPath);
    if (resolved.split("/").includes("snap")) return true;
    // The Ubuntu transition wrapper is a tiny shell script, not an ELF binary.
    if (statSync(resolved).size < 1024 * 1024) {
      const content = readFileSync(resolved, "utf8");
      if (content.includes("/snap/bin") || content.includes("snap install firefox")) return true;
    }
  } catch {}
  return false;
};

// For a snap-confined browser, stage under the snap's common directory: the
// one path the sandbox and this harness both see at the identical absolute
// location. Everywhere else, keep using the system temp dir.
const stagingBase = () => {
  if (!engines.some((engine) => engine.kind === "firefox" && isSnapConfined(engine.binary))) return tmpdir();
  const base = join(homedir(), "snap", "firefox", "common");
  mkdirSync(base, { recursive: true });
  return base;
};

// Chromium-based browsers: the setuid sandbox needs privileges a container
// or a root user does not have. Off it for root or when the environment
// opts out (the dev container sets BROWSER_TEST_NO_SANDBOX=1); a normal
// user on a normal machine keeps the sandbox on.
const chromiumSandboxArgs = () => {
  if (process.env.BROWSER_TEST_NO_SANDBOX || (typeof process.getuid === "function" && process.getuid() === 0)) {
    return ["--no-sandbox"];
  }
  return [];
};

const appVersion = resolveVersion(root).version;
const appFile = "entropylab.html";
const appSource = join(root, appFile);

// Stage the site exactly the way scripts/build.mjs publishes it (the compiled
// entropylab.html), and add the instrumented test document. Shared by every
// engine so all browsers test the identical bytes.
const stageWorkDir = () => {
  const workDir = mkdtempSync(join(stagingBase(), "entropylab-browser-"));
  const siteDir = join(workDir, "site");
  mkdirSync(join(siteDir, "assets"), { recursive: true });
  // The served download target stays the exact release artifact, so the
  // export check below keeps proving the download link serves the release.
  cpSync(appSource, join(siteDir, appFile));
  cpSync(join(root, "assets"), join(siteDir, "assets"), { recursive: true });

  // The suite drives app internals through __entropyLabCrypto, a test-only
  // bridge the release build strips (scripts/build.mjs). Assemble the test
  // document from a hooks-enabled variant built into the work dir; the build
  // for each build flavor, keeping the actual release download unchanged.
  const stageSuite = (fileName, preview) => {
    const out = join(workDir, preview ? "preview" : "release");
    const args = [join(root, "scripts/build.mjs"), "--test-hooks", "--out", out];
    if (preview) args.push("--preview");
    execFileSync(process.execPath, args, { stdio: "inherit" });
    const appHtml = readFileSync(join(out, appFile), "utf8");
    const marker = '<style id="btc-calc-style">';
    const markerIndex = appHtml.indexOf(marker);
    if (markerIndex === -1) throw new Error("could not find the application stylesheet marker");
    const instrumentation = read("test/browser-instrumentation.html");
    const suite = read("test/browser-suite.html");
    const stageOne = `${appHtml.slice(0, markerIndex)}${instrumentation}${appHtml.slice(markerIndex)}`;
    const testHtml = `${stageOne.replace(/<\/body>\s*<\/html>\s*$/, "")}${suite}</body></html>\n`;
    const path = join(siteDir, fileName);
    writeFileSync(path, testHtml, "utf8");
    return path;
  };
  const testHtmlPath = stageSuite("browser-tests.html", false);
  const guidePreviewPath = stageSuite("browser-guide-preview.html", true);

  writeFileSync(join(workDir, "not-found.txt"), "Not found\n", "utf8");

  return { workDir, siteDir, testHtmlPath, guidePreviewPath };
};

// Per-engine profile and download staging. Firefox gets a user.js; the
// Chromium family reads download defaults from Default/Preferences in a
// fresh --user-data-dir, and the process cwd is pointed at the same
// directory as a fallback for headless download placement.
const stageEngine = (engine, workDir) => {
  const downloadDir = join(workDir, `downloads-${engine.id}`);
  const onlineProfile = join(workDir, `${engine.id}-profile-online`);
  const offlineProfile = join(workDir, `${engine.id}-profile-offline`);
  const guideProfile = join(workDir, `${engine.id}-profile-guide`);
  mkdirSync(downloadDir, { recursive: true });
  mkdirSync(onlineProfile, { recursive: true });
  mkdirSync(offlineProfile, { recursive: true });
  mkdirSync(guideProfile, { recursive: true });
  if (engine.kind === "firefox") {
    const userJs = [
      'user_pref("browser.download.folderList", 2);',
      `user_pref("browser.download.dir", ${JSON.stringify(downloadDir)});`,
      'user_pref("browser.download.useDownloadDir", true);',
      'user_pref("browser.download.alwaysOpenPanel", false);',
      'user_pref("browser.helperApps.neverAsk.saveToDisk", "text/plain,application/octet-stream");',
      'user_pref("browser.shell.checkDefaultBrowser", false);',
      'user_pref("browser.startup.homepage_override.mstone", "ignore");',
      'user_pref("datareporting.policy.dataSubmissionEnabled", false);',
      'user_pref("toolkit.telemetry.enabled", false);',
      "",
    ].join("\n");
    writeFileSync(join(onlineProfile, "user.js"), userJs, "utf8");
    writeFileSync(join(offlineProfile, "user.js"), userJs, "utf8");
    writeFileSync(join(guideProfile, "user.js"), userJs, "utf8");
  } else {
    const preferences = JSON.stringify(
      {
        download: {
          default_directory: downloadDir,
          directory_upgrade: false,
          prompt_for_download: false,
        },
      },
      null,
      2,
    );
    for (const profile of [onlineProfile, offlineProfile, guideProfile]) {
      mkdirSync(join(profile, "Default"), { recursive: true });
      writeFileSync(join(profile, "Default", "Preferences"), preferences, "utf8");
    }
  }
  return { downloadDir, onlineProfile, offlineProfile, guideProfile };
};

// A real HTTP server: concurrent connections, correct framing, 404s.
const createTestServer = ({ siteDir, testHtmlPath }) => {
  const notFound = { file: join(dirname(testHtmlPath), "..", "not-found.txt"), type: "text/plain; charset=utf-8" };
  const routes = {
    "/": { file: testHtmlPath, type: "text/html; charset=utf-8" },
    "/browser-tests.html": { file: testHtmlPath, type: "text/html; charset=utf-8" },
    [`/${appFile}`]: { file: join(siteDir, appFile), type: "text/html; charset=utf-8" },
  };
  const server = createServer((request, response) => {
    const path = new URL(request.url, "http://localhost").pathname;
    const route = routes[path] ?? { ...notFound, status: 404, reason: "Not Found" };
    response.writeHead(route.status ?? 200, {
      "Content-Type": route.type,
      "Content-Length": statSync(route.file).size,
      "Cache-Control": "no-store",
    });
    response.end(readFileSync(route.file));
  });
  const listen = () => new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve(server.address().port));
  });
  return { server, listen };
};

const spawnBrowser = (engine, { profile, url, logPath, cwd }) => {
  const logFd = openSync(logPath, "w");
  const args = engine.kind === "firefox"
    ? ["--headless", "--new-instance", "--profile", profile, url]
    : [
        "--headless",
        ...chromiumSandboxArgs(),
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-gpu",
        "--disable-dev-shm-usage",
        "--window-size=1280,800",
        `--user-data-dir=${profile}`,
        url,
      ];
  const options = { stdio: ["ignore", logFd, logFd] };
  if (engine.kind === "chromium") options.cwd = cwd;
  const process = spawn(engine.binary, args, options);
  closeSync(logFd);
  process.on("error", () => {});
  return process;
};

const REPORT_TIMEOUT_MS = 420000;
const waitForFile = async (file, timeoutMs) => {
  const startedAt = Date.now();
  const deadline = startedAt + timeoutMs;
  while (Date.now() < deadline) {
    if (existsSync(file) && statSync(file).size > 0) {
      return Date.now() - startedAt;
    }
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  return null;
};

const parseReport = (file) => {
  const lines = readFileSync(file, "utf8").trim().split("\n");
  const results = lines.map((line) => {
    const [status, name, error] = line.split("\t");
    // "skip" is a check the browser cannot run; its third field is the reason.
    const skip = status === "skip";
    return { ok: status === "ok" || skip, skip: skip ? error ?? "" : "", name: name ?? "", error: skip ? "" : error ?? "" };
  });
  return {
    checks: results.length,
    results,
    failures: results.filter((result) => !result.ok),
  };
};

const tail = (file, maxLines = 120) => {
  if (!existsSync(file)) return "";
  return readFileSync(file, "utf8").split("\n").slice(-maxLines).join("\n");
};

// One engine: run the hosted release and both file:// suites concurrently.
// A failure in any of the three reports fails the engine.
const runEngine = (engine, staging, port) => async () => {
  const { downloadDir, onlineProfile, offlineProfile, guideProfile } = stageEngine(engine, staging.workDir);
  // `engine` tells the suite which browser this is, independently of the
  // page's own detection (End session's Edge warning).
  const onlineUrl = `http://127.0.0.1:${port}/browser-tests.html?online-preview=1&test-keys=8&engine=${engine.id}`;
  const offlineUrl = `${pathToFileURL(staging.testHtmlPath).href}?offline-test=1&engine=${engine.id}`;
  const guideUrl = `${pathToFileURL(staging.guidePreviewPath).href}?guide-preview-test=1&engine=${engine.id}`;
  const guideLog = join(staging.workDir, `${engine.id}-guide.log`);
  const onlineLog = join(staging.workDir, `${engine.id}-online.log`);
  const offlineLog = join(staging.workDir, `${engine.id}-offline.log`);
  const browsers = [
    spawnBrowser(engine, { profile: onlineProfile, url: onlineUrl, logPath: onlineLog, cwd: downloadDir }),
    spawnBrowser(engine, { profile: offlineProfile, url: offlineUrl, logPath: offlineLog, cwd: downloadDir }),
    spawnBrowser(engine, { profile: guideProfile, url: guideUrl, logPath: guideLog, cwd: downloadDir }),
  ];
  try {
    const onlineReport = join(downloadDir, "online-results.txt");
    const offlineReport = join(downloadDir, "offline-results.txt");
    const guideReport = join(downloadDir, "guide-preview-results.txt");
    // Watchdog for a hung browser, not a performance budget. The pages run
    // side by side on CI machines that render in software. On 2027-01-01 the
    // Firefox step took 147 to 234 seconds in 24 green runs, and 240 seconds
    // failed a healthy one. The CI job itself ends after 15 minutes.
    const [onlineMs, offlineMs, guideMs] = await Promise.all([
      waitForFile(onlineReport, REPORT_TIMEOUT_MS),
      waitForFile(offlineReport, REPORT_TIMEOUT_MS),
      waitForFile(guideReport, REPORT_TIMEOUT_MS),
    ]);
    const missing = [
      ["online", onlineMs],
      ["offline", offlineMs],
      ["guide", guideMs],
    ]
      .filter(([, elapsed]) => elapsed === null)
      .map(([name]) => name);
    const missingList =
      missing.length > 1
        ? `${missing.slice(0, -1).join(", ")} and ${missing[missing.length - 1]}`
        : missing[0];
    const formatPageTime = (ms) =>
      ms === null ? "none" : `${Math.round(ms / 1000)} s`;
    console.log(
      `${engine.label} reports after: online ${formatPageTime(onlineMs)}, offline ${formatPageTime(offlineMs)}, guide ${formatPageTime(guideMs)}`,
    );
    assert.ok(
      missing.length === 0,
      `Timed out after ${REPORT_TIMEOUT_MS / 1000} s waiting for ${engine.label}'s ${missingList} report.\n--- ${engine.id}-online.log ---\n${tail(onlineLog)}\n--- ${engine.id}-offline.log ---\n${tail(offlineLog)}\n--- ${engine.id}-guide.log ---\n${tail(guideLog)}`,
    );

    const online = parseReport(onlineReport);
    const offline = parseReport(offlineReport);
    const guide = parseReport(guideReport);
    // Guard against a report that exists because the suite bailed out early:
    // the hosted suite must genuinely run its full battery of checks.
    assert.ok(online.checks >= 20, `online suite report is incomplete in ${engine.label}: only ${online.checks} checks`);
    assert.ok(offline.checks >= 2, `offline suite report is incomplete in ${engine.label}: only ${offline.checks} checks`);

    assert.ok(guide.checks >= 6, `Guide preview suite is incomplete in ${engine.label}: only ${guide.checks} checks`);
    const all = [...offline.results, ...online.results, ...guide.results];
    let counter = 0;
    for (const result of all) {
      counter += 1;
      if (result.ok) {
        console.log(`ok ${counter} - ${engine.id}: ${result.name}${result.skip ? ` # SKIP ${result.skip}` : ""}`);
      } else {
        console.error(`not ok ${counter} - ${engine.id}: ${result.name}`);
        console.error(`  ${result.error}`);
      }
    }
    console.log(`1..${counter}`);
    const failures = [...offline.failures, ...online.failures, ...guide.failures];
    assert.equal(
      failures.length,
      0,
      `${failures.length} ${engine.label} integration test(s) failed: ${failures.map((f) => `${f.name}: ${f.error}`).join("; ")}`,
    );
    const skips = all.filter((result) => result.skip).length;
    console.log(`All ${counter} cryptographic and browser integration checks passed in ${engine.label}${skips ? `, ${skips} skipped (see # SKIP above)` : ""}.`);
  } finally {
    for (const browser of browsers) {
      browser.kill("SIGKILL");
    }
    // Windows keeps browser profile files locked briefly after SIGKILL; give
    // the handles time to release before the workdir is removed.
    await new Promise((resolve) => setTimeout(resolve, 500));
  }
};

test("headless browsers run the hosted and offline suites", async (t) => {
  assert.match(appVersion, /^\d+(\.\d+)*(-dev)?$/, `invalid application version in package.json: ${appVersion}`);
  assert.ok(existsSync(appSource), `compiled ${appFile} is missing (run 'npm run build')`);
  const present = activeEngines.filter((engine) => engine.binary);
  if (selectedEngineIds) {
    for (const engine of activeEngines) {
      assert.ok(
        engine.binary,
        `BROWSER_TEST_ENGINES selected ${engine.id}, but no ${engine.label} binary was found (set ${engine.envVars.join(" or ")})`,
      );
    }
  }
  assert.ok(
    present.length > 0,
    "No supported browser found (Firefox, Chrome/Chromium, or Microsoft Edge). Install one or set FIREFOX_BINARY, CHROME_BINARY, or EDGE_BINARY. The docker dev image (docker compose up --build) ships all three.",
  );
  for (const engine of activeEngines) {
    console.log(`${engine.label}: ${engine.binary ?? "not found (engine skipped)"}`);
  }

  const staging = stageWorkDir();
  const { server, listen } = createTestServer({ siteDir: staging.siteDir, testHtmlPath: staging.testHtmlPath });
  let port = 0;
  try {
    port = await listen();
    // The HTML export target is fetched here, outside the page: the app's CSP
    // (connect-src 'none') deliberately blocks the in-page fetch the suite
    // used to rely on, so the harness proves the download link serves the
    // current self-contained release.
    const exportResponse = await fetch(`http://127.0.0.1:${port}/${appFile}`);
    assert.ok(exportResponse.ok, `HTML export returned HTTP ${exportResponse.status}`);
    const exportBytes = Buffer.from(await exportResponse.arrayBuffer());
    assert.ok(exportBytes.equals(readFileSync(appSource)), "HTML export is not the current self-contained release");

    for (const engine of activeEngines) {
      await t.test(
        engine.label,
        { skip: selectedEngineIds ? false : engine.binary ? false : `no ${engine.label} binary found (set ${engine.envVars.join(" or ")})` },
        runEngine(engine, staging, port),
      );
    }
  } finally {
    await new Promise((resolve) => server.close(resolve));
    rmSync(staging.workDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 300 });
  }
});

test("released PSBT scan refuses an unfocused grant and collects after focus returns", { timeout: 180000 }, async (t) => {
  const engine = chromiumEngineFor(t, "Chromium is required for the optical PSBT receive check");
  if (!engine) return;
  const { createPipeClient, createPage, spawnBrowser, stopBrowser } = await import("../scripts/residue-audit.mjs");
  const { hodlUrEncodePsbt } = await import("../src/js/psbt-ur.js");
  const { encode } = await import("uqr");
  const fixture = read("test/fixtures/psbt/multisig-2of3-p2wsh.b64").trim();
  const bytes = Buffer.from(fixture, "base64");
  const parts = hodlUrEncodePsbt(bytes, { maxBytes: Math.ceil((bytes.length + 5) / 4) });
  assert.equal(parts.length, 4);
  const matrices = parts.map(part => encode(part.toUpperCase(), { ecc: "L", border: 4 }).data);
  const workDir = mkdtempSync(join(stagingBase(), "psbt-camera-browser-"));
  let child, client, page;
  const server = createServer((request, response) => {
    if (request.url !== "/") { response.writeHead(404); response.end(); return; }
    response.setHeader("Content-Type", "text/html");
    response.end(readFileSync(join(workDir, appFile)));
  });
  try {
    execFileSync(process.execPath, [join(root, "scripts/build.mjs"), "--out", workDir], { stdio: "inherit" });
    await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
    const origin = `http://127.0.0.1:${server.address().port}`;
    const profile = join(workDir, "profile");
    mkdirSync(profile);
    child = spawnBrowser(engine, { profile, logPath: join(workDir, "browser.log") });
    client = createPipeClient(child.stdio[3], child.stdio[4], { timeoutMs: 60000 });
    page = await createPage(client, origin);
    await page.waitFor("document.getElementById('beta-disclaimer-accept')");
    const { targetInfos } = await client.send("Target.getTargets");
    const scanTarget = targetInfos.find(target => target.url.startsWith(origin));
    assert.ok(scanTarget, "the released app has a browser target");
    await client.send("Target.activateTarget", { targetId: scanTarget.targetId });
    await page.waitFor("document.hasFocus()");
    await page.click("#beta-disclaimer-accept");
    await page.evaluate(`(() => {
      const proof = [...document.querySelectorAll('[id^="beta-disclaimer-proof-text-"]')].find(node => !node.hidden);
      const input = document.getElementById('beta-disclaimer-proof');
      input.value = proof.id.split('-').pop();
      input.dispatchEvent(new Event('input', { bubbles: true }));
    })()`);
    await page.click("#beta-disclaimer-confirm");
    await page.waitFor("!document.getElementById('beta-disclaimer')");
    await page.evaluate(`document.querySelector('[role=tab][aria-label=Transactions]').click()`);
    await page.click("#psbt-editor-tab");
    await page.waitFor("document.getElementById('psbted-scan-host-open')");
    await page.evaluate(`(() => {
      const canvas = document.createElement('canvas');
      canvas.width = canvas.height = 720;
      const ctx = canvas.getContext('2d');
      window.__cameraProof = { index: 0, frames: ${JSON.stringify(matrices)}, calls: 0, streams: [], draw() {
        ctx.fillStyle = 'white'; ctx.fillRect(0, 0, 720, 720);
        const matrix = this.frames[this.index], scale = Math.floor(680 / matrix.length);
        const offset = Math.floor((720 - scale * matrix.length) / 2);
        ctx.fillStyle = 'black';
        for (let y = 0; y < matrix.length; y++) for (let x = 0; x < matrix.length; x++)
          if (matrix[y][x]) ctx.fillRect(offset + x * scale, offset + y * scale, scale, scale);
      } };
      __cameraProof.draw();
      __cameraProof.timer = setInterval(() => __cameraProof.draw(), 80);
      Object.defineProperty(navigator.mediaDevices, 'getUserMedia', { configurable: true, value: () => {
        __cameraProof.calls++;
        const stream = canvas.captureStream(10);
        __cameraProof.streams.push(stream);
        return new Promise(resolve => { __cameraProof.grant = () => resolve(stream); });
      } });
    })()`);
    await page.evaluate(`document.getElementById('psbted-text').addEventListener('input', () => {
      __cameraProof.inputEvents = (__cameraProof.inputEvents || 0) + 1;
    })`);
    const leaveVisiblePage = async () => {
      // Protocol-created targets can be separate, simultaneously focused
      // windows. Open a real tab; emulate visibility, never hasFocus().
      await page.evaluate(`Object.defineProperties(document, {
        visibilityState: { configurable: true, get: () => "visible" },
        hidden: { configurable: true, get: () => false },
      })`);
      assert.equal(await page.evaluate(`Boolean(__cameraProof.focusTab = window.open("about:blank", "_blank"))`), true);
      await page.waitFor("!document.hasFocus() && document.visibilityState === 'visible'");
    };
    const returnToPage = async () => {
      await page.evaluate("__cameraProof.focusTab.close(); delete __cameraProof.focusTab");
      await client.send("Target.activateTarget", { targetId: scanTarget.targetId });
      await page.waitFor("document.hasFocus()");
      await page.evaluate("delete document.visibilityState; delete document.hidden");
    };
    await page.click("#psbted-scan-host-open");
    await page.waitFor("window.__cameraProof.calls === 1");
    await leaveVisiblePage();
    assert.equal(await page.evaluate("document.getElementById('psbted-scan-host-status').getAttribute('data-scan-state')"),
      "scanning", "a visible permission-prompt blur must leave the request pending");
    await page.evaluate("__cameraProof.grant()");
    await page.waitFor("__cameraProof.streams.every(s => s.getTracks().every(t => t.readyState === 'ended'))");
    assert.equal(await page.evaluate("document.getElementById('psbted-scan-host-status').getAttribute('data-scan-state')"),
      "stopped", "a grant arriving while the real document remains unfocused must stop");
    assert.equal(await page.evaluate("document.getElementById('psbted-text').value"), "");
    assert.equal(await page.evaluate("__cameraProof.inputEvents || 0"), 0, "the refused grant must not write the field");
    assert.equal(await page.evaluate("document.getElementById('psbted-scan-host-stop').getClientRects().length"), 0);
    await returnToPage();
    await page.click("#psbted-scan-host-open");
    await page.waitFor("__cameraProof.calls === 2");
    await leaveVisiblePage();
    await returnToPage();
    assert.equal(await page.evaluate("document.getElementById('psbted-scan-host-status').getAttribute('data-scan-state')"),
      "scanning", "focus returning before the permission grant preserves the request");
    let previousProgress = await page.evaluate("document.getElementById('psbted-scan-host-progress').textContent");
    await page.evaluate("__cameraProof.grant()");
    for (let i = 0; i < 3; i++) {
      await page.evaluate(`__cameraProof.index = ${i}`);
      await page.waitFor(`document.getElementById('psbted-scan-host-progress').textContent !== ${JSON.stringify(previousProgress)}`);
      previousProgress = await page.evaluate("document.getElementById('psbted-scan-host-progress').textContent");
      assert.equal(await page.evaluate("document.getElementById('psbted-text').value"), "",
        "an incomplete transfer must not populate the field");
    }
    await page.evaluate("__cameraProof.index = 3");
    await page.waitFor("document.getElementById('psbted-scan-host-status').getAttribute('data-scan-state') === 'loaded'");
    assert.equal(await page.evaluate("document.getElementById('psbted-text').value"), fixture);
    assert.equal(await page.evaluate("__cameraProof.calls"), 2, "one refused request, then one uninterrupted multipart capture");
    assert.equal(await page.evaluate("__cameraProof.inputEvents"), 1, "only the completed focused transfer writes the field");
    assert.equal(await page.evaluate("__cameraProof.streams.every(s => s.getTracks().every(t => t.readyState === 'ended'))"), true);
    assert.equal(await page.evaluate("document.getElementById('psbted-scan-host-progress').getClientRects().length"), 0);
  } finally {
    if (page) await page.evaluate("clearInterval(window.__cameraProof?.timer);window.__cameraProof?.streams.forEach(s=>s.getTracks().forEach(t=>t.stop()))").catch(() => {});
    if (child) await stopBrowser(child, client);
    client?.dispose();
    if (server.listening) await new Promise(resolve => server.close(resolve));
    rmSync(workDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 300 });
  }
});

test("optional kiosk keyboard (?osk=1) is preview-only, stays off by default, and edits real app fields", { timeout: 180000 }, async (t) => {
  const engine = chromiumEngineFor(t, "Chromium is required for the kiosk OSK browser check");
  if (!engine) return;
  const { createPipeClient, createPage, spawnBrowser, stopBrowser } = await import("../scripts/residue-audit.mjs");
  const workDir = mkdtempSync(join(stagingBase(), "kiosk-osk-browser-"));
  const releaseDir = join(workDir, "release");
  const previewDir = join(workDir, "preview");
  mkdirSync(releaseDir);
  mkdirSync(previewDir);
  let child, client, releasePage, defaultPage, oskPage;
  const server = createServer((request, response) => {
    const pathname = (request.url || "/").split("?")[0];
    const file = pathname === "/release" ? join(releaseDir, appFile)
      : pathname === "/" || pathname === `/${appFile}` ? join(previewDir, appFile)
      : null;
    if (!file) { response.writeHead(404); response.end(); return; }
    response.setHeader("Content-Type", "text/html");
    response.end(readFileSync(file));
  });
  try {
    execFileSync(process.execPath, [join(root, "scripts/build.mjs"), "--out", releaseDir], { stdio: "inherit" });
    execFileSync(process.execPath, [join(root, "scripts/build.mjs"), "--preview", "--out", previewDir], { stdio: "inherit" });
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    const origin = `http://127.0.0.1:${server.address().port}`;
    const profile = join(workDir, "profile");
    mkdirSync(profile);
    child = spawnBrowser(engine, { profile, logPath: join(workDir, "browser.log") });
    client = createPipeClient(child.stdio[3], child.stdio[4], { timeoutMs: 60000 });

    // 1. Release build leaves ?osk=1 inert and installs no keyboard DOM.
    releasePage = await createPage(client, `${origin}/release?osk=1`);
    await releasePage.waitFor(`document.documentElement?.dataset.selfTestsFailed === "0" && Boolean(document.getElementById('beta-disclaimer-accept'))`);
    await releasePage.click("#beta-disclaimer-accept");
    await releasePage.waitFor("!document.getElementById('beta-disclaimer-step-2').hidden");
    await releasePage.click("#beta-disclaimer-proof");
    assert.equal(
      await releasePage.evaluate(`Boolean(document.getElementById('general-osk'))`),
      false,
      "release builds must not enable the kiosk keyboard even with ?osk=1",
    );
    await releasePage.close();
    releasePage = null;

    // 2. Ordinary preview load without ?osk=1 installs no keyboard DOM.
    defaultPage = await createPage(client, `${origin}/`);
    await defaultPage.waitFor(`document.documentElement?.dataset.selfTestsFailed === "0" && document.getElementById('btc-calc')?.hasAttribute('inert') && Boolean(document.getElementById('preview-notice-accept'))`);
    await defaultPage.click("#preview-notice-accept");
    await defaultPage.waitFor("!document.getElementById('preview-notice') && Boolean(document.getElementById('beta-disclaimer-accept'))");
    await defaultPage.click("#beta-disclaimer-accept");
    await defaultPage.waitFor("!document.getElementById('beta-disclaimer-step-2').hidden");
    await defaultPage.click("#beta-disclaimer-proof");
    assert.equal(
      await defaultPage.evaluate(`Boolean(document.getElementById('general-osk'))`),
      false,
      "normal loads must install no kiosk keyboard DOM",
    );
    await defaultPage.close();
    defaultPage = null;

    // 3. Opt-in preview load (?osk=1) lets the user complete the startup disclaimer gate
    //    inside the modal overlay, survives modal removal, avoids upstream keyboard
    //    toggle collisions, respects exclusions, supports touch, and fits viewports.
    oskPage = await createPage(client, `${origin}/?osk=1`);
    await oskPage.waitFor(`document.documentElement?.dataset.selfTestsFailed === "0" && document.getElementById('btc-calc')?.hasAttribute('inert') && Boolean(document.getElementById('preview-notice-accept'))`);
    const { targetInfos } = await client.send("Target.getTargets");
    const oskTarget = targetInfos.find((target) => target.url.includes("?osk=1"));
    assert.ok(oskTarget, "expected ?osk=1 browser target");
    const { sessionId } = await client.send("Target.attachToTarget", { targetId: oskTarget.targetId, flatten: true });
    const send = (method, params = {}) => client.send(method, params, sessionId);
    await client.send("Target.activateTarget", { targetId: oskTarget.targetId });

    await oskPage.click("#preview-notice-accept");
    await oskPage.waitFor("!document.getElementById('preview-notice') && Boolean(document.getElementById('beta-disclaimer-accept'))");
    await oskPage.click("#beta-disclaimer-accept");
    await oskPage.waitFor("!document.getElementById('beta-disclaimer-step-2').hidden");
    assert.equal(
      await oskPage.evaluate(`(() => { const p = document.getElementById('general-osk'); return Boolean(p && !p.hidden); })()`),
      false,
      "startup warning step 2 must not auto-open the kiosk keyboard before tapping the proof input",
    );
    const proofDigit = await oskPage.evaluate(`(() => {
      const proof = [...document.querySelectorAll('[id^="beta-disclaimer-proof-text-"]')].find((node) => !node.hidden);
      return proof.id.split('-').pop();
    })()`);
    await oskPage.click("#beta-disclaimer-proof");
    await oskPage.waitFor("document.getElementById('general-osk') && !document.getElementById('general-osk').hidden");
    assert.equal(
      await oskPage.evaluate(`document.getElementById('general-osk').parentElement.id`),
      "beta-disclaimer",
      "kiosk keyboard must mount inside the open modal overlay",
    );
    await oskPage.evaluate(`(() => {
      const btn = [...document.querySelectorAll('#general-osk [data-general-key]')].find((b) => b.dataset.generalKey === ${JSON.stringify(proofDigit)});
      btn.click();
    })()`);
    assert.equal(await oskPage.evaluate(`document.getElementById('beta-disclaimer-proof').value`), proofDigit);
    await oskPage.click("#beta-disclaimer-confirm");
    await oskPage.waitFor("!document.getElementById('beta-disclaimer')");

    // Toggling an upstream Key Station keyboard must not unhide #general-osk.
    await oskPage.waitFor("document.getElementById('passphrase-keyboard-toggle')");
    await oskPage.click("#passphrase-keyboard-toggle");
    assert.equal(
      await oskPage.evaluate(`(() => { const p = document.getElementById('general-osk'); return !p || p.hidden; })()`),
      true,
      "upstream keyboard toggle must never unhide #general-osk",
    );

    // Excluded Key Station fields keep #general-osk hidden.
    for (const id of ["dice", "pass"]) {
      assert.equal(
        await oskPage.evaluate(`(() => { document.getElementById(${JSON.stringify(id)}).focus(); const p = document.getElementById('general-osk'); return !p || p.hidden; })()`),
        true,
        `excluded field #${id} must not open #general-osk`,
      );
    }

    // Open derivation details and edit #derivation-path using the path layout.
    await oskPage.evaluate(`(() => {
      const details = document.getElementById('derivation-advanced');
      if (details) details.open = true;
      const input = document.getElementById('derivation-path');
      input.value = 'm/84';
      input.focus();
      input.setSelectionRange(4, 4);
    })()`);
    await oskPage.waitFor("!document.getElementById('general-osk').hidden");
    await oskPage.evaluate(`(() => {
      const tap = (k) => [...document.querySelectorAll('#general-osk [data-general-key]')].find((b) => b.dataset.generalKey === k).click();
      tap("'"); tap("/"); tap("0");
    })()`);
    assert.equal(await oskPage.evaluate(`document.getElementById('derivation-path').value`), "m/84'/0");

    // Conceal hides the keyboard and zeroes the spacer.
    await oskPage.evaluate(`document.dispatchEvent(new CustomEvent('hodl:conceal', { detail: { reason: 'blur' } }))`);
    assert.equal(await oskPage.evaluate(`document.getElementById('general-osk').hidden`), true);

    // Switch to Vanity and verify Bech32 (lowercase) vs Base58 (full keyboard with uppercase).
    await oskPage.evaluate(`document.querySelector('[role=tab][aria-controls="vanity-card"]').click()`);
    await oskPage.waitFor("!document.getElementById('vanity-card').hidden");
    await oskPage.evaluate(`document.getElementById('vanity-prefix').focus()`);
    await oskPage.waitFor("!document.getElementById('general-osk').hidden");
    assert.equal(
      await oskPage.evaluate(`Boolean([...document.querySelectorAll('#general-osk [data-general-key]')].find((b) => b.dataset.generalKey === 'mode'))`),
      false,
      "Bech32 vanity prefix uses the compact lowercase layout",
    );
    await oskPage.evaluate(`(() => {
      const select = document.getElementById('vanity-script');
      select.focus();
      select.value = 'p2pkh';
      select.dispatchEvent(new Event('change', { bubbles: true }));
      const input = document.getElementById('vanity-prefix');
      input.value = '';
      input.focus();
    })()`);
    await oskPage.waitFor("Boolean([...document.querySelectorAll('#general-osk [data-general-key]')].find((b) => b.dataset.generalKey === 'mode'))");
    await oskPage.evaluate(`(() => {
      const tap = (k) => [...document.querySelectorAll('#general-osk [data-general-key]')].find((b) => b.dataset.generalKey === k).click();
      tap('mode'); tap('A');
    })()`);
    assert.equal(await oskPage.evaluate(`document.getElementById('vanity-prefix').value`), "A");

    // Genuine touch tap inserts once without stealing focus.
    const touchPoint = await oskPage.evaluate(`(() => {
      const input = document.getElementById('vanity-prefix');
      input.value = '';
      input.focus();
      const btn = [...document.querySelectorAll('#general-osk [data-general-key]')].find((b) => b.dataset.generalKey === 'B');
      const r = btn.getBoundingClientRect();
      return { x: r.x + r.width / 2, y: r.y + r.height / 2 };
    })()`);
    await send("Input.dispatchTouchEvent", { type: "touchStart", touchPoints: [touchPoint] });
    await send("Input.dispatchTouchEvent", { type: "touchEnd", touchPoints: [] });
    assert.equal(await oskPage.evaluate(`document.getElementById('vanity-prefix').value`), "B");
    assert.equal(await oskPage.evaluate(`document.activeElement.id`), "vanity-prefix");

    // No horizontal clipping across kiosk and desktop viewports.
    for (const [width, height] of [[320, 640], [480, 800], [800, 480], [1024, 600], [1920, 1080]]) {
      await send("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor: 1, mobile: false });
      await oskPage.evaluate(`(() => {
        document.getElementById('vanity-prefix').focus();
        return new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve)));
      })()`);
      assert.equal(
        await oskPage.evaluate(`(() => {
          const p = document.getElementById('general-osk'), r = p.getBoundingClientRect();
          return r.left >= 0 && r.right <= innerWidth + 1 && p.scrollWidth <= p.clientWidth
            && [...p.querySelectorAll('button')].every((b) => { const br = b.getBoundingClientRect(); return br.left >= 0 && br.right <= innerWidth + 1; });
        })()`),
        true,
        `horizontal clipping at ${width}x${height}`,
      );
    }
  } finally {
    if (releasePage) await releasePage.close().catch(() => {});
    if (defaultPage) await defaultPage.close().catch(() => {});
    if (oskPage) await oskPage.close().catch(() => {});
    if (child) await stopBrowser(child, client);
    client?.dispose();
    if (server.listening) await new Promise((resolve) => server.close(resolve));
    rmSync(workDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 300 });
  }
});

test("the hidden passphrase field takes real keys: a word delete empties to the start, and an undo brings nothing back", { timeout: 180000 }, async (t) => {
  const engine = chromiumEngineFor(t, "Chromium is required for the hidden passphrase real-input browser check");
  if (!engine) return;
  if (process.platform === "darwin") { t.skip("macOS does not turn synthetic key events into word deletes and undo"); return; }
  const { createPipeClient, createPage, spawnBrowser, stopBrowser } = await import("../scripts/residue-audit.mjs");
  const workDir = mkdtempSync(join(stagingBase(), "passphrase-keys-browser-"));
  let child, client, page;
  const server = createServer((request, response) => {
    if (request.url !== "/") { response.writeHead(404); response.end(); return; }
    response.setHeader("Content-Type", "text/html");
    response.end(readFileSync(join(workDir, appFile)));
  });
  try {
    execFileSync(process.execPath, [join(root, "scripts/build.mjs"), "--out", workDir], { stdio: "inherit" });
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    const origin = `http://127.0.0.1:${server.address().port}`;
    const profile = join(workDir, "profile");
    mkdirSync(profile);
    child = spawnBrowser(engine, { profile, logPath: join(workDir, "browser.log") });
    client = createPipeClient(child.stdio[3], child.stdio[4], { timeoutMs: 60000 });
    page = await createPage(client, origin);
    await page.waitFor("document.getElementById('beta-disclaimer-accept')");
    const { targetInfos } = await client.send("Target.getTargets");
    const passTarget = targetInfos.find((target) => target.url.startsWith(origin));
    assert.ok(passTarget, "the released app has a browser target");
    const { sessionId } = await client.send("Target.attachToTarget", { targetId: passTarget.targetId, flatten: true });
    const send = (method, params = {}) => client.send(method, params, sessionId);
    await client.send("Target.activateTarget", { targetId: passTarget.targetId });
    await page.waitFor("document.hasFocus()");
    await page.click("#beta-disclaimer-accept");
    await page.evaluate(`(() => {
      const proof = [...document.querySelectorAll('[id^="beta-disclaimer-proof-text-"]')].find((node) => !node.hidden);
      const input = document.getElementById("beta-disclaimer-proof");
      input.value = proof.id.split("-").pop();
      input.dispatchEvent(new Event("input", { bubbles: true }));
    })()`);
    await page.click("#beta-disclaimer-confirm");
    await page.waitFor("!document.getElementById('beta-disclaimer')");
    // Wait for self-tests to pass and the page to bind its handlers.
    await page.waitFor(`document.documentElement?.dataset.selfTestsFailed === "0"`);

    const CTRL = 2;
    const SHIFT = 8;
    const settle = () => page.evaluate("new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(() => resolve(true))))");
    const press = async (key, { code, keyCode, modifiers = 0 }) => {
      const params = {
        key,
        code,
        windowsVirtualKeyCode: keyCode,
        nativeVirtualKeyCode: keyCode,
        modifiers,
      };
      await send("Input.dispatchKeyEvent", { type: "rawKeyDown", ...params });
      await send("Input.dispatchKeyEvent", { type: "keyUp", ...params });
      await settle();
    };
    const typeText = async (text) => {
      for (const character of text) {
        await send("Input.dispatchKeyEvent", { type: "keyDown", key: character, text: character });
        await send("Input.dispatchKeyEvent", { type: "keyUp", key: character });
      }
      await settle();
    };
    const state = () => page.evaluate(`(() => {
      const field = document.getElementById("pass");
      return { value: field.value, start: field.selectionStart, end: field.selectionEnd };
    })()`);
    // Read the visible overlay, then hide it and restore the field.
    const shown = () => page.evaluate(`(() => {
      const field = document.getElementById("pass");
      const start = field.selectionStart;
      const end = field.selectionEnd;
      const reveal = document.getElementById("passphrase-reveal");
      reveal.click();
      try {
        return document.getElementById("passphrase-highlight").textContent;
      } finally {
        reveal.click();
        field.focus();
        field.setSelectionRange(start, end);
      }
    })()`);
    const check = async (text, length, selection = null) => {
      const current = await state();
      assert.match(current.value, /^\u2022*$/);
      assert.equal(current.value, "\u2022".repeat(length));
      if (selection) {
        assert.equal(current.start, selection[0]);
        assert.equal(current.end, selection[1]);
      }
      assert.equal(await shown(), text);
    };

    await page.evaluate(`document.getElementById("pass").focus()`);
    await typeText("correct horse battery");
    await check("correct horse battery", 21, [21, 21]);

    await press("Backspace", { code: "Backspace", keyCode: 8 });
    await check("correct horse batter", 20, [20, 20]);

    await press("Backspace", { code: "Backspace", keyCode: 8, modifiers: CTRL });
    await check("", 0, [0, 0]);

    // The page sets the field's value itself after every edit, which empties the browser's undo history,
    // and it also refuses the undo command; what counts here is the result: nothing that was deleted comes back.
    await press("z", { code: "KeyZ", keyCode: 90, modifiers: CTRL });
    await check("", 0, [0, 0]);
    await press("y", { code: "KeyY", keyCode: 89, modifiers: CTRL });
    await check("", 0, [0, 0]);

    await typeText("alpha beta gamma");
    await check("alpha beta gamma", 16, [16, 16]);
    await page.evaluate(`document.getElementById("pass").setSelectionRange(6, 6)`);
    await press("Delete", { code: "Delete", keyCode: 46, modifiers: CTRL });
    await check("alpha ", 6, [6, 6]);

    await press("z", { code: "KeyZ", keyCode: 90, modifiers: CTRL });
    await check("alpha ", 6, [6, 6]);

    await press("Home", { code: "Home", keyCode: 36 });
    await press("Backspace", { code: "Backspace", keyCode: 8, modifiers: CTRL });
    await check("alpha ", 6, [0, 0]);
    await press("End", { code: "End", keyCode: 35, modifiers: SHIFT });
    await check("alpha ", 6, [0, 6]);
    await typeText("z");
    await check("z", 1, [1, 1]);

    await press("z", { code: "KeyZ", keyCode: 90, modifiers: CTRL });
    await check("z", 1, [1, 1]);
  } finally {
    if (page) await page.close().catch(() => {});
    if (child) await stopBrowser(child, client);
    client?.dispose();
    if (server.listening) await new Promise((resolve) => server.close(resolve));
    rmSync(workDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 300 });
  }
});

test("online lock: real clicks and a touch tap on the Allow switch open the dialog and turn the mode off again", { timeout: 180000 }, async (t) => {
  const engine = chromiumEngineFor(t, "Chromium is required for the online lock real-input browser check");
  if (!engine) return;
  const { createPipeClient, createPage, spawnBrowser, stopBrowser } = await import("../scripts/residue-audit.mjs");
  const workDir = mkdtempSync(join(stagingBase(), "online-lock-browser-"));
  let child, client, page;
  const server = createServer((request, response) => {
    if (request.url !== "/") { response.writeHead(404); response.end(); return; }
    response.setHeader("Content-Type", "text/html");
    response.end(readFileSync(join(workDir, appFile)));
  });
  try {
    execFileSync(process.execPath, [join(root, "scripts/build.mjs"), "--preview", "--out", workDir], { stdio: "inherit" });
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    const origin = `http://127.0.0.1:${server.address().port}`;
    const profile = join(workDir, "profile");
    mkdirSync(profile);
    child = spawnBrowser(engine, { profile, logPath: join(workDir, "browser.log") });
    client = createPipeClient(child.stdio[3], child.stdio[4], { timeoutMs: 60000 });
    page = await createPage(client, origin + "/");
    await page.waitFor(`document.documentElement?.dataset.selfTestsFailed === "0"`);
    await page.waitFor(`document.getElementById("preview-notice-accept")`);

    const { targetInfos } = await client.send("Target.getTargets");
    const lockTarget = targetInfos.find((target) => target.url === origin + "/");
    assert.ok(lockTarget, "the online lock preview has a browser target");
    const { sessionId } = await client.send("Target.attachToTarget", { targetId: lockTarget.targetId, flatten: true });
    const send = (method, params = {}) => client.send(method, params, sessionId);
    await client.send("Target.activateTarget", { targetId: lockTarget.targetId });

    await page.click("#preview-notice-accept");
    await page.waitFor(`document.getElementById("beta-disclaimer-accept")`);
    await page.click("#beta-disclaimer-accept");
    await page.waitFor(`!document.getElementById("beta-disclaimer-step-2").hidden`);
    await page.evaluate(`(() => {
      const visible = [...document.querySelectorAll('[id^="beta-disclaimer-proof-text-"]')].find((el) => !el.hidden);
      const input = document.getElementById("beta-disclaimer-proof");
      input.value = visible.id.split("-").at(-1);
      input.dispatchEvent(new Event("input", { bubbles: true }));
    })()`);
    await page.click("#beta-disclaimer-confirm");
    await page.waitFor(`!document.getElementById("beta-disclaimer")`);

    assert.equal(await page.evaluate("navigator.onLine"), true);
    assert.equal(await page.evaluate(`document.getElementById("dice").readOnly`), true);
    assert.equal(await page.evaluate(`document.getElementById("online-lock-opt-in").checked`), false);

    const pointFor = async (selector) => page.evaluate(`(() => {
      const element = document.querySelector(${JSON.stringify(selector)});
      element.scrollIntoView({ block: "center" });
      const rect = element.getBoundingClientRect();
      return { x: rect.x + rect.width / 2, y: rect.y + rect.height / 2 };
    })()`);
    const secureEntryHintShown = () => page.evaluate(`(() => {
      const switchElement = document.getElementById("secure-entry-switch");
      const hint = switchElement.parentElement.lastElementChild;
      return getComputedStyle(hint).display !== "none" && hint.getClientRects().length > 0;
    })()`);
    const setPhone = async (on) => {
      if (on) {
        await send("Emulation.setDeviceMetricsOverride", { width: 390, height: 844, deviceScaleFactor: 1, mobile: false });
      } else {
        await send("Emulation.clearDeviceMetricsOverride");
      }
      await page.evaluate(`new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve)))`);
    };
    const realClick = async (selector) => {
      const { x, y } = await pointFor(selector);
      await send("Input.dispatchMouseEvent", { type: "mouseMoved", x, y });
      await send("Input.dispatchMouseEvent", { type: "mousePressed", x, y, button: "left", clickCount: 1 });
      await send("Input.dispatchMouseEvent", { type: "mouseReleased", x, y, button: "left", clickCount: 1 });
    };
    const realTap = async (selector) => {
      const { x, y } = await pointFor(selector);
      await send("Input.dispatchTouchEvent", { type: "touchStart", touchPoints: [{ x, y }] });
      await send("Input.dispatchTouchEvent", { type: "touchEnd", touchPoints: [] });
    };
    const dialogOpen = `(() => { const o = document.getElementById("online-lock-overlay"); return Boolean(o && !o.hidden); })()`;

    assert.ok(await page.evaluate(`document.getElementById("secure-entry-switch").hasAttribute("data-online-lock-blocked")`), "the online lock blocks the Secure entry switch");
    await setPhone(true);
    assert.equal(await secureEntryHintShown(), true, "the online lock reason is visible on a phone");
    await setPhone(false);

    await realClick("#dice");
    await page.waitFor(`document.getElementById("online-lock-note")?.previousElementSibling?.id === "dice"`);

    await realClick("#online-lock-opt-in");
    await page.waitFor(dialogOpen);
    assert.equal(await page.evaluate(`document.getElementById("online-lock-opt-in").checked`), false);
    assert.equal(await page.evaluate(`document.getElementById("dice").readOnly`), true);

    await realClick("#online-lock-cancel");
    await page.waitFor(`!(${dialogOpen})`);
    assert.equal(await page.evaluate(`document.getElementById("online-lock-opt-in").checked`), false);
    assert.equal(await page.evaluate(`document.getElementById("dice").readOnly`), true);

    await realTap("#online-lock-opt-in");
    await page.waitFor(dialogOpen);
    await realClick("#online-lock-allow");
    await page.waitFor(`document.getElementById("online-lock-opt-in").checked === true && document.getElementById("dice").readOnly === false`);
    await page.waitFor(`!document.getElementById("secure-entry-switch").hasAttribute("data-online-lock-blocked")`);
    await setPhone(true);
    assert.equal(await secureEntryHintShown(), false, "the ordinary Secure entry hint is hidden on a phone");
    await setPhone(false);

    await realClick("#online-lock-opt-in");
    await page.waitFor(`document.getElementById("online-lock-opt-in").checked === false && document.getElementById("dice").readOnly === true`);
    assert.equal(await page.evaluate(dialogOpen), false);
  } finally {
    if (page) await page.close().catch(() => {});
    if (child) await stopBrowser(child, client);
    client?.dispose();
    if (server.listening) await new Promise((resolve) => server.close(resolve));
    rmSync(workDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 300 });
  }
});
