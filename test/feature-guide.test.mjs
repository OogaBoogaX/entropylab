// Contract: lessons accept known IDs and render bundled text, without reading
// secrets, storing data, doing I/O, or navigating except on an explicit tool action.
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { MiniDocument } from "./mini-dom.mjs";
import * as miniDom from "./mini-dom.mjs";
import { collectSources } from "../scripts/i18n-sources.mjs";

// The preview-only guide steps sit behind __ENTROPYLAB_PREVIEW__: this suite
// imports the modules with the flag on, and one case below imports a fresh
// release copy with the flag deleted to prove the step stays absent.
globalThis.__ENTROPYLAB_PREVIEW__ = true;
const { createFeatureGuideSession, initFeatureGuide } = await import("../src/js/feature-guide.js");
const { featureGuideLessons, featureGuideEntries, featureGuideStations, featureGuideRoutes } = await import("../src/js/feature-guide-content.js");

test("guide catalog omits held-back workspace lessons", () => {
  const lessons = featureGuideLessons();
  assert.ok(lessons.length > 0);
  // The entry tuples contain lesson IDs; the session accepts workspace IDs.
  const tools = featureGuideEntries.map(([, id]) => lessons.find(lesson => lesson.id === id)?.tool);
  assert.ok(tools.every(Boolean), "every contextual entry must map to a real workspace");
  const session = createFeatureGuideSession(lessons, tools);
  session.choose("keys");
  assert.equal(session.view().tool, "calc", "an available lesson must retain its navigation");
  for (const id of ["lightning"]) {
    assert.equal(lessons.some(lesson => lesson.id === id || lesson.tool === id), false);
    session.choose(id);
    assert.equal(session.view().lessonId, null);
    assert.equal(session.view().tool, null);
  }
});

const fixtures = [
  { id: "basics", steps: [{ id: "one" }, { id: "two" }] },
  { id: "keys", tool: "calc", steps: [{ id: "keys-one" }] },
  { id: "hidden", tool: "journal", steps: [{ id: "hidden-one" }] },
];
test("bounds, contents/resume, completion and restart preserve only learning state", () => {
  const session = createFeatureGuideSession(fixtures, ["calc"]);
  assert.equal(session.view().mode, "contents");
  session.choose("basics");
  session.back();
  assert.equal(session.view().index, 0);
  session.next();
  session.contents();
  assert.equal(session.view().mode, "contents");
  session.resume();
  assert.equal(session.view().index, 1);
  session.next();
  assert.equal(session.view().mode, "complete");
  assert.deepEqual(session.view().completed, ["basics"]);
  session.next();
  assert.equal(session.view().index, 2);
  session.back();
  assert.equal(session.view().index, 1);
  session.choose("basics");
  assert.equal(session.view().index, 0);
  assert.deepEqual(session.view().completed, ["basics"]);
  session.clear();
  assert.equal(session.view().lessonId, null);
  assert.deepEqual(session.view().completed, []);
});
test("unknown lesson IDs return to contents and hidden tools have no navigation target", () => {
  const session = createFeatureGuideSession(fixtures, ["calc"]);
  session.choose("keys");
  assert.equal(session.view().tool, "calc");
  for (const id of ["hidden", "__proto__", "<img src=x>", "", null]) {
    session.choose(id);
    assert.equal(session.view().tool, null);
    if (id !== "hidden") assert.equal(session.view().mode, "contents");
  }
  session.choose("keys");
  session.next();
  session.choose("stale-lesson");
  assert.deepEqual([session.view().mode, session.view().lessonId, session.view().index], ["contents", null, 0]);
  session.resume();
  assert.equal(session.view().mode, "contents");
});

function withPage(run, translate = (text, params) => text.replace(/\{(\w+)\}/g, (_, key) => params?.[key] ?? "")) {
  const saved = Object.getOwnPropertyDescriptors(globalThis);
  const random = Math.random;
  const doc = new MiniDocument(), handlers = {}, events = {}, opened = [];
  doc.body.innerHTML = `<button id="guide-open" data-guide-open=""></button>${featureGuideEntries.map(([id]) => `<div id="${id}"></div>`).join("")}<textarea id="seed"></textarea>`;
  Object.defineProperty(doc.getElementById("seed"), "value", { get() { throw new Error("guide read a secret"); }, set() { throw new Error("guide wrote a secret"); } });
  const create = doc.createElement.bind(doc);
  doc.createElement = (tag) => { const node = create(tag); node.focus = () => { doc.activeElement = node; }; return node; };
  const opener = doc.getElementById("guide-open");
  opener.focus = () => { doc.activeElement = opener; };
  doc.addEventListener = (name, fn) => { handlers[name] = fn; };
  const win = { addEventListener(name, fn) { events[name] = fn; } };
  Object.defineProperty(globalThis, "document", { configurable: true, writable: true, value: doc });
  for (const name of ["fetch", "WebSocket", "XMLHttpRequest"]) Object.defineProperty(globalThis, name, { configurable: true, value: () => { throw new Error("guide attempted I/O"); } });
  Object.defineProperty(globalThis, "localStorage", { configurable: true, get() { throw new Error("guide accessed storage"); } });
  Math.random = () => { throw new Error("guide manufactured randomness"); };
  Object.defineProperty(globalThis, "crypto", { configurable: true, get() { throw new Error("guide accessed cryptography"); } });
  try {
    const guide = initFeatureGuide({ win, t: translate, availableTools: ["calc", "msig", "psbt", "ln", "core", "bip85", "sp", "vanity", "verify"], onOpenTool: (tool, lesson) => opened.push([tool, lesson]) });
    const click = (selector) => {
      const target = doc.querySelector(selector);
      assert.ok(target, `missing control ${selector}`);
      handlers.click({ target });
    };
    run({ guide, doc, events, opened, click, opener });
  } finally {
    Math.random = random;
    for (const name of ["document", "fetch", "WebSocket", "XMLHttpRequest", "localStorage", "crypto"]) {
      if (saved[name]) Object.defineProperty(globalThis, name, saved[name]);
      else delete globalThis[name];
    }
  }
}
function advanceGuide(click, until, description) {
  for (let clicks = 0; !until(); clicks += 1) {
    assert.ok(clicks < 8, `guide did not reach ${description} within 8 clicks`);
    click("#guide-next");
  }
}

const finishGuide = (doc, click) => advanceGuide(click, () => !doc.getElementById("guide-next"), "the end");
const reachGuideQuiz = (doc, click) => advanceGuide(click, () => doc.getElementById("guide-check"), "the quiz");

test("lazy dialog, deep links, close/resume, repeated completion and explicit navigation", () => withPage(({ doc, guide, click, opened, opener }) => {
  assert.equal(doc.getElementById("feature-guide-overlay"), null);
  click("#guide-open");
  assert.ok(doc.getElementById("feature-guide-dialog"));
  click('[data-guide-lesson="basics"]');
  assert.equal(doc.getElementById("guide-back").disabled, true);
  click("#guide-next");
  const step = doc.getElementById("guide-step").dataset.guideStep;
  click("#guide-close");
  assert.equal(guide.isOpen(), false);
  assert.equal(doc.activeElement, opener);
  click("#guide-open");
  click('[data-guide-action="resume"]');
  assert.equal(doc.getElementById("guide-step").dataset.guideStep, step);
  click("#guide-contents");
  click('[data-guide-lesson="keys"]');
  finishGuide(doc, click);
  assert.ok(doc.querySelector('[data-guide-complete="keys"]'));
  click('[data-guide-action="restart"]');
  assert.equal(doc.getElementById("guide-step").dataset.guideStep, featureGuideLessons().find((item) => item.id === "keys").steps[0].id);
  assert.deepEqual(opened, []);
  click('[data-guide-action="open-tool"]');
  assert.deepEqual(opened, [["calc", "keys"]]);
  assert.equal(guide.isOpen(), false);
  guide.open("core", opener);
  assert.ok(doc.querySelector('[data-guide-action="open-tool"]'), "core has an Open-tool target");
  guide.open("missing", opener);
  assert.ok(doc.querySelector('[data-guide-lesson="basics"]'));
}));
test("translated or hostile lesson content stays text; refresh preserves step; teardown refuses reopen", () => withPage(({ doc, guide, events, opener }) => {
  guide.open("basics", opener);
  const id = doc.getElementById("guide-step").dataset.guideStep;
  assert.equal(doc.querySelector("img"), null);
  assert.equal(doc.querySelector("script"), null);
  assert.ok(doc.getElementById("guide-step").textContent.includes("<img"));
  guide.refresh();
  assert.equal(doc.getElementById("guide-step").dataset.guideStep, id);
  events.pagehide();
  assert.equal(guide.isOpen(), false);
  guide.open("basics", opener);
  assert.equal(guide.isOpen(), false);
  events.pageshow({ persisted: true });
  guide.open(null, opener);
  assert.equal(doc.querySelector('[data-guide-action="resume"]'), null);
}, (text) => `<img src=x onerror=alert(1)>${text}`));

test("hostile translations through the station list stay text", () => withPage(({ doc, guide, opener }) => {
  guide.open("inspect", opener);
  const stations = doc.getElementById("guide-stations");
  assert.ok(stations, "the first step renders the station list");
  assert.equal(stations.querySelector("img"), null);
  assert.equal(stations.querySelector("script"), null);
  assert.ok(stations.textContent.includes("<img"));
}, (text) => `<img src=x onerror=alert(1)>${text}`));

const expectedLessonSteps = {
  basics: 8,
  keys: 2,
  settings: 2,
  results: 2,
  exports: 3,
  multisig: 2,
  musig2: 2,
  inspect: 3,
  edit: 2,
  nonce: 3,
  pjcheck: 2,
  "ln-decode": 2,
  "ln-nodekey": 2,
  core: 2,
  bip85: 2,
  codex32: 2,
  seedxor: 2,
  silent: 2,
  bip47: 2,
  vanity: 2,
  journal: 2,
  notes: 2,
  "journal-keys": 2,
  "journal-session": 2,
  bip322: 2,
  ots: 2,
  slip39: 2,
  seedqr: 5,
  session: 2,
  "watch-policy": 2,
};

test("the recovery route keeps the original session safety lesson", () => {
  const lessons = featureGuideLessons();
  const recovery = featureGuideRoutes().find((route) => route.id === "recovery");
  assert.ok(recovery, "the recovery route exists");
  assert.ok(recovery.lessons.includes("session"), "recovery keeps the session safety lesson");
  for (const id of recovery.lessons) {
    assert.ok(lessons.some((lesson) => lesson.id === id), `${id} is a real lesson`);
  }
  const session = lessons.find((lesson) => lesson.id === "session");
  assert.equal(session.tool, undefined, "the original safety lesson has no Journal tool");
  assert.deepEqual(session.steps.map((step) => step.id), ["session-controls", "session-end"]);
});

test("catalog covers released workspaces with complete steps, unique IDs, and extracted translations", async () => {
  const lessons = featureGuideLessons();
  assert.deepEqual(lessons.map((item) => item.id).sort(), Object.keys(expectedLessonSteps).sort());
  assert.deepEqual([...new Set(lessons.map((item) => item.tool).filter(Boolean))].sort(), ["bip85", "calc", "core", "journal", "ln", "msig", "psbt", "sp", "vanity", "verify"]);
  const sources = await collectSources(fileURLToPath(new URL("..", import.meta.url)));
  const strings = [];
  const stepIds = [];
  for (const lesson of lessons) {
    strings.push(lesson.title, lesson.summary);
    assert.equal(lesson.steps.length, expectedLessonSteps[lesson.id], `${lesson.id} step count`);
    for (const step of lesson.steps) {
      stepIds.push(step.id);
      for (const field of ["title", "body", "check", "limit"]) strings.push(step[field]);
      if (step.example) strings.push(step.example);
      if (step.term) strings.push(...step.term);
    }
  }
  // Basics topics are composed from these independently translated parts.
  for (const tab of featureGuideStations()) {
    strings.push(tab.label);
    for (const station of tab.stations) strings.push(station.name, station.line);
  }
  assert.equal(new Set(stepIds).size, stepIds.length);
  assert.equal(new Set(lessons.map((item) => item.id)).size, lessons.length);
  assert.ok(strings.every((text) => typeof text === "string" && text.length > 0), "guide text must be non-empty");
  assert.ok(strings.every((text) => sources.has(text)), "guide content must be available to translation automation");
  assert.ok(featureGuideEntries.every(([, lesson]) => lessons.some((item) => item.id === lesson)));
});

test("a release import without the preview define omits preview guide content", async () => {
  const saved = globalThis.__ENTROPYLAB_PREVIEW__;
  delete globalThis.__ENTROPYLAB_PREVIEW__;
  try {
    const release = await import("../src/js/feature-guide-content.js?release");
    const releaseInspect = release.featureGuideLessons().find((lesson) => lesson.id === "inspect");
    const previewInspect = featureGuideLessons().find((lesson) => lesson.id === "inspect");
    assert.deepEqual(releaseInspect.steps.map((step) => step.id), ["inspect-worksheet", "inspect-verdict"]);
    assert.deepEqual(previewInspect.steps.map((step) => step.id), ["inspect-worksheet", "inspect-silent-payments", "inspect-verdict"]);
    const steps = release.featureGuideLessons().find((lesson) => lesson.id === "nonce").steps;
    assert.equal(steps.some((step) => step.id === "nonce-taproot"), false, "without the define the preview-only step is absent");
    assert.equal(steps.length, 2, "the release copy keeps the two released steps");
    assert.ok(!release.featureGuideLessons().some(({ id }) => id === "bip322"));
    assert.ok(!release.featureGuideEntries.some(([, id]) => id === "bip322"));
    assert.ok(!release.featureGuideStations().some(tab => tab.stations.some(station => station.lesson === "bip322")));
    assert.equal(featureGuideLessons().find((lesson) => lesson.id === "nonce").steps.some((step) => step.id === "nonce-taproot"), true, "control: the preview copy keeps the step");
  } finally {
    globalThis.__ENTROPYLAB_PREVIEW__ = saved;
  }
});
// hodlApplyLocale() calls refresh() on every language change, so every guide
// entry (Basics, the general Guide button and each Explain this tool button)
// must relabel through the active translator. The labels are content-keyed
// English sources; the post-merge translation workflow fills the catalogs, so
// the test checks extraction and routing, not catalog contents.
test("refresh relabels the Guide, Basics and Explain this tool entries through the translator", async () => {
  const labels = ["Guide", "Basics", "Explain this tool"];
  const sources = await collectSources(fileURLToPath(new URL("..", import.meta.url)));
  for (const label of labels) assert.ok(sources.has(label), `${JSON.stringify(label)} is an extracted English source`);
  let locale = (text) => text;
  withPage(({ doc, guide, opener }) => {
    const basics = doc.createElement("button");
    basics.dataset.guideOpen = "basics";
    const custom = doc.createElement("button");
    custom.dataset.guideOpen = "seedqr";
    custom.dataset.guideCustomLabel = "";
    custom.textContent = "custom";
    doc.body.append(basics, custom);
    const explain = doc.querySelector('#calc-tool-intro [data-guide-open]');
    assert.ok(explain, "the tool intro gets an Explain this tool entry");
    const seen = [];
    locale = (text) => { seen.push(text); return `[de] ${text}`; };
    guide.refresh();
    for (const label of labels) assert.ok(seen.includes(label), `refresh() looks up ${JSON.stringify(label)}`);
    assert.equal(custom.textContent, "custom");
    assert.equal(opener.textContent, "[de] Guide");
    assert.equal(basics.textContent, "[de] Basics");
    assert.equal(explain.textContent, "[de] Explain this tool");
  }, (text) => locale(text));
});
test("guide entry and app lifecycle wiring belong to the source shell and boot", () => {
  const root = new URL("..", import.meta.url);
  const doc = new MiniDocument();
  doc.body.innerHTML = readFileSync(new URL("src/shell.html", root), "utf8");
  assert.ok(doc.getElementById("guide-open")?.hasAttribute("data-guide-open"));
  const basics = doc.getElementById("guide-basics");
  assert.equal(basics?.dataset.guideOpen, "basics", "the page needs a direct beginner entry");
  const entries = [...basics.parentElement.children];
  assert.ok(entries.indexOf(basics) < entries.indexOf(doc.getElementById("guide-open")), "the beginner entry precedes the general contents control");
  for (const [id] of featureGuideEntries) assert.ok(doc.getElementById(id), `missing context target ${id}`);
  assert.ok(doc.getElementById("ln-nodekey-tool-intro"), "missing context target ln-nodekey-tool-intro");
  const app = readFileSync(new URL("src/js/app.js", root), "utf8");
  assert.match(app, /hodlFeatureGuide\s*=\s*initFeatureGuide\(/);
  assert.match(app, /hodlFeatureGuide\?\.refresh\(\)/);
  assert.match(app, /function hodlApplyLocale\(\) \{\s*hodlFeatureGuide\?\.refresh\(\);\s*if \(typeof hodlFieldHelp !== "undefined"\) hodlFieldHelp\?\.mount\(\);/);
});

// The Guide's Open tool action must land on the lesson's own station: the
// Privacy workspace keeps whichever station was last shown (BIP-47 included),
// so the Silent Payments lesson selects its station, as PSBT lessons do theirs.
test("Open tool from a workspace lesson selects that lesson's station before focus moves", () => {
  const app = readFileSync(new URL("../src/js/app.js", import.meta.url), "utf8");
  const head = app.indexOf("onOpenTool: (tool, lesson) => {");
  assert.ok(head >= 0, "the boot wiring passes onOpenTool to initFeatureGuide");
  let depth = 0, end = -1;
  for (let i = app.indexOf("{", head); i < app.length; i++) {
    if (app[i] === "{") depth++;
    else if (app[i] === "}" && --depth === 0) { end = i + 1; break; }
  }
  const source = `return (tool, lesson) => ${app.slice(app.indexOf("{", head), end)}`;
  const run = (tool, lesson, preview = false, withMusig2Heading = false) => {
    const state = { workspace: "sp", privacy: "bip47", psbt: "inspector", seedTool: "seedxor", calls: [], frames: [], activeElement: null };
    const heading = {
      tabindex: null,
      hasAttribute(name) { return name === "tabindex" && this.tabindex !== null; },
      setAttribute(name, value) { if (name === "tabindex") this.tabindex = value; },
      scrollIntoView(options) { state.calls.push(["scroll", "#musig2-heading", options]); },
      focus() { state.calls.push(["focus", "#musig2-heading"]); state.activeElement = heading; },
    };
    state.heading = heading;
    const window = { scrollTo: (...args) => state.calls.push(["window.scrollTo", ...args]) };
    const requestAnimationFrame = (callback) => {
      state.frames.push(callback);
      return state.frames.length;
    };
    const doc = {
      getElementById: (id) => {
        if (preview && id === "seedtools-tool-tabs") return {};
        if (withMusig2Heading && id === "musig2-heading") return heading;
        return null;
      },
      querySelector: (selector) => ({ focus: () => state.calls.push(["focus", selector]) }),
    };
    const onOpenTool = new Function("hodlShowWorkspace", "hodlShowPsbtTool", "hodlShowPrivacyTool", "hodlShowSeedTool", "document", "requestAnimationFrame", source)(
      (id) => {
        state.calls.push(["workspace", id]);
        state.workspace = id;
        if (tool === "msig" && lesson === "musig2" && withMusig2Heading) {
          window.scrollTo(0, 0);
          requestAnimationFrame(() => window.scrollTo(0, 0));
        }
      },
      (id, focus) => { state.calls.push(["psbt", id, focus]); state.psbt = id; },
      (id, focus) => { state.calls.push(["privacy", id, focus]); state.privacy = id; },
      (id, focus) => { state.calls.push(["seed", id, focus]); state.seedTool = id; },
      doc,
      requestAnimationFrame,
    );
    onOpenTool(tool, lesson);
    while (state.frames.length) state.frames.shift()();
    return state;
  };
  const silent = run("sp", "silent");
  assert.equal(silent.workspace, "sp");
  assert.equal(silent.privacy, "sp", "the Silent Payments lesson must not leave the BIP-47 station selected");
  assert.deepEqual(silent.calls, [["workspace", "sp"], ["privacy", "sp", true]]);
  assert.deepEqual(run("psbt", "nonce").calls, [["workspace", "psbt"], ["psbt", "nonce", true]]);
  const bip85Preview = run("bip85", "bip85", true);
  assert.equal(bip85Preview.seedTool, "bip85", "the Guide must not leave Seed XOR selected");
  assert.deepEqual(bip85Preview.calls, [["workspace", "bip85"], ["seed", "bip85", true]]);
  const seedxorPreview = run("bip85", "seedxor", true);
  assert.equal(seedxorPreview.seedTool, "seedxor", "the Seed XOR lesson selects its own station");
  assert.deepEqual(seedxorPreview.calls, [["workspace", "bip85"], ["seed", "seedxor", true]]);
  const codex32Preview = run("bip85", "codex32", true);
  assert.equal(codex32Preview.seedTool, "codex32", "the Codex32 lesson selects its own station");
  assert.deepEqual(codex32Preview.calls, [["workspace", "bip85"], ["seed", "codex32", true]]);
  assert.deepEqual(run("psbt", "pjcheck").calls, [["workspace", "psbt"], ["psbt", "pjcheck", true]], "the Payjoin check lesson selects its own station");
  const bip47 = run("sp", "bip47");
  assert.equal(bip47.privacy, "bip47", "the BIP-47 lesson selects its own station");
  assert.deepEqual(bip47.calls, [["workspace", "sp"], ["privacy", "bip47", true]]);
  assert.deepEqual(run("bip85", "bip85").calls, [["workspace", "bip85"], ["focus", '#workspace-tabs [data-workspace="bip85"]']]);
  assert.deepEqual(run("calc", "keys").calls, [["workspace", "calc"], ["focus", '#workspace-tabs [data-workspace="calc"]']]);
  const musig2 = run("msig", "musig2", false, true);
  assert.deepEqual(musig2.calls, [
    ["workspace", "msig"],
    ["window.scrollTo", 0, 0],
    ["window.scrollTo", 0, 0],
    ["scroll", "#musig2-heading", { block: "start" }],
    ["focus", "#musig2-heading"],
  ], "the heading scrolls and focuses after the workspace scroll restore");
  assert.equal(musig2.activeElement, musig2.heading, "the MuSig2 heading has focus");
  assert.equal(musig2.heading.tabindex, "-1", "the MuSig2 heading becomes programmatically focusable");
  const msigTabFocus = [["workspace", "msig"], ["focus", '#workspace-tabs [data-workspace="msig"]']];
  assert.deepEqual(run("msig", "multisig", false, true).calls, msigTabFocus, "other MultiSig lessons keep workspace-tab focus");
  assert.deepEqual(run("msig", "musig2").calls, msigTabFocus, "a missing preview heading keeps workspace-tab focus");
});

// Built fresh from these sources, never read from the committed entropylab.html:
// CI commits that artifact only after a merge, so on a pull request it predates
// the change, and `npm run ci` runs this suite before its own build. A temporary
// zero-merge release history keeps the builds independent of the checkout's
// history; only the copied resolver receives the temporary baseline.
const buildRelease = (root, out, ...flags) => {
  const tree = mkdtempSync(join(tmpdir(), "entropylab-guide-tree-"));
  try {
    for (const path of ["src", "scripts", "assets", "manifest.webmanifest", "package.json"]) {
      cpSync(join(root, path), join(tree, path), { recursive: true });
    }
    writeFileSync(join(tree, ".gitignore"), "node_modules\n");
    symlinkSync(join(root, "node_modules"), join(tree, "node_modules"), "junction");
    const packagePath = join(tree, "package.json");
    const pkg = JSON.parse(readFileSync(packagePath, "utf8"));
    writeFileSync(packagePath, `${JSON.stringify({ ...pkg, version: "1.1.0" }, null, 2)}\n`);
    const git = (...args) => execFileSync("git", [
      "-c", "user.name=test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false",
      "-c", "core.autocrlf=false", ...args,
    ], { cwd: tree, encoding: "utf8" }).trim();
    git("init", "--quiet");
    git("commit", "--allow-empty", "--quiet", "-m", "v1.1.0 baseline");
    const baseline = git("rev-parse", "HEAD");
    const versionPath = join(tree, "scripts/version.mjs");
    const source = readFileSync(versionPath, "utf8");
    const injected = source.replace(
      /const BASELINE = \{ line: "1\.1", commit: "[0-9a-f]{40}" \};/,
      `const BASELINE = { line: "1.1", commit: "${baseline}" };`,
    );
    assert.notEqual(injected, source, "the copied build must use the temporary repository's baseline");
    writeFileSync(versionPath, injected);
    git("add", "-A");
    git("commit", "--quiet", "-m", "sources");
    execFileSync(process.execPath, [join(tree, "scripts/build.mjs"), "--out", out, ...flags], { cwd: tree, stdio: "pipe" });
  } finally {
    rmSync(tree, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
};

for (const preview of [false, true]) {
  test(`the compiled ${preview ? "preview" : "release"} has the expected Guide surface`, () => {
    const root = fileURLToPath(new URL("..", import.meta.url));
    const out = mkdtempSync(join(tmpdir(), "entropylab-guide-"));
    try {
      const args = preview ? ["--preview"] : [];
      buildRelease(root, out, ...args);
      const html = readFileSync(join(out, "entropylab.html"), "utf8");
      const bundle = html.match(/<script id="btc-calc-script">([\s\S]*?)<\/script>/)?.[1];
      assert.ok(bundle, "app bundle missing");
      const doc = new MiniDocument();
      doc.body.innerHTML = html.replace(/<script\b[^>]*>[\s\S]*?<\/script>|<style\b[^>]*>[\s\S]*?<\/style>/gi, "");
      assert.equal(!!doc.getElementById("bip322-tool-intro"), preview);
      assert.equal(bundle.includes("bip322-tool-intro"), preview);
      assert.equal(doc.getElementById("guide-basics")?.dataset.guideOpen, preview ? "basics" : undefined);
      assert.equal(!!doc.getElementById("guide-open")?.hasAttribute("data-guide-open"), preview);
      for (const id of ["guide-basics", "guide-open", "feature-guide-dialog", "guide-contents", "guide-download-verification", "seedqr-template", "seedqr-lesson"]) {
        assert.equal(bundle.includes(id), preview, `incorrect build exposure for ${id}`);
      }
    } finally {
      rmSync(out, { recursive: true, force: true });
    }
  });
}
test("the first basics step exposes a fixed verification link without automatic I/O or tool navigation", () => withPage(({ guide, doc, opener, opened }) => {
  guide.open("basics", opener);
  const link = doc.getElementById("guide-download-verification");
  assert.ok(link, "the named verification instructions must be actionable");
  assert.equal(link.getAttribute("href"), "https://github.com/OogaBoogaX/entropylab#verifying-the-download");
  assert.equal(link.getAttribute("target"), "_blank");
  assert.ok(link.getAttribute("rel").split(/\s+/).includes("noopener"));
  assert.ok(link.getAttribute("rel").split(/\s+/).includes("noreferrer"));
  assert.ok(link.textContent);
  assert.deepEqual(opened, []);
}, text => `<img src=x>${text}`));
test("optional routes advance only explicitly and reject unknown routes", () => withPage(({ guide, click, doc, opened, opener }) => {
  guide.open(null, opener);
  click('#guide-route-recovery');
  assert.equal(doc.getElementById('guide-step').dataset.guideStep, 'exports-public');
  finishGuide(doc, click);
  click('#guide-route-next');
  assert.equal(doc.getElementById('guide-step').dataset.guideStep, 'multisig-quorum');
  assert.deepEqual(opened, []);
  click('#guide-contents');
  click('#guide-lesson-basics');
  assert.equal(doc.getElementById('guide-route-next'), null);
}));
test("optional checks give feedback without advancing or touching wallet data", () => withPage(({ guide, click, doc, opener }) => {
  guide.open('basics', opener);
  for (let i = 1; i < featureGuideLessons().find(item => item.id === 'basics').steps.length; i++) click('#guide-next');
  const before = doc.getElementById('guide-step').dataset.guideStep;
  click('#guide-answer-0');
  assert.equal(doc.getElementById('guide-feedback').dataset.guideCorrect, 'false');
  click('#guide-answer-1');
  assert.equal(doc.getElementById('guide-feedback').dataset.guideCorrect, 'true');
  assert.equal(doc.activeElement, doc.getElementById('guide-feedback'));
  assert.equal(doc.getElementById('guide-step').dataset.guideStep, before);
}));

test("checks appear once after lesson concepts, never on earlier steps", () => withPage(({ guide, click, doc, opener }) => {
  for (const id of ['basics', 'exports', 'inspect', 'bip85']) {
    guide.open(id, opener);
    const lesson = featureGuideLessons().find(item => item.id === id);
    for (let i = 0; i < lesson.steps.length; i++) {
      assert.equal(!!doc.getElementById('guide-check'), i === lesson.steps.length - 1, `${id} step ${i}`);
      click('#guide-next');
    }
    assert.equal(doc.getElementById('guide-check'), null);
  }
}));
test("completed route reopening offers the next lesson, while interruptions resume the same step", () => withPage(({ guide, click, doc, opened, opener }) => {
  guide.open(null, opener); click('#guide-route-wallet');
  finishGuide(doc, click);
  click('#guide-close'); guide.open(null, opener);
  assert.equal(doc.getElementById('guide-resume'), null);
  click('#guide-continue-route');
  assert.equal(doc.getElementById('guide-step').dataset.guideStep, 'keys-methods');
  click('#guide-next'); click('#guide-close'); guide.open(null, opener); click('#guide-resume');
  assert.equal(doc.getElementById('guide-step').dataset.guideStep, 'keys-labs');
  finishGuide(doc, click);
  assert.ok(doc.getElementById('guide-finish-lessons'));
  click('#guide-finish-bip85');
  assert.equal(doc.getElementById('guide-step').dataset.guideStep, 'bip85-recipe');
  assert.deepEqual(opened, []);
}));

test("diagram highlights are bound to concept IDs and first-use basics terms are explained", () => withPage(({ guide, click, doc, opener }) => {
  guide.open('basics', opener);
  assert.equal(doc.getElementById('guide-story'), null);
  click('#guide-next');
  assert.equal(doc.querySelector('[aria-current="step"]').dataset.guideStage, 'keys');
  click('#guide-next');
  assert.equal(doc.querySelector('[aria-current="step"]').dataset.guideStage, 'input');
  assert.ok(featureGuideLessons().find(item => item.id === 'basics').steps.every(item => item.term?.length === 2));
}));

test("the Basics entry continues into the wallet route and contents offers one way to start it", () => withPage(({ doc, click, opened, opener }) => {
  const basics = doc.createElement("button");
  basics.id = "basics-entry";
  basics.dataset.guideOpen = "basics";
  doc.body.append(basics);
  click("#basics-entry");
  finishGuide(doc, click);
  assert.equal(doc.getElementById("guide-content").dataset.guideComplete, "basics");
  assert.equal(doc.getElementById("guide-route-next")?.dataset.guideLesson, "keys", "the beginner entry must not dead-end");
  click("#guide-route-next");
  assert.equal(doc.getElementById("guide-step").dataset.guideStep, "keys-methods");
  assert.deepEqual(opened, []);
  click("#guide-close");
  click("#guide-open");
  const starts = doc.querySelectorAll('#guide-content [data-guide-lesson="wallet"], #guide-content [data-guide-lesson="basics"]').filter(node => !node.closest("#guide-browse"));
  assert.equal(starts.length, 1, "one contents control starts the beginner route");
}));
test("finish screens never offer the lesson just finished", () => withPage(({ guide, click, doc, opener }) => {
  for (const lesson of featureGuideLessons()) {
    guide.open(lesson.id, opener);
    finishGuide(doc, click);
    assert.ok(doc.getElementById("guide-finish-lessons")?.querySelector("[data-guide-lesson]"), `${lesson.id} offers other lessons`);
    assert.equal(doc.querySelector(`#guide-finish-lessons [data-guide-lesson="${lesson.id}"]`), null, `${lesson.id} offers itself`);
  }
}));
test("the step announcement is one persistent live region updated in place", () => withPage(({ guide, click, doc, opener }) => {
  guide.open("keys", opener);
  const progress = doc.getElementById("guide-progress");
  assert.equal(progress.getAttribute("role"), "status");
  assert.equal(progress.getAttribute("aria-live"), "polite");
  const first = progress.textContent;
  click("#guide-next");
  assert.equal(doc.getElementById("guide-progress"), progress, "Next must not recreate the live region");
  assert.notEqual(progress.textContent, first);
  click("#guide-next");
  click("#guide-back");
  assert.equal(doc.getElementById("guide-progress"), progress, "Back and finish must not recreate the live region");
  assert.ok(progress.isConnected);
}, (text, params) => text.replace(/\{(\w+)\}/g, (_, key) => params?.[key] ?? "")));
test("guide sentences are whole translation units, never glued fragments", () => {
  const keys = [];
  // A template's output must never be fed into another template or concatenated.
  const translate = (text, params) => {
    keys.push(text);
    for (const value of Object.values(params ?? {})) assert.ok(!String(value).includes("\u27e6"), `${JSON.stringify(text)} nests a translated template`);
    return text.includes("{") ? `\u27e6${text}\u27e7` : text;
  };
  withPage(({ guide, click, doc, opener }) => {
    guide.open(null, opener);
    click("#guide-route-wallet");
    click("#guide-next");
    guide.open("basics", opener);
    reachGuideQuiz(doc, click);
    click("#guide-answer-0");
    click("#guide-answer-1");
    finishGuide(doc, click);
  }, translate);
  assert.ok(keys.length);
  for (const key of keys) assert.equal(key, key.trim(), `${JSON.stringify(key)} is a sentence fragment`);
});
test("step 1 keeps download verification in a closed disclosure with its fixed link", () => withPage(({ guide, doc, opener }) => {
  guide.open("basics", opener);
  const link = doc.getElementById("guide-download-verification");
  const disclosure = link?.closest("details");
  assert.ok(disclosure, "verification detail sits in a disclosure");
  assert.ok(disclosure.closest("#guide-step"));
  assert.equal(disclosure.hasAttribute("open"), false, "verification detail starts collapsed");
  assert.equal(disclosure.firstElementChild?.tagName, "SUMMARY");
}));

test("the dialog names the current lesson while its step heading keeps focus", () => withPage(({ guide, doc, click, opener }) => {
  guide.open("keys", opener);
  const dialog = doc.getElementById("feature-guide-dialog");
  const title = doc.getElementById(dialog.getAttribute("aria-labelledby"));
  assert.equal(title.textContent, featureGuideLessons().find(item => item.id === "keys").title);
  click("#guide-next");
  assert.equal(doc.activeElement, doc.getElementById("guide-focus"));
  assert.equal(doc.getElementById("guide-title"), title);
}));

test("Tab continues beside the focused guide heading without making headings ordinary tab stops", () => withPage(({ guide, doc, click, opener }) => {
  const tab = (shiftKey = false) => doc.getElementById("feature-guide-overlay").dispatchEvent({ type: "keydown", key: "Tab", shiftKey, preventDefault() {} });
  const checkHeading = (next) => {
    const heading = doc.getElementById("guide-focus");
    assert.equal(doc.activeElement, heading);
    tab();
    assert.equal(doc.activeElement, next);
    heading.focus();
    tab(true);
    assert.equal(doc.activeElement, doc.getElementById("guide-close"));
    tab();
    assert.equal(doc.activeElement, next, "normal traversal must skip the heading");
  };
  guide.open(null, opener);
  checkHeading(doc.getElementById("guide-route-wallet"));
  guide.open("basics", opener);
  checkHeading(doc.getElementById("guide-verify").querySelector("summary"));
  finishGuide(doc, click);
  checkHeading(doc.getElementById("guide-route-next"));
}));

test("Tab continues from focused quiz feedback in either direction and otherwise skips it", () => withPage(({ guide, doc, click, opener }) => {
  const tab = (shiftKey = false) => doc.getElementById("feature-guide-overlay").dispatchEvent({ type: "keydown", key: "Tab", shiftKey, preventDefault() {} });
  guide.open("basics", opener);
  reachGuideQuiz(doc, click);
  doc.getElementById("guide-check").open = true;
  click("#guide-answer-1");
  const feedback = doc.getElementById("guide-feedback");
  assert.equal(doc.activeElement, feedback);
  tab();
  assert.equal(doc.activeElement, doc.getElementById("guide-contents"));
  feedback.focus();
  tab(true);
  assert.equal(doc.activeElement, doc.getElementById("guide-answer-1"));
  tab();
  assert.equal(doc.activeElement, doc.getElementById("guide-contents"), "normal traversal must skip feedback");
  tab(true);
  assert.equal(doc.activeElement, doc.getElementById("guide-answer-1"));
}));

test("finish recommendations stay behind an optional disclosure and reach every other lesson", () => withPage(({ guide, doc, click, opener, opened }) => {
  guide.open("basics", opener);
  finishGuide(doc, click);
  const links = doc.getElementById("guide-finish-lessons");
  const disclosure = links.closest("details");
  assert.ok(disclosure);
  assert.equal(disclosure.hasAttribute("open"), false);
  const ids = links.querySelectorAll("[data-guide-lesson]").map(node => node.dataset.guideLesson).sort();
  assert.deepEqual(ids, featureGuideLessons().map(item => item.id).filter(id => id !== "basics" && id !== "keys").sort());
  disclosure.open = true;
  click("#guide-finish-session");
  assert.equal(doc.getElementById("guide-step").dataset.guideStep, "session-controls");
  assert.deepEqual(opened, []);
}));

test("optional diagrams follow the lesson's explanation rather than preceding its heading", () => withPage(({ guide, doc, opener }) => {
  guide.open("keys", opener);
  const story = doc.getElementById("guide-story");
  assert.equal(story.parentElement, doc.getElementById("guide-step"));
  assert.notEqual(story, story.parentElement.firstElementChild);
  assert.equal(story.hasAttribute("open"), false);
}));

test("the final basics step keeps the tool overview optional without hiding the check", () => withPage(({ guide, doc, click, opener }) => {
  guide.open("basics", opener);
  for (let i = 1; i < featureGuideLessons()[0].steps.length; i++) click("#guide-next");
  const topics = doc.getElementById("guide-topics");
  const overview = topics.closest("details");
  assert.equal(overview.id, "guide-tool-overview");
  assert.equal(overview.hasAttribute("open"), false);
  assert.equal(topics.children.length, featureGuideLessons()[0].steps.at(-1).topics.length);
  assert.equal(doc.getElementById("guide-check").closest("#guide-tool-overview"), null);
}));

const expectedStationTabs = [
  ["calc", ["keys"]],
  ["msig", ["multisig", "musig2"]],
  ["psbt", ["inspect", "edit", "nonce", "pjcheck"]],
  ["ln", ["ln-decode", "ln-nodekey"]],
  ["core", ["core"]],
  ["bip85", ["bip85", "codex32", "seedxor"]],
  ["sp", ["silent", "bip47"]],
  ["vanity", ["vanity"]],
  ["journal", ["journal", "notes", "journal-keys", "journal-session"]],
  ["verify", ["ots", "slip39", "bip322", "seedqr", null, null]],
];
// The policy viewer is the final preview station in Verify.
expectedStationTabs.find(([id]) => id === "verify")[1].push("watch-policy");

test("Codex32 shares have a lesson and an Explain this tool entry in Seed tools order", () => {
  const seedStations = featureGuideStations().find((tab) => tab.id === "bip85")?.stations;
  assert.equal(seedStations?.[1]?.lesson, "codex32");
  const lesson = featureGuideLessons().find((item) => item.id === "codex32");
  assert.ok(lesson, "the Codex32 lesson exists");
  assert.equal(lesson.tool, "bip85");
  assert.equal(lesson.steps.length, 2);
  const bip85 = featureGuideEntries.findIndex(([id]) => id === "bip85-tool-intro");
  const codex32 = featureGuideEntries.findIndex(([id]) => id === "codex32-tool-intro");
  const seedxor = featureGuideEntries.findIndex(([id]) => id === "seedxor-tool-intro");
  assert.ok(codex32 >= 0, "the Codex32 entry exists");
  assert.deepEqual(featureGuideEntries[codex32], ["codex32-tool-intro", "codex32"]);
  assert.ok(bip85 < codex32 && codex32 < seedxor, "the Codex32 entry is between BIP-85 and Seed XOR");
});

test("Lightning, MuSig2, and Payjoin stations name lessons with the right tool and two steps", () => {
  const stations = featureGuideStations();
  const lessons = featureGuideLessons();
  const cases = [
    ["ln", 0, "ln-decode", "ln"],
    ["ln", 1, "ln-nodekey", "ln"],
    ["msig", 1, "musig2", "msig"],
    ["psbt", 3, "pjcheck", "psbt"],
  ];
  for (const [tabId, index, id, tool] of cases) {
    assert.equal(stations.find((tab) => tab.id === tabId)?.stations[index]?.lesson, id, `${tabId} station ${index}`);
    const lesson = lessons.find((item) => item.id === id);
    assert.ok(lesson, `${id} lesson exists`);
    assert.equal(lesson.tool, tool, id);
    assert.equal(lesson.steps.length, 2, id);
  }
});

test("Journal stations name lessons with the journal tool and two steps", () => {
  const stations = featureGuideStations().find((tab) => tab.id === "journal")?.stations;
  const lessons = featureGuideLessons();
  const cases = [
    [0, "journal"],
    [1, "notes"],
    [2, "journal-keys"],
    [3, "journal-session"],
  ];
  for (const [index, id] of cases) {
    assert.equal(stations?.[index]?.lesson, id, `Journal station ${index}`);
    const lesson = lessons.find((item) => item.id === id);
    assert.ok(lesson, `${id} lesson exists`);
    assert.equal(lesson.tool, "journal", id);
    assert.equal(lesson.steps.length, 2, id);
  }
  const journalSession = lessons.find((item) => item.id === "journal-session");
  assert.deepEqual(journalSession.steps.map((step) => step.id), ["journal-session-controls", "journal-session-end"]);
  const entries = [
    ["journal-tool-intro", "journal"],
    ["journal-notes-tool-intro", "notes"],
    ["journal-keymanager-tool-intro", "journal-keys"],
    ["journal-state-tool-intro", "journal-session"],
    ["journal-log-tool-intro", "journal-session"],
  ];
  for (const [intro, id] of entries) {
    assert.ok(featureGuideEntries.some((entry) => entry[0] === intro && entry[1] === id), `${intro} names ${id}`);
  }
});

test("the station table drives every Basics tab and multi-station line", async () => {
  const stations = featureGuideStations();
  assert.deepEqual(stations.map(tab => [tab.id, tab.stations.map(station => station.lesson)]), expectedStationTabs);
  const joins = [];
  const translate = (text, params) => {
    if (text === "{label}: {line}") joins.push(params);
    return text.replace(/\{(\w+)\}/g, (_, key) => params?.[key] ?? "");
  };
  const ready = featureGuideLessons(translate)[0].steps.find(step => step.id === "basics-ready");
  const expectedTopics = stations.flatMap(tab => [
    tab.stations.length === 1 ? `${tab.label}: ${tab.stations[0].line}` : tab.label,
    ...(tab.stations.length > 1 ? tab.stations.map(station => `${station.name}: ${station.line}`) : []),
  ]);
  assert.deepEqual(ready.topics, expectedTopics, "the rendered English overview is unchanged");
  const expectedJoins = stations.flatMap(tab => tab.stations.map(station => ({
    label: tab.stations.length === 1 ? tab.label : station.name,
    line: station.line,
  })));
  assert.deepEqual(joins, expectedJoins, "each station line is joined through one translation unit");
  const sources = await collectSources(fileURLToPath(new URL("..", import.meta.url)));
  assert.ok(sources.has("{label}: {line}"), "the joined overview sentence is extracted for translation");
});

test("station lessons navigate only on an available tool's explicit action", () => withPage(({ guide, doc, click, opened, opener }) => {
  const lessons = featureGuideLessons();
  for (const id of expectedStationTabs.flatMap(([, stations]) => stations).filter(Boolean)) {
    const tool = lessons.find(lesson => lesson.id === id)?.tool;
    assert.ok(tool, `${id} has a workspace tool`);
    guide.open(id, opener);
    if (tool === "journal") {
      assert.equal(doc.querySelector('[data-guide-action="open-tool"]'), null, `${id} has no tool action`);
      assert.deepEqual(opened, [], `${id} does not navigate when opened`);
      continue;
    }
    assert.ok(doc.querySelector('[data-guide-action="open-tool"]'), `${id} offers Open this tool`);
    assert.deepEqual(opened, [], `${id} does not navigate when opened`);
    click('[data-guide-action="open-tool"]');
    assert.deepEqual(opened, [[tool, id]], id);
    opened.length = 0;
  }
}));

test("the paper walkthrough keeps the station directory optional on its first step", () => withPage(({ guide, doc, opener }) => {
  guide.open("seedqr", opener);
  const directory = doc.getElementById("guide-stations").closest("details");
  assert.ok(directory && !directory.open);
  assert.equal(doc.querySelector("#guide-step h3").closest("details"), null);
}));

test("multi-station first steps list every neighbour and mark only the current station", () => withPage(({ guide, doc, click, opener }) => {
  const cases = [
    ["inspect", "psbt", ["inspect", "edit", "nonce", "pjcheck"]],
    ["edit", "psbt", ["inspect", "edit", "nonce", "pjcheck"]],
    ["nonce", "psbt", ["inspect", "edit", "nonce", "pjcheck"]],
    ["silent", "sp", ["silent", "bip47"]],
    ["bip47", "sp", ["silent", "bip47"]],
  ];
  for (const [id, tab, stationIds] of cases) {
    guide.open(id, opener);
    const list = doc.getElementById("guide-stations");
    assert.equal(list?.dataset.guideStations, tab, id);
    assert.ok(list.closest("#guide-step"), `${id} places the list in its step`);
    assert.deepEqual(list.querySelectorAll("[data-guide-station]").map(node => node.dataset.guideStation), stationIds, id);
    const current = list.querySelectorAll('[aria-current="true"]');
    assert.equal(current.length, 1, id);
    assert.equal(current[0].dataset.guideStation, id);
    click("#guide-next");
    assert.equal(doc.getElementById("guide-stations"), null, `${id} lists stations only on its first step`);
  }
  guide.open("vanity", opener);
  assert.equal(doc.getElementById("guide-stations"), null, "single-station tabs show no station list");
}));

test("existing and new Explain this tool entries open their own lessons", () => withPage(({ doc, click }) => {
  const expected = [
    ["calc-tool-intro", "keys"], ["msig-tool-intro", "multisig"],
    ["musig2-tool-intro", "musig2"],
    ["psbt-tool-intro", "inspect"], ["psbted-tool-intro", "edit"],
    ["nonce-tool-intro", "nonce"], ["pjcheck-tool-intro", "pjcheck"],
    ["ln-tool-intro", "ln-decode"], ["ln-nodekey-tool-intro", "ln-nodekey"],
    ["bip85-tool-intro", "bip85"],
    ["sp-tool-intro", "silent"], ["vanity-tool-intro", "vanity"],
    ["codex32-tool-intro", "codex32"],
    ["seedxor-tool-intro", "seedxor"], ["core-tool-intro", "core"],
    ["journal-tool-intro", "journal"], ["journal-notes-tool-intro", "notes"],
    ["journal-keymanager-tool-intro", "journal-keys"], ["journal-state-tool-intro", "journal-session"],
    ["journal-log-tool-intro", "journal-session"],
    ["bip322-tool-intro", "bip322"],
  ];
  assert.deepEqual(featureGuideEntries, expected);
  const lessons = featureGuideLessons();
  for (const [intro, id] of expected) {
    const selector = `#${intro} [data-guide-open]`;
    assert.equal(doc.querySelector(selector)?.dataset.guideOpen, id, intro);
    click(selector);
    assert.equal(doc.getElementById("guide-step").dataset.guideStep, lessons.find(lesson => lesson.id === id).steps[0].id, intro);
    click("#guide-close");
  }
}));

// Contract with the workspace tab strip (app.js builds it from
// hodlWorkspaceTabs): every released tab ID has one station-table entry, and
// the Basics map uses the wide label shown by the preview tab strip.
test("basics tour covers every released workspace tab by its shown label", () => {
  const source = readFileSync(fileURLToPath(new URL("../src/js/app.js", import.meta.url)), "utf8");
  const match = source.match(/^var hodlWorkspaceTabs = (\[.*\]);$/m);
  assert.ok(match, "hodlWorkspaceTabs declaration not found");
  const tabs = JSON.parse(match[1]);
  assert.ok(tabs.length > 0);
  const preview = source.match(/^if \(PREVIEW\) \{([\s\S]*?)^\}$/m);
  assert.ok(preview, "preview tab rename block not found");
  const assignments = [...preview[1].matchAll(/bip85Tab\[(\d+)\] = ("(?:[^"\\]|\\.)*");/g)];
  assert.deepEqual(assignments.map((assignment) => Number(assignment[1])), [1, 2, 3], "the preview rename has three parsed assignments");
  const bip85 = tabs.find(([id]) => id === "bip85");
  assert.ok(bip85);
  for (const [, index, value] of assignments) bip85[Number(index)] = JSON.parse(value);
  const stations = featureGuideStations();
  const appTabIds = tabs.map(([id]) => id).sort();
  const stationTabIds = stations.map(tab => tab.id).sort();
  assert.deepEqual(stationTabIds, appTabIds, "the station table must cover exactly the app workspace tab ids");
  for (const [id, label, , wide = label] of tabs) {
    assert.equal(stations.find(tab => tab.id === id)?.label, wide, `${id} uses its wide preview tab label`);
  }
});

const { fieldHelpRegistry, mountFieldHelp, initFieldHelp } = await import("../src/js/field-help.js");
const fieldHelpT = (text, params) => text.replace(/\{(\w+)\}/g, (_, key) => params?.[key] ?? "");
const fieldHelpPage = () => {
  const doc = new MiniDocument();
  doc.body.innerHTML = `
    <div id="calc-card">
      <div id="modes" role="group" aria-labelledby="key-method-label"><p id="key-method-label">Derivation method</p></div>
      <div id="form">
        <p class="label" id="seed-label">Your 24-word seed phrase</p><textarea id="seed" aria-labelledby="seed-label"></textarea>
        <p class="label" id="dice-label">Dice rolls</p><div class="dice-input-shell"><pre class="dice-input-highlight" id="dice-highlight" translate="no" aria-hidden="true"></pre><textarea id="dice" placeholder="415263415263…" aria-describedby="dice-meta" aria-labelledby="dice-label"></textarea></div>
        <p class="label" id="private-key-input-label">Private key</p><div class="dice-input-shell private-key-input-shell"><input id="secure-key" type="text" aria-labelledby="private-key-input-label"></div>
      </div>
      <div class="passphrase-field">
        <label for="pass">Passphrase (optional)</label>
        <div class="dice-input-shell"><input id="pass"></div>
        <p id="passphrase-length-note"></p>
      </div>
      <div class="key-settings-row">
        <label class="field" for="key-network" id="key-network-field"><span id="key-network-label">Network</span><select id="key-network" aria-labelledby="key-network-label"></select></label>
        <label class="field" for="script-type" id="script-type-field"><span id="script-type-label">Script type</span><select id="script-type" aria-labelledby="script-type-label"></select></label>
        <label class="field derivation-path-field" for="derivation-path" id="derivation-path-field"><span id="derivation-path-label">Derivation path</span><input id="derivation-path" type="text" aria-describedby="derivation-path-help" aria-labelledby="derivation-path-label"><span class="field-note" id="derivation-path-help">BIP-88 full path template · edit directly to use a custom path</span></label>
      </div>
      <div class="field">
        <label for="address-start" id="address-start-label">Starting address index</label>
        <div class="derivation-index-control"><input id="address-start"></div>
      </div>
    </div>
    <button id="theme-toggle" type="button"></button>`;
  return doc;
};
const fieldHelpDynamicForm = `
  <p class="label" id="seed-label">Your 24-word seed phrase</p><textarea id="seed" aria-labelledby="seed-label"></textarea>
  <p class="label" id="dice-label">Dice rolls</p><div class="dice-input-shell"><pre class="dice-input-highlight" id="dice-highlight" translate="no" aria-hidden="true"></pre><textarea id="dice" placeholder="415263415263…" aria-describedby="dice-meta" aria-labelledby="dice-label"></textarea></div>
  <p class="label" id="private-key-input-label">Private key</p><div class="dice-input-shell private-key-input-shell"><input id="secure-key" type="text" aria-labelledby="private-key-input-label"></div>`;

test("field help registry has one non-empty note for each confirmed Key Station control", () => {
  const ids = Object.keys(fieldHelpRegistry);
  const expected = ["modes", "seed", "pass", "dice", "key-network", "script-type", "derivation-path", "address-start", "secure-key"];
  assert.deepEqual(ids.slice().sort(), expected.sort());
  assert.equal(new Set(ids).size, ids.length);
  for (const id of ids) {
    assert.equal(typeof fieldHelpRegistry[id].note, "string", id);
    assert.ok(fieldHelpRegistry[id].note.trim().length > 0, id);
  }
});

test("field help mounts one named disclosure per present field", () => {
  const doc = fieldHelpPage();
  mountFieldHelp(doc, { T: fieldHelpT });
  const entries = Object.entries(fieldHelpRegistry);
  assert.equal(doc.querySelectorAll("[data-field-help]").length, entries.length);
  for (const [id, entry] of entries) {
    const buttons = doc.querySelectorAll(`[data-field-help="${id}"]`);
    assert.equal(buttons.length, 1, id);
    const button = buttons[0];
    assert.equal(button.textContent, "?");
    assert.equal(button.getAttribute("aria-expanded"), "false");
    assert.equal(button.getAttribute("aria-label"), fieldHelpT("Help: {label}", { label: entry.label }), id);
    const note = doc.getElementById(button.getAttribute("aria-controls"));
    assert.ok(note, id);
    assert.equal(note.getAttribute("data-field-help-note"), id);
    assert.equal(note.hidden, true, id);
    assert.ok(note.textContent.length > 0, id);
  }
});

test("field help buttons follow non-wrapping labels without changing accessible names", () => {
  const doc = fieldHelpPage();
  const fields = Object.entries(fieldHelpRegistry).map(([id, entry]) => {
    const control = doc.getElementById(entry.controls[0]);
    if (control.closest("label")) return null;
    const labelledBy = control.getAttribute("aria-labelledby") || "";
    const label = labelledBy.split(/\s+/).filter(Boolean).map((part) => doc.getElementById(part)).find(Boolean) ||
      doc.querySelector(`label[for="${control.id}"]`);
    assert.ok(label, id);
    return { id, label, name: label.textContent };
  }).filter(Boolean);
  mountFieldHelp(doc, { T: fieldHelpT });
  for (const { id, label, name } of fields) {
    const button = doc.querySelector(`[data-field-help="${id}"]`);
    assert.equal(button.closest("label"), null, id);
    assert.equal(label.querySelector("[data-field-help]"), null, `${id} must not name its help button`);
    assert.equal(label.textContent, name, `${id} accessible name is unchanged`);
    assert.equal(button.parentElement, label.parentElement, id);
    const siblings = [...label.parentElement.children];
    assert.equal(siblings[siblings.indexOf(label) + 1], button, `${id} button immediately follows its label`);
  }
});

test("field help remounting is idempotent and preserves only open disclosures", () => {
  const doc = fieldHelpPage();
  mountFieldHelp(doc, { T: fieldHelpT });
  const count = doc.querySelectorAll("[data-field-help]").length;
  const dice = doc.querySelector('[data-field-help="dice"]');
  dice.dispatchEvent({ type: "click" });
  assert.equal(dice.getAttribute("aria-expanded"), "true");
  assert.equal(doc.getElementById(dice.getAttribute("aria-controls")).hidden, false);

  mountFieldHelp(doc, { T: fieldHelpT });
  assert.equal(doc.querySelectorAll("[data-field-help]").length, count);
  assert.equal(doc.querySelectorAll('[data-field-help="dice"]').length, 1);
  assert.equal(doc.querySelector('[data-field-help="dice"]').getAttribute("aria-expanded"), "true");

  doc.getElementById("form").innerHTML = fieldHelpDynamicForm;
  mountFieldHelp(doc, { T: fieldHelpT });
  assert.equal(doc.querySelectorAll("[data-field-help]").length, count);
  const remounted = doc.querySelector('[data-field-help="dice"]');
  assert.equal(remounted.getAttribute("aria-expanded"), "true");
  assert.equal(doc.getElementById(remounted.getAttribute("aria-controls")).hidden, false);
  for (const id of ["seed", "secure-key"]) {
    assert.equal(doc.querySelector(`[data-field-help="${id}"]`).getAttribute("aria-expanded"), "false", id);
  }

  remounted.dispatchEvent({ type: "click" });
  mountFieldHelp(doc, { T: fieldHelpT });
  assert.equal(doc.querySelector('[data-field-help="dice"]').getAttribute("aria-expanded"), "false");
});

test("a click on a help note inside a wrapping label does not activate the labelled control", () => {
  const doc = fieldHelpPage();
  mountFieldHelp(doc, { T: fieldHelpT });
  // The "?" is a button, so a label without `for` would label it (its first labelable
  // descendant): a click on "Script type" would toggle help instead of opening the field.
  for (const id of ["script-type", "derivation-path"]) {
    const label = doc.getElementById(id).closest("label");
    assert.equal(label.getAttribute("for"), id, id);
    assert.ok(label.querySelector(`[data-field-help="${id}"]`), id);
  }
  const click = () => ({ type: "click", defaultPrevented: false, preventDefault() { this.defaultPrevented = true; } });
  for (const id of ["script-type", "derivation-path"]) {
    const note = doc.getElementById(doc.querySelector(`[data-field-help="${id}"]`).getAttribute("aria-controls"));
    assert.ok(note.closest("label"), id);
    const event = click();
    note.dispatchEvent(event);
    assert.equal(event.defaultPrevented, true, id);
  }
  // A note outside a label keeps ordinary clicks.
  const seedNote = doc.getElementById(doc.querySelector('[data-field-help="seed"]').getAttribute("aria-controls"));
  assert.equal(seedNote.closest("label"), null);
  const event = click();
  seedNote.dispatchEvent(event);
  assert.equal(event.defaultPrevented, false);
});

test("the field-help observer settles: a remount after a form render makes no further child-list changes", () => {
  const { MiniElement } = miniDom;
  const proto = MiniElement.prototype;
  const saved = {
    appendChild: proto.appendChild,
    append: proto.append,
    replaceChildren: proto.replaceChildren,
    text: Object.getOwnPropertyDescriptor(proto, "textContent"),
    html: Object.getOwnPropertyDescriptor(proto, "innerHTML"),
    observer: globalThis.MutationObserver,
  };
  let changes = 0, callback = null, observed = null;
  proto.appendChild = function (node) { changes += 1; return saved.appendChild.call(this, node); };
  proto.append = function (...nodes) { changes += 1; return saved.append.apply(this, nodes); };
  proto.replaceChildren = function (...nodes) { changes += 1; return saved.replaceChildren.apply(this, nodes); };
  Object.defineProperty(proto, "textContent", { configurable: true, get: saved.text.get, set(value) { changes += 1; saved.text.set.call(this, value); } });
  Object.defineProperty(proto, "innerHTML", { configurable: true, get: saved.html.get, set(value) { changes += 1; saved.html.set.call(this, value); } });
  globalThis.MutationObserver = class {
    constructor(fn) { callback = fn; }
    observe(target, options) { observed = { target, options }; }
    disconnect() {}
  };
  try {
    const doc = fieldHelpPage();
    initFieldHelp(doc, { T: fieldHelpT, themeToggle: doc.getElementById("theme-toggle") });
    assert.ok(callback, "initFieldHelp watches the Key Station for re-rendered forms");
    assert.deepEqual(observed.options, { childList: true, subtree: true });
    doc.getElementById("field-help-toggle").dispatchEvent({ type: "click" });

    // Each child-list change would queue the observer again; replay it until a pass changes nothing.
    const settle = () => {
      let rounds = 0;
      while (changes > 0) {
        assert.ok(rounds < 3, `the observer kept re-triggering itself (${rounds} rounds)`);
        changes = 0;
        callback([]);
        rounds += 1;
      }
      return rounds;
    };
    changes = 0;
    doc.getElementById("form").innerHTML = fieldHelpDynamicForm;
    assert.ok(settle() <= 2);
    assert.equal(doc.querySelectorAll('[data-field-help="dice"]').length, 1);
    // The header stays in step with the notes after the form is rebuilt.
    assert.equal(doc.getElementById("field-help-toggle").getAttribute("aria-pressed"), "true");
    for (const button of doc.querySelectorAll("[data-field-help]")) assert.equal(button.getAttribute("aria-expanded"), "true");

    // A remount with nothing to change makes no child-list change at all.
    changes = 0;
    callback([]);
    assert.equal(changes, 0);
  } finally {
    proto.appendChild = saved.appendChild;
    proto.append = saved.append;
    proto.replaceChildren = saved.replaceChildren;
    Object.defineProperty(proto, "textContent", saved.text);
    Object.defineProperty(proto, "innerHTML", saved.html);
    if (saved.observer === undefined) delete globalThis.MutationObserver;
    else globalThis.MutationObserver = saved.observer;
  }
});

test("field help remount translates the header, accessible names and notes after a locale switch", () => {
  let locale = fieldHelpT;
  const doc = fieldHelpPage();
  const help = initFieldHelp(doc, {
    T: (text, params) => locale(text, params),
    themeToggle: doc.getElementById("theme-toggle"),
  });
  locale = (text, params) => `[de] ${fieldHelpT(text, params)}`;
  help.mount();
  assert.equal(doc.getElementById("field-help-toggle").textContent, "[de] Show all help");
  for (const [id, entry] of Object.entries(fieldHelpRegistry)) {
    const button = doc.querySelector(`[data-field-help="${id}"]`);
    const expectedName = locale("Help: {label}", { label: locale(entry.label) });
    assert.equal(button.getAttribute("aria-label"), expectedName, id);
    assert.equal(doc.getElementById(button.getAttribute("aria-controls")).textContent, locale(entry.note), id);
  }
});

test("Show all help toggles every field note and per-field buttons still work", () => {
  const doc = fieldHelpPage();
  assert.ok(initFieldHelp(doc, { T: fieldHelpT, themeToggle: doc.getElementById("theme-toggle") }));
  const toggle = doc.getElementById("field-help-toggle");
  assert.ok(toggle);
  assert.equal(toggle.getAttribute("aria-pressed"), "false");
  const assertNotes = (open) => {
    for (const button of doc.querySelectorAll("[data-field-help]")) {
      assert.equal(button.getAttribute("aria-expanded"), String(open));
      assert.equal(doc.getElementById(button.getAttribute("aria-controls")).hidden, !open);
    }

  };

  toggle.dispatchEvent({ type: "click" });
  assert.equal(toggle.getAttribute("aria-pressed"), "true");
  assertNotes(true);
  toggle.dispatchEvent({ type: "click" });
  assert.equal(toggle.getAttribute("aria-pressed"), "false");
  assertNotes(false);

  const seed = doc.querySelector('[data-field-help="seed"]');
  seed.dispatchEvent({ type: "click" });
  assert.equal(seed.getAttribute("aria-expanded"), "true");
  assert.equal(doc.querySelectorAll("[data-field-help]").filter((button) => button.getAttribute("aria-expanded") === "true").length, 1);
});

test("field help never hides or moves an existing warning with notes closed or open", () => {
  const doc = fieldHelpPage();
  const warning = doc.getElementById("passphrase-length-note");
  warning.setAttribute("class", "edge-note");
  warning.textContent = "Existing warning";
  warning.hidden = false;
  const parent = warning.parentElement;
  const before = [...parent.children];
  const previous = before[before.indexOf(warning) - 1];
  initFieldHelp(doc, { T: fieldHelpT, themeToggle: doc.getElementById("theme-toggle") });
  const assertWarning = (open) => {
    for (const button of doc.querySelectorAll("[data-field-help]")) {
      assert.equal(button.getAttribute("aria-expanded"), String(open));
      assert.equal(doc.getElementById(button.getAttribute("aria-controls")).hidden, !open);
    }
    assert.equal(warning.hidden, false);
    assert.equal(warning.hasAttribute("hidden"), false);
    assert.equal(warning.textContent, "Existing warning");
    assert.equal(warning.parentElement, parent);
    assert.equal(warning.closest("[data-field-help-note]"), null, "the warning stays outside every help note");
    const after = [...parent.children];
    assert.equal(after[after.indexOf(warning) - 1], previous, "the warning keeps its position after the passphrase control");
  };
  assertWarning(false);
  doc.getElementById("field-help-toggle").dispatchEvent({ type: "click" });
  assertWarning(true);
});

test("field help mounts nothing when the preview flag is off", () => {
  const doc = fieldHelpPage();
  const saved = globalThis.__ENTROPYLAB_PREVIEW__;
  delete globalThis.__ENTROPYLAB_PREVIEW__;
  try {
    assert.equal(initFieldHelp(doc, { T: fieldHelpT, themeToggle: doc.getElementById("theme-toggle") }), null);
    assert.equal(doc.getElementById("field-help-toggle"), null);
    assert.equal(doc.querySelectorAll("[data-field-help]").length, 0);
    assert.equal(doc.querySelectorAll("[data-field-help-all]").length, 0);
  } finally {
    globalThis.__ENTROPYLAB_PREVIEW__ = saved;
  }
});

test("field help accessible names never contain the field's value", () => {
  const doc = fieldHelpPage();
  const secret = "a-field-value-that-must-not-be-repeated";
  for (const id of ["seed", "secure-key", "pass", "dice"]) doc.getElementById(id).value = secret;
  mountFieldHelp(doc, { T: fieldHelpT });
  for (const button of doc.querySelectorAll("[data-field-help]")) {
    const name = button.getAttribute("aria-label");
    assert.ok(name);
    assert.equal(name.includes(secret), false);
  }
});

test("the dice help names no die size, since D++ rolls D8 and D16 hexadice", () => {
  // The dice label already names each method's dice. A fixed "six-sided, 1-6" note told
  // D++ users to enter only 1-6 in D16 positions, silently cutting the entropy.
  assert.doesNotMatch(fieldHelpRegistry.dice.note, /six-sided|\b1\s*[–-]\s*6\b|\bD6\b|\bD8\b|\bD16\b/i);
});

test("the Key Station controls name their visible labels, so their help mounts", () => {
  // The test page above copies this markup; if the app stops linking a field to its
  // label, findLabel finds nothing and that field silently loses its help.
  const app = readFileSync(new URL("../src/js/app.js", import.meta.url), "utf8");
  const shell = readFileSync(new URL("../src/shell.html", import.meta.url), "utf8");
  assert.match(shell, /<div class="key-mode-select" id="modes" role="group" aria-labelledby="key-method-label">/);
  assert.match(shell, /<span id="script-type-label">/);
  assert.match(shell, /<select id="script-type" aria-labelledby="script-type-label">/);
  assert.match(shell, /<span id="derivation-path-label">/);
  assert.match(shell, /<input id="derivation-path"[^>]*aria-labelledby="derivation-path-label"/);
  assert.match(app, /<p class="label" id="seed-label">/);
  assert.match(app, /<textarea id="seed" aria-labelledby="seed-label"/);
  assert.match(app, /<p class="label" id="dice-label">/);
  assert.match(app, /<textarea id="dice"[^>]*aria-labelledby="dice-label"/);
  assert.match(app, /<input id="secure-key"[^>]*aria-labelledby="private-key-input-label"/);
  // Wrapping labels name their control with `for`, or the "?" button inside would become the labelled control.
  assert.match(shell, /<label [^>]*for="script-type"[^>]*id="script-type-field"/);
  assert.match(shell, /<label [^>]*for="derivation-path"[^>]*id="derivation-path-field"/);
});

test("wrapping-label help keeps the accessible name and hides with its field", () => {
  const doc = fieldHelpPage();
  const fields = ["script-type", "derivation-path"].map((id) => {
    const control = doc.getElementById(id);
    const nameSource = doc.getElementById(control.getAttribute("aria-labelledby"));
    assert.ok(nameSource, id);
    return { id, control, label: control.closest("label"), nameSource, name: nameSource.textContent };
  });
  mountFieldHelp(doc, { T: fieldHelpT });
  for (const { id, control, label, nameSource, name } of fields) {
    const button = doc.querySelector(`[data-field-help="${id}"]`);
    const note = doc.getElementById(button.getAttribute("aria-controls"));
    assert.equal(button.closest("label"), label, `${id}: the "?" stays inside its wrapping label`);
    assert.equal(note.closest("label"), label, `${id}: the note stays inside its wrapping label`);
    assert.equal(button.previousElementSibling, nameSource, `${id}: the "?" follows the label text inline`);
    assert.equal(note.previousElementSibling, control, `${id}: the note follows the control`);
    assert.equal(note.tagName, "SPAN", `${id}: a label cannot contain a paragraph note`);
    assert.equal(control.getAttribute("aria-labelledby"), nameSource.id, id);
    assert.equal(nameSource.textContent, name, `${id} accessible name is unchanged`);
  }
});
