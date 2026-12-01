// Contract: lessons accept known IDs and render bundled text, without reading
// secrets, storing data, doing I/O, or navigating except on an explicit tool action.
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { MiniDocument } from "./mini-dom.mjs";
import { createFeatureGuideSession, initFeatureGuide } from "../src/js/feature-guide.js";
import { featureGuideLessons, featureGuideEntries, featureGuideStations } from "../src/js/feature-guide-content.js";
import { collectSources } from "../scripts/i18n-sources.mjs";

test("guide catalog accepts known lesson IDs and contextual workspace navigation", () => {
  const lessons = featureGuideLessons();
  assert.ok(lessons.length > 0);
  // The entry tuples contain lesson IDs; the session accepts workspace IDs.
  const tools = featureGuideEntries.map(([, id]) => lessons.find(lesson => lesson.id === id)?.tool);
  assert.ok(tools.every(Boolean), "every contextual entry must map to a real workspace");
  const session = createFeatureGuideSession(lessons, tools);
  session.choose("keys");
  assert.equal(session.view().tool, "calc", "an available lesson must retain its navigation");
  for (const id of ["lightning", "missing-workspace"]) {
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

function withPage(run, translate = (text) => text) {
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
    const guide = initFeatureGuide({ win, t: translate, availableTools: ["calc", "msig", "psbt", "ln", "core", "bip85", "sp", "vanity", "journal", "verify"], onOpenTool: (id) => opened.push(id) });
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
  assert.deepEqual(opened, ["calc"]);
  assert.equal(guide.isOpen(), false);
  guide.open("journal", opener);
  assert.ok(doc.querySelector('[data-guide-action="open-tool"]'), "journal has an Open-tool target");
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
test("catalog covers released workspaces with complete steps, unique IDs, and extracted translations", async () => {
  const lessons = featureGuideLessons();
  assert.equal(lessons.find((item) => item.id === "basics").steps.length, 8);
  assert.deepEqual([...new Set(lessons.map((item) => item.tool).filter(Boolean))].sort(), ["bip85", "calc", "core", "journal", "ln", "msig", "psbt", "sp", "vanity", "verify"]);
  const sources = await collectSources(fileURLToPath(new URL("..", import.meta.url)));
  const strings = [];
  const stepIds = [];
  for (const lesson of lessons) {
    strings.push(lesson.title, lesson.summary);
    assert.ok(lesson.steps.length >= 2);
    for (const step of lesson.steps) {
      stepIds.push(step.id);
      for (const field of ["title", "body", "check", "limit"]) {
        assert.ok(typeof step[field] === "string" && step[field].length);
        strings.push(step[field]);
      }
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
  assert.ok(strings.every((text) => sources.has(text)), "guide content must be available to translation automation");
  assert.ok(featureGuideEntries.every(([, lesson]) => lessons.some((item) => item.id === lesson)));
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
    doc.body.append(basics);
    const explain = doc.querySelector('#calc-tool-intro [data-guide-open]');
    assert.ok(explain, "the tool intro gets an Explain this tool entry");
    const seen = [];
    locale = (text) => { seen.push(text); return `[de] ${text}`; };
    guide.refresh();
    for (const label of labels) assert.ok(seen.includes(label), `refresh() looks up ${JSON.stringify(label)}`);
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
  const app = readFileSync(new URL("src/js/app.js", root), "utf8");
  assert.match(app, /hodlFeatureGuide\s*=\s*initFeatureGuide\(/);
  assert.match(app, /hodlFeatureGuide\?\.refresh\(\)/);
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
  const run = (tool, lesson, preview = false) => {
    const state = { workspace: "sp", privacy: "bip47", psbt: "inspector", seedTool: "seedxor", calls: [] };
    const doc = {
      getElementById: (id) => preview && id === "seedtools-tool-tabs" ? {} : null,
      querySelector: (selector) => ({ focus: () => state.calls.push(["focus", selector]) }),
    };
    const onOpenTool = new Function("hodlShowWorkspace", "hodlShowPsbtTool", "hodlShowPrivacyTool", "hodlShowSeedTool", "document", source)(
      (id) => { state.calls.push(["workspace", id]); state.workspace = id; },
      (id, focus) => { state.calls.push(["psbt", id, focus]); state.psbt = id; },
      (id, focus) => { state.calls.push(["privacy", id, focus]); state.privacy = id; },
      (id, focus) => { state.calls.push(["seed", id, focus]); state.seedTool = id; },
      doc,
    );
    onOpenTool(tool, lesson);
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
  assert.deepEqual(run("bip85", "bip85").calls, [["workspace", "bip85"], ["focus", '#workspace-tabs [data-workspace="bip85"]']]);
  assert.deepEqual(run("calc", "keys").calls, [["workspace", "calc"], ["focus", '#workspace-tabs [data-workspace="calc"]']]);
});

// Built fresh from these sources, never read from the committed entropylab.html:
// CI commits that artifact only after a merge, so on a pull request it predates
// the change, and `npm run ci` runs this suite before its own build.
for (const preview of [false, true]) {
  test(`the compiled ${preview ? "preview" : "release"} has the expected Guide surface`, () => {
    const root = fileURLToPath(new URL("..", import.meta.url));
    const out = mkdtempSync(join(tmpdir(), "entropylab-guide-"));
    try {
      // The footer's commit stamp is not under test.
      const env = { ...process.env, GIT_DIR: join(out, "no-git") };
      const args = [join(root, "scripts/build.mjs"), "--out", out];
      if (preview) args.push("--preview");
      execFileSync(process.execPath, args, { cwd: root, env, stdio: "pipe" });
      const html = readFileSync(join(out, "entropylab.html"), "utf8");
      const bundle = html.match(/<script id="btc-calc-script">([\s\S]*?)<\/script>/)?.[1];
      assert.ok(bundle, "app bundle missing");
      const doc = new MiniDocument();
      doc.body.innerHTML = html.replace(/<script\b[^>]*>[\s\S]*?<\/script>|<style\b[^>]*>[\s\S]*?<\/style>/gi, "");
      assert.equal(doc.getElementById("guide-basics")?.dataset.guideOpen, preview ? "basics" : undefined);
      assert.equal(!!doc.getElementById("guide-open")?.hasAttribute("data-guide-open"), preview);
      for (const id of ["guide-basics", "guide-open", "feature-guide-dialog", "guide-contents", "guide-download-verification"]) {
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
  ["calc", "Keys", [["Key Station", "keys", "Choose an input method for your recovery material."]]],
  ["msig", "Multi Signature", [["MS Station", "multisig", "Share wallet control between independent keys."]]],
  ["psbt", "Transactions", [
    ["PSBT Inspector", "inspect", "Read a PSBT without changing it: where the money goes, amounts, fee, and what each signature commits to."],
    ["PSBT Editor", "edit", "Change a PSBT's fields, compare it with another PSBT, and export the rebuilt file; check it again before signing."],
    ["Nonce Inspector", "nonce", "Check the signatures you supply for a reused signing nonce, which can expose a private key."],
  ]],
  ["ln", "Lightning", [
    ["Decode an invoice or offer", "ln-decode", "Read what a Lightning invoice or offer asks for: amount, payee, expiry, and fallback addresses."],
    ["Derive a Lightning node key", "ln-node", "Derive a Lightning node's key and on-chain addresses from a Core Lightning hsm_secret or an LND or ldk-node seed phrase; these can spend the node's funds."],
  ]],
  ["core", "Bitcoin Core", [["Check a Bitcoin Core wallet", "core", "Open a copy of a Bitcoin Core wallet.dat, re-check its descriptor and key records, and export a rebuilt copy; keep the original and guard both."]]],
  ["bip85", "Seed tools", [
    ["BIP-85 child seeds", "bip85", "Derive repeatable child seeds and keys from one parent, so one backup can restore many."],
    ["Seed XOR", "seedxor", "Split a seed phrase into XOR parts, all needed to restore it, or combine parts, including ones made on a Coldcard."],
  ]],
  ["sp", "Privacy", [
    ["Silent Payments", "silent", "Make one reusable silent payment address that gives each payment its own on-chain address, and check supplied outputs against it."],
    ["BIP-47", "bip47", "From BIP-47 payment codes, derive the addresses two people use to pay each other."],
  ]],
  ["vanity", "Vanity", [["Vanity Address", "vanity", "Search your existing key for a chosen address prefix."]]],
  ["journal", "Journal", [
    ["Journal", "journal", "Download one backup of the Journal's notes, key inputs, and session history; it can hold private keys, so guard it."],
    ["Notes", "notes", "Write timestamped notes and insert public key references; they are part of the Journal backup."],
    ["Keys", "journal-keys", "See the private key inputs the Journal keeps for Key Station, import more from a backup, and derive them again."],
    ["Session", "journal-session", "Open a read-only snapshot or debug log exported from this Journal."],
  ]],
  ["verify", "Verify", [
    ["OpenTimestamps proof", "ots", "Check that a file existed by a certain time, using its .ots proof and a block header you supply; the result is only as good as that header."],
    ["Check a SLIP-39 backup", "slip39", "Combine SLIP-39 shares to see the wallet they restore, and check a device's shares for obvious randomness flaws; passing does not prove the randomness is good."],
    ["Check a SeedQR copy", "seedqr", "Check a hand-copied SeedQR square by square and list every wrong square."],
  ]],
];

test("the station table drives every Basics tab and multi-station line", () => {
  const actual = featureGuideStations().map(tab => [tab.id, tab.label, tab.stations.map(station => [station.name, station.lesson, station.line])]);
  assert.deepEqual(actual, expectedStationTabs);
  const ready = featureGuideLessons()[0].steps.find(step => step.id === "basics-ready");
  const expectedTopics = expectedStationTabs.flatMap(([, label, stations]) => [
    stations.length === 1 ? `${label}: ${stations[0][2]}` : label,
    ...(stations.length > 1 ? stations.map(([name, , line]) => `${name}: ${line}`) : []),
  ]);
  assert.deepEqual(ready.topics, expectedTopics);
});

const finalStationLessons = {
  "bip47": {
    tool: "sp", title: "BIP-47", summary: "Derive payment addresses from two people's reusable payment codes.", steps: [
      ["Two codes make a private address list", "A BIP-47 payment code lets a compatible wallet derive payment addresses for you. With your key and a contact's payment code, this station calculates the addresses you send to and receive on. Decoding a code needs no private key.", "Choose the right key and network. Payment codes do not name a network; addresses use the one selected here. Before sending real funds, confirm the first address in a BIP-47 wallet.", "It never builds, signs, or broadcasts transactions, and it does not check the blockchain or whether an address was already used."],
      ["Check a notification, keep your own records", "A notification transaction tells a contact your code. This station can check one from data you paste. A manual override uses the public key and input you select without proving the key belongs to that input.", "Keep your own record of used indexes, and treat an override result as unverified.", "Derived receive keys can spend. Keep them hidden, and close the page before reconnecting the computer."],
    ],
  },
  "seedxor": {
    tool: "bip85", title: "Seed XOR", summary: "Split a seed into parts that are all needed, or combine parts.", steps: [
      ["Every part is needed", "Seed XOR combines two to four parts into one seed phrase, or deterministically splits a phrase you already hold into parts. Each part is an ordinary BIP39 seed phrase. A BIP39 passphrase is separate and never part of the XOR.", "Use a test seed: this station is a preview, not approved for real use. Record every part and the original phrase's final word, then confirm the parts restore the original phrase.", "Once the original is gone, losing any one part loses the seed. A typo in a part usually fails its checksum, but a missing or wrong valid part restores a different wallet without warning."],
      ["A split adds no randomness", "The split is deterministic: the same phrase always gives the same parts. EntropyLab does not generate entropy or offer a random split.", "Keep each part as carefully as the original seed; every part is secret.", "Preview only: not approved for real use. Use a test seed."],
    ],
  },
  "ln-decode": {
    tool: "ln", title: "Decode an invoice or offer", summary: "Read what a Lightning invoice or offer asks for before you pay it.", steps: [
      ["Read before you pay", "Paste a BOLT11 invoice or BOLT12 offer to read its amount, payee, description, and expiry when those fields are present. A BOLT11 invoice may also list on-chain fallback addresses; an offer can omit the amount and expiry.", "Compare the amount and payee with what you expect, and check the expiry. If no amount is shown, the invoice sets none. A BOLT12 offer has no checksum, so compare it with its source.", "Decoding does not pay, contact the node, or prove who runs it."],
      ["Fallbacks are a different payment", "A BOLT11 invoice can carry an on-chain fallback address for wallets that cannot pay over Lightning.", "Use a fallback only if you mean to pay on-chain, and confirm the address another way.", "The decoder shows what the text says; it cannot tell whether the invoice is genuine."],
    ],
  },
  "ln-node": {
    tool: "ln", title: "Derive a Lightning node key", summary: "Recover a node's key and on-chain addresses from its secret.", steps: [
      ["The node secret is a spending key", "Choose an hsm_secret file (Core Lightning) or enter recovery words: the 24-word aezeed LND prints at wallet creation, or the BIP-39 phrase ldk-node uses. The station derives the node key and on-chain addresses.", "Pick the right seed format. aezeed detects a wrong passphrase; BIP-39 cannot and derives a different wallet.", "These are secret inputs. Seeds and keys stay in this page only; close it before reconnecting the computer."],
      ["On-chain is not channels", "The derived keys and addresses cover the node's on-chain wallet.", "Keep the node's own channel backups as well.", "This does not restore channel funds or open, close, or check channels. Never start a second node from this secret or from old channel data. Publishing an old channel state can forfeit the channel's funds."],
    ],
  },
  "core": {
    tool: "core", title: "Check a Bitcoin Core wallet", summary: "Re-check a wallet.dat's records and export a rebuilt copy.", steps: [
      ["Every record decoded and re-checked", "Upload a copy of a descriptor wallet.dat from Bitcoin Core 23 or later. Every descriptor and key record is decoded and re-checked. Private key records are listed redacted unless you choose to show them.", "Work on a copy, keep the original file, and guard both.", "Descriptor wallets only (SQLite). Older Berkeley DB wallets are refused."],
      ["Adding a descriptor rebuilds the file", "You can append a ranged descriptor and download the rebuilt file, which is re-checked first. Setting it active makes new addresses of its type come from it.", "Set a descriptor active only if you hold its keys or a tested backup. Open the rebuilt copy in Bitcoin Core, check its addresses, and back it up again: older backups do not cover the new descriptor.", "A spending wallet holds private keys. Uploaded wallets stay in this page only; close it before reconnecting the computer."],
    ],
  },
  "journal": {
    tool: "journal", title: "Journal", summary: "Keep notes, key inputs, and session history, and back them up.", steps: [
      ["One backup with your secrets in it", "The Journal keeps notes, reusable key inputs, and session history together. Its complete backup includes private key inputs and recovery material.", "Set a Journal password before you download the backup, and store the backup like a seed backup.", "The Journal lives only in this page until you download it."],
      ["A password protects the files", "A Journal password protects its files and encrypted downloads. Without one, anyone with the file can open it.", "Choose a password you can keep; it cannot be recovered.", "Closing the page does not remove downloaded files. Memory clearing is best-effort; close the page before reconnecting the computer."],
    ],
  },
  "notes": {
    tool: "journal", title: "Notes", summary: "Write timestamped notes and insert public key references.", steps: [
      ["Notes with timestamps", "Write freely and organize pages. Each new page starts with a live timestamp; Ctrl/Cmd+Enter starts another timestamped note. You can insert public key references.", "Keep secrets out of notes; insert public references instead.", "Notes are part of the complete Journal backup and share its password setting."],
      ["Export and import pages", "Export all note pages, or import pages, which adds them without replacing yours.", "Import only files you made or trust.", "An exported file without a password can be read by anyone who has it."],
    ],
  },
  "journal-keys": {
    tool: "journal", title: "Keys", summary: "See and restore the key inputs the Journal keeps.", steps: [
      ["Saved inputs are private", "Key Station derives keys; the Journal keeps their reusable inputs, including detached and imported ones. All are in your complete backup.", "Treat the key-input file like a seed backup.", "Imported inputs must be derived again before use."],
      ["Restore and derive", "Restore and derive checks an input again and makes the key available in Key Station. Records from older backups are kept for reference and are not reusable inputs.", "After deriving, confirm the fingerprint and first address against a record you made elsewhere, not against the imported file.", "Editing a saved record changes the Journal record only; it does not change keys in Key Station."],
    ],
  },
  "journal-session": {
    tool: "journal", title: "Session", summary: "Review a read-only snapshot or debug log.", steps: [
      ["A report, not a restore", "The session view shows a live report of Key Station, MS Station, BIP-85, and summaries of Silent Payments and PSBT activity. You can open a snapshot or debug log exported from this Journal.", "Use it to review what happened in a session.", "Reports are read-only; a snapshot cannot reopen every tool."],
      ["Exports follow the Journal password", "Snapshots and logs are exported with this Journal's password setting.", "Read a snapshot or log before sharing it; it can reveal addresses and wallet activity.", "Without a password, anyone with the file can read it."],
    ],
  },
  "ots": {
    tool: "verify", title: "OpenTimestamps proof", summary: "Check a timestamp proof against a block header you supply.", steps: [
      ["A proof needs a header", "Load a .ots proof, or paste it as hex, and supply the 80-byte Bitcoin block header it points to. Add the original file or its expected digest to check the proof is for that file.", "Get the block header from a source you trust, such as your own node.", "The header is not checked against the Bitcoin network; a fake header can make a proof look valid."],
      ["Without the file, only the path is checked", "With no file or digest, only the proof's path to the block header is checked.", "Supply the file or its digest whenever you have it.", "A valid proof shows the data existed before that block was mined, not who made it or exactly when."],
    ],
  },
  "slip39": {
    tool: "verify", title: "Check a SLIP-39 backup", summary: "Combine SLIP-39 shares and see the wallet they restore.", steps: [
      ["See what your shares restore", "Combine a threshold of matching SLIP-39 shares, with code written from the specification, and see the wallet they restore. Enough shares reconstruct the secret.", "Compare the restored fingerprint and first address with your wallet. A wrong SLIP-39 passphrase gives a different wallet with no error.", "Preview only: not approved for real use. Use test shares. Reconstructed secrets stay in this page; close it before reconnecting."],
      ["A randomness check finds only obvious flaws", "The station can test whether a device repeats the random values it splits a secret with.", "Treat a warning as a reason to stop and investigate.", "Passing does not prove the device's randomness is good."],
    ],
  },
  "seedqr": {
    tool: "verify", title: "Check a SeedQR copy", summary: "Check a hand-copied SeedQR square by square.", steps: [
      ["Every wrong square, not just unreadable ones", "Check a SeedQR you copied by hand, square by square, with a QR reader that shares no code with the wallet that made it. It lists every wrong square, even ones a scanner would silently correct.", "Fix every listed square, then check again.", "A SeedQR is the seed. Treat the copy and the screen as secret."],
      ["A match checks the copy, not the backup plan", "A clean result means the copy matches the seed you entered.", "Store the copy as safely as the seed words.", "Preview only: not approved for real use. Use a test seed."],
    ],
  },
};

test("the twelve station lessons use the final text and their workspace tools", () => {
  const lessons = featureGuideLessons();
  assert.equal(Object.keys(finalStationLessons).length, 12);
  for (const [id, expected] of Object.entries(finalStationLessons)) {
    const lesson = lessons.find(item => item.id === id);
    assert.ok(lesson, `missing lesson ${id}`);
    assert.equal(lesson.tool, expected.tool, id);
    assert.equal(lesson.title, expected.title, id);
    assert.equal(lesson.summary, expected.summary, id);
    assert.equal(lesson.steps.length, 2, id);
    assert.deepEqual(lesson.steps.map(step => [step.title, step.body, step.check, step.limit]), expected.steps, id);
  }
});

test("each new station lesson offers its tool and navigates only on the explicit action", () => withPage(({ guide, doc, click, opened, opener }) => {
  for (const [id, expected] of Object.entries(finalStationLessons)) {
    if (!expected.tool) continue;
    guide.open(id, opener);
    assert.ok(doc.querySelector('[data-guide-action="open-tool"]'), `${id} offers Open this tool`);
    assert.deepEqual(opened, [], `${id} does not navigate when opened`);
    click('[data-guide-action="open-tool"]');
    assert.deepEqual(opened, [expected.tool], id);
    opened.length = 0;
  }
}));

test("multi-station first steps list every neighbour and mark only the current station", () => withPage(({ guide, doc, click, opener }) => {
  const cases = [
    ["inspect", "psbt", ["inspect", "edit", "nonce"]],
    ["edit", "psbt", ["inspect", "edit", "nonce"]],
    ["nonce", "psbt", ["inspect", "edit", "nonce"]],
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
    assert.ok(current[0].textContent.includes("This station"));
    for (const station of featureGuideStations().find(item => item.id === tab).stations) {
      assert.ok(list.textContent.includes(station.name));
      assert.ok(list.textContent.includes(station.line));
    }
    click("#guide-next");
    assert.equal(doc.getElementById("guide-stations"), null, `${id} lists stations only on its first step`);
  }
  guide.open("vanity", opener);
  assert.equal(doc.getElementById("guide-stations"), null, "single-station tabs show no station list");
}));

test("existing and new Explain this tool entries open their own lessons", () => withPage(({ doc, click }) => {
  const expected = [
    ["calc-tool-intro", "keys"], ["msig-tool-intro", "multisig"],
    ["psbt-tool-intro", "inspect"], ["psbted-tool-intro", "edit"],
    ["nonce-tool-intro", "nonce"], ["bip85-tool-intro", "bip85"],
    ["sp-tool-intro", "silent"], ["vanity-tool-intro", "vanity"],
    ["seedxor-tool-intro", "seedxor"], ["core-tool-intro", "core"],
    ["journal-tool-intro", "journal"], ["journal-notes-tool-intro", "notes"],
    ["journal-keymanager-tool-intro", "journal-keys"], ["journal-state-tool-intro", "journal-session"],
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
// the Basics map uses that entry's label, so an added tab cannot be omitted.
test("basics tour covers every released workspace tab through the station table", () => {
  const source = readFileSync(fileURLToPath(new URL("../src/js/app.js", import.meta.url)), "utf8");
  const match = source.match(/^var hodlWorkspaceTabs = (\[.*\]);$/m);
  assert.ok(match, "hodlWorkspaceTabs declaration not found");
  const tabs = JSON.parse(match[1]);
  assert.ok(tabs.length > 0);
  const appTabIds = tabs.map(([id]) => id).sort();
  const stationTabIds = featureGuideStations().map(tab => tab.id).sort();
  assert.deepEqual(stationTabIds, appTabIds, "the station table must cover exactly the app workspace tab ids");
});
