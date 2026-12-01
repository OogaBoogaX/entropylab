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
import { featureGuideLessons, featureGuideEntries } from "../src/js/feature-guide-content.js";
import { collectSources } from "../scripts/i18n-sources.mjs";

test("guide catalog omits held-back workspace lessons", () => {
  const lessons = featureGuideLessons();
  assert.ok(lessons.length > 0);
  // The entry tuples contain lesson IDs; the session accepts workspace IDs.
  const tools = featureGuideEntries.map(([, id]) => lessons.find(lesson => lesson.id === id)?.tool);
  assert.ok(tools.every(Boolean), "every contextual entry must map to a real workspace");
  const session = createFeatureGuideSession(lessons, tools);
  session.choose("keys");
  assert.equal(session.view().tool, "calc", "an available lesson must retain its navigation");
  for (const id of ["lightning", "journal"]) {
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
  doc.body.innerHTML = '<button id="guide-open" data-guide-open=""></button><div id="calc-tool-intro"></div><textarea id="seed"></textarea>';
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
    const guide = initFeatureGuide({ win, t: translate, availableTools: ["calc", "msig", "psbt", "bip85", "sp", "vanity"], onOpenTool: (id) => opened.push(id) });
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
  assert.equal(doc.querySelector('[data-guide-action="open-tool"]'), null);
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
  assert.deepEqual([...new Set(lessons.map((item) => item.tool).filter(Boolean))].sort(), ["bip85", "calc", "msig", "psbt", "sp", "vanity"]);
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
      if (step.topics) strings.push(...step.topics);
    }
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

// Contract with the workspace tab strip (app.js builds it from
// hodlWorkspaceTabs): the basics tour's tool list names every released tab by
// the label the strip shows, so a renamed or added tab cannot leave the guide
// pointing at a tab that does not exist.
test("basics tour names every released workspace tab by its shown label", () => {
  const source = readFileSync(fileURLToPath(new URL("../src/js/app.js", import.meta.url)), "utf8");
  const match = source.match(/^var hodlWorkspaceTabs = (\[.*\]);$/m);
  assert.ok(match, "hodlWorkspaceTabs declaration not found");
  const tabs = JSON.parse(match[1]);
  assert.ok(tabs.length > 0);
  const ready = featureGuideLessons()[0].steps.find(step => step.id === "basics-ready");
  for (const [id, label, , wide = label] of tabs) {
    assert.ok(ready.topics.some(topic => topic.includes(wide)), `basics-ready omits the ${id} tab label "${wide}"`);
  }
});
