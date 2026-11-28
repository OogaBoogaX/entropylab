// Preview build warning: a fail-closed first-load notice, a fixed note, one
// line on each preview-only station, and build checks that keep all of it out
// of the release artifact. The notice must cover the page with no script at
// all; the gate only lifts it after the acknowledgement, and the release
// build must carry none of it.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { applyPreviewBlocks } from "../scripts/preview-blocks.mjs";
import { checkPreviewWarning } from "../scripts/preview-warning-check.mjs";
import { initPreviewGate, PREVIEW_ACK_KEY, syncPreviewStrip } from "../src/js/preview-gate.js";
import { clearSavedPreferences } from "../src/js/end-session.js";

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const read = (path) => readFileSync(join(root, path), "utf8");

const NOTICE_TITLE = "This is a preview build";
const NOTICE_BODY = "This build is still being tested and is not approved for real use. Use test seeds only: never enter a real seed or key, and never send funds to anything made here.";
const NOTICE_BUTTON = "I understand: test seeds only";
const FIXED_NOTE = "Preview build: test seeds only. Never enter a real seed or key, or fund anything made here.";
const STATION_LINE = "Preview only: not approved for real use. Use a test seed, and do not fund anything made here.";
const PREVIEW_STRINGS = [NOTICE_TITLE, NOTICE_BODY, NOTICE_BUTTON, FIXED_NOTE, STATION_LINE];

const stationBlock = (html, id) => {
  const at = html.indexOf(`id="${id}"`);
  if (at === -1) return "";
  const start = html.lastIndexOf("<", at);
  const end = html.indexOf("</section>", at);
  return end === -1 ? "" : html.slice(start, end + "</section>".length);
};

const bannerPlacement = (shell) => {
  const headerAt = shell.indexOf('<div class="site-header no-print">');
  const bannerAt = shell.indexOf('id="preview-banner"');
  if (headerAt === -1 || bannerAt === -1) return null;
  const between = shell.slice(headerAt, bannerAt);
  return {
    headerAt,
    bannerAt,
    between,
    divBalance: (between.match(/<div\b/g) || []).length - (between.match(/<\/div>/g) || []).length,
  };
};

// Synthetic pages for checkPreviewWarning: no build run, so a failure names
// the check, not a missing artifact.
const stationSection = (id, lines) =>
  `<section id="${id}">\n${`<p>${STATION_LINE}</p>\n`.repeat(lines)}</section>`;

const previewPage = ({ slip39 = 1, seedqr = 1, seedxor = 1 } = {}) => [
  `<div id="preview-notice"><p id="preview-notice-title">${NOTICE_TITLE}</p><p id="preview-notice-text">${NOTICE_BODY}</p><button id="preview-notice-accept" type="button">${NOTICE_BUTTON}</button></div>`,
  `<p id="preview-banner" role="note">${FIXED_NOTE}</p>`,
  stationSection("slip39-check", slip39),
  stationSection("seedqr-check", seedqr),
  stationSection("seedxor-card", seedxor),
].join("\n");

test("the preview build carries the notice, the fixed note and one line per station", () => {
  const index = applyPreviewBlocks(read("src/index.html"), true);
  const shell = applyPreviewBlocks(read("src/shell.html"), true);
  const notice = index.match(/<div[^>]*id="preview-notice"[^>]*>/)?.[0] ?? "";
  assert.ok(notice, "the notice is missing");
  assert.doesNotMatch(notice, /\bhidden\b/, "the notice must not start hidden");
  assert.match(notice, /\bis-visible\b/, "the notice must be visible without a script");
  assert.ok(index.includes(`id="preview-notice-title">${NOTICE_TITLE}</p>`), "the notice title is missing or reworded");
  assert.ok(index.includes(`id="preview-notice-text"><p>${NOTICE_BODY}</p></div>`), "the notice body is missing or reworded");
  assert.ok(index.includes(`id="preview-notice-accept" type="button">${NOTICE_BUTTON}</button>`), "the notice button is missing or reworded");
  assert.ok(shell.includes(`id="preview-banner" role="note">${FIXED_NOTE}</p>`), "the fixed note is missing or reworded");
  for (const id of ["slip39-check", "seedqr-check", "seedxor-card"]) {
    const block = stationBlock(shell, id);
    assert.ok(block, `the ${id} station is missing`);
    assert.equal(block.split(STATION_LINE).length - 1, 1, `the ${id} station must carry the station line once`);
  }
});

test("the release build carries none of the preview warning", () => {
  for (const path of ["src/index.html", "src/shell.html"]) {
    const release = applyPreviewBlocks(read(path), false);
    for (const text of PREVIEW_STRINGS) assert.ok(!release.includes(text), `${path} leaked: ${text}`);
    assert.ok(!release.includes('id="preview-notice"'), `${path} leaked the notice`);
    assert.ok(!release.includes('id="preview-banner"'), `${path} leaked the fixed note`);
  }
});

test("checkPreviewWarning accepts a preview build with one station line inside each station", () => {
  assert.doesNotThrow(() => checkPreviewWarning(previewPage(), true));
});

// CodeRabbit on 3f1736a3: a page-wide count of 3 lines for 3 stations passed
// while one station carried two lines and another carried none.
test("checkPreviewWarning refuses a station without its line (CodeRabbit's 2/1/0 case)", () => {
  assert.throws(() => checkPreviewWarning(previewPage({ slip39: 2, seedqr: 1, seedxor: 0 }), true), /seedxor-card/);
});

test("checkPreviewWarning refuses a station with no line while another carries two", () => {
  assert.throws(() => checkPreviewWarning(previewPage({ slip39: 0, seedqr: 1, seedxor: 2 }), true), /slip39-check/);
});

// Kimi K3: a listed station whose id is absent from the page was skipped, so
// renaming or re-quoting a station's id silently dropped its warning check.
test("checkPreviewWarning refuses a preview build missing a listed station", () => {
  const html = previewPage().replace(stationSection("seedqr-check", 1), "");
  assert.ok(!html.includes('id="seedqr-check"'), "fixture: the station must be gone");
  assert.throws(() => checkPreviewWarning(html, true), /Preview build is missing station id="seedqr-check"/);
});

test("checkPreviewWarning finds a station's line past a nested section", () => {
  const nested = `<section id="seedxor-card">\n<section id="seedxor-inner"><p>inner</p></section>\n<p>${STATION_LINE}</p>\n</section>`;
  const html = previewPage().replace(stationSection("seedxor-card", 1), nested);
  assert.ok(html.includes('id="seedxor-inner"'), "fixture: the nested section must be present");
  assert.doesNotThrow(() => checkPreviewWarning(html, true));
});

test("checkPreviewWarning refuses release HTML that leaks any preview text or markup", () => {
  for (const text of PREVIEW_STRINGS) {
    assert.throws(() => checkPreviewWarning(`<p>${text}</p>`, false), /Release build leaked/, text);
  }
  for (const id of ['id="preview-notice"', 'id="preview-banner"', 'id="slip39-check"', 'id="seedqr-check"', 'id="seedxor-card"']) {
    assert.throws(() => checkPreviewWarning(`<div ${id}></div>`, false), /Release build leaked/, id);
  }
  assert.doesNotThrow(() => checkPreviewWarning("<p>a release page</p>", false));
});

test("the stylesheet hides the page behind the notice without a script", () => {
  // Strip comments first: a commented-out rule must not count as the rule.
  const css = read("src/css/styles.css").replace(/\/\*[\s\S]*?\*\//g, "");
  assert.ok(css.includes("body:has(#preview-notice) #btc-calc"), "the fail-closed hide rule is missing");
});

class FakeElement {
  constructor(id) {
    this.id = id;
    this.attributes = new Map();
    this.listeners = new Map();
    this.removed = false;
    this.focused = false;
  }
  setAttribute(name, value) { this.attributes.set(name, String(value)); }
  removeAttribute(name) { this.attributes.delete(name); }
  hasAttribute(name) { return this.attributes.has(name); }
  addEventListener(type, fn) { this.listeners.set(type, fn); }
  remove() { this.removed = true; }
  focus() { this.focused = true; }
  click() { this.listeners.get("click")?.({ type: "click" }); }
  dispatch(type, event = {}) { this.listeners.get(type)?.(event); }
}

const fakeDoc = ({ notice = true, btcCalc = true } = {}) => {
  const elements = new Map();
  if (btcCalc) elements.set("btc-calc", new FakeElement("btc-calc"));
  if (notice) {
    elements.set("preview-notice", new FakeElement("preview-notice"));
    elements.set("preview-notice-accept", new FakeElement("preview-notice-accept"));
  }
  return { getElementById: (id) => elements.get(id) ?? null, elements };
};

// The beta disclaimer the preview notice hides. The default removal watcher
// needs a real DOM, so the tests inject `whenRemoved` and drive its callback;
// `parentNode` is null so the default watcher is pinned to fail closed.
const addDisclaimer = (doc, { hidden = false, stepOneHidden = false } = {}) => {
  const overlay = new FakeElement("beta-disclaimer");
  overlay.parentNode = null;
  if (hidden) overlay.setAttribute("hidden", "");
  const accept = new FakeElement("beta-disclaimer-accept");
  const proof = new FakeElement("beta-disclaimer-proof");
  const stepOne = new FakeElement("beta-disclaimer-step-1");
  if (stepOneHidden) stepOne.setAttribute("hidden", "");
  for (const element of [overlay, accept, proof, stepOne]) doc.elements.set(element.id, element);
  return { overlay, accept, proof, stepOne };
};

const removalSpy = () => {
  const calls = [];
  return { calls, whenRemoved: (node, callback) => calls.push({ node, callback }) };
};

const fakeStorage = (initial = {}) => {
  const map = new Map(Object.entries(initial));
  return {
    getItem: (key) => (map.has(key) ? map.get(key) : null),
    setItem: (key, value) => { map.set(key, String(value)); },
    get keys() { return [...map.keys()]; },
  };
};

test("the gate keeps the notice up until the button is clicked, then writes the acknowledgement", () => {
  const doc = fakeDoc();
  const store = fakeStorage();
  initPreviewGate({ doc, storage: () => store });
  const notice = doc.getElementById("preview-notice");
  const btcCalc = doc.getElementById("btc-calc");
  const button = doc.getElementById("preview-notice-accept");
  assert.equal(notice.removed, false, "the notice must stay up without an acknowledgement");
  assert.equal(btcCalc.hasAttribute("inert"), true, "the page behind the notice must be inert");
  assert.equal(button.focused, true, "the button must take focus");
  button.click();
  assert.equal(notice.removed, true, "the notice must be removed after the acknowledgement");
  assert.equal(btcCalc.hasAttribute("inert"), false, "the page must be usable after the acknowledgement");
  assert.equal(store.getItem(PREVIEW_ACK_KEY), "1", "the acknowledgement must be written");
});

test("an acknowledgement already in sessionStorage lifts the gate at once", () => {
  const doc = fakeDoc();
  const store = fakeStorage({ [PREVIEW_ACK_KEY]: "1" });
  initPreviewGate({ doc, storage: () => store });
  assert.equal(doc.getElementById("preview-notice").removed, true);
  assert.equal(doc.getElementById("btc-calc").hasAttribute("inert"), false);
});

test("a storage getter that throws counts as not acknowledged, and a click still lifts the gate", () => {
  const doc = fakeDoc();
  initPreviewGate({ doc, storage: () => { throw new Error("SecurityError"); } });
  const notice = doc.getElementById("preview-notice");
  const btcCalc = doc.getElementById("btc-calc");
  assert.equal(notice.removed, false);
  assert.equal(btcCalc.hasAttribute("inert"), true);
  doc.getElementById("preview-notice-accept").click();
  assert.equal(notice.removed, true);
  assert.equal(btcCalc.hasAttribute("inert"), false);
});

test("a storage write that throws does not keep the notice up", () => {
  const doc = fakeDoc();
  const store = fakeStorage();
  store.setItem = () => { throw new Error("QuotaExceededError"); };
  initPreviewGate({ doc, storage: () => store });
  doc.getElementById("preview-notice-accept").click();
  assert.equal(doc.getElementById("preview-notice").removed, true);
  assert.equal(doc.getElementById("btc-calc").hasAttribute("inert"), false);
});

test("a document without the notice is left alone", () => {
  const doc = fakeDoc({ notice: false });
  const btcCalc = doc.getElementById("btc-calc");
  initPreviewGate({ doc, storage: () => fakeStorage() });
  assert.equal(btcCalc.hasAttribute("inert"), false);
});

test("Tab is trapped on the button while the notice is up", () => {
  const doc = fakeDoc();
  initPreviewGate({ doc, storage: () => fakeStorage() });
  const notice = doc.getElementById("preview-notice");
  const button = doc.getElementById("preview-notice-accept");
  let prevented = false;
  notice.dispatch("keydown", { key: "Tab", preventDefault: () => { prevented = true; } });
  assert.equal(prevented, true, "Tab must not leave the notice");
  assert.equal(button.focused, true, "focus must stay on the button");
});

// The preview notice hid the beta disclaimer (visibility: hidden), so its
// accept.focus() did nothing and its Tab trap, a keydown listener on the
// overlay, never saw a key. Removing the notice dropped focus to the
// document; one Tab then walked into the app behind the disclaimer. The gate
// must hand focus to the disclaimer and keep the page inert until it leaves.
test("after the acknowledgement, focus moves into the waiting disclaimer and the page stays inert", () => {
  const doc = fakeDoc();
  const { overlay, accept } = addDisclaimer(doc);
  const removal = removalSpy();
  initPreviewGate({ doc, storage: () => fakeStorage(), whenRemoved: removal.whenRemoved });
  const btcCalc = doc.getElementById("btc-calc");
  doc.getElementById("preview-notice-accept").click();
  assert.equal(doc.getElementById("preview-notice").removed, true);
  assert.equal(accept.focused, true, "the disclaimer's first button must take focus");
  assert.equal(btcCalc.hasAttribute("inert"), true, "the page behind the waiting disclaimer must stay inert");
  assert.equal(removal.calls.length, 1, "the gate must watch the disclaimer for removal");
  assert.equal(removal.calls[0].node, overlay);
  removal.calls[0].callback();
  assert.equal(btcCalc.hasAttribute("inert"), false, "inert must lift when the disclaimer leaves the document");
});

test("when the disclaimer is on its second step, focus goes to the proof field", () => {
  const doc = fakeDoc();
  const { accept, proof } = addDisclaimer(doc, { stepOneHidden: true });
  const removal = removalSpy();
  initPreviewGate({ doc, storage: () => fakeStorage(), whenRemoved: removal.whenRemoved });
  doc.getElementById("preview-notice-accept").click();
  assert.equal(proof.focused, true, "the proof field must take focus on the second step");
  assert.equal(accept.focused, false);
  assert.equal(doc.getElementById("btc-calc").hasAttribute("inert"), true);
});

test("an acknowledgement already stored still hands focus to a waiting disclaimer", () => {
  const doc = fakeDoc();
  const { accept } = addDisclaimer(doc);
  const removal = removalSpy();
  initPreviewGate({ doc, storage: () => fakeStorage({ [PREVIEW_ACK_KEY]: "1" }), whenRemoved: removal.whenRemoved });
  const btcCalc = doc.getElementById("btc-calc");
  assert.equal(doc.getElementById("preview-notice").removed, true);
  assert.equal(accept.focused, true, "the acknowledged path must hand focus over too");
  assert.equal(btcCalc.hasAttribute("inert"), true, "the page must be inert before the hand-off decides");
  assert.equal(removal.calls.length, 1);
  removal.calls[0].callback();
  assert.equal(btcCalc.hasAttribute("inert"), false);
});

test("no disclaimer, or a hidden one, leaves the page usable at once", () => {
  for (const options of [null, { hidden: true }]) {
    const doc = fakeDoc();
    if (options) addDisclaimer(doc, options);
    const removal = removalSpy();
    initPreviewGate({ doc, storage: () => fakeStorage(), whenRemoved: removal.whenRemoved });
    doc.getElementById("preview-notice-accept").click();
    assert.equal(doc.getElementById("btc-calc").hasAttribute("inert"), false, JSON.stringify(options));
    assert.equal(removal.calls.length, 0, "nothing to watch");
  }
});

test("without a watcher the page stays inert rather than let focus escape", () => {
  const doc = fakeDoc();
  addDisclaimer(doc);
  initPreviewGate({ doc, storage: () => fakeStorage() });
  doc.getElementById("preview-notice-accept").click();
  assert.equal(doc.getElementById("btc-calc").hasAttribute("inert"), true, "fail closed: no way to see the disclaimer leave");
});

// A Storage stand-in with the full interface clearSavedPreferences walks.
const mapStorage = (entries) => {
  const map = new Map(Object.entries(entries));
  return {
    get length() { return map.size; },
    key: (index) => [...map.keys()][index] ?? null,
    getItem: (key) => (map.has(key) ? map.get(key) : null),
    setItem: (key, value) => { map.set(String(key), String(value)); },
    removeItem: (key) => { map.delete(key); },
    get keys() { return [...map.keys()]; },
  };
};

test("the acknowledgement key is cleared by End session", () => {
  assert.ok(PREVIEW_ACK_KEY.startsWith("entropylab-"));
  assert.notEqual(PREVIEW_ACK_KEY, "entropylab-locale");
  const session = mapStorage({ [PREVIEW_ACK_KEY]: "1" });
  const local = mapStorage({ "entropylab-locale": "fr" });
  clearSavedPreferences({ sessionStorage: session, localStorage: local });
  assert.equal(session.getItem(PREVIEW_ACK_KEY), null, "End session must clear the preview acknowledgement");
  assert.equal(local.getItem("entropylab-locale"), "fr", "End session keeps the language");
});

test("the build checks name both preview markers for both builds", () => {
  const check = read("scripts/preview-warning-check.mjs");
  assert.match(check, /preview-notice/);
  assert.match(check, /preview-banner/);
  assert.match(check, /Preview build is missing/);
  assert.match(check, /Release build leaked/);
  assert.match(read("scripts/build.mjs"), /checkPreviewWarning\(html, preview\)/);
});

test("the notice is not a descendant of the beta disclaimer overlay", () => {
  const index = applyPreviewBlocks(read("src/index.html"), true);
  const betaAt = index.indexOf('id="beta-disclaimer"');
  assert.notEqual(betaAt, -1, "the beta disclaimer overlay is missing");
  const betaStart = index.lastIndexOf("<", betaAt);
  const noticeAt = index.indexOf('id="preview-notice"');
  assert.notEqual(noticeAt, -1, "the preview notice is missing");
  const noticeStart = index.lastIndexOf("<", noticeAt);
  const between = index.slice(betaStart, noticeStart);
  const opens = (between.match(/<div\b/g) || []).length;
  const closes = (between.match(/<\/div>/g) || []).length;
  assert.equal(opens, closes, `the preview notice is inside #beta-disclaimer (${opens} <div openings, ${closes} </div> closings)`);
});

test("the notice is in the HTML before the browser-check script", () => {
  const index = applyPreviewBlocks(read("src/index.html"), true);
  const noticeAt = index.indexOf('id="preview-notice"');
  const scriptAt = index.indexOf("/*@@JS_BROWSER_CHECK@@*/");
  assert.notEqual(noticeAt, -1, "the preview notice is missing");
  assert.notEqual(scriptAt, -1, "the browser-check script marker is missing");
  assert.ok(noticeAt < scriptAt, "the preview notice must appear before the browser-check script");
});

test("the fixed note sits inside the site header, not above it or in the page wrap", () => {
  const shell = applyPreviewBlocks(read("src/shell.html"), true);
  const placement = bannerPlacement(shell);
  assert.ok(placement, "the site header or the fixed note is missing");
  const { headerAt, bannerAt, between, divBalance } = placement;
  assert.ok(bannerAt > headerAt, "the fixed note must be inside the site header");
  assert.ok(between.includes('class="site-header-inner"'), "the fixed note must be inside the header's inner block");
  assert.ok(!between.includes('class="wrap"'), "the fixed note must not be inside the page wrap");
  assert.ok(divBalance >= 1, `the fixed note must be inside the header's div (balance ${divBalance})`);
  const wrapAt = shell.indexOf('<div class="wrap">');
  assert.notEqual(wrapAt, -1, "the page wrap is missing");
  assert.ok(bannerAt < wrapAt, "the fixed note must come before the page wrap");
});

test("the placement guard fails when the fixed note is moved below the header", () => {
  const shell = applyPreviewBlocks(read("src/shell.html"), true);
  const bannerAt = shell.indexOf('id="preview-banner"');
  assert.notEqual(bannerAt, -1, "the fixed note is missing");
  const bannerStart = shell.lastIndexOf("<", bannerAt);
  const bannerEnd = shell.indexOf("</p>", bannerAt) + "</p>".length;
  assert.ok(bannerStart !== -1 && bannerEnd > bannerAt, "the fixed note block is not a <p>");
  const banner = shell.slice(bannerStart, bannerEnd);
  const withoutBanner = shell.slice(0, bannerStart) + shell.slice(bannerEnd);
  const headerAt = withoutBanner.indexOf('<div class="site-header no-print">');
  assert.notEqual(headerAt, -1, "the site header is missing");
  let depth = 0;
  let cursor = headerAt;
  let headerEnd = -1;
  while (cursor < withoutBanner.length) {
    const open = withoutBanner.indexOf("<div", cursor);
    const close = withoutBanner.indexOf("</div>", cursor);
    if (close === -1) break;
    if (open !== -1 && open < close) {
      depth += 1;
      cursor = open + "<div".length;
    } else {
      depth -= 1;
      cursor = close + "</div>".length;
      if (depth === 0) { headerEnd = cursor; break; }
    }
  }
  assert.notEqual(headerEnd, -1, "the site header has no closing </div>");
  const moved = withoutBanner.slice(0, headerEnd) + banner + withoutBanner.slice(headerEnd);
  const placement = bannerPlacement(moved);
  assert.ok(placement, "the synthetic page lost the header or the note");
  assert.ok(placement.divBalance < 1, `the guard must fail when the note is below the header (balance ${placement.divBalance})`);
});

test("the stylesheet offsets the page by the preview strip and falls back when it cannot measure", () => {
  const css = read("src/css/styles.css").replace(/\/\*[\s\S]*?\*\//g, "");
  assert.match(css, /\.wrap\s*\{[^}]*--preview-strip-height[^}]*\}/, "the .wrap padding must clear the preview strip");
  assert.match(css, /html\s*\{[^}]*--preview-strip-height[^}]*\}/, "the html scroll padding must clear the preview strip");
  assert.match(css, /:root:has\(#preview-banner\)\s*\{\s*--preview-strip-height:/, "the preview strip needs a CSS fallback height");
});

const topPaddingPx = (padding, emPx) => {
  const parts = [];
  let depth = 0;
  let current = "";
  for (const char of padding.trim()) {
    if (char === "(") depth += 1;
    if (char === ")") depth -= 1;
    if (/\s/.test(char) && depth === 0) {
      if (current) { parts.push(current); current = ""; }
    } else {
      current += char;
    }
  }
  if (current) parts.push(current);
  const top = parts[0] ?? "";
  const px = (value) => {
    const match = value.match(/^(-?\d*\.?\d+)px$/);
    return match ? Number(match[1]) : null;
  };
  const em = (value) => {
    const match = value.match(/^(-?\d*\.?\d+)em$/);
    return match ? Number(match[1]) * emPx : null;
  };
  const calc = top.match(/^calc\(\s*(.+?)\s*\+\s*(.+?)\s*\)$/);
  if (calc) {
    const a = px(calc[1]) ?? em(calc[1]);
    const b = px(calc[2]) ?? em(calc[2]);
    return a === null || b === null ? null : a + b;
  }
  return px(top) ?? em(top);
};

test("the preview strip's top padding clears the hanging ONLINE tag", () => {
  const css = read("src/css/styles.css").replace(/\/\*[\s\S]*?\*\//g, "");
  const rule = css.match(/#preview-banner\.preview-strip\s*\{([^}]*)\}/)?.[1] ?? "";
  const padding = rule.match(/padding:\s*([^;]+);/)?.[1] ?? "";
  assert.ok(padding, "the preview strip padding is missing");
  const emPx = Math.min(13, ...[...css.matchAll(/--text-control-small:\s*(\d+(?:\.\d+)?)px/g)].map((match) => Number(match[1])));
  const top = topPaddingPx(padding, emPx);
  assert.ok(top !== null, `the preview strip top padding is not a px/em length: ${padding}`);
  assert.ok(top >= 12, `the preview strip top padding must clear the ONLINE tag (${top}px < 12px)`);
});

test("the preview strip padding parser rejects a top padding that does not clear the tag", () => {
  assert.equal(topPaddingPx("calc(4px + 0.75em)", 13), 13.75);
  assert.equal(topPaddingPx("6px", 13), 6);
  assert.equal(topPaddingPx("0.5em", 13), 6.5);
  assert.ok(topPaddingPx("calc(4px + 0.75em)", 13) >= 12);
  assert.ok(topPaddingPx("6px", 13) < 12);
  assert.ok(topPaddingPx("0.5em", 13) < 12);
});

test("the no-script preview strip fallbacks clear the taller strip", () => {
  const css = read("src/css/styles.css").replace(/\/\*[\s\S]*?\*\//g, "");
  const heights = [...css.matchAll(/:root:has\(#preview-banner\)\s*\{\s*--preview-strip-height:\s*(\d+)px;/g)].map((match) => Number(match[1]));
  assert.ok(heights.includes(40), "the base fallback must clear the taller strip");
  assert.ok(heights.includes(62), "the wide fallback must clear the taller strip");
});

const fakeStripDoc = ({ height = 44, banner = true } = {}) => {
  const properties = new Map();
  const strip = banner ? { offsetHeight: height } : null;
  const doc = {
    _strip: strip,
    getElementById: (id) => (id === "preview-banner" ? strip : null),
    documentElement: { style: { setProperty: (name, value) => properties.set(name, value) } },
  };
  return { doc, properties, strip };
};

test("syncPreviewStrip sets the strip height and updates it when the strip resizes", () => {
  const { doc, properties, strip } = fakeStripDoc({ height: 44 });
  let observed;
  const observe = (node, callback) => { observed = { node, callback }; };
  syncPreviewStrip({ doc, observe });
  assert.equal(properties.get("--preview-strip-height"), "44px");
  assert.equal(observed.node, strip);
  strip.offsetHeight = 52;
  observed.callback();
  assert.equal(properties.get("--preview-strip-height"), "52px");
});

test("syncPreviewStrip does nothing without a banner", () => {
  const { doc, properties } = fakeStripDoc({ banner: false });
  syncPreviewStrip({ doc, observe: () => { throw new Error("must not observe"); } });
  assert.equal(properties.size, 0);
});

test("syncPreviewStrip does not throw when there is no ResizeObserver", () => {
  const { doc, properties } = fakeStripDoc({ height: 44 });
  const original = globalThis.ResizeObserver;
  delete globalThis.ResizeObserver;
  try {
    assert.doesNotThrow(() => syncPreviewStrip({ doc }));
    assert.equal(properties.get("--preview-strip-height"), "44px");
  } finally {
    if (original) globalThis.ResizeObserver = original;
  }
});

test("initPreviewGate measures the preview strip before the notice logic", () => {
  const { doc, properties } = fakeStripDoc({ height: 44 });
  let observed = false;
  initPreviewGate({ doc, storage: () => fakeStorage(), observe: () => { observed = true; } });
  assert.equal(properties.get("--preview-strip-height"), "44px");
  assert.equal(observed, true);
});

test("initPreviewGate measures the preview strip even when the notice was already acknowledged", () => {
  const { doc, properties } = fakeStripDoc({ height: 44 });
  const notice = new FakeElement("preview-notice");
  const btcCalc = new FakeElement("btc-calc");
  doc.elements = new Map([["preview-notice", notice], ["btc-calc", btcCalc]]);
  doc.getElementById = (id) => (id === "preview-banner" ? doc._strip : doc.elements.get(id) ?? null);
  initPreviewGate({ doc, storage: () => fakeStorage({ [PREVIEW_ACK_KEY]: "1" }), observe: () => {} });
  assert.equal(properties.get("--preview-strip-height"), "44px");
  assert.equal(notice.removed, true);
});
