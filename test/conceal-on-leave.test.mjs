// Revealed secrets must not stay on screen once the user has left the page:
// Windows Recall snapshots the screen, a screen share broadcasts it, and iOS
// saves the app-switcher picture to disk.
//
// Contract: the conceal callback runs when the window loses focus, when the
// page becomes hidden (not when it becomes visible), when printing begins
// (the print preview would otherwise render whatever is revealed — audit L5),
// and when no key, click, touch or scroll has reached the page for the idle
// period; any of those inputs restarts the idle period. The page's own
// hiding (each view re-rendering masked, tabs off screen included) is covered
// in the browser suite.
// Run with `npm test`.
import { test } from "node:test";
import assert from "node:assert/strict";
import { initConcealOnLeave } from "../src/js/conceal-on-leave.js";

const IDLE = 300000;
const ACTIVITY = ["pointerdown", "keydown", "wheel", "touchstart"];

// A window and document that record listeners, with a clock the test turns.
function page() {
  const listeners = { win: new Map(), doc: new Map() };
  const timers = new Map();
  let now = 0, nextId = 1;
  const add = (target) => (type, listener, options) => listeners[target].set(type, { listener, options });
  const win = {
    addEventListener: add("win"),
    setTimeout: (fn, ms) => { timers.set(nextId, { fn, at: now + ms }); return nextId++; },
    clearTimeout: (id) => { timers.delete(id); },
  };
  const doc = { visibilityState: "visible", addEventListener: add("doc") };
  const media = new Map();
  win.matchMedia = (query) => {
    const entry = { query, listeners: new Map(), addEventListener(type, listener) { entry.listeners.set(type, listener); } };
    media.set(query, entry);
    return entry;
  };
  const advance = (ms) => {
    now += ms;
    for (const [id, timer] of [...timers]) {
      if (timer.at <= now) {
        timers.delete(id);
        timer.fn();
      }
    }
  };
  const fire = (target, type) => listeners[target].get(type).listener({ type });
  return { win, doc, listeners, media, advance, fire, pending: () => timers.size };
}

const start = () => {
  const p = page();
  let calls = 0;
  initConcealOnLeave({ conceal: () => { calls++; }, idleMs: IDLE, win: p.win, doc: p.doc });
  return { ...p, calls: () => calls };
};

test("losing focus conceals", () => {
  const p = start();
  p.fire("win", "blur");
  assert.equal(p.calls(), 1);
});

test("becoming hidden conceals, and becoming visible does not", () => {
  const p = start();
  p.doc.visibilityState = "visible";
  p.fire("doc", "visibilitychange");
  assert.equal(p.calls(), 0);
  p.doc.visibilityState = "hidden";
  p.fire("doc", "visibilitychange");
  assert.equal(p.calls(), 1);
});

test("beginning a print job conceals before the preview renders (audit L5)", () => {
  const p = start();
  p.fire("win", "beforeprint");
  assert.equal(p.calls(), 1);
});

test("engaging print mode conceals even without a beforeprint event", () => {
  const p = start();
  const print = p.media.get("print");
  assert.ok(print, "the print media query was not observed");
  print.listeners.get("change")({ matches: false });
  assert.equal(p.calls(), 0, "leaving print mode concealed");
  print.listeners.get("change")({ matches: true });
  assert.equal(p.calls(), 1, "print mode engaged without concealing");
});

test("each conceal trigger supplies its reason", () => {
  const p = page();
  const reasons = [];
  initConcealOnLeave({
    conceal: ({ reason }) => { reasons.push(reason); },
    idleMs: IDLE,
    win: p.win,
    doc: p.doc,
  });
  p.fire("win", "blur");
  p.fire("win", "beforeprint");
  p.media.get("print").listeners.get("change")({ matches: true });
  p.doc.visibilityState = "hidden";
  p.fire("doc", "visibilitychange");
  p.advance(IDLE);
  assert.equal(reasons.length, 5);
  assert.equal(reasons.join(","), "blur,print,print,hidden,idle");
});

test("legacy print listeners work and missing print APIs still allow blur concealment", () => {
  const legacy = page();
  let printListener;
  legacy.win.matchMedia = () => ({
    addListener(listener) { printListener = listener; },
  });
  const legacyReasons = [];
  initConcealOnLeave({
    conceal: ({ reason }) => { legacyReasons.push(reason); },
    idleMs: IDLE,
    win: legacy.win,
    doc: legacy.doc,
  });
  assert.equal(typeof printListener, "function");
  printListener({ matches: false });
  assert.equal(legacyReasons.length, 0);
  printListener({ matches: true });
  assert.equal(legacyReasons.join(","), "print");

  const startAndBlur = (label, prepare) => {
    const p = page();
    prepare(p);
    const reasons = [];
    initConcealOnLeave({
      conceal: ({ reason }) => { reasons.push(reason); },
      idleMs: IDLE,
      win: p.win,
      doc: p.doc,
    });
    assert.equal(reasons.length, 0, `${label}: startup`);
    p.fire("win", "blur");
    assert.equal(reasons.join(","), "blur", label);
  };
  startAndBlur("media query without listener methods", (p) => { p.win.matchMedia = () => ({}); });
  startAndBlur("matchMedia returning null", (p) => { p.win.matchMedia = () => null; });
  startAndBlur("window without matchMedia", (p) => { delete p.win.matchMedia; });
});

test("an idle page conceals once the idle period has passed", () => {
  const p = start();
  p.advance(IDLE - 1);
  assert.equal(p.calls(), 0, "concealed before the idle period ended");
  p.advance(1);
  assert.equal(p.calls(), 1);
});

test("every kind of input restarts the idle period", () => {
  for (const type of ACTIVITY) {
    const p = start();
    const { options } = p.listeners.doc.get(type);
    assert.equal(options.capture, true, `${type} must be heard before a handler can stop it`);
    assert.equal(options.passive, true, `${type} must not hold up scrolling`);
    p.advance(IDLE - 1);
    p.fire("doc", type);
    assert.equal(p.pending(), 1, `${type} left more than one idle timer running`);
    p.advance(IDLE - 1);
    assert.equal(p.calls(), 0, `${type} did not restart the idle period`);
    p.advance(1);
    assert.equal(p.calls(), 1, `${type}: the restarted period never ended`);
  }
});
