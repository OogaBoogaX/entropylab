// One clipboard writer for the whole app (src/js/clipboard.js).
//
// Security contract: the text handed in is written to the clipboard and kept
// nowhere else. The Clipboard API is used when the page has it; when it is
// missing or refuses, a hidden field carries the text only for the copy and is
// emptied and removed afterwards, whether the copy worked or threw. The
// promise reports whether the clipboard really took the text, so a caller
// never shows "Copied" for a copy that failed. And no other module writes the
// clipboard itself, so every copy goes through this one path.
// A caller that invalidates its source prevents any new write or fallback;
// a native write already submitted cannot be retracted and still reports its result.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("..", import.meta.url));
const { copyText, resetCopiedIcon, showCopiedIcon } = await import("../src/js/clipboard.js");
const { hodlSetLocale } = await import("../src/js/i18n.js");
const ES = JSON.parse(readFileSync(join(root, "src/locales/es.json"), "utf8"));

// A page with just enough DOM for the fallback: the fields it appends, what
// execCommand saw selected, and whether each field was emptied and removed.
// Focus behaves as in a browser: select() moves it into the field, and
// removing the focused field drops it to the body.
const fakePage = ({ clipboard, execResult = true, execThrows = false } = {}) => {
  const fields = [];
  const host = { appended: [], append(field) { this.appended.push(field); field.parent = this; } };
  let selected = null;
  const document = {
    body: host,
    activeElement: null,
    createElement: (tag) => {
      const field = {
        tag, value: "", attributes: {}, style: {}, removed: false,
        setAttribute(name, value) { this.attributes[name] = value; },
        select() { selected = this.value; document.activeElement = this; },
        remove() {
          this.removed = true;
          this.valueAtRemoval = this.value;
          if (document.activeElement === this) document.activeElement = host;
        },
      };
      fields.push(field);
      return field;
    },
    execCommand: (command) => {
      assert.equal(command, "copy");
      if (execThrows) throw new Error("denied");
      return execResult;
    },
  };
  const navigator = clipboard === undefined ? {} : { clipboard };
  return { document, navigator, fields, host, selected: () => selected };
};
const run = async (page, text, options) => {
  const saved = { document: globalThis.document, navigator: globalThis.navigator };
  Object.defineProperty(globalThis, "document", { value: page.document, configurable: true, writable: true });
  Object.defineProperty(globalThis, "navigator", { value: page.navigator, configurable: true, writable: true });
  try {
    return await copyText(text, options);
  } finally {
    Object.defineProperty(globalThis, "document", { value: saved.document, configurable: true, writable: true });
    Object.defineProperty(globalThis, "navigator", { value: saved.navigator, configurable: true, writable: true });
  }
};
const PHRASE = "abandon arm moon abandon abandon abandon abandon abandon abandon abandon abandon ability";

test("the Clipboard API writes the text and nothing else is created", async () => {
  const written = [];
  const page = fakePage({ clipboard: { writeText: async (text) => { written.push(text); } } });
  assert.equal(await run(page, PHRASE), true);
  assert.deepEqual(written, [PHRASE]);
  assert.equal(page.fields.length, 0, "a fallback field was created although the API worked");
});

test("a refused Clipboard API falls back to a hidden field that is emptied and removed", async () => {
  const page = fakePage({ clipboard: { writeText: async () => { throw new Error("NotAllowedError"); } } });
  assert.equal(await run(page, PHRASE), true);
  assert.equal(page.fields.length, 1);
  const [field] = page.fields;
  assert.equal(page.selected(), PHRASE, "the fallback did not select the text it copies");
  assert.equal(field.attributes.readonly, "", "the fallback field is editable");
  assert.ok(field.removed, "the fallback field stayed in the page");
  assert.equal(field.valueAtRemoval, "", "the fallback field kept the text after the copy");
});

for (const native of [true, false]) test(`an invalidated copy never starts the ${native ? "Clipboard API" : "fallback"}`, async () => {
  const written = [];
  const page = fakePage(native ? { clipboard: { writeText: async (text) => written.push(text) } } : {});
  const copied = await run(page, PHRASE, { isCurrent: () => false });
  assert.deepEqual(written, []);
  assert.equal(page.fields.length, 0);
  assert.equal(copied, false);
});

for (const invalidate of [true, false]) test(`a pending native rejection ${invalidate ? "refuses an invalidated" : "allows a current"} fallback copy`, async () => {
  let reject, current = true;
  const native = new Promise((_resolve, no) => { reject = no; });
  const written = [];
  const page = fakePage({ clipboard: { writeText: (text) => { written.push(text); return native; } } });
  const pending = run(page, PHRASE, { isCurrent: () => current });
  current = !invalidate;
  reject(new Error("NotAllowedError"));
  const copied = await pending;
  assert.deepEqual(written, [PHRASE], "the initial native request had already been submitted");
  assert.equal(page.fields.length, invalidate ? 0 : 1);
  assert.equal(copied, !invalidate);
  if (!invalidate) {
    assert.equal(page.selected(), PHRASE);
    assert.equal(page.fields[0].removed, true);
    assert.equal(page.fields[0].valueAtRemoval, "");
  }
});

test("invalidation does not misreport a native clipboard write that already succeeded", async () => {
  let resolve, current = true;
  const native = new Promise((yes) => { resolve = yes; });
  const page = fakePage({ clipboard: { writeText: () => native } });
  const pending = run(page, PHRASE, { isCurrent: () => current });
  current = false;
  resolve();
  assert.equal(await pending, true);
  assert.equal(page.fields.length, 0);
});

test("without the Clipboard API the fallback runs and reports a failed copy as failed", async () => {
  const page = fakePage({ execResult: false });
  assert.equal(await run(page, PHRASE), false, "a refused execCommand was reported as copied");
  assert.ok(page.fields[0].removed);
  assert.equal(page.fields[0].valueAtRemoval, "");
});

test("a throwing copy still empties and removes the field, and reports failure", async () => {
  const page = fakePage({ execThrows: true });
  assert.equal(await run(page, PHRASE), false);
  assert.ok(page.fields[0].removed, "the field survived a throwing copy");
  assert.equal(page.fields[0].valueAtRemoval, "", "the field kept the text after a throwing copy");
});

test("the fallback field goes where the caller asks, so a modal keeps it inside its focus trap", async () => {
  const page = fakePage();
  const overlay = { appended: [], append(field) { this.appended.push(field); } };
  assert.equal(await run(page, PHRASE, { host: overlay }), true);
  assert.equal(overlay.appended.length, 1, "the field was not placed in the given host");
  assert.equal(page.host.appended.length, 0, "the field went to the body instead of the host");
});

// The copy control the reader clicked, holding focus when the copy starts.
const focusedControl = (page) => {
  const control = {
    focusCalls: [],
    focus(options) {
      this.focusCalls.push(options);
      page.document.activeElement = this;
    },
  };
  page.document.activeElement = control;
  return control;
};

// Inside a modal, focus left on the body would sit outside the overlay's
// focus trap and Escape handler: Tab would walk the page behind the dialog
// and Escape would stop closing it. So a fallback copy hands focus back to
// the control that had it, whether the copy worked, failed or threw.
test("a fallback copy hands focus back to the control that had it", async () => {
  for (const [name, options] of [
    ["a refused Clipboard API", { clipboard: { writeText: async () => { throw new Error("NotAllowedError"); } } }],
    ["a refused execCommand", { execResult: false }],
    ["a throwing execCommand", { execThrows: true }],
  ]) {
    const page = fakePage(options);
    const control = focusedControl(page);
    await run(page, PHRASE, { host: { append() {} } });
    assert.equal(page.document.activeElement, control, `focus stayed off the copy control after ${name}`);
    assert.deepEqual(control.focusCalls, [{ preventScroll: true }], `focus came back with a scroll after ${name}`);
  }
});

test("a Clipboard API copy leaves focus alone", async () => {
  const page = fakePage({ clipboard: { writeText: async () => {} } });
  const control = focusedControl(page);
  assert.equal(await run(page, PHRASE), true);
  assert.equal(page.document.activeElement, control);
  assert.deepEqual(control.focusCalls, [], "the copy control was refocused although nothing took focus");
});

test("empty text is not copied", async () => {
  const written = [];
  const page = fakePage({ clipboard: { writeText: async (text) => { written.push(text); } } });
  assert.equal(await run(page, ""), false);
  assert.deepEqual(written, []);
  assert.equal(page.fields.length, 0);
});

test("no module but clipboard.js writes the clipboard", () => {
  const dir = join(root, "src/js");
  const offenders = [];
  for (const name of readdirSync(dir).filter((file) => file.endsWith(".js") && file !== "clipboard.js")) {
    const source = readFileSync(join(dir, name), "utf8");
    if (/clipboard\??\.writeText|execCommand\(\s*["']copy["']\s*\)/.test(source)) offenders.push(name);
  }
  assert.deepEqual(offenders, [], `clipboard writes outside clipboard.js: ${offenders.join(", ")}`);
});

// End session's clear (clearClipboard). Contract: it replaces the clipboard's
// current item only when this page wrote it (never what the user copied
// elsewhere); the Clipboard API writes an empty string, the fallback a single
// space through the same emptied-and-removed field; it resolves true only
// when the clipboard was cleared. Each case loads its own copy of the module,
// so what an earlier case copied does not count.
const freshClipboard = async (tag) => import(`../src/js/clipboard.js?${tag}`);
const runWith = async (page, fn) => {
  const saved = { document: globalThis.document, navigator: globalThis.navigator };
  Object.defineProperty(globalThis, "document", { value: page.document, configurable: true, writable: true });
  Object.defineProperty(globalThis, "navigator", { value: page.navigator, configurable: true, writable: true });
  try {
    return await fn();
  } finally {
    Object.defineProperty(globalThis, "document", { value: saved.document, configurable: true, writable: true });
    Object.defineProperty(globalThis, "navigator", { value: saved.navigator, configurable: true, writable: true });
  }
};

test("End session leaves alone a clipboard this page never wrote", async () => {
  const module = await freshClipboard("untouched");
  const written = [];
  const page = fakePage({ clipboard: { writeText: async (text) => { written.push(text); } } });
  assert.equal(await runWith(page, () => module.clearClipboard()), false);
  assert.deepEqual(written, [], "a clipboard the page never wrote was overwritten");
});

test("End session empties the clipboard the page wrote, once", async () => {
  const module = await freshClipboard("api");
  const written = [];
  const page = fakePage({ clipboard: { writeText: async (text) => { written.push(text); } } });
  assert.equal(await runWith(page, () => module.copyText(PHRASE)), true);
  assert.equal(await runWith(page, () => module.clearClipboard()), true);
  assert.deepEqual(written, [PHRASE, ""]);
  assert.equal(await runWith(page, () => module.clearClipboard()), false, "a second clear rewrote a clipboard the page no longer owns");
});

test("without the Clipboard API, End session clears through the emptied, removed field", async () => {
  const module = await freshClipboard("fallback");
  const page = fakePage();
  assert.equal(await runWith(page, () => module.copyText(PHRASE)), true);
  assert.equal(await runWith(page, () => module.clearClipboard()), true);
  assert.equal(page.selected(), " ", "the fallback must copy a single space over the phrase");
  for (const field of page.fields) {
    assert.equal(field.removed, true);
    assert.equal(field.valueAtRemoval, "");
  }
});

test("a clear the browser refuses reports false", async () => {
  const module = await freshClipboard("refused");
  let allow = true;
  const page = fakePage({ clipboard: { writeText: async () => { if (!allow) throw new Error("NotAllowedError"); } }, execResult: false });
  assert.equal(await runWith(page, () => module.copyText(PHRASE)), true);
  allow = false;
  assert.equal(await runWith(page, () => module.clearClipboard()), false);
});

test("End session waits for a pending native text write before clearing", async () => {
  const module = await freshClipboard("pending-text");
  let release, contents = "unrelated";
  const gate = new Promise((resolve) => { release = resolve; });
  const page = fakePage({ clipboard: { writeText: (text) => {
    if (text === "") {
      contents = "";
      return Promise.resolve();
    }
    return gate.then(() => { contents = text; });
  } } });
  await runWith(page, async () => {
    const copying = module.copyText(PHRASE);
    const clearing = module.clearClipboard();
    release();
    assert.equal(await copying, true);
    assert.equal(await clearing, true);
    assert.equal(contents, "");
  });
});

test("End session waits for a pending image write before clearing", async () => {
  const module = await freshClipboard("pending-image");
  let release, contents = "unrelated";
  const gate = new Promise((resolve) => { release = resolve; });
  const page = fakePage({ clipboard: {
    write: () => gate.then(() => { contents = "image"; }),
    writeText: async (text) => { contents = text; },
  } });
  const saved = Object.getOwnPropertyDescriptor(globalThis, "ClipboardItem");
  Object.defineProperty(globalThis, "ClipboardItem", { configurable: true, value: class {
    static supports(type) { return type === "image/png"; }
  } });
  try {
    await runWith(page, async () => {
      const copying = module.copyImage({ marker: "PNG bytes" });
      const clearing = module.clearClipboard();
      release();
      await copying;
      assert.equal(await clearing, true);
      assert.equal(contents, "");
    });
  } finally {
    if (saved) Object.defineProperty(globalThis, "ClipboardItem", saved);
    else delete globalThis.ClipboardItem;
  }
});

test("End session bounds a never-settling write and still attempts the clear", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const module = await freshClipboard("pending-forever");
  const written = [];
  const page = fakePage({ clipboard: { writeText: (text) => {
    written.push(text);
    return text === "" ? Promise.resolve() : new Promise(() => {});
  } } });
  await runWith(page, async () => {
    void module.copyText(PHRASE);
    let result;
    const clearing = module.clearClipboard().then((value) => { result = value; });
    assert.deepEqual(written, [PHRASE], "without an earlier write, something was cleared before the wait");
    t.mock.timers.tick(1999);
    await new Promise((resolve) => setImmediate(resolve));
    assert.equal(result, undefined);
    assert.deepEqual(written, [PHRASE]);
    t.mock.timers.tick(1);
    await new Promise((resolve) => setImmediate(resolve));
    assert.equal(result, false, "a write still pending at the deadline was reported as cleared");
    await clearing;
    assert.deepEqual(written, [PHRASE, ""], "the pending write did not lead to a clear attempt");
  });
});

test("End session submits an owned clear before waiting for a later pending write", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const module = await freshClipboard("early-clear");
  const secondText = "second copy";
  let releaseSecond;
  const second = new Promise((resolve) => { releaseSecond = resolve; });
  const written = [];
  const page = fakePage({ clipboard: { writeText: (text) => {
    written.push(text);
    return text === secondText ? second : Promise.resolve();
  } } });
  await runWith(page, async () => {
    assert.equal(await module.copyText(PHRASE), true);
    const copying = module.copyText(secondText);
    let result;
    const clearing = module.clearClipboard().then((value) => { result = value; });
    assert.deepEqual(written, [PHRASE, secondText, ""], "the first clear was not submitted in the confirm click");
    await new Promise((resolve) => setImmediate(resolve));
    t.mock.timers.tick(1999);
    await new Promise((resolve) => setImmediate(resolve));
    assert.equal(result, undefined);
    assert.deepEqual(written, [PHRASE, secondText, ""]);
    t.mock.timers.tick(1);
    await new Promise((resolve) => setImmediate(resolve));
    assert.equal(result, false, "a write still pending at the deadline must not report success");
    assert.deepEqual(written, [PHRASE, secondText, "", ""], "the post-wait clear did not run");
    releaseSecond();
    assert.equal(await copying, true);
    await new Promise((resolve) => setImmediate(resolve));
    assert.deepEqual(written, [PHRASE, secondText, "", "", ""], "the late landing was not cleared");
    await clearing;
  });
});

test("End session re-clears a write that lands just after the early clear's write", async () => {
  const module = await freshClipboard("early-clear-late-write");
  const lateText = "second copy";
  const written = [];
  let landLateWrite, clears = 0;
  const page = fakePage({ clipboard: { writeText: (text) => {
    if (text === lateText) return new Promise((resolve) => {
      landLateWrite = () => { written.push(text); resolve(); };
    });
    if (text === "") {
      clears += 1;
      return Promise.resolve().then(() => {
        written.push(text);
        // Commit the pending copy after this clear's write but before the
        // clear's ownership continuation can run.
        if (clears === 1) landLateWrite();
      });
    }
    written.push(text);
    return Promise.resolve();
  } } });
  await runWith(page, async () => {
    assert.equal(await module.copyText(PHRASE), true);
    const copying = module.copyText(lateText);
    const clearing = module.clearClipboard();
    assert.equal(await copying, true);
    assert.equal(await clearing, true);
    assert.equal(clears, 2, "the write behind the early clear did not get a second clear");
    assert.deepEqual(written, [PHRASE, "", lateText, ""], "the final clear must follow the late write");
  });
});

test("End session reports a failed second clear after a write lands during the wait", async () => {
  const module = await freshClipboard("failed-second-clear-after-late-write");
  const lateText = "second copy";
  const written = [];
  let landLateWrite, clears = 0;
  const page = fakePage({ execResult: false, clipboard: { writeText: (text) => {
    if (text === lateText) return new Promise((resolve) => {
      landLateWrite = () => { written.push(text); resolve(); };
    });
    if (text === "") {
      clears += 1;
      if (clears === 2) return Promise.reject(new Error("NotAllowedError"));
    }
    written.push(text);
    return Promise.resolve();
  } } });
  await runWith(page, async () => {
    assert.equal(await module.copyText(PHRASE), true);
    const copying = module.copyText(lateText);
    const clearing = module.clearClipboard();
    // Let the successful early clear finish before the pending write lands.
    await new Promise((resolve) => setImmediate(resolve));
    assert.equal(clears, 1);
    landLateWrite();
    assert.equal(await copying, true);
    const cleared = await clearing;
    assert.equal(clears, 2, "the late write did not trigger the second clear");
    assert.equal(cleared, false, "the early clear's success masked the second clear's failure");
    assert.deepEqual(written, [PHRASE, "", lateText]);
  });
});

test("End session keeps one successful early clear when no write is pending", async () => {
  const module = await freshClipboard("single-early-clear");
  const written = [];
  let clears = 0;
  const page = fakePage({ clipboard: { writeText: (text) => {
    if (text === "") clears += 1;
    written.push(text);
    return Promise.resolve();
  } } });
  await runWith(page, async () => {
    assert.equal(await module.copyText(PHRASE), true);
    assert.equal(await module.clearClipboard(), true);
    assert.equal(clears, 1);
    assert.deepEqual(written, [PHRASE, ""]);
  });
});

test("a native write rejected after End session never starts an execCommand copy", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const module = await freshClipboard("late-reject-no-fallback");
  let reject;
  const native = new Promise((_resolve, no) => { reject = no; });
  const written = [];
  const page = fakePage({ clipboard: { writeText: (text) => {
    written.push(text);
    return text === "" ? Promise.resolve() : native;
  } } });
  let execCalls = 0;
  const execCommand = page.document.execCommand;
  page.document.execCommand = (command) => {
    execCalls += 1;
    return execCommand(command);
  };
  await runWith(page, async () => {
    const copying = module.copyText(PHRASE);
    const clearing = module.clearClipboard();
    t.mock.timers.tick(2000);
    await new Promise((resolve) => setImmediate(resolve));
    assert.equal(await clearing, false);
    reject(new Error("NotAllowedError"));
    const copied = await copying;
    assert.equal(execCalls, 0, "the rejected native write resurrected its text through execCommand");
    assert.equal(copied, false);
    assert.equal(page.fields.length, 0, "a fallback field carried the secret after End session");
    assert.deepEqual(written, [PHRASE, ""]);
  });
});

test("End session bounds a stalled clear and uses the fallback", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const module = await freshClipboard("stalled-clear");
  const written = [];
  const page = fakePage({ clipboard: { writeText: (text) => {
    written.push(text);
    return new Promise(() => {});
  } } });
  await runWith(page, async () => {
    void module.copyText(PHRASE);
    let result;
    const clearing = module.clearClipboard().then((value) => { result = value; });
    t.mock.timers.tick(2000);
    await new Promise((resolve) => setImmediate(resolve));
    assert.equal(result, undefined, "the clear finished before its own deadline");
    t.mock.timers.tick(999);
    await new Promise((resolve) => setImmediate(resolve));
    assert.equal(result, undefined);
    t.mock.timers.tick(1);
    await new Promise((resolve) => setImmediate(resolve));
    assert.equal(result, false, "a stalled clear was reported as cleared");
    await clearing;
    assert.deepEqual(written, [PHRASE, ""]);
    assert.equal(page.selected(), " ", "the stalled native clear did not reach the fallback");
    assert.equal(page.fields.length, 1);
    assert.equal(page.fields[0].removed, true);
    assert.equal(page.fields[0].valueAtRemoval, "");
  });
});

test("End session re-clears a native write that lands after its deadline", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const module = await freshClipboard("late-after-deadline");
  let release, contents = "unrelated";
  const gate = new Promise((resolve) => { release = resolve; });
  const written = [];
  const page = fakePage({ clipboard: { writeText: (text) => {
    written.push(text);
    if (text === PHRASE) return gate.then(() => { contents = text; });
    contents = text;
    return Promise.resolve();
  } } });
  await runWith(page, async () => {
    const copying = module.copyText(PHRASE);
    const clearing = module.clearClipboard();
    t.mock.timers.tick(2000);
    await new Promise((resolve) => setImmediate(resolve));
    assert.equal(await clearing, false, "a pending write was reported as cleared");
    assert.equal(contents, "");
    release();
    assert.equal(await copying, true);
    await new Promise((resolve) => setImmediate(resolve));
    assert.deepEqual(written, [PHRASE, "", ""], "the late landing was not cleared again");
    assert.equal(contents, "", "the secret landed after End session and stayed there");
    assert.equal(await module.clearClipboard(), false, "the late clear left the page owning the clipboard");
  });
});

test("a clear that finishes after a write landed keeps the clipboard ours", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const module = await freshClipboard("clear-after-landed-write");
  let releaseWrite, resolveFinalClear;
  const write = new Promise((resolve) => { releaseWrite = resolve; });
  const finalClear = new Promise((resolve) => { resolveFinalClear = resolve; });
  const written = [];
  let clears = 0;
  const page = fakePage({ execResult: false, clipboard: { writeText: (text) => {
    written.push(text);
    if (text === PHRASE) return write;
    clears += 1;
    if (clears === 1) return finalClear;
    if (clears === 2) return Promise.reject(new Error("NotAllowedError"));
    return Promise.resolve();
  } } });
  await runWith(page, async () => {
    const copying = module.copyText(PHRASE);
    let result;
    const clearing = module.clearClipboard().then((value) => { result = value; });
    t.mock.timers.tick(2000);
    await new Promise((resolve) => setImmediate(resolve));
    assert.equal(result, undefined);
    assert.equal(clears, 1, "the final clear was not submitted");
    releaseWrite();
    assert.equal(await copying, true);
    await new Promise((resolve) => setImmediate(resolve));
    assert.equal(clears, 2, "the landed write did not attempt its late clear");
    resolveFinalClear();
    await clearing;
    assert.equal(result, false, "a write pending at the deadline must not report a clear");
    const beforeRetry = clears;
    const retrying = module.clearClipboard();
    assert.equal(clears, beforeRetry + 1, "a clear that finished after the write landed dropped ownership");
    assert.equal(await retrying, true);
    assert.deepEqual(written, [PHRASE, "", "", ""]);
  });
});

test("End session refuses a fresh copy without disarming the late clear", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const module = await freshClipboard("fresh-after-deadline");
  const freshText = "fresh public text";
  let releaseLate, contents = "unrelated";
  const late = new Promise((resolve) => { releaseLate = resolve; });
  const written = [];
  const page = fakePage({ clipboard: { writeText: (text) => {
    written.push(text);
    if (text === PHRASE) return late.then(() => { contents = text; });
    contents = text;
    return Promise.resolve();
  } } });
  await runWith(page, async () => {
    const copying = module.copyText(PHRASE);
    const clearing = module.clearClipboard();
    t.mock.timers.tick(2000);
    await new Promise((resolve) => setImmediate(resolve));
    assert.equal(await clearing, false, "a pending write was reported as cleared");
    assert.equal(await module.copyText(freshText), false, "End session allowed a new clipboard write");
    releaseLate();
    assert.equal(await copying, true);
    await new Promise((resolve) => setImmediate(resolve));
    assert.deepEqual(written, [PHRASE, "", ""], "the stalled write did not get exactly one late clear");
    assert.equal(contents, "", "the stalled write landed after End session and survived its late clear");
  });
});

test("a pending write that rejects before the deadline does not make the clipboard ours", async () => {
  const module = await freshClipboard("rejected-before-deadline");
  let reject;
  const native = new Promise((_resolve, no) => { reject = no; });
  const written = [];
  const page = fakePage({ clipboard: { writeText: (text) => {
    written.push(text);
    return text === "" ? Promise.resolve() : native;
  } }, execResult: false });
  await runWith(page, async () => {
    const copying = module.copyText(PHRASE);
    const clearing = module.clearClipboard();
    reject(new Error("NotAllowedError"));
    assert.equal(await copying, false);
    assert.equal(await clearing, false, "a rejected write made an unrelated clipboard ours");
    assert.deepEqual(written, [PHRASE], "End session called writeText after every write failed");
  });
});

// A boxed copy control, as the confirmation sees it.
const iconButton = () => {
  const attributes = {};
  return {
    innerHTML: "", title: "", isConnected: true,
    classList: { add() {}, remove() {} },
    setAttribute(name, value) { attributes[name] = String(value); },
    getAttribute(name) { return name in attributes ? attributes[name] : null; },
  };
};

// The labels are set from script, after the boot i18n sweep has run, so they
// have to come from the translator: in a translated page the check and the
// label it returns to are both in that language.
test("the copy check and the label it returns to read in the page's language", (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  hodlSetLocale("es", false);
  try {
    const button = iconButton();
    showCopiedIcon(button, { copyIcon: "<copy>", copiedIcon: "<check>" });
    assert.equal(button.getAttribute("aria-label"), ES.Copied, "the check's label is not in the page's language");
    assert.equal(button.title, ES.Copied);
    t.mock.timers.tick(1600);
    assert.equal(button.innerHTML, "<copy>");
    assert.equal(button.getAttribute("aria-label"), ES.Copy, "the label the check returns to is not in the page's language");
    assert.equal(button.title, ES.Copy);
  } finally {
    hodlSetLocale("en", false);
  }
});

// A dialog that opens again resets its copy control; the check's pending
// return must not fire afterwards and overwrite the label it was given.
test("a reset restores the icon and label and cancels the check's pending return", (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const button = iconButton();
  showCopiedIcon(button, { copyIcon: "<copy>", copiedIcon: "<check>", label: "Copy URL" });
  resetCopiedIcon(button, { copyIcon: "<copy>", label: "Copy URL" });
  assert.equal(button.innerHTML, "<copy>");
  assert.equal(button.getAttribute("aria-label"), "Copy URL");
  assert.equal(button.title, "Copy URL");
  button.setAttribute("aria-label", "relabelled after the reset");
  t.mock.timers.tick(1600);
  assert.equal(button.getAttribute("aria-label"), "relabelled after the reset", "the cancelled return still fired");
});

const withClipboardItem = async (value, fn) => {
  const saved = Object.getOwnPropertyDescriptor(globalThis, "ClipboardItem");
  Object.defineProperty(globalThis, "ClipboardItem", { configurable: true, writable: true, value });
  try {
    return await fn();
  } finally {
    if (saved) Object.defineProperty(globalThis, "ClipboardItem", saved);
    else delete globalThis.ClipboardItem;
  }
};

const assertClipboardError = async (promise, message) => {
  await assert.rejects(promise, (error) => {
    assert.equal(error.constructor, Error);
    assert.equal(error.name, "Error");
    assert.equal(error.message, message);
    return true;
  });
};

// The in-app clipboard has no test setter. Load the real clipboard source
// with only that dependency replaced by a state fixture, so old and newer
// in-app generations can be arranged without adding a production export.
const freshClipboardWithAppState = async (tag) => {
  const state = { has: false, generation: 0, clears: 0 };
  const key = `__entropyLabClipboardTest_${tag}`;
  const i18nImport = 'import { t as hodlTText } from "./i18n.js";';
  const appImport = 'import { appClipboardClear, appClipboardGeneration, appClipboardHas, appClipboardOwnCopy } from "./app-clipboard.js";';
  let source = readFileSync(join(root, "src/js/clipboard.js"), "utf8");
  assert.ok(source.includes(i18nImport) && source.includes(appImport), "the clipboard test fixture could not bind its imports");
  source = source
    .replace(i18nImport, "const hodlTText = (text) => text;")
    .replace(appImport, `const { appClipboardClear, appClipboardGeneration, appClipboardHas, appClipboardOwnCopy } = globalThis[${JSON.stringify(key)}];`);
  globalThis[key] = {
    appClipboardClear: () => {
      state.has = false;
      state.generation += 1;
      state.clears += 1;
    },
    appClipboardGeneration: () => state.generation,
    appClipboardHas: () => state.has,
    appClipboardOwnCopy: (copy) => copy(),
  };
  try {
    const module = await import(`data:text/javascript,${encodeURIComponent(source)}#${tag}`);
    return {
      module,
      state,
      seed: () => {
        state.has = true;
        state.generation += 1;
        return state.generation;
      },
    };
  } finally {
    delete globalThis[key];
  }
};

test("a superseded late-clear token never clears after a newer End session", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const module = await freshClipboard("superseded-late-clear");
  let release;
  const native = new Promise((resolve) => { release = resolve; });
  const written = [];
  const page = fakePage({ clipboard: { writeText: (text) => {
    written.push(text);
    return text === PHRASE ? native : Promise.resolve();
  } } });
  await runWith(page, async () => {
    const copying = module.copyText(PHRASE);
    const firstEnd = module.clearClipboard();
    t.mock.timers.tick(2000);
    await new Promise((resolve) => setImmediate(resolve));
    assert.equal(await firstEnd, false);
    const secondEnd = module.clearClipboard();
    t.mock.timers.tick(2000);
    await new Promise((resolve) => setImmediate(resolve));
    assert.equal(await secondEnd, false);
    assert.deepEqual(written, [PHRASE, "", ""]);
    release();
    assert.equal(await copying, true);
    await new Promise((resolve) => setImmediate(resolve));
    assert.deepEqual(written, [PHRASE, "", "", ""], "the superseded late-clear token also cleared the clipboard");
  });
});

test("a late clear keeps ownership when another tracked write lands during it", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const module = await freshClipboard("late-clear-newer-write");
  const secondText = "second copy";
  let releaseFirst, releaseSecond, finishFirstLateClear, finishSecondLateClear;
  const firstWrite = new Promise((resolve) => { releaseFirst = resolve; });
  const secondWrite = new Promise((resolve) => { releaseSecond = resolve; });
  const firstLateClear = new Promise((resolve) => { finishFirstLateClear = resolve; });
  const secondLateClear = new Promise((resolve) => { finishSecondLateClear = resolve; });
  const written = [];
  let clearCalls = 0;
  const page = fakePage({ clipboard: { writeText: (text) => {
    written.push(text);
    if (text === PHRASE) return firstWrite;
    if (text === secondText) return secondWrite;
    if (text === "") {
      clearCalls += 1;
      if (clearCalls === 2) return firstLateClear;
      if (clearCalls === 3) return secondLateClear;
    }
    return Promise.resolve();
  } } });
  await runWith(page, async () => {
    const firstCopy = module.copyText(PHRASE);
    const secondCopy = module.copyText(secondText);
    const ending = module.clearClipboard();
    t.mock.timers.tick(2000);
    await new Promise((resolve) => setImmediate(resolve));
    assert.equal(await ending, false);
    assert.equal(clearCalls, 1);

    releaseFirst();
    assert.equal(await firstCopy, true);
    await new Promise((resolve) => setImmediate(resolve));
    assert.equal(clearCalls, 2, "the first landed write did not start its late clear");

    releaseSecond();
    assert.equal(await secondCopy, true);
    await new Promise((resolve) => setImmediate(resolve));
    assert.equal(clearCalls, 3, "the second landed write did not start its late clear");

    // The first clear now succeeds, but its ownership snapshot predates the
    // second write. The still-stalled second clear cannot mask an ownership
    // change made by the first one.
    finishFirstLateClear();
    await new Promise((resolve) => setImmediate(resolve));
    const retrying = module.clearClipboard();
    assert.equal(clearCalls, 4, "a newer write lost clipboard ownership during the first late clear");
    assert.equal(await retrying, true);

    finishSecondLateClear();
    await new Promise((resolve) => setImmediate(resolve));
    assert.deepEqual(written, [PHRASE, secondText, "", "", "", ""]);
  });
});

test("a successful fallback copy ends the previous in-app clipboard", async () => {
  const { module, state, seed } = await freshClipboardWithAppState("fallback-ends-app-clipboard");
  const page = fakePage();
  await runWith(page, async () => {
    const generation = seed();
    assert.equal(await module.copyText(PHRASE), true);
    assert.equal(state.has, false, "the fallback copy left the old in-app clipboard alive");
    assert.equal(state.clears, 1, "the fallback copy did not end its in-app clipboard exactly once");
    assert.equal(state.generation, generation + 1);
  });
  assert.equal(page.fields.length, 1, "the copy did not use the execCommand fallback");
});

test("image copy capability checks every requirement and fails closed", async () => {
  const module = await freshClipboard("image-capability-branches");
  const write = async () => {};
  const withSupport = (result) => class {
    static supports(type) {
      assert.equal(type, "image/png");
      if (result instanceof Error) throw result;
      return result;
    }
  };
  const cases = [
    ["no ClipboardItem", undefined, { write }, false],
    ["no navigator.clipboard", class {}, undefined, false],
    ["no navigator.clipboard.write", class {}, {}, false],
    ["PNG support refused", withSupport(false), { write }, false],
    ["supports missing", class {}, { write }, true],
    ["PNG supported", withSupport(true), { write }, true],
    ["capability check throws", withSupport(new Error("denied")), { write }, false],
  ];
  for (const [name, item, clipboard, expected] of cases) {
    await withClipboardItem(item, async () => {
      const page = fakePage({ clipboard });
      assert.equal(await runWith(page, () => module.canCopyImage()), expected, name);
    });
  }
  await withClipboardItem(class {}, async () => {
    const page = fakePage({ clipboard: { write } });
    page.navigator = undefined;
    assert.equal(await runWith(page, () => module.canCopyImage()), false, "no navigator");
  });
});

test("an image copy after End session rejects with the session error and writes nothing", async () => {
  const module = await freshClipboard("image-after-session-ending");
  const writes = [];
  class Item {
    static supports(type) { return type === "image/png"; }
  }
  const page = fakePage({ clipboard: { write: (items) => {
    writes.push(items);
    return Promise.resolve();
  } } });
  await withClipboardItem(Item, () => runWith(page, async () => {
    assert.equal(await module.clearClipboard(), false);
    await assertClipboardError(module.copyImage({ marker: "PNG bytes" }), "CLIPBOARD_SESSION_ENDING");
    assert.deepEqual(writes, []);
  }));
});

test("an unsupported image copy rejects with the capability error and writes nothing", async () => {
  const module = await freshClipboard("image-unsupported-error");
  const writes = [];
  class UnsupportedItem {
    static supports(type) {
      assert.equal(type, "image/png");
      return false;
    }
  }
  const page = fakePage({ clipboard: { write: (items) => {
    writes.push(items);
    return Promise.resolve();
  } } });
  await withClipboardItem(UnsupportedItem, () => runWith(page, async () => {
    await assertClipboardError(module.copyImage({ marker: "PNG bytes" }), "CLIPBOARD_IMAGE_UNSUPPORTED");
    assert.deepEqual(writes, []);
  }));
});

test("an image write clears only its own in-app clipboard generation", async () => {
  const { module, state, seed } = await freshClipboardWithAppState("image-app-clipboard-generation");
  const blob = { marker: "PNG bytes" };
  const writes = [];
  class Item {
    constructor(parts) { this.parts = parts; }
    static supports(type) { return type === "image/png"; }
  }
  await withClipboardItem(Item, async () => {
    const immediatePage = fakePage({ clipboard: { write: (items) => {
      writes.push(items);
      return Promise.resolve();
    } } });
    await runWith(immediatePage, async () => {
      const generation = seed();
      await module.copyImage(blob);
      assert.equal(state.has, false, "the finished image write kept its own in-app clipboard");
      assert.equal(state.clears, 1);
      assert.equal(state.generation, generation + 1);
    });

    let release;
    const gate = new Promise((resolve) => { release = resolve; });
    const pendingPage = fakePage({ clipboard: { write: (items) => {
      writes.push(items);
      return gate;
    } } });
    await runWith(pendingPage, async () => {
      const generation = seed();
      const copying = module.copyImage(blob);
      const newerGeneration = seed();
      assert.notEqual(newerGeneration, generation, "the newer in-app copy did not change its generation");
      const clears = state.clears;
      release();
      await copying;
      assert.equal(state.has, true, "the old image write cleared a newer in-app copy");
      assert.equal(state.clears, clears, "the old image write ended the newer generation");
      assert.equal(state.generation, newerGeneration);
    });
  });
  assert.equal(writes.length, 2);
  for (const items of writes) {
    assert.equal(items.length, 1);
    assert.ok(items[0] instanceof Item);
    assert.equal(items[0].parts["image/png"], blob);
  }
});

test("an End session with nothing pending does not supersede an armed late clear", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const module = await freshClipboard("quiet-end-keeps-late-clear");
  let release;
  const native = new Promise((resolve) => { release = resolve; });
  const written = [];
  const page = fakePage({ clipboard: { writeText: (text) => {
    written.push(text);
    return text === PHRASE ? native : Promise.resolve();
  } } });
  await runWith(page, async () => {
    // Start the second End session after the tracked write leaves
    // pendingWrites but before its late-clear callback runs. Capturing that
    // promise is only the scheduling fixture; the expected writes come from
    // the clear contract, not from the module's result.
    let trackedWrite;
    const originalFinally = Promise.prototype.finally;
    Promise.prototype.finally = function (...args) {
      const result = originalFinally.apply(this, args);
      trackedWrite = result;
      return result;
    };
    let copying;
    try {
      copying = module.copyText(PHRASE);
    } finally {
      Promise.prototype.finally = originalFinally;
    }
    assert.ok(trackedWrite);
    let secondEnd;
    void trackedWrite.then(() => {
      secondEnd = module.clearClipboard();
    });

    const firstEnd = module.clearClipboard();
    t.mock.timers.tick(2000);
    await new Promise((resolve) => setImmediate(resolve));
    assert.equal(await firstEnd, false);
    assert.deepEqual(written, [PHRASE, ""]);

    release();
    assert.equal(await copying, true);
    await new Promise((resolve) => setImmediate(resolve));
    assert.equal(await secondEnd, true);
    assert.deepEqual(written, [PHRASE, "", "", ""], "the no-pending End session disarmed the older late clear");
  });
});

test("a successful final clear without a newer write drops clipboard ownership", async () => {
  const module = await freshClipboard("final-clear-drops-ownership");
  let release;
  const native = new Promise((resolve) => { release = resolve; });
  const written = [];
  const page = fakePage({ clipboard: { writeText: (text) => {
    written.push(text);
    return text === PHRASE ? native : Promise.resolve();
  } } });
  await runWith(page, async () => {
    const copying = module.copyText(PHRASE);
    const clearing = module.clearClipboard();
    release();
    assert.equal(await copying, true);
    assert.equal(await clearing, true);
    assert.deepEqual(written, [PHRASE, ""]);
    assert.equal(await module.clearClipboard(), false, "the final clear left the clipboard marked as ours");
    assert.deepEqual(written, [PHRASE, ""], "a second End session rewrote the cleared clipboard");
  });
});

// A failed execCommand copy must not make an unrelated clipboard ours. The
// successful leg is the control: it proves this fixture observes ownership by
// requiring exactly one subsequent clear through the same fallback.
test("a failed fallback copy does not claim the clipboard for End session", async () => {
  const failedModule = await freshClipboard("failed-fallback-has-no-ownership");
  const failedPage = fakePage({ execResult: false });
  let failedCopies = 0;
  const failedExec = failedPage.document.execCommand;
  failedPage.document.execCommand = (command) => {
    failedCopies += 1;
    return failedExec(command);
  };
  await runWith(failedPage, async () => {
    assert.equal(await failedModule.copyText(PHRASE), false);
    assert.equal(failedCopies, 1);
    assert.equal(await failedModule.clearClipboard(), false);
    assert.equal(failedCopies, 1, "a failed fallback copy made End session overwrite the clipboard");
  });
  assert.equal(failedPage.fields.length, 1);
  assert.equal(failedPage.selected(), PHRASE);
  assert.equal(failedPage.fields[0].removed, true);
  assert.equal(failedPage.fields[0].valueAtRemoval, "");

  const copiedModule = await freshClipboard("successful-fallback-has-ownership");
  const copiedPage = fakePage();
  let successfulCopies = 0;
  const successfulExec = copiedPage.document.execCommand;
  copiedPage.document.execCommand = (command) => {
    successfulCopies += 1;
    return successfulExec(command);
  };
  await runWith(copiedPage, async () => {
    assert.equal(await copiedModule.copyText(PHRASE), true);
    assert.equal(successfulCopies, 1);
    assert.equal(await copiedModule.clearClipboard(), true);
    assert.equal(successfulCopies, 2, "an owned fallback clipboard did not get exactly one clear");
  });
  assert.equal(copiedPage.fields.length, 2);
  assert.equal(copiedPage.selected(), " ");
  for (const field of copiedPage.fields) {
    assert.equal(field.removed, true);
    assert.equal(field.valueAtRemoval, "");
  }
});

test("image capability requires real objects, a write function, and non-refused PNG support", async () => {
  const module = await freshClipboard("image-capability-independent-mutant-branches");
  const write = async () => {};
  const supported = class {
    static supports() { return true; }
  };
  const cases = [
    ["ClipboardItem missing", undefined, { write }, false],
    // A defined non-function keeps the later optional supports call from
    // throwing, so forcing the first condition true is observably different.
    ["ClipboardItem is not a function", { supports: () => true }, { write }, false],
    ["clipboard missing", supported, undefined, false],
    ["write missing", supported, {}, false],
    ["PNG support refused", class { static supports() { return false; } }, { write }, false],
    ["supports missing", class {}, { write }, true],
    ["all capabilities present", supported, { write }, true],
    ["capability check throws", class { static supports() { throw new Error("denied"); } }, { write }, false],
  ];
  for (const [name, item, clipboard, expected] of cases) {
    await withClipboardItem(item, async () => {
      const page = fakePage({ clipboard });
      assert.equal(await runWith(page, () => module.canCopyImage()), expected, name);
    });
  }
  await withClipboardItem(supported, async () => {
    const page = fakePage({ clipboard: { write } });
    page.navigator = undefined;
    assert.equal(await runWith(page, () => module.canCopyImage()), false, "navigator missing");
  });
});

test("an unsupported image capability rejects before any clipboard write", async () => {
  const module = await freshClipboard("image-unsupported-mutant-error");
  const writes = [];
  class UnsupportedItem {
    static supports() { return false; }
  }
  const page = fakePage({ clipboard: { write: (items) => {
    writes.push(items);
    return Promise.resolve();
  } } });
  await withClipboardItem(UnsupportedItem, () => runWith(page, async () => {
    assert.equal(module.canCopyImage(), false);
    await assertClipboardError(module.copyImage({ marker: "PNG bytes" }), "CLIPBOARD_IMAGE_UNSUPPORTED");
    assert.deepEqual(writes, []);
  }));
});

test("image capability probes exactly the PNG MIME type", async () => {
  const module = await freshClipboard("image-capability-exact-png-mime");
  const probed = [];
  class PngOnlyItem {
    static supports(type) {
      probed.push(type);
      return type === "image/png";
    }
  }
  const page = fakePage({ clipboard: { write: async () => {} } });
  await withClipboardItem(PngOnlyItem, async () => {
    assert.equal(await runWith(page, () => module.canCopyImage()), true);
  });
  assert.deepEqual(probed, ["image/png"]);
});

// Equivalent mutant 149:14 (`navigator.clipboard?.write` -> `navigator.clipboard.write`): a missing clipboard throws into the same catch and returns false.
// Equivalent mutant 148:51 (`typeof navigator !== "undefined"` -> true): with navigator undefined, `navigator.clipboard` throws into the same catch and returns false (GLM review).
