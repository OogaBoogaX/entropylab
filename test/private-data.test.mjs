// Security contract: only a connected, enabled clipboard control can copy
// its currently displayed private value, byte-for-byte; values themselves,
// concealed/missing results and stale controls must never copy anything.
import { test, mock } from "node:test";
import assert from "node:assert/strict";
import { MiniDocument, MiniElement, MiniNodeFilter } from "./mini-dom.mjs";
import { loadAppFunctions } from "./app-slice-harness.mjs";
import { privateCopyButtonHtml, initPrivateCopy } from "../src/js/private-data.js";
import { appClipboardClear, appClipboardText } from "../src/js/app-clipboard.js";
import * as privateData from "../src/js/private-data.js";
import { hodlInitLn, hodlLnWipeMem } from "../src/js/lightning.js";
import { hodlApplyStaticI18n, hodlSetLocale } from "../src/js/i18n.js";

const app = await loadAppFunctions(["hodlPrivateFieldHtml", "hodlPrivateFieldMarkup", "hodlSeedPhraseField", "hodlJournalPrivateValue", "hodlBip85SecretField"], {
  stubs: { hodlRevealPrivate: true, hodlJournalReveal: true, hodlBip85Reveal: true },
});

const copyIcon = () => '<svg data-test-copy-icon aria-hidden="true"><path></path></svg>';
const copiedIcon = () => '<svg data-test-copied-icon aria-hidden="true"><path></path></svg>';
// BIP32 vector 1's input seed, and exact user-authored text (including
// significant whitespace); neither expected value comes from the handler.
const SECRET = "000102030405060708090a0b0c0d0e0f";
const PHRASE = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

async function withPage(body, { fallback = false, denied = false, onCopyStart } = {}) {
  const saved = Object.fromEntries(["document", "navigator", "NodeFilter"].map((key) => [key, Object.getOwnPropertyDescriptor(globalThis, key)]));
  const document = new MiniDocument(), writes = [], executed = [], listeners = new WeakMap();
  const listen = function (type, callback) {
    if (!listeners.has(this)) listeners.set(this, new Map());
    listeners.get(this).set(type, callback);
  };
  mock.method(MiniElement.prototype, "addEventListener", listen);
  Object.defineProperty(MiniElement.prototype, "getClientRects", { configurable: true, writable: true, value() { return [{}]; } });
  document.addEventListener = listen;
  document.removeEventListener = function (type, callback) {
    if (listeners.get(this)?.get(type) === callback) listeners.get(this).delete(type);
  };
  document.defaultView = { getComputedStyle: (node) => ({ visibility: node.style.visibility || "visible" }) };
  document.execCommand = (command) => {
    executed.push([command, document.querySelector("textarea")?.value]);
    return !denied;
  };
  Object.defineProperty(globalThis, "document", { configurable: true, value: document });
  Object.defineProperty(globalThis, "NodeFilter", { configurable: true, value: MiniNodeFilter });
  Object.defineProperty(globalThis, "navigator", { configurable: true, value: fallback ? {} : { clipboard: { writeText: async (value) => {
    if (denied) throw new Error("clipboard refused");
    writes.push(value);
  } } } });
  mock.timers.enable({ apis: ["setTimeout"] });
  appClipboardClear();
  const teardown = initPrivateCopy({ copyIcon, copiedIcon, onCopyStart });
  const click = (target) => listeners.get(document)?.get("click")?.({ target });
  const change = (target) => listeners.get(target)?.get("change")?.({ target });
  try { await body({ document, writes, executed, click, change, teardown }); }
  finally {
    teardown();
    appClipboardClear();
    hodlLnWipeMem();
    hodlSetLocale("en", false);
    mock.timers.reset();
    mock.restoreAll();
    delete MiniElement.prototype.getClientRects;
    for (const [key, descriptor] of Object.entries(saved)) {
      if (descriptor) Object.defineProperty(globalThis, key, descriptor);
      else delete globalThis[key];
    }
  }
}

function field(document, secret = SECRET, options = {}) {
  const container = document.createElement("div");
  container.setAttribute("data-private-field", "");
  container.innerHTML = `<span>${privateCopyButtonHtml(copyIcon, options)}</span><span data-private-value></span>`;
  container.querySelector("[data-private-value]").textContent = secret;
  document.body.append(container);
  return { container, button: container.querySelector("button"), value: container.querySelector("[data-private-value]") };
}

function assertNoSecret(button, secret) {
  for (const name of button.getAttributeNames()) assert.ok(!button.getAttribute(name).includes(secret), name);
  for (const [name, value] of Object.entries(button)) if (typeof value === "string") assert.ok(!value.includes(secret), name);
  assert.ok(!button.textContent.includes(secret));
}

for (const denied of [false, true]) test(`private copy diagnostics expose only the control and boolean outcome (${denied ? "system clipboard refuses" : "system clipboard available"})`, async () => {
  const starts = [], outcomes = [];
  await withPage(async ({ document, click, writes }) => {
    const shown = field(document), hidden = field(document, PHRASE);
    hidden.container.hidden = true;
    await click(hidden.button);
    assert.deepEqual(starts, []);
    await click(shown.button);
    assert.equal(starts.length, 1);
    assert.deepEqual(starts[0], [shown.button], "the callback must not receive a payload or label");
    assert.deepEqual(outcomes, [true]);
    assert.deepEqual(writes, []);
    assert.equal(appClipboardText(), SECRET);
  }, { denied, onCopyStart: (...args) => { starts.push(args); return copied => outcomes.push(copied); } });
});

test("an intentional clipboard click copies only its field, with accessible confirmation and no secret on the button", () => withPage(async ({ document, writes, click }) => {
  field(document, "unrelated secret");
  const { button } = field(document);
  const initialLabel = button.getAttribute("aria-label");
  assert.ok(initialLabel);
  assert.equal(button.title, initialLabel);
  assertNoSecret(button, SECRET);
  await click(button.querySelector("path"));
  assert.deepEqual(writes, []);
  assert.equal(appClipboardText(), SECRET);
  assertNoSecret(button, SECRET);
  assert.notEqual(button.getAttribute("aria-label"), initialLabel);
  mock.timers.tick(1600);
  assert.equal(button.getAttribute("aria-label"), initialLabel);
}));

test("recovery clipboard controls have distinct accessible names and restore them after copying", () => withPage(async ({ document, click }) => {
  document.body.innerHTML = [
    app.hodlSeedPhraseField("Your seed phrase · 12 words", PHRASE),
    ...["BIP39 passphrase", "BIP39 entropy hex", "Master seed hex", "Master xprv"].map((label) => app.hodlPrivateFieldHtml(label, SECRET)),
  ].join("");
  const buttons = document.querySelectorAll("[data-private-copy]");
  const names = buttons.map((button) => button.getAttribute("aria-label"));
  assert.equal(buttons.length, 5);
  assert.ok(names.every(Boolean));
  assert.equal(new Set(names).size, buttons.length, "each recovery control identifies its own field");
  for (const button of buttons) {
    const name = button.getAttribute("aria-label");
    assert.equal(button.title, name);
    assertNoSecret(button, SECRET);
    assertNoSecret(button, PHRASE);
    await click(button);
    mock.timers.tick(1600);
    assert.equal(button.getAttribute("aria-label"), name);
    assert.equal(button.title, name);
  }
}));

for (const secret of [PHRASE, "  leading and trailing \t\n", " ", "<tag> & literal characters"]) {
  test(`copy preserves the exact displayed text ${JSON.stringify(secret)}`, () => withPage(async ({ document, writes, click }) => {
    const { button } = field(document, secret);
    await click(button);
    assert.deepEqual(writes, []);
    assert.equal(appClipboardText(), secret);
  }));
}

for (const locale of ["es", "pt", "fr", "de"]) {
  for (const [name, render] of [
    ["private passphrase", (secret) => app.hodlPrivateFieldHtml("BIP39 passphrase", secret)],
    ["Journal secret", (secret) => app.hodlPrivateFieldMarkup("BIP39 seed or passphrase", app.hodlJournalPrivateValue(secret))],
    ["BIP85 output", (secret) => app.hodlBip85SecretField("Derived entropy", () => secret, secret.length)],
  ]) {
    test(`${name} remains byte-faithful when copied after switching to ${locale}`, () => withPage(async ({ document, writes, click }) => {
      const secret = "  account  ";
      document.body.innerHTML = render(secret);
      const button = document.querySelector("[data-private-copy]");
      // Use an existing catalog entry to prove the sweep ran; new contextual
      // labels may still be waiting for the post-merge translation workflow.
      const translationProbe = field(document, "unrelated secret").button;
      const originalLabel = translationProbe.getAttribute("aria-label");
      hodlSetLocale(locale, false);
      hodlApplyStaticI18n();
      assert.notEqual(translationProbe.getAttribute("aria-label"), originalLabel, "copy controls still translate");
      await click(button);
      assert.deepEqual(writes, []);
      assert.equal(appClipboardText(), secret, "a catalog key used as private data is never translated");
    }));
  }
}

test("unusable copy click targets copy nothing and never start a copy", async () => {
  let starts = 0;
  await withPage(async ({ document, click }) => {
    const plain = field(document);
    const disabled = field(document);
    disabled.button.disabled = true;
    const hiddenButton = field(document);
    const buttonWrapper = document.createElement("span");
    buttonWrapper.append(hiddenButton.button);
    hiddenButton.container.append(buttonWrapper);
    buttonWrapper.hidden = true;
    const hiddenValue = field(document);
    hiddenValue.value.hidden = true;
    const cases = [
      ["a target without closest", {}],
      ["a disabled button", disabled.button],
      ["a button in a hidden wrapper", hiddenButton.button],
      ["a hidden value", hiddenValue.button],
    ];
    for (const [label, target] of cases) {
      await click(target);
      assert.equal(appClipboardText(), "", label);
      assert.equal(starts, 0, label);
    }
    await click(plain.button);
    assert.equal(appClipboardText(), SECRET, "plain field control");
    assert.equal(starts, 1, "plain field control");
  }, { onCopyStart: () => { starts += 1; } });
});

test("an outer button cannot copy a nested field and an empty value cannot start a copy", async () => {
  let starts = 0;
  await withPage(async ({ document, click }) => {
    const inner = field(document);
    const outer = document.createElement("div");
    outer.setAttribute("data-private-field", "");
    outer.innerHTML = privateCopyButtonHtml(copyIcon);
    const outerButton = outer.querySelector("button");
    outer.append(inner.container);
    document.body.append(outer);
    await click(outerButton);
    assert.equal(appClipboardText(), "", "outer button");
    assert.equal(starts, 0, "outer button");
    await click(inner.button);
    assert.equal(appClipboardText(), SECRET, "inner button control");
    assert.equal(starts, 1, "inner button control");
    appClipboardClear();
    const empty = field(document, "");
    await click(empty.button);
    assert.equal(appClipboardText(), "", "empty value");
    assert.equal(starts, 1, "empty value");
    empty.value.textContent = SECRET;
    await click(empty.button);
    assert.equal(appClipboardText(), SECRET, "nonempty value control");
    assert.equal(starts, 2, "nonempty value control");
  }, { onCopyStart: () => { starts += 1; } });
});

test("the copy button confirms only a value that the clipboard accepted", async () => {
  const outcomes = [];
  await withPage(async ({ document, click }) => {
    const refused = field(document, "\ud800");
    const refusedLabel = refused.button.getAttribute("aria-label");
    await click(refused.button);
    assert.equal(appClipboardText(), "", "lone surrogate");
    assert.equal(outcomes.length, 1, "lone surrogate");
    assert.equal(outcomes[0], false, "lone surrogate");
    assert.equal(refused.button.getAttribute("aria-label"), refusedLabel, "lone surrogate");
    const accepted = field(document);
    const acceptedLabel = accepted.button.getAttribute("aria-label");
    await click(accepted.button);
    assertNoSecret(accepted.button, SECRET);
    assert.equal(outcomes.length, 2, "accepted control");
    assert.equal(outcomes[1], true, "accepted control");
    assert.equal(appClipboardText(), SECRET, "accepted control");
    assert.notEqual(accepted.button.getAttribute("aria-label"), acceptedLabel, "accepted control");
  }, { onCopyStart: () => (copied) => { outcomes.push(copied); } });
});

test("hiding the value or button during a copy prevents confirmation but not the clipboard write", async () => {
  for (const [label, hide] of [
    ["value hidden during copy", "value"],
    ["button wrapper hidden during copy", "button"],
    ["nothing hidden during copy control", "none"],
  ]) {
    let active;
    await withPage(async ({ document, click }) => {
      const current = field(document);
      const wrapper = document.createElement("span");
      wrapper.append(current.button);
      current.container.append(wrapper);
      active = { value: current.value, wrapper };
      const before = current.button.getAttribute("aria-label");
      await click(current.button);
      assert.equal(appClipboardText(), SECRET, label);
      if (hide === "none") assert.notEqual(current.button.getAttribute("aria-label"), before, label);
      else assert.equal(current.button.getAttribute("aria-label"), before, label);
    }, { onCopyStart: () => (copied) => {
      if (!copied) return;
      if (hide === "value") active.value.hidden = true;
      if (hide === "button") active.wrapper.hidden = true;
    } });
  }
});

test("annotated private text marks valid spans and clears old marks for invalid or missing spans", () => {
  const text = "abcde1234";
  const readoutWithMarks = (matchingText = false) => {
    const document = new MiniDocument();
    const readout = document.createElement("div");
    const label = document.createElement("span");
    label.setAttribute("data-report-private-label", "");
    label.textContent = matchingText ? "abcde" : "old";
    const value = document.createElement("span");
    value.setAttribute("data-report-private-value", "");
    value.textContent = matchingText ? "1234" : "stale";
    readout.append(label);
    readout.append(value);
    document.body.append(readout);
    return readout;
  };
  const marked = readoutWithMarks();
  privateData.renderAnnotatedPrivateText(marked, text, [
    { start: 0, end: 5, kind: "label" },
    { start: 5, end: 9, kind: "value" },
  ]);
  const labels = marked.querySelectorAll("[data-report-private-label]");
  const values = marked.querySelectorAll("[data-report-private-value]");
  assert.equal(labels.length, 1, "touching valid spans");
  assert.equal(values.length, 1, "touching valid spans");
  assert.equal(labels[0].textContent, "abcde", "touching valid spans");
  assert.equal(values[0].textContent, "1234", "touching valid spans");
  assert.equal(marked.textContent, text, "touching valid spans");
  const invalidCases = [
    ["an empty span", [{ start: 3, end: 3, kind: "label" }]],
    ["a fractional start", [{ start: 0.5, end: 5, kind: "label" }]],
    ["a NaN start", [{ start: NaN, end: 5, kind: "label" }]],
    ["a fractional end", [{ start: 0, end: 2.5, kind: "label" }]],
    ["a NaN end", [{ start: 0, end: NaN, kind: "label" }]],
    ["overlapping spans", [
      { start: 0, end: 5, kind: "label" },
      { start: 4, end: 9, kind: "value" },
    ]],
    ["an unknown kind after a valid span", [
      { start: 0, end: 5, kind: "label" },
      { start: 5, end: 9, kind: "other" },
    ]],
    ["an unknown kind before a valid span", [
      { start: 0, end: 5, kind: "other" },
      { start: 5, end: 9, kind: "value" },
    ]],
  ];
  for (const [label, spans] of invalidCases) {
    const readout = readoutWithMarks();
    privateData.renderAnnotatedPrivateText(readout, text, spans);
    assert.equal(readout.querySelectorAll("[data-report-private-label]").length, 0, label);
    assert.equal(readout.querySelectorAll("[data-report-private-value]").length, 0, label);
    assert.equal(readout.textContent, text, label);
  }
  const unchanged = readoutWithMarks(true);
  assert.equal(unchanged.textContent, text, "no spans with unchanged text");
  privateData.renderAnnotatedPrivateText(unchanged, text);
  assert.equal(unchanged.querySelectorAll("[data-report-private-label]").length, 0, "no spans with unchanged text");
  assert.equal(unchanged.querySelectorAll("[data-report-private-value]").length, 0, "no spans with unchanged text");
  assert.equal(unchanged.textContent, text, "no spans with unchanged text");
});

test("clicking a private value never writes to the clipboard", () => withPage(async ({ document, writes, click }) => {
  const { value } = field(document);
  await click(value);
  assert.deepEqual(writes, []);
  assert.equal(appClipboardText(), "");
}));

test("a closed details group cannot copy, even when its hidden descendants report layout boxes", () => withPage(async ({ document, writes, click }) => {
  const { container, button } = field(document);
  const details = document.createElement("details"), summary = document.createElement("summary");
  summary.textContent = "Recovery";
  details.append(summary, container);
  document.body.append(details);
  // Chrome reports getClientRects() and visible computed visibility for
  // descendants of a closed details element; the fake page does too.
  await click(button);
  assert.deepEqual(writes, []);
  assert.equal(appClipboardText(), "");
  details.setAttribute("open", "");
  await click(button);
  assert.deepEqual(writes, []);
  assert.equal(appClipboardText(), SECRET);
  details.removeAttribute("open");
  appClipboardClear();
  await click(button);
  assert.deepEqual(writes, []);
  assert.equal(appClipboardText(), "");
}));

test("a closed outer details group hides an open nested group's clipboard", () => withPage(async ({ document, writes, click }) => {
  const { container, button } = field(document);
  const outer = document.createElement("details"), inner = document.createElement("details");
  inner.setAttribute("open", "");
  inner.append(container);
  outer.append(inner);
  document.body.append(outer);
  await click(button);
  assert.deepEqual(writes, []);
  assert.equal(appClipboardText(), "");
}));

test("only the first summary of a closed details group remains a visible copy source", () => withPage(async ({ document, writes, click }) => {
  const first = field(document), second = field(document, "concealed second summary");
  const details = document.createElement("details"), summary = document.createElement("summary"), laterSummary = document.createElement("summary");
  summary.append(first.container);
  laterSummary.append(second.container);
  details.append(summary, laterSummary);
  document.body.append(details);
  await click(first.button);
  await click(second.button);
  assert.deepEqual(writes, []);
  assert.equal(appClipboardText(), SECRET);
}));

for (const [name, alter] of [
  ["disabled control", ({ button }) => { button.disabled = true; }],
  ["empty value", ({ value }) => { value.textContent = ""; }],
  ["missing value", ({ value }) => value.remove()],
  ["concealed value without marker", ({ value }) => { value.removeAttribute("data-private-value"); value.textContent = "************"; }],
  ["hidden value", ({ value }) => { value.hidden = true; }],
  ["hidden ancestor", ({ container }) => { container.hidden = true; }],
  ["aria-hidden value", ({ value }) => value.setAttribute("aria-hidden", "true")],
  ["inert field", ({ container }) => container.setAttribute("inert", "")],
  ["unrendered value", ({ value }) => { value.getClientRects = () => []; }],
  ["visibility-hidden value", ({ value }) => { value.style.visibility = "hidden"; }],
  ["detached control", ({ button }) => button.remove()],
  ["detached field", ({ container }) => container.remove()],
  ["stale control after rerender", ({ container }) => { container.innerHTML = "replacement result"; }],
  ["control moved outside its field", ({ button }, document) => document.body.append(button)],
]) {
  test(`${name} cannot copy private data`, () => withPage(async ({ document, writes, executed, click }) => {
    const parts = field(document);
    alter(parts, document);
    await click(parts.button);
    assert.deepEqual(writes, []);
    assert.deepEqual(executed, []);
    assert.equal(appClipboardText(), "");
  }));
}

test("a private copy never uses the clipboard fallback and leaves no temporary field", () => withPage(async ({ document, executed, click }) => {
  const { button } = field(document, "  passphrase  ");
  await click(button);
  assert.deepEqual(executed, []);
  assert.equal(appClipboardText(), "  passphrase  ");
  assert.equal(document.querySelector("textarea"), null);
}, { fallback: true }));

test("a private copy inside a modal never creates a clipboard fallback field", () => withPage(async ({ document, click }) => {
  const { container, button } = field(document);
  const modal = document.createElement("div");
  modal.setAttribute("role", "dialog");
  document.body.append(modal);
  modal.append(container);
  let fallbacks = 0;
  document.execCommand = () => {
    fallbacks += 1;
    return true;
  };
  await click(button);
  assert.equal(fallbacks, 0);
  assert.equal(document.querySelector("textarea"), null);
  assert.equal(appClipboardText(), SECRET);
}, { fallback: true }));

test("a refused system clipboard does not stop the private copy", () => withPage(async ({ document, writes, executed, click }) => {
  const { button } = field(document);
  const before = button.getAttribute("aria-label");
  await click(button);
  assert.deepEqual(writes, []);
  assert.deepEqual(executed, []);
  assert.equal(appClipboardText(), SECRET);
  assert.notEqual(button.getAttribute("aria-label"), before, "the copy is confirmed");
}, { denied: true }));

test("specialized controls retain their own handler and teardown removes delegation", () => withPage(async ({ document, writes, click, teardown }) => {
  const { button } = field(document, SECRET, { id: "child-copy", attribute: "data-bip85-copy" });
  assert.equal(button.id, "child-copy");
  assert.ok(button.hasAttribute("data-bip85-copy"));
  await click(button);
  assert.equal(appClipboardText(), "", "the shared handler leaves specialized controls to their own handler");
  teardown();
  await click(field(document).button);
  assert.deepEqual(writes, []);
  assert.equal(appClipboardText(), "");
}));

test("Lightning reveals each secret beside a copy control and removes the controls when concealed", () => withPage(async ({ document, writes, click, change }) => {
  document.body.innerHTML = '<select id="ln-format"><option value="aezeed">aezeed</option></select><div id="ln-network-field"><p id="ln-network-note"></p></div><textarea id="ln-seed"></textarea><input id="ln-pass"><button id="ln-go"></button><button id="ln-wipe"></button><p id="ln-error"></p><p id="ln-session"></p><div id="ln-out"></div>';
  document.getElementById("ln-seed").value = "ability result leisure oven shiver wedding toe broccoli exclude mosquito kind van action waste merit bundle robust source able advice core humor kitchen siren";
  hodlInitLn({ copyIcon });
  document.getElementById("ln-go").click();
  const publicKey = document.getElementById("ln-node-pubkey");
  assert.ok(publicKey.hasAttribute("data-public-value"));
  assert.ok(publicKey.hasAttribute("data-copy-field"));
  assert.ok(publicKey.closest("[data-copy-group]").querySelector("[data-public-copy]"));
  assert.ok(document.querySelectorAll("[data-copy-field]").some((value) => value.textContent === "m/1017'/0'/6'/0/0"));
  assert.equal(document.querySelectorAll("[data-private-value]").length, 0);
  document.getElementById("ln-reveal").checked = true;
  change(document.getElementById("ln-reveal"));
  const controls = document.querySelectorAll("[data-private-copy]");
  assert.equal(controls.length, 3, "entropy, salt, and root private key each supply a copy control");
  for (const button of controls) {
    assert.ok(button.closest("[data-private-field]").querySelector("[data-private-value]"));
    assert.ok(button.getAttribute("aria-label"));
  }
  await click(document.getElementById("ln-entropy").closest("[data-private-field]").querySelector("[data-private-copy]"));
  assert.deepEqual(writes, []);
  assert.equal(appClipboardText(), SECRET);
  document.getElementById("ln-reveal").checked = false;
  change(document.getElementById("ln-reveal"));
  assert.equal(document.querySelectorAll("[data-private-value]").length, 0);
  appClipboardClear();
  for (const button of controls) await click(button);
  assert.deepEqual(writes, []);
  assert.equal(appClipboardText(), "");
}));

// An annotated readout uses safe text nodes. Its whole visible report remains
// the copy source, even when individual private fields have inline styling.
test("annotated private reports preserve literal text and exact shared copying", () => withPage(async ({ document, writes, click }) => {
  const text = "Public <img src=x>\nPrivate label\n  000102030405060708090a0b0c0d0e0f\nPublic tail";
  const labelStart = text.indexOf("Private label"), valueStart = text.indexOf(SECRET);
  const spans = [{ start: labelStart, end: labelStart + "Private label".length, kind: "label" }, { start: valueStart, end: valueStart + SECRET.length, kind: "value" }];
  const { value, button } = field(document);
  privateData.renderAnnotatedPrivateText(value, text, spans);
  assert.equal(value.textContent, text);
  assert.equal(value.querySelector("img"), null);
  assert.equal(value.querySelector("[data-report-private-label]").textContent, "Private label");
  assert.equal(value.querySelector("[data-report-private-value]").textContent, SECRET);
  await click(button);
  assert.deepEqual(writes, []);
  assert.equal(appClipboardText(), text);
  // Without supplied ranges, field names and HTML-looking text are ordinary
  // text, even when this readout previously held an annotated report.
  privateData.renderAnnotatedPrivateText(value, text);
  assert.equal(value.textContent, text);
  assert.equal(value.querySelector("[data-report-private-value]"), null);
  privateData.renderAnnotatedPrivateText(value, "Public view");
  assert.equal(value.textContent, "Public view");
  assert.equal(value.querySelector("[data-report-private-label]"), null);
  assert.ok(!value.textContent.includes(SECRET));
}));

test("invalid private annotations cannot hide, reorder or turn report text into HTML", () => {
  const document = new MiniDocument(), output = document.createElement("pre");
  const text = "<img src=x> Public and private text";
  for (const spans of [
    [{ start: -1, end: 2, kind: "value" }],
    [{ start: 0, end: text.length + 1, kind: "value" }],
    [{ start: 0, end: 10, kind: "value" }, { start: 9, end: 12, kind: "label" }],
    [{ start: 0, end: 3, kind: "unknown" }],
  ]) {
    privateData.renderAnnotatedPrivateText(output, text, spans);
    assert.equal(output.textContent, text);
    assert.equal(output.querySelector("img"), null);
    assert.equal(output.querySelector("[data-report-private-value]"), null);
  }
});

test("Session refresh independently annotates revealed current and saved reports and clears them on conceal", () => withPage(async ({ document, writes, click }) => {
  document.body.innerHTML = `
    <input id="journal-state-private" type="checkbox">
    <span id="journal-state-label"></span>
    <div id="journal-state-field" data-private-field data-copy-group><span id="journal-state-copy"></span><pre id="journal-state-text"></pre></div>
    <details id="journal-state-history"><input id="journal-saved-state-private" type="checkbox"><span id="journal-saved-state-label"></span>
    <div id="journal-saved-state-field" data-private-field data-copy-group><span id="journal-saved-state-copy"></span><pre id="journal-saved-state-text"></pre></div></details>`;
  document.getElementById("journal-state-history").setAttribute("open", "");
  const history = `ENTROPYLAB SESSION STATE\nPrivate material: INCLUDED\n\nKEYS\n- Saved key\nENTROPYLAB — RECOVERY SHEET\n\nPRIVATE RECOVERY MATERIAL\nHex private key:  ${SECRET}\nPUBLIC KEYS AND ADDRESSES\n<img src=x>`, live = `Public information\nPrivate label\n${SECRET}`;
  const journal = { stateText: "", backup: { snapshot: { text: history, includePrivate: false } } };
  const api = await loadAppFunctions(["hodlJournalRefreshSessionState"], { stubs: {
    document, hodlJournal: journal,
    hodlJournalSessionSnapshot(revealed, spans) {
      if (!revealed) return "Public information";
      const label = live.indexOf("Private label"), value = live.indexOf(SECRET);
      spans.push({ start: label, end: label + "Private label".length, kind: "label" }, { start: value, end: value + SECRET.length, kind: "value" });
      return live;
    },
  } });
  const currentBox = document.getElementById("journal-state-private"), savedBox = document.getElementById("journal-saved-state-private");
  const current = document.getElementById("journal-state-text"), saved = document.getElementById("journal-saved-state-text");
  currentBox.checked = true;
  api.hodlJournalRefreshSessionState();
  assert.equal(current.textContent, live);
  assert.equal(journal.stateText, live);
  assert.equal(current.querySelector("[data-report-private-value]").textContent, SECRET);
  assert.ok(!saved.textContent.includes(SECRET));
  await click(document.getElementById("journal-state-copy").querySelector("button"));
  assert.deepEqual(writes, []);
  assert.equal(appClipboardText(), live);
  savedBox.checked = true;
  api.hodlJournalRefreshSessionState();
  assert.equal(saved.textContent, history);
  assert.equal(saved.querySelector("img"), null);
  assert.ok(saved.querySelector("[data-report-private-label]"));
  assert.equal(saved.querySelector("[data-report-private-value]")?.textContent, SECRET);
  await click(document.getElementById("journal-saved-state-copy").querySelector("button"));
  assert.deepEqual(writes, []);
  assert.equal(appClipboardText(), history);
  currentBox.checked = false;
  api.hodlJournalRefreshSessionState();
  assert.equal(current.textContent, "Public information");
  assert.equal(current.querySelector("[data-report-private-value]"), null);
  assert.equal(current.hasAttribute("data-private-value"), false);
  assert.equal(saved.textContent, history);
  savedBox.checked = false;
  api.hodlJournalRefreshSessionState();
  assert.ok(!saved.textContent.includes(SECRET));
  assert.equal(saved.querySelector("[data-report-private-label], [data-report-private-value]"), null);
  assert.equal(journal.backup.snapshot.text, history);
}));
