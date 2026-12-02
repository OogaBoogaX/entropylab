// Unit and DOM-contract tests for the optional kiosk keyboard (?osk=1).
// Run with `npm test` or `node --test test/general-osk.test.mjs`.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { isOskEnabled, isEligibleField, layoutForField, initGeneralOsk } from "../src/js/general-osk.js";
import { PassphraseVault, bindVaultField, VAULT_MASK } from "../src/js/passphrase-vault.js";

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const read = (path) => readFileSync(join(root, path), "utf8");

function createFakeDom() {
  const docListeners = new Map();
  const winListeners = new Map();
  const byId = new Map();

  class FakeElement {
    constructor(tagName, attrs = {}) {
      this.tagName = tagName.toUpperCase();
      this.attributes = new Map();
      this.dataset = {};
      this.style = {
        _props: new Map(),
        setProperty(name, value) { this._props.set(name, value); },
        getPropertyValue(name) { return this._props.get(name) || ""; },
      };
      this.children = [];
      this.parentElement = null;
      this.hidden = false;
      this.inert = false;
      this.disabled = false;
      this.readOnly = false;
      this.maxLength = -1;
      this.inputMode = "";
      this.step = "";
      this.min = "";
      this._value = "";
      this.type = this.tagName === "INPUT" ? "text" : "";
      this.textContent = "";
      this.control = null;
      this._selectionStart = 0;
      this._selectionEnd = 0;
      this._listeners = new Map();
      this.ownerDocument = doc;
      this._classes = new Set();
      this.classList = {
        add: (...names) => names.forEach((n) => this._classes.add(n)),
        remove: (...names) => names.forEach((n) => this._classes.delete(n)),
        contains: (name) => this._classes.has(name),
        toggle: (name, force) => {
          const next = force === undefined ? !this._classes.has(name) : Boolean(force);
          if (next) this._classes.add(name); else this._classes.delete(name);
          return next;
        },
      };
      for (const [k, v] of Object.entries(attrs)) {
        if (k === "id") this.id = v;
        else if (k === "className") this.className = v;
        else if (k === "type") this.type = v;
        else if (k === "value") this.value = v;
        else if (k === "disabled") this.disabled = v;
        else if (k === "readOnly") { this.readOnly = v; if (v) this.setAttribute("readonly", ""); }
        else if (k === "hidden") this.hidden = v;
        else if (k === "inert") this.inert = v;
        else if (k === "inputMode") this.inputMode = v;
        else if (k === "step") this.step = String(v);
        else if (k === "min") { this.min = String(v); this.setAttribute("min", String(v)); }
        else if (k === "textContent") this.textContent = v;
        else if (k === "dataset") Object.assign(this.dataset, v);
        else this.setAttribute(k, v);
      }
    }
    get id() { return this.attributes.get("id") || ""; }
    set id(v) {
      const old = this.attributes.get("id");
      if (old && byId.get(old) === this) byId.delete(old);
      this.attributes.set("id", v);
      if (v) byId.set(v, this);
    }
    get className() { return [...this._classes].join(" "); }
    set className(v) {
      this._classes = new Set(String(v || "").split(/\s+/).filter(Boolean));
    }
    get value() { return this._value; }
    set value(v) {
      const next = String(v ?? "");
      if (this.type === "number" && next !== "" && !/^-?(?:\d+(?:\.\d+)?|\.\d+)(?:[eE][+-]?\d+)?$/.test(next)) {
        this._value = "";
      } else {
        this._value = next;
      }
      if (this.selectionStart !== null) {
        this._selectionStart = this._value.length;
        this._selectionEnd = this._value.length;
      }
    }
    get selectionStart() {
      if (this.type === "number" || this.type === "email") return null;
      return this._selectionStart;
    }
    get selectionEnd() {
      if (this.type === "number" || this.type === "email") return null;
      return this._selectionEnd;
    }
    setSelectionRange(start, end) {
      if (this.type === "number" || this.type === "email") {
        throw new Error("InvalidStateError: selection API unavailable");
      }
      this._selectionStart = start;
      this._selectionEnd = end;
    }
    get isConnected() {
      let cur = this;
      while (cur) {
        if (cur === doc.body) return true;
        cur = cur.parentElement;
      }
      return false;
    }
    setAttribute(name, value) {
      this.attributes.set(name, String(value));
      if (name === "id") {
        if (value) byId.set(String(value), this);
      } else if (name === "hidden") {
        this.hidden = true;
      } else if (name === "inert") {
        this.inert = true;
      } else if (name === "readonly") {
        this.readOnly = true;
      }
    }
    getAttribute(name) { return this.attributes.has(name) ? this.attributes.get(name) : null; }
    hasAttribute(name) {
      if (name === "hidden") return this.hidden;
      if (name === "inert") return this.inert;
      if (name === "readonly") return this.readOnly;
      return this.attributes.has(name);
    }
    append(...nodes) {
      for (const node of nodes) {
        if (node.parentElement) node.remove();
        node.parentElement = this;
        this.children.push(node);
      }
    }
    replaceChildren(...nodes) {
      for (const child of this.children) child.parentElement = null;
      this.children = [];
      this.append(...nodes);
    }
    remove() {
      if (!this.parentElement) return;
      const idx = this.parentElement.children.indexOf(this);
      if (idx >= 0) this.parentElement.children.splice(idx, 1);
      this.parentElement = null;
    }
    contains(target) {
      let cur = target;
      while (cur) {
        if (cur === this) return true;
        cur = cur.parentElement;
      }
      return false;
    }
    matches(selector) {
      return selector.split(",").map((s) => s.trim()).some((part) => this._matchesSingle(part));
    }
    _matchesSingle(part) {
      if (part === "textarea") return this.tagName === "TEXTAREA";
      if (part === "input") return this.tagName === "INPUT";
      if (part === "button") return this.tagName === "BUTTON";
      if (part === "label") return this.tagName === "LABEL";
      if (part === "a") return this.tagName === "A";
      if (part === "select") return this.tagName === "SELECT";
      if (part === ":disabled") return this.disabled;
      if (part === "[readonly]") return this.readOnly;
      if (part === "[hidden]") return this.hidden;
      if (part === "[inert]") return this.inert;
      if (part.startsWith("#")) return this.id === part.slice(1);
      if (part.startsWith(".")) return this._classes.has(part.slice(1));
      if (part.startsWith("[") && part.endsWith("]")) {
        const inner = part.slice(1, -1);
        const eq = inner.indexOf("=");
        if (eq < 0) return this.hasAttribute(inner) || (inner === "data-general-key" && "generalKey" in this.dataset);
        const attr = inner.slice(0, eq);
        const expected = inner.slice(eq + 1).replace(/^"|"$/g, "");
        if (attr === "data-path-index") return this.dataset.pathIndex === expected;
        return this.getAttribute(attr) === expected;
      }
      if (part === '.derivation-harden input[type="checkbox"]') {
        return this.tagName === "INPUT" && this.type === "checkbox" && Boolean(this.closest(".derivation-harden"));
      }
      return false;
    }
    closest(selector) {
      let cur = this;
      while (cur) {
        if (cur.matches(selector)) return cur;
        cur = cur.parentElement;
      }
      return null;
    }
    querySelector(selector) {
      for (const child of this.children) {
        if (child.matches(selector)) return child;
        const found = child.querySelector(selector);
        if (found) return found;
      }
      return null;
    }
    querySelectorAll(selector) {
      const results = [];
      const walk = (node) => {
        for (const child of node.children) {
          if (child.matches(selector)) results.push(child);
          walk(child);
        }
      };
      walk(this);
      return results;
    }
    getBoundingClientRect() { return { top: 100, bottom: 140, left: 0, right: 200, width: 200, height: 40 }; }
    focus() { doc.activeElement = this; }
    addEventListener(type, fn) {
      if (!this._listeners.has(type)) this._listeners.set(type, new Set());
      this._listeners.get(type).add(fn);
    }
    dispatchEvent(event) {
      if (!event.target) Object.defineProperty(event, "target", { value: this, configurable: true });
      if (event.bubbles) {
        const cap = docListeners.get(`${event.type}:capture`);
        if (cap) for (const fn of cap) fn(event);
      }
      const own = this._listeners.get(event.type);
      if (own) for (const fn of own) fn(event);
      let stopped = false;
      const origStop = event.stopPropagation?.bind(event);
      event.stopPropagation = () => { stopped = true; origStop?.(); };
      if (event.bubbles) {
        let cur = this.parentElement;
        while (cur && !stopped) {
          const list = cur._listeners.get(event.type);
          if (list) for (const fn of list) fn(event);
          cur = cur.parentElement;
        }
        if (!stopped) {
          const list = docListeners.get(event.type);
          if (list) for (const fn of list) fn(event);
        }
      }
      return !event.defaultPrevented;
    }
  }

  class FakeEvent {
    constructor(type, init = {}) {
      this.type = type;
      this.bubbles = Boolean(init.bubbles);
      this.cancelable = Boolean(init.cancelable);
      this.inputType = init.inputType;
      this.data = init.data;
      this.key = init.key;
      this.relatedTarget = init.relatedTarget ?? null;
      this.defaultPrevented = false;
    }
    preventDefault() { if (this.cancelable) this.defaultPrevented = true; }
    stopPropagation() {}
  }

  const doc = {
    body: null,
    activeElement: null,
    createElement: (tag, attrs) => new FakeElement(tag, attrs),
    getElementById: (id) => byId.get(id) || null,
    addEventListener(type, fn, capture = false) {
      const key = capture ? `${type}:capture` : type;
      if (!docListeners.has(key)) docListeners.set(key, new Set());
      docListeners.get(key).add(fn);
    },
    removeEventListener(type, fn, capture = false) {
      const key = capture ? `${type}:capture` : type;
      docListeners.get(key)?.delete(fn);
    },
    dispatch(type, target, init = {}) {
      const event = new FakeEvent(type, { bubbles: true, ...init });
      if (target) return target.dispatchEvent(event);
      for (const fn of docListeners.get(type) || []) fn(event);
      return !event.defaultPrevented;
    },
    listenerCount() {
      let total = 0;
      for (const set of docListeners.values()) total += set.size;
      return total;
    },
  };
  doc.body = new FakeElement("body");

  const win = {
    Event: FakeEvent,
    InputEvent: FakeEvent,
    addEventListener(type, fn) {
      if (!winListeners.has(type)) winListeners.set(type, new Set());
      winListeners.get(type).add(fn);
    },
    removeEventListener(type, fn) { winListeners.get(type)?.delete(fn); },
    requestAnimationFrame(fn) { fn(); },
    scrollBy() {},
  };

  return { doc, win, FakeElement };
}

test("isOskEnabled requires explicit ?osk=1", () => {
  assert.equal(isOskEnabled(""), false);
  assert.equal(isOskEnabled("?osk=0"), false);
  assert.equal(isOskEnabled("?osk=true"), false);
  assert.equal(isOskEnabled("?foo=1"), false);
  assert.equal(isOskEnabled("?osk=1"), true);
  assert.equal(isOskEnabled("?mode=kiosk&osk=1"), true);
});

test("ordinary loads install no DOM nodes or listeners", () => {
  const { doc, win } = createFakeDom();
  const handle = initGeneralOsk({ search: "", document: doc, window: win });
  assert.equal(handle, null);
  assert.equal(doc.listenerCount(), 0);
  assert.equal(doc.body.children.length, 0);
});

test("app.js gates initGeneralOsk behind __ENTROPYLAB_PREVIEW__", () => {
  const app = read("src/js/app.js");
  assert.match(
    app,
    /if\s*\(\s*typeof __ENTROPYLAB_PREVIEW__ !== "undefined" && __ENTROPYLAB_PREVIEW__\s*\)\s*initGeneralOsk\(\);/,
    "initGeneralOsk must only be wired in preview builds",
  );
});

test("exclusions cover all current Key Station, vault, and slider fields", () => {
  const { doc } = createFakeDom();
  const shell = read("src/shell.html");
  const app = read("src/js/app.js");

  // Confirm the upstream Key Station and slider IDs exist in the current tree.
  for (const id of ["dice", "pass", "msig-m-number", "msig-n-number"]) {
    assert.ok(shell.includes(`id="${id}"`), `expected src/shell.html to contain id="${id}"`);
  }
  for (const id of ["seed", "seed-numbers", "key", "secure-key"]) {
    assert.ok(app.includes(`id="${id}"`), `expected src/js/app.js to contain id="${id}"`);
  }

  for (const id of [
    "dice", "pass", "seed", "seed-numbers", "cards", "direct-cards",
    "bin", "base4", "base8", "hex", "base32", "base64", "key", "secure-key",
    "msig-m-number", "msig-n-number",
  ]) {
    const el = doc.createElement("input", { id, type: "text" });
    doc.body.append(el);
    assert.equal(isEligibleField(el), false, `id="${id}" must be excluded`);
  }

  // Structural exclusions catch future fields inside .dice-input-shell or marked opt-out.
  const shellWrap = doc.createElement("div", { className: "dice-input-shell" });
  const futureSecret = doc.createElement("textarea", { id: "future-secret" });
  shellWrap.append(futureSecret);
  doc.body.append(shellWrap);
  assert.equal(isEligibleField(futureSecret), false);

  const secureAttr = doc.createElement("input", { id: "other-secure" });
  secureAttr.setAttribute("data-secure-key", "");
  doc.body.append(secureAttr);
  assert.equal(isEligibleField(secureAttr), false);

  const optOut = doc.createElement("input", { id: "custom-opt-out" });
  optOut.setAttribute("data-osk-exclude", "");
  doc.body.append(optOut);
  assert.equal(isEligibleField(optOut), false);

  // Disabled, readonly, hidden, inert, and non-text inputs are excluded.
  assert.equal(isEligibleField(doc.createElement("input", { type: "checkbox" })), false);
  assert.equal(isEligibleField(doc.createElement("input", { type: "range" })), false);
  assert.equal(isEligibleField(doc.createElement("input", { type: "text", disabled: true })), false);
  assert.equal(isEligibleField(doc.createElement("input", { type: "text", readOnly: true })), false);
  assert.equal(isEligibleField(doc.createElement("input", { type: "text", hidden: true })), false);
  assert.equal(isEligibleField(doc.createElement("input", { type: "text", inert: true })), false);

  // Ordinary editable fields are eligible.
  const deriv = doc.createElement("input", { id: "derivation-path", type: "text" });
  doc.body.append(deriv);
  assert.equal(isEligibleField(deriv), true);
});

test("layoutForField handles paths, harden checkboxes, vanity Bech32 vs Base58, and numeric types", () => {
  const { doc } = createFakeDom();

  const deriv = doc.createElement("input", { id: "derivation-path" });
  assert.deepEqual(layoutForField(deriv), ["1234567890", "m/'"]);

  const hardenField = doc.createElement("div", { className: "field" });
  const hardenWrap = doc.createElement("label", { className: "derivation-harden" });
  hardenWrap.append(doc.createElement("input", { type: "checkbox" }));
  const purpose = doc.createElement("input", { id: "purpose", inputMode: "numeric" });
  hardenField.append(hardenWrap, purpose);
  assert.deepEqual(layoutForField(purpose), ["1234567890"]);

  const fixed = doc.createElement("span", { id: "vanity-prefix-fixed", textContent: "bc1q" });
  const vanity = doc.createElement("input", { id: "vanity-prefix" });
  doc.body.append(fixed, vanity);
  const bech32Layout = ["234567890", "qwertyup", "asdfghjkl", "zxcvnm"];
  assert.deepEqual(layoutForField(vanity), bech32Layout);
  assert.equal([...bech32Layout.join("")].sort().join(""), [..."qpzry9x8gf2tvdw0s3jn54khce6mua7l"].sort().join(""));

  fixed.textContent = "1";
  assert.equal(layoutForField(vanity), null, "Base58 vanity prefixes need the full keyboard for uppercase");

  fixed.textContent = "3";
  assert.equal(layoutForField(vanity), null);

  fixed.textContent = "tb1p";
  assert.deepEqual(layoutForField(vanity), bech32Layout);

  fixed.textContent = "sp1qq";
  assert.deepEqual(layoutForField(vanity), bech32Layout);

  fixed.textContent = "tsp1qq";
  assert.deepEqual(layoutForField(vanity), bech32Layout);

  const nonNeg = doc.createElement("input", { type: "number", min: "0", step: "1" });
  assert.deepEqual(layoutForField(nonNeg), ["1234567890"]);

  const signedDec = doc.createElement("input", { type: "number", step: "any" });
  assert.deepEqual(layoutForField(signedDec), ["1234567890", ".-"]);

  const tel = doc.createElement("input", { type: "tel" });
  assert.deepEqual(layoutForField(tel), ["1234567890", "+*#"]);

  const plain = doc.createElement("textarea", { id: "notes" });
  assert.equal(layoutForField(plain), null);
});

test("panel avoids data-on-screen-keyboard collision, hides on conceal, and survives modal removal", () => {
  const { doc, win } = createFakeDom();
  const handle = initGeneralOsk({ search: "?osk=1", document: doc, window: win });

  const modal = doc.createElement("div", { className: "modal-overlay", id: "beta-disclaimer" });
  const accept = doc.createElement("button", { id: "beta-disclaimer-accept" });
  const proof = doc.createElement("input", { id: "beta-disclaimer-proof", inputMode: "numeric" });
  modal.append(accept, proof);
  doc.body.append(modal);

  // Clicking Step 1's "I Understand" focuses the proof box programmatically;
  // keep the keyboard hidden until the user taps the proof box so the prompt text stays readable.
  accept.addEventListener("click", () => {
    proof.focus();
    doc.dispatch("focusin", proof);
  });
  doc.dispatch("click", accept);
  assert.equal(doc.getElementById("general-osk"), null, "startup warning step 2 must not auto-open keyboard before tapping the box");

  // Tapping the already-focused proof box opens the numeric keypad inside the modal.
  doc.dispatch("click", proof);
  const panel = doc.getElementById("general-osk");
  assert.ok(panel, "panel should be created when tapping the proof box");
  assert.equal(panel.hasAttribute("data-on-screen-keyboard"), false, "must not collide with upstream keyboard toggle selector");
  assert.equal(panel.hasAttribute("data-general-osk"), true);
  assert.equal(panel.parentElement, modal, "panel must mount inside the open modal overlay so modal.js does not make it inert");
  assert.equal(panel.hidden, false);

  // Hiding returns panel to document.body before modal removes itself.
  doc.dispatch("hodl:conceal");
  assert.equal(panel.hidden, true);
  assert.equal(panel.parentElement, doc.body);

  modal.remove();
  const plain = doc.createElement("input", { id: "plain-after-modal" });
  doc.body.append(plain);
  doc.dispatch("focusin", plain);
  assert.equal(panel.hidden, false);
  assert.equal(panel.isConnected, true);

  handle.destroy();
  assert.equal(doc.listenerCount(), 0);
});

test("label clicks keep keyboard open, incomplete numeric drafts do not emit bogus empty input, and number replacements do not throw", () => {
  const { doc, win } = createFakeDom();
  const handle = initGeneralOsk({ search: "?osk=1", document: doc, window: win });

  const plain = doc.createElement("input", { id: "plain" });
  const label = doc.createElement("label");
  label.control = plain;
  const labelText = doc.createElement("span");
  const innerButton = doc.createElement("button");
  label.append(labelText, innerButton);
  doc.body.append(label, plain);

  doc.dispatch("focusin", plain);
  const panel = doc.getElementById("general-osk");
  assert.equal(panel.hidden, false);

  // Clicking the label keeps the keyboard open; clicking a button inside the label hides it.
  doc.dispatch("click", labelText);
  assert.equal(panel.hidden, false);
  doc.dispatch("click", innerButton);
  assert.equal(panel.hidden, true);

  // Clicking a button whose handler focuses an eligible input keeps the keyboard open.
  const openBtn = doc.createElement("button", { id: "open-modal-btn" });
  const modalInput = doc.createElement("input", { id: "modal-input" });
  doc.body.append(openBtn, modalInput);
  openBtn.addEventListener("click", () => {
    modalInput.focus();
    doc.dispatch("focusin", modalInput);
  });
  doc.dispatch("click", openBtn);
  assert.equal(panel.hidden, false, "click handler focusing an eligible input must not immediately hide the keyboard");

  // Incomplete numeric drafts ("-", "-1.") hold draft state without firing empty input events;
  // external input clears a stale draft.
  const dec = doc.createElement("input", { id: "dec", type: "number", step: "any" });
  doc.body.append(dec);
  let inputEvents = [];
  dec.addEventListener("input", () => inputEvents.push(dec.value));
  doc.dispatch("focusin", dec);
  const press = (k) => {
    const btn = panel.querySelectorAll("[data-general-key]").find((b) => b.dataset.generalKey === k);
    assert.ok(btn, `missing key ${k}`);
    doc.dispatch("click", btn);
  };
  press("-");
  assert.deepEqual(inputEvents, [], "incomplete '-' must not fire bogus empty-value input event");
  press("1");
  press(".");
  assert.deepEqual(inputEvents, ["-1"], "incomplete '-1.' must not fire bogus empty-value input event");
  press("5");
  assert.equal(dec.value, "-1.5");
  assert.deepEqual(inputEvents, ["-1", "-1.5"]);

  // External clear resets stale incomplete draft.
  press("backspace"); // "-1."
  press("backspace"); // "-1"
  press("backspace"); // "-" (draft raw="-", field.value="")
  dec.value = "";
  doc.dispatch("input", dec);
  press("7");
  assert.equal(dec.value, "7", "stale '-' draft must not be prepended after external clear");

  // Programmatic value updates without an input event (presets/resets) must not build on stale drafts.
  dec.value = "10";
  press("3");
  assert.equal(dec.value, "103", "programmatic preset rewrite must not use a stale numeric draft");
  dec.value = "";
  press("-"); // incomplete draft raw="-", field.value=""
  dec.value = "10";
  press("4");
  assert.equal(dec.value, "104", "programmatic preset rewrite over incomplete draft must not prepend '-'");

  // Clicking an external reset button that clears without firing input and refocuses the field clears the draft.
  dec.value = "";
  press("-");
  const resetBtn = doc.createElement("button", { id: "dec-reset" });
  doc.body.append(resetBtn);
  resetBtn.addEventListener("click", () => {
    dec.value = "";
    dec.focus();
    doc.dispatch("focusin", dec);
  });
  doc.dispatch("click", resetBtn);
  press("8");
  assert.equal(dec.value, "8", "external reset button refocusing field must clear incomplete draft");

  // Form reset and external change events clear an incomplete draft even without an input event.
  const form = doc.createElement("form");
  const formNum = doc.createElement("input", { id: "form-num", type: "number", step: "any" });
  form.append(formNum);
  doc.body.append(form);
  doc.dispatch("focusin", formNum);
  press("-");
  formNum.value = "";
  doc.dispatch("reset", form);
  press("9");
  assert.equal(formNum.value, "9", "form reset must clear incomplete numeric draft");
  formNum.value = "";
  press("-");
  formNum.value = "";
  doc.dispatch("change", formNum);
  press("6");
  assert.equal(formNum.value, "6", "external change must clear incomplete numeric draft");

  // Replacing a multisig component with a type="number" input must not throw on setSelectionRange.
  const container = doc.createElement("div", { className: "msig-path-components" });
  const comp = doc.createElement("input", { type: "number", className: "msig-path-component-input", dataset: { pathIndex: "0" } });
  container.append(comp);
  doc.body.append(container);
  container.addEventListener("input", (e) => {
    const clone = doc.createElement("input", { type: "number", className: "msig-path-component-input", dataset: { pathIndex: "0" }, value: e.target.value });
    container.replaceChildren(clone);
  });
  doc.dispatch("focusin", comp);
  press("4");
  press("2");
  assert.equal(container.children[0].value, "42");

  // Station passphrase fields backed by PassphraseVault intercept beforeinput,
  // so typing through general-osk keeps field.value masked as bullets.
  const spPass = doc.createElement("input", { id: "sp-pass" });
  doc.body.append(spPass);
  const vault = new PassphraseVault();
  bindVaultField(spPass, vault);
  doc.dispatch("focusin", spPass);
  press("a");
  press("b");
  press("backspace");
  press("c");
  assert.equal(spPass.value, VAULT_MASK.repeat(2));
  assert.equal(vault.text(), "ac");

  // Moving focus to a non-eligible control (e.g. Tab to a button) or leaving the
  // document hides the keyboard and drops the old active field.
  const tabField = doc.createElement("input", { id: "tab-field" });
  const tabBtn = doc.createElement("button", { id: "tab-btn" });
  doc.body.append(tabField, tabBtn);
  doc.dispatch("focusin", tabField);
  assert.equal(panel.hidden, false);
  doc.dispatch("focusout", tabField, { relatedTarget: tabBtn });
  assert.equal(panel.hidden, true, "Tab to a non-eligible control must hide the keyboard");
  doc.dispatch("focusin", tabField);
  assert.equal(panel.hidden, false);
  doc.dispatch("focusout", tabField, { relatedTarget: null });
  assert.equal(panel.hidden, true, "blurring out of the document must hide the keyboard");

  // Number fields holding exponent notation (e.g. 1e3) can be edited and erased.
  const expNum = doc.createElement("input", { id: "exp-num", type: "number", step: "any", value: "1e3" });
  doc.body.append(expNum);
  doc.dispatch("focusin", expNum);
  press("4");
  assert.equal(expNum.value, "1e34");
  press("backspace"); // "1e3"
  assert.equal(expNum.value, "1e3");
  press("backspace"); // "1e" (incomplete draft)
  assert.equal(expNum.value, "");
  press("backspace"); // "1"
  assert.equal(expNum.value, "1");
  press("backspace"); // ""
  assert.equal(expNum.value, "");

  // Synchronous selection/value updates inside a beforeinput listener (such as
  // Journal's empty-timestamp delete) are honored when applying the edit.
  const stampField = doc.createElement("textarea", { id: "stamp-field", value: "[2026-12-01]  " });
  doc.body.append(stampField);
  stampField.addEventListener("beforeinput", (event) => {
    if (event.inputType === "deleteContentBackward") {
      stampField.setSelectionRange(0, stampField.value.length);
    }
  });
  doc.dispatch("focusin", stampField);
  press("backspace");
  assert.equal(stampField.value, "", "beforeinput selection expansion must be applied");

  handle.destroy();
});
