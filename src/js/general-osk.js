// Optional kiosk on-screen keyboard.
//
// Activates only in preview builds when the launch URL carries `?osk=1` (works with file://).
// Ordinary loads return immediately and install no DOM nodes or listeners.
//
// Excludes inputs that already own an EntropyLab keyboard, keypad, vault, or
// slider control. For editable inputs in other tools (including secret fields
// that have no dedicated keyboard), this module provides plain DOM entry and
// does not change browser memory-residue properties.

import { t } from "./i18n.js";

const EXCLUDED_IDS = new Set([
  "dice",
  "pass",
  "seed",
  "seed-numbers",
  "cards",
  "direct-cards",
  "bin",
  "base4",
  "base8",
  "hex",
  "base32",
  "base64",
  "key",
  "secure-key",
  "msig-m-number",
  "msig-n-number",
]);

const DIGITS = "1234567890";
const PATHS = [DIGITS, "m/'"];
const HEX = [DIGITS, "abcdef"];
const LETTERS = ["qwertyuiop", "asdfghjkl", "zxcvbnm"];
const BECH32 = ["234567890", "qwertyup", "asdfghjkl", "zxcvnm"];
const SYMBOLS = [DIGITS, "!@#$%^&*()", "-_=+[]{}", "\\|;:'\",.<>/?`~"];

const RESTRICTED = {
  "derivation-path": PATHS,
  ".msig-full-path": PATHS,
  ".msig-master-fingerprint": HEX,
  ".msig-path-component-input": [DIGITS],
  "sp-verify-outputs": [...HEX, " \n"],
};

export function isOskEnabled(search = typeof location !== "undefined" ? location.search : "") {
  return new URLSearchParams(search).get("osk") === "1";
}

export function isEligibleField(field) {
  if (!field || typeof field.matches !== "function") return false;
  if (!field.matches("textarea, input")) return false;
  if (field.tagName !== "TEXTAREA" && !/^(text|number|search|email|url|tel|password)$/.test(field.type)) return false;
  if (field.matches(":disabled, [readonly]")) return false;
  if (EXCLUDED_IDS.has(field.id)) return false;
  if (field.hasAttribute("data-secure-key") || field.hasAttribute("data-osk-exclude")) return false;
  if (field.closest("[hidden], [inert], [data-on-screen-keyboard], [data-general-osk], .dice-input-shell")) return false;
  return true;
}

export function layoutForField(field) {
  // A paired Harden checkbox supplies the apostrophe; show only the index.
  if (field.closest(".field")?.querySelector('.derivation-harden input[type="checkbox"]')) return [DIGITS];
  // Bech32 vanity prefixes only allow the 32-character Bech32 alphabet (no 1, b, i, o);
  // Base58 prefixes need the full keyboard for uppercase letters.
  if (field.id === "vanity-prefix") {
    const fixed = field.ownerDocument?.getElementById("vanity-prefix-fixed")?.textContent?.trim() || "";
    return /^(?:bc|tb|bcrt|sp|tsp)1[qp]/i.test(fixed) ? BECH32 : null;
  }
  if (RESTRICTED[field.id]) return RESTRICTED[field.id];
  for (const selector of Object.keys(RESTRICTED)) {
    if (selector[0] === "." && field.matches(selector)) return RESTRICTED[selector];
  }
  if (field.type === "number" || /^(numeric|decimal|tel)$/.test(field.inputMode) || field.type === "tel") {
    let extra = "";
    if (field.inputMode === "decimal" || (field.type === "number" && (field.step === "any" || Number(field.step) % 1))) extra += ".";
    if (field.type === "number" && (!field.hasAttribute("min") || Number(field.min) < 0)) extra += "-";
    if (field.type === "tel" || field.inputMode === "tel") extra += "+*#";
    return extra ? [DIGITS, extra] : [DIGITS];
  }
  return null;
}

export function initGeneralOsk(options = {}) {
  const search = options.search ?? (typeof location !== "undefined" ? location.search : "");
  if (!isOskEnabled(search)) return null;
  const doc = options.document ?? document;
  const win = options.window ?? window;

  let active = null, panel = null, spacer = null, mode = 0;
  let numberDraft = null;
  let applying = false;
  let focusedDuringClick = false;
  let resizeObserver = null;

  function hide() {
    if (panel) {
      panel.hidden = true;
      // Return to body so removing a temporary modal (such as the startup gate)
      // never detaches the shared panel.
      if (doc.body && panel.parentElement !== doc.body) doc.body.append(panel);
    }
    if (spacer) spacer.style.height = "0px";
    active = null;
    numberDraft = null;
  }

  function fit() {
    if (!active || !panel || panel.hidden) return;
    if (!active.isConnected || !isEligibleField(active)) return hide();
    const inModal = Boolean(active.closest(".modal-overlay"));
    if (spacer) spacer.style.height = inModal ? "0px" : panel.getBoundingClientRect().height + "px";
    const fieldRect = active.getBoundingClientRect(), dockRect = panel.getBoundingClientRect();
    // Scroll the nearest scrolling container, then clear the dock if necessary.
    if (fieldRect.bottom > dockRect.top || fieldRect.top < 0) {
      active.scrollIntoView?.({ block: "center", behavior: "instant" });
      const bottom = active.getBoundingClientRect().bottom;
      if (!inModal && bottom > dockRect.top - 8) win.scrollBy?.(0, bottom - dockRect.top + 8);
    }
  }

  function render() {
    const limited = layoutForField(active);
    const rows = limited || (mode === 2 ? SYMBOLS : [DIGITS, ...LETTERS.map((r) => (mode === 1 ? r.toUpperCase() : r))]);
    panel.setAttribute("aria-label", t("On-screen keyboard"));
    panel.replaceChildren();
    panel.classList.toggle("general-osk-full", !limited);

    function appendRow(keys) {
      const rowEl = doc.createElement("div");
      rowEl.className = "general-osk-key-row";
      for (const key of keys) {
        const button = doc.createElement("button");
        button.type = "button";
        button.className = "seed-keyboard-key";
        button.dataset.generalKey = key;
        if (key === "backspace") {
          button.textContent = "⌫";
          button.setAttribute("aria-label", t("Backspace"));
        } else if (key === "hide") {
          button.textContent = "⌄";
          button.setAttribute("aria-label", t("Hide keyboard"));
        } else if (key === "mode") {
          button.textContent = "aA1";
          button.setAttribute("data-i18n-skip", "");
          button.setAttribute("aria-label", t("Switch keyboard layout"));
        } else if (key === " ") {
          const label = t("Space");
          button.textContent = label;
          button.setAttribute("aria-label", label);
        } else if (key === "\n") {
          const label = t("Enter");
          button.textContent = label;
          button.setAttribute("aria-label", label);
        } else {
          button.textContent = key;
          button.setAttribute("data-i18n-skip", "");
          button.setAttribute("aria-label", key);
        }
        rowEl.append(button);
      }
      panel.append(rowEl);
    }

    const keysByRow = rows.map((keys) => Array.from(keys));
    if (limited) {
      keysByRow[keysByRow.length - 1].push("backspace", "hide");
      for (const keys of keysByRow) appendRow(keys);
    } else {
      keysByRow[1].push("backspace");
      keysByRow[keysByRow.length - 1].push("mode", " ", ...(active.tagName === "TEXTAREA" ? ["\n"] : []), "hide");
      // Balance the complete layout instead of wrapping individual QWERTY rows.
      const keys = keysByRow.flat();
      panel.style.setProperty("--osk-columns-wide", String(Math.ceil(keys.length / 4)));
      panel.style.setProperty("--osk-columns-narrow", String(Math.ceil(keys.length / 5)));
      appendRow(keys);
    }
    panel.hidden = false;
    win.requestAnimationFrame?.(fit);
  }

  function show(field) {
    if (!isEligibleField(field)) return hide();
    if (!panel) {
      panel = doc.createElement("div");
      panel.id = "general-osk";
      panel.className = "seed-keyboard general-osk-panel no-print";
      panel.setAttribute("data-general-osk", "");
      panel.setAttribute("role", "group");
      panel.setAttribute("aria-label", t("On-screen keyboard"));
      spacer = doc.createElement("div");
      spacer.className = "general-osk-spacer no-print";
      spacer.setAttribute("aria-hidden", "true");
      doc.body.append(spacer, panel);
      // Retain focus/selection on mouse and touch; click remains the activation.
      panel.addEventListener("pointerdown", (event) => { event.preventDefault(); });
      panel.addEventListener("mousedown", (event) => { event.preventDefault(); });
      panel.addEventListener("click", (event) => {
        // Switching layouts removes the clicked button before document sees it.
        event.stopPropagation();
        const button = event.target.closest?.("[data-general-key]");
        if (button) { event.preventDefault(); apply(button.dataset.generalKey); }
      });
      if (typeof win.ResizeObserver === "function") {
        resizeObserver = new win.ResizeObserver(fit);
        resizeObserver.observe(panel);
      }
    }
    // Mount inside an open modal overlay so modal.js does not mark the keyboard
    // inert while a modal input is active.
    const host = field.closest(".modal-overlay") || doc.body;
    if (host && panel.parentElement !== host) host.append(panel);
    if (spacer && doc.body && !spacer.isConnected) doc.body.append(spacer);
    if (active !== field) { mode = 0; numberDraft = null; }
    active = field;
    render();
  }

  function apply(key) {
    const field = active;
    if (!field?.isConnected || !isEligibleField(field)) return hide();
    if (key === "hide") return hide();
    if (key === "mode") { mode = (mode + 1) % 3; return render(); }
    const container = field.closest(".msig-path-components");
    const componentIndex = field.dataset?.pathIndex;
    const text = key === "backspace" ? "" : key;
    const computeNext = () => {
      const value = field.type === "number" && numberDraft?.value === field.value ? numberDraft.raw : field.value;
      // Number/email inputs have no selection API: append/delete at the end.
      let start = field.selectionStart ?? value.length;
      const end = field.selectionEnd ?? value.length;
      if (key === "backspace" && start === end) {
        start -= Array.from(value.slice(0, start)).pop()?.length || 0;
      }
      return { start, next: value.slice(0, start) + text + value.slice(end) };
    };
    const isValidNext = (next) => {
      if (field.type === "number" && !/^-?(?:(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d*)?|\.?)$/.test(next)) return false;
      if (text && field.maxLength >= 0 && next.length > field.maxLength) return false;
      return true;
    };
    if (!isValidNext(computeNext().next)) return;
    const inputType = key === "backspace" ? "deleteContentBackward" : "insertText";
    const InputEvt = win.InputEvent || globalThis.InputEvent || Event;
    const Evt = win.Event || Event;
    if (!field.dispatchEvent(new InputEvt("beforeinput", { bubbles: true, cancelable: true, inputType, data: text || null }))) return;
    // Re-read value and selection after beforeinput in case a listener (such as
    // Journal's empty-timestamp delete or clock commit) updated them synchronously.
    const { start, next } = computeNext();
    if (!isValidNext(next)) return;
    applying = true;
    try {
      field.value = next;
      const incompleteNumber = field.type === "number" && next !== "" && field.value === "";
      numberDraft = incompleteNumber ? { raw: next, value: field.value } : null;
      if (field.selectionStart !== null && typeof field.setSelectionRange === "function") {
        field.setSelectionRange(start + text.length, start + text.length);
      }
      if (!incompleteNumber) {
        field.dispatchEvent(new InputEvt("input", { bubbles: true, inputType, data: text || null }));
        field.dispatchEvent(new Evt("change", { bubbles: true }));
      }
    } finally {
      applying = false;
    }
    // Upstream may replace a dynamic component on input: resolve within its
    // original container, never by a globally ambiguous component index.
    if (!field.isConnected) {
      const esc = win.CSS?.escape || globalThis.CSS?.escape || ((s) => s.replace(/["\\]/g, "\\$&"));
      const replacement = componentIndex != null && componentIndex !== ""
        ? container?.querySelector(`[data-path-index="${esc(componentIndex)}"]`)
        : null;
      if (!isEligibleField(replacement)) return hide();
      active = replacement;
      replacement.focus({ preventScroll: true });
      if (replacement.selectionStart !== null && typeof replacement.setSelectionRange === "function") {
        replacement.setSelectionRange(start + text.length, start + text.length);
      }
    }
  }

  const onFocusIn = (event) => {
    if (panel?.contains(event.target)) return;
    // Require an explicit tap/click on the startup proof input so programmatic
    // focus never covers the warning text and required digit before reading.
    if (event.target?.id === "beta-disclaimer-proof") {
      if (active !== event.target) hide();
      return;
    }
    focusedDuringClick = isEligibleField(event.target);
    show(event.target);
  };
  const onClickCapture = (event) => {
    focusedDuringClick = false;
    if (!panel?.contains(event.target) && event.target !== active) numberDraft = null;
  };
  const onClick = (event) => {
    if (panel?.contains(event.target)) return;
    if (focusedDuringClick) {
      focusedDuringClick = false;
      return;
    }
    const interactive = event.target?.closest?.("button, a, select, input, textarea");
    const target = interactive || event.target?.closest?.("label")?.control || event.target;
    if (isEligibleField(target)) {
      if (active !== target) show(target);
    } else hide();
  };
  const onExternalValue = (event) => {
    if (!applying && event.target === active) numberDraft = null;
  };
  const onReset = (event) => {
    if (active && event.target?.contains?.(active)) numberDraft = null;
  };
  const onFocusOut = (event) => {
    if (applying || event.target !== active) return;
    if (panel?.contains(event.relatedTarget)) return;
    numberDraft = null;
    if (!isEligibleField(event.relatedTarget) || event.relatedTarget?.id === "beta-disclaimer-proof") hide();
  };
  const onKeyDown = (event) => {
    if (event.key === "Escape") hide();
  };

  doc.addEventListener("focusin", onFocusIn);
  doc.addEventListener("focusout", onFocusOut);
  doc.addEventListener("click", onClickCapture, true);
  doc.addEventListener("click", onClick);
  doc.addEventListener("input", onExternalValue, true);
  doc.addEventListener("change", onExternalValue, true);
  doc.addEventListener("reset", onReset, true);
  doc.addEventListener("keydown", onKeyDown);
  doc.addEventListener("hodl:conceal", hide);
  win.addEventListener("resize", fit);

  if (isEligibleField(doc.activeElement) && doc.activeElement.id !== "beta-disclaimer-proof") show(doc.activeElement);

  return {
    hide,
    destroy() {
      hide();
      resizeObserver?.disconnect();
      doc.removeEventListener("focusin", onFocusIn);
      doc.removeEventListener("focusout", onFocusOut);
      doc.removeEventListener("click", onClickCapture, true);
      doc.removeEventListener("click", onClick);
      doc.removeEventListener("input", onExternalValue, true);
      doc.removeEventListener("change", onExternalValue, true);
      doc.removeEventListener("reset", onReset, true);
      doc.removeEventListener("keydown", onKeyDown);
      doc.removeEventListener("hodl:conceal", hide);
      win.removeEventListener("resize", fit);
      panel?.remove();
      spacer?.remove();
      panel = null;
      spacer = null;
    },
  };
}
