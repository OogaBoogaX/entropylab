// Literal t() calls keep the English sources visible to translation extraction;
// mounting passes the same strings through the app's active translator.
const t = (text) => text;

export const fieldHelpRegistry = {
  modes: {
    controls: ["modes"],
    label: t("Derivation method"),
    note: t("Choose where this key's material comes from: dice, cards, hex text, seed words, or an existing private key. The fields below change to match."),
  },
  seed: {
    controls: ["seed"],
    label: t("Seed words"),
    note: t("Enter your BIP39 seed words in their original order. The word count and checksum show whether the phrase is a valid BIP39 mnemonic; they do not show that this is the phrase from a wallet you already use."),
  },
  pass: {
    controls: ["pass"],
    label: t("Passphrase (optional)"),
    note: t("An optional extra secret combined with your BIP39 seed words, exact down to case and spaces. Leave it blank if you do not use one; any different text opens a completely different wallet."),
  },
  dice: {
    controls: ["dice"],
    label: t("Dice rolls"),
    note: t("Roll the physical dice named in the label above and enter every result, in order. The tool tracks estimated bits and flags input patterns; it cannot prove that your rolls are random."),
  },
  "key-network": {
    controls: ["key-network"],
    label: t("Network"),
    note: t("Choose Bitcoin for real money. Testnet, Signet and Regtest are test networks whose coins have no value. This choice sets the network for every tool on this page and the coin type in the derivation path."),
  },
  "script-type": {
    controls: ["script-type"],
    label: t("Script type"),
    note: t("This selects the address type: Legacy, Nested SegWit, Native SegWit or Taproot. To find existing addresses, match the type used by your wallet."),
  },
  "derivation-path": {
    controls: ["derivation-path"],
    label: t("Derivation path"),
    note: t("This path selects an account within your wallet. To find an existing account, match the path used by the wallet that created it."),
  },
  "address-start": {
    controls: ["address-start"],
    label: t("Starting address index"),
    note: t("Addresses are numbered from 0; this sets where the list starts. Leave it at 0 unless you are looking for addresses further along."),
  },
  "secure-key": {
    controls: ["secure-key"],
    label: t("Private key"),
    note: t("Enter an existing private key in WIF, 64-character hexadecimal or Casascius mini-key format. WIF and mini-key have a built-in check that catches most typing errors; hexadecimal has none, so a mistyped character gives a different key with no error."),
  },
};
// #network in Advanced entry is the coin-type index and has no entry of its own.

const fieldHelpStates = new WeakMap();
const stateFor = (root) => {
  let state = fieldHelpStates.get(root);
  if (!state) {
    state = { open: new Set(), all: false, header: null, observer: null, T: null };
    fieldHelpStates.set(root, state);
  }
  return state;
};
const docFor = (root) => typeof root.createElement === "function" ? root : root.ownerDocument || globalThis.document;
const byId = (root, id) => typeof root.getElementById === "function" ? root.getElementById(id) : root.querySelector(`#${id}`);
const parentOf = (node) => node.parentNode || node.parentElement;
const insertBefore = (parent, node, reference) => {
  if (typeof parent.insertBefore === "function") parent.insertBefore(node, reference);
  else if (reference && typeof reference.before === "function") reference.before(node);
  else parent.appendChild(node);
};
const insertAfter = (reference, node) => {
  const parent = parentOf(reference);
  if (!parent) return;
  if (typeof parent.insertBefore === "function") parent.insertBefore(node, reference.nextSibling || null);
  else if (typeof reference.after === "function") reference.after(node);
  else parent.appendChild(node);
};
const findLabel = (root, control) => {
  const labelledBy = control.getAttribute("aria-labelledby") || "";
  for (const id of labelledBy.split(/\s+/).filter(Boolean)) {
    const label = byId(root, id);
    if (label) return label;
  }
  const wrapping = control.closest("label");
  if (wrapping) return wrapping;
  return Array.from(root.querySelectorAll("label")).find((label) => label.getAttribute("for") === control.id) || null;
};
const findField = (root, entry) => {
  for (const id of entry.controls) {
    const control = byId(root, id);
    if (!control) continue;
    const label = findLabel(root, control);
    if (label) return { control, label };
  }
  return null;
};
const fieldHelpButtons = (root) => Array.from(root.querySelectorAll("[data-field-help]"));
const helpName = (T, entry) => T("Help: {label}", { label: T(entry.label) });
const setFieldNoteOpen = (button, note, open) => {
  button.setAttribute("aria-expanded", String(open));
  note.hidden = !open;
};
const syncHeader = (root) => {
  const state = stateFor(root);
  if (!state.header) return;
  const buttons = fieldHelpButtons(root);
  const allOpen = buttons.length > 0 && buttons.every((button) => button.getAttribute("aria-expanded") === "true");
  state.header.setAttribute("aria-pressed", String(allOpen));
};
const setAllFieldHelp = (root, open) => {
  const state = stateFor(root);
  state.all = open;
  if (!open) state.open.clear();
  for (const button of fieldHelpButtons(root)) {
    const id = button.getAttribute("data-field-help");
    if (open) state.open.add(id);
    const note = byId(root, button.getAttribute("aria-controls"));
    if (note) setFieldNoteOpen(button, note, open);
  }
  syncHeader(root);
};
const placeFieldHelp = (control, label, button, note) => {
  const wrapping = control.closest("label");
  insertAfter(label, button);

  if (control.id === "modes") {
    control.appendChild(note);
    return;
  }
  const fixedField = control.closest(".passphrase-field") || control.closest(".field");
  if (fixedField && fixedField !== wrapping) {
    // Existing warnings and field notes keep their positions and visibility.
    fixedField.appendChild(note);
    return;
  }
  if (wrapping) {
    insertAfter(control, note);
    return;
  }
  const shell = control.closest(".dice-input-shell") || control.closest(".derivation-index-control");
  insertAfter(shell || control, note);
};

export function mountFieldHelp(root, { T = (text, params) => text.replace(/\{(\w+)\}/g, (_, key) => params?.[key] ?? "") } = {}) {
  if (!root) return;
  const state = stateFor(root);
  state.T = T;
  const doc = docFor(root);
  if (state.header) {
    const text = T("Show all help");
    if (state.header.textContent !== text) state.header.textContent = text;
  }
  for (const [id, entry] of Object.entries(fieldHelpRegistry)) {
    const field = findField(root, entry);
    if (!field) continue;
    const open = state.all || state.open.has(id);
    if (state.all) state.open.add(id);
    const existing = root.querySelector(`[data-field-help="${id}"]`);
    if (existing) {
      existing.setAttribute("aria-label", helpName(T, entry));
      const note = byId(root, existing.getAttribute("aria-controls"));
      if (note) {
        const text = T(entry.note);
        // Avoid needless child-list mutations: the observer remounts after them.
        if (note.textContent !== text) note.textContent = text;
        setFieldNoteOpen(existing, note, open);
      }
      continue;
    }

    const insideLabel = Boolean(field.control.closest("label"));
    const note = doc.createElement(insideLabel ? "span" : "p");
    note.id = `field-help-note-${id}`;
    note.setAttribute("class", "field-note field-help-note");
    note.setAttribute("data-field-help-note", id);
    note.textContent = T(entry.note);
    note.hidden = !open;
    // Inside a wrapping <label>, a click on the note text would focus or open the
    // control (label activation); reading the help should not do that.
    if (insideLabel) note.addEventListener("click", (event) => event.preventDefault());

    const button = doc.createElement("button");
    button.setAttribute("type", "button");
    button.setAttribute("class", "field-help-button no-print");
    button.setAttribute("data-field-help", id);
    button.setAttribute("aria-controls", note.id);
    button.setAttribute("aria-expanded", String(open));
    button.setAttribute("aria-label", helpName(T, entry));
    button.textContent = "?";
    button.addEventListener("click", () => {
      const nextOpen = button.getAttribute("aria-expanded") !== "true";
      if (nextOpen) state.open.add(id);
      else {
        state.open.delete(id);
        state.all = false;
      }
      setFieldNoteOpen(button, note, nextOpen);
      syncHeader(root);
    });
    placeFieldHelp(field.control, field.label, button, note);
  }
  syncHeader(root);
}

export function initFieldHelp(root, { T = (text, params) => text.replace(/\{(\w+)\}/g, (_, key) => params?.[key] ?? ""), themeToggle = null } = {}) {
  if (!root || typeof __ENTROPYLAB_PREVIEW__ === "undefined" || !__ENTROPYLAB_PREVIEW__) return null;
  const state = stateFor(root);
  state.T = T;
  const doc = docFor(root);
  if (state.header) {
    const text = T("Show all help");
    if (state.header.textContent !== text) state.header.textContent = text;
  } else {
    const theme = themeToggle || doc.getElementById("theme-toggle");
    const parent = theme ? parentOf(theme) : null;
    if (parent) {
      const header = doc.createElement("button");
      header.id = "field-help-toggle";
      header.setAttribute("type", "button");
      header.setAttribute("class", "field-help-all header-button no-print");
      header.setAttribute("data-field-help-all", "");
      header.setAttribute("aria-pressed", "false");
      header.textContent = T("Show all help");
      header.addEventListener("click", () => setAllFieldHelp(root, header.getAttribute("aria-pressed") !== "true"));
      insertBefore(parent, header, theme);
      state.header = header;
    }
  }

  mountFieldHelp(root, { T });
  if (!state.observer && typeof MutationObserver === "function") {
    const target = doc.getElementById("calc-card") || doc.getElementById("form");
    if (target) {
      state.observer = new MutationObserver(() => mountFieldHelp(root, { T: state.T }));
      state.observer.observe(target, { childList: true, subtree: true });
    }
  }
  return {
    mount() { mountFieldHelp(root, { T: state.T }); },
    destroy() {
      state.observer?.disconnect();
      state.observer = null;
    },
  };
}
