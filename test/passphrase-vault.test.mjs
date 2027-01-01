// The passphrase vault (src/js/passphrase-vault.js): the BIP39 passphrase
// field never holds the passphrase. The residue audit counted up to 14 copies
// of a typed passphrase in Chrome's page process; a field's value is text the
// page cannot erase, and the browser's editor, undo history, session restore
// and extensions all keep or read it.
//
// Contract: while the vault is active the field holds only bullets, one per
// character, whatever the edit (typed keys, deletions, a paste, an IME
// composition, an edit the browser will not let a page cancel, a value set
// by script, the on-screen keyboard); the vault holds exactly the
// passphrase, its UTF-8 bytes are the standard encoding, and the caret
// lands where the edit ends. Inactive (BIP39-word mode) the field is
// ordinary. The seed from the passphrase's bytes equals the seed from its
// text.
//
// Expected values: Node's TextEncoder (UTF-8), the BIP39 test vector with
// passphrase TREZOR (trezor/python-mnemonic vectors.json), and @scure/bip39
// as the reference for a non-ASCII passphrase.
// Run with `npm test`.
import { test } from "node:test";
import assert from "node:assert/strict";
import { runInNewContext } from "node:vm";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { mnemonicToSeedSync as scureSeed } from "@scure/bip39";
import { PassphraseVault, VAULT_MASK, bindVaultField } from "../src/js/passphrase-vault.js";
import { mnemonicToSeedSync } from "../src/js/bip39.js";

const utf8 = (text) => new TextEncoder().encode(text);
const hex = (bytes) => Buffer.from(bytes).toString("hex");
const PASSPHRASES = ["", "TREZOR", "correct horse battery staple", "Grüße, 東京! cafe\u0301 🔑🌕 naïve"];

test("the vault's UTF-8 is the standard encoding, both ways, astral characters included", () => {
  for (const text of PASSPHRASES) {
    const vault = new PassphraseVault();
    vault.setText(text);
    assert.equal(hex(vault.bytes()), hex(utf8(text)), JSON.stringify(text));
    assert.equal(vault.length, [...text].length);
    assert.equal(vault.text(), text);
    const back = new PassphraseVault();
    back.setBytes(utf8(text));
    assert.equal(back.text(), text);
    assert.equal(back.isAscii, /^[\x00-\x7f]*$/.test(text));
  }
});

test("UTF-8 boundary code points encode exactly through setText and replace", () => {
  const rows = [
    [0x00, "00", true],
    [0x7f, "7f", true],
    [0x80, "c280", false],
    [0x7ff, "dfbf", false],
    [0x800, "e0a080", false],
    [0xffff, "efbfbf", false],
    [0x10000, "f0908080", false],
    [0x10ffff, "f48fbfbf", false],
  ];

  for (const [point, expectedBytes, expectedAscii] of rows) {
    const label = `U+${point.toString(16).toUpperCase().padStart(4, "0")}`;
    const vault = new PassphraseVault();
    vault.setText(String.fromCodePoint(point));
    assert.equal(vault.length, 1, `${label} length after setText`);
    assert.equal(hex(vault.bytes()), expectedBytes, `${label} bytes after setText`);
    assert.equal(vault.isAscii, expectedAscii, `${label} isAscii after setText`);

    const fresh = new PassphraseVault();
    fresh.replace(0, 0, String.fromCodePoint(point));
    assert.equal(hex(fresh.bytes()), expectedBytes, `${label} bytes after replace`);
  }

  const allPoints = "U+0000 U+007F U+0080 U+07FF U+0800 U+FFFF U+10000";
  const vault = new PassphraseVault();
  vault.setText("\u0000\u007f\u0080\u07ff\u0800\uffff\u{10000}");
  assert.equal(vault.length, 7, `${allPoints} combined length`);
  assert.equal(
    hex(vault.bytes()),
    "007fc280dfbfe0a080efbfbff0908080",
    `${allPoints} combined bytes`,
  );
});

test("edits land where they are made, and a long passphrase grows the store", () => {
  const vault = new PassphraseVault();
  vault.setText("ace");
  vault.replace(1, 1, "b");
  assert.equal(vault.text(), "abce");
  vault.replace(2, 3, "");
  assert.equal(vault.text(), "abe");
  vault.replace(0, 3, "🔑x");
  assert.equal(vault.text(), "🔑x");
  const long = "p".repeat(40) + "🌕".repeat(40);
  vault.replace(1, 1, long);
  assert.equal(vault.text(), "🔑" + long + "x");
  assert.equal(hex(vault.bytes()), hex(utf8("🔑" + long + "x")));
  vault.replace(1, 1 + [...long].length, "");
  assert.equal(vault.text(), "🔑x");
  vault.clear();
  assert.equal(vault.length, 0);
  assert.equal(vault.bytes().length, 0);
});

// Deep sweep of cb18b09: text() spread the whole store as call arguments, so
// a very long passphrase (a large paste, past the engine's argument limit)
// threw a RangeError — before unmask() and plain-mode setBytes could clear
// the vault, and before any tool that takes text could derive from it.
// Chunked fromCodePoint builds the same string for any length.
test("a 300,000-code-point passphrase round-trips through text() and the field API", () => {
  const long = "ab😀".repeat(100000); // 300,000 code points, ASCII and astral
  assert.equal([...long].length, 300000);
  const vault = new PassphraseVault();
  vault.setText(long);
  assert.equal(vault.length, 300000);
  assert.equal(vault.text(), long);
  const back = new PassphraseVault();
  back.setBytes(utf8(long));
  assert.equal(back.text(), long);
  assert.equal(hex(back.bytes()), hex(utf8(long)));
  // The field API: unmask() builds the text and clears the vault.
  const { field, vault: boundVault, api } = bound();
  boundVault.setText(long);
  api.unmask();
  assert.equal(field.value, long);
  assert.equal(boundVault.length, 0, "unmask() clears the vault even for a very long passphrase");
  // The same seam on the inactive (plain-mode) setBytes path.
  let active = true;
  const plain = bound(() => active);
  active = false;
  plain.api.setBytes(utf8(long));
  assert.equal(plain.field.value, long);
  assert.equal(plain.vault.length, 0, "plain-mode setBytes clears the vault even for a very long passphrase");
});

// A field that behaves as a browser's: listeners run in order, a cancelable
// beforeinput that nobody cancels is applied, and composition and
// uncancelable edits change the value before `input`.
class FakeField {
  constructor() { this.value = ""; this.selectionStart = 0; this.selectionEnd = 0; this.listeners = []; this.events = []; }
  addEventListener(type, listener) { this.listeners.push([type, listener]); }
  setSelectionRange(start, end) { this.selectionStart = start; this.selectionEnd = end; }
  dispatchEvent(event) {
    // The vault's own announcements are real Events; the edits this fake
    // makes are plain objects it can mark as cancelled.
    if (!(event instanceof Event)) {
      event.defaultPrevented = false;
      event.preventDefault = () => { event.defaultPrevented = true; };
    }
    this.events.push(event.type);
    for (const [type, listener] of this.listeners) if (type === event.type) listener(event);
    return !event.defaultPrevented;
  }
  // What the browser does with a keystroke, a paste or a deletion.
  edit(inputType, { data = null, paste = null, cancelable = true } = {}) {
    const event = { type: "beforeinput", inputType, data, cancelable, isComposing: false, dataTransfer: paste === null ? null : { getData: () => paste } };
    if (!this.dispatchEvent(event)) return false;
    const text = data ?? paste ?? "";
    let { selectionStart: start, selectionEnd: end } = this;
    if (inputType === "deleteContentBackward" && start === end) start = Math.max(0, start - 1);
    this.value = this.value.slice(0, start) + text + this.value.slice(end);
    this.setSelectionRange(start + text.length, start + text.length);
    this.dispatchEvent({ type: "input", inputType });
    return true;
  }
  type(text) { for (const char of text) this.edit("insertText", { data: char }); }
  select(start, end = start) { this.setSelectionRange(start, end); }
}
const bound = (active = () => true) => {
  const field = new FakeField(), vault = new PassphraseVault(), api = bindVaultField(field, vault, { active });
  return { field, vault, api };
};
const masked = (field, vault) => assert.equal(field.value, VAULT_MASK.repeat(vault.length), `the field holds ${JSON.stringify(field.value)}`);

test("typed keys never reach the field, and each still announces an input event", () => {
  const { field, vault } = bound();
  const typed = "Tr€zor 🔑!";
  field.type(typed);
  assert.equal(vault.text(), typed);
  masked(field, vault);
  assert.equal(field.selectionStart, [...typed].length);
  assert.equal(field.events.filter((type) => type === "input").length, [...typed].length, "the page's listeners must still hear every edit");
});

test("deletions and caret edits act on the passphrase, not on the bullets", () => {
  const { field, vault } = bound();
  field.type("passphrase");
  field.select(4);
  field.type("-");
  assert.equal(vault.text(), "pass-phrase");
  field.edit("deleteContentBackward");
  assert.equal(vault.text(), "passphrase");
  field.select(0, 4);
  field.edit("deleteContentBackward");
  assert.equal(vault.text(), "phrase");
  field.select(0);
  field.edit("deleteContentForward");
  assert.equal(vault.text(), "hrase");
  field.select(3);
  field.edit("deleteWordBackward");
  assert.equal(vault.text(), "se", "a word back, in a field of bullets, deletes to the start");
  masked(field, vault);
});

test("a paste replaces the selection, and undo has nothing to undo", () => {
  const { field, vault } = bound();
  field.type("abcdef");
  field.select(1, 5);
  field.edit("insertFromPaste", { paste: "XY" });
  assert.equal(vault.text(), "aXYf");
  assert.equal(field.selectionStart, 3);
  assert.equal(field.edit("historyUndo"), false, "undo must be cancelled: the browser's history holds nothing worth restoring");
  assert.equal(vault.text(), "aXYf");
  masked(field, vault);
});

// The field's text is the mask, never the secret, so it must never leave
// the box: bullets copied, cut or dragged out and pasted back into a
// passphrase field arrive as an ordinary insert and are stored as the
// passphrase, and a cut deletes the real characters from the vault on top.
// A password field refuses the same three.
test("copy, cut and dragstart are cancelled while the vault is active", () => {
  const { field, vault } = bound();
  field.type("abc");
  field.select(0, 3);
  for (const type of ["copy", "cut", "dragstart"]) {
    assert.equal(field.dispatchEvent({ type, cancelable: true }), false, `${type} must be cancelled: the field's text is the mask, never the secret`);
    assert.equal(vault.text(), "abc", `${type} changed the vault`);
    masked(field, vault);
    assert.equal(field.selectionStart, 0, `${type} moved the selection`);
    assert.equal(field.selectionEnd, 3, `${type} moved the selection`);
  }
});

test("inactive, the field's copy, cut and dragstart are not cancelled", () => {
  const { field } = bound(() => false);
  field.value = "abc";
  field.select(0, 3);
  for (const type of ["copy", "cut", "dragstart"]) {
    assert.equal(field.dispatchEvent({ type, cancelable: true }), true, `${type} must not be cancelled while the vault is inactive`);
  }
});

// Red-team F16 (rt-chain2, 2026-10-22): a paste kept its line breaks, so a
// passphrase copied with its trailing newline derived a different seed than
// a native password field (and every other tool) derives from it. The
// expected values are the browsers' own rule for a single-line field:
// trailing line breaks dropped, every other one (CRLF as one) a space.
for (const [paste, expected] of [
  ["pass\n", "pass"],
  ["pass\r\n", "pass"],
  ["pass\r\n\r\n", "pass"],
  ["a\r\nb\nc\rd", "a b c d"],
  ["a\n\nb\n\n", "a  b"],
  ["\nab", " ab"],
  ["\n", ""],
]) {
  test(`a pasted ${JSON.stringify(paste)} is stored as a single-line field stores it: ${JSON.stringify(expected)}`, () => {
    const { field, vault } = bound();
    field.type("xy");
    field.select(1);
    field.edit("insertFromPaste", { paste });
    assert.equal(vault.text(), `x${expected}y`);
    assert.equal(field.selectionStart, 1 + [...expected].length);
    masked(field, vault);
  });
}

test("a passphrase pasted with a newline survives unmask and mask unchanged", () => {
  // A field whose value setter strips line breaks, as an <input>'s does.
  let active = true;
  const { field, vault, api } = bound(() => active);
  let value = "";
  Object.defineProperty(field, "value", { get: () => value, set: (text) => { value = String(text).replace(/[\r\n]/g, ""); } });
  field.edit("insertFromPaste", { paste: "correct horse\n" });
  assert.equal(vault.text(), "correct horse");
  const before = hex(vault.bytes());
  active = false;
  api.unmask();
  assert.equal(field.value, "correct horse");
  active = true;
  api.mask();
  assert.equal(hex(vault.bytes()), before, "showing and hiding the passphrase changed it");
});

test("an IME composition is taken into the vault when it ends", () => {
  const { field, vault } = bound();
  field.type("ab");
  field.select(1);
  field.dispatchEvent({ type: "compositionstart" });
  // The browser shows the composition in the field while it runs.
  for (const step of ["と", "とう", "東"]) {
    field.dispatchEvent({ type: "beforeinput", inputType: "insertCompositionText", data: step, cancelable: false, isComposing: true });
    field.value = "•" + step + "•";
    field.dispatchEvent({ type: "input", inputType: "insertCompositionText", isComposing: true });
  }
  field.dispatchEvent({ type: "compositionend" });
  assert.equal(vault.text(), "a東b");
  masked(field, vault);
  assert.equal(field.selectionStart, 2);
});

// Red-team F2: compositionend cannot tell a committed composition from a
// cancelled one. Esc (or a blur) makes the browser restore what the field
// held at compositionstart — the mask — and the handler used to read that
// back as the committed text: over a selection the "inserted" text is the
// mask's own bullets, and they went into the vault. The mask is one bullet
// per character either way, so the passphrase silently gained U+2022.
test("a cancelled composition over a selection leaves the vault unchanged", () => {
  const { field, vault } = bound();
  field.type("ab");
  field.select(0, 1);
  field.dispatchEvent({ type: "compositionstart" });
  // The browser shows the composition over the selection while it runs.
  field.dispatchEvent({ type: "beforeinput", inputType: "insertCompositionText", data: "と", cancelable: false, isComposing: true });
  field.value = "と•";
  field.dispatchEvent({ type: "input", inputType: "insertCompositionText", isComposing: true });
  // Esc: the browser restores what the field held at compositionstart.
  field.value = VAULT_MASK.repeat(2);
  field.dispatchEvent({ type: "compositionend" });
  assert.equal(vault.text(), "ab", "a cancelled composition commits nothing");
  assert.ok(!vault.text().includes(VAULT_MASK), "a mask bullet must never enter the vault");
  masked(field, vault);
});

test("a composition committed over a selection still inserts its text", () => {
  const { field, vault } = bound();
  field.type("ab");
  field.select(0, 1);
  field.dispatchEvent({ type: "compositionstart" });
  field.dispatchEvent({ type: "beforeinput", inputType: "insertCompositionText", data: "東", cancelable: false, isComposing: true });
  field.value = "東•";
  field.dispatchEvent({ type: "input", inputType: "insertCompositionText", isComposing: true });
  field.dispatchEvent({ type: "compositionend" });
  assert.equal(vault.text(), "東b");
  masked(field, vault);
  assert.equal(field.selectionStart, 1);
});

test("a bullet committed at a collapsed caret is the user's own character and is kept", () => {
  const { field, vault } = bound();
  field.type("ab");
  field.select(1, 1);
  field.dispatchEvent({ type: "compositionstart" });
  field.dispatchEvent({ type: "beforeinput", inputType: "insertCompositionText", data: "•", cancelable: false, isComposing: true });
  field.value = "•••";
  field.dispatchEvent({ type: "input", inputType: "insertCompositionText", isComposing: true });
  field.dispatchEvent({ type: "compositionend" });
  assert.equal(vault.text(), "a•b");
  masked(field, vault);
});

// PR #1027 review (all five reviewers): compositionend could not tell a
// committed composition of bullets from a cancelled one — over a selection
// both leave the field showing the mask — so a deliberate bullet committed
// over a selection was discarded and the vault silently kept the old
// passphrase. The CompositionEvent's data settles it: on a cancel the
// browser restores the masked field and the data is empty or the IME's own
// composing text, never the restored bullets, so data === text (non-empty)
// proves a commit.
test("bullets committed over a selection are the user's own text", () => {
  const { field, vault } = bound();
  field.type("ab");
  field.select(0, 1);
  field.dispatchEvent({ type: "compositionstart" });
  field.dispatchEvent({ type: "beforeinput", inputType: "insertCompositionText", data: "••", cancelable: false, isComposing: true });
  field.value = "•••"; // two committed bullets replaced the selected one
  field.dispatchEvent({ type: "input", inputType: "insertCompositionText", isComposing: true });
  field.dispatchEvent({ type: "compositionend", data: "••" });
  assert.equal(vault.text(), "••b");
  masked(field, vault);
});

test("a bullet replacing a selected character one for one cannot be told from a cancel and is not taken", () => {
  const { field, vault } = bound();
  field.type("ab");
  field.select(0, 1);
  field.dispatchEvent({ type: "compositionstart" });
  field.dispatchEvent({ type: "beforeinput", inputType: "insertCompositionText", data: "•", cancelable: false, isComposing: true });
  field.value = "••"; // identical to the field at compositionstart
  field.dispatchEvent({ type: "input", inputType: "insertCompositionText", isComposing: true });
  // A cancel of a composing "•" ends the same way, so nothing is guessed in.
  field.dispatchEvent({ type: "compositionend", data: "•" });
  assert.equal(vault.text(), "ab");
  masked(field, vault);
});

test("a composition cancelled with empty data commits nothing", () => {
  const { field, vault } = bound();
  field.type("ab");
  field.select(0, 1);
  field.dispatchEvent({ type: "compositionstart" });
  field.dispatchEvent({ type: "beforeinput", inputType: "insertCompositionText", data: "と", cancelable: false, isComposing: true });
  field.value = "と•";
  field.dispatchEvent({ type: "input", inputType: "insertCompositionText", isComposing: true });
  // Esc: the browser restores the mask and reports empty data.
  field.value = VAULT_MASK.repeat(2);
  field.dispatchEvent({ type: "compositionend", data: "" });
  assert.equal(vault.text(), "ab");
  assert.ok(!vault.text().includes(VAULT_MASK), "a mask bullet must never enter the vault");
  masked(field, vault);
});

test("a cancel whose data is the IME's own text still commits nothing", () => {
  const { field, vault } = bound();
  field.type("ab");
  field.select(0, 1);
  field.dispatchEvent({ type: "compositionstart" });
  field.dispatchEvent({ type: "beforeinput", inputType: "insertCompositionText", data: "と", cancelable: false, isComposing: true });
  field.value = "と•";
  field.dispatchEvent({ type: "input", inputType: "insertCompositionText", isComposing: true });
  // Esc: the field shows the restored mask; the event still carries the
  // IME's composing text, which is not what the field holds.
  field.value = VAULT_MASK.repeat(2);
  field.dispatchEvent({ type: "compositionend", data: "と" });
  assert.equal(vault.text(), "ab");
  masked(field, vault);
});

test("an Android-style commit applies the field's text when the event's data differs", () => {
  const { field, vault } = bound();
  field.type("ab");
  field.select(1);
  field.dispatchEvent({ type: "compositionstart" });
  field.dispatchEvent({ type: "beforeinput", inputType: "insertCompositionText", data: "one", cancelable: false, isComposing: true });
  field.value = "•one•";
  field.dispatchEvent({ type: "input", inputType: "insertCompositionText", isComposing: true });
  // Autocorrect rewrote the word: the event's data is not what the field holds.
  field.dispatchEvent({ type: "compositionend", data: "on" });
  assert.equal(vault.text(), "aoneb");
  masked(field, vault);
});

// Nemotron 3 Ultra on PR #1027: a composition started in vault mode survived
// a switch to word mode and back, and its late compositionend was applied to
// the re-masked field — mask bullets went into the vault. The switch ends
// any composition.
test("a compositionend from before a mode switch is ignored", () => {
  let active = true;
  const { field, vault, api } = bound(() => active);
  field.type("words");
  field.select(2);
  field.dispatchEvent({ type: "compositionstart" });
  field.dispatchEvent({ type: "beforeinput", inputType: "insertCompositionText", data: "と", cancelable: false, isComposing: true });
  field.value = "••と•••";
  field.dispatchEvent({ type: "input", inputType: "insertCompositionText", isComposing: true });
  active = false;
  api.unmask();
  assert.equal(field.value, "words");
  // Setting .value moved the caret to the end of the field.
  field.select(field.value.length);
  field.type(" more");
  active = true;
  api.mask();
  assert.equal(vault.text(), "words more");
  // The browser fires the compositionend the switch interrupted.
  field.dispatchEvent({ type: "compositionend", data: "と" });
  assert.equal(vault.text(), "words more");
  masked(field, vault);
});

test("a compositionend that arrives after a blur still commits, and the field is masked again", () => {
  const { field, vault } = bound();
  field.type("ab");
  field.select(1);
  field.dispatchEvent({ type: "compositionstart" });
  field.dispatchEvent({ type: "beforeinput", inputType: "insertCompositionText", data: "と", cancelable: false, isComposing: true });
  field.value = "•と•";
  field.dispatchEvent({ type: "input", inputType: "insertCompositionText", isComposing: true });
  field.dispatchEvent({ type: "blur" });
  // Some browsers fire the compositionend only after the blur. Ignoring it
  // would leave "と" showing unmasked in the field and missing from the vault.
  field.dispatchEvent({ type: "compositionend", data: "と" });
  assert.equal(vault.text(), "aとb");
  masked(field, vault);
});

// Reviews of #1027 (GLM 5.3, Kimi K3, DeepSeek V4.1): a change made to the
// vault from outside the field during an open composition must end it, or
// the late compositionend applies stale indices to the new contents.
test("a stored passphrase loaded during a composition ends it: the late compositionend is ignored", () => {
  const { field, vault, api } = bound();
  field.type("ab");
  field.select(1);
  field.dispatchEvent({ type: "compositionstart" });
  api.setBytes(new TextEncoder().encode("new"));
  field.dispatchEvent({ type: "compositionend", data: "と" });
  assert.equal(vault.text(), "new");
  masked(field, vault);
});

test("an on-screen keyboard edit during a composition ends it", () => {
  const { field, vault, api } = bound();
  field.type("ab");
  field.select(2);
  field.dispatchEvent({ type: "compositionstart" });
  api.insert("c");
  field.dispatchEvent({ type: "compositionend", data: "と" });
  assert.equal(vault.text(), "abc");
  masked(field, vault);
});

test("an empty composition committed over a selection deletes the selection", () => {
  const { field, vault } = bound();
  field.type("ab");
  field.select(0, 1);
  field.dispatchEvent({ type: "compositionstart" });
  // The composing text was deleted and the empty composition committed: the
  // field lost the selected character.
  field.value = VAULT_MASK;
  field.dispatchEvent({ type: "compositionend", data: "" });
  assert.equal(vault.text(), "b");
  masked(field, vault);
});

test("without event data, mask bullets read back over a selection are never taken", () => {
  const { field, vault } = bound();
  field.type("abc");
  field.select(0, 2);
  field.dispatchEvent({ type: "compositionstart" });
  // A browser without CompositionEvent.data, whose field shows one bullet
  // where two characters were selected.
  field.value = VAULT_MASK.repeat(2);
  field.dispatchEvent({ type: "compositionend" });
  assert.equal(vault.text(), "abc");
  masked(field, vault);
});

test("an on-screen key during a composition lands where the composition began, not at the composing caret", () => {
  const { field, vault, api } = bound();
  field.type("ab");
  field.select(1);
  field.dispatchEvent({ type: "compositionstart" });
  field.dispatchEvent({ type: "beforeinput", inputType: "insertCompositionText", data: "とう", cancelable: false, isComposing: true });
  field.value = "•とう•";
  field.setSelectionRange(3, 3);
  field.dispatchEvent({ type: "input", inputType: "insertCompositionText", isComposing: true });
  api.insert("c");
  assert.equal(vault.text(), "acb");
  masked(field, vault);
  field.dispatchEvent({ type: "compositionend", data: "とう" });
  assert.equal(vault.text(), "acb", "the abandoned composition is not applied later");
});

test("a browser edit in the middle of a composition resets the field to the vault instead of splicing", () => {
  const { field, vault } = bound();
  field.type("ab");
  field.select(1);
  field.dispatchEvent({ type: "compositionstart" });
  field.value = "•と•";
  field.dispatchEvent({ type: "input", inputType: "insertCompositionText", isComposing: true });
  // An autofill lands mid-composition.
  field.value = "secret";
  field.dispatchEvent({ type: "input", inputType: "insertReplacementText" });
  assert.equal(vault.text(), "ab");
  masked(field, vault);
  field.dispatchEvent({ type: "compositionend", data: "と" });
  assert.equal(vault.text(), "ab");
  masked(field, vault);
});

// Reviews of #1027 at f9480446 (GLM 5.3, Kimi K3, Muse Spark, DeepSeek V4.1).
test("switching back to the vault never overwrites the plain text it is about to store", () => {
  let vaultMode = true;
  const { field, vault, api } = bound(() => vaultMode);
  field.type("ab");
  field.select(1);
  field.dispatchEvent({ type: "compositionstart" });
  // The page sets the field's text and re-masks while that composition is
  // still open: mask() must store the text it was given, not a re-rendered mask.
  field.value = "plain passphrase";
  api.mask();
  assert.equal(vault.text(), "plain passphrase");
  masked(field, vault);
});

test("a cancelable edit in the middle of a composition applies to the restored selection, once", () => {
  const { field, vault } = bound();
  field.type("ab");
  field.select(1);
  field.dispatchEvent({ type: "compositionstart" });
  field.value = "•と•";
  field.setSelectionRange(2, 2);
  field.dispatchEvent({ type: "input", inputType: "insertCompositionText", isComposing: true });
  field.dispatchEvent({ type: "beforeinput", inputType: "insertText", data: "x", cancelable: true, isComposing: false });
  assert.equal(vault.text(), "axb");
  masked(field, vault);
  field.dispatchEvent({ type: "compositionend", data: "と" });
  assert.equal(vault.text(), "axb", "the abandoned composition is not applied later");
});

test("an on-screen key during a composition over a selection replaces that selection", () => {
  const { field, vault, api } = bound();
  field.type("abc");
  field.select(0, 2);
  field.dispatchEvent({ type: "compositionstart" });
  field.value = "と•";
  field.setSelectionRange(1, 1);
  field.dispatchEvent({ type: "input", inputType: "insertCompositionText", isComposing: true });
  api.insert("x");
  assert.equal(vault.text(), "xc");
  masked(field, vault);
});

test("an IME that keeps composing after an outside edit abandoned its composition never reaches the vault", () => {
  const { field, vault, api } = bound();
  field.type("ab");
  field.select(1);
  field.dispatchEvent({ type: "compositionstart" });
  field.value = "•と•";
  field.dispatchEvent({ type: "input", inputType: "insertCompositionText", isComposing: true });
  api.insert("c");
  assert.equal(vault.text(), "acb");
  // The IME goes on composing in the now-masked field, then ends.
  field.value = "•とう••";
  field.dispatchEvent({ type: "input", inputType: "insertCompositionText", isComposing: true });
  assert.equal(vault.text(), "acb", "composing text after the abandonment is never stored");
  masked(field, vault);
  field.value = "•とう••";
  field.dispatchEvent({ type: "compositionend", data: "とう" });
  assert.equal(vault.text(), "acb");
  masked(field, vault);
});

// Reviews of this fix (GLM 5.3, Kimi K3): composition text arriving after an
// abandonment went through beforeinput, which set `pending`, and then the
// input handler re-masked the field and returned with `pending` still set,
// so the next autofill was spliced at that stale caret ("abcret").
test("composing text after an abandonment leaves no stale caret for the next browser edit", () => {
  const { field, vault } = bound();
  field.type("ab");
  field.dispatchEvent({ type: "beforeinput", inputType: "insertCompositionText", data: "x", cancelable: false, isComposing: true });
  field.value = "••x";
  field.dispatchEvent({ type: "input", inputType: "insertCompositionText", isComposing: true });
  assert.equal(vault.text(), "ab", "composing text with no open composition is never stored");
  masked(field, vault);
  // A password manager fills the field: an input event with no beforeinput.
  field.value = "secret";
  field.dispatchEvent({ type: "input", inputType: "insertText" });
  assert.equal(vault.text(), "secret");
  masked(field, vault);
  // The same after a compositionend that arrives with no open composition.
  field.dispatchEvent({ type: "beforeinput", inputType: "insertCompositionText", data: "y", cancelable: false, isComposing: true });
  field.dispatchEvent({ type: "compositionend", data: "y" });
  field.value = "hunter2";
  field.dispatchEvent({ type: "input", inputType: "insertText" });
  assert.equal(vault.text(), "hunter2");
  masked(field, vault);
});

// DeepSeek V4.1 red-team of this fix: the same stale caret, reached by a
// composition that began while the field was inactive (word mode), so
// compositionstart was ignored and no composition is open once it is masked.
test("a composition begun while inactive leaves no stale caret once the field is masked", () => {
  let active = false;
  const { field, vault, api } = bound(() => active);
  field.value = "ab";
  field.dispatchEvent({ type: "compositionstart" });
  active = true;
  api.mask();
  field.value = "••と";
  field.setSelectionRange(3, 3);
  field.dispatchEvent({ type: "beforeinput", inputType: "insertCompositionText", data: "と", cancelable: false, isComposing: true });
  field.dispatchEvent({ type: "input", inputType: "insertCompositionText", isComposing: true });
  field.dispatchEvent({ type: "compositionend", data: "と" });
  assert.equal(vault.text(), "ab");
  field.value = "secret";
  field.dispatchEvent({ type: "input", inputType: "insertText" });
  assert.equal(vault.text(), "secret");
  masked(field, vault);
});

// DeepSeek V4.1 red-team of 34fa546: Input Events Level 2 has four
// composition input types; Safari fires deleteByComposition and
// insertFromComposition with isComposing false. Only two were recognised, so
// after an abandonment such an input fell through to the "set by script"
// path and stored the field's mask bullets as the passphrase.
for (const inputType of ["deleteByComposition", "insertFromComposition", "deleteCompositionText"]) {
  test(`${inputType} after an abandonment never reaches the vault`, () => {
    const { field, vault, api } = bound();
    field.type("ab");
    field.select(1);
    field.dispatchEvent({ type: "compositionstart" });
    field.value = "•と•";
    field.dispatchEvent({ type: "input", inputType: "insertCompositionText", isComposing: true });
    api.insert("c");
    assert.equal(vault.text(), "acb");
    field.dispatchEvent({ type: "beforeinput", inputType, data: null, cancelable: true, isComposing: false });
    assert.equal(vault.text(), "acb", "a composition-type beforeinput is not applied as an edit");
    field.value = "•とう••";
    field.dispatchEvent({ type: "input", inputType, isComposing: false });
    assert.equal(vault.text(), "acb", "composition input is never stored");
    assert.ok(!vault.text().includes(VAULT_MASK), "a mask bullet must never enter the vault");
    masked(field, vault);
  });
}

// DeepSeek V4.1 red-team of 947698a: a composition-type beforeinput saved the
// caret and returned. When no input event followed (another listener
// prevented it, or the browser made no change), that caret stayed, and the
// next autofill was spliced at it: "ab" with the caret at 1 became "aecreb".
for (const inputType of ["insertCompositionText", "deleteCompositionText", "insertFromComposition", "deleteByComposition"]) {
  for (const isComposing of [false, true]) {
    for (const prevented of [true, false]) {
      test(`a ${prevented ? "prevented" : "no-op"} ${inputType} (isComposing ${isComposing}) with no input leaves no stale caret`, () => {
        const { field, vault } = bound();
        field.type("ab");
        field.select(1);
        if (prevented) field.addEventListener("beforeinput", (event) => { if (event.inputType === inputType) event.preventDefault(); });
        field.dispatchEvent({ type: "beforeinput", inputType, data: "x", cancelable: true, isComposing });
        assert.equal(vault.text(), "ab", "a composition-type beforeinput is not applied as an edit");
        // A password manager fills the field: an input event with no beforeinput.
        field.value = "secret";
        field.dispatchEvent({ type: "input", inputType: "insertText" });
        assert.equal(vault.text(), "secret");
        masked(field, vault);
      });
    }
  }
}

// GLM 5.3 review of 0f3a854: WebKit dictation and autocorrect can send a
// composition-type edit with no composition session at all. The head dropped
// it (rock spliced it); with a non-composition inputType on its input event,
// the "set by script" path stored the edited mask, bullets included.
for (const inputType of ["insertCompositionText", "insertFromComposition"]) {
  test(`an ${inputType} edit outside any composition is spliced into the vault`, () => {
    const { field, vault } = bound();
    field.type("ab");
    field.select(1);
    field.dispatchEvent({ type: "beforeinput", inputType, data: "x", cancelable: false, isComposing: false });
    field.value = "•x•"; // the browser inserted into the masked field
    field.setSelectionRange(2, 2);
    field.dispatchEvent({ type: "input", inputType, isComposing: false });
    assert.equal(vault.text(), "axb");
    masked(field, vault);
  });
}

test("a composition-type edit reported by a plain input event never stores the mask", () => {
  const { field, vault } = bound();
  field.type("ab");
  field.select(1);
  field.dispatchEvent({ type: "beforeinput", inputType: "insertCompositionText", data: "x", cancelable: false, isComposing: false });
  field.value = "•x•";
  field.dispatchEvent({ type: "input", inputType: "insertText" });
  assert.ok(!vault.text().includes(VAULT_MASK), "a mask bullet must never enter the vault");
  assert.equal(vault.text(), "ab", "an edit that cannot be placed leaves the vault as it was");
  masked(field, vault);
});

test("a composition-type edit while the browser's composition is still open is not spliced", () => {
  // An outside edit abandoned the vault's composition, but the browser's own
  // session runs until compositionend: its edits stay out of the vault.
  const { field, vault, api } = bound();
  field.type("ab");
  field.select(1);
  field.dispatchEvent({ type: "compositionstart" });
  api.insert("c");
  field.dispatchEvent({ type: "beforeinput", inputType: "insertCompositionText", data: "x", cancelable: false, isComposing: false });
  field.value = "••x•";
  field.dispatchEvent({ type: "input", inputType: "insertCompositionText", isComposing: false });
  assert.equal(vault.text(), "acb");
  masked(field, vault);
});

// GLM 5.3 review of 901a522: the composition caret slot outlived a no-op
// composition beforeinput (and api vault changes), so a later input-only
// edit reported with a composition inputType was spliced at it.
for (const inputType of ["insertCompositionText", "insertFromComposition"]) {
  test(`a composition-typed ${inputType} fill after a no-op composition beforeinput replaces the vault`, () => {
    const { field, vault } = bound();
    field.type("ab");
    field.select(1);
    field.dispatchEvent({ type: "beforeinput", inputType, data: "x", cancelable: true, isComposing: false });
    field.value = "secret";
    field.dispatchEvent({ type: "input", inputType, isComposing: false });
    assert.equal(vault.text(), "secret");
    masked(field, vault);
  });
}

test("a selection replaced by as many bullets leaves the passphrase alone", () => {
  const { field, vault } = bound();
  field.type("abcd");
  masked(field, vault);
  field.select(1, 3);
  field.edit("insertReplacementText", { data: "••", cancelable: false });
  assert.equal(vault.text(), "abcd");
  masked(field, vault);

  field.value = "secret";
  field.dispatchEvent({ type: "input" });
  assert.equal(vault.text(), "secret");
  masked(field, vault);
});

test("a cancelled composition that leaves fewer bullets puts none into the passphrase", () => {
  const { field, vault } = bound();
  field.type("abc");
  masked(field, vault);
  field.select(0, 2);
  field.dispatchEvent({ type: "compositionstart" });
  field.value = "と•";
  field.dispatchEvent({ type: "input", inputType: "insertCompositionText", isComposing: true });
  field.value = "••";
  field.dispatchEvent({ type: "compositionend", data: "と" });
  assert.equal(vault.text(), "abc");
  masked(field, vault);
});

test("text of a composition the vault has abandoned is never stored, even when it fills the whole field", () => {
  {
    const { field, vault, api } = bound();
    field.type("ab");
    masked(field, vault);
    field.select(0, 2);
    field.dispatchEvent({ type: "compositionstart" });
    field.value = "と";
    field.dispatchEvent({ type: "input", inputType: "insertCompositionText", isComposing: true });
    api.insert("c");
    assert.equal(vault.text(), "c");
    masked(field, vault);

    field.value = "とう";
    field.dispatchEvent({ type: "input", inputType: "insertCompositionText", isComposing: true });
    assert.equal(vault.text(), "c");
    masked(field, vault);
    field.value = "とう";
    field.dispatchEvent({ type: "compositionend", data: "とう" });
    assert.equal(vault.text(), "c");
    masked(field, vault);
  }

  {
    // The browser's composition is still open even though this input says
    // isComposing false.
    const { field, vault, api } = bound();
    field.type("ab");
    masked(field, vault);
    field.select(0, 2);
    field.dispatchEvent({ type: "compositionstart" });
    field.value = "と";
    field.dispatchEvent({ type: "input", inputType: "insertCompositionText", isComposing: true });
    api.insert("c");
    assert.equal(vault.text(), "c");
    masked(field, vault);

    field.value = "とう";
    field.dispatchEvent({ type: "input", inputType: "insertCompositionText", isComposing: false });
    assert.equal(vault.text(), "c");
    masked(field, vault);
    field.value = "とう";
    field.dispatchEvent({ type: "compositionend", data: "とう" });
    assert.equal(vault.text(), "c");
    masked(field, vault);
  }

  {
    // No compositionstart ever arrived.
    const { field, vault } = bound();
    field.type("c");
    masked(field, vault);
    field.value = "とう";
    field.dispatchEvent({ type: "input", inputType: "insertCompositionText", isComposing: true });
    assert.equal(vault.text(), "c");
    masked(field, vault);
  }
});

test("the on-screen backspace and Clear end a composition", () => {
  {
    const { field, vault, api } = bound();
    field.type("ab");
    masked(field, vault);
    field.select(2);
    field.dispatchEvent({ type: "compositionstart" });
    api.deleteBackward();
    assert.equal(vault.text(), "a");
    masked(field, vault);

    field.value = "•とう";
    field.dispatchEvent({ type: "compositionend", data: "とう" });
    assert.equal(vault.text(), "a");
    masked(field, vault);
  }

  {
    const { field, vault, api } = bound();
    field.type("ab");
    masked(field, vault);
    field.select(2);
    field.dispatchEvent({ type: "compositionstart" });
    api.clear();
    assert.equal(vault.length, 0);
    masked(field, vault);

    field.value = "とうき";
    field.dispatchEvent({ type: "compositionend", data: "とうき" });
    assert.equal(vault.length, 0);
    assert.equal(field.value, "");
    masked(field, vault);
  }
});

test("a composition in a shown field stays as typed", () => {
  const { field, vault } = bound(() => false);
  field.value = "plain";
  field.dispatchEvent({ type: "compositionstart" });
  field.value = "plainと";
  field.dispatchEvent({ type: "input", inputType: "insertCompositionText", isComposing: true });
  field.dispatchEvent({ type: "compositionend", data: "と" });
  assert.equal(field.value, "plainと");
  assert.equal(vault.length, 0);
});

test("dictation after a finished composition is taken at its caret", () => {
  const { field, vault } = bound();
  field.type("ab");
  masked(field, vault);
  field.select(2);
  field.dispatchEvent({ type: "compositionstart" });
  field.value = "••と";
  field.dispatchEvent({ type: "compositionend", data: "と" });
  assert.equal(vault.text(), "abと");
  masked(field, vault);

  field.select(3);
  field.dispatchEvent({ type: "beforeinput", inputType: "insertCompositionText", data: "x", cancelable: false, isComposing: false });
  field.value = "•••x";
  field.dispatchEvent({ type: "input", inputType: "insertCompositionText", isComposing: false });
  assert.equal(vault.text(), "abとx");
  masked(field, vault);
});

test("a stored passphrase loaded after a composition beforeinput leaves no caret for the next fill", () => {
  const { field, vault, api } = bound();
  field.type("ab");
  field.select(1);
  field.dispatchEvent({ type: "beforeinput", inputType: "insertFromComposition", data: "x", cancelable: true, isComposing: false });
  api.setBytes(new TextEncoder().encode("newpass"));
  field.value = "secret";
  field.dispatchEvent({ type: "input", inputType: "insertFromComposition", isComposing: false });
  assert.equal(vault.text(), "secret");
  masked(field, vault);
});

test("with no caret saved, a value holding the mask over a non-empty vault is not taken as the passphrase", () => {
  const { field, vault } = bound();
  field.type("ab");
  field.value = "•z•";
  field.dispatchEvent({ type: "input", inputType: "insertReplacementText" });
  assert.equal(vault.text(), "ab");
  masked(field, vault);
  // Into an empty field nothing was masked, so a bullet is the source's own.
  const empty = bound();
  empty.field.value = "a•b";
  empty.field.dispatchEvent({ type: "input", inputType: "insertText" });
  assert.equal(empty.vault.text(), "a•b");
});

// Red-team F5: a prevented beforeinput (Enter, Ctrl+Z) used to return with
// `pending` still holding the caret. The next edit the browser makes by
// itself — an autofill, a password manager, an Android-IME commit — arrives
// as `input` with no beforeinput and was spliced into the vault at those
// stale indices instead of replacing it: an autofilled "secret" became
// "aecreb" while the mask showed the expected six bullets.
test("a prevented Enter or undo leaves no stale caret for the next browser edit", () => {
  const { field, vault } = bound();
  field.type("ab");
  field.select(1);
  assert.equal(field.edit("insertParagraph"), false, "Enter is prevented: a single-line field");
  assert.equal(vault.text(), "ab");
  // A password manager fills the field: an input event with no beforeinput.
  field.value = "secret";
  field.dispatchEvent({ type: "input", inputType: "insertText" });
  assert.equal(vault.text(), "secret");
  masked(field, vault);
  field.select(2);
  assert.equal(field.edit("historyUndo"), false, "undo is prevented: the browser's history holds nothing");
  assert.equal(vault.text(), "secret");
  field.value = "hunter2";
  field.dispatchEvent({ type: "input", inputType: "insertText" });
  assert.equal(vault.text(), "hunter2");
  masked(field, vault);
  assert.ok(!vault.text().includes(VAULT_MASK), "a mask bullet must never enter the vault");
});

test("an edit the browser will not let a page cancel is moved into the vault", () => {
  const { field, vault } = bound();
  field.type("ab");
  field.select(1);
  field.edit("insertText", { data: "🔑", cancelable: false });
  assert.equal(vault.text(), "a🔑b");
  masked(field, vault);
  field.select(2);
  field.edit("deleteContentBackward", { cancelable: false });
  assert.equal(vault.text(), "ab");
  masked(field, vault);
});

test("a value set by script becomes the passphrase", () => {
  const { field, vault } = bound();
  field.value = "TREZOR";
  field.dispatchEvent({ type: "input", inputType: "insertText" });
  assert.equal(vault.text(), "TREZOR");
  masked(field, vault);
  field.value = "";
  field.dispatchEvent({ type: "input" });
  assert.equal(vault.length, 0);
});

test("the on-screen keyboard types through the vault", () => {
  const { field, vault, api } = bound();
  for (const key of "aA1! ") api.insert(key);
  api.deleteBackward();
  assert.equal(vault.text(), "aA1!");
  masked(field, vault);
  assert.equal(field.selectionStart, 4);
});

test("inactive, the field is ordinary; switching over moves the text, and back", () => {
  let active = true;
  const { field, vault, api } = bound(() => active);
  field.type("words");
  active = false;
  api.unmask();
  assert.equal(field.value, "words");
  assert.equal(vault.length, 0);
  field.type(" more");
  assert.equal(field.value, "words more", "inactive, typing must reach the field");
  api.setBytes(utf8("stored words"));
  assert.equal(field.value, "stored words");
  assert.equal(vault.length, 0, "a stored passphrase shown while inactive stayed in the vault");
  field.value = "words more";
  active = true;
  api.mask();
  assert.equal(vault.text(), "words more");
  masked(field, vault);
});

test("a stored passphrase is shown as bullets, and clearing empties both", () => {
  const { field, vault, api } = bound();
  api.setBytes(utf8("stored 🔑"));
  assert.equal(vault.text(), "stored 🔑");
  masked(field, vault);
  api.clear();
  assert.equal(vault.length, 0);
  assert.equal(field.value, "");
});

// Deep sweep of cb18b09 (Muse Spark, GLM 5.3, DeepSeek V4.1; confirmed by
// Claude): vault.setBytes clears the vault FIRST and then throws on invalid
// UTF-8, and the field API's setBytes let the throw skip its render — the
// field kept showing the previous passphrase's mask (or text) over an empty
// vault, so the screen said a passphrase was set while derivation used the
// empty one. A refusal must empty the field with the vault.
test("a refused setBytes empties the field with the vault", () => {
  const { field, vault, api } = bound();
  api.setBytes(utf8("stored 🔑"));
  masked(field, vault);
  assert.throws(() => api.setBytes(Uint8Array.of(0xff)), /not valid UTF-8/);
  assert.equal(vault.length, 0);
  assert.equal(field.value, "", "the field must not keep the previous mask over an empty vault");
  // Inactive (plain) mode: the field held the passphrase as text.
  const plain = bound(() => false);
  plain.api.setBytes(utf8("stored words"));
  assert.equal(plain.field.value, "stored words");
  assert.throws(() => plain.api.setBytes(Uint8Array.of(0xff)), /not valid UTF-8/);
  assert.equal(plain.vault.length, 0);
  assert.equal(plain.field.value, "", "the field must not keep the previous text over an empty vault");
});

// BIP39: PBKDF2-HMAC-SHA512(NFKD(mnemonic), NFKD("mnemonic" + passphrase)).
const MNEMONIC = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const TREZOR_SEED = "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04";

test("the seed from passphrase bytes equals the seed from its text", () => {
  assert.equal(hex(mnemonicToSeedSync(MNEMONIC, utf8("TREZOR"))), TREZOR_SEED);
  assert.equal(hex(mnemonicToSeedSync(MNEMONIC, "TREZOR")), TREZOR_SEED);
  assert.equal(hex(mnemonicToSeedSync(MNEMONIC, new Uint8Array(0))), hex(scureSeed(MNEMONIC, "")));
  // Non-ASCII: composed and decomposed forms are one passphrase after NFKD.
  const composed = "café Grüße 東京", decomposed = composed.normalize("NFD");
  const expected = hex(scureSeed(MNEMONIC, composed));
  assert.equal(hex(mnemonicToSeedSync(MNEMONIC, utf8(composed))), expected);
  assert.equal(hex(mnemonicToSeedSync(MNEMONIC, utf8(decomposed))), expected);
});

// A leading U+FEFF is passphrase content, not a byte-order mark: NFKD keeps
// it, so the salt built from the passphrase's UTF-8 bytes must be the salt
// built from its text, and both must match the reference implementation,
// which hashes the BOM (audit C2-E). The byte path decodes the stored bytes
// once to normalize them; a default TextDecoder would strip the leading
// EF BB BF and derive a different wallet than the text path (and than
// Electrum and other NFKD keepers) for the same typed passphrase.
test("a leading U+FEFF in a passphrase is hashed, by bytes and by text alike", () => {
  const passphrase = "\uFEFFcorrect horse battery staple";
  const expected = hex(scureSeed(MNEMONIC, passphrase));
  assert.equal(hex(mnemonicToSeedSync(MNEMONIC, passphrase)), expected, "the text path keeps U+FEFF");
  assert.equal(hex(mnemonicToSeedSync(MNEMONIC, utf8(passphrase))), expected, "the byte path keeps U+FEFF");
  assert.notEqual(expected, hex(scureSeed(MNEMONIC, passphrase.slice(1))), "U+FEFF is hashed, not silently dropped");
});

// The key-file export writes the passphrase as text through
// hodlPassphraseText (app.js), and an imported key re-derives from that
// text. If the text loses a leading U+FEFF the export → import round trip
// opens a different wallet than the one on screen (#856 review): the slice
// below runs the shipping helpers from app.js, not a copy.
test("a U+FEFF-leading passphrase survives the key-file text seam", () => {
  const root = dirname(dirname(fileURLToPath(import.meta.url)));
  const app = readFileSync(join(root, "src/js/app.js"), "utf8");
  const slice = (name, next) => app.slice(app.indexOf(`function ${name}(`), app.indexOf(`function ${next}(`));
  const context = { TextDecoder };
  runInNewContext(slice("hodlTypedText", "hodlResultPassphrase") + slice("hodlPassphraseText", "hodlStorePassphrase"), context);
  const passphrase = "\uFEFFcorrect horse battery staple";
  const bytes = utf8(passphrase);
  const exportedText = context.hodlPassphraseText(bytes); // export: bytes → text
  assert.equal(exportedText, passphrase, "the exported text keeps the leading U+FEFF");
  const expected = hex(scureSeed(MNEMONIC, passphrase));
  assert.equal(hex(mnemonicToSeedSync(MNEMONIC, bytes)), expected, "the wallet the Key tab derives");
  assert.equal(hex(mnemonicToSeedSync(MNEMONIC, utf8(exportedText))), expected, "the wallet after export → import");
});

// Audit L9 ledger (input-parsing pass): setBytes decoded UTF-8 leniently —
// overlong forms, surrogates, code points past U+10FFFF, truncated sequences
// and stray continuation bytes were all silently accepted, and the poisoned
// store later made text() throw a RangeError. No live path feeds malformed
// bytes today; the hardening makes setBytes refuse them, so the vault's
// invariant (bytes() is the standard encoding of what text() returns) holds
// by validation, not by luck. Expected values are the WHATWG encoding rules:
// overlong forms, surrogates D800-DFFF and code points above U+10FFFF are
// not valid UTF-8.
test("setBytes refuses malformed UTF-8 instead of poisoning the store (audit L9)", () => {
  const rejects = (hexBytes, why) => {
    const vault = new PassphraseVault();
    vault.setText("keep");
    assert.throws(() => vault.setBytes(hexBytes()), why);
    assert.equal(vault.length, 0, `${why}: a refusal leaves the vault empty, not stale`);
  };
  // Overlong 2/3/4-byte encodings of '/'.
  rejects(() => Uint8Array.of(0xc0, 0xaf), "overlong 2-byte form");
  rejects(() => Uint8Array.of(0xe0, 0x80, 0xaf), "overlong 3-byte form");
  rejects(() => Uint8Array.of(0xf0, 0x80, 0x80, 0xaf), "overlong 4-byte form");
  // Surrogate range D800-DFFF and past U+10FFFF.
  rejects(() => Uint8Array.of(0xed, 0xa0, 0x80), "a UTF-8-encoded surrogate is not a code point");
  rejects(() => Uint8Array.of(0xf4, 0x90, 0x80, 0x80), "above U+10FFFF");
  // Structure errors.
  rejects(() => Uint8Array.of(0xc3), "a truncated sequence");
  rejects(() => Uint8Array.of(0xc3, 0x28), "a broken continuation byte");
  rejects(() => Uint8Array.of(0xf5, 0x80, 0x80, 0x80), "a lead byte beyond 0xf4");
  rejects(() => Uint8Array.of(0x80), "a stray continuation byte");
  // A lead byte that is not a legal start: 0x80-0xBF is a continuation,
  // 0xC0/0xC1 is always overlong, and 0xF5-0xFF starts past U+10FFFF (or a
  // 5/6-byte form). `9f bf` used to decode as U+07FF.
  rejects(() => Uint8Array.of(0x9f, 0xbf), "a continuation byte in the lead position");
  rejects(() => Uint8Array.of(0xbf, 0xbf), "a downward-range lead byte");
  rejects(() => Uint8Array.of(0xc1, 0xbf), "0xC1 can only spell an overlong form");
  rejects(() => Uint8Array.of(0xf9, 0xbf, 0xbf, 0xbf), "a lead byte beyond 0xf4");
  rejects(() => Uint8Array.of(0xfc, 0x80, 0x80, 0x80), "a 6-byte-form lead byte");
  // Canonical multi-byte input still round-trips through bytes() and text().
  const vault = new PassphraseVault();
  vault.setBytes(Uint8Array.of(0xc3, 0xa9));
  assert.equal(vault.text(), "\u00e9", "a canonical 2-byte form must still be accepted");
  vault.setBytes(utf8("Grüße 🔑"));
  assert.equal(vault.text(), "Grüße 🔑");
  assert.equal(hex(vault.bytes()), hex(utf8("Grüße 🔑")));
});

// The vault's ENTRY paths take DOM strings, and a Windows WTF-16 clipboard
// can deliver a lone surrogate. The intake used to store it as a code point,
// bytes() then emitted the WTF-8 form (ED A0 80), and the strict setBytes
// refused the vault's own bytes — uncaught, out of hodlShowStoredPassphrase
// during a tab restore (app.js). TextEncoder's contract is the authority the
// rest of the app already runs on: a lone surrogate encodes as U+FFFD
// (EF BF BD), so the intake substitutes it and bytes() only ever produces
// what setBytes accepts (Kimi K3's follow-up review on audit L9).
test("lone surrogates never enter the vault: the intake matches TextEncoder's contract", () => {
  // Array.from splits an unpaired surrogate into its own point and joins a
  // pair into one, so anything surrogate-shaped at intake is unpaired.
  const vault = new PassphraseVault();
  vault.setText("a\uD800b");
  assert.equal(vault.length, 3, "the lone surrogate is one stored point");
  assert.equal(hex(vault.bytes()), hex(utf8("a\uFFFDb")), "bytes() encodes U+FFFD, never the WTF-8 form");
  assert.equal(vault.text(), "a\uFFFDb");
  assert.doesNotThrow(() => vault.setBytes(vault.bytes()), "the vault must consume its own bytes()");
  assert.equal(vault.text(), "a\uFFFDb", "the round trip through bytes() preserves the store");
  // The same contract on replace(), the typing / paste / composition path.
  const pasted = new PassphraseVault();
  pasted.setText("keep");
  pasted.replace(4, 4, "\uDEAD");
  assert.equal(hex(pasted.bytes()), hex(utf8("keep\uFFFD")), "a surrogate pasted mid-text");
  assert.doesNotThrow(() => pasted.setBytes(pasted.bytes()));
  assert.equal(pasted.text(), "keep\uFFFD");
});

// The decode accumulates the passphrase as code points before the store is
// touched; the success path zeroes that array, so a refusal must not abandon
// the decoded-so-far bytes un-wiped. Wipe discipline here is checked at the
// source, as the residue guards do (the array is a local — its state is not
// observable from outside).
test("every setBytes refusal wipes the code points decoded so far (source guard)", () => {
  const source = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "..", "src/js/passphrase-vault.js"), "utf8");
  const setBytes = source.slice(source.indexOf("setBytes(bytes)"), source.indexOf("get isAscii"));
  assert.ok(setBytes.includes("setBytes(bytes)"), "the setBytes source was found");
  assert.match(setBytes, /catch/, "the decode loop has no refusal path that wipes points");
  assert.equal((setBytes.match(/points\.fill\(0\)/g) || []).length, 2, "exactly the success path and the refusal path zero points");
});

// Red-team runs on PR #1087: bytes() must hand the caller its own array.
// Callers wipe it after use (hodlPassphraseHasLineBreak in app.js does
// `held.fill(0)` in a finally), so an array backed by the vault's own store
// would erase the passphrase and change the wallet. The expected encoding is
// Node's TextEncoder, the standard UTF-8, not the code under test.
test("bytes() returns a fresh array the caller owns: wiping it never touches the vault", () => {
  const text = "Grüße 🔑\n";
  const vault = new PassphraseVault();
  vault.setText(text);
  const expected = hex(utf8(text));
  const a = vault.bytes();
  assert.ok(a instanceof Uint8Array, "bytes() returns a Uint8Array");
  assert.equal(hex(a), expected);
  a.fill(0);
  assert.equal(hex(vault.bytes()), expected, "wiping the returned array changed the vault's bytes");
  assert.equal(vault.text(), text, "wiping the returned array changed the vault's text");
  assert.equal(vault.length, [...text].length);
  // Two calls must not share an array, nor a buffer: a second view over the
  // same bytes would be wiped by the first caller's fill(0) just the same.
  const b = vault.bytes(), c = vault.bytes();
  assert.notEqual(b, c, "two calls must not hand out the same array");
  assert.notEqual(b.buffer, c.buffer, "two calls must not share a buffer");
  b.fill(0);
  assert.equal(hex(c), expected, "wiping one returned array changed another");
  assert.equal(hex(vault.bytes()), expected);
  assert.equal(vault.text(), text);
});

// A paste from EntropyLab's own clipboard tells the page's listeners, as an
// edit would; restoring a stored passphrase stays silent. In plain mode the
// announcement comes after the text is in the field.
test("setBytes announces one input event only when asked to notify", (t) => {
  // Node has no InputEvent; the vault uses it when the browser has it.
  const saved = Object.getOwnPropertyDescriptor(globalThis, "InputEvent");
  globalThis.InputEvent = class extends Event { constructor(type, init = {}) { super(type, init); this.inputType = init.inputType; } };
  t.after(() => { if (saved) Object.defineProperty(globalThis, "InputEvent", saved); else delete globalThis.InputEvent; });
  for (const active of [() => true, () => false]) {
    const { field, vault, api } = bound(active);
    api.setBytes(new TextEncoder().encode("restored"));
    assert.deepEqual(field.events, [], "a restored passphrase is not announced");
    let seen = null;
    field.addEventListener("input", (event) => { seen = { inputType: event.inputType, value: field.value }; });
    api.setBytes(new TextEncoder().encode("pasted"), { notify: true });
    assert.deepEqual(field.events, ["input"]);
    assert.equal(seen.inputType, "insertFromPaste");
    if (active()) {
      assert.equal(vault.text(), "pasted");
      masked(field, vault);
    } else {
      assert.equal(seen.value, "pasted", "the listener sees the text already in the field");
    }
  }
});

// A paste or drop made only of another field's mask is not a passphrase. The
// opted-in fields refuse it without touching the vault, value or selection;
// mixed text is still entered, with a notice containing only its code and the
// single bullet found. Expected results are the stated mask-paste contract.
const maskBound = (active = () => true) => {
  const field = new FakeField(), vault = new PassphraseVault(), notices = [];
  const api = bindVaultField(field, vault, { active, onMaskPaste: (notice) => notices.push(notice) });
  return { field, vault, api, last: () => notices.length ? notices[notices.length - 1] : null };
};
const maskFieldState = (field, vault) => ({
  text: vault.text(), length: vault.length, value: field.value,
  start: field.selectionStart, end: field.selectionEnd,
});

for (const [text, char] of [
  ["•", "•"], ["••••", "•"], [" •••• ", "•"], ["●●●", "●"], ["****", "*"], ["****\n", "*"],
]) {
  for (const inputType of ["insertFromPaste", "insertFromDrop"]) {
    test(`${inputType} of ${JSON.stringify(text)} is refused over a selection and into an empty box`, () => {
      for (const empty of [false, true]) {
        const { field, vault, last } = maskBound();
        if (!empty) {
          field.type("keep");
          field.select(1, 3);
        }
        const before = maskFieldState(field, vault);
        assert.equal(field.edit(inputType, { paste: text }), false);
        assert.deepEqual(maskFieldState(field, vault), before, "a refusal changes neither the secret nor the selection");
        assert.deepEqual(last(), { code: "mask-paste-refused", char });
      }
    });
  }
}

test("the paste and drop events themselves refuse a mask in masked and shown modes", () => {
  for (const active of [true, false]) {
    for (const type of ["paste", "drop"]) {
      const { field, vault, last } = maskBound(() => active);
      if (active) field.type("keep");
      else field.value = "keep";
      field.select(1, 3);
      const before = maskFieldState(field, vault), transfer = { getData: () => " •••• " };
      assert.equal(field.dispatchEvent({ type, cancelable: true, clipboardData: transfer, dataTransfer: transfer }), false);
      assert.deepEqual(maskFieldState(field, vault), before);
      assert.deepEqual(last(), { code: "mask-paste-refused", char: "•" });
    }
  }
});

test("deleting with a selection removes the selection and nothing else", () => {
  for (const type of [
    "deleteContentBackward", "deleteContentForward", "deleteWordBackward", "deleteWordForward",
    "deleteSoftLineBackward", "deleteSoftLineForward", "deleteHardLineBackward", "deleteHardLineForward",
    "deleteByCut", "deleteByDrag",
  ]) {
    const { field, vault } = bound();
    field.type("abcdef");
    field.select(2, 4);
    assert.equal(field.edit(type), false, type);
    assert.equal(vault.text(), "abef", type);
    masked(field, vault);
    assert.equal(field.selectionStart, 2, type);
    assert.equal(field.selectionEnd, 2, type);
  }
});

test("deleting at a caret", () => {
  const backward = ["deleteContentBackward", "deleteWordBackward", "deleteSoftLineBackward", "deleteHardLineBackward"];
  const forward = ["deleteContentForward", "deleteWordForward", "deleteSoftLineForward", "deleteHardLineForward"];
  const cases = [
    [backward[0], "acdef", 1],
    [forward[0], "abdef", 2],
    ...backward.slice(1).map((type) => [type, "cdef", 0]),
    ...forward.slice(1).map((type) => [type, "ab", 2]),
    ["deleteByCut", "abcdef", 2],
    ["deleteByDrag", "abcdef", 2],
  ];
  for (const [type, text, caret] of cases) {
    const { field, vault } = bound();
    field.type("abcdef");
    field.select(2);
    assert.equal(field.edit(type), false, type);
    assert.equal(vault.text(), text, type);
    masked(field, vault);
    assert.equal(field.selectionStart, caret, type);
    assert.equal(field.selectionEnd, caret, type);
  }
  for (const [types, at] of [[backward, 0], [forward, 6]]) {
    for (const type of types) {
      const { field, vault } = bound();
      field.type("abcdef");
      field.select(at);
      const before = maskFieldState(field, vault);
      assert.equal(field.edit(type), false, type);
      assert.deepEqual(maskFieldState(field, vault), before, type);
    }
  }
});

test("Enter, undo and formatting over a selection change nothing", () => {
  for (const type of ["insertLineBreak", "insertParagraph", "historyUndo", "historyRedo", "formatBold", "formatItalic"]) {
    const { field, vault } = bound();
    field.type("abcdef");
    field.select(2, 4);
    const before = maskFieldState(field, vault);
    assert.equal(field.edit(type), false, type);
    assert.deepEqual(maskFieldState(field, vault), before, type);
  }
});

test("an edit that cannot be cancelled is left to the browser and heard once", () => {
  const { field, vault } = bound();
  field.type("ab");
  field.select(1);
  const inputCount = field.events.filter((type) => type === "input").length;
  assert.equal(field.edit("insertText", { data: "X", cancelable: false }), true);
  assert.equal(vault.text(), "aXb");
  masked(field, vault);
  assert.equal(field.selectionStart, 2);
  assert.equal(field.selectionEnd, 2);
  assert.equal(field.events.filter((type) => type === "input").length, inputCount + 1);
  assert.deepEqual(field.events.slice(-2), ["beforeinput", "input"]);
});

test("an insert that carries no text", () => {
  for (const hasDataTransfer of [true, false]) {
    for (const [start, end] of [[2, 2], [2, 4]]) {
      const { field, vault } = bound();
      field.type("abcdef");
      field.select(start, end);
      const before = maskFieldState(field, vault);
      const event = {
        type: "beforeinput", inputType: "insertText", data: null,
        cancelable: true, isComposing: false,
        ...(hasDataTransfer ? { dataTransfer: null } : {}),
      };
      assert.equal(field.dispatchEvent(event), false);
      if (start === end) {
        assert.deepEqual(maskFieldState(field, vault), before);
        continue;
      }
      assert.equal(vault.text(), "abef");
      masked(field, vault);
      assert.equal(field.selectionStart, 2);
      assert.equal(field.selectionEnd, 2);
    }
  }

  const { field, vault } = bound();
  field.type("ab");
  field.select(1);
  const requested = [];
  const dataTransfer = {
    getData: (kind) => {
      requested.push(kind);
      return kind === "text/plain" ? "XY" : "WRONG";
    },
  };
  assert.equal(field.dispatchEvent({
    type: "beforeinput", inputType: "insertFromPaste", data: null,
    dataTransfer, cancelable: true, isComposing: false,
  }), false);
  assert.deepEqual(requested, ["text/plain"]);
  assert.equal(vault.text(), "aXYb");
  masked(field, vault);
  assert.equal(field.selectionStart, 3);
  assert.equal(field.selectionEnd, 3);
});

test("a paste with its text in beforeinput is taken over, not left to the browser", () => {
  const { field, vault, last } = maskBound();
  field.type("abcdef");
  field.select(1, 5);
  const eventCount = field.events.length;
  assert.equal(field.edit("insertFromPaste", { paste: "XY" }), false);
  assert.equal(vault.text(), "aXYf");
  masked(field, vault);
  assert.equal(field.selectionStart, 3);
  assert.equal(field.selectionEnd, 3);
  assert.deepEqual(field.events.slice(eventCount), ["beforeinput", "input"]);
  assert.deepEqual(last(), null);
});

test("a shown field's notice comes from beforeinput alone", () => {
  for (const inputType of ["insertFromPaste", "insertFromDrop"]) {
    const { field, vault, last } = maskBound(() => false);
    field.value = "keep";
    field.select(0, 4);
    assert.equal(field.edit(inputType, { paste: "a•b" }), true);
    assert.equal(vault.text(), "");
    assert.equal(field.value, "a•b");
    assert.equal(field.selectionStart, 3);
    assert.equal(field.selectionEnd, 3);
    assert.deepEqual(field.events, ["beforeinput", "input"]);
    assert.deepEqual(last(), { code: "mask-char-in-paste", char: "•" });
  }
});

test("beforeinput without data keeps what the paste event knew", () => {
  const { field, vault, last } = maskBound(() => false);
  field.value = "keep";
  field.select(0, 4);
  assert.equal(field.dispatchEvent({
    type: "paste", cancelable: true,
    clipboardData: { getData: () => "a•b" },
  }), true);
  assert.equal(pasteWithoutData(field, "a•b", true), true);
  assert.equal(vault.text(), "");
  assert.equal(field.value, "a•b");
  assert.equal(field.selectionStart, 3);
  assert.equal(field.selectionEnd, 3);
  assert.deepEqual(field.events, ["paste", "beforeinput", "input"]);
  assert.deepEqual(last(), { code: "mask-char-in-paste", char: "•" });
});

test("a mask pasted into a shown field that cannot be cancelled is rolled back from beforeinput alone", () => {
  const { field, vault, last } = maskBound(() => false);
  field.value = "keep";
  field.select(1, 3);
  assert.equal(field.edit("insertFromPaste", { paste: "••••", cancelable: false }), true);
  assert.equal(vault.text(), "");
  assert.equal(field.value, "keep");
  assert.equal(field.selectionStart, 1);
  assert.equal(field.selectionEnd, 3);
  assert.deepEqual(field.events, ["beforeinput", "input"]);
  assert.deepEqual(last(), { code: "mask-paste-refused", char: "•" });
});

test("only an ordinary cancelable edit ends an open composition", () => {
  for (const isComposing of [true, false]) {
    for (const inputType of ["insertCompositionText", "insertText"]) {
      for (const cancelable of [true, false]) {
        const label = JSON.stringify({ isComposing, inputType, cancelable });
        const { field, vault } = bound();
        field.type("ab");
        field.select(1);
        field.dispatchEvent({ type: "compositionstart" });
        field.value = "•ka•";
        field.select(3);
        const eventCount = field.events.length;
        const proceed = field.dispatchEvent({
          type: "beforeinput", inputType, data: "z", cancelable, isComposing,
        });
        if (!isComposing && inputType === "insertText" && cancelable) {
          assert.equal(proceed, false, label);
          assert.equal(vault.text(), "azb", label);
          masked(field, vault);
          assert.equal(field.selectionStart, 2, label);
          assert.equal(field.selectionEnd, 2, label);
          assert.deepEqual(field.events.slice(eventCount), ["beforeinput", "input"], label);
          continue;
        }
        assert.equal(proceed, true, label);
        assert.equal(vault.text(), "ab", label);
        assert.equal(field.value, "•ka•", label);
        assert.equal(field.selectionStart, 3, label);
        assert.equal(field.selectionEnd, 3, label);
        assert.deepEqual(field.events.slice(eventCount), ["beforeinput"], label);
        field.dispatchEvent({ type: "compositionend", data: "ka" });
        assert.equal(vault.text(), "akab", label);
        masked(field, vault);
        assert.equal(field.selectionStart, 3, label);
        assert.equal(field.selectionEnd, 3, label);
        assert.deepEqual(field.events.slice(eventCount), ["beforeinput", "compositionend", "input"], label);
      }
    }
  }
});

test("without a notice callback the box refuses no paste", () => {
  for (const type of ["paste", "drop"]) {
    const { field, vault } = bound();
    field.type("keep");
    field.select(1, 3);
    const before = maskFieldState(field, vault);
    const transfer = { getData: () => "••••" };
    const event = { type, cancelable: true };
    if (type === "paste") event.clipboardData = transfer;
    else event.dataTransfer = transfer;
    assert.equal(field.dispatchEvent(event), true, type);
    assert.deepEqual(maskFieldState(field, vault), before, type);
  }
});

test("the paste and drop events ask only for plain text", () => {
  for (const type of ["paste", "drop"]) {
    const { field, vault, last } = maskBound();
    field.type("keep");
    field.select(1, 3);
    const before = maskFieldState(field, vault), requested = [];
    const transfer = {
      getData: (kind) => {
        requested.push(kind);
        return kind === "text/plain" ? "••••" : "WRONG";
      },
    };
    const event = { type, cancelable: true };
    if (type === "paste") event.clipboardData = transfer;
    else event.dataTransfer = transfer;
    assert.equal(field.dispatchEvent(event), false, type);
    assert.deepEqual(requested, ["text/plain"], type);
    assert.deepEqual(maskFieldState(field, vault), before, type);
    assert.deepEqual(last(), { code: "mask-paste-refused", char: "•" }, type);
  }
});

test("a paste event without text saves no caret", () => {
  for (const clipboardData of [{ getData: () => "" }, null]) {
    const { field, vault, last } = maskBound();
    field.type("keep");
    field.select(2);
    assert.equal(field.dispatchEvent({ type: "paste", cancelable: true, clipboardData }), true);
    field.value = "••Z••";
    field.dispatchEvent({ type: "input" });
    assert.equal(vault.text(), "keep");
    masked(field, vault);
    assert.equal(field.selectionStart, 2);
    assert.equal(field.selectionEnd, 2);
    assert.deepEqual(field.events.slice(-2), ["paste", "input"]);
    assert.deepEqual(last(), null);
  }
});

test("mixed pasted and dropped text is entered exactly, and only bullets produce a notice", () => {
  for (const [text, char] of [
    ["ab•cd", "•"], ["●pass", "●"], ["pa**word", null], ["* *", null], ["•●", "•"], ["•*", "•"],
  ]) {
    const { field, vault, last } = maskBound();
    field.edit("insertFromPaste", { paste: text });
    assert.equal(vault.text(), text);
    masked(field, vault);
    assert.deepEqual(last(), char ? { code: "mask-char-in-paste", char } : null);
    if (text === "ab•cd") {
      // In particular, no pasted character other than the bullet is retained.
      assert.deepEqual(Object.keys(last()).sort(), ["char", "code"]);
      assert.deepEqual(last(), { code: "mask-char-in-paste", char: "•" });
    }
  }
  const dropped = maskBound();
  dropped.field.edit("insertFromDrop", { paste: "●pass" });
  assert.equal(dropped.vault.text(), "●pass");
  assert.deepEqual(dropped.last(), { code: "mask-char-in-paste", char: "●" });
});

test("typing, the on-screen keyboard, dictation and a restore keep bullets without a mask-paste notice", () => {
  const routes = maskBound();
  routes.field.edit("insertFromPaste", { paste: "ab•cd" });
  assert.deepEqual(routes.last(), { code: "mask-char-in-paste", char: "•" });
  routes.field.type("••••");
  assert.equal(routes.vault.text(), "ab•cd" + "•".repeat(4));
  assert.equal(routes.last(), null, "typing clears the old notice and creates none");
  routes.api.insert("•");
  assert.equal(routes.vault.text(), "ab•cd" + "•".repeat(5));
  assert.equal(routes.last(), null);

  const dictation = maskBound();
  dictation.field.type("ab");
  dictation.field.select(1);
  dictation.field.dispatchEvent({ type: "beforeinput", inputType: "insertFromComposition", data: "•", cancelable: false, isComposing: false });
  dictation.field.value = "•••";
  dictation.field.setSelectionRange(2, 2);
  dictation.field.dispatchEvent({ type: "input", inputType: "insertFromComposition", isComposing: false });
  assert.equal(dictation.vault.text(), "a•b");
  assert.equal(dictation.last(), null);

  const restored = maskBound();
  restored.api.setBytes(utf8("••••"));
  assert.equal(restored.vault.text(), "••••");
  assert.equal(restored.last(), null);
  masked(restored.field, restored.vault);
});

// A browser can omit beforeinput's data. It must be allowed to make the edit
// so the input handler can read the inserted text once; a mask-only edit is
// then rolled back from the untouched vault and saved selection.
const pasteWithoutData = (field, text, cancelable) => {
  const { selectionStart: start, selectionEnd: end } = field;
  const proceed = field.dispatchEvent({
    type: "beforeinput", inputType: "insertFromPaste", data: null,
    dataTransfer: null, cancelable, isComposing: false,
  });
  if (!proceed) return false;
  field.value = field.value.slice(0, start) + text + field.value.slice(end);
  field.setSelectionRange(start + text.length, start + text.length);
  field.dispatchEvent({ type: "input", inputType: "insertFromPaste" });
  return true;
};

test("a paste without beforeinput data is screened by the input fallback", () => {
  const accepted = maskBound();
  assert.equal(pasteWithoutData(accepted.field, "ab•cd", true), true, "the browser's edit must not be cancelled as empty text");
  assert.equal(accepted.vault.text(), "ab•cd");
  assert.deepEqual(accepted.last(), { code: "mask-char-in-paste", char: "•" });

  const refused = maskBound();
  refused.field.type("keep");
  refused.field.select(1, 3);
  const before = maskFieldState(refused.field, refused.vault);
  assert.equal(pasteWithoutData(refused.field, " •••• ", false), true);
  assert.deepEqual(maskFieldState(refused.field, refused.vault), before);
  assert.deepEqual(refused.last(), { code: "mask-paste-refused", char: "•" });
});

const datalessBeforeinput = (field, inputType, cancelable) => field.dispatchEvent({
  type: "beforeinput", inputType, data: null,
  dataTransfer: null, cancelable, isComposing: false,
});

for (const inputType of ["insertFromPaste", "insertFromDrop"]) {
  for (const cancelable of [true, false]) {
    test(`a dataless ${inputType} (cancelable ${cancelable}) that never happens leaves no stale caret`, () => {
      const { field, vault } = maskBound();
      field.type("keep");
      field.select(1, 3);
      datalessBeforeinput(field, inputType, cancelable);
      // No edit and no input followed. The base spliced the later fill at
      // the saved caret and stored "kecretpp".
      field.value = "secretpw";
      field.dispatchEvent({ type: "input" });
      assert.equal(vault.text(), "secretpw");
      masked(field, vault);
    });
  }
}

test("a dataless paste that never happens leaves no stale caret for a shorter fill", () => {
  const { field, vault } = maskBound();
  field.type("keep");
  field.select(1, 3);
  datalessBeforeinput(field, "insertFromPaste", true);
  // The base took the shorter value as a deletion and stored "k".
  field.value = "z";
  field.dispatchEvent({ type: "input" });
  assert.equal(vault.text(), "z");
  masked(field, vault);
});

for (const [start, end] of [[0, 0], [0, 2], [2, 4], [4, 4]]) {
  test(`a dataless paste that never happens leaves no stale caret at ${start}..${end} for a later fill`, () => {
    const { field, vault } = maskBound();
    field.type("keep");
    field.select(start, end);
    datalessBeforeinput(field, "insertFromPaste", true);
    // No edit and no input followed. A password manager fills the field.
    field.value = "secretpw";
    field.dispatchEvent({ type: "input" });
    assert.equal(vault.text(), "secretpw");
    masked(field, vault);
  });
}

test("a mixed value that does not confirm a stale paste caret is not spliced", () => {
  const { field, vault } = maskBound();
  field.type("keep");
  field.select(1, 3);
  // An uncancelable dataless yank was outside the base's mask-paste set, so
  // its all-bullet slice was not refused: the stale caret stored "k••p".
  datalessBeforeinput(field, "insertFromYank", false);
  field.value = "z•••";
  field.dispatchEvent({ type: "input" });
  assert.equal(vault.text(), "keep");
  masked(field, vault);
});

for (const [start, end, expected] of [
  [1, 3, "kXYZp"],
  [0, 0, "XYZkeep"],
  [4, 4, "keepXYZ"],
  [0, 4, "XYZ"],
]) {
  test(`a dataless paste that really happens still lands at ${start}..${end}`, () => {
    const { field, vault } = maskBound();
    field.type("keep");
    field.select(start, end);
    assert.equal(pasteWithoutData(field, "XYZ", true), true);
    assert.equal(vault.text(), expected);
    masked(field, vault);
  });
}

test("typing after a dataless paste that never happens uses its own caret", () => {
  const { field, vault } = maskBound();
  field.type("keep");
  field.select(1, 3);
  datalessBeforeinput(field, "insertFromPaste", true);
  field.select(vault.length);
  field.type("q");
  assert.equal(vault.text(), "keepq");
  masked(field, vault);
});

for (const inputType of ["insertFromYank", "insertFromPasteAsQuotation"]) {
  test(`${inputType} is screened for mask characters`, () => {
    const refused = maskBound();
    refused.field.type("keep");
    refused.field.select(1, 3);
    const before = maskFieldState(refused.field, refused.vault);
    // The base treated this as an ordinary insertion and stored "k••••p".
    assert.equal(refused.field.edit(inputType, { data: "••••" }), false);
    assert.deepEqual(maskFieldState(refused.field, refused.vault), before);
    assert.deepEqual(refused.last(), { code: "mask-paste-refused", char: "•" });

    const mixed = maskBound();
    mixed.field.type("keep");
    mixed.field.select(1, 3);
    mixed.field.edit(inputType, { data: "ab•cd" });
    assert.equal(mixed.vault.text(), "kab•cdp");
    masked(mixed.field, mixed.vault);
    assert.deepEqual(mixed.last(), { code: "mask-char-in-paste", char: "•" });

    const plain = maskBound();
    plain.field.type("keep");
    plain.field.select(1, 3);
    plain.field.edit(inputType, { data: "xy" });
    assert.equal(plain.vault.text(), "kxyp");
    masked(plain.field, plain.vault);
    assert.equal(plain.last(), null);
  });
}

test("the notifying setBytes paste route refuses a mask before touching the vault", () => {
  const refused = maskBound();
  refused.field.type("keep");
  refused.field.select(1, 3);
  const before = maskFieldState(refused.field, refused.vault);
  refused.api.setBytes(utf8("••••"), { notify: true });
  assert.deepEqual(maskFieldState(refused.field, refused.vault), before);
  assert.deepEqual(refused.last(), { code: "mask-paste-refused", char: "•" });

  const accepted = maskBound();
  accepted.api.setBytes(utf8("ab•cd"), { notify: true });
  assert.equal(accepted.vault.text(), "ab•cd");
  assert.deepEqual(accepted.last(), { code: "mask-char-in-paste", char: "•" });
  masked(accepted.field, accepted.vault);
});

test("a shown field accepts mixed pasted text, notes the bullet, and clears on its next edit", () => {
  const { field, vault, last } = maskBound(() => false);
  const transfer = { getData: () => "ab•cd" };
  assert.equal(field.dispatchEvent({ type: "paste", cancelable: true, clipboardData: transfer }), true);
  field.value = "ab•cd";
  field.dispatchEvent({ type: "input", inputType: "insertFromPaste" });
  assert.equal(field.value, "ab•cd");
  assert.equal(vault.length, 0);
  assert.deepEqual(last(), { code: "mask-char-in-paste", char: "•" });
  field.type("x");
  assert.equal(last(), null);
});

test("each passphrase box has a live mask-notice status line which clears on the next edit", () => {
  const root = dirname(dirname(fileURLToPath(import.meta.url)));
  const shell = readFileSync(join(root, "src/shell.html"), "utf8");
  for (const id of ["pass", "bip47-pass", "sp-pass", "psbt-pass", "nonce-pass"]) {
    const tag = shell.match(new RegExp(`<p[^>]*id="${id}-mask-note"[^>]*>`))?.[0];
    assert.ok(tag, `${id} has its mask-notice status line`);
    assert.match(tag, /role="status"/);
    assert.ok(tag.includes("data-vault-notice"), "the status line has its notice-code hook");
    assert.match(tag, /\shidden(?:\s|>)/, "an empty status line starts hidden");
    assert.ok(shell.indexOf(`id="${id}"`) < shell.indexOf(`id="${id}-mask-note"`), "the note follows its box");
  }

  const app = readFileSync(join(root, "src/js/app.js"), "utf8");
  const start = app.indexOf("function hodlPassphraseMaskNotice(");
  const end = app.indexOf("function hodlInitPassphraseVault(", start);
  assert.ok(start >= 0 && end > start, "the page's status-line callback was found");
  const attributes = new Map([["data-vault-notice", ""]]);
  const note = {
    hidden: true, textContent: "",
    setAttribute: (name, value) => attributes.set(name, String(value)),
    getAttribute: (name) => attributes.get(name) ?? null,
  };
  const context = {
    document: { getElementById: (id) => id === "pass-mask-note" ? note : null },
    hodlT: (text) => text,
    hodlTText: (text, { char }) => text.replace("{char}", char),
  };
  runInNewContext(app.slice(start, end), context);
  const field = new FakeField(), vault = new PassphraseVault();
  field.id = "pass";
  bindVaultField(field, vault, { onMaskPaste: (notice) => context.hodlPassphraseMaskNotice(field, notice) });
  field.edit("insertFromPaste", { paste: "ab•cd" });
  assert.equal(note.hidden, false);
  assert.equal(note.getAttribute("data-vault-notice"), "mask-char-in-paste");
  field.type("x");
  assert.equal(note.hidden, true);
  assert.equal(note.textContent, "");
  assert.equal(note.getAttribute("data-vault-notice"), "");
});

// A paste/drop caret is only usable while the field still confirms it. An
// event that carried no text (an image, or no transfer) saves nothing, and a
// later value set by script is the whole passphrase, never a splice at that
// stale caret.
for (const type of ["paste", "drop"]) {
  for (const [kind, transfer] of [["empty", { getData: () => "" }], ["missing", null]]) {
    test(`a ${type} event with ${kind} text leaves no caret for a later script fill`, () => {
      const { field, vault } = maskBound();
      field.type("keep");
      field.select(vault.length);
      field.dispatchEvent({ type, cancelable: true, clipboardData: transfer, dataTransfer: transfer });
      field.value = "secretpw";
      field.dispatchEvent({ type: "input" });
      assert.equal(vault.text(), "secretpw");
      masked(field, vault);
    });
  }
}

test("a text-carrying paste with no edit leaves no caret for a later script fill", () => {
  const { field, vault } = maskBound();
  field.type("keep");
  field.select(vault.length);
  const transfer = { getData: () => "abc" };
  field.dispatchEvent({ type: "paste", cancelable: true, clipboardData: transfer });
  // No edit followed the paste event. A password manager then sets the value.
  field.value = "secretpw";
  field.dispatchEvent({ type: "input" });
  assert.equal(vault.text(), "secretpw");
  masked(field, vault);
});

test("a drop at the old caret is not spliced when the browser dropped elsewhere", () => {
  const { field, vault } = maskBound();
  field.type("keep");
  field.select(4);
  const transfer = { getData: () => "abc" };
  field.dispatchEvent({ type: "drop", cancelable: true, dataTransfer: transfer });
  // Without beforeinput, the drop event saved the old caret (4), but the
  // browser's own edit landed at position 1.
  const mask = VAULT_MASK.repeat(vault.length);
  field.value = mask.slice(0, 1) + "abc" + mask.slice(1);
  field.setSelectionRange(4, 4);
  field.dispatchEvent({ type: "input", inputType: "insertFromDrop" });
  assert.equal(vault.text(), "keep");
  assert.ok(!vault.text().includes(VAULT_MASK), "a mask bullet must never enter the vault");
  masked(field, vault);
});

test("a paste whose caret the field confirms is still applied without beforeinput", () => {
  const { field, vault } = maskBound();
  field.type("keep");
  field.select(1, 3);
  const transfer = { getData: () => "abc" };
  field.dispatchEvent({ type: "paste", cancelable: true, clipboardData: transfer });
  const mask = VAULT_MASK.repeat(vault.length);
  field.value = mask.slice(0, 1) + "abc" + mask.slice(3);
  field.setSelectionRange(4, 4);
  field.dispatchEvent({ type: "input", inputType: "insertFromPaste" });
  assert.equal(vault.text(), "kabcp");
  masked(field, vault);
  assert.equal(field.selectionStart, 4);
});

test("mask() voids a paste caret saved while the field was shown", () => {
  let active = false;
  const { field, vault, api } = maskBound(() => active);
  field.value = "keep";
  field.select(4);
  const transfer = { getData: () => "abc" };
  field.dispatchEvent({ type: "paste", cancelable: true, clipboardData: transfer });
  active = true;
  api.mask();
  field.value = "secretpw";
  field.dispatchEvent({ type: "input" });
  assert.equal(vault.text(), "secretpw");
  masked(field, vault);
});

test("unmask() voids a paste caret saved before the switch", () => {
  let active = true;
  const { field, vault, api } = maskBound(() => active);
  field.type("keep");
  field.select(4);
  const transfer = { getData: () => "abc" };
  field.dispatchEvent({ type: "paste", cancelable: true, clipboardData: transfer });
  active = false;
  api.unmask();
  active = true;
  field.value = "secretpw";
  field.dispatchEvent({ type: "input" });
  assert.equal(vault.text(), "secretpw");
  masked(field, vault);
});

test("notifying setBytes screens the bytes themselves and never calls text()", () => {
  const originalText = PassphraseVault.prototype.text;
  let textCalls = 0;
  PassphraseVault.prototype.text = function (...args) {
    textCalls++;
    return originalText.apply(this, args);
  };
  try {
    for (const [text, char] of [
      ["•", "•"], [" •••• ", "•"], ["●●●", "●"], ["****\n", "*"],
    ]) {
      const { field, vault, api, last } = maskBound();
      field.type("keep");
      field.select(1, 3);
      const state = () => ({
        bytes: hex(vault.bytes()), length: vault.length, value: field.value,
        start: field.selectionStart, end: field.selectionEnd,
      });
      const before = state();
      api.setBytes(utf8(text), { notify: true });
      assert.deepEqual(state(), before, "a refusal preserves the vault, field and selection");
      assert.deepEqual(last(), { code: "mask-paste-refused", char });
    }
    for (const [text, notice] of [
      ["ab•cd", { code: "mask-char-in-paste", char: "•" }],
      ["●pass", { code: "mask-char-in-paste", char: "●" }],
      ["pa**word", null],
    ]) {
      const { field, vault, api, last } = maskBound();
      api.setBytes(utf8(text), { notify: true });
      assert.equal(hex(vault.bytes()), hex(utf8(text)));
      masked(field, vault);
      assert.deepEqual(last(), notice);
    }
    const invalid = maskBound();
    invalid.field.type("keep");
    assert.throws(() => invalid.api.setBytes(Uint8Array.of(0xff), { notify: true }), /not valid UTF-8/);
    assert.equal(invalid.vault.length, 0, "invalid UTF-8 keeps its established empty-on-refusal behaviour");
    assert.equal(invalid.field.value, "");
    assert.equal(invalid.last(), null, "invalid UTF-8 produces no mask-paste notice");
    assert.equal(textCalls, 0, "the mask check must not turn the passphrase into text");
  } finally {
    PassphraseVault.prototype.text = originalText;
  }
});

test("setBytes accepts a trailing mask character and reports it", () => {
  for (const [char, expected] of [["•", "6162e280a2"], ["●", "6162e2978f"]]) {
    const { vault, api, last } = maskBound();
    api.setBytes(utf8(`ab${char}`), { notify: true });
    assert.equal(hex(vault.bytes()), expected);
    assert.equal(vault.text(), `ab${char}`);
    assert.deepEqual(last(), { code: "mask-char-in-paste", char });
  }
});

test("setBytes rejects a truncated character after a mask character", () => {
  for (const bytes of [
    Uint8Array.of(0xe2, 0x80, 0xa2, 0xe2, 0x80),
    Uint8Array.of(0xe2, 0x97, 0x8f, 0xe2),
  ]) {
    const { vault, api, last } = maskBound();
    assert.throws(() => api.setBytes(bytes, { notify: true }), /not valid UTF-8/);
    assert.equal(vault.length, 0);
    assert.equal(hex(vault.bytes()), "");
    assert.equal(last(), null);
  }
});

test("an older paste expiry cannot drop a newer announcement", async () => {
  {
    const { field, vault, api } = maskBound();
    api.setBytes(utf8("keep"));
    await new Promise((resolve, reject) => {
      // This timer announces the second paste before the first paste's expiry
      // runs, and installs the second expiry behind the edit timer below.
      setTimeout(() => {
        try {
          field.select(1, 3);
          datalessBeforeinput(field, "insertFromPaste", true);
        } catch (error) {
          reject(error);
        }
      }, 0);
      field.select(0, 0);
      datalessBeforeinput(field, "insertFromPaste", true);
      setTimeout(() => {
        try {
          // The browser applies the second paste over 1..3, then sends input.
          field.value = field.value.slice(0, 1) + "XY" + field.value.slice(3);
          field.setSelectionRange(3, 3);
          field.dispatchEvent({ type: "input", inputType: "insertFromPaste" });
          assert.equal(vault.text(), "kXYp");
          masked(field, vault);
          resolve();
        } catch (error) {
          reject(error);
        }
      }, 0);
    });
  }

  {
    const { field } = maskBound(() => false);
    const transfer = { getData: () => "••••" };
    field.value = "first words";
    await new Promise((resolve, reject) => {
      setTimeout(() => {
        try {
          field.value = "second words";
          field.dispatchEvent({ type: "paste", cancelable: false, clipboardData: transfer });
        } catch (error) {
          reject(error);
        }
      }, 0);
      field.dispatchEvent({ type: "paste", cancelable: false, clipboardData: transfer });
      setTimeout(() => {
        try {
          field.value = "second words••••";
          field.dispatchEvent({ type: "input" });
          assert.equal(field.value, "second words");
          resolve();
        } catch (error) {
          reject(error);
        }
      }, 0);
    });
  }
});

test("the on-screen backspace with a selection removes the selection and nothing else", () => {
  const { field, vault, api } = bound();
  field.type("abcd");
  masked(field, vault);
  field.select(1, 3);
  masked(field, vault);
  api.deleteBackward();
  masked(field, vault);
  assert.equal(vault.text(), "ad");
  assert.equal(field.selectionStart, 1);
  assert.equal(field.selectionEnd, 1);
});

test("a refused mask paste that could not be cancelled puts the mask and the selection back", () => {
  const { field, vault, last } = maskBound();
  field.type("keep");
  masked(field, vault);
  field.select(1, 3);
  masked(field, vault);
  assert.equal(field.edit("insertFromPaste", { paste: "••••", cancelable: false }), true);
  masked(field, vault);
  assert.equal(vault.text(), "keep");
  assert.equal(field.value, "••••");
  assert.equal(field.selectionStart, 1);
  assert.equal(field.selectionEnd, 3);
  assert.deepEqual(last(), { code: "mask-paste-refused", char: "•" });
});

test("a mask notice goes away with the next edit, script fill, restore and Clear", () => {
  const announced = () => {
    const state = maskBound();
    const { field, vault, last } = state;
    field.edit("insertFromPaste", { paste: "a•b" });
    masked(field, vault);
    assert.equal(vault.text(), "a•b");
    assert.deepEqual(last(), { code: "mask-char-in-paste", char: "•" });
    return state;
  };

  {
    const { field, vault, last } = announced();
    field.select(3);
    masked(field, vault);
    field.edit("insertText", { data: "x", cancelable: false });
    masked(field, vault);
    assert.equal(vault.text(), "a•bx");
    assert.equal(last(), null);
  }

  {
    const { field, vault, last } = announced();
    field.value = "secret";
    field.dispatchEvent({ type: "input" });
    masked(field, vault);
    assert.equal(vault.text(), "secret");
    assert.equal(last(), null);
  }

  {
    const { field, vault, api, last } = announced();
    api.setBytes(utf8("new"));
    masked(field, vault);
    assert.equal(vault.text(), "new");
    assert.equal(last(), null);
  }

  {
    const { field, vault, api, last } = announced();
    api.clear();
    masked(field, vault);
    assert.equal(vault.length, 0);
    assert.equal(field.value, "");
    assert.equal(last(), null);
  }
});

test("Clear forgets a paste that was only announced", () => {
  const { field, vault, api, last } = maskBound();
  field.type("keep");
  masked(field, vault);
  field.select(4);
  masked(field, vault);
  assert.equal(field.dispatchEvent({
    type: "paste",
    cancelable: true,
    clipboardData: { getData: () => "ab•cd" },
  }), true);
  masked(field, vault);
  api.clear();
  masked(field, vault);
  field.value = "x•y";
  field.dispatchEvent({ type: "input" });
  masked(field, vault);
  assert.equal(vault.text(), "x•y");
  assert.equal(last(), null);
});

test("a composition and the on-screen backspace announce what they did", () => {
  const previousInputEvent = globalThis.InputEvent;
  try {
    globalThis.InputEvent = class extends Event {
      constructor(type, options = {}) {
        super(type, options);
        this.inputType = options.inputType;
        this.data = options.data;
      }
    };
    const { field, vault, api } = bound();
    const seen = [];
    field.addEventListener("input", (event) => {
      if (event instanceof Event) seen.push(event);
    });
    field.type("ab");
    masked(field, vault);
    field.select(2);
    masked(field, vault);
    seen.length = 0;
    field.dispatchEvent({ type: "compositionstart" });
    masked(field, vault);
    field.value = "••と";
    field.dispatchEvent({ type: "compositionend", data: "と" });
    masked(field, vault);
    assert.equal(vault.text(), "abと");
    assert.equal(seen.length, 1);
    assert.equal(seen[0].inputType, "insertCompositionText");
    assert.equal(seen[0].data, null);

    seen.length = 0;
    api.deleteBackward();
    masked(field, vault);
    assert.equal(vault.text(), "ab");
    assert.equal(seen.length, 1);
    assert.equal(seen[0].inputType, "deleteContentBackward");
    assert.equal(seen[0].data, null);
  } finally {
    if (previousInputEvent === undefined) delete globalThis.InputEvent;
    else globalThis.InputEvent = previousInputEvent;
  }
});

test("edit echoes bubble without carrying the typed character", () => {
  const previousInputEvent = globalThis.InputEvent;
  try {
    globalThis.InputEvent = class extends Event {
      constructor(type, options = {}) {
        super(type, options);
        this.inputType = options.inputType;
        this.data = options.data;
      }
    };
    const { field, vault, api } = bound();
    const seen = [];
    field.addEventListener("input", (event) => seen.push(event));
    field.type("k");
    api.insert("e");
    const events = seen.filter((event) => event instanceof Event);
    assert.equal(vault.text(), "ke");
    assert.equal(events.length, 2);
    for (const event of events) {
      assert.ok(event instanceof globalThis.InputEvent);
      assert.equal(event.type, "input");
      assert.equal(event.bubbles, true);
      assert.equal(event.inputType, "insertText");
      assert.equal(event.data, null);
    }

    seen.length = 0;
    delete globalThis.InputEvent;
    api.insert("!");
    const plain = seen.filter((event) => event instanceof Event);
    assert.equal(plain.length, 1);
    assert.equal(plain[0].constructor, Event);
    assert.equal(plain[0].type, "input");
    assert.equal(plain[0].bubbles, true);
  } finally {
    if (previousInputEvent === undefined) delete globalThis.InputEvent;
    else globalThis.InputEvent = previousInputEvent;
  }
});

test("dataless paste and drop beforeinput events request only text/plain", () => {
  for (const [inputType, text] of [["insertFromPaste", "from paste"], ["insertFromDrop", "from drop"]]) {
    const { field, vault } = maskBound();
    const requested = [];
    const dataTransfer = {
      getData: (type) => {
        requested.push(type);
        return type === "text/plain" ? text : "";
      },
    };
    field.dispatchEvent({
      type: "beforeinput", inputType, data: null, dataTransfer,
      cancelable: true, isComposing: false,
    });
    assert.equal(vault.text(), text);
    assert.deepEqual(requested, ["text/plain"]);
  }
});

test("setBytes round-trips the UTF-8 boundary code points", () => {
  const boundaries = [
    [0x007f, "7f"],
    [0x0080, "c280"],
    [0x07ff, "dfbf"],
    [0x0800, "e0a080"],
    [0xcfff, "ecbfbf"],
    [0xd7ff, "ed9fbf"],
    [0xe000, "ee8080"],
    [0xffff, "efbfbf"],
    [0x10000, "f0908080"],
    [0x3ffff, "f0bfbfbf"],
    [0x40000, "f1808080"],
    [0x10ffff, "f48fbfbf"],
  ];
  const vault = new PassphraseVault();
  for (const [point, expected] of boundaries) {
    vault.setBytes(Buffer.from(expected, "hex"));
    assert.equal(vault.length, 1);
    assert.equal(hex(vault.bytes()), expected);
    assert.equal(vault.text(), String.fromCodePoint(point));
  }

  const expected = boundaries.map(([, bytes]) => bytes).join("");
  vault.setBytes(Buffer.from(expected, "hex"));
  assert.equal(vault.length, 12);
  assert.equal(hex(vault.bytes()), expected);
  assert.equal(vault.text(), boundaries.map(([point]) => String.fromCodePoint(point)).join(""));
});

test("setBytes refuses malformed sequences next to the UTF-8 boundaries", () => {
  const vault = new PassphraseVault();
  for (const refused of [
    "c080", "c1bf", "e09fbf", "eda080", "edbfbf", "f08fbfbf",
    "f4908080", "f5808080", "c27f", "c2c0", "e0a07f", "e0a0c0",
  ]) {
    vault.setBytes(utf8("seed"));
    assert.throws(() => vault.setBytes(Buffer.from(refused, "hex")), /not valid UTF-8/);
    assert.equal(vault.length, 0);
    assert.equal(hex(vault.bytes()), "");
    assert.equal(vault.text(), "");
  }
});

test("the page uses the plain-text translator for both mask notices", () => {
  const root = dirname(dirname(fileURLToPath(import.meta.url)));
  const app = readFileSync(join(root, "src/js/app.js"), "utf8");
  const start = app.indexOf("function hodlPassphraseMaskNotice(");
  const end = app.indexOf("function hodlInitPassphraseVault(", start);
  assert.ok(start >= 0 && end > start, "the page's status-line callback was found");
  const attributes = new Map([["data-vault-notice", ""]]);
  const note = {
    hidden: true, textContent: "",
    setAttribute: (name, value) => attributes.set(name, String(value)),
    getAttribute: (name) => attributes.get(name) ?? null,
  };
  const context = {
    document: { getElementById: (id) => id === "pass-mask-note" ? note : null },
    hodlTText: (text, { char }) => text.replace("{char}", char),
    hodlT: () => { throw new Error("the HTML translator must not be used"); },
  };
  runInNewContext(app.slice(start, end), context);
  for (const notice of [
    { code: "mask-paste-refused", char: "•" },
    { code: "mask-char-in-paste", char: "●" },
  ]) {
    context.hodlPassphraseMaskNotice({ id: "pass" }, notice);
    assert.equal(note.hidden, false);
    assert.equal(note.getAttribute("data-vault-notice"), notice.code);
    assert.ok(note.textContent.includes(notice.char));
    assert.ok(!note.textContent.includes("{char}"));
  }
});

const dropWithoutBeforeinput = (field, text, at) => {
  const before = field.value;
  assert.equal(field.dispatchEvent({
    type: "drop", cancelable: true, dataTransfer: { getData: () => text },
  }), true);
  field.value = before.slice(0, at) + text + before.slice(at);
  field.setSelectionRange(at + text.length, at + text.length);
  field.dispatchEvent({ type: "input", inputType: "insertFromDrop" });
};

test("a drop without beforeinput never uses the old selection as a caret", () => {
  for (const at of [2, 3, 4]) {
    const { field, vault } = maskBound();
    field.type("keep");
    field.select(1, 3);
    dropWithoutBeforeinput(field, "abc", at);
    assert.equal(vault.text(), "keep", `drop at ${at}`);
    assert.ok(!vault.text().includes(VAULT_MASK), "a mask bullet must never enter the vault");
    masked(field, vault);
  }
});

test("a text drop with a bullet at its edge leaves the vault unchanged", () => {
  const { field, vault } = maskBound();
  field.type("keep");
  field.select(4);
  dropWithoutBeforeinput(field, VAULT_MASK + "abc", 3);
  assert.equal(vault.text(), "keep");
  assert.ok(!vault.text().includes(VAULT_MASK), "a mask bullet must never enter the vault");
  masked(field, vault);
});

const MASK_PASTE_BLANKS = [
  0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x20, 0xa0, 0x1680,
  0x2000, 0x2001, 0x2002, 0x2003, 0x2004, 0x2005,
  0x2006, 0x2007, 0x2008, 0x2009, 0x200a,
  0x2028, 0x2029, 0x202f, 0x205f, 0x3000, 0xfeff,
];
for (const point of MASK_PASTE_BLANKS) {
  const blank = String.fromCodePoint(point);
  const label = `U+${point.toString(16).toUpperCase().padStart(4, "0")}`;
  for (const side of ["before", "after"]) {
    test(`${label} ${side} a mask is refused by both paste paths`, () => {
      const mask = VAULT_MASK.repeat(4);
      const text = side === "before" ? blank + mask : mask + blank;
      const refused = maskBound();
      refused.field.type("keep");
      refused.field.select(1, 3);
      const before = maskFieldState(refused.field, refused.vault);
      refused.api.setBytes(utf8(text), { notify: true });
      assert.deepEqual(maskFieldState(refused.field, refused.vault), before);
      assert.deepEqual(refused.last(), { code: "mask-paste-refused", char: VAULT_MASK });

      const pasted = maskBound();
      pasted.field.type("keep");
      pasted.field.select(1, 3);
      const transfer = { getData: () => text };
      assert.equal(pasted.field.dispatchEvent({ type: "paste", cancelable: true, clipboardData: transfer }), false);
      assert.deepEqual(pasted.last(), { code: "mask-paste-refused", char: VAULT_MASK });
    });
  }
}

for (const [label, blank] of [["space", " "], ["no-break space", "\u00a0"]]) {
  test(`a ${label} alone is not a mask`, () => {
    const { field, vault, api, last } = maskBound();
    api.setBytes(utf8(blank), { notify: true });
    assert.equal(vault.text(), blank);
    assert.equal(last(), null);
    masked(field, vault);
  });
}

// A drop saves no caret, so this empty-field drop reaches the whole-value
// fallback. A script fill has no saved paste state and stays silent.
test("a beforeinput-less drop into an empty field reports its saved mask notice", () => {
  const mixed = maskBound();
  const text = "ab" + VAULT_MASK + "cd";
  dropWithoutBeforeinput(mixed.field, text, 0);
  assert.equal(mixed.vault.text(), text);
  assert.deepEqual(mixed.last(), { code: "mask-char-in-paste", char: VAULT_MASK });
  masked(mixed.field, mixed.vault);

  const plain = maskBound();
  dropWithoutBeforeinput(plain.field, "abcd", 0);
  assert.equal(plain.vault.text(), "abcd");
  assert.equal(plain.last(), null);
  masked(plain.field, plain.vault);

  const scripted = maskBound();
  scripted.field.value = text;
  scripted.field.dispatchEvent({ type: "input" });
  assert.equal(scripted.vault.text(), text);
  assert.equal(scripted.last(), null);
  masked(scripted.field, scripted.vault);
});

// A saved notice belongs to the value that carried it. A later fill without
// that character must not bring the notice back.
test("a script fill without the pasted bullet clears a stale drop notice in a masked field", () => {
  const { field, vault, last } = maskBound();
  const transfer = { getData: () => "ab" + VAULT_MASK + "cd" };
  field.dispatchEvent({ type: "drop", cancelable: true, dataTransfer: transfer });
  // No edit followed the drop. A password manager then fills the field.
  field.value = "secretpw";
  field.dispatchEvent({ type: "input" });
  assert.equal(vault.text(), "secretpw");
  masked(field, vault);
  assert.equal(last(), null);
});

test("a script fill without the pasted bullet clears a stale paste notice in a shown field", () => {
  const { field, last } = maskBound(() => false);
  const transfer = { getData: () => "ab" + VAULT_MASK + "cd" };
  field.dispatchEvent({ type: "paste", cancelable: true, clipboardData: transfer });
  // No edit followed the paste. A password manager then fills the field.
  field.value = "secretpw";
  field.dispatchEvent({ type: "input" });
  assert.equal(field.value, "secretpw");
  assert.equal(last(), null);
});

test("an uncancelable mask-only drop into an empty masked field is rolled back at input", () => {
  const { field, vault, last } = maskBound();
  const text = VAULT_MASK.repeat(4);
  const before = maskFieldState(field, vault);
  assert.equal(field.dispatchEvent({
    type: "drop", cancelable: false, dataTransfer: { getData: () => text },
  }), true);
  // The browser makes the edit the page could not cancel, then sends input.
  field.value = text;
  field.setSelectionRange(text.length, text.length);
  field.dispatchEvent({ type: "input", inputType: "insertFromDrop" });
  assert.equal(vault.length, 0);
  assert.equal(field.value, "");
  assert.deepEqual(maskFieldState(field, vault), before);
  assert.deepEqual(last(), { code: "mask-paste-refused", char: VAULT_MASK });
});

test("an uncancelable mask-only paste restores a shown field's pre-edit value", () => {
  const { field, vault, last } = maskBound(() => false);
  field.value = "keep";
  field.select(field.value.length);
  const before = maskFieldState(field, vault);
  const text = VAULT_MASK.repeat(4);
  assert.equal(field.dispatchEvent({
    type: "paste", cancelable: false, clipboardData: { getData: () => text },
  }), true);
  // The browser appends the text the page could not refuse, then sends input.
  field.value = "keep" + text;
  field.setSelectionRange(field.value.length, field.value.length);
  field.dispatchEvent({ type: "input", inputType: "insertFromPaste" });
  assert.equal(field.value, "keep");
  assert.deepEqual(maskFieldState(field, vault), before);
  assert.deepEqual(last(), { code: "mask-paste-refused", char: VAULT_MASK });
});

test("an unrelated replacement does not take over a paste's mask notice", () => {
  const { field, vault, last } = maskBound();
  const transfer = { getData: () => "ab" + VAULT_MASK + "cd" };
  field.dispatchEvent({ type: "paste", cancelable: true, clipboardData: transfer });
  // No paste edit and no beforeinput: this is a separate replacement edit.
  const value = "x" + VAULT_MASK + "y";
  field.value = value;
  field.dispatchEvent({ type: "input", inputType: "insertReplacementText" });
  assert.equal(vault.text(), value);
  masked(field, vault);
  assert.equal(last(), null);
});

const turn = () => new Promise((resolve) => setTimeout(resolve, 5));

test("a new paste replaces the caret of an announced paste that never happened", () => {
  const { field, vault } = maskBound();
  field.type("keep");
  field.select(1, 3);
  datalessBeforeinput(field, "insertFromPaste", true);
  // No edit followed. The next paste announces a collapsed caret at 1.
  field.select(1);
  const transfer = { getData: () => "abc" };
  field.dispatchEvent({ type: "paste", cancelable: true, clipboardData: transfer });
  field.value = "•abc•••";
  field.setSelectionRange(4, 4);
  field.dispatchEvent({ type: "input", inputType: "insertFromPaste" });
  // The base used the old 1..3 selection and stored "kabc••p".
  assert.equal(vault.text(), "kabceep");
  masked(field, vault);
});

for (const cancelable of [true, false]) {
  test(`a dataless paste announcement (cancelable ${cancelable}) expires with its turn`, async () => {
    const { field, vault } = maskBound();
    field.type("keep");
    field.select(4);
    datalessBeforeinput(field, "insertFromPaste", cancelable);
    // No edit followed the announcement.
    await turn();
    field.value = "••••x";
    field.dispatchEvent({ type: "input" });
    // The base used the stale caret and stored "keepx".
    assert.equal(vault.text(), "keep");
    masked(field, vault);
  });
}

test("a paste event's saved caret expires with its turn", async () => {
  const { field, vault } = maskBound();
  field.type("keep");
  field.select(4);
  const transfer = { getData: () => "abc" };
  field.dispatchEvent({ type: "paste", cancelable: true, clipboardData: transfer });
  // Nothing was pasted.
  await turn();
  field.value = "••••x";
  field.dispatchEvent({ type: "input" });
  // The base used the stale paste caret and stored "keepx".
  assert.equal(vault.text(), "keep");
  masked(field, vault);
});

test("an uncancelable mask-paste rollback expires with its turn in a shown field", async () => {
  const { field } = maskBound(() => false);
  field.value = "old words";
  const transfer = { getData: () => "••••" };
  assert.equal(field.dispatchEvent({ type: "paste", cancelable: false, clipboardData: transfer }), true);
  // Nothing was pasted.
  await turn();
  field.value = "new words";
  field.dispatchEvent({ type: "input" });
  // The base restored its saved pre-edit value, "old words".
  assert.equal(field.value, "new words");
});

test("an uncancelable beforeinput mask-paste rollback expires with its turn in a shown field", async () => {
  const { field, last } = maskBound(() => false);
  field.value = "old words";
  assert.equal(field.dispatchEvent({
    type: "beforeinput",
    inputType: "insertFromPaste",
    data: VAULT_MASK.repeat(4),
    cancelable: false,
    isComposing: false,
  }), true);
  // Nothing was pasted.
  await turn();
  field.value = "new words";
  field.dispatchEvent({ type: "input" });
  assert.equal(field.value, "new words");
  assert.equal(last(), null);
});

test("an uncancelable beforeinput mask-paste rollback expires with its turn in a masked field", async () => {
  const { field, vault, last } = maskBound();
  assert.equal(field.dispatchEvent({
    type: "beforeinput",
    inputType: "insertFromPaste",
    data: VAULT_MASK.repeat(4),
    cancelable: false,
    isComposing: false,
  }), true);
  // Nothing was pasted.
  await turn();
  field.value = "filled";
  field.dispatchEvent({ type: "input" });
  assert.equal(vault.text(), "filled");
  masked(field, vault);
  assert.equal(last(), null);
});

test("a cancelable beforeinput mask-paste notice expires with its turn in a shown field", async () => {
  const { field, last } = maskBound(() => false);
  assert.equal(field.dispatchEvent({
    type: "beforeinput",
    inputType: "insertFromPaste",
    data: `ab${VAULT_MASK}cd`,
    cancelable: true,
    isComposing: false,
  }), true);
  // Nothing was pasted.
  await turn();
  field.value = `x${VAULT_MASK}y`;
  field.dispatchEvent({ type: "input" });
  assert.equal(field.value, `x${VAULT_MASK}y`);
  assert.equal(last(), null);
});

test("a same-turn paste still lands after an earlier announcement expired", async () => {
  const { field, vault } = maskBound();
  field.type("keep");
  field.select(1, 3);
  datalessBeforeinput(field, "insertFromPaste", true);
  await turn();
  field.select(1, 3);
  assert.equal(pasteWithoutData(field, "XYZ", true), true);
  assert.equal(vault.text(), "kXYZp");
  masked(field, vault);
});
