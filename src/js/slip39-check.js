// The Verify tab's "Check a SLIP-39 backup" panel (preview builds only). The
// user types SLIP-39 shares, one per field; slip39.js reads and combines
// them, and this panel shows what the backup restores: the master
// fingerprint and first receive addresses, to compare with the wallet. Its
// second mode tests a device's share randomness: two threshold sets from two
// throwaway wallets, compared for repeated or trivial random values.
//
// Security contract (test/slip39-check.test.mjs): the typed shares, the
// passphrase and everything combined from them live only in this closure,
// the panel's own DOM and slip39.js's buffers, which are zeroed after each
// run. None of it goes to storage, a clipboard, the console or the network;
// only the public fingerprint and addresses copy, through the app's shared
// public readouts.
// The master secret is used once, to derive the fingerprint and the
// addresses for every network, and is zeroed before anything is shown: a
// network change redraws stored public addresses. A refused set shows no
// wallet, and a check of the shares just made that fails, or that some of
// them were not typed back for, shows its fingerprint but none of its
// addresses; status text names shares by number and never repeats a
// typed word. The passphrase field shows bullets only (PassphraseVault).
// conceal() takes every typed share off the page until Show my shares;
// hideShown() (leaving the Verify workspace) puts shown shares back to
// bullets and keeps what was typed;
// clear() (the panel's Clear, Clear Fields, End Session and pagehide)
// empties every field and the result.

import { combineSlip39, parseSlip39Share, slip39DiceRollsNeeded, slip39ResplitFromDice, slip39ResplitRollsNeeded, slip39ShareDigest, slip39SharesFromDice, testSlip39Randomness, wipeSlip39 } from "./slip39.js";
import { HDKey } from "./hdkey.js";
import { addressFor } from "./addresses.js";
import { PassphraseVault, bindVaultField } from "./passphrase-vault.js";
import { publicFieldHtml, publicValueHtml } from "./public-data.js";
import { checkAllSlip39Shares } from "./slip39.js";
import { createModal } from "./modal.js";

const ADDRESS_COUNT = 3;
const NETWORKS = ["mainnet", "testnet", "signet", "regtest"];
// Decryption runs PBKDF2 on the page's thread, and each step of the
// exponent doubles it: exponent 6 takes about two seconds.
const MAX_ITERATION_EXPONENT = 6;
const START_FIELDS = 2;
// The largest recovery set SLIP-39 allows: the group threshold and each
// member threshold are 4-bit fields, so at most 16 groups of 16 shares.
const MAX_FIELDS = 16 * 16;
const coinType = (network) => (network === "mainnet" ? 0 : 1);
const escapeHtml = (text) => String(text).replace(/[&<>"']/g, (character) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[character]);

// The app hands in its own readout builders (the Key Station's copyable
// field and its address table, with copy and QR controls), so the result
// reads like every other readout. These plain ones stand in when the panel
// is mounted on its own. `label` is English; the builder translates it.
const defaultFieldHtml = (label, value) => publicFieldHtml(escapeHtml(label), value);
const defaultAddressTableHtml = (rows) => `<ol start="0">${rows.map((row) => `<li>${publicValueHtml(row.address, { clipboard: false })}</li>`).join("")}</ol>`;

// Master fingerprint and the first m/84'/coin'/0'/0/i addresses on every
// network (coin type 1' and tb1/bcrt1 off mainnet). The SLIP-39 master
// secret is the BIP32 seed itself. Every private buffer is wiped before
// return; the caller owns and wipes the master secret.
function defaultDerive(masterSecret) {
  let master = null;
  const branches = [];
  try {
    master = HDKey.fromMasterSeed(masterSecret);
    const fingerprint = (master.fingerprint >>> 0).toString(16).padStart(8, "0");
    const addresses = {};
    for (const network of NETWORKS) {
      const coin = coinType(network);
      branches[coin] ??= master.derive(`m/84'/${coin}'/0'/0`);
      addresses[network] = [];
      for (let i = 0; i < ADDRESS_COUNT; i++) {
        const child = branches[coin].deriveChild(i);
        try {
          addresses[network].push(addressFor("p2wpkh", child.publicKey, network));
        } finally {
          child.wipePrivateData();
        }
      }
    }
    return { fingerprint, addresses };
  } finally {
    for (const branch of branches) branch?.wipePrivateData();
    master?.wipePrivateData();
  }
}

const SHARE_FAILURE = {
  "unknown-word": "Word {position} is not a SLIP-39 word.",
  length: "This has {words} words, which is not a SLIP-39 share length. Most shares have 20 words (128-bit) or 33 (256-bit); other secret sizes give some lengths between 22 and 59.",
  checksum: "The checksum does not match: at least one word is wrong. It catches any three wrong words but cannot say which.",
  "group-threshold": "Its group threshold is larger than its group count: this is not a valid share.",
  padding: "Its padding bits are not zero: this is not a valid share.",
};
const FIELD_NAME = {
  identifier: "identifier (the first word or two differ)",
  extendable: "extendable flag",
  "iteration-exponent": "iteration exponent (the second word differs)",
  "group-threshold": "group threshold",
  "group-count": "group count",
  length: "length",
};
const SET_FAILURE = {
  "no-shares": "Enter the shares first.",
  mismatch: "Share {share} has a different {field} from share {first}: the shares are not from one backup.",
  "member-threshold": "The shares of group {group} disagree on how many of them are needed.",
  "duplicate-member": "Share {share} is a share of group {group} that is already entered. Enter each share once.",
  "too-few-groups": "This backup needs shares from {need} groups; these are from {have}.",
  "too-many-groups": "This backup needs shares from exactly {need} groups; these are from {have}. Remove the extra groups' shares.",
  "too-few-members": "Group {group} needs {need} shares; {have} entered.",
  "too-many-members": "Group {group} needs exactly {need} shares; {have} entered. Remove the extra ones.",
  "stray-share": "Share {share} is not part of this backup: it is not on the split that group {group}'s first {need} shares make. Check it word by word against its copy, or leave it out.",
  "stray-group": "The shares of group {group} are not part of this backup: the group share they make is not on the split that the first {need} groups make. Check them against their copies, or leave them out.",
  digest: "The shares do not fit together: the digest check failed. At least one share is wrong or from another backup.",
  passphrase: "SLIP-39 passphrases use printable ASCII only: letters, digits, punctuation and spaces.",
  "iteration-exponent": "This backup's iteration exponent is {exponent}, which needs {iterations} PBKDF2 iterations. This page decrypts up to exponent {max}, so it does not freeze. The randomness test does not decrypt and works with any exponent.",
  "no-random-values": "{set} has no random values to compare: its thresholds are all 1. Make share sets that need 2 or more shares.",
};
const MAKE_FAILURE = {
  "not-dice": "Character {position} is not a die face: type only the numbers 1 to 6.",
  "too-few-rolls": "A {bits}-bit secret needs at least {need} rolls; {have} so far.",
  threshold: "You cannot need more shares than you make.",
  "threshold-one": "With one share needed, make just one: copies of a share are all the same share.",
  count: "Make between 1 and 16 shares.",
  passphrase: "SLIP-39 passphrases use printable ASCII only: letters, digits, punctuation and spaces.",
  "no-change": "This backup is one share, and one share holds the whole encrypted secret. Made again as one share, it would hold the same encrypted secret, so the card you have would stay just as sensitive. Choose more shares, or keep the one you have.",
  "same-identifier": "The new identifier came out the same as the old one, so old and new shares could be mixed up. Add one more roll and make them again.",
};
// The step before Check my written shares, in the app's own dialog
// (modal.js). Checking starts from paper: it hides the shares just made and
// clears the rolls and passphrases, so a click before every card is written
// would lose the only copy. Its line says what is cleared for the action that
// made the shares on screen (MADE_CONFIRM_LINE). A static skeleton: its text
// is set through the panel's labels, so a language switch reaches it while
// it is open.
const MADE_CONFIRM_CARD = `
  <div class="modal-card is-warning slip39-made-confirm-card" id="slip39-check-made-confirm-dialog" role="dialog" aria-modal="true" aria-labelledby="slip39-check-made-confirm-title" aria-describedby="slip39-check-made-confirm-message">
    <svg class="modal-warning-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3 2.5 20h19L12 3z"/><path d="M12 10v4M12 17.5h.01"/></svg>
    <p class="modal-warning-title" id="slip39-check-made-confirm-title"></p>
    <p class="slip39-made-confirm-message" id="slip39-check-made-confirm-message"></p>
    <div class="row tool-actions slip39-made-confirm-actions">
      <button class="btn primary" id="slip39-check-made-confirm-proceed" type="button"></button>
      <button class="btn secondary" id="slip39-check-made-confirm-cancel" type="button"></button>
    </div>
  </div>`;
const MADE_CONFIRM_LINE = {
  make: "Checking hides the shares just made and clears the rolls and passphrases. If a card is missing or wrong, these shares can only be made again from the same rolls, settings and passphrase.",
  replace: "Checking hides the new shares and clears the rolls, passphrases and original shares. Keep the original cards until the new ones pass this check: the new shares can only be made again from the original set with the same rolls and settings.",
  "replace-no-rolls": "Checking hides the new share and clears the passphrases, the original shares and any rolls left in a dice box. Keep the original cards until it passes. It matches any earlier single share of this backup, so the check confirms the words you wrote, not that the card is new.",
};
const PATTERN_TEXT = {
  zero: "{value} in {set} is all zero bytes.",
  "repeated-byte": "{value} in {set} is one byte repeated.",
  "repeated-block": "{value} in {set} is a short block of bytes repeated.",
  counter: "{value} in {set} counts in fixed steps.",
};

function sayWith(translate) {
  // A translation may or may not fill {placeholders}; fill any it leaves.
  return (text, vars) => {
    const translated = String(translate(text, vars) ?? "");
    if (!vars) return translated;
    return translated.replace(/\{(\w+)\}/g, (match, name) => (Object.prototype.hasOwnProperty.call(vars, name) ? String(vars[name]) : match));
  };
}

export function mountSlip39Check(host, {
  translate = (text) => text,
  derive = defaultDerive,
  testRandomness = testSlip39Randomness,
  // A private value's markup: the app's (data-private-value, no selection).
  privateValue = (value) => escapeHtml(value),
  fieldHtml = defaultFieldHtml,
  addressTableHtml = defaultAddressTableHtml,
  maxIterationExponent = MAX_ITERATION_EXPONENT,
  network = () => "mainnet",
  doc = document,
  // Checks every share of a backup and picks the ones to combine.
  checkAllShares = checkAllSlip39Shares,
  // A share as a digest, to match shares typed back against the ones made.
  shareDigest = slip39ShareDigest,
} = {}) {
  const say = sayWith(translate);
  // Text set once is kept as a function, so retranslate() can set it again
  // in the new language.
  const live = new Map();
  const T = (text, vars) => () => say(text, vars);
  const apply = (node, name, value) => {
    if (name === "text") node.textContent = value;
    else if (name === "class") node.className = value;
    else if (name === "hidden") node.hidden = !!value;
    else node.setAttribute(name, value);
  };
  const relabel = (node, name, text) => {
    if (!live.has(node)) live.set(node, new Map());
    live.get(node).set(name, text);
    apply(node, name, text());
  };
  const refresh = (node) => {
    for (const [name, text] of live.get(node) ?? []) apply(node, name, text());
  };
  const forget = (node) => {
    live.delete(node);
    for (const child of node.children ?? []) forget(child);
  };
  const make = (tag, props) => {
    const node = doc.createElement(tag);
    if (props) for (const name of Object.keys(props)) {
      if (typeof props[name] === "function") relabel(node, name, props[name]);
      else apply(node, name, props[name]);
    }
    return node;
  };

  // Layout follows docs/UI_Patterns.md: labels, field notes, edge notes,
  // `.row.tool-actions` action rows and `.btn` buttons.
  const mode = make("div", { class: "segmented-control", id: "slip39-check-mode", role: "group", "aria-label": T("What to do") });
  const modeButtons = [["backup", "Check a backup"], ["randomness", "Test share randomness"], ["make", "Make shares from dice"]].map(([value, text]) => {
    const button = make("button", { type: "button", class: "tab", "data-value": value, "aria-pressed": "false", text: T(text) });
    mode.appendChild(button);
    return button;
  });

  const lists = {};
  const shareList = (set) => {
    const container = make("div", { id: `slip39-check-shares-${set}` });
    const add = make("button", { type: "button", class: "btn secondary", id: `slip39-check-add-${set}`, text: T("Add a share") });
    lists[set] = { container, add, entries: [] };
    add.onclick = () => addField(set);
    return { container, add };
  };

  const backupPanel = make("div", { id: "slip39-check-backup-panel" });
  const backupShares = shareList("backup");
  const backupNote = make("p", { class: "field-note", text: T("One share per field, as written: most shares have 20 or 33 words. Blank fields are skipped. Enter the shares a recovery needs, or all of them: every share past the threshold is checked against the others.") });
  const backupAddRow = make("div", { class: "row tool-actions" });
  const passLabel = make("label", { class: "field", for: "slip39-check-pass" });
  const passText = make("span", { text: T("Passphrase (optional)") });
  const passInput = make("input", { id: "slip39-check-pass", autocomplete: "off", spellcheck: "false", autocapitalize: "off", autocorrect: "off", "data-i18n-skip": "", translate: "no", placeholder: T("Enter a passphrase, or leave blank for none") });
  const passVault = new PassphraseVault();
  const passField = bindVaultField(passInput, passVault);
  const runRow = make("div", { class: "row tool-actions" });
  const runButton = make("button", { type: "button", class: "btn primary", id: "slip39-check-run", text: T("Combine shares") });

  const randomPanel = make("div", { id: "slip39-check-random-panel", hidden: true });
  const randomIntro = make("p", { class: "edge-note is-info", id: "slip39-check-random-intro", text: T("On the device, make two share sets for two different throwaway wallets, turning it off and on in between, and enter a full recovery set of each. The shares carry the random values the device split each secret with; a working generator never repeats them between wallets. This is a tripwire for generators that repeat or are broken, not proof of good randomness.") });
  const randomWarning = make("p", { class: "edge-note is-private", id: "slip39-check-random-warning", text: T("Use throwaway wallets only. Never enter shares of a wallet that holds, or will hold, funds. No passphrase is needed.") });
  const setALabel = make("p", { class: "label section-band", text: T("First wallet's shares") });
  const setA = shareList("a");
  const setAAddRow = make("div", { class: "row tool-actions" });
  const setBLabel = make("p", { class: "label section-band", text: T("Second wallet's shares") });
  const setB = shareList("b");
  const setBAddRow = make("div", { class: "row tool-actions" });
  const compareRow = make("div", { class: "row tool-actions" });
  const compareButton = make("button", { type: "button", class: "btn primary", id: "slip39-check-compare", text: T("Compare the two sets") });

  // Make shares from dice: the rolls are the only randomness (slip39.js).
  const makePanel = make("div", { id: "slip39-check-make-panel", hidden: true });
  const makeIntro = make("p", { class: "edge-note is-info", id: "slip39-check-make-intro", text: T("Roll a fair six-sided die and type every roll. The rolls are the only randomness: they become the master secret and every value the split needs, so no device's random number generator is trusted. Then restore your hardware wallet from these shares.") });
  const sizeControl = make("div", { class: "segmented-control", id: "slip39-check-make-size", role: "group", "aria-label": T("Secret size") });
  const sizeButtons = [["16", "128-bit (20-word shares)"], ["32", "256-bit (33-word shares)"]].map(([value, text]) => {
    const button = make("button", { type: "button", class: "tab", "data-value": value, "aria-pressed": "false", text: T(text) });
    sizeControl.appendChild(button);
    return button;
  });
  const diceLabel = make("label", { class: "field", for: "slip39-check-make-dice" });
  const diceName = make("span", { text: T("Dice rolls (faces 1 to 6)") });
  const diceCount = make("span", { class: "field-note", id: "slip39-check-make-count" });
  const diceCue = make("span");
  const diceInput = make("textarea", { id: "slip39-check-make-dice", rows: "3", inputmode: "numeric", spellcheck: "false", autocomplete: "off", autocapitalize: "off", autocorrect: "off", "aria-describedby": "slip39-check-make-count" });
  const numberSelect = (id, label, chosen) => {
    const field = make("label", { class: "field", for: id });
    const select = make("select", { id });
    for (let n = 1; n <= 16; n++) select.appendChild(make("option", { value: String(n), text: String(n) }));
    field.append(make("span", { text: T(label) }), select);
    select.value = String(chosen);
    return { field, select };
  };
  const thresholdChoice = numberSelect("slip39-check-make-threshold", "Shares needed to restore", 2);
  const countChoice = numberSelect("slip39-check-make-shares", "Shares to make", 3);
  const makePassLabel = make("label", { class: "field", for: "slip39-check-make-pass" });
  const makePassInput = make("input", { id: "slip39-check-make-pass", autocomplete: "off", spellcheck: "false", autocapitalize: "off", autocorrect: "off", "data-i18n-skip": "", translate: "no", placeholder: T("Enter a passphrase, or leave blank for none") });
  const makeVault = new PassphraseVault();
  const makeField = bindVaultField(makePassInput, makeVault);
  const makeRow = make("div", { class: "row tool-actions" });
  const makeButton = make("button", { type: "button", class: "btn primary", id: "slip39-check-make-run", text: T("Make shares") });

  const concealedBlock = make("div", { id: "slip39-check-concealed", hidden: true });
  const concealedNote = make("p", { class: "edge-note is-muted", text: T("Your shares were hidden when you left the page or stopped using it. Show them again to carry on.") });
  const concealedActions = make("div", { class: "row tool-actions" });
  const unconcealButton = make("button", { type: "button", class: "btn secondary", id: "slip39-check-unconceal", text: T("Show my shares") });
  // One Clear, beside whichever action is showing (layout() moves it).
  const clearButton = make("button", { type: "button", class: "btn secondary", id: "slip39-check-clear", text: T("Clear") });

  const result = make("div", { id: "slip39-check-result", "data-state": "empty" });
  // The verdict is one note, as the fee-bump check's: a headline, then the
  // findings and what was compared, when there are any.
  const status = make("div", { class: "edge-note", id: "slip39-check-status", role: "status", "aria-live": "polite", hidden: true });
  const headline = make("p");
  const headlinePlain = make("span");
  const headlineStrong = make("strong");
  // Shares made from dice, masked until Show shares.
  const madeBlock = make("div", { id: "slip39-check-made", hidden: true });
  const madeActions = make("div", { class: "row tool-actions" });
  const madeReveal = make("button", { type: "button", class: "btn secondary", id: "slip39-check-made-reveal", "aria-pressed": "false" });
  const madeList = make("div", { id: "slip39-check-made-list" });
  const madeNote = make("p", { class: "edge-note is-info", id: "slip39-check-made-note", text: T("Write each share on its own card, word for word, and keep the cards apart. Then type the cards back with Check my written shares: every share you type must be one of the shares made here, and a share you leave out is not checked. On your hardware wallet, restore from SLIP-39 (Shamir) shares.") });
  const madeCheckRow = make("div", { class: "row tool-actions" });
  const madeCheck = make("button", { type: "button", class: "btn primary", id: "slip39-check-made-check", text: T("Check my written shares") });
  const restoredBlock = make("div", { id: "slip39-check-restored", hidden: true });
  // Replace these shares: under a combined backup, new shares for the same
  // wallet from the user's dice (slip39.js slip39ResplitFromDice).
  const resplitBlock = make("div", { id: "slip39-check-resplit", hidden: true });
  const resplitText = make("p", { class: "muted label-description", text: T("Make new shares for the same wallet, with randomness from your own dice. Use it to change how many shares you have or need, or to retire a set after a share was lost: once the new shares are written and checked, destroy every old one. Every passphrase opens the same wallet as before. It cannot help if an old share may already have been seen; then make a new wallet and move the funds.") });
  const resplitDiceLabel = make("label", { class: "field", for: "slip39-check-resplit-dice" });
  const resplitCount = make("span", { class: "field-note", id: "slip39-check-resplit-count" });
  const resplitCue = make("span");
  const resplitDice = make("textarea", { id: "slip39-check-resplit-dice", rows: "3", inputmode: "numeric", spellcheck: "false", autocomplete: "off", autocapitalize: "off", autocorrect: "off", "aria-describedby": "slip39-check-resplit-count" });
  const resplitSharesChoice = numberSelect("slip39-check-resplit-shares", "Shares to make", 3);
  const resplitThresholdChoice = numberSelect("slip39-check-resplit-threshold", "Shares needed to restore", 2);
  const resplitRow = make("div", { class: "row tool-actions" });
  const resplitButton = make("button", { type: "button", class: "btn primary", id: "slip39-check-resplit-run", text: T("Make new shares") });
  const resplitStatus = make("p", { class: "edge-note is-private", id: "slip39-check-resplit-status", hidden: true });
  const summary = make("p", { class: "muted", id: "slip39-check-summary" });
  const fingerprintBlock = make("div", { id: "slip39-check-fingerprint" });
  const addressLabel = make("p", { class: "label", id: "slip39-check-address-label", text: T("First receive addresses (Native SegWit)") });
  const addressBlock = make("div", { id: "slip39-check-addresses" });
  const addressesWithheld = make("p", { class: "muted", id: "slip39-check-addresses-withheld", hidden: true, text: T("Receive addresses are shown only once this check passes.") });
  const finalNote = make("p", { class: "edge-note is-info", id: "slip39-check-final", text: T("Compare the master fingerprint and the first address with your wallet. That is the final check: SLIP-39 accepts any passphrase and cannot tell you it is wrong, so only the right one gives your wallet.") });
  const findingList = make("ul", { id: "slip39-check-findings", hidden: true });
  const checkedNote = make("p", { id: "slip39-check-checked", hidden: true });

  backupAddRow.append(backupShares.add);
  runRow.append(runButton);
  passLabel.append(passText, passInput);
  backupPanel.append(backupShares.container, backupNote, backupAddRow, passLabel, runRow);
  setAAddRow.append(setA.add);
  setBAddRow.append(setB.add);
  compareRow.append(compareButton);
  randomPanel.append(randomIntro, randomWarning, setALabel, setA.container, setAAddRow, setBLabel, setB.container, setBAddRow, compareRow);
  diceCount.append(diceCue);
  diceLabel.append(diceName, diceCount, diceInput);
  makePassLabel.append(make("span", { text: T("Passphrase (optional)") }), makePassInput);
  makeRow.append(makeButton);
  makePanel.append(makeIntro, sizeControl, diceLabel, countChoice.field, thresholdChoice.field, makePassLabel, makeRow);
  madeActions.append(madeReveal);
  madeCheckRow.append(madeCheck);
  madeBlock.append(madeActions, madeList, madeNote, madeCheckRow);
  concealedActions.append(unconcealButton);
  concealedBlock.append(concealedNote, concealedActions);
  restoredBlock.append(make("hr", { class: "result-divider" }), summary, fingerprintBlock, addressLabel, addressBlock, addressesWithheld, finalNote);
  status.append(headline, findingList, checkedNote);
  resplitCount.append(resplitCue);
  resplitDiceLabel.append(make("span", { text: T("Dice rolls (faces 1 to 6)") }), resplitCount, resplitDice);
  resplitRow.append(resplitButton);
  resplitBlock.append(make("p", { class: "label section-band", text: T("Replace these shares") }), resplitText, resplitDiceLabel, resplitSharesChoice.field, resplitThresholdChoice.field, resplitRow, resplitStatus);
  result.append(status, madeBlock, restoredBlock, resplitBlock);
  host.replaceChildren(mode, backupPanel, randomPanel, makePanel, concealedBlock, result);

  // ── State ────────────────────────────────────────────────────────────────
  let current = "backup";
  let restored = null; // { fingerprint, addresses: { network: [...] }, shape }
  let made = null; // { shares: [words], threshold, count, rolls, from: "make" | "replace" | "replace-no-rolls", passphrase: boolean (Make only) } while made shares show
  // While the shares just made are checked: the wallet they restore and a
  // digest of each of them, set by Check my written shares. Kept in memory
  // only; wiped when dropped, by a change to another mode, Clear, End session
  // or the next check from paper.
  let expected = null;
  const dropExpected = () => {
    for (const digest of expected?.digests ?? []) digest.fill(0);
    expected = null;
  };
  const sameBytes = (a, b) => {
    if (a.length !== b.length) return false;
    let diff = 0;
    for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
    return diff === 0;
  };
  let madeShown = false;
  // The question before Check my written shares (askConfirm): its dialog,
  // its parts and the made set it was opened over.
  let confirmModal = null, confirmFor = null, confirmCard = null, confirmLine = null, confirmProceed = null, confirmCancel = null;
  let size = 16;
  let concealed = false;
  const held = {}; // the fields' text while concealed, per set
  let destroyed = false;

  function currentNetwork() {
    try {
      return network();
    } catch {
      return "mainnet";
    }
  }

  // These button actions make or restore secrets without an input event. A
  // panel mounted on its own has no lock to ask; a policy failure fails closed.
  const onlineLocked = (fieldId) => {
    try {
      return globalThis.hodlFileLock?.panelLocked?.(fieldId) === true;
    } catch {
      return true;
    }
  };
  const passphraseRefused = (id) => {
    try {
      return globalThis.hodlFileLock?.passphraseRefused?.(id) === true;
    } catch {
      return true;
    }
  };
  const onlineRefusal = () => {
    try {
      return globalThis.hodlFileLock?.fileRefusal?.() ?? "";
    } catch {
      return "";
    }
  };

  // ── Share fields ─────────────────────────────────────────────────────────
  function addField(set) {
    const list = lists[set];
    if (destroyed || concealed || list.entries.length >= MAX_FIELDS) return;
    const n = list.entries.length + 1, id = `slip39-check-${set}-share-${n}`;
    // As the Key Station's seed field: the name, a line under it that counts
    // the words (and after a check, says whether the share reads), the field.
    const label = make("label", { class: "field", for: id });
    const name = make("span", { text: T("Share {n}", { n }) });
    const note = make("span", { class: "field-note", id: `${id}-status`, "data-slip39-share-status": "", "data-slip39-set": set, "data-slip39-share": String(n), hidden: true });
    const cue = make("span");
    note.append(cue);
    const field = make("textarea", { id, rows: "3", spellcheck: "false", autocomplete: "off", autocapitalize: "off", autocorrect: "off", "data-slip39-set": set, "data-slip39-share": String(n), "aria-describedby": `${id}-status` });
    const entry = { label, field, note, cue };
    field.oninput = () => {
      if (concealed) return;
      if (result.getAttribute("data-state") !== "empty") markStale(T(current === "backup" ? "The shares changed. Combine them again." : "The shares changed. Compare the sets again."));
      else countWords(entry);
    };
    label.append(name, note, field);
    list.entries.push(entry);
    list.container.append(label);
    list.add.disabled = list.entries.length >= MAX_FIELDS;
  }

  function resetList(set) {
    const list = lists[set];
    for (const { label, field } of list.entries) {
      field.value = "";
      forget(label);
      label.remove();
    }
    list.entries = [];
    list.add.disabled = false;
    while (list.entries.length < START_FIELDS) addField(set);
  }

  // A share's line: its result after a check (the shared green or red cue),
  // or else how many words it holds, as the Key Station counts a seed.
  const setNote = (entry, state, text) => {
    if (!state) return countWords(entry);
    entry.note.setAttribute("data-slip39-share-state", state);
    entry.cue.className = state === "error" ? "meta-cue is-error" : "meta-cue";
    entry.field.classList.toggle("bad", state === "error");
    relabel(entry.cue, "text", text);
    entry.note.hidden = false;
  };
  function countWords(entry) {
    const words = entry.field.value.trim().split(/\s+/).filter(Boolean).length;
    entry.note.removeAttribute("data-slip39-share-state");
    entry.cue.className = "";
    entry.field.classList.remove("bad");
    // No target: valid shares run from 20 to 59 words, so "of 33" would
    // mislead for the rarer lengths (a 160-bit share has 23).
    relabel(entry.cue, "text", T("{entered} SLIP-39 words entered", { entered: words }));
    entry.note.hidden = words === 0;
  }
  const clearNotes = () => {
    for (const list of Object.values(lists)) for (const entry of list.entries) countWords(entry);
  };

  // Reads one set's non-blank fields: the shares, their field numbers, and
  // whether any failed to read (marked on its own field).
  function readList(set) {
    const shares = [], numbers = [];
    let failed = false;
    for (const [i, entry] of lists[set].entries.entries()) {
      if (!entry.field.value.trim()) {
        setNote(entry, null);
        continue;
      }
      const parsed = parseSlip39Share(entry.field.value);
      if (!parsed.ok) {
        failed = true;
        setNote(entry, "error", T(SHARE_FAILURE[parsed.reason] ?? SHARE_FAILURE.checksum, parsed));
        continue;
      }
      const { share } = parsed;
      shares.push(share);
      numbers.push(i + 1);
      setNote(entry, "ok", T("Checksum correct. Group {group} of {groups}, member {member}; this group needs {threshold}.", { group: share.groupIndex + 1, groups: share.groupCount, member: share.memberIndex + 1, threshold: share.memberThreshold }));
    }
    return { shares, numbers, failed };
  }
  const wipeShares = (...reads) => {
    for (const read of reads) for (const share of read.shares) wipeSlip39(share);
  };

  // ── Result ───────────────────────────────────────────────────────────────
  // The headline is bold when findings or a tally follow it in the note.
  const setStatus = (className, text, reason = null) => {
    status.className = className;
    if (reason) status.setAttribute("data-slip39-reason", reason);
    else status.removeAttribute("data-slip39-reason");
    const detailed = !findingList.hidden || !checkedNote.hidden;
    headline.replaceChildren(detailed ? headlineStrong : headlinePlain);
    relabel(headlinePlain, "text", detailed ? () => "" : text);
    relabel(headlineStrong, "text", detailed ? text : () => "");
    status.hidden = !text();
  };
  const setState = (state) => result.setAttribute("data-state", state);

  // The builders' markup carries the readouts' copy and QR controls; it is
  // drawn again, in the page's language, on a network or language change.
  // Not while the shares just made are being checked: re-splitting what was
  // typed there would replace the result of that check.
  const resplitOffered = () => !concealed && Boolean(restored) && current === "backup" && !made && !expected;
  const renderRestored = () => {
    restoredBlock.hidden = !restored;
    // Offered only under a backup combined in this mode, until it is re-split.
    resplitBlock.hidden = !resplitOffered();
    countResplit();
    if (!restored) {
      relabel(summary, "text", () => "");
      fingerprintBlock.innerHTML = "";
      addressBlock.innerHTML = "";
      addressBlock.removeAttribute("data-slip39-addresses");
      summary.removeAttribute("data-slip39-checked");
      summary.removeAttribute("data-slip39-combined");
      summary.removeAttribute("data-slip39-describes");
      return;
    }
    fingerprintBlock.innerHTML = fieldHtml("Master fingerprint", restored.fingerprint);
    refresh(addressLabel);
    renderAddresses();
  };
  // A failed check of the shares just made keeps the fingerprint, which
  // shows what went wrong, but no receive address of that wallet: none of
  // them, nor their copy and QR controls, until the check passes.
  const renderAddresses = () => {
    if (!restored) return;
    const withheld = Boolean(restored.withheld);
    addressLabel.hidden = withheld;
    finalNote.hidden = withheld;
    addressesWithheld.hidden = !withheld;
    addressBlock.setAttribute("data-slip39-addresses", withheld ? "withheld" : "shown");
    if (withheld) {
      relabel(addressesWithheld, "text", T(made?.from === "make"
        ? "Receive addresses stay hidden until Check my written shares passes."
        : "Receive addresses are shown only once this check passes."));
      addressBlock.innerHTML = "";
      return;
    }
    const network = currentNetwork(), shown = restored.addresses[network] ?? restored.addresses.mainnet;
    addressBlock.innerHTML = addressTableHtml(shown.map((address, index) => ({ index, path: `m/84'/${coinType(network)}'/0'/0/${index}`, address })));
  };

  const setFindings = (items) => {
    for (const item of findingList.children) forget(item);
    findingList.replaceChildren(...items.map(([kind, text]) => make("li", { "data-slip39-finding": kind, text })));
    findingList.hidden = items.length === 0;
  };
  const setChecked = (text) => {
    relabel(checkedNote, "text", text ?? (() => ""));
    checkedNote.hidden = !text;
  };

  // The made shares, as private values: bullets until Show shares.
  const renderMade = () => {
    madeBlock.hidden = !made;
    for (const item of madeList.children) forget(item);
    if (!made) {
      madeList.replaceChildren();
      return;
    }
    relabel(madeReveal, "text", T(madeShown ? "Hide shares" : "Show shares"));
    madeReveal.setAttribute("aria-pressed", String(madeShown));
    madeList.replaceChildren(...made.shares.map((share, i) => {
      const item = make("div", { "data-slip39-made-share": String(i + 1) });
      const value = make("div", { translate: "no", "data-i18n-skip": "" });
      value.innerHTML = privateValue(madeShown ? share : "\u2022".repeat(share.split(" ").length * 4), madeShown);
      item.append(make("p", { class: "label", text: T("Share {n} of {count}", { n: i + 1, count: made.count }) }), value);
      return item;
    }));
  };

  const resetResult = () => {
    closeConfirm();
    result.removeAttribute("data-slip39-expected");
    result.removeAttribute("data-slip39-unchecked");
    restored = null;
    made = null;
    madeShown = false;
    setResplitStatus(null);
    renderMade();
    renderRestored();
    setFindings([]);
    setChecked(null);
    setStatus("edge-note", () => "");
    setState("empty");
  };

  // A share or the passphrase changed: nothing of the last result stays.
  const markStale = (text) => {
    resetResult();
    clearNotes();
    setState("stale");
    setStatus("edge-note is-muted", text);
  };

  // Keep the state under an online refusal: clearing it to "empty" over a
  // made or restored wallet would stop the next edit marking that wallet stale.
  let stateBeforeOnlineRefusal = null;
  const fail = (text, reason = null) => {
    if (reason === "online-lock") stateBeforeOnlineRefusal = result.getAttribute("data-state");
    setState("failed");
    setStatus("edge-note is-private", text, reason);
  };
  const clearOnlineRefusal = () => {
    if (status.getAttribute("data-slip39-reason") === "online-lock") {
      const state = stateBeforeOnlineRefusal ?? "empty";
      stateBeforeOnlineRefusal = null;
      setStatus("edge-note", () => "");
      if (result.getAttribute("data-state") === "failed") setState(state);
    }
    if (resplitStatus.getAttribute("data-slip39-reason") === "online-lock") setResplitStatus(null);
  };

  // A refusal as text. `numbers` maps a share's place in the set to its field.
  const refusalText = (refusal, numbers = [], setName = null) => {
    const vars = {
      ...refusal,
      share: numbers[refusal.share] ?? "",
      first: numbers[0] ?? "",
      group: refusal.group === null || refusal.group === undefined ? "" : refusal.group + 1,
      iterations: refusal.exponent === undefined ? "" : (10000 * 2 ** refusal.exponent).toLocaleString("en-US"),
    };
    const text = SET_FAILURE[refusal.reason] ?? SET_FAILURE.digest;
    return () => {
      const filled = { ...vars };
      if (refusal.reason === "mismatch") filled.field = say(FIELD_NAME[refusal.field] ?? refusal.field);
      if (refusal.set) filled.set = say(refusal.set === "a" ? "The first set" : "The second set");
      const body = say(text, filled);
      const where = setName ? say(setName) : "";
      return `${where ? `${where}: ` : ""}${body} ${say("No wallet is shown.")}`;
    };
  };

  // `wholeBackup`: more shares were entered than combined.
  const summaryText = (shape, wholeBackup = false) => () => {
    const list = shape.groups.map((group) => group.index + 1).join(", ");
    const groups = shape.groupCount === 1
      ? say("One group; {threshold} of its shares are needed.", { threshold: shape.groups[0].threshold })
      : wholeBackup
        ? say("{need} of {count} groups are needed; the shares combined are from groups {list}.", { need: shape.groupThreshold, count: shape.groupCount, list })
        : say("{need} of {count} groups are needed; these shares are from groups {list}.", { need: shape.groupThreshold, count: shape.groupCount, list });
    const details = say("{bits}-bit master secret, identifier {identifier}, iteration exponent {exponent}.", { bits: shape.length * 8, identifier: shape.identifier, exponent: shape.iterationExponent });
    return `${groups} ${details}${shape.extendable ? ` ${say("Extendable backup.")}` : ""}`;
  };

  // The fields a "stray-share" or "stray-group" refusal names.
  const markStray = (refusal, read) => {
    const text = T("Not part of this backup: not on the same split as the other shares.");
    const mark = (at) => setNote(lists.backup.entries[read.numbers[at] - 1], "error", text);
    if (refusal.reason === "stray-share") mark(refusal.share);
    if (refusal.reason === "stray-group") read.shares.forEach((share, at) => share.groupIndex === refusal.group && mark(at));
  };

  function runBackup() {
    if (destroyed || concealed) return;
    clearOnlineRefusal();
    if (passphraseRefused(passInput.id)) return fail(onlineRefusal, "online-lock");
    resetResult();
    const read = readList("backup");
    try {
      if (read.failed) return fail(T("A share could not be read. Check the marked fields. No wallet is shown."));
      if (!read.shares.length) return fail(refusalText({ reason: "no-shares" }));
      let passphrase = null, combined = null;
      // The places of typed shares that are not among the shares just made,
      // and which shares just made were typed back (by their place in the
      // made set, so the same card typed twice counts once).
      const notMade = [], typedBack = new Set();
      try {
        const checked = checkAllShares(read.shares);
        if (!checked.ok) {
          markStray(checked, read);
          return fail(refusalText(checked, read.numbers));
        }
        if (expected) read.shares.forEach((share, at) => {
          const digest = shareDigest(share);
          const index = expected.digests.findIndex((made) => sameBytes(made, digest));
          if (index < 0) notMade.push(at);
          else typedBack.add(index);
          digest.fill(0);
        });
        passphrase = passVault.bytes();
        combined = combineSlip39(checked.shares, passphrase, { maxIterationExponent });
        if (!combined.ok) return fail(refusalText(combined, read.numbers));
        const derived = derive(combined.masterSecret);
        const { masterSecret, ...shape } = combined;
        restored = { fingerprint: derived.fingerprint, addresses: derived.addresses, shape, checked: checked.checked, combined: checked.shares.length };
      } catch {
        return fail(T("These shares could not be combined. No wallet is shown."));
      } finally {
        passphrase?.fill(0);
        wipeSlip39(combined);
      }
      setState("restored");
      if (expected) {
        // Every share typed must be one of the shares just made: an older
        // backup of the same wallet restores it too, but proves nothing about
        // the new copies. And every share just made must be typed back: the
        // rolls are already cleared, so a card left out would show a mistake
        // only when it is needed. The ones left out are named by number only.
        const want = expected.fingerprint, got = restored.fingerprint, same = got === want;
        const madeCount = expected.digests.length;
        const unchecked = expected.digests.map((_, index) => index + 1).filter((number) => !typedBack.has(number - 1));
        restored.withheld = notMade.length > 0 || !same || unchecked.length > 0;
        if (notMade.length) {
          const text = T("Not one of the shares just made.");
          for (const at of notMade) setNote(lists.backup.entries[read.numbers[at] - 1], "error", text);
          result.setAttribute("data-slip39-expected", "not-made");
          setStatus("edge-note is-private", same
            ? T("These are not the shares just made, though they restore the same wallet: the marked shares are not among them. Type back the new copies. Destroy nothing until they pass.")
            : T("These are not the shares just made: the marked shares are not among them, and they restore a different wallet, master fingerprint {got}, not {want}. Type back the new copies. Destroy nothing until they pass.", { got, want }));
        } else if (!same) {
          result.setAttribute("data-slip39-expected", "mismatch");
          setStatus("edge-note is-private", T("These are the shares just made, but they restore a different wallet: master fingerprint {got}, not {want}. The passphrase differs from the one they were made with. Destroy nothing until they match.", { got, want }));
        } else if (unchecked.length) {
          // Not a pass: the shares typed are right, but some were not typed.
          // The check stays, so the remaining cards can be added and checked.
          // Red, as every result here that asks to destroy nothing yet.
          result.setAttribute("data-slip39-expected", "incomplete");
          result.setAttribute("data-slip39-unchecked", unchecked.join(" "));
          setStatus("edge-note is-private", T("{typed} of the {made} shares just made were typed back, and they restore the wallet just made, master fingerprint {want}. Not checked: {unchecked}. Type the remaining cards to finish the check. Destroy nothing until all {made} are typed back.", { typed: typedBack.size, made: madeCount, want, unchecked: unchecked.join(", ") }));
        } else {
          result.setAttribute("data-slip39-expected", "match");
          setStatus("edge-note is-public", T("All {made} shares just made were typed back, and they restore the wallet just made, master fingerprint {want}. Every checksum and digest is correct.", { made: madeCount, want }));
        }
      } else setStatus("edge-note is-public", restored.checked > restored.combined
        ? T("All {checked} shares belong to this backup: {combined} combine, and every other one is on the same split. Every checksum and digest is correct. This is the wallet they restore.", { checked: restored.checked, combined: restored.combined })
        : T("The shares combine: every checksum and digest is correct. This is the wallet they restore."));
      summary.setAttribute("data-slip39-checked", String(restored.checked));
      summary.setAttribute("data-slip39-combined", String(restored.combined));
      summary.setAttribute("data-slip39-describes", "entered");
      relabel(summary, "text", summaryText(restored.shape, restored.checked > restored.combined));
      renderRestored();
    } finally {
      wipeShares(read);
    }
  }

  // A roll count under a dice box: "ok" only for text the maker accepts
  // (faces 1 to 6, with spaces or line breaks between them, and enough of
  // them), "invalid" for any other character, "short" otherwise.
  const showRolls = (count, cue, text, need) => {
    const have = (text.match(/[1-6]/g) ?? []).length;
    const state = /[^1-6\s]/.test(text) ? "invalid" : have >= need ? "ok" : "short";
    count.setAttribute("data-slip39-rolls", String(have));
    count.setAttribute("data-slip39-rolls-needed", String(need));
    count.setAttribute("data-slip39-rolls-state", state);
    cue.className = { ok: "meta-cue", invalid: "meta-cue is-error" }[state] ?? "";
    relabel(cue, "text", state === "invalid" ? T("{have} of {need} rolls. Only the faces 1 to 6 can be typed here, with spaces or line breaks between them.", { have, need }) : T("{have} of {need} rolls", { have, need }));
  };
  // The re-split's roll count: enough fair-die rolls for the backup's
  // secret, ceil(bits / log2(6)), or none for one share of a backup that is
  // not extendable, which is fixed by the original set. Then the dice box is
  // emptied and locked, so no typed text sits there unread, and the cue is
  // a plain note, not the green "enough rolls" one.
  const resplitRollsNeeded = () => (restored ? slip39ResplitRollsNeeded(restored.shape, Number(resplitThresholdChoice.select.value), Number(resplitSharesChoice.select.value)) : slip39DiceRollsNeeded(16));
  function countResplit() {
    const need = resplitRollsNeeded();
    resplitDice.disabled = need === 0;
    if (need > 0) return showRolls(resplitCount, resplitCue, resplitDice.value, need);
    resplitDice.value = "";
    resplitCount.setAttribute("data-slip39-rolls", "0");
    resplitCount.setAttribute("data-slip39-rolls-needed", "0");
    resplitCount.setAttribute("data-slip39-rolls-state", "not-needed");
    resplitCue.className = "";
    relabel(resplitCue, "text", T("No rolls needed: this backup is not extendable, so a single share is determined by the original set."));
  }
  // A refusal also names its reason, as the result's data attributes do.
  function setResplitStatus(text, reason) {
    relabel(resplitStatus, "text", text ?? (() => ""));
    resplitStatus.hidden = !text;
    if (reason) resplitStatus.setAttribute("data-slip39-reason", reason);
    else resplitStatus.removeAttribute("data-slip39-reason");
  }

  function runResplit() {
    if (destroyed || concealed || current !== "backup" || !restored || made || expected) return;
    clearOnlineRefusal();
    if (onlineLocked("slip39-check-resplit-dice")) return setResplitStatus(onlineRefusal, "online-lock");
    setResplitStatus(null);
    const threshold = Number(resplitThresholdChoice.select.value), count = Number(resplitSharesChoice.select.value);
    const read = readList("backup");
    let outcome = null;
    try {
      if (read.failed || !read.shares.length) return setResplitStatus(T("The shares above could not be read again. Combine them again."));
      // A backup entered whole is re-split from the shares its check combined.
      const checked = checkAllShares(read.shares);
      if (!checked.ok) return setResplitStatus(refusalText(checked, read.numbers), checked.reason);
      // With no rolls needed the locked box is emptied again and never read,
      // so text a script put there is neither used nor left behind.
      const need = resplitRollsNeeded();
      if (need === 0) countResplit();
      outcome = slip39ResplitFromDice(checked.shares, need === 0 ? "" : resplitDice.value, { threshold, count });
      if (!outcome.ok) {
        const vars = { ...outcome, bits: restored.shape.length * 8 }, text = MAKE_FAILURE[outcome.reason] ?? SET_FAILURE[outcome.reason] ?? SET_FAILURE.digest;
        return setResplitStatus(() => `${say(text, vars)} ${say("No shares were made.")}`, outcome.reason);
      }
    } catch {
      return setResplitStatus(T("The new shares could not be made."));
    } finally {
      wipeShares(read);
    }
    // One share of a backup that is not extendable: no rolls were read.
    const rolled = outcome.rolls > 0;
    made = { shares: outcome.shares, threshold, count, rolls: outcome.rolls, from: rolled ? "replace" : "replace-no-rolls" };
    madeShown = false;
    const { extendable, iterationExponent, length } = restored.shape;
    summary.setAttribute("data-slip39-describes", "made");
    relabel(summary, "text", summaryText({ identifier: outcome.identifier, extendable, iterationExponent, groupThreshold: 1, groupCount: 1, length, groups: [{ index: 0, threshold, members: [] }] }));
    setState("made");
    setStatus("edge-note is-public", rolled
      ? T("Made {count} new shares for the same wallet from {rolls} rolls. Any {threshold} of them restore it. Once they are written and checked, destroy every old share.", { count, rolls: made.rolls, threshold })
      : T("Made one share for the same wallet. It is determined by the original set and matches any earlier single share of this backup word for word, so the check also passes on an earlier single card. Keep the card that passes the check, and destroy only the other shares of this backup."));
    renderMade();
    renderRestored();
  }

  // The roll count under the dice field, as the Key Station counts rolls.
  const countRolls = () => showRolls(diceCount, diceCue, diceInput.value, slip39DiceRollsNeeded(size));
  const setSize = (next) => {
    size = next;
    for (const button of sizeButtons) button.setAttribute("aria-pressed", String(Number(button.getAttribute("data-value")) === size));
    countRolls();
  };
  // The rolls or a setting changed: the shares shown are no longer theirs.
  const makeChanged = () => {
    if (current === "make" && result.getAttribute("data-state") !== "empty") markStale(T("The rolls or a setting changed. Make the shares again."));
  };

  function runMake() {
    // Only in Make shares from dice: elsewhere its button is hidden.
    if (destroyed || concealed || current !== "make") return;
    clearOnlineRefusal();
    if (onlineLocked("slip39-check-make-dice") || passphraseRefused(makePassInput.id)) {
      // Keep any shares already made: a refusal must not lose a backup that
      // is not written down yet. Their reveal is refused while locked too.
      return fail(onlineRefusal, "online-lock");
    }
    resetResult();
    const threshold = Number(thresholdChoice.select.value), count = Number(countChoice.select.value);
    let passphrase = null, outcome = null;
    try {
      passphrase = makeVault.bytes();
      outcome = slip39SharesFromDice(diceInput.value, { bytes: size, threshold, count, passphrase });
      if (!outcome.ok) {
        const vars = { ...outcome, bits: size * 8 }, text = MAKE_FAILURE[outcome.reason] ?? MAKE_FAILURE.count;
        return fail(() => `${say(text, vars)} ${say("No shares were made.")}`);
      }
      const derived = derive(outcome.masterSecret);
      restored = { fingerprint: derived.fingerprint, addresses: derived.addresses, withheld: true, shape: { identifier: outcome.identifier, extendable: false, iterationExponent: 1, groupThreshold: 1, groupCount: 1, length: size, groups: [{ index: 0, threshold, members: [] }] } };
      made = { shares: outcome.shares, threshold, count, rolls: outcome.rolls, from: "make", passphrase: passphrase.length > 0 };
    } catch {
      restored = null;
      made = null;
      return fail(T("The shares could not be made."));
    } finally {
      passphrase?.fill(0);
      outcome?.masterSecret?.fill(0);
    }
    setState("made");
    setStatus("edge-note is-public", made.passphrase
      ? T("Made {count} shares from {rolls} rolls, with a passphrase. Any {threshold} of them, together with that passphrase, restore the wallet below.", { count, rolls: made.rolls, threshold })
      : T("Made {count} shares from {rolls} rolls, with no passphrase. Any {threshold} of them restore the wallet below.", { count, rolls: made.rolls, threshold }));
    summary.setAttribute("data-slip39-describes", "made");
    relabel(summary, "text", summaryText(restored.shape));
    renderMade();
    renderRestored();
  }

  const valueName = ({ level, group, x }) => {
    if (level === "group") return x === 254 ? say("The random part of the group-level digest share") : say("Group {group}'s group share, drawn at random", { group: x + 1 });
    return x === 254 ? say("The random part of group {group}'s digest share", { group: group + 1 }) : say("Share {member} of group {group}, drawn at random", { member: x + 1, group: group + 1 });
  };
  const setName = (set) => say(set === "a" ? "the first set" : "the second set");
  const findingText = (finding) => () => {
    switch (finding.kind) {
      case "same-backup": return say("Both sets restore the same wallet and carry the same identifier. Either they are from one backup, or the device made the same wallet twice, which a working generator never does. Make two new throwaway wallets and test again.");
      case "same-secret": return say("Both sets restore the same wallet. The test needs two different wallets; if you made two, the device repeated its secret.");
      case "same-identifier": return say("Both sets have the same identifier. A working generator does this for about 1 in 32,768 pairs of wallets: test again with two new wallets.");
      case "repeat": return say(finding.whole ? "{a} in the first set is the same as {b} in the second set ({length} bytes)." : "{a} in the first set and {b} in the second set share {length} bytes.", { a: valueName(finding.a), b: valueName(finding.b), length: finding.length });
      case "repeat-within": return say("{a} and {b} in {set} share {length} bytes.", { a: valueName(finding.a), b: valueName(finding.b), set: setName(finding.set), length: finding.length });
      case "more-repeats": return say("More values repeat than are listed here; the list stops at {count}.", { count: finding.listed });
      case "pattern": return say(PATTERN_TEXT[finding.pattern] ?? PATTERN_TEXT.counter, { value: valueName(finding.value), set: setName(finding.set) });
      default: return say("Unrecognised finding.");
    }
  };

  function runRandomness() {
    if (destroyed || concealed) return;
    resetResult();
    const a = readList("a"), b = readList("b");
    try {
      if (a.failed || b.failed) return fail(T("A share could not be read. Check the marked fields."));
      if (!a.shares.length || !b.shares.length) return fail(T("Enter a full recovery set of each wallet's shares."));
      let outcome;
      try {
        outcome = testRandomness(a.shares, b.shares);
      } catch {
        return fail(T("These shares could not be compared."));
      }
      if (!outcome.ok) {
        // "no-random-values" names its set in the sentence; a set that does
        // not combine gets its name in front, and field numbers from its own list.
        const { set, ...refusal } = outcome;
        if (refusal.reason === "no-random-values") return fail(refusalText(outcome));
        return fail(refusalText(refusal, (set === "b" ? b : a).numbers, set ? (set === "a" ? "The first set" : "The second set") : null));
      }
      const { findings, checked } = outcome;
      setFindings(findings.map((finding) => [finding.kind, findingText(finding)]));
      setChecked(T("Random values compared: {a} from the first set ({aBytes} bytes) and {b} from the second ({bBytes} bytes). They are the random part R of each digest share, and the shares drawn at random where 3 or more are needed.", { a: checked.a.values, aBytes: checked.a.bytes, b: checked.b.values, bBytes: checked.b.bytes }));
      if (!findings.length) {
        setState("no-repeats");
        setStatus("edge-note is-public", T("Nothing repeats between the two sets and no value is a trivial pattern. The device passed this tripwire; that is not proof of good randomness."));
      } else if (findings.every((finding) => finding.kind === "same-identifier")) {
        setState("identifier-only");
        setStatus("edge-note is-info", T("No random value repeats, but the identifier does. Test again with two new throwaway wallets."));
      } else {
        setState("repeats");
        setStatus("edge-note is-private", T("These sets repeat random values or hold trivial ones, which a working generator never does. Do not trust this device's SLIP-39 backups with funds until its maker has explained the result."));
      }
    } finally {
      wipeShares(a, b);
    }
  }

  // ── Layout, conceal and clear ────────────────────────────────────────────
  const layout = () => {
    mode.hidden = concealed;
    backupPanel.hidden = concealed || current !== "backup";
    randomPanel.hidden = concealed || current !== "randomness";
    makePanel.hidden = concealed || current !== "make";
    concealedBlock.hidden = !concealed;
    resplitBlock.hidden = !resplitOffered();
    (concealed ? concealedActions : { backup: runRow, randomness: compareRow, make: makeRow }[current]).append(clearButton);
    for (const button of modeButtons) button.setAttribute("aria-pressed", String(button.getAttribute("data-value") === current));
  };

  const setMode = (next) => {
    if (destroyed || concealed) return;
    // Clicking the mode already selected keeps the check of the shares just
    // made: dropping it there would let the old cards pass unmarked.
    if (next !== current) dropExpected();
    current = next;
    resetResult();
    clearNotes();
    layout();
  };

  const holdsShares = () => diceInput.value !== "" || resplitDice.value !== "" || Object.values(lists).some((list) => list.entries.some((entry) => entry.field.value !== ""));
  // Shown shares go back to bullets and nothing else changes. Leaving the
  // Verify workspace calls this, as the other stations hide what they show
  // when left; what was typed stays on the page.
  const hideShown = () => {
    if (destroyed || !madeShown) return;
    madeShown = false;
    renderMade();
  };
  const conceal = () => {
    if (destroyed) return;
    // The panel goes out of sight, so the question closes unanswered.
    closeConfirm({ restoreFocus: false });
    // Made shares go back to bullets on every trigger, typed or not.
    hideShown();
    if (concealed || !holdsShares()) return;
    concealed = true;
    for (const [set, list] of Object.entries(lists)) {
      held[set] = list.entries.map((entry) => entry.field.value);
      for (const entry of list.entries) entry.field.value = "";
    }
    held.dice = diceInput.value;
    diceInput.value = "";
    held.resplit = resplitDice.value;
    resplitDice.value = "";
    layout();
  };
  const unconceal = () => {
    if (destroyed || !concealed) return;
    clearOnlineRefusal();
    const anchor = current === "make"
      ? "slip39-check-make-dice"
      : lists[current === "randomness" ? "a" : "backup"].entries[0]?.field.id;
    const locked = onlineLocked(anchor);
    if (locked) {
      // Do not put the held text back into locked fields. Forget it and both
      // passphrase vaults, then leave the hidden view with empty fields; the
      // ordinary offline restore is unchanged.
      for (const set of Object.keys(held)) delete held[set];
      passField.clear();
      makeField.clear();
    }
    concealed = false;
    for (const [set, list] of Object.entries(lists)) {
      for (const [i, entry] of list.entries.entries()) entry.field.value = held[set]?.[i] ?? "";
      delete held[set];
    }
    diceInput.value = held.dice ?? "";
    delete held.dice;
    resplitDice.value = held.resplit ?? "";
    delete held.resplit;
    // Rolls kept while hidden may have been typed offline: screen them as the
    // lock screens a paste before they are back on an online page.
    for (const box of [diceInput, resplitDice]) {
      if (box.value === "") continue;
      try { globalThis.hodlFileLock?.screenRestored?.(box); } catch {}
    }
    // The locked restore emptied the fields; their old checksum verdicts are stale.
    if (locked) clearNotes();
    // A language switch while hidden counted the empty boxes.
    countRolls();
    countResplit();
    layout();
    if (locked) fail(onlineRefusal, "online-lock");
  };

  const clear = () => {
    closeConfirm({ restoreFocus: false });
    concealed = false;
    dropExpected();
    for (const set of Object.keys(held)) delete held[set];
    for (const set of Object.keys(lists)) resetList(set);
    passField.clear();
    diceInput.value = "";
    makeField.clear();
    thresholdChoice.select.value = "2";
    countChoice.select.value = "3";
    resplitDice.value = "";
    resplitThresholdChoice.select.value = "2";
    resplitSharesChoice.select.value = "3";
    for (const select of [thresholdChoice.select, countChoice.select, resplitThresholdChoice.select, resplitSharesChoice.select]) {
      select.dispatchEvent(new Event("entropylab:sync-select", { bubbles: true }));
    }
    setSize(16);
    resetResult();
    layout();
    // Everything the panel held is gone, so a blank passphrase is now a choice.
    for (const id of [passInput.id, makePassInput.id]) {
      try { globalThis.hodlFileLock?.resolvePassphraseRefusal?.(id); } catch {}
    }
  };

  // The rolls are the wallet's only randomness, and no private value may reach
  // the OS clipboard: as the dice pad does, both boxes refuse copy, cut and drag.
  const blockClipboard = (event) => event.preventDefault();
  for (const box of [diceInput, resplitDice]) for (const type of ["copy", "cut", "dragstart"]) box.addEventListener(type, blockClipboard);

  for (const button of modeButtons) button.onclick = () => setMode(button.getAttribute("data-value"));
  runButton.onclick = runBackup;
  compareButton.onclick = runRandomness;
  makeButton.onclick = runMake;
  resplitButton.onclick = runResplit;
  resplitDice.oninput = () => {
    if (concealed) return;
    countResplit();
  };
  // One share of one may need no rolls: the count follows the choice.
  for (const choice of [resplitThresholdChoice, resplitSharesChoice]) choice.select.onchange = () => {
    if (concealed) return;
    countResplit();
  };
  for (const button of sizeButtons) button.onclick = () => {
    setSize(Number(button.getAttribute("data-value")));
    makeChanged();
  };
  diceInput.oninput = () => {
    if (concealed) return;
    countRolls();
    makeChanged();
  };
  thresholdChoice.select.onchange = makeChanged;
  countChoice.select.onchange = makeChanged;
  makePassInput.addEventListener("input", makeChanged);
  madeReveal.onclick = () => {
    if (destroyed || concealed || !made) return;
    clearOnlineRefusal();
    if (onlineLocked("slip39-check-make-dice")) {
      madeShown = false;
      renderMade();
      return fail(onlineRefusal, "online-lock");
    }
    madeShown = !madeShown;
    renderMade();
  };
  // The written copies are checked from paper: the backup check opens with
  // no share, no passphrase and no rolls, and passes only for the shares just
  // made. Clearing the rolls means a failed check cannot show these shares
  // again without typing the rolls again, so the button asks first. Cancel
  // (the default focus), Escape and a click on the dimmed page keep
  // everything; hiding the panel, Clear, End session and destroy close the
  // question unanswered. The dialog is built on first use and answers only
  // for the shares it was opened over.
  function closeConfirm(options) {
    confirmFor = null;
    confirmModal?.hide(options);
  }
  const checkFromPaper = () => {
    const asked = confirmFor;
    if (destroyed || concealed || !made || !restored || made !== asked) return closeConfirm();
    const fingerprint = restored.fingerprint, digests = [];
    try {
      for (const text of made.shares) {
        const parsed = parseSlip39Share(text);
        if (!parsed.ok) throw new Error("A share just made could not be read.");
        // The parsed share holds its value: wiped even if the digest throws.
        try {
          digests.push(shareDigest(parsed.share));
        } finally {
          wipeSlip39(parsed.share);
        }
      }
    } catch {
      for (const digest of digests) digest.fill(0);
      return closeConfirm();
    }
    closeConfirm({ restoreFocus: false });
    resetList("backup");
    setMode("backup");
    passField.clear();
    makeField.clear();
    // This is a fresh check from paper, not a continuation of an earlier
    // refused backup check. Both boxes are already empty.
    for (const id of [passInput.id, makePassInput.id]) {
      try { globalThis.hodlFileLock?.resolvePassphraseRefusal?.(id); } catch {}
    }
    diceInput.value = "";
    resplitDice.value = "";
    countRolls();
    countResplit();
    dropExpected();
    expected = { fingerprint, digests };
    layout();
    // The next step is typing the first card.
    lists.backup.entries[0]?.field.focus();
  };
  const askConfirm = () => {
    if (!confirmModal) {
      confirmModal = createModal({
        id: "slip39-check-made-confirm",
        className: "slip39-made-confirm-overlay",
        card: MADE_CONFIRM_CARD,
        focusables: () => [confirmProceed, confirmCancel],
        onDismiss: () => closeConfirm(),
      });
      const part = (name) => confirmModal.overlay.querySelector(`#slip39-check-made-confirm-${name}`);
      relabel(part("title"), "text", T("Have you written every share?"));
      confirmCard = part("dialog");
      confirmLine = part("message");
      confirmProceed = part("proceed");
      confirmCancel = part("cancel");
      relabel(confirmProceed, "text", T("Check my written shares"));
      relabel(confirmCancel, "text", T("Cancel"));
      confirmProceed.onclick = checkFromPaper;
      confirmCancel.onclick = () => closeConfirm();
    }
    // The line is chosen for the shares it is opened over: made from dice,
    // replacing a set, or replacing it by one share with no rolls.
    const from = Object.hasOwn(MADE_CONFIRM_LINE, made.from) ? made.from : "make";
    confirmCard.setAttribute("data-slip39-made-by", from);
    relabel(confirmLine, "text", T(MADE_CONFIRM_LINE[from]));
    confirmFor = made;
    confirmModal.show(confirmCancel, madeCheck);
  };
  madeCheck.onclick = () => {
    if (destroyed || concealed || !made || !restored) return;
    askConfirm();
  };
  unconcealButton.onclick = unconceal;
  clearButton.onclick = clear;
  // After the vault's own input listener, so the edit is in the vault.
  passInput.addEventListener("input", () => {
    if (current === "backup" && result.getAttribute("data-state") !== "empty") markStale(T("The passphrase changed. Combine the shares again."));
  });

  // The header's network picker: the addresses and their path follow it.
  const onNetwork = () => {
    if (destroyed) return;
    refresh(addressLabel);
    renderAddresses();
  };
  doc.addEventListener("hodl:network-default", onNetwork);

  for (const set of Object.keys(lists)) resetList(set);
  setSize(16);
  layout();

  return {
    clear,
    conceal,
    hideShown,
    // A language switch sets every label again; what was typed, combined
    // and hidden stays as it was.
    retranslate() {
      if (destroyed) return;
      for (const node of live.keys()) refresh(node);
      renderMade();
      renderRestored();
    },
    destroy() {
      clear();
      destroyed = true;
      confirmModal?.overlay.remove();
      confirmModal = null;
      try { doc.removeEventListener("hodl:network-default", onNetwork); } catch {}
      live.clear();
      host.replaceChildren();
    },
  };
}
