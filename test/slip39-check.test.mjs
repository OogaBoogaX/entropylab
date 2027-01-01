// The Verify tab's "Check a SLIP-39 backup" panel (src/js/slip39-check.js).
//
// Security contract: what a backup restores (master fingerprint and first
// addresses) is shown only for a set that combines; any refused set shows
// none of it and names the reason, and a share that fails to read is marked
// on its own field. Status text never repeats a typed word. The passphrase
// is only ever shown as bullets (PassphraseVault). conceal() takes every
// typed share off the page until Show my shares; clear() leaves no share,
// passphrase or result behind. A changed share or passphrase drops the
// previous result. The randomness test needs no passphrase and reports each
// finding by kind. The panel writes no storage, console, clipboard or
// network. Addresses follow the page's network.
//
// Expected fingerprints and addresses come from the official SLIP-0039
// vectors' master secrets through @scure/bip32 and @scure/btc-signer, not
// from the panel's derivation.
// Run with: npm test
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { HDKey as ScureHDKey } from "@scure/bip32";
import { TEST_NETWORK, p2wpkh } from "@scure/btc-signer";
import { MiniDocument, MiniElement } from "./mini-dom.mjs";
import { PassphraseVault, VAULT_MASK } from "../src/js/passphrase-vault.js";
import { mountSlip39Check } from "../src/js/slip39-check.js";
import { checkAllSlip39Shares, parseSlip39Share, slip39ResplitFromDice, slip39SharesFromDice, splitSlip39 } from "../src/js/slip39.js";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const vectors = JSON.parse(readFileSync(join(root, "test/fixtures/slip39/vectors.json"), "utf8"));
// The passphrase the SLIP-0039 specification gives for every valid vector.
const VECTOR_PASSPHRASE = "TREZOR";
const vector = (n) => ({ mnemonics: vectors[n - 1][1], secret: vectors[n - 1][2] });
// Dice sets split by the reference implementation from the same rolls.
const fixture = JSON.parse(readFileSync(join(root, "test/fixtures/slip39/reference-sets.json"), "utf8"));
const diceSet = (name) => fixture.dice.find((entry) => entry.name === name);

// Signet shares testnet's encodings; regtest differs only in its bech32 HRP.
const REGTEST = { ...TEST_NETWORK, bech32: "bcrt" };
const reference = (secretHex, network = "mainnet") => {
  const master = ScureHDKey.fromMasterSeed(Buffer.from(secretHex, "hex"));
  const branch = master.derive(network === "mainnet" ? "m/84'/0'/0'/0" : "m/84'/1'/0'/0");
  const encoding = network === "mainnet" ? undefined : network === "regtest" ? REGTEST : TEST_NETWORK;
  return {
    fingerprint: master.fingerprint.toString(16).padStart(8, "0"),
    addresses: [0, 1, 2].map((i) => p2wpkh(branch.deriveChild(i).publicKey, encoding).address),
  };
};

function mount(options = {}) {
  const doc = new MiniDocument();
  const host = doc.createElement("div");
  doc.body.appendChild(host);
  const panel = mountSlip39Check(host, { doc, win: {}, ...options });
  const $ = (id) => doc.getElementById(id);
  const fields = (set) => doc.querySelectorAll(`textarea[data-slip39-set="${set}"]`);
  const statusOf = (set, n) => doc.querySelector(`[data-slip39-share-status][data-slip39-set="${set}"][data-slip39-share="${n}"]`);
  const choose = (value) => $("slip39-check-mode").querySelector(`[data-value="${value}"]`).click();
  // Types each mnemonic into its own field, adding fields as needed.
  const fill = (set, mnemonics) => {
    while (fields(set).length < mnemonics.length) $(`slip39-check-add-${set}`).click();
    for (const [i, field] of fields(set).entries()) {
      field.value = mnemonics[i] ?? "";
      field.dispatchEvent({ type: "input" });
    }
  };
  const typePassphrase = (text) => {
    const field = $("slip39-check-pass");
    field.value = text;
    field.dispatchEvent({ type: "input" });
  };
  // The readouts are the builders' markup; their values carry data-public-value.
  const addresses = () => $("slip39-check-addresses").querySelectorAll("[data-public-value]").map((item) => item.textContent);
  const fingerprint = () => $("slip39-check-fingerprint").querySelector("[data-public-value]")?.textContent ?? "";
  const findings = () => $("slip39-check-findings").querySelectorAll("li").map((item) => item.getAttribute("data-slip39-finding"));
  return { doc, host, panel, $, fields, statusOf, choose, fill, typePassphrase, addresses, fingerprint, findings, state: () => $("slip39-check-result").getAttribute("data-state") };
}

const restores = (ui, secretHex, network = "mainnet") => {
  const expected = reference(secretHex, network);
  assert.equal(ui.state(), "restored");
  assert.equal(ui.$("slip39-check-restored").hidden, false);
  assert.equal(ui.fingerprint(), expected.fingerprint);
  assert.deepEqual(ui.addresses(), expected.addresses);
};
const showsNothing = (ui) => {
  assert.equal(ui.$("slip39-check-restored").hidden, true);
  assert.equal(ui.fingerprint(), "");
  assert.equal(ui.addresses().length, 0);
};

test("the backup check starts with two empty share fields, and Add a share adds one", () => {
  const ui = mount();
  assert.equal(ui.fields("backup").length, 2);
  assert.ok(ui.fields("backup").every((field) => field.value === ""));
  ui.$("slip39-check-add-backup").click();
  assert.deepEqual(ui.fields("backup").map((field) => field.getAttribute("data-slip39-share")), ["1", "2", "3"]);
  // Each field has its own label and status line.
  for (const field of ui.fields("backup")) {
    assert.ok(ui.doc.querySelector(`label[for="${field.id}"]`), field.id);
    assert.ok(ui.statusOf("backup", field.getAttribute("data-slip39-share")));
  }
  assert.equal(ui.$("slip39-check-random-panel").hidden, true);
  assert.equal(ui.state(), "empty");
});

test("a set grows to the largest recovery set SLIP-39 allows, 16 groups of 16 shares, and no further", () => {
  // Group threshold and member thresholds are at most 16 each (4-bit fields).
  const ui = mount();
  for (const set of ["backup", "b"]) {
    const add = ui.$(`slip39-check-add-${set}`);
    for (let clicks = 0; clicks < 300 && !add.disabled; clicks++) add.click();
    assert.equal(ui.fields(set).length, 16 * 16, set);
    assert.equal(add.disabled, true, set);
  }
});

test("share fields opt out of the browser's text services", () => {
  const ui = mount();
  for (const field of [...ui.fields("backup"), ...ui.fields("a"), ...ui.fields("b")]) {
    for (const [name, value] of [["spellcheck", "false"], ["autocomplete", "off"], ["autocapitalize", "off"], ["autocorrect", "off"]]) assert.equal(field.getAttribute(name), value, `${field.id} ${name}`);
  }
});

test("passphrase and dice boxes opt out of the browser's text services", () => {
  const ui = mount();
  const passphrases = ["slip39-check-pass", "slip39-check-make-pass"];
  for (const id of [...passphrases, "slip39-check-make-dice", "slip39-check-resplit-dice"]) {
    const field = ui.$(id);
    for (const [name, value] of [["spellcheck", "false"], ["autocomplete", "off"], ["autocapitalize", "off"], ["autocorrect", "off"]]) assert.equal(field.getAttribute(name), value, `${id} ${name}`);
  }
  for (const id of passphrases) {
    const field = ui.$(id);
    assert.equal(field.getAttribute("translate"), "no", `${id} translate`);
    assert.notEqual(field.getAttribute("data-i18n-skip"), null, `${id} data-i18n-skip`);
  }

  makeShares(ui, diceSet("dice 2-of-3, 128-bit"));
  const checkMadeValues = () => {
    const shares = madeShares(ui);
    assert.ok(shares.length > 0);
    for (const share of shares) {
      const value = share.querySelector("[data-i18n-skip]");
      assert.ok(value);
      assert.equal(value.getAttribute("translate"), "no");
    }
  };
  const reveal = ui.$("slip39-check-made-reveal");
  assert.equal(reveal.getAttribute("aria-pressed"), "false");
  checkMadeValues();
  reveal.click();
  assert.equal(reveal.getAttribute("aria-pressed"), "true");
  checkMadeValues();
});

test("the mode, size and reveal buttons say which one is pressed", () => {
  const ui = mount();
  const checkGroup = (id) => {
    const buttons = ui.$(id).querySelectorAll("[data-value]");
    assert.ok(buttons.length > 1);
    for (const chosen of buttons) {
      chosen.click();
      for (const button of buttons) {
        assert.equal(button.getAttribute("aria-pressed"), String(button === chosen), `${id} ${button.getAttribute("data-value")}`);
      }
    }
  };
  checkGroup("slip39-check-mode");
  checkGroup("slip39-check-make-size");

  makeShares(ui, diceSet("dice 2-of-3, 128-bit"));
  const reveal = ui.$("slip39-check-made-reveal");
  assert.equal(reveal.getAttribute("aria-pressed"), "false");
  reveal.click();
  assert.equal(reveal.getAttribute("aria-pressed"), "true");
  reveal.click();
  assert.equal(reveal.getAttribute("aria-pressed"), "false");
});

test("an untouched panel shows no status, and spaces are a blank field", () => {
  const ui = mount();
  assert.equal(ui.$("slip39-check-status").hidden, true);
  assert.equal(ui.$("slip39-check-made").hidden, true);
  assert.equal(ui.state(), "empty");

  const v = vector(4);
  const first = ui.fields("backup")[0];
  first.value = v.mnemonics[0];
  first.dispatchEvent({ type: "input" });
  assert.equal(ui.state(), "empty");
  assert.equal(ui.$("slip39-check-status").hidden, true);

  ui.fill("backup", [...v.mnemonics, " \n\t \n "]);
  ui.typePassphrase(VECTOR_PASSPHRASE);
  ui.$("slip39-check-run").click();
  restores(ui, v.secret);
  const blank = ui.statusOf("backup", String(v.mnemonics.length + 1));
  assert.equal(blank.getAttribute("data-slip39-share-state"), null);
});

test("the findings list and the compared line show only when they have something to say", () => {
  const ui = mount();
  const list = ui.$("slip39-check-findings");
  const compared = ui.$("slip39-check-checked");
  assert.equal(list.hidden, true);
  assert.equal(compared.hidden, true);

  ui.choose("randomness");
  ui.fill("a", vector(4).mnemonics);
  ui.fill("b", vector(23).mnemonics);
  ui.$("slip39-check-compare").click();
  assert.equal(ui.state(), "no-repeats");
  assert.equal(ui.findings().length, 0);
  assert.equal(list.hidden, true);
  assert.equal(compared.hidden, false);

  ui.fill("b", vector(4).mnemonics);
  ui.$("slip39-check-compare").click();
  assert.equal(ui.state(), "repeats");
  assert.ok(ui.findings().length > 0);
  assert.equal(list.hidden, false);
  assert.equal(compared.hidden, false);

  ui.$("slip39-check-clear").click();
  assert.equal(list.hidden, true);
  assert.equal(compared.hidden, true);
});

test("a second refusal keeps the state to return to", () => {
  withPanelLock((setLocked) => {
    setLocked(false);
    const ui = mount();
    makeShares(ui, diceSet("dice 2-of-3, 128-bit"));
    const count = madeShares(ui).length;
    assert.ok(count > 0);
    const previousState = ui.state();

    setLocked(true);
    for (let attempt = 0; attempt < 2; attempt++) {
      ui.$("slip39-check-make-run").click();
      assert.equal(ui.state(), "failed");
      assert.equal(ui.$("slip39-check-status").getAttribute("data-slip39-reason"), "online-lock");
      assert.equal(madeShares(ui).length, count);
    }

    setLocked(false);
    ui.$("slip39-check-made-reveal").click();
    assert.equal(ui.state(), previousState);
    assert.equal(ui.$("slip39-check-status").hidden, true);
    assert.equal(ui.$("slip39-check-status").getAttribute("data-slip39-reason"), null);
    assert.equal(madeShares(ui).length, count);
  });
});

test("a valid set restores: fingerprint and addresses match the reference, with the passphrase", () => {
  // Vector 4: 2-of-3, with the official vectors' passphrase.
  const v = vector(4);
  const ui = mount();
  ui.fill("backup", v.mnemonics);
  ui.typePassphrase(VECTOR_PASSPHRASE);
  ui.$("slip39-check-run").click();
  restores(ui, v.secret);
  assert.notEqual(ui.$("slip39-check-summary").textContent, "");
  for (const n of ["1", "2"]) assert.equal(ui.statusOf("backup", n).getAttribute("data-slip39-share-state"), "ok");
});

test("a two-level set with a blank field in between restores", () => {
  // Vector 17: five shares across the group threshold; blank fields are skipped.
  const v = vector(17);
  const ui = mount();
  ui.fill("backup", [v.mnemonics[0], "", ...v.mnemonics.slice(1)]);
  ui.typePassphrase(VECTOR_PASSPHRASE);
  ui.$("slip39-check-run").click();
  restores(ui, v.secret);
});

test("the readouts come from the builders the app passes, with English labels and every address's path", () => {
  // app.js passes the Key Station's field and address table builders.
  const v = vector(4);
  const calls = [];
  let network = "testnet";
  const ui = mount({
    network: () => network,
    fieldHtml: (label, value) => {
      calls.push(["field", label, value]);
      return `<span data-public-value>${value}</span>`;
    },
    addressTableHtml: (rows) => {
      calls.push(["table", rows]);
      return rows.map((row) => `<span data-public-value>${row.address}</span>`).join("");
    },
  });
  ui.fill("backup", v.mnemonics);
  ui.typePassphrase(VECTOR_PASSPHRASE);
  ui.$("slip39-check-run").click();
  restores(ui, v.secret, "testnet");
  const expected = reference(v.secret, "testnet");
  assert.deepEqual(calls[0], ["field", "Master fingerprint", expected.fingerprint]);
  assert.deepEqual(calls[1], ["table", expected.addresses.map((address, index) => ({ index, path: `m/84'/1'/0'/0/${index}`, address }))]);
  network = "mainnet";
  ui.doc.dispatchEvent({ type: "hodl:network-default" });
  assert.deepEqual(calls.at(-1)[1].map((row) => row.path), ["m/84'/0'/0'/0/0", "m/84'/0'/0'/0/1", "m/84'/0'/0'/0/2"]);
});

test("each share counts its words as it is typed; a check replaces the count with its result", () => {
  const v = vector(4);
  const ui = mount();
  const note = ui.statusOf("backup", "1");
  assert.equal(note.hidden, true);
  ui.fill("backup", [v.mnemonics[0].split(" ").slice(0, 7).join(" ")]);
  assert.equal(note.hidden, false);
  assert.ok(note.textContent.includes("7"));
  assert.equal(note.getAttribute("data-slip39-share-state"), null);
  ui.fill("backup", v.mnemonics);
  ui.$("slip39-check-run").click();
  assert.equal(note.getAttribute("data-slip39-share-state"), "ok");
  ui.fill("backup", ["", ""]);
  assert.equal(note.hidden, true);
});

test("Clear sits in the action row on show: beside Combine, beside Compare, beside Show my shares", () => {
  const ui = mount();
  const rowOf = (id) => ui.$(id).parentElement;
  assert.equal(rowOf("slip39-check-clear"), rowOf("slip39-check-run"));
  ui.choose("randomness");
  assert.equal(rowOf("slip39-check-clear"), rowOf("slip39-check-compare"));
  ui.fill("a", vector(4).mnemonics);
  ui.panel.conceal();
  assert.equal(rowOf("slip39-check-clear"), rowOf("slip39-check-unconceal"));
  ui.$("slip39-check-unconceal").click();
  assert.equal(rowOf("slip39-check-clear"), rowOf("slip39-check-compare"));
  // Only one Clear, after the row's own action.
  assert.equal(ui.doc.querySelectorAll("#slip39-check-clear").length, 1);
  const row = rowOf("slip39-check-clear").children;
  assert.ok(row.indexOf(ui.$("slip39-check-compare")) < row.indexOf(ui.$("slip39-check-clear")));
});

test("the passphrase shows only as bullets; changing it drops the result until combined again", () => {
  const v = vector(4);
  const ui = mount();
  ui.fill("backup", v.mnemonics);
  ui.typePassphrase(VECTOR_PASSPHRASE);
  const field = ui.$("slip39-check-pass");
  assert.equal(field.value, VAULT_MASK.repeat(6));
  assert.ok(!ui.host.innerHTML.includes(VECTOR_PASSPHRASE));
  ui.$("slip39-check-run").click();
  restores(ui, v.secret);
  ui.typePassphrase(`${VECTOR_PASSPHRASE}2`);
  assert.equal(ui.state(), "stale");
  showsNothing(ui);
  ui.$("slip39-check-run").click();
  assert.equal(ui.state(), "restored");
  assert.notEqual(ui.fingerprint(), reference(v.secret).fingerprint);
});

test("refused sets show no wallet and name the failing share's field", () => {
  // Vector 2: invalid checksum; 13: invalid digest; 6: different identifiers.
  const ui = mount();
  ui.fill("backup", vector(2).mnemonics);
  ui.$("slip39-check-run").click();
  assert.equal(ui.state(), "failed");
  showsNothing(ui);
  assert.equal(ui.statusOf("backup", "1").getAttribute("data-slip39-share-state"), "error");
  for (const n of [13, 6, 16]) {
    ui.fill("backup", vector(n).mnemonics);
    ui.typePassphrase(VECTOR_PASSPHRASE);
    ui.$("slip39-check-run").click();
    assert.equal(ui.state(), "failed", `vector ${n}`);
    showsNothing(ui);
    assert.notEqual(ui.$("slip39-check-status").textContent, "");
  }
});

// Vectors 14 to 19 are sets from one backup, 2 of 4 groups; entered
// together they hold 9 different shares. The first two groups entered need
// 1 and 2 shares, so 3 combine and all 9 are checked.
const allOfOneBackup = () => [...new Set([14, 15, 16, 17, 18, 19].flatMap((n) => vector(n).mnemonics))];

test("all of a backup's shares, more than it needs: every one is checked and the wallet restores", () => {
  const texts = allOfOneBackup();
  assert.equal(texts.length, 9);
  const ui = mount();
  ui.fill("backup", texts);
  ui.typePassphrase(VECTOR_PASSPHRASE);
  ui.$("slip39-check-run").click();
  restores(ui, vector(19).secret);
  assert.equal(ui.$("slip39-check-summary").getAttribute("data-slip39-checked"), "9");
  assert.equal(ui.$("slip39-check-summary").getAttribute("data-slip39-combined"), "3");
  // Exactly the threshold: nothing more was checked.
  ui.fill("backup", vector(17).mnemonics);
  ui.$("slip39-check-run").click();
  restores(ui, vector(17).secret);
  assert.equal(ui.$("slip39-check-summary").getAttribute("data-slip39-checked"), String(vector(17).mnemonics.length));
  assert.equal(ui.$("slip39-check-summary").getAttribute("data-slip39-combined"), String(vector(17).mnemonics.length));
  // A changed share drops the counts with the wallet.
  ui.fill("backup", texts);
  assert.equal(ui.$("slip39-check-summary").hasAttribute("data-slip39-checked"), false);
});

test("a share that is not on the backup's split: no wallet, and its field is marked", () => {
  // The panel's handling of the refusal, injected; the shares that cause it
  // are forged and checked in test/slip39-reference.test.mjs. In the order
  // entered, the nine shares are from groups 2, 4, 4, 4, 3, 3, 3, 4 and 1.
  const texts = allOfOneBackup();
  const run = (refusal) => {
    const ui = mount({ checkAllShares: () => refusal });
    ui.fill("backup", texts);
    ui.typePassphrase(VECTOR_PASSPHRASE);
    ui.$("slip39-check-run").click();
    assert.equal(ui.state(), "failed");
    showsNothing(ui);
    assert.notEqual(ui.$("slip39-check-status").textContent, "");
    return texts.map((_, i) => ui.statusOf("backup", String(i + 1)).getAttribute("data-slip39-share-state"));
  };
  // The eighth share, the fourth of group 4 (index 3).
  assert.deepEqual(run({ ok: false, reason: "stray-share", group: 3, member: 4, share: 7, need: 2 }), ["ok", "ok", "ok", "ok", "ok", "ok", "ok", "error", "ok"]);
  // Group 3 (index 2): each of its fields.
  assert.deepEqual(run({ ok: false, reason: "stray-group", group: 2, share: 4, need: 2 }), ["ok", "ok", "ok", "ok", "error", "error", "error", "ok", "ok"]);
});

test("no shares entered: refused, with nothing shown", () => {
  const ui = mount();
  ui.$("slip39-check-run").click();
  assert.equal(ui.state(), "failed");
  showsNothing(ui);
});

test("status text never repeats a typed word", () => {
  const v = vector(4);
  const words = v.mnemonics[0].split(" ");
  words[3] = "notaword";
  const ui = mount();
  ui.fill("backup", [words.join(" "), v.mnemonics[1]]);
  ui.$("slip39-check-run").click();
  assert.equal(ui.state(), "failed");
  assert.equal(ui.statusOf("backup", "1").getAttribute("data-slip39-share-state"), "error");
  assert.ok(!ui.host.innerHTML.includes("notaword"));
  // No two consecutive words of either share appear outside the fields.
  for (const mnemonic of [words.join(" "), v.mnemonics[1]]) {
    const typed = mnemonic.split(" ");
    for (let i = 1; i < typed.length; i++) assert.ok(!ui.host.innerHTML.includes(`${typed[i - 1]} ${typed[i]}`), `${typed[i - 1]} ${typed[i]}`);
  }
});

test("an iteration exponent over the panel's limit is refused before decrypting", () => {
  // Vector 42 uses exponent 3.
  const v = vector(42);
  const ui = mount({ maxIterationExponent: 2 });
  ui.fill("backup", v.mnemonics);
  ui.typePassphrase(VECTOR_PASSPHRASE);
  ui.$("slip39-check-run").click();
  assert.equal(ui.state(), "failed");
  showsNothing(ui);
});

test("a changed share drops the result", () => {
  const v = vector(4);
  const ui = mount();
  ui.fill("backup", v.mnemonics);
  ui.typePassphrase(VECTOR_PASSPHRASE);
  ui.$("slip39-check-run").click();
  assert.equal(ui.state(), "restored");
  const field = ui.fields("backup")[1];
  field.value = `${field.value} `;
  field.dispatchEvent({ type: "input" });
  assert.equal(ui.state(), "stale");
  showsNothing(ui);
  assert.equal(ui.statusOf("backup", "1").getAttribute("data-slip39-share-state"), null);
});

test("conceal() takes every typed share off the page until Show my shares", () => {
  const v = vector(4);
  const ui = mount();
  // Nothing typed: nothing to hide.
  ui.panel.conceal();
  assert.equal(ui.$("slip39-check-concealed").hidden, true);
  ui.fill("backup", v.mnemonics);
  ui.typePassphrase(VECTOR_PASSPHRASE);
  ui.$("slip39-check-run").click();
  ui.panel.conceal();
  assert.equal(ui.$("slip39-check-concealed").hidden, false);
  assert.equal(ui.$("slip39-check-backup-panel").hidden, true);
  assert.ok([...ui.fields("backup"), ...ui.fields("a"), ...ui.fields("b")].every((field) => field.value === ""));
  // The result and its public values stay.
  restores(ui, v.secret);
  ui.$("slip39-check-unconceal").click();
  assert.deepEqual(ui.fields("backup").map((field) => field.value), v.mnemonics);
  assert.equal(ui.$("slip39-check-backup-panel").hidden, false);
  assert.equal(ui.state(), "restored");
  // Clear while hidden forgets the held shares as well.
  ui.panel.conceal();
  ui.$("slip39-check-clear").click();
  assert.equal(ui.$("slip39-check-concealed").hidden, true);
  assert.ok(ui.fields("backup").every((field) => field.value === ""));
});

test("Show my shares sends restored rolls through the online lock's key screen", () => {
  const entry = diceSet("dice 2-of-3, 128-bit");
  const previous = globalThis.hodlFileLock;
  const screened = [];
  globalThis.hodlFileLock = {
    panelLocked: () => false,
    screenRestored: (field) => {
      screened.push([field.id, field.value]);
      if (field.id !== "slip39-check-make-dice") return false;
      field.value = "";
      return true;
    },
  };
  try {
    const ui = mount();
    makeShares(ui, entry);
    ui.panel.conceal();
    assert.deepEqual(screened, []);
    ui.$("slip39-check-unconceal").click();
    assert.deepEqual(screened, [["slip39-check-make-dice", entry.rolls]]);
    assert.equal(ui.$("slip39-check-make-dice").value, "", "the refused rolls came back");
  } finally {
    if (previous === undefined) delete globalThis.hodlFileLock;
    else globalThis.hodlFileLock = previous;
  }
});

test("conceal() also hides the randomness test's sets, typed but not compared", () => {
  const ui = mount();
  ui.choose("randomness");
  ui.fill("a", vector(4).mnemonics);
  ui.panel.conceal();
  assert.ok(ui.fields("a").every((field) => field.value === ""));
  assert.equal(ui.$("slip39-check-random-panel").hidden, true);
  ui.$("slip39-check-unconceal").click();
  assert.deepEqual(ui.fields("a").map((field) => field.value), vector(4).mnemonics);
});

test("clear() leaves no share, passphrase or result, and two fields per set", () => {
  const v = vector(17);
  const ui = mount();
  ui.fill("backup", v.mnemonics);
  ui.typePassphrase(VECTOR_PASSPHRASE);
  ui.$("slip39-check-run").click();
  ui.fill("a", vector(4).mnemonics);
  ui.panel.clear();
  assert.equal(ui.state(), "empty");
  assert.equal(ui.fields("backup").length, 2);
  assert.ok([...ui.fields("backup"), ...ui.fields("a"), ...ui.fields("b")].every((field) => field.value === ""));
  assert.equal(ui.$("slip39-check-pass").value, "");
  showsNothing(ui);
  assert.equal(ui.$("slip39-check-status").textContent, "");
  // The panel's own Clear button runs the same clear.
  ui.fill("backup", v.mnemonics);
  ui.$("slip39-check-clear").click();
  assert.ok(ui.fields("backup").every((field) => field.value === ""));
  ui.panel.destroy();
  assert.equal(ui.host.childNodes.length, 0);
});

test("clear() syncs the four number selects and never dispatches change", () => {
  const ui = mount();
  const ids = [
    "slip39-check-make-threshold",
    "slip39-check-make-shares",
    "slip39-check-resplit-threshold",
    "slip39-check-resplit-shares",
  ];
  const events = new Map(ids.map((id) => [id, []]));
  for (const id of ids) {
    const select = ui.$(id);
    const dispatch = select.dispatchEvent.bind(select);
    select.dispatchEvent = (event) => {
      events.get(id).push(event);
      return dispatch(event);
    };
  }
  ui.panel.clear();
  for (const id of ids) {
    const recorded = events.get(id);
    const sync = recorded.filter((event) => event.type === "entropylab:sync-select");
    assert.equal(sync.length, 1, `${id}: sync events`);
    assert.equal(sync[0].bubbles, true, `${id}: the sync event does not bubble`);
    assert.equal(recorded.filter((event) => event.type === "change").length, 0, `${id}: change events`);
  }
});

test("the addresses follow the page's network and change with it", () => {
  const v = vector(4);
  let network = "testnet";
  const ui = mount({ network: () => network });
  ui.fill("backup", v.mnemonics);
  ui.typePassphrase(VECTOR_PASSPHRASE);
  ui.$("slip39-check-run").click();
  restores(ui, v.secret, "testnet");
  for (network of ["regtest", "signet", "mainnet"]) {
    ui.doc.dispatchEvent({ type: "hodl:network-default" });
    assert.deepEqual(ui.addresses(), reference(v.secret, network).addresses, network);
  }
  ui.panel.destroy();
  assert.equal(ui.doc.listenerCount("hodl:network-default"), 0);
});

test("a language switch relabels the panel and keeps the shares and the result", () => {
  const v = vector(4);
  let language = "en";
  const ui = mount({ translate: (text) => (language === "en" ? text : `[${language}] ${text}`) });
  ui.fill("backup", v.mnemonics);
  ui.typePassphrase(VECTOR_PASSPHRASE);
  ui.$("slip39-check-run").click();
  const fingerprint = ui.fingerprint();
  language = "xx";
  ui.panel.retranslate();
  const translated = (text) => text.startsWith("[xx] ");
  for (const id of ["slip39-check-run", "slip39-check-add-backup", "slip39-check-clear", "slip39-check-status", "slip39-check-summary", "slip39-check-address-label", "slip39-check-compare"]) {
    assert.ok(translated(ui.$(id).textContent), id);
  }
  assert.ok(translated(ui.$("slip39-check-mode").getAttribute("aria-label")));
  assert.ok(translated(ui.doc.querySelector(`label[for="${ui.fields("backup")[0].id}"]`).textContent));
  assert.ok(translated(ui.statusOf("backup", "1").textContent));
  assert.deepEqual(ui.fields("backup").map((field) => field.value), v.mnemonics);
  assert.equal(ui.fingerprint(), fingerprint);
  assert.equal(ui.state(), "restored");
});

test("the randomness test: two different official wallets share nothing", () => {
  // Vectors 4 and 23: two 2-of-3 wallets. No passphrase is asked for.
  const ui = mount();
  ui.choose("randomness");
  assert.equal(ui.$("slip39-check-backup-panel").hidden, true);
  assert.equal(ui.$("slip39-check-random-panel").hidden, false);
  ui.fill("a", vector(4).mnemonics);
  ui.fill("b", vector(23).mnemonics);
  ui.$("slip39-check-compare").click();
  assert.equal(ui.state(), "no-repeats");
  assert.deepEqual(ui.findings(), []);
  assert.notEqual(ui.$("slip39-check-checked").textContent, "");
  showsNothing(ui);
});

test("the randomness test refuses a set that does not combine, and reports one set entered twice", () => {
  const ui = mount();
  ui.choose("randomness");
  ui.fill("a", vector(4).mnemonics);
  ui.fill("b", vector(13).mnemonics);
  ui.$("slip39-check-compare").click();
  assert.equal(ui.state(), "failed");
  assert.deepEqual(ui.findings(), []);
  // The same shares in both sets: one backup, or a device that made the
  // same wallet twice. Reported, not refused.
  ui.fill("b", vector(4).mnemonics);
  ui.$("slip39-check-compare").click();
  assert.equal(ui.state(), "repeats");
  assert.deepEqual(ui.findings(), ["same-backup"]);
  // A share that fails to read is marked on its own set's field.
  ui.fill("b", vector(2).mnemonics);
  ui.$("slip39-check-compare").click();
  assert.equal(ui.statusOf("b", "1").getAttribute("data-slip39-share-state"), "error");
});

test("every kind of finding is listed and relabelled", () => {
  const value = { level: "member", group: 0, x: 254 };
  const all = [
    { kind: "same-secret" }, { kind: "same-identifier" },
    { kind: "repeat", a: value, b: { level: "group", group: null, x: 0 }, length: 12, whole: true },
    { kind: "repeat", a: value, b: value, length: 9, whole: false },
    { kind: "repeat-within", set: "b", a: { level: "member", group: 1, x: 0 }, b: value, length: 16, whole: true },
    ...["zero", "repeated-byte", "repeated-block", "counter"].map((pattern) => ({ kind: "pattern", set: "a", value, pattern })),
  ];
  let language = "en";
  const ui = mount({
    translate: (text) => (language === "en" ? text : `[${language}] ${text}`),
    testRandomness: () => ({ ok: true, findings: all, checked: { a: { values: 1, bytes: 12 }, b: { values: 1, bytes: 12 } } }),
  });
  ui.choose("randomness");
  ui.fill("a", vector(4).mnemonics);
  ui.fill("b", vector(23).mnemonics);
  ui.$("slip39-check-compare").click();
  assert.equal(ui.state(), "repeats");
  assert.deepEqual(ui.findings(), all.map((finding) => finding.kind));
  language = "xx";
  ui.panel.retranslate();
  assert.ok(ui.$("slip39-check-findings").querySelectorAll("li").every((item) => item.textContent.startsWith("[xx] ")));
  // "Same backup" stands alone; the identifier alone is a note, not a failure.
  const only = (findings) => mount({ testRandomness: () => ({ ok: true, findings, checked: { a: { values: 1, bytes: 12 }, b: { values: 1, bytes: 12 } } }) });
  for (const [findings, state] of [[[{ kind: "same-backup" }], "repeats"], [[{ kind: "same-identifier" }], "identifier-only"]]) {
    const other = only(findings);
    other.choose("randomness");
    other.fill("a", vector(4).mnemonics);
    other.fill("b", vector(23).mnemonics);
    other.$("slip39-check-compare").click();
    assert.equal(other.state(), state);
  }
});

test("a list cut short at its limit says so, with the number listed", () => {
  const value = { level: "member", group: 0, x: 254 };
  const repeats = Array.from({ length: 32 }, () => ({ kind: "repeat", a: value, b: value, length: 12, whole: true }));
  const shown = (extra) => {
    let language = "en";
    const ui = mount({
      translate: (text) => (language === "en" ? text : `[${language}] ${text}`),
      testRandomness: () => ({ ok: true, findings: [...repeats, extra], checked: { a: { values: 255, bytes: 16200 }, b: { values: 255, bytes: 16200 } } }),
    });
    ui.choose("randomness");
    ui.fill("a", vector(4).mnemonics);
    ui.fill("b", vector(23).mnemonics);
    ui.$("slip39-check-compare").click();
    const last = () => ui.$("slip39-check-findings").querySelectorAll("li").at(-1).textContent;
    const english = last();
    language = "xx";
    ui.panel.retranslate();
    return { ui, english, translated: last() };
  };
  const cut = shown({ kind: "more-repeats", listed: 32 });
  assert.equal(cut.ui.state(), "repeats");
  assert.deepEqual(cut.ui.findings(), [...Array(32).fill("repeat"), "more-repeats"]);
  assert.match(cut.english, /\b32\b/, "the note gives the number listed");
  assert.ok(cut.translated.startsWith("[xx] "), "and is relabelled");
  // Its own sentence, not the one for a finding the panel does not know.
  assert.notEqual(cut.english, shown({ kind: "no-such-finding" }).english);
});

test("switching between the backup check and the randomness test drops the result", () => {
  const v = vector(4);
  const ui = mount();
  ui.fill("backup", v.mnemonics);
  ui.typePassphrase(VECTOR_PASSPHRASE);
  ui.$("slip39-check-run").click();
  ui.choose("randomness");
  assert.equal(ui.state(), "empty");
  showsNothing(ui);
  // The typed shares stay in their fields.
  ui.choose("backup");
  assert.deepEqual(ui.fields("backup").map((field) => field.value), v.mnemonics);
});

test("the panel's modules use no storage, console, clipboard or network API", () => {
  for (const file of ["src/js/slip39-check.js", "src/js/slip39.js", "src/js/slip39-wordlist.js"]) {
    const source = readFileSync(join(root, file), "utf8").replace(/^\s*\/\/.*$/gm, "");
    for (const api of ["localStorage", "sessionStorage", "indexedDB", "console.", "navigator.clipboard", "fetch(", "XMLHttpRequest", "WebSocket", "sendBeacon", "getUserMedia", "Math.random", "getRandomValues"]) {
      assert.ok(!source.includes(api), `${file} uses ${api}`);
    }
  }
});

// ── Make shares from dice ─────────────────────────────────────────────────

const makeShares = (ui, entry) => {
  ui.choose("make");
  const [threshold, count] = entry.groups[0];
  ui.$("slip39-check-make-size").querySelector(`[data-value="${entry.masterSecret.length / 2}"]`).click();
  const dice = ui.$("slip39-check-make-dice");
  dice.value = entry.rolls;
  dice.dispatchEvent({ type: "input" });
  for (const [id, value] of [["slip39-check-make-shares", count], ["slip39-check-make-threshold", threshold]]) {
    const select = ui.$(id);
    select.value = String(value);
    select.dispatchEvent({ type: "change" });
  }
  if (entry.passphrase) {
    const field = ui.$("slip39-check-make-pass");
    field.value = entry.passphrase;
    field.dispatchEvent({ type: "input" });
  }
  ui.$("slip39-check-make-run").click();
};
const madeShares = (ui) => ui.$("slip39-check-made-list").querySelectorAll("[data-slip39-made-share]");
// Check my written shares asks first, in the app's own dialog (modal.js),
// which builds its overlay on the page's document; confirming checks.
const confirmOf = (ui, name) => ui.$(`slip39-check-made-confirm${name ? `-${name}` : ""}`);
const askCheck = (ui) => {
  globalThis.document = ui.doc;
  ui.$("slip39-check-made-check").click();
};
const checkWritten = (ui) => {
  askCheck(ui);
  confirmOf(ui, "proceed").click();
};
const showsShareWords = (ui, mnemonics) => mnemonics.some((mnemonic) => ui.host.innerHTML.includes(mnemonic.split(" ").slice(0, 3).join(" ")));
const withheldAfterMake = (ui, why = "after Make") => {
  assert.equal(ui.state(), "made", why);
  assert.notEqual(ui.fingerprint(), "", why);
  assert.equal(ui.$("slip39-check-addresses").innerHTML, "", why);
  assert.equal(ui.$("slip39-check-addresses").getAttribute("data-slip39-addresses"), "withheld", why);
  assert.equal(ui.$("slip39-check-addresses-withheld").hidden, false, why);
  assert.equal(ui.$("slip39-check-address-label").hidden, true, why);
  assert.equal(ui.$("slip39-check-final").hidden, true, why);
};

test("make shares from dice: the reference's shares, hidden until shown, and the wallet they restore", () => {
  const entry = diceSet("dice 3-of-5, 256-bit, passphrase");
  const ui = mount();
  makeShares(ui, entry);
  assert.equal(ui.state(), "made");
  assert.equal(madeShares(ui).length, 5);
  assert.deepEqual(madeShares(ui).map((item) => item.getAttribute("data-slip39-made-share")), ["1", "2", "3", "4", "5"]);
  assert.ok(!showsShareWords(ui, entry.mnemonics[0]));
  ui.$("slip39-check-made-reveal").click();
  assert.equal(ui.$("slip39-check-made-reveal").getAttribute("aria-pressed"), "true");
  madeShares(ui).forEach((item, i) => assert.ok(item.textContent.includes(entry.mnemonics[0][i]), `share ${i + 1}`));
  // The master secret is the wallet's BIP32 seed; the passphrase only encrypts it in the shares.
  const expected = reference(entry.masterSecret);
  assert.equal(ui.fingerprint(), expected.fingerprint);
  withheldAfterMake(ui);
  // The passphrase field shows bullets only.
  assert.equal(ui.$("slip39-check-make-pass").value, VAULT_MASK.repeat(entry.passphrase.length));
  // The written cards and their passphrase pass the check and restore that wallet.
  checkWritten(ui);
  ui.fill("backup", entry.mnemonics[0]);
  ui.typePassphrase(entry.passphrase);
  ui.$("slip39-check-run").click();
  assert.equal(ui.$("slip39-check-result").getAttribute("data-slip39-expected"), "match");
  assert.deepEqual(ui.addresses(), expected.addresses);
});

test("the Make status says whether a passphrase was used and keeps the share numbers", () => {
  const entry = diceSet("dice 3-of-5, 256-bit, passphrase");
  const [threshold, count] = entry.groups[0];
  const rolls = (entry.rolls.match(/[1-6]/g) ?? []).length;
  const statusAfter = (run) => {
    const ui = mount();
    makeShares(ui, run);
    assert.equal(ui.state(), "made");
    return ui.$("slip39-check-status").textContent;
  };
  const withPassphrase = statusAfter(entry);
  const withoutPassphrase = statusAfter({ ...entry, passphrase: "" });
  const repeatedWithout = statusAfter({ ...entry, passphrase: "" });
  assert.notEqual(withPassphrase, withoutPassphrase);
  assert.equal(withoutPassphrase, repeatedWithout);
  for (const text of [withPassphrase, withoutPassphrase, repeatedWithout]) {
    for (const value of [count, threshold, rolls]) {
      assert.match(text, new RegExp(`\\b${value}\\b`), `status is missing ${value}`);
    }
  }
});

test("the roll count follows the secret size; too few rolls or a non-die character makes nothing", () => {
  const ui = mount();
  ui.choose("make");
  const count = ui.$("slip39-check-make-count");
  const dice = ui.$("slip39-check-make-dice");
  dice.value = "123456".repeat(8) + "1";
  dice.dispatchEvent({ type: "input" });
  assert.deepEqual([count.getAttribute("data-slip39-rolls"), count.getAttribute("data-slip39-rolls-needed")], ["49", "50"]);
  ui.$("slip39-check-make-size").querySelector('[data-value="32"]').click();
  assert.equal(count.getAttribute("data-slip39-rolls-needed"), "100");
  ui.$("slip39-check-make-size").querySelector('[data-value="16"]').click();
  ui.$("slip39-check-make-run").click();
  assert.equal(ui.state(), "failed");
  assert.equal(madeShares(ui).length, 0);
  assert.equal(ui.fingerprint(), "");
  dice.value = "123456".repeat(9) + "7";
  dice.dispatchEvent({ type: "input" });
  ui.$("slip39-check-make-run").click();
  assert.equal(ui.state(), "failed");
  assert.equal(madeShares(ui).length, 0);
});

test("an impossible split is refused: more shares needed than made, or one needed of several", () => {
  const entry = diceSet("dice 2-of-3, 128-bit");
  for (const groups of [[[4, 3]], [[1, 3]]]) {
    const ui = mount();
    makeShares(ui, { ...entry, groups });
    assert.equal(ui.state(), "failed", JSON.stringify(groups));
    assert.equal(madeShares(ui).length, 0);
    assert.equal(ui.fingerprint(), "");
  }
});

test("conceal() hides the rolls and the shares; the rolls come back with Show my shares, the shares only when shown again", () => {
  const entry = diceSet("dice 2-of-3, 128-bit");
  const ui = mount();
  makeShares(ui, entry);
  ui.$("slip39-check-made-reveal").click();
  ui.panel.conceal();
  assert.equal(ui.$("slip39-check-make-dice").value, "");
  assert.equal(ui.$("slip39-check-make-panel").hidden, true);
  assert.ok(!showsShareWords(ui, entry.mnemonics[0]));
  assert.equal(ui.$("slip39-check-made-reveal").getAttribute("aria-pressed"), "false");
  // The result's public values stay.
  assert.equal(ui.fingerprint(), reference(entry.masterSecret).fingerprint);
  ui.$("slip39-check-unconceal").click();
  assert.equal(ui.$("slip39-check-make-dice").value, entry.rolls);
  assert.ok(!showsShareWords(ui, entry.mnemonics[0]));
  ui.$("slip39-check-made-reveal").click();
  assert.ok(madeShares(ui)[0].textContent.includes(entry.mnemonics[0][0]));
});

test("changing the rolls or a setting drops the made shares", () => {
  const entry = diceSet("dice 2-of-3, 128-bit");
  for (const change of [
    (ui) => { const dice = ui.$("slip39-check-make-dice"); dice.value += "1"; dice.dispatchEvent({ type: "input" }); },
    (ui) => { const select = ui.$("slip39-check-make-threshold"); select.value = "3"; select.dispatchEvent({ type: "change" }); },
    (ui) => ui.$("slip39-check-make-size").querySelector('[data-value="32"]').click(),
    (ui) => { const pass = ui.$("slip39-check-make-pass"); pass.value = "x"; pass.dispatchEvent({ type: "input" }); },
  ]) {
    const ui = mount();
    makeShares(ui, entry);
    ui.$("slip39-check-made-reveal").click();
    change(ui);
    assert.equal(ui.state(), "stale");
    assert.equal(madeShares(ui).length, 0);
    assert.equal(ui.fingerprint(), "");
    assert.ok(!showsShareWords(ui, entry.mnemonics[0]));
  }
});

test("Check my written shares opens the backup check with empty fields and drops the made shares", () => {
  const entry = diceSet("dice 2-of-3, 128-bit");
  const ui = mount();
  makeShares(ui, entry);
  checkWritten(ui);
  assert.equal(ui.$("slip39-check-backup-panel").hidden, false);
  assert.equal(ui.$("slip39-check-make-panel").hidden, true);
  assert.ok(ui.fields("backup").every((field) => field.value === ""));
  assert.equal(ui.state(), "empty");
  assert.equal(madeShares(ui).length, 0);
  // The written copies, all typed back, restore the same wallet.
  ui.fill("backup", entry.mnemonics[0]);
  ui.$("slip39-check-run").click();
  restores(ui, entry.masterSecret);
});

test("clear() leaves no roll, passphrase or share", () => {
  const entry = diceSet("dice 3-of-5, 256-bit, passphrase");
  const ui = mount();
  makeShares(ui, entry);
  ui.$("slip39-check-made-reveal").click();
  ui.panel.clear();
  assert.equal(ui.$("slip39-check-make-dice").value, "");
  assert.equal(ui.$("slip39-check-make-pass").value, "");
  assert.equal(madeShares(ui).length, 0);
  assert.equal(ui.state(), "empty");
  assert.ok(!showsShareWords(ui, entry.mnemonics[0]));
});

test("a language switch relabels the make mode and keeps the shares and whether they show", () => {
  const entry = diceSet("dice 2-of-3, 128-bit");
  let language = "en";
  const ui = mount({ translate: (text) => (language === "en" ? text : `[${language}] ${text}`) });
  makeShares(ui, entry);
  ui.$("slip39-check-made-reveal").click();
  language = "xx";
  ui.panel.retranslate();
  for (const id of ["slip39-check-make-run", "slip39-check-made-reveal", "slip39-check-made-check", "slip39-check-status"]) {
    assert.ok(ui.$(id).textContent.startsWith("[xx] "), id);
  }
  assert.equal(ui.state(), "made");
  assert.ok(madeShares(ui)[1].textContent.includes(entry.mnemonics[0][1]));
});

// ── Replace these shares (a combined backup, re-split with dice) ──────────

const resplitSet = (prefix) => fixture.resplit.find((entry) => entry.name.startsWith(prefix));
const combineOld = (ui, entry) => {
  const base = fixture.sets.find((set) => set.name === entry.base);
  ui.fill("backup", entry.old);
  if (base.passphrase) ui.typePassphrase(base.passphrase);
  ui.$("slip39-check-run").click();
  return base;
};
const resplit = (ui, entry, rolls = entry.rolls) => {
  const [threshold, count] = entry.groups[0];
  const dice = ui.$("slip39-check-resplit-dice");
  dice.value = rolls;
  dice.dispatchEvent({ type: "input" });
  for (const [id, value] of [["slip39-check-resplit-shares", count], ["slip39-check-resplit-threshold", threshold]]) {
    const select = ui.$(id);
    select.value = String(value);
    select.dispatchEvent({ type: "change" });
  }
  ui.$("slip39-check-resplit-run").click();
};

test("Replace these shares shows only under a combined backup", () => {
  const ui = mount();
  assert.equal(ui.$("slip39-check-resplit").hidden, true);
  combineOld(ui, resplitSet("re-split 5-of-8"));
  assert.equal(ui.state(), "restored");
  assert.equal(ui.$("slip39-check-resplit").hidden, false);
  // The roll count follows the backup's secret length.
  assert.equal(ui.$("slip39-check-resplit-count").getAttribute("data-slip39-rolls-needed"), "50");
  ui.choose("make");
  assert.equal(ui.$("slip39-check-resplit").hidden, true);
});

test("re-split: the reference's new shares, hidden until shown, for the same wallet", () => {
  const entry = resplitSet("re-split 2-of-3 (extendable, passphrase)");
  const ui = mount();
  const base = combineOld(ui, entry);
  const fingerprint = ui.fingerprint();
  assert.equal(fingerprint, reference(base.masterSecret).fingerprint);
  resplit(ui, entry);
  assert.equal(ui.state(), "made");
  assert.equal(madeShares(ui).length, entry.mnemonics.length);
  assert.ok(!showsShareWords(ui, entry.mnemonics));
  ui.$("slip39-check-made-reveal").click();
  madeShares(ui).forEach((item, i) => assert.ok(item.textContent.includes(entry.mnemonics[i]), `share ${i + 1}`));
  assert.equal(ui.fingerprint(), fingerprint);
  assert.equal(ui.$("slip39-check-resplit").hidden, true);
});

test("a refused re-split says why and keeps the combined wallet on screen", () => {
  const entry = resplitSet("re-split 5-of-8");
  const ui = mount();
  combineOld(ui, entry);
  const fingerprint = ui.fingerprint();
  resplit(ui, entry, entry.rolls.slice(0, 49));
  assert.equal(ui.state(), "restored");
  assert.equal(ui.$("slip39-check-resplit-status").hidden, false);
  assert.notEqual(ui.$("slip39-check-resplit-status").textContent, "");
  assert.equal(ui.$("slip39-check-resplit-status").getAttribute("data-slip39-reason"), "too-few-rolls");
  assert.equal(madeShares(ui).length, 0);
  assert.equal(ui.fingerprint(), fingerprint);
  // A good run afterwards clears the refusal.
  resplit(ui, entry);
  assert.equal(ui.state(), "made");
  assert.equal(ui.$("slip39-check-resplit-status").hidden, true);
  assert.equal(ui.$("slip39-check-resplit-status").getAttribute("data-slip39-reason"), null);
});

test("after a re-split, the new shares typed back restore the same wallet with the same passphrase", () => {
  const entry = resplitSet("re-split 2 of 3 groups (original format, passphrase)");
  const ui = mount();
  const base = combineOld(ui, entry);
  resplit(ui, entry);
  checkWritten(ui);
  assert.ok(ui.fields("backup").every((field) => field.value === ""));
  ui.fill("backup", entry.mnemonics);
  ui.typePassphrase(base.passphrase);
  ui.$("slip39-check-run").click();
  restores(ui, base.masterSecret);
});

test("conceal() hides the re-split rolls and the new shares; a changed old share drops them", () => {
  const entry = resplitSet("re-split 5-of-8");
  const ui = mount();
  combineOld(ui, entry);
  const dice = ui.$("slip39-check-resplit-dice");
  dice.value = entry.rolls;
  dice.dispatchEvent({ type: "input" });
  ui.panel.conceal();
  assert.equal(dice.value, "");
  ui.$("slip39-check-unconceal").click();
  assert.equal(dice.value, entry.rolls);
  resplit(ui, entry);
  ui.$("slip39-check-made-reveal").click();
  ui.panel.conceal();
  assert.ok(!showsShareWords(ui, entry.mnemonics));
  ui.$("slip39-check-unconceal").click();
  const field = ui.fields("backup")[0];
  field.value = `${field.value} `;
  field.dispatchEvent({ type: "input" });
  assert.equal(ui.state(), "stale");
  assert.equal(madeShares(ui).length, 0);
  assert.equal(ui.fingerprint(), "");
});

test("clear() leaves no re-split roll; a language switch relabels the section", () => {
  const entry = resplitSet("re-split 5-of-8");
  let language = "en";
  const ui = mount({ translate: (text) => (language === "en" ? text : `[${language}] ${text}`) });
  combineOld(ui, entry);
  language = "xx";
  ui.panel.retranslate();
  assert.ok(ui.$("slip39-check-resplit-run").textContent.startsWith("[xx] "));
  const dice = ui.$("slip39-check-resplit-dice");
  dice.value = entry.rolls;
  ui.panel.clear();
  assert.equal(dice.value, "");
  assert.equal(ui.$("slip39-check-resplit").hidden, true);
});

// ── Review round on making and replacing shares ───────────────────────────

test("the rolls cannot be copied, cut or dragged out of either dice box", () => {
  const ui = mount();
  for (const id of ["slip39-check-make-dice", "slip39-check-resplit-dice"]) {
    for (const type of ["copy", "cut", "dragstart"]) {
      let prevented = false;
      ui.$(id).dispatchEvent({ type, cancelable: true, preventDefault() { prevented = true; } });
      assert.equal(prevented, true, `${type} on ${id}`);
    }
  }
});

test("Check my written shares compares the shares typed back with the wallet just made", () => {
  const entry = diceSet("dice 3-of-5, 256-bit, passphrase");
  const ui = mount();
  makeShares(ui, entry);
  const made = ui.fingerprint();
  checkWritten(ui);
  const expectation = () => ui.$("slip39-check-result").getAttribute("data-slip39-expected");
  assert.equal(expectation(), null);
  // All the written shares with their passphrase: the wallet just made.
  ui.fill("backup", entry.mnemonics[0]);
  ui.typePassphrase(entry.passphrase);
  ui.$("slip39-check-run").click();
  assert.equal(ui.state(), "restored");
  assert.equal(ui.fingerprint(), made);
  assert.equal(expectation(), "match");
  // A different backup restores a wallet too, and the page says its shares
  // are not the ones just made.
  ui.fill("backup", vector(4).mnemonics);
  ui.typePassphrase(VECTOR_PASSPHRASE);
  ui.$("slip39-check-run").click();
  assert.equal(ui.state(), "restored");
  assert.equal(expectation(), "not-made");
  // Switching modes or Clear ends the comparison.
  ui.panel.clear();
  ui.fill("backup", vector(4).mnemonics);
  ui.typePassphrase(VECTOR_PASSPHRASE);
  ui.$("slip39-check-run").click();
  assert.equal(expectation(), null);
  const other = mount();
  makeShares(other, entry);
  checkWritten(other);
  other.choose("randomness");
  other.choose("backup");
  other.fill("backup", vector(4).mnemonics);
  other.typePassphrase(VECTOR_PASSPHRASE);
  other.$("slip39-check-run").click();
  assert.equal(other.$("slip39-check-result").getAttribute("data-slip39-expected"), null);
});

test("a roll count shows success only for rolls the maker accepts", () => {
  const ui = mount();
  ui.choose("make");
  const state = (dice, count, text) => {
    dice.value = text;
    dice.dispatchEvent({ type: "input" });
    return count.getAttribute("data-slip39-rolls-state");
  };
  const makeDice = ui.$("slip39-check-make-dice"), makeCount = ui.$("slip39-check-make-count");
  assert.equal(state(makeDice, makeCount, "123456".repeat(8) + "1"), "short");
  assert.equal(state(makeDice, makeCount, "123456".repeat(9)), "ok");
  assert.equal(state(makeDice, makeCount, "1 2 3 4 5 6\n".repeat(9)), "ok");
  assert.equal(state(makeDice, makeCount, "123456".repeat(9) + "7"), "invalid");
  assert.equal(state(makeDice, makeCount, "123456".repeat(9) + ","), "invalid");
  ui.choose("backup");
  combineOld(ui, resplitSet("re-split 5-of-8"));
  const resplitDice = ui.$("slip39-check-resplit-dice"), resplitCount = ui.$("slip39-check-resplit-count");
  assert.equal(state(resplitDice, resplitCount, "123456".repeat(8)), "short");
  assert.equal(state(resplitDice, resplitCount, "123456".repeat(9)), "ok");
  assert.equal(state(resplitDice, resplitCount, "123456".repeat(9) + "0"), "invalid");
});

test("Replace these shares is hidden while the panel is concealed", () => {
  const ui = mount();
  combineOld(ui, resplitSet("re-split 5-of-8"));
  assert.equal(ui.$("slip39-check-resplit").hidden, false);
  ui.panel.conceal();
  assert.equal(ui.$("slip39-check-resplit").hidden, true);
  ui.$("slip39-check-unconceal").click();
  assert.equal(ui.$("slip39-check-resplit").hidden, false);
});

test("after a re-split, the summary describes the new shares", () => {
  const entry = resplitSet("re-split 5-of-8");
  const ui = mount();
  combineOld(ui, entry);
  const summary = ui.$("slip39-check-summary");
  assert.equal(summary.getAttribute("data-slip39-describes"), "entered");
  const before = summary.textContent;
  resplit(ui, entry);
  assert.equal(ui.state(), "made");
  assert.equal(summary.getAttribute("data-slip39-describes"), "made");
  assert.notEqual(summary.textContent, before);
});

test("Replace these shares works after a backup was combined from all its shares", () => {
  const base = fixture.sets.find((set) => set.name === "2-of-3, 128-bit, passphrase");
  const ui = mount();
  ui.fill("backup", base.mnemonics[0]);
  ui.typePassphrase(base.passphrase);
  ui.$("slip39-check-run").click();
  assert.equal(ui.$("slip39-check-summary").getAttribute("data-slip39-checked"), "3");
  resplit(ui, { groups: [[2, 3]], rolls: fixture.resplit[0].rolls });
  assert.equal(ui.state(), "made");
  assert.equal(madeShares(ui).length, 3);
});

test("re-splitting a one-share backup as one share is refused: it would hold the same encrypted secret", () => {
  const base = fixture.sets.find((set) => set.name === "1-of-1, 128-bit");
  const ui = mount();
  ui.fill("backup", base.mnemonics[0]);
  ui.$("slip39-check-run").click();
  const fingerprint = ui.fingerprint();
  resplit(ui, { groups: [[1, 1]], rolls: fixture.resplit[0].rolls });
  assert.equal(ui.state(), "restored");
  assert.equal(ui.$("slip39-check-resplit-status").hidden, false);
  assert.equal(madeShares(ui).length, 0);
  assert.equal(ui.fingerprint(), fingerprint);
});

// ── Second review round: checking the shares just made ────────────────────
const expectationOf = (ui) => ui.$("slip39-check-result").getAttribute("data-slip39-expected");
const shareStates = (ui, n) => Array.from({ length: n }, (_, i) => ui.statusOf("backup", String(i + 1)).getAttribute("data-slip39-share-state"));
const checkTyped = (ui, mnemonics, passphrase = "") => {
  ui.fill("backup", mnemonics);
  ui.typePassphrase(passphrase);
  ui.$("slip39-check-run").click();
};

test("after Replace, the old shares restore the same wallet but are not the shares just made", () => {
  const entry = resplitSet("re-split 2 of 3 groups (original format, passphrase)");
  const ui = mount();
  const base = combineOld(ui, entry);
  const fingerprint = ui.fingerprint();
  resplit(ui, entry);
  checkWritten(ui);
  // The old cards: the same wallet, and every one of them marked.
  checkTyped(ui, entry.old, base.passphrase);
  assert.equal(ui.state(), "restored");
  assert.equal(ui.fingerprint(), fingerprint);
  assert.equal(expectationOf(ui), "not-made");
  assert.deepEqual(shareStates(ui, entry.old.length), entry.old.map(() => "error"));
  // The new cards pass; without their passphrase they are the shares just
  // made, but not the wallet.
  checkTyped(ui, entry.mnemonics, base.passphrase);
  assert.equal(expectationOf(ui), "match");
  assert.deepEqual(shareStates(ui, entry.mnemonics.length), entry.mnemonics.map(() => "ok"));
  checkTyped(ui, entry.mnemonics);
  assert.equal(expectationOf(ui), "mismatch");
  assert.notEqual(ui.fingerprint(), fingerprint);
});

test("after Make, an older backup of the same wallet is not the shares just made", () => {
  const entry = diceSet("dice 2-of-3, 128-bit");
  // The same rolls split 3-of-5 earlier: the same wallet, other shares.
  const older = slip39SharesFromDice(entry.rolls, { bytes: 16, threshold: 3, count: 5 });
  older.masterSecret.fill(0);
  const ui = mount();
  makeShares(ui, entry);
  const fingerprint = ui.fingerprint();
  checkWritten(ui);
  checkTyped(ui, older.shares.slice(0, 3));
  assert.equal(ui.fingerprint(), fingerprint);
  assert.equal(expectationOf(ui), "not-made");
  // One made share and one older one: only the older one is marked.
  checkTyped(ui, [entry.mnemonics[0][0], ...older.shares.slice(0, 3)]);
  assert.equal(ui.state(), "failed", "two splits of one wallet do not combine together");
  checkTyped(ui, entry.mnemonics[0]);
  assert.equal(expectationOf(ui), "match");
});

test("Replace is not offered while the shares just made are being checked", () => {
  const entry = resplitSet("re-split 2 of 3 groups (original format, passphrase)");
  const ui = mount();
  const base = combineOld(ui, entry);
  resplit(ui, entry);
  checkWritten(ui);
  for (const [mnemonics, passphrase] of [[entry.mnemonics, base.passphrase], [entry.mnemonics, ""], [entry.old, base.passphrase]]) {
    checkTyped(ui, mnemonics, passphrase);
    assert.equal(ui.state(), "restored");
    assert.equal(ui.$("slip39-check-resplit").hidden, true, expectationOf(ui));
    // Its button does nothing either.
    resplit(ui, { groups: [[2, 3]], rolls: entry.rolls });
    assert.equal(ui.state(), "restored");
    assert.equal(madeShares(ui).length, 0);
  }
  // Back to an ordinary backup check, it is offered again.
  ui.choose("randomness");
  ui.choose("backup");
  checkTyped(ui, entry.old, base.passphrase);
  assert.equal(ui.$("slip39-check-resplit").hidden, false);
});

test("Check my written shares starts from paper: no passphrase and no rolls are kept", () => {
  // The backup was combined with its passphrase, then replaced.
  const entry = resplitSet("re-split 2 of 3 groups (original format, passphrase)");
  const ui = mount();
  const base = combineOld(ui, entry);
  resplit(ui, entry);
  checkWritten(ui);
  assert.equal(ui.$("slip39-check-pass").value, "");
  assert.equal(ui.$("slip39-check-resplit-dice").value, "");
  assert.equal(ui.$("slip39-check-resplit-count").getAttribute("data-slip39-rolls"), "0");
  // Typed without the passphrase, the new shares are not the wallet.
  ui.fill("backup", entry.mnemonics);
  ui.$("slip39-check-run").click();
  assert.equal(expectationOf(ui), "mismatch");
  checkTyped(ui, entry.mnemonics, base.passphrase);
  assert.equal(expectationOf(ui), "match");
  // After Make: its rolls and its passphrase are gone as well.
  const made = diceSet("dice 3-of-5, 256-bit, passphrase");
  const other = mount();
  makeShares(other, made);
  checkWritten(other);
  assert.equal(other.$("slip39-check-make-dice").value, "");
  assert.equal(other.$("slip39-check-make-count").getAttribute("data-slip39-rolls"), "0");
  assert.equal(other.$("slip39-check-make-pass").value, "");
  assert.equal(other.$("slip39-check-pass").value, "");
});

test("a language switch while the panel is hidden keeps the re-split roll count", () => {
  const entry = resplitSet("re-split 5-of-8");
  let language = "en";
  const ui = mount({ translate: (text) => (language === "en" ? text : `[${language}] ${text}`) });
  combineOld(ui, entry);
  const dice = ui.$("slip39-check-resplit-dice"), count = ui.$("slip39-check-resplit-count");
  dice.value = entry.rolls;
  dice.dispatchEvent({ type: "input" });
  const rolls = count.getAttribute("data-slip39-rolls");
  assert.notEqual(rolls, "0");
  ui.panel.conceal();
  language = "xx";
  ui.panel.retranslate();
  ui.$("slip39-check-unconceal").click();
  assert.equal(count.getAttribute("data-slip39-rolls"), rolls);
});

test("what the check keeps of the shares just made is wiped by Clear, a mode switch and End session", () => {
  // Every digest the panel takes, of a made share or a typed one, is caught,
  // with the share value it was taken from.
  const taken = [], values = [];
  const shareDigest = (share) => {
    const digest = new Uint8Array(createHash("sha256").update(JSON.stringify({ ...share, value: [...share.value] })).digest());
    taken.push(digest);
    values.push(share.value);
    return digest;
  };
  const entry = diceSet("dice 2-of-3, 128-bit");
  const zero = (list) => list.length > 0 && list.every((bytes) => bytes.every((byte) => byte === 0));
  const wiped = () => zero(taken);
  // The made shares are read to take their digests, then wiped.
  const reader = mount({ shareDigest });
  makeShares(reader, entry);
  checkWritten(reader);
  assert.equal(values.length, entry.mnemonics[0].length);
  assert.ok(zero(values), "a made share's value was left in memory");
  for (const end of [(ui) => ui.panel.clear(), (ui) => ui.choose("randomness"), (ui) => ui.panel.destroy()]) {
    taken.length = 0;
    const ui = mount({ shareDigest });
    makeShares(ui, entry);
    checkWritten(ui);
    checkTyped(ui, entry.mnemonics[0]);
    assert.equal(expectationOf(ui), "match");
    end(ui);
    assert.ok(wiped(), "a digest was left in memory");
  }
});

// ── Third review round: ask before checking, wipe on a thrown digest ──────
// Focus lands on the document, as a browser's activeElement.
const trackFocus = () => {
  const saved = MiniElement.prototype.focus;
  MiniElement.prototype.focus = function () { this.ownerDocument.activeElement = this; };
  return () => { MiniElement.prototype.focus = saved; };
};
// What a check from paper clears: all of it still there.
const keepsMade = (ui, entry, shares, why) => {
  assert.equal(ui.state(), "made", why);
  assert.equal(ui.$("slip39-check-make-panel").hidden, false, why);
  assert.equal(madeShares(ui).length, shares, why);
  assert.equal(ui.$("slip39-check-make-dice").value, entry.rolls, why);
  if (entry.passphrase) assert.notEqual(ui.$("slip39-check-make-pass").value, "", why);
  assert.equal(expectationOf(ui), null, why);
};

test("Check my written shares asks first; Cancel, Escape and a click outside keep the shares, rolls and passphrase", () => {
  const entry = diceSet("dice 3-of-5, 256-bit, passphrase");
  const restore = trackFocus();
  try {
    for (const dismiss of ["cancel", "Escape", "outside"]) {
      const ui = mount();
      makeShares(ui, entry);
      const check = ui.$("slip39-check-made-check");
      check.focus();
      askCheck(ui);
      const overlay = confirmOf(ui);
      assert.ok(overlay, "no dialog");
      assert.equal(overlay.hidden, false);
      assert.equal(confirmOf(ui, "dialog").getAttribute("role"), "dialog");
      assert.equal(confirmOf(ui, "dialog").getAttribute("aria-modal"), "true");
      // Named and described by its own title and line.
      assert.equal(confirmOf(ui, "dialog").getAttribute("aria-labelledby"), "slip39-check-made-confirm-title");
      assert.equal(confirmOf(ui, "dialog").getAttribute("aria-describedby"), "slip39-check-made-confirm-message");
      for (const name of ["title", "message", "proceed", "cancel"]) assert.notEqual(confirmOf(ui, name).textContent, "", `${dismiss}: ${name}`);
      // Cancel is the default, and the page behind the dialog is out of reach.
      assert.equal(ui.doc.activeElement, confirmOf(ui, "cancel"));
      assert.equal(ui.host.inert, true);
      // Nothing is cleared before the answer.
      keepsMade(ui, entry, 5, `${dismiss}: before`);
      if (dismiss === "cancel") confirmOf(ui, "cancel").click();
      if (dismiss === "Escape") overlay.dispatchEvent({ type: "keydown", key: "Escape" });
      if (dismiss === "outside") overlay.dispatchEvent({ type: "click", target: overlay });
      assert.equal(overlay.hidden, true, dismiss);
      assert.equal(ui.host.inert, false, dismiss);
      assert.equal(ui.doc.activeElement, check, `${dismiss}: focus goes back to the button`);
      keepsMade(ui, entry, 5, dismiss);
      ui.$("slip39-check-made-reveal").click();
      madeShares(ui).forEach((item, i) => assert.ok(item.textContent.includes(entry.mnemonics[0][i]), `${dismiss}: share ${i + 1}`));
    }
  } finally {
    restore();
  }
});

test("confirming checks from paper, and focus moves to the first share field", () => {
  const entry = diceSet("dice 2-of-3, 128-bit");
  const restore = trackFocus();
  try {
    const ui = mount();
    makeShares(ui, entry);
    askCheck(ui);
    confirmOf(ui, "proceed").click();
    assert.equal(confirmOf(ui).hidden, true);
    assert.equal(ui.$("slip39-check-backup-panel").hidden, false);
    assert.equal(ui.$("slip39-check-make-dice").value, "");
    assert.equal(madeShares(ui).length, 0);
    assert.equal(ui.doc.activeElement, ui.fields("backup")[0]);
    // A second click on the closed dialog does nothing more.
    confirmOf(ui, "proceed").click();
    checkTyped(ui, entry.mnemonics[0]);
    assert.equal(expectationOf(ui), "match");
  } finally {
    restore();
  }
});

test("the dialog follows a language switch while it is open", () => {
  const entry = diceSet("dice 2-of-3, 128-bit");
  let language = "en";
  const ui = mount({ translate: (text) => (language === "en" ? text : `[${language}] ${text}`) });
  makeShares(ui, entry);
  askCheck(ui);
  language = "xx";
  ui.panel.retranslate();
  for (const name of ["title", "message", "proceed", "cancel"]) assert.ok(confirmOf(ui, name).textContent.startsWith("[xx] "), name);
  confirmOf(ui, "proceed").click();
  assert.equal(ui.$("slip39-check-backup-panel").hidden, false);
});

test("hiding the panel, Clear and End session close the dialog, and a late confirm checks nothing", () => {
  const entry = diceSet("dice 2-of-3, 128-bit");
  const restore = trackFocus();
  try {
    for (const [name, end] of [["conceal", (ui) => ui.panel.conceal()], ["clear", (ui) => ui.panel.clear()], ["destroy", (ui) => ui.panel.destroy()]]) {
      const ui = mount();
      makeShares(ui, entry);
      const check = ui.$("slip39-check-made-check");
      check.focus();
      askCheck(ui);
      const overlay = confirmOf(ui), proceed = confirmOf(ui, "proceed");
      end(ui);
      assert.equal(overlay.hidden, true, name);
      assert.equal(ui.host.inert, false, name);
      proceed.click();
      if (name === "conceal") {
        // Shown again, everything is as it was, still unchecked, and the
        // closed question cannot be answered any more.
        ui.$("slip39-check-unconceal").click();
        proceed.click();
        keepsMade(ui, entry, 3, name);
      } else {
        // Nothing to hand focus back to: the panel is emptied or gone.
        assert.notEqual(ui.doc.activeElement, check, name);
      }
      if (name === "clear") {
        assert.equal(ui.state(), "empty");
        assert.equal(ui.$("slip39-check-make-panel").hidden, false, "a late confirm switched the mode");
      }
      if (name === "destroy") assert.equal(overlay.isConnected, false, "the dialog outlived the panel");
    }
  } finally {
    restore();
  }
});

test("a share digest that throws still wipes the share it was taken from, and nothing is cleared", () => {
  const entry = diceSet("dice 2-of-3, 128-bit");
  const values = [], taken = [];
  const shareDigest = (share) => {
    values.push(share.value);
    if (values.length === 2) throw new Error("digest failed");
    const digest = new Uint8Array(32).fill(7);
    taken.push(digest);
    return digest;
  };
  const ui = mount({ shareDigest });
  makeShares(ui, entry);
  checkWritten(ui);
  assert.equal(values.length, 2);
  values.forEach((value, i) => assert.ok(value.every((byte) => byte === 0), `share ${i + 1} was left in memory`));
  assert.ok(taken.every((digest) => digest.every((byte) => byte === 0)));
  assert.equal(confirmOf(ui).hidden, true);
  assert.equal(ui.state(), "made");
  assert.equal(madeShares(ui).length, 3);
  assert.equal(ui.$("slip39-check-make-dice").value, entry.rolls);
});

test("Replace refuses one share made again as one share in either format, and says why", () => {
  const { rolls } = fixture.resplit[0];
  for (const extendable of [true, false]) {
    const one = splitSlip39(new Uint8Array(16).fill(0x5a), { groups: [[1, 1]], extendable, randomBytes: (n) => new Uint8Array(n).fill(3) });
    const ui = mount();
    ui.fill("backup", one.groups[0]);
    ui.$("slip39-check-run").click();
    assert.equal(ui.state(), "restored");
    resplit(ui, { groups: [[1, 1]], rolls });
    const status = ui.$("slip39-check-resplit-status");
    assert.equal(madeShares(ui).length, 0, `extendable ${extendable}`);
    assert.equal(status.hidden, false, `extendable ${extendable}`);
    assert.equal(status.getAttribute("data-slip39-reason"), "no-change", `extendable ${extendable}`);
  }
});

// ── Fourth review round: the mode already selected, the dialog's line ─────

test("clicking the mode already selected keeps the check of the shares just made", () => {
  const entry = resplitSet("re-split 2 of 3 groups (original format, passphrase)");
  const ui = mount();
  const base = combineOld(ui, entry);
  resplit(ui, entry);
  checkWritten(ui);
  ui.choose("backup");
  // The old cards are still not the shares just made.
  checkTyped(ui, entry.old, base.passphrase);
  assert.equal(expectationOf(ui), "not-made");
  ui.choose("backup");
  checkTyped(ui, entry.mnemonics, base.passphrase);
  assert.equal(expectationOf(ui), "match");
  // Another mode still ends the check.
  ui.choose("randomness");
  ui.choose("backup");
  checkTyped(ui, entry.old, base.passphrase);
  assert.equal(expectationOf(ui), null);
});

test("a second check from paper wipes what the first one kept", () => {
  const taken = [];
  const shareDigest = (share) => {
    const digest = new Uint8Array(createHash("sha256").update(JSON.stringify({ ...share, value: [...share.value] })).digest());
    taken.push(digest);
    return digest;
  };
  const entry = diceSet("dice 2-of-3, 128-bit");
  const ui = mount({ shareDigest });
  makeShares(ui, entry);
  checkWritten(ui);
  const first = taken.splice(0);
  assert.ok(first.length > 0 && first.every((digest) => digest.some((byte) => byte !== 0)));
  // Make's hidden button makes nothing from the backup check, and the first
  // check's digests stay in use there.
  const dice = ui.$("slip39-check-make-dice");
  dice.value = entry.rolls;
  ui.$("slip39-check-make-run").click();
  assert.equal(ui.state(), "empty");
  assert.equal(madeShares(ui).length, 0);
  assert.ok(first.every((digest) => digest.some((byte) => byte !== 0)));
  // New shares are made in Make, and their check stores fresh digests.
  ui.choose("make");
  dice.value = entry.rolls;
  dice.dispatchEvent({ type: "input" });
  ui.$("slip39-check-make-run").click();
  checkWritten(ui);
  assert.ok(first.every((digest) => digest.every((byte) => byte === 0)), "the first check's digests were left in memory");
  checkTyped(ui, entry.mnemonics[0]);
  assert.equal(expectationOf(ui), "match");
});

test("the dialog's line follows what made the shares on screen: Make or Replace", () => {
  let language = "en";
  const ui = mount({ translate: (text) => (language === "en" ? text : `[${language}] ${text}`) });
  const lines = {};
  // One panel: the dialog built for Make is opened again over Replace.
  for (const by of ["make", "replace"]) {
    language = "en";
    ui.panel.retranslate();
    if (by === "make") makeShares(ui, diceSet("dice 2-of-3, 128-bit"));
    else {
      const entry = resplitSet("re-split 2 of 3 groups (original format, passphrase)");
      ui.choose("backup");
      combineOld(ui, entry);
      resplit(ui, entry);
    }
    askCheck(ui);
    assert.equal(confirmOf(ui, "dialog").getAttribute("data-slip39-made-by"), by);
    lines[by] = confirmOf(ui, "message").textContent;
    assert.notEqual(lines[by], "", by);
    // The chosen line is relabelled by a language switch while open.
    language = "xx";
    ui.panel.retranslate();
    assert.ok(confirmOf(ui, "message").textContent.startsWith("[xx] "), by);
    confirmOf(ui, "cancel").click();
  }
  assert.notEqual(lines.make, lines.replace);
});

// ── Sixth review round: one share with no rolls; no address after a failed check ──
// One card in the original format at iteration exponent 3, and the 2-of-3
// that replaced it.
const oneCardThenTwoOfThree = () => {
  const ms = Uint8Array.from({ length: 16 }, (_, i) => 0x30 + i);
  const [card] = splitSlip39(ms, { groups: [[1, 1]], extendable: false, iterationExponent: 3, randomBytes: (n) => new Uint8Array(n).fill(0x2a) }).groups[0];
  const middle = slip39ResplitFromDice([parseSlip39Share(card).share], diceSet("dice 2-of-3, 128-bit").rolls, { threshold: 2, count: 3 });
  assert.equal(middle.ok, true, middle.reason);
  return { card, middle: middle.shares };
};
const chooseResplit = (ui, threshold, count) => {
  for (const [id, value] of [["slip39-check-resplit-shares", count], ["slip39-check-resplit-threshold", threshold]]) {
    const select = ui.$(id);
    select.value = String(value);
    select.dispatchEvent({ type: "change" });
  }
};
const rollState = (ui) => ui.$("slip39-check-resplit-count").getAttribute("data-slip39-rolls-state");
// Counts the reads of a field's value until stop(); writes go through.
const countReads = (field) => {
  let owner = Object.getPrototypeOf(field);
  while (owner && !Object.getOwnPropertyDescriptor(owner, "value")) owner = Object.getPrototypeOf(owner);
  const { get, set } = Object.getOwnPropertyDescriptor(owner, "value");
  const reads = { count: 0, stop: () => delete field.value };
  Object.defineProperty(field, "value", { configurable: true, get() { reads.count += 1; return get.call(this); }, set(value) { set.call(this, value); } });
  return reads;
};

test("Replace by one share of a backup that is not extendable asks for no rolls, reads none, and the earlier card passes the check", () => {
  let language = "en";
  const ui = mount({ translate: (text) => (language === "en" ? text : `[${language}] ${text}`) });
  const { card, middle } = oneCardThenTwoOfThree();
  checkTyped(ui, middle.slice(0, 2));
  assert.equal(ui.state(), "restored");
  const fingerprint = ui.fingerprint();
  const dice = ui.$("slip39-check-resplit-dice"), cue = ui.$("slip39-check-resplit-count").firstElementChild;
  assert.equal(rollState(ui), "short");
  assert.equal(dice.disabled, false);
  // Rolls typed for another choice are emptied, and the box locked, once no
  // rolls are needed; the cue is a plain note, not the green "enough" one.
  dice.value = "1 2 3 4 5 6";
  dice.dispatchEvent({ type: "input" });
  // The count follows the choice: one share of one needs no rolls, any other
  // choice needs them again.
  chooseResplit(ui, 1, 1);
  assert.equal(rollState(ui), "not-needed");
  assert.equal(ui.$("slip39-check-resplit-count").getAttribute("data-slip39-rolls-needed"), "0");
  assert.equal(ui.$("slip39-check-resplit-count").getAttribute("data-slip39-rolls"), "0");
  assert.equal(dice.value, "");
  assert.equal(dice.disabled, true);
  assert.equal(cue.classList.contains("meta-cue"), false);
  chooseResplit(ui, 2, 3);
  assert.equal(rollState(ui), "short");
  assert.equal(dice.disabled, false);
  chooseResplit(ui, 1, 3);
  assert.equal(rollState(ui), "short");
  assert.equal(dice.disabled, false);
  chooseResplit(ui, 1, 1);
  assert.equal(dice.disabled, true);
  language = "xx";
  ui.panel.retranslate();
  assert.ok(ui.$("slip39-check-resplit-count").textContent.startsWith("[xx] "));
  language = "en";
  ui.panel.retranslate();
  // Text that reaches the locked box is emptied by its next count, and is not
  // read even before that: the share is made.
  dice.value = "not dice";
  dice.dispatchEvent({ type: "input" });
  assert.equal(rollState(ui), "not-needed");
  assert.equal(dice.value, "");
  dice.value = "not dice";
  const reads = countReads(dice);
  ui.$("slip39-check-resplit-run").click();
  reads.stop();
  assert.equal(ui.$("slip39-check-resplit-status").hidden, true);
  assert.equal(madeShares(ui).length, 1);
  // The locked box was emptied, not read, for the share.
  assert.equal(reads.count, 0, "the locked box was read");
  assert.equal(dice.value, "");
  assert.equal(rollState(ui), "not-needed");
  askCheck(ui);
  assert.equal(confirmOf(ui, "dialog").getAttribute("data-slip39-made-by"), "replace-no-rolls");
  assert.notEqual(confirmOf(ui, "message").textContent, "");
  confirmOf(ui, "proceed").click();
  // The earlier single card is the share just made, word for word, so the
  // check passes for it: it confirms the words, not that the card is new.
  checkTyped(ui, [card]);
  assert.equal(expectationOf(ui), "match");
  assert.equal(ui.fingerprint(), fingerprint);
  assert.ok(ui.addresses().length > 0);
  // Clear unlocks the box for the next backup.
  ui.$("slip39-check-clear").click();
  assert.equal(dice.disabled, false);
  assert.equal(rollState(ui), "short");
});

test("a failed check of the shares just made keeps the fingerprint and shows no receive address until it passes", () => {
  const entry = diceSet("dice 3-of-5, 256-bit, passphrase");
  let network = "mainnet", language = "en";
  const ui = mount({ network: () => network, translate: (text) => (language === "en" ? text : `[${language}] ${text}`) });
  makeShares(ui, entry);
  checkWritten(ui);
  const addressState = () => ui.$("slip39-check-addresses").getAttribute("data-slip39-addresses");
  const withheld = (why) => {
    assert.equal(ui.state(), "restored", why);
    assert.notEqual(ui.fingerprint(), "", why);
    assert.equal(ui.$("slip39-check-addresses").innerHTML, "", why);
    assert.equal(addressState(), "withheld", why);
    assert.equal(ui.$("slip39-check-addresses-withheld").hidden, false, why);
    assert.equal(ui.$("slip39-check-address-label").hidden, true, why);
    assert.equal(ui.$("slip39-check-final").hidden, true, why);
  };
  // All the shares just made without their passphrase: another wallet.
  checkTyped(ui, entry.mnemonics[0]);
  assert.equal(expectationOf(ui), "mismatch");
  withheld("another wallet");
  // A network change or a language switch draws none of its addresses.
  network = "testnet";
  ui.doc.dispatchEvent({ type: "hodl:network-default" });
  withheld("network change");
  language = "xx";
  ui.panel.retranslate();
  withheld("language switch");
  assert.ok(ui.$("slip39-check-addresses-withheld").textContent.startsWith("[xx] "));
  language = "en";
  ui.panel.retranslate();
  // Another backup: not the shares just made.
  checkTyped(ui, vector(4).mnemonics, VECTOR_PASSPHRASE);
  assert.equal(expectationOf(ui), "not-made");
  withheld("not the shares just made");
  // The check passes: the addresses are shown.
  checkTyped(ui, entry.mnemonics[0], entry.passphrase);
  assert.equal(expectationOf(ui), "match");
  restores(ui, entry.masterSecret, network);
  assert.equal(addressState(), "shown");
  assert.equal(ui.$("slip39-check-addresses-withheld").hidden, true);
  assert.equal(ui.$("slip39-check-address-label").hidden, false);
  assert.equal(ui.$("slip39-check-final").hidden, false);
  // Without a check of the shares just made, any wallet's addresses show.
  ui.panel.clear();
  checkTyped(ui, vector(4).mnemonics, VECTOR_PASSPHRASE);
  restores(ui, vector(4).secret, network);
  assert.equal(addressState(), "shown");
});

test("Make shares starts withheld, with or without a passphrase", () => {
  const entry = diceSet("dice 3-of-5, 256-bit, passphrase");
  for (const passphrase of [entry.passphrase, ""]) {
    const ui = mount();
    makeShares(ui, { ...entry, passphrase });
    withheldAfterMake(ui, passphrase ? "with a passphrase" : "without a passphrase");
  }
});

test("the Make withheld line differs from the failed-check line and follows language and network changes", () => {
  const entry = diceSet("dice 2-of-3, 128-bit");
  let language = "en", network = "mainnet";
  const options = { network: () => network, translate: (text) => (language === "en" ? text : `[${language}] ${text}`) };
  const ui = mount(options);
  makeShares(ui, entry);
  const afterMake = ui.$("slip39-check-addresses-withheld").textContent;
  assert.notEqual(afterMake, "");
  checkWritten(ui);
  // Two of the three cards restore the wallet but leave one card unchecked.
  checkTyped(ui, entry.mnemonics[0].slice(0, 2));
  assert.equal(expectationOf(ui), "incomplete");
  assert.equal(ui.$("slip39-check-addresses-withheld").hidden, false);
  const afterFailedCheck = ui.$("slip39-check-addresses-withheld").textContent;
  assert.notEqual(afterFailedCheck, "");
  assert.notEqual(afterFailedCheck, afterMake);
  // A fresh Make is relabelled and remains withheld across a network change.
  const other = mount(options);
  makeShares(other, entry);
  const line = other.$("slip39-check-addresses-withheld");
  language = "xx";
  other.panel.retranslate();
  assert.ok(line.textContent.startsWith("[xx] "));
  const fingerprint = other.fingerprint();
  network = "testnet";
  other.doc.dispatchEvent({ type: "hodl:network-default" });
  withheldAfterMake(other, "network change");
  assert.equal(other.fingerprint(), fingerprint);
  assert.ok(line.textContent.startsWith("[xx] "));
});

test("a passed check after Make shows the made wallet's addresses on the current network", () => {
  const entry = diceSet("dice 3-of-5, 256-bit, passphrase");
  const ui = mount({ network: () => "testnet" });
  makeShares(ui, entry);
  checkWritten(ui);
  checkTyped(ui, entry.mnemonics[0], entry.passphrase);
  assert.equal(expectationOf(ui), "match");
  restores(ui, entry.masterSecret, "testnet");
  assert.equal(ui.$("slip39-check-addresses").getAttribute("data-slip39-addresses"), "shown");
  assert.equal(ui.$("slip39-check-addresses-withheld").hidden, true);
  assert.equal(ui.$("slip39-check-address-label").hidden, false);
  assert.equal(ui.$("slip39-check-final").hidden, false);
});

test("Replace these shares keeps the restored backup's addresses shown", () => {
  const entry = resplitSet("re-split 2-of-3 (extendable, passphrase)");
  const ui = mount();
  const base = combineOld(ui, entry);
  const expected = reference(base.masterSecret);
  resplit(ui, entry);
  assert.equal(ui.state(), "made");
  assert.equal(ui.fingerprint(), expected.fingerprint);
  assert.deepEqual(ui.addresses(), expected.addresses);
  assert.equal(ui.$("slip39-check-addresses").getAttribute("data-slip39-addresses"), "shown");
  assert.equal(ui.$("slip39-check-addresses-withheld").hidden, true);
});

// ── Eighth review round: the check passes only with every share just made ──
test("Check my written shares passes only when every share just made is typed back: 3 of 5 is not a pass, 5 of 5 is", () => {
  const entry = diceSet("dice 3-of-5, 256-bit, passphrase");
  const cards = entry.mnemonics[0];
  let language = "en";
  const ui = mount({ translate: (text) => (language === "en" ? text : `[${language}] ${text}`) });
  makeShares(ui, entry);
  const fingerprint = ui.fingerprint();
  checkWritten(ui);
  const unchecked = () => ui.$("slip39-check-result").getAttribute("data-slip39-unchecked");
  const status = ui.$("slip39-check-status");
  // Three of the five, out of order: they restore the wallet just made, but
  // shares 2 and 4 were never checked, so it is not a pass. The wallet's
  // fingerprint stays and its addresses wait, as for any check not passed.
  checkTyped(ui, [cards[4], cards[0], cards[2]], entry.passphrase);
  assert.equal(ui.state(), "restored");
  assert.equal(ui.fingerprint(), fingerprint);
  assert.equal(expectationOf(ui), "incomplete");
  assert.equal(unchecked(), "2 4");
  // Red, as every result here that asks to destroy nothing yet.
  assert.ok(status.classList.contains("is-private"));
  assert.ok(!status.classList.contains("is-public"));
  assert.equal(ui.addresses().length, 0);
  assert.equal(ui.$("slip39-check-addresses").getAttribute("data-slip39-addresses"), "withheld");
  // The shares left out are named by number only, never by a word.
  for (const at of [1, 3]) assert.ok(!status.textContent.includes(cards[at].split(" ").slice(0, 2).join(" ")), `share ${at + 1}`);
  assert.deepEqual(shareStates(ui, 3), ["ok", "ok", "ok"]);
  language = "xx";
  ui.panel.retranslate();
  assert.ok(status.textContent.startsWith("[xx] "));
  language = "en";
  ui.panel.retranslate();
  // The same card twice is refused by the all-shares check before it could
  // count twice.
  checkTyped(ui, [cards[0], cards[0], cards[2], cards[4]], entry.passphrase);
  assert.equal(ui.state(), "failed");
  assert.equal(expectationOf(ui), null);
  assert.equal(unchecked(), null);
  // One card is too few to restore the wallet: the backup check's usual
  // refusal, with no wallet shown and no share named, and the check stays.
  checkTyped(ui, [cards[1]], entry.passphrase);
  assert.equal(ui.state(), "failed");
  assert.equal(expectationOf(ui), null);
  assert.equal(unchecked(), null);
  assert.equal(ui.fingerprint(), "");
  // Without their passphrase, three of them are reported as another wallet,
  // not as an unfinished check.
  checkTyped(ui, cards.slice(0, 3));
  assert.equal(expectationOf(ui), "mismatch");
  assert.equal(unchecked(), null);
  // Shares not among the shares just made keep their own refusal, even with
  // shares left out: a 2-of-3 of the same wallet, from the same rolls.
  const older = slip39SharesFromDice(entry.rolls, { bytes: 32, threshold: 2, count: 3, passphrase: new TextEncoder().encode(entry.passphrase) });
  older.masterSecret.fill(0);
  checkTyped(ui, older.shares.slice(0, 2), entry.passphrase);
  assert.equal(ui.fingerprint(), fingerprint);
  assert.equal(expectationOf(ui), "not-made");
  assert.equal(unchecked(), null);
  // Four of five: one left.
  checkTyped(ui, cards.slice(0, 4), entry.passphrase);
  assert.equal(expectationOf(ui), "incomplete");
  assert.equal(unchecked(), "5");
  // The remaining cards are added to the same check, with nothing made
  // again: all five pass, and the addresses are shown.
  checkTyped(ui, cards, entry.passphrase);
  assert.equal(expectationOf(ui), "match");
  assert.equal(unchecked(), null);
  assert.ok(status.classList.contains("is-public"));
  restores(ui, entry.masterSecret);
  assert.deepEqual(shareStates(ui, 5), ["ok", "ok", "ok", "ok", "ok"]);
});

// The app's lock is a function with properties; the panel needs only these
// two. Tests drive the same live transitions without changing user-facing copy.
const withPanelLock = (run, network = "mainnet") => {
  const previous = globalThis.hodlFileLock;
  let active = true;
  const anchors = [];
  globalThis.hodlFileLock = {
    panelLocked: (id) => {
      anchors.push(id);
      return active && (network === "mainnet" || !id);
    },
    fileRefusal: () => "Go offline to enter mainnet seeds or private keys.",
  };
  try {
    run((value) => { active = value; }, anchors);
  } finally {
    if (previous === undefined) delete globalThis.hodlFileLock;
    else globalThis.hodlFileLock = previous;
  }
};

test("Make shares treats a refused passphrase as unresolved, not blank", () => {
  withPanelLock((setActive) => {
    setActive(false);
    const entry = diceSet("dice 2-of-3, 128-bit");
    const ui = mount();
    globalThis.hodlFileLock.passphraseRefused = (id) => id === "slip39-check-make-pass";
    makeShares(ui, entry);
    assert.equal(ui.state(), "failed");
    assert.equal(madeShares(ui).length, 0);
    assert.equal(ui.fingerprint(), "");
    assert.equal(ui.$("slip39-check-status").getAttribute("data-slip39-reason"), "online-lock");

    globalThis.hodlFileLock.passphraseRefused = () => false;
    ui.$("slip39-check-make-run").click();
    assert.equal(ui.state(), "made");
    assert.equal(madeShares(ui).length, 3);
    assert.equal(ui.fingerprint(), reference(entry.masterSecret).fingerprint);

    globalThis.hodlFileLock.passphraseRefused = () => { throw new Error("policy failed"); };
    ui.$("slip39-check-make-run").click();
    assert.equal(ui.$("slip39-check-status").getAttribute("data-slip39-reason"), "online-lock");
    assert.equal(madeShares(ui).length, 3, "a refusal dropped the shares already made");
  });
});

test("the panel's Clear resolves both of its passphrase refusals, and only after resetting", () => {
  withPanelLock((setActive) => {
    setActive(false);
    const ui = mount();
    const resolved = [];
    globalThis.hodlFileLock.resolvePassphraseRefusal = (id) => {
      // By the time the lock hears it, nothing the panel held is left.
      assert.equal(ui.$("slip39-check-make-dice").value, "", "resolved before the rolls were dropped");
      resolved.push(id);
    };
    ui.$("slip39-check-make-dice").value = "123456";
    ui.$("slip39-check-clear").click();
    assert.deepEqual(resolved.sort(), ["slip39-check-make-pass", "slip39-check-pass"]);
    globalThis.hodlFileLock.resolvePassphraseRefusal = () => { throw new Error("lock failed"); };
    ui.$("slip39-check-clear").click();
  });
});

test("Check my written shares resolves both old passphrase refusals after emptying the boxes", () => {
  withPanelLock((setActive) => {
    setActive(false);
    const entry = diceSet("dice 3-of-5, 256-bit, passphrase");
    const ui = mount();
    makeShares(ui, entry);
    const resolved = [];
    globalThis.hodlFileLock.resolvePassphraseRefusal = (id) => {
      assert.equal(ui.$("slip39-check-pass").value, "", `${id}: the backup passphrase was not cleared first`);
      assert.equal(ui.$("slip39-check-make-pass").value, "", `${id}: the make passphrase was not cleared first`);
      resolved.push(id);
    };
    checkWritten(ui);
    assert.deepEqual(resolved.sort(), ["slip39-check-make-pass", "slip39-check-pass"]);
  });
});

test("the backup check does not combine with a refused passphrase", () => {
  withPanelLock((setActive) => {
    setActive(false);
    const v = vector(4);
    const ui = mount();
    ui.fill("backup", v.mnemonics);
    ui.typePassphrase(VECTOR_PASSPHRASE);
    globalThis.hodlFileLock.passphraseRefused = (id) => id === "slip39-check-pass";
    ui.$("slip39-check-run").click();
    assert.equal(ui.state(), "failed");
    showsNothing(ui);
    assert.equal(ui.$("slip39-check-status").getAttribute("data-slip39-reason"), "online-lock");

    globalThis.hodlFileLock.passphraseRefused = () => false;
    ui.$("slip39-check-run").click();
    restores(ui, v.secret);
  });
});

test("an unreadable share beside a full good set is refused", () => {
  const v = vector(4);
  const bad = vector(2).mnemonics[0];
  for (const badIndex of [v.mnemonics.length, 0]) {
    const mnemonics = [...v.mnemonics];
    mnemonics.splice(badIndex, 0, bad);
    const ui = mount();
    ui.fill("backup", mnemonics);
    ui.typePassphrase(VECTOR_PASSPHRASE);
    ui.$("slip39-check-run").click();
    assert.equal(ui.state(), "failed");
    showsNothing(ui);
    mnemonics.forEach((_, i) => {
      assert.equal(
        ui.statusOf("backup", String(i + 1)).getAttribute("data-slip39-share-state"),
        i === badIndex ? "error" : "ok",
      );
    });
    const field = ui.fields("backup")[badIndex];
    field.value = "";
    field.dispatchEvent({ type: "input" });
    ui.$("slip39-check-run").click();
    restores(ui, v.secret);
  }
});

test("a panel lock that throws counts as locked", () => {
  withPanelLock((setActive) => {
    setActive(false);
    const diceEntry = diceSet("dice 2-of-3, 128-bit");
    const entry = resplitSet("re-split 5-of-8");
    const makeUi = mount();
    const resplitUi = mount();
    combineOld(resplitUi, entry);
    const panelLocked = globalThis.hodlFileLock.panelLocked;
    globalThis.hodlFileLock.panelLocked = () => {
      throw new Error("panel lock threw");
    };
    try {
      makeShares(makeUi, diceEntry);
      assert.equal(madeShares(makeUi).length, 0);
      assert.equal(makeUi.$("slip39-check-status").getAttribute("data-slip39-reason"), "online-lock");
      resplit(resplitUi, entry);
      assert.equal(madeShares(resplitUi).length, 0);
      assert.equal(resplitUi.$("slip39-check-resplit-status").getAttribute("data-slip39-reason"), "online-lock");
    } finally {
      globalThis.hodlFileLock.panelLocked = panelLocked;
    }
    setActive(false);
    makeShares(makeUi, diceEntry);
    assert.equal(makeUi.state(), "made");
    assert.ok(madeShares(makeUi).length > 0);
    resplit(resplitUi, entry);
    assert.equal(resplitUi.state(), "made");
    assert.ok(madeShares(resplitUi).length > 0);
  });
});

test("the combined master secret and the shares read from the fields are wiped after the check", () => {
  const v = vector(4);
  const expected = reference(v.secret);
  const addresses = Object.fromEntries(
    ["mainnet", "testnet", "signet", "regtest"].map((network) => [network, reference(v.secret, network).addresses]),
  );
  let keptSecret = null;
  let copiedSecret = null;
  const keptShares = [];
  const ui = mount({
    derive: (secret) => {
      keptSecret = secret;
      copiedSecret = Uint8Array.from(secret);
      assert.equal(Buffer.from(copiedSecret).toString("hex"), v.secret);
      return { fingerprint: expected.fingerprint, addresses };
    },
    checkAllShares: (shares) => {
      keptShares.push(...shares);
      return checkAllSlip39Shares(shares);
    },
  });
  ui.fill("backup", v.mnemonics);
  ui.typePassphrase(VECTOR_PASSPHRASE);
  ui.$("slip39-check-run").click();
  restores(ui, v.secret);
  assert.ok(keptSecret);
  assert.ok(keptShares.length > 0);
  assert.equal(Buffer.from(copiedSecret).toString("hex"), v.secret);
  assert.ok(keptSecret.every((byte) => byte === 0));
  for (const share of keptShares) assert.ok(share.value.every((byte) => byte === 0));
});

test("a derivation that throws ends as a failed check and wipes the secret", () => {
  const v = vector(4);
  let keptSecret = null;
  const keptShares = [];
  const ui = mount({
    derive: (secret) => {
      keptSecret = secret;
      throw new Error("derivation threw");
    },
    checkAllShares: (shares) => {
      keptShares.push(...shares);
      return checkAllSlip39Shares(shares);
    },
  });
  ui.fill("backup", v.mnemonics);
  ui.typePassphrase(VECTOR_PASSPHRASE);
  ui.$("slip39-check-run").click();
  assert.equal(ui.state(), "failed");
  showsNothing(ui);
  assert.ok(ui.$("slip39-check-status").textContent.length > 0);
  assert.ok(keptSecret);
  assert.ok(keptShares.length > 0);
  assert.ok(keptSecret.every((byte) => byte === 0));
  for (const share of keptShares) assert.ok(share.value.every((byte) => byte === 0));
});

test("the backup check wipes the passphrase bytes, also when the derivation throws", () => {
  const v = vector(4);
  const originalBytes = PassphraseVault.prototype.bytes;
  let kept = [];
  const run = (overrides = {}) => {
    kept = [];
    const ui = mount(overrides);
    ui.fill("backup", v.mnemonics);
    ui.typePassphrase(VECTOR_PASSPHRASE);
    ui.$("slip39-check-run").click();
    assert.ok(kept.length > 0);
    assert.deepEqual(kept[0].copy, Uint8Array.from(Buffer.from(VECTOR_PASSPHRASE, "utf8")));
    for (const { bytes } of kept) assert.ok(bytes.every((byte) => byte === 0));
    return ui;
  };
  try {
    PassphraseVault.prototype.bytes = function (...args) {
      const bytes = originalBytes.apply(this, args);
      kept.push({ bytes, copy: Uint8Array.from(bytes) });
      return bytes;
    };
    let ui = run();
    restores(ui, v.secret);
    ui = run({
      derive: () => {
        throw new Error("derivation failed");
      },
    });
    assert.equal(ui.state(), "failed");
  } finally {
    PassphraseVault.prototype.bytes = originalBytes;
  }
});

test("a re-split whose check throws makes nothing and wipes the shares it read", () => {
  const entry = resplitSet("re-split 5-of-8");
  const keptShares = [];
  let calls = 0;
  const ui = mount({
    checkAllShares: (shares) => {
      calls += 1;
      keptShares.push(...shares);
      if (calls > 1) throw new Error("re-split check threw");
      return checkAllSlip39Shares(shares);
    },
  });
  combineOld(ui, entry);
  assert.equal(ui.state(), "restored");
  resplit(ui, entry);
  assert.equal(calls, 2);
  assert.equal(ui.state(), "restored");
  assert.equal(madeShares(ui).length, 0);
  const status = ui.$("slip39-check-resplit-status");
  assert.equal(status.hidden, false);
  assert.ok(status.textContent.length > 0);
  assert.ok(keptShares.length > 0);
  for (const share of keptShares) assert.ok(share.value.every((byte) => byte === 0));
});

// A translation that keeps only the placeholders: the filled text is then the values alone, in the order of the sentence, whatever its wording.
const valuesOnly = (text) => (text.match(/\{[a-z]+\}/gi) ?? []).join("|");

test("each made share carries its own number", () => {
  const ui = mount({ translate: valuesOnly });
  makeShares(ui, diceSet("dice 2-of-3, 128-bit"));
  const shares = madeShares(ui);
  assert.equal(shares.length, 3);
  for (const [i, share] of shares.entries()) {
    const place = i + 1;
    assert.equal(share.getAttribute("data-slip39-made-share"), String(place));
    assert.equal(share.children[0].textContent, `${place}|3`);
  }
});

test("a share's note counts group and member from one, and a refusal names the field as typed", () => {
  const v = vector(18);
  const ui = mount({ translate: valuesOnly });
  ui.fill("backup", [v.mnemonics[0], "", ...v.mnemonics.slice(1)]);
  ui.typePassphrase(VECTOR_PASSPHRASE);
  ui.$("slip39-check-run").click();
  assert.equal(ui.state(), "restored");
  let notes = 0;
  for (const field of ui.fields("backup")) {
    const mnemonic = field.value.trim();
    if (!mnemonic) continue;
    const parsed = parseSlip39Share(mnemonic);
    assert.equal(parsed.ok, true);
    const { share } = parsed;
    const note = ui.statusOf("backup", field.getAttribute("data-slip39-share"));
    assert.equal(note.textContent, `${share.groupIndex + 1}|${share.groupCount}|${share.memberIndex + 1}|${share.memberThreshold}`);
    notes++;
  }
  assert.equal(notes, v.mnemonics.length);

  const first = v.mnemonics[0];
  ui.fill("backup", [first, "", first]);
  ui.$("slip39-check-run").click();
  const status = ui.$("slip39-check-status");
  assert.equal(status.hidden, false);
  const group = parseSlip39Share(first).share.groupIndex + 1;
  assert.equal(status.textContent.trim(), `3|${group}`);
});

test("the summary of a backup with several groups names its groups, and a re-split names its threshold", () => {
  const multi = vector(18);
  const ui = mount({ translate: valuesOnly });
  ui.fill("backup", multi.mnemonics);
  ui.typePassphrase(VECTOR_PASSPHRASE);
  ui.$("slip39-check-run").click();
  assert.equal(ui.state(), "restored");
  const shares = multi.mnemonics.map((mnemonic) => parseSlip39Share(mnemonic).share);
  const groups = [...new Set(shares.map((share) => share.groupIndex))]
    .sort((a, b) => a - b)
    .map((index) => index + 1)
    .join(", ");
  const prefix = `${shares[0].groupThreshold}|${shares[0].groupCount}|${groups}`;
  assert.ok(ui.$("slip39-check-summary").textContent.startsWith(`${prefix} `));

  const oneGroup = vector(1);
  const singleUi = mount({ translate: valuesOnly });
  singleUi.fill("backup", oneGroup.mnemonics);
  singleUi.typePassphrase(VECTOR_PASSPHRASE);
  singleUi.$("slip39-check-run").click();
  assert.equal(singleUi.state(), "restored");
  const threshold = parseSlip39Share(oneGroup.mnemonics[0]).share.memberThreshold;
  assert.ok(singleUi.$("slip39-check-summary").textContent.startsWith(`${threshold} `));

  const entry = resplitSet("re-split 5-of-8");
  const resplitUi = mount({ translate: valuesOnly });
  combineOld(resplitUi, entry);
  resplit(resplitUi, entry);
  assert.ok(resplitUi.$("slip39-check-summary").textContent.startsWith(`${entry.groups[0][0]} `));
});

test("exactly enough rolls are enough", () => {
  const rolls = (count) => Array.from({ length: count }, (_, i) => String((i % 6) + 1)).join("");
  const stateWith = (dice, count, n) => {
    dice.value = rolls(n);
    dice.dispatchEvent({ type: "input" });
    return count.getAttribute("data-slip39-rolls-state");
  };

  const entry = diceSet("dice 2-of-3, 128-bit");
  const ui = mount();
  ui.choose("make");
  ui.$("slip39-check-make-size").querySelector(`[data-value="${entry.masterSecret.length / 2}"]`).click();
  const makeDice = ui.$("slip39-check-make-dice"), makeCount = ui.$("slip39-check-make-count");
  const need = Number(makeCount.getAttribute("data-slip39-rolls-needed"));
  assert.ok(need > 0);
  assert.equal(stateWith(makeDice, makeCount, need - 1), "short");
  assert.equal(stateWith(makeDice, makeCount, need), "ok");
  makeShares(ui, { ...entry, rolls: rolls(need) });
  assert.equal(madeShares(ui).length, 3);

  const restored = mount();
  combineOld(restored, resplitSet("re-split 5-of-8"));
  assert.equal(restored.state(), "restored");
  const resplitDice = restored.$("slip39-check-resplit-dice"), resplitCount = restored.$("slip39-check-resplit-count");
  const resplitNeed = Number(resplitCount.getAttribute("data-slip39-rolls-needed"));
  assert.ok(resplitNeed > 0);
  assert.equal(stateWith(resplitDice, resplitCount, resplitNeed - 1), "short");
  assert.equal(stateWith(resplitDice, resplitCount, resplitNeed), "ok");
  const resplitEntry = resplitSet("re-split 5-of-8");
  resplit(restored, resplitEntry, rolls(resplitNeed));
  assert.equal(madeShares(restored).length, resplitEntry.groups[0][1]);
});

test("the randomness test refuses an unreadable share or an empty set before comparing", () => {
  const full = { a: vector(4).mnemonics, b: vector(23).mnemonics };
  const unreadable = "academic acid academic";
  const cases = [
    [[...full.a, unreadable], full.b],
    [full.a, [...full.b, unreadable]],
    [[], full.b],
    [full.a, []],
  ];
  for (const [a, b] of cases) {
    let calls = 0;
    const ui = mount({
      testRandomness: () => {
        calls += 1;
        return { ok: true, findings: [], checked: { a: { values: 1, bytes: 12 }, b: { values: 1, bytes: 12 } } };
      },
    });
    ui.choose("randomness");
    ui.fill("a", a);
    ui.fill("b", b);
    ui.$("slip39-check-compare").click();
    assert.equal(calls, 0);
    assert.equal(ui.state(), "failed");
    assert.ok(ui.$("slip39-check-status").textContent.trim());
    assert.deepEqual(ui.findings(), []);
  }
});

test("the shares compared are wiped, also when the comparison throws", () => {
  const exercise = (throws) => {
    const kept = { a: [], b: [] };
    const ui = mount({
      testRandomness: (a, b) => {
        for (const [set, shares] of [["a", a], ["b", b]]) {
          for (const share of shares) {
            kept[set].push({ bytes: share.value, copy: Uint8Array.from(share.value) });
          }
        }
        if (throws) throw new Error("comparison failed");
        return { ok: true, findings: [], checked: { a: { values: 1, bytes: 12 }, b: { values: 1, bytes: 12 } } };
      },
    });
    ui.choose("randomness");
    ui.fill("a", vector(4).mnemonics);
    ui.fill("b", vector(23).mnemonics);
    ui.$("slip39-check-compare").click();
    if (throws) {
      assert.equal(ui.state(), "failed");
      assert.ok(ui.$("slip39-check-status").textContent.trim());
    } else {
      assert.equal(ui.state(), "no-repeats");
    }
    assert.deepEqual(ui.findings(), []);
    assert.ok(kept.a.length > 0);
    assert.ok(kept.b.length > 0);
    const all = [...kept.a, ...kept.b];
    // Prove that the retained copies really held non-zero bytes first.
    for (const { copy } of all) {
      assert.ok(copy.length > 0);
      assert.ok(copy.some((byte) => byte !== 0));
    }
    for (const { bytes, copy } of all) {
      assert.equal(bytes.length, copy.length);
      assert.ok(bytes.every((byte) => byte === 0));
    }
  };
  exercise(false);
  exercise(true);
});

test("each finding gives its own numbers", () => {
  const cases = [
    {
      finding: { kind: "repeat", a: { level: "member", group: 0, x: 1 }, b: { level: "group", group: null, x: 2 }, length: 12, whole: true },
      text: "2|1|3|12",
    },
    {
      finding: { kind: "repeat", a: { level: "member", group: 2, x: 254 }, b: { level: "member", group: 3, x: 0 }, length: 9, whole: false },
      text: "3|1|4|9",
    },
    {
      finding: { kind: "repeat-within", set: "b", a: { level: "group", group: null, x: 254 }, b: { level: "member", group: 1, x: 2 }, length: 16, whole: true },
      text: "|3|2||16",
    },
    {
      finding: { kind: "pattern", set: "a", value: { level: "member", group: 1, x: 3 }, pattern: "zero" },
      text: "4|2|",
    },
    {
      finding: { kind: "more-repeats", listed: 20 },
      text: "20",
    },
    {
      finding: { kind: "repeat", a: { level: "member", group: 4, x: 254 }, b: { level: "group", group: null, x: 254 }, length: 9, whole: true },
      text: "5||9",
    },
  ];
  let run = 0;
  const ui = mount({
    translate: valuesOnly,
    testRandomness: () => ({
      ok: true,
      findings: [cases[run++].finding],
      checked: { a: { values: 1, bytes: 12 }, b: { values: 1, bytes: 12 } },
    }),
  });
  ui.choose("randomness");
  ui.fill("a", vector(4).mnemonics);
  ui.fill("b", vector(23).mnemonics);
  for (const [index, expected] of cases.entries()) {
    ui.$("slip39-check-compare").click();
    assert.equal(run, index + 1);
    assert.deepEqual(ui.findings(), [expected.finding.kind]);
    const items = ui.$("slip39-check-findings").querySelectorAll("li");
    assert.equal(items.length, 1);
    assert.equal(items[0].textContent, expected.text);
  }

  const repeat = {
    kind: "repeat",
    a: { level: "member", group: 0, x: 1 },
    b: { level: "group", group: null, x: 2 },
    length: 12,
    whole: true,
  };
  const within = {
    kind: "repeat-within",
    set: "a",
    a: { level: "group", group: null, x: 254 },
    b: { level: "member", group: 1, x: 2 },
    length: 16,
    whole: true,
  };
  const pattern = {
    kind: "pattern",
    set: "a",
    value: { level: "member", group: 1, x: 3 },
    pattern: "zero",
  };
  const normalCases = [
    { kind: "same-backup" },
    { kind: "same-secret" },
    { kind: "same-identifier" },
    repeat,
    { ...repeat, whole: false },
    within,
    { ...within, set: "b" },
    pattern,
    { ...pattern, pattern: "repeated-byte" },
    { ...pattern, pattern: "repeated-block" },
    { ...pattern, pattern: "counter" },
    { ...pattern, set: "b" },
    { kind: "no-such-finding" },
  ];
  let normalRun = 0;
  const normalUi = mount({
    testRandomness: () => ({
      ok: true,
      findings: [normalCases[normalRun++]],
      checked: { a: { values: 1, bytes: 12 }, b: { values: 1, bytes: 12 } },
    }),
  });
  normalUi.choose("randomness");
  normalUi.fill("a", vector(4).mnemonics);
  normalUi.fill("b", vector(23).mnemonics);
  const texts = [];
  for (const [index, expected] of normalCases.entries()) {
    normalUi.$("slip39-check-compare").click();
    assert.equal(normalRun, index + 1);
    assert.deepEqual(normalUi.findings(), [expected.kind]);
    const items = normalUi.$("slip39-check-findings").querySelectorAll("li");
    assert.equal(items.length, 1);
    texts.push(items[0].textContent);
  }
  assert.equal(new Set(texts).size, texts.length);
});

test("a refused comparison drops the earlier findings and names the field of its own set", () => {
  const exercise = (set, expectedNumbers) => {
    const outcomes = [
      { ok: true, findings: [{ kind: "same-secret" }], checked: { a: { values: 1, bytes: 12 }, b: { values: 1, bytes: 12 } } },
      { ok: false, reason: "mismatch", set, share: 1, field: "identifier" },
    ];
    let calls = 0;
    const ui = mount({ translate: valuesOnly, testRandomness: () => outcomes[calls++] });
    ui.choose("randomness");
    ui.fill("a", vector(4).mnemonics);
    // Set "b" gets an empty first field, so its field numbers are 2 and 3.
    ui.fill("b", ["", ...vector(23).mnemonics]);
    ui.$("slip39-check-compare").click();
    assert.equal(ui.state(), "repeats");
    assert.deepEqual(ui.findings(), ["same-secret"]);
    const earlierText = ui.$("slip39-check-status").textContent;
    ui.$("slip39-check-compare").click();
    assert.equal(calls, 2);
    assert.equal(ui.state(), "failed");
    assert.deepEqual(ui.findings(), []);
    const refusal = ui.$("slip39-check-status").textContent;
    assert.notEqual(refusal, earlierText);
    assert.deepEqual(refusal.match(/\d+/g), expectedNumbers);
  };
  exercise("b", ["3", "2"]);
  exercise("a", ["2", "1"]);
});

test("clear() sets the split, the re-split and the size back to the start", () => {
  const ui = mount();
  const ids = [
    "slip39-check-make-threshold",
    "slip39-check-make-shares",
    "slip39-check-resplit-threshold",
    "slip39-check-resplit-shares",
  ];
  const initial = ids.map((id) => ui.$(id).value);
  assert.deepEqual(initial, ["2", "3", "2", "3"]);
  const sizeValue = () => ui.$("slip39-check-make-size").querySelector('[data-value][aria-pressed="true"]')?.getAttribute("data-value");
  const initialSize = sizeValue();
  assert.equal(initialSize, "16");
  for (const [id, value] of [
    ["slip39-check-make-shares", "7"],
    ["slip39-check-make-threshold", "4"],
    ["slip39-check-resplit-shares", "8"],
    ["slip39-check-resplit-threshold", "5"],
  ]) {
    const select = ui.$(id);
    select.value = value;
    select.dispatchEvent({ type: "change" });
  }
  assert.deepEqual(ids.map((id) => ui.$(id).value), ["4", "7", "5", "8"]);
  ui.$("slip39-check-make-size").querySelector('[data-value="32"]').click();
  assert.equal(sizeValue(), "32");
  ui.panel.clear();
  assert.deepEqual(ids.map((id) => ui.$(id).value), initial);
  assert.equal(sizeValue(), initialSize);
});

test("a locked Show my shares after a successful check clears each share's ok note", () => {
  withPanelLock((setActive) => {
    setActive(false);
    const v = vector(4);
    const ui = mount();
    ui.fill("backup", v.mnemonics);
    ui.typePassphrase(VECTOR_PASSPHRASE);
    ui.$("slip39-check-run").click();
    restores(ui, v.secret);
    const notes = ui.fields("backup").map((field) => ui.statusOf("backup", field.getAttribute("data-slip39-share")));
    ui.panel.conceal();
    setActive(true);
    ui.$("slip39-check-unconceal").click();
    assert.equal(ui.$("slip39-check-status").getAttribute("data-slip39-reason"), "online-lock");
    for (const note of notes) {
      assert.equal(note.getAttribute("data-slip39-share-state"), null);
      assert.equal(note.hidden, true);
    }
  });
});

test("Show my shares restores nothing while the panel lock is active and forgets the held text", () => {
  withPanelLock((setActive) => {
    const v = vector(4);
    const ui = mount();
    ui.fill("backup", v.mnemonics);
    ui.typePassphrase(VECTOR_PASSPHRASE);
    ui.panel.conceal();
    setActive(true);
    ui.$("slip39-check-unconceal").click();
    // The refusal leaves the hidden view (nothing is held any more) with empty fields.
    assert.equal(ui.$("slip39-check-concealed").hidden, true, "the refused restore stayed on the hidden view");
    assert.ok(ui.fields("backup").every((field) => field.value === ""), "a held share was restored while locked");
    assert.equal(ui.$("slip39-check-pass").value, "", "the passphrase vault was not cleared");
    assert.equal(ui.$("slip39-check-status").getAttribute("data-slip39-reason"), "online-lock");

    // Lifting the lock must not bring back the copy forgotten by the refusal.
    setActive(false);
    ui.panel.conceal();
    ui.$("slip39-check-unconceal").click();
    assert.ok(ui.fields("backup").every((field) => field.value === ""), "the held shares came back after the lock lifted");

    // With no active lock, the existing restore is unchanged.
    const offline = mount();
    offline.fill("backup", v.mnemonics);
    offline.typePassphrase(VECTOR_PASSPHRASE);
    offline.panel.conceal();
    offline.$("slip39-check-unconceal").click();
    assert.deepEqual(offline.fields("backup").map((field) => field.value), v.mnemonics);
    assert.equal(offline.$("slip39-check-pass").value, VAULT_MASK.repeat(VECTOR_PASSPHRASE.length));
  });
});

test("Make shares is refused while the panel lock is active and works when it is not", () => {
  withPanelLock((setActive) => {
    const entry = diceSet("dice 2-of-3, 128-bit");
    const ui = mount();
    makeShares(ui, entry);
    assert.equal(ui.state(), "failed");
    assert.equal(madeShares(ui).length, 0);
    assert.equal(ui.fingerprint(), "");
    assert.equal(ui.$("slip39-check-status").getAttribute("data-slip39-reason"), "online-lock");
    setActive(false);
    makeShares(ui, entry);
    assert.equal(ui.state(), "made");
    assert.equal(madeShares(ui).length, 3);
    // A refused Make keeps the shares already made: they may not be written down yet.
    setActive(true);
    ui.$("slip39-check-make-run").click();
    assert.equal(ui.$("slip39-check-status").getAttribute("data-slip39-reason"), "online-lock");
    assert.equal(madeShares(ui).length, 3, "a refused Make dropped the shares already made");
    setActive(false);
    ui.$("slip39-check-made-reveal").click();
    madeShares(ui).forEach((item, i) => assert.ok(item.textContent.includes(entry.mnemonics[0][i]), `share ${i + 1}`));
  });
});

test("the made-shares reveal is refused while the panel lock is active and works when it is not", () => {
  withPanelLock((setActive) => {
    const entry = diceSet("dice 2-of-3, 128-bit");
    setActive(false);
    const ui = mount();
    makeShares(ui, entry);
    assert.equal(ui.state(), "made");
    setActive(true);
    ui.$("slip39-check-made-reveal").click();
    assert.equal(ui.$("slip39-check-made-reveal").getAttribute("aria-pressed"), "false");
    assert.equal(madeShares(ui).length, 3);
    assert.ok(!showsShareWords(ui, entry.mnemonics[0]));
    assert.equal(ui.$("slip39-check-status").getAttribute("data-slip39-reason"), "online-lock");
    setActive(false);
    ui.$("slip39-check-made-reveal").click();
    assert.equal(ui.$("slip39-check-made-reveal").getAttribute("aria-pressed"), "true");
    madeShares(ui).forEach((item, i) => assert.ok(item.textContent.includes(entry.mnemonics[0][i]), `share ${i + 1}`));
    assert.equal(ui.$("slip39-check-status").getAttribute("data-slip39-reason"), null);
    assert.equal(ui.$("slip39-check-status").hidden, true);
    assert.equal(ui.state(), "made");
    // The restored state still makes a roll change invalidate these shares.
    const dice = ui.$("slip39-check-make-dice");
    dice.value += "1";
    dice.dispatchEvent({ type: "input" });
    assert.equal(ui.state(), "stale");
    assert.equal(madeShares(ui).length, 0);
  });
});

test("one filled field is enough for conceal() to hide the page", () => {
  const share = vector(4).mnemonics[0];
  const cases = [
    {
      text: share,
      prepare: (ui, value) => ui.fill("backup", [value, ""]),
      values: (ui) => ui.fields("backup").slice(0, 2).map((field) => field.value),
      expected: (value) => [value, ""],
    },
    {
      text: share,
      prepare: (ui, value) => {
        ui.choose("randomness");
        ui.fill("b", ["", value]);
      },
      values: (ui) => ui.fields("b").slice(0, 2).map((field) => field.value),
      expected: (value) => ["", value],
    },
    {
      text: "123456",
      prepare: (ui, value) => {
        const dice = ui.$("slip39-check-resplit-dice");
        dice.value = value;
        dice.dispatchEvent({ type: "input" });
      },
      values: (ui) => [ui.$("slip39-check-resplit-dice").value],
      expected: (value) => [value],
    },
    {
      text: "123456",
      prepare: (ui, value) => {
        ui.choose("make");
        const dice = ui.$("slip39-check-make-dice");
        dice.value = value;
        dice.dispatchEvent({ type: "input" });
      },
      values: (ui) => [ui.$("slip39-check-make-dice").value],
      expected: (value) => [value],
    },
  ];
  for (const testCase of cases) {
    const ui = mount();
    const concealed = ui.$("slip39-check-concealed");
    const expected = testCase.expected(testCase.text);
    testCase.prepare(ui, testCase.text);
    assert.deepEqual(testCase.values(ui), expected);
    ui.panel.conceal();
    assert.equal(concealed.hidden, false);
    assert.deepEqual(testCase.values(ui), expected.map(() => ""));
    ui.$("slip39-check-unconceal").click();
    assert.equal(concealed.hidden, true);
    assert.deepEqual(testCase.values(ui), expected);
  }
});

test("Make wipes the passphrase bytes and the master secret, also when the derivation throws", () => {
  const entry = diceSet("dice 3-of-5, 256-bit, passphrase");
  let keptPassphrase = null;
  let copiedPassphrase = null;
  let keptSecret = null;
  let copiedSecret = null;
  const originalBytes = PassphraseVault.prototype.bytes;
  const run = (derive) => {
    keptPassphrase = null;
    copiedPassphrase = null;
    keptSecret = null;
    copiedSecret = null;
    const ui = mount({
      derive: (secret) => {
        keptSecret = secret;
        copiedSecret = Uint8Array.from(secret);
        return derive(secret);
      },
    });
    makeShares(ui, entry);
    assert.ok(keptPassphrase);
    assert.ok(copiedPassphrase);
    assert.ok(keptSecret);
    assert.ok(copiedSecret);
    assert.deepEqual(copiedPassphrase, Uint8Array.from(Buffer.from(entry.passphrase, "utf8")));
    assert.deepEqual(copiedSecret, Uint8Array.from(Buffer.from(entry.masterSecret, "hex")));
    assert.ok(copiedPassphrase.some((byte) => byte !== 0));
    assert.ok(copiedSecret.some((byte) => byte !== 0));
    assert.ok(keptPassphrase.every((byte) => byte === 0));
    assert.ok(keptSecret.every((byte) => byte === 0));
    return ui;
  };
  try {
    PassphraseVault.prototype.bytes = function (...args) {
      const bytes = originalBytes.apply(this, args);
      keptPassphrase = bytes;
      copiedPassphrase = Uint8Array.from(bytes);
      return bytes;
    };
    const fingerprint = reference(entry.masterSecret).fingerprint;
    const addresses = Object.fromEntries(
      ["mainnet", "testnet", "signet", "regtest"].map((network) => [
        network,
        reference(entry.masterSecret, network).addresses,
      ]),
    );
    let ui = run(() => ({ fingerprint, addresses }));
    assert.equal(ui.state(), "made");
    assert.equal(madeShares(ui).length, entry.groups[0][1]);
    ui = run(() => {
      throw new Error("derivation failed");
    });
    assert.equal(ui.state(), "failed");
    assert.equal(madeShares(ui).length, 0);
    assert.equal(ui.fingerprint(), "");
    assert.ok(ui.$("slip39-check-status").textContent.trim());
  } finally {
    PassphraseVault.prototype.bytes = originalBytes;
  }
});

test("a locked Show my shares forgets Make's passphrase and the rolls", () => {
  withPanelLock((setActive) => {
    setActive(false);
    const ui = mount();
    ui.choose("make");
    const concealed = ui.$("slip39-check-concealed");
    const unconceal = ui.$("slip39-check-unconceal");
    const makeDice = ui.$("slip39-check-make-dice");
    const resplitDice = ui.$("slip39-check-resplit-dice");
    const pass = ui.$("slip39-check-make-pass");
    const makeRolls = "123456";
    const resplitRolls = "654321";
    for (const [field, value] of [[makeDice, makeRolls], [resplitDice, resplitRolls], [pass, "secret"]]) {
      field.value = value;
      field.dispatchEvent({ type: "input" });
    }
    assert.notEqual(pass.value, "");

    ui.panel.conceal();
    assert.equal(concealed.hidden, false);
    unconceal.click();
    assert.equal(concealed.hidden, true);
    assert.equal(makeDice.value, makeRolls);
    assert.equal(resplitDice.value, resplitRolls);
    assert.notEqual(pass.value, "");

    ui.panel.conceal();
    assert.equal(concealed.hidden, false);
    setActive(true);
    unconceal.click();
    assert.equal(concealed.hidden, true);
    assert.equal(makeDice.value, "");
    assert.equal(resplitDice.value, "");
    assert.equal(pass.value, "");
    assert.equal(ui.$("slip39-check-status").getAttribute("data-slip39-reason"), "online-lock");

    setActive(false);
    makeDice.value = "4";
    makeDice.dispatchEvent({ type: "input" });
    ui.panel.conceal();
    assert.equal(concealed.hidden, false);
    unconceal.click();
    assert.equal(concealed.hidden, true);
    assert.equal(makeDice.value, "4");
    assert.equal(resplitDice.value, "");
    assert.equal(pass.value, "");
  });
});

test("the lock hides shares that are on show when the reveal button is pressed", () => {
  withPanelLock((setActive) => {
    setActive(false);
    const entry = diceSet("dice 2-of-3, 128-bit");
    const ui = mount();
    makeShares(ui, entry);
    ui.$("slip39-check-made-reveal").click();
    assert.equal(ui.$("slip39-check-made-reveal").getAttribute("aria-pressed"), "true");
    assert.ok(showsShareWords(ui, entry.mnemonics[0]));

    setActive(true);
    ui.$("slip39-check-made-reveal").click();
    assert.equal(ui.$("slip39-check-made-reveal").getAttribute("aria-pressed"), "false");
    assert.equal(madeShares(ui).length, 3);
    assert.ok(!showsShareWords(ui, entry.mnemonics[0]));
    assert.equal(ui.$("slip39-check-status").getAttribute("data-slip39-reason"), "online-lock");
  });
});

test("re-split is refused while the panel lock is active and works when it is not", () => {
  withPanelLock((setActive) => {
    const entry = resplitSet("re-split 5-of-8");
    setActive(false);
    const ui = mount();
    combineOld(ui, entry);
    const fingerprint = ui.fingerprint();
    setActive(true);
    resplit(ui, entry);
    assert.equal(ui.state(), "restored");
    assert.equal(madeShares(ui).length, 0);
    assert.equal(ui.fingerprint(), fingerprint);
    assert.equal(ui.$("slip39-check-resplit-status").getAttribute("data-slip39-reason"), "online-lock");
    setActive(false);
    resplit(ui, entry);
    assert.equal(ui.state(), "made");
    assert.ok(madeShares(ui).length > 0);
  });
});

test("on a test network Make shares, the made reveal and re-split run online", () => {
  withPanelLock((_setActive, anchors) => {
    const entry = diceSet("dice 2-of-3, 128-bit");
    const ui = mount({ network: () => "testnet" });
    makeShares(ui, entry);
    assert.equal(ui.state(), "made");
    assert.equal(madeShares(ui).length, 3);
    ui.$("slip39-check-made-reveal").click();
    assert.equal(ui.$("slip39-check-made-reveal").getAttribute("aria-pressed"), "true");
    assert.ok(showsShareWords(ui, entry.mnemonics[0]));
    const replacement = resplitSet("re-split 5-of-8");
    const other = mount({ network: () => "testnet" });
    combineOld(other, replacement);
    resplit(other, replacement);
    assert.equal(other.state(), "made");
    assert.ok(madeShares(other).length > 0);
    assert.deepEqual(anchors.slice(0, 2), ["slip39-check-make-dice", "slip39-check-make-dice"]);
    assert.equal(anchors.at(-1), "slip39-check-resplit-dice");
  }, "testnet");
});

test("on a test network Show my shares restores typed shares and the passphrase online", () => {
  withPanelLock((_setActive, anchors) => {
    const v = vector(4);
    const ui = mount({ network: () => "testnet" });
    ui.fill("backup", v.mnemonics);
    ui.typePassphrase(VECTOR_PASSPHRASE);
    ui.panel.conceal();
    ui.$("slip39-check-unconceal").click();
    assert.equal(ui.$("slip39-check-concealed").hidden, true);
    assert.deepEqual(ui.fields("backup").map((field) => field.value), v.mnemonics);
    assert.equal(ui.$("slip39-check-pass").value, VAULT_MASK.repeat(VECTOR_PASSPHRASE.length));
    assert.equal(ui.$("slip39-check-status").getAttribute("data-slip39-reason"), null);
    assert.deepEqual(anchors, ["slip39-check-backup-share-1"]);
  }, "testnet");
});

test("on a test network Show my shares restores Make's rolls online", () => {
  withPanelLock((setActive, anchors) => {
    const entry = diceSet("dice 2-of-3, 128-bit");
    setActive(false);
    const ui = mount({ network: () => "testnet" });
    makeShares(ui, entry);
    assert.equal(ui.state(), "made");
    anchors.length = 0;
    setActive(true);
    ui.panel.conceal();
    ui.$("slip39-check-unconceal").click();
    assert.equal(ui.$("slip39-check-concealed").hidden, true);
    assert.equal(ui.$("slip39-check-make-dice").value, entry.rolls);
    assert.equal(ui.state(), "made");
    assert.deepEqual(anchors, ["slip39-check-make-dice"]);
  }, "testnet");
});

// ── Follow-ups after #1555 ────────────────────────────────────────────────

test("Make shares does nothing unless Make shares from dice is the mode on screen", () => {
  const entry = diceSet("dice 2-of-3, 128-bit");
  const ui = mount();
  // Rolls and settings typed in Make, then another mode chosen: the hidden
  // button makes nothing there, even clicked by a script.
  makeShares(ui, entry);
  assert.equal(ui.state(), "made");
  ui.$("slip39-check-clear").click();
  for (const mode of ["backup", "randomness"]) {
    ui.choose("make");
    const dice = ui.$("slip39-check-make-dice");
    dice.value = entry.rolls;
    dice.dispatchEvent({ type: "input" });
    ui.choose(mode);
    ui.$("slip39-check-make-run").click();
    assert.equal(ui.state(), "empty", mode);
    assert.equal(madeShares(ui).length, 0, mode);
    assert.equal(ui.$("slip39-check-make-panel").hidden, true, mode);
  }
  ui.choose("make");
  ui.$("slip39-check-make-run").click();
  assert.equal(ui.state(), "made");
});

test("hideShown() puts shown shares back to bullets and leaves what was typed on the page", () => {
  const entry = diceSet("dice 2-of-3, 128-bit");
  const ui = mount();
  makeShares(ui, entry);
  const reveal = ui.$("slip39-check-made-reveal");
  reveal.click();
  assert.equal(reveal.getAttribute("aria-pressed"), "true");
  assert.ok(showsShareWords(ui, entry.mnemonics[0]));
  ui.panel.hideShown();
  assert.equal(reveal.getAttribute("aria-pressed"), "false");
  assert.ok(!showsShareWords(ui, entry.mnemonics[0]));
  // Not a conceal: the rolls stay in their box and the panel stays open.
  assert.equal(ui.$("slip39-check-make-dice").value, entry.rolls);
  assert.equal(ui.$("slip39-check-concealed").hidden, true);
  assert.equal(ui.state(), "made");
  // Show shares works again, on the same set.
  reveal.click();
  assert.equal(reveal.getAttribute("aria-pressed"), "true");
  assert.ok(showsShareWords(ui, entry.mnemonics[0]));
  // Typed shares stay too.
  ui.choose("backup");
  ui.fill("backup", entry.mnemonics[0].slice(0, 1));
  ui.panel.hideShown();
  assert.equal(ui.fields("backup")[0].value, entry.mnemonics[0][0]);
});

test("leaving the Verify workspace hides the shares and words its checks show", () => {
  const app = readFileSync(join(root, "src/js/app.js"), "utf8");
  const start = app.indexOf("function hodlShowWorkspace(");
  const show = app.slice(start, app.indexOf("\nfunction ", start + 1));
  assert.match(show, /if \(hodlWorkspace === "verify"\) \{\s*try \{ hodlSlip39Check\?\.hideShown\(\); \} catch \{\}\s*try \{ hodlSeedQrCheck\?\.hideShown\(\); \} catch \{\}\s*\}/);
  // Before the workspace changes, as the other stations hide theirs.
  assert.ok(show.indexOf("hodlSlip39Check?.hideShown()") < show.indexOf("hodlWorkspace = id;"));
});
