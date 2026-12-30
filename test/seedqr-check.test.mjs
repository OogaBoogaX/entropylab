// The Verify tab's "Check a SeedQR copy" panel (src/js/seedqr-check.js).
//
// Security contract: a seed (words, fingerprint, addresses) is shown only
// for a copy that decodes, words only after Show words and never after
// conceal(), conceal() also takes the entered squares, the pasted digits,
// the picture, the list of wrong squares and the mask note off the page, the
// passphrase is only ever shown as bullets (PassphraseVault), and clear()
// leaves no entered square, pasted text, passphrase, word or derived value
// behind. A changed copy shows nothing of the previous check but its marks. The panel writes no
// storage, console or network. Exact, wrong-squares and failed results are
// distinct states. Addresses follow the page's network.
//
// Expected fingerprints and addresses come from @scure/bip39, @scure/bip32
// and @scure/btc-signer (the repo's pinned reference libraries), not from
// the panel's own derivation path.
// Run with: npm test
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { mnemonicToSeedSync } from "@scure/bip39";
import { HDKey as ScureHDKey } from "@scure/bip32";
import { TEST_NETWORK, p2wpkh } from "@scure/btc-signer";
import { renderSVG } from "uqr";
import { MiniDocument } from "./mini-dom.mjs";
import { VAULT_MASK } from "../src/js/passphrase-vault.js";
import { mountSeedQrCheck, seedQrCopyGridMarkup, seedQrCopyGridSvg } from "../src/js/seedqr-check.js";
import { seedQrLayout } from "../src/js/seedqr-grid.js";
import { bip39English } from "../src/js/bip39.js";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const spec = JSON.parse(readFileSync(join(root, "test/fixtures/seedqr/spec-vectors.json"), "utf8"));
const vector = (name) => spec.vectors.find((entry) => entry.name === name);

// Signet shares testnet's encodings; regtest differs only in its bech32 HRP.
const REGTEST = { ...TEST_NETWORK, bech32: "bcrt" };
const reference = (mnemonic, passphrase = "", network = "mainnet") => {
  const master = ScureHDKey.fromMasterSeed(mnemonicToSeedSync(mnemonic, passphrase));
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
  const panel = mountSeedQrCheck(host, { doc, win: {}, ...options });
  const $ = (id) => doc.getElementById(id);
  const cells = () => doc.querySelectorAll("[data-seedqr-cell]");
  const choose = (groupId, value) => $(groupId).querySelector(`[data-value="${value}"]`).click();
  // Taps every square whose wanted state differs from what is shown.
  const enter = (rows) => {
    for (const cell of cells()) {
      const index = Number(cell.getAttribute("data-seedqr-cell"));
      const size = rows.length, want = rows[Math.floor(index / size)][index % size] === "1";
      if ((cell.getAttribute("aria-pressed") === "true") !== want) cell.click();
    }
  };
  const tap = (row, col) => doc.querySelector(`[data-seedqr-cell="${row * Number($("seedqr-check-grid").getAttribute("data-size")) + col}"]`).click();
  const pressed = () => cells().filter((cell) => cell.getAttribute("aria-pressed") === "true").map((cell) => cell.getAttribute("data-seedqr-cell"));
  const addresses = () => $("seedqr-check-addresses").querySelectorAll("li").map((item) => item.textContent);
  // Typing into the passphrase field, as a script-set value plus its input event.
  const typePassphrase = (text) => {
    const field = $("seedqr-check-pass");
    field.value = text;
    field.dispatchEvent({ type: "input" });
  };
  const listed = () => $("seedqr-check-differences").querySelectorAll("li").map((item) => `${item.getAttribute("data-seedqr-row")},${item.getAttribute("data-seedqr-col")}`);
  return { doc, host, panel, $, cells, choose, enter, tap, pressed, addresses, typePassphrase, listed, state: () => $("seedqr-check-result").getAttribute("data-state") };
}

const flipRows = (rows, cells) => {
  const grid = rows.map((row) => row.split(""));
  for (const [row, col] of cells) grid[row][col] = grid[row][col] === "1" ? "0" : "1";
  return grid.map((row) => row.join(""));
};

test("the grid starts as an empty 25 by 25 SeedQR and follows the chosen type and length", () => {
  const ui = mount();
  assert.equal(ui.cells().length, 625);
  assert.ok(ui.cells().every((cell) => cell.getAttribute("aria-pressed") === "false"));
  ui.choose("seedqr-check-words", "24");
  assert.equal(ui.cells().length, 841);
  ui.choose("seedqr-check-kind", "compact");
  assert.equal(ui.cells().length, 625);
  ui.choose("seedqr-check-words", "12");
  assert.equal(ui.cells().length, 441);
  // A quarter at a time: the top-left quarter of 21 is 11 by 11.
  ui.choose("seedqr-check-view", "0");
  assert.equal(ui.cells().length, 121);
  ui.choose("seedqr-check-view", "3");
  assert.equal(ui.cells().length, 100);
  assert.equal(ui.cells()[0].getAttribute("data-seedqr-cell"), String(11 * 21 + 11));
});

test("the paper template has two numbered axes and never serializes the copy or passphrase", () => {
  const files = [];
  const ui = mount({ download: (bytes, name) => files.push({ svg: new TextDecoder().decode(bytes), name }) });
  const save = () => {
    ui.$("seedqr-template").click();
    return files.pop();
  };
  assert.equal(ui.$("seedqr-lesson").getAttribute("data-guide-open"), "seedqr");
  const previous = new Map();
  for (const [format, words, size] of [["standard", 12, 25], ["standard", 24, 29], ["compact", 24, 25], ["compact", 12, 21]]) {
    ui.choose("seedqr-check-kind", format);
    ui.choose("seedqr-check-words", String(words));
    const blank = save();
    assert.equal(blank.name, `seedqr-blank-${size}x${size}.svg`);
    const page = new MiniDocument();
    page.body.innerHTML = blank.svg;
    const numbers = page.querySelectorAll("text").map((n) => Number(n.textContent)).sort((a, b) => a - b);
    assert.deepEqual(numbers, Array.from({ length: size * 2 }, (_, i) => Math.floor(i / 2) + 1));
    assert.equal(page.querySelector("script, image, foreignObject, use"), null);
    if (previous.has(size)) assert.deepEqual(blank, previous.get(size));
    previous.set(size, blank);
    ui.tap(1, 1);
    ui.$("seedqr-check-fixed").click();
    ui.typePassphrase("never export this text");
    assert.deepEqual(save(), blank);
  }
});

test("phones start on a quarter of the grid", () => {
  const ui = mount({ win: { matchMedia: () => ({ matches: true }) } });
  assert.equal(ui.cells().length, 13 * 13);
});

test("an exact copy: exact state, the spec words behind Show words, fingerprint and addresses match the reference", () => {
  const v = vector("vector 4 standard");
  const ui = mount();
  ui.enter(v.rows);
  ui.$("seedqr-check-run").click();
  assert.equal(ui.state(), "exact");
  assert.equal(ui.$("seedqr-check-seed").hidden, false);
  assert.equal(ui.$("seedqr-check-differences").hidden, true);
  const expected = reference(v.words);
  assert.equal(ui.$("seedqr-check-fingerprint").textContent, expected.fingerprint);
  assert.deepEqual(ui.$("seedqr-check-addresses").querySelectorAll("li").map((item) => item.textContent), expected.addresses);
  // Hidden until revealed; hidden again by conceal().
  const words = v.words.split(" ");
  assert.ok(!words.some((word) => ui.host.textContent.includes(` ${word} `)));
  assert.ok(!ui.host.innerHTML.includes(v.words));
  ui.$("seedqr-check-reveal").click();
  assert.ok(ui.$("seedqr-check-words-value").textContent.includes(v.words));
  ui.panel.conceal();
  assert.ok(!ui.host.innerHTML.includes(v.words));
  assert.equal(ui.$("seedqr-check-reveal").getAttribute("aria-pressed"), "false");
});

test("the passphrase changes the fingerprint and addresses, as the reference does", () => {
  const v = vector("vector 1 standard");
  const ui = mount();
  ui.choose("seedqr-check-words", "24");
  ui.enter(v.rows);
  ui.$("seedqr-check-run").click();
  ui.typePassphrase("TREZOR");
  const expected = reference(v.words, "TREZOR");
  assert.equal(ui.$("seedqr-check-fingerprint").textContent, expected.fingerprint);
  assert.deepEqual(ui.$("seedqr-check-addresses").querySelectorAll("li").map((item) => item.textContent), expected.addresses);
});

test("wrong squares: a distinct state, and every wrong square listed by row and column from 1", () => {
  const v = vector("vector 5 standard");
  const { order } = seedQrLayout(25);
  // Two data squares in different codewords, and one timing square.
  const picks = [order[3], order[8 * 20 + 1], 6 * 25 + 11].map((cell) => [Math.floor(cell / 25), cell % 25]);
  const ui = mount();
  ui.enter(flipRows(v.rows, picks));
  ui.$("seedqr-check-run").click();
  assert.equal(ui.state(), "wrong-squares");
  assert.notEqual(ui.state(), "exact");
  const listed = ui.$("seedqr-check-differences").querySelectorAll("li").map((item) => `${item.getAttribute("data-seedqr-row")},${item.getAttribute("data-seedqr-col")}`).sort();
  assert.deepEqual(listed, picks.map(([row, col]) => `${row + 1},${col + 1}`).sort());
  // It still decodes, so the seed is shown for the final comparison.
  assert.equal(ui.$("seedqr-check-fingerprint").textContent, reference(v.words).fingerprint);
  // The wrong squares are marked on the entry grid; fixing them all and
  // checking again gives an exact match.
  assert.deepEqual(ui.doc.querySelectorAll("[data-seedqr-wrong]").map((cell) => Number(cell.getAttribute("data-seedqr-cell"))).sort((a, b) => a - b), picks.map(([row, col]) => row * 25 + col).sort((a, b) => a - b));
  for (const [row, col] of picks) ui.tap(row, col);
  assert.equal(ui.doc.querySelectorAll("[data-seedqr-wrong]").length, 0);
  assert.equal(ui.state(), "stale");
  assert.equal(ui.$("seedqr-check-seed").hidden, true);
  ui.$("seedqr-check-run").click();
  assert.equal(ui.state(), "exact");
});

test("past the correction limit: failed, and no seed, word or fingerprint anywhere", () => {
  const v = vector("vector 6 standard");
  const { order } = seedQrLayout(25);
  const picks = [0, 3, 7, 12, 20].map((codeword) => order[codeword * 8 + 2]).map((cell) => [Math.floor(cell / 25), cell % 25]);
  const ui = mount();
  ui.enter(flipRows(v.rows, picks));
  ui.$("seedqr-check-run").click();
  assert.equal(ui.state(), "failed");
  assert.equal(ui.$("seedqr-check-seed").hidden, true);
  assert.equal(ui.$("seedqr-check-fingerprint").textContent, "");
  assert.equal(ui.$("seedqr-check-addresses").querySelectorAll("li").length, 0);
  ui.$("seedqr-check-reveal").click();
  assert.ok(!v.words.split(" ").slice(0, 3).some((word) => ui.host.innerHTML.includes(word)));
});

test("conceal() takes the entered squares and the picture off the page until Show my copy", () => {
  const v = vector("vector 4 standard");
  const ui = mount();
  // Nothing entered: nothing to hide, and the grid stays.
  ui.panel.conceal();
  assert.equal(ui.cells().length, 625);
  assert.equal(ui.$("seedqr-check-concealed").hidden, true);
  ui.enter(v.rows);
  ui.$("seedqr-check-run").click();
  const before = ui.pressed(), picture = ui.$("seedqr-check-picture").innerHTML;
  assert.ok(before.length > 0 && picture.length > 0);
  ui.panel.conceal();
  assert.equal(ui.cells().length, 0);
  assert.equal(ui.$("seedqr-check-picture").innerHTML, "");
  assert.equal(ui.$("seedqr-check-picture").hidden, true);
  assert.equal(ui.$("seedqr-check-concealed").hidden, false);
  assert.ok(!ui.host.innerHTML.includes(v.words));
  // The result and the public values stay; the copy comes back unchanged.
  assert.equal(ui.state(), "exact");
  assert.equal(ui.$("seedqr-check-fingerprint").textContent, reference(v.words).fingerprint);
  ui.$("seedqr-check-unconceal").click();
  assert.deepEqual(ui.pressed(), before);
  assert.equal(ui.$("seedqr-check-picture").innerHTML, picture);
  assert.equal(ui.$("seedqr-check-concealed").hidden, true);
  // Hidden while unchecked too: a copy half entered is the seed in part.
  ui.panel.clear();
  ui.tap(0, 0);
  ui.panel.conceal();
  assert.equal(ui.cells().length, 0);
  ui.$("seedqr-check-unconceal").click();
  assert.deepEqual(ui.pressed(), ["0"]);
});

// A copy of vector 5 with two wrong data squares, in different codewords.
const twoWrong = () => {
  const v = vector("vector 5 standard");
  const { order } = seedQrLayout(25);
  const picks = [order[3], order[8 * 20 + 1]].map((cell) => [Math.floor(cell / 25), cell % 25]);
  return { v, picks, rows: flipRows(v.rows, picks) };
};

test("conceal() also takes the list of wrong squares and the mask note off the page", () => {
  const { picks, rows } = twoWrong();
  const ui = mount();
  ui.enter(rows);
  ui.$("seedqr-check-run").click();
  assert.equal(ui.state(), "wrong-squares");
  const before = ui.listed(), note = ui.$("seedqr-check-picture-note").textContent;
  assert.equal(before.length, picks.length);
  assert.notEqual(note, "");
  ui.panel.conceal();
  assert.equal(ui.listed().length, 0);
  assert.equal(ui.$("seedqr-check-differences").hidden, true);
  assert.equal(ui.$("seedqr-check-picture-note").textContent, "");
  assert.equal(ui.$("seedqr-check-picture-note").hidden, true);
  ui.$("seedqr-check-unconceal").click();
  assert.deepEqual(ui.listed(), before);
  assert.equal(ui.$("seedqr-check-picture-note").textContent, note);
});

test("a changed copy shows nothing of the previous check but the marks on squares not yet changed", () => {
  const { picks, rows } = twoWrong();
  const ui = mount();
  ui.enter(rows);
  ui.$("seedqr-check-run").click();
  ui.tap(...picks[0]);
  assert.equal(ui.state(), "stale");
  assert.equal(ui.$("seedqr-check-picture").innerHTML, "");
  assert.equal(ui.$("seedqr-check-picture").hidden, true);
  assert.equal(ui.listed().length, 0);
  assert.equal(ui.$("seedqr-check-picture-note").textContent, "");
  // The square still to fix keeps its mark, so the copy can be finished.
  assert.deepEqual(ui.doc.querySelectorAll("[data-seedqr-wrong]").map((cell) => Number(cell.getAttribute("data-seedqr-cell"))), [picks[1][0] * 25 + picks[1][1]]);
});

test("the passphrase shows only as bullets, survives checks and edits, and only Clear drops it", () => {
  const { v, picks, rows } = twoWrong();
  const ui = mount();
  ui.enter(rows);
  ui.$("seedqr-check-run").click();
  ui.typePassphrase("TREZOR");
  const field = ui.$("seedqr-check-pass");
  assert.equal(field.value, VAULT_MASK.repeat(6));
  assert.ok(!ui.host.innerHTML.includes("TREZOR"));
  const withPassphrase = reference(v.words, "TREZOR");
  assert.equal(ui.$("seedqr-check-fingerprint").textContent, withPassphrase.fingerprint);
  // Fixing the copy and checking again keeps it.
  for (const pick of picks) ui.tap(...pick);
  assert.equal(field.value, VAULT_MASK.repeat(6));
  ui.$("seedqr-check-run").click();
  assert.equal(ui.state(), "exact");
  assert.equal(ui.$("seedqr-check-fingerprint").textContent, withPassphrase.fingerprint);
  assert.deepEqual(ui.addresses(), withPassphrase.addresses);
  ui.panel.clear();
  assert.equal(field.value, "");
  ui.enter(v.rows);
  ui.$("seedqr-check-run").click();
  assert.equal(ui.$("seedqr-check-fingerprint").textContent, reference(v.words).fingerprint);
});

test("conceal() blanks pasted digits, checked or not, and Clear drops what it held", () => {
  const v = vector("vector 2 standard");
  const ui = mount();
  ui.choose("seedqr-check-mode", "text");
  ui.$("seedqr-check-text").value = v.digits;
  ui.panel.conceal();
  assert.equal(ui.$("seedqr-check-text").value, "");
  assert.equal(ui.$("seedqr-check-concealed").hidden, false);
  ui.$("seedqr-check-unconceal").click();
  assert.equal(ui.$("seedqr-check-text").value, v.digits);
  ui.$("seedqr-check-text-run").click();
  assert.equal(ui.state(), "parsed");
  ui.panel.conceal();
  assert.equal(ui.$("seedqr-check-text").value, "");
  assert.equal(ui.$("seedqr-check-picture").innerHTML, "");
  assert.ok(!ui.host.innerHTML.includes(v.digits));
  ui.$("seedqr-check-unconceal").click();
  assert.equal(ui.$("seedqr-check-text").value, v.digits);
  assert.notEqual(ui.$("seedqr-check-picture").innerHTML, "");
  // Clear while hidden forgets the held copy as well.
  ui.panel.conceal();
  ui.$("seedqr-check-clear").click();
  assert.equal(ui.$("seedqr-check-concealed").hidden, true);
  assert.equal(ui.$("seedqr-check-text").value, "");
  assert.equal(ui.state(), "empty");
});

test("the addresses follow the page's network and change with it", () => {
  const v = vector("vector 4 standard");
  let network = "testnet";
  const ui = mount({ network: () => network });
  ui.enter(v.rows);
  ui.$("seedqr-check-run").click();
  assert.deepEqual(ui.addresses(), reference(v.words, "", "testnet").addresses);
  for (network of ["regtest", "signet", "mainnet"]) {
    ui.doc.dispatchEvent({ type: "hodl:network-default" });
    assert.deepEqual(ui.addresses(), reference(v.words, "", network).addresses, network);
  }
  // The fingerprint is the seed's, on every network.
  assert.equal(ui.$("seedqr-check-fingerprint").textContent, reference(v.words).fingerprint);
  ui.panel.destroy();
  assert.equal(ui.doc.listenerCount("hodl:network-default"), 0);
});

test("a language switch relabels the panel and keeps the copy and its result", () => {
  const v = vector("vector 5 standard");
  const { order } = seedQrLayout(25);
  const picks = [order[3], order[8 * 20 + 1]].map((cell) => [Math.floor(cell / 25), cell % 25]);
  let language = "en";
  const ui = mount({ translate: (text) => (language === "en" ? text : `[${language}] ${text}`) });
  ui.enter(flipRows(v.rows, picks));
  ui.$("seedqr-check-run").click();
  const before = ui.pressed(), fingerprint = ui.$("seedqr-check-fingerprint").textContent;
  language = "xx";
  ui.panel.retranslate();
  const translated = (text) => text.startsWith("[xx] ");
  for (const id of ["seedqr-check-run", "seedqr-check-fixed", "seedqr-check-clear", "seedqr-check-reveal", "seedqr-check-status", "seedqr-check-size"]) {
    assert.ok(translated(ui.$(id).textContent), id);
  }
  assert.ok(translated(ui.$("seedqr-check-mode").getAttribute("aria-label")));
  assert.ok(translated(ui.cells()[0].getAttribute("aria-label")));
  assert.ok(ui.$("seedqr-check-differences").querySelectorAll("li").every((item) => translated(item.textContent)));
  assert.equal(ui.state(), "wrong-squares");
  assert.deepEqual(ui.pressed(), before);
  assert.equal(ui.$("seedqr-check-fingerprint").textContent, fingerprint);
  // A hidden copy stays hidden.
  ui.panel.conceal();
  ui.panel.retranslate();
  assert.equal(ui.cells().length, 0);
  assert.ok(translated(ui.$("seedqr-check-unconceal").textContent));
});

test("Fill in the fixed patterns sets exactly the finder, timing, alignment and dark squares", () => {
  const ui = mount();
  ui.$("seedqr-check-fixed").click();
  const { regions, fixed } = seedQrLayout(25);
  for (const cell of ui.cells()) {
    const index = Number(cell.getAttribute("data-seedqr-cell"));
    const want = regions[index] >= 1 && regions[index] <= 4 && fixed[index] === 1;
    assert.equal(cell.getAttribute("aria-pressed") === "true", want, `square ${index}`);
  }
});

test("pasted digits: valid digits show the seed and a reference grid; others fail with no seed", () => {
  const v = vector("vector 2 standard");
  const ui = mount();
  ui.choose("seedqr-check-mode", "text");
  assert.equal(ui.$("seedqr-check-grid-panel").hidden, true);
  ui.$("seedqr-check-text").value = v.digits;
  ui.$("seedqr-check-text-run").click();
  assert.equal(ui.state(), "parsed");
  assert.equal(ui.$("seedqr-check-fingerprint").textContent, reference(v.words).fingerprint);
  assert.equal(ui.$("seedqr-check-picture").hidden, false);
  ui.$("seedqr-check-text").value = v.digits.slice(0, 95);
  ui.$("seedqr-check-text").oninput();
  ui.$("seedqr-check-text-run").click();
  assert.equal(ui.state(), "failed");
  assert.equal(ui.$("seedqr-check-seed").hidden, true);
  assert.equal(ui.$("seedqr-check-fingerprint").textContent, "");
});

test("clear() leaves nothing entered, pasted, typed, decoded or derived", () => {
  const v = vector("vector 4 standard");
  const ui = mount();
  ui.enter(v.rows);
  ui.$("seedqr-check-run").click();
  ui.$("seedqr-check-reveal").click();
  ui.$("seedqr-check-pass").value = "secret";
  ui.$("seedqr-check-text").value = v.digits;
  ui.panel.clear();
  assert.equal(ui.state(), "empty");
  assert.ok(ui.cells().every((cell) => cell.getAttribute("aria-pressed") === "false"));
  assert.equal(ui.$("seedqr-check-text").value, "");
  assert.equal(ui.$("seedqr-check-pass").value, "");
  assert.equal(ui.$("seedqr-check-fingerprint").textContent, "");
  assert.equal(ui.$("seedqr-check-picture").innerHTML, "");
  assert.ok(!ui.host.innerHTML.includes(v.words.split(" ")[0]));
  // The panel's own Clear button runs the same clear.
  ui.enter(v.rows);
  ui.$("seedqr-check-clear").click();
  assert.ok(ui.cells().every((cell) => cell.getAttribute("aria-pressed") === "false"));
  ui.panel.destroy();
  assert.equal(ui.host.childNodes.length, 0);
});

// The Key Station draws each SeedQR with uqr's renderSVG; its copy grid must
// be that same code square for square, for every size. The render options
// are read from app.js, so a change to either side fails here.
test("the Key Station copy grid is the SeedQR drawn beside it, square for square, at every size", () => {
  const app = readFileSync(join(root, "src/js/app.js"), "utf8");
  const exportStart = app.indexOf("function hodlSeedQrExport(");
  const exportSource = app.slice(exportStart, app.indexOf("\nfunction ", exportStart + 1));
  const options = {};
  for (const [, payload, literal] of exportSource.matchAll(/hodlUqrRenderSvg\((digits|bytes), (\{[^}]*\})\)/g)) options[payload] = new Function(`return (${literal});`)();
  assert.deepEqual(Object.keys(options).sort(), ["bytes", "digits"]);
  const darkOf = (svg, pixel, offset) => {
    const cells = new Set();
    for (const [, x, y] of svg.matchAll(pixel)) cells.add(`${Number(y) - offset},${Number(x) - offset}`);
    return cells;
  };
  const sizes = new Set();
  for (const v of spec.vectors.filter((entry) => entry.compactHex)) {
    const indices = Uint16Array.from(v.words.split(" "), (word) => bip39English.indexOf(word));
    const compact = v.kind === "compact";
    const opts = compact ? options.bytes : options.digits;
    // As hodlCompactSeedQrBytes hands it over: a plain array of byte values.
    const drawn = renderSVG(compact ? Array.from(Buffer.from(v.compactHex, "hex")) : v.digits, opts);
    const step = opts.pixelSize, border = opts.border;
    const fromCode = new Set([...drawn.matchAll(/M(\d+),(\d+)h/g)].map(([, x, y]) => `${Number(y) / step - border},${Number(x) / step - border}`));
    const markup = seedQrCopyGridMarkup(compact ? "compact-seedqr" : "standard-seedqr", indices);
    const fromGrid = darkOf(markup, /M(\d+) (\d+)h1v1h-1z/g, 2);
    assert.deepEqual([...fromGrid].sort(), [...fromCode].sort(), v.name);
    sizes.add(v.size);
  }
  assert.deepEqual([...sizes].sort((a, b) => a - b), [21, 25, 29]);
});

test("the copy grid shows the mask its code uses and numbers every row and column", () => {
  const v = vector("vector 4 standard");
  const indices = Uint16Array.from(v.words.split(" "), (word) => bip39English.indexOf(word));
  const doc = new MiniDocument();
  const host = doc.createElement("div");
  host.innerHTML = seedQrCopyGridMarkup("standard-seedqr", indices);
  const details = host.querySelector("[data-seedqr-copy-grid]");
  assert.match(details.getAttribute("data-seedqr-mask"), /^[0-7]$/);
  const labels = host.querySelectorAll("text").map((node) => node.textContent);
  assert.equal(labels.length, 50);
  for (let i = 1; i <= 25; i++) assert.equal(labels.filter((label) => label === String(i)).length, 2);
  // Wrong squares are outlined; nothing else is.
  const svg = seedQrCopyGridSvg(new Uint8Array(625), 25, { wrong: new Set([0, 624]) });
  assert.equal((svg.match(/<rect x=/g) ?? []).length, 2);
});

// The app's lock is a function with properties; the panel needs only these
// two. Tests drive the same live transitions without asserting refusal copy.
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

test("the panel's Clear resolves its passphrase refusal", () => {
  withPanelLock((setActive) => {
    setActive(false);
    const ui = mount();
    const resolved = [];
    globalThis.hodlFileLock.resolvePassphraseRefusal = (id) => resolved.push(id);
    ui.$("seedqr-check-clear").click();
    assert.deepEqual(resolved, ["seedqr-check-pass"]);
  });
});

test("a network change while the panel lock applies forgets the copy instead of redrawing it", () => {
  withPanelLock((setActive) => {
    setActive(false);
    const v = vector("vector 4 standard");
    const ui = mount();
    ui.enter(v.rows);
    ui.$("seedqr-check-run").click();
    assert.notEqual(ui.$("seedqr-check-fingerprint").textContent, "");
    setActive(true);
    ui.doc.dispatchEvent({ type: "hodl:network-default" });
    assert.equal(ui.$("seedqr-check-fingerprint").textContent, "");
    assert.deepEqual(ui.addresses(), []);
    assert.equal(ui.$("seedqr-check-status").getAttribute("data-seedqr-reason"), "online-lock");
    // Unlocked again, there is no copy left to draw.
    setActive(false);
    ui.doc.dispatchEvent({ type: "hodl:network-default" });
    assert.equal(ui.$("seedqr-check-fingerprint").textContent, "");
  });
});

test("a refused passphrase cannot redraw the wallet as a blank-passphrase wallet", () => {
  withPanelLock((setActive) => {
    setActive(false);
    const v = vector("vector 4 standard");
    const ui = mount();
    ui.enter(v.rows);
    ui.$("seedqr-check-run").click();
    ui.typePassphrase("TREZOR");
    const expected = reference(v.words, "TREZOR");
    assert.equal(ui.$("seedqr-check-fingerprint").textContent, expected.fingerprint);

    globalThis.hodlFileLock.passphraseRefused = (id) => id === "seedqr-check-pass";
    const field = ui.$("seedqr-check-pass");
    field.value = "";
    field.dispatchEvent({ type: "input" });
    assert.equal(ui.$("seedqr-check-status").getAttribute("data-seedqr-reason"), "online-lock");
    assert.equal(ui.$("seedqr-check-fingerprint").textContent, "");
    assert.deepEqual(ui.addresses(), []);
    assert.equal(ui.state(), "failed");

    globalThis.hodlFileLock.passphraseRefused = () => false;
    ui.typePassphrase("TREZOR");
    assert.equal(ui.$("seedqr-check-fingerprint").textContent, expected.fingerprint);
    assert.deepEqual(ui.addresses(), expected.addresses);
    assert.equal(ui.$("seedqr-check-status").getAttribute("data-seedqr-reason"), null);
    assert.equal(ui.state(), "exact");
  });
});

test("Show my copy is refused while the panel lock is active, forgets the held copy, and works offline", () => {
  withPanelLock((setActive) => {
    const v = vector("vector 4 standard");
    setActive(false);
    const ui = mount();
    ui.enter(v.rows);
    ui.$("seedqr-check-run").click();
    ui.$("seedqr-check-reveal").click();
    ui.typePassphrase("TREZOR");
    assert.ok(ui.pressed().length > 0);
    assert.notEqual(ui.$("seedqr-check-picture").innerHTML, "");
    ui.panel.conceal();
    setActive(true);
    ui.$("seedqr-check-unconceal").click();
    assert.equal(ui.$("seedqr-check-concealed").hidden, false, "the locked panel was unconcealed");
    assert.equal(ui.cells().length, 0);
    assert.equal(ui.$("seedqr-check-picture").innerHTML, "");
    assert.equal(ui.$("seedqr-check-picture").hidden, true);
    assert.equal(ui.$("seedqr-check-seed").hidden, true);
    assert.ok(!ui.host.innerHTML.includes(v.words));
    assert.equal(ui.$("seedqr-check-pass").value, "", "the passphrase vault was not cleared");
    assert.equal(ui.$("seedqr-check-status").getAttribute("data-seedqr-reason"), "online-lock");

    // Lifting the lock must not bring back the copy forgotten by the refusal.
    setActive(false);
    ui.$("seedqr-check-unconceal").click();
    assert.deepEqual(ui.pressed(), [], "the held grid came back after the lock lifted");
    assert.equal(ui.$("seedqr-check-picture").innerHTML, "");
    assert.equal(ui.$("seedqr-check-seed").hidden, true);
    assert.ok(!ui.host.innerHTML.includes(v.words));
    assert.equal(ui.$("seedqr-check-status").getAttribute("data-seedqr-reason"), null);
    assert.equal(ui.$("seedqr-check-status").textContent, "");
    assert.equal(ui.state(), "empty");

    // With no active lock, the existing restore and reveal are unchanged.
    const offline = mount();
    offline.enter(v.rows);
    offline.$("seedqr-check-run").click();
    const before = offline.pressed(), picture = offline.$("seedqr-check-picture").innerHTML;
    offline.panel.conceal();
    offline.$("seedqr-check-unconceal").click();
    assert.deepEqual(offline.pressed(), before);
    assert.equal(offline.$("seedqr-check-picture").innerHTML, picture);
    offline.$("seedqr-check-reveal").click();
    assert.ok(offline.$("seedqr-check-words-value").textContent.includes(v.words));
  });
});

test("Show words does nothing after conceal(), offline too", () => {
  const v = vector("vector 4 standard");
  const ui = mount();
  ui.enter(v.rows);
  ui.$("seedqr-check-run").click();
  ui.$("seedqr-check-reveal").click();
  assert.ok(ui.$("seedqr-check-words-value").textContent.includes(v.words));
  ui.panel.conceal();
  ui.$("seedqr-check-reveal").click();
  assert.equal(ui.$("seedqr-check-reveal").getAttribute("aria-pressed"), "false");
  assert.ok(!ui.host.innerHTML.includes(v.words));
  assert.equal(ui.state(), "exact");
  assert.equal(ui.$("seedqr-check-status").getAttribute("data-seedqr-reason"), null);
  ui.$("seedqr-check-unconceal").click();
  ui.$("seedqr-check-reveal").click();
  assert.ok(ui.$("seedqr-check-words-value").textContent.includes(v.words));
});

test("Show words is refused while the panel lock is active and works when it is not", () => {
  withPanelLock((setActive) => {
    const v = vector("vector 4 standard");
    setActive(false);
    const ui = mount();
    ui.enter(v.rows);
    ui.$("seedqr-check-run").click();
    setActive(true);
    ui.$("seedqr-check-reveal").click();
    assert.equal(ui.$("seedqr-check-reveal").getAttribute("aria-pressed"), "false");
    assert.ok(!ui.host.innerHTML.includes(v.words));
    assert.equal(ui.$("seedqr-check-status").getAttribute("data-seedqr-reason"), "online-lock");
    setActive(false);
    ui.$("seedqr-check-reveal").click();
    assert.equal(ui.$("seedqr-check-reveal").getAttribute("aria-pressed"), "true");
    assert.ok(ui.$("seedqr-check-words-value").textContent.includes(v.words));
    assert.equal(ui.$("seedqr-check-status").getAttribute("data-seedqr-reason"), null);
    assert.equal(ui.$("seedqr-check-status").textContent, "");
    assert.equal(ui.state(), "exact");
    // Restoring the result state, not just clearing "failed", keeps the next
    // edit invalidating the checked copy and its seed.
    ui.tap(0, 0);
    assert.equal(ui.state(), "stale");
    assert.equal(ui.$("seedqr-check-seed").hidden, true);
  });
});

test("grid taps, fixed patterns and Check copy refuse the panel lock without changing the grid, then work offline", () => {
  withPanelLock((setActive) => {
    const v = vector("vector 4 standard");
    const reason = (ui) => ui.$("seedqr-check-status").getAttribute("data-seedqr-reason");

    setActive(false);
    const tap = mount();
    setActive(true);
    tap.tap(0, 0);
    assert.deepEqual(tap.pressed(), []);
    assert.equal(reason(tap), "online-lock");
    assert.equal(tap.state(), "failed");
    setActive(false);
    tap.tap(0, 0);
    assert.deepEqual(tap.pressed(), ["0"]);
    assert.equal(reason(tap), null);
    assert.equal(tap.$("seedqr-check-status").textContent, "");
    assert.equal(tap.state(), "empty");

    const fill = mount();
    setActive(true);
    fill.$("seedqr-check-fixed").click();
    assert.deepEqual(fill.pressed(), []);
    assert.equal(reason(fill), "online-lock");
    assert.equal(fill.state(), "failed");
    setActive(false);
    fill.$("seedqr-check-fixed").click();
    const { regions, fixed } = seedQrLayout(25);
    for (const cell of fill.cells()) {
      const index = Number(cell.getAttribute("data-seedqr-cell"));
      const want = regions[index] >= 1 && regions[index] <= 4 && fixed[index] === 1;
      assert.equal(cell.getAttribute("aria-pressed") === "true", want, `square ${index}`);
    }
    assert.equal(reason(fill), null);
    assert.equal(fill.$("seedqr-check-status").textContent, "");
    assert.equal(fill.state(), "empty");

    const check = mount();
    check.enter(v.rows);
    const before = check.pressed();
    setActive(true);
    check.$("seedqr-check-run").click();
    assert.deepEqual(check.pressed(), before);
    assert.equal(reason(check), "online-lock");
    assert.equal(check.state(), "failed");
    assert.equal(check.$("seedqr-check-seed").hidden, true);
    assert.equal(check.$("seedqr-check-fingerprint").textContent, "");
    setActive(false);
    check.$("seedqr-check-run").click();
    assert.equal(check.state(), "exact");
    assert.equal(reason(check), null);
    assert.equal(check.$("seedqr-check-fingerprint").textContent, reference(v.words).fingerprint);
  });
});

test("a locked conceal resolves the refusal for the passphrase it forgets", () => {
  withPanelLock((setActive) => {
    setActive(false);
    const ui = mount();
    ui.tap(0, 0);
    ui.typePassphrase("TREZOR");
    const refused = new Set(["seedqr-check-pass"]);
    globalThis.hodlFileLock.passphraseRefused = (id) => refused.has(id);
    globalThis.hodlFileLock.resolvePassphraseRefusal = (id) => refused.delete(id);
    setActive(true);
    ui.panel.conceal();
    assert.equal(ui.$("seedqr-check-pass").value, "");
    assert.equal(globalThis.hodlFileLock.passphraseRefused("seedqr-check-pass"), false);
  });
});

test("the panel's other locked wipes resolve the refusal too, and still say why", () => {
  for (const [label, wipe] of [
    ["show again", (ui, setActive) => { ui.panel.conceal(); setActive(true); ui.$("seedqr-check-unconceal").click(); }],
    ["network change", (ui, setActive) => { setActive(true); ui.doc.dispatchEvent({ type: "hodl:network-default" }); }],
  ]) withPanelLock((setActive) => {
    setActive(false);
    const ui = mount();
    ui.tap(0, 0);
    ui.typePassphrase("TREZOR");
    const refused = new Set(["seedqr-check-pass"]);
    globalThis.hodlFileLock.passphraseRefused = (id) => refused.has(id);
    globalThis.hodlFileLock.resolvePassphraseRefusal = (id) => refused.delete(id);
    wipe(ui, setActive);
    assert.equal(ui.$("seedqr-check-pass").value, "", label);
    assert.equal(ui.$("seedqr-check-status").getAttribute("data-seedqr-reason"), "online-lock", label);
    assert.equal(refused.size, 0, `${label}: the forgotten passphrase stayed refused`);
  });
});

test("a conceal caused by the panel lock forgets the tapped grid", () => {
  withPanelLock((setActive) => {
    setActive(false);
    const ui = mount();
    ui.tap(0, 0);
    ui.tap(12, 12);
    setActive(true);
    ui.panel.conceal();
    assert.equal(ui.cells().length, 0);
    // Going offline before Show my copy must not resurrect a copy that the
    // lock's page wipe concealed.
    setActive(false);
    ui.$("seedqr-check-unconceal").click();
    assert.deepEqual(ui.pressed(), []);
    assert.equal(ui.state(), "empty");
  });
});

test("on a test network the panel's actions run online with its seed field unlocked", () => {
  withPanelLock((_setActive, anchors) => {
    const v = vector("vector 4 standard");
    const ui = mount({ network: () => "testnet" });
    ui.$("seedqr-check-fixed").click();
    assert.ok(ui.pressed().length > 0, "Fill in the fixed patterns was refused");
    ui.enter(v.rows);
    ui.$("seedqr-check-run").click();
    assert.equal(ui.state(), "exact");
    ui.$("seedqr-check-reveal").click();
    assert.equal(ui.$("seedqr-check-reveal").getAttribute("aria-pressed"), "true");
    assert.ok(ui.$("seedqr-check-words-value").textContent.includes(v.words));
    const pasted = vector("vector 2 standard");
    ui.choose("seedqr-check-mode", "text");
    ui.$("seedqr-check-text").value = pasted.digits;
    ui.$("seedqr-check-text-run").click();
    assert.equal(ui.state(), "parsed");
    assert.equal(ui.$("seedqr-check-status").getAttribute("data-seedqr-reason"), null);
    assert.ok(anchors.length > 0);
    assert.ok(anchors.every((id) => id === "seedqr-check-text"));
  }, "testnet");
});

test("Check digits refuses the panel lock like Check copy, then works when it lifts", () => {
  withPanelLock((setActive) => {
    const v = vector("vector 2 standard");
    const ui = mount();
    ui.choose("seedqr-check-mode", "text");
    ui.$("seedqr-check-text").value = v.digits;
    ui.$("seedqr-check-text-run").click();
    assert.equal(ui.state(), "failed");
    assert.equal(ui.$("seedqr-check-status").getAttribute("data-seedqr-reason"), "online-lock");
    assert.equal(ui.$("seedqr-check-seed").hidden, true);
    assert.equal(ui.$("seedqr-check-fingerprint").textContent, "");
    setActive(false);
    ui.$("seedqr-check-text-run").click();
    assert.equal(ui.state(), "parsed");
    assert.equal(ui.$("seedqr-check-status").getAttribute("data-seedqr-reason"), null);
    assert.equal(ui.$("seedqr-check-fingerprint").textContent, reference(v.words).fingerprint);
  });
});

test("an idle conceal on a test network restores the grid, digits and passphrase on Show my copy", () => {
  withPanelLock((setActive) => {
    const v = vector("vector 4 standard"), pasted = vector("vector 2 standard");
    setActive(false);
    const ui = mount({ network: () => "testnet" });
    ui.choose("seedqr-check-mode", "text");
    ui.$("seedqr-check-text").value = pasted.digits;
    ui.choose("seedqr-check-mode", "grid");
    ui.enter(v.rows);
    ui.$("seedqr-check-run").click();
    ui.typePassphrase("TREZOR");
    const before = ui.pressed(), picture = ui.$("seedqr-check-picture").innerHTML;
    setActive(true);
    ui.panel.conceal();
    ui.$("seedqr-check-unconceal").click();
    assert.equal(ui.$("seedqr-check-concealed").hidden, true);
    assert.deepEqual(ui.pressed(), before);
    assert.equal(ui.$("seedqr-check-text").value, pasted.digits);
    assert.equal(ui.$("seedqr-check-pass").value, VAULT_MASK.repeat(6));
    assert.equal(ui.$("seedqr-check-picture").innerHTML, picture);
    assert.equal(ui.state(), "exact");
    assert.equal(ui.$("seedqr-check-status").getAttribute("data-seedqr-reason"), null);
  }, "testnet");
});

test("the panel's modules use no storage, console, clipboard or network API", () => {
  for (const file of ["src/js/seedqr-check.js", "src/js/seedqr-grid.js"]) {
    const source = readFileSync(join(root, file), "utf8").replace(/^\s*\/\/.*$/gm, "");
    for (const api of ["localStorage", "sessionStorage", "indexedDB", "console.", "navigator.clipboard", "fetch(", "XMLHttpRequest", "WebSocket", "sendBeacon", "getUserMedia"]) {
      assert.ok(!source.includes(api), `${file} uses ${api}`);
    }
  }
});

// Leaving the Verify workspace calls hideShown(): shown words go back to
// bullets, and what was entered stays, as the other stations do on leaving.
test("hideShown() hides shown words and leaves the entered copy on the page", () => {
  const v = vector("vector 2 standard");
  const ui = mount();
  ui.choose("seedqr-check-mode", "text");
  ui.$("seedqr-check-text").value = v.digits;
  ui.$("seedqr-check-text-run").click();
  assert.equal(ui.state(), "parsed");
  ui.$("seedqr-check-reveal").click();
  assert.ok(ui.$("seedqr-check-words-value").textContent.includes(v.words));
  ui.panel.hideShown();
  assert.ok(!ui.host.innerHTML.includes(v.words));
  assert.equal(ui.$("seedqr-check-reveal").getAttribute("aria-pressed"), "false");
  assert.equal(ui.$("seedqr-check-text").value, v.digits);
  assert.equal(ui.$("seedqr-check-concealed").hidden, true);
  assert.equal(ui.state(), "parsed");
  ui.$("seedqr-check-reveal").click();
  assert.ok(ui.$("seedqr-check-words-value").textContent.includes(v.words));
});

test("a locked network switch forgets concealed, unchecked digits instead of restoring them later", () => {
  withPanelLock((setActive) => {
    setActive(false);
    const v = vector("vector 2 standard");
    const ui = mount();
    ui.choose("seedqr-check-mode", "text");
    ui.$("seedqr-check-text").value = v.digits;
    ui.panel.conceal();
    assert.equal(ui.$("seedqr-check-text").value, "");
    assert.equal(ui.$("seedqr-check-concealed").hidden, false);

    setActive(true);
    ui.doc.dispatchEvent({ type: "hodl:network-default" });
    assert.equal(ui.$("seedqr-check-concealed").hidden, true, "the forgotten copy left the panel in the concealed view");
    const reason = ui.$("seedqr-check-status").getAttribute("data-seedqr-reason");
    setActive(false);
    ui.$("seedqr-check-unconceal").click();
    assert.equal(ui.$("seedqr-check-text").value, "", "Show my copy restored digits the locked switch should have forgotten");
    assert.equal(ui.$("seedqr-check-concealed").hidden, true, "the empty panel stayed in the concealed view");
    assert.equal(reason, "online-lock");
    assert.ok(!ui.host.innerHTML.includes(v.digits));
  });
});
