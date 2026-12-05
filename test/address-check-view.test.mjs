// Contract: public addresses decode to their independent BIP-specified type and
// network; malformed input produces only a refusal, and clear() removes all input.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { MiniDocument } from "./mini-dom.mjs";
import { mountAddressCheck } from "../src/js/address-check-view.js";
import { mountTextScan } from "../src/js/qr-text-scan.js";
import { TEXT_SCAN_KINDS } from "../src/js/text-qr-payload.js";

const P2WPKH = "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu";
const P2PKH = "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2";
const WIF = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn";
const PHRASE = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const KEYED_TRANSLATIONS = {
  "Legacy (P2PKH)": "pkh",
  "Script hash (P2SH)": "sh",
  "Native SegWit (P2WPKH)": "wpkh",
  "Native SegWit script (P2WSH)": "wsh",
  "Taproot (P2TR)": "tr",
  mainnet: "mainnet",
  "testnet or signet": "testnet-signet",
  "testnet, signet or regtest": "testnet-signet-regtest",
  regtest: "regtest",
  "{type}, {network}.": "{type}|{network}",
  "Unknown witness version {v}": "unknown-{v}",
};
const keyedTranslate = (text) => KEYED_TRANSLATIONS[text] || text;

function setup(onClear, translate = keyedTranslate) {
  const doc = new MiniDocument();
  doc.body.innerHTML = `<div id="address-check-host"></div>`;
  const view = mountAddressCheck(doc.getElementById("address-check-host"), {
    doc,
    onClear,
    translate,
    qrButtonHtml: (address) => `<button type="button" data-test-address-qr="${address}">QR</button>`,
  });
  const input = doc.getElementById("address-check-input");
  const enter = (value) => {
    input.value = value;
    input.dispatchEvent({ type: "input", target: input });
  };
  return { doc, view, input, enter };
}

test("mainnet P2WPKH shows its type, network, QR, caption and comparison limit", () => {
  const { doc, enter } = setup();
  enter(P2WPKH);
  const summary = doc.getElementById("address-check-summary");
  assert.equal(summary.textContent, "wpkh|mainnet");
  assert.equal(summary.getAttribute("data-address-check"), "summary");
  const note = doc.getElementById("address-check-note");
  assert.equal(note.getAttribute("data-address-check"), "not-compared");
  assert.notEqual(note.textContent, "");
  assert.notEqual(doc.getElementById("address-check-qr-caption").textContent, "");
  const qr = doc.querySelector("[data-test-address-qr]");
  assert.ok(qr, "the injected QR markup is rendered");
  assert.equal(qr.getAttribute("data-test-address-qr"), P2WPKH);
});

test("BIP test vectors identify testnet P2WPKH, mainnet P2TR and mainnet P2PKH", () => {
  const { doc, enter } = setup();
  const cases = [
    // BIP173 testnet P2WPKH vector.
    ["tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx", "wpkh|testnet-signet"],
    // BIP350 P2TR vector.
    ["bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0", "tr|mainnet"],
    // The genesis block's P2PKH destination.
    [P2PKH, "pkh|mainnet"],
  ];
  for (const [address, expected] of cases) {
    enter(address);
    assert.equal(doc.getElementById("address-check-summary").textContent, expected);
    assert.equal(doc.querySelector("[data-test-address-qr]")?.getAttribute("data-test-address-qr"), address);
  }
});

test("Base58 testnet version bytes include regtest without changing SegWit labels", () => {
  const networkKeys = {
    "testnet, signet or regtest": "testnet-signet-regtest",
    "testnet or signet": "testnet-signet",
    regtest: "regtest",
  };
  const { doc, enter } = setup(undefined, (text) => networkKeys[text] || text);
  const summary = doc.getElementById("address-check-summary");

  enter("mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn");
  assert.ok(summary.textContent.includes("testnet-signet-regtest"));

  enter("tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx");
  assert.ok(summary.textContent.includes("testnet-signet"));
  assert.ok(!summary.textContent.includes("testnet-signet-regtest"));

  enter("bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080");
  assert.ok(summary.textContent.includes("regtest"));
  assert.ok(!summary.textContent.includes("testnet-signet"));
});

test("uppercase BIP173 and BIP350 SegWit vectors decode with a QR", () => {
  const { doc, enter } = setup();
  const cases = [
    // BIP173 all-uppercase P2WPKH vector.
    ["BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4", "wpkh|mainnet"],
    // The BIP350 P2TR vector in all-uppercase Bech32m.
    ["BC1P0XLXVLHEMJA6C4DQV22UAPCTQUPFHLXM9H8Z3K2E72Q4K9HCZ7VQZK5JJ0", "tr|mainnet"],
  ];
  for (const [address, expected] of cases) {
    enter(address);
    assert.equal(doc.getElementById("address-check-summary").textContent, expected);
    assert.equal(doc.getElementById("address-check-result").getAttribute("data-state"), "valid");
    assert.equal(doc.querySelector("[data-test-address-qr]")?.getAttribute("data-test-address-qr"), address);
  }
});

test("regtest P2WPKH is identified with a QR", () => {
  const { doc, enter } = setup();
  // The BIP173 P2WPKH witness program with the BIP173 regtest HRP.
  const address = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
  enter(address);
  assert.equal(doc.getElementById("address-check-summary").textContent, "wpkh|regtest");
  assert.equal(doc.getElementById("address-check-result").getAttribute("data-state"), "valid");
  assert.equal(doc.querySelector("[data-test-address-qr]")?.getAttribute("data-test-address-qr"), address);
});

test("BIP350 witness v2 with a Bech32 checksum is invalid and has no QR", () => {
  const { doc, enter } = setup();
  // BIP350 invalid vector: witness v2 is encoded with Bech32 instead of Bech32m.
  enter("bc1zw508d6qejxtdg4y5r3zarvaryvg6kdaj");
  const result = doc.getElementById("address-check-result");
  const summary = doc.getElementById("address-check-summary");
  assert.equal(result.getAttribute("data-state"), "invalid");
  assert.equal(summary.getAttribute("data-address-check"), "invalid");
  assert.notEqual(summary.textContent, "");
  assert.equal(result.textContent, summary.textContent);
  assert.equal(doc.querySelector("[data-test-address-qr]"), null);
  assert.equal(doc.getElementById("address-check-qr").children.length, 0);
  assert.equal(doc.getElementById("address-check-unknown-warning").textContent, "");
});

test("BIP350 witness v2 shows a warning and no QR", () => {
  const { doc, enter } = setup();
  // BIP350 valid witness v2 vector.
  enter("bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs");
  const summary = doc.getElementById("address-check-summary");
  assert.equal(summary.textContent, "unknown-2|mainnet");
  assert.equal(summary.getAttribute("data-address-check"), "summary");
  assert.equal(doc.getElementById("address-check-result").getAttribute("data-state"), "unknown");
  const warning = doc.getElementById("address-check-unknown-warning");
  assert.ok(warning, "the unknown witness warning is present");
  assert.equal(warning.getAttribute("data-address-check"), "unknown-witness");
  assert.notEqual(warning.textContent, "");
  assert.equal(doc.querySelector("[data-test-address-qr]"), null);
  assert.equal(doc.getElementById("address-check-qr").children.length, 0);
  assert.equal(doc.getElementById("address-check-qr-caption").textContent, "");
  assert.equal(doc.getElementById("address-check-note").textContent, "");

  enter(P2WPKH);
  assert.equal(warning.textContent, "");
  assert.equal(doc.getElementById("address-check-result").getAttribute("data-state"), "valid");
  assert.equal(doc.querySelector("[data-test-address-qr]")?.getAttribute("data-test-address-qr"), P2WPKH);
});

test("witness v1 with a 2-byte program is invalid and has no QR", () => {
  const { doc, enter } = setup();
  enter("bc1pfeessrawgf");
  const state = doc.getElementById("address-check-result").getAttribute("data-state");
  assert.equal(state, "invalid");
  const summary = doc.getElementById("address-check-summary");
  assert.equal(summary.getAttribute("data-address-check"), "invalid");
  assert.notEqual(summary.textContent, "");
  assert.equal(doc.querySelector("[data-test-address-qr]"), null);
  assert.equal(doc.getElementById("address-check-qr").children.length, 0);
});

test("checksum errors, mixed case and v0 Bech32m produce only the refusal", () => {
  const { doc, enter } = setup();
  const cases = [
    "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyv",
    "bc1qCr8te4kr609gcawutmrza0j4xv80jy8z306fyu",
    // BIP350 invalid vector: the v0 program is encoded with Bech32m.
    "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kgt9a6j8",
    // BIP350 invalid vector: the v1 program is encoded with Bech32.
    "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqh2y7hd",
  ];
  for (const address of cases) {
    enter(address);
    const result = doc.getElementById("address-check-result");
    const summary = doc.getElementById("address-check-summary");
    assert.equal(result.getAttribute("data-state"), "invalid");
    assert.equal(summary.getAttribute("data-address-check"), "invalid");
    assert.notEqual(summary.textContent, "");
    assert.equal(result.textContent, summary.textContent);
    assert.equal(doc.querySelector("[data-test-address-qr]"), null);
    assert.equal(doc.getElementById("address-check-qr").children.length, 0);
    assert.equal(doc.getElementById("address-check-qr-caption").textContent, "");
    assert.equal(doc.getElementById("address-check-note").textContent, "");
  }
});

test("a BIP21 scheme and query are excluded from decoding and the QR payload", () => {
  const { doc, input, enter } = setup();
  const cases = [
    P2WPKH,
    `bitcoin://${P2WPKH}`,
    `bitcoin:${P2WPKH}?amount=1`,
    `bitcoin:${P2WPKH}?label=Coffee`,
    `bitcoin:${P2WPKH}?label=Coffee+shop&amount=0.001`,
    `bitcoin:${P2WPKH}?label=C%2B%2B+book`,
  ];
  for (const text of cases) {
    enter(text);
    assert.equal(input.value, text);
    assert.equal(doc.getElementById("address-check-summary").textContent, "wpkh|mainnet");
    assert.equal(doc.querySelector("[data-test-address-qr]")?.getAttribute("data-test-address-qr"), P2WPKH);
    assert.equal(doc.getElementById("address-check-result").getAttribute("data-state"), "valid");
  }
});

test("typed private material clears the field and shows only the private-key refusal", () => {
  const { doc, view, input, enter } = setup();
  const secrets = [
    `bitcoin:${P2PKH}?note=${WIF}`,
    `bitcoin:${WIF}`,
    WIF,
    PHRASE,
    "academic acid acne acquire acrobat activity actress adapt adequate adjust admit adorn adult advance advocate afraid again agency agree aide",
    `bitcoin:${P2PKH}?note=${PHRASE}`,
    PHRASE.replace(/ /g, "+"),
    PHRASE.replace(/ /g, "%20"),
    `bitcoin:${P2PKH}?label=%ZZ&note=${PHRASE.replace(/ /g, "+")}`,
    `bitcoin:${P2PKH}?label=%ZZ&note=${WIF}`,
    `bitcoin:${PHRASE.replace(/ /g, "+")}`,
    `bitcoin:${PHRASE.replace(/ /g, "%20")}`,
    `bitcoin:S6c56bnXQiBjk9mqSYE7ykVQ7NzrRy?label=Coffee`,
    "S6c56bnXQiBjk9mqSYE7ykVQ7NzrRy",
    "6PRVWUbkzzsbcVac2qwfssoUJAN1Xhrg6bNk8J7Nzm5H7kxEbn2Nh2ZoGg",
  ];
  for (const secret of secrets) {
    enter(P2WPKH);
    assert.ok(doc.querySelector("[data-test-address-qr]"));
    enter(secret);
    assert.equal(input.value, "");
    const refusal = doc.getElementById("address-check-refusal");
    assert.ok(refusal, "the private-material refusal is present");
    assert.equal(refusal.getAttribute("data-address-check"), "private-key");
    assert.notEqual(refusal.textContent, "");
    assert.equal(doc.getElementById("address-check-summary").textContent, "");
    assert.equal(doc.getElementById("address-check-note").textContent, "");
    assert.equal(doc.getElementById("address-check-qr-caption").textContent, "");
    assert.equal(doc.getElementById("address-check-unknown-warning").textContent, "");
    assert.equal(doc.querySelector("[data-test-address-qr]"), null);
    assert.equal(doc.getElementById("address-check-qr").children.length, 0);
    const result = doc.getElementById("address-check-result");
    assert.equal(result.getAttribute("data-state"), "private-key");
    assert.equal(result.textContent, refusal.textContent);

    view.retranslate();
    assert.equal(input.value, "");
    assert.notEqual(refusal.textContent, "");
    assert.equal(result.textContent, refusal.textContent);
  }

  enter(P2WPKH);
  assert.equal(doc.getElementById("address-check-refusal").textContent, "");
  const summary = doc.getElementById("address-check-summary");
  assert.equal(summary.getAttribute("data-address-check"), "summary");
  assert.equal(summary.textContent, "wpkh|mainnet");
  assert.equal(doc.querySelector("[data-test-address-qr]")?.getAttribute("data-test-address-qr"), P2WPKH);
});

test("a malformed escape without a secret keeps the public address result", () => {
  const { doc, enter } = setup();
  enter(`bitcoin:${P2PKH}?label=%ZZ`);
  assert.equal(doc.getElementById("address-check-result").getAttribute("data-state"), "valid");
  assert.equal(doc.getElementById("address-check-summary").textContent, "pkh|mainnet");
  assert.equal(doc.getElementById("address-check-refusal").textContent, "");
  assert.equal(doc.querySelector("[data-test-address-qr]")?.getAttribute("data-test-address-qr"), P2PKH);
});

test("the scan host mounts an address text scan control", () => {
  const { doc, input } = setup();
  const host = doc.getElementById("address-check-scan");
  const accept = host.getAttribute("data-scan-accept");
  assert.equal(accept, "address");
  assert.ok(TEXT_SCAN_KINDS.includes(accept));

  const mounted = mountTextScan(host, { field: input, accept, doc, win: {} });
  assert.ok(doc.getElementById("address-check-scan-open"));
  mounted.destroy();
});

test("hodlBindAddressCheck binds text scans after mounting the scan host", () => {
  const source = readFileSync(new URL("../src/js/app.js", import.meta.url), "utf8");
  const match = source.match(/function hodlBindAddressCheck\(\) \{[\s\S]*?\n\}/);
  assert.ok(match, "hodlBindAddressCheck is present in app.js");
  const mount = match[0].indexOf("hodlAddressCheck = module.mountAddressCheck(");
  const bind = match[0].indexOf("hodlBindTextScans()");
  assert.ok(mount !== -1, "the address-check panel is mounted");
  assert.ok(bind > mount, "text scans are bound after the panel and its scan host are mounted");
  assert.match(match[0], /onClear: \(\) => hodlResetTextScans\("address-check"\)/);
});

test("the view source contains no comparison or verification claims outside comments", () => {
  const source = readFileSync(new URL("../src/js/address-check-view.js", import.meta.url), "utf8");
  const code = source.replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/.*$/gm, "");
  assert.doesNotMatch(code, /match|verified/i);
});

test("the Clear button calls onClear once, but clear() does not", () => {
  let calls = 0;
  const { doc, view, input, enter } = setup(() => {
    calls += 1;
  });
  enter(P2WPKH);
  const clearButton = doc.getElementById("address-check-clear");
  clearButton.dispatchEvent({ type: "click", target: clearButton });
  assert.equal(calls, 1);
  assert.equal(input.value, "");

  enter(P2WPKH);
  view.clear();
  assert.equal(calls, 1);
  assert.equal(input.value, "");
});

test("a throwing onClear does not interrupt the Clear button", () => {
  let calls = 0;
  const { doc, input, enter } = setup(() => {
    calls += 1;
    throw new Error("scan reset failed");
  });
  enter(P2WPKH);
  const clearButton = doc.getElementById("address-check-clear");
  assert.doesNotThrow(() => {
    clearButton.dispatchEvent({ type: "click", target: clearButton });
  });
  assert.equal(calls, 1);
  assert.equal(input.value, "");
  assert.equal(doc.getElementById("address-check-result").textContent, "");
  assert.equal(doc.getElementById("address-check-result").getAttribute("data-state"), "empty");
});

test("clear() empties the input and every part of the result", () => {
  const { doc, view, input, enter } = setup();
  enter(P2WPKH);
  assert.ok(doc.querySelector("[data-test-address-qr]"));
  view.clear();
  assert.equal(input.value, "");
  assert.equal(doc.getElementById("address-check-result").textContent, "");
  assert.equal(doc.getElementById("address-check-result").getAttribute("data-state"), "empty");
  assert.equal(doc.querySelector("[data-test-address-qr]"), null);
});
