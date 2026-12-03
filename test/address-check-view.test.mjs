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
const NOT_COMPARED = "This address has not been compared with any key or wallet.";
const INVALID = "This is not a valid Bitcoin address.";
const UNKNOWN_WARNING = "Do not send bitcoin to this address. This witness version has no spending rules yet, so anyone can take the coins.";

function setup(onClear, translate) {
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
  assert.equal(doc.getElementById("address-check-summary").textContent, "Native SegWit (P2WPKH), mainnet.");
  assert.equal(doc.getElementById("address-check-note").textContent, NOT_COMPARED);
  assert.equal(doc.getElementById("address-check-qr-caption").textContent, "QR of the address above. Compare the characters before you use it.");
  const qr = doc.querySelector("[data-test-address-qr]");
  assert.ok(qr, "the injected QR markup is rendered");
  assert.equal(qr.getAttribute("data-test-address-qr"), P2WPKH);
});

test("BIP test vectors identify testnet P2WPKH, mainnet P2TR and mainnet P2PKH", () => {
  const { doc, enter } = setup();
  const cases = [
    // BIP173 testnet P2WPKH vector.
    ["tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx", "Native SegWit (P2WPKH), testnet or signet."],
    // BIP350 P2TR vector.
    ["bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0", "Taproot (P2TR), mainnet."],
    // The genesis block's P2PKH destination.
    ["1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2", "Legacy (P2PKH), mainnet."],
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
    ["BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4", "Native SegWit (P2WPKH), mainnet."],
    // The BIP350 P2TR vector in all-uppercase Bech32m.
    ["BC1P0XLXVLHEMJA6C4DQV22UAPCTQUPFHLXM9H8Z3K2E72Q4K9HCZ7VQZK5JJ0", "Taproot (P2TR), mainnet."],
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
  assert.equal(doc.getElementById("address-check-summary").textContent, "Native SegWit (P2WPKH), regtest.");
  assert.equal(doc.getElementById("address-check-result").getAttribute("data-state"), "valid");
  assert.equal(doc.querySelector("[data-test-address-qr]")?.getAttribute("data-test-address-qr"), address);
});

test("BIP350 witness v2 shows a warning and no QR", () => {
  const { doc, enter } = setup();
  // BIP350 valid witness v2 vector.
  enter("bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs");
  assert.equal(doc.getElementById("address-check-summary").textContent, "Unknown witness version 2, mainnet.");
  assert.equal(doc.getElementById("address-check-result").getAttribute("data-state"), "unknown");
  const warning = doc.getElementById("address-check-unknown-warning");
  assert.ok(warning, "the unknown witness warning is present");
  assert.equal(warning.textContent, UNKNOWN_WARNING);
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
  const summary = doc.getElementById("address-check-summary").textContent;
  assert.equal(summary, INVALID);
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
    assert.equal(doc.getElementById("address-check-result").textContent, INVALID);
    assert.equal(doc.querySelector("[data-test-address-qr]"), null);
    assert.equal(doc.getElementById("address-check-qr").children.length, 0);
    assert.equal(doc.getElementById("address-check-qr-caption").textContent, "");
    assert.equal(doc.getElementById("address-check-note").textContent, "");
  }
});

test("a BIP21 scheme and query are excluded from decoding and the QR payload", () => {
  const { doc, enter } = setup();
  enter(`bitcoin:${P2WPKH}?amount=1`);
  assert.equal(doc.getElementById("address-check-summary").textContent, "Native SegWit (P2WPKH), mainnet.");
  assert.equal(doc.querySelector("[data-test-address-qr]")?.getAttribute("data-test-address-qr"), P2WPKH);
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
