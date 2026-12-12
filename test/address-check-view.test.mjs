// Contract: public addresses decode to their independent BIP-specified type and
// network; malformed input produces only a refusal, and clear() removes all input.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { MiniDocument } from "./mini-dom.mjs";
import { compareAddressWithScript, inspectScriptPubKey, mountAddressCheck } from "../src/js/address-check-view.js";
import { applyPreviewBlocks } from "../scripts/preview-blocks.mjs";
import { mountTextScan } from "../src/js/qr-text-scan.js";
import { TEXT_SCAN_KINDS } from "../src/js/text-qr-payload.js";
import { validateMnemonic } from "@scure/bip39";
import { wordlist as english } from "@scure/bip39/wordlists/english.js";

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

// --- scriptPubKey hex compared with an address (#1675) ---------------------
// Contract: a pasted scriptPubKey is accepted only as 1 to 10,000 bytes of
// hex (whitespace and a 0x prefix tolerated) and is classified by its exact
// bytes; it is called the same as an address only when the address decodes,
// on the app's network, to those exact bytes; odd, non-hex, oversize and
// private-key input is refused, and scripts without an address form get none.
//
// Expected values are taken from BIP-350's valid-address list (address and
// scriptPubKey pairs) and Bitcoin Core's src/test/data/key_io_valid.json
// (testnet4 uses the testnet tb prefix), never from the code under test.

const PAIR_VECTORS = [
  // BIP-350 valid segwit addresses.
  { address: "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4", network: "mainnet", hex: "0014751e76e8199196d454941c45d1b3a323f1433bd6", kind: "wpkh", version: 0 },
  { address: "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7", network: "testnet", hex: "00201863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262", kind: "wsh", version: 0 },
  { address: "bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kt5nd6y", network: "mainnet", hex: "5128751e76e8199196d454941c45d1b3a323f1433bd6751e76e8199196d454941c45d1b3a323f1433bd6", kind: "witness-unknown", version: 1 },
  { address: "BC1SW50QGDZ25J", network: "mainnet", hex: "6002751e", kind: "witness-unknown", version: 16 },
  { address: "bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs", network: "mainnet", hex: "5210751e76e8199196d454941c45d1b3a323", kind: "witness-unknown", version: 2 },
  { address: "tb1qqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesrxh6hy", network: "testnet", hex: "0020000000c4a5cad46221b2a187905e5266362b99d5e91c6ce24d165dab93e86433", kind: "wsh", version: 0 },
  { address: "tb1pqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesf3hn0c", network: "signet", hex: "5120000000c4a5cad46221b2a187905e5266362b99d5e91c6ce24d165dab93e86433", kind: "tr", version: 1 },
  { address: "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0", network: "mainnet", hex: "512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798", kind: "tr", version: 1 },
  // Bitcoin Core key_io_valid.json.
  { address: "1FsSia9rv4NeEwvJ2GvXrX7LyxYspbN2mo", network: "mainnet", hex: "76a914a31c06bd463e3923bc1aadbde48b16976c08071788ac", kind: "pkh", hash: "a31c06bd463e3923bc1aadbde48b16976c080717" },
  { address: "36j4NfKv6Akva9amjWrLG6MuSQym1GuEmm", network: "mainnet", hex: "a914373b819a068f32b7a6b38b6b38729647cfde01c287", kind: "sh", hash: "373b819a068f32b7a6b38b6b38729647cfde01c2" },
  { address: "mzK2FFDEhxqHcmrJw1ysqFkVyhUULo45hZ", network: "testnet", hex: "76a914ce28b26c57472737f5c3561a1761185bd8589a4388ac", kind: "pkh", hash: "ce28b26c57472737f5c3561a1761185bd8589a43" },
  { address: "2N1r7aC69VHeE7yQJPDLi9T1PYq4wnwvjuT", network: "signet", hex: "a9145e5a35ab44b3efaea5129ba22b88ba3e2976614587", kind: "sh", hash: "5e5a35ab44b3efaea5129ba22b88ba3e29766145" },
  { address: "n4fajahJrAuKbN7uNsKjLjQkz9Qn5ewJXQ", network: "regtest", hex: "76a914fdeca3b08e38af53d7c4c60e3ad208ce5066441088ac", kind: "pkh", hash: "fdeca3b08e38af53d7c4c60e3ad208ce50664410" },
  { address: "2MxFajLApXpYk4VodBSZSt7rw8y4ryABkfA", network: "regtest", hex: "a91436e9f191e0b75036a77f65e2eaa4752443233fbe87", kind: "sh", hash: "36e9f191e0b75036a77f65e2eaa4752443233fbe" },
  { address: "bc1qvyq0cc6rahyvsazfdje0twl7ez82ndmuac2lhv", network: "mainnet", hex: "00146100fc6343edc8c874496cb2f5bbfec88ea9b77c", kind: "wpkh", version: 0 },
  { address: "bc1z2rksukkjr8", network: "mainnet", hex: "520250ed", kind: "witness-unknown", version: 2 },
  { address: "tb1rgv5m6uvdk3kc7qsuz0c79v88ycr5w4wa", network: "testnet", hex: "53104329bd718db46d8f021c13f1e2b0e726", kind: "witness-unknown", version: 3 },
  { address: "bcrt1qan8gntac7z7me2ejt4hpru42ad2f759fmy0m3ejvs98656znv7eqga4uhv", network: "regtest", hex: "0020ecce89afb8f0bdbcab325d6e11f2aaeb549f50a9d91fb8e64c814faa685367b2", kind: "wsh", version: 0 },
  { address: "bcrt1pfwxjqvtt4tcxrtdluukfmy2dv7xd2qzdfy6kajv5nwn4yam3wxkq3553uh", network: "regtest", hex: "51204b8d20316baaf061adbfe72c9d914d678cd5004d49356ec9949ba752777171ac", kind: "tr", version: 1 },
  { address: "bcrt1sx6p8njlx7h9mc2agz4yg82dzne23050ncq72cneeecez2pst8mahn8xecsf8g6hzx94420", network: "regtest", hex: "6028368279cbe6f5cbbc2ba8154883a9a29e5517d1f3c03cac4f39ce3225060b3efb799cd9c412746ae2", kind: "witness-unknown", version: 16 },
];

function setupWithNetwork(initial = "mainnet") {
  let network = initial;
  const doc = new MiniDocument();
  doc.body.innerHTML = `<div id="address-check-host"></div>`;
  const view = mountAddressCheck(doc.getElementById("address-check-host"), {
    doc,
    translate: keyedTranslate,
    network: () => network,
    qrButtonHtml: (address) => `<button type="button" data-test-address-qr="${address}">QR</button>`,
  });
  const fire = (id, value) => {
    const field = doc.getElementById(id);
    field.value = value;
    field.dispatchEvent({ type: "input", target: field });
  };
  return {
    doc,
    view,
    setNetwork(next) {
      network = next;
      doc.dispatchEvent({ type: "hodl:network-default" });
    },
    address: (value) => fire("address-check-input", value),
    script: (value) => fire("address-check-script-input", value),
    state: (id) => doc.getElementById(id).getAttribute("data-state"),
    text: (id) => doc.getElementById(id).textContent,
  };
}

test("scriptPubKey vectors decode to their published type, program or hash, and address", () => {
  for (const vector of PAIR_VECTORS) {
    const decoded = inspectScriptPubKey(vector.hex, vector.network);
    assert.equal(decoded.status, "ok", vector.hex);
    assert.equal(decoded.kind, vector.kind, vector.hex);
    assert.equal(decoded.hex, vector.hex);
    // SegWit addresses are written in lower case; Base58 keeps its case.
    const expected = /^(bc1|tb1|bcrt1)/i.test(vector.address) ? vector.address.toLowerCase() : vector.address;
    assert.equal(decoded.address, expected, vector.hex);
    if (vector.hash) {
      assert.equal(decoded.hash, vector.hash);
      assert.equal(decoded.version, undefined);
    } else {
      assert.equal(decoded.version, vector.version, vector.hex);
      assert.equal(decoded.program, vector.hex.slice(4), vector.hex);
    }
  }
});

test("whitespace, newlines, upper case and a 0x prefix around the hex are tolerated", () => {
  const decoded = inspectScriptPubKey("  0x0014 751E76E8199196D4\n54941c45d1b3a323f1433bd6\n", "mainnet");
  assert.equal(decoded.status, "ok");
  assert.equal(decoded.hex, "0014751e76e8199196d454941c45d1b3a323f1433bd6");
  assert.equal(decoded.address, "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4");
});

test("odd-length, non-hex and oversize hex is refused, and 10,000 bytes is the bound", () => {
  assert.equal(inspectScriptPubKey("", "mainnet").status, "empty");
  assert.equal(inspectScriptPubKey("  \n ", "mainnet").status, "empty");
  const refused = [
    ["0014751e76e8199196d454941c45d1b3a323f1433bd", "odd-length"],
    ["0014751e76e8199196d454941c45d1b3a323f1433bdg", "not-hex"],
    ["0x", "not-hex"],
    ["00-14", "not-hex"],
    ["bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", "not-hex"],
    ["6a".repeat(10001), "too-long"],
  ];
  for (const [hex, reason] of refused) {
    const decoded = inspectScriptPubKey(hex, "mainnet");
    assert.equal(decoded.status, "invalid", hex.slice(0, 40));
    assert.equal(decoded.reason, reason, hex.slice(0, 40));
  }
  // 10,000 bytes is the consensus MAX_SCRIPT_SIZE: still read, with no address.
  const largest = inspectScriptPubKey("ff".repeat(10000), "mainnet");
  assert.equal(largest.status, "ok");
  assert.equal(largest.kind, "nonstandard");
  assert.equal(largest.address, null);
});

test("OP_RETURN, non-standard and malformed witness programs have no address", () => {
  const cases = [
    // OP_RETURN with a data push.
    ["6a0b68656c6c6f20776f726c64", "op-return"],
    ["6a", "op-return"],
    // OP_TRUE alone.
    ["51", "nonstandard"],
    // BIP-350 invalid: v1 with a 1-byte program (bc1pw5dgrnzv) is no witness program.
    ["510175", "nonstandard"],
    // BIP-350 invalid: v1 with a 41-byte program is no witness program.
    [`5129${"75".repeat(41)}`, "nonstandard"],
    // A push length that disagrees with the script length, short or long.
    [`5120${"00".repeat(31)}`, "nonstandard"],
    [`0014${"75".repeat(21)}`, "nonstandard"],
    // BIP-141: a version byte other than OP_0 or OP_1..OP_16 is no witness program.
    [`0114${"75".repeat(20)}`, "nonstandard"],
    // BIP-350 invalid: v0 with a 16-byte program (BC1QR508D6QEJXTDG4Y5R3ZARVARYV98GJ9P).
    ["0010751e76e8199196d454941c45d1b3a323", "witness-v0-invalid"],
  ];
  for (const [hex, kind] of cases) {
    const decoded = inspectScriptPubKey(hex, "mainnet");
    assert.equal(decoded.status, "ok", hex);
    assert.equal(decoded.kind, kind, hex);
    assert.equal(decoded.address, null, hex);
  }
});

test("Base58 scripts encode to the shared testnet form on testnet, signet and regtest", () => {
  // key_io_valid.json: the same hash160 on testnet4 and signet uses one version byte.
  const pkh = "76a914ce28b26c57472737f5c3561a1761185bd8589a4388ac";
  for (const network of ["testnet", "signet", "regtest"]) {
    assert.equal(inspectScriptPubKey(pkh, network).address, "mzK2FFDEhxqHcmrJw1ysqFkVyhUULo45hZ");
  }
  const wpkh = "0014751e76e8199196d454941c45d1b3a323f1433bd6";
  assert.equal(inspectScriptPubKey(wpkh, "signet").address, "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx");
  assert.equal(inspectScriptPubKey(wpkh, "regtest").address, "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080");
});

test("every vector address is the same output as its scriptPubKey on its network", () => {
  for (const vector of PAIR_VECTORS) {
    const result = compareAddressWithScript(vector.address, vector.hex, vector.network);
    // The address check refuses version 1 addresses that are not Taproot
    // (the bc1pfeessrawgf test above), so those reach no comparison.
    const nonTaprootV1 = vector.kind === "witness-unknown" && vector.version === 1;
    assert.equal(result.state, nonTaprootV1 ? "no-address" : "same", vector.address);
  }
});

test("a different script, or an address that does not decode, is never called the same", () => {
  const wpkhAddress = "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4";
  // The P2WSH program from BIP-350 is a different output.
  assert.equal(compareAddressWithScript(wpkhAddress, "00201863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262", "mainnet").state, "different");
  // Another P2WPKH program of the same length (key_io_valid.json) is a different output.
  assert.equal(compareAddressWithScript(wpkhAddress, "00146100fc6343edc8c874496cb2f5bbfec88ea9b77c", "mainnet").state, "different");
  // BIP-350: one 32-byte program as v0 (P2WSH) and as v1 (P2TR) is two outputs.
  assert.equal(compareAddressWithScript("tb1qqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesrxh6hy", "5120000000c4a5cad46221b2a187905e5266362b99d5e91c6ce24d165dab93e86433", "testnet").state, "different");
  // Same 20 bytes in a P2PKH template are a different output.
  assert.equal(compareAddressWithScript(wpkhAddress, "76a914751e76e8199196d454941c45d1b3a323f1433bd688ac", "mainnet").state, "different");
  // An OP_RETURN script never equals an address.
  assert.equal(compareAddressWithScript(wpkhAddress, "6a0b68656c6c6f20776f726c64", "mainnet").state, "different");
  // BIP-350 invalid addresses never reach a comparison.
  for (const address of [
    "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqh2y7hd",
    "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kemeawh",
    "BC1QR508D6QEJXTDG4Y5R3ZARVARYV98GJ9P",
    "bc1pw5dgrnzv",
    "BC130XLXVLHEMJA6C4DQV22UAPCTQUPFHLXM9H8Z3K2E72Q4K9HCZ7VQ7ZWS8R",
  ]) {
    assert.equal(compareAddressWithScript(address, "512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798", "mainnet").state, "no-address", address);
  }
  // A truncated P2WPKH script is a different (non-standard) output.
  assert.equal(compareAddressWithScript(wpkhAddress, "0014751e", "mainnet").state, "different");
  // Refused hex never reaches a comparison.
  assert.equal(compareAddressWithScript(wpkhAddress, "0014751", "mainnet").state, "no-script");
});

test("an address for another network is reported as the wrong network, not the same", () => {
  const mainnet = PAIR_VECTORS.find((vector) => vector.address === "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0");
  for (const network of ["testnet", "signet", "regtest"]) {
    const result = compareAddressWithScript(mainnet.address, mainnet.hex, network);
    assert.equal(result.state, "wrong-network", network);
    assert.equal(result.addressNetwork, "mainnet");
  }
  const testnet = "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7";
  const testnetHex = "00201863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262";
  assert.equal(compareAddressWithScript(testnet, testnetHex, "mainnet").state, "wrong-network");
  assert.equal(compareAddressWithScript(testnet, testnetHex, "regtest").state, "wrong-network");
  assert.equal(compareAddressWithScript(testnet, testnetHex, "signet").state, "same");
  // A Base58 testnet address is valid on testnet, signet and regtest alike.
  const regtestPkh = "n4fajahJrAuKbN7uNsKjLjQkz9Qn5ewJXQ";
  const regtestHex = "76a914fdeca3b08e38af53d7c4c60e3ad208ce5066441088ac";
  for (const network of ["testnet", "signet", "regtest"]) {
    assert.equal(compareAddressWithScript(regtestPkh, regtestHex, network).state, "same", network);
  }
  assert.equal(compareAddressWithScript(regtestPkh, regtestHex, "mainnet").state, "wrong-network");
});

test("the panel shows the decoded script, its address and the comparison state", () => {
  const ui = setupWithNetwork("mainnet");
  // The script field alone leaves the address panel as it was.
  assert.equal(ui.state("address-check-script-result"), "empty");
  ui.script("512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
  assert.equal(ui.state("address-check-script-result"), "valid");
  assert.equal(ui.text("address-check-script-summary"), "tr");
  assert.equal(ui.text("address-check-script-data-value"), "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
  assert.equal(ui.text("address-check-script-address-value"), "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0");
  assert.equal(ui.state("address-check-compare"), "empty");
  assert.equal(ui.text("address-check-compare"), "");

  ui.address("bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0");
  assert.equal(ui.state("address-check-compare"), "same");
  assert.notEqual(ui.text("address-check-compare"), "");
  // The address part of the panel is unchanged by the comparison.
  assert.equal(ui.text("address-check-summary"), "tr|mainnet");

  ui.address("BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4");
  assert.equal(ui.state("address-check-compare"), "different");
  assert.notEqual(ui.text("address-check-compare"), "");

  ui.setNetwork("testnet");
  assert.equal(ui.state("address-check-compare"), "wrong-network");
  assert.notEqual(ui.text("address-check-compare"), "");
  assert.ok(ui.text("address-check-script-address-value").startsWith("tb1p"));

  ui.view.clear();
  assert.equal(ui.doc.getElementById("address-check-script-input").value, "");
  assert.equal(ui.state("address-check-script-result"), "empty");
  assert.equal(ui.state("address-check-compare"), "empty");
  assert.equal(ui.doc.getElementById("address-check-script-result").textContent, "");
});

test("the panel flags future witness versions and gives no address for OP_RETURN or bad hex", () => {
  const ui = setupWithNetwork("mainnet");
  ui.script("5210751e76e8199196d454941c45d1b3a323");
  assert.equal(ui.state("address-check-script-result"), "unknown");
  assert.equal(ui.text("address-check-script-address-value"), "bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs");
  assert.notEqual(ui.text("address-check-script-warning"), "");

  ui.script("6a0b68656c6c6f20776f726c64");
  assert.equal(ui.state("address-check-script-result"), "no-address");
  assert.equal(ui.text("address-check-script-warning"), "");
  assert.equal(ui.text("address-check-script-address-value"), "");
  assert.notEqual(ui.text("address-check-script-address"), "");

  for (const bad of ["0014751", "00zz", "ab".repeat(10001)]) {
    ui.script(bad);
    assert.equal(ui.state("address-check-script-result"), "invalid");
    assert.notEqual(ui.text("address-check-script-error"), "");
    assert.equal(ui.text("address-check-script-address-value"), "");
    assert.equal(ui.text("address-check-script-summary"), "");
  }
});

test("a private key pasted as hex is cleared and refused", () => {
  const ui = setupWithNetwork("mainnet");
  ui.script("0014751e76e8199196d454941c45d1b3a323f1433bd6");
  ui.address("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4");
  assert.equal(ui.state("address-check-compare"), "same");
  for (const secret of [
    "0c28fca386c7a227600b2fe50b7cae11ec86d3bf1fbe471be89827e19d72aa1d",
    WIF,
    PHRASE,
  ]) {
    ui.script(secret);
    assert.equal(ui.doc.getElementById("address-check-script-input").value, "");
    assert.equal(ui.state("address-check-script-result"), "private-key");
    assert.notEqual(ui.text("address-check-script-refusal"), "");
    assert.equal(ui.text("address-check-script-summary"), "");
    assert.equal(ui.state("address-check-compare"), "empty");
    assert.equal(ui.doc.getElementById("address-check-script-result").textContent, ui.text("address-check-script-refusal"));
  }
});

test("script hex split by whitespace is screened as one script, not as a 32-byte key", () => {
  const ui = setupWithNetwork("mainnet");
  // The BIP-350 P2TR vector pasted with the witness version apart from its program.
  ui.script("5120 79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
  assert.equal(ui.state("address-check-script-result"), "valid");
  assert.equal(ui.text("address-check-script-address-value"), "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0");
  // A bare 32-byte key is still refused, also when split across lines.
  ui.script("0c28fca386c7a227600b2fe50b7cae11\nec86d3bf1fbe471be89827e19d72aa1d");
  assert.equal(ui.state("address-check-script-result"), "private-key");
  assert.equal(ui.doc.getElementById("address-check-script-input").value, "");
  ui.script(`0x${"0c28fca386c7a227600b2fe50b7cae11ec86d3bf1fbe471be89827e19d72aa1d"}`);
  assert.equal(ui.state("address-check-script-result"), "private-key");
});

test("a seed phrase of hex-letter words is refused, not read as compacted script hex", () => {
  const ui = setupWithNetwork("mainnet");
  // Both are checksum-valid English BIP39 phrases (checked with @scure/bip39)
  // whose words use only a-f, so dropping the spaces leaves hex: 37 characters
  // (odd) and 38 characters (an even length that is not a compact-seed size).
  for (const phrase of [
    "add add add add add add add add add add add fade",
    "beef dad fee add add add fee dad add fee add face",
  ]) {
    assert.equal(validateMnemonic(phrase, english), true, phrase);
    ui.script(phrase);
    assert.equal(ui.state("address-check-script-result"), "private-key", phrase);
    assert.equal(ui.doc.getElementById("address-check-script-input").value, "", phrase);
    assert.equal(ui.text("address-check-script-summary"), "", phrase);
  }
});

test("witness scripts of 16 to 32 bytes are inspected, while keys and seed entropy of those sizes are refused", () => {
  const ui = setupWithNetwork("mainnet");
  // Public scripts whose hex is 32, 40, 48, 56 or 64 characters: each is
  // <version opcode> <push of n-2 bytes> <program>, so it is an address template.
  const program = (bytes) => "00".repeat(bytes);
  for (const [script, state] of [
    [`520e${program(14)}`, "unknown"],
    [`5212${program(18)}`, "unknown"],
    [`5216${program(22)}`, "unknown"],
    [`521a${program(26)}`, "unknown"],
    [`511e${program(30)}`, "unknown"],
    [`601e${program(30)}`, "unknown"],
  ]) {
    ui.script(script);
    assert.equal(ui.state("address-check-script-result"), state, script);
    assert.equal(ui.doc.getElementById("address-check-script-input").value, script, script);
    assert.notEqual(ui.text("address-check-script-summary"), "", script);
  }
  // A v0 program of 18 bytes is a template with no address, and is not a seed.
  ui.script(`0012${program(18)}`);
  assert.notEqual(ui.state("address-check-script-result"), "private-key");
  assert.notEqual(ui.text("address-check-script-summary"), "");
  // BIP39 vector entropies (16, 24, 32 bytes) and the BIP340 vector 1 secret
  // key are not script templates, so they are still cleared and refused.
  for (const secret of [
    "7f".repeat(16),
    "80".repeat(24),
    "ff".repeat(32),
    "B7E151628AED2A6ABF7158809CF4F3C762E7160F38B4DA56A784D9045190CFEF",
    "7f7f7f7f 7f7f7f7f 7f7f7f7f 7f7f7f7f",
  ]) {
    ui.script(secret);
    assert.equal(ui.state("address-check-script-result"), "private-key", secret);
    assert.equal(ui.doc.getElementById("address-check-script-input").value, "", secret);
  }
});

test("hex that holds a whole key token, or a standard SeedQR shaped like a script template, is refused", () => {
  const ui = setupWithNetwork("mainnet");
  // The Bitcoin wiki WIF example key and the BIP340 vector 1 secret key: two
  // keys on two lines, and one key followed by one more byte, are not one script.
  const key = "0c28fca386c7a227600b2fe50b7cae11ec86d3bf1fbe471be89827e19d72aa1d";
  const bip340 = "B7E151628AED2A6ABF7158809CF4F3C762E7160F38B4DA56A784D9045190CFEF";
  // A checksum-valid English BIP39 phrase (checked with @scure/bip39) whose
  // first word has index 16. Standard SeedQR writes each word index as four
  // digits, so it starts 0016: OP_0 and a 22-byte push, the shape of a 24-byte
  // witness version 0 script.
  const phrase = "acoustic abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon accident";
  assert.equal(validateMnemonic(phrase, english), true);
  const seedQr = phrase.split(" ").map((word) => String(english.indexOf(word)).padStart(4, "0")).join("");
  assert.equal(seedQr.length, 48);
  for (const secret of [`${key}\n${bip340}`, `${key} 00`, seedQr]) {
    ui.script(secret);
    assert.equal(ui.state("address-check-script-result"), "private-key", secret);
    assert.equal(ui.doc.getElementById("address-check-script-input").value, "", secret);
    assert.equal(ui.text("address-check-script-summary"), "", secret);
  }
});

test("single-character edits reach every complete address template without a premature verdict", () => {
  for (const { network, address, hex, version, kind } of PAIR_VECTORS) {
    const ui = setupWithNetwork(network);
    ui.address(address);
    const field = ui.doc.getElementById("address-check-script-input");
    for (const [index, data] of Array.from(hex).entries()) {
      field.value += data;
      field.dispatchEvent({ type: "input", target: field, inputType: "insertText", data });
      assert.equal(field.value, hex.slice(0, index + 1), address);
      if (index + 1 < hex.length) assert.equal(ui.state("address-check-compare"), "empty");
    }
    assert.equal(ui.state("address-check-compare"), version === 1 && kind === "witness-unknown" ? "unsupported" : "same");
    field.value = hex.slice(0, -1);
    field.dispatchEvent({ type: "input", target: field, inputType: "deleteContentBackward" });
    assert.equal(ui.state("address-check-compare"), "empty");
    assert.equal(ui.text("address-check-script-address-value"), "");
  }
});

test("a partial template at an entropy length is screened on blur and immediately on bulk input", () => {
  const ui = setupWithNetwork();
  const field = ui.doc.getElementById("address-check-script-input");
  const partial = PAIR_VECTORS[0].hex.slice(0, 32);
  for (const [inputType, single] of [["insertText", true], ["insertFromPaste", false], ["insertFromDrop", false], ["insertText", false]]) {
    field.value = partial;
    field.dispatchEvent({ type: "input", target: field, inputType, data: single ? partial.at(-1) : partial });
    if (single) {
      assert.equal(field.value, partial);
      assert.equal(ui.text("address-check-script-summary"), "");
      field.dispatchEvent({ type: "blur", target: field });
    }
    assert.equal(ui.state("address-check-script-result"), "private-key");
    assert.equal(field.value, "");
  }
});

test("non-Taproot v1 text has an explicit comparison limit and never supplies a QR", () => {
  const ui = setupWithNetwork();
  ui.script("51024e73");
  assert.equal(ui.text("address-check-script-address-value"), "bc1pfeessrawgf");
  ui.address("bc1pfeessrawgf");
  assert.equal(ui.state("address-check-compare"), "unsupported");
  assert.notEqual(ui.text("address-check-compare"), "");
  assert.equal(ui.doc.querySelector("[data-test-address-qr]"), null);
  ui.address("bc1pfeessrawgq");
  assert.equal(ui.state("address-check-compare"), "empty");
  assert.equal(ui.text("address-check-compare"), "");
});

test("the script comparison ships only in preview builds", () => {
  const shell = readFileSync(new URL("../src/shell.html", import.meta.url), "utf8");
  assert.ok(applyPreviewBlocks(shell, true).includes('id="address-check-host"'));
  assert.ok(!applyPreviewBlocks(shell, false).includes('id="address-check-host"'));
  const app = readFileSync(new URL("../src/js/app.js", import.meta.url), "utf8");
  const bind = app.match(/function hodlBindAddressCheck\(\) \{[\s\S]*?\n\}/)?.[0] ?? "";
  assert.match(bind, /^function hodlBindAddressCheck\(\) \{\n  if \(typeof __ENTROPYLAB_PREVIEW__ !== "undefined" && __ENTROPYLAB_PREVIEW__\) \{/);
  assert.match(bind, /network: \(\) => hodlNetworkChoice/);
  const release = readFileSync(new URL("../entropylab.html", import.meta.url), "utf8");
  assert.ok(!release.includes("address-check-script-input"));
});
