// Tests for the Lightning invoice/offer card (#ln-inv-card): the shell
// markup, BOLT11 and BOLT12 rendering, the payment-secret reveal, the
// wrong-chain banner, escaping, refusals, clearing, and the QR wiring.
// Run with `npm test`.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { toWords } from "../src/js/bech32.js";
import { hex } from "../src/js/coders.js";
import { secp256k1Ready } from "../src/js/secp256k1.js";
import { hodlInitLn, hodlLnWipeMem, lnInvNetworkName, hodlLnInvRenderResult, lnOfferAmount, lnOfferAmountHtml, lnBolt12InvoiceAmounts } from "../src/js/lightning.js";
import * as lightning from "../src/js/lightning.js";
import { bolt12Decode } from "../src/js/bolt12.js";
import { bolt11Decode } from "../src/js/bolt11.js";
import { MiniDocument } from "./mini-dom.mjs";

await secp256k1Ready;

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const read = (path) => readFileSync(join(root, path), "utf8");
const shell = read("src/shell.html");
const appSource = read("src/js/app.js");

// BOLT11 spec example: "Please send $3 for a cup of coffee to the same peer,
// within one minute". Node id, payment hash and secret are the spec's
// published values (test/bolt11.test.mjs).
const COFFEE = "lnbc2500u1pvjluezsp5zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygspp5qqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqypqdq5xysxxatsyp3k7enxv4jsxqzpu9qrsgquk0rl77nj30yxdy8j9vdx85fkpmdla2087ne0xh8nhedh8w27kyke0lp53ut353s06fv3qfegext0eh0ymjpf39tuven09sam30g4vgpfna3rh";
const COFFEE_NODE_ID = "03e7156ae33b0a208d0744199163177e909e80176e55d97a2f221ede0f934dd9ad";
const COFFEE_PAYMENT_HASH = "0001020304050607080900010203040506070809000102030405060708090102";
const COFFEE_SECRET = "1111111111111111111111111111111111111111111111111111111111111111";

// BOLT11 spec example: the corrupted-checksum invoice (test/bolt11.test.mjs).
const BAD_CHECKSUM = "lnbc2500u1pvjluezpp5qqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqypqdpquwpc4curk03c9wlrswe78q4eyqc7d8d0xqzpuyk0sg5g70me25alkluzd2x62aysf2pyy8edtjeevuv4p2d5p76r4zkmneet7uvyakky2zr4cusd45tftc9c5fh0nnqpnl2jfll544esqchsrnt";

// BOLT12 spec offer (test/bolt12.test.mjs): amount, description, issuer id.
const OFFER = "lno1pqps7sjqpgtyzm3qv4uxzmtsd3jjqer9wd3hy6tsw35k7msjzfpy7nz5yqcnygrfdej82um5wf5k2uckyypwa3eyt44h6txtxquqh7lz5djge4afgfjn7k4rgrkuag0jsd5xvxg";

// BOLT12 spec offer with one blinded path (test/bolt12.test.mjs).
const OFFER_ONE_PATH = "lno1pgx9getnwss8vetrw3hhyucs5ypjgef743p5fzqq9nqxh0ah7y87rzv3ud0eleps9kl2d5348hq2k8qzqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgqpqqqqqqqqqqqqqqqqqqqqqqqqqqqzqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqqzq3zyg3zyg3zyg3vggzamrjghtt05kvkvpcp0a79gmy3nt6jsn98ad2xs8de6sl9qmgvcvs";

// BOLT12 spec testnet offer (test/bolt12.test.mjs): chains = [testnet].
const OFFER_TESTNET = "lno1qgsyxjtl6luzd9t3pr62xr7eemp6awnejusgf6gw45q75vcfqqqqqqq2p32x2um5ypmx2cm5dae8x93pqthvwfzadd7jejes8q9lhc4rvjxd022zv5l44g6qah82ru5rdpnpj";

const PUBKEY = "02eec7245d6b7d2ccb30380bfbe2a3648cd7a942653f5aa340edcea1f283686619";

// The BIP39 test vector (test/lightning.test.mjs): a valid mnemonic for the
// derive-survives test.
const BIP39_VECTOR_WORDS = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

// A checksum-free BOLT12 encoder (the envelope has no checksum), so a
// description can carry attacker-controlled markup.
const BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const bech32Polymod = (values) => {
  const generator = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  let checksum = 1;
  for (const value of values) {
    const top = checksum >>> 25;
    checksum = ((checksum & 0x1ffffff) << 5) ^ value;
    for (let i = 0; i < 5; i++) if ((top >>> i) & 1) checksum ^= generator[i];
  }
  return checksum;
};
const bech32Encode = (hrp, data) => {
  const expanded = [];
  for (const char of hrp) expanded.push(char.charCodeAt(0) >> 5);
  expanded.push(0);
  for (const char of hrp) expanded.push(char.charCodeAt(0) & 31);
  const mod = bech32Polymod([...expanded, ...data, 0, 0, 0, 0, 0, 0]) ^ 1;
  const checksum = [];
  for (let i = 0; i < 6; i++) checksum.push((mod >>> (5 * (5 - i))) & 31);
  return `${hrp}1${[...data, ...checksum].map((value) => BECH32_CHARSET[value]).join("")}`;
};
const bigsize = (n) => {
  if (n < 0xfd) return [n];
  if (n <= 0xffff) return [0xfd, (n >> 8) & 0xff, n & 0xff];
  return [0xfe, (n >>> 24) & 0xff, (n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff];
};
const tlvBytes = (fields) => {
  const out = [];
  for (const [type, valueHex] of fields) {
    const value = hex.decode(valueHex);
    out.push(...bigsize(type), ...bigsize(value.length), ...value);
  }
  return new Uint8Array(out);
};
const encode = (hrp, fields) => hrp + "1" + toWords(tlvBytes(fields)).map((w) => BECH32_CHARSET[w]).join("");
const ESCAPE_OFFER = encode("lno", [
  [10, hex.encode(new TextEncoder().encode("<img src=x>"))],
  [22, PUBKEY],
]);

// The BOLT11 spec's amountless form: the same data part as COFFEE with the
// amount removed from the HRP. The test's own bech32 encoder (validated
// against BIP173 in test/lightning.test.mjs) recomputes the checksum, so the
// expected invoice does not come from the code under test.
const AMOUNTLESS_COFFEE = (() => {
  const sep = COFFEE.indexOf("1");
  const data = [...COFFEE.slice(sep + 1, -6)].map((c) => BECH32_CHARSET.indexOf(c));
  return bech32Encode("lnbc", data);
})();

// BOLT12 offer_chains are the genesis block hash in internal byte order
// (reversed from the displayed hash), per BOLT12 12-offer-encoding.md.
// Signet: 00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6
// Regtest: 0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206
const SIGNET_CHAIN = "f61eee3b63a380a477a063af32b2bbc97c9ff9f01f2c4225e973988108000000";
const REGTEST_CHAIN = "06226e46111a0b59caaf126043eb5bbf28c34f3a5e332a1fc7b2b73cf188910f";
const OFFER_SIGNET = encode("lno", [[2, SIGNET_CHAIN], [10, hex.encode(new TextEncoder().encode("signet offer"))], [22, PUBKEY]]);
const OFFER_REGTEST = encode("lno", [[2, REGTEST_CHAIN], [10, hex.encode(new TextEncoder().encode("regtest offer"))], [22, PUBKEY]]);

// The invoice card wired over a mini DOM. `#ln-go` is absent, so the node
// identity card is not initialized; the invoice card must still wire.
function invPage(network = "mainnet", qrSvg = () => "") {
  const page = new MiniDocument();
  globalThis.document = page;
  // The full Lightning card: the node identity controls are needed so
  // hodlInitLn wires the format/network change handlers and the derive path
  // that the invoice-survival tests exercise.
  page.body.innerHTML = '<select id="ln-format"><option value="aezeed" selected>aezeed · LND cipher seed</option><option value="bip39">BIP-39 · LDK (ldk-node)</option></select>'
    + '<label id="ln-network-field">Network<output id="ln-network-value"></output><span id="ln-network-note"></span></label>'
    + '<textarea id="ln-seed"></textarea><input id="ln-pass" type="password">'
    + '<button id="ln-go" type="button"></button><button id="ln-wipe" type="button"></button>'
    + '<p id="ln-session"></p><p id="ln-error"></p><div id="ln-out"></div>'
    + '<span id="ln-seed-help"></span>'
    + '<textarea id="ln-inv-input"></textarea>'
    + '<button id="ln-inv-decode" type="button"></button>'
    + '<button id="ln-inv-clear" type="button"></button>'
    + '<p id="ln-inv-error" class="err" role="alert"></p>'
    + '<div id="ln-inv-out" aria-live="polite"></div>';
  // The page network is the app's (hodlInspectorNetwork), not the LND
  // coin-type select: inject it the way app.js does.
  hodlInitLn({ journalLog() {}, copyIcon: () => "", qrSvg, pageNetwork: typeof network === "function" ? network : () => network });
  hodlLnWipeMem();
  return page;
}

const decode = (page, text) => {
  page.getElementById("ln-inv-input").value = text;
  page.getElementById("ln-inv-decode").click();
};

test("the invoice card ships in the shell after #ln-card, with its controls", () => {
  const order = ["ln-card", "ln-inv-card", "ln-inv-input", "ln-inv-decode", "ln-inv-clear", "ln-inv-error", "ln-inv-out"];
  let last = -1;
  for (const id of order) {
    const at = shell.indexOf(`id="${id}"`);
    assert.ok(at >= 0, `${id} is missing from the shell`);
    assert.ok(at > last, `${id} is out of order`);
    last = at;
  }
  const cardTag = shell.match(/<section[^>]*id="ln-inv-card"[^>]*>/)?.[0] || "";
  assert.ok(!/role="tabpanel"/.test(cardTag), "the card must not be a nested tabpanel");
  assert.ok(!/\shidden[\s>]/.test(cardTag), "the card must not carry hidden");
  assert.match(shell, /id="ln-inv-error"[^>]*role="alert"/);
  assert.match(shell, /id="ln-inv-out"[^>]*aria-live="polite"/);
});

test("the decoder card is a labelled tool whose heading comes first", () => {
  const cardTag = shell.match(/<section[^>]*id="ln-inv-card"[^>]*>/)?.[0] || "";
  assert.ok(cardTag, "the decoder card is in the shell");
  assert.match(cardTag, /aria-labelledby="ln-inv-heading"/, "the card must take its accessible name from its heading");
  const cardStart = shell.indexOf(cardTag);
  const cardEnd = shell.indexOf("</section>", cardStart);
  assert.ok(cardEnd > cardStart, "the decoder card is closed");
  const card = shell.slice(cardStart, cardEnd);
  const headingAt = card.indexOf('id="ln-inv-heading"');
  const labelAt = card.indexOf('for="ln-inv-input"');
  assert.ok(headingAt >= 0, "the decoder heading is missing");
  assert.ok(labelAt > headingAt, "the heading must come before the input label");
  // First element child: nothing but the opening <section …> tag precedes it.
  const firstChild = card.slice(card.indexOf(">") + 1).trimStart();
  assert.ok(firstChild.startsWith("<h2"), "the heading must be the card's first element child");
  assert.match(card, /<h2 id="ln-inv-heading">Decode an invoice or offer \(BOLT11 \/ BOLT12\)<\/h2>/);
});

test("the node-key heading sits between the decoder card and the hsm_secret upload", () => {
  const cardEnd = shell.indexOf("</section>", shell.indexOf('id="ln-inv-card"'));
  const keyAt = shell.indexOf('id="ln-key-heading"');
  const uploadAt = shell.indexOf('id="ln-hsm-upload"');
  assert.ok(cardEnd >= 0, "the decoder card is closed");
  assert.ok(keyAt > cardEnd, "the node-key heading must come after the decoder card");
  assert.ok(uploadAt > keyAt, "the node-key heading must come before the hsm_secret upload");
  assert.match(shell, /<h2 id="ln-key-heading">Derive a Lightning node key<\/h2>/);
});

test("the decoder input advertises the formats it accepts", () => {
  const inputTag = shell.match(/<textarea[^>]*id="ln-inv-input"[^>]*>/)?.[0] || "";
  assert.ok(inputTag, "the decoder input is in the shell");
  assert.match(inputTag, /\splaceholder="[^"]*"/, "the decoder input must carry a placeholder");
  assert.match(inputTag, /placeholder="[^"]*BOLT11[^"]*BOLT12[^"]*"/, "the placeholder must name both formats");
});

test("the tab intro names both tools and the BOLT formats", () => {
  const introStart = shell.indexOf('id="ln-tool-intro"');
  const introEnd = shell.indexOf('id="ln-card"');
  assert.ok(introStart >= 0 && introEnd > introStart, "the tab intro is in the shell");
  const intro = shell.slice(introStart, introEnd);
  assert.match(intro, /<h2>Lightning tools<\/h2>/);
  assert.match(intro, /Decode BOLT11 invoices and BOLT12 offers/);
  assert.doesNotMatch(intro, /Decode only\./);
});

test("the Lightning headings are not preview-gated", () => {
  // The headings are plain markup inside #ln-tool-intro and #ln-inv-card; no
  // preview gate sits between the tab intro and the hsm_secret upload, so a
  // release build keeps them.
  const start = shell.indexOf('id="ln-tool-intro"');
  const end = shell.indexOf('id="ln-hsm-upload"');
  assert.ok(start >= 0 && end > start, "the Lightning tab is in the shell");
  const region = shell.slice(start, end);
  assert.match(region, /<h2>Lightning tools<\/h2>/);
  assert.match(region, /<h2 id="ln-inv-heading">/);
  assert.match(region, /<h2 id="ln-key-heading">/);
  assert.doesNotMatch(region, /preview/i, "the headings must not sit inside a preview-gated block");
});

test("a BOLT11 invoice renders amount, payment hash, node id, and the signature state", () => {
  const page = invPage();
  try {
    decode(page, COFFEE);
    const out = page.getElementById("ln-inv-out");
    assert.equal(page.getElementById("ln-inv-error").textContent, "");
    const html = out.innerHTML;
    assert.ok(html.includes("0.0025"), "amount in BTC");
    assert.ok(html.includes("250000000"), "amount in msat");
    assert.ok(html.includes(COFFEE_PAYMENT_HASH), "payment hash");
    assert.ok(html.includes(COFFEE_NODE_ID), "recovered node id");
    assert.ok(out.querySelector('[data-ln-inv-state="signature"]'), "signature state line");
    assert.ok(html.includes('id="ln-inv-payment-hash"'), "payment hash copy button");
    assert.ok(html.includes('id="ln-inv-node-id"'), "node id copy button");
  } finally {
    delete globalThis.document;
  }
});

test("the payment secret stays hidden until #ln-inv-reveal is checked", () => {
  const page = invPage();
  try {
    decode(page, COFFEE);
    const out = page.getElementById("ln-inv-out");
    assert.ok(!out.textContent.includes(COFFEE_SECRET), "the secret is not rendered before reveal");
    const reveal = page.getElementById("ln-inv-reveal");
    assert.ok(reveal, "the reveal checkbox is rendered");
    reveal.checked = true;
    reveal.dispatchEvent({ type: "change" });
    assert.ok(out.textContent.includes(COFFEE_SECRET), "the secret is rendered after reveal");
    assert.ok(out.innerHTML.includes('id="ln-inv-payment-secret"'), "secret copy button");
  } finally {
    delete globalThis.document;
  }
});

test("a BOLT12 offer renders the offer kind, the published-key warning, and the signature state", () => {
  const page = invPage();
  try {
    decode(page, OFFER);
    const out = page.getElementById("ln-inv-out");
    assert.equal(page.getElementById("ln-inv-error").textContent, "");
    assert.ok(out.querySelector('[data-ln-inv-kind="offer"]'), "kind is offer");
    assert.ok(out.querySelector('[data-ln-inv-state="signature"]'), "signature state line");
    assert.ok(out.querySelector('[data-ln-inv-warning="published-key"]'), "published-key warning");
    assert.ok(out.innerHTML.includes('id="ln-inv-issuer-id"'), "issuer id copy button");
  } finally {
    delete globalThis.document;
  }
});

test("a blinded BOLT12 offer is marked blinded", () => {
  const page = invPage();
  try {
    decode(page, OFFER_ONE_PATH);
    const out = page.getElementById("ln-inv-out");
    assert.equal(page.getElementById("ln-inv-error").textContent, "");
    assert.ok(out.querySelector('[data-ln-inv-visibility="blinded"]'), "blinded visibility");
  } finally {
    delete globalThis.document;
  }
});

test("a testnet offer on a mainnet page shows the chain warning and still decodes", () => {
  const page = invPage("mainnet");
  try {
    decode(page, OFFER_TESTNET);
    const out = page.getElementById("ln-inv-out");
    assert.equal(page.getElementById("ln-inv-error").textContent, "");
    const warning = out.querySelector('[data-ln-inv-warning="chain"]');
    assert.ok(warning, "chain warning");
    assert.ok(warning.textContent.includes("testnet"), "names the invoice's chain");
    assert.ok(warning.textContent.includes("mainnet"), "names the page network");
    assert.ok(out.querySelector('[data-ln-inv-kind="offer"]'), "still decoded");
  } finally {
    delete globalThis.document;
  }
});

test("a mainnet BOLT11 invoice on a testnet page shows the network warning and still decodes", () => {
  const page = invPage("testnet");
  try {
    decode(page, COFFEE);
    const out = page.getElementById("ln-inv-out");
    assert.equal(page.getElementById("ln-inv-error").textContent, "");
    const warning = out.querySelector('[data-ln-inv-warning="network"]');
    assert.ok(warning, "network warning");
    assert.ok(warning.textContent.includes("mainnet"), "names the invoice's network");
    assert.ok(out.innerHTML.includes(COFFEE_PAYMENT_HASH), "still decoded");
  } finally {
    delete globalThis.document;
  }
});

test("a matching-chain BOLT11 invoice shows no network warning", () => {
  const page = invPage("mainnet");
  try {
    decode(page, COFFEE);
    const out = page.getElementById("ln-inv-out");
    assert.equal(page.getElementById("ln-inv-error").textContent, "");
    assert.equal(out.querySelector('[data-ln-inv-warning="network"]'), null, "a mainnet invoice on a mainnet page must not warn");
    assert.ok(out.innerHTML.includes(COFFEE_PAYMENT_HASH), "still decoded");
  } finally {
    delete globalThis.document;
  }
});

test("a matching-chain BOLT12 offer shows no chain warning", () => {
  const page = invPage("testnet");
  try {
    decode(page, OFFER_TESTNET);
    const out = page.getElementById("ln-inv-out");
    assert.equal(page.getElementById("ln-inv-error").textContent, "");
    assert.equal(out.querySelector('[data-ln-inv-warning="chain"]'), null, "a testnet offer on a testnet page must not warn");
    assert.ok(out.querySelector('[data-ln-inv-kind="offer"]'), "still decoded");
  } finally {
    delete globalThis.document;
  }
});

test("signet and regtest are not treated as mainnet", () => {
  const signet = invPage("signet");
  try {
    decode(signet, OFFER_SIGNET);
    assert.equal(signet.getElementById("ln-inv-error").textContent, "");
    assert.equal(signet.getElementById("ln-inv-out").querySelector('[data-ln-inv-warning="chain"]'), null, "a signet offer on a signet page must not warn");
  } finally {
    delete globalThis.document;
  }
  const mainnet = invPage("mainnet");
  try {
    decode(mainnet, OFFER_SIGNET);
    const out = mainnet.getElementById("ln-inv-out");
    const warning = out.querySelector('[data-ln-inv-warning="chain"]');
    assert.ok(warning, "a signet offer on a mainnet page must warn");
    assert.ok(warning.textContent.includes("signet"), "names the offer's chain");
    assert.ok(warning.textContent.includes("mainnet"), "names the page network");
  } finally {
    delete globalThis.document;
  }
  const regtest = invPage("regtest");
  try {
    decode(regtest, OFFER_REGTEST);
    assert.equal(regtest.getElementById("ln-inv-error").textContent, "");
    assert.equal(regtest.getElementById("ln-inv-out").querySelector('[data-ln-inv-warning="chain"]'), null, "a regtest offer on a regtest page must not warn");
  } finally {
    delete globalThis.document;
  }
});

test("without an injected page network the card compares against mainnet", () => {
  const page = new MiniDocument();
  globalThis.document = page;
  page.body.innerHTML = '<textarea id="ln-inv-input"></textarea>'
    + '<button id="ln-inv-decode" type="button"></button>'
    + '<button id="ln-inv-clear" type="button"></button>'
    + '<p id="ln-inv-error" class="err" role="alert"></p>'
    + '<div id="ln-inv-out" aria-live="polite"></div>';
  hodlInitLn({ journalLog() {}, copyIcon: () => "" });
  try {
    decode(page, COFFEE);
    assert.equal(page.getElementById("ln-inv-out").querySelector('[data-ln-inv-warning="network"]'), null, "a mainnet invoice must not warn on the default network");
  } finally {
    delete globalThis.document;
  }
});

test("an attacker-controlled description is escaped as text, not markup", () => {
  const page = invPage();
  try {
    decode(page, ESCAPE_OFFER);
    const out = page.getElementById("ln-inv-out");
    assert.equal(page.getElementById("ln-inv-error").textContent, "");
    assert.equal(out.querySelector("img"), null, "no element was created from the description");
    assert.ok(out.textContent.includes("<img src=x>"), "the description is shown as text");
  } finally {
    delete globalThis.document;
  }
});

test("a corrupted checksum shows a keyed error, no rows, and no echo of the input", () => {
  const page = invPage();
  try {
    decode(page, BAD_CHECKSUM);
    const error = page.getElementById("ln-inv-error").textContent;
    assert.ok(error.length > 0, "an error is shown");
    assert.ok(!error.includes(BAD_CHECKSUM), "the input is never echoed");
    assert.equal(page.getElementById("ln-inv-out").innerHTML, "", "no rows are rendered");
  } finally {
    delete globalThis.document;
  }
});

test("Clear empties the input, the output, the error, and the reveal state", () => {
  const page = invPage();
  try {
    decode(page, COFFEE);
    const reveal = page.getElementById("ln-inv-reveal");
    reveal.checked = true;
    reveal.dispatchEvent({ type: "change" });
    assert.ok(page.getElementById("ln-inv-out").innerHTML.length > 0);
    page.getElementById("ln-inv-clear").click();
    assert.equal(page.getElementById("ln-inv-input").value, "");
    assert.equal(page.getElementById("ln-inv-out").innerHTML, "");
    assert.equal(page.getElementById("ln-inv-error").textContent, "");
    // The reveal state is reset: decoding again hides the secret.
    decode(page, COFFEE);
    assert.ok(!page.getElementById("ln-inv-out").textContent.includes(COFFEE_SECRET));
  } finally {
    delete globalThis.document;
  }
});

test("decoding keeps the pasted invoice in the field", () => {
  const page = invPage();
  try {
    decode(page, COFFEE);
    assert.equal(page.getElementById("ln-inv-input").value, COFFEE, "the decode must not empty the field");
  } finally {
    delete globalThis.document;
  }
});

test("hodlLnWipeMem clears the pasted invoice, the output, and the error", () => {
  const page = invPage();
  try {
    decode(page, COFFEE);
    assert.equal(page.getElementById("ln-inv-input").value, COFFEE, "the pasted invoice is in the field");
    assert.ok(page.getElementById("ln-inv-out").innerHTML.length > 0);
    hodlLnWipeMem();
    assert.equal(page.getElementById("ln-inv-input").value, "", "the pasted invoice is gone");
    assert.equal(page.getElementById("ln-inv-out").innerHTML, "");
    assert.equal(page.getElementById("ln-inv-error").textContent, "");
  } finally {
    delete globalThis.document;
  }
});

test("a decoded invoice survives a format change", () => {
  const page = invPage();
  try {
    decode(page, COFFEE);
    assert.ok(page.getElementById("ln-inv-out").innerHTML.includes(COFFEE_PAYMENT_HASH));
    const format = page.getElementById("ln-format");
    format.value = "bip39";
    format.dispatchEvent({ type: "change" });
    assert.ok(page.getElementById("ln-inv-out").innerHTML.includes(COFFEE_PAYMENT_HASH), "the invoice survives a format change");
    assert.equal(page.getElementById("ln-inv-input").value, COFFEE, "the pasted invoice survives a format change");
  } finally {
    delete globalThis.document;
  }
});

test("a decoded invoice survives a network change and is re-rendered", () => {
  let qrCalls = 0;
  let network = "mainnet";
  const page = invPage(() => network, () => {
    qrCalls++;
    return '<svg id="qr-test"></svg>';
  });
  try {
    decode(page, COFFEE);
    assert.equal(qrCalls, 1, "the QR is rendered once on decode");
    network = "testnet";
    page.dispatchEvent(new Event("hodl:network-default"));
    assert.ok(page.getElementById("ln-inv-out").innerHTML.includes(COFFEE_PAYMENT_HASH), "the invoice survives a network change");
    assert.equal(qrCalls, 2, "the invoice card is re-rendered after the network change");
  } finally {
    delete globalThis.document;
  }
});

test("a page network change re-renders the invoice card's warning", () => {
  let network = "mainnet";
  const page = invPage(() => network);
  try {
    decode(page, COFFEE);
    assert.equal(page.getElementById("ln-inv-out").querySelector('[data-ln-inv-warning="network"]'), null, "no warning on mainnet");
    network = "testnet";
    page.dispatchEvent(new Event("hodl:network-default"));
    const warning = page.getElementById("ln-inv-out").querySelector('[data-ln-inv-warning="network"]');
    assert.ok(warning, "the warning follows the page network");
  } finally {
    delete globalThis.document;
  }
});

test("the invoice card's copy controls use the shared clipboard pattern", () => {
  const page = invPage();
  try {
    decode(page, COFFEE);
    const out = page.getElementById("ln-inv-out");
    assert.equal(out.querySelector('[data-copy]'), null, "a hand-made data-copy button is still rendered");
    assert.ok(out.querySelector('[data-public-value]'), "the public values do not use the shared copy pattern");
    assert.ok(out.querySelector('[data-copy-field]'), "the public values do not use the shared copy field");
    const reveal = page.getElementById("ln-inv-reveal");
    reveal.checked = true;
    reveal.dispatchEvent(new Event("change"));
    assert.ok(out.querySelector('[data-private-value]'), "the payment secret is not on the private-value pattern");
    assert.equal(out.querySelector('[data-copy]'), null, "the payment secret still uses a hand-made data-copy button");
  } finally {
    delete globalThis.document;
  }
});

test("an amountless invoice renders the payer-chooses amount for null and undefined", () => {
  const page = invPage();
  try {
    const decoded = bolt11Decode(AMOUNTLESS_COFFEE);
    assert.ok(decoded.amountMsat === null || decoded.amountMsat === undefined, "the decoder reports no amount");
    // Both shapes take the same no-amount branch: identical output, and no
    // "null", "undefined" or "NaN" formatted as an amount.
    const rendered = [null, undefined].map((amountMsat) => {
      hodlLnInvRenderResult({ ...decoded, amountMsat, text: AMOUNTLESS_COFFEE });
      return page.getElementById("ln-inv-out").innerHTML;
    });
    assert.equal(rendered[0], rendered[1], "null and undefined amounts render differently");
    assert.doesNotMatch(page.getElementById("ln-inv-out").textContent, /\b(?:null|undefined|NaN)\b/, "a missing amount was formatted as a value");
  } finally {
    delete globalThis.document;
  }
});

test("a decoded invoice survives a derive", () => {
  const page = invPage();
  try {
    decode(page, COFFEE);
    page.getElementById("ln-format").value = "bip39";
    page.getElementById("ln-seed").value = BIP39_VECTOR_WORDS;
    page.getElementById("ln-go").onclick();
    assert.equal(page.getElementById("ln-error").textContent, "", "the derive reported an error");
    assert.ok(page.getElementById("ln-inv-out").innerHTML.includes(COFFEE_PAYMENT_HASH), "the invoice survives a derive");
  } finally {
    delete globalThis.document;
  }
});

test("a chainless BOLT12 offer is mainnet: it warns on a testnet page", () => {
  const page = invPage("testnet");
  try {
    decode(page, OFFER);
    const out = page.getElementById("ln-inv-out");
    assert.equal(page.getElementById("ln-inv-error").textContent, "");
    assert.ok(out.querySelector('[data-ln-inv-warning="chain"]'), "a chainless offer on a testnet page must warn");
  } finally {
    delete globalThis.document;
  }
});

test("a chainless BOLT12 offer is mainnet: it does not warn on a mainnet page", () => {
  const page = invPage("mainnet");
  try {
    decode(page, OFFER);
    const out = page.getElementById("ln-inv-out");
    assert.equal(page.getElementById("ln-inv-error").textContent, "");
    assert.equal(out.querySelector('[data-ln-inv-warning="chain"]'), null, "a chainless offer on a mainnet page must not warn");
  } finally {
    delete globalThis.document;
  }
});

test("a BOLT12 offer that lists testnet does not warn on a testnet page", () => {
  const page = invPage("testnet");
  try {
    decode(page, OFFER_TESTNET);
    const out = page.getElementById("ln-inv-out");
    assert.equal(page.getElementById("ln-inv-error").textContent, "");
    assert.equal(out.querySelector('[data-ln-inv-warning="chain"]'), null, "a testnet offer on a testnet page must not warn");
  } finally {
    delete globalThis.document;
  }
});

test("a signet offer on a testnet page warns (signet is not testnet)", () => {
  const page = invPage("testnet");
  try {
    decode(page, OFFER_SIGNET);
    const out = page.getElementById("ln-inv-out");
    assert.ok(out.querySelector('[data-ln-inv-warning="chain"]'), "a signet offer on a testnet page must warn");
  } finally {
    delete globalThis.document;
  }
});

test("a regtest offer on a testnet page warns (regtest is not testnet)", () => {
  const page = invPage("testnet");
  try {
    decode(page, OFFER_REGTEST);
    const out = page.getElementById("ln-inv-out");
    assert.ok(out.querySelector('[data-ln-inv-warning="chain"]'), "a regtest offer on a testnet page must warn");
  } finally {
    delete globalThis.document;
  }
});

test("the BOLT11 network comparison uses the page's vocabulary", () => {
  // The decoder and the page must agree on the network names. The page
  // vocabulary is mainnet/testnet/signet/regtest; the decoder may return an
  // alias (bitcoin, bc, tb, tbs, bcrt), which must normalize to the same.
  for (const [alias, expected] of [
    ["mainnet", "mainnet"],
    ["bitcoin", "mainnet"],
    ["bc", "mainnet"],
    ["testnet", "testnet"],
    ["tb", "testnet"],
    ["signet", "signet"],
    ["tbs", "signet"],
    ["regtest", "regtest"],
    ["bcrt", "regtest"],
  ]) {
    assert.equal(lnInvNetworkName(alias), expected, `${alias} normalizes to ${expected}`);
  }
  // Signet and regtest are not testnet: a signet or regtest invoice must
  // warn on a testnet page.
  assert.notEqual(lnInvNetworkName("signet"), "testnet");
  assert.notEqual(lnInvNetworkName("regtest"), "testnet");
});

test("the QR block renders the user's own pasted string", () => {
  let seen = null;
  const page = invPage("mainnet", (text) => {
    seen = text;
    return '<svg id="qr-test"></svg>';
  });
  try {
    decode(page, COFFEE);
    assert.equal(seen, COFFEE, "the QR input is the pasted string");
    assert.ok(page.getElementById("ln-inv-out").innerHTML.includes('id="qr-test"'), "the QR is on screen");
  } finally {
    delete globalThis.document;
  }
});

test("app.js injects the QR renderer and the page network into hodlInitLn", () => {
  assert.match(appSource, /hodlInitLn\(\{[^}]*qrSvg: hodlQrSvg/);
  assert.match(appSource, /hodlInitLn\(\{[^}]*pageNetwork: \(\) => hodlInspectorNetwork\(\)/);
});

// Red-team sweep of 0eed735 (lightning #5): with offer_currency, BOLT12's
// offer_amount counts that currency's smallest unit, not millisatoshi. The
// spec's own "$100.00 USD" offer read "10000 msat" (10 sats). Wording agreed
// by Claude, Astra, Fable and Grok.
test("a BOLT12 offer amount is read in its currency, scaled by ISO 4217", () => {
  assert.deepEqual(lnOfferAmount("10000"), { kind: "msat", value: "10000" }, "no currency: millisatoshi as before");
  assert.deepEqual(lnOfferAmount("10000", "USD"), { kind: "currency", value: "100.00", code: "USD" });
  assert.deepEqual(lnOfferAmount("5", "USD"), { kind: "currency", value: "0.05", code: "USD" });
  assert.deepEqual(lnOfferAmount("1000", "JPY"), { kind: "currency", value: "1000", code: "JPY" });
  assert.deepEqual(lnOfferAmount("1250", "KWD"), { kind: "currency", value: "1.250", code: "KWD" });
  assert.deepEqual(lnOfferAmount("12345", "CLF"), { kind: "currency", value: "1.2345", code: "CLF" });
  for (const code of ["XYZ", "XAU", "usd"]) {
    assert.deepEqual(lnOfferAmount("10000", code), { kind: "unknown", value: "10000", code }, `${code}: not in the ISO table, so not scaled`);
  }
});

test("an offer's own currency text never reaches the page unescaped", () => {
  for (const currency of ["<b>x</b>", "\"><img src=x>"]) {
    const html = lnOfferAmountHtml("1", currency);
    assert.ok(!/[<>"]/.test(html.replace(/&lt;|&gt;|&quot;|&amp;|&#39;/g, "")), currency);
  }
});

test("the BOLT12 spec's USD offer decodes to $100.00, not 10 sats", () => {
  // test/fixtures/bolt12-offers-test.json: "with currency", "amount is USD $100.00".
  const offer = "lno1qcp4256ypqpzwyq2p32x2um5ypmx2cm5dae8x93pqthvwfzadd7jejes8q9lhc4rvjxd022zv5l44g6qah82ru5rdpnpj";
  const { fields } = bolt12Decode(offer);
  assert.deepEqual(lnOfferAmount(fields.amount, fields.currency), { kind: "currency", value: "100.00", code: "USD" });
  assert.match(readFileSync(new URL("../src/js/lightning.js", import.meta.url), "utf8"), /lnOfferAmountHtml\(r\.fields\.amount, r\.fields\.currency\)/, "the offer view uses it");
});

test("lnBolt12QuantityAllowed enforces the offer's quantity rules", () => {
  // Namespace access keeps the unfixed source loadable: a missing helper is
  // then an assertion failure here, not a module-linking error before the tests.
  const quantityAllowed = (fields) => lightning.lnBolt12QuantityAllowed?.(fields);
  assert.doesNotThrow(() => quantityAllowed({}));
  const cases = [
    [{}, true, "both fields absent"],
    [{ quantity: "1" }, false, "a quantity without a maximum is not offered"],
    [{ quantityMax: "5" }, false, "a maximum without a quantity"],
    [{ quantity: "0", quantityMax: "5" }, false, "zero with a finite maximum"],
    [{ quantity: "0", quantityMax: "0" }, false, "zero with no maximum limit"],
    [{ quantity: "1", quantityMax: "5" }, true, "one is allowed"],
    [{ quantity: "5", quantityMax: "5" }, true, "the maximum itself is allowed"],
    [{ quantity: "6", quantityMax: "5" }, false, "one above the maximum"],
    [{ quantity: "1", quantityMax: "0" }, true, "maximum zero means no upper limit"],
    [{ quantity: "18446744073709551615", quantityMax: "0" }, true, "a full u64 with no upper limit"],
    [{ quantity: "18446744073709551615", quantityMax: "18446744073709551614" }, false, "2^64-1 against 2^64-2"],
    [{ quantity: "18446744073709551614", quantityMax: "18446744073709551615" }, true, "2^64-2 against 2^64-1"],
    [{ quantity: "x", quantityMax: "5" }, false, "a non-digit quantity"],
    [{ quantity: "1", quantityMax: "x" }, false, "a non-digit maximum"],
    [{ quantity: "18446744073709551616", quantityMax: "0" }, false, "a quantity above tu64"],
    [{ quantity: "1", quantityMax: "18446744073709551616" }, false, "a maximum above tu64"],
  ];
  for (const [fields, expected, label] of cases) {
    assert.equal(quantityAllowed(fields), expected, label);
  }
});

// A BOLT12 invoice is paid its invoice_amount, not the offer_amount the offer
// names. BOLT12 (12-offer-encoding.md) says what the invoice's amount should
// be: invreq_amount_msat when the request carried one, else offer_amount ×
// invreq_quantity (1 when absent) — comparable only without offer_currency,
// when the offer amount is in millisatoshi. All expected values below are
// written out from those rules, not computed by the code under test.
test("lnBolt12InvoiceAmounts reads the invoice amount and the BOLT12-expected amount", () => {
  assert.deepEqual(lnBolt12InvoiceAmounts({ invoiceAmount: "1000" }), { invoiceMsat: "1000", expectedMsat: null, differs: false, offerMsat: null, request: null }, "no request amount and no offer amount: nothing to expect");
  assert.deepEqual(lnBolt12InvoiceAmounts({ invoiceAmount: "1000", amount: "1000" }), { invoiceMsat: "1000", expectedMsat: "1000", differs: false, offerMsat: "1000", request: null });
  assert.deepEqual(lnBolt12InvoiceAmounts({ invoiceAmount: "5000", amount: "1000" }), { invoiceMsat: "5000", expectedMsat: "1000", differs: true, offerMsat: "1000", request: null }, "an invoice above the offer's price differs");
  assert.deepEqual(lnBolt12InvoiceAmounts({ invoiceAmount: "3000", amount: "1000", quantity: "3" }), { invoiceMsat: "3000", expectedMsat: "3000", differs: false, offerMsat: "3000", request: null }, "the quantity scales the offer amount");
  assert.deepEqual(lnBolt12InvoiceAmounts({ invoiceAmount: "3000", amount: "1000", quantity: "2" }), { invoiceMsat: "3000", expectedMsat: "2000", differs: true, offerMsat: "2000", request: null });
  assert.deepEqual(lnBolt12InvoiceAmounts({ invoiceAmount: "7000", amount: "1000", amountMsat: "7000" }), { invoiceMsat: "7000", expectedMsat: "7000", differs: false, offerMsat: "1000", request: "above" }, "the request's amount wins over the offer's");
  assert.deepEqual(lnBolt12InvoiceAmounts({ invoiceAmount: "7000", amount: "1000", amountMsat: "6000" }), { invoiceMsat: "7000", expectedMsat: "6000", differs: true, offerMsat: "1000", request: "above" });
  assert.deepEqual(lnBolt12InvoiceAmounts({ invoiceAmount: "10000", amount: "10000", currency: "USD" }), { invoiceMsat: "10000", expectedMsat: null, differs: false, offerMsat: null, request: null }, "with offer_currency the offer amount is not msat and cannot be compared");
  assert.deepEqual(lnBolt12InvoiceAmounts({ invoiceAmount: "18446744073709551615", amount: "18446744073709551615" }), { invoiceMsat: "18446744073709551615", expectedMsat: "18446744073709551615", differs: false, offerMsat: "18446744073709551615", request: null }, "a full u64 must not lose precision");
  assert.deepEqual(lnBolt12InvoiceAmounts({}), { invoiceMsat: null, expectedMsat: null, differs: false, offerMsat: null, request: null }, "missing fields give null, not a throw");
  assert.deepEqual(lnBolt12InvoiceAmounts({ invoiceAmount: "abc" }), { invoiceMsat: null, expectedMsat: null, differs: false, offerMsat: null, request: null }, "a non-digit invoice amount is not an amount");
  assert.deepEqual(lnBolt12InvoiceAmounts({ invoiceAmount: "1000", amount: "x" }), { invoiceMsat: "1000", expectedMsat: null, differs: false, offerMsat: null, request: null }, "a non-digit offer amount cannot be expected");
  assert.deepEqual(lnBolt12InvoiceAmounts({ invoiceAmount: "1000", amount: "1000", quantity: "x" }), { invoiceMsat: "1000", expectedMsat: null, differs: false, offerMsat: null, request: null }, "a non-digit quantity cannot be expected");
});

test("lnBolt12InvoiceAmounts compares the request with the quantity-scaled offer price", () => {
  assert.deepEqual(lnBolt12InvoiceAmounts({ invoiceAmount: "3000", amount: "1000", quantity: "3", quantityMax: "3", amountMsat: "3000" }), { invoiceMsat: "3000", expectedMsat: "3000", differs: false, offerMsat: "3000", request: null }, "an equal request is neither above nor below");
  assert.deepEqual(lnBolt12InvoiceAmounts({ invoiceAmount: "3001", amount: "1000", quantity: "3", quantityMax: "3", amountMsat: "3001" }), { invoiceMsat: "3001", expectedMsat: "3001", differs: false, offerMsat: "3000", request: "above" });
  assert.deepEqual(lnBolt12InvoiceAmounts({ invoiceAmount: "2999", amount: "1000", quantity: "3", quantityMax: "3", amountMsat: "2999" }), { invoiceMsat: "2999", expectedMsat: "2999", differs: false, offerMsat: "3000", request: "below" });
  // 2^64 − 2 and 2^64 − 1 are distinct tu64 values but round to the same Number.
  assert.deepEqual(lnBolt12InvoiceAmounts({ invoiceAmount: "18446744073709551615", amount: "18446744073709551614", amountMsat: "18446744073709551615" }), { invoiceMsat: "18446744073709551615", expectedMsat: "18446744073709551615", differs: false, offerMsat: "18446744073709551614", request: "above" }, "adjacent full-u64 values must not round to equality");
  assert.deepEqual(lnBolt12InvoiceAmounts({ invoiceAmount: "18446744073709551614", amount: "18446744073709551615", amountMsat: "18446744073709551614" }), { invoiceMsat: "18446744073709551614", expectedMsat: "18446744073709551614", differs: false, offerMsat: "18446744073709551615", request: "below" }, "the full-u64 comparison works in both directions");
  assert.deepEqual(lnBolt12InvoiceAmounts({ invoiceAmount: "200", amount: "100", currency: "USD", amountMsat: "200" }), { invoiceMsat: "200", expectedMsat: "200", differs: false, offerMsat: null, request: null }, "a currency price has no msat offer amount to compare");
  assert.deepEqual(lnBolt12InvoiceAmounts({ invoiceAmount: "3000", amount: "1000", quantity: "x", amountMsat: "3000" }), { invoiceMsat: "3000", expectedMsat: "3000", differs: false, offerMsat: null, request: null }, "a malformed quantity prevents the request comparison");
  assert.deepEqual(lnBolt12InvoiceAmounts({ invoiceAmount: "3000", amount: "1000", quantity: "3" }), { invoiceMsat: "3000", expectedMsat: "3000", differs: false, offerMsat: "3000", request: null }, "without a request amount there is no request comparison");
});

test("lnBolt12InvoiceAmounts applies the quantity rules without hiding amount mismatches", () => {
  assert.deepEqual(lnBolt12InvoiceAmounts({ invoiceAmount: "1000", amount: "1000", quantity: "0", quantityMax: "0" }), { invoiceMsat: "1000", expectedMsat: null, differs: false, offerMsat: null, request: null }, "a zero quantity has no offer price");
  assert.deepEqual(lnBolt12InvoiceAmounts({ invoiceAmount: "1000", amount: "1000", quantity: "0", quantityMax: "0", amountMsat: "1000" }), { invoiceMsat: "1000", expectedMsat: "1000", differs: false, offerMsat: null, request: null }, "the request amount remains expected, but is not above a zero price");
  assert.deepEqual(lnBolt12InvoiceAmounts({ invoiceAmount: "6000", amount: "1000", quantity: "3", quantityMax: "2", amountMsat: "5000" }), { invoiceMsat: "6000", expectedMsat: "5000", differs: true, offerMsat: "3000", request: null }, "above the maximum: the mismatch stays and the request comparison goes");
  assert.deepEqual(lnBolt12InvoiceAmounts({ invoiceAmount: "2600", amount: "1000", quantity: "2", amountMsat: "2500" }), { invoiceMsat: "2600", expectedMsat: "2500", differs: true, offerMsat: "2000", request: null }, "a quantity the offer does not allow still prices the mismatch");
  assert.deepEqual(lnBolt12InvoiceAmounts({ invoiceAmount: "3001", amount: "1000", quantity: "3", quantityMax: "3", amountMsat: "3001" }), { invoiceMsat: "3001", expectedMsat: "3001", differs: false, offerMsat: "3000", request: "above" }, "a valid request above the offer price is unchanged");
  assert.deepEqual(lnBolt12InvoiceAmounts({ invoiceAmount: "2999", amount: "1000", quantity: "3", quantityMax: "3", amountMsat: "2999" }), { invoiceMsat: "2999", expectedMsat: "2999", differs: false, offerMsat: "3000", request: "below" }, "a valid request below the offer price is unchanged");
});

// A decoded BOLT12 invoice result for the renderer: the spec offer's fields
// (amount, description, issuer id) plus the invoice's own fields, driven
// through the file's existing render hook.
const lnInvoiceResult = (fields) => ({ kind: "bolt12", hrp: "lni", fields, unknownOddTypes: [], signaturePresent: true, text: "lni1qqqqqqqqqqqqqqqqqqqqqqqqqqqq" });

test("a BOLT12 invoice shows its own amount, moves the offer's to its own row, and warns on a mismatch", () => {
  const page = invPage();
  try {
    const fields = { ...bolt12Decode(OFFER).fields, amount: "1000", invoiceAmount: "5000" };
    hodlLnInvRenderResult(lnInvoiceResult(fields));
    const out = page.getElementById("ln-inv-out");
    const invoiceAmount = out.querySelector('[data-ln-inv-amount="invoice"]');
    assert.ok(invoiceAmount, "the invoice amount row is rendered");
    assert.ok(invoiceAmount.textContent.includes("5000"), "the invoice amount is the Amount row's value");
    const offerAmount = out.querySelector('[data-ln-inv-amount="offer"]');
    assert.ok(offerAmount, "the offer amount keeps its own row");
    assert.ok(offerAmount.textContent.includes("1000"), "the offer amount row shows the offer's price");
    assert.ok(out.querySelector('[data-ln-inv-warning="amount-differs"]'), "an invoice above the offer's price warns");
  } finally {
    delete globalThis.document;
  }
});

test("a BOLT12 invoice whose amount matches the offer's shows both rows and no warning", () => {
  const page = invPage();
  try {
    const fields = { ...bolt12Decode(OFFER).fields, amount: "1000", invoiceAmount: "1000" };
    hodlLnInvRenderResult(lnInvoiceResult(fields));
    const out = page.getElementById("ln-inv-out");
    assert.ok(out.querySelector('[data-ln-inv-amount="invoice"]'), "the invoice amount row is rendered");
    assert.ok(out.querySelector('[data-ln-inv-amount="offer"]'), "the offer amount row is rendered");
    assert.equal(out.querySelector('[data-ln-inv-warning="amount-differs"]'), null, "matching amounts must not warn");
  } finally {
    delete globalThis.document;
  }
});

test("a BOLT12 invoice distinguishes requests above and below the offer price", () => {
  const page = invPage();
  try {
    const fields = { ...bolt12Decode(OFFER).fields, amount: "1000", quantity: "3", quantityMax: "3", invoiceAmount: "3001", amountMsat: "3001" };
    hodlLnInvRenderResult(lnInvoiceResult(fields));
    const out = page.getElementById("ln-inv-out");
    const above = out.querySelector('[data-ln-inv-note="request-above-offer"]');
    assert.ok(above, "a matching request above the offer price is noted");
    assert.ok(above.textContent.includes("3000"), "the note carries the quantity-scaled offer price");
    assert.equal(out.querySelector('[data-ln-inv-warning="request-below-offer"]'), null, "an above request is not below");

    hodlLnInvRenderResult(lnInvoiceResult({ ...fields, invoiceAmount: "2999", amountMsat: "2999" }));
    const below = out.querySelector('[data-ln-inv-warning="request-below-offer"]');
    assert.ok(below, "a matching request below the offer price warns");
    assert.ok(below.textContent.includes("3000"), "the warning carries the quantity-scaled offer price");
    assert.equal(out.querySelector('[data-ln-inv-note="request-above-offer"]'), null, "a below request is not above");

    hodlLnInvRenderResult(lnInvoiceResult({ ...fields, invoiceAmount: "3000", amountMsat: "3000" }));
    assert.equal(out.querySelector('[data-ln-inv-note="request-above-offer"]'), null, "an equal request has no above note");
    assert.equal(out.querySelector('[data-ln-inv-warning="request-below-offer"]'), null, "an equal request has no below warning");

    for (const [invoiceAmount, amountMsat, request] of [["3002", "3001", "above"], ["2998", "2999", "below"]]) {
      hodlLnInvRenderResult(lnInvoiceResult({ ...fields, invoiceAmount, amountMsat }));
      const differs = out.querySelector('[data-ln-inv-warning="amount-differs"]');
      assert.ok(differs, "the fixture's invoice and expected amounts differ");
      assert.equal(out.querySelector('[data-ln-inv-expected="request"]'), differs, "the request supplies the expected amount");
      const lineAttribute = request === "above" ? 'data-ln-inv-note="request-above-offer"' : 'data-ln-inv-warning="request-below-offer"';
      const line = out.querySelector(`[${lineAttribute}]`);
      assert.ok(line, `a differing invoice amount shows the ${request} line`);
      assert.ok(line.textContent.includes("3000"), "the line carries the quantity-scaled offer price");
      const oppositeSelector = request === "above" ? '[data-ln-inv-warning="request-below-offer"]' : '[data-ln-inv-note="request-above-offer"]';
      assert.equal(out.querySelector(oppositeSelector), null, "a differing invoice amount does not show the opposite line");
      const html = out.innerHTML;
      assert.ok(html.indexOf('data-ln-inv-warning="amount-differs"') < html.indexOf(lineAttribute), "the amount-differs warning is first");
    }
  } finally {
    delete globalThis.document;
  }
});

test("a BOLT12 invoice amount mismatch identifies the expected amount source", () => {
  const page = invPage();
  try {
    const fields = { ...bolt12Decode(OFFER).fields, amount: "10000" };
    const out = page.getElementById("ln-inv-out");
    const cases = [
      [{ invoiceAmount: "9000", amountMsat: "8000" }, "request", "below", "8000"],
      [{ invoiceAmount: "10000", amountMsat: "12000" }, "request", "above", "12000"],
      [{ invoiceAmount: "9000" }, "offer", null, "10000"],
      [{ invoiceAmount: "9000", amountMsat: "10000" }, "request", null, "10000"],
    ];
    for (const [invoiceFields, expectedSource, request, expectedAmount] of cases) {
      hodlLnInvRenderResult(lnInvoiceResult({ ...fields, ...invoiceFields }));
      const differs = out.querySelector('[data-ln-inv-warning="amount-differs"]');
      assert.ok(differs, "the invoice and expected amounts differ");
      assert.ok(differs.textContent.includes(expectedAmount), "the amount-differs warning contains the expected amount");
      if (request !== null) {
        assert.ok(!differs.textContent.includes("10000"), "the amount-differs warning does not contain the offer price");
      }
      assert.equal(out.querySelector(`[data-ln-inv-expected="${expectedSource}"]`), differs, `the expected amount comes from the ${expectedSource}`);
      assert.equal(out.querySelector('[data-ln-inv-note="request-above-offer"]') !== null, request === "above", "the above note follows the request against the offer");
      assert.equal(out.querySelector('[data-ln-inv-warning="request-below-offer"]') !== null, request === "below", "the below warning follows the request against the offer");
    }
  } finally {
    delete globalThis.document;
  }
});

test("a BOLT12 invoice without a readable amount has no request-against-offer line", () => {
  const page = invPage();
  try {
    const fields = { ...bolt12Decode(OFFER).fields, amount: "1000", quantity: "3", quantityMax: "3" };
    const out = page.getElementById("ln-inv-out");
    for (const [shape, invoiceFields] of [["absent", {}], ["malformed", { invoiceAmount: "x" }]]) {
      for (const [request, amountMsat] of [["above", "3001"], ["below", "2999"]]) {
        hodlLnInvRenderResult(lnInvoiceResult({ ...fields, ...invoiceFields, amountMsat }));
        assert.equal(out.querySelector('[data-ln-inv-note="request-above-offer"]'), null, `${shape} invoice amount, ${request} request: no above note`);
        assert.equal(out.querySelector('[data-ln-inv-warning="request-below-offer"]'), null, `${shape} invoice amount, ${request} request: no below warning`);
        assert.equal(out.querySelector('[data-ln-inv-amount="invoice"]'), null, `${shape} invoice amount, ${request} request: no invoice amount row`);
      }
    }
  } finally {
    delete globalThis.document;
  }
});

test("a BOLT12 invoice renders a quantity row only when the invoice carries one", () => {
  const page = invPage();
  try {
    const fields = { ...bolt12Decode(OFFER).fields, amount: "1000", quantity: "3", invoiceAmount: "3000" };
    hodlLnInvRenderResult(lnInvoiceResult(fields));
    const out = page.getElementById("ln-inv-out");
    const quantity = out.querySelector("[data-ln-inv-quantity]");
    assert.ok(quantity, "the invoice quantity is rendered");
    assert.equal(quantity.textContent, "3", "the quantity row shows its digits");
    const html = out.innerHTML;
    const offerAt = html.indexOf('data-ln-inv-amount="offer"');
    assert.ok(offerAt >= 0, "the offer amount row is rendered");
    assert.ok(html.indexOf("data-ln-inv-quantity") > offerAt, "the quantity row follows the offer amount row");

    const withoutQuantity = { ...fields, invoiceAmount: "1000" };
    delete withoutQuantity.quantity;
    hodlLnInvRenderResult(lnInvoiceResult(withoutQuantity));
    assert.equal(out.querySelector("[data-ln-inv-quantity]"), null, "no quantity row is rendered without a quantity");

    for (const hrp of ["lno", "lnr"]) {
      hodlLnInvRenderResult({ ...lnInvoiceResult(fields), hrp });
      assert.equal(out.querySelector("[data-ln-inv-quantity]"), null, `${hrp} does not get the invoice quantity row`);
    }
  } finally {
    delete globalThis.document;
  }
});

test("a BOLT12 invoice warns for every disallowed quantity and keeps amount warnings", () => {
  const page = invPage();
  try {
    const base = { ...bolt12Decode(OFFER).fields, amount: "1000", invoiceAmount: "1000" };
    const out = page.getElementById("ln-inv-out");
    const broken = [
      [{ quantity: "1" }, "quantity without a maximum"],
      [{ quantityMax: "5" }, "maximum without a quantity, hence no Quantity row"],
      [{ quantity: "0", quantityMax: "5" }, "zero with a finite maximum"],
      [{ quantity: "0", quantityMax: "0" }, "zero with no upper limit"],
      [{ quantity: "3", quantityMax: "2" }, "quantity above the maximum"],
    ];
    for (const [quantityFields, label] of broken) {
      hodlLnInvRenderResult(lnInvoiceResult({ ...base, ...quantityFields }));
      assert.ok(out.querySelector('[data-ln-inv-warning="quantity"]'), label);
    }

    hodlLnInvRenderResult(lnInvoiceResult({ ...base, quantity: "2", quantityMax: "2", invoiceAmount: "2000" }));
    assert.equal(out.querySelector('[data-ln-inv-warning="quantity"]'), null, "a valid quantity must not warn");

    hodlLnInvRenderResult(lnInvoiceResult(base));
    assert.equal(out.querySelector('[data-ln-inv-warning="quantity"]'), null, "an invoice with neither quantity field must not warn");

    hodlLnInvRenderResult(lnInvoiceResult({ ...base, quantity: "0", quantityMax: "0", invoiceAmount: "1", amountMsat: "1" }));
    assert.ok(out.querySelector('[data-ln-inv-warning="quantity"]'), "the zero quantity is called out");
    assert.equal(out.querySelector('[data-ln-inv-note="request-above-offer"]'), null, "zero is not an offer price to be above");
    assert.equal(out.querySelector('[data-ln-inv-warning="request-below-offer"]'), null, "zero is not an offer price to be below");

    hodlLnInvRenderResult(lnInvoiceResult({ ...base, quantity: "3", quantityMax: "2", invoiceAmount: "6000", amountMsat: "5000" }));
    assert.ok(out.querySelector('[data-ln-inv-warning="quantity"]'), "the excessive quantity is called out");
    assert.ok(out.querySelector('[data-ln-inv-warning="amount-differs"]'), "the quantity warning must not hide the amount mismatch");

    for (const hrp of ["lno", "lnr"]) {
      hodlLnInvRenderResult({ ...lnInvoiceResult({ ...base, quantity: "1" }), hrp });
      assert.equal(out.querySelector('[data-ln-inv-warning="quantity"]'), null, `${hrp} does not get the invoice quantity warning`);
    }
  } finally {
    delete globalThis.document;
  }
});

test("an empty invreq_quantity record decodes as zero and shows the quantity warning", () => {
  // One one-hop blinded path and one 28-byte payinfo record satisfy the
  // invoice decoder's required path/payinfo pairing. Type 86 has an empty
  // value, which BOLT1's truncated-u64 encoding defines as zero.
  const blindedPath = PUBKEY + PUBKEY + "01" + PUBKEY + "0000";
  const invoice = encode("lni", [
    [8, "03e8"],
    [20, "05"],
    [86, ""],
    [160, blindedPath],
    [162, "00".repeat(28)],
    [164, "01"],
    [168, "11".repeat(32)],
    [170, "03e8"],
    [176, PUBKEY],
  ]);
  assert.equal(bolt12Decode(invoice).fields.quantity, "0");
  const page = invPage();
  try {
    decode(page, invoice);
    assert.equal(page.getElementById("ln-inv-error").textContent, "");
    assert.ok(page.getElementById("ln-inv-out").querySelector('[data-ln-inv-warning="quantity"]'), "the decoded zero quantity warns");
  } finally {
    delete globalThis.document;
  }
});

test("a BOLT12 invoice for an amountless offer still shows its own amount", () => {
  const page = invPage();
  try {
    const fields = { ...bolt12Decode(OFFER).fields, invoiceAmount: "1000" };
    delete fields.amount;
    hodlLnInvRenderResult(lnInvoiceResult(fields));
    const out = page.getElementById("ln-inv-out");
    const invoiceAmount = out.querySelector('[data-ln-inv-amount="invoice"]');
    assert.ok(invoiceAmount, "the invoice amount row is rendered without an offer amount");
    assert.ok(invoiceAmount.textContent.includes("1000"), "the invoice amount is the Amount row's value");
    assert.equal(out.querySelector('[data-ln-inv-amount="offer"]'), null, "no offer amount row without an offer amount");
    assert.equal(out.querySelector('[data-ln-inv-warning="amount-differs"]'), null, "nothing to compare, no warning");
  } finally {
    delete globalThis.document;
  }
});

test("a BOLT12 offer keeps its single Amount row and none of the invoice hooks", () => {
  const page = invPage();
  try {
    const fields = { ...bolt12Decode(OFFER).fields, amount: "1000", invoiceAmount: "5000" };
    hodlLnInvRenderResult({ ...lnInvoiceResult(fields), hrp: "lno", text: OFFER });
    const out = page.getElementById("ln-inv-out");
    assert.equal(out.querySelector('[data-ln-inv-amount="invoice"]'), null, "an offer has no invoice amount row");
    assert.equal(out.querySelector('[data-ln-inv-amount="offer"]'), null, "an offer's amount row is not split out");
    assert.equal(out.querySelector('[data-ln-inv-warning="amount-differs"]'), null, "an offer never warns about the invoice amount");
  } finally {
    delete globalThis.document;
  }
});

test("the amount-not-compared line appears for a currency price unless the amounts differ", () => {
  const page = invPage();
  try {
    const fields = { ...bolt12Decode(OFFER).fields, amount: "10000", currency: "USD", invoiceAmount: "5000" };
    hodlLnInvRenderResult(lnInvoiceResult(fields));
    const out = page.getElementById("ln-inv-out");
    assert.ok(out.querySelector('[data-ln-inv-warning="amount-not-compared"]'), "an uncompared currency price must be called out");
    assert.equal(out.querySelector('[data-ln-inv-warning="amount-differs"]'), null, "nothing was compared, so this is not a mismatch");

    hodlLnInvRenderResult(lnInvoiceResult({ ...fields, amountMsat: "5000" }));
    assert.ok(out.querySelector('[data-ln-inv-warning="amount-not-compared"]'), "a matching request amount does not check the currency price");
    assert.equal(out.querySelector('[data-ln-inv-warning="amount-differs"]'), null, "the request amount equals the invoice amount");

    hodlLnInvRenderResult(lnInvoiceResult({ ...fields, amountMsat: "6000" }));
    assert.equal(out.querySelector('[data-ln-inv-warning="amount-not-compared"]'), null, "a differing request amount was still compared");
    assert.ok(out.querySelector('[data-ln-inv-warning="amount-differs"]'), "the mismatch warning remains");

    const noInvoiceAmountFields = { ...fields, amountMsat: "5000" };
    delete noInvoiceAmountFields.invoiceAmount;
    hodlLnInvRenderResult(lnInvoiceResult(noInvoiceAmountFields));
    assert.ok(out.querySelector('[data-ln-inv-warning="amount-not-compared"]'), "a request amount without an invoice amount still leaves the currency price unchecked");
    assert.equal(out.querySelector('[data-ln-inv-warning="amount-differs"]'), null, "without an invoice amount there is no mismatch");

    const bitcoinFields = { ...fields, amount: "5000" };
    delete bitcoinFields.currency;
    hodlLnInvRenderResult(lnInvoiceResult(bitcoinFields));
    assert.equal(out.querySelector('[data-ln-inv-warning="amount-not-compared"]'), null, "a bitcoin price is compared without an exchange rate");
    assert.equal(out.querySelector('[data-ln-inv-warning="amount-differs"]'), null, "the matching bitcoin amounts do not warn");

    hodlLnInvRenderResult(lnInvoiceResult({ ...bitcoinFields, amountMsat: "5000" }));
    assert.equal(out.querySelector('[data-ln-inv-warning="amount-not-compared"]'), null, "a bitcoin request amount is compared without an exchange rate");
    assert.equal(out.querySelector('[data-ln-inv-warning="amount-differs"]'), null, "the matching bitcoin request amount does not warn");

    const amountlessBitcoinFields = { ...fields };
    delete amountlessBitcoinFields.amount;
    delete amountlessBitcoinFields.currency;
    delete amountlessBitcoinFields.amountMsat;
    hodlLnInvRenderResult(lnInvoiceResult(amountlessBitcoinFields));
    assert.equal(out.querySelector('[data-ln-inv-warning="amount-not-compared"]'), null, "an amountless bitcoin offer has nothing to compare");
    assert.equal(out.querySelector('[data-ln-inv-warning="amount-differs"]'), null, "an amountless bitcoin offer has no mismatch");

    const invalidBitcoinFields = { ...fields, amount: "x" };
    delete invalidBitcoinFields.currency;
    delete invalidBitcoinFields.amountMsat;
    hodlLnInvRenderResult(lnInvoiceResult(invalidBitcoinFields));
    assert.equal(out.querySelector('[data-ln-inv-warning="amount-not-compared"]'), null, "a non-numeric bitcoin offer amount cannot be compared");
    assert.equal(out.querySelector('[data-ln-inv-warning="amount-differs"]'), null, "a non-numeric bitcoin offer amount has no mismatch");

    for (const hrp of ["lno", "lnr"]) {
      hodlLnInvRenderResult({ ...lnInvoiceResult(fields), hrp });
      assert.equal(out.querySelector('[data-ln-inv-warning="amount-not-compared"]'), null, `${hrp} is not an invoice`);
      assert.equal(out.querySelector('[data-ln-inv-warning="amount-differs"]'), null, `${hrp} has no invoice amount comparison`);
    }
  } finally {
    delete globalThis.document;
  }
});

test("the amount-not-compared line escapes the currency exactly once", () => {
  const page = invPage();
  try {
    const currency = "USD <img src=x> & Co";
    const fields = { ...bolt12Decode(OFFER).fields, amount: "10000", currency, invoiceAmount: "5000" };
    hodlLnInvRenderResult(lnInvoiceResult(fields));
    const out = page.getElementById("ln-inv-out");
    const warning = out.querySelector('[data-ln-inv-warning="amount-not-compared"]');
    assert.ok(warning, "the uncompared currency price is called out");
    assert.ok(warning.textContent.includes(currency), "the currency is shown as text, not double-escaped");
    assert.equal(out.querySelector("img"), null, "no element was created from the currency");
  } finally {
    delete globalThis.document;
  }
});
