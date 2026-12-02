// Compare recovery details (Verify tab, preview only) — view contract tests.
// Concrete wallet fixtures are published BIP-84/BIP-173/BIP-32 vectors, not
// values calculated by the view or by recovery-equivalence.js.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { MiniDocument } from "./mini-dom.mjs";
import { mountRecoveryEq } from "../src/js/recovery-eq-view.js";

const BIP84_MNEMONIC = "abandon ".repeat(11) + "about";
const BIP84_ZPUB =
  "zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs";
const BIP84_ADDR0 = "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu";
// BIP-173's published P2WPKH vector is not an address of the BIP-84 wallet.
const OTHER_ADDRESS = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
// BIP-32 test vector 1's master xprv: public test data, never a real secret.
const BIP32_XPRV =
  "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi";

function mountPanel() {
  const doc = new MiniDocument();
  const host = doc.createElement("div");
  doc.body.append(host);
  const saved = Object.getOwnPropertyDescriptor(globalThis, "document");
  Object.defineProperty(globalThis, "document", { configurable: true, writable: true, value: doc });
  let view;
  try {
    view = mountRecoveryEq(host);
  } finally {
    if (saved) Object.defineProperty(globalThis, "document", saved);
    else delete globalThis.document;
  }
  const byId = (id) => {
    const node = doc.getElementById(id);
    assert.ok(node, `missing #${id}`);
    return node;
  };
  return { view, byId };
}

function fill(panel, values) {
  for (const [id, value] of Object.entries(values)) panel.byId(id).value = value;
}

function compare(panel) {
  panel.byId("recovery-eq-compare").onclick();
}

function consistentRecords() {
  return {
    "recovery-eq-phrase": BIP84_MNEMONIC,
    "recovery-eq-extended": BIP84_ZPUB,
    "recovery-eq-address": BIP84_ADDR0,
  };
}

test("BIP-84 phrase + zpub + first receive address renders a match and its steps", () => {
  const panel = mountPanel();
  fill(panel, consistentRecords());
  assert.equal(panel.byId("recovery-eq-index").value, "0");
  compare(panel);
  const result = panel.byId("recovery-eq-result");
  const text = result.textContent;
  assert.equal(result.getAttribute("data-state"), "consistent");
  assert.ok(text.includes("Match. These records describe the same wallet."));
  assert.ok(text.includes("Compared: recovery phrase, extended public key, address."));
  assert.ok(text.includes("Account key: Match"));
  assert.ok(text.includes("Receive address: Match"));
  assert.ok(text.includes("Address compared at receive index 0 only."));
  assert.ok(text.endsWith("A match does not prove the backup is complete or that coins are there."));
});

test("a wrong address renders a mismatch at Receive address and the passphrase hint", () => {
  const panel = mountPanel();
  fill(panel, { ...consistentRecords(), "recovery-eq-address": OTHER_ADDRESS });
  compare(panel);
  const result = panel.byId("recovery-eq-result");
  const text = result.textContent;
  assert.equal(result.getAttribute("data-state"), "inconsistent");
  assert.ok(text.includes("Mismatch. These records do not describe the same wallet."));
  assert.ok(text.includes("First failed step: Receive address."));
  assert.ok(text.includes("Receive address: Mismatch"));
  assert.ok(text.includes("A wrong passphrase gives a different wallet. Check it first."));
});

test("one address is refused before any module verdict is rendered", () => {
  const panel = mountPanel();
  fill(panel, { "recovery-eq-address": BIP84_ADDR0 });
  compare(panel);
  const result = panel.byId("recovery-eq-result");
  assert.equal(result.getAttribute("data-state"), "error");
  assert.equal(result.textContent, "Enter at least two records.");
});

test("a passphrase without a recovery phrase is refused", () => {
  const panel = mountPanel();
  fill(panel, { "recovery-eq-passphrase": "TREZOR" });
  compare(panel);
  assert.equal(panel.byId("recovery-eq-result").textContent, "A passphrase needs a recovery phrase.");
});

test("an xprv in the extended-key field clears that field and is not compared", () => {
  const panel = mountPanel();
  fill(panel, { "recovery-eq-extended": BIP32_XPRV });
  compare(panel);
  assert.equal(panel.byId("recovery-eq-extended").value, "");
  const text = panel.byId("recovery-eq-result").textContent;
  assert.equal(text, "This is a private key. This field takes public records only. The field was cleared.");
  assert.ok(!text.includes(BIP32_XPRV));
});

test("neither matching nor mismatching results echo the phrase or passphrase", () => {
  const panel = mountPanel();
  fill(panel, consistentRecords());
  compare(panel);
  assert.ok(!panel.byId("recovery-eq-result").textContent.includes(BIP84_MNEMONIC));

  const passphrase = "TREZOR — never echo this exact passphrase";
  panel.byId("recovery-eq-passphrase").value = passphrase;
  compare(panel);
  const text = panel.byId("recovery-eq-result").textContent;
  assert.equal(panel.byId("recovery-eq-result").getAttribute("data-state"), "inconsistent");
  assert.ok(!text.includes(BIP84_MNEMONIC));
  assert.ok(!text.includes(passphrase));
});

test("an input edit clears the result and clear() empties every field and the result", () => {
  const panel = mountPanel();
  fill(panel, consistentRecords());
  compare(panel);
  const result = panel.byId("recovery-eq-result");
  assert.notEqual(result.textContent, "");

  const address = panel.byId("recovery-eq-address");
  address.value = OTHER_ADDRESS;
  address.oninput();
  assert.equal(result.textContent, "");
  assert.equal(result.getAttribute("data-state"), "empty");

  address.value = BIP84_ADDR0;
  compare(panel);
  assert.notEqual(result.textContent, "");
  const ids = [
    "recovery-eq-phrase", "recovery-eq-passphrase", "recovery-eq-extended",
    "recovery-eq-descriptor", "recovery-eq-address", "recovery-eq-index",
  ];
  for (const id of ids) panel.byId(id).value = "filled";
  panel.view.clear();
  for (const id of ids) assert.equal(panel.byId(id).value, "", id);
  assert.equal(result.textContent, "");
  assert.equal(result.getAttribute("data-state"), "empty");
});

test("conceal() hides secret records and unconceal restores their exact values", () => {
  const panel = mountPanel();
  const passphrase = "  TREZOR — exact passphrase  ";
  fill(panel, { ...consistentRecords(), "recovery-eq-passphrase": passphrase });
  compare(panel);
  const result = panel.byId("recovery-eq-result");
  assert.notEqual(result.getAttribute("data-state"), "empty");
  assert.equal(typeof panel.view.conceal, "function");

  panel.view.conceal();

  assert.equal(panel.byId("recovery-eq-phrase").value, "");
  assert.equal(panel.byId("recovery-eq-passphrase").value, "");
  assert.equal(panel.byId("recovery-eq-secret-records").hidden, true);
  assert.equal(result.hidden, true);
  assert.equal(panel.byId("recovery-eq-concealed").hidden, false);
  assert.equal(panel.byId("recovery-eq-extended").value, BIP84_ZPUB);

  panel.byId("recovery-eq-unconceal").onclick();

  assert.equal(panel.byId("recovery-eq-phrase").value, BIP84_MNEMONIC);
  assert.equal(panel.byId("recovery-eq-passphrase").value, passphrase);
  assert.equal(panel.byId("recovery-eq-secret-records").hidden, false);
  assert.equal(result.hidden, false);
  assert.equal(panel.byId("recovery-eq-concealed").hidden, true);
});

test("conceal() with empty secret fields is a no-op", () => {
  const panel = mountPanel();
  fill(panel, { "recovery-eq-address": BIP84_ADDR0 });
  compare(panel);
  const result = panel.byId("recovery-eq-result");
  assert.equal(result.getAttribute("data-state"), "error");

  panel.view.conceal();

  assert.ok(!panel.byId("recovery-eq-secret-records").hidden);
  assert.ok(!result.hidden);
  assert.equal(panel.byId("recovery-eq-concealed").hidden, true);
  assert.equal(panel.byId("recovery-eq-address").value, BIP84_ADDR0);
  assert.equal(result.getAttribute("data-state"), "error");
});

test("a passphrase alone is enough to conceal and restore the secret group", () => {
  const panel = mountPanel();
  panel.byId("recovery-eq-passphrase").value = "TREZOR";

  panel.view.conceal();

  assert.equal(panel.byId("recovery-eq-passphrase").value, "");
  assert.equal(panel.byId("recovery-eq-secret-records").hidden, true);
  assert.equal(panel.byId("recovery-eq-concealed").hidden, false);

  panel.byId("recovery-eq-unconceal").onclick();
  assert.equal(panel.byId("recovery-eq-phrase").value, "");
  assert.equal(panel.byId("recovery-eq-passphrase").value, "TREZOR");
});

test("clear() while concealed drops held values and the concealed block", () => {
  const panel = mountPanel();
  fill(panel, {
    "recovery-eq-phrase": BIP84_MNEMONIC,
    "recovery-eq-passphrase": "TREZOR",
  });
  panel.view.conceal();
  assert.equal(panel.byId("recovery-eq-concealed").hidden, false);

  panel.view.clear();

  assert.equal(panel.byId("recovery-eq-concealed").hidden, true);
  assert.equal(panel.byId("recovery-eq-secret-records").hidden, false);
  assert.equal(panel.byId("recovery-eq-result").hidden, false);
  assert.equal(panel.byId("recovery-eq-result").getAttribute("data-state"), "empty");
  assert.equal(panel.byId("recovery-eq-phrase").value, "");
  assert.equal(panel.byId("recovery-eq-passphrase").value, "");

  panel.byId("recovery-eq-unconceal").onclick();
  assert.equal(panel.byId("recovery-eq-phrase").value, "");
  assert.equal(panel.byId("recovery-eq-passphrase").value, "");
  assert.equal(panel.byId("recovery-eq-concealed").hidden, true);
});

test("app.js's private-value conceal block also conceals recovery details", () => {
  const source = readFileSync(new URL("../src/js/app.js", import.meta.url), "utf8");
  const block = source.match(/function hodlConcealPrivateValues\(options\) \{[\s\S]*?\n\}/);
  assert.ok(block, "missing hodlConcealPrivateValues");
  assert.match(block[0], /^  try \{ hodlRecoveryEq\?\.conceal\(\); \} catch \{\}$/m);
});
