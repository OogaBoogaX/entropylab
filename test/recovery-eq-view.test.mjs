// Compare recovery details (Verify tab, preview only) — view contract tests.
// BIP84_MNEMONIC, BIP84_ZPUB, BIP84_ADDR0, OTHER_ADDRESS, BIP32_XPRV,
// BIP32_XPUB and BIP39_24_MNEMONIC are published BIP-84/BIP-173/BIP-32/BIP-39
// vectors. BIP84_XPUB and BIP84_ADDR25 are derived from the published BIP-84
// mnemonic with the repo's HDKey, mnemonicToSeedSync and addressFor primitives;
// test/recovery-equivalence.test.mjs and the derivation suites pin those
// primitives to published vectors. No fixture is calculated by the view or by
// recovery-equivalence.js.
import { test } from "node:test";
import assert from "node:assert/strict";
import { performance } from "node:perf_hooks";
import { readFileSync } from "node:fs";
import { runInNewContext } from "node:vm";
import { bech32, bech32m } from "@scure/base";
import { MiniDocument } from "./mini-dom.mjs";
import { compareRecoveryArtifacts } from "../src/js/recovery-equivalence.js";
import { base58checkDecode, base58checkEncode } from "../src/js/base58.js";
import { HDKey } from "../src/js/hdkey.js";
import { mnemonicToSeedSync } from "../src/js/bip39.js";
import { addressFor, addressFromScript } from "../src/js/addresses.js";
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

// BIP-32 test vector 1's master xpub is public test data too.
const BIP32_XPUB =
  "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8";
// BIP-39's 256-bit zero-entropy vector is public test data too.
const BIP39_24_MNEMONIC = "abandon ".repeat(23) + "art";
// The BIP-84 wallet's receive address at index 25 is derived with the
// repo's already-pinned HD/address primitives, not the code under test.
const BIP84_ADDR25 = addressFor(
  "p2wpkh",
  HDKey.fromMasterSeed(mnemonicToSeedSync(BIP84_MNEMONIC))
    .derive("m/84'/0'/0'/0/25").publicKey,
  "mainnet",
);
// The same account as a Core xpub, for a descriptor the real module can use.
const BIP84_XPUB = HDKey.fromMasterSeed(mnemonicToSeedSync(BIP84_MNEMONIC))
  .derive("m/84'/0'/0'").neutered().publicExtendedKey;
// The same wallet's BIP-84 testnet account and first receive address, derived
// with the pinned HD/address primitives at m/84'/1'/0' and m/84'/1'/0'/0/0.
const TESTNET_VERSIONS = { private: 0x04358394, public: 0x043587cf };
const BIP84_TESTNET_TPUB = HDKey.fromMasterSeed(mnemonicToSeedSync(BIP84_MNEMONIC), TESTNET_VERSIONS)
  .derive("m/84'/1'/0'").neutered().publicExtendedKey;
const BIP84_TESTNET_ADDR0 = addressFor(
  "p2wpkh",
  HDKey.fromMasterSeed(mnemonicToSeedSync(BIP84_MNEMONIC))
    .derive("m/84'/1'/0'/0/0").publicKey,
  "testnet",
);
// The testnet receive address at index 25 is outside the bounded scan.
const BIP84_TESTNET_ADDR25 = addressFor(
  "p2wpkh",
  HDKey.fromMasterSeed(mnemonicToSeedSync(BIP84_MNEMONIC))
    .derive("m/84'/1'/0'/0/25").publicKey,
  "testnet",
);

// BIP-86's published account xpub and its m/86'/0'/0'/0/0 receive and
// m/86'/0'/0'/1/0 change addresses.
const BIP86_XPUB =
  "xpub6BgBgsespWvERF3LHQu6CnqdvfEvtMcQjYrcRzx53QJjSxarj2afYWcLteoGVky7D3UKDP9QyrLprQ3VCECoY49yfdDEHGCtMMj92pReUsQ";
const BIP86_ADDR0 = "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr";
const BIP86_CHANGE0 = "bc1p3qkhfews2uk44qtvauqyr2ttdsw7svhkl9nkm9s9c3x4ax5h60wqwruhk7";

// Pay-to-anchor is BIP-350 witness v1 with the 2-byte program 0x4e73.
const P2A_ADDRESS = bech32m.encode("bc", [1, ...bech32m.toWords(Uint8Array.of(0x4e, 0x73))]);
const P2A_TESTNET_ADDRESS = bech32m.encode("tb", [1, ...bech32m.toWords(Uint8Array.of(0x4e, 0x73))]);

function mountPanel(options = {}) {
  const doc = new MiniDocument();
  const events = new EventTarget();
  doc.addEventListener = events.addEventListener.bind(events);
  doc.removeEventListener = events.removeEventListener.bind(events);
  doc.dispatchEvent = events.dispatchEvent.bind(events);
  const host = doc.createElement("div");
  doc.body.append(host);
  const saved = Object.getOwnPropertyDescriptor(globalThis, "document");
  Object.defineProperty(globalThis, "document", { configurable: true, writable: true, value: doc });
  let view;
  try {
    view = mountRecoveryEq(host, options);
  } finally {
    if (saved) Object.defineProperty(globalThis, "document", saved);
    else delete globalThis.document;
  }
  const byId = (id) => {
    const node = doc.getElementById(id);
    assert.ok(node, `missing #${id}`);
    return node;
  };
  return { view, byId, doc, host };
}

function fill(panel, values) {
  for (const [id, value] of Object.entries(values)) panel.byId(id).value = value;
}

function compare(panel) {
  panel.byId("recovery-eq-compare").onclick();
}

function recordValueWrites(field) {
  let value = field.value;
  const writes = [];
  Object.defineProperty(field, "value", {
    configurable: true,
    get: () => value,
    set: (next) => {
      writes.push(next);
      value = next;
    },
  });
  return writes;
}

function findByData(root, attribute, value) {
  if (!root || typeof root !== "object") return null;
  if (root.getAttribute?.(attribute) === value) return root;
  for (const child of Array.from(root.children ?? root.childNodes ?? [])) {
    const found = findByData(child, attribute, value);
    if (found) return found;
  }
  return null;
}

function findWithAttribute(root, attribute) {
  if (!root || typeof root !== "object") return null;
  const value = root.getAttribute?.(attribute);
  if (value !== null && value !== undefined) return root;
  for (const child of Array.from(root.children ?? root.childNodes ?? [])) {
    const found = findWithAttribute(child, attribute);
    if (found) return found;
  }
  return null;
}

function stepItem(panel, name) {
  return findByData(panel.byId("recovery-eq-result"), "data-recovery-eq-step", name);
}

function scopeLine(panel, scope) {
  return findByData(panel.byId("recovery-eq-result"), "data-recovery-eq-scope", scope);
}

function verdictHeadline(panel, verdict = "consistent") {
  const note = findByData(panel.byId("recovery-eq-result"), "data-recovery-eq-verdict", verdict);
  assert.ok(note, `missing ${verdict} verdict`);
  const [headline] = Array.from(note.children ?? note.childNodes ?? []);
  assert.ok(headline, "missing verdict headline");
  return headline.textContent;
}

function errorNote(panel, kind) {
  return findByData(panel.byId("recovery-eq-result"), "data-recovery-eq-error", kind);
}

function refusalNote(panel) {
  return errorNote(panel, "private");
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
  assert.equal(result.getAttribute("data-state"), "consistent");
  assert.ok(findByData(result, "data-recovery-eq-verdict", "consistent"));
  const accountKey = stepItem(panel, "Account key");
  assert.ok(accountKey);
  assert.equal(accountKey.getAttribute("data-recovery-eq-step-state"), "match");
  const receiveAddress = stepItem(panel, "Receive address");
  assert.ok(receiveAddress);
  assert.equal(receiveAddress.getAttribute("data-recovery-eq-step-state"), "match");
  assert.equal(receiveAddress.getAttribute("data-recovery-eq-branch"), null);
  assert.ok(scopeLine(panel, "first-20"));
  assert.equal(scopeLine(panel, "receive-index"), null);
});

test("a fallback scan match on the change branch renders the change step", () => {
  let moduleOutcome = null;
  const panel = mountPanel({
    compare: (artifacts, options) => {
      moduleOutcome = compareRecoveryArtifacts(artifacts, options);
      return moduleOutcome;
    },
  });
  fill(panel, {
    "recovery-eq-extended": BIP86_XPUB,
    "recovery-eq-address": BIP86_CHANGE0,
  });
  compare(panel);

  assert.equal(moduleOutcome.descriptorUsed, false);
  assert.ok(moduleOutcome.steps.some((step) => step.name === "Receive address" && step.ok === true));
  assert.equal(panel.byId("recovery-eq-result").getAttribute("data-state"), "consistent");
  const step = stepItem(panel, "Receive address");
  assert.ok(step);
  assert.equal(step.getAttribute("data-recovery-eq-step"), "Receive address");
  assert.equal(step.getAttribute("data-recovery-eq-step-state"), "match");
  assert.equal(step.getAttribute("data-recovery-eq-branch"), "change");
});

test("a fallback scan match on the receive branch keeps the receive step", () => {
  const panel = mountPanel();
  fill(panel, {
    "recovery-eq-extended": BIP86_XPUB,
    "recovery-eq-address": BIP86_ADDR0,
  });
  compare(panel);

  const result = panel.byId("recovery-eq-result");
  assert.equal(result.getAttribute("data-state"), "consistent");
  const step = stepItem(panel, "Receive address");
  assert.ok(step);
  assert.equal(step.getAttribute("data-recovery-eq-step"), "Receive address");
  assert.equal(step.getAttribute("data-recovery-eq-step-state"), "match");
  assert.equal(step.getAttribute("data-recovery-eq-branch"), null);
  assert.equal(findByData(result, "data-recovery-eq-branch", "change"), null);
  assert.ok(scopeLine(panel, "first-20"));
});

test("a plain-xpub scan match names its address type, unlike a zpub match", () => {
  const account = HDKey.fromMasterSeed(mnemonicToSeedSync(BIP84_MNEMONIC)).derive("m/44'/0'/0'");
  const xpub = account.neutered().publicExtendedKey;
  const address = addressFor("p2wpkh", account.derive("m/0/0").publicKey, "mainnet");
  const open = mountPanel();
  fill(open, {
    "recovery-eq-extended": xpub,
    "recovery-eq-address": address,
  });
  compare(open);

  assert.equal(open.byId("recovery-eq-result").getAttribute("data-state"), "consistent");
  assert.ok(scopeLine(open, "first-20"));
  assert.ok(scopeLine(open, "address-type"));

  const closed = mountPanel();
  fill(closed, {
    "recovery-eq-extended": BIP84_ZPUB,
    "recovery-eq-address": BIP84_ADDR0,
  });
  compare(closed);

  assert.equal(closed.byId("recovery-eq-result").getAttribute("data-state"), "consistent");
  assert.ok(scopeLine(closed, "first-20"));
  assert.equal(scopeLine(closed, "address-type"), null);
  assert.notEqual(verdictHeadline(open), verdictHeadline(closed));
});

test("the address-type line names the matched Legacy or Native SegWit type", () => {
  const account = HDKey.fromMasterSeed(mnemonicToSeedSync(BIP84_MNEMONIC)).derive("m/44'/0'/0'");
  const xpub = account.neutered().publicExtendedKey;
  const publicKey = account.derive("m/0/0").publicKey;
  const lines = [];
  for (const [scriptType, typeName] of [["p2pkh", "Legacy"], ["p2wpkh", "Native SegWit"]]) {
    const panel = mountPanel();
    fill(panel, {
      "recovery-eq-extended": xpub,
      "recovery-eq-address": addressFor(scriptType, publicKey, "mainnet"),
    });
    compare(panel);

    const line = scopeLine(panel, "address-type");
    assert.ok(line, scriptType);
    assert.ok(line.textContent.includes(typeName), scriptType);
    lines.push(line.textContent);
  }
  assert.notEqual(lines[0], lines[1]);
});

test("a phrase-only scan match names its address type and phrase source", () => {
  const phrase = mountPanel();
  fill(phrase, {
    "recovery-eq-phrase": BIP84_MNEMONIC,
    "recovery-eq-address": BIP84_ADDR0,
  });
  compare(phrase);

  assert.equal(phrase.byId("recovery-eq-result").getAttribute("data-state"), "consistent");
  const line = scopeLine(phrase, "address-type");
  assert.ok(line);
  assert.equal(line.getAttribute("data-recovery-eq-type-source"), "seed");
  assert.equal(line.getAttribute("data-recovery-eq-type"), "p2wpkh");

  const zpub = mountPanel();
  fill(zpub, {
    "recovery-eq-extended": BIP84_ZPUB,
    "recovery-eq-address": BIP84_ADDR0,
  });
  compare(zpub);

  const xpub = mountPanel();
  fill(xpub, {
    "recovery-eq-extended": BIP84_XPUB,
    "recovery-eq-address": BIP84_ADDR0,
  });
  compare(xpub);

  assert.notEqual(verdictHeadline(phrase), verdictHeadline(zpub));
  assert.notEqual(verdictHeadline(phrase), verdictHeadline(xpub));
});

test("a plain-xpub address-type line names its key source and script type", () => {
  const panel = mountPanel();
  fill(panel, {
    "recovery-eq-extended": BIP84_XPUB,
    "recovery-eq-address": BIP84_ADDR0,
  });
  compare(panel);

  const line = scopeLine(panel, "address-type");
  assert.ok(line);
  assert.equal(line.getAttribute("data-recovery-eq-type-source"), "key");
  assert.equal(line.getAttribute("data-recovery-eq-type"), "p2wpkh");
});

test("invalid address-type metadata is treated as not open", () => {
  const baseOutcome = () => ({
    verdict: "consistent",
    steps: [{ name: "Receive address", ok: true, detail: "matched xpub/0/0" }],
  });
  const records = {
    "recovery-eq-extended": BIP84_ZPUB,
    "recovery-eq-address": BIP84_ADDR0,
  };
  const ordinary = mountPanel({ compare: baseOutcome });
  fill(ordinary, records);
  compare(ordinary);
  const headline = verdictHeadline(ordinary);

  for (const metadata of [
    { addressTypeOpen: "yes", addressScanScriptType: "p2wpkh" },
    { addressTypeOpen: true, addressScanScriptType: "p2wsh" },
  ]) {
    const panel = mountPanel({ compare: () => ({ ...baseOutcome(), ...metadata }) });
    fill(panel, records);
    compare(panel);

    const label = JSON.stringify(metadata);
    assert.equal(panel.byId("recovery-eq-result").getAttribute("data-state"), "consistent", label);
    assert.ok(scopeLine(panel, "first-20"), label);
    assert.equal(scopeLine(panel, "address-type"), null, label);
    assert.equal(verdictHeadline(panel), headline, label);
  }
});

test("address-type source metadata fails closed and an older outcome defaults to key", () => {
  const baseOutcome = () => ({
    verdict: "consistent",
    steps: [{ name: "Receive address", ok: true, detail: "matched xpub/0/0" }],
  });
  const records = {
    "recovery-eq-extended": BIP84_ZPUB,
    "recovery-eq-address": BIP84_ADDR0,
  };
  const ordinary = mountPanel({ compare: baseOutcome });
  fill(ordinary, records);
  compare(ordinary);
  const headline = verdictHeadline(ordinary);

  const invalid = mountPanel({
    compare: () => ({
      ...baseOutcome(),
      addressTypeOpen: true,
      addressScanScriptType: "p2wpkh",
      addressTypeSource: "other",
    }),
  });
  fill(invalid, records);
  compare(invalid);

  assert.equal(invalid.byId("recovery-eq-result").getAttribute("data-state"), "consistent");
  assert.equal(scopeLine(invalid, "address-type"), null);
  assert.equal(verdictHeadline(invalid), headline);

  const older = mountPanel({
    compare: () => ({
      ...baseOutcome(),
      addressTypeOpen: true,
      addressScanScriptType: "p2wpkh",
    }),
  });
  fill(older, records);
  compare(older);

  const line = scopeLine(older, "address-type");
  assert.ok(line);
  assert.equal(line.getAttribute("data-recovery-eq-type-source"), "key");
  assert.equal(line.getAttribute("data-recovery-eq-type"), "p2wpkh");
  assert.notEqual(verdictHeadline(older), headline);
});

test("ambiguous scan detail without a path keeps the receive label", () => {
  const panel = mountPanel({
    compare: () => ({
      verdict: "consistent",
      steps: [{ name: "Receive address", ok: true, detail: "matched change somewhere" }],
    }),
  });
  fill(panel, {
    "recovery-eq-extended": BIP86_XPUB,
    "recovery-eq-address": BIP86_ADDR0,
  });
  compare(panel);

  const result = panel.byId("recovery-eq-result");
  assert.equal(result.getAttribute("data-state"), "consistent");
  const step = stepItem(panel, "Receive address");
  assert.ok(step);
  assert.equal(step.getAttribute("data-recovery-eq-step"), "Receive address");
  assert.equal(step.getAttribute("data-recovery-eq-step-state"), "match");
  assert.equal(step.getAttribute("data-recovery-eq-branch"), null);
  assert.equal(findByData(result, "data-recovery-eq-branch", "change"), null);
  assert.ok(scopeLine(panel, "first-20"));
});

test("an address outside the 20-address scan renders Not found with its limits", () => {
  const panel = mountPanel();
  fill(panel, { ...consistentRecords(), "recovery-eq-address": BIP84_ADDR25 });
  compare(panel);
  const result = panel.byId("recovery-eq-result");
  assert.equal(result.getAttribute("data-state"), "not-found");
  const note = findByData(result, "data-recovery-eq-verdict", "not-found");
  assert.ok(note);
  assert.equal(findByData(result, "data-recovery-eq-verdict", "inconsistent"), null);
  const accountKey = stepItem(panel, "Account key");
  assert.ok(accountKey);
  assert.equal(accountKey.getAttribute("data-recovery-eq-step-state"), "match");
  const receiveAddress = stepItem(panel, "Receive address");
  assert.ok(receiveAddress);
  assert.equal(receiveAddress.getAttribute("data-recovery-eq-step-state"), "not-found");
  assert.equal(findByData(result, "data-recovery-eq-step-state", "mismatch"), null);
  assert.equal(scopeLine(panel, "receive-index"), null);
  assert.equal(scopeLine(panel, "first-20"), null);
});

test("key-not-found is limited to guessed-path seed-vs-key misses", () => {
  const nonstandardXpub = HDKey.fromMasterSeed(mnemonicToSeedSync(BIP84_MNEMONIC))
    .derive("m/48'/0'/0'").neutered().publicExtendedKey;
  const otherXpub = HDKey.fromMasterSeed(mnemonicToSeedSync(BIP39_24_MNEMONIC))
    .derive("m/84'/0'/0'").neutered().publicExtendedKey;

  const nonstandard = mountPanel();
  fill(nonstandard, {
    "recovery-eq-phrase": BIP84_MNEMONIC,
    "recovery-eq-extended": nonstandardXpub,
  });
  compare(nonstandard);

  // These two account keys come from different phrases, with no seed claim.
  const differentKeys = mountPanel();
  fill(differentKeys, {
    "recovery-eq-extended": BIP84_ZPUB,
    "recovery-eq-descriptor": `wpkh(${otherXpub}/0/*)`,
  });
  compare(differentKeys);

  // The phrase derives its own zpub, but the descriptor holds another key.
  const keyConflict = mountPanel();
  fill(keyConflict, {
    "recovery-eq-phrase": BIP84_MNEMONIC,
    "recovery-eq-extended": BIP84_ZPUB,
    "recovery-eq-descriptor": `wpkh(${otherXpub}/0/*)`,
  });
  compare(keyConflict);

  // The fingerprint matches the phrase, but its key is not at this fixed path.
  const fixedOrigin = mountPanel();
  fill(fixedOrigin, {
    "recovery-eq-phrase": BIP84_MNEMONIC,
    "recovery-eq-descriptor": `wpkh([73c5da0a/84'/0'/0']${otherXpub}/0/*)`,
  });
  compare(fixedOrigin);

  for (const [panel, expected] of [
    [nonstandard, "key-not-found"],
    [differentKeys, "inconsistent"],
    [keyConflict, "inconsistent"],
    [fixedOrigin, "inconsistent"],
  ]) {
    const result = panel.byId("recovery-eq-result");
    assert.equal(result.getAttribute("data-state"), expected);
    assert.ok(findByData(result, "data-recovery-eq-verdict", expected));
  }

  const directKeyConflict = stepItem(differentKeys, "Account key");
  assert.ok(directKeyConflict);
  assert.equal(directKeyConflict.getAttribute("data-recovery-eq-step-state"), "mismatch");
  assert.equal(findByData(differentKeys.byId("recovery-eq-result"), "data-recovery-eq-step-state", "not-found"), null);

  const note = findByData(nonstandard.byId("recovery-eq-result"), "data-recovery-eq-verdict", "key-not-found");
  assert.ok(note);
  assert.equal(note.getAttribute("data-recovery-eq-paths"), "44,49,84,86");
  assert.equal(findByData(note, "data-recovery-eq-note", "scan-miss"), null);
});

test("a descriptor address failure is a definite mismatch, not a softened miss", () => {
  const otherXpub = HDKey.fromMasterSeed(mnemonicToSeedSync(BIP39_24_MNEMONIC))
    .derive("m/84'/0'/0'").neutered().publicExtendedKey;
  let moduleOutcome = null;
  const panel = mountPanel({
    compare: (artifacts, options) => {
      moduleOutcome = compareRecoveryArtifacts(artifacts, options);
      return moduleOutcome;
    },
  });
  fill(panel, {
    "recovery-eq-phrase": BIP84_MNEMONIC,
    "recovery-eq-descriptor": `wpkh(${otherXpub}/0/*)`,
    "recovery-eq-address": BIP84_ADDR0,
  });
  compare(panel);

  assert.equal(moduleOutcome.descriptorUsed, true);
  assert.ok(moduleOutcome.steps.some((step) => step.name === "Receive address" && step.ok === false));
  const result = panel.byId("recovery-eq-result");
  assert.equal(result.getAttribute("data-state"), "inconsistent");
  assert.equal(findByData(result, "data-recovery-eq-verdict", "key-not-found"), null);
  assert.equal(findByData(result, "data-recovery-eq-verdict", "not-found"), null);
  assert.equal(findByData(result, "data-recovery-eq-note", "scan-miss"), null);
  const receiveAddress = stepItem(panel, "Receive address");
  assert.ok(receiveAddress);
  assert.equal(receiveAddress.getAttribute("data-recovery-eq-step-state"), "mismatch");
  assert.equal(findByData(result, "data-recovery-eq-step-state", "not-found"), null);
});

test("a guessed-path account miss with a scan miss renders key-not-found", () => {
  let moduleOutcome = null;
  const panel = mountPanel({
    compare: (artifacts, options) => {
      moduleOutcome = compareRecoveryArtifacts(artifacts, options);
      return moduleOutcome;
    },
  });
  fill(panel, {
    "recovery-eq-phrase": BIP39_24_MNEMONIC,
    "recovery-eq-extended": BIP84_ZPUB,
    "recovery-eq-address": BIP84_ADDR25,
  });
  compare(panel);

  assert.equal(moduleOutcome.keyPathMiss, true);
  assert.deepEqual(moduleOutcome.keyPathsTried, [84]);
  assert.equal(moduleOutcome.descriptorUsed, false);
  const result = panel.byId("recovery-eq-result");
  assert.equal(result.getAttribute("data-state"), "key-not-found");
  const note = findByData(result, "data-recovery-eq-verdict", "key-not-found");
  assert.ok(note);
  assert.equal(note.getAttribute("data-recovery-eq-paths"), "84");
  assert.ok(findByData(note, "data-recovery-eq-note", "scan-miss"));
  const accountKey = stepItem(panel, "Account key");
  assert.ok(accountKey);
  assert.equal(accountKey.getAttribute("data-recovery-eq-step-state"), "not-found");
  const receiveAddress = stepItem(panel, "Receive address");
  assert.ok(receiveAddress);
  assert.equal(receiveAddress.getAttribute("data-recovery-eq-step-state"), "not-found");
  assert.equal(findByData(result, "data-recovery-eq-step-state", "mismatch"), null);
});

test("invalid or missing tried-path metadata cannot render key-not-found", () => {
  for (const keyPathsTried of [undefined, null, "84", [], [84, 48], ["84"], [84, NaN]]) {
    const panel = mountPanel({
      compare: () => ({
        verdict: "inconsistent",
        mismatchAt: "Account key",
        keyPathMiss: true,
        keyPathsTried,
        steps: [{ name: "Account key", ok: false }],
      }),
    });
    fill(panel, {
      "recovery-eq-phrase": BIP84_MNEMONIC,
      "recovery-eq-extended": BIP84_ZPUB,
    });
    compare(panel);

    const label = JSON.stringify(keyPathsTried) ?? String(keyPathsTried);
    const result = panel.byId("recovery-eq-result");
    assert.equal(result.getAttribute("data-state"), "inconsistent", label);
    assert.equal(findByData(result, "data-recovery-eq-verdict", "key-not-found"), null, label);
  }
});

test("a refused record does not turn a bounded scan miss into Mismatch", () => {
  const panel = mountPanel();
  fill(panel, {
    ...consistentRecords(),
    "recovery-eq-descriptor": `wpkh(${BIP84_ZPUB}/0/*)#deadbeef`,
    "recovery-eq-address": BIP84_ADDR25,
  });
  compare(panel);

  const result = panel.byId("recovery-eq-result");
  assert.equal(result.getAttribute("data-state"), "not-found");
  const note = findByData(result, "data-recovery-eq-verdict", "not-found");
  assert.ok(note);
  assert.equal(findByData(result, "data-recovery-eq-verdict", "inconsistent"), null);
  const support = stepItem(panel, "Support");
  assert.ok(support);
  assert.equal(support.getAttribute("data-recovery-eq-step-state"), "not-checked");
});

test("a bounded scan miss under another failed step keeps its note", () => {
  const panel = mountPanel({
    network: () => "testnet",
    compare: () => ({
      verdict: "inconsistent",
      mismatchAt: "Network",
      steps: [
        { name: "Network", ok: false },
        { name: "Receive address", ok: false },
      ],
    }),
  });
  fill(panel, {
    "recovery-eq-extended": BIP84_TESTNET_TPUB,
    "recovery-eq-address": BIP84_TESTNET_ADDR0,
  });
  compare(panel);

  const result = panel.byId("recovery-eq-result");
  assert.equal(result.getAttribute("data-state"), "inconsistent");
  const note = findByData(result, "data-recovery-eq-verdict", "inconsistent");
  assert.ok(note);
  assert.ok(findByData(note, "data-recovery-eq-note", "scan-miss"));
  const receiveAddress = stepItem(panel, "Receive address");
  assert.ok(receiveAddress);
  assert.equal(receiveAddress.getAttribute("data-recovery-eq-step-state"), "mismatch");
});

test("the real module keeps a same-network scan-miss note under Mismatch", () => {
  // The requested public records alone render not-found: the checksum
  // refusal leaves the bounded scan miss as the only failed comparison.
  // Keep those records on testnet and add another wallet's seed at the real
  // module boundary (the panel has no seed field). Its independent Seed
  // failure keeps the render at Mismatch without removing the scan miss.
  const otherSeed = Array.from(
    mnemonicToSeedSync(BIP39_24_MNEMONIC),
    (byte) => byte.toString(16).padStart(2, "0"),
  ).join("");
  let moduleOutcome = null;
  const panel = mountPanel({
    network: () => "testnet",
    compare: (artifacts, options) => {
      moduleOutcome = compareRecoveryArtifacts({ ...artifacts, seed: otherSeed }, options);
      return moduleOutcome;
    },
  });
  fill(panel, {
    "recovery-eq-phrase": BIP84_MNEMONIC,
    "recovery-eq-extended": BIP84_TESTNET_TPUB,
    "recovery-eq-descriptor": `wpkh(${BIP84_TESTNET_TPUB}/0/*)#deadbeef`,
    "recovery-eq-address": BIP84_TESTNET_ADDR25,
  });
  compare(panel);

  assert.equal(moduleOutcome.verdict, "inconsistent");
  assert.equal(moduleOutcome.descriptorUsed, false);
  assert.ok(moduleOutcome.steps.some((step) => step.name === "Seed" && step.ok === false));
  assert.ok(moduleOutcome.steps.some((step) => step.name === "Receive address" && step.ok === false));
  const result = panel.byId("recovery-eq-result");
  assert.equal(result.getAttribute("data-state"), "inconsistent");
  const note = findByData(result, "data-recovery-eq-verdict", "inconsistent");
  assert.ok(note);
  assert.ok(findByData(note, "data-recovery-eq-note", "scan-miss"));
  const receiveAddress = stepItem(panel, "Receive address");
  assert.ok(receiveAddress);
  assert.equal(receiveAddress.getAttribute("data-recovery-eq-step-state"), "mismatch");
});

test("an inconsistent result without a bounded scan miss has no scan-miss note", () => {
  const cases = [
    ["matched address", {
      "recovery-eq-extended": BIP84_ZPUB,
      "recovery-eq-address": BIP84_ADDR0,
    }, [
      { name: "Network", ok: false },
      { name: "Receive address", ok: true },
    ]],
    ["no address given", {
      "recovery-eq-phrase": BIP84_MNEMONIC,
      "recovery-eq-extended": BIP84_ZPUB,
    }, [
      { name: "Network", ok: false },
      { name: "Receive address", ok: false },
    ]],
  ];
  for (const [label, records, steps] of cases) {
    const panel = mountPanel({
      compare: () => ({
        verdict: "inconsistent",
        mismatchAt: "Network",
        steps,
      }),
    });
    fill(panel, records);
    compare(panel);

    const result = panel.byId("recovery-eq-result");
    assert.equal(result.getAttribute("data-state"), "inconsistent", label);
    assert.ok(findByData(result, "data-recovery-eq-verdict", "inconsistent"), label);
    assert.equal(findByData(result, "data-recovery-eq-note", "scan-miss"), null, label);
  }
});

test("a refused record does not hide a guessed-path account miss", () => {
  const panel = mountPanel();
  fill(panel, {
    "recovery-eq-phrase": BIP39_24_MNEMONIC,
    "recovery-eq-extended": BIP84_ZPUB,
    "recovery-eq-descriptor": `wpkh(${BIP84_ZPUB}/0/*)#deadbeef`,
    "recovery-eq-address": BIP84_ADDR25,
  });
  compare(panel);

  const result = panel.byId("recovery-eq-result");
  assert.equal(result.getAttribute("data-state"), "key-not-found");
  assert.ok(findByData(result, "data-recovery-eq-verdict", "key-not-found"));
  assert.ok(stepItem(panel, "Account key"));
  assert.ok(stepItem(panel, "Receive address"));
});

test("one address is refused before any module verdict is rendered", () => {
  const panel = mountPanel();
  fill(panel, { "recovery-eq-address": BIP84_ADDR0 });
  compare(panel);
  const result = panel.byId("recovery-eq-result");
  assert.equal(result.getAttribute("data-state"), "error");
  assert.ok(errorNote(panel, "too-few"));
  assert.equal(refusalNote(panel), null);
  assert.equal(panel.byId("recovery-eq-address").value, BIP84_ADDR0);
});

test("a passphrase without a recovery phrase is refused", () => {
  const panel = mountPanel();
  fill(panel, { "recovery-eq-passphrase": "TREZOR" });
  compare(panel);
  const result = panel.byId("recovery-eq-result");
  assert.equal(result.getAttribute("data-state"), "error");
  assert.ok(errorNote(panel, "passphrase-alone"));
  assert.equal(refusalNote(panel), null);
});

test("an xprv in the extended-key field clears that field and is not compared", () => {
  const panel = mountPanel();
  fill(panel, { "recovery-eq-extended": BIP32_XPRV });
  compare(panel);
  assert.equal(panel.byId("recovery-eq-extended").value, "");
  const result = panel.byId("recovery-eq-result");
  assert.equal(result.getAttribute("data-state"), "error");
  assert.ok(refusalNote(panel));
  assert.ok(!result.textContent.includes(BIP32_XPRV));
});

test("embedded extended private keys and WIF are refused in public fields", () => {
  // WIF-shaped synthetic public test data; the view refuses it without decoding.
  const wifShaped = "K" + "1".repeat(50);
  const cases = [
    ["recovery-eq-extended", `[73c5da0a/84'/0'/0']${BIP32_XPRV}`],
    ["recovery-eq-extended", `wpkh(${BIP32_XPRV}/0/*)`],
    ["recovery-eq-address", `p2wpkh:${wifShaped}`],
  ];
  for (const [id, value] of cases) {
    let calls = 0;
    const panel = mountPanel({
      compare: () => {
        calls += 1;
        return { verdict: "insufficient", steps: [] };
      },
    });
    fill(panel, {
      "recovery-eq-phrase": BIP84_MNEMONIC,
      [id]: value,
    });
    compare(panel);

    assert.equal(panel.byId(id).value, "", id);
    assert.equal(calls, 0, id);
    assert.equal(panel.byId("recovery-eq-result").getAttribute("data-state"), "error", id);
    assert.ok(refusalNote(panel), id);
  }
});

test("private material is refused before a passphrase without a phrase", () => {
  const panel = mountPanel();
  fill(panel, {
    "recovery-eq-passphrase": "TREZOR",
    "recovery-eq-extended": BIP32_XPRV,
  });
  compare(panel);
  assert.equal(panel.byId("recovery-eq-extended").value, "");
  const result = panel.byId("recovery-eq-result");
  assert.equal(result.getAttribute("data-state"), "error");
  assert.ok(refusalNote(panel));
  assert.equal(errorNote(panel, "passphrase-alone"), null);
});

test("private material is cleared from every affected public field before returning", () => {
  const panel = mountPanel();
  // WIF-shaped synthetic public test data; the view refuses it without decoding.
  const wifShaped = "K" + "1".repeat(50);
  fill(panel, {
    "recovery-eq-extended": BIP32_XPRV,
    "recovery-eq-address": wifShaped,
  });
  compare(panel);
  assert.equal(panel.byId("recovery-eq-extended").value, "");
  assert.equal(panel.byId("recovery-eq-address").value, "");
  assert.ok(refusalNote(panel));
});

test("English BIP-39 phrases in public fields are cleared on Compare and conceal", () => {
  const ids = ["recovery-eq-extended", "recovery-eq-descriptor", "recovery-eq-address"];
  for (const id of ids) {
    for (const mnemonic of [BIP84_MNEMONIC, BIP39_24_MNEMONIC]) {
      for (const action of ["compare", "conceal"]) {
        let calls = 0;
        const panel = mountPanel({
          compare: () => {
            calls += 1;
            return { verdict: "insufficient", steps: [] };
          },
        });
        fill(panel, {
          "recovery-eq-phrase": BIP84_MNEMONIC,
          [id]: ` \n${mnemonic.toUpperCase()}\t `,
        });
        if (action === "compare") compare(panel);
        else panel.view.conceal();

        const label = `${id} ${mnemonic.split(" ").length} words ${action}`;
        assert.equal(panel.byId(id).value, "", label);
        assert.equal(calls, 0, label);
        assert.ok(refusalNote(panel), label);
        assert.equal(panel.byId("recovery-eq-result").getAttribute("data-state"), "error", label);
      }
    }
  }
});

test("non-English and mistyped seed phrases are refused in every public field", () => {
  const ids = ["recovery-eq-extended", "recovery-eq-descriptor", "recovery-eq-address"];
  const phrases = [
    // The same published Japanese vector with a digit typo in its last word.
    ["Japanese BIP-39 digit typo", "あいこくしん\u3000".repeat(11) + "あおぞ5"],
    // BIP-39's Japanese zero-entropy vector, separated by U+3000.
    ["Japanese BIP-39", "あいこくしん\u3000".repeat(11) + "あおぞら"],
    // BIP-39's Spanish zero-entropy vector.
    ["Spanish BIP-39", "ábaco ".repeat(11) + "abierto"],
    // A mistyped word is still exact secret material.
    ["mistyped English", "abandon ".repeat(11) + "abouz"],
    ["English digit typo", "abandon ".repeat(11) + "abou7"],
  ];
  for (const id of ids) {
    for (const [kind, mnemonic] of phrases) {
      let calls = 0;
      const panel = mountPanel({
        compare: () => {
          calls += 1;
          return { verdict: "insufficient", steps: [] };
        },
      });
      fill(panel, {
        "recovery-eq-phrase": BIP84_MNEMONIC,
        [id]: mnemonic,
      });
      compare(panel);

      const label = `${id} ${kind}`;
      assert.equal(panel.byId(id).value, "", label);
      assert.equal(calls, 0, label);
      assert.equal(panel.byId("recovery-eq-result").getAttribute("data-state"), "error", label);
      assert.ok(refusalNote(panel), label);
    }
  }
});

test("NFKD accented seed phrases are refused on Compare and conceal", () => {
  const spanish = "ábaco ".repeat(11) + "abierto";
  for (const [kind, mnemonic] of [
    ["NFC", spanish.normalize("NFC")],
    ["NFKD", spanish.normalize("NFKD")],
  ]) {
    for (const action of ["compare", "conceal"]) {
      let calls = 0;
      const panel = mountPanel({
        compare: () => {
          calls += 1;
          return { verdict: "insufficient", steps: [] };
        },
      });
      fill(panel, {
        "recovery-eq-phrase": BIP84_MNEMONIC,
        "recovery-eq-address": mnemonic,
      });
      if (action === "compare") compare(panel);
      else panel.view.conceal();

      const label = `${kind} ${action}`;
      assert.equal(panel.byId("recovery-eq-address").value, "", label);
      assert.equal(calls, 0, label);
      assert.equal(panel.byId("recovery-eq-result").getAttribute("data-state"), "error", label);
      assert.ok(refusalNote(panel), label);
    }
  }
});

test("hex seeds are refused in public fields without catching public records", () => {
  // The same synthetic 32-byte key with and without its leading zero nibble.
  const hex63 = "0" + "ab".repeat(31);
  const hex64 = "00" + "ab".repeat(31);
  const hex32 = "ab".repeat(16);
  const hex128 = "cd".repeat(64);
  const ids = ["recovery-eq-extended", "recovery-eq-address", "recovery-eq-descriptor"];
  for (const id of ids) {
    for (const value of [hex63, hex64, hex32, hex128]) {
      for (const action of ["compare", "conceal"]) {
        let calls = 0;
        const panel = mountPanel({
          compare: () => {
            calls += 1;
            return { verdict: "insufficient", steps: [] };
          },
        });
        fill(panel, {
          "recovery-eq-phrase": BIP84_MNEMONIC,
          [id]: value,
        });
        if (action === "compare") compare(panel);
        else panel.view.conceal();

        const label = `${id} ${value.length} ${action}`;
        assert.equal(panel.byId(id).value, "", label);
        assert.equal(calls, 0, label);
        assert.equal(panel.byId("recovery-eq-result").getAttribute("data-state"), "error", label);
        assert.ok(refusalNote(panel), label);
      }
    }
  }

  const accepted = [
    ["recovery-eq-extended", BIP32_XPUB],
    ["recovery-eq-address", BIP84_ADDR0],
    ["recovery-eq-descriptor", `wpkh(${BIP84_ZPUB}/0/*)`],
    ["recovery-eq-extended", "ab".repeat(15)],
    ["recovery-eq-extended", "a".repeat(31)],
  ];
  for (const [id, value] of accepted) {
    let calls = 0;
    const panel = mountPanel({
      compare: () => {
        calls += 1;
        return { verdict: "insufficient", steps: [] };
      },
    });
    fill(panel, {
      "recovery-eq-phrase": BIP84_MNEMONIC,
      [id]: value,
    });
    compare(panel);

    const label = `${id} ${value.length}`;
    assert.equal(calls, 1, label);
    assert.equal(panel.byId(id).value, value, label);
    assert.equal(refusalNote(panel), null, label);
  }
});

test("0x-prefixed hex keys are refused without catching public records", () => {
  const hex63 = "0" + "ab".repeat(31);
  const values = ["0x" + "ab".repeat(32), `0X${hex63}`];
  const ids = ["recovery-eq-extended", "recovery-eq-descriptor", "recovery-eq-address"];
  for (const id of ids) {
    for (const value of values) {
      for (const action of ["compare", "conceal"]) {
        let calls = 0;
        const panel = mountPanel({
          compare: () => {
            calls += 1;
            return { verdict: "insufficient", steps: [] };
          },
        });
        fill(panel, { [id]: value });
        if (action === "compare") compare(panel);
        else panel.view.conceal();

        const label = `${id} ${value.length} ${action}`;
        assert.equal(panel.byId(id).value, "", label);
        assert.equal(calls, 0, label);
        assert.equal(panel.byId("recovery-eq-result").getAttribute("data-state"), "error", label);
        assert.ok(refusalNote(panel), label);
        assert.equal(panel.byId("recovery-eq-phrase").value, "", label);
        assert.equal(panel.byId("recovery-eq-passphrase").value, "", label);
      }
    }
  }

  // X coordinate of the secp256k1 generator point: a public x-only key.
  const xOnly = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
  const descriptor = `tr(${xOnly})`;
  let acceptedCalls = 0;
  const accepted = mountPanel({
    compare: () => {
      acceptedCalls += 1;
      return { verdict: "insufficient", steps: [] };
    },
  });
  fill(accepted, {
    "recovery-eq-descriptor": descriptor,
    "recovery-eq-address": BIP84_ADDR0,
  });
  compare(accepted);

  assert.equal(acceptedCalls, 1);
  assert.equal(accepted.byId("recovery-eq-descriptor").value, descriptor);
  assert.equal(accepted.byId("recovery-eq-address").value, BIP84_ADDR0);
  assert.equal(accepted.byId("recovery-eq-result").getAttribute("data-state"), "insufficient");
  assert.equal(refusalNote(accepted), null);

  accepted.view.conceal();
  assert.equal(accepted.byId("recovery-eq-descriptor").value, "");
  assert.equal(accepted.byId("recovery-eq-address").value, "");
  assert.equal(accepted.byId("recovery-eq-public-records").hidden, true);
  assert.equal(refusalNote(accepted), null);

  accepted.byId("recovery-eq-unconceal").onclick();
  assert.equal(accepted.byId("recovery-eq-descriptor").value, descriptor);
  assert.equal(accepted.byId("recovery-eq-address").value, BIP84_ADDR0);
  assert.equal(accepted.byId("recovery-eq-public-records").hidden, false);
  assert.equal(refusalNote(accepted), null);
});

test("long word lists and Codex32 shares are refused on Compare and conceal", () => {
  // BIP-93's published 128-bit test vector is public test data, not a secret.
  const codex32 = "ms10testsxxxxxxxxxxxxxxxxxxxxxxxxxx4nzvca9cmczlw";
  const cases = [
    ["recovery-eq-extended", "abandon ".repeat(19) + "about"],
    ["recovery-eq-address", "abandon ".repeat(12) + "about"],
    // Decomposed accents still make this 13-word list secret material.
    ["recovery-eq-address", "a\u0301baco ".repeat(12) + "abierto"],
    ["recovery-eq-descriptor", codex32],
  ];
  for (const [id, value] of cases) {
    for (const action of ["compare", "conceal"]) {
      let calls = 0;
      const panel = mountPanel({
        compare: () => {
          calls += 1;
          return { verdict: "insufficient", steps: [] };
        },
      });
      fill(panel, {
        "recovery-eq-phrase": BIP84_MNEMONIC,
        [id]: value,
      });
      if (action === "compare") compare(panel);
      else panel.view.conceal();

      const label = `${id} ${action}`;
      assert.equal(panel.byId(id).value, "", label);
      assert.equal(calls, 0, label);
      assert.equal(panel.byId("recovery-eq-result").getAttribute("data-state"), "error", label);
      assert.ok(refusalNote(panel), label);
    }
  }
});

test("decorated seed phrases, word fragments and digit typos are refused in every public field", () => {
  const ids = ["recovery-eq-extended", "recovery-eq-descriptor", "recovery-eq-address"];
  const digitTypo = "abandon ".repeat(11) + "abou7";
  const cases = [
    ["digit typo", digitTypo],
    ["digit typo with trailing period", `${digitTypo}.`],
    ["eight wordlist words", "abandon ".repeat(7) + "about"],
    ["SLIP-39 digit typo", "academic acid acne acquire acrobat activity actress adapt adequate adjust admit acade7ic"],
    ["trailing period", `${BIP84_MNEMONIC}.`],
    ["surrounding quotes", `\u201c${BIP84_MNEMONIC}\u201d`],
    ["comma joined", BIP84_MNEMONIC.split(" ").join(",")],
    ["semicolon joined", BIP84_MNEMONIC.split(" ").join(";")],
    ["slash joined", BIP84_MNEMONIC.split(" ").join("/")],
    ["vertical bar joined", BIP84_MNEMONIC.split(" ").join("|")],
    ["hyphen joined", BIP84_MNEMONIC.split(" ").join("-")],
    ["period joined", BIP84_MNEMONIC.split(" ").join(".")],
    ["underscore joined", BIP84_MNEMONIC.split(" ").join("_")],
    ["zero-width space joined", BIP84_MNEMONIC.split(" ").join("\u200B")],
    ["soft hyphen joined", BIP84_MNEMONIC.split(" ").join("\u00AD")],
    ["word joiner joined", BIP84_MNEMONIC.split(" ").join("\u2060")],
    ["control character joined", BIP84_MNEMONIC.split(" ").join("\u0001")],
    ["ideographic comma joined", BIP84_MNEMONIC.split(" ").join("\u3001")],
    ["fullwidth comma joined", BIP84_MNEMONIC.split(" ").join("\uFF0C")],
    ["list numbering", BIP84_MNEMONIC.split(" ").map((word, i) => `${i + 1}. ${word}`).join(" ")],
    ["trailing count", `${BIP84_MNEMONIC} 1`],
    ["first 11 words", BIP84_MNEMONIC.split(" ").slice(0, 11).join(" ")],
  ];
  for (const id of ids) {
    for (const [kind, value] of cases) {
      for (const action of ["compare", "conceal"]) {
        let calls = 0;
        const panel = mountPanel({
          compare: () => {
            calls += 1;
            return { verdict: "insufficient", steps: [] };
          },
        });
        fill(panel, {
          "recovery-eq-phrase": BIP84_MNEMONIC,
          [id]: value,
        });
        if (action === "compare") compare(panel);
        else panel.view.conceal();

        const label = `${id} ${kind} ${action}`;
        assert.equal(panel.byId(id).value, "", label);
        assert.equal(calls, 0, label);
        assert.equal(panel.byId("recovery-eq-result").getAttribute("data-state"), "error", label);
        assert.ok(refusalNote(panel), label);
      }
    }
  }
});

test("public records are not refused as private material", () => {
  // X coordinate of the secp256k1 generator point: a public x-only key.
  const xOnly = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
  const eightPkLeaves = Array.from({ length: 8 }, () => `pk(${xOnly})`).join(",");
  const cases = [
    ["recovery-eq-extended", BIP32_XPUB],
    ["recovery-eq-extended", BIP84_ZPUB],
    ["recovery-eq-extended", BIP84_XPUB],
    ["recovery-eq-address", BIP84_ADDR0],
    ["recovery-eq-address", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"],
    ["recovery-eq-descriptor", `tr(${xOnly})`],
    // "ab" + 60 decimal digits + "cd" is still one 64-hex public key.
    ["recovery-eq-descriptor", `tr(ab${"7".repeat(60)}cd)`],
    ["recovery-eq-descriptor", `wpkh(${BIP84_ZPUB}/0/*)`],
    ["recovery-eq-descriptor", `wpkh([73c5da0a/84'/0'/0']${BIP84_XPUB}/0/*)`],
    ["recovery-eq-descriptor", `wpkh([d34db33f/84'/0'/0']${BIP84_XPUB}/0/*)`],
    ["recovery-eq-descriptor", `sh(wsh(multi(2,${BIP84_XPUB}/0/*,${BIP32_XPUB}/1/*)))`],
    ["recovery-eq-descriptor", `sh(wsh(multi(2,${BIP84_XPUB}/0/*, ${BIP32_XPUB}/1/*)))`],
    ["recovery-eq-descriptor", `sh(wsh(sortedmulti(2,${BIP84_XPUB}/0/*,${BIP32_XPUB}/1/*)))`],
    ["recovery-eq-descriptor", `tr(${xOnly},{${eightPkLeaves}})`],
  ];
  for (const [id, value] of cases) {
    for (const action of ["compare", "conceal"]) {
      let calls = 0;
      const panel = mountPanel({
        compare: () => {
          calls += 1;
          return { verdict: "insufficient", steps: [] };
        },
      });
      fill(panel, {
        "recovery-eq-phrase": BIP84_MNEMONIC,
        [id]: value,
      });
      const label = `${id} ${action} ${value.length}`;
      if (action === "compare") {
        compare(panel);
        assert.equal(calls, 1, label);
      } else {
        panel.view.conceal();
      }

      if (action === "conceal") {
        assert.equal(panel.byId(id).value, "", label);
        panel.byId("recovery-eq-unconceal").onclick();
      }
      assert.equal(panel.byId(id).value, value, label);
      assert.equal(refusalNote(panel), null, label);
    }
  }
});

test("long decimal and binary private keys are refused in every public field", () => {
  const ids = ["recovery-eq-extended", "recovery-eq-descriptor", "recovery-eq-address"];
  // Synthetic public test data; these shapes are refused without decoding.
  const binary256 = "1".repeat(256);
  const decimal77 = "7".repeat(77);
  const cases = [
    ["77-digit decimal", decimal77],
    ["78-digit decimal", "7".repeat(78)],
    ["quoted 77-digit decimal", `"${decimal77}"`],
    ["labelled 77-digit decimal", `key: ${decimal77}`],
    ["256-digit binary", binary256],
    // Eight-digit groups do not independently trip the decimal-run check.
    ["whitespace-grouped 256-digit binary", binary256.match(/.{1,8}/g).join(" \n")],
  ];
  for (const id of ids) {
    for (const [kind, value] of cases) {
      for (const action of ["compare", "conceal"]) {
        let calls = 0;
        const panel = mountPanel({
          compare: () => {
            calls += 1;
            return { verdict: "insufficient", steps: [] };
          },
        });
        fill(panel, {
          "recovery-eq-phrase": BIP84_MNEMONIC,
          [id]: value,
        });
        if (action === "compare") compare(panel);
        else panel.view.conceal();

        const label = `${id} ${kind} ${action}`;
        assert.equal(panel.byId(id).value, "", label);
        assert.equal(calls, 0, label);
        assert.equal(panel.byId("recovery-eq-result").getAttribute("data-state"), "error", label);
        assert.ok(refusalNote(panel), label);
      }
    }
  }
});

test("digit-grouped decimal private keys are refused in public fields", () => {
  // Synthetic public test data; these shapes are refused without decoding.
  const groups = ["77", ...Array(25).fill("777")];
  assert.equal(groups.join("").length, 77);
  const separators = [
    [",", "recovery-eq-extended"],
    [" ", "recovery-eq-descriptor"],
    [".", "recovery-eq-extended"],
    ["_", "recovery-eq-extended"],
    ["'", "recovery-eq-extended"],
    ["\u2019", "recovery-eq-extended"],
    ["\u00A0", "recovery-eq-extended"],
    ["\u202F", "recovery-eq-extended"],
    ["\u2009", "recovery-eq-extended"],
    [", ", "recovery-eq-extended"],
    [". ", "recovery-eq-descriptor"],
    ["  ", "recovery-eq-descriptor"],
    [" \n", "recovery-eq-descriptor"],
    ["    ", "recovery-eq-extended"],
    [",   ", "recovery-eq-extended"],
    [" \n \n ", "recovery-eq-extended"],
    [" ".repeat(40), "recovery-eq-extended"],
  ];
  for (const [separator, id] of separators) {
    let calls = 0;
    const panel = mountPanel({
      compare: () => {
        calls += 1;
        return { verdict: "insufficient", steps: [] };
      },
    });
    const value = groups.join(separator);
    fill(panel, {
      "recovery-eq-phrase": BIP84_MNEMONIC,
      [id]: value,
    });
    compare(panel);

    const label = `${id} U+${separator.codePointAt(0).toString(16)}`;
    assert.equal(panel.byId(id).value, "", label);
    assert.equal(calls, 0, label);
    assert.equal(panel.byId("recovery-eq-result").getAttribute("data-state"), "error", label);
    assert.ok(refusalNote(panel), label);
  }
});

test("digit-grouped decimal screening is linear on long separator runs", () => {
  const commaGrouped = "1, 2, 3, 4, 5, 6, 7,".repeat(5000);
  // Sevens keep the binary-key screen from deciding this decimal case.
  const longRuns = ("7" + ",".repeat(49)).repeat(2000);
  const separatorRun = ",".repeat(100000) + "7";
  assert.equal(commaGrouped.length, 100000);
  assert.equal(longRuns.length, 100000);
  assert.equal(separatorRun.length, 100001);

  for (const [label, value, refused] of [
    ["comma-grouped digits", commaGrouped, true],
    ["long runs between digits", longRuns, true],
    ["separator run before a digit", separatorRun, false],
  ]) {
    const panel = mountPanel();
    fill(panel, { "recovery-eq-descriptor": value });

    const started = performance.now();
    compare(panel);
    const elapsed = performance.now() - started;

    assert.ok(elapsed < 1000, `${label}: grouped screening took ${elapsed}ms`);
    if (refused) {
      assert.equal(panel.byId("recovery-eq-descriptor").value, "", label);
      assert.ok(refusalNote(panel), label);
    } else {
      assert.equal(panel.byId("recovery-eq-descriptor").value, value, label);
      assert.equal(refusalNote(panel), null, label);
      assert.ok(errorNote(panel, "too-few"), label);
    }
  }
});

test("an overlong receive index is refused and cleared on Compare and conceal", () => {
  const typed = "1".repeat(30);
  for (const action of ["compare", "conceal"]) {
    let calls = 0;
    const panel = mountPanel({
      compare: () => {
        calls += 1;
        return { verdict: "insufficient", steps: [] };
      },
    });
    fill(panel, { ...consistentRecords(), "recovery-eq-index": typed });
    if (action === "compare") compare(panel);
    else panel.view.conceal();

    const label = `30-digit index ${action}`;
    assert.equal(panel.byId("recovery-eq-index").value, "", label);
    assert.equal(calls, 0, label);
    assert.equal(panel.byId("recovery-eq-result").getAttribute("data-state"), "error", label);
    assert.ok(refusalNote(panel), label);
  }
});

test("a refused overlong descriptor index stays refused until it is edited or cleared", () => {
  const descriptor = `wpkh(${BIP84_XPUB}/0/*)`;
  const records = {
    "recovery-eq-descriptor": descriptor,
    "recovery-eq-address": BIP84_ADDR0,
    "recovery-eq-index": "10000000000",
  };
  const panel = mountPanel();
  fill(panel, records);
  compare(panel);

  const result = panel.byId("recovery-eq-result");
  const index = panel.byId("recovery-eq-index");
  assert.equal(result.getAttribute("data-state"), "error");
  assert.ok(refusalNote(panel));
  assert.equal(index.value, "");

  compare(panel);
  assert.equal(result.getAttribute("data-state"), "insufficient");
  assert.equal(findByData(result, "data-recovery-eq-verdict", "consistent"), null);
  assert.equal(scopeLine(panel, "receive-index"), null);

  const control = mountPanel();
  fill(control, { ...records, "recovery-eq-index": "0" });
  compare(control);
  assert.equal(control.byId("recovery-eq-result").getAttribute("data-state"), "consistent");

  index.value = "0";
  index.oninput();
  compare(panel);
  assert.equal(result.getAttribute("data-state"), "consistent");

  const cleared = mountPanel();
  fill(cleared, records);
  compare(cleared);
  assert.ok(refusalNote(cleared));
  compare(cleared);
  assert.equal(cleared.byId("recovery-eq-result").getAttribute("data-state"), "insufficient");

  // Clear all drops the remembered refusal as well as every field.
  cleared.byId("recovery-eq-clear").onclick();
  fill(cleared, {
    "recovery-eq-descriptor": descriptor,
    "recovery-eq-address": BIP84_ADDR0,
    "recovery-eq-index": "",
  });
  compare(cleared);
  assert.equal(cleared.byId("recovery-eq-result").getAttribute("data-state"), "consistent");
});

test("conceal() remembers a refused overlong descriptor index", () => {
  const panel = mountPanel();
  fill(panel, {
    "recovery-eq-descriptor": `wpkh(${BIP84_XPUB}/0/*)`,
    "recovery-eq-address": BIP84_ADDR0,
    "recovery-eq-index": "10000000000",
  });

  panel.view.conceal();

  assert.equal(panel.byId("recovery-eq-index").value, "");
  assert.ok(refusalNote(panel));
  assert.equal(panel.byId("recovery-eq-concealed").hidden, false);

  panel.byId("recovery-eq-unconceal").onclick();
  compare(panel);

  const result = panel.byId("recovery-eq-result");
  assert.equal(result.getAttribute("data-state"), "insufficient");
  assert.equal(findByData(result, "data-recovery-eq-verdict", "consistent"), null);
  assert.equal(scopeLine(panel, "receive-index"), null);
});

test("a refused overlong index does not block a comparison without a descriptor", () => {
  const panel = mountPanel();
  fill(panel, {
    "recovery-eq-phrase": BIP84_MNEMONIC,
    "recovery-eq-address": BIP84_ADDR0,
    "recovery-eq-index": "10000000000",
  });

  compare(panel);
  assert.equal(panel.byId("recovery-eq-result").getAttribute("data-state"), "error");
  assert.ok(refusalNote(panel));
  assert.equal(panel.byId("recovery-eq-index").value, "");

  compare(panel);
  assert.equal(panel.byId("recovery-eq-result").getAttribute("data-state"), "consistent");
});

test("receive index 25 is accepted on Compare and conceal", () => {
  for (const action of ["compare", "conceal"]) {
    let calls = 0;
    const panel = mountPanel({
      compare: () => {
        calls += 1;
        return { verdict: "insufficient", steps: [] };
      },
    });
    fill(panel, {
      "recovery-eq-descriptor": `wpkh(${BIP84_ZPUB}/0/*)`,
      "recovery-eq-address": BIP84_ADDR0,
      "recovery-eq-index": "25",
    });
    if (action === "compare") {
      compare(panel);
      assert.equal(calls, 1, action);
    } else {
      panel.view.conceal();
      assert.equal(calls, 0, action);
    }

    if (action === "conceal") {
      assert.equal(panel.byId("recovery-eq-index").value, "", action);
      panel.byId("recovery-eq-unconceal").onclick();
    }
    assert.equal(panel.byId("recovery-eq-index").value, "25", action);
    assert.equal(refusalNote(panel), null, action);
  }
});

test("an unused index never blocks a comparison without a descriptor", () => {
  for (const [label, typed, badInput] of [
    ["fractional", "1.5", false],
    ["above the BIP-32 index limit", "2147483648", false],
    ["half-typed", "", true],
  ]) {
    const panel = mountPanel();
    fill(panel, {
      "recovery-eq-phrase": BIP84_MNEMONIC,
      "recovery-eq-address": BIP84_ADDR0,
      "recovery-eq-index": typed,
    });
    if (badInput) {
      Object.defineProperty(panel.byId("recovery-eq-index"), "validity", {
        configurable: true,
        value: { badInput: true },
      });
    }
    compare(panel);

    const result = panel.byId("recovery-eq-result");
    assert.equal(result.getAttribute("data-state"), "consistent", label);
  }
});

test("the comparator receives index 0 without a descriptor and the typed index with one", () => {
  const seen = [];
  const stub = (_artifacts, options) => {
    seen.push(options);
    return { verdict: "insufficient", steps: [] };
  };
  const withoutDescriptor = mountPanel({ compare: stub });
  fill(withoutDescriptor, {
    "recovery-eq-phrase": BIP84_MNEMONIC,
    "recovery-eq-address": BIP84_ADDR0,
    "recovery-eq-index": "7",
  });
  compare(withoutDescriptor);

  const withDescriptor = mountPanel({ compare: stub });
  fill(withDescriptor, {
    "recovery-eq-descriptor": `wpkh(${BIP84_ZPUB}/0/*)`,
    "recovery-eq-address": BIP84_ADDR0,
    "recovery-eq-index": "7",
  });
  compare(withDescriptor);

  assert.equal(seen.length, 2);
  assert.equal(seen[0].receiveIndex, 0);
  assert.equal(seen[1].receiveIndex, 7);
});

test("a descriptor receive index accepts plain decimal digits only", () => {
  const descriptor = `wpkh(${BIP84_XPUB}/0/*)`;
  for (const typed of ["1e-999", "0e5", "1e0", "1.0", "+0", "-0", ".0e1"]) {
    const panel = mountPanel();
    fill(panel, {
      "recovery-eq-descriptor": descriptor,
      "recovery-eq-address": BIP84_ADDR0,
      "recovery-eq-index": typed,
    });
    compare(panel);

    const result = panel.byId("recovery-eq-result");
    assert.equal(result.getAttribute("data-state"), "insufficient", typed);
    assert.equal(findByData(result, "data-recovery-eq-verdict", "consistent"), null, typed);
    assert.equal(scopeLine(panel, "receive-index"), null, typed);
  }

  for (const typed of ["0", ""]) {
    const panel = mountPanel();
    fill(panel, {
      "recovery-eq-descriptor": descriptor,
      "recovery-eq-address": BIP84_ADDR0,
      "recovery-eq-index": typed,
    });
    compare(panel);

    const label = JSON.stringify(typed);
    const result = panel.byId("recovery-eq-result");
    assert.equal(result.getAttribute("data-state"), "consistent", label);
    assert.ok(findByData(result, "data-recovery-eq-verdict", "consistent"), label);
  }
});

test("the comparator receives NaN for non-decimal descriptor indices", () => {
  const seen = [];
  const stub = (_artifacts, options) => {
    seen.push(options.receiveIndex);
    return { verdict: "insufficient", steps: [] };
  };
  for (const typed of ["1e-999", "1.0", "7", "007"]) {
    const panel = mountPanel({ compare: stub });
    fill(panel, {
      "recovery-eq-descriptor": `wpkh(${BIP84_XPUB}/0/*)`,
      "recovery-eq-address": BIP84_ADDR0,
      "recovery-eq-index": typed,
    });
    compare(panel);
  }

  assert.equal(seen.length, 4);
  assert.ok(Number.isNaN(seen[0]), "1e-999");
  assert.ok(Number.isNaN(seen[1]), "1.0");
  assert.equal(seen[2], 7, "7");
  assert.equal(seen[3], 7, "007");
});

test("a non-decimal index remains unused without a descriptor", () => {
  const panel = mountPanel();
  fill(panel, {
    "recovery-eq-phrase": BIP84_MNEMONIC,
    "recovery-eq-address": BIP84_ADDR0,
    "recovery-eq-index": "1e-999",
  });
  compare(panel);

  const result = panel.byId("recovery-eq-result");
  assert.equal(result.getAttribute("data-state"), "consistent");
  assert.ok(findByData(result, "data-recovery-eq-verdict", "consistent"));
});

test("badInput on the index is cleared and never falls back to a comparison at index 0", () => {
  const descriptor = `wpkh(${BIP84_XPUB}/0/*)`;
  const panel = mountPanel();
  fill(panel, {
    "recovery-eq-descriptor": descriptor,
    "recovery-eq-address": BIP84_ADDR0,
  });
  const index = panel.byId("recovery-eq-index");
  index.value = "";
  const writes = recordValueWrites(index);
  Object.defineProperty(index, "validity", {
    configurable: true,
    value: { badInput: true },
  });

  compare(panel);

  const result = panel.byId("recovery-eq-result");
  assert.deepEqual(writes, [""]);
  assert.equal(index.value, "");
  assert.equal(result.getAttribute("data-state"), "insufficient");
  assert.equal(findByData(result, "data-recovery-eq-verdict", "consistent"), null);
  assert.equal(scopeLine(panel, "receive-index"), null);
  assert.equal(findWithAttribute(result, "data-recovery-eq-error"), null);

  // Clearing the field ends its own badInput state, not the remembered one.
  Object.defineProperty(index, "validity", {
    configurable: true,
    value: { badInput: false },
  });
  compare(panel);
  assert.equal(index.value, "");
  assert.equal(result.getAttribute("data-state"), "insufficient");
  assert.equal(findByData(result, "data-recovery-eq-verdict", "consistent"), null);

  // The same records really do compare at index 0 when badInput is absent.
  const control = mountPanel();
  fill(control, {
    "recovery-eq-descriptor": descriptor,
    "recovery-eq-address": BIP84_ADDR0,
  });
  control.byId("recovery-eq-index").value = "";
  compare(control);
  assert.equal(control.byId("recovery-eq-result").getAttribute("data-state"), "consistent");

  index.value = "0";
  index.oninput();
  compare(panel);
  assert.equal(result.getAttribute("data-state"), "consistent");
});

test("an unreadable index is cleared without blocking a comparison without a descriptor", () => {
  const panel = mountPanel();
  fill(panel, {
    "recovery-eq-phrase": BIP84_MNEMONIC,
    "recovery-eq-address": BIP84_ADDR0,
  });
  const index = panel.byId("recovery-eq-index");
  index.value = "";
  const writes = recordValueWrites(index);
  Object.defineProperty(index, "validity", {
    configurable: true,
    value: { badInput: true },
  });

  compare(panel);

  const result = panel.byId("recovery-eq-result");
  assert.deepEqual(writes, [""]);
  assert.equal(index.value, "");
  assert.equal(result.getAttribute("data-state"), "consistent");
  assert.equal(findWithAttribute(result, "data-recovery-eq-error"), null);
});

test("concealment preserves a half-typed index until the index is edited", () => {
  const panel = mountPanel();
  fill(panel, {
    ...consistentRecords(),
    "recovery-eq-descriptor": `wpkh([73c5da0a/84'/0'/0']${BIP84_XPUB}/0/*)`,
  });
  const index = panel.byId("recovery-eq-index");
  let badInput = true;
  index.value = "";
  Object.defineProperty(index, "validity", {
    configurable: true,
    get: () => ({ badInput }),
  });
  const result = panel.byId("recovery-eq-result");

  compare(panel);
  assert.equal(result.getAttribute("data-state"), "insufficient");

  panel.view.conceal();
  assert.equal(panel.byId("recovery-eq-concealed").hidden, false);
  panel.byId("recovery-eq-unconceal").onclick();
  // Assigning the held empty value ends the input's own badInput state.
  badInput = false;
  compare(panel);

  assert.equal(result.getAttribute("data-state"), "insufficient");
  assert.ok(findByData(result, "data-recovery-eq-verdict", "insufficient"));
  assert.equal(findByData(result, "data-recovery-eq-verdict", "consistent"), null);

  index.value = "0";
  index.oninput();
  compare(panel);
  assert.equal(result.getAttribute("data-state"), "consistent");
});

test("the Clear button drops a remembered half-typed index", () => {
  const panel = mountPanel();
  const index = panel.byId("recovery-eq-index");
  let badInput = true;
  index.value = "";
  Object.defineProperty(index, "validity", {
    configurable: true,
    get: () => ({ badInput }),
  });

  panel.view.conceal();
  assert.equal(panel.byId("recovery-eq-concealed").hidden, false);
  panel.byId("recovery-eq-unconceal").onclick();
  // Restoring the held empty value ends the input's own badInput state.
  badInput = false;
  panel.byId("recovery-eq-clear").onclick();

  fill(panel, consistentRecords());
  compare(panel);

  const result = panel.byId("recovery-eq-result");
  assert.equal(result.getAttribute("data-state"), "consistent");
  assert.ok(findByData(result, "data-recovery-eq-verdict", "consistent"));
});

test("destroy() and a fresh mount on the same host drop a half-typed index", () => {
  const panel = mountPanel();
  const index = panel.byId("recovery-eq-index");
  let badInput = true;
  index.value = "";
  Object.defineProperty(index, "validity", {
    configurable: true,
    get: () => ({ badInput }),
  });

  panel.view.conceal();
  assert.equal(panel.byId("recovery-eq-concealed").hidden, false);
  panel.byId("recovery-eq-unconceal").onclick();
  // Restoring the held empty value ends the input's own badInput state.
  badInput = false;
  panel.view.destroy();

  const saved = Object.getOwnPropertyDescriptor(globalThis, "document");
  Object.defineProperty(globalThis, "document", { configurable: true, writable: true, value: panel.doc });
  try {
    panel.view = mountRecoveryEq(panel.host);
  } finally {
    if (saved) Object.defineProperty(globalThis, "document", saved);
    else delete globalThis.document;
  }

  assert.equal(panel.byId("recovery-eq-index").value, "0");
  fill(panel, consistentRecords());
  compare(panel);

  const result = panel.byId("recovery-eq-result");
  assert.equal(result.getAttribute("data-state"), "consistent");
  assert.ok(findByData(result, "data-recovery-eq-verdict", "consistent"));
});

test("an empty index without badInput still compares at index 0", () => {
  const panel = mountPanel();
  fill(panel, consistentRecords());
  panel.byId("recovery-eq-index").value = "";
  compare(panel);
  const result = panel.byId("recovery-eq-result");
  assert.equal(result.getAttribute("data-state"), "consistent");
  assert.ok(scopeLine(panel, "first-20"));
});

test("hodl:network-default clears the verdict and keeps the typed records", () => {
  const panel = mountPanel();
  fill(panel, consistentRecords());
  compare(panel);
  const result = panel.byId("recovery-eq-result");
  assert.equal(result.getAttribute("data-state"), "consistent");

  panel.doc.dispatchEvent(new Event("hodl:network-default"));

  assert.equal(result.getAttribute("data-state"), "empty");
  assert.equal(result.textContent, "");
  assert.equal(panel.byId("recovery-eq-phrase").value, BIP84_MNEMONIC);
  assert.equal(panel.byId("recovery-eq-extended").value, BIP84_ZPUB);
  assert.equal(panel.byId("recovery-eq-address").value, BIP84_ADDR0);
  assert.equal(panel.byId("recovery-eq-index").value, "0");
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
  assert.equal(panel.byId("recovery-eq-result").getAttribute("data-state"), "key-not-found");
  assert.equal(findByData(panel.byId("recovery-eq-result"), "data-recovery-eq-note", "scan-miss"), null);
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

test("concealment hides Compare but leaves Clear all available", () => {
  const panel = mountPanel();
  fill(panel, consistentRecords());

  panel.view.conceal();

  assert.equal(panel.byId("recovery-eq-compare").hidden, true);
  assert.equal(panel.byId("recovery-eq-clear").hidden, false);

  panel.byId("recovery-eq-unconceal").onclick();
  assert.equal(panel.byId("recovery-eq-compare").hidden, false);
  compare(panel);
  assert.equal(panel.byId("recovery-eq-result").getAttribute("data-state"), "consistent");

  panel.view.conceal();
  panel.byId("recovery-eq-clear").onclick();
  assert.equal(panel.byId("recovery-eq-concealed").hidden, true);
  assert.equal(panel.byId("recovery-eq-compare").hidden, false);
  assert.equal(panel.byId("recovery-eq-phrase").value, "");
  assert.equal(panel.byId("recovery-eq-result").getAttribute("data-state"), "empty");
});

test("conceal() hides every field and unconceal restores their exact values", () => {
  const panel = mountPanel();
  const passphrase = "  TREZOR — exact passphrase  ";
  const records = {
    ...consistentRecords(),
    "recovery-eq-passphrase": passphrase,
    "recovery-eq-descriptor": `wpkh(${BIP84_ZPUB}/0/*)`,
    "recovery-eq-index": "25",
  };
  fill(panel, records);
  compare(panel);
  const result = panel.byId("recovery-eq-result");
  assert.notEqual(result.getAttribute("data-state"), "empty");
  assert.equal(typeof panel.view.conceal, "function");

  panel.view.conceal();

  for (const id of Object.keys(records)) assert.equal(panel.byId(id).value, "", id);
  assert.equal(panel.byId("recovery-eq-secret-records").hidden, true);
  assert.equal(panel.byId("recovery-eq-public-records").hidden, true);
  assert.equal(result.hidden, true);
  assert.equal(panel.byId("recovery-eq-concealed").hidden, false);

  panel.byId("recovery-eq-unconceal").onclick();

  for (const [id, value] of Object.entries(records)) assert.equal(panel.byId(id).value, value, id);
  assert.equal(panel.byId("recovery-eq-secret-records").hidden, false);
  assert.equal(panel.byId("recovery-eq-public-records").hidden, false);
  assert.equal(result.hidden, false);
  assert.equal(panel.byId("recovery-eq-concealed").hidden, true);
});

test("conceal() with only public fields filled empties and hides every field", () => {
  const panel = mountPanel();
  const records = {
    "recovery-eq-extended": BIP84_XPUB,
    "recovery-eq-descriptor": `wpkh(${BIP84_ZPUB}/0/*)`,
    "recovery-eq-address": BIP84_ADDR0,
    "recovery-eq-index": "25",
  };
  fill(panel, records);
  const result = panel.byId("recovery-eq-result");

  panel.view.conceal();

  for (const id of Object.keys(records)) assert.equal(panel.byId(id).value, "", id);
  assert.equal(panel.byId("recovery-eq-phrase").value, "");
  assert.equal(panel.byId("recovery-eq-passphrase").value, "");
  assert.equal(panel.byId("recovery-eq-secret-records").hidden, true);
  assert.equal(panel.byId("recovery-eq-public-records").hidden, true);
  assert.equal(result.hidden, true);
  assert.equal(panel.byId("recovery-eq-concealed").hidden, false);

  panel.byId("recovery-eq-unconceal").onclick();

  for (const [id, value] of Object.entries(records)) assert.equal(panel.byId(id).value, value, id);
  assert.equal(panel.byId("recovery-eq-phrase").value, "");
  assert.equal(panel.byId("recovery-eq-passphrase").value, "");
  assert.equal(panel.byId("recovery-eq-secret-records").hidden, false);
  assert.equal(panel.byId("recovery-eq-public-records").hidden, false);
  assert.equal(result.hidden, false);
  assert.equal(panel.byId("recovery-eq-concealed").hidden, true);
});

test("conceal() removes an unrecognised decorated key shape from every field value", () => {
  const panel = mountPanel();
  // Synthetic public test data whose decorated shape is not a known refusal.
  const decorated = "key: " + "ab".repeat(32) + ".";
  fill(panel, {
    "recovery-eq-phrase": BIP84_MNEMONIC,
    "recovery-eq-extended": decorated,
    "recovery-eq-address": BIP84_ADDR0,
  });

  panel.view.conceal();

  const ids = [
    "recovery-eq-phrase", "recovery-eq-passphrase", "recovery-eq-extended",
    "recovery-eq-descriptor", "recovery-eq-address", "recovery-eq-index",
  ];
  for (const id of ids) assert.equal(panel.byId(id).value, "", id);
  assert.equal(refusalNote(panel), null);

  panel.byId("recovery-eq-unconceal").onclick();
  assert.equal(panel.byId("recovery-eq-phrase").value, BIP84_MNEMONIC);
  assert.equal(panel.byId("recovery-eq-extended").value, decorated);
  assert.equal(panel.byId("recovery-eq-address").value, BIP84_ADDR0);
});

test("conceal() ignores the default index but holds an explicitly typed index", () => {
  const panel = mountPanel();
  const index = panel.byId("recovery-eq-index");
  const concealed = panel.byId("recovery-eq-concealed");
  const publicRecords = panel.byId("recovery-eq-public-records");

  panel.view.conceal();
  assert.equal(concealed.hidden, true);
  assert.equal(publicRecords.hidden, false);
  assert.equal(index.value, "0");

  index.value = "5";
  panel.view.conceal();
  assert.equal(concealed.hidden, false);
  assert.equal(publicRecords.hidden, true);
  assert.equal(index.value, "");

  panel.byId("recovery-eq-unconceal").onclick();
  assert.equal(index.value, "5");
  assert.equal(publicRecords.hidden, false);
});

test("conceal() with all six fields empty is a no-op", () => {
  const panel = mountPanel();
  panel.view.clear();

  panel.view.conceal();

  assert.equal(panel.byId("recovery-eq-secret-records").hidden, false);
  assert.equal(panel.byId("recovery-eq-public-records").hidden, false);
  assert.equal(panel.byId("recovery-eq-result").hidden, false);
  assert.equal(panel.byId("recovery-eq-concealed").hidden, true);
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

test("clear() while concealed drops every held value and the concealed block", () => {
  const panel = mountPanel();
  const records = {
    "recovery-eq-phrase": BIP84_MNEMONIC,
    "recovery-eq-passphrase": "TREZOR",
    "recovery-eq-extended": BIP84_ZPUB,
    "recovery-eq-descriptor": `wpkh(${BIP84_ZPUB}/0/*)`,
    "recovery-eq-address": BIP84_ADDR0,
    "recovery-eq-index": "25",
  };
  fill(panel, records);
  panel.view.conceal();
  assert.equal(panel.byId("recovery-eq-concealed").hidden, false);

  panel.view.clear();

  assert.equal(panel.byId("recovery-eq-concealed").hidden, true);
  assert.equal(panel.byId("recovery-eq-secret-records").hidden, false);
  assert.equal(panel.byId("recovery-eq-public-records").hidden, false);
  assert.equal(panel.byId("recovery-eq-result").hidden, false);
  assert.equal(panel.byId("recovery-eq-result").getAttribute("data-state"), "empty");
  for (const id of Object.keys(records)) assert.equal(panel.byId(id).value, "", id);

  panel.byId("recovery-eq-unconceal").onclick();
  for (const id of Object.keys(records)) assert.equal(panel.byId(id).value, "", id);
  assert.equal(panel.byId("recovery-eq-concealed").hidden, true);
});

test("the receive index hint is mounted", () => {
  const panel = mountPanel();
  assert.ok(panel.byId("recovery-eq-index-hint"));
});

test("a refused descriptor index renders Not checked, not Mismatch, and no index line", () => {
  const panel = mountPanel();
  fill(panel, {
    "recovery-eq-descriptor": `wpkh(${BIP84_ZPUB}/0/*)`,
    "recovery-eq-address": BIP84_ADDR0,
    "recovery-eq-index": "1.5",
  });
  compare(panel);
  const result = panel.byId("recovery-eq-result");
  assert.equal(result.getAttribute("data-state"), "insufficient");
  assert.ok(findByData(result, "data-recovery-eq-verdict", "insufficient"));
  assert.equal(stepItem(panel, "Support"), null);
  assert.equal(scopeLine(panel, "receive-index"), null);
  assert.equal(scopeLine(panel, "first-20"), null);
});

test("the real module's passphrase refusal renders the same Not checked result", () => {
  const panel = mountPanel({
    // The view's own passphrase guard runs first; add the passphrase to the
    // real module call so its refused outcome is the one being rendered.
    compare: (artifacts, options) => compareRecoveryArtifacts({ ...artifacts, passphrase: "TREZOR" }, options),
  });
  fill(panel, {
    "recovery-eq-extended": BIP84_ZPUB,
    "recovery-eq-address": BIP84_ADDR0,
  });
  compare(panel);
  const result = panel.byId("recovery-eq-result");
  assert.equal(result.getAttribute("data-state"), "insufficient");
  assert.ok(findByData(result, "data-recovery-eq-verdict", "insufficient"));
  assert.equal(stepItem(panel, "Receive address"), null);
  assert.equal(scopeLine(panel, "first-20"), null);
});

test("a Support refusal does not hide a real comparison mismatch", () => {
  const panel = mountPanel();
  fill(panel, {
    ...consistentRecords(),
    // The final word is not in the BIP-39 word list, so Support fails.
    "recovery-eq-phrase": BIP84_MNEMONIC.replace(/about$/, "abou"),
    // A usable descriptor keeps this an index-0 address comparison, not a
    // bounded fallback scan miss.
    "recovery-eq-descriptor": `wpkh(${BIP84_XPUB}/0/*)`,
    "recovery-eq-address": OTHER_ADDRESS,
  });
  compare(panel);
  const result = panel.byId("recovery-eq-result");
  assert.equal(result.getAttribute("data-state"), "inconsistent");
  assert.ok(findByData(result, "data-recovery-eq-verdict", "inconsistent"));
  const receiveAddress = stepItem(panel, "Receive address");
  assert.ok(receiveAddress);
  assert.equal(receiveAddress.getAttribute("data-recovery-eq-step-state"), "mismatch");
});

test("a descriptor match at index 3 renders only its index line", () => {
  let seenIndex = null;
  const panel = mountPanel({
    compare: (_artifacts, options) => {
      seenIndex = options.receiveIndex;
      return { verdict: "consistent", descriptorUsed: true, steps: [{ name: "Receive address", ok: true }] };
    },
  });
  fill(panel, {
    "recovery-eq-descriptor": `wpkh(${BIP84_ZPUB}/0/*)`,
    "recovery-eq-address": BIP84_ADDR0,
    "recovery-eq-index": "3",
  });
  compare(panel);
  const result = panel.byId("recovery-eq-result");
  assert.equal(seenIndex, 3);
  assert.equal(result.getAttribute("data-state"), "consistent");
  assert.ok(scopeLine(panel, "receive-index"));
  assert.equal(scopeLine(panel, "first-20"), null);
});

test("a descriptor address mismatch at index 3 still renders its index line", () => {
  const panel = mountPanel({
    compare: () => ({
      verdict: "inconsistent",
      mismatchAt: "Receive address",
      descriptorUsed: true,
      steps: [{ name: "Receive address", ok: false }],
    }),
  });
  fill(panel, {
    "recovery-eq-descriptor": `wpkh(${BIP84_ZPUB}/0/*)`,
    "recovery-eq-address": OTHER_ADDRESS,
    "recovery-eq-index": "3",
  });
  compare(panel);
  const result = panel.byId("recovery-eq-result");
  assert.equal(result.getAttribute("data-state"), "inconsistent");
  assert.ok(findByData(result, "data-recovery-eq-verdict", "inconsistent"));
  const receiveAddress = stepItem(panel, "Receive address");
  assert.ok(receiveAddress);
  assert.equal(receiveAddress.getAttribute("data-recovery-eq-step-state"), "mismatch");
  assert.ok(scopeLine(panel, "receive-index"));
  assert.equal(scopeLine(panel, "first-20"), null);
});

test("an undetermined app network fails closed without calling the comparator", () => {
  const records = {
    "recovery-eq-extended": BIP84_TESTNET_TPUB,
    "recovery-eq-address": BIP84_TESTNET_ADDR0,
  };
  const control = mountPanel({ network: () => "testnet" });
  fill(control, records);
  compare(control);
  assert.equal(control.byId("recovery-eq-result").getAttribute("data-state"), "consistent");

  for (const [label, network] of [
    ["throwing", () => { throw new Error("network unavailable"); }],
    ["unrecognised", () => "bogus"],
  ]) {
    let calls = 0;
    const panel = mountPanel({
      network,
      compare: (artifacts, options) => {
        calls += 1;
        return compareRecoveryArtifacts(artifacts, options);
      },
    });
    fill(panel, records);
    compare(panel);

    const result = panel.byId("recovery-eq-result");
    assert.equal(result.getAttribute("data-state"), "insufficient", label);
    assert.equal(calls, 0, label);
    const note = findByData(result, "data-recovery-eq-verdict", "insufficient");
    assert.ok(note, label);
    assert.ok(findByData(note, "data-recovery-eq-reason", "failed"), label);
    assert.equal(findByData(note, "data-recovery-eq-reason", "unsupported"), null, label);
    assert.equal(findByData(note, "data-recovery-eq-reason", "nothing-to-compare"), null, label);
    assert.notEqual(result.getAttribute("data-state"), "consistent", label);
  }
});

test("regtest is not checked without calling the module", () => {
  let calls = 0;
  const panel = mountPanel({
    network: () => "regtest",
    compare: () => {
      calls += 1;
      return { verdict: "consistent", steps: [] };
    },
  });
  fill(panel, consistentRecords());
  compare(panel);
  const result = panel.byId("recovery-eq-result");
  assert.equal(calls, 0);
  assert.equal(result.getAttribute("data-state"), "insufficient");
  assert.ok(findByData(result, "data-recovery-eq-verdict", "insufficient"));
  assert.equal(findByData(result, "data-recovery-eq-network-note", "signet"), null);
});

test("signet is compared as testnet and adds a network note", () => {
  let seenNetwork = null;
  const match = () => ({ verdict: "consistent", steps: [] });
  const records = {
    "recovery-eq-extended": BIP84_TESTNET_TPUB,
    "recovery-eq-address": BIP84_TESTNET_ADDR0,
  };
  const panel = mountPanel({
    network: () => "signet",
    compare: (_artifacts, options) => {
      seenNetwork = options.network;
      return match();
    },
  });
  fill(panel, records);
  compare(panel);
  const result = panel.byId("recovery-eq-result");
  assert.equal(seenNetwork, "testnet");
  assert.equal(result.getAttribute("data-state"), "consistent");
  assert.ok(findByData(result, "data-recovery-eq-network-note", "signet"));

  const testnet = mountPanel({ network: () => "testnet", compare: match });
  fill(testnet, records);
  compare(testnet);
  const testnetResult = testnet.byId("recovery-eq-result");
  assert.equal(testnetResult.getAttribute("data-state"), "consistent");
  assert.equal(findByData(testnetResult, "data-recovery-eq-network-note", "signet"), null);
});

test("a thrown module call reports an incomplete comparison", () => {
  const panel = mountPanel({
    compare: () => {
      throw new Error();
    },
  });
  fill(panel, consistentRecords());
  compare(panel);
  const result = panel.byId("recovery-eq-result");
  assert.equal(result.getAttribute("data-state"), "insufficient");
  assert.ok(findByData(result, "data-recovery-eq-verdict", "insufficient"));
});

test("a Support failure is Not checked even when a module says insufficient", () => {
  const panel = mountPanel({
    compare: () => ({
      verdict: "insufficient",
      steps: [{ name: "Support", ok: false }],
    }),
  });
  fill(panel, consistentRecords());
  compare(panel);
  const result = panel.byId("recovery-eq-result");
  assert.equal(result.getAttribute("data-state"), "insufficient");
  assert.ok(findByData(result, "data-recovery-eq-verdict", "insufficient"));
  assert.equal(stepItem(panel, "Support"), null);
});

test("Compare while concealed still sweeps private material from public fields", () => {
  let calls = 0;
  const panel = mountPanel({
    compare: () => {
      calls += 1;
      return { verdict: "insufficient", steps: [] };
    },
  });
  fill(panel, { "recovery-eq-phrase": BIP84_MNEMONIC });
  panel.view.conceal();
  panel.byId("recovery-eq-address").value = "K" + "1".repeat(50);

  compare(panel);

  assert.equal(panel.byId("recovery-eq-address").value, "");
  assert.equal(calls, 0);
  assert.equal(panel.byId("recovery-eq-result").getAttribute("data-state"), "error");
  assert.ok(refusalNote(panel));
});

test("conceal() clears private material from public fields without a Compare", () => {
  const wifShaped = "K" + "1".repeat(50);
  const cases = [
    ["recovery-eq-extended", BIP32_XPRV],
    ["recovery-eq-address", wifShaped],
    ["recovery-eq-descriptor", `wpkh(${BIP32_XPRV}/0/*)`],
  ];
  for (const [id, value] of cases) {
    const panel = mountPanel();
    fill(panel, { [id]: value });
    panel.view.conceal();
    assert.equal(panel.byId(id).value, "", id);
    const result = panel.byId("recovery-eq-result");
    assert.equal(result.getAttribute("data-state"), "error", id);
    assert.ok(refusalNote(panel), id);
  }
});

test("conceal() restores the phrase but never restores a cleared xprv", () => {
  const panel = mountPanel();
  fill(panel, {
    "recovery-eq-phrase": BIP84_MNEMONIC,
    "recovery-eq-extended": BIP32_XPRV,
  });

  panel.view.conceal();

  assert.equal(panel.byId("recovery-eq-extended").value, "");
  assert.equal(panel.byId("recovery-eq-phrase").value, "");
  assert.equal(panel.byId("recovery-eq-concealed").hidden, false);

  panel.byId("recovery-eq-unconceal").onclick();

  assert.equal(panel.byId("recovery-eq-phrase").value, BIP84_MNEMONIC);
  assert.equal(panel.byId("recovery-eq-extended").value, "");
  assert.equal(panel.byId("recovery-eq-result").getAttribute("data-state"), "error");
});

test("conceal() hides and restores an xpub in the extended-key field", () => {
  const panel = mountPanel();
  fill(panel, {
    "recovery-eq-phrase": BIP84_MNEMONIC,
    "recovery-eq-extended": BIP32_XPUB,
  });

  panel.view.conceal();
  assert.equal(panel.byId("recovery-eq-extended").value, "");
  assert.equal(panel.byId("recovery-eq-public-records").hidden, true);

  panel.byId("recovery-eq-unconceal").onclick();
  assert.equal(panel.byId("recovery-eq-extended").value, BIP32_XPUB);
  assert.equal(panel.byId("recovery-eq-phrase").value, BIP84_MNEMONIC);
  assert.equal(panel.byId("recovery-eq-public-records").hidden, false);
});

test("raw hex and mini private keys are refused on Compare and cleared by conceal()", () => {
  // Private key 1 and a mini-key-shaped string are synthetic public test data;
  // the view refuses these shapes without decoding them.
  const rawHex = "00".repeat(31) + "01";
  const miniKey = "S" + "1".repeat(29);
  const miniKey26 = "S" + "1".repeat(25);
  const cases = [
    ["recovery-eq-address", rawHex],
    ["recovery-eq-address", miniKey],
    ["recovery-eq-address", miniKey26],
    ["recovery-eq-extended", rawHex],
    ["recovery-eq-descriptor", miniKey],
  ];
  for (const [id, value] of cases) {
    for (const action of ["compare", "conceal"]) {
      const panel = mountPanel();
      fill(panel, { [id]: value });
      if (action === "compare") compare(panel);
      else panel.view.conceal();

      assert.equal(panel.byId(id).value, "", `${id} ${action}`);
      const result = panel.byId("recovery-eq-result");
      assert.equal(result.getAttribute("data-state"), "error", `${id} ${action}`);
      assert.ok(refusalNote(panel), `${id} ${action}`);
    }
  }
});

test("a tr() descriptor with a 64-hex x-only key is not refused and survives concealment", () => {
  // X coordinate of the secp256k1 generator point: a public x-only key.
  const xOnly = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
  const descriptor = `tr(${xOnly})`;
  let calls = 0;
  const panel = mountPanel({
    compare: () => {
      calls += 1;
      return { verdict: "insufficient", steps: [] };
    },
  });
  fill(panel, {
    "recovery-eq-descriptor": descriptor,
    "recovery-eq-address": BIP84_ADDR0,
  });

  compare(panel);
  assert.equal(calls, 1);
  assert.equal(panel.byId("recovery-eq-descriptor").value, descriptor);
  assert.equal(panel.byId("recovery-eq-result").getAttribute("data-state"), "insufficient");

  panel.view.conceal();
  assert.equal(panel.byId("recovery-eq-descriptor").value, "");
  assert.equal(panel.byId("recovery-eq-address").value, "");

  panel.byId("recovery-eq-unconceal").onclick();
  assert.equal(panel.byId("recovery-eq-descriptor").value, descriptor);
  assert.equal(panel.byId("recovery-eq-address").value, BIP84_ADDR0);
});

test("all-hex WIF-shaped runs in a tr() x-only key are not refused", () => {
  for (const start of ["5", "9", "c"]) {
    for (const length of [51, 52]) {
      // A zero supplies the token boundary; the remaining run is all hex.
      const xOnly = "0".repeat(64 - length) + start + "a".repeat(length - 1);
      const descriptor = `tr(${xOnly})`;
      let calls = 0;
      const panel = mountPanel({
        compare: () => {
          calls += 1;
          return { verdict: "insufficient", steps: [] };
        },
      });
      fill(panel, {
        "recovery-eq-descriptor": descriptor,
        "recovery-eq-address": BIP84_ADDR0,
      });
      compare(panel);

      const label = `${start} ${length}`;
      assert.equal(calls, 1, label);
      assert.equal(panel.byId("recovery-eq-descriptor").value, descriptor, label);
      assert.equal(panel.byId("recovery-eq-result").getAttribute("data-state"), "insufficient", label);
      assert.equal(refusalNote(panel), null, label);
    }
  }
});

test("an unrelated refused key does not hide a used change descriptor", () => {
  const panel = mountPanel({
    compare: () => ({
      verdict: "inconsistent",
      mismatchAt: "Support",
      descriptorUsed: true,
      descriptorBranch: 1,
      steps: [
        { name: "Support", ok: false },
        { name: "Receive address", ok: false },
      ],
    }),
  });
  fill(panel, {
    "recovery-eq-extended": "not-an-xpub",
    "recovery-eq-descriptor": `wpkh(${BIP84_ZPUB}/1/*)`,
    "recovery-eq-address": OTHER_ADDRESS,
  });
  compare(panel);

  const result = panel.byId("recovery-eq-result");
  assert.equal(result.getAttribute("data-state"), "inconsistent");
  assert.ok(findByData(result, "data-recovery-eq-verdict", "inconsistent"));
  assert.equal(findByData(result, "data-recovery-eq-verdict", "not-found"), null);
  const step = stepItem(panel, "Receive address");
  assert.ok(step);
  assert.equal(step.getAttribute("data-recovery-eq-step-state"), "mismatch");
  assert.equal(step.getAttribute("data-recovery-eq-branch"), "change");
  assert.ok(scopeLine(panel, "change-index"));
  assert.equal(scopeLine(panel, "receive-index"), null);
});

test("a usable change-branch mismatch uses the change branch in its step and scope", () => {
  const panel = mountPanel({
    compare: () => ({
      verdict: "inconsistent",
      mismatchAt: "Receive address",
      descriptorUsed: true,
      descriptorBranch: 1,
      steps: [{ name: "Receive address", ok: false }],
    }),
  });
  fill(panel, {
    "recovery-eq-phrase": BIP84_MNEMONIC,
    "recovery-eq-descriptor": `wpkh(${BIP84_ZPUB}/1/*)`,
    "recovery-eq-address": OTHER_ADDRESS,
  });
  compare(panel);

  const result = panel.byId("recovery-eq-result");
  assert.equal(result.getAttribute("data-state"), "inconsistent");
  assert.ok(findByData(result, "data-recovery-eq-verdict", "inconsistent"));
  assert.equal(scopeLine(panel, "receive-index"), null);
  assert.ok(scopeLine(panel, "change-index"));
  assert.equal(scopeLine(panel, "first-20"), null);
  const step = stepItem(panel, "Receive address");
  assert.ok(step);
  assert.equal(step.getAttribute("data-recovery-eq-step-state"), "mismatch");
  assert.equal(step.getAttribute("data-recovery-eq-branch"), "change");
});

test("an underivable change-branch descriptor keeps the fallback scan's receive label", () => {
  // BIP-32 extended public keys carry a compressed public key. Changing its
  // prefix to 0x04 leaves valid base58check and a parseable descriptor claim,
  // but the key cannot derive /1/0.
  const keyBytes = base58checkDecode(BIP32_XPUB);
  keyBytes[45] = 0x04;
  const underivableXpub = base58checkEncode(keyBytes);
  keyBytes.fill(0);
  let moduleOutcome = null;
  const panel = mountPanel({
    compare: (artifacts, options) => {
      moduleOutcome = compareRecoveryArtifacts(artifacts, options);
      return moduleOutcome;
    },
  });
  fill(panel, {
    // Another wallet's phrase adds an Account key mismatch, keeping this
    // fallback scan a real mismatch while its receive label is checked.
    "recovery-eq-phrase": BIP39_24_MNEMONIC,
    "recovery-eq-extended": BIP84_ZPUB,
    "recovery-eq-descriptor": `wpkh(${underivableXpub}/1/*)`,
    "recovery-eq-address": OTHER_ADDRESS,
  });
  compare(panel);

  assert.equal(moduleOutcome.descriptorBranch, 1);
  assert.ok(moduleOutcome.steps.some((step) => step.name === "Support" && step.ok === false));
  assert.ok(moduleOutcome.steps.some((step) => step.name === "Receive address" && step.ok === false));
  const result = panel.byId("recovery-eq-result");
  assert.equal(result.getAttribute("data-state"), "key-not-found");
  assert.ok(findByData(result, "data-recovery-eq-verdict", "key-not-found"));
  const step = stepItem(panel, "Receive address");
  assert.ok(step);
  assert.equal(step.getAttribute("data-recovery-eq-step"), "Receive address");
  assert.equal(step.getAttribute("data-recovery-eq-branch"), null);
  assert.equal(findByData(result, "data-recovery-eq-branch", "change"), null);
});

test("an unusable descriptor adds no first-20 scope under Not checked", () => {
  const panel = mountPanel();
  fill(panel, {
    "recovery-eq-extended": BIP84_ZPUB,
    // This key path is outside the module's descriptor scope, so the real
    // module falls back to the zpub's 20 receive + 20 change scan.
    "recovery-eq-descriptor": `wpkh(${BIP32_XPUB}/1'/0/*)`,
    "recovery-eq-address": BIP84_ADDR0,
  });
  compare(panel);

  const result = panel.byId("recovery-eq-result");
  assert.equal(result.getAttribute("data-state"), "insufficient");
  assert.equal(scopeLine(panel, "first-20"), null);
  assert.equal(scopeLine(panel, "receive-index"), null);
  assert.equal(scopeLine(panel, "change-index"), null);
});

test("descriptorBranch 1 renders the change step and change-index scope", () => {
  const panel = mountPanel({
    compare: () => ({
      verdict: "consistent",
      descriptorUsed: true,
      descriptorBranch: 1,
      steps: [{ name: "Receive address", ok: true }],
    }),
  });
  fill(panel, {
    "recovery-eq-descriptor": `wpkh(${BIP84_ZPUB}/1/*)`,
    "recovery-eq-address": BIP84_ADDR0,
    "recovery-eq-index": "3",
  });
  compare(panel);

  const step = stepItem(panel, "Receive address");
  assert.ok(step);
  assert.equal(step.getAttribute("data-recovery-eq-step"), "Receive address");
  assert.equal(step.getAttribute("data-recovery-eq-branch"), "change");
  assert.equal(step.getAttribute("data-recovery-eq-step-state"), "match");
  assert.ok(scopeLine(panel, "change-index"));
  assert.equal(scopeLine(panel, "receive-index"), null);
  assert.equal(scopeLine(panel, "first-20"), null);
});

test("only an exact descriptorBranch 1 changes the receive rendering", () => {
  for (const descriptorBranch of [0, null, "1", 2]) {
    const panel = mountPanel({
      compare: () => ({
        verdict: "consistent",
        descriptorUsed: true,
        descriptorBranch,
        steps: [{ name: "Receive address", ok: true }],
      }),
    });
    fill(panel, {
      "recovery-eq-descriptor": `wpkh(${BIP84_ZPUB}/0/*)`,
      "recovery-eq-address": BIP84_ADDR0,
    });
    compare(panel);

    const step = stepItem(panel, "Receive address");
    assert.ok(step);
    assert.equal(step.getAttribute("data-recovery-eq-branch"), null, String(descriptorBranch));
    assert.ok(scopeLine(panel, "receive-index"), String(descriptorBranch));
    assert.equal(scopeLine(panel, "change-index"), null, String(descriptorBranch));
  }
});

test("destroy() wipes and empties the panel, detaches handlers and makes later calls no-ops", () => {
  let comparisons = 0;
  let translations = 0;
  const panel = mountPanel({
    translate: (text) => {
      translations += 1;
      return text;
    },
    compare: () => {
      comparisons += 1;
      return { verdict: "consistent", steps: [] };
    },
  });
  fill(panel, {
    ...consistentRecords(),
    "recovery-eq-passphrase": "TREZOR",
    "recovery-eq-descriptor": `wpkh(${BIP84_ZPUB}/0/*)`,
    "recovery-eq-index": "25",
  });
  compare(panel);
  assert.equal(comparisons, 1);

  const inputs = [
    "recovery-eq-phrase", "recovery-eq-passphrase", "recovery-eq-extended",
    "recovery-eq-descriptor", "recovery-eq-address", "recovery-eq-index",
  ].map((id) => panel.byId(id));
  const result = panel.byId("recovery-eq-result");
  const compareButton = panel.byId("recovery-eq-compare");
  const unconcealButton = panel.byId("recovery-eq-unconceal");
  const compareNow = compareButton.onclick;
  const unconcealNow = unconcealButton.onclick;
  panel.view.conceal();
  assert.equal(panel.byId("recovery-eq-concealed").hidden, false);
  assert.equal(typeof panel.view.destroy, "function");

  panel.view.destroy();

  assert.equal(panel.host.textContent, "");
  assert.equal(Array.from(panel.host.children ?? panel.host.childNodes ?? []).length, 0);
  for (const input of inputs) assert.equal(input.value, "");
  assert.equal(result.getAttribute("data-state"), "empty");
  assert.equal(compareButton.onclick, null);
  assert.equal(unconcealButton.onclick, null);

  const translationsAfterDestroy = translations;
  panel.view.conceal();
  panel.view.retranslate();
  panel.view.clear();
  compareNow();
  unconcealNow();
  panel.view.destroy();
  assert.equal(comparisons, 1);
  assert.equal(translations, translationsAfterDestroy);
  assert.equal(result.getAttribute("data-state"), "empty");
  for (const input of inputs) assert.equal(input.value, "");

  result.setAttribute("data-state", "detached");
  panel.doc.dispatchEvent(new Event("hodl:network-default"));
  assert.equal(result.getAttribute("data-state"), "detached");
});

test("valid addresses are not swept as embedded WIF on conceal or Compare", () => {
  let state = 0x6d2b79f5;
  const nextByte = () => {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
    return state >>> 24;
  };
  const addresses = [];
  for (let i = 0; i < 40; i += 1) {
    let derived = null;
    for (let attempt = 0; !derived && attempt < 100; attempt += 1) {
      const key = Uint8Array.from({ length: 33 }, nextByte);
      key[0] = 2 + (key[0] & 1);
      try {
        derived = [
          addressFor("p2tr", key.slice(1), "mainnet"),
          addressFor("p2tr", key.slice(1), "testnet"),
          addressFor("p2wpkh", key, "mainnet"),
          addressFor("p2wpkh", key, "testnet"),
        ];
      } catch {
        // Not every pseudo-random x coordinate is a secp256k1 point.
      }
    }
    assert.ok(derived, "deterministic public-key fixture");
    for (const address of derived) addresses.push(address, address.toUpperCase());
  }

  // addressFor("p2tr") applies the BIP-86 tweak, so an internal key's bytes
  // do not occupy fixed positions in its address. Validate this x-only key
  // with that pinned primitive, then render an OP_1 push of the same output
  // key directly. Bytes 3 and 4 encode as "05" at positions 9 and 10; the
  // zero tail leaves only the checksum to sweep for a Base58-compatible run.
  const craftedKey = new Uint8Array(32);
  craftedKey[3] = 0x3e;
  craftedKey[4] = 0x80;
  let crafted = null;
  for (let first = 0; first < 256 && !crafted; first += 1) {
    craftedKey[0] = first;
    let candidate;
    try {
      addressFor("p2tr", craftedKey, "mainnet");
      candidate = addressFromScript(Uint8Array.from([0x51, 0x20, ...craftedKey]), "mainnet");
    } catch {
      continue;
    }
    if (!candidate) continue;
    const run = candidate.slice(10);
    if (candidate.slice(9, 11) === "05" && /^5[1-9A-HJ-NP-Za-km-z]{51}$/.test(run)) {
      crafted = candidate;
    }
  }
  assert.ok(crafted, "a valid P2TR address with a WIF-shaped suffix");
  addresses.push(crafted, crafted.toUpperCase());
  assert.ok(addresses.length >= 300);

  const panel = mountPanel();
  for (const value of addresses) {
    panel.view.clear();
    fill(panel, {
      "recovery-eq-address": value,
      "recovery-eq-descriptor": `addr(${value})`,
    });
    panel.view.conceal();
    panel.byId("recovery-eq-unconceal").onclick();
    assert.equal(panel.byId("recovery-eq-address").value, value, value);
    assert.equal(panel.byId("recovery-eq-descriptor").value, `addr(${value})`, value);
    assert.equal(refusalNote(panel), null, value);
  }

  for (const value of [crafted, ...addresses.slice(0, 10)]) {
    const testnet = value.toLowerCase().startsWith("tb1");
    let calls = 0;
    const compared = mountPanel({
      network: () => (testnet ? "testnet" : "mainnet"),
      compare: () => {
        calls += 1;
        return { verdict: "insufficient", steps: [] };
      },
    });
    fill(compared, {
      "recovery-eq-extended": testnet ? BIP84_TESTNET_TPUB : BIP84_ZPUB,
      "recovery-eq-address": value,
      "recovery-eq-descriptor": `addr(${value})`,
    });
    compare(compared);

    assert.equal(errorNote(compared, "private"), null, value);
    assert.equal(compared.byId("recovery-eq-address").value, value, value);
    assert.equal(compared.byId("recovery-eq-descriptor").value, `addr(${value})`, value);
    assert.equal(calls, 1, value);
  }
});

test("embedded WIF token boundaries still refuse and clear private material", () => {
  // WIF-shaped synthetic public test data; the view refuses it without decoding.
  const wifShaped = "K" + "1".repeat(50);
  const cases = [
    ["wpkh()", "recovery-eq-descriptor", `wpkh(${wifShaped})`],
    ["key origin", "recovery-eq-descriptor", `[73c5da0a/84'/0'/0']${wifShaped}`],
    ["comma", "recovery-eq-descriptor", `wpkh(${BIP84_XPUB}/0/*),${wifShaped}`],
    ["whole value", "recovery-eq-address", wifShaped],
  ];
  for (const [kind, id, value] of cases) {
    for (const action of ["compare", "conceal"]) {
      let calls = 0;
      const panel = mountPanel({
        compare: () => {
          calls += 1;
          return { verdict: "insufficient", steps: [] };
        },
      });
      fill(panel, { [id]: value });
      if (action === "compare") compare(panel);
      else panel.view.conceal();

      const label = `${kind} ${action}`;
      assert.equal(panel.byId(id).value, "", label);
      assert.equal(calls, 0, label);
      assert.equal(panel.byId("recovery-eq-result").getAttribute("data-state"), "error", label);
      assert.ok(refusalNote(panel), label);
    }
  }
});

test("a stray non-Base58 alphanumeric neighbour does not hide embedded WIF", () => {
  // Synthetic public test data with no long digit run; the view refuses this
  // 52-character compressed-WIF shape without decoding it.
  const wifShaped = "K" + "a1".repeat(25) + "a";
  assert.equal(wifShaped.length, 52);
  const cases = [
    ["trailing O in wpkh", "recovery-eq-descriptor", `wpkh(${wifShaped}O)`],
    ["leading O in wpkh", "recovery-eq-descriptor", `wpkh(O${wifShaped})`],
    ["trailing 0", "recovery-eq-descriptor", `${wifShaped}0`],
    ["trailing l", "recovery-eq-descriptor", `${wifShaped}l`],
    ["leading I", "recovery-eq-descriptor", `I${wifShaped}`],
    ["address field", "recovery-eq-address", `${wifShaped}O`],
    ["extended field", "recovery-eq-extended", `${wifShaped}O`],
  ];
  for (const [kind, id, value] of cases) {
    for (const action of ["compare", "conceal"]) {
      let calls = 0;
      const panel = mountPanel({
        compare: () => {
          calls += 1;
          return { verdict: "insufficient", steps: [] };
        },
      });
      fill(panel, {
        "recovery-eq-phrase": BIP84_MNEMONIC,
        [id]: value,
      });
      if (action === "compare") compare(panel);
      else panel.view.conceal();

      const label = `${kind} ${action}`;
      assert.equal(panel.byId(id).value, "", label);
      assert.equal(calls, 0, label);
      assert.equal(panel.byId("recovery-eq-result").getAttribute("data-state"), "error", label);
      assert.ok(refusalNote(panel), label);

      if (action === "conceal") {
        assert.equal(panel.byId("recovery-eq-concealed").hidden, false, label);
        panel.byId("recovery-eq-unconceal").onclick();
        assert.equal(panel.byId(id).value, "", label);
        assert.equal(panel.byId("recovery-eq-phrase").value, BIP84_MNEMONIC, label);
      }
    }
  }
});

test("embedded-WIF screening is linear-time on a 100,000-character descriptor", () => {
  const value = "K1a!".repeat(25000);
  assert.equal(value.length, 100000);
  const panel = mountPanel();
  fill(panel, { "recovery-eq-descriptor": value });

  const started = performance.now();
  compare(panel);
  const elapsed = performance.now() - started;

  assert.equal(refusalNote(panel), null);
  assert.ok(errorNote(panel, "too-few"));
  assert.equal(panel.byId("recovery-eq-descriptor").value, value);
  assert.ok(elapsed < 1000, `screening took ${elapsed}ms`);
});

test("embedded-WIF screening covers excluded runs, address tokens and the final token", () => {
  const allHexRun = "5" + "a".repeat(51);
  const longAllHexToken = "0" + allHexRun + "0" + "b".repeat(99000);
  const allHexTokens = ("0" + allHexRun + "0!").repeat(1250);

  // Recreate the round-40 valid P2TR address with a WIF-shaped suffix.
  const craftedKey = new Uint8Array(32);
  craftedKey[3] = 0x3e;
  craftedKey[4] = 0x80;
  let crafted = null;
  for (let first = 0; first < 256 && !crafted; first += 1) {
    craftedKey[0] = first;
    let candidate;
    try {
      addressFor("p2tr", craftedKey, "mainnet");
      candidate = addressFromScript(Uint8Array.from([0x51, 0x20, ...craftedKey]), "mainnet");
    } catch {
      continue;
    }
    if (!candidate) continue;
    const run = candidate.slice(10);
    if (candidate.slice(9, 11) === "05" && /^5[1-9A-HJ-NP-Za-km-z]{51}$/.test(run)) {
      crafted = candidate;
    }
  }
  assert.ok(crafted, "a valid P2TR address with a WIF-shaped suffix");

  // Private key 1 is public test data. Encode its compressed mainnet WIF
  // with the repo's pinned Base58Check primitive, not the view.
  const wifPayload = new Uint8Array(34);
  wifPayload[0] = 0x80;
  wifPayload[32] = 1;
  wifPayload[33] = 1;
  const compressedWif = base58checkEncode(wifPayload);
  wifPayload.fill(0);
  assert.match(compressedWif, /^[KL][1-9A-HJ-NP-Za-km-z]{51}$/);

  const compareDescriptor = (value, label) => {
    const panel = mountPanel();
    fill(panel, { "recovery-eq-descriptor": value });
    const started = performance.now();
    compare(panel);
    const elapsed = performance.now() - started;
    assert.ok(elapsed < 1000, `${label}: screening took ${elapsed}ms`);
    return panel;
  };

  for (const [label, value] of [
    ["one long all-hex token", longAllHexToken],
    ["1,250 excluded all-hex tokens", allHexTokens],
    ["1,000 valid address tokens", Array.from({ length: 1000 }, () => crafted).join(",")],
  ]) {
    const panel = compareDescriptor(value, label);
    assert.equal(panel.byId("recovery-eq-result").getAttribute("data-state"), "error", label);
    assert.equal(refusalNote(panel), null, label);
    assert.ok(errorNote(panel, "too-few"), label);
    assert.equal(panel.byId("recovery-eq-descriptor").value, value, label);
  }

  // The repeated string ends in "!", so the WIF is the final token.
  const refused = compareDescriptor(allHexTokens + compressedWif, "final compressed WIF");
  assert.equal(refused.byId("recovery-eq-result").getAttribute("data-state"), "error");
  assert.ok(refusalNote(refused));
  assert.equal(refused.byId("recovery-eq-descriptor").value, "");

  const besideAddress = compareDescriptor(`addr(${BIP86_ADDR0}),${compressedWif}`, "WIF beside a valid address");
  assert.equal(besideAddress.byId("recovery-eq-result").getAttribute("data-state"), "error");
  assert.ok(refusalNote(besideAddress));
  assert.equal(besideAddress.byId("recovery-eq-descriptor").value, "");
});

test("invalid and other-network addresses are kept and refused before Compare", () => {
  const publicKey = HDKey.fromMasterSeed(mnemonicToSeedSync(BIP84_MNEMONIC))
    .derive("m/84'/0'/0'/0/0").publicKey;
  const regtestAddress = addressFor("p2wpkh", publicKey, "regtest");
  const testnetBase58 = addressFor("p2pkh", publicKey, "testnet");
  assert.ok(regtestAddress.startsWith("bcrt1"));
  assert.match(testnetBase58, /^[mn]/);
  // BIP-173's checksum detects every one-character substitution.
  const checksumTypo = BIP84_ADDR0.slice(0, -1) + "l";
  const cases = [
    ["checksum typo", "mainnet", checksumTypo, "invalid-address"],
    ["testnet bech32 on mainnet", "mainnet", BIP84_TESTNET_ADDR0, "address-network"],
    ["mainnet bech32 on testnet", "testnet", BIP84_ADDR0, "address-network"],
    ["regtest bech32 on mainnet", "mainnet", regtestAddress, "address-network"],
    ["testnet Base58 on mainnet", "mainnet", testnetBase58, "address-network"],
  ];
  for (const [label, network, value, kind] of cases) {
    let calls = 0;
    const panel = mountPanel({
      network: () => network,
      compare: () => {
        calls += 1;
        return { verdict: "insufficient", steps: [] };
      },
    });
    fill(panel, {
      "recovery-eq-extended": network === "testnet" ? BIP84_TESTNET_TPUB : BIP84_ZPUB,
      "recovery-eq-address": value,
    });
    compare(panel);

    assert.equal(calls, 0, label);
    assert.equal(panel.byId("recovery-eq-address").value, value, label);
    assert.equal(panel.byId("recovery-eq-result").getAttribute("data-state"), "error", label);
    assert.ok(errorNote(panel, kind), label);
    assert.equal(refusalNote(panel), null, label);
  }

  let calls = 0;
  const valid = mountPanel({
    compare: () => {
      calls += 1;
      return { verdict: "insufficient", steps: [] };
    },
  });
  fill(valid, {
    "recovery-eq-extended": BIP84_ZPUB,
    "recovery-eq-address": BIP84_ADDR0,
  });
  compare(valid);
  assert.equal(calls, 1);
  assert.equal(errorNote(valid, "invalid-address"), null);
  assert.equal(errorNote(valid, "address-network"), null);
  assert.equal(valid.byId("recovery-eq-address").value, BIP84_ADDR0);
});

test("pay-to-anchor is a valid mainnet address, including uppercase QR text", () => {
  assert.equal(P2A_ADDRESS, "bc1pfeessrawgf");
  for (const address of [P2A_ADDRESS, P2A_ADDRESS.toUpperCase()]) {
    let calls = 0;
    const panel = mountPanel({
      compare: () => {
        calls += 1;
        return { verdict: "insufficient", steps: [] };
      },
    });
    fill(panel, {
      "recovery-eq-extended": BIP84_ZPUB,
      "recovery-eq-address": address,
    });
    compare(panel);

    assert.equal(calls, 1, address);
    assert.equal(errorNote(panel, "invalid-address"), null, address);
    assert.equal(errorNote(panel, "address-network"), null, address);
    assert.equal(panel.byId("recovery-eq-address").value, address, address);
  }
});

test("a pay-to-anchor address next to a zpub renders not-found with the real comparator", () => {
  const panel = mountPanel();
  fill(panel, {
    "recovery-eq-extended": BIP84_ZPUB,
    "recovery-eq-address": P2A_ADDRESS,
  });
  compare(panel);

  const result = panel.byId("recovery-eq-result");
  assert.equal(result.getAttribute("data-state"), "not-found");
  assert.ok(findByData(result, "data-recovery-eq-verdict", "not-found"));
  assert.equal(findWithAttribute(result, "data-recovery-eq-error"), null);
});

test("a testnet pay-to-anchor address on a mainnet panel is a network error", () => {
  let calls = 0;
  const panel = mountPanel({
    compare: () => {
      calls += 1;
      return { verdict: "insufficient", steps: [] };
    },
  });
  fill(panel, {
    "recovery-eq-extended": BIP84_ZPUB,
    "recovery-eq-address": P2A_TESTNET_ADDRESS,
  });
  compare(panel);

  assert.equal(calls, 0);
  assert.equal(panel.byId("recovery-eq-result").getAttribute("data-state"), "error");
  assert.ok(errorNote(panel, "address-network"));
  assert.equal(errorNote(panel, "invalid-address"), null);
  assert.equal(panel.byId("recovery-eq-address").value, P2A_TESTNET_ADDRESS);
});

test("unknown-witness acceptance keeps every witness address refusal", () => {
  const mixedCase = BIP84_ADDR0.slice(0, 6) + BIP84_ADDR0.slice(6).toUpperCase();
  const cases = [
    ["1-byte program", bech32m.encode("bc", [1, ...bech32m.toWords(new Uint8Array(1))])],
    ["41-byte program", bech32m.encode("bc", [1, ...bech32m.toWords(new Uint8Array(41))])],
    ["v1 BIP-173 checksum", bech32.encode("bc", [1, ...bech32.toWords(Uint8Array.of(0x4e, 0x73))])],
    ["mixed-case bech32", mixedCase],
    ["v0 bad program length", bech32.encode("bc", [0, ...bech32.toWords(new Uint8Array(2))])],
  ];
  for (const [label, address] of cases) {
    let calls = 0;
    const panel = mountPanel({
      compare: () => {
        calls += 1;
        return { verdict: "insufficient", steps: [] };
      },
    });
    fill(panel, {
      "recovery-eq-extended": BIP84_ZPUB,
      "recovery-eq-address": address,
    });
    compare(panel);

    assert.equal(calls, 0, label);
    assert.equal(panel.byId("recovery-eq-result").getAttribute("data-state"), "error", label);
    assert.ok(errorNote(panel, "invalid-address"), label);
    assert.equal(errorNote(panel, "address-network"), null, label);
    assert.equal(refusalNote(panel), null, label);
    assert.equal(panel.byId("recovery-eq-address").value, address, label);
  }
});

test("a BIP-350 v2 witness address is accepted on mainnet", () => {
  const address = bech32m.encode("bc", [2, ...bech32m.toWords(new Uint8Array(32))]);
  let calls = 0;
  const panel = mountPanel({
    compare: () => {
      calls += 1;
      return { verdict: "insufficient", steps: [] };
    },
  });
  fill(panel, {
    "recovery-eq-extended": BIP84_ZPUB,
    "recovery-eq-address": address,
  });
  compare(panel);

  assert.equal(calls, 1);
  assert.equal(panel.byId("recovery-eq-result").getAttribute("data-state"), "insufficient");
  assert.equal(errorNote(panel, "invalid-address"), null);
  assert.equal(errorNote(panel, "address-network"), null);
  assert.equal(panel.byId("recovery-eq-address").value, address);
});

test("a BIP-350 v1 non-Taproot witness address is accepted on mainnet", () => {
  // BIP-350 uses Bech32m for v1 and allows 2..40-byte programs; only the
  // 32-byte v1 form is Taproot.
  const address = bech32m.encode("bc", [1, ...bech32m.toWords(new Uint8Array(20))]);
  let calls = 0;
  const panel = mountPanel({
    compare: () => {
      calls += 1;
      return { verdict: "insufficient", steps: [] };
    },
  });
  fill(panel, {
    "recovery-eq-extended": BIP84_ZPUB,
    "recovery-eq-address": address,
  });
  compare(panel);

  assert.equal(calls, 1);
  assert.equal(panel.byId("recovery-eq-result").getAttribute("data-state"), "insufficient");
  assert.equal(errorNote(panel, "invalid-address"), null);
  assert.equal(errorNote(panel, "address-network"), null);
  assert.equal(panel.byId("recovery-eq-address").value, address);
});

test("v1 non-Taproot witness addresses keep their network and length refusals", () => {
  const testnet = bech32m.encode("tb", [1, ...bech32m.toWords(new Uint8Array(20))]);
  const overlong = bech32m.encode("bc", [1, ...bech32m.toWords(new Uint8Array(41))]);
  for (const [label, value, expected, other] of [
    ["testnet on mainnet", testnet, "address-network", "invalid-address"],
    ["41-byte program", overlong, "invalid-address", "address-network"],
  ]) {
    let calls = 0;
    const panel = mountPanel({
      compare: () => {
        calls += 1;
        return { verdict: "insufficient", steps: [] };
      },
    });
    fill(panel, {
      "recovery-eq-extended": BIP84_ZPUB,
      "recovery-eq-address": value,
    });
    compare(panel);

    assert.equal(calls, 0, label);
    assert.equal(panel.byId("recovery-eq-result").getAttribute("data-state"), "error", label);
    assert.ok(errorNote(panel, expected), label);
    assert.equal(errorNote(panel, other), null, label);
    assert.equal(refusalNote(panel), null, label);
    assert.equal(panel.byId("recovery-eq-address").value, value, label);
  }
});

test("a valid v2 address with a long digit run is not refused as private", () => {
  // BIP-350: version 2 with a 40-byte program uses 64 5-bit program words.
  // Word value 10 encodes as "2" and value 0 as "q" in the Bech32 charset.
  const programWords = [
    ...Array.from({ length: 20 }, () => 10),
    ...Array.from({ length: 44 }, () => 0),
  ];
  assert.equal(bech32m.fromWords(programWords).length, 40);
  const address = bech32m.encode("bc", [2, ...programWords]);
  assert.ok(address.includes(`z${"2".repeat(20)}q`), "fixture contains the bounded digit run");

  let calls = 0;
  const panel = mountPanel({
    compare: () => {
      calls += 1;
      return { verdict: "insufficient", steps: [] };
    },
  });
  fill(panel, {
    "recovery-eq-extended": BIP84_ZPUB,
    "recovery-eq-address": address,
  });
  compare(panel);

  assert.equal(refusalNote(panel), null);
  assert.equal(panel.byId("recovery-eq-address").value, address);
  assert.equal(calls, 1);
  assert.equal(errorNote(panel, "invalid-address"), null);
});

test("a valid address token inside a descriptor is not refused as private", () => {
  // BIP-350: version 2 with a 40-byte program uses 64 5-bit program words.
  // Word value 10 encodes as "2" and value 0 as "q" in the Bech32 charset.
  const programWords = [
    ...Array.from({ length: 20 }, () => 10),
    ...Array.from({ length: 44 }, () => 0),
  ];
  assert.equal(bech32m.fromWords(programWords).length, 40);
  const address = bech32m.encode("bc", [2, ...programWords]);
  assert.ok(address.includes(`z${"2".repeat(20)}q`));
  const descriptor = `addr(${address})`;
  let calls = 0;
  let compared = null;
  const panel = mountPanel({
    compare: (artifacts) => {
      calls += 1;
      compared = artifacts;
      return { verdict: "insufficient", steps: [] };
    },
  });
  fill(panel, {
    "recovery-eq-extended": BIP84_ZPUB,
    "recovery-eq-descriptor": descriptor,
  });
  compare(panel);

  assert.equal(calls, 1);
  assert.equal(refusalNote(panel), null);
  assert.equal(panel.byId("recovery-eq-descriptor").value, descriptor);
  assert.equal(compared.descriptor, descriptor);
  assert.equal(compared.slip132, BIP84_ZPUB);
  assert.equal(panel.byId("recovery-eq-result").getAttribute("data-state"), "insufficient");
});

test("an overlong Base58 value is refused as invalid without decoding it", () => {
  const value = "z".repeat(100000);
  let calls = 0;
  const panel = mountPanel({
    compare: () => {
      calls += 1;
      return { verdict: "insufficient", steps: [] };
    },
  });
  fill(panel, {
    "recovery-eq-extended": BIP84_ZPUB,
    "recovery-eq-address": value,
  });

  const started = performance.now();
  compare(panel);
  const elapsed = performance.now() - started;

  assert.equal(panel.byId("recovery-eq-result").getAttribute("data-state"), "error");
  assert.ok(errorNote(panel, "invalid-address"));
  assert.equal(refusalNote(panel), null);
  assert.equal(calls, 0);
  assert.equal(panel.byId("recovery-eq-address").value, value);
  assert.ok(elapsed < 1000, `address screening took ${elapsed}ms`);
});

test("a BIP-350 v2 testnet address is refused on a mainnet panel", () => {
  const address = bech32m.encode("tb", [2, ...bech32m.toWords(new Uint8Array(32))]);
  let calls = 0;
  const panel = mountPanel({
    compare: () => {
      calls += 1;
      return { verdict: "insufficient", steps: [] };
    },
  });
  fill(panel, {
    "recovery-eq-extended": BIP84_ZPUB,
    "recovery-eq-address": address,
  });
  compare(panel);

  assert.equal(calls, 0);
  assert.equal(panel.byId("recovery-eq-result").getAttribute("data-state"), "error");
  assert.ok(errorNote(panel, "address-network"));
  assert.equal(errorNote(panel, "invalid-address"), null);
  assert.equal(panel.byId("recovery-eq-address").value, address);
});

test("future witness programs outside BIP-350's length limits are invalid", () => {
  for (const length of [1, 41]) {
    const address = bech32m.encode("bc", [2, ...bech32m.toWords(new Uint8Array(length))]);
    let calls = 0;
    const panel = mountPanel({
      compare: () => {
        calls += 1;
        return { verdict: "insufficient", steps: [] };
      },
    });
    fill(panel, {
      "recovery-eq-extended": BIP84_ZPUB,
      "recovery-eq-address": address,
    });
    compare(panel);

    const label = `${length}-byte program`;
    assert.equal(calls, 0, label);
    assert.equal(panel.byId("recovery-eq-result").getAttribute("data-state"), "error", label);
    assert.ok(errorNote(panel, "invalid-address"), label);
    assert.equal(errorNote(panel, "address-network"), null, label);
    assert.equal(panel.byId("recovery-eq-address").value, address, label);
  }
});

test("a v1 witness address with a BIP-173 checksum is invalid", () => {
  const address = bech32.encode("bc", [1, ...bech32.toWords(new Uint8Array(32))]);
  let calls = 0;
  const panel = mountPanel({
    compare: () => {
      calls += 1;
      return { verdict: "insufficient", steps: [] };
    },
  });
  fill(panel, {
    "recovery-eq-extended": BIP84_ZPUB,
    "recovery-eq-address": address,
  });
  compare(panel);

  assert.equal(calls, 0);
  assert.equal(panel.byId("recovery-eq-result").getAttribute("data-state"), "error");
  assert.ok(errorNote(panel, "invalid-address"));
  assert.equal(errorNote(panel, "address-network"), null);
  assert.equal(panel.byId("recovery-eq-address").value, address);
});

test("a valid 1... address next to a zpub still renders not-found", () => {
  const panel = mountPanel();
  fill(panel, {
    "recovery-eq-extended": BIP84_ZPUB,
    // The published genesis P2PKH address is valid but is not a BIP-84
    // receive or change address of this zpub.
    "recovery-eq-address": "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
  });
  compare(panel);

  const result = panel.byId("recovery-eq-result");
  assert.equal(result.getAttribute("data-state"), "not-found");
  assert.ok(findByData(result, "data-recovery-eq-verdict", "not-found"));
  assert.equal(errorNote(panel, "invalid-address"), null);
  assert.equal(errorNote(panel, "address-network"), null);
});

test("Not checked never includes an address scope line after a scan match", () => {
  const otherXpub = HDKey.fromMasterSeed(mnemonicToSeedSync(BIP39_24_MNEMONIC))
    .derive("m/84'/0'/0'").neutered().publicExtendedKey;
  const panel = mountPanel();
  fill(panel, {
    "recovery-eq-phrase": BIP84_MNEMONIC,
    "recovery-eq-descriptor": `wpkh(${otherXpub}/0/*)#deadbeef`,
    "recovery-eq-address": BIP84_ADDR0,
  });
  compare(panel);

  const result = panel.byId("recovery-eq-result");
  assert.equal(result.getAttribute("data-state"), "insufficient");
  assert.ok(findByData(result, "data-recovery-eq-verdict", "insufficient"));
  assert.equal(findWithAttribute(result, "data-recovery-eq-scope"), null);
});

test("the Journal logs a recovery receive-index change without its typed value", () => {
  const source = readFileSync(new URL("../src/js/app.js", import.meta.url), "utf8");
  const block = source.match(/function hodlJournalSettingDetail\(control\) \{[\s\S]*?\n\}/);
  assert.ok(block, "missing hodlJournalSettingDetail");
  const settingDetail = runInNewContext(`${block[0]}; hodlJournalSettingDetail`);
  const typed = "7".repeat(77);
  const detail = settingDetail({
    id: "recovery-eq-index",
    type: "number",
    value: typed,
    dataset: {},
    hasAttribute: () => false,
  });

  assert.equal(detail, "recovery-eq-index=changed");
  assert.ok(!detail.includes(typed));
});

test("app.js End Session drops the recovery panel and persisted pageshow rebinds it", () => {
  const source = readFileSync(new URL("../src/js/app.js", import.meta.url), "utf8");
  const block = source.match(/try \{ hodlSeedQrCheck\?\.clear\(\); \} catch \{\}[\s\S]*?try \{ hodlAddressCheck\?\.clear\(\); \} catch \{\}/);
  assert.ok(block, "missing End Session recovery cleanup");
  assert.match(block[0], /try \{ hodlRecoveryEq\?\.destroy\(\); \} catch \{\}\n\s*hodlRecoveryEq = null;/);
  assert.doesNotMatch(block[0], /hodlBindRecoveryEq\(\)/);
  const psbtPageshow = source.slice(0, block.index).match(/addEventListener\("pagehide", clearSecretFields\);\n  addEventListener\("pageshow", \(event\) => \{\n    if \(event\.persisted\) clearSecretFields\(\);\n  \}\);/g);
  assert.equal(psbtPageshow?.length, 1, "PSBT pageshow handler changed");
  const pageshow = source.slice(block.index + block[0].length).match(/addEventListener\("pagehide", clearSecretFields\);\n  addEventListener\("pageshow", \(event\) => \{[\s\S]*?\n  \}\);/);
  assert.ok(pageshow, "missing End Session pageshow handler");
  assert.match(pageshow[0], /addEventListener\("pageshow", \(event\) => \{\n    if \(event\.persisted\) clearSecretFields\(\);\n    if \(event\.persisted\) \{ try \{ hodlBindRecoveryEq\(\); \} catch \{\} \}\n  \}\);/);
});

test("app.js's private-value conceal block also conceals recovery details", () => {
  const source = readFileSync(new URL("../src/js/app.js", import.meta.url), "utf8");
  const block = source.match(/function hodlConcealPrivateValues\(options\) \{[\s\S]*?\n\}/);
  assert.ok(block, "missing hodlConcealPrivateValues");
  assert.match(block[0], /^  try \{ hodlRecoveryEq\?\.conceal\(\); \} catch \{\}$/m);
});
