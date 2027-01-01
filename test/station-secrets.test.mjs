// #546 B3: each station drops every secret it holds, and never hands one on
// once it is gone.
//
// Security contract: a station never uses a key the Key Station has dropped
// (a wiped key's bytes are zeroed, so using it silently means the all-zero
// wallet, whose keys are public); re-rendering the Key Station form leaves no
// listener behind that keeps the old form and the key it showed; a BIP-85
// child holds its secret only as bytes, building the text only to show, copy
// or use it; and a finished vanity grind keeps no copy of the passphrase.
// What each station shows, copies and derives does not change, except that a
// hidden BIP-39 child shows its word count and no longer its length.
//
// Expected values: the published BIP39 vectors (trezor/python-mnemonic), the
// BIP-84 vector wallet (its words are the all-zero entropy's, the words a
// zeroed wallet reads back as), @scure/bip32 and @scure/bip39 as reference
// libraries, and the published BIP-85 children (bitcoin/bips bip-0085).
// Run with `npm test`.
import { test } from "node:test";
import assert from "node:assert/strict";
import { HDKey as ScureHDKey } from "@scure/bip32";
import { entropyToMnemonic, mnemonicToSeedSync } from "@scure/bip39";
import { wordlist as bip39English } from "@scure/bip39/wordlists/english.js";
import { hmac } from "@noble/hashes/hmac.js";
import { sha256, sha512 } from "@noble/hashes/sha2.js";
import { HDKey as AppHDKey } from "../src/js/hdkey.js";
import * as bip85 from "../src/js/bip85.js";
import { createHash, randomBytes } from "node:crypto";
import v8 from "node:v8";
import { readFileSync } from "node:fs";
import { VanityGrinder } from "../src/js/vanity.js";
import { loadAppFunctions } from "./app-slice-harness.mjs";
import { MiniDocument, MiniElement, MiniNodeFilter } from "./mini-dom.mjs";
const enhancedInputs = readFileSync(new URL("../src/js/enhanced-inputs.js", import.meta.url), "utf8");

const inert = new Proxy(function () {}, { get: (target, key) => key === Symbol.toPrimitive ? () => "" : key === "then" ? undefined : inert, apply: () => inert, construct: () => inert });
const load = async (names, options = {}) => {
  Object.assign(globalThis, { __ENTROPYLAB_TEST_HOOKS__: false, document: inert, window: inert });
  try {
    return await loadAppFunctions(names, options);
  } finally {
    delete globalThis.document;
    delete globalThis.window;
  }
};
const page = () => {
  globalThis.document = new MiniDocument();
  globalThis.NodeFilter = MiniNodeFilter;
  return globalThis.document;
};
const leave = () => {
  delete globalThis.NodeFilter;
  delete globalThis.document;
};
const fingerprintOf = (words, pass = "") => ScureHDKey.fromMasterSeed(mnemonicToSeedSync(words, pass)).fingerprint.toString(16).padStart(8, "0");

// ---- A dropped key is never handed to a station ----------------------------

// A published BIP39 vector (trezor/python-mnemonic) with its passphrase, and
// the words of the all-zero entropy: what a zeroed wallet reads back as.
const WORDS = "legal winner thank year wave sausage worth useful legal winner thank yellow";
const PASS = "TREZOR";
const ZEROED_WORDS = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const refreshed = [];
const pickers = await load(["hodlFillStationKeyPicker", "hodlSessionHdRootKeys", "hodlMnemonicWalletWithProgress", "hodlWipeWalletKeys", "hodlResultMnemonic", "hodlNewKeyState"], {
  stubs: {
    hodlSelectedScriptType: () => "bip84",
    hodlLiveWalletResults: () => new Set(),
    hodlKeyManagerPending: [],
    hodlAppendSessionKeyLifehashes: () => {},
    hodlRefreshStationKeyPickers: () => refreshed.push("stations"),
  },
  settable: ["hodlKeys", "hodlBip85Children"],
});
const keyboards = await load(["hodlBindSeedKeyboard", "hodlBindPassphraseKeyboard", "hodlSeedKeyboardMarkup", "hodlSeedKeyboardToggleMarkup", "hodlPrivateKeyKeyboardMarkup", "hodlPrivateKeyKeyboardToggleMarkup", "hodlPassphraseKeyboardMarkup", "hodlPassphraseKeyboardToggleMarkup"]);
// The release is new: loaded on its own, so its absence fails only its test.
const release = await load(["hodlReleaseFormListeners", "hodlBindSeedKeyboard", "hodlBindPassphraseKeyboard", "hodlSeedKeyboardMarkup", "hodlSeedKeyboardToggleMarkup", "hodlPrivateKeyKeyboardMarkup", "hodlPrivateKeyKeyboardToggleMarkup", "hodlPassphraseKeyboardMarkup", "hodlPassphraseKeyboardToggleMarkup"]).catch(() => null);
// The key fields, with what their handlers update stubbed; new like the release.
const keyFields = await load(["hodlBindKeyFields", "hodlReleaseFormListeners"], {
  stubs: Object.fromEntries(["hodlRenderPrivateKeyInputState","hodlUpdatePrivateKeyKeyboardKeys","hodlSyncBrainOutput","hodlUpdateKeyModeControls","hodlRenderPassphraseKeyboard","hodlUpdateDerivationPathPreview","hodlSyncKeyClearButton","hodlSyncDeriveButton","hodlInvalidateLiveKeyResult","hodlRetractBrainWalletResults","hodlSyncDiceHighlight","hodlSettleSingleKeyNetwork"].map((name) => [name, () => {}])),
  settable: ["hodlKeys", "hodlActiveKey"],
}).catch(() => null);
const vanityStation = await load(["hodlVanityClearResults"], {
  stubs: { hodlRenderVanityOut: () => {}, hodlVanitySetStatus: () => {}, hodlVanitySyncControls: () => {} },
  settable: ["hodlVanityGrinder", "hodlVanityRunning"],
});
const vanityRender = await load(["hodlRenderVanityOut"], {
  stubs: { hodlFillKeyTabLifehash: () => {}, hodlSyncWorkspaceCounts: () => {}, PREVIEW: false },
  settable: ["hodlVanityMatches", "hodlVanityRun", "hodlVanityReveal", "hodlVanityFound"],
});
const station = await load(["hodlRenderLastWordPicker", "hodlBip85SessionKeyState", "hodlResultMnemonic", "hodlSeedSessionRoot", "hodlResultRootXprv", "hodlResultRootNode", "hodlSinglePrivateKey", "hodlBip85ChildFingerprint", "hodlRenderBip85Out", "hodlBip85WipeMem", "hodlSeedPhraseField"], {
  stubs: { hodlFillKeyTabLifehash: () => {} },
  settable: ["hodlBip85Children", "hodlActiveBip85", "hodlBip85Reveal"],
});
const tracker = { setTotal() {}, step() { return null; } };
const keyWallet = () => pickers.hodlMnemonicWalletWithProgress(WORDS, PASS, "mainnet", 2, undefined, 0, 0, tracker, 84, 0);
const keyState = (result) => ({ ...pickers.hodlNewKeyState("Key 1", 1, 1), result, fields: { seed: WORDS, pass: PASS } });
const labState = { isLab: true, id: 0, name: "Key Station", fields: {} };

// ---- Off-screen station network fixture -----------------------------------

// Load this slice with the others, before any test is registered: load()
// temporarily replaces globalThis.document, so a late top-level load can race
// a running DOM test and delete its document.
const pageNetworkSource = readFileSync(new URL("../src/js/app.js", import.meta.url), "utf8");
const pageNetworkReal = new Set([
  "hodlRestoreKey",
  "hodlCaptureKey",
  "hodlInvalidateMsig",
  "hodlFillLabFromKey",
  "hodlCloneDerivedKey",
  "hodlApplyNetworkDefault",
  "hodlSelectedKeyNetwork",
  "hodlSelectedNetwork",
  "hodlNetworkFromCoinType",
  "hodlNetworkFamily",
  "hodlDefaultCoinType",
]);
// On the pre-fix source the real controllers still load, so the regression
// below fails because the station is not marked or repaired, not on an import.
if (/^function hodlFollowPageNetwork\(/m.test(pageNetworkSource)) pageNetworkReal.add("hodlFollowPageNetwork");
let pageNetworkDocument = null;
const pageNetworkStubs = {
  document: new Proxy({
    getElementById: (id) => pageNetworkDocument?.getElementById(id) ?? null,
    querySelectorAll: () => [],
    dispatchEvent: (event) => pageNetworkDocument?.dispatchEvent(event),
  }, {
    get: (target, key) => key in target ? target[key] : inert,
  }),
  window: inert,
  Event: class {
    constructor(type, options = {}) {
      this.type = type;
      this.bubbles = options.bubbles === true;
    }
  },
  CustomEvent: class {
    constructor(type, options = {}) {
      this.type = type;
      this.bubbles = options.bubbles === true;
      this.detail = options.detail;
    }
  },
  hodlReadCoinType: (select) => Number.parseInt(select.value, 10),
  hodlKeyManagerSyncReviewedContext() {},
  hodlSyncSelect() {},
};
for (const [, name] of pageNetworkSource.matchAll(/^(?:async )?function (hodl\w+)\(/gm)) {
  if (!pageNetworkReal.has(name) && !(name in pageNetworkStubs)) pageNetworkStubs[name] = inert;
}
const pageNetworkKeys = await load([...pageNetworkReal, "hodlNetworkChoice", "hodlWorkspace"], {
  stubs: pageNetworkStubs,
  settable: ["hodlKeys", "hodlActiveKey", "hodlNetworkChoice", "hodlNetworkDefault", "hodlMsigs", "hodlActiveMsig", "hodlWalletResult", "hodlWorkspace"],
});

function pageNetworkFixture({
  coinType = "1'",
  pageNetwork = "regtest",
  harden = true,
  importedKeyId = null,
  editSourceId = null,
  finished = false,
  derivationPath = null,
  derivationAccountPath = null,
} = {}) {
  const accountPath = `m/84'/${coinType}/0'`;
  const away = {
    isLab: !finished,
    id: finished ? 7 : 0,
    name: finished ? "Finished" : "Key Station",
    mode: "key",
    accountId: "bip84",
    importedKeyId,
    editSourceId,
    fields: {
      coinType,
      derivationPath: derivationPath ?? `${accountPath}/0/7`,
      derivationAccountPath: derivationAccountPath ?? accountPath,
    },
    result: finished ? { masterIdentity: "finished" } : null,
  };
  const onScreen = { isLab: false, id: 8, fields: { coinType }, result: { masterIdentity: "on-screen" } };
  const fixture = { keys: [away, onScreen], active: 1 };
  const elements = new Map(), events = [];
  const document = {
    getElementById(id) {
      if (!elements.has(id)) {
        const element = {
          value: "",
          checked: true,
          hidden: false,
          innerHTML: "",
          dataset: {},
          dispatchEvent(event) {
            if (id === "network") {
              events.push({ type: event.type, bubbles: event.bubbles });
              if (event.type === "input") {
                // The form's existing input handler captures the active
                // ordinary station's coin type. Finished keys are not forms.
                const state = fixture.keys[fixture.active];
                if (state?.isLab && state.importedKeyId == null) state.fields.coinType = element.value;
              }
            }
            return true;
          },
        };
        elements.set(id, element);
      }
      return elements.get(id);
    },
    dispatchEvent() {},
  };
  pageNetworkDocument = document;
  const network = document.getElementById("network");
  network.value = coinType;
  document.getElementById("network-harden").checked = harden;
  pageNetworkKeys.__set.hodlKeys(fixture.keys);
  pageNetworkKeys.__set.hodlActiveKey(fixture.active);
  pageNetworkKeys.__set.hodlNetworkChoice(pageNetwork);
  pageNetworkKeys.__set.hodlNetworkDefault(pageNetwork === "mainnet" ? "mainnet" : "testnet");
  pageNetworkKeys.__set.hodlWorkspace("calc");
  return {
    away,
    source: onScreen,
    keys: fixture.keys,
    network,
    events,
    derivationPath: document.getElementById("derivation-path"),
    show() {
      fixture.active = 0;
      pageNetworkKeys.__set.hodlActiveKey(0);
    },
    apply(choice) {
      pageNetworkKeys.hodlApplyNetworkDefault(choice);
      const sent = [...events];
      events.length = 0;
      return sent;
    },
    restore() {
      fixture.active = 0;
      pageNetworkKeys.__set.hodlActiveKey(0);
      pageNetworkKeys.hodlRestoreKey();
    },
  };
}

test("the fixtures: a zeroed wallet reads back as the all-zero entropy's words", async () => {
  const result = await keyWallet();
  assert.equal(pickers.hodlResultMnemonic(result), WORDS);
  pickers.hodlWipeWalletKeys(result);
  assert.equal(pickers.hodlResultMnemonic(result), ZEROED_WORDS);
  assert.notEqual(fingerprintOf(ZEROED_WORDS), fingerprintOf(WORDS, PASS));
});

// [how the Key Station drops the key, the key state it leaves under the same id]
const DROPS = [
  ["Wipe, which leaves a blank key", () => pickers.hodlNewKeyState("Key 1", 1, 1)],
  ["deleting the key", null],
];
for (const [how, replacement] of DROPS) {
  test(`a chip drawn before ${how} hands no station the dropped key`, async () => {
    const document = page();
    try {
      document.body.innerHTML = '<div id="sp-session-keys"></div>';
      const result = await keyWallet(), picked = [];
      pickers.__set.hodlBip85Children([]);
      pickers.__set.hodlKeys([labState, keyState(result)]);
      pickers.hodlFillStationKeyPicker("sp-session-keys", "", (state) => picked.push(state));
      const chip = document.querySelector("#sp-session-keys [data-key-id]");
      assert.ok(chip, "the key is offered");
      // The Key Station drops the key: the state goes, and its bytes are zeroed.
      pickers.__set.hodlKeys(replacement ? [labState, replacement()] : [labState]);
      pickers.hodlWipeWalletKeys(result);
      chip.click();
      assert.deepEqual(picked.map((state) => pickers.hodlResultMnemonic(state.result)), [], "a station was handed the zeroed wallet");
    } finally {
      leave();
    }
  });
}

test("a chip hands a station the key as it is now", async () => {
  const document = page();
  try {
    document.body.innerHTML = '<div id="sp-session-keys"></div>';
    const first = await keyWallet(), picked = [];
    pickers.__set.hodlBip85Children([]);
    pickers.__set.hodlKeys([labState, keyState(first)]);
    pickers.hodlFillStationKeyPicker("sp-session-keys", "", (state) => picked.push(state));
    // Re-derived under the same id: the chip picks the new wallet.
    const second = await keyWallet(), current = keyState(second);
    pickers.__set.hodlKeys([labState, current]);
    document.querySelector("#sp-session-keys [data-key-id]").click();
    assert.equal(picked.length, 1);
    assert.equal(picked[0], current);
    assert.equal(pickers.hodlResultMnemonic(picked[0].result), WORDS);
  } finally {
    leave();
  }
});

// ---- Re-rendering the Key Station form leaves nothing behind ---------------

// The on-screen keyboards listen outside themselves: on the document, for focus
// moving between their fields, and on controls that outlive the form (the
// network select, the passphrase field). Every form render builds a new
// keyboard; a listener the next render cannot find stays for the rest of the
// session, and holds its form's fields (typed seed words or a private key) and
// the key state that form showed. As in the page, the controls outside the
// form stay while the form is replaced (#621 review).
const ACTIVITY = ["focusin", "input", "click", "keyup", "select"];
const PERSISTENT = [["network", ["change"]], ["pass", ["input", "focus", "blur", "click", "keyup", "select"]]];
const PAGE = '<div id="form"></div><input id="network" value="0"><input id="pass">';
const FORM_MARKUP = {
  seed: (api) => `${api.hodlSeedKeyboardToggleMarkup()}<textarea id="seed"></textarea>${api.hodlSeedKeyboardMarkup()}`,
  key: (api) => `${api.hodlPrivateKeyKeyboardToggleMarkup()}<textarea id="key"></textarea><div id="private-keyboard-host">${api.hodlPrivateKeyKeyboardMarkup()}</div>`,
  passphrase: (api) => `${api.hodlPassphraseKeyboardToggleMarkup()}<div id="passphrase-keyboard-host">${api.hodlPassphraseKeyboardMarkup()}</div>`,
};
const FORM_BIND = {
  seed: (api, document) => api.hodlBindSeedKeyboard(document.getElementById("seed"), 12),
  key: (api) => api.hodlBindPassphraseKeyboard("key", "private-keyboard-toggle", "private key", "private-keyboard"),
  passphrase: (api) => api.hodlBindPassphraseKeyboard("pass", "passphrase-keyboard-toggle", "passphrase", "passphrase-keyboard"),
};
const renderForm = (api, document, kind) => {
  document.getElementById("form").innerHTML = FORM_MARKUP[kind](api);
  FORM_BIND[kind](api, document);
};
// Every listener on the document and on the controls outside the form.
const outsideListeners = (document) => [
  ...ACTIVITY.map((type) => `document ${type}: ${document.listenerCount(type)}`),
  ...PERSISTENT.flatMap(([id, types]) => types.map((type) => `#${id} ${type}: ${document.getElementById(id).listenerCount(type)}`)),
];
const listening = (document) => outsideListeners(document).filter((line) => !line.endsWith(": 0"));
const focusField = (document, id) => document.dispatchEvent({ type: "focusin", target: document.getElementById(id) });

test("the seed keyboard publishes its live target", () => {
  const document = page();
  try {
    document.body.innerHTML = PAGE;
    renderForm(keyboards, document, "seed");
    const keyboard = document.getElementById("seed-keyboard");
    assert.equal(keyboard.dataset.keyboardTarget, "seed");
    focusField(document, "pass");
    assert.equal(keyboard.dataset.keyboardTarget, "pass");
    focusField(document, "seed");
    assert.equal(keyboard.dataset.keyboardTarget, "seed");
  } finally {
    leave();
  }
});

test("the private-key keyboard publishes its live target", () => {
  const document = page();
  try {
    document.body.innerHTML = '<div id="form"></div><input id="network" value="0"><div id="passphrase-field"><input id="pass"></div>';
    renderForm(keyboards, document, "key");
    const keyboard = document.getElementById("private-keyboard");
    assert.equal(keyboard.dataset.keyboardTarget, "key");
    focusField(document, "pass");
    assert.equal(keyboard.dataset.keyboardTarget, "pass");
    focusField(document, "key");
    assert.equal(keyboard.dataset.keyboardTarget, "key");
  } finally {
    leave();
  }
});

for (const [form, kind] of [["the seed phrase form", "seed"], ["the private key form", "key"], ["the passphrase keyboard", "passphrase"]]) {
  test(`rendering ${form} three times leaves the listeners of one render`, () => {
    const document = page();
    try {
      document.body.innerHTML = PAGE;
      renderForm(keyboards, document, kind);
      const once = outsideListeners(document);
      assert.ok(listening(document).length > 0, "the keyboard listens outside the form");
      renderForm(keyboards, document, kind);
      renderForm(keyboards, document, kind);
      assert.deepEqual(outsideListeners(document), once);
    } finally {
      leave();
    }
  });
}

// A new form lets go of the old form's keyboards: the Key Station form render
// releases them before it builds the next form, which may have no keyboard.
test("releasing the keyboards leaves nothing listening outside the form", () => {
  assert.equal(typeof release?.hodlReleaseFormListeners, "function", "the page has no way to release the keyboards");
  const document = page();
  try {
    document.body.innerHTML = PAGE;
    document.getElementById("form").innerHTML = FORM_MARKUP.seed(release) + FORM_MARKUP.key(release) + FORM_MARKUP.passphrase(release);
    for (const kind of ["seed", "key", "passphrase"]) FORM_BIND[kind](release, document);
    assert.ok(listening(document).length > 0, "the keyboards listen");
    release.hodlReleaseFormListeners();
    assert.deepEqual(listening(document), []);
  } finally {
    leave();
  }
});
test("the Key Station form render releases the keyboards before it builds the next form", () => {
  const source = readFileSync(new URL("../src/js/app.js", import.meta.url), "utf8");
  const render = source.slice(source.indexOf("function hodlRenderKeyForm() {"), source.indexOf("hodlFormEl.innerHTML", source.indexOf("function hodlRenderKeyForm() {")));
  assert.ok(render.includes("hodlReleaseFormListeners();"), "the form render does not release the old form's keyboards first");
});

// The review's case (#621): private key forms rendered, typed into and
// discarded, the network select kept. Only the digests of what was typed leave
// the frame that types it.
function typeAndDiscardPrivateKeys(document) {
  const typed = [];
  for (let render = 0; render < 3; render++) {
    renderForm(release, document, "key");
    const key = `L${randomBytes(24).toString("hex")}`;
    document.getElementById("key").value = key;
    typed.push({ digest: digestOf(key), length: key.length });
  }
  // The next form render: the old keyboards go, then the form.
  release.hodlReleaseFormListeners();
  document.getElementById("form").innerHTML = "";
  return typed;
}
test("a discarded private key form leaves no copy of the key typed into it", async () => {
  assert.equal(typeof release?.hodlReleaseFormListeners, "function", "the page has no way to release the keyboards");
  const document = page();
  try {
    document.body.innerHTML = PAGE;
    const typed = typeAndDiscardPrivateKeys(document);
    const held = [];
    for (const { digest, length } of typed) held.push(await heldCopies(digest, length));
    assert.deepEqual(held, [0, 0, 0], "a discarded private key is still held");
  } finally {
    leave();
  }
});

// The key fields listen on the network select as well, and hold the private
// keys typed into the form (#621 review): three Private key forms, each showing
// a key, then the key dropped (as a Wipe or a delete does) and the form
// replaced. Only the digests of the keys leave the frame that makes them.
function typeAndDiscardKeyFields(document) {
  const typed = [];
  for (let render = 0; render < 3; render++) {
    document.getElementById("form").innerHTML = '<input type="radio" name="kk" value="hex-key" checked><textarea id="key"></textarea>';
    const key = randomBytes(32).toString("hex");
    keyFields.__set.hodlKeys([{ isLab: true, id: 0, fields: { privateKeys: { "hex-key": key }, keyKind: "hex-key" } }]);
    keyFields.__set.hodlActiveKey(0);
    keyFields.hodlBindKeyFields();
    typed.push({ digest: digestOf(key), length: key.length });
  }
  // Each bind replaced the last: one listener on the network select.
  typed.networkListeners = document.getElementById("network").listenerCount("change");
  keyFields.__set.hodlKeys([]);
  keyFields.hodlReleaseFormListeners();
  document.getElementById("form").innerHTML = "";
  return typed;
}
test("a discarded private key form keeps no copy of the key its fields showed", async () => {
  assert.equal(typeof keyFields?.hodlReleaseFormListeners, "function", "the page has no way to release the form listeners");
  const document = page();
  try {
    document.body.innerHTML = PAGE;
    const typed = typeAndDiscardKeyFields(document);
    assert.equal(typed.networkListeners, 1, "each bind added a network listener");
    assert.equal(document.getElementById("network").listenerCount("change"), 0, "the release left a network listener");
    const held = [];
    for (const { digest, length } of typed) held.push(await heldCopies(digest, length));
    assert.deepEqual(held, [0, 0, 0], "a discarded private key is still held");
  } finally {
    leave();
  }
});

// ---- A BIP-85 child holds its secret only as bytes -------------------------

// The published test parent and its children (bitcoin/bips bip-0085, the
// values test/bip85.test.mjs pins): [name, spec, secret, entropy hex].
const BIP85_PARENT = "xprv9s21ZrQH143K2LBWUUQRFXhucrQqBpKdRRxNVq2zBqsx8HVqFk2uYo8kmbaLLHRdqtQpUm98uKfu3vca1LqdGhUtyoFnCNkfmXRyPXLjbKb";
const BIP85_CHILDREN = [
  ["BIP-39, 12 words", { app: "bip39", words: 12 }, "girl mad pet galaxy egg matter matrix prison refuse sense ordinary nose", "6250b68daf746d12a24d58b4787a714b"],
  ["BIP-39, 18 words", { app: "bip39", words: 18 }, "near account window bike charge season chef number sketch tomorrow excuse sniff circle vital hockey outdoor supply token", "938033ed8b12698449d4bbca3c853c66b293ea1b1ce9d9dc"],
  ["BIP-39, 24 words", { app: "bip39", words: 24 }, "puppy ocean match cereal symbol another shed magic wrap hammer bulb intact gadget divorce twin tonight reason outdoor destroy simple truth cigar social volcano", "ae131e2312cdc61331542efe0d1077bac5ea803adf24b313a4f0e48e9c51f37f"],
  ["WIF", { app: "wif" }, "Kzyv4uF39d4Jrw2W7UryTHwZr1zQVNk4dAFyqE6BuMrMh1Za7uhp", "7040bb53104f27367f317558e78a994ada7296c6fde36a364e5baf206e502bb1"],
  ["XPRV", { app: "xprv" }, "xprv9s21ZrQH143K2srSbCSg4m4kLvPMzcWydgmKEnMmoZUurYuBuYG46c6P71UGXMzmriLzCCBvKQWBUv3vPB3m1SATMhp3uEjXHJ42jFg7myX", "ead0b33988a616cf6a497f1c169d9e92562604e38305ccd3fc96f2252c177682"],
  ["HEX, 64 bytes", { app: "hex", numBytes: 64 }, "492db4698cf3b73a5a24998aa3e9d7fa96275d85724a91e71aa2d645442f878555d078fd1f1f67e368976f04137b1f7a0d19232136ca50c44614af72b5582a5c", "492db4698cf3b73a5a24998aa3e9d7fa96275d85724a91e71aa2d645442f878555d078fd1f1f67e368976f04137b1f7a0d19232136ca50c44614af72b5582a5c"],
  ["Base64 password", { app: "pwd-base64", length: 21 }, "dKLoepugzdVJvdL56ogNV", "74a2e87a9ba0cdd549bdd2f9ea880d554c6c355b08ed25088cfa88f3f1c4f74632b652fd4a8f5fda43074c6f6964a3753b08bb5210c8f5e75c07a4c2a20bf6e9"],
  ["Base85 password", { app: "pwd-base85", length: 12 }, "_s`{TW89)i4`", "f7cfe56f63dca2490f65fcbf9ee63dcd85d18f751b6b5e1c1b8733af6459c904a75e82b4a22efff9b9e69de2144b293aa8714319a054b6cb55826a8e51425209"],
];
const bip85Parent = AppHDKey.fromExtendedKey(BIP85_PARENT);
const deriveChild = (spec) => bip85.deriveApplication(bip85Parent, spec);
const hexOf = (bytes) => Buffer.from(bytes).toString("hex");
// Every string reachable from a value's own data properties (a getter is not
// run), never following a DOM node.
function stringsIn(value, seen = new Set(), out = []) {
  if (typeof value === "string") out.push(value);
  else if (value && typeof value === "object" && !ArrayBuffer.isView(value) && !value.nodeType && !seen.has(value)) {
    seen.add(value);
    for (const key of Reflect.ownKeys(value)) {
      const descriptor = Object.getOwnPropertyDescriptor(value, key);
      if (descriptor && "value" in descriptor) stringsIn(descriptor.value, seen, out);
    }
  }
  return out;
}
const holdsText = (value, ...secrets) => stringsIn(value).filter((text) => secrets.some((secret) => text.includes(secret)));

for (const [name, spec, secret, entropyHex] of BIP85_CHILDREN) {
  test(`BIP-85 ${name}: the child holds no text of its secret or entropy`, () => {
    assert.deepEqual(holdsText(deriveChild(spec), secret, entropyHex), []);
  });

  test(`BIP-85 ${name}: the child still reads as the published secret and entropy`, () => {
    const child = deriveChild(spec);
    assert.equal(child.secret, secret);
    assert.equal(child.entropyHex, entropyHex);
  });

  // A phrase has no length to mask at: its length would narrow its words, so
  // the view masks it word by word instead (below).
  test(`BIP-85 ${name}: the hidden mask length is the secret's fixed length, found without the text`, () => {
    assert.equal(bip85.bip85SecretLength?.(deriveChild(spec)), spec.app === "bip39" ? 0 : Array.from(secret).length);
  });

  test(`BIP-85 ${name}: wiping the child zeroes every byte it holds and empties its text`, () => {
    const child = deriveChild(spec), held = Reflect.ownKeys(child).map((key) => child[key]).filter((value) => ArrayBuffer.isView(value));
    assert.ok(held.length > 0);
    bip85.wipeBip85Result(child);
    assert.ok(held.every((bytes) => bytes.every((byte) => byte === 0)), "a byte array kept its secret");
    assert.equal(child.secret, "");
    assert.equal(child.entropyHex, "");
  });
}

const childState = (spec, id = 1) => ({ isLab: false, id, name: `child ${id}`, result: deriveChild(spec), reveal: false, fingerprint: "0badc0de", fingerprintKind: "master", network: "mainnet", parentFingerprint: "f00dcafe" });
const scureFingerprint = (node) => node.fingerprint.toString(16).padStart(8, "0");
const KEY_CHILDREN = BIP85_CHILDREN.filter(([, spec]) => ["bip39", "wif", "xprv"].includes(spec.app));

for (const [name, spec, secret, entropyHex] of KEY_CHILDREN) {
  test(`BIP-85 ${name}: the child's session key for other stations holds no text of it`, () => {
    assert.deepEqual(holdsText(station.hodlBip85SessionKeyState(childState(spec)), secret, entropyHex), []);
  });

  test(`BIP-85 ${name}: the session key gives the stations the child's own key`, () => {
    const result = station.hodlBip85SessionKeyState(childState(spec)).result;
    if (spec.app === "bip39") {
      assert.equal(station.hodlResultMnemonic(result), secret);
      for (const pass of ["", "TREZOR"]) {
        const root = station.hodlSeedSessionRoot(result, pass);
        assert.equal(root.privateExtendedKey, ScureHDKey.fromMasterSeed(mnemonicToSeedSync(secret, pass)).privateExtendedKey);
        root.wipePrivateData();
      }
    } else if (spec.app === "xprv") {
      assert.equal(station.hodlResultRootXprv(result), secret);
      const root = station.hodlResultRootNode(result);
      assert.equal(root.privateExtendedKey, secret);
      root.wipePrivateData();
    } else {
      assert.equal(hexOf(station.hodlSinglePrivateKey(result)), entropyHex);
    }
  });

  test(`BIP-85 ${name}: once the station drops the child, its session key gives nothing`, () => {
    const state = childState(spec), result = station.hodlBip85SessionKeyState(state).result;
    station.__set.hodlBip85Children([{ isLab: true, id: 0 }, state]);
    station.hodlBip85WipeMem();
    const given = [station.hodlResultMnemonic(result), station.hodlResultRootXprv(result), station.hodlSinglePrivateKey(result)];
    assert.deepEqual(given.filter(Boolean).map((value) => ArrayBuffer.isView(value) ? hexOf(value) : value), []);
  });
}

// Fingerprints, from the reference libraries: a BIP-39 child's master key, an
// XPRV child's own key, a WIF child's key, and SHA-256 of any other child.
for (const [name, spec, secret, entropyHex] of BIP85_CHILDREN) {
  test(`BIP-85 ${name}: the child's fingerprint`, () => {
    const expected = spec.app === "bip39" ? scureFingerprint(ScureHDKey.fromMasterSeed(mnemonicToSeedSync(secret)))
      : spec.app === "xprv" ? scureFingerprint(ScureHDKey.fromExtendedKey(secret))
        : spec.app === "wif" ? scureFingerprint(new ScureHDKey({ privateKey: Buffer.from(entropyHex, "hex") }))
          : hexOf(sha256(Buffer.from(entropyHex, "hex")).slice(0, 4));
    assert.equal(station.hodlBip85ChildFingerprint(deriveChild(spec)).value, expected);
  });
}

// The station view: hidden, it masks a secret at its fixed length (at least
// 12), a phrase word by word, and never builds the text; revealed, it shows
// exactly the child. Reads of the child's text are counted, wherever the
// child keeps it.
function renderChild(document, spec, reveal) {
  document.body.innerHTML = '<div id="bip85-out"></div>';
  const state = childState(spec), reads = { secret: 0, entropyHex: 0 };
  for (const key of Object.keys(reads)) {
    let owner = state.result;
    while (owner && !Object.getOwnPropertyDescriptor(owner, key)) owner = Object.getPrototypeOf(owner);
    const descriptor = Object.getOwnPropertyDescriptor(owner, key), result = state.result;
    Object.defineProperty(result, key, { configurable: true, get() { reads[key] += 1; return descriptor.get ? descriptor.get.call(result) : descriptor.value; } });
  }
  station.__set.hodlBip85Children([{ isLab: true, id: 0 }, state]);
  station.__set.hodlActiveBip85(1);
  station.__set.hodlBip85Reveal(reveal);
  station.hodlRenderBip85Out();
  return reads;
}
for (const [name, spec, secret, entropyHex] of BIP85_CHILDREN) {
  test(`BIP-85 ${name}: hidden, the view masks the child at its length and never builds its text`, () => {
    const document = page();
    try {
      const reads = renderChild(document, spec, false), out = document.getElementById("bip85-out");
      assert.deepEqual(reads, { secret: 0, entropyHex: 0 }, "the hidden view built the text");
      assert.equal(out.textContent.includes(secret) || out.textContent.includes(entropyHex), false);
      const masks = out.querySelectorAll("[aria-hidden=true]").map((node) => node.textContent).filter((text) => /^\u2022+$/.test(text)).map((text) => text.length);
      // A phrase mask has a space between words, so only the entropy is here.
      assert.deepEqual(masks, spec.app === "bip39" ? [Math.max(entropyHex.length, 12)] : [Math.max(Array.from(secret).length, 12), Math.max(entropyHex.length, 12)]);
    } finally {
      leave();
    }
  });

  test(`BIP-85 ${name}: revealed, the view shows exactly the child`, () => {
    const document = page();
    try {
      renderChild(document, spec, true);
      const text = document.getElementById("bip85-out").textContent;
      assert.ok(text.includes(secret), "the secret is shown");
      assert.ok(text.includes(entropyHex), "the entropy is shown");
    } finally {
      leave();
    }
  });
}

// A hidden BIP-39 child shows its word count, which the station form already
// shows, and nothing of its words: a mask as long as the phrase narrowed them.
// It masks exactly as the Key Station masks a hidden phrase. The children are
// computed with the reference libraries (the first is the published vector),
// and their lengths differ.
const referenceChild = (words, index) => {
  const node = ScureHDKey.fromExtendedKey(BIP85_PARENT).derive(`m/83696968'/39'/0'/${words}'/${index}'`);
  const entropy = hmac(sha512, new TextEncoder().encode("bip-entropy-from-k"), node.privateKey).slice(0, words * 4 / 3);
  return entropyToMnemonic(entropy, bip39English);
};
// The first mask in a view: bullets, and spaces between masked words.
const firstMask = (root) => root.querySelectorAll("[aria-hidden=true]").map((node) => node.textContent).find((text) => /^\u2022[\u2022 ]*$/.test(text));
test("BIP-85: a hidden BIP-39 child shows its word count and nothing of its words", () => {
  const document = page();
  try {
    for (const words of [12, 24]) {
      const phrases = [0, 1, 2, 3].map((index) => referenceChild(words, index));
      if (words === 12) assert.equal(phrases[0], BIP85_CHILDREN[0][2]);
      assert.ok(new Set(phrases.map((phrase) => phrase.length)).size > 1, "the children must differ in length");
      const masks = phrases.map((phrase, index) => {
        const reads = renderChild(document, { app: "bip39", words, index }, false), out = document.getElementById("bip85-out");
        assert.equal(reads.secret, 0, `${words} words, index ${index}: the hidden view built the phrase`);
        assert.ok(!out.textContent.includes(phrase), `${words} words, index ${index}: the view shows the phrase`);
        return firstMask(out);
      });
      assert.equal(new Set(masks).size, 1, `${words} words: the mask depends on the words (${masks.map((mask) => mask.length).join(", ")} characters)`);
      document.body.innerHTML = station.hodlSeedPhraseField("Your seed phrase", phrases[0]);
      const keyStation = firstMask(document.body);
      assert.equal(keyStation.split(" ").length, words);
      assert.equal(masks[0], keyStation, `${words} words: the child is not masked as the Key Station masks a phrase`);
    }
  } finally {
    leave();
  }
});

// ---- A finished vanity grind keeps no copy of the passphrase ---------------

// The grinder zeroes the run's key bytes when the run ends, but a run's
// closures share one scope, and one of them holds the passphrase as text: a
// closure kept past the run keeps the passphrase. Measured on this process's
// own heap: the passphrase is made here at random and only its SHA-256 kept,
// so any string in the heap that hashes to it is a copy the grinder holds.
const digestOf = (text) => createHash("sha256").update(text).digest("hex");
// Held means reachable from the heap's roots along strong edges. A string that
// only a weak edge still reaches (a WeakRef target the collector has not yet
// cleared) is not held: it once counted, and failed a CI run with a dropped
// picker no later run reproduced. Anything really held is held on every
// read, so a copy is read up to three times, a task apart, before it counts,
// and what holds it is printed.
async function heldCopies(digest, length) {
  let paths = [];
  for (let read = 0; read < 3; read++) {
    // A WeakRef keeps its target until the job that made it ends.
    await new Promise((resolve) => setImmediate(resolve));
    const chunks = [];
    for await (const chunk of v8.getHeapSnapshot()) chunks.push(chunk);
    paths = heldPaths(JSON.parse(Buffer.concat(chunks).toString("utf8")), (text) => text.length === length && digestOf(text) === digest);
    if (!paths.length) return 0;
  }
  console.error(`held (${paths.length}):\n${paths.join("\n\n")}`);
  return paths.length;
}
// The strong path from the root to each string node that matches, breadth
// first over every edge but the weak ones.
function heldPaths(snapshot, matches) {
  const { meta } = snapshot.snapshot, { nodes, edges, strings } = snapshot;
  const N = meta.node_fields.length, E = meta.edge_fields.length, nodeTypes = meta.node_types[0], edgeTypes = meta.edge_types[0];
  const typeAt = meta.node_fields.indexOf("type"), nameAt = meta.node_fields.indexOf("name"), edgeCountAt = meta.node_fields.indexOf("edge_count");
  const edgeTypeAt = meta.edge_fields.indexOf("type"), edgeNameAt = meta.edge_fields.indexOf("name_or_index"), edgeToAt = meta.edge_fields.indexOf("to_node");
  const count = nodes.length / N, firstEdge = new Uint32Array(count);
  for (let index = 0, total = 0; index < count; index++) {
    firstEdge[index] = total;
    total += nodes[index * N + edgeCountAt] * E;
  }
  const via = new Int32Array(count).fill(-1), viaEdge = new Int32Array(count).fill(-1), queue = [0], found = [];
  via[0] = 0;
  const label = (index) => `${nodeTypes[nodes[index * N + typeAt]]} ${strings[nodes[index * N + nameAt]].replace(/\s+/g, " ").slice(0, 60)}`;
  for (let head = 0; head < queue.length; head++) {
    const index = queue[head];
    if (/string/.test(nodeTypes[nodes[index * N + typeAt]]) && matches(strings[nodes[index * N + nameAt]])) {
      const path = [];
      for (let at = index; at !== 0; at = via[at]) {
        const edge = viaEdge[at], type = edgeTypes[edges[edge + edgeTypeAt]];
        path.unshift(`  --${type} ${["element", "hidden"].includes(type) ? edges[edge + edgeNameAt] : strings[edges[edge + edgeNameAt]]}--> ${label(at)}`);
      }
      found.push(path.join("\n"));
    }
    for (let edge = firstEdge[index], end = edge + nodes[index * N + edgeCountAt] * E; edge < end; edge += E) {
      const to = edges[edge + edgeToAt] / N;
      if (edgeTypes[edges[edge + edgeTypeAt]] === "weak" || via[to] !== -1) continue;
      via[to] = index;
      viaEdge[to] = edge;
      queue.push(to);
    }
  }
  return found;
}
// Workers that report ready, take the job, and report done, as the page's do.
function fakeWorkers() {
  const workers = [];
  const spawn = () => {
    const worker = { messages: [], terminated: false, onmessage: null, onerror: null, postMessage(message) { this.messages.push(message); }, terminate() { this.terminated = true; } };
    workers.push(worker);
    return { worker, url: null };
  };
  return { workers, spawn };
}
const RUN = { method: "passphrase", script: "p2wpkh", prefix: "q", start: 0n, count: 10n, workers: 1, passLen: 1, mnemonic: "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about" };
// Runs a grind to its end in a frame of its own, which is gone before the heap
// is read: only the grinder is kept, as the page keeps it. The passphrase is
// made here and only its digest and length leave.
function grindToEnd(ending) {
  const { workers, spawn } = fakeWorkers(), grinder = new VanityGrinder({}, spawn);
  const passphrase = `vanity-${randomBytes(12).toString("hex")}`, pass = { digest: digestOf(passphrase), length: passphrase.length };
  grinder.start({ ...RUN, passphrase });
  for (const worker of workers) worker.onmessage({ data: { type: "ready" } });
  if (ending === "completes") for (const worker of workers) worker.onmessage({ data: { type: "done", done: 10n, stopped: false } });
  else grinder.cancel();
  const ended = workers.length > 0 && workers.every((worker) => worker.terminated);
  workers.length = 0;
  return { grinder, ended, pass };
}
for (const ending of ["completes", "is cancelled"]) {
  test(`a vanity grind that ${ending} keeps no copy of the passphrase`, async () => {
    const { grinder, ended, pass } = grindToEnd(ending);
    assert.ok(ended, "the run ended");
    assert.equal(await heldCopies(pass.digest, pass.length), 0, "the grinder still holds the passphrase");
    assert.ok(grinder);
  });
}

// ---- What a station drops, it keeps nothing of -----------------------------

// The custom select (enhanced-inputs.js) builds a dropdown for each select and
// keeps a list of them to close one when another opens. A seed word picker is
// rebuilt on every render, and its select's handler holds the form's key state:
// a dropdown the page drops must not keep it. A marker made here stands for
// that state; only its digest leaves the frame that makes it.
const enhanceSelects = (document) => new Function("document", "Element", "MutationObserver", "Event", enhancedInputs)(document, MiniElement, class { observe() {} }, class {});
function dropPicker(document) {
  const marker = `picker-${randomBytes(12).toString("hex")}`, kept = { digest: digestOf(marker), length: marker.length };
  document.body.innerHTML = '<div id="last-words"></div>';
  station.hodlRenderLastWordPicker(document.getElementById("last-words"), ["account", "coin", "online"], "", () => marker, { forceSelect: true, targetWords: 12 });
  enhanceSelects(document);
  document.body.innerHTML = "";
  return kept;
}
test("a picker the page drops takes what its handlers held with it", async () => {
  const document = page();
  try {
    const kept = dropPicker(document);
    assert.ok(document.listenerCount("click") > 0, "the custom select listens on the page");
    assert.equal(await heldCopies(kept.digest, kept.length), 0, "the custom select still holds the dropped picker");
  } finally {
    leave();
  }
});

// The vanity station's own Wipe drops a finished grind: the grinder keeps its
// run, the words and passphrase with it, through its callbacks.
function finishedGrinder() {
  const marker = `grind-${randomBytes(12).toString("hex")}`, kept = { digest: digestOf(marker), length: marker.length };
  vanityStation.__set.hodlVanityRunning(false);
  vanityStation.__set.hodlVanityGrinder({ callbacks: { onDone: () => marker } });
  return kept;
}
test("the vanity station's Wipe keeps nothing of a finished grind", async () => {
  const kept = finishedGrinder();
  vanityStation.hodlVanityClearResults();
  assert.equal(await heldCopies(kept.digest, kept.length), 0, "the station still holds the finished grind");
});

// A masked matches table must not leak what it hides, not even the passphrase
// lengths through the column's width (audit A35-3): the mask is a fixed twelve
// bullets, so the masked width is fixed too. Revealed, the column still fits
// the longest passphrase shown.
test("a masked vanity table sizes its passphrase column by the mask, not the passphrases", () => {
  const widthWith = (passphrase, reveal) => {
    const calls = [];
    const out = { innerHTML: "", querySelectorAll: () => [], addEventListener() {}, style: { setProperty: (name, value) => calls.push([name, value]), removeProperty() {} } };
    globalThis.document = { getElementById: (id) => (id === "vanity-out" ? out : id === "vanity-matches-heading" ? { textContent: "" } : null) };
    try {
      vanityRender.__set.hodlVanityMatches([{ passphrase, counter: 7n, address: "bc1qmatch", fingerprint: "73c5da0a", savedTo: "" }]);
      vanityRender.__set.hodlVanityRun({ method: "passphrase", script: "p2wpkh", sourceId: 1, sourceLabel: "Key 1", sourceKind: "key", passphrase: "", accountHardened: true, path: [], pathText: "m/84h/0h/0h" });
      vanityRender.__set.hodlVanityReveal(reveal);
      vanityRender.__set.hodlVanityFound(1);
      vanityRender.hodlRenderVanityOut();
    } finally {
      delete globalThis.document;
    }
    return calls.find(([name]) => name === "--vanity-pass-width")?.[1];
  };
  assert.deepEqual([widthWith("x".repeat(13), false), widthWith("y".repeat(30), false)], ["12ch", "12ch"], "a masked table sized its column by the hidden passphrases");
  assert.equal(widthWith("x".repeat(13), true), "13ch", "the revealed table no longer fits the shown passphrase");
});

// ---- A refused online-lock passphrase is not a blank one -------------------

test("Key Station derive refuses a refused #pass before reading derivation inputs", async () => {
  const previous = globalThis.hodlFileLock;
  const refusal = "online lock refusal";
  const continued = "derivation continued";
  const errors = [];
  let mode = "allow", planReads = 0, passphraseReads = 0;
  globalThis.hodlFileLock = {
    passphraseRefused: (id) => {
      if (mode === "throw") throw new Error("refusal check failed");
      return mode === "refuse" && id === "pass";
    },
    fileRefusal: () => refusal,
  };
  try {
    const stubs = {
      // The slice's load-time DOM bindings are inert too, including
      // createElement; only the action and its refusal guard stay real.
      document: new Proxy({ getElementById: () => inert, querySelectorAll: () => [] }, {
        get: (target, key) => key in target ? target[key] : inert,
      }),
      window: inert,
      hodlSetWorkspaceError: (where, spec) => { if (spec) errors.push(spec); },
      hodlReadDerivationPlan: () => { planReads += 1; return null; },
      hodlReadCoinType: () => 0,
      hodlNetworkFromCoinType: () => "mainnet",
      hodlNetworkFamily: () => "mainnet",
      hodlReadAddressWindow: () => ({ start: 0, range: 1 }),
      hodlReadBranchWindow: () => ({ start: 0, range: 1 }),
      hodlPassphraseFieldBytes: () => { passphraseReads += 1; return ""; },
      hodlSelectedScriptType: () => "bip84",
      hodlDefaultHardening: () => { throw new Error(continued); },
      hodlJournalLog: () => {},
      hodlError: (text) => new Error(String(text)),
      hodlErrorSpecFrom: (error) => ({ raw: String(error?.message ?? error) }),
      HodlDerivationCancelledError: class extends Error {},
    };
    // The action's whole body names most of the Key Station. Keep those
    // siblings out of the slice so loading it does not run the page's DOM
    // bindings; the action itself and the new refusal guard stay real.
    const appSource = readFileSync(new URL("../src/js/app.js", import.meta.url), "utf8");
    for (const [, name] of appSource.matchAll(/^(?:async )?function (hodl\w+)\(/gm)) {
      if (name !== "hodlCalculateKey" && name !== "hodlThrowIfPassphraseRefused" && !(name in stubs)) stubs[name] = inert;
    }
    const calculate = await load(["hodlCalculateKey"], {
      stubs,
      settable: ["hodlKeys", "hodlActiveKey", "hodlKeyManagerPending", "hodlKeyMode", "hodlNetworkChoice", "hodlActiveDerivation"],
    });
    calculate.__set.hodlKeys([]);
    calculate.__set.hodlActiveKey(0);
    calculate.__set.hodlKeyManagerPending([]);
    calculate.__set.hodlKeyMode("hex");
    calculate.__set.hodlNetworkChoice("mainnet");
    calculate.__set.hodlActiveDerivation(null);
    const run = async () => {
      try { await calculate.hodlCalculateKey(null); } catch (error) { errors.push(error); }
    };
    const reset = () => { planReads = 0; passphraseReads = 0; errors.length = 0; };
    // The slice's inert stubs can record placeholder specs too; the shown
    // error is the last one that carries text.
    const shownError = () => {
      for (const spec of [...errors].reverse()) {
        for (const text of [spec?.raw, spec?.message, spec?.key, spec]) {
          if (typeof text === "string") return text;
        }
      }
      return undefined;
    };

    // Control: an allowed passphrase follows the existing derivation path.
    await run();
    assert.equal(planReads, 1, "the control never read the derivation plan");
    assert.equal(passphraseReads, 1, "the control never read the passphrase");
    assert.equal(shownError(), continued);

    mode = "refuse";
    reset();
    await run();
    assert.equal(planReads, 0, "derivation planning started with a refused passphrase");
    assert.equal(passphraseReads, 0, "the emptied vault was read as a blank passphrase");
    assert.equal(shownError(), refusal);

    mode = "throw";
    reset();
    await run();
    assert.equal(planReads, 0, "a failed refusal check did not fail closed");
    assert.equal(passphraseReads, 0);
    assert.equal(shownError(), refusal);
  } finally {
    if (previous === undefined) delete globalThis.hodlFileLock;
    else globalThis.hodlFileLock = previous;
  }
});

test("the real tab restore and capture carry each input's passphrase refusal", async () => {
  const shown = [], stored = [];
  const stubs = {
    document: new Proxy({ getElementById: () => inert, querySelectorAll: () => [] }, {
      get: (target, key) => key in target ? target[key] : inert,
    }),
    window: inert,
    hodlShowStoredPassphrase: (value, refused) => shown.push([value, refused]),
    hodlStorePassphrase: (state) => stored.push(state),
  };
  // Only the two controllers under test stay real; their other collaborators
  // are inert, so loading the slice runs none of the page's bindings.
  const appSource = readFileSync(new URL("../src/js/app.js", import.meta.url), "utf8");
  for (const [, name] of appSource.matchAll(/^(?:async )?function (hodl\w+)\(/gm)) {
    if (name !== "hodlRestoreKey" && name !== "hodlCaptureKey" && !(name in stubs)) stubs[name] = inert;
  }
  const station = await load(["hodlRestoreKey", "hodlCaptureKey"], { stubs, settable: ["hodlKeys", "hodlActiveKey"] });
  const refusedTab = { id: 1, name: "Refused", fields: { pass: "" }, passphraseRefused: true };
  const plainTab = { id: 2, name: "Plain", fields: { pass: "a passphrase" } };
  station.__set.hodlKeys([refusedTab, plainTab]);
  station.__set.hodlActiveKey(0);
  station.hodlRestoreKey();
  station.__set.hodlActiveKey(1);
  station.hodlRestoreKey();
  assert.deepEqual(shown, [["", true], ["a passphrase", false]], "a restored input did not bring its own refusal");
  station.__set.hodlActiveKey(0);
  station.hodlCaptureKey();
  assert.deepEqual(stored, [refusedTab], "capture did not store the active input's passphrase and refusal");
});

test("Update key takes the refusal of the input it derived, not of the tab it replaces", async () => {
  const stubs = { hodlNewKeyState: (name = "") => ({ id: 9, name, fields: {}, result: null }) };
  const appSource = readFileSync(new URL("../src/js/app.js", import.meta.url), "utf8");
  for (const [, name] of appSource.matchAll(/^(?:async )?function (hodl\w+)\(/gm)) {
    if (name !== "hodlCloneDerivedKey" && !(name in stubs)) stubs[name] = inert;
  }
  const { hodlCloneDerivedKey } = await load(["hodlCloneDerivedKey"], { stubs });
  const existing = { id: 7, name: "K", fields: { pass: "" }, result: null, passphraseRefused: true };
  const updated = hodlCloneDerivedKey({ fields: { pass: "" }, result: null }, existing);
  assert.equal(updated.passphraseRefused, undefined, "the replaced tab's stale refusal survived Update key");
  const refused = hodlCloneDerivedKey({ fields: { pass: "" }, result: null, passphraseRefused: true }, null);
  assert.equal(refused.passphraseRefused, true);
});

test("a key whose passphrase was refused or lost is unusable; an intentional blank is not", async () => {
  const { hodlKeyPassphraseUnusable: unusable } = await load(["hodlKeyPassphraseUnusable"]);
  const used = { passphraseUsed: true }, unused = { passphraseUsed: false };
  assert.equal(unusable({ passphraseRefused: true, fields: { pass: "x" }, result: unused }), true);
  assert.equal(unusable({ fields: { pass: "" }, result: used }), true, "a lost text passphrase was usable");
  assert.equal(unusable({ fields: { pass: new Uint8Array(0) }, result: used }), true, "a lost byte passphrase was usable");
  assert.equal(unusable({ fields: {}, result: used }), true, "a missing passphrase was usable");
  assert.equal(unusable({ fields: { pass: "kept" }, result: used }), false);
  assert.equal(unusable({ fields: { pass: new Uint8Array([1]) }, result: used }), false);
  assert.equal(unusable({ fields: { pass: "" }, result: unused }), false, "an intentional blank was refused");
});

test("a refused key is refused with a readable line in a build without the online lock", async () => {
  const previous = globalThis.hodlFileLock;
  delete globalThis.hodlFileLock;
  try {
    const api = await load(["hodlThrowIfKeyPassphraseUnusable"], {
      stubs: { hodlError: (text) => new Error(String(text)) },
    });
    assert.throws(() => api.hodlThrowIfKeyPassphraseUnusable({ passphraseRefused: true, fields: { pass: "" }, result: {} }),
      (error) => error.message !== "", "the refusal had an empty message");
    assert.doesNotThrow(() => api.hodlThrowIfKeyPassphraseUnusable({ fields: { pass: "" }, result: { passphraseUsed: false } }));
  } finally {
    if (previous !== undefined) globalThis.hodlFileLock = previous;
  }
});

test("BIP-47 and the PSBT session refuse a refused key before building a session root", async () => {
  const previous = globalThis.hodlFileLock;
  globalThis.hodlFileLock = { fileRefusal: () => "online lock refusal" };
  try {
    const appSource = readFileSync(new URL("../src/js/app.js", import.meta.url), "utf8");
    for (const action of ["hodlBip47UseKey", "hodlUseActiveKeyForPsbt"]) {
      let roots = 0, wipes = 0;
      const stubs = {
        // A refused pick must leave the loaded session as it was.
        hodlBip47WipeKeys: () => { wipes += 1; },
        hodlPsbtWipeMem: () => { wipes += 1; },
        document: new Proxy({ getElementById: () => inert, querySelectorAll: () => [] }, {
          get: (target, key) => key in target ? target[key] : inert,
        }),
        window: inert,
        hodlError: (text) => new Error(String(text)),
        hodlSeedSessionRoot: () => { roots += 1; return inert; },
      };
      for (const [, name] of appSource.matchAll(/^(?:async )?function (hodl\w+)\(/gm)) {
        if (![action, "hodlKeyPassphraseUnusable", "hodlThrowIfKeyPassphraseUnusable", "hodlThrowIfSessionPassphraseUnusable", "hodlResultHasSeed"].includes(name) && !(name in stubs)) stubs[name] = inert;
      }
      const api = await load([action], { stubs });
      const refused = { id: 3, name: "Refused", fields: { pass: "" }, result: { kind: "hd", entropy: new Uint8Array(16), passphraseUsed: true }, passphraseRefused: true };
      assert.throws(() => api[action](refused), /online lock refusal/, `${action} took a refused key`);
      assert.equal(roots, 0, `${action} built a session root from a refused key's emptied passphrase`);
      assert.equal(wipes, 0, `${action} wiped the loaded session before refusing`);
      // A derived wallet keeps its own root, so the emptied box is never read.
      try {
        api[action]({ ...refused, result: { ...refused.result, rootNode: {} } });
      } catch (error) {
        assert.doesNotMatch(String(error?.message), /online lock refusal/, `${action} refused a key with its derived root`);
      }
    }
  } finally {
    if (previous === undefined) delete globalThis.hodlFileLock;
    else globalThis.hodlFileLock = previous;
  }
});

test("Silent Payments retires a kept send or verify result when a card field changes", async () => {
  const out = { innerHTML: "" }, error = { textContent: "" }, asked = [];
  const api = await load(["hodlSpRetireResult", "hodlSpSendLast", "hodlSpVerifyMatches", "hodlSpReveal", "hodlSpSource"], {
    stubs: {
      document: { getElementById: (id) => { asked.push(id); return id === "sp-out" ? out : id === "sp-error" ? error : null; } },
    },
    settable: ["hodlSpMode", "hodlSpSendLast", "hodlSpVerifyMatches", "hodlSpReveal", "hodlSpSource"],
  });
  const field = { closest: () => null }; // a control of the card, outside the Results frame
  const inside = { closest: (selector) => selector === "#sp-results" ? { id: "sp-results" } : null };
  const paint = () => { out.innerHTML = "painted result"; error.textContent = "painted error"; };

  // Send mode: a kept send result, text in the pane and in the error line.
  api.__set.hodlSpMode("send");
  api.__set.hodlSpSendLast({ network: "testnet", outputs: [{}] });
  api.__set.hodlSpVerifyMatches({ network: "testnet", rows: [{}], reveal: false });
  api.__set.hodlSpReveal(true);
  api.__set.hodlSpSource("key:1");
  paint();
  api.hodlSpRetireResult({ target: field });
  assert.equal(api.hodlSpSendLast, null, "a field change kept the send result");
  assert.equal(api.hodlSpVerifyMatches, null, "a field change kept the verify matches");
  assert.equal(out.innerHTML, "", "a field change left the results pane painted");
  assert.equal(error.textContent, "", "a field change left the error line painted");
  assert.equal(api.hodlSpReveal, true, "retiring a result touched the reveal flag");
  assert.equal(api.hodlSpSource, "key:1", "retiring a result touched the session key state");

  // Verify mode: kept matches go the same way.
  api.__set.hodlSpMode("verify");
  api.__set.hodlSpVerifyMatches({ network: "testnet", rows: [{}], reveal: false });
  api.__set.hodlSpSendLast({ network: "testnet", outputs: [{}] });
  paint();
  api.hodlSpRetireResult({ target: field });
  assert.equal(api.hodlSpVerifyMatches, null, "a field change kept the verify matches");
  assert.equal(api.hodlSpSendLast, null, "a field change kept the send result");
  assert.equal(out.innerHTML, "", "a field change left the results pane painted");
  assert.equal(error.textContent, "", "a field change left the error line painted");

  // The Results frame is exempt: its reveal switch and copy targets must not
  // clear the result they belong to.
  api.__set.hodlSpVerifyMatches({ network: "testnet", rows: [{}], reveal: false });
  paint();
  api.hodlSpRetireResult({ target: inside });
  assert.notEqual(api.hodlSpVerifyMatches, null, "an event from the Results frame cleared its result");
  assert.equal(out.innerHTML, "painted result", "an event from the Results frame cleared its pane");
  assert.equal(error.textContent, "painted error", "an event from the Results frame cleared the error line");

  // Receive files its address in its own tab; nothing is retired.
  api.__set.hodlSpMode("receive");
  api.__set.hodlSpSendLast({ network: "testnet", outputs: [{}] });
  api.__set.hodlSpVerifyMatches({ network: "testnet", rows: [{}], reveal: false });
  paint();
  api.hodlSpRetireResult({ target: field });
  assert.notEqual(api.hodlSpSendLast, null, "Receive mode retired a kept send result");
  assert.notEqual(api.hodlSpVerifyMatches, null, "Receive mode retired kept verify matches");
  assert.equal(out.innerHTML, "painted result", "Receive mode cleared the results pane");
  assert.equal(error.textContent, "painted error", "Receive mode cleared the error line");

  // The function only ever reaches the results pane and the error line.
  assert.deepEqual([...new Set(asked)].sort(), ["sp-error", "sp-out"], "retiring a result touched another field");
});

test("Silent Payments keeps a kept result for a reveal switch or a Results-frame event path", async () => {
  const out = { innerHTML: "" }, error = { textContent: "" };
  const api = await load(["hodlSpRetireResult", "hodlSpVerifyMatches"], {
    stubs: {
      document: { getElementById: (id) => id === "sp-out" ? out : id === "sp-error" ? error : null },
    },
    settable: ["hodlSpMode", "hodlSpVerifyMatches"],
  });
  const paint = () => { out.innerHTML = "painted result"; error.textContent = "painted error"; };
  const keep = () => {
    api.__set.hodlSpMode("verify");
    api.__set.hodlSpVerifyMatches({ network: "testnet", rows: [{}], reveal: false });
    paint();
  };
  const intact = (what) => {
    assert.notEqual(api.hodlSpVerifyMatches, null, `${what} cleared the verify matches`);
    assert.equal(out.innerHTML, "painted result", `${what} cleared the results pane`);
    assert.equal(error.textContent, "painted error", `${what} cleared the error line`);
  };

  // The detached reveal switch: its own change listener repainted the pane
  // first, so closest() finds no Results frame, but matches() still names it.
  keep();
  const detachedSwitch = {
    closest: () => null,
    matches: (selector) => selector === "input[data-private-reveal]",
  };
  api.hodlSpRetireResult({ target: detachedSwitch });
  intact("the detached reveal switch");

  // A copy target: not a switch and closest() finds no frame, but the event's
  // dispatch path runs through the Results frame.
  keep();
  const copyTarget = { closest: () => null, matches: () => false };
  api.hodlSpRetireResult({ target: copyTarget, composedPath: () => [copyTarget, { id: "sp-out" }, { id: "sp-results" }, { id: "sp-card" }] });
  intact("an event path through the Results frame");

  // The same event shape with a path that never enters the Results frame.
  keep();
  api.hodlSpRetireResult({ target: copyTarget, composedPath: () => [copyTarget, { id: "sp-card" }] });
  assert.equal(api.hodlSpVerifyMatches, null, "a path outside the Results frame kept the verify matches");
  assert.equal(out.innerHTML, "", "a path outside the Results frame kept the results pane");
  assert.equal(error.textContent, "", "a path outside the Results frame kept the error line");

  // No matches function and no composedPath: nothing exempts a card field.
  keep();
  api.hodlSpRetireResult({ target: { closest: () => null } });
  assert.equal(api.hodlSpVerifyMatches, null, "a bare card field kept the verify matches");
  assert.equal(out.innerHTML, "", "a bare card field kept the results pane");
  assert.equal(error.textContent, "", "a bare card field kept the error line");
});

test("a refused pick in the BIP-47 and Silent Payments pickers leaves the loaded session and results", async () => {
  const previous = globalThis.hodlFileLock;
  const marks = [];
  globalThis.hodlFileLock = {
    fileRefusal: () => "online lock refusal",
    markPassphraseRefused: (id) => marks.push(["mark", id]),
    resolvePassphraseRefusal: (id) => marks.push(["resolve", id]),
  };
  try {
    for (const [picker, clearer, loader, errorId] of [
      ["hodlPickBip47SessionKey", "hodlBip47Invalidate", "hodlBip47UseKey", "bip47-error"],
      ["hodlPickSpSessionKey", "hodlSpClearResults", "hodlSpUseKey", "sp-error"],
    ]) {
      let clears = 0, loads = 0;
      const errorBox = { textContent: "" }, boxes = {};
      const api = await load([picker], {
        stubs: {
          document: { getElementById: (id) => id === errorId ? errorBox : (boxes[id] ??= { value: "" }) },
          hodlError: (text) => new Error(String(text)),
          hodlResultHasSeed: (result) => Boolean(result?.entropy),
          [clearer]: () => { clears += 1; },
          [loader]: () => { loads += 1; },
          hodlBip47SyncPairsNeeds: () => {},
          hodlRefreshStationKeyPickers: () => {},
          hodlPaintSpSession: () => {},
          hodlSetStationPassphrase: () => {},
          hodlResultMnemonic: () => "abandon words",
          hodlResultRootXprv: () => "",
        },
      });
      const refused = { id: 9, fields: { pass: "" }, result: { kind: "hd", entropy: new Uint8Array(16), passphraseUsed: true }, passphraseRefused: true };
      api[picker](refused);
      assert.equal(clears, 0, `${picker} cleared the loaded session before refusing`);
      assert.equal(loads, 0);
      assert.equal(errorBox.textContent, "online lock refusal");
      // A refused key that kept its derived root loads, and the station's own
      // passphrase field carries the refusal, so a later reload of the words
      // from that field cannot derive them as blank.
      const field = picker === "hodlPickBip47SessionKey" ? "bip47-pass" : "sp-pass";
      marks.length = 0;
      api[picker]({ ...refused, result: { ...refused.result, rootNode: {} } });
      assert.equal(loads, 1, `${picker} did not load a refused key with its derived root`);
      assert.deepEqual(marks, [["mark", field]], `${picker} left the emptied passphrase in ${field} unrefused`);
      const keyField = picker === "hodlPickBip47SessionKey" ? "bip47-key" : "sp-key";
      assert.equal(boxes[keyField].value, "abandon words", "a recorded mark should leave the words in place");
      marks.length = 0;
      api[picker]({ id: 10, fields: { pass: "" }, result: { kind: "hd", entropy: new Uint8Array(16), passphraseUsed: false, rootNode: {} } });
      assert.deepEqual(marks, [["resolve", field]], `${picker} kept a stale refusal on ${field}`);
      // A lock that cannot record the mark fails closed: the words leave the
      // station's key field, so nothing is left to reload as blank.
      const mark = globalThis.hodlFileLock.markPassphraseRefused;
      globalThis.hodlFileLock.markPassphraseRefused = () => { throw new Error("lock failed"); };
      try {
        api[picker]({ ...refused, result: { ...refused.result, rootNode: {} } });
        assert.equal(boxes[keyField].value, "", `${picker} left the words in ${keyField} with an unrecorded refusal`);
      } finally {
        globalThis.hodlFileLock.markPassphraseRefused = mark;
      }
    }
  } finally {
    if (previous === undefined) delete globalThis.hodlFileLock;
    else globalThis.hodlFileLock = previous;
  }
});

test("the Key Station and station passphrase resets resolve their own refusals", async () => {
  const previous = globalThis.hodlFileLock;
  const resolved = [];
  globalThis.hodlFileLock = { resolvePassphraseRefusal: (id) => resolved.push(id) };
  try {
    const resets = await load(["hodlClearPassphraseField", "hodlClearStationPassphrase", "hodlWipeActiveKey"], {
      stubs: {
        document: { getElementById: () => null, querySelectorAll: () => [] },
        window: inert,
        hodlPassphraseVaultField: { clear() {} },
        hodlInvalidateDerivation: () => {},
        hodlReleaseKeyConsumers: () => {},
        hodlSecureEntryDropKey: () => {},
        hodlSecureKeyOf: () => null,
        hodlZeroKeyPassphrase: () => {},
        hodlNewKeyState: () => ({ fields: {} }),
        hodlNewLabState: () => ({ fields: {} }),
        hodlRestoreKey: () => {},
        hodlWipeUnsharedWalletRows: () => {},
        hodlRefreshStationKeyPickers: () => {},
        hodlRefreshMsigSessionPickers: () => {},
        hodlJournalLog: () => {},
      },
      settable: ["hodlKeys", "hodlActiveKey"],
    });
    resets.hodlClearPassphraseField();
    resets.hodlClearStationPassphrase("psbt-pass");
    resets.__set.hodlActiveKey(0);
    const active = { id: 1, isLab: false, name: "Key 1", number: 1, result: null, passphraseRefused: true, fields: {} };
    resets.__set.hodlKeys([active]);
    resets.hodlWipeActiveKey();
    assert.equal(active.passphraseRefused, undefined, "Clear kept the old state's passphrase refusal");
    assert.deepEqual(resolved, ["pass", "psbt-pass", "pass"]);
  } finally {
    if (previous === undefined) delete globalThis.hodlFileLock;
    else globalThis.hodlFileLock = previous;
  }
});

// ---- An off-screen Key Station follows the page's network ------------------

test("the page network changes only unfinished key inputs", () => {
  const editedEvents = [
    { type: "input", bubbles: true },
    { type: "change", bubbles: true },
  ];
  const station = pageNetworkFixture();
  station.restore();
  assert.deepEqual(station.apply("mainnet"), editedEvents);
  assert.equal(station.network.value, "0'");
  assert.equal(station.away.fields.coinType, "0'");

  const unfinished = pageNetworkFixture();
  unfinished.source.result = null;
  assert.deepEqual(unfinished.apply("mainnet"), editedEvents);
  assert.equal(unfinished.network.value, "0'");

  const finished = pageNetworkFixture();
  const before = JSON.parse(JSON.stringify(finished.source));
  for (const choice of ["signet", "mainnet"]) {
    assert.deepEqual(finished.apply(choice), [], `${choice}: a finished key's form was changed`);
    assert.equal(finished.network.value, "1'", `${choice}: a finished key's coin type changed`);
    assert.deepEqual(finished.source, before, `${choice}: a finished key changed`);
    assert.equal(finished.away.followNetwork, true, `${choice}: the parked station was not marked`);
  }
});

test("the page network changes a key station that still holds a result", () => {
  const station = pageNetworkFixture();
  station.restore();
  station.away.result = { kind: "hd", network: "regtest" };
  assert.deepEqual(station.apply("mainnet"), [
    { type: "input", bubbles: true },
    { type: "change", bubbles: true },
  ]);
  assert.equal(station.network.value, "0'");
  assert.equal(station.away.fields.coinType, "0'");
});

test("Edit Input carries only a finished key's readable network into the station", () => {
  const ui = pageNetworkFixture();
  ui.source.result.network = "regtest";
  let lab = ui.keys[pageNetworkKeys.hodlFillLabFromKey(ui.source)];
  assert.equal(lab.importedNetworkChoice, "regtest");

  const mainnet = { ...ui.source, id: 9, fields: { ...ui.source.fields }, result: { network: "mainnet" } };
  ui.keys.push(mainnet);
  lab = ui.keys[pageNetworkKeys.hodlFillLabFromKey(mainnet)];
  assert.equal(lab.importedNetworkChoice, "mainnet");

  const outside = { ...mainnet, id: 10, result: { network: "signet" } };
  lab = ui.keys[pageNetworkKeys.hodlFillLabFromKey(outside)];
  assert.equal(lab.importedNetworkChoice, null);
  assert.equal(lab.editSourceId, null);

  const noResult = { ...mainnet, id: 11, result: null };
  ui.keys.push(noResult);
  lab = ui.keys[pageNetworkKeys.hodlFillLabFromKey(noResult)];
  assert.equal(lab.importedNetworkChoice, null);

  const noNetwork = { ...mainnet, id: 12, result: { masterIdentity: "no readable network" } };
  ui.keys.push(noNetwork);
  lab = ui.keys[pageNetworkKeys.hodlFillLabFromKey(noNetwork)];
  assert.equal(lab.importedNetworkChoice, "");
});

test("an off-screen station follows regtest to Bitcoin once, then needs no second repair", () => {
  const ui = pageNetworkFixture();
  ui.apply("mainnet");
  assert.equal(ui.away.followNetwork, true, "the page change did not mark the off-screen station");
  ui.restore();
  assert.equal(ui.network.value, "0'");
  assert.deepEqual(ui.events, [{ type: "input", bubbles: true }]);
  assert.equal(ui.away.followNetwork, undefined);
  assert.equal(Object.hasOwn(ui.away.fields, "followNetwork"), false);
  ui.restore();
  assert.equal(ui.network.value, "0'");
  assert.deepEqual(ui.events, [{ type: "input", bubbles: true }], "the second restore sent another event");
});

test("a station on screen is not marked by its own network choice, and keeps a coin type typed afterwards", () => {
  const ui = pageNetworkFixture();
  ui.show();
  ui.apply("mainnet");
  assert.equal(Object.hasOwn(ui.away, "followNetwork"), false);
  ui.network.value = "1'";
  ui.away.fields.coinType = "1'";
  ui.events.length = 0;
  ui.restore();
  assert.equal(ui.network.value, "1'");
  assert.equal(ui.away.fields.coinType, "1'");
  assert.deepEqual(ui.events, []);
});

test("an off-screen mainnet station follows a page change to Signet", () => {
  const ui = pageNetworkFixture({ coinType: "0'", pageNetwork: "mainnet" });
  ui.apply("signet");
  assert.equal(ui.away.followNetwork, true);
  ui.restore();
  assert.equal(ui.network.value, "1'");
  assert.deepEqual(ui.events, [{ type: "input", bubbles: true }]);
  assert.equal(ui.away.followNetwork, undefined);
});

test("an off-screen station keeps its coin type non-hardened when following the page", () => {
  const ui = pageNetworkFixture({ coinType: "1", harden: false });
  ui.apply("mainnet");
  assert.equal(ui.away.followNetwork, true);
  ui.restore();
  assert.equal(ui.network.value, "0");
  assert.deepEqual(ui.events, [{ type: "input", bubbles: true }]);
});

test("a testnet-to-Signet page change does not rewrite an off-screen station", () => {
  const ui = pageNetworkFixture({ pageNetwork: "testnet" });
  ui.apply("signet");
  assert.equal(ui.away.followNetwork, true);
  ui.restore();
  assert.equal(ui.network.value, "1'");
  assert.equal(ui.derivationPath.value, "m/84'/1'/0'/0/7");
  assert.deepEqual(ui.events, []);
  assert.equal(ui.away.followNetwork, undefined);
});

test("a typed station path is not repaired without a page-network change", () => {
  const path = "m/99'/0'/7'/0/3", accountPath = "m/99'/0'/7'";
  const ui = pageNetworkFixture({
    coinType: "0'",
    pageNetwork: "regtest",
    derivationPath: path,
    derivationAccountPath: accountPath,
  });
  ui.restore();
  assert.equal(ui.network.value, "0'");
  assert.equal(ui.derivationPath.value, path);
  assert.equal(ui.derivationPath.dataset.accountPath, accountPath);
  assert.deepEqual(ui.events, []);
  assert.equal(Object.hasOwn(ui.away, "followNetwork"), false);
});

test("an off-screen reviewed import keeps its own coin type and gets no mark", () => {
  const ui = pageNetworkFixture({ importedKeyId: 9 });
  ui.apply("mainnet");
  assert.equal(Object.hasOwn(ui.away, "followNetwork"), false);
  ui.restore();
  assert.equal(ui.network.value, "1'");
  assert.equal(ui.derivationPath.value, "m/84'/1'/0'/0/7");
  assert.deepEqual(ui.events, []);
});

test("an off-screen edit draft keeps its own coin type and path", () => {
  const ui = pageNetworkFixture({ editSourceId: 7 });
  ui.apply("mainnet");
  assert.equal(Object.hasOwn(ui.away, "followNetwork"), false);
  ui.restore();
  assert.equal(ui.away.fields.coinType, "1'");
  assert.equal(ui.network.value, "1'");
  assert.equal(ui.derivationPath.value, "m/84'/1'/0'/0/7");
  assert.equal(ui.derivationPath.dataset.accountPath, "m/84'/1'/0'");
  assert.deepEqual(ui.events, []);
});

test("filling a marked station from a finished testnet key drops the mark", () => {
  const ui = pageNetworkFixture();
  ui.apply("mainnet");
  assert.equal(ui.away.followNetwork, true);
  const lab = ui.keys[pageNetworkKeys.hodlFillLabFromKey(ui.source)];
  assert.equal(lab.editSourceId, ui.source.id);
  assert.equal(Object.hasOwn(lab, "followNetwork"), false);
  ui.restore();
  assert.equal(lab.fields.coinType, "1'");
  assert.equal(ui.network.value, "1'");
  assert.deepEqual(ui.events, []);
});

test("filling a marked station for a reviewed import drops the mark", () => {
  const ui = pageNetworkFixture();
  ui.apply("mainnet");
  assert.equal(ui.away.followNetwork, true);
  const source = { ...ui.source, id: 9, needsDerivation: true, result: null, fields: { ...ui.source.fields } };
  const lab = ui.keys[pageNetworkKeys.hodlFillLabFromKey(source)];
  lab.importedKeyId = source.id;
  assert.equal(lab.editSourceId, null);
  assert.equal(Object.hasOwn(lab, "followNetwork"), false);
  ui.restore();
  assert.equal(lab.fields.coinType, "1'");
  assert.equal(ui.network.value, "1'");
  assert.deepEqual(ui.events, []);
});

test("a finished key is neither marked nor changed by the page network", () => {
  const ui = pageNetworkFixture({ finished: true });
  const before = JSON.parse(JSON.stringify(ui.away));
  ui.apply("mainnet");
  assert.equal(Object.hasOwn(ui.away, "followNetwork"), false);
  ui.restore();
  assert.deepEqual(ui.away, before);
  assert.equal(ui.network.value, "1'");
  assert.deepEqual(ui.events, []);
});

function sharedKeySlotFixture(workspace = "calc") {
  const ui = pageNetworkFixture();
  const msigStation = { isLab: true, id: 0, fields: {}, result: null };
  const probe = { isLab: false, id: 99, fields: {}, result: null };
  ui.keys.push(probe);
  pageNetworkKeys.__set.hodlMsigs([msigStation]);
  pageNetworkKeys.__set.hodlActiveMsig(0);
  pageNetworkKeys.__set.hodlWorkspace(workspace);
  pageNetworkKeys.__set.hodlWalletResult(ui.source.result);
  // The hidden form runs the real invalidator; capture() below runs the real
  // tab capture. Only their DOM collaborators are fixture objects.
  pageNetworkDocument.getElementById("msig-network").dispatchEvent = (event) => {
    if (event.type === "input") pageNetworkKeys.hodlInvalidateMsig();
    return true;
  };
  const capture = (active) => {
    const shownDocument = pageNetworkDocument;
    // The real capture needs only the coin type in this fixture.
    pageNetworkDocument = {
      getElementById: (id) => id === "network" ? ui.network : null,
      dispatchEvent() {},
    };
    try {
      pageNetworkKeys.__set.hodlActiveKey(active);
      pageNetworkKeys.hodlCaptureKey();
    } finally {
      pageNetworkDocument = shownDocument;
    }
  };
  const readSlot = (selected) => {
    try {
      // The slice exports no live-binding getter. A real capture into an
      // unused key reads the slot without changing the selected entry.
      probe.result = { stale: true };
      capture(ui.keys.length - 1);
      return probe.result;
    } finally {
      pageNetworkKeys.__set.hodlActiveKey(selected);
    }
  };
  return { ...ui, capture, readSlot };
}

test("a network choice keeps the selected finished key in the shared wallet slot", () => {
  const ui = sharedKeySlotFixture();
  const result = ui.source.result;
  for (const choice of ["testnet", "signet", "mainnet"]) {
    ui.apply(choice);
    assert.equal(ui.readSlot(1), result, `${choice}: the hidden MultiSig handler emptied the shared slot`);
    // This is the capture hodlSelectKey runs before changing tabs.
    ui.capture(1);
    assert.equal(ui.source.result, result, `${choice}: the tab capture dropped the finished key's result`);
  }
});

test("a network choice does not refill the shared slot for a selected station", () => {
  const ui = sharedKeySlotFixture();
  ui.show();
  ui.away.result = { masterIdentity: "station" };
  pageNetworkKeys.__set.hodlWalletResult(ui.away.result);
  ui.apply("mainnet");
  assert.equal(ui.readSlot(0), null);
});

test("a network choice in another workspace leaves the selected finished key alone", () => {
  const ui = sharedKeySlotFixture("psbt");
  const result = ui.source.result;
  ui.apply("signet");
  assert.equal(ui.readSlot(1), null, "another workspace refilled the shared slot");
  assert.equal(ui.source.result, result);
});

test("a selected edit draft keeps its network, coin type and path outside the Key Station", () => {
  const cases = ["psbt", "msig", "journal"].flatMap((workspace) =>
    ["mainnet", "signet"].map((choice) => ({ workspace, choice, sourceNetwork: "regtest" })),
  );
  cases.push({ workspace: "psbt", choice: "testnet", sourceNetwork: "mainnet" });
  for (const { workspace, choice, sourceNetwork } of cases) {
    const label = `${sourceNetwork} draft, ${workspace} chose ${choice}`;
    const coinType = sourceNetwork === "mainnet" ? "0'" : "1'";
    const accountPath = `m/84'/${coinType}/0'`;
    const derivationPath = `${accountPath}/0/7`;
    const ui = pageNetworkFixture({ coinType, pageNetwork: sourceNetwork });
    ui.source.result.network = sourceNetwork;
    Object.assign(ui.source.fields, { derivationPath, derivationAccountPath: accountPath });
    const draft = ui.keys[pageNetworkKeys.hodlFillLabFromKey(ui.source)];
    ui.show();
    pageNetworkKeys.__set.hodlWorkspace(workspace);
    assert.equal(draft.editSourceId, ui.source.id, label);
    assert.equal(draft.importedNetworkChoice, sourceNetwork, label);
    const beforeFields = JSON.parse(JSON.stringify(draft.fields));

    pageNetworkKeys.hodlApplyNetworkDefault(choice);
    assert.equal(pageNetworkKeys.hodlNetworkChoice, choice, label);
    assert.equal(draft.importedNetworkChoice, sourceNetwork, label);
    assert.equal(ui.network.value, coinType, label);
    assert.deepEqual(ui.events, [], label);
    assert.deepEqual(JSON.parse(JSON.stringify(draft.fields)), beforeFields, label);

    pageNetworkKeys.__set.hodlWorkspace("calc");
    ui.restore();
    assert.equal(pageNetworkKeys.hodlNetworkChoice, choice, label);
    assert.equal(draft.importedNetworkChoice, sourceNetwork, label);
    assert.equal(ui.network.value, coinType, label);
    assert.deepEqual(ui.events, [], label);
    assert.deepEqual(JSON.parse(JSON.stringify(draft.fields)), beforeFields, label);
    assert.equal(ui.derivationPath.value, derivationPath, label);
    assert.equal(ui.derivationPath.dataset.accountPath, accountPath, label);
  }
});

test("an ordinary station still follows a network choice made in another workspace", () => {
  const ui = pageNetworkFixture();
  ui.show();
  pageNetworkKeys.__set.hodlWorkspace("psbt");
  pageNetworkKeys.hodlApplyNetworkDefault("mainnet");
  assert.equal(pageNetworkKeys.hodlNetworkChoice, "mainnet");
  assert.equal(ui.network.value, "0'");
  assert.deepEqual(ui.events, [
    { type: "input", bubbles: true },
    { type: "change", bubbles: true },
  ]);
  assert.equal(ui.away.fields.coinType, "0'");
});

test("a selected edit draft on the Key Station follows a network choice from the other family", () => {
  const cases = [
    { sourceNetwork: "regtest", choice: "mainnet", expectedCoinType: "0'" },
    { sourceNetwork: "mainnet", choice: "testnet", expectedCoinType: "1'" },
    { sourceNetwork: "mainnet", choice: "signet", expectedCoinType: "1'" },
    { sourceNetwork: "mainnet", choice: "regtest", expectedCoinType: "1'" },
  ];
  for (const { sourceNetwork, choice, expectedCoinType } of cases) {
    const label = `${sourceNetwork} draft, calc chose ${choice}`;
    const coinType = sourceNetwork === "mainnet" ? "0'" : "1'";
    const ui = pageNetworkFixture({ coinType, pageNetwork: sourceNetwork });
    ui.source.result.network = sourceNetwork;
    const draft = ui.keys[pageNetworkKeys.hodlFillLabFromKey(ui.source)];
    ui.show();
    assert.equal(draft.editSourceId, ui.source.id, label);
    assert.equal(draft.importedNetworkChoice, sourceNetwork, label);

    pageNetworkKeys.hodlApplyNetworkDefault(choice);

    assert.equal(pageNetworkKeys.hodlNetworkChoice, choice, label);
    assert.equal(draft.importedNetworkChoice, choice, label);
    assert.equal(ui.network.value, expectedCoinType, label);
    assert.equal(draft.fields.coinType, expectedCoinType, label);
    assert.deepEqual(ui.events, [
      { type: "input", bubbles: true },
      { type: "change", bubbles: true },
    ], label);
  }
});
