// End Session wipes every secret field even when one wipe step throws
// (red-team part13 #3). The tail of clearSecretFields is guarded by station.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createOnlineLockState, isMainnetPrivateKeyBytes, isMainnetPrivateKeyText, isOnline, lockDecision } from "../src/js/online-lock.js";
import { PassphraseVault } from "../src/js/passphrase-vault.js";
import { createBase58check } from "@scure/base";
import { sha256 } from "@noble/hashes/sha2.js";

const app = readFileSync(new URL("../src/js/app.js", import.meta.url), "utf8");
const onlineLockBase58check = createBase58check(sha256);
const onlineLockDecode = (text) => {
  try {
    return Uint8Array.from(onlineLockBase58check.decode(text));
  } catch {
    // Match base58.js's malformed-input/checksum failure. Other decoder
    // failures have a different, fail-closed path in app.js.
    throw new Error("Invalid Base58Check string.");
  }
};

const loadInit = (stubs) => {
  const start = app.indexOf("function hodlInitSecretFieldAutoClear(");
  assert.ok(start >= 0, "hodlInitSecretFieldAutoClear is missing");
  let depth = 0;
  for (let index = app.indexOf("{", start); index < app.length; index++) {
    if (app[index] === "{") depth++;
    else if (app[index] === "}" && --depth === 0) {
      const source = app.slice(start, index + 1);
      const names = Object.keys(stubs);
      const values = names.map((name) => stubs[name]);
      return new Function(...names, `let hodlClearSecretFields = null;\nlet hodlSecretWipeCount = 0;\n${source}; return Object.assign(hodlInitSecretFieldAutoClear, { assignedClear: () => hodlClearSecretFields, wipeCount: () => hodlSecretWipeCount });`)(...values);
    }
  }
  throw new Error("hodlInitSecretFieldAutoClear has no end");
};

const loadOnlineLockInit = (stubs) => {
  // Run app.js's real checksum callback without loading the browser WASM.
  // The callback also closes over these tables; slice them from app.js rather
  // than copying their version numbers into the test.
  const extendedStart = app.indexOf("hodlExtendedKeyVersions = {");
  assert.ok(extendedStart >= 0, "hodlExtendedKeyVersions is missing");
  let extendedDepth = 0;
  let extendedEnd = -1;
  for (let index = app.indexOf("{", extendedStart); index < app.length; index++) {
    if (app[index] === "{") extendedDepth++;
    else if (app[index] === "}" && --extendedDepth === 0) {
      extendedEnd = index + 1;
      break;
    }
  }
  assert.ok(extendedEnd > extendedStart, "hodlExtendedKeyVersions has no end");
  const multisig = app.match(/^var hodlMultisigKeyVersions = \[[\s\S]*?^\];/m);
  assert.ok(multisig, "hodlMultisigKeyVersions is missing");
  const versionDeclarations = `var ${app.slice(extendedStart, extendedEnd)};\n${multisig[0]}`;
  const plainPassphraseBytes = (id) => {
    const value = stubs.document?.getElementById?.(id)?.value ?? "";
    return value ? new TextEncoder().encode(value) : "";
  };
  const withDecoders = {
    base58checkDecode: onlineLockDecode,
    base58checkDecodeBytes: (bytes) => onlineLockDecode(new TextDecoder().decode(bytes)),
    hodlJournalSuppressSettingAudit: false,
    // The slice has no vault bindings. Model the helpers' unbound-field
    // fallback here; the vault tests below override these readers.
    hodlPassphraseFieldBytes: () => plainPassphraseBytes("pass"),
    hodlStationPassphraseBytes: plainPassphraseBytes,
    ...stubs,
  };
  const start = app.indexOf("function hodlInitOnlineLock(");
  assert.ok(start >= 0, "hodlInitOnlineLock is missing");
  let depth = 0;
  for (let index = app.indexOf("{", start); index < app.length; index++) {
    if (app[index] === "{") depth++;
    else if (app[index] === "}" && --depth === 0) {
      const source = app.slice(start, index + 1);
      const names = Object.keys(withDecoders);
      const values = names.map((name) => withDecoders[name]);
      return new Function(...names, `${versionDeclarations}\n${source}; return Object.assign(hodlInitOnlineLock, { hodlExtendedKeyVersions, hodlMultisigKeyVersions });`)(...values);
    }
  }
  throw new Error("hodlInitOnlineLock has no end");
};

test("the online-lock slice defines the real extended-key version tables", () => {
  const init = loadOnlineLockInit({});
  assert.ok(init.hodlExtendedKeyVersions?.mainnet, "the slice left hodlExtendedKeyVersions undefined");
  assert.ok(init.hodlMultisigKeyVersions?.length, "the slice left hodlMultisigKeyVersions undefined");
});

const noop = () => {};
const makeElement = (id) => ({
  id, value: "secret", innerHTML: "secret", textContent: "secret", dataset: {}, style: { removeProperty: noop }, click: noop,
  hidden: false,
  replaceChildren() { this.innerHTML = ""; this.textContent = ""; },
});

const makeStubs = (element, overrides = {}) => {
  const stubs = {
    addEventListener: (type, handler) => { if (type === "pagehide") stubs.clear = handler; },
    document: { getElementById: element, querySelector: () => null, querySelectorAll: () => [] },
    hodlKeyManagerCancelDerivation: noop,
    hodlInvalidateDerivation: noop,
    hodlLowEntropyConfirm: null,
    hodlFingerprintCollisionConfirm: null,
    hodlJournalKeyImportConfirm: null,
    hodlPsbtWipeMem: noop,
    hodlBip85WipeMem: noop,
    hodlSpWipeMem: noop,
    hodlBip47WipeMem: noop,
    hodlLnWipeMem: noop,
    hodlWalletResult: null,
    hodlKeys: [],
    hodlKeyManagerPending: [],
    hodlCommittedResults: new Map(),
    hodlWipeWalletKeys: noop,
    hodlJournalWipeMem: noop,
    hodlNewLabState: () => ({}),
    hodlNewKeyState: () => ({}),
    hodlNewMsigLabState: () => ({}),
    hodlNewMsigState: () => ({}),
    hodlMsigs: [],
    hodlRestoreMsig: noop,
    hodlClearPassphraseField: noop,
    hodlClearStationPassphrase: noop,
    hodlPsbtRetireAuditUploads: noop,
    hodlPsbtRetireInspectorUploads: noop,
    hodlPsbtClearSignerAudit: noop,
    hodlPsbtRetireRbfUploads: noop,
    hodlSyncPsbtControls: noop,
    hodlBip85Note: "",
    hodlRenderBip85Tabs: noop,
    hodlSyncBip85View: noop,
    hodlSpVerifyMatches: null,
    hodlSpSendLast: null,
    hodlPaintSpSession: noop,
    hodlSpNote: "",
    hodlVanityCancel: noop,
    hodlVanityGrinder: null,
    hodlVanityMatches: [],
    hodlVanityFound: 0,
    hodlVanityReveal: false,
    hodlVanityRun: null,
    hodlVanitySource: "",
    hodlVanityApplying: false,
    hodlSetVanityError: noop,
    hodlNote: (text) => text,
    hodlVanitySetStatus: noop,
    hodlVanitySyncSource: noop,
    hodlVanitySyncControls: noop,
    hodlRefreshMsigSessionPickers: noop,
    hodlRefreshStationKeyPickers: noop,
    hodlLastWordCache: new Map(),
    hodlSetWorkspaceError: noop,
    hodlKeyScan: null,
    hodlSeedPicker: null,
    hodlSecureDicePad: null,
    hodlDestroyPsbtScans: noop,
    hodlSeedScan: null,
    hodlSeedScanOpenAfterMount: false,
    hodlKeyScanOpenAfterMount: false,
    hodlDestroyTextScans: noop,
    hodlKeyScanModule: null,
    hodlPsbtScanModule: null,
    hodlTextScanModule: null,
    hodlBindKeyScan: noop,
    hodlBindSeedScan: noop,
    hodlBindPsbtScans: noop,
    hodlBindTextScans: noop,
    hodlSecureEntryConfirm: null,
    hodlSecureEntryEnd: noop,
    hodlSetMode: noop,
    hodlKeyMode: "key",
    hodlReleaseSecureKeyField: noop,
    hodlSyncWorkspaceCounts: noop,
  };
  return Object.assign(stubs, overrides);
};

test("the shared wipe is the exact closure registered for pagehide", () => {
  const stubs = makeStubs(() => null);
  const init = loadInit(stubs);
  init();
  assert.ok(stubs.clear, "pagehide wipe was not registered");
  assert.strictEqual(init.assignedClear(), stubs.clear);
  assert.match(app, /let hodlClearSecretFields = null;/);
});

test("the shared wipe counts repeated invalidations", () => {
  const stubs = makeStubs(() => null);
  const init = loadInit(stubs);
  init();
  stubs.clear();
  stubs.clear();
  assert.equal(init.wipeCount(), 2, "the shared wipe did not count both invalidations");
});

test("a throw in one End Session wipe step does not skip the later fields", () => {
  const elements = new Map();
  const element = (id) => {
    if (!elements.has(id)) elements.set(id, makeElement(id));
    return elements.get(id);
  };
  const stubs = makeStubs(element, { hodlRestoreMsig: () => { throw new Error("boom"); } });
  const init = loadInit(stubs);
  init();
  assert.ok(stubs.clear, "clearSecretFields was not registered");
  assert.doesNotThrow(() => stubs.clear());
  assert.equal(element("sp-key").value, "");
  assert.equal(element("ln-seed").value, "");
  assert.equal(element("psbt-text").value, "");
});

test("a throw clearing the PSBT passphrase does not skip the pasted PSBT wipe", () => {
  const elements = new Map();
  const element = (id) => {
    if (!elements.has(id)) elements.set(id, makeElement(id));
    return elements.get(id);
  };
  const stubs = makeStubs(element, {
    hodlClearStationPassphrase: (id) => { if (id === "psbt-pass") throw new Error("boom"); },
  });
  const init = loadInit(stubs);
  init();
  assert.ok(stubs.clear, "clearSecretFields was not registered");
  assert.doesNotThrow(() => stubs.clear());
  assert.equal(element("psbt-text").value, "");
});

test("a throw painting the SP session does not skip the SP recipient wipe", () => {
  const elements = new Map();
  const element = (id) => {
    if (!elements.has(id)) elements.set(id, makeElement(id));
    return elements.get(id);
  };
  const stubs = makeStubs(element, {
    hodlPaintSpSession: () => { throw new Error("boom"); },
  });
  const init = loadInit(stubs);
  init();
  assert.ok(stubs.clear, "clearSecretFields was not registered");
  assert.doesNotThrow(() => stubs.clear());
  assert.equal(element("sp-recipients").value, "");
});

test("a throw cancelling the vanity grinder does not skip the vanity output wipe", () => {
  const elements = new Map();
  const element = (id) => {
    if (!elements.has(id)) elements.set(id, makeElement(id));
    return elements.get(id);
  };
  const stubs = makeStubs(element, {
    hodlVanityCancel: () => { throw new Error("boom"); },
  });
  const init = loadInit(stubs);
  init();
  assert.ok(stubs.clear, "clearSecretFields was not registered");
  assert.doesNotThrow(() => stubs.clear());
  assert.equal(element("vanity-out").innerHTML, "");
});

test("a throw refreshing the multisig pickers does not skip the output and last-word wipes", () => {
  const elements = new Map();
  const element = (id) => {
    if (!elements.has(id)) elements.set(id, makeElement(id));
    return elements.get(id);
  };
  const stubs = makeStubs(element, {
    hodlRefreshMsigSessionPickers: () => { throw new Error("boom"); },
  });
  const init = loadInit(stubs);
  init();
  assert.ok(stubs.clear, "clearSecretFields was not registered");
  const out = element("out");
  out.innerHTML = "secret";
  stubs.hodlLastWordCache.set("k", "secret");
  assert.doesNotThrow(() => stubs.clear());
  assert.equal(out.innerHTML, "");
  assert.equal(stubs.hodlLastWordCache.size, 0);
});

test("a throw in the Silent Payments wipe does not leave revealed SP private keys in the address view", () => {
  const elements = new Map();
  const element = (id) => {
    if (!elements.has(id)) elements.set(id, makeElement(id));
    return elements.get(id);
  };
  const stubs = makeStubs(element, { hodlSpWipeMem: () => { throw new Error("boom"); } });
  const init = loadInit(stubs);
  init();
  assert.ok(stubs.clear, "clearSecretFields was not registered");
  const view = element("sp-address-view");
  view.textContent = "revealed scan/spend private keys";
  view.hidden = false;
  assert.doesNotThrow(() => stubs.clear());
  assert.equal(view.textContent, "", "End Session left revealed SP private keys in #sp-address-view");
  assert.equal(view.hidden, true, "End Session left #sp-address-view visible");
});

test("the online lock skips the boot wipe but wipes an empty page on a later online transition", () => {
  const listeners = {};
  const fakeElement = () => ({
    dataset: {},
    isConnected: true,
    setAttribute: noop,
    append: noop,
    after: noop,
    replaceChildren: noop,
    querySelector: () => null,
  });
  const document = {
    body: fakeElement(),
    getElementById: () => null,
    querySelectorAll: () => [],
    createElement: fakeElement,
    addEventListener: noop,
  };
  const window = {
    addEventListener: (type, handler) => { listeners[type] = handler; },
  };
  const nav = { onLine: true };
  const derivedKeys = [{ result: {} }];
  const wipes = [];
  const order = [];
  let conceals = 0;
  let phase = "boot";
  const previousNavigator = Object.getOwnPropertyDescriptor(globalThis, "navigator");
  Object.defineProperty(globalThis, "navigator", { configurable: true, value: nav });
  try {
    const init = loadOnlineLockInit({
      __ENTROPYLAB_PREVIEW__: true,
      document,
      window,
      MutationObserver: undefined,
      hodlOnlineLockCreateState: createOnlineLockState,
      hodlOnlineLockIsOnline: isOnline,
      hodlOnlineLockIsMainnetKey: isMainnetPrivateKeyText,
      hodlOnlineLockDecision: lockDecision,
      hodlOnlineLockCreateModal: noop,
      hodlNetworkChoice: "mainnet",
      hodlSelectedKeyNetwork: () => "mainnet",
      hodlWalletResult: null,
      hodlKeys: derivedKeys,
      setTimeout: noop,
      hodlTText: (text) => text,
      hodlConcealPrivateValues: () => { conceals += 1; order.push("conceal"); },
      hodlClearSecretFields: () => { wipes.push(phase); order.push("clear"); },
      hodlSyncKeyResultView: () => { order.push("sync"); },
    });
    init();
    // The expected calls come from the wipe rule: boot only records lastActive,
    // while a later entry into the active state always wipes. The derived result
    // makes hasAnything() true at boot; removing it makes it false for the online
    // transition, when every registered field is empty too.
    derivedKeys.length = 0;
    phase = "offline";
    nav.onLine = false;
    listeners.offline();
    phase = "online";
    nav.onLine = true;
    listeners.online();
    assert.deepEqual(wipes, ["online"], "boot must not wipe; the later empty-page online transition must wipe once");
    assert.equal(conceals, 1, "the online entry wipe must conceal overlays and private reveals exactly once");
    assert.deepEqual(order, ["conceal", "clear", "sync"], "the online entry wipe must conceal, clear, then sync the Key Station result view");
  } finally {
    if (previousNavigator) Object.defineProperty(globalThis, "navigator", previousNavigator);
    else delete globalThis.navigator;
  }
});

test("the online lock wipes restored field text at boot, but not empty registered fields", () => {
  const fakeElement = () => ({
    dataset: {},
    isConnected: true,
    setAttribute: noop,
    append: noop,
    after: noop,
    replaceChildren: noop,
    querySelector: () => null,
  });
  const boot = (value, keyNetwork = "mainnet") => {
    const field = Object.assign(fakeElement(), {
      id: "seed",
      tagName: "TEXTAREA",
      value,
      readOnly: false,
      getAttribute: () => null,
    });
    const document = {
      body: fakeElement(),
      getElementById: () => null,
      querySelectorAll: () => [field],
      createElement: fakeElement,
      addEventListener: noop,
    };
    const window = { addEventListener: noop };
    let wipes = 0;
    const previousNavigator = Object.getOwnPropertyDescriptor(globalThis, "navigator");
    Object.defineProperty(globalThis, "navigator", { configurable: true, value: { onLine: true } });
    try {
      const init = loadOnlineLockInit({
        __ENTROPYLAB_PREVIEW__: true,
        document,
        window,
        MutationObserver: undefined,
        hodlOnlineLockCreateState: createOnlineLockState,
        hodlOnlineLockIsOnline: isOnline,
        hodlOnlineLockIsMainnetKey: isMainnetPrivateKeyText,
        hodlOnlineLockDecision: lockDecision,
        hodlOnlineLockCreateModal: noop,
        hodlNetworkChoice: "mainnet",
        hodlSelectedKeyNetwork: () => keyNetwork,
        hodlWalletResult: null,
        hodlKeys: [],
        hodlTText: (text) => text,
        setTimeout: noop,
      hodlClearSecretFields: () => { wipes += 1; field.value = ""; },
      });
      init();
    } finally {
      if (previousNavigator) Object.defineProperty(globalThis, "navigator", previousNavigator);
      else delete globalThis.navigator;
    }
    return wipes;
  };
  // The expected counts come directly from the boot rule for session-restored
  // form text: one wipe when text is present, none when every field is empty.
  assert.equal(boot("restored seed text"), 1, "text restored before the first active evaluation must be wiped once");
  assert.equal(boot(""), 0, "an active boot with an empty registered field must not wipe");
  // The global picker remains mainnet; the Keys station's own test network
  // makes this restored seed a field the lock allows.
  assert.equal(boot("restored testnet seed", "testnet"), 0, "a restored testnet seed must not be boot-wiped behind the mainnet global picker");
});

test("a locked field is wiped after a silent form restore", () => {
  const listeners = {};
  const documentListeners = {};
  const timeouts = [];
  const fakeElement = () => ({
    dataset: {},
    isConnected: true,
    setAttribute: noop,
    append: noop,
    after: noop,
    replaceChildren: noop,
    querySelector: () => null,
  });
  const field = Object.assign(fakeElement(), {
    id: "seed",
    tagName: "TEXTAREA",
    value: "",
    readOnly: false,
    getAttribute: () => null,
  });
  const document = {
    body: fakeElement(),
    getElementById: () => null,
    querySelectorAll: () => [field],
    createElement: fakeElement,
    addEventListener: (type, handler) => { documentListeners[type] = handler; },
  };
  const window = {
    addEventListener: (type, handler) => { listeners[type] = handler; },
  };
  const wipeOrder = [];
  let wipes = 0;
  let syncs = 0;
  const previousNavigator = Object.getOwnPropertyDescriptor(globalThis, "navigator");
  Object.defineProperty(globalThis, "navigator", { configurable: true, value: { onLine: true } });
  try {
    const init = loadOnlineLockInit({
      __ENTROPYLAB_PREVIEW__: true,
      document,
      window,
      MutationObserver: undefined,
      setTimeout: (callback, delay) => { timeouts.push({ callback, delay }); },
      hodlOnlineLockCreateState: createOnlineLockState,
      hodlOnlineLockIsOnline: isOnline,
      hodlOnlineLockIsMainnetKey: isMainnetPrivateKeyText,
      hodlOnlineLockDecision: lockDecision,
      hodlOnlineLockCreateModal: noop,
      hodlNetworkChoice: "mainnet",
      hodlSelectedKeyNetwork: () => "mainnet",
      hodlWalletResult: null,
      hodlKeys: [],
      hodlTText: (text) => text,
      hodlConcealPrivateValues: () => { wipeOrder.push("conceal"); },
      hodlClearSecretFields: () => { wipes += 1; field.value = ""; wipeOrder.push("clear"); },
      hodlSyncKeyResultView: () => { syncs += 1; },
    });
    init();
    assert.equal(wipes, 0, "an empty boot must not wipe");
    assert.equal(field.readOnly, true, "the mainnet field is locked at boot");

    // A browser restore can assign .value without firing input. Use the
    // already-existing focusin path first, so the round-3 failure is the
    // retained text rather than a missing load listener.
    field.value = "restored seed text";
    documentListeners.focusin({ target: field });
    assert.equal(wipes, 1, "a locked field holding text runs the shared wipe");
    assert.equal(field.value, "", "the locked field is empty after the wipe");
    assert.deepEqual(wipeOrder, ["conceal", "clear"], "the restored-field wipe conceals before the shared clear");

    assert.equal(timeouts.length, 1, "init schedules one late-restore check");
    assert.equal(timeouts[0].delay, 1000);

    field.value = "restored on load";
    listeners.load();
    assert.equal(wipes, 2);
    assert.equal(field.value, "");

    field.value = "restored on pageshow";
    listeners.pageshow({ persisted: false });
    assert.equal(wipes, 3);
    assert.equal(field.value, "");

    field.value = "restored before the late check";
    timeouts[0].callback();
    assert.equal(wipes, 4);
    assert.equal(field.value, "");
    assert.equal(syncs, wipes, "every online-lock field wipe must re-sync the Key Station result view");
  } finally {
    if (previousNavigator) Object.defineProperty(globalThis, "navigator", previousNavigator);
    else delete globalThis.navigator;
  }
});

test("every registered text field clears a complete mainnet key on a test network", () => {
  // BIP-32 test vector 1's master private key is public test data.
  const xprv = "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi";
  // Public compressed mainnet WIF fixture, also pinned in network-check.test.mjs.
  const wif = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn";
  // BIP-32 test vector 1's testnet root and a public BIP-39 phrase.
  const tprv = "tprv8ZgxMBicQKsPd7Uf69XL1XwhmjHopUGep8GuEiJDZmbQz6o58LninorQAfcKZWARbtRtfnLcJ5MQ2AtHcQJCCRUcMRvmDUjyEmNUWwx8UbK";
  const badChecksumWif = `${wif.slice(0, -1)}m`;
  const badChecksumXprv = `${xprv.slice(0, -1)}j`;
  const reversion = (version) => {
    const payload = Uint8Array.from(onlineLockBase58check.decode(xprv));
    try {
      assert.equal(payload.length, 78, "the BIP-32 fixture is an extended-key payload");
      const view = new DataView(payload.buffer, payload.byteOffset, payload.byteLength);
      view.setUint32(0, version, false);
      assert.equal(view.getUint32(0, false), version, "the re-versioned fixture has the wrong payload version");
      return onlineLockBase58check.encode(payload);
    } finally {
      payload.fill(0);
    }
  };
  // Apply SLIP-132's mainnet private versions to public BIP-32 vector 1 with
  // the independent encoder. Only the version changes; no depth search or
  // preferred-prefix selection is involved.
  const slip132 = [
    0x049d7878, // yprv
    0x04b2430c, // zprv
    0x0295b005, // Yprv
    0x02aa7a99, // Zprv
  ].map(reversion);
  // The Ypub payload still carries private key bytes; its public version must
  // not make it a mainnet private key.
  const ypubPrivatePayload = reversion(0x0295b43f);
  const phrase = "legal winner thank year wave sausage worth useful legal winner thank yellow";
  const diceRolls = ["5", ...Array(50).fill("3")].join(" ");
  const boot = (id, value) => {
    const fakeElement = () => ({
      dataset: {},
      isConnected: true,
      setAttribute: noop,
      append: noop,
      after: noop,
      replaceChildren: noop,
      querySelector: () => null,
    });
    const field = Object.assign(fakeElement(), {
      id,
      tagName: "TEXTAREA",
      value,
      readOnly: false,
      getAttribute: () => null,
    });
    const document = {
      body: fakeElement(),
      getElementById: (elementId) => ["sp-network", "bip47-network"].includes(elementId) ? { value: "testnet" } : null,
      querySelectorAll: () => [field],
      createElement: fakeElement,
      addEventListener: noop,
    };
    const window = { addEventListener: noop };
    const previousNavigator = Object.getOwnPropertyDescriptor(globalThis, "navigator");
    Object.defineProperty(globalThis, "navigator", { configurable: true, value: { onLine: true } });
    try {
      const init = loadOnlineLockInit({
        __ENTROPYLAB_PREVIEW__: true,
        document,
        window,
        MutationObserver: undefined,
        hodlOnlineLockCreateState: createOnlineLockState,
        hodlOnlineLockIsOnline: isOnline,
        hodlOnlineLockIsMainnetKey: isMainnetPrivateKeyText,
        hodlOnlineLockDecision: lockDecision,
        hodlOnlineLockCreateModal: noop,
        hodlNetworkChoice: "testnet",
        hodlSelectedKeyNetwork: () => "testnet",
        hodlWalletResult: null,
        hodlKeys: [],
        hodlKeyManagerPending: [],
        setTimeout: noop,
        hodlTText: (text) => text,
      });
      init();
    } finally {
      if (previousNavigator) Object.defineProperty(globalThis, "navigator", previousNavigator);
      else delete globalThis.navigator;
    }
    return field.value;
  };
  assert.equal(diceRolls.split(" ").length, 51);
  assert.equal(phrase.split(" ").length, 12);
  // Removing whitespace makes these digits WIF-shaped, but not a complete
  // mainnet key. Every registered field's text is screened for the latter.
  assert.equal(boot("dice", diceRolls), diceRolls, "WIF-shaped dice rolls without a complete mainnet key are not cleared");
  assert.equal(boot("dice", xprv), "", "a complete mainnet key is cleared from any registered text field");
  assert.equal(boot("hex", wif), "", "a mainnet WIF pasted into #hex on a test network is emptied");
  assert.equal(boot("key", xprv), "", "a versioned key field still clears a mainnet xprv");
  for (const text of slip132) {
    assert.equal(boot("key", text), "", `a versioned key field clears ${text.slice(0, 4)} on its test network`);
  }
  assert.equal(boot("key", ypubPrivatePayload), ypubPrivatePayload, "a Ypub-versioned private payload is not a mainnet private key");
  assert.equal(boot("key", tprv), tprv, "a tprv is not a mainnet key");
  assert.equal(boot("seed", xprv), "", "a seed field clears a mainnet xprv on its test network");
  assert.equal(boot("seed", wif), "", "a seed field clears a mainnet WIF on its test network");
  assert.throws(() => onlineLockDecode(badChecksumWif), "the WIF fixture must have a bad checksum");
  assert.throws(() => onlineLockDecode(badChecksumXprv), "the xprv fixture must have a bad checksum");
  assert.equal(boot("seed", badChecksumWif), badChecksumWif, "a WIF-shaped string with a bad checksum is not a mainnet key");
  assert.equal(boot("key", badChecksumXprv), badChecksumXprv, "an xprv-shaped string with a bad checksum is not a mainnet key");
  assert.equal(boot("seed", tprv), tprv, "a seed field keeps a testnet root xprv");
  assert.equal(boot("seed", phrase), phrase, "a seed phrase is not a versioned private key");
  assert.equal(boot("sp-key", wif), "", "an SP key field clears a mainnet WIF on its test network");
  assert.equal(boot("bip47-key", wif), "", "a BIP-47 key field clears a mainnet WIF on its test network");
});

test("a mainnet WIF in the Secure Entry vault is cleared on a test network", () => {
  // Public compressed mainnet WIF fixture, also pinned in network-check.test.mjs.
  const wif = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn";
  const vault = new PassphraseVault();
  vault.setText(wif);
  const copies = [];
  let textCalls = 0;
  // Any attempt to rebuild the key as text throws. The real vault remains
  // available to the fixture assertions below; the lock sees only this guard.
  const guardedVault = {
    get length() { return vault.length; },
    bytes: () => {
      const copy = vault.bytes();
      copies.push(copy);
      return copy;
    },
    clear: () => vault.clear(),
    text: () => {
      textCalls += 1;
      throw new Error("the online lock called vault.text()");
    },
  };
  const entry = { vault: guardedVault };
  const redraws = [];
  const fakeElement = () => ({
    dataset: {},
    isConnected: true,
    setAttribute: noop,
    append: noop,
    after: noop,
    replaceChildren: noop,
    querySelector: () => null,
  });
  const field = Object.assign(fakeElement(), {
    id: "secure-key",
    tagName: "INPUT",
    type: "text",
    value: "\u2022".repeat(wif.length),
    readOnly: false,
    getAttribute: () => null,
  });
  const document = {
    body: fakeElement(),
    getElementById: () => null,
    querySelectorAll: () => [field],
    createElement: fakeElement,
    addEventListener: noop,
  };
  const window = { addEventListener: noop };
  const previousNavigator = Object.getOwnPropertyDescriptor(globalThis, "navigator");
  Object.defineProperty(globalThis, "navigator", { configurable: true, value: { onLine: true } });
  try {
    // The slice harness can stub hodlSecureKeyEntry, so this executes the real
    // decision and clearing path rather than pinning its source shape.
    const init = loadOnlineLockInit({
      __ENTROPYLAB_PREVIEW__: true,
      document,
      window,
      MutationObserver: undefined,
      hodlOnlineLockCreateState: createOnlineLockState,
      hodlOnlineLockIsOnline: isOnline,
      hodlOnlineLockIsMainnetKey: isMainnetPrivateKeyText,
      hodlOnlineLockIsMainnetKeyBytes: isMainnetPrivateKeyBytes,
      hodlOnlineLockDecision: lockDecision,
      hodlOnlineLockCreateModal: noop,
      hodlNetworkChoice: "testnet",
      hodlSelectedKeyNetwork: () => "testnet",
      hodlNetworkFamily: (value) => ["testnet", "signet", "regtest"].includes(value) ? "testnet" : "mainnet",
      hodlWalletResult: null,
      hodlKeys: [],
      hodlKeyManagerPending: [],
      hodlCommittedResults: new Set(),
      hodlSecureKeyEntry: (create) => {
        assert.equal(create, false, "the lock must not create a vault while reading it");
        return entry;
      },
      hodlSetMode: (mode) => { redraws.push(mode); },
      hodlKeyMode: "key",
      setTimeout: noop,
      hodlTText: (text) => text,
    });
    assert.equal(vault.text(), wif, "the fixture starts in the vault");
    init();
    assert.equal(vault.text(), "", "the mainnet WIF remains in the Secure Entry vault");
    assert.equal(vault.length, 0, "the vault was not cleared");
    assert.equal(field.value, "", "the masked DOM value was not cleared");
    assert.deepEqual(redraws, ["key"], "the key form was not redrawn after the vault clear");
    assert.equal(textCalls, 0, "the online lock rebuilt the Secure Entry key as text");
    assert.ok(copies.length > 0, "the mainnet-key check did not read the vault's bytes");
    for (const copy of copies) assert.ok(copy.every((byte) => byte === 0), "a vault bytes copy was not zeroed");
  } finally {
    if (previousNavigator) Object.defineProperty(globalThis, "navigator", previousNavigator);
    else delete globalThis.navigator;
  }
});

test("the locked-field fallback clears the Secure Entry vault without a working shared wipe", () => {
  // Public compressed mainnet WIF fixture, also pinned in network-check.test.mjs.
  const wif = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn";
  for (const mode of ["unavailable", "throwing"]) {
    const realVault = new PassphraseVault();
    realVault.setText(wif);
    const copies = [];
    const redraws = [];
    let clears = 0;
    let wipeCalls = 0;
    const vault = {
      get length() { return realVault.length; },
      bytes: () => {
        const copy = realVault.bytes();
        copies.push(copy);
        return copy;
      },
      clear: () => {
        clears += 1;
        realVault.clear();
      },
    };
    const entry = { vault };
    const fakeElement = () => ({
      dataset: {},
      isConnected: true,
      setAttribute: noop,
      append: noop,
      after: noop,
      replaceChildren: noop,
      querySelector: () => null,
    });
    const field = Object.assign(fakeElement(), {
      id: "secure-key",
      tagName: "INPUT",
      type: "text",
      value: "\u2022".repeat(wif.length),
      readOnly: false,
      getAttribute: () => null,
    });
    const document = {
      body: fakeElement(),
      getElementById: () => null,
      querySelectorAll: () => [field],
      createElement: fakeElement,
      addEventListener: noop,
    };
    const window = { addEventListener: noop };
    const previousNavigator = Object.getOwnPropertyDescriptor(globalThis, "navigator");
    Object.defineProperty(globalThis, "navigator", { configurable: true, value: { onLine: true } });
    try {
      const init = loadOnlineLockInit({
        __ENTROPYLAB_PREVIEW__: true,
        document,
        window,
        MutationObserver: undefined,
        hodlOnlineLockCreateState: createOnlineLockState,
        hodlOnlineLockIsOnline: isOnline,
        hodlOnlineLockIsMainnetKey: isMainnetPrivateKeyText,
        hodlOnlineLockIsMainnetKeyBytes: isMainnetPrivateKeyBytes,
        hodlOnlineLockDecision: lockDecision,
        hodlOnlineLockCreateModal: noop,
        hodlNetworkChoice: "mainnet",
        hodlSelectedKeyNetwork: () => "mainnet",
        hodlWalletResult: null,
        hodlKeys: [],
        hodlKeyManagerPending: [],
        hodlKeyManagerIgnored: [],
        hodlCommittedResults: new Set(),
        hodlSecureKeyEntry: (create) => {
          assert.equal(create, false, "the lock must not create a vault while reading it");
          return entry;
        },
        hodlSetMode: (keyMode) => { redraws.push(keyMode); },
        hodlKeyMode: "key",
        hodlConcealPrivateValues: noop,
        hodlClearSecretFields: mode === "throwing"
          ? () => { wipeCalls += 1; throw new Error("shared wipe failed"); }
          : undefined,
        hodlBindRecoveryEq: noop,
        hodlSyncKeyResultView: noop,
        setTimeout: noop,
        hodlTText: (text) => text,
      });
      init();
    } finally {
      if (previousNavigator) Object.defineProperty(globalThis, "navigator", previousNavigator);
      else delete globalThis.navigator;
    }
    if (mode === "throwing") assert.ok(wipeCalls > 0, "the fixture did not exercise the throwing shared wipe");
    assert.equal(realVault.length, 0, `${mode}: the fallback emptied the mask but kept the vault's key`);
    assert.equal(clears, 1, `${mode}: the fallback did not clear the vault exactly once`);
    assert.equal(field.value, "", `${mode}: the fallback did not clear the mask`);
    assert.equal(field.readOnly, true, `${mode}: the field was not locked`);
    assert.deepEqual(redraws, ["key"], `${mode}: the vault clear did not redraw the key form`);
    assert.ok(copies.length > 0, `${mode}: the fixture did not exercise vault byte reads`);
    for (const copy of copies) assert.ok(copy.every((byte) => byte === 0), `${mode}: a vault bytes copy was not zeroed`);
  }
});

test("a lock-path input on #secure-key clears the vault as well as the mask", () => {
  // Public compressed mainnet WIF fixture, also pinned in network-check.test.mjs.
  const wif = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn";
  const documentListeners = {};
  const realVault = new PassphraseVault();
  const copies = [];
  let clears = 0;
  const vault = {
    get length() { return realVault.length; },
    bytes: () => {
      const copy = realVault.bytes();
      copies.push(copy);
      return copy;
    },
    clear: () => {
      clears += 1;
      realVault.clear();
    },
  };
  const entry = { vault };
  const redraws = [];
  const fakeElement = () => ({
    dataset: {},
    isConnected: true,
    setAttribute: noop,
    append: noop,
    after: noop,
    replaceChildren: noop,
    querySelector: () => null,
  });
  const field = Object.assign(fakeElement(), {
    id: "secure-key",
    tagName: "INPUT",
    type: "text",
    value: "",
    readOnly: false,
    getAttribute: () => null,
    dispatchEvent: noop,
  });
  const document = {
    body: fakeElement(),
    getElementById: () => null,
    querySelectorAll: () => [field],
    createElement: fakeElement,
    addEventListener: (type, handler) => { documentListeners[type] = handler; },
  };
  const window = { addEventListener: noop };
  const previousNavigator = Object.getOwnPropertyDescriptor(globalThis, "navigator");
  Object.defineProperty(globalThis, "navigator", { configurable: true, value: { onLine: true } });
  try {
    const init = loadOnlineLockInit({
      __ENTROPYLAB_PREVIEW__: true,
      document,
      window,
      MutationObserver: undefined,
      hodlOnlineLockCreateState: createOnlineLockState,
      hodlOnlineLockIsOnline: isOnline,
      hodlOnlineLockIsMainnetKey: isMainnetPrivateKeyText,
      hodlOnlineLockIsMainnetKeyBytes: isMainnetPrivateKeyBytes,
      hodlOnlineLockDecision: lockDecision,
      hodlOnlineLockCreateModal: noop,
      hodlNetworkChoice: "mainnet",
      hodlSelectedKeyNetwork: () => "mainnet",
      hodlWalletResult: null,
      hodlKeys: [],
      hodlKeyManagerPending: [],
      hodlKeyManagerIgnored: [],
      hodlCommittedResults: new Set(),
      hodlSecureKeyEntry: (create) => {
        assert.equal(create, false, "the lock must not create a vault while reading it");
        return entry;
      },
      hodlSetMode: (mode) => { redraws.push(mode); },
      hodlKeyMode: "key",
      setTimeout: noop,
      hodlTText: (text) => text,
    });
    init();
    assert.equal(clears, 0, "an empty boot must not clear the vault");

    realVault.setText(wif);
    field.value = "\u2022".repeat(wif.length);
    documentListeners.input({ target: field, stopImmediatePropagation: noop });

    assert.equal(field.value, "", "the lock path did not clear the mask");
    assert.equal(clears, 1, "the lock path emptied the mask but kept the vault");
    assert.equal(realVault.length, 0, "the private key remains in the Secure Entry vault");
    assert.deepEqual(redraws, ["key"], "the key form was not redrawn after the lock-path vault clear");
    assert.ok(copies.length > 0, "the fixture did not exercise the vault byte reads");
    for (const copy of copies) assert.ok(copy.every((byte) => byte === 0), "a vault bytes copy was not zeroed");
  } finally {
    if (previousNavigator) Object.defineProperty(globalThis, "navigator", previousNavigator);
    else delete globalThis.navigator;
  }
});

const bootOnlinePassphraseVault = (id, text) => {
  const vault = new PassphraseVault();
  vault.setText(text);
  const copies = [];
  let clears = 0;
  const readBytes = () => {
    const copy = vault.bytes();
    copies.push(copy);
    return copy;
  };
  const fakeElement = () => ({
    dataset: {},
    isConnected: true,
    setAttribute: noop,
    append: noop,
    after: noop,
    replaceChildren: noop,
    querySelector: () => null,
  });
  const mask = "\u2022".repeat(vault.length);
  const field = Object.assign(fakeElement(), {
    id,
    tagName: "INPUT",
    type: "password",
    value: mask,
    readOnly: false,
    getAttribute: () => null,
    dispatchEvent: noop,
  });
  const api = {
    clear: () => {
      clears += 1;
      vault.clear();
      field.value = "";
    },
  };
  const picker = { id: "sp-network", value: "testnet" };
  const document = {
    body: fakeElement(),
    getElementById: (elementId) => elementId === "sp-network" ? picker : null,
    querySelectorAll: () => [field],
    createElement: fakeElement,
    addEventListener: noop,
  };
  const window = { addEventListener: noop };
  const previousNavigator = Object.getOwnPropertyDescriptor(globalThis, "navigator");
  Object.defineProperty(globalThis, "navigator", { configurable: true, value: { onLine: true } });
  try {
    const init = loadOnlineLockInit({
      __ENTROPYLAB_PREVIEW__: true,
      document,
      window,
      MutationObserver: undefined,
      hodlOnlineLockCreateState: createOnlineLockState,
      hodlOnlineLockIsOnline: isOnline,
      hodlOnlineLockIsMainnetKey: isMainnetPrivateKeyText,
      hodlOnlineLockDecision: lockDecision,
      hodlOnlineLockCreateModal: noop,
      hodlNetworkChoice: "testnet",
      hodlSelectedKeyNetwork: () => "testnet",
      hodlNetworkFamily: (network) => ["testnet", "signet", "regtest"].includes(network) ? "testnet" : "mainnet",
      hodlWalletResult: null,
      hodlKeys: [],
      hodlKeyManagerPending: [],
      hodlKeyManagerIgnored: [],
      hodlCommittedResults: new Set(),
      hodlSpAddresses: [],
      hodlBip47Addresses: [],
      hodlBip85Children: [],
      hodlOnlineLockIsMainnetKeyBytes: isMainnetPrivateKeyBytes,
      // The byte classifier offers compact ASCII only. Keep this harness's
      // checksum adapter out of the TextDecoder spy's measurements.
      base58checkDecodeBytes: (bytes) => onlineLockDecode(String.fromCharCode(...bytes)),
      hodlPassphraseVault: vault,
      hodlPassphraseVaultField: { clear: api.clear },
      hodlPassphraseVaultActive: () => true,
      hodlPassphraseFieldBytes: readBytes,
      hodlStationPassphraseFields: { [id]: { vault, api } },
      hodlStationPassphraseBytes: (requestedId) => {
        assert.equal(requestedId, id);
        return readBytes();
      },
      hodlConcealPrivateValues: noop,
      hodlBindRecoveryEq: noop,
      hodlSyncKeyResultView: noop,
      setTimeout: noop,
      hodlTText: (text) => text,
    });
    assert.equal(vault.text(), text, "the fixture starts in the vault");
    const decode = TextDecoder.prototype.decode;
    let decodeCalls = 0;
    TextDecoder.prototype.decode = function (...args) {
      decodeCalls += 1;
      return decode.apply(this, args);
    };
    try {
      init();
    } finally {
      TextDecoder.prototype.decode = decode;
    }
    assert.equal(decodeCalls, 0, "the passphrase vault was decoded into a string");
  } finally {
    if (previousNavigator) Object.defineProperty(globalThis, "navigator", previousNavigator);
    else delete globalThis.navigator;
  }
  return { field, vault, copies, mask, clears };
};

test("a mainnet WIF in #sp-pass's vault is cleared online on a test network", () => {
  // Public compressed mainnet WIF fixture, also pinned in network-check.test.mjs.
  const wif = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn";
  const { field, vault, copies, clears } = bootOnlinePassphraseVault("sp-pass", wif);

  assert.equal(field.value, "", "the masked DOM value was not cleared");
  assert.equal(vault.length, 0, "the mainnet WIF remains in the station passphrase vault");
  assert.equal(clears, 1, "the bound field API did not clear the vault");
  assert.ok(copies.length > 0, "the mainnet-key check did not read the vault's bytes");
  for (const copy of copies) assert.ok(copy.every((byte) => byte === 0), "a vault bytes copy was not zeroed");
});

test("a non-key seed passphrase in #pass's vault is kept on a test network", () => {
  // TREZOR is the published BIP-39 test-vector passphrase, not a private key.
  const passphrase = "TREZOR";
  assert.equal(isMainnetPrivateKeyText(passphrase), false, "the passphrase fixture must not be key-shaped");
  const { field, vault, copies, mask, clears } = bootOnlinePassphraseVault("pass", passphrase);

  assert.equal(vault.text(), passphrase, "the seed passphrase was cleared from #pass's vault");
  assert.equal(field.value, mask, "the non-key passphrase's mask was cleared");
  assert.equal(clears, 0, "the non-key passphrase invoked the vault clear");
  assert.ok(copies.length > 0, "#pass was not classified from its vault bytes");
  for (const copy of copies) assert.ok(copy.every((byte) => byte === 0), "a #pass bytes copy was not zeroed");
});

test("the online opt-in requires Allow and wipes when it is switched off", () => {
  const listeners = {};
  const documentListeners = {};
  const optInEvents = [];
  let note = null;
  let latestCheckbox = null;
  let lockState = null;
  let wipes = 0;
  const fakeElement = () => ({
    dataset: {},
    isConnected: true,
    setAttribute: noop,
    append: noop,
    after: noop,
    replaceChildren: noop,
    querySelector: (selector) => selector === "#online-lock-opt-in" ? latestCheckbox : null,
  });
  const body = fakeElement();
  body.append = (element) => {
    if (element.id === "online-lock-note") note = element;
  };
  const document = {
    body,
    getElementById: (id) => id === "online-lock-note" ? note : null,
    querySelectorAll: () => [],
    createElement: (tag) => {
      const element = fakeElement();
      if (tag === "input") latestCheckbox = element;
      return element;
    },
    addEventListener: (type, handler) => { documentListeners[type] = handler; },
  };
  const window = { addEventListener: (type, handler) => { listeners[type] = handler; } };
  const dialogParts = new Map();
  for (const id of ["online-lock-allow", "online-lock-cancel", "online-lock-title", "online-lock-message"]) {
    dialogParts.set(id, {
      textContent: "",
      listeners: {},
      addEventListener(type, handler) { this.listeners[type] = handler; },
    });
  }
  const allow = dialogParts.get("online-lock-allow");
  const cancel = dialogParts.get("online-lock-cancel");
  const modal = {
    overlay: { querySelector: (selector) => dialogParts.get(selector.slice(1)) ?? null },
    shows: [],
    hides: 0,
    show(focus, opener) { this.shows.push({ focus, opener }); },
    hide() { this.hides += 1; optInEvents.push("hide"); },
  };
  let modalCreations = 0;
  const previousNavigator = Object.getOwnPropertyDescriptor(globalThis, "navigator");
  Object.defineProperty(globalThis, "navigator", { configurable: true, value: { onLine: true } });
  try {
    const init = loadOnlineLockInit({
      __ENTROPYLAB_PREVIEW__: true,
      document,
      window,
      MutationObserver: undefined,
      hodlOnlineLockCreateState: () => {
        lockState = createOnlineLockState();
        const setOptIn = lockState.setOptIn;
        lockState.setOptIn = (value) => {
          optInEvents.push(value ? "opt-in" : "opt-out");
          setOptIn(value);
        };
        return lockState;
      },
      hodlOnlineLockIsOnline: isOnline,
      hodlOnlineLockIsMainnetKey: isMainnetPrivateKeyText,
      hodlOnlineLockDecision: lockDecision,
      hodlOnlineLockCreateModal: () => {
        modalCreations += 1;
        return modal;
      },
      hodlNetworkChoice: "mainnet",
      hodlSelectedKeyNetwork: () => "mainnet",
      hodlWalletResult: null,
      hodlKeys: [],
      hodlKeyManagerPending: [],
      hodlKeyManagerIgnored: [],
      hodlCommittedResults: new Set(),
      hodlConcealPrivateValues: noop,
      hodlClearSecretFields: () => { wipes += 1; },
      hodlBindRecoveryEq: noop,
      hodlSyncKeyResultView: noop,
      setTimeout: noop,
      hodlTText: (text) => text,
    });
    init();
    assert.ok(note, "the lock did not render its note");
    let checkbox = latestCheckbox;
    assert.ok(checkbox, "the lock did not render #online-lock-opt-in");
    assert.equal(checkbox.id, "online-lock-opt-in");
    assert.equal(lockState.getOptIn(), false);
    assert.equal(checkbox.checked, false);
    assert.equal(wipes, 0, "an empty boot must not wipe");

    // Round 1 rule 3: a bare check only opens the dialog. Cancel is safe;
    // only Allow opts in. Leaving the opt-in is a later entry into the lock,
    // so the entering-lock wipe runs once even on this empty page.
    checkbox.checked = true;
    documentListeners.change({ target: checkbox });
    assert.equal(modalCreations, 1);
    assert.equal(modal.shows.length, 1);
    assert.equal(lockState.getOptIn(), false, "checking the box opted in before the dialog");
    assert.equal(checkbox.checked, false, "the box stayed checked before a dialog choice");

    cancel.listeners.click();
    assert.equal(modal.hides, 1, "Cancel did not dismiss the dialog");
    assert.equal(lockState.getOptIn(), false, "Cancel opted in");
    assert.equal(checkbox.checked, false, "Cancel left the box checked");
    assert.equal(wipes, 0);

    checkbox.checked = true;
    documentListeners.change({ target: checkbox });
    assert.equal(modal.shows.length, 2);
    allow.listeners.click();
    assert.equal(modal.hides, 2, "Allow did not dismiss the dialog");
    assert.equal(lockState.getOptIn(), true, "Allow did not opt in");
    assert.equal(wipes, 0, "opting in ran the entering-lock wipe");
    checkbox = latestCheckbox;
    assert.equal(checkbox.checked, true);

    checkbox.checked = false;
    documentListeners.change({ target: checkbox });
    assert.equal(lockState.getOptIn(), false, "unchecking did not end the opt-in");
    assert.equal(wipes, 1, "leaving the opt-in online on mainnet did not run the entering-lock wipe exactly once");
    assert.equal(latestCheckbox.checked, false, "the re-rendered box stayed checked after opting out");

    checkbox = latestCheckbox;
    checkbox.checked = true;
    documentListeners.change({ target: checkbox });
    assert.equal(modal.shows.length, 3, "the fixture did not reopen the opt-in dialog");
    listeners.pagehide({});
    assert.equal(modal.hides, 3, "pagehide left the opt-in dialog open");
    assert.equal(lockState.getOptIn(), false, "pagehide retained the opt-in");
    assert.deepEqual(optInEvents.slice(-2), ["hide", "opt-out"], "pagehide must cancel the dialog before ending the opt-in");
    listeners.pageshow({ persisted: true });
    assert.equal(modal.shows.length, 3, "the restored page reopened the old dialog");
    assert.equal(modal.hides, 3, "the restored page did not keep the dialog dismissed");
    assert.equal(lockState.getOptIn(), false, "the restored page revived the old opt-in");
  } finally {
    if (previousNavigator) Object.defineProperty(globalThis, "navigator", previousNavigator);
    else delete globalThis.navigator;
  }
});

test("unseparated dice rolls do not trigger the online wipe on a test network", () => {
  const listeners = {};
  const fakeElement = () => ({
    dataset: {},
    isConnected: true,
    setAttribute: noop,
    append: noop,
    after: noop,
    replaceChildren: noop,
    querySelector: () => null,
  });
  const diceRolls = ["5", ...Array(50).fill("3")].join("");
  assert.equal(diceRolls.length, 51);
  assert.equal(isMainnetPrivateKeyText(diceRolls), true, "the fixture has the uncompressed-WIF shape");
  const field = Object.assign(fakeElement(), {
    id: "dice",
    tagName: "TEXTAREA",
    value: diceRolls,
    readOnly: false,
    getAttribute: () => null,
  });
  const document = {
    body: fakeElement(),
    getElementById: () => null,
    querySelectorAll: () => [field],
    createElement: fakeElement,
    addEventListener: noop,
  };
  const window = {
    addEventListener: (type, handler) => { listeners[type] = handler; },
  };
  const nav = { onLine: false };
  let wipes = 0;
  const previousNavigator = Object.getOwnPropertyDescriptor(globalThis, "navigator");
  Object.defineProperty(globalThis, "navigator", { configurable: true, value: nav });
  try {
    const init = loadOnlineLockInit({
      __ENTROPYLAB_PREVIEW__: true,
      document,
      window,
      MutationObserver: undefined,
      hodlOnlineLockCreateState: createOnlineLockState,
      hodlOnlineLockIsOnline: isOnline,
      hodlOnlineLockIsMainnetKey: isMainnetPrivateKeyText,
      hodlOnlineLockDecision: lockDecision,
      hodlOnlineLockCreateModal: noop,
      hodlNetworkChoice: "testnet",
      hodlSelectedKeyNetwork: () => "testnet",
      hodlWalletResult: null,
      hodlKeys: [],
      hodlKeyManagerPending: [],
      setTimeout: noop,
      hodlTText: (text) => text,
      hodlClearSecretFields: () => { wipes += 1; field.value = ""; },
    });
    init();
    assert.equal(wipes, 0, "an offline boot must not wipe");
    nav.onLine = true;
    listeners.online();
    // Every registered field is screened for a complete mainnet key. These
    // rolls are only WIF-shaped; the other rules see testnet dice text.
    assert.equal(wipes, 0, "WIF-shaped dice rolls must not wipe a testnet page on reconnect");
    assert.equal(field.value, diceRolls, "the dice rolls survive reconnecting");
  } finally {
    if (previousNavigator) Object.defineProperty(globalThis, "navigator", previousNavigator);
    else delete globalThis.navigator;
  }
});

test("pending and committed Key Manager results use the derived-result network rule", () => {
  const boot = (network, committed = false) => {
    const listeners = {};
    const fakeElement = () => ({
      dataset: {},
      isConnected: true,
      setAttribute: noop,
      append: noop,
      after: noop,
      replaceChildren: noop,
      querySelector: () => null,
    });
    const document = {
      body: fakeElement(),
      getElementById: () => null,
      querySelectorAll: () => [],
      createElement: fakeElement,
      addEventListener: noop,
    };
    const window = {
      addEventListener: (type, handler) => { listeners[type] = handler; },
    };
    const nav = { onLine: true };
    let wipes = 0;
    const previousNavigator = Object.getOwnPropertyDescriptor(globalThis, "navigator");
    Object.defineProperty(globalThis, "navigator", { configurable: true, value: nav });
    try {
      const init = loadOnlineLockInit({
        __ENTROPYLAB_PREVIEW__: true,
        document,
        window,
        MutationObserver: undefined,
        hodlOnlineLockCreateState: createOnlineLockState,
        hodlOnlineLockIsOnline: isOnline,
        hodlOnlineLockIsMainnetKey: isMainnetPrivateKeyText,
        hodlOnlineLockDecision: lockDecision,
        hodlOnlineLockCreateModal: noop,
        hodlNetworkChoice: "testnet",
        hodlSelectedKeyNetwork: () => "testnet",
        hodlNetworkFamily: (value) => ["testnet", "signet", "regtest"].includes(value) ? "testnet" : "mainnet",
        hodlWalletResult: null,
        hodlKeys: [],
        hodlKeyManagerPending: committed ? [] : [{ result: { network } }],
        hodlCommittedResults: committed ? new Set([{ network }]) : new Set(),
        setTimeout: noop,
        hodlTText: (text) => text,
        hodlClearSecretFields: () => { wipes += 1; },
      });
      init();
      assert.equal(wipes, 0, "an empty boot must not wipe");
      nav.onLine = false;
      listeners.offline();
      nav.onLine = true;
      listeners.online();
    } finally {
      if (previousNavigator) Object.defineProperty(globalThis, "navigator", previousNavigator);
      else delete globalThis.navigator;
    }
    return wipes;
  };
  for (const network of ["mainnet", undefined, "unknown"]) {
    assert.equal(boot(network), 1, `${String(network)} must count as mainnet`);
  }
  assert.equal(boot("testnet"), 0, "a testnet-only pending result is not mainnet-relevant");
  for (const network of ["mainnet", undefined, "unknown"]) {
    assert.equal(boot(network, true), 1, `committed ${String(network)} must count as mainnet`);
  }
  assert.equal(boot("testnet", true), 0, "a testnet-only committed result is not mainnet-relevant");
});

test("a Secure Entry vault read error fails closed, but a missing vault stays empty", () => {
  const boot = (network, missing = false) => {
    const fakeElement = () => ({
      dataset: {},
      isConnected: true,
      setAttribute: noop,
      append: noop,
      after: noop,
      replaceChildren: noop,
      querySelector: () => null,
    });
    const field = Object.assign(fakeElement(), {
      id: "secure-key",
      tagName: "INPUT",
      type: "text",
      value: "\u2022\u2022\u2022",
      readOnly: false,
      getAttribute: () => null,
    });
    const document = {
      body: fakeElement(),
      getElementById: () => null,
      querySelectorAll: () => [field],
      createElement: fakeElement,
      addEventListener: noop,
    };
    const window = { addEventListener: noop };
    let empty = missing;
    let byteReads = 0;
    let clears = 0;
    let wipes = 0;
    const redraws = [];
    const vault = {
      bytes: () => {
        byteReads += 1;
        if (!empty) throw new Error("vault read failed");
        return new Uint8Array(0);
      },
      clear: () => {
        clears += 1;
        empty = true;
      },
    };
    const entry = missing ? null : { vault };
    const previousNavigator = Object.getOwnPropertyDescriptor(globalThis, "navigator");
    Object.defineProperty(globalThis, "navigator", { configurable: true, value: { onLine: true } });
    try {
      const init = loadOnlineLockInit({
        __ENTROPYLAB_PREVIEW__: true,
        document,
        window,
        MutationObserver: undefined,
        hodlOnlineLockCreateState: createOnlineLockState,
        hodlOnlineLockIsOnline: isOnline,
        hodlOnlineLockIsMainnetKey: isMainnetPrivateKeyText,
        hodlOnlineLockIsMainnetKeyBytes: isMainnetPrivateKeyBytes,
        hodlOnlineLockDecision: lockDecision,
        hodlOnlineLockCreateModal: noop,
        hodlNetworkChoice: network,
        hodlSelectedKeyNetwork: () => network,
        hodlNetworkFamily: (value) => ["testnet", "signet", "regtest"].includes(value) ? "testnet" : "mainnet",
        hodlWalletResult: null,
        hodlKeys: [],
        hodlKeyManagerPending: [],
        hodlCommittedResults: new Set(),
        hodlSecureKeyEntry: (create) => {
          assert.equal(create, false, "the lock must not create a vault while reading it");
          return entry;
        },
        hodlSetMode: (mode) => { redraws.push(mode); },
        hodlKeyMode: "key",
        hodlConcealPrivateValues: noop,
        hodlClearSecretFields: () => {
          wipes += 1;
          empty = true;
          field.value = "";
        },
        hodlSyncKeyResultView: noop,
        setTimeout: noop,
        hodlTText: (text) => text,
      });
      init();
    } finally {
      if (previousNavigator) Object.defineProperty(globalThis, "navigator", previousNavigator);
      else delete globalThis.navigator;
    }
    return { field, byteReads, clears, wipes, redraws };
  };

  const testnet = boot("testnet");
  assert.equal(testnet.field.value, "", "a vault read error must take the clear-key decision on a test network");
  assert.equal(testnet.clears, 1, "clear-key did not clear the unreadable vault");
  assert.deepEqual(testnet.redraws, ["key"]);
  assert.equal(testnet.wipes, 0, "clear-key is not the mainnet boot wipe");
  assert.ok(testnet.byteReads > 0, "the fixture did not exercise the vault read");

  const mainnet = boot("mainnet");
  assert.equal(mainnet.wipes, 1, "the boot presence check must count a vault read error as a value");
  assert.equal(mainnet.field.value, "");

  const missing = boot("mainnet", true);
  assert.equal(missing.wipes, 0, "a missing vault is the normal empty case, not a read error");
  assert.equal(missing.clears, 0);
  assert.equal(missing.byteReads, 0);
});

test("the online wipe notice survives reevaluation and mutations until an allowed input", async () => {
  const listeners = {};
  const documentListeners = {};
  let mutationCallback = null;
  let note = null;
  const fakeElement = () => ({
    dataset: {},
    children: [],
    isConnected: true,
    setAttribute: noop,
    append(...nodes) { this.children.push(...nodes); },
    after: noop,
    replaceChildren(...nodes) { this.children = [...nodes]; },
    querySelector: () => null,
  });
  const field = Object.assign(fakeElement(), {
    id: "seed",
    tagName: "TEXTAREA",
    value: "testnet-only text",
    readOnly: false,
    getAttribute: () => null,
  });
  const document = {
    body: fakeElement(),
    getElementById: (id) => id === "online-lock-note" ? note : null,
    querySelectorAll: () => [field],
    createElement: fakeElement,
    addEventListener: (type, handler) => { documentListeners[type] = handler; },
  };
  document.body.append = (element) => {
    if (element.id === "online-lock-note") note = element;
  };
  const window = {
    addEventListener: (type, handler) => { listeners[type] = handler; },
  };
  const nav = { onLine: true };
  const derivedKeys = [{ result: { network: "mainnet" } }];
  let wipes = 0;
  const previousNavigator = Object.getOwnPropertyDescriptor(globalThis, "navigator");
  Object.defineProperty(globalThis, "navigator", { configurable: true, value: nav });
  try {
    const init = loadOnlineLockInit({
      __ENTROPYLAB_PREVIEW__: true,
      document,
      window,
      MutationObserver: class {
        constructor(callback) { mutationCallback = callback; }
        observe() {}
      },
      hodlOnlineLockCreateState: createOnlineLockState,
      hodlOnlineLockIsOnline: isOnline,
      hodlOnlineLockIsMainnetKey: isMainnetPrivateKeyText,
      hodlOnlineLockDecision: lockDecision,
      hodlOnlineLockCreateModal: noop,
      hodlNetworkChoice: "testnet",
      hodlSelectedKeyNetwork: () => "testnet",
      hodlNetworkFamily: (value) => ["testnet", "signet", "regtest"].includes(value) ? "testnet" : "mainnet",
      hodlWalletResult: null,
      hodlKeys: derivedKeys,
      hodlKeyManagerPending: [],
      hodlCommittedResults: new Set(),
      hodlConcealPrivateValues: noop,
      hodlClearSecretFields: () => {
        wipes += 1;
        field.value = "";
        derivedKeys.length = 0;
      },
      hodlSyncKeyResultView: noop,
      setTimeout: noop,
      hodlTText: (text) => text,
    });
    init();
    assert.equal(wipes, 0, "the test-network boot must not wipe");

    nav.onLine = false;
    listeners.offline();
    nav.onLine = true;
    listeners.online();
    assert.equal(wipes, 1, "entering the mainnet-relevant online state must wipe once");
    assert.ok(note, "the lock rendered its note");
    const hasWipeNotice = () => note.children.some((child) => child.dataset.onlineLock === "cleared");
    assert.equal(hasWipeNotice(), true, "the online wipe did not render its notice");

    listeners.load();
    assert.equal(hasWipeNotice(), true, "reevaluate() alone cleared the wipe notice");

    assert.equal(typeof mutationCallback, "function");
    mutationCallback();
    await Promise.resolve();
    assert.equal(hasWipeNotice(), true, "a DOM mutation alone cleared the wipe notice");

    field.value = "fresh testnet text";
    documentListeners.input({ target: field });
    assert.equal(hasWipeNotice(), false, "an allowed input event did not clear the wipe notice");
    assert.equal(field.value, "fresh testnet text", "the allowed testnet input was cleared");
    assert.equal(wipes, 1, "reevaluation and the allowed input caused another wipe");
  } finally {
    if (previousNavigator) Object.defineProperty(globalThis, "navigator", previousNavigator);
    else delete globalThis.navigator;
  }
});

test("pending and ignored Key Manager drafts trigger the online wipe and its cleared notice", () => {
  // BIP-39's published 128-bit zero-entropy vector is public test data.
  const phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
  for (const bucket of ["hodlKeyManagerPending", "hodlKeyManagerIgnored"]) {
    const listeners = {};
    let note = null;
    const fakeElement = () => ({
      dataset: {},
      children: [],
      isConnected: true,
      setAttribute: noop,
      append(...nodes) { this.children.push(...nodes); },
      after: noop,
      replaceChildren(...nodes) { this.children = [...nodes]; },
      querySelector: () => null,
    });
    const draft = { fields: { seed: phrase, network: "mainnet" }, result: null };
    const document = {
      body: fakeElement(),
      getElementById: (id) => id === "online-lock-note" ? note : null,
      querySelectorAll: () => [],
      createElement: fakeElement,
      addEventListener: noop,
    };
    document.body.append = (element) => {
      if (element.id === "online-lock-note") note = element;
    };
    const window = {
      addEventListener: (type, handler) => { listeners[type] = handler; },
    };
    const nav = { onLine: false };
    let wipes = 0;
    const previousNavigator = Object.getOwnPropertyDescriptor(globalThis, "navigator");
    Object.defineProperty(globalThis, "navigator", { configurable: true, value: nav });
    try {
      const init = loadOnlineLockInit({
        __ENTROPYLAB_PREVIEW__: true,
        document,
        window,
        MutationObserver: undefined,
        hodlOnlineLockCreateState: createOnlineLockState,
        hodlOnlineLockIsOnline: isOnline,
        hodlOnlineLockIsMainnetKey: isMainnetPrivateKeyText,
        hodlOnlineLockDecision: lockDecision,
        hodlOnlineLockCreateModal: noop,
        hodlNetworkChoice: "testnet",
        hodlSelectedKeyNetwork: () => "testnet",
        hodlNetworkFamily: (network) => ["testnet", "signet", "regtest"].includes(network) ? "testnet" : "mainnet",
        hodlWalletResult: null,
        hodlKeys: [],
        hodlKeyManagerPending: bucket === "hodlKeyManagerPending" ? [draft] : [],
        hodlKeyManagerIgnored: bucket === "hodlKeyManagerIgnored" ? [draft] : [],
        hodlCommittedResults: new Set(),
        hodlConcealPrivateValues: noop,
        hodlClearSecretFields: () => {
          wipes += 1;
          draft.fields.seed = "";
        },
        hodlSyncKeyResultView: noop,
        setTimeout: noop,
        hodlTText: (text) => text,
      });
      init();
      assert.equal(wipes, 0, `${bucket}: an offline boot must not wipe`);
      nav.onLine = true;
      listeners.online();
      assert.equal(wipes, 1, `${bucket}: the mainnet draft did not trigger the online wipe`);
      assert.ok(note, `${bucket}: the lock did not render its note`);
      assert.ok(
        note.children.some((child) => child.dataset.onlineLock === "cleared"),
        `${bucket}: the draft-only wipe hid the cleared notice`,
      );
    } finally {
      if (previousNavigator) Object.defineProperty(globalThis, "navigator", previousNavigator);
      else delete globalThis.navigator;
    }
  }
});

test("a draft-only online wipe still shows the cleared notice", () => {
  const listeners = {};
  let note = null;
  const fakeElement = () => ({
    dataset: {},
    children: [],
    isConnected: true,
    setAttribute: noop,
    append(...nodes) { this.children.push(...nodes); },
    after: noop,
    replaceChildren(...nodes) { this.children = [...nodes]; },
    querySelector: () => null,
  });
  const draft = { isLab: true, fields: { seed: "draft-only secret", network: "mainnet" }, result: null };
  const document = {
    body: fakeElement(),
    getElementById: (id) => id === "online-lock-note" ? note : null,
    querySelectorAll: () => [],
    createElement: fakeElement,
    addEventListener: noop,
  };
  document.body.append = (element) => {
    if (element.id === "online-lock-note") note = element;
  };
  const window = {
    addEventListener: (type, handler) => { listeners[type] = handler; },
  };
  const nav = { onLine: false };
  let wipes = 0;
  const previousNavigator = Object.getOwnPropertyDescriptor(globalThis, "navigator");
  Object.defineProperty(globalThis, "navigator", { configurable: true, value: nav });
  try {
    const init = loadOnlineLockInit({
      __ENTROPYLAB_PREVIEW__: true,
      document,
      window,
      MutationObserver: undefined,
      hodlOnlineLockCreateState: createOnlineLockState,
      hodlOnlineLockIsOnline: isOnline,
      hodlOnlineLockIsMainnetKey: isMainnetPrivateKeyText,
      hodlOnlineLockDecision: lockDecision,
      hodlOnlineLockCreateModal: noop,
      hodlNetworkChoice: "testnet",
      hodlSelectedKeyNetwork: () => "testnet",
      hodlNetworkFamily: (network) => ["testnet", "signet", "regtest"].includes(network) ? "testnet" : "mainnet",
      hodlWalletResult: null,
      hodlKeys: [{ fields: { network: "testnet" }, result: null }, draft],
      hodlActiveKey: 0,
      hodlKeyManagerPending: [],
      hodlCommittedResults: new Set(),
      hodlConcealPrivateValues: noop,
      hodlClearSecretFields: () => {
        wipes += 1;
        draft.fields.seed = "";
      },
      hodlSyncKeyResultView: noop,
      setTimeout: noop,
      hodlTText: (text) => text,
    });
    init();
    assert.equal(wipes, 0, "an offline boot must not wipe");
    nav.onLine = true;
    listeners.online();
    assert.equal(wipes, 1, "the inactive mainnet draft did not trigger the online wipe");
    assert.ok(note, "the lock rendered its note");
    assert.ok(
      note.children.some((child) => child.dataset.onlineLock === "cleared"),
      "a wipe with no rendered field or derived result hid the cleared notice",
    );
  } finally {
    if (previousNavigator) Object.defineProperty(globalThis, "navigator", previousNavigator);
    else delete globalThis.navigator;
  }
});

test("active and inactive key drafts use saved networks, coin types and input-id secret field names", () => {
  // BIP-39's published 128-bit zero-entropy vector is public test data.
  const phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
  assert.equal(phrase.split(" ").length, 12);
  // Public compressed mainnet WIF fixture, also pinned in network-check.test.mjs.
  const wif = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn";
  const testnetWif = "cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87JcbXMTcA";
  const reconnect = (draftFields, globalNetwork = "testnet", vault = null, activeIndex = 0) => {
    const listeners = {};
    const fakeElement = () => ({
      dataset: {},
      isConnected: true,
      setAttribute: noop,
      append: noop,
      after: noop,
      replaceChildren: noop,
      querySelector: () => null,
    });
    const document = {
      body: fakeElement(),
      getElementById: () => null,
      querySelectorAll: () => [],
      createElement: fakeElement,
      addEventListener: noop,
    };
    const window = {
      addEventListener: (type, handler) => { listeners[type] = handler; },
    };
    const nav = { onLine: false };
    const lab = { isLab: true, fields: draftFields, result: null };
    let wipes = 0;
    const previousNavigator = Object.getOwnPropertyDescriptor(globalThis, "navigator");
    Object.defineProperty(globalThis, "navigator", { configurable: true, value: nav });
    try {
      const init = loadOnlineLockInit({
        __ENTROPYLAB_PREVIEW__: true,
        document,
        window,
        MutationObserver: undefined,
        hodlOnlineLockCreateState: createOnlineLockState,
        hodlOnlineLockIsOnline: isOnline,
        hodlOnlineLockIsMainnetKey: isMainnetPrivateKeyText,
        hodlOnlineLockDecision: lockDecision,
        hodlOnlineLockCreateModal: noop,
        hodlNetworkChoice: globalNetwork,
        hodlSelectedKeyNetwork: () => "testnet",
        hodlNetworkFamily: (network) => ["testnet", "signet", "regtest"].includes(network) ? "testnet" : "mainnet",
        hodlParseDerivationIndexText: (text) => {
          const match = /^([01])'$/.exec(text);
          assert.ok(match, `unexpected derivation coin type ${text}`);
          return { value: Number(match[1]) };
        },
        hodlNetworkFromCoinType: (coinType) => {
          assert.ok(coinType === 0 || coinType === 1, `unexpected coin type ${coinType}`);
          return coinType === 0 ? "mainnet" : "testnet";
        },
        hodlWalletResult: null,
        hodlKeys: [
          { fields: { network: "testnet" }, result: { network: "testnet" } },
          lab,
        ],
        hodlActiveKey: activeIndex,
        hodlKeyManagerPending: [],
        hodlCommittedResults: new Set(),
        // The vault belongs to the lab and uses the same lookup as
        // hodlSecureKeyEntry: sessionGet(session, keyId, "key").
        ...(vault ? {
          hodlSecureKeyHasData: () => vault.length > 0,
          hodlSecureEntryHasData: () => vault.length > 0,
          hodlSecureKeyOf: (state) => state === lab ? "lab-secure-key" : null,
          hodlSecureSession: "secure session",
          sessionGet: (session, keyId, method) => {
            assert.equal(session, "secure session");
            assert.equal(keyId, "lab-secure-key");
            assert.equal(method, "key");
            return { vault };
          },
          hodlOnlineLockIsMainnetKeyBytes: isMainnetPrivateKeyBytes,
        } : {}),
        setTimeout: noop,
        hodlTText: (text) => text,
        hodlClearSecretFields: () => { wipes += 1; },
      });
      init();
      assert.equal(wipes, 0, "an offline boot must not wipe");
      nav.onLine = true;
      listeners.online();
    } finally {
      if (previousNavigator) Object.defineProperty(globalThis, "navigator", previousNavigator);
      else delete globalThis.navigator;
    }
    return wipes;
  };
  // The transition rule supplies these expectations: the mainnet draft enters
  // the active online state once; the recognised testnet draft never does.
  assert.equal(reconnect({ seed: phrase, network: "mainnet" }), 1, "the inactive mainnet seed was not wiped on reconnect");
  assert.equal(reconnect({ seed: phrase, network: "testnet" }), 0, "an inactive testnet-only draft must not cause a wipe");
  // The draft's own key version wins over its saved test network.
  assert.equal(reconnect({ key: wif, network: "testnet" }), 1, "an inactive testnet draft holding a mainnet WIF was not wiped on reconnect");
  assert.equal(reconnect({ key: testnetWif, network: "testnet" }), 0, "an inactive testnet draft holding a testnet WIF must not cause a wipe");
  // BIP-44 assigns coin type 0 to Bitcoin and coin type 1 to test networks.
  assert.equal(reconnect({ seed: phrase, coinType: "0'" }), 1, "a missing network did not use mainnet coin type 0");
  assert.equal(reconnect({ seed: phrase, coinType: "1'" }), 0, "a missing network did not use testnet coin type 1");
  // With neither saved network nor coin type, the global choice supplies it.
  assert.equal(reconnect({ seed: phrase }), 0, "a draft without network metadata must inherit the testnet global choice");
  assert.equal(reconnect({ seed: phrase }, "mainnet"), 1, "a draft without network metadata must inherit the mainnet global choice");
  assert.equal(reconnect({ privateKeys: { wif }, network: "mainnet" }), 1, "a draft holding only privateKeys.wif was not treated as a secret");
  // Some save paths use the input ids; either spelling must expose the secret.
  assert.equal(reconnect({ seedNumbers: "", "seed-numbers": "1 1 1 1 1 1 1 1 1 1 1 2", network: "mainnet" }), 1, "a mainnet draft secret stored as seed-numbers was not wiped");
  assert.equal(reconnect({ directCards: "", "direct-cards": "AS KH QD JC", network: "mainnet" }), 1, "a mainnet draft secret stored as direct-cards was not wiped");
  // hodlCaptureKey stores each dice method's transcript under its own name.
  for (const name of ["colemanDice", "bitboxDice", "dplusDice"]) {
    assert.equal(reconnect({ [name]: "1 2 3 4 5 6", network: "mainnet" }), 1, `a mainnet draft holding only ${name} was not wiped`);
  }

  const secureReconnect = (text, throwBytes = false, activeIndex = 0) => {
    const realVault = new PassphraseVault();
    realVault.setText(text);
    const copies = [];
    let byteReads = 0, textCalls = 0;
    const vault = {
      get length() { return realVault.length; },
      bytes: () => {
        byteReads += 1;
        if (throwBytes) throw new Error("vault read failed");
        const copy = realVault.bytes();
        copies.push(copy);
        return copy;
      },
      clear: () => realVault.clear(),
      text: () => {
        textCalls += 1;
        throw new Error("the online lock called vault.text()");
      },
    };
    const wipes = reconnect({ network: "testnet" }, "testnet", vault, activeIndex);
    return { wipes, copies, byteReads, textCalls };
  };
  // The WIF fixtures and the offline-to-online transition rule supply these
  // expectations independently of the relevance loop under test.
  const secureMainnet = secureReconnect(wif);
  assert.equal(secureMainnet.wipes, 1, "an inactive testnet draft whose vault holds a mainnet WIF was not wiped on reconnect");
  // Making the lab active leaves its vault with no rendered #secure-key input,
  // as after a key-to-seed mode switch. The active state must still be checked.
  const activeMainnet = secureReconnect(wif, false, 1);
  assert.equal(activeMainnet.wipes, 1, "the active key's unrendered mainnet vault was not wiped on reconnect");
  const secureFailure = secureReconnect(wif, true);
  assert.equal(secureFailure.wipes, 1, "an inactive draft's unreadable vault must count as mainnet");
  assert.ok(secureFailure.byteReads > 0, "the unreadable draft vault was not read");
  const secureTestnet = secureReconnect(testnetWif);
  assert.equal(secureTestnet.wipes, 0, "an inactive testnet draft whose vault holds a testnet WIF must not cause a wipe");
  const controlByteWif = `${wif.slice(0, 26)}\u000b${wif.slice(26)}`;
  const secureControlByte = secureReconnect(controlByteWif);
  assert.equal(secureControlByte.wipes, 1, "a mainnet WIF with an embedded 0x0B in a draft vault must count as mainnet");
  for (const result of [secureMainnet, secureTestnet, activeMainnet, secureControlByte]) {
    assert.ok(result.copies.length > 0, "a draft's vault was not read as bytes");
    for (const copy of result.copies) assert.ok(copy.every((byte) => byte === 0), "a draft's vault bytes copy was not zeroed");
  }
  for (const result of [secureMainnet, secureFailure, secureTestnet, activeMainnet, secureControlByte]) {
    assert.equal(result.textCalls, 0, "the online lock rebuilt a draft's key as text");
  }
});

test("a retained mainnet result in a non-current key state makes the page mainnet-relevant", () => {
  const listeners = {};
  const fakeElement = () => ({
    dataset: {},
    isConnected: true,
    setAttribute: noop,
    append: noop,
    after: noop,
    replaceChildren: noop,
    querySelector: () => null,
  });
  const document = {
    body: fakeElement(),
    getElementById: () => null,
    querySelectorAll: () => [],
    createElement: fakeElement,
    addEventListener: noop,
  };
  const window = {
    addEventListener: (type, handler) => { listeners[type] = handler; },
  };
  const nav = { onLine: true };
  const wipes = [];
  let phase = "boot";
  const previousNavigator = Object.getOwnPropertyDescriptor(globalThis, "navigator");
  Object.defineProperty(globalThis, "navigator", { configurable: true, value: nav });
  try {
    const init = loadOnlineLockInit({
      __ENTROPYLAB_PREVIEW__: true,
      document,
      window,
      MutationObserver: undefined,
      hodlOnlineLockCreateState: createOnlineLockState,
      hodlOnlineLockIsOnline: isOnline,
      hodlOnlineLockIsMainnetKey: isMainnetPrivateKeyText,
      hodlOnlineLockDecision: lockDecision,
      hodlOnlineLockCreateModal: noop,
      hodlNetworkChoice: "testnet",
      hodlSelectedKeyNetwork: () => "testnet",
      hodlNetworkFamily: (network) => ["testnet", "signet", "regtest"].includes(network) ? "testnet" : "mainnet",
      hodlWalletResult: null,
      // The current tab is testnet; another tab retains the mainnet result.
      hodlKeys: [{ result: { network: "testnet" } }, { result: { network: "mainnet" } }],
      setTimeout: noop,
      hodlTText: (text) => text,
      hodlClearSecretFields: () => { wipes.push(phase); },
    });
    init();
    assert.deepEqual(wipes, [], "an empty boot must not wipe");
    phase = "offline";
    nav.onLine = false;
    listeners.offline();
    phase = "online";
    nav.onLine = true;
    listeners.online();
    // Only the non-current mainnet result can make this testnet page active;
    // entering that state on the online event must run exactly one wipe.
    assert.deepEqual(wipes, ["online"]);
  } finally {
    if (previousNavigator) Object.defineProperty(globalThis, "navigator", previousNavigator);
    else delete globalThis.navigator;
  }
});

test("an empty rendered field's mainnet selection drives rule 8 wipes without changing boot or testnet behaviour", () => {
  const run = ({ online = true, keyNetwork = "testnet", drafts = [] }, scenario) => {
    const listeners = {};
    const documentListeners = {};
    const fakeElement = () => ({
      dataset: {},
      isConnected: true,
      setAttribute: noop,
      append: noop,
      after: noop,
      replaceChildren: noop,
      querySelector: () => null,
    });
    const field = Object.assign(fakeElement(), {
      id: "seed",
      tagName: "TEXTAREA",
      value: "",
      readOnly: false,
      getAttribute: () => null,
    });
    const document = {
      body: fakeElement(),
      getElementById: () => null,
      querySelectorAll: () => [field],
      createElement: fakeElement,
      addEventListener: (type, handler) => { documentListeners[type] = handler; },
    };
    const window = {
      addEventListener: (type, handler) => { listeners[type] = handler; },
    };
    const nav = { onLine: online };
    let selectedKeyNetwork = keyNetwork;
    let wipes = 0;
    const previousNavigator = Object.getOwnPropertyDescriptor(globalThis, "navigator");
    Object.defineProperty(globalThis, "navigator", { configurable: true, value: nav });
    try {
      const init = loadOnlineLockInit({
        __ENTROPYLAB_PREVIEW__: true,
        document,
        window,
        MutationObserver: undefined,
        hodlOnlineLockCreateState: createOnlineLockState,
        hodlOnlineLockIsOnline: isOnline,
        hodlOnlineLockIsMainnetKey: isMainnetPrivateKeyText,
        hodlOnlineLockDecision: lockDecision,
        hodlOnlineLockCreateModal: noop,
        hodlNetworkChoice: "testnet",
        hodlSelectedKeyNetwork: () => selectedKeyNetwork,
        hodlWalletResult: null,
        hodlKeys: drafts,
        hodlKeyManagerPending: [],
        hodlKeyManagerIgnored: [],
        hodlCommittedResults: new Set(),
        hodlConcealPrivateValues: noop,
        hodlClearSecretFields: () => { wipes += 1; },
        hodlSyncKeyResultView: noop,
        setTimeout: noop,
        hodlTText: (text) => text,
      });
      init();
      scenario({
        nav,
        listeners,
        documentListeners,
        field,
        chooseMainnet: () => { selectedKeyNetwork = "mainnet"; },
        wipes: () => wipes,
      });
    } finally {
      if (previousNavigator) Object.defineProperty(globalThis, "navigator", previousNavigator);
      else delete globalThis.navigator;
    }
  };
  const changeNetwork = (documentListeners) => documentListeners.change({ target: { id: "network" } });

  // BIP-44 assigns coin type 0' to Bitcoin and coin type 1' to test networks.
  // The header stays on testnet, so only the rendered field's own selection
  // can add mainnet relevance. The expected wipes are phase 1 rule 8's.
  run({}, ({ listeners, documentListeners, field, chooseMainnet, wipes }) => {
    assert.equal(wipes(), 0, "an empty testnet boot must not wipe");
    chooseMainnet();
    changeNetwork(documentListeners);
    assert.equal(wipes(), 1, "choosing coin type 0' online did not run the shared wipe");
    assert.equal(field.readOnly, true, "the empty mainnet field was not locked");
    listeners.online();
    assert.equal(wipes(), 1, "lastActive did not stay true after the mainnet wipe");
  });

  run({ online: false }, ({ nav, listeners, documentListeners, chooseMainnet, wipes }) => {
    chooseMainnet();
    changeNetwork(documentListeners);
    assert.equal(wipes(), 0, "choosing coin type 0' offline must not wipe");
    nav.onLine = true;
    listeners.online();
    assert.equal(wipes(), 1, "going online after choosing coin type 0' did not wipe");
  });

  const testnetDrafts = [{ fields: { seed: "testnet-only draft", network: "testnet" }, result: null }];
  run({ online: false, drafts: testnetDrafts }, ({ nav, listeners, wipes }) => {
    nav.onLine = true;
    listeners.online();
    assert.equal(wipes(), 0, "a testnet-only field and draft must stay unwiped on reconnect");
  });

  run({ keyNetwork: "mainnet" }, ({ listeners, wipes }) => {
    assert.equal(wipes(), 0, "an online mainnet boot with an empty field must not wipe");
    listeners.online();
    assert.equal(wipes(), 0, "the empty mainnet boot did not record its active state");
  });
});

test("retained SP and BIP-47 derived keys use their own networks for reconnect wipes", () => {
  const reconnect = (spAddresses, bip47Addresses) => {
    const listeners = {};
    const fakeElement = () => ({
      dataset: {},
      isConnected: true,
      setAttribute: noop,
      append: noop,
      after: noop,
      replaceChildren: noop,
      querySelector: () => null,
    });
    const document = {
      body: fakeElement(),
      getElementById: () => null,
      querySelectorAll: () => [],
      createElement: fakeElement,
      addEventListener: noop,
    };
    const window = {
      addEventListener: (type, handler) => { listeners[type] = handler; },
    };
    const nav = { onLine: false };
    let wipes = 0;
    const previousNavigator = Object.getOwnPropertyDescriptor(globalThis, "navigator");
    Object.defineProperty(globalThis, "navigator", { configurable: true, value: nav });
    try {
      const init = loadOnlineLockInit({
        __ENTROPYLAB_PREVIEW__: true,
        document,
        window,
        MutationObserver: undefined,
        hodlOnlineLockCreateState: createOnlineLockState,
        hodlOnlineLockIsOnline: isOnline,
        hodlOnlineLockIsMainnetKey: isMainnetPrivateKeyText,
        hodlOnlineLockDecision: lockDecision,
        hodlOnlineLockCreateModal: noop,
        hodlNetworkChoice: "testnet",
        hodlSelectedKeyNetwork: () => "testnet",
        hodlNetworkFamily: (network) => ["testnet", "signet", "regtest"].includes(network) ? "testnet" : "mainnet",
        hodlParseDerivationIndexText: (text) => {
          const match = /^([01])'$/.exec(text);
          assert.ok(match, `unexpected station coin type ${text}`);
          return { value: Number(match[1]) };
        },
        hodlNetworkFromCoinType: (coinType) => coinType === 0 ? "mainnet" : "testnet",
        hodlWalletResult: null,
        hodlKeys: [],
        hodlKeyManagerPending: [],
        hodlKeyManagerIgnored: [],
        hodlCommittedResults: new Set(),
        hodlSpAddresses: spAddresses,
        hodlBip47Addresses: bip47Addresses,
        hodlConcealPrivateValues: noop,
        hodlClearSecretFields: () => { wipes += 1; },
        hodlSyncKeyResultView: noop,
        setTimeout: noop,
        hodlTText: (text) => text,
      });
      init();
      assert.equal(wipes, 0, "an offline boot must not wipe");
      nav.onLine = true;
      listeners.online();
    } finally {
      if (previousNavigator) Object.defineProperty(globalThis, "navigator", previousNavigator);
      else delete globalThis.navigator;
    }
    return wipes;
  };

  // BIP-44 coin type 0 is Bitcoin and coin type 1 covers test networks.
  // Missing/unknown networks fail closed; a bench without keys is not a result.
  assert.equal(reconnect(
    [{ isLab: true, network: "mainnet" }, { keys: {}, network: "testnet" }],
    [{ isLab: true, network: "mainnet" }, { keys: {}, network: "testnet" }],
  ), 0, "testnet-only station keys and keyless benches must stay unwiped");
  assert.equal(reconnect([{ keys: {}, network: "mainnet" }], []), 1, "a retained mainnet SP key was not wiped");
  assert.equal(reconnect([{ keys: {} }], []), 1, "an SP key with unknown network metadata must count as mainnet");
  assert.equal(reconnect([{ keys: {}, network: "unknown" }], []), 1, "an unrecognised SP network must count as mainnet");
  assert.equal(reconnect([{ keys: {}, coinType: "0'" }], []), 1, "SP coin type 0 must count as mainnet");
  assert.equal(reconnect([{ keys: {}, coinType: "1'" }], []), 0, "SP coin type 1 must stay testnet-only");
  assert.equal(reconnect([], [{ keys: {}, network: "mainnet" }]), 1, "a retained mainnet BIP-47 key was not wiped");
  assert.equal(reconnect([], [{ keys: {}, network: "testnet" }]), 0, "a testnet-only BIP-47 key must stay unwiped");
  assert.equal(reconnect([], [{ keys: {} }]), 1, "a BIP-47 key with unknown network metadata must count as mainnet");
  assert.equal(reconnect([], [{ keys: {}, coinType: "0'" }]), 1, "BIP-47 coin type 0 must count as mainnet");
  assert.equal(reconnect([], [{ keys: {}, coinType: "1'" }]), 0, "BIP-47 coin type 1 must stay testnet-only");
});

test("the BIP-47 lock uses the station picker's real value, changed or not", () => {
  // BIP-39's published 128-bit zero-entropy vector is public test data.
  const phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
  const documentListeners = {};
  let note = null;
  let wipes = 0;
  const fakeElement = () => ({
    dataset: {},
    isConnected: true,
    setAttribute: noop,
    removeAttribute: noop,
    append: noop,
    after: noop,
    replaceChildren: noop,
    querySelector: () => null,
  });
  const field = Object.assign(fakeElement(), {
    id: "bip47-key",
    tagName: "INPUT",
    type: "text",
    value: "",
    readOnly: false,
    getAttribute: () => null,
  });
  const picker = { id: "bip47-network", value: "mainnet" };
  const document = {
    body: fakeElement(),
    getElementById: (id) => {
      if (id === "bip47-network") return picker;
      return id === "online-lock-note" ? note : null;
    },
    querySelectorAll: () => [field],
    createElement: fakeElement,
    addEventListener: (type, handler) => { documentListeners[type] = handler; },
  };
  document.body.append = (element) => {
    if (element.id === "online-lock-note") note = element;
  };
  const window = { addEventListener: noop };
  const previousNavigator = Object.getOwnPropertyDescriptor(globalThis, "navigator");
  Object.defineProperty(globalThis, "navigator", { configurable: true, value: { onLine: true } });
  try {
    const init = loadOnlineLockInit({
      __ENTROPYLAB_PREVIEW__: true,
      document,
      window,
      MutationObserver: undefined,
      hodlOnlineLockCreateState: createOnlineLockState,
      hodlOnlineLockIsOnline: isOnline,
      hodlOnlineLockIsMainnetKey: isMainnetPrivateKeyText,
      hodlOnlineLockDecision: lockDecision,
      hodlOnlineLockCreateModal: noop,
      hodlNetworkChoice: "testnet",
      hodlSelectedKeyNetwork: () => "testnet",
      hodlNetworkFamily: (network) => ["testnet", "signet", "regtest"].includes(network) ? "testnet" : "mainnet",
      hodlWalletResult: null,
      hodlKeys: [],
      hodlKeyManagerPending: [],
      hodlKeyManagerIgnored: [],
      hodlCommittedResults: new Set(),
      hodlSpAddresses: [],
      hodlBip47Addresses: [],
      hodlConcealPrivateValues: noop,
      hodlClearSecretFields: () => { wipes += 1; field.value = ""; },
      hodlBindRecoveryEq: noop,
      hodlSyncKeyResultView: noop,
      setTimeout: noop,
      hodlTText: (text) => text,
    });
    init();
    // The station derives on mainnet even though the picker was never changed.
    assert.equal(field.readOnly, true, "the untouched mainnet station picker did not lock #bip47-key");
    assert.equal(wipes, 0, "an empty boot must not wipe");

    field.value = phrase;
    let prevented = 0;
    let stopped = 0;
    documentListeners.paste({
      target: field,
      preventDefault: () => { prevented += 1; },
      stopImmediatePropagation: () => { stopped += 1; },
    });
    assert.equal(prevented, 1, "the mainnet station allowed a BIP-39 phrase to be pasted");
    assert.equal(stopped, 1, "the blocked station paste reached other handlers");

    picker.value = "testnet";
    documentListeners.change({ target: picker, isTrusted: false });
    assert.equal(field.readOnly, false, "an explicit testnet station choice stayed locked");
    assert.equal(note?.dataset.state, "test", "a testnet station choice did not produce the test-network note");
    assert.equal(note?.dataset.network, "testnet");
    assert.equal(field.value, phrase, "the testnet station choice cleared the phrase");
    assert.equal(wipes, 0, "locking and unlocking the station field wiped the testnet page");
  } finally {
    if (previousNavigator) Object.defineProperty(globalThis, "navigator", previousNavigator);
    else delete globalThis.navigator;
  }
});

test("untouched SP and BIP-47 pickers do not wipe a testnet session, but a synthetic mainnet change does", () => {
  // BIP-39's published 128-bit zero-entropy vector is public test data.
  const phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
  // BIP-32 test vector 1's testnet root is public test data too.
  const tprv = "tprv8ZgxMBicQKsPd7Uf69XL1XwhmjHopUGep8GuEiJDZmbQz6o58LninorQAfcKZWARbtRtfnLcJ5MQ2AtHcQJCCRUcMRvmDUjyEmNUWwx8UbK";
  for (const station of ["sp-network", "bip47-network"]) {
    const listeners = {};
    const documentListeners = {};
    const fakeElement = () => ({
      dataset: {},
      isConnected: true,
      setAttribute: noop,
      removeAttribute: noop,
      append: noop,
      after: noop,
      replaceChildren: noop,
      querySelector: () => null,
    });
    const keyField = Object.assign(fakeElement(), {
      id: "seed",
      tagName: "TEXTAREA",
      value: phrase,
      readOnly: false,
      getAttribute: () => null,
    });
    const stationFields = ["sp-key", "sp-pass", "bip47-key", "bip47-pass"].map((id) => Object.assign(fakeElement(), {
      id,
      tagName: "INPUT",
      type: id.endsWith("-pass") ? "password" : "text",
      value: id === "sp-key" ? tprv : "",
      readOnly: false,
      getAttribute: () => null,
    }));
    // Both selects keep their shell default; no change has touched them.
    const pickers = {
      "sp-network": { id: "sp-network", value: "mainnet" },
      "bip47-network": { id: "bip47-network", value: "mainnet" },
    };
    const rendered = [keyField, ...stationFields];
    const document = {
      body: fakeElement(),
      getElementById: (id) => pickers[id] ?? null,
      querySelectorAll: () => rendered,
      createElement: fakeElement,
      addEventListener: (type, handler) => { documentListeners[type] = handler; },
    };
    const window = {
      addEventListener: (type, handler) => { listeners[type] = handler; },
    };
    const nav = { onLine: false };
    let wipes = 0;
    const previousNavigator = Object.getOwnPropertyDescriptor(globalThis, "navigator");
    Object.defineProperty(globalThis, "navigator", { configurable: true, value: nav });
    try {
      const init = loadOnlineLockInit({
        __ENTROPYLAB_PREVIEW__: true,
        document,
        window,
        MutationObserver: undefined,
        hodlOnlineLockCreateState: createOnlineLockState,
        hodlOnlineLockIsOnline: isOnline,
        hodlOnlineLockIsMainnetKey: isMainnetPrivateKeyText,
        hodlOnlineLockDecision: lockDecision,
        hodlOnlineLockCreateModal: noop,
        hodlNetworkChoice: "testnet",
        hodlSelectedKeyNetwork: () => "testnet",
        hodlNetworkFamily: (network) => ["testnet", "signet", "regtest"].includes(network) ? "testnet" : "mainnet",
        hodlWalletResult: null,
        hodlKeys: [],
        hodlKeyManagerPending: [],
        hodlKeyManagerIgnored: [],
        hodlCommittedResults: new Set(),
        hodlConcealPrivateValues: noop,
        hodlClearSecretFields: () => {
          wipes += 1;
          for (const field of rendered) field.value = "";
        },
        hodlSyncKeyResultView: noop,
        setTimeout: noop,
        hodlTText: (text) => text,
      });
      init();
      assert.equal(wipes, 0, `${station}: an offline boot must not wipe`);
      nav.onLine = true;
      listeners.online();
      // The transition rule supplies these counts: untouched defaults never
      // enter the active state; an explicit mainnet choice enters it once.
      assert.equal(wipes, 0, `${station}: untouched station pickers wiped a testnet-only session on reconnect`);
      assert.equal(keyField.value, phrase, `${station}: the testnet Keys draft did not survive reconnecting`);
      assert.equal(stationFields.find((field) => field.id === "sp-key").value, tprv, `${station}: an untouched picker cleared the testnet SP key`);

      pickers[station].value = "testnet";
      documentListeners.change({ target: pickers[station], isTrusted: false });
      assert.equal(wipes, 0, `${station}: a synthetic testnet choice must not wipe`);
      pickers[station].value = "mainnet";
      documentListeners.change({ target: pickers[station], isTrusted: false });
      assert.equal(wipes, 1, `${station}: the custom dropdown's synthetic mainnet change did not wipe exactly once`);
    } finally {
      if (previousNavigator) Object.defineProperty(globalThis, "navigator", previousNavigator);
      else delete globalThis.navigator;
    }
  }
});

test("empty Journal fields do not wipe a testnet-only session, but Journal text still counts", () => {
  // BIP-39's published 128-bit zero-entropy vector is public test data.
  const phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
  const reconnect = (journalText = "", notesText = "") => {
    const listeners = {};
    const fakeElement = () => ({
      dataset: {},
      isConnected: true,
      setAttribute: noop,
      append: noop,
      after: noop,
      replaceChildren: noop,
      querySelector: () => null,
    });
    const keyField = Object.assign(fakeElement(), {
      id: "seed",
      tagName: "TEXTAREA",
      value: phrase,
      readOnly: false,
      getAttribute: () => null,
    });
    const journalFields = ["journal-input", "journal-phrase", "journal-notes-text", "journal-create-password", "journal-create-confirm", "journal-open-password"].map((id, index) => Object.assign(fakeElement(), {
      id,
      tagName: index < 3 ? "TEXTAREA" : "INPUT",
      type: index < 3 ? undefined : "password",
      value: id === "journal-input" ? journalText : id === "journal-notes-text" ? notesText : "",
      readOnly: false,
      getAttribute: () => null,
    }));
    const rendered = [keyField, ...journalFields];
    const document = {
      body: fakeElement(),
      getElementById: () => null,
      querySelectorAll: () => rendered,
      createElement: fakeElement,
      addEventListener: noop,
    };
    const window = {
      addEventListener: (type, handler) => { listeners[type] = handler; },
    };
    const nav = { onLine: false };
    let wipes = 0;
    const previousNavigator = Object.getOwnPropertyDescriptor(globalThis, "navigator");
    Object.defineProperty(globalThis, "navigator", { configurable: true, value: nav });
    try {
      const init = loadOnlineLockInit({
        __ENTROPYLAB_PREVIEW__: true,
        document,
        window,
        MutationObserver: undefined,
        hodlOnlineLockCreateState: createOnlineLockState,
        hodlOnlineLockIsOnline: isOnline,
        hodlOnlineLockIsMainnetKey: isMainnetPrivateKeyText,
        hodlOnlineLockDecision: lockDecision,
        hodlOnlineLockCreateModal: noop,
        hodlNetworkChoice: "testnet",
        hodlSelectedKeyNetwork: () => "testnet",
        hodlNetworkFamily: (network) => ["testnet", "signet", "regtest"].includes(network) ? "testnet" : "mainnet",
        hodlWalletResult: null,
        hodlKeys: [],
        hodlKeyManagerPending: [],
        hodlKeyManagerIgnored: [],
        hodlCommittedResults: new Set(),
        hodlConcealPrivateValues: noop,
        hodlClearSecretFields: () => {
          wipes += 1;
          for (const field of rendered) field.value = "";
        },
        hodlSyncKeyResultView: noop,
        setTimeout: noop,
        hodlTText: (text) => text,
      });
      init();
      assert.equal(wipes, 0, "an offline boot must not wipe");
      nav.onLine = true;
      listeners.online();
    } finally {
      if (previousNavigator) Object.defineProperty(globalThis, "navigator", previousNavigator);
      else delete globalThis.navigator;
    }
    return { wipes, keyField };
  };

  // The transition rule supplies these expectations: empty networkless Journal
  // fields add no mainnet relevance, while their text retains it.
  const empty = reconnect();
  assert.equal(empty.wipes, 0, "empty Journal fields wiped a testnet-only session on reconnect");
  assert.equal(empty.keyField.value, phrase, "the testnet Keys draft did not survive reconnecting");
  assert.equal(reconnect(phrase).wipes, 1, "text in a networkless Journal field must remain mainnet-relevant");
  assert.equal(reconnect("", phrase).wipes, 1, "Journal notepad text must remain mainnet-relevant");
});

test("the Journal notepad is read-only and paste-proof online without opt-in, and editable offline", () => {
  const listeners = {};
  const documentListeners = {};
  const fakeElement = () => ({
    dataset: {},
    isConnected: true,
    setAttribute: noop,
    removeAttribute: noop,
    append: noop,
    after: noop,
    replaceChildren: noop,
    querySelector: () => null,
  });
  const field = Object.assign(fakeElement(), {
    id: "journal-notes-text",
    tagName: "TEXTAREA",
    value: "",
    readOnly: false,
    getAttribute: () => null,
  });
  const document = {
    body: fakeElement(),
    getElementById: () => null,
    querySelectorAll: () => [field],
    createElement: fakeElement,
    addEventListener: (type, handler) => { documentListeners[type] = handler; },
  };
  const window = {
    addEventListener: (type, handler) => { listeners[type] = handler; },
  };
  const nav = { onLine: true };
  const previousNavigator = Object.getOwnPropertyDescriptor(globalThis, "navigator");
  Object.defineProperty(globalThis, "navigator", { configurable: true, value: nav });
  try {
    const init = loadOnlineLockInit({
      __ENTROPYLAB_PREVIEW__: true,
      document,
      window,
      MutationObserver: undefined,
      hodlOnlineLockCreateState: createOnlineLockState,
      hodlOnlineLockIsOnline: isOnline,
      hodlOnlineLockIsMainnetKey: isMainnetPrivateKeyText,
      hodlOnlineLockDecision: lockDecision,
      hodlOnlineLockCreateModal: noop,
      hodlNetworkChoice: "mainnet",
      hodlSelectedKeyNetwork: () => "mainnet",
      hodlNetworkFamily: (network) => ["testnet", "signet", "regtest"].includes(network) ? "testnet" : "mainnet",
      hodlWalletResult: null,
      hodlKeys: [],
      hodlKeyManagerPending: [],
      hodlKeyManagerIgnored: [],
      hodlCommittedResults: new Set(),
      hodlConcealPrivateValues: noop,
      hodlClearSecretFields: noop,
      hodlSyncKeyResultView: noop,
      setTimeout: noop,
      hodlTText: (text) => text,
    });
    init();
    assert.equal(field.readOnly, true, "the notepad was not locked online on mainnet");

    let prevented = 0;
    let stopped = 0;
    const paste = () => documentListeners.paste({
      target: field,
      preventDefault: () => { prevented += 1; },
      stopImmediatePropagation: () => { stopped += 1; },
    });
    paste();
    assert.equal(prevented, 1, "an online mainnet paste was not prevented");
    assert.equal(stopped, 1, "an online mainnet paste reached other handlers");

    nav.onLine = false;
    listeners.offline();
    assert.equal(field.readOnly, false, "the notepad stayed read-only offline");
    paste();
    assert.equal(prevented, 1, "an offline paste was prevented");
    assert.equal(stopped, 1, "an offline paste was stopped");
    field.value = "offline note";
    documentListeners.input({ target: field });
    assert.equal(field.value, "offline note", "offline notepad input was cleared");
  } finally {
    if (previousNavigator) Object.defineProperty(globalThis, "navigator", previousNavigator);
    else delete globalThis.navigator;
  }
});

test("a passwordless Journal's untouched starter does not wipe a testnet session, but an edit counts", async () => {
  // BIP-39's published 128-bit zero-entropy vector is public test data.
  const phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
  // This is the exact page memory hodlJournalStartPage writes, independently
  // pinned by test/journal-lifecycle.test.mjs.
  const stamp = "2026-10-22 09:08:07";
  const starter = stamp + "  ";
  const listeners = {};
  let mutationCallback = null;
  let note = null;
  const fakeElement = () => ({
    dataset: {},
    children: [],
    isConnected: true,
    setAttribute: noop,
    append(...nodes) { this.children.push(...nodes); },
    after: noop,
    replaceChildren(...nodes) { this.children = [...nodes]; },
    querySelector: () => null,
  });
  const keyField = Object.assign(fakeElement(), {
    id: "seed",
    tagName: "TEXTAREA",
    value: phrase,
    readOnly: false,
    getAttribute: () => null,
  });
  const rendered = [keyField];
  const document = {
    body: fakeElement(),
    getElementById: (id) => id === "online-lock-note" ? note : null,
    querySelectorAll: () => rendered,
    createElement: fakeElement,
    addEventListener: noop,
  };
  document.body.append = (element) => {
    if (element.id === "online-lock-note") note = element;
  };
  const window = {
    addEventListener: (type, handler) => { listeners[type] = handler; },
  };
  const nav = { onLine: true };
  let page = null;
  let wipes = 0;
  const previousNavigator = Object.getOwnPropertyDescriptor(globalThis, "navigator");
  Object.defineProperty(globalThis, "navigator", { configurable: true, value: nav });
  try {
    const init = loadOnlineLockInit({
      __ENTROPYLAB_PREVIEW__: true,
      document,
      window,
      MutationObserver: class {
        constructor(callback) { mutationCallback = callback; }
        observe() {}
      },
      hodlOnlineLockCreateState: createOnlineLockState,
      hodlOnlineLockIsOnline: isOnline,
      hodlOnlineLockIsMainnetKey: isMainnetPrivateKeyText,
      hodlOnlineLockDecision: lockDecision,
      hodlOnlineLockCreateModal: noop,
      hodlNetworkChoice: "testnet",
      hodlSelectedKeyNetwork: () => "testnet",
      hodlNetworkFamily: (network) => ["testnet", "signet", "regtest"].includes(network) ? "testnet" : "mainnet",
      hodlWalletResult: null,
      hodlKeys: [],
      hodlKeyManagerPending: [],
      hodlKeyManagerIgnored: [],
      hodlCommittedResults: new Set(),
      hodlJournalActivePage: () => page,
      hodlConcealPrivateValues: noop,
      hodlClearSecretFields: () => {
        wipes += 1;
        for (const field of rendered) field.value = "";
      },
      hodlSyncKeyResultView: noop,
      setTimeout: noop,
      hodlTText: (text) => text,
    });
    init();
    assert.equal(wipes, 0, "an empty testnet boot must not wipe");
    assert.equal(typeof mutationCallback, "function");

    // Creating the passwordless Journal renders its app-written starter.
    page = { notesText: starter, pendingStamp: { start: 0, stamp } };
    const notesField = Object.assign(fakeElement(), {
      id: "journal-notes-text",
      tagName: "TEXTAREA",
      value: page.notesText,
      readOnly: false,
      getAttribute: () => null,
    });
    rendered.push(notesField);
    mutationCallback();
    await Promise.resolve();

    assert.equal(wipes, 0, "the app's own Journal starter wiped unrelated testnet work");
    assert.equal(keyField.value, phrase, "the testnet Keys draft did not survive Journal creation");
    assert.equal(notesField.value, starter, "the untouched starter was cleared as locked text");
    assert.equal(notesField.readOnly, true, "the starter exemption unlocked the online notepad");
    assert.ok(note, "the lock did not render its note");
    assert.equal(
      note.children.some((child) => child.dataset.onlineLock === "cleared"),
      false,
      "the untouched Journal starter showed a cleared notice",
    );

    // Once the value no longer equals the remembered starter, it is user text.
    page.notesText = starter + "edited note";
    notesField.value = page.notesText;
    mutationCallback();
    await Promise.resolve();
    assert.equal(wipes, 1, "an edited Journal starter did not count as mainnet text");
    assert.equal(keyField.value, "", "the mainnet-relevant notepad edit did not run the shared wipe");
  } finally {
    if (previousNavigator) Object.defineProperty(globalThis, "navigator", previousNavigator);
    else delete globalThis.navigator;
  }
});

test("stored Journal pages count on reconnect, but their untouched starters do not", () => {
  // BIP-39's published 128-bit zero-entropy vector is public test data.
  const phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
  // This is the exact page memory hodlJournalStartPage writes, independently
  // pinned by test/journal-lifecycle.test.mjs.
  const stamp = "2026-10-22 09:08:07";
  const starter = `${stamp}  `;
  const reconnect = (firstPageText) => {
    const listeners = {};
    let note = null;
    const fakeElement = () => ({
      dataset: {},
      children: [],
      isConnected: true,
      setAttribute: noop,
      append(...nodes) { this.children.push(...nodes); },
      after: noop,
      replaceChildren(...nodes) { this.children = [...nodes]; },
      querySelector: () => null,
    });
    const pages = [
      { notesText: firstPageText, pendingStamp: { start: 0, stamp } },
      { notesText: "" },
    ];
    const journal = { pages, activePage: 1, notesText: "" };
    const notesField = Object.assign(fakeElement(), {
      id: "journal-notes-text",
      tagName: "TEXTAREA",
      value: pages[1].notesText,
      readOnly: false,
      getAttribute: () => null,
    });
    const document = {
      body: fakeElement(),
      getElementById: (id) => id === "online-lock-note" ? note : null,
      querySelectorAll: () => [notesField],
      createElement: fakeElement,
      addEventListener: noop,
    };
    document.body.append = (element) => {
      if (element.id === "online-lock-note") note = element;
    };
    const window = {
      addEventListener: (type, handler) => { listeners[type] = handler; },
    };
    const nav = { onLine: false };
    let wipes = 0;
    const previousNavigator = Object.getOwnPropertyDescriptor(globalThis, "navigator");
    Object.defineProperty(globalThis, "navigator", { configurable: true, value: nav });
    try {
      const init = loadOnlineLockInit({
        __ENTROPYLAB_PREVIEW__: true,
        document,
        window,
        MutationObserver: undefined,
        hodlOnlineLockCreateState: createOnlineLockState,
        hodlOnlineLockIsOnline: isOnline,
        hodlOnlineLockIsMainnetKey: isMainnetPrivateKeyText,
        hodlOnlineLockDecision: lockDecision,
        hodlOnlineLockCreateModal: noop,
        hodlNetworkChoice: "testnet",
        hodlSelectedKeyNetwork: () => "testnet",
        hodlNetworkFamily: (network) => ["testnet", "signet", "regtest"].includes(network) ? "testnet" : "mainnet",
        hodlWalletResult: null,
        hodlKeys: [],
        hodlKeyManagerPending: [],
        hodlKeyManagerIgnored: [],
        hodlCommittedResults: new Set(),
        hodlJournal: journal,
        hodlJournalActivePage: () => pages[1],
        hodlConcealPrivateValues: noop,
        hodlClearSecretFields: () => {
          wipes += 1;
          for (const page of pages) page.notesText = "";
          notesField.value = "";
        },
        hodlSyncKeyResultView: noop,
        setTimeout: noop,
        hodlTText: (text) => text,
      });
      init();
      assert.equal(wipes, 0, "an offline boot must not wipe");
      nav.onLine = true;
      listeners.online();
    } finally {
      if (previousNavigator) Object.defineProperty(globalThis, "navigator", previousNavigator);
      else delete globalThis.navigator;
    }
    return {
      wipes,
      cleared: note?.children.some((child) => child.dataset.onlineLock === "cleared") ?? false,
    };
  };

  const edited = reconnect(`${starter}${phrase}`);
  assert.equal(edited.wipes, 1, "seed text on an inactive Journal page did not trigger the reconnect wipe");
  assert.equal(edited.cleared, true, "an inactive Journal page holding a seed was wiped without the cleared notice");
  assert.equal(reconnect(starter).wipes, 0, "an inactive page's untouched starter must not wipe a testnet session");
});

test("a parked Vanity lab uses its draft fields, private keys and saved network on reconnect", () => {
  // BIP-39's published 128-bit zero-entropy vector and the public compressed
  // mainnet WIF fixture are public test data.
  const phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
  const wif = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn";
  const reconnect = (fields) => {
    const listeners = {};
    let note = null;
    const fakeElement = () => ({
      dataset: {},
      children: [],
      isConnected: true,
      setAttribute: noop,
      append(...nodes) { this.children.push(...nodes); },
      after: noop,
      replaceChildren(...nodes) { this.children = [...nodes]; },
      querySelector: () => null,
    });
    const document = {
      body: fakeElement(),
      getElementById: (id) => id === "online-lock-note" ? note : null,
      querySelectorAll: () => [],
      createElement: fakeElement,
      addEventListener: noop,
    };
    document.body.append = (element) => {
      if (element.id === "online-lock-note") note = element;
    };
    const window = {
      addEventListener: (type, handler) => { listeners[type] = handler; },
    };
    const nav = { onLine: false };
    const lab = { isLab: true, fields, result: null };
    let wipes = 0;
    const previousNavigator = Object.getOwnPropertyDescriptor(globalThis, "navigator");
    Object.defineProperty(globalThis, "navigator", { configurable: true, value: nav });
    try {
      const init = loadOnlineLockInit({
        __ENTROPYLAB_PREVIEW__: true,
        document,
        window,
        MutationObserver: undefined,
        hodlOnlineLockCreateState: createOnlineLockState,
        hodlOnlineLockIsOnline: isOnline,
        hodlOnlineLockIsMainnetKey: isMainnetPrivateKeyText,
        hodlOnlineLockDecision: lockDecision,
        hodlOnlineLockCreateModal: noop,
        hodlNetworkChoice: "testnet",
        hodlSelectedKeyNetwork: () => "testnet",
        hodlNetworkFamily: (network) => ["testnet", "signet", "regtest"].includes(network) ? "testnet" : "mainnet",
        hodlWalletResult: null,
        hodlKeys: [],
        hodlKeyManagerPending: [],
        hodlKeyManagerIgnored: [],
        hodlCommittedResults: new Set(),
        hodlVanityParkedLab: lab,
        hodlConcealPrivateValues: noop,
        hodlClearSecretFields: () => {
          wipes += 1;
          lab.fields = { network: fields.network };
        },
        hodlSyncKeyResultView: noop,
        setTimeout: noop,
        hodlTText: (text) => text,
      });
      init();
      assert.equal(wipes, 0, "an offline boot must not wipe");
      nav.onLine = true;
      listeners.online();
    } finally {
      if (previousNavigator) Object.defineProperty(globalThis, "navigator", previousNavigator);
      else delete globalThis.navigator;
    }
    return {
      wipes,
      cleared: note?.children.some((child) => child.dataset.onlineLock === "cleared") ?? false,
    };
  };

  const mainnetSeed = reconnect({ seed: phrase, network: "mainnet" });
  assert.equal(mainnetSeed.wipes, 1, "the parked lab's mainnet seed draft did not trigger the online wipe");
  assert.equal(mainnetSeed.cleared, true, "the parked lab's mainnet seed draft was wiped without the cleared notice");
  assert.equal(reconnect({ seed: phrase, network: "testnet" }).wipes, 0, "a parked lab's testnet-only draft must stay unwiped");
  assert.equal(reconnect({ privateKeys: { wif }, network: "testnet" }).wipes, 1, "a parked testnet lab holding a mainnet WIF was not wiped");
});

test("a retained SP derived-key wipe shows the cleared notice", () => {
  const listeners = {};
  let note = null;
  const fakeElement = () => ({
    dataset: {},
    children: [],
    isConnected: true,
    setAttribute: noop,
    append(...nodes) { this.children.push(...nodes); },
    after: noop,
    replaceChildren(...nodes) { this.children = [...nodes]; },
    querySelector: () => null,
  });
  const document = {
    body: fakeElement(),
    getElementById: (id) => id === "online-lock-note" ? note : null,
    querySelectorAll: () => [],
    createElement: fakeElement,
    addEventListener: noop,
  };
  document.body.append = (element) => {
    if (element.id === "online-lock-note") note = element;
  };
  const window = {
    addEventListener: (type, handler) => { listeners[type] = handler; },
  };
  const nav = { onLine: false };
  const spAddresses = [{ keys: {}, network: "mainnet" }];
  let wipes = 0;
  const previousNavigator = Object.getOwnPropertyDescriptor(globalThis, "navigator");
  Object.defineProperty(globalThis, "navigator", { configurable: true, value: nav });
  try {
    const init = loadOnlineLockInit({
      __ENTROPYLAB_PREVIEW__: true,
      document,
      window,
      MutationObserver: undefined,
      hodlOnlineLockCreateState: createOnlineLockState,
      hodlOnlineLockIsOnline: isOnline,
      hodlOnlineLockIsMainnetKey: isMainnetPrivateKeyText,
      hodlOnlineLockDecision: lockDecision,
      hodlOnlineLockCreateModal: noop,
      hodlNetworkChoice: "testnet",
      hodlSelectedKeyNetwork: () => "testnet",
      hodlNetworkFamily: (network) => ["testnet", "signet", "regtest"].includes(network) ? "testnet" : "mainnet",
      hodlWalletResult: null,
      hodlKeys: [],
      hodlKeyManagerPending: [],
      hodlKeyManagerIgnored: [],
      hodlCommittedResults: new Set(),
      hodlSpAddresses: spAddresses,
      hodlBip47Addresses: [],
      hodlConcealPrivateValues: noop,
      hodlClearSecretFields: () => {
        wipes += 1;
        spAddresses[0].keys = null;
      },
      hodlSyncKeyResultView: noop,
      setTimeout: noop,
      hodlTText: (text) => text,
    });
    init();
    assert.equal(wipes, 0, "an offline boot must not wipe");
    nav.onLine = true;
    listeners.online();
    assert.equal(wipes, 1, "the retained mainnet SP keys did not trigger the online wipe");
    assert.ok(note, "the lock did not render its note");
    assert.ok(
      note.children.some((child) => child.dataset.onlineLock === "cleared"),
      "retained SP derived keys were wiped without the cleared notice",
    );
  } finally {
    if (previousNavigator) Object.defineProperty(globalThis, "navigator", previousNavigator);
    else delete globalThis.navigator;
  }
});

test("a retained BIP-47 derived-key wipe shows the cleared notice", () => {
  const listeners = {};
  let note = null;
  const fakeElement = () => ({
    dataset: {},
    children: [],
    isConnected: true,
    setAttribute: noop,
    append(...nodes) { this.children.push(...nodes); },
    after: noop,
    replaceChildren(...nodes) { this.children = [...nodes]; },
    querySelector: () => null,
  });
  const document = {
    body: fakeElement(),
    getElementById: (id) => id === "online-lock-note" ? note : null,
    querySelectorAll: () => [],
    createElement: fakeElement,
    addEventListener: noop,
  };
  document.body.append = (element) => {
    if (element.id === "online-lock-note") note = element;
  };
  const window = {
    addEventListener: (type, handler) => { listeners[type] = handler; },
  };
  const nav = { onLine: false };
  const bip47Addresses = [{ keys: {}, network: "mainnet" }];
  let wipes = 0;
  const previousNavigator = Object.getOwnPropertyDescriptor(globalThis, "navigator");
  Object.defineProperty(globalThis, "navigator", { configurable: true, value: nav });
  try {
    const init = loadOnlineLockInit({
      __ENTROPYLAB_PREVIEW__: true,
      document,
      window,
      MutationObserver: undefined,
      hodlOnlineLockCreateState: createOnlineLockState,
      hodlOnlineLockIsOnline: isOnline,
      hodlOnlineLockIsMainnetKey: isMainnetPrivateKeyText,
      hodlOnlineLockDecision: lockDecision,
      hodlOnlineLockCreateModal: noop,
      hodlNetworkChoice: "testnet",
      hodlSelectedKeyNetwork: () => "testnet",
      hodlNetworkFamily: (network) => ["testnet", "signet", "regtest"].includes(network) ? "testnet" : "mainnet",
      hodlWalletResult: null,
      hodlKeys: [],
      hodlKeyManagerPending: [],
      hodlKeyManagerIgnored: [],
      hodlCommittedResults: new Set(),
      hodlSpAddresses: [],
      hodlBip47Addresses: bip47Addresses,
      hodlConcealPrivateValues: noop,
      hodlClearSecretFields: () => {
        wipes += 1;
        bip47Addresses[0].keys = null;
      },
      hodlSyncKeyResultView: noop,
      setTimeout: noop,
      hodlTText: (text) => text,
    });
    init();
    assert.equal(wipes, 0, "an offline boot must not wipe");
    nav.onLine = true;
    listeners.online();
    assert.equal(wipes, 1, "the retained mainnet BIP-47 keys did not trigger the online wipe");
    assert.ok(note, "the lock did not render its note");
    assert.ok(
      note.children.some((child) => child.dataset.onlineLock === "cleared"),
      "retained BIP-47 derived keys were wiped without the cleared notice",
    );
  } finally {
    if (previousNavigator) Object.defineProperty(globalThis, "navigator", previousNavigator);
    else delete globalThis.navigator;
  }
});

test("a Secure Entry seed-only draft shows the cleared notice after reconnecting on mainnet", () => {
  const listeners = {};
  let note = null;
  const fakeElement = () => ({
    dataset: {},
    children: [],
    isConnected: true,
    setAttribute: noop,
    append(...nodes) { this.children.push(...nodes); },
    after: noop,
    replaceChildren(...nodes) { this.children = [...nodes]; },
    querySelector: () => null,
  });
  // BIP-39's published 128-bit zero-entropy vector is public test data. It
  // lives only in Secure Entry: there is no text draft or private-key vault.
  let secureWords = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
  assert.equal(secureWords.split(" ").length, 12);
  const draft = { fields: { network: "mainnet" }, result: null };
  const document = {
    body: fakeElement(),
    getElementById: (id) => id === "online-lock-note" ? note : null,
    querySelectorAll: () => [],
    createElement: fakeElement,
    addEventListener: noop,
  };
  document.body.append = (element) => {
    if (element.id === "online-lock-note") note = element;
  };
  const window = {
    addEventListener: (type, handler) => { listeners[type] = handler; },
  };
  const nav = { onLine: true };
  let wipes = 0;
  const previousNavigator = Object.getOwnPropertyDescriptor(globalThis, "navigator");
  Object.defineProperty(globalThis, "navigator", { configurable: true, value: nav });
  try {
    const init = loadOnlineLockInit({
      __ENTROPYLAB_PREVIEW__: true,
      document,
      window,
      MutationObserver: undefined,
      hodlOnlineLockCreateState: createOnlineLockState,
      hodlOnlineLockIsOnline: isOnline,
      hodlOnlineLockIsMainnetKey: isMainnetPrivateKeyText,
      hodlOnlineLockDecision: lockDecision,
      hodlOnlineLockCreateModal: noop,
      hodlNetworkChoice: "mainnet",
      hodlSelectedKeyNetwork: () => "mainnet",
      hodlNetworkFamily: (network) => ["testnet", "signet", "regtest"].includes(network) ? "testnet" : "mainnet",
      hodlWalletResult: null,
      hodlKeys: [draft],
      hodlKeyManagerPending: [],
      hodlKeyManagerIgnored: [],
      hodlCommittedResults: new Set(),
      hodlSecureKeyOf: (state) => state === draft ? "secure-draft" : null,
      hodlSecureKeyHasData: () => false,
      hodlSecureEntryHasData: (keyId) => {
        assert.equal(keyId, "secure-draft");
        return secureWords !== "";
      },
      hodlConcealPrivateValues: noop,
      hodlClearSecretFields: () => {
        wipes += 1;
        secureWords = "";
      },
      hodlSyncKeyResultView: noop,
      setTimeout: noop,
      hodlTText: (text) => text,
    });
    init();
    assert.equal(wipes, 0, "an empty boot must not wipe");
    nav.onLine = false;
    listeners.offline();
    nav.onLine = true;
    listeners.online();
    assert.equal(wipes, 1, "the mainnet Secure Entry draft did not trigger the online wipe");
    assert.equal(secureWords, "", "the fixture's shared wipe did not clear the Secure Entry words");
    assert.ok(note, "the lock rendered its note");
    assert.ok(
      note.children.some((child) => child.dataset.onlineLock === "cleared"),
      "a draft holding only Secure Entry seed words was wiped without the cleared notice",
    );
  } finally {
    if (previousNavigator) Object.defineProperty(globalThis, "navigator", previousNavigator);
    else delete globalThis.navigator;
  }
});

test("untouched station pickers classify text by the picker and station test keys by version", () => {
  // BIP-39's published 128-bit zero-entropy vector and BIP-32 test vector 1's
  // testnet root are public test data. The testnet WIF is the public fixture
  // already pinned above and in network-check.test.mjs.
  const phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
  const tprv = "tprv8ZgxMBicQKsPd7Uf69XL1XwhmjHopUGep8GuEiJDZmbQz6o58LninorQAfcKZWARbtRtfnLcJ5MQ2AtHcQJCCRUcMRvmDUjyEmNUWwx8UbK";
  const testnetWif = "cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87JcbXMTcA";
  const run = (id, value, { online = false, sharedWipe = true } = {}) => {
    const listeners = {};
    let note = null;
    let wipes = 0;
    const fakeElement = () => ({
      dataset: {},
      children: [],
      isConnected: true,
      setAttribute: noop,
      removeAttribute: noop,
      append(...nodes) { this.children.push(...nodes); },
      after: noop,
      replaceChildren(...nodes) { this.children = [...nodes]; },
      querySelector: () => null,
    });
    const field = Object.assign(fakeElement(), {
      id,
      tagName: "INPUT",
      type: "text",
      value,
      readOnly: false,
      getAttribute: () => null,
      dispatchEvent: noop,
    });
    const pickerId = id === "sp-key" ? "sp-network" : "bip47-network";
    const picker = { id: pickerId, value: "mainnet" };
    const document = {
      body: fakeElement(),
      getElementById: (elementId) => {
        if (elementId === pickerId) return picker;
        return elementId === "online-lock-note" ? note : null;
      },
      querySelectorAll: () => [field],
      createElement: fakeElement,
      addEventListener: noop,
    };
    document.body.append = (element) => {
      if (element.id === "online-lock-note") note = element;
    };
    const window = {
      addEventListener: (type, handler) => { listeners[type] = handler; },
    };
    const nav = { onLine: online };
    const previousNavigator = Object.getOwnPropertyDescriptor(globalThis, "navigator");
    Object.defineProperty(globalThis, "navigator", { configurable: true, value: nav });
    try {
      const init = loadOnlineLockInit({
        __ENTROPYLAB_PREVIEW__: true,
        document,
        window,
        MutationObserver: undefined,
        hodlOnlineLockCreateState: createOnlineLockState,
        hodlOnlineLockIsOnline: isOnline,
        hodlOnlineLockIsMainnetKey: isMainnetPrivateKeyText,
        hodlOnlineLockDecision: lockDecision,
        hodlOnlineLockCreateModal: noop,
        hodlNetworkChoice: "testnet",
        hodlSelectedKeyNetwork: () => "testnet",
        hodlNetworkFamily: (network) => ["testnet", "signet", "regtest"].includes(network) ? "testnet" : "mainnet",
        hodlWalletResult: null,
        hodlKeys: [],
        hodlKeyManagerPending: [],
        hodlKeyManagerIgnored: [],
        hodlCommittedResults: new Set(),
        hodlSpAddresses: [],
        hodlBip47Addresses: [],
        hodlBip85Children: [],
        hodlConcealPrivateValues: noop,
        ...(sharedWipe ? {
          hodlClearSecretFields: () => {
            wipes += 1;
            field.value = "";
          },
        } : {}),
        hodlBindRecoveryEq: noop,
        hodlSyncKeyResultView: noop,
        setTimeout: noop,
        hodlTText: (text) => text,
      });
      init();
      if (!online) {
        nav.onLine = true;
        listeners.online();
      }
    } finally {
      if (previousNavigator) Object.defineProperty(globalThis, "navigator", previousNavigator);
      else delete globalThis.navigator;
    }
    return { field, wipes, note };
  };

  const phraseReconnect = run("bip47-key", phrase);
  assert.equal(phraseReconnect.wipes, 1, "an untouched mainnet BIP-47 picker did not wipe its phrase on reconnect");
  assert.equal(phraseReconnect.field.value, "", "the BIP-47 phrase survived the reconnect wipe");

  for (const [id, value, label] of [
    ["sp-key", tprv, "SP tprv"],
    ["sp-key", testnetWif, "SP testnet WIF"],
    ["bip47-key", tprv, "BIP-47 tprv"],
  ]) {
    const result = run(id, value);
    assert.equal(result.wipes, 0, `${label} triggered a mainnet reconnect wipe`);
    assert.equal(result.field.value, value, `${label} was cleared`);
    assert.equal(result.field.readOnly, false, `${label} did not use its own test-network version`);
  }

  // With no shared wipe available, applyFields itself must clear locked text.
  // This is the path that the old mainnetActive gate left holding the phrase.
  const restored = run("bip47-key", phrase, { online: true, sharedWipe: false });
  assert.equal(restored.wipes, 0, "the fixture unexpectedly used a shared wipe");
  assert.equal(restored.field.value, "", "an online untouched mainnet picker left its restored phrase in the locked field");
  assert.ok(restored.note, "the lock did not render its note");
  assert.ok(
    restored.note.children.some((child) => child.dataset.onlineLock === "cleared"),
    "the locked-field phrase clear did not show the cleared notice",
  );
});

test("a complete mainnet key counts in every registered field and every saved draft text value", () => {
  // Public compressed mainnet WIF fixture, also pinned in network-check.test.mjs.
  const wif = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn";
  const reconnect = (saveOnModeSwitch) => {
    const listeners = {};
    const fakeElement = () => ({
      dataset: {},
      isConnected: true,
      setAttribute: noop,
      removeAttribute: noop,
      append: noop,
      after: noop,
      replaceChildren: noop,
      querySelector: () => null,
    });
    const field = Object.assign(fakeElement(), {
      id: "hex",
      tagName: "TEXTAREA",
      value: wif,
      readOnly: false,
      getAttribute: () => null,
      dispatchEvent: noop,
    });
    const draft = { isLab: true, fields: { network: "testnet" }, result: null };
    const document = {
      body: fakeElement(),
      getElementById: () => null,
      querySelectorAll: () => [field],
      createElement: fakeElement,
      addEventListener: noop,
    };
    const window = {
      addEventListener: (type, handler) => { listeners[type] = handler; },
    };
    const nav = { onLine: false };
    let wipes = 0;
    const previousNavigator = Object.getOwnPropertyDescriptor(globalThis, "navigator");
    Object.defineProperty(globalThis, "navigator", { configurable: true, value: nav });
    try {
      const init = loadOnlineLockInit({
        __ENTROPYLAB_PREVIEW__: true,
        document,
        window,
        MutationObserver: undefined,
        hodlOnlineLockCreateState: createOnlineLockState,
        hodlOnlineLockIsOnline: isOnline,
        hodlOnlineLockIsMainnetKey: isMainnetPrivateKeyText,
        hodlOnlineLockDecision: lockDecision,
        hodlOnlineLockCreateModal: noop,
        hodlNetworkChoice: "testnet",
        hodlSelectedKeyNetwork: () => "testnet",
        hodlNetworkFamily: (network) => ["testnet", "signet", "regtest"].includes(network) ? "testnet" : "mainnet",
        hodlWalletResult: null,
        hodlKeys: [draft],
        hodlActiveKey: 0,
        hodlKeyManagerPending: [],
        hodlKeyManagerIgnored: [],
        hodlCommittedResults: new Set(),
        hodlSpAddresses: [],
        hodlBip47Addresses: [],
        hodlBip85Children: [],
        hodlConcealPrivateValues: noop,
        hodlClearSecretFields: () => {
          wipes += 1;
          field.value = "";
          draft.fields.hex = "";
        },
        hodlSyncKeyResultView: noop,
        setTimeout: noop,
        hodlTText: (text) => text,
      });
      init();
      assert.equal(wipes, 0, "an offline boot must not wipe");
      if (saveOnModeSwitch) {
        // A mode switch saves #hex in the draft and removes its rendered text.
        draft.fields.hex = wif;
        field.value = "";
      }
      nav.onLine = true;
      listeners.online();
    } finally {
      if (previousNavigator) Object.defineProperty(globalThis, "navigator", previousNavigator);
      else delete globalThis.navigator;
    }
    return { wipes, field, draft };
  };

  for (const saved of [false, true]) {
    const result = reconnect(saved);
    const label = saved ? "the WIF saved only in state.fields.hex" : "the rendered #hex WIF";
    assert.equal(result.wipes, 1, `${label} did not trigger the reconnect wipe`);
    assert.equal(result.field.value, "", `${label} left rendered key text behind`);
    assert.equal(result.draft.fields.hex ?? "", "", `${label} left draft key text behind`);
  }
});

test("a restored clear-key field redispatches input, conceals and shows the cleared notice", () => {
  // Public compressed mainnet WIF fixture, also pinned in network-check.test.mjs.
  const wif = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn";
  const listeners = {};
  const documentListeners = {};
  const dispatched = [];
  let ownInputs = 0;
  let conceals = 0;
  let sharedWipes = 0;
  let note = null;
  const fakeElement = () => ({
    dataset: {},
    children: [],
    isConnected: true,
    setAttribute: noop,
    removeAttribute: noop,
    append(...nodes) { this.children.push(...nodes); },
    after: noop,
    replaceChildren(...nodes) { this.children = [...nodes]; },
    querySelector: () => null,
  });
  const field = Object.assign(fakeElement(), {
    id: "key",
    tagName: "INPUT",
    type: "text",
    value: "",
    readOnly: false,
    getAttribute: () => null,
    dispatchEvent(event) {
      dispatched.push(event);
      // The capture listener must see the redispatching guard; the field's own
      // input handler then runs exactly once to refresh its cue.
      documentListeners.input({ target: field, stopImmediatePropagation: noop });
      ownInputs += 1;
    },
  });
  const document = {
    body: fakeElement(),
    getElementById: (id) => id === "online-lock-note" ? note : null,
    querySelectorAll: () => [field],
    createElement: fakeElement,
    addEventListener: (type, handler) => { documentListeners[type] = handler; },
  };
  document.body.append = (element) => {
    if (element.id === "online-lock-note") note = element;
  };
  const window = {
    addEventListener: (type, handler) => { listeners[type] = handler; },
  };
  const previousNavigator = Object.getOwnPropertyDescriptor(globalThis, "navigator");
  Object.defineProperty(globalThis, "navigator", { configurable: true, value: { onLine: true } });
  try {
    const init = loadOnlineLockInit({
      __ENTROPYLAB_PREVIEW__: true,
      document,
      window,
      MutationObserver: undefined,
      hodlOnlineLockCreateState: createOnlineLockState,
      hodlOnlineLockIsOnline: isOnline,
      hodlOnlineLockIsMainnetKey: isMainnetPrivateKeyText,
      hodlOnlineLockDecision: lockDecision,
      hodlOnlineLockCreateModal: noop,
      hodlNetworkChoice: "testnet",
      hodlSelectedKeyNetwork: () => "testnet",
      hodlNetworkFamily: (network) => ["testnet", "signet", "regtest"].includes(network) ? "testnet" : "mainnet",
      hodlWalletResult: null,
      hodlKeys: [],
      hodlKeyManagerPending: [],
      hodlKeyManagerIgnored: [],
      hodlCommittedResults: new Set(),
      hodlSpAddresses: [],
      hodlBip47Addresses: [],
      hodlBip85Children: [],
      hodlConcealPrivateValues: () => { conceals += 1; },
      hodlClearSecretFields: () => { sharedWipes += 1; },
      hodlBindRecoveryEq: noop,
      hodlSyncKeyResultView: noop,
      setTimeout: noop,
      hodlTText: (text) => text,
    });
    init();
    assert.equal(sharedWipes, 0, "an empty boot must not wipe");

    // A form restore assigns the value without an input event. The load path
    // must nevertheless perform the complete clear-key cleanup.
    field.value = wif;
    listeners.load();

    assert.equal(field.value, "", "the restored mainnet WIF was not emptied");
    assert.equal(dispatched.length, 1, "the clear-key path did not dispatch exactly one input event");
    assert.equal(dispatched[0].type, "input");
    assert.equal(dispatched[0].bubbles, true);
    assert.equal(ownInputs, 1, "the field's own input handler did not run exactly once");
    assert.equal(conceals, 1, "the clear-key path did not run the conceal step exactly once");
    assert.equal(sharedWipes, 0, "clear-key incorrectly became the shared mainnet wipe");
    assert.ok(note, "the lock did not render its note");
    assert.ok(
      note.children.some((child) => child.dataset.onlineLock === "cleared"),
      "the restored clear-key field did not show the cleared notice",
    );
  } finally {
    if (previousNavigator) Object.defineProperty(globalThis, "navigator", previousNavigator);
    else delete globalThis.navigator;
  }
});

test("retained BIP-85 children count for reconnect relevance and the cleared notice", () => {
  const reconnect = (child) => {
    const listeners = {};
    let note = null;
    let wipes = 0;
    const fakeElement = () => ({
      dataset: {},
      children: [],
      isConnected: true,
      setAttribute: noop,
      removeAttribute: noop,
      append(...nodes) { this.children.push(...nodes); },
      after: noop,
      replaceChildren(...nodes) { this.children = [...nodes]; },
      querySelector: () => null,
    });
    const field = Object.assign(fakeElement(), {
      id: "bip85-key",
      tagName: "INPUT",
      type: "text",
      value: "",
      readOnly: false,
      getAttribute: () => null,
    });
    const document = {
      body: fakeElement(),
      getElementById: (id) => id === "online-lock-note" ? note : null,
      querySelectorAll: () => [field],
      createElement: fakeElement,
      addEventListener: noop,
    };
    document.body.append = (element) => {
      if (element.id === "online-lock-note") note = element;
    };
    const window = {
      addEventListener: (type, handler) => { listeners[type] = handler; },
    };
    const nav = { onLine: false };
    const previousNavigator = Object.getOwnPropertyDescriptor(globalThis, "navigator");
    Object.defineProperty(globalThis, "navigator", { configurable: true, value: nav });
    try {
      const init = loadOnlineLockInit({
        __ENTROPYLAB_PREVIEW__: true,
        document,
        window,
        MutationObserver: undefined,
        hodlOnlineLockCreateState: createOnlineLockState,
        hodlOnlineLockIsOnline: isOnline,
        hodlOnlineLockIsMainnetKey: isMainnetPrivateKeyText,
        hodlOnlineLockDecision: lockDecision,
        hodlOnlineLockCreateModal: noop,
        hodlNetworkChoice: "testnet",
        hodlSelectedKeyNetwork: () => "testnet",
        hodlNetworkFamily: (network) => ["testnet", "signet", "regtest"].includes(network) ? "testnet" : "mainnet",
        hodlWalletResult: null,
        hodlKeys: [],
        hodlKeyManagerPending: [],
        hodlKeyManagerIgnored: [],
        hodlCommittedResults: new Set(),
        hodlSpAddresses: [],
        hodlBip47Addresses: [],
        hodlBip85Children: [child],
        hodlConcealPrivateValues: noop,
        hodlClearSecretFields: () => {
          wipes += 1;
          child.result = null;
        },
        hodlSyncKeyResultView: noop,
        setTimeout: noop,
        hodlTText: (text) => text,
      });
      init();
      assert.equal(wipes, 0, "an offline boot must not wipe");
      nav.onLine = true;
      listeners.online();
    } finally {
      if (previousNavigator) Object.defineProperty(globalThis, "navigator", previousNavigator);
      else delete globalThis.navigator;
    }
    return {
      wipes,
      cleared: note?.children.some((childNode) => childNode.dataset.onlineLock === "cleared") ?? false,
    };
  };

  const mainnet = reconnect({ result: { network: "mainnet" } });
  assert.equal(mainnet.wipes, 1, "a retained mainnet BIP-85 child did not trigger the reconnect wipe");
  assert.equal(mainnet.cleared, true, "the retained BIP-85 child was wiped without the cleared notice");
  assert.equal(reconnect({ result: {} }).wipes, 1, "a BIP-85 child with missing network metadata must count as mainnet");
  assert.equal(reconnect({ result: { network: "unknown" } }).wipes, 1, "a BIP-85 child with unknown network metadata must count as mainnet");
  assert.equal(reconnect({ result: { network: "testnet" } }).wipes, 0, "a testnet-only BIP-85 child must stay unwiped");
  assert.equal(reconnect({ network: "testnet", result: {} }).wipes, 0, "the child state's testnet network was not honoured");
  assert.equal(reconnect({ isLab: true, result: null, network: "mainnet" }).wipes, 0, "a keyless BIP-85 bench is not a retained result");
});

test("the header's suppressed station sync leaves the picker untouched", () => {
  const listeners = {};
  const documentListeners = {};
  const fakeElement = () => ({
    dataset: {},
    isConnected: true,
    setAttribute: noop,
    removeAttribute: noop,
    append: noop,
    after: noop,
    replaceChildren: noop,
    querySelector: () => null,
  });
  const stationField = Object.assign(fakeElement(), {
    id: "sp-key",
    tagName: "INPUT",
    type: "text",
    value: "",
    readOnly: false,
    getAttribute: () => null,
  });
  const picker = { id: "sp-network", value: "mainnet" };
  const document = {
    body: fakeElement(),
    getElementById: (id) => id === "sp-network" ? picker : null,
    querySelectorAll: () => [stationField],
    createElement: fakeElement,
    addEventListener: (type, handler) => { documentListeners[type] = handler; },
  };
  const window = {
    addEventListener: (type, handler) => { listeners[type] = handler; },
  };
  const nav = { onLine: false };
  let wipes = 0;
  const previousNavigator = Object.getOwnPropertyDescriptor(globalThis, "navigator");
  Object.defineProperty(globalThis, "navigator", { configurable: true, value: nav });
  try {
    const init = loadOnlineLockInit({
      __ENTROPYLAB_PREVIEW__: true,
      document,
      window,
      MutationObserver: undefined,
      hodlJournalSuppressSettingAudit: true,
      hodlOnlineLockCreateState: createOnlineLockState,
      hodlOnlineLockIsOnline: isOnline,
      hodlOnlineLockIsMainnetKey: isMainnetPrivateKeyText,
      hodlOnlineLockDecision: lockDecision,
      hodlOnlineLockCreateModal: noop,
      hodlNetworkChoice: "testnet",
      hodlSelectedKeyNetwork: () => "testnet",
      hodlWalletResult: null,
      hodlKeys: [],
      hodlKeyManagerPending: [],
      hodlKeyManagerIgnored: [],
      hodlCommittedResults: new Set(),
      hodlConcealPrivateValues: noop,
      hodlClearSecretFields: () => { wipes += 1; },
      hodlBindRecoveryEq: noop,
      hodlSyncKeyResultView: noop,
      setTimeout: noop,
      hodlTText: (text) => text,
    });
    init();
    assert.equal(wipes, 0, "an offline boot must not wipe");

    // The header assigns its network and dispatches an untrusted change while
    // hodlJournalSuppressSettingAudit is true (the stub stays true here).
    picker.value = "mainnet";
    documentListeners.change({ target: picker, isTrusted: false });
    assert.equal(wipes, 0, "the offline header sync wiped");

    nav.onLine = true;
    listeners.online();
    // An empty station field is mainnet-relevant only after a user choice.
    // Recording the header sync would enter the active state and wipe here.
    assert.equal(wipes, 0, "the header sync chose #sp-network and caused a reconnect wipe");
  } finally {
    if (previousNavigator) Object.defineProperty(globalThis, "navigator", previousNavigator);
    else delete globalThis.navigator;
  }
});

test("PSBT Inspector state counts for the online wipe's cleared notice", () => {
  const cases = [
    ["#psbt-text", { text: "pasted PSBT" }, true],
    ["hodlPsbtLast", { last: { rvalues: ["deadbeef"] } }, true],
    ["hodlPsbtPriv", { priv: { session: true } }, true],
    ["no Inspector state", {}, false],
  ];
  for (const [label, fixture, expectedNotice] of cases) {
    const listeners = {};
    let note = null;
    const fakeElement = () => ({
      dataset: {},
      children: [],
      isConnected: true,
      setAttribute: noop,
      append(...nodes) { this.children.push(...nodes); },
      after: noop,
      replaceChildren(...nodes) { this.children = [...nodes]; },
      querySelector: () => null,
    });
    const psbtText = { value: fixture.text ?? "" };
    const document = {
      body: fakeElement(),
      getElementById: (id) => {
        if (id === "psbt-text") return psbtText;
        return id === "online-lock-note" ? note : null;
      },
      querySelectorAll: () => [],
      createElement: fakeElement,
      addEventListener: noop,
    };
    document.body.append = (element) => {
      if (element.id === "online-lock-note") note = element;
    };
    const window = {
      addEventListener: (type, handler) => { listeners[type] = handler; },
    };
    const nav = { onLine: false };
    let wipes = 0;
    const previousNavigator = Object.getOwnPropertyDescriptor(globalThis, "navigator");
    Object.defineProperty(globalThis, "navigator", { configurable: true, value: nav });
    try {
      const init = loadOnlineLockInit({
        __ENTROPYLAB_PREVIEW__: true,
        document,
        window,
        MutationObserver: undefined,
        hodlOnlineLockCreateState: createOnlineLockState,
        hodlOnlineLockIsOnline: isOnline,
        hodlOnlineLockIsMainnetKey: isMainnetPrivateKeyText,
        hodlOnlineLockDecision: lockDecision,
        hodlOnlineLockCreateModal: noop,
        hodlNetworkChoice: "mainnet",
        hodlSelectedKeyNetwork: () => "mainnet",
        hodlWalletResult: null,
        hodlKeys: [],
        hodlKeyManagerPending: [],
        hodlKeyManagerIgnored: [],
        hodlCommittedResults: new Set(),
        hodlPsbtLast: fixture.last ?? null,
        hodlPsbtPriv: fixture.priv ?? null,
        hodlConcealPrivateValues: noop,
        hodlClearSecretFields: () => {
          wipes += 1;
          psbtText.value = "";
        },
        hodlBindRecoveryEq: noop,
        hodlSyncKeyResultView: noop,
        setTimeout: noop,
        hodlTText: (text) => text,
      });
      init();
      assert.equal(wipes, 0, `${label}: an offline boot must not wipe`);

      nav.onLine = true;
      listeners.online();

      assert.equal(wipes, 1, `${label}: the mainnet reconnect did not run the shared wipe`);
      assert.ok(note, `${label}: the lock did not render its note`);
      assert.equal(
        note.children.some((child) => child.dataset.onlineLock === "cleared"),
        expectedNotice,
        `${label}: the cleared notice did not follow the Inspector state`,
      );
    } finally {
      if (previousNavigator) Object.defineProperty(globalThis, "navigator", previousNavigator);
      else delete globalThis.navigator;
    }
  }
});
