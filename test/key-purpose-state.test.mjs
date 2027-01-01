// The purpose toggle commits one consistent result to the same key only after
// success. Failure, cancellation, deletion or switching keys must leave the
// previous result/settings and other keys alone. Cryptographic outputs are
// covered independently in key-purpose-match.test.mjs and the browser suite.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";
import {
  KEY_VAULT_FORMAT,
  KEY_VAULT_VERSION,
  parseKeyVault,
  serializeKeyVault,
} from "../src/js/keymanager.js";

const source = readFileSync(new URL("../src/js/app.js", import.meta.url), "utf8");
const extract = (name) => {
  const match = source.match(new RegExp(`^(?:async )?function ${name}\\([^]*?^}`, "m"));
  assert.ok(match, name);
  return match[0];
};
const clone = value => JSON.parse(JSON.stringify(value));
function harness() {
  const previous = { eligible: true, accounts: [{ accountPath: "m/100/0'/3'" }], masterIdentity: "root-A" };
  const state = { id: 7, name: "Personal key", accountId: "bip86", fields: { derivationPath: "m/100/0'/3'/0/7" }, result: previous };
  const other = { id: 8, fields: { derivationPath: "m/42'/0'/0'/0/0" }, result: { masterIdentity: "root-B" } };
  let resolve, reject, calls = [], restored = 0, disposed = 0, captured = 0;
  const pending = new Promise((yes, no) => { resolve = yes; reject = no; });
  const control = { cancelled: false };
  const context = vm.createContext({
    hodlKeys: [state, other], hodlActiveKey: 0, hodlWalletResult: previous,
    hodlDerivationGeneration: 0, hodlActiveDerivation: control,
    hodlCommittedResults: new Set([previous]), hodlWalletDatBirthday: "now",
    HodlDerivationCancelledError: class extends Error {},
    hodlCanMatchPurpose: wallet => Boolean(wallet?.eligible),
    hodlParseCustomDerivationPath: () => ({ components: [{ index: 100, hardened: false }] }),
    hodlWalletWithPurposeMatch: async (wallet, enabled, original, tracker) => {
      calls.push({ wallet, enabled, original: clone(original), tracker });
      tracker.step();
      return pending;
    },
    hodlRestoreKey: () => { restored++; },
    hodlJournalCaptureDerivedKey: () => { captured++; },
    hodlDisposeDroppedWallets: () => { disposed++; },
    hodlErrorSpecFrom: error => ({ raw: error.message }),
    hodlFormatErrorSpec: spec => spec?.raw || "",
    hodlSetWorkspaceError() {},
  });
  vm.runInContext(["hodlAssertDerivationActive", "hodlApplyPurposeMatch"].map(extract).join("\n"), context);
  const progress = { setTotal() {}, step() {} };
  return { context, state, other, previous, control, resolve, reject, calls, start: enabled => context.hodlApplyPurposeMatch(state, enabled, progress), counters: () => ({ restored, disposed, captured }) };
}

test("purpose changes commit atomically to the existing key without changing another key", async () => {
  const ui = harness(), before = clone(ui.state), otherBefore = clone(ui.other), operation = ui.start(true);
  assert.deepEqual(clone(ui.state), before, "settings moved while the old keys were still shown");
  assert.equal(ui.context.hodlWalletResult, ui.previous);
  const replacement = { ...ui.previous, purposeMatch: true, originalPurpose: { index: 100, hardened: false }, accounts: [{ accountPath: "m/86'/0'/3'" }] };
  ui.resolve(replacement);
  assert.equal(await operation, true);
  assert.equal(ui.context.hodlKeys[0], ui.state);
  assert.equal(ui.state.id, 7);
  assert.equal(ui.state.name, "Personal key");
  assert.equal(ui.state.accountId, "bip86");
  assert.equal(ui.state.result, replacement);
  assert.equal(ui.context.hodlWalletResult, replacement);
  assert.ok(ui.context.hodlCommittedResults.has(replacement));
  assert.equal(ui.context.hodlWalletDatBirthday, "now", "purpose matching changed another export's birthday preference");
  assert.deepEqual(clone(ui.other), otherBefore);
  assert.deepEqual(ui.counters(), { restored: 1, disposed: 1, captured: 0 }, "purpose matching must not create a duplicate Journal record");
});

test("unchecking uses the remembered original even though the live path is standard", async () => {
  const ui = harness();
  ui.previous.purposeMatch = true;
  ui.previous.originalPurpose = { index: 100, hardened: false };
  ui.previous.accounts[0].accountPath = "m/86'/0'/3'";
  ui.context.hodlParseCustomDerivationPath = () => { throw new Error("must use saved original"); };
  const operation = ui.start(false);
  assert.deepEqual(ui.calls[0].original, { index: 100, hardened: false });
  assert.equal(ui.calls[0].enabled, false);
  ui.resolve({ ...ui.previous, purposeMatch: false });
  assert.equal(await operation, true);
});

test("failed derivation leaves the previous result, script and path usable", async () => {
  const ui = harness(), fields = clone(ui.state.fields), operation = ui.start(true);
  ui.reject(new Error("fixture derivation failed"));
  assert.equal(await operation, false);
  assert.equal(ui.state.result, ui.previous);
  assert.equal(ui.context.hodlWalletResult, ui.previous);
  assert.deepEqual(clone(ui.state.fields), fields);
  assert.equal(ui.state.accountId, "bip86");
  assert.ok(ui.state.errorSpec);
  assert.deepEqual(ui.counters(), { restored: 0, disposed: 0, captured: 0 });
});

for (const reason of ["cancel", "generation", "switch", "delete", "replace"]) test(`${reason} during purpose derivation cannot commit stale results`, async () => {
  const ui = harness(), operation = ui.start(true), fields = clone(ui.state.fields);
  if (reason === "cancel") ui.control.cancelled = true;
  if (reason === "generation") ui.context.hodlDerivationGeneration++;
  if (reason === "switch") ui.context.hodlActiveKey = 1;
  if (reason === "delete") ui.context.hodlKeys.splice(0, 1);
  if (reason === "replace") ui.state.result = { masterIdentity: "new-result" };
  const current = ui.state.result;
  assert.throws(() => ui.calls[0].tracker.step(), ui.context.HodlDerivationCancelledError);
  ui.resolve({ purposeMatch: true });
  await assert.rejects(operation, ui.context.HodlDerivationCancelledError);
  assert.equal(ui.state.result, current);
  assert.equal(ui.context.hodlWalletResult, ui.previous);
  assert.deepEqual(clone(ui.state.fields), fields);
  assert.deepEqual(ui.counters(), { restored: 0, disposed: 0, captured: 0 });
});

test("unsupported sources and the input station never invoke purpose derivation", async () => {
  for (const lab of [false, true]) {
    const ui = harness();
    ui.state.isLab = lab;
    ui.previous.eligible = lab;
    assert.equal(await ui.start(true), false);
    assert.equal(ui.calls.length, 0);
    assert.equal(ui.state.result, ui.previous);
  }
});

test("ordinary derivation completion unlocks the result controls after clearing the active run", async () => {
  const states = [], context = vm.createContext({
    document: { getElementById: () => null }, hodlActiveDerivation: null,
    hodlJournalGeneration: 0, hodlJournalLog() {},
    hodlDerivationProgressTimers: {}, setTimeout: () => 1,
    hodlDerivationPause: async () => {},
    hodlCreateDerivationTracker: () => ({ complete() {} }),
    hodlResetDerivationProgress() {}, hodlSetDerivationButtonState() {},
    hodlSyncDeriveButton() {}, hodlSyncMsigDeriveButton() {}, hodlSettleDerivationKeys() {},
    hodlKeyManagerSyncDerivationUI() {},
    hodlSyncPurposeMatchControls: () => states.push(Boolean(context.hodlActiveDerivation)),
    HodlDerivationCancelledError: class extends Error {},
  });
  vm.runInContext(extract("hodlDeriveWithProgress"), context);
  await context.hodlDeriveWithProgress("key", async () => true);
  assert.equal(context.hodlActiveDerivation, null);
  assert.equal(states.at(-1), false, "result controls never learned that derivation finished");
});

test("invalidating a running Key Station derivation cancels it and clears the active run", async () => {
  const previous = { masterIdentity: "root-A" };
  const state = { id: 7, isLab: true, result: previous, reveal: true };
  const buttonStates = [], logNames = [];
  let markStarted, release;
  const started = new Promise((resolve) => { markStarted = resolve; });
  const gate = new Promise((resolve) => { release = resolve; });
  const context = vm.createContext({
    document: { getElementById: () => null },
    hodlKeys: [state],
    hodlActiveKey: 0,
    hodlWalletResult: previous,
    hodlRevealPrivate: true,
    hodlOutEl: { innerHTML: "derived" },
    hodlActiveDerivation: null,
    hodlJournalGeneration: 0,
    hodlJournalLog: (name) => logNames.push(name),
    hodlDerivationProgressTimers: {},
    setTimeout: () => 1,
    hodlDerivationPause: async () => {},
    hodlCreateDerivationTracker: () => ({ complete() {} }),
    hodlResetDerivationProgress() {},
    hodlSetDerivationButtonState: (kind, value) => buttonStates.push([kind, value]),
    hodlSyncDeriveButton() {},
    hodlSyncMsigDeriveButton() {},
    hodlSettleDerivationKeys() {},
    hodlKeyManagerSyncDerivationUI() {},
    hodlSyncPurposeMatchControls() {},
    hodlDisposeDroppedWallets() {},
    HodlDerivationCancelledError: class extends Error {},
  });
  vm.runInContext(["hodlDeriveWithProgress", "hodlInvalidateLiveKeyResult", "hodlStopDerivation"].map(extract).join("\n"), context);
  const operation = context.hodlDeriveWithProgress("key", async () => {
    markStarted();
    await gate;
    return true;
  });
  await started;
  const control = context.hodlActiveDerivation;
  assert.ok(control);
  assert.equal(control.kind, "key");
  assert.equal(control.cancelled, false);

  // Neither test file has the real panel input listener, so call the same
  // invalidation entry point that the coin-type input handler calls.
  context.hodlInvalidateLiveKeyResult();
  assert.equal(control.cancelled, true);
  assert.deepEqual(buttonStates.at(-1), ["key", "stopping"]);
  assert.equal(state.result, null);
  assert.equal(context.hodlWalletResult, null);

  release();
  await operation;
  assert.deepEqual(logNames, ["derive-start", "derive-cancel"]);
  assert.equal(context.hodlActiveDerivation, null);
});

// Saved purpose-switch persistence. The wallet boundary is deterministic:
// cryptographic purpose replacement and its BIP address vectors are pinned in
// key-purpose-match.test.mjs. These tests execute the real commit, derive-plan,
// imported-state and key-vault functions.
const WORDS = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const DEFAULT_PATH = "m/84'/0'/0'";
const CUSTOM_PATH = "m/99'/0'/0'";
const PURPOSES = { bip44: 44, bip49: 49, bip84: 84, bip86: 86 };
const SCRIPT_IDS = Object.keys(PURPOSES);
const STANDARD_PATHS = Object.fromEntries(SCRIPT_IDS.map((id) => [id, `m/${PURPOSES[id]}'/0'/0'`]));
const literalPaths = (path) => Object.fromEntries(SCRIPT_IDS.map((id) => [id, path]));
const own = (object, field) => Object.prototype.hasOwnProperty.call(object, field);

function parsePath(path) {
  return {
    path,
    originPath: path.slice(2).replaceAll("'", "h"),
    components: path.slice(2).split("/").map((token) => ({
      index: Number(token.endsWith("'") ? token.slice(0, -1) : token),
      hardened: token.endsWith("'"),
    })),
  };
}

function fieldsFor(path) {
  const purpose = parsePath(path).components[0];
  return {
    seed: WORDS,
    network: "mainnet",
    derivationAccountPath: path,
    derivationPath: `${path}/0/0`,
    purpose: `${purpose.index}${purpose.hardened ? "'" : ""}`,
    purposeHarden: purpose.hardened,
  };
}

function makeWallet(paths, extra = {}) {
  return {
    kind: "hd",
    network: "mainnet",
    coinType: 0,
    masterIdentity: "fixture-root",
    masterFingerprint: "73c5da0a",
    accounts: SCRIPT_IDS.map((id) => {
      const accountPath = paths[id];
      return {
        def: { id },
        accountPath,
        accountIndex: 0,
        branchStart: 0,
        branchRange: 1,
        branchHardened: false,
        addressHardened: false,
        addressBranches: [{ branch: 0, rows: [{ index: 0, path: `${accountPath}/0/0` }] }],
      };
    }),
    ...extra,
  };
}

function derivedWallet(plan, canMatch) {
  const originalPurpose = parsePath(plan.accountPath).components[0];
  if (canMatch && plan.matchPurpose) {
    const suffix = plan.accountPath.replace(/^m\/[^/]+/, "");
    return makeWallet(
      Object.fromEntries(SCRIPT_IDS.map((id) => [id, `m/${PURPOSES[id]}'${suffix}`])),
      { purposeMatch: true, originalPurpose },
    );
  }
  return makeWallet(literalPaths(plan.accountPath), { purposeMatch: false });
}

function toggledWallet(previous, enabled, original) {
  const originalPurpose = previous.originalPurpose ?? original;
  const suffix = previous.accounts[0].accountPath.replace(/^m\/[^/]+/, "");
  if (enabled) {
    return makeWallet(
      Object.fromEntries(SCRIPT_IDS.map((id) => [id, `m/${PURPOSES[id]}'${suffix}`])),
      { purposeMatch: true, originalPurpose },
    );
  }
  const path = `m/${originalPurpose.index}${originalPurpose.hardened ? "'" : ""}${suffix}`;
  return makeWallet(literalPaths(path), { purposeMatch: false, originalPurpose });
}

function savedChoiceHarness(path = DEFAULT_PATH) {
  const state = {
    id: 7,
    number: 1,
    name: "Saved key",
    createdAt: "2026-01-01T00:00:00.000Z",
    mode: "seed",
    accountId: "bip84",
    isLab: false,
    fields: fieldsFor(path),
    result: null,
    needsDerivation: true,
    error: "",
  };
  const progress = { setTotal() {}, step() {} };
  const errors = [];
  const input = { value: "", dataset: {} };
  let context, scriptType = "bip84", lastPlan = null, planCoinType = 0, planNetwork = "mainnet", walletBuilds = 0, commits = 0;
  const current = () => context.hodlKeys[context.hodlActiveKey];
  const selectedAccount = () => current().result?.accounts.find((account) => account.def.id === scriptType);
  const syncSelected = () => context.hodlSyncPurposeMatchPath(current(), selectedAccount());

  context = vm.createContext({
    hodlKeys: [state],
    hodlActiveKey: 0,
    hodlWalletResult: null,
    hodlDerivationGeneration: 0,
    hodlActiveDerivation: {},
    hodlCommittedResults: new Set(),
    hodlWalletDatBirthday: "genesis",
    hodlKeyManagerPending: [],
    hodlJournalGeneration: 0,
    hodlKeyMode: "seed",
    hodlSeedMethod: "words",
    hodlNetworkChoice: "mainnet",
    hodlNetworkNames: { mainnet: "mainnet", testnet: "testnet", signet: "signet", regtest: "regtest" },
    hodlRevealPrivate: true,
    hodlOutEl: { innerHTML: "" },
    HodlDerivationCancelledError: class extends Error {},
    document: { getElementById: (id) => id === "derivation-path" ? input : null },
    hodlAssertDerivationActive() {},
    hodlSetWorkspaceError: (kind, spec) => { if (spec) errors.push(spec); },
    hodlErrorSpecFrom: (error) => ({ raw: error.message, ...error.hodlSpec }),
    hodlTText: (text, vars) => String(text).replace(/\{(\w+)\}/g, (match, key) => String(vars?.[key] ?? match)),
    hodlFormatErrorSpec: (spec) => spec?.raw || "",
    hodlBrainHdActive: () => false,
    hodlThrowIfPassphraseRefused() {},
    hodlReadDerivationPlan: () => {
      const accountPath = current().fields.derivationAccountPath;
      const purpose = parsePath(accountPath).components[0];
      lastPlan = {
        accountPath,
        originPath: parsePath(accountPath).originPath,
        coinType: planCoinType,
        network: planNetwork,
        purpose: purpose.index,
        accountIndex: 0,
        hardening: { purpose: purpose.hardened, coinType: true, account: true, branch: false, address: false },
      };
      return lastPlan;
    },
    hodlReadCoinType: () => 0,
    hodlNetworkFromCoinType: () => "mainnet",
    hodlNetworkFamily: (network) => network === "mainnet" ? "mainnet" : "testnet",
    hodlReadAddressWindow: () => ({ start: 0, range: 1 }),
    hodlReadBranchWindow: () => ({ start: 0, range: 1 }),
    hodlPassphraseFieldBytes: () => "",
    hodlSelectedScriptType: () => scriptType,
    hodlSetSelectedScriptType: (id) => { scriptType = id; },
    hodlScriptDefinition: (id) => ({ purpose: PURPOSES[id] }),
    hodlDefaultHardening: () => ({ purpose: true, coinType: true, account: true, branch: false, address: false }),
    hodlPassphraseBip39Enabled: () => false,
    hodlSecureSeedApplies: () => false,
    hodlSelectedSeedInput: () => ({ value: WORDS, extended: false }),
    hodlTargetWordCount: WORDS.split(" ").length,
    hodlValidateTargetMnemonic: () => ({ words: WORDS.split(" ") }),
    hodlThrowIfFailed() {},
    hodlMnemonicWalletWithProgress: async (...args) => {
      walletBuilds += 1;
      return { ...derivedWallet(args.at(-1), true), network: args[2] };
    },
    hodlConfirmKeyFingerprint: async () => true,
    hodlKeyManagerDecideCommit: async () => ({ kind: "append" }),
    hodlCaptureKey() {},
    hodlSnapshotKeySummary() {},
    hodlCommitDerivedKey: () => {
      commits += 1;
      current().result = context.hodlWalletResult;
      current().needsDerivation = false;
      syncSelected();
    },
    hodlJournalLog() {},
    hodlDisposeDroppedWallets() {},
    hodlFocusWalletResult() {},
    hodlCanMatchPurpose: (wallet) => Boolean(wallet?.kind === "hd"),
    hodlWalletWithPurposeMatch: async (wallet, enabled, original, tracker) => {
      tracker.step();
      return toggledWallet(wallet, enabled, original);
    },
    hodlRestoreKey: () => syncSelected(),
    hodlParseCustomDerivationPath: parsePath,
    hodlAccountAddressBranches: (account) => account.addressBranches,
    hodlDerivationPathDisplay: (accountPath) => `${accountPath}/0/0`,
    hodlPathComponent: (index, hardened) => `${index}${hardened ? "'" : ""}`,
    hodlSetAdvancedDerivationIndex() {},
    hodlPaintKeySummary() {},
  });
  vm.runInContext(
    ["hodlApplyPurposeMatch", "hodlSyncPurposeMatchPath", "hodlError", "hodlCalculateKey"].map(extract).join("\n"),
    context,
  );

  return {
    context,
    state,
    current,
    errors,
    builds: () => walletBuilds,
    commits: () => commits,
    setPlan: (coinType, network) => { planCoinType = coinType; planNetwork = network; },
    calculate: (options = {}) => context.hodlCalculateKey(progress, "derive", options),
    fields: () => current().fields,
    paths: () => Object.fromEntries(current().result.accounts.map((account) => [account.def.id, account.accountPath])),
    derive: async () => {
      const ok = await context.hodlCalculateKey(progress);
      assert.equal(ok, true, errors.map((error) => error.raw).join("\n"));
    },
    toggle: async (enabled) => {
      const ok = await context.hodlApplyPurposeMatch(current(), enabled, progress);
      assert.equal(ok, true, errors.map((error) => error.raw).join("\n"));
    },
    lookAt: (id) => {
      scriptType = id;
      current().accountId = id;
      syncSelected();
    },
    use: (next) => {
      context.hodlKeys = [next];
      context.hodlActiveKey = 0;
      context.hodlWalletResult = next.result;
      scriptType = next.accountId || "bip84";
    },
  };
}

function importedState(entry) {
  const context = vm.createContext({
    hodlNextKeyId: 100,
    hodlNextKeyNumber: 100,
    hodlNewKeyState: (name, id, number) => ({ name, id, number, fields: {}, createdAt: "new" }),
    hodlKeyColor: () => "fixture-color",
    hodlStoredPassphraseBytes: () => "",
  });
  vm.runInContext(extract("hodlKeyManagerImportedState"), context);
  return context.hodlKeyManagerImportedState(entry);
}

function vaultRestore(state) {
  return importedState(parseKeyVault(serializeKeyVault([state])).keys[0]);
}

// The note stub identifies the non-standard-path note by its unique {types}
// variable and gives every other note a fixture key. The formatting stub emits
// a machine token into the sheet so the tests never pin wording or presentation.
const NONSTANDARD_PATH_KEY = "note.nonStandardPath";
const FAR_PATH_KEY = "note.farPath";
const SCRIPT_LABELS = { bip44: "Legacy", bip49: "Nested SegWit", bip84: "Native SegWit", bip86: "Taproot" };
const optionalExtract = (name) => source.match(new RegExp(`^(?:async )?function ${name}\\([^]*?^}`, "m"))?.[0] || "";

function noteHarness() {
  const formatted = [];
  const context = vm.createContext({
    hodlScriptTypes: SCRIPT_IDS.map((id) => ({ id, purpose: PURPOSES[id], label: SCRIPT_LABELS[id] })),
    hodlT: (text) => text,
    hodlTAttr: (text) => text,
    hodlEscapeHtml: (text) => String(text),
    hodlPathComponent: (index, hardened) => `${index}${hardened ? "'" : ""}`,
    hodlOriginPathComponent: (index, hardened) => `${index}${hardened ? "h" : ""}`,
    hodlNote: (text, vars = {}) => ({
      text,
      vars,
      key: (vars && Object.hasOwn(vars, "types")) ? NONSTANDARD_PATH_KEY : (vars && Object.hasOwn(vars, "index")) ? FAR_PATH_KEY : "note.fixture",
    }),
    hodlNoteKey: (note) => note?.key,
    hodlFormatNote: (note) => {
      formatted.push(note);
      if (context.hodlNoteKey(note) === NONSTANDARD_PATH_KEY) return `NONSTANDARD[${note.vars.types}]`;
      if (context.hodlNoteKey(note) === FAR_PATH_KEY) return `FAR[${note.vars.account ?? "none"}:${note.vars.index}]`;
      return context.hodlNoteKey(note);
    },
    hodlResultHasSeed: () => false,
    hodlResultHasRoot: () => false,
    hodlResultHasImportedPrivate: () => false,
    hodlAccountHasPrivate: () => false,
    hodlSheetPrivateLine: () => {},
    hodlDisplayDerivationPath: (path) => path,
    hodlAddressBranchLabel: (branch) => String(branch),
    hodlSheetAddressRows: () => {},
    hodlSheetWifRows: () => {},
  });
  const recovery = source.match(/^var hodlRecoverySheetText = function\([^]*?^\};/m);
  assert.ok(recovery, "hodlRecoverySheetText");
  const required = [
    "hodlParseCustomDerivationPath",
    "hodlAccountAddressBranches",
    "hodlScriptDefinition",
    "hodlScriptUiLabel",
    "hodlWalletMessages",
    "hodlSheetWarnings",
  ].map(extract);
  const added = ["hodlAccountOnStandardPath", "hodlNonStandardPathWarning", "hodlFarPathWarning"].map(optionalExtract);
  vm.runInContext([...required, ...added, recovery[0]].join("\n"), context);
  return {
    context,
    formatted,
    keyOf: (note) => context.hodlNoteKey(note),
    nonStandard: () => formatted.filter((note) => context.hodlNoteKey(note) === NONSTANDARD_PATH_KEY),
    far: () => formatted.filter((note) => context.hodlNoteKey(note) === FAR_PATH_KEY),
    reset: () => { formatted.length = 0; },
  };
}

function noteWallet(paths, extra = {}) {
  const wallet = makeWallet(paths, { warnings: [], notes: [], ...extra });
  for (const account of wallet.accounts) {
    const purpose = parsePath(account.accountPath).components[0];
    Object.assign(account.def, {
      label: account.def.id,
      bip: account.def.id,
      beginner: "",
      purpose: purpose?.index ?? 0,
      purposeHardened: purpose?.hardened ?? true,
    });
    Object.assign(account, { primaryPublicLabel: "public", primaryPublic: `public-${account.def.id}` });
  }
  return wallet;
}

function standardNoteWallet(network = "mainnet") {
  const coinType = network === "mainnet" ? 0 : 1;
  return noteWallet(Object.fromEntries(SCRIPT_IDS.map((id) => [id, `m/${PURPOSES[id]}'/${coinType}'/0'`])), { network });
}

function farNoteWallet(account = 0, index = 0) {
  const wallet = standardNoteWallet();
  for (const item of wallet.accounts) {
    // accountIndex deliberately remains 0: the rule must read the parsed path.
    item.accountPath = `m/${PURPOSES[item.def.id]}'/0'/${account}'`;
    // Unsorted rows across both branches pin the smallest displayed index.
    item.addressBranches = [
      { branch: 0, rows: [{ index: index + 2 }, { index }] },
      { branch: 1, rows: [{ index: index + 1 }] },
    ];
  }
  return wallet;
}

function ruleAccount(id, path, overrides = {}) {
  return {
    // Deliberately wrong used-purpose: the rule must use the type's own BIP
    // purpose from hodlScriptDefinition, not account.def.purpose.
    def: { id, purpose: 999 },
    accountPath: path,
    accountIndex: 7,
    branchHardened: false,
    addressHardened: false,
    addressBranches: [
      { branch: 0, rows: [{ index: 5000 }] },
      { branch: 1, rows: [{ index: 5000 }] },
    ],
    ...overrides,
  };
}

test("the standard-path rule accepts only each type's own BIP path and rejects every single departure", () => {
  const ui = noteHarness();
  // The real key view must emit the path warning for an off-path wallet;
  // the assertions below then exercise the path rule directly.
  ui.context.hodlWalletMessages(noteWallet(literalPaths(DEFAULT_PATH)), "wallet");
  assert.equal(ui.nonStandard().length, 1, "the current key view does not warn about the non-standard address types");
  ui.reset();

  const rule = ui.context.hodlAccountOnStandardPath;
  assert.equal(typeof rule, "function");
  for (const network of ["mainnet", "testnet", "signet", "regtest"]) {
    const coinType = network === "mainnet" ? 0 : 1;
    for (const id of SCRIPT_IDS) {
      // Any hardened account number and any starting address index are fine;
      // branches 0 and 1 are both standard.
      const account = ruleAccount(id, `m/${PURPOSES[id]}'/${coinType}'/2147483647'`);
      assert.equal(rule(account, network), true, `${id} on ${network}`);
    }
  }

  const standard = "m/84'/0'/0'";
  const departures = [
    ["another type's purpose", ruleAccount("bip84", "m/44'/0'/0'"), "mainnet"],
    ["purpose 99", ruleAccount("bip84", "m/99'/0'/0'"), "mainnet"],
    ["an unhardened purpose", ruleAccount("bip84", "m/84/0'/0'"), "mainnet"],
    ["an unhardened coin type", ruleAccount("bip84", "m/84'/0/0'"), "mainnet"],
    ["an unhardened account", ruleAccount("bip84", "m/84'/0'/0"), "mainnet"],
    ["coin 1 on mainnet", ruleAccount("bip84", "m/84'/1'/0'"), "mainnet"],
    ["coin 0 on testnet", ruleAccount("bip84", "m/84'/0'/0'"), "testnet"],
    ["a two-step account path", ruleAccount("bip84", "m/84'/0'"), "mainnet"],
    ["a four-step account path", ruleAccount("bip84", "m/84'/0'/0'/0'"), "mainnet"],
    ["a hardened branch", ruleAccount("bip84", standard, { branchHardened: true }), "mainnet"],
    ["a hardened address index", ruleAccount("bip84", standard, { addressHardened: true }), "mainnet"],
    ["branches starting at 2", ruleAccount("bip84", standard, { addressBranches: [{ branch: 2, rows: [] }, { branch: 3, rows: [] }] }), "mainnet"],
    ["branches 1-2", ruleAccount("bip84", standard, { addressBranches: [{ branch: 1, rows: [] }, { branch: 2, rows: [] }] }), "mainnet"],
    ["a malformed path", ruleAccount("bip84", "84'/0'/0'"), "mainnet"],
  ];
  for (const [name, account, network] of departures) assert.equal(rule(account, network), false, name);
});

test("unknown hardening and an empty address-branch list are not standard", () => {
  const rule = noteHarness().context.hodlAccountOnStandardPath;
  const standard = "m/84'/0'/0'";
  const account = ruleAccount("bip84", standard);
  assert.equal(rule(account, "mainnet"), true, "both flags false with branches 0 and 1");

  for (const field of ["branchHardened", "addressHardened"]) {
    const missing = ruleAccount("bip84", standard);
    delete missing[field];
    const candidates = [
      ["missing", missing],
      ["undefined", ruleAccount("bip84", standard, { [field]: undefined })],
      ["null", ruleAccount("bip84", standard, { [field]: null })],
    ];
    for (const [name, candidate] of candidates) {
      assert.equal(rule(candidate, "mainnet"), false, `${field} ${name}`);
    }
  }

  const empty = ruleAccount("bip84", standard, {
    addressBranches: [],
    receive: [],
    change: [],
    receiveDescriptor: null,
    changeDescriptor: null,
  });
  assert.equal(rule(empty, "mainnet"), false, "no receive/change rows or descriptors");
});

test("the key view recomputes the note across the purpose switch without storing it", async () => {
  const ui = savedChoiceHarness(), notes = noteHarness();
  await ui.derive();
  notes.context.hodlWalletMessages(ui.current().result, "wallet");
  assert.equal(notes.nonStandard().length, 0, "a default purpose-matched key must not carry the note");

  await ui.toggle(false);
  assert.deepEqual(ui.paths(), literalPaths(DEFAULT_PATH));
  const result = ui.current().result, warningsBefore = result.warnings;
  const exportedBefore = serializeKeyVault([ui.current()]);
  notes.reset();
  notes.context.hodlWalletMessages(result, "wallet");
  assert.equal(notes.nonStandard().length, 1);
  assert.equal(notes.keyOf(notes.formatted[0]), NONSTANDARD_PATH_KEY);
  const note = notes.nonStandard()[0];
  assert.equal(note.vars.types, "Legacy, Nested SegWit, Taproot");
  assert.ok(!note.vars.types.split(", ").includes("Native SegWit"));
  assert.equal(result.warnings, warningsBefore, "drawing the note stored it in wallet.warnings");
  assert.equal(serializeKeyVault([ui.current()]), exportedBefore, "drawing the note changed the key-file export");

  await ui.toggle(true);
  notes.reset();
  notes.context.hodlWalletMessages(ui.current().result, "wallet");
  assert.equal(notes.nonStandard().length, 0, "a stored copy would remain stale after matching is restored");

  await ui.toggle(false);
  notes.reset();
  notes.context.hodlWalletMessages(ui.current().result, "wallet");
  assert.equal(notes.nonStandard().length, 1, "the note must be computed again from the new result");
});

test("an unhardened account step names all four types ahead of the passphrase warning", () => {
  const notes = noteHarness();
  const paths = Object.fromEntries(SCRIPT_IDS.map((id) => [id, `m/${PURPOSES[id]}'/0'/0`]));
  const wallet = noteWallet(paths, { passphraseUsed: true });
  notes.context.hodlWalletMessages(wallet, "wallet");
  assert.equal(notes.formatted.length, 2);
  assert.equal(notes.nonStandard().length, 1, "four affected types must still produce only one note");
  assert.equal(notes.nonStandard()[0].vars.types, "Legacy, Nested SegWit, Native SegWit, Taproot");
  assert.equal(notes.keyOf(notes.formatted[0]), NONSTANDARD_PATH_KEY, "the path note must be first");
  assert.notEqual(notes.keyOf(notes.formatted[1]), NONSTANDARD_PATH_KEY, "the passphrase warning must follow it");

  wallet.passphraseUsed = false;
  notes.reset();
  notes.context.hodlWalletMessages(wallet, "wallet");
  assert.equal(notes.formatted.length, 1);
  assert.equal(notes.keyOf(notes.formatted[0]), NONSTANDARD_PATH_KEY);
});

test("only root-derived HD results gain the non-standard-path note", () => {
  const notes = noteHarness(), offPath = noteWallet(literalPaths(DEFAULT_PATH), { rootNode: {}, entropy: null });
  // A master private key without words and a missing rootNode field keep the
  // note; the exclusions below cover a master public key, imported results and
  // other kinds.
  notes.context.hodlWalletMessages(offPath, "wallet");
  assert.equal(notes.nonStandard().length, 1);
  assert.equal(notes.nonStandard()[0].vars.types, "Legacy, Nested SegWit, Taproot");

  const withoutRootNode = noteWallet(literalPaths(DEFAULT_PATH));
  notes.reset();
  notes.context.hodlWalletMessages(withoutRootNode, "wallet");
  assert.equal(notes.nonStandard().length, 1);

  const masterPublic = noteWallet(literalPaths(DEFAULT_PATH), { rootNode: null });
  notes.reset();
  notes.context.hodlWalletMessages(masterPublic, "wallet");
  assert.equal(notes.nonStandard().length, 0, "master public key");
  const sheet = notes.context.hodlRecoverySheetText(masterPublic, false, null, true);
  assert.ok(!sheet.includes("NONSTANDARD["), "master public key recovery sheet");

  const imported = noteWallet(literalPaths(DEFAULT_PATH), { imported: true });
  for (const wallet of [imported, { kind: "single", warnings: [], notes: [] }, { kind: "msig", warnings: [], notes: [] }]) {
    notes.reset();
    notes.context.hodlWalletMessages(wallet, wallet.kind === "msig" ? "multisig" : "wallet");
    assert.equal(notes.nonStandard().length, 0, wallet.kind);
  }
});

test("the recovery sheet repeats the note at the top and only in affected sections", () => {
  const notes = noteHarness();
  const defaultText = notes.context.hodlRecoverySheetText(standardNoteWallet(), false, null, true);
  assert.ok(!defaultText.includes("NONSTANDARD["), "a default key's sheet must remain free of the note");

  const text = notes.context.hodlRecoverySheetText(noteWallet(literalPaths(DEFAULT_PATH)), false, null, true);
  const warning = "Warning: NONSTANDARD[Legacy, Nested SegWit, Taproot]";
  const lines = text.split("\n");
  assert.equal(lines.filter((line) => line === warning).length, 4, "one top warning and three section warnings");
  const firstHeader = lines.findIndex((line) => line.startsWith("=== "));
  assert.ok(firstHeader > 0);
  assert.equal(lines.slice(0, firstHeader).filter((line) => line === warning).length, 1, "the top warnings must contain one copy");

  for (const id of SCRIPT_IDS) {
    const start = lines.findIndex((line) => line.startsWith(`=== ${id} `));
    assert.ok(start >= 0, id);
    const next = lines.findIndex((line, index) => index > start && line.startsWith("=== "));
    const section = lines.slice(start, next < 0 ? lines.length : next);
    const count = section.filter((line) => line === warning).length;
    if (id === "bip84") {
      assert.equal(count, 0, "Native SegWit remains on m/84'/0'/0'");
    } else {
      assert.equal(count, 1, `${id} must contain one copy`);
      assert.equal(section[1], warning, `${id} must carry it directly under the section heading`);
    }
  }
});

test("the far-path note starts at account 1 or address index 20 and uses the smallest row index", () => {
  const notes = noteHarness();
  for (const [account, index] of [[1, 0], [0, 20], [1, 20]]) {
    notes.reset();
    notes.context.hodlWalletMessages(farNoteWallet(account, index), "wallet");
    assert.equal(notes.nonStandard().length, 0, `account ${account}, index ${index}`);
    const far = notes.far();
    assert.equal(far.length, 1, `account ${account}, index ${index}`);
    assert.equal(far[0].vars.account, account);
    assert.equal(far[0].vars.index, index);
  }
  for (const [account, index] of [[0, 0], [0, 19]]) {
    notes.reset();
    notes.context.hodlWalletMessages(farNoteWallet(account, index), "wallet");
    assert.equal(notes.formatted.length, 0, `account ${account}, index ${index}`);
  }
});

test("a far path without an account step reports only the starting index", () => {
  const notes = noteHarness(), wallet = farNoteWallet(0, 20);
  for (const account of wallet.accounts) account.accountPath = `m/${PURPOSES[account.def.id]}'/0'`;
  notes.context.hodlWalletMessages(wallet, "wallet");
  const far = notes.far();
  assert.equal(far.length, 1);
  assert.equal(far[0].vars.index, 20);
  assert.equal(Object.hasOwn(far[0].vars, "account"), false);
});

test("far-path notes exclude other key sources and unreadable or wiped state never throws", () => {
  const notes = noteHarness();
  const imported = farNoteWallet(1, 20);
  imported.imported = true;
  const publicOnly = farNoteWallet(1, 20);
  publicOnly.rootNode = null;
  const wiped = farNoteWallet(1, 20);
  wiped.rootNode = null;
  wiped.entropy = null;
  wiped.seed = null;
  const wallets = [
    imported,
    publicOnly,
    wiped,
    { ...farNoteWallet(1, 20), kind: "single" },
    { ...farNoteWallet(1, 20), kind: "msig" },
  ];
  for (const wallet of wallets) {
    notes.reset();
    assert.doesNotThrow(() => notes.context.hodlWalletMessages(wallet, wallet.kind === "msig" ? "multisig" : "wallet"));
    assert.equal(notes.far().length, 0, wallet.kind);
  }

  const unreadable = farNoteWallet(0, 20);
  for (const account of unreadable.accounts) account.accountPath = "not a derivation path";
  notes.reset();
  assert.doesNotThrow(() => notes.context.hodlWalletMessages(unreadable, "wallet"));
  assert.equal(notes.far().length, 0);
});

test("off-standard and far notes stay ordered in the key view and far appears once on the sheet", () => {
  const notes = noteHarness(), wallet = farNoteWallet(1, 20);
  for (const account of wallet.accounts) account.accountPath = account.accountPath.replace(/^m\/\d+'/, "m/99'");

  notes.context.hodlWalletMessages(wallet, "wallet");
  assert.deepEqual(notes.formatted.map((note) => notes.keyOf(note)), [NONSTANDARD_PATH_KEY, FAR_PATH_KEY]);

  notes.reset();
  const text = notes.context.hodlRecoverySheetText(wallet, false, null, true), lines = text.split("\n");
  const nonStandardWarning = "Warning: NONSTANDARD[Legacy, Nested SegWit, Native SegWit, Taproot]", farWarning = "Warning: FAR[1:20]";
  assert.equal(lines.filter((line) => line === farWarning).length, 1, "once on the sheet, never in an account block");
  const firstHeader = lines.findIndex((line) => line.startsWith("=== "));
  assert.ok(firstHeader > 0);
  const top = lines.slice(0, firstHeader), nonStandardAt = top.indexOf(nonStandardWarning);
  assert.ok(nonStandardAt >= 0);
  assert.equal(top.indexOf(farWarning), nonStandardAt + 1);
  const far = notes.far();
  assert.equal(far.length, 1);
  assert.equal(far[0].vars.account, 1);
  assert.equal(far[0].vars.index, 20);
});

test("the key view lists the off-standard note, then the far note, then the wallet's own warnings", () => {
  const notes = noteHarness(), wallet = farNoteWallet(1, 20);
  for (const account of wallet.accounts) account.accountPath = account.accountPath.replace(/^m\/\d+'/, "m/99'");
  const ownWarning = notes.context.hodlNote("wallet warning");
  wallet.warnings = [ownWarning];

  notes.context.hodlWalletMessages(wallet, "key");
  assert.deepEqual(notes.formatted.map((note) => notes.keyOf(note)), [
    NONSTANDARD_PATH_KEY,
    FAR_PATH_KEY,
    notes.keyOf(ownWarning),
  ]);
});

test("a saved OFF choice survives Edit Input + Derive and ON removes it again", async () => {
  const ui = savedChoiceHarness();
  await ui.derive();
  assert.equal(ui.current().result.purposeMatch, true);
  assert.equal(ui.fields().purpose, "84'");

  await ui.toggle(false);
  assert.equal(ui.fields().purposeMatch, false);
  assert.equal(ui.fields().purpose, "84'");
  assert.deepEqual(ui.paths(), literalPaths(DEFAULT_PATH));

  await ui.derive();
  assert.equal(ui.current().result.purposeMatch, false);
  assert.equal(ui.fields().purposeMatch, false);
  assert.equal(ui.fields().purpose, "84'");
  assert.deepEqual(ui.paths(), literalPaths(DEFAULT_PATH));

  await ui.toggle(true);
  assert.equal(own(ui.fields(), "purposeMatch"), false);
  await ui.derive();
  assert.equal(ui.current().result.purposeMatch, true);
  assert.deepEqual(ui.paths(), STANDARD_PATHS);
  const exported = JSON.parse(serializeKeyVault([ui.current()])).keys[0];
  assert.equal(own(exported.fields, "purposeMatch"), false);
});

test("OFF survives key-file and complete-Journal vault restoration into fresh state", async () => {
  // Both portable boundaries pass through vaultEntry; restoration then uses
  // the real hodlKeyManagerImportedState rather than retaining the old result.
  for (const boundary of ["key file", "Journal backup"]) {
    const ui = savedChoiceHarness();
    await ui.derive();
    await ui.toggle(false);
    const fresh = vaultRestore(ui.current());
    assert.equal(fresh.result, null);
    assert.equal(fresh.fields.purposeMatch, false, boundary);

    ui.use(fresh);
    await ui.derive();
    assert.equal(ui.current().result.purposeMatch, false, boundary);
    assert.equal(ui.fields().purpose, "84'", boundary);
    assert.deepEqual(ui.paths(), literalPaths(DEFAULT_PATH), boundary);
  }
});

test("a reviewed input keeps its saved OFF choice, also after its archive entry is gone", async () => {
  for (const hasPendingEntry of [true, false]) {
    const ui = savedChoiceHarness();
    const imported = {
      id: 7,
      name: "Reviewed saved key",
      fields: { ...fieldsFor(DEFAULT_PATH), purposeMatch: false },
      result: null,
    };
    const lab = {
      id: 0,
      isLab: true,
      importedKeyId: 7,
      importedName: imported.name,
      accountId: "bip84",
      fields: { ...fieldsFor(DEFAULT_PATH), purposeMatch: false },
      result: null,
      needsDerivation: true,
    };
    ui.use(lab);
    if (hasPendingEntry) ui.context.hodlKeyManagerPending.push(imported);
    await ui.derive();
    assert.equal(ui.current().result.purposeMatch, false);
    assert.deepEqual(ui.paths(), literalPaths(DEFAULT_PATH));
    assert.equal(lab.fields.purposeMatch, false);
  }
});

test("the vault keeps exactly false and drops every other purposeMatch value", () => {
  const base = { id: 7, name: "Cold storage", fields: { seed: "source words" }, result: null };
  assert.equal(own(JSON.parse(serializeKeyVault([base])).keys[0].fields, "purposeMatch"), false);
  for (const purposeMatch of [false, true, "false", 0, null, {}]) {
    const state = { ...base, fields: { ...base.fields, purposeMatch } };
    const exported = JSON.parse(serializeKeyVault([state])).keys[0];
    assert.equal(own(exported.fields, "purposeMatch"), purposeMatch === false, `export ${JSON.stringify(purposeMatch)}`);
    if (purposeMatch === false) assert.equal(exported.fields.purposeMatch, false);

    const file = JSON.stringify({
      format: KEY_VAULT_FORMAT,
      version: KEY_VAULT_VERSION,
      keys: [state],
      ignoredKeys: [state],
    });
    const opened = parseKeyVault(file);
    for (const entry of [opened.keys[0], opened.ignoredKeys[0]]) {
      assert.equal(own(entry.fields, "purposeMatch"), purposeMatch === false, `import ${JSON.stringify(purposeMatch)}`);
      if (purposeMatch === false) assert.equal(entry.fields.purposeMatch, false);
    }
  }
});

test("release gate: default ON returns after viewing another tab, with and without restoration", async () => {
  for (const restored of [false, true]) {
    const ui = savedChoiceHarness();
    await ui.derive();
    assert.equal(ui.fields().purpose, "84'");
    ui.lookAt("bip86");
    assert.equal(ui.fields().purpose, "86'");
    if (restored) ui.use(vaultRestore(ui.current()));
    await ui.derive();
    assert.equal(ui.current().result.purposeMatch, true);
    assert.equal(ui.fields().purpose, "86'");
    assert.equal(own(ui.fields(), "purposeMatch"), false);
    assert.deepEqual(ui.paths(), STANDARD_PATHS);
  }
});

test("release gate: manual ON from a non-standard purpose returns without a tab change", async () => {
  for (const restored of [false, true]) {
    const ui = savedChoiceHarness(CUSTOM_PATH);
    await ui.derive();
    assert.equal(ui.current().result.purposeMatch, false);
    assert.equal(ui.fields().purpose, "99'");

    await ui.toggle(true);
    assert.equal(ui.current().result.purposeMatch, true);
    assert.equal(ui.fields().purpose, "84'");
    assert.equal(own(ui.fields(), "purposeMatch"), false);

    if (restored) ui.use(vaultRestore(ui.current()));
    await ui.derive();
    assert.equal(ui.current().result.purposeMatch, true);
    assert.equal(ui.fields().purpose, "84'");
    assert.equal(own(ui.fields(), "purposeMatch"), false);
    assert.deepEqual(ui.paths(), STANDARD_PATHS);
  }
});

function keyNetworkHarness(coinType, pageNetwork, editedNetwork) {
  const ui = savedChoiceHarness(`m/84'/${coinType}'/0'`);
  ui.setPlan(coinType, coinType === 1 ? "testnet" : "mainnet");
  ui.context.hodlNetworkChoice = pageNetwork;
  if (editedNetwork !== undefined) Object.assign(ui.current(), { isLab: true, importedKeyId: null, editSourceId: 7, importedNetworkChoice: editedNetwork });
  return ui;
}

async function refusedKeyNetwork(ui) {
  assert.equal(await ui.calculate(), false);
  assert.equal(ui.errors.length, 1);
  assert.equal(ui.current().result, null);
  assert.equal(ui.context.hodlWalletResult, null);
  assert.equal(ui.context.hodlKeys.length, 1, "a refusal added a key");
  assert.equal(ui.builds(), 0, "a refusal reached the wallet builder");
  assert.equal(ui.commits(), 0, "a refusal committed a key");
  assert.equal(ui.context.hodlCommittedResults.size, 0);
  return ui.errors[0];
}

test("Derive Key refuses coin type 1 on Bitcoin and preserves each chosen test chain", async () => {
  const error = await refusedKeyNetwork(keyNetworkHarness(1, "mainnet"));
  assert.equal(typeof error.key, "string");
  assert.equal(own(error, "vars"), false, "the coin-type-1 refusal has no variables");
  for (const network of ["testnet", "signet", "regtest"]) {
    const ui = keyNetworkHarness(1, network);
    await ui.derive();
    assert.equal(ui.current().result.network, network);
    assert.equal(ui.builds(), 1);
    assert.equal(ui.commits(), 1);
  }
});

test("Derive Key refuses mainnet coin types on test networks but still allows them on Bitcoin", async () => {
  for (const coinType of [0, 5]) {
    for (const network of ["testnet", "signet", "regtest"]) {
      const error = await refusedKeyNetwork(keyNetworkHarness(coinType, network));
      assert.equal(typeof error.key, "string");
      assert.deepEqual(clone(error.vars), { network, coinType });
    }
    const ui = keyNetworkHarness(coinType, "mainnet");
    await ui.derive();
    assert.equal(ui.current().result.network, "mainnet");
    assert.equal(ui.builds(), 1);
    assert.equal(ui.commits(), 1);
  }
});

test("a reviewed import with an unreadable network is refused before a wallet is built", async () => {
  for (const saved of ["", "litecoin"]) {
    for (const pageNetwork of ["mainnet", "testnet", "signet", "regtest"]) {
      const coinType = pageNetwork === "mainnet" ? 0 : 1;
      const ui = keyNetworkHarness(coinType, pageNetwork);
      Object.assign(ui.current(), { isLab: true, importedKeyId: 9, editSourceId: null, importedNetworkChoice: saved });
      const error = await refusedKeyNetwork(ui);
      assert.equal(typeof error.key, "string");
      assert.equal(own(error, "vars"), false);
    }
  }
});

test("a saved key's own network still derives when the page is on the other family", async () => {
  const blocked = keyNetworkHarness(1, "mainnet");
  assert.equal(own(await refusedKeyNetwork(blocked), "vars"), false);
  for (const [coinType, pageNetwork, savedNetwork] of [[1, "mainnet", "regtest"], [0, "regtest", "mainnet"]]) {
    const ui = keyNetworkHarness(coinType, pageNetwork);
    assert.equal(await ui.calculate({ networkChoice: savedNetwork }), true, ui.errors.map((error) => error.raw).join("\n"));
    assert.equal(ui.current().result.network, savedNetwork);
    assert.equal(ui.builds(), 1);
    assert.equal(ui.commits(), 1);
  }
});

test("an edited key derives on its own network for every page network", async () => {
  const networks = ["mainnet", "testnet", "signet", "regtest"];
  for (const keyNetwork of networks) {
    const coinType = keyNetwork === "mainnet" ? 0 : 1;
    for (const pageNetwork of networks) {
      const ui = keyNetworkHarness(coinType, pageNetwork, keyNetwork);
      await ui.derive();
      assert.equal(ui.current().result.network, keyNetwork, `${keyNetwork} key on ${pageNetwork}`);
      assert.equal(ui.builds(), 1);
      assert.equal(ui.commits(), 1);
    }
  }
});

test("an edited key's coin type is checked against its own network", async () => {
  const regtest = await refusedKeyNetwork(keyNetworkHarness(0, "mainnet", "regtest"));
  assert.equal(typeof regtest.key, "string");
  assert.deepEqual(clone(regtest.vars), { network: "regtest", coinType: 0 });

  const mainnet = await refusedKeyNetwork(keyNetworkHarness(1, "signet", "mainnet"));
  assert.equal(typeof mainnet.key, "string");
  assert.equal(own(mainnet, "vars"), false);
});

test("an edited key with an unreadable network is refused before a wallet is built", async () => {
  for (const savedNetwork of ["", "litecoin"]) {
    for (const pageNetwork of ["mainnet", "testnet", "signet", "regtest"]) {
      const coinType = pageNetwork === "mainnet" ? 0 : 1;
      const error = await refusedKeyNetwork(keyNetworkHarness(coinType, pageNetwork, savedNetwork));
      assert.equal(typeof error.key, "string");
      assert.equal(own(error, "vars"), false);
    }
  }
});

test("guard: a stale imported network without an edit source leaves the page network in charge", async () => {
  const ui = keyNetworkHarness(1, "signet");
  Object.assign(ui.current(), { isLab: true, importedKeyId: null, editSourceId: null, importedNetworkChoice: "regtest" });
  await ui.derive();
  assert.equal(ui.current().result.network, "signet");
  assert.equal(ui.builds(), 1);
  assert.equal(ui.commits(), 1);
});

test("guard: an edited draft with no imported network result derives on the page network", async () => {
  for (const [coinType, pageNetwork] of [[1, "signet"], [1, "regtest"], [1, "testnet"], [0, "mainnet"]]) {
    const ui = keyNetworkHarness(coinType, pageNetwork, null);
    await ui.derive();
    assert.equal(ui.current().result.network, pageNetwork);
    assert.equal(ui.builds(), 1);
    assert.equal(ui.commits(), 1);
  }
});

// The pre-fix source keeps this repair inline in hodlSetMode. Keeping that
// source loadable lets the station regression fail on behaviour, not imports.
const modeNetworkFunctions = [
  "hodlSetMode",
  "hodlSelectedKeyNetwork",
  "hodlSelectedNetwork",
  "hodlNetworkFromCoinType",
  "hodlNetworkFamily",
  "hodlDefaultCoinType",
];
if (/^function hodlFollowPageNetwork\(/m.test(source)) modeNetworkFunctions.splice(1, 0, "hodlFollowPageNetwork");
if (/^function hodlKeyFormNetworkChoice\(/m.test(source)) modeNetworkFunctions.push("hodlKeyFormNetworkChoice");
if (/^function hodlSettleSingleKeyNetwork\(/m.test(source)) modeNetworkFunctions.push("hodlSettleSingleKeyNetwork");

function modeNetworkHarness({ coinType = "1'", harden = true, brainHd = false, importedKeyId = null, isLab = true, editSourceId = null, importedNetworkChoice = null } = {}) {
  const events = [], state = { isLab, importedKeyId, editSourceId, importedNetworkChoice, fields: { network: importedNetworkChoice } };
  const followUps = { seedLength: 0, pathPreview: 0, segmentedSync: 0 };
  const network = {
    value: coinType,
    dispatchEvent(event) {
      events.push({ type: event.type, bubbles: event.bubbles });
      return true;
    },
  };
  const networkHarden = { checked: harden };
  const context = vm.createContext({
    hodlKeyMode: "seed",
    hodlSeedMethod: "words",
    hodlSeedZeroIndexed: false,
    hodlEntropyFormat: "bin",
    hodlKeys: [state],
    hodlActiveKey: 0,
    hodlNetworkChoice: "mainnet",
    hodlNetworkDefault: "mainnet",
    document: {
      getElementById: (id) => id === "network" ? network : id === "network-harden" ? networkHarden : null,
    },
    Event: class {
      constructor(type, options = {}) {
        this.type = type;
        this.bubbles = options.bubbles === true;
      }
    },
    hodlCaptureKey() {},
    hodlNormalizeSeedMethod() {},
    hodlNormalizeEntropyFormat() {},
    hodlSyncKeyModeSelect() {},
    hodlRenderKeyForm() {},
    hodlRestoreFormFields() {},
    hodlBrainHdActive: () => brainHd,
    hodlUpdateSeedLengthControl() { followUps.seedLength++; },
    hodlUpdateDerivationPathPreview() { followUps.pathPreview++; },
    hodlQueueSegmentedControlSync() { followUps.segmentedSync++; },
    hodlReadCoinType: (select) => {
      if (!/^\d+['h]?$/.test(select.value)) throw new Error("unreadable coin type");
      return Number.parseInt(select.value, 10);
    },
  });
  vm.runInContext(modeNetworkFunctions.map(extract).join("\n"), context);
  return { context, state, network, events, followUps, enter: (mode) => context.hodlSetMode(mode) };
}

const privateKeyNetworkFunctions = [
  "hodlUpdatePrivateKeyInputPresentation",
  "hodlRenderPrivateKeyInputState",
  "hodlPrivateKeyInputAnalysis",
  "hodlPrivateKeyPlaceholder",
  "hodlSelectedKeyNetwork",
  "hodlSelectedNetwork",
  "hodlNetworkFromCoinType",
  "hodlReadCoinType",
  "hodlReadDerivationIndex",
  "hodlParseDerivationIndexText",
  "hodlPrivateKeyboardCanEnterCharacter",
  "hodlUpdatePrivateKeyKeyboardKeys",
  "hodlUpdatePrivateKeyInitialKeys",
  "hodlSecureKeyStatus",
];
// On the unchanged source the display functions still load, so their
// regression fails on the throwing network read rather than on an import.
if (/^function hodlPrivateKeyDisplayNetwork\(/m.test(source)) privateKeyNetworkFunctions.push("hodlPrivateKeyDisplayNetwork");
if (/^function hodlKeyFormNetworkChoice\(/m.test(source)) privateKeyNetworkFunctions.push("hodlKeyFormNetworkChoice", "hodlNetworkFamily");
if (/^function hodlKeySavedNetwork\(/m.test(source)) privateKeyNetworkFunctions.push("hodlKeySavedNetwork");

function privateKeyNetworkHarness(coinType, pageNetwork, state = null) {
  const network = {
    value: coinType,
    classList: { add() {}, remove() {}, toggle() {} },
    setAttribute() {},
    removeAttribute() {},
  };
  const input = {
    value: "5",
    placeholder: "",
    classList: { toggle() {} },
    setAttribute() {},
  };
  const keyboardKeys = ["5", "K", "L", "9", "c"].map((seedKey) => ({ dataset: { seedKey }, disabled: true }));
  const keyboard = {
    dataset: {},
    classList: { toggle() {} },
    querySelector: () => null,
    querySelectorAll: (selector) => selector.includes("[data-seed-character-key]") ? keyboardKeys : [],
    setAttribute() {},
  };
  const statusLine = { className: "", textContent: "" };
  const statusNetworks = [];
  const meta = { className: "" };
  const metaRenders = [];
  const context = vm.createContext({
    hodlNetworkDefault: pageNetwork,
    hodlNetworkChoice: pageNetwork,
    hodlKeys: state ? [state] : [],
    hodlActiveKey: 0,
    hodlKeyManagerPending: [],
    document: {
      getElementById: (id) => id === "network" ? network : id === "key" ? input : id === "private-keyboard" ? keyboard : id === "secure-key-status" ? statusLine : id === "private-key-meta" ? meta : null,
      querySelector: () => ({ value: "wif" }),
    },
    hodlNormalizePrivateKeyKind: () => "wif",
    hodlKeyboardValueAfterInsert: (input, key) => key,
    hodlWifPrivateKeyPrefix: (candidate, network) => (network === "testnet" ? ["9", "c"] : ["5", "K", "L"]).includes(candidate),
    hodlPrivateKeyCharacterEntries: (value) => Array.from(value).map((character, index) => ({ character, start: index, end: index + 1 })),
    hodlBrainWalletTrimEnabled: () => false,
    hodlAssertPrivateKeyKind() {},
    hodlSyncBrainOutput() {},
    hodlRenderInputHighlight() {},
    hodlRenderMeta: (id, rows) => metaRenders.push(rows),
    hodlMetaValue: (value, met) => ({ value, met }),
    hodlMetaCue: (text, tone) => ({ text, tone }),
    hodlMetaToken: "token",
    hodlT: (text) => String(text),
    hodlTText: (text, vars) => String(text).replace(/\{(\w+)\}/g, (match, key) => String(vars?.[key] ?? match)),
    hodlSecureKeyEntry: () => ({ vault: { length: 51 } }),
    hodlSecureKeyKind: () => "wif",
    hodlSecureKeyClearFormatHint() {},
    hodlSecureKeyLengths: () => [51, 52],
    hodlSecureKeyParsed: (network) => {
      statusNetworks.push(network);
      return { compressed: false, network };
    },
    hodlSecureKeyFormatHint() {},
    hodlError: (text) => new Error(String(text)),
  });
  vm.runInContext(privateKeyNetworkFunctions.map(extract).join("\n"), context);
  return { context, network, input, keyboardKeys, statusNetworks, metaRenders };
}

function privateKeyNetworkSnapshot(ui) {
  assert.doesNotThrow(() => ui.context.hodlUpdatePrivateKeyInputPresentation());
  let analysis;
  assert.doesNotThrow(() => {
    analysis = clone(ui.context.hodlRenderPrivateKeyInputState(ui.input));
  });
  assert.doesNotThrow(() => ui.context.hodlUpdatePrivateKeyKeyboardKeys(ui.input));
  assert.doesNotThrow(() => ui.context.hodlSecureKeyStatus());
  return {
    placeholder: ui.input.placeholder,
    analysis,
    keys: ui.keyboardKeys.map((button) => [button.dataset.seedKey, !button.disabled]),
    statusNetwork: ui.statusNetworks.at(-1),
  };
}

test("private key display falls back to the page family only for an unreadable coin type", () => {
  const expected = {
    mainnet: {
      placeholder: "5… / K… / L…",
      keys: [["5", true], ["K", true], ["L", true], ["9", false], ["c", false]],
      statusNetwork: "mainnet",
    },
    testnet: {
      placeholder: "9… / c…",
      keys: [["5", false], ["K", false], ["L", false], ["9", true], ["c", true]],
      statusNetwork: "testnet",
    },
  };
  for (const network of ["mainnet", "testnet"]) {
    const coinType = network === "mainnet" ? "0'" : "1'";
    const ui = privateKeyNetworkHarness(coinType, network);
    assert.equal(expected[network].placeholder, ui.context.hodlPrivateKeyPlaceholder("wif", network));
  }
  const assertFixedNetwork = (actual, network) => {
    assert.equal(actual.placeholder, expected[network].placeholder, `${network} placeholder`);
    assert.deepEqual(actual.keys, expected[network].keys, `${network} keys`);
    assert.equal(actual.statusNetwork, expected[network].statusNetwork, `${network} status network`);
  };
  const readable = {
    mainnet: privateKeyNetworkSnapshot(privateKeyNetworkHarness("0'", "mainnet")),
    testnet: privateKeyNetworkSnapshot(privateKeyNetworkHarness("1'", "testnet")),
  };
  assertFixedNetwork(readable.mainnet, "mainnet");
  assertFixedNetwork(readable.testnet, "testnet");
  assert.notDeepEqual(readable.mainnet, readable.testnet, "the fixture cannot tell the two families apart");
  for (const pageNetwork of ["mainnet", "testnet"]) {
    const otherNetwork = pageNetwork === "mainnet" ? "testnet" : "mainnet";
    for (const coinType of ["", "abc"]) {
      const actual = privateKeyNetworkSnapshot(privateKeyNetworkHarness(coinType, pageNetwork));
      assertFixedNetwork(actual, pageNetwork);
      assert.deepEqual(actual, readable[pageNetwork], `${JSON.stringify(coinType)} on ${pageNetwork}`);
    }
    const otherCoinType = otherNetwork === "mainnet" ? "0'" : "1'";
    const actual = privateKeyNetworkSnapshot(privateKeyNetworkHarness(otherCoinType, pageNetwork));
    assertFixedNetwork(actual, otherNetwork);
    assert.deepEqual(actual, readable[otherNetwork], `${otherCoinType} on ${pageNetwork}`);
  }
});

test("edited and reviewed keys repair only an unreadable coin type", () => {
  for (const [name, identity] of [
    ["key being edited", { editSourceId: 7 }],
    ["reviewed import", { importedKeyId: 9 }],
  ]) {
    for (const coinType of ["", "abc"]) {
      for (const [ownNetwork, pageNetwork, hardened, unhardened] of [
        ["testnet", "mainnet", "1'", "1"],
        ["mainnet", "testnet", "0'", "0"],
      ]) {
        for (const harden of [true, false]) {
          const ui = modeNetworkHarness({ ...identity, coinType, harden, importedNetworkChoice: ownNetwork });
          ui.context.hodlNetworkChoice = pageNetwork;
          ui.context.hodlNetworkDefault = pageNetwork;
          const label = `${name}, ${JSON.stringify(coinType)}, ${ownNetwork}, harden ${harden}`;
          ui.enter("key");
          assert.equal(ui.network.value, harden ? hardened : unhardened, label);
          assert.deepEqual(ui.events, [{ type: "input", bubbles: true }], label);
        }
      }
    }
    for (const [ownNetwork, pageNetwork, coinType] of [
      ["testnet", "mainnet", "0'"],
      ["mainnet", "testnet", "1'"],
    ]) {
      const ui = modeNetworkHarness({ ...identity, coinType, importedNetworkChoice: ownNetwork });
      ui.context.hodlNetworkChoice = pageNetwork;
      ui.context.hodlNetworkDefault = pageNetwork;
      ui.enter("key");
      assert.equal(ui.network.value, coinType, `${name} keeps the other readable family`);
      assert.deepEqual(ui.events, [], name);
    }
  }
  for (const coinType of ["", "abc"]) {
    const brain = modeNetworkHarness({ coinType, brainHd: true });
    brain.enter("key");
    assert.equal(brain.network.value, coinType, `brain HD ${JSON.stringify(coinType)}`);
    assert.deepEqual(brain.events, [], `brain HD ${JSON.stringify(coinType)}`);
    const finished = modeNetworkHarness({ coinType, isLab: false });
    finished.enter("key");
    assert.equal(finished.network.value, coinType, `finished key ${JSON.stringify(coinType)}`);
    assert.deepEqual(finished.events, [], `finished key ${JSON.stringify(coinType)}`);
  }
});

test("hodlKeyFormNetworkChoice uses saved networks and rejects unknown names", () => {
  const reviewed = (importedNetworkChoice, network) => ({
    isLab: true,
    importedKeyId: 9,
    editSourceId: null,
    importedNetworkChoice,
    fields: { network },
  });
  const edited = (importedNetworkChoice) => ({
    isLab: true,
    importedKeyId: null,
    editSourceId: 7,
    importedNetworkChoice,
    fields: { network: "mainnet" },
  });
  for (const [name, state, pageNetwork, expected] of [
    ["reviewed import saved mainnet", reviewed(null, "mainnet"), "testnet", "mainnet"],
    ["reviewed import saved signet", reviewed(null, "signet"), "testnet", "signet"],
    ["reviewed import saved regtest", reviewed(null, "regtest"), "testnet", "regtest"],
    ["reviewed import explicit signet", reviewed("signet", "mainnet"), "testnet", "signet"],
    ["edited key mainnet", edited("mainnet"), "testnet", "mainnet"],
    ["edited key testnet", edited("testnet"), "testnet", "testnet"],
    ["edited key signet", edited("signet"), "testnet", "signet"],
    ["edited key regtest", edited("regtest"), "testnet", "regtest"],
    ["edited key null network", edited(null), "testnet", "testnet"],
    ["edited key empty network", edited(""), "testnet", "testnet"],
    ["edited key unknown network", edited("litecoin"), "testnet", "testnet"],
    ["reviewed import unknown saved network", reviewed(null, "litecoin"), "testnet", "testnet"],
    ["new key", { isLab: true, importedKeyId: null, editSourceId: null, importedNetworkChoice: "mainnet", fields: { network: "mainnet" } }, "testnet", "testnet"],
    ["finished key", { isLab: false, importedKeyId: 9, editSourceId: 7, importedNetworkChoice: "mainnet", fields: { network: "mainnet" } }, "testnet", "testnet"],
    ["no state", null, "testnet", "testnet"],
  ]) {
    const ui = modeNetworkHarness();
    ui.context.hodlNetworkChoice = pageNetwork;
    vm.runInContext(extract("hodlKeyFormNetworkChoice"), ui.context);
    assert.equal(ui.context.hodlKeyFormNetworkChoice(state), expected, name);
  }
});

test("the ready cue requires a readable coin type in the key form's family", () => {
  const edited = { isLab: true, importedKeyId: null, editSourceId: 7, importedNetworkChoice: "testnet" };
  const renderReady = (ui) => {
    ui.context.hodlPrivateKeyInputAnalysis = () => ({
      invalidRanges: [],
      progress: { text: "count", value: 1, met: true },
      ready: true,
      cues: [{ text: "ready", tone: "" }, { text: "error", tone: "error" }],
    });
    ui.context.hodlRenderPrivateKeyInputState(ui.input);
    return ui.metaRenders.at(-1);
  };
  const cueTones = (rows) => Array.from(rows.slice(1).map((row) => row[1].tone));
  const matching = renderReady(privateKeyNetworkHarness("1'", "mainnet", edited));
  assert.equal(matching.length, 3);
  assert.equal(matching[0][1].value, "1");
  assert.deepEqual(cueTones(matching), ["", "error"]);
  for (const [label, ui] of [
    ["empty", privateKeyNetworkHarness("", "mainnet", edited)],
    ["letters", privateKeyNetworkHarness("abc", "mainnet", edited)],
    ["other family", privateKeyNetworkHarness("0'", "mainnet", edited)],
  ]) {
    const rows = renderReady(ui);
    assert.equal(rows.length, 2, label);
    assert.equal(rows[0][1].value, "1", label);
    assert.deepEqual(cueTones(rows), ["error"], label);
  }
  const assertReady = (label, ui) => {
    const rows = renderReady(ui);
    assert.equal(rows.length, 3, label);
    assert.equal(rows[0][1].value, "1", label);
    assert.deepEqual(cueTones(rows), ["", "error"], label);
  };
  const assertNotReady = (label, ui) => {
    const rows = renderReady(ui);
    assert.equal(rows.length, 2, label);
    assert.equal(rows[0][1].value, "1", label);
    assert.deepEqual(cueTones(rows), ["error"], label);
  };
  for (const [coinType, pageNetwork] of [["0'", "mainnet"], ["1'", "testnet"]]) {
    for (const importedNetworkChoice of ["", "litecoin"]) {
      assertNotReady(`edited ${importedNetworkChoice}`, privateKeyNetworkHarness(coinType, pageNetwork, { ...edited, importedNetworkChoice }));
    }
    for (const network of ["litecoin", ""]) {
      assertNotReady(`reviewed fields ${network}`, privateKeyNetworkHarness(coinType, pageNetwork, {
        isLab: true, importedKeyId: 9, editSourceId: null, importedNetworkChoice: null, fields: { network },
      }));
    }
    assertNotReady("reviewed empty choice", privateKeyNetworkHarness(coinType, pageNetwork, {
      isLab: true, importedKeyId: 9, editSourceId: null, importedNetworkChoice: "", fields: { network: pageNetwork },
    }));
    const pendingUnknown = privateKeyNetworkHarness(coinType, pageNetwork, {
      isLab: true, importedKeyId: 9, editSourceId: null, importedNetworkChoice: null, fields: { network: pageNetwork },
    });
    pendingUnknown.context.hodlKeyManagerPending.push({ id: 9, fields: { network: "litecoin" } });
    assertNotReady("reviewed pending unknown", pendingUnknown);
    assertReady("reviewed with no saved network", privateKeyNetworkHarness(coinType, pageNetwork, {
      isLab: true, importedKeyId: 9, editSourceId: null, importedNetworkChoice: undefined, fields: { network: undefined },
    }));
    assertReady("edited with no saved network", privateKeyNetworkHarness(coinType, pageNetwork, { ...edited, importedNetworkChoice: null }));
    assertReady("new key", privateKeyNetworkHarness(coinType, pageNetwork));
  }
  assertReady("reviewed signet", privateKeyNetworkHarness("1'", "mainnet", {
    isLab: true, importedKeyId: 9, editSourceId: null, importedNetworkChoice: "signet", fields: { network: "mainnet" },
  }));
});

test("hodlKeySavedNetwork follows Derive Key's saved-network precedence", () => {
  const ui = privateKeyNetworkHarness("0'", "mainnet");
  const reviewed = { isLab: true, importedKeyId: 9, editSourceId: null, importedNetworkChoice: null, fields: { network: "testnet" } };
  const cases = [
    ["null state", null, undefined, []],
    ["finished key", { isLab: false, importedKeyId: 9, importedNetworkChoice: "signet" }, undefined, []],
    ["new key", { isLab: true, importedKeyId: null, editSourceId: null, importedNetworkChoice: "signet" }, undefined, []],
    ["edited signet", { isLab: true, importedKeyId: null, editSourceId: 7, importedNetworkChoice: "signet" }, "signet", []],
    ["edited empty", { isLab: true, importedKeyId: null, editSourceId: 7, importedNetworkChoice: "" }, "", []],
    ["edited null", { isLab: true, importedKeyId: null, editSourceId: 7, importedNetworkChoice: null }, undefined, []],
    ["reviewed choice first", { ...reviewed, importedNetworkChoice: "signet" }, "signet", [{ id: 9, fields: { network: "regtest" } }]],
    ["reviewed pending entry", reviewed, "regtest", [{ id: 8, fields: { network: "signet" } }, { id: 9, fields: { network: "regtest" } }]],
    ["reviewed fields", reviewed, "testnet", []],
    ["reviewed empty choice", { ...reviewed, importedNetworkChoice: "" }, "", [{ id: 9, fields: { network: "regtest" } }]],
    ["reviewed empty pending entry", reviewed, "", [{ id: 9, fields: { network: "" } }]],
    ["reviewed empty fields", { ...reviewed, fields: { network: "" } }, "", []],
  ];
  for (const [label, state, expected, pending] of cases) {
    ui.context.hodlKeyManagerPending = pending;
    assert.equal(ui.context.hodlKeySavedNetwork(state), expected, label);
  }
});

test("the real analysis stays ready when its cue is filtered by the coin type", () => {
  const edited = { isLab: true, importedKeyId: null, editSourceId: 7, importedNetworkChoice: "testnet" };
  for (const [label, coinType, expectedNetwork, expectedCueTones] of [
    ["matching", "1'", "testnet", [""]],
    ["empty", "", "mainnet", []],
    ["letters", "abc", "mainnet", []],
    ["other family", "0'", "mainnet", []],
  ]) {
    const ui = privateKeyNetworkHarness(coinType, "mainnet", edited);
    const displayNetwork = ui.context.hodlPrivateKeyDisplayNetwork();
    assert.equal(displayNetwork, expectedNetwork, label);
    const text = `${displayNetwork === "testnet" ? "c" : "K"}${"1".repeat(51)}`;
    ui.input.value = text;
    assert.equal(ui.context.hodlPrivateKeyInputAnalysis(text, "wif", displayNetwork).ready, true, label);
    ui.context.hodlRenderPrivateKeyInputState(ui.input);
    const rows = ui.metaRenders.at(-1);
    assert.equal(rows.length, expectedCueTones.length + 1, label);
    assert.deepEqual(Array.from(rows.slice(1).map((row) => row[1].tone)), expectedCueTones, label);
  }
});

test("the real Private key method change finishes with an unreadable coin type on Testnet", () => {
  for (const coinType of ["", "abc"]) {
    const ui = modeNetworkHarness({ coinType });
    ui.context.hodlNetworkChoice = "testnet";
    ui.context.hodlNetworkDefault = "testnet";
    assert.doesNotThrow(() => ui.enter("key"), coinType);
    assert.equal(ui.network.value, "1'", coinType);
    assert.deepEqual(ui.followUps, { seedLength: 1, pathPreview: 1, segmentedSync: 1 }, coinType);
  }
});

test("the coin-type reader used by Derive Key reads valid values and refuses unreadable values", () => {
  const validUi = privateKeyNetworkHarness("1'", "testnet");
  let value;
  assert.doesNotThrow(() => {
    value = validUi.context.hodlReadCoinType(validUi.network, false);
  });
  assert.strictEqual(value, 1);

  for (const coinType of ["", "abc"]) {
    const ui = privateKeyNetworkHarness(coinType, "testnet");
    assert.throws(
      () => ui.context.hodlReadCoinType(ui.network, false),
      (error) => error.name === "Error",
    );
  }
});

test("entering key mode repairs the other coin-type family with one bubbling input", () => {
  const ui = modeNetworkHarness();
  ui.enter("key");
  assert.equal(ui.network.value, "0'");
  assert.deepEqual(ui.events, [{ type: "input", bubbles: true }]);
});

test("entering seed, brain-HD or reviewed-import mode leaves the coin type alone, as does key mode for edited or finished keys", () => {
  for (const [name, mode, options] of [
    ["seed", "seed", {}],
    ["brain wallet HD output", "key", { brainHd: true }],
    ["reviewed import", "key", { importedKeyId: 9 }],
    ["key being edited", "key", { editSourceId: 7 }],
    ["finished key", "key", { isLab: false }],
  ]) {
    const ui = modeNetworkHarness(options);
    ui.enter(mode);
    assert.equal(ui.network.value, "1'", name);
    assert.deepEqual(ui.events, [], name);
  }
});

test("entering key mode accepts another mainnet coin type without rewriting it", () => {
  const ui = modeNetworkHarness({ coinType: "5'" });
  ui.enter("key");
  assert.equal(ui.network.value, "5'");
  assert.deepEqual(ui.events, []);
});

test("entering key mode keeps a repaired coin type non-hardened", () => {
  const ui = modeNetworkHarness({ coinType: "1", harden: false });
  ui.enter("key");
  assert.equal(ui.network.value, "0");
  assert.deepEqual(ui.events, [{ type: "input", bubbles: true }]);
});

test("edited and finished keys keep their coin type through method changes and redraws", () => {
  const edited = modeNetworkHarness({ editSourceId: 7 });
  edited.enter("key");
  edited.enter("seed");
  assert.equal(edited.network.value, "1'");
  assert.deepEqual(edited.events, []);

  const finished = modeNetworkHarness({ isLab: false });
  finished.enter("key");
  finished.enter("key");
  assert.equal(finished.network.value, "1'");
  assert.deepEqual(finished.events, []);
});

test("entering key mode with no active entry still repairs the coin type", () => {
  const ui = modeNetworkHarness();
  ui.context.hodlKeys = [];
  ui.enter("key");
  assert.equal(ui.network.value, "0'");
  assert.deepEqual(ui.events, [{ type: "input", bubbles: true }]);
});

test("entering key mode replaces an unreadable coin type with the page default", () => {
  for (const coinType of ["", "abc"]) {
    for (const [pageNetwork, expected] of [
      ["mainnet", "0"],
      ["testnet", "1"],
      ["signet", "1"],
      ["regtest", "1"],
    ]) {
      for (const harden of [true, false]) {
        const ui = modeNetworkHarness({ coinType, harden });
        ui.context.hodlNetworkChoice = pageNetwork;
        ui.context.hodlNetworkDefault = pageNetwork === "mainnet" ? "mainnet" : "testnet";
        assert.doesNotThrow(() => ui.enter("key"), `${coinType} on ${pageNetwork}`);
        assert.equal(ui.network.value, `${expected}${harden ? "'" : ""}`, `${coinType} on ${pageNetwork}`);
        assert.deepEqual(ui.events, [{ type: "input", bubbles: true }], `${coinType} on ${pageNetwork}`);
      }
    }
  }
});

test("an unreadable coin type does not skip the rest of a method change", () => {
  const ui = modeNetworkHarness({ coinType: "abc" });
  assert.doesNotThrow(() => ui.enter("key"));
  assert.deepEqual(ui.followUps, { seedLength: 1, pathPreview: 1, segmentedSync: 1 });
});

test("a finished key keeps an unreadable coin type", () => {
  for (const coinType of ["", "abc"]) {
    const ui = modeNetworkHarness({ isLab: false, coinType });
    assert.doesNotThrow(() => ui.enter("key"));
    assert.equal(ui.network.value, coinType);
    assert.deepEqual(ui.events, []);
  }
});
