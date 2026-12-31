import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";

const app = readFileSync(new URL("../src/js/app.js", import.meta.url), "utf8");
const fields = {
  m: "2", n: "3", script: "p2wsh", keyOrder: "sorted", network: "mainnet",
  xpubs: ["cosigner-a", "cosigner-b", "cosigner-c"], specs: ["bip48", "bip48", "bip48"],
  branchStart: "0", branchRange: "2", addressStart: "11", addressRange: "5",
  descriptor: "", thresholdLocked: false, reuseSessionKeys: true,
};
const json = (value) => JSON.parse(JSON.stringify(value));

function harness() {
  const original = { id: 1, number: 1, name: "Original", fields: json(fields), result: { kind: "msig", m: 2, n: 3, script: "p2wsh" }, createdPolicy: "2-of-3" };
  const lab = { id: 0, number: 0, isLab: true, fields: {}, result: null };
  let nextId = 3;
  const context = vm.createContext({
    hodlMsigs: [lab, original], hodlActiveMsig: 1,
    hodlNewMsigState: () => ({ id: nextId, number: nextId++, name: "New", fields: {} }),
    hodlNewMsigLabState: () => ({ id: 0, number: 0, isLab: true, fields: {}, result: null }),
    hodlMsigNameTaken: () => false, hodlMsigPolicyName: () => "2-of-3", hodlMsigScriptLabel: (script) => String(script || ""),
    hodlTText: (text, vars) => text.replace(/\{(\w+)\}/g, (whole, name) => (vars?.[name] == null ? whole : String(vars[name]))),
    hodlCaptureMsig() {}, hodlRenderMsigTabs() {}, hodlRestoreMsig() {}, hodlSelectMsigLab() {},
    hodlSelectMsig: (index) => { context.hodlActiveMsig = index; },
  });
  for (const name of ["hodlSnapshotMsigSummary", "hodlMsigHasResult", "hodlCloneDerivedMsig", "hodlMsigIdentity", "hodlCommitDerivedMsig", "hodlFillMsigLabFromWallet", "hodlEditMsigInputs"]) {
    const source = app.match(new RegExp(`^function ${name}\\([^]*?^}`, "m"));
    if (source) vm.runInContext(source[0], context);
  }
  return { context, original };
}

test("Edit Input copies all inputs; Derive New creates a separate tab even for identical inputs", () => {
  const { context, original } = harness();
  const before = json(original);
  context.hodlEditMsigInputs();
  const draft = context.hodlMsigs[context.hodlActiveMsig];
  assert.equal(draft.isLab, true);
  assert.equal(draft.result, null);
  assert.deepEqual(json(draft.fields), fields);
  assert.notEqual(draft.fields.xpubs, original.fields.xpubs);
  assert.notEqual(draft.fields.specs, original.fields.specs);
  draft.result = { ...original.result };
  context.hodlCommitDerivedMsig();
  assert.equal(context.hodlMsigs.length, 3);
  assert.equal(context.hodlMsigs[1], original);
  assert.deepEqual(json(original), before);
  assert.notEqual(context.hodlMsigs[context.hodlActiveMsig].id, original.id);
  assert.equal(context.hodlMsigs[0].editSourceId, undefined);
});

test("Derive New with changed inputs never replaces another matching wallet", () => {
  const { context, original } = harness();
  const other = { ...original, id: 2, number: 2, fields: { ...json(fields), m: "1" } };
  context.hodlMsigs.push(other);
  context.hodlEditMsigInputs();
  const draft = context.hodlMsigs[context.hodlActiveMsig];
  draft.fields.m = "1";
  draft.result = { ...original.result, m: 1 };
  context.hodlCommitDerivedMsig();
  assert.equal(context.hodlMsigs.length, 4);
  assert.equal(context.hodlMsigs[1], original);
  assert.equal(context.hodlMsigs[2], other);
});

test("Update Existing replaces the source by stable id after its policy changes to match another wallet", () => {
  const { context, original } = harness();
  const other = { ...original, id: 2, number: 2, fields: { ...json(fields), m: "1" } };
  context.hodlMsigs.push(other);
  context.hodlEditMsigInputs();
  const draft = context.hodlMsigs[context.hodlActiveMsig];
  draft.fields.m = "1";
  draft.fields.keyOrder = "listed";
  draft.result = { kind: "msig", m: 1, n: 3, script: "p2wsh" };
  // Moving a tab must not change which wallet Update targets.
  context.hodlMsigs = [draft, other, original];
  context.hodlCommitDerivedMsig("update");
  assert.equal(context.hodlMsigs.length, 3);
  assert.equal(context.hodlActiveMsig, 2);
  assert.equal(context.hodlMsigs[2].id, original.id);
  assert.equal(context.hodlMsigs[2].number, original.number);
  assert.equal(context.hodlMsigs[2].name, original.name);
  assert.equal(context.hodlMsigs[2].fields.m, "1");
  assert.equal(context.hodlMsigs[2].fields.keyOrder, "listed");
  assert.equal(context.hodlMsigs[1], other);
  assert.equal(context.hodlMsigs[0].editSourceId, undefined);
});

test("an unsuccessful derive keeps the source and its edit context", () => {
  const { context, original } = harness();
  const before = json(original);
  context.hodlEditMsigInputs();
  context.hodlCommitDerivedMsig("update");
  assert.equal(context.hodlMsigs.length, 2);
  assert.equal(context.hodlMsigs[1], original);
  assert.deepEqual(json(original), before);
  assert.equal(context.hodlMsigs[0].editSourceId, original.id);
});

test("Update refuses a deleted source; Derive New can still commit the copied inputs", () => {
  const { context, original } = harness();
  context.hodlEditMsigInputs();
  const draft = context.hodlMsigs[0];
  context.hodlMsigs.splice(1, 1);
  draft.result = { ...original.result };
  assert.throws(() => context.hodlCommitDerivedMsig("update"));
  assert.equal(context.hodlMsigs.length, 1);
  assert.equal(context.hodlMsigs[0], draft);
  context.hodlCommitDerivedMsig();
  assert.equal(context.hodlMsigs.length, 2);
  assert.notEqual(context.hodlMsigs[1].id, original.id);
});

test("Update refuses a fresh station with no source even when its inputs match a wallet", () => {
  const { context, original } = harness();
  context.hodlActiveMsig = 0;
  Object.assign(context.hodlMsigs[0], { fields: json(fields), result: { ...original.result } });
  assert.throws(() => context.hodlCommitDerivedMsig("update"));
  assert.equal(context.hodlMsigs[1], original);
  assert.equal(context.hodlMsigs.length, 2);
});

test("editing a different wallet replaces the previous source context", () => {
  const { context, original } = harness();
  const other = { ...original, id: 2, number: 2, fields: { ...json(fields), m: "1" } };
  context.hodlMsigs.push(other);
  context.hodlEditMsigInputs();
  context.hodlActiveMsig = 2;
  context.hodlEditMsigInputs();
  assert.equal(context.hodlMsigs[0].editSourceId, other.id);
  assert.equal(context.hodlMsigs[0].fields.m, "1");
});

test("ordinary station derivation retains existing identity-based replacement", () => {
  const { context, original } = harness();
  context.hodlActiveMsig = 0;
  Object.assign(context.hodlMsigs[0], { fields: json(fields), result: { ...original.result } });
  context.hodlCommitDerivedMsig();
  assert.equal(context.hodlMsigs.length, 2);
  assert.equal(context.hodlActiveMsig, 1);
  assert.equal(context.hodlMsigs[1].id, original.id);
  assert.equal(context.hodlMsigs[1].name, original.name);
});

test("ordinary station derivation keeps finished wallets on separate networks", () => {
  const { context, original } = harness();
  original.result = { ...original.result, network: "testnet" };
  const derive = (network) => {
    context.hodlActiveMsig = 0;
    Object.assign(context.hodlMsigs[0], {
      fields: json(fields),
      result: { ...original.result, network },
    });
    context.hodlCommitDerivedMsig();
  };

  derive("testnet");
  assert.equal(context.hodlMsigs.length, 2);
  assert.equal(context.hodlActiveMsig, 1);
  assert.equal(context.hodlMsigs[1].id, original.id);

  derive("regtest");
  assert.equal(context.hodlMsigs.length, 3);
  assert.equal(context.hodlActiveMsig, 2);
  assert.equal(context.hodlMsigs[1].result.network, "testnet");
  assert.equal(context.hodlMsigs[2].result.network, "regtest");
  const regtest = context.hodlMsigs[2];
  const regtestBefore = json(regtest);

  derive("testnet");
  assert.equal(context.hodlMsigs.length, 3);
  assert.equal(context.hodlMsigs.filter((state) => !state.isLab).length, 2);
  assert.equal(context.hodlActiveMsig, 1);
  assert.equal(context.hodlMsigs[1].id, original.id);
  assert.equal(context.hodlMsigs[1].name, original.name);
  assert.equal(context.hodlMsigs[1].result.network, "testnet");
  assert.equal(context.hodlMsigs[2], regtest);
  assert.deepEqual(json(regtest), regtestBefore);
});

test("ordinary station derivation fills a matching entry without a result", () => {
  const { context, original } = harness();
  const result = { ...original.result, network: "testnet" };
  original.result = null;
  context.hodlActiveMsig = 0;
  Object.assign(context.hodlMsigs[0], { fields: json(fields), result });
  context.hodlCommitDerivedMsig();
  assert.equal(context.hodlMsigs.length, 2);
  assert.equal(context.hodlActiveMsig, 1);
  assert.equal(context.hodlMsigs[1].id, original.id);
  assert.equal(context.hodlMsigs[1].result.network, "testnet");
});

test("a listed wallet derived from the same keys gets its own tab instead of replacing the sorted one", () => {
  const { context, original } = harness();
  const before = json(original);
  context.hodlActiveMsig = 0;
  Object.assign(context.hodlMsigs[0], {
    fields: { ...json(fields), keyOrder: "listed" },
    result: { ...original.result },
  });
  context.hodlCommitDerivedMsig();
  assert.equal(context.hodlMsigs.length, 3);
  assert.equal(context.hodlMsigs[1], original);
  assert.deepEqual(json(original), before);
  assert.equal(context.hodlMsigs[2].fields.keyOrder, "listed");
  assert.equal(context.hodlActiveMsig, 2);
});

test("deriving the same sorted wallet again still updates the existing tab", () => {
  const { context, original } = harness();
  context.hodlActiveMsig = 0;
  Object.assign(context.hodlMsigs[0], { fields: json(fields), result: { ...original.result } });
  context.hodlCommitDerivedMsig();
  assert.equal(context.hodlMsigs.length, 2);
  assert.equal(context.hodlMsigs[1].id, original.id);
  assert.equal(context.hodlMsigs[1].name, original.name);
  context.hodlActiveMsig = 0;
  Object.assign(context.hodlMsigs[0], { fields: json(fields), result: { ...original.result } });
  context.hodlCommitDerivedMsig();
  assert.equal(context.hodlMsigs.length, 2);
  assert.equal(context.hodlMsigs[1].id, original.id);
  assert.equal(context.hodlMsigs[1].name, original.name);
});

test("a saved tab with no keyOrder field is treated as sorted", () => {
  const { context, original } = harness();
  delete original.fields.keyOrder;
  context.hodlActiveMsig = 0;
  Object.assign(context.hodlMsigs[0], { fields: json(fields), result: { ...original.result } });
  context.hodlCommitDerivedMsig();
  assert.equal(context.hodlMsigs.length, 2);
  assert.equal(context.hodlMsigs[1].id, original.id);
  assert.equal(context.hodlMsigs[1].name, original.name);
});

test("a multisig tab displays its stored name even when it has a saved quorum", () => {
  const { context, original } = harness();
  context.document = { createElement: () => ({
    children: [], dataset: {}, attributes: {},
    append(...children) { this.children.push(...children); },
    setAttribute(name, value) { this.attributes[name] = value; },
  }) };
  context.hodlCreateMsigTabMark = () => ({});
  vm.runInContext(app.match(/^function hodlCreateMsigTab\([^]*?^}/m)[0], context);
  for (const name of ["Family savings", "Travel fund", "<b>Literal name</b>"]) {
    original.name = name;
    const button = context.hodlCreateMsigTab(1);
    assert.equal(button.children[1].textContent, name);
    assert.ok(button.attributes["aria-label"].includes(name));
  }
});

function actionHarness() {
  const { context, original } = harness();
  const elements = Object.fromEntries(["msig-go", "msig-update", "msig-edit-note"].map((id) => [id, {
    id, hidden: true, disabled: true, dataset: {}, attributes: {}, style: { removeProperty() {} },
    getBoundingClientRect: () => ({ width: 100 }),
    setAttribute(name, value) { this.attributes[name] = value; },
    removeAttribute(name) { delete this.attributes[name]; },
    set innerHTML(_) { assert.fail("An edit status must not become an HTML sink"); },
  }]));
  Object.assign(context, {
    document: { getElementById: (id) => elements[id] || null },
    hodlActiveDerivation: null,
    hodlValidatedMsigInputs() {},
  });
  for (const name of ["hodlDerivationButton", "hodlSetDerivationButtonState", "hodlSyncMsigDeriveButton"]) {
    vm.runInContext(app.match(new RegExp(`^function ${name}\\([^]*?^}`, "m"))[0], context);
  }
  context.hodlEditMsigInputs();
  return { context, elements, original };
}

test("both edit actions share validation; a missing source disables only Update", () => {
  const { context, elements, original } = actionHarness();
  original.name = "<img src=x onerror=alert(1)>";
  context.hodlSyncMsigDeriveButton();
  assert.equal(elements["msig-edit-note"].hidden, false);
  assert.ok(elements["msig-edit-note"].textContent);
  assert.equal(elements["msig-update"].hidden, false);
  assert.equal(elements["msig-update"].disabled, false);
  assert.equal(elements["msig-go"].disabled, false);
  context.hodlValidatedMsigInputs = () => { throw new Error("Invalid inputs"); };
  context.hodlSyncMsigDeriveButton();
  for (const id of ["msig-update", "msig-go"]) {
    assert.equal(elements[id].disabled, true);
    assert.equal(elements[id].attributes["aria-disabled"], "true");
  }
  context.hodlValidatedMsigInputs = () => {};
  context.hodlMsigs.splice(1, 1);
  context.hodlSyncMsigDeriveButton();
  assert.equal(elements["msig-update"].disabled, true);
  assert.equal(elements["msig-go"].disabled, false);
  context.hodlMsigs[0] = context.hodlNewMsigLabState();
  context.hodlSyncMsigDeriveButton();
  assert.equal(elements["msig-update"].hidden, true);
  assert.equal(elements["msig-edit-note"].hidden, true);
});

test("each running edit action owns Stop and disables its peer until idle", () => {
  for (const id of ["msig-update", "msig-go"]) {
    const { context, elements } = actionHarness();
    const peer = elements[id === "msig-update" ? "msig-go" : "msig-update"];
    context.hodlActiveDerivation = { kind: "msig", buttonId: id, cancelled: false };
    context.hodlSyncMsigDeriveButton();
    assert.equal(elements[id].dataset.derivationState, "running");
    assert.equal(elements[id].disabled, false);
    assert.equal(peer.disabled, true);
    context.hodlActiveDerivation.cancelled = true;
    context.hodlSyncMsigDeriveButton();
    assert.equal(elements[id].dataset.derivationState, "stopping");
    assert.equal(elements[id].disabled, true);
    context.hodlActiveDerivation = null;
    context.hodlSyncMsigDeriveButton();
    assert.equal(elements[id].dataset.derivationState, undefined);
    assert.equal(elements[id].disabled, false);
    assert.equal(peer.disabled, false);
  }
});

test("a running key derivation disables both multisig actions", () => {
  const { context, elements } = actionHarness();
  context.hodlActiveDerivation = { kind: "key", cancelled: false };
  context.hodlSyncMsigDeriveButton();
  for (const id of ["msig-update", "msig-go"]) {
    assert.equal(elements[id].disabled, true);
    assert.equal(elements[id].attributes["aria-disabled"], "true");
  }
});

test("Update Existing replaces the co-signer list with the new derivation's (v111 red team part12 #25)", () => {
  const { context, original } = harness();
  const oldCosigners = [{ fingerprint: "aaaaaaaa", path: "m/48'/0'/0'/2'" }, { fingerprint: "bbbbbbbb", path: "m/48'/0'/0'/2'" }, { fingerprint: "cccccccc", path: "m/48'/0'/0'/2'" }];
  const newCosigners = [{ fingerprint: "aaaaaaaa", path: "m/48'/0'/0'/2'" }, { fingerprint: "dddddddd", path: "m/48'/0'/0'/2'" }, { fingerprint: "cccccccc", path: "m/48'/0'/0'/2'" }];
  original.createdCosigners = json(oldCosigners);
  context.hodlEditMsigInputs();
  const draft = context.hodlMsigs[context.hodlActiveMsig];
  // The station starts without a summary of its own.
  assert.equal(draft.createdCosigners, undefined);
  draft.fields.xpubs[1] = "cosigner-d";
  draft.result = { kind: "msig", m: 2, n: 3, script: "p2wsh", scriptOrder: json(newCosigners) };
  // The derive path snapshots the summary on the station, then commits (app.js hodlBuildMsig).
  context.hodlSnapshotMsigSummary(draft);
  assert.deepEqual(json(draft.createdCosigners), newCosigners);
  context.hodlCommitDerivedMsig("update");
  const updated = context.hodlMsigs[context.hodlActiveMsig];
  assert.equal(updated.id, original.id);
  assert.deepEqual(json(updated.createdCosigners), newCosigners);
  assert.notEqual(updated.createdCosigners, draft.createdCosigners);
});

test("a derived tab copies its co-signer list instead of sharing the station's array", () => {
  const { context } = harness();
  const draft = context.hodlMsigs[0];
  context.hodlActiveMsig = 0;
  Object.assign(draft, { fields: { ...json(fields), m: "3" }, result: { kind: "msig", m: 3, n: 3, script: "p2wsh" }, createdCosigners: [{ fingerprint: "eeeeeeee" }] });
  context.hodlCommitDerivedMsig();
  const derived = context.hodlMsigs[context.hodlActiveMsig];
  assert.deepEqual(json(derived.createdCosigners), [{ fingerprint: "eeeeeeee" }]);
  assert.notEqual(derived.createdCosigners, draft.createdCosigners);
});

const NETWORK_LABELS = { mainnet: "label-mainnet", testnet: "label-testnet", signet: "label-signet", regtest: "label-regtest" };

function runRealAppSlice(context, name, isAsync = false) {
  const source = app.match(new RegExp(`^${isAsync ? "async " : ""}function ${name}\\([^]*?^}`, "m"));
  assert.ok(source, `the real ${name} is available`);
  vm.runInContext(source[0], context);
}

function installMsigNetworkBuild(context, pageNetwork, coinType = "1") {
  const events = [];
  const elements = {
    "msig-error": { textContent: "" },
    "msig-network": { value: coinType, dispatchEvent(event) { events.push(event.type); } },
  };
  Object.assign(context, {
    hodlNetworkChoice: pageNetwork,
    hodlNetworkNames: NETWORK_LABELS,
    hodlKeys: [],
    hodlActiveKey: -1,
    hodlWalletResult: null,
    hodlWorkspace: "msig",
    hodlDerivationGeneration: 0,
    hodlActiveDerivation: null,
    HodlDerivationCancelledError: class extends Error {},
    Event: class { constructor(type) { this.type = type; } },
    CustomEvent: class { constructor(type) { this.type = type; } },
    document: { getElementById: (id) => elements[id] || null, dispatchEvent() {} },
    hodlKeyManagerSyncReviewedContext() {},
    hodlDefaultCoinType: () => context.hodlNetworkChoice === "mainnet" ? 0 : 1,
    hodlSyncSelect() {},
    hodlReadDerivationIndex: (input) => {
      const value = input.value;
      if (value !== "0" && value !== "1") throw new Error("coin-type-sentinel");
      return Number(value);
    },
    hodlValidatedMsigInputs: () => {
      context.validationCalls += 1;
      const parsedCoinType = Number(elements["msig-network"].value);
      return {
        network: parsedCoinType === 1 ? "testnet" : "mainnet",
        coinType: parsedCoinType,
        count: 0,
        addressStart: 0,
        branchStart: 0,
        branchRange: 1,
        n: 3,
        m: 2,
        kind: "p2wsh",
        purpose: 48,
        hardening: {},
        legacyStandard: "bip48",
        nodes: [],
        xpubs: [],
        keyTokens: ["token-a", "token-b", "token-c"],
        accountSummary: { account: 0, mixed: false },
        accountWarning: "",
        customWarning: "",
        specCustom: false,
      };
    },
    hodlMsigKeysSorted: () => true,
    hodlMsigBranchDescriptor: () => "descriptor",
    hodlMsigAddressRow: () => { throw new Error("no address rows expected"); },
    hodlDescriptorWithChecksum: (descriptor) => descriptor,
    hodlWatchOnlyMultipathDescriptor: (descriptor) => descriptor,
    hodlAddressBranchRole: (branch) => branch === 1 ? "change" : "receive",
    hodlAddressBranchLabel: (branch) => String(branch),
    hodlMsigScriptOrder: () => [],
    hodlNote: (note) => note,
    hodlAssertDerivationActive() {},
    hodlCaptureMsig() {
      const active = context.hodlMsigs[context.hodlActiveMsig];
      if (active?.isLab) active.result = context.hodlWalletResult;
    },
    hodlSnapshotMsigSummary() {},
    hodlJournalLog() {},
    hodlFocusWalletResult() {},
    hodlSetWorkspaceError(scope, spec) { context.errorSpec = spec; },
    hodlErrorSpecFrom: (error) => error.hodlSpec || { raw: String(error?.message ?? error) },
    hodlClearMsigOut() {},
  });
  context.validationCalls = 0;
  context.errorSpec = null;
  for (const name of ["hodlError", "hodlNetworkFamily", "hodlNetworkFromCoinType", "hodlReadCoinType", "hodlApplyNetworkDefault"]) runRealAppSlice(context, name);
  runRealAppSlice(context, "hodlBuildMsig", true);
  return { elements, events, progress: { setTotal() {}, step() {} } };
}

function networkEditHarness(pageNetwork = "mainnet", walletNetwork = "regtest") {
  const base = harness();
  const coinType = walletNetwork === "mainnet" ? "0" : "1";
  base.original.result = { ...base.original.result, network: walletNetwork };
  base.original.fields = { ...base.original.fields, network: walletNetwork === "mainnet" ? "mainnet" : "testnet", coinType };
  base.context.hodlEditMsigInputs();
  const installed = installMsigNetworkBuild(base.context, pageNetwork, coinType);
  return { ...base, ...installed, lab: base.context.hodlMsigs[0] };
}

test("a network chosen outside the multisig workspace leaves an edited wallet untouched", () => {
  const cases = [
    ["regtest", "1", ["signet", "testnet", "mainnet"]],
    ["mainnet", "0", ["testnet"]],
  ];
  for (const [walletNetwork, coinType, choices] of cases) {
    for (const workspace of ["psbt", "calc", "journal"]) {
      for (const choice of choices) {
        const { context, lab, elements, events } = networkEditHarness(walletNetwork, walletNetwork);
        context.hodlWorkspace = workspace;
        const fieldsBefore = json(lab.fields), eventsBefore = [...events];
        context.hodlApplyNetworkDefault(choice);
        const where = `${walletNetwork}/${workspace}/${choice}`;
        assert.equal(context.hodlNetworkChoice, choice, `${where}: page network`);
        assert.equal(context.hodlNetworkDefault, choice === "mainnet" ? "mainnet" : "testnet", `${where}: page family`);
        assert.equal(lab.walletNetwork, walletNetwork, `${where}: wallet network`);
        assert.deepEqual(json(lab.fields), fieldsBefore, `${where}: fields`);
        assert.equal(elements["msig-network"].value, coinType, `${where}: coin type`);
        assert.deepEqual(events, eventsBefore, `${where}: events`);
      }
    }
  }
});

test("the visible edited multisig station adopts cross-family and same-family network choices", () => {
  for (const [choice, coinType] of [["mainnet", "0"], ["signet", "1"]]) {
    const { context, lab, elements, events } = networkEditHarness("regtest");
    context.hodlApplyNetworkDefault(choice);
    assert.equal(context.hodlWorkspace, "msig");
    assert.equal(context.hodlNetworkChoice, choice);
    assert.equal(lab.walletNetwork, choice, choice);
    assert.equal(elements["msig-network"].value, coinType, choice);
    assert.deepEqual(events, ["input"], choice);
  }
});

test("a hidden network choice keeps the edited wallet's build guard and inputs until its chain is restored", async () => {
  const { context, original, lab, elements, events, progress } = networkEditHarness("regtest");
  const fieldsBefore = json(lab.fields), originalBefore = json(original), walletCount = context.hodlMsigs.length;
  context.hodlWorkspace = "psbt";
  context.hodlApplyNetworkDefault("signet");
  assert.equal(lab.walletNetwork, "regtest");
  assert.deepEqual(events, []);
  context.hodlWorkspace = "msig";

  assert.equal(await context.hodlBuildMsig(progress), false);
  assert.deepEqual(json(context.errorSpec?.vars ?? null), {
    walletNetwork: NETWORK_LABELS.regtest,
    pageNetwork: NETWORK_LABELS.signet,
  });
  assert.equal(context.validationCalls, 0);
  assert.equal(context.hodlMsigs.length, walletCount);
  assert.deepEqual(json(lab.fields), fieldsBefore);
  assert.deepEqual(json(original), originalBefore);
  assert.equal(elements["msig-network"].value, "1");

  context.hodlApplyNetworkDefault("regtest");
  assert.equal(lab.walletNetwork, "regtest");
  assert.deepEqual(events, ["input"]);
  assert.deepEqual(json(lab.fields), fieldsBefore);
  assert.equal(elements["msig-network"].value, "1");
  assert.equal(await context.hodlBuildMsig(progress), true, elements["msig-error"].textContent);
  assert.equal(context.hodlWalletResult.network, "regtest");
  assert.equal(context.validationCalls, 1);
  assert.equal(context.hodlMsigs.length, walletCount + 1);
  assert.deepEqual(json(context.hodlMsigs[context.hodlActiveMsig].fields), fieldsBefore);
  assert.deepEqual(json(original), originalBefore);
});

test("an ordinary hidden multisig station still follows the page network", () => {
  const { context } = harness();
  context.hodlActiveMsig = 0;
  const lab = context.hodlMsigs[0];
  lab.fields = { ...json(fields), network: "testnet", coinType: "1" };
  const { elements, events } = installMsigNetworkBuild(context, "regtest", "1");
  context.hodlWorkspace = "psbt";
  context.hodlApplyNetworkDefault("mainnet");
  assert.equal(context.hodlNetworkChoice, "mainnet");
  assert.equal(lab.walletNetwork, undefined);
  assert.equal(elements["msig-network"].value, "0");
  assert.deepEqual(events, ["input"]);
});

test("a reopened multisig keeps its exact chain until the user chooses another network", async () => {
  const { context, original, lab, elements, progress } = networkEditHarness();
  const originalBefore = json(original), fieldsBefore = json(lab.fields), walletCount = context.hodlMsigs.length;

  for (const pageNetwork of ["mainnet", "testnet", "signet"]) {
    context.hodlNetworkChoice = pageNetwork;
    assert.equal(await context.hodlBuildMsig(progress), false, `${pageNetwork}: derivation must be refused`);
    assert.deepEqual(json(context.errorSpec?.vars ?? null), {
      walletNetwork: NETWORK_LABELS.regtest,
      pageNetwork: NETWORK_LABELS[pageNetwork],
    });
    assert.equal(context.hodlMsigs.length, walletCount, "no wallet was added");
    assert.equal(context.hodlActiveMsig, 0);
    assert.deepEqual(json(original), originalBefore, "the source wallet was not changed");
    assert.deepEqual(json(lab.fields), fieldsBefore, "the saved inputs were not changed");
    assert.equal(lab.result, null);
  }
  assert.equal(context.validationCalls, 0, "each refusal happens before co-signer validation");

  context.hodlApplyNetworkDefault("regtest");
  assert.equal(lab.walletNetwork, "regtest");
  assert.equal(await context.hodlBuildMsig(progress), true, elements["msig-error"].textContent);
  assert.equal(context.hodlWalletResult.network, "regtest");
  assert.equal(context.hodlMsigs.length, walletCount + 1);
  const derived = context.hodlMsigs[context.hodlActiveMsig];
  assert.equal(derived.result.network, "regtest");
  assert.equal(derived.walletNetwork, undefined);
  assert.equal(derived.fields.walletNetwork, undefined);
  assert.equal(derived.result.walletNetwork, undefined);
  assert.deepEqual(json(original), originalBefore);

  // Choosing Signet instead is also an explicit user choice, even though the
  // reopened wallet was for Regtest.
  const second = networkEditHarness();
  second.context.hodlApplyNetworkDefault("signet");
  assert.equal(second.lab.walletNetwork, "signet");
  assert.equal(await second.context.hodlBuildMsig(second.progress), true, second.elements["msig-error"].textContent);
  assert.equal(second.context.hodlWalletResult.network, "signet");
  assert.equal(second.context.hodlMsigs.length, walletCount + 1);
});

test("an edited wallet checks the form family when its network matches the page", async () => {
  for (const [pageNetwork, coinType, formFamily] of [
    ["regtest", "0", "mainnet"],
    ["mainnet", "1", "testnet"],
  ]) {
    const { context, original, lab, elements, progress } = networkEditHarness(pageNetwork, pageNetwork);
    elements["msig-network"].value = coinType;
    const originalBefore = json(original), fieldsBefore = json(lab.fields);
    let keyReads = 0;
    context.hodlValidatedMsigInputs = () => {
      keyReads += 1;
      throw new Error("card 1 key is unreadable");
    };

    assert.equal(await context.hodlBuildMsig(progress), false, `${pageNetwork}: derivation must be refused`);
    assert.equal(keyReads, 0, `${pageNetwork}: no co-signer was read`);
    assert.deepEqual(json(context.errorSpec?.vars ?? null), {
      walletNetwork: NETWORK_LABELS[formFamily],
      pageNetwork: NETWORK_LABELS[pageNetwork],
    });
    assert.equal(context.hodlMsigs.length, 2, "no wallet was added");
    assert.deepEqual(json(original), originalBefore);
    assert.deepEqual(json(lab.fields), fieldsBefore);
    assert.equal(lab.result, null);
  }
});

test("an edited Regtest wallet on a Bitcoin page still names Regtest", async () => {
  const { context, progress } = networkEditHarness("mainnet", "regtest");
  let keyReads = 0;
  context.hodlValidatedMsigInputs = () => {
    keyReads += 1;
    throw new Error("card 1 key is unreadable");
  };
  assert.equal(await context.hodlBuildMsig(progress), false);
  assert.equal(keyReads, 0);
  assert.deepEqual(json(context.errorSpec?.vars ?? null), {
    walletNetwork: NETWORK_LABELS.regtest,
    pageNetwork: NETWORK_LABELS.mainnet,
  });
});

test("a fresh multisig station refuses a family mismatch before reading a co-signer", async () => {
  const { context, original } = harness();
  context.hodlActiveMsig = 0;
  const lab = context.hodlMsigs[0];
  lab.fields = { ...json(fields), network: "testnet", coinType: "1" };
  const { elements, progress } = installMsigNetworkBuild(context, "mainnet", "1");
  const originalBefore = json(original), fieldsBefore = json(lab.fields);
  let keyReads = 0;
  context.hodlValidatedMsigInputs = () => {
    keyReads += 1;
    throw new Error("card 1 key is unreadable");
  };

  assert.equal(await context.hodlBuildMsig(progress), false);
  assert.equal(keyReads, 0, "the unreadable key in card 1 was never read");
  assert.deepEqual(json(context.errorSpec?.vars ?? null), {
    walletNetwork: NETWORK_LABELS.testnet,
    pageNetwork: NETWORK_LABELS.mainnet,
  });
  assert.equal(context.hodlMsigs.length, 2, "no wallet was added");
  assert.deepEqual(json(original), originalBefore);
  assert.deepEqual(json(lab.fields), fieldsBefore);
  assert.equal(lab.result, null);

  // The early network check must not replace the existing coin-type failure
  // with either a network mismatch or the unreadable co-signer error.
  elements["msig-network"].value = "unreadable";
  context.hodlNetworkChoice = "testnet";
  assert.equal(await context.hodlBuildMsig(progress), false);
  assert.equal(context.errorSpec.raw, "coin-type-sentinel");
  assert.equal(keyReads, 0);
  assert.equal(context.hodlMsigs.length, 2);
});

test("the page network changes only unfinished multisig inputs", () => {
  for (const selected of ["station", "unfinished"]) {
    const { context, original } = harness();
    if (selected === "station") context.hodlActiveMsig = 0;
    else original.result = null;
    const { elements, events } = installMsigNetworkBuild(context, "regtest", "1");
    context.hodlApplyNetworkDefault("mainnet");
    assert.deepEqual(events, ["input"], selected);
    assert.equal(elements["msig-network"].value, "0", selected);
  }

  const { context, original } = harness();
  original.result = { ...original.result, network: "regtest" };
  const { elements, events } = installMsigNetworkBuild(context, "regtest", "1");
  const before = json(original);
  context.hodlWalletResult = original.result;
  for (const choice of ["signet", "mainnet"]) {
    events.length = 0;
    context.hodlApplyNetworkDefault(choice);
    assert.deepEqual(events, [], `${choice}: a finished wallet's form was changed`);
    assert.equal(elements["msig-network"].value, "1", `${choice}: a finished wallet's coin type changed`);
    assert.deepEqual(json(original), before, `${choice}: a finished wallet changed`);
    assert.equal(original.walletNetwork, undefined, `${choice}: a finished wallet gained a station network`);
    assert.equal(context.hodlWalletResult, original.result, `${choice}: the shown wallet result changed`);
  }
});

test("the page network changes a multisig station that still holds a result", () => {
  const { context } = harness();
  context.hodlActiveMsig = 0;
  context.hodlMsigs[0].result = { kind: "msig", network: "regtest" };
  const { elements, events } = installMsigNetworkBuild(context, "regtest", "1");
  context.hodlApplyNetworkDefault("mainnet");
  assert.deepEqual(events, ["input"]);
  assert.equal(elements["msig-network"].value, "0");
});

function summaryNetworkHarness() {
  const elements = Object.fromEntries([
    "key-summary-fingerprint", "key-summary-method", "key-summary-script", "key-summary-network",
    "key-summary-path", "key-summary-lifehash", "key-edit-inputs", "msig-summary-policy",
    "msig-summary-script", "msig-summary-network", "msig-edit-inputs",
  ].map((id) => [id, {
    hidden: true,
    textContent: "",
    innerHTML: "",
    disabled: true,
    removeAttribute() {},
  }]));
  const context = vm.createContext({
    hodlKeys: [],
    hodlActiveKey: -1,
    hodlMsigs: [],
    hodlActiveMsig: -1,
    hodlNetworkChoice: "signet",
    hodlNetworkNames: NETWORK_LABELS,
    hodlTText: (text) => text,
    document: { getElementById: (id) => elements[id] || null },
    hodlKeySummaryMethodText: () => "",
    hodlKeySummaryScript: () => "",
    hodlKeySummaryPath: () => "",
    hodlPublicInlineHtml: () => "",
    hodlFillKeyTabLifehash() {},
    hodlSizeKeySummaryLifehash() {},
    hodlEditKeyInputs() {},
    hodlEditMsigInputs() {},
    hodlMsigPolicyName: () => "",
    hodlMsigScriptLabel: () => "",
    requestAnimationFrame() {},
  });
  runRealAppSlice(context, "hodlPaintKeySummary");
  runRealAppSlice(context, "hodlPaintMsigSummary");
  return { context, elements };
}

test("finished key and multisig summaries name their own result network", () => {
  const { context, elements } = summaryNetworkHarness();
  const ids = ["key-summary-network", "msig-summary-network"];
  for (const network of Object.keys(NETWORK_LABELS)) {
    context.hodlKeys = [{ isLab: false, result: { network } }];
    context.hodlActiveKey = 0;
    context.hodlMsigs = [{ isLab: false, result: { kind: "msig", network, script: "p2wsh" } }];
    context.hodlActiveMsig = 0;
    context.hodlPaintKeySummary();
    context.hodlPaintMsigSummary();
    for (const id of ids) {
      assert.equal(elements[id].textContent, NETWORK_LABELS[network], `${id}: ${network}`);
      assert.equal(elements[id].hidden, false, `${id}: ${network}`);
    }
  }

  context.hodlTText = (text) => `repainted:${text}`;
  context.hodlPaintKeySummary();
  context.hodlPaintMsigSummary();
  for (const id of ids) assert.equal(elements[id].textContent, `repainted:${NETWORK_LABELS.regtest}`, `${id}: repaint`);

  for (const result of [{}, { network: "unknown" }, null]) {
    context.hodlKeys[0].result = result;
    context.hodlMsigs[0].result = result;
    context.hodlPaintKeySummary();
    context.hodlPaintMsigSummary();
    for (const id of ids) {
      assert.equal(elements[id].textContent, "", `${id}: unknown network text`);
      assert.equal(elements[id].hidden, true, `${id}: unknown network visibility`);
    }
  }

  const shell = readFileSync(new URL("../src/shell.html", import.meta.url), "utf8");
  for (const id of ids) assert.ok(shell.includes(`id="${id}"`), `${id} is missing from the shell`);
});

function restoreNetworkHarness(state, pageNetwork) {
  const elements = { "msig-card": { hidden: true }, "msig-network": { value: "" } };
  const context = vm.createContext({
    hodlMsigs: [state],
    hodlActiveMsig: 0,
    hodlNetworkChoice: pageNetwork,
    hodlNetworkDefault: pageNetwork === "mainnet" ? "mainnet" : "testnet",
    hodlWalletResult: null,
    hodlRevealPrivate: false,
    document: { getElementById: (id) => elements[id] || null },
    hodlStandardMsigPurpose: () => 48,
    hodlReadMsigPurpose: () => 48,
    hodlHardeningFromFields: () => ({}),
  });
  for (const name of [
    "hodlSyncWorkspaceCounts", "hodlResetMsigForm", "hodlClearMsigOut", "hodlSyncMsigResultView", "hodlSyncMsigClearButton",
    "hodlSetMsigThresholdLock", "hodlSetMsigThresholds", "hodlSetMsigScript", "hodlSetMsigPurpose", "hodlUpdateMsigLegacyControls",
    "hodlSyncSelect", "hodlUpdateCoinTypeHelp", "hodlSetHardeningControls", "hodlUpdateHardeningHelp", "hodlUpdateAddressEstimate",
    "hodlFillKeys", "hodlSetWorkspaceError", "hodlShowMsig",
  ]) context[name] = () => {};
  for (const name of ["hodlDefaultCoinType", "hodlNetworkFromCoinType", "hodlRestoreMsig"]) runRealAppSlice(context, name);
  context.hodlRestoreMsig();
  return { context, elements };
}

test("choosing a network does not mark a fresh multisig station as wallet-filled", () => {
  const { context } = harness();
  context.hodlActiveMsig = 0;
  const lab = context.hodlMsigs[0];
  lab.fields = { coinType: "1", network: "testnet" };
  installMsigNetworkBuild(context, "testnet", "1");

  context.hodlApplyNetworkDefault("signet");
  assert.equal(lab.walletNetwork, undefined);

  // Park the station with its Testnet inputs. Restoring it on Bitcoin must
  // follow the page because no wallet filled this station.
  const { elements } = restoreNetworkHarness(lab, "mainnet");
  assert.equal(elements["msig-network"].value, "0");
});

test("restore updates only a fresh station's coin type to follow the page", () => {
  const cases = [
    ["station stored on Testnet, page on Bitcoin", { isLab: true, fields: { coinType: "1", network: "testnet" }, result: null }, "mainnet", "0"],
    ["station stored on Mainnet, page on Signet", { isLab: true, fields: { coinType: "0", network: "mainnet" }, result: null }, "signet", "1"],
    ["station filled from a Regtest wallet, page on Bitcoin", { isLab: true, walletNetwork: "regtest", fields: { coinType: "1", network: "testnet" }, result: null }, "mainnet", "1"],
    ["finished Testnet wallet, page on Bitcoin", { isLab: false, fields: { coinType: "1", network: "testnet" }, result: { kind: "msig", network: "testnet" } }, "mainnet", "1"],
  ];
  for (const [label, state, pageNetwork, expected] of cases) {
    const { context, elements } = restoreNetworkHarness(state, pageNetwork);
    assert.equal(context.hodlMsigs[0].fields.coinType, expected, label);
    assert.equal(elements["msig-network"].value, expected, label);
  }
});

test("a network choice keeps the selected finished multisig in the shared wallet slot", () => {
  const { context, original } = harness();
  const { elements, events } = installMsigNetworkBuild(context, "testnet", "1");
  const keyStation = { isLab: true, id: 0, fields: {}, result: null };
  Object.assign(elements, {
    network: {
      value: "1'",
      dispatchEvent(event) {
        events.push(event.type);
        if (event.type === "input") context.hodlInvalidateLiveKeyResult();
      },
    },
    "network-harden": { checked: true },
    "msig-n": { value: "3" },
    "msig-m": { value: "2" },
  });
  Object.assign(context, {
    hodlWorkspace: "msig",
    hodlKeys: [keyStation],
    hodlActiveKey: 0,
    hodlWalletResult: original.result,
    hodlOutEl: { innerHTML: "" },
    hodlMsigErrorSpec: null,
    hodlStopDerivation() {},
    hodlResetDerivationProgress() {},
    hodlDisposeDroppedWallets() {},
    hodlScriptKind: () => "p2wsh",
    hodlSelectedLegacyMultisigStandard: () => "bip48",
    hodlReadHardening: () => ({}),
    hodlMergeMsigXpubs() {},
    hodlMsigRowSpec() {},
    hodlSelectedNetwork: () => "mainnet",
    hodlFormatErrorSpec: () => "",
  });
  context.document.querySelectorAll = () => [];
  // The hidden #network input and the following tab change use the real
  // invalidator and capture, not the build fixture's dispatch/capture stubs.
  for (const name of ["hodlInvalidateLiveKeyResult", "hodlCaptureMsig"]) runRealAppSlice(context, name);
  const result = original.result;
  for (const choice of ["testnet", "signet", "mainnet"]) {
    events.length = 0;
    context.hodlApplyNetworkDefault(choice);
    assert.deepEqual(events, ["input", "change"], `${choice}: the hidden Key Station form did not run`);
    assert.equal(context.hodlWalletResult, result, `${choice}: the hidden Key Station handler emptied the shared slot`);
    context.hodlCaptureMsig();
    assert.equal(original.result, result, `${choice}: the tab capture dropped the finished multisig's result`);
  }
});
