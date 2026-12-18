// Preview private-material file loaders (#1411 phase 2a). The loaders and the
// real Journal importer run from source with spec-faithful collaborators;
// policy outcomes come from the issue's online/offline/network/opt-in matrix.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";
import { isMainnetPrivateKeyText, lockDecision } from "../src/js/online-lock.js";
import { base58checkDecode } from "../src/js/base58.js";

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const read = (path) => readFileSync(join(root, path), "utf8");
const appSource = read("src/js/app.js");
const lightningSource = read("src/js/lightning.js");
const coreSource = read("src/js/core-wallet-ui.js");
const TEST_NETWORKS = ["testnet", "signet", "regtest"];
const MAINNET_WIF = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn";
const TESTNET_WIF = "cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87JcbXMTcA";
// Private key 1, uncompressed: 51 characters, so "c" + it is testnet-WIF-shaped.
const MAINNET_UNCOMPRESSED_WIF = "5HpHagT65TZzG1PH3CSu63k8DbpvD8s5ip4nEB3kEsreAnchuDf";
// BIP-32 test vector 1's master private and public keys.
const MAINNET_XPRV = "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi";
const MAINNET_XPUB = "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8";
const XPRV_DESCRIPTOR = `wpkh(${MAINNET_XPRV}/0/*)`;
const XPUB_DESCRIPTOR = `wpkh(${MAINNET_XPUB}/0/*)`;
const WIF_DESCRIPTOR = `wpkh(${MAINNET_WIF})`;
const REFUSAL = "refusal sentinel";

const closingBrace = (source, start) => {
  const open = source.indexOf("{", start);
  assert.ok(open >= 0);
  let depth = 0;
  for (let index = open; index < source.length; index++) {
    if (source[index] === "{") depth++;
    else if (source[index] === "}") {
      depth--;
      if (depth === 0) return index;
    }
  }
  throw new Error("unclosed source slice");
};
const functionSlice = (source, name) => {
  let start = source.indexOf(`async function ${name}(`);
  if (start < 0) start = source.indexOf(`function ${name}(`);
  assert.ok(start >= 0, name);
  return source.slice(start, closingBrace(source, start) + 1);
};
const constSlice = (source, name, required = true) => {
  const start = source.indexOf(`const ${name} =`);
  if (start < 0) {
    assert.equal(required, false, name);
    return "";
  }
  const end = closingBrace(source, start);
  return source.slice(start, source.indexOf(";", end) + 1);
};
const assignmentSlice = (source, marker) => {
  const start = source.indexOf(marker);
  assert.ok(start >= 0, marker);
  const end = closingBrace(source, start);
  return source.slice(start, source.indexOf(";", end) + 1);
};
const arrowSlice = (source, name) => {
  const start = source.indexOf(`const ${name} =`);
  assert.ok(start >= 0, name);
  const arrow = source.indexOf("=> {", start);
  assert.ok(arrow >= 0, name);
  const end = closingBrace(source, arrow);
  return source.slice(start, source.indexOf(";", end) + 1);
};
const keyManagerBody = (() => {
  const marker = "if (keyManagerFile) keyManagerFile.onchange = async () => {";
  const start = appSource.indexOf(marker);
  assert.ok(start >= 0);
  return appSource.slice(appSource.indexOf("{", start) + 1, closingBrace(appSource, start));
})();

const policy = ({ online = true, optIn = false } = {}) => ({
  fileAllowed: ({ network, privateMaterial } = {}) => privateMaterial === false || !online || optIn || TEST_NETWORKS.includes(network),
  fileRefusal: () => REFUSAL,
});

// Run the real app.js fileAllowed with the real lockDecision, rather than
// reimplementing the policy in the wallet-classifier tests.
const realFileLock = ({ online = true, optIn = false } = {}) => {
  const context = vm.createContext({
    ended: false,
    online: () => online,
    state: { getOptIn: () => optIn },
    hodlOnlineLockDecision: lockDecision,
  });
  vm.runInContext(`${arrowSlice(appSource, "fileAllowed")}\nthis.fileAllowed = fileAllowed;`, context);
  return { fileAllowed: context.fileAllowed, fileRefusal: () => REFUSAL };
};

function hsmHarness({ online = true, optIn = false, network = "mainnet", preview = true, lockPresent = true, goOnlineDuringRead = false } = {}) {
  const input = { value: "chosen", files: [] };
  const error = { textContent: "", dataset: {} };
  const session = { textContent: "" };
  const seed = { value: "typed words" };
  const elements = { "ln-hsm-file": input, "ln-error": error, "ln-session": session, "ln-seed": seed };
  const posted = [];
  let reads = 0;
  let liveOnline = online;
  let readBytes = null;
  const liveLock = {
    fileAllowed: (info) => policy({ online: liveOnline, optIn }).fileAllowed(info),
    fileRefusal: () => REFUSAL,
  };
  input.files = [{
    size: 32,
    arrayBuffer: async () => {
      reads++;
      if (goOnlineDuringRead) liveOnline = true;
      readBytes = Uint8Array.from({ length: 32 }, (_, index) => index + 1);
      return readBytes.buffer;
    },
  }];
  const context = vm.createContext({
    __ENTROPYLAB_PREVIEW__: preview,
    hodlLnOnlineLock: lockPresent ? liveLock : null,
    document: { getElementById: (id) => elements[id] ?? null },
    hodlLnHsmRun: 0,
    hodlLnHsmPending: false,
    hodlLnHsmReading: false,
    hodlLnHsmDeriveQueued: false,
    hodlLnHsmLoaded: false,
    hodlLnWorker: null,
    hodlLnEnsureWorker: () => ({ postMessage: (message) => posted.push(message) }),
    hodlLnClearResult() {},
    hodlLnRender() {},
    hodlLnShowError: (element, exception) => {
      element.textContent = exception.message;
      element.dataset.code = exception.code || "";
    },
    hodlLnJournalLog() {},
    lnInvPageNetwork: () => network,
    t: (text) => text,
  });
  vm.runInContext([
    constSlice(lightningSource, "hodlLnFileLock", false),
    functionSlice(lightningSource, "hodlLnReadHsmFile"),
    "this.readHsm = hodlLnReadHsmFile;",
  ].join("\n"), context);
  return { context, input, error, posted, reads: () => reads, bytes: () => readBytes, run: () => context.readHsm() };
}

test("hsm_secret refuses online mainnet before reading; allowed and release loads read as today", async () => {
  const refused = hsmHarness();
  await refused.run();
  assert.equal(refused.reads(), 0, "a locked hsm_secret was read");
  assert.equal(refused.posted.length, 0, "a locked hsm_secret reached the worker");
  assert.equal(refused.error.dataset.code, "online-lock");
  assert.equal(refused.error.textContent, REFUSAL);
  assert.equal(refused.input.value, "");

  for (const options of [
    { network: "testnet" },
    { online: false },
    { optIn: true },
    { preview: false },
  ]) {
    const loaded = hsmHarness(options);
    await loaded.run();
    assert.equal(loaded.reads(), 1, JSON.stringify(options));
    assert.equal(loaded.posted[0]?.type, "load-hsm", JSON.stringify(options));
    assert.equal(loaded.error.textContent, "", JSON.stringify(options));
    assert.notEqual(loaded.error.dataset.code, "online-lock", JSON.stringify(options));
  }

  // A preview build without the lock fails closed before reading, even on a
  // test network; a release build never consults it.
  const noLock = hsmHarness({ network: "testnet", lockPresent: false });
  await noLock.run();
  assert.equal(noLock.reads(), 0, "a preview hsm_secret was read with no lock");
  assert.equal(noLock.error.dataset.code, "online-lock");
  const releaseNoLock = hsmHarness({ preview: false, lockPresent: false });
  await releaseNoLock.run();
  assert.equal(releaseNoLock.reads(), 1);
});

test("hsm_secret is judged again after the read, before anything reaches the worker", async () => {
  const harness = hsmHarness({ online: false, goOnlineDuringRead: true });
  await harness.run();
  assert.equal(harness.reads(), 1);
  assert.equal(harness.posted.length, 0, "the late-online hsm_secret reached the worker");
  assert.equal(harness.error.dataset.code, "online-lock");
  assert.equal(harness.error.textContent, REFUSAL);
  assert.equal(harness.input.value, "");
  assert.ok(harness.bytes().every((byte) => byte === 0), "the refused hsm_secret bytes were not zeroed");
});

const coreLockSource = () => [
  coreSource.match(/const CORE_WALLET_NETWORKS = \[[^\n]+\];/)?.[0] ?? "",
  coreSource.match(/const CORE_WALLET_PUBLIC_RECORDS = new Set\(\[[\s\S]*?\]\);/)?.[0] ?? "",
  ...["CORE_WALLET_PUBLIC_EXTENDED", "CORE_WALLET_TESTNET_PUBLIC_EXTENDED", "CORE_WALLET_BECH32_ADDRESS", "CORE_WALLET_TESTNET_PRIVATE"]
    .map((name) => coreSource.match(new RegExp(`const ${name} = [^\\n]+;`))?.[0] ?? ""),
  constSlice(coreSource, "coreWalletDecodes", false),
  constSlice(coreSource, "coreWalletIsPublicExtended", false),
  constSlice(coreSource, "coreWalletIsTestnetPrivate", false),
  constSlice(coreSource, "descriptorTextKeys", false),
  constSlice(coreSource, "descriptorInfo", false),
  constSlice(coreSource, "privateMaterial", false),
  constSlice(coreSource, "walletLockInfo", false),
];
const walletDoc = (network, { privateKeys = false, encrypted = false, records = null, descriptors = null } = {}) => ({
  network,
  descriptors: descriptors ?? (privateKeys ? [{ descriptor: "", keys: [{}] }] : []),
  records: records ?? (encrypted ? [{ name: "walletdescriptorcryptedkey" }] : []),
});
const descriptorWallet = (network, descriptor, keys = []) => walletDoc(network, {
  descriptors: [{ descriptor, keys }],
  records: [{ name: "walletdescriptor" }],
});
function coreLoadHarness(fixture, { online = true, optIn = false, preview = true, lockPresent = true, lock = undefined } = {}) {
  const bytes = Uint8Array.from([1, 2, 3, 4]);
  const context = vm.createContext({
    __ENTROPYLAB_PREVIEW__: preview,
    CORE_WALLET_MAX_BYTES: 1024,
    onlineLock: lock === undefined ? (lockPresent ? policy({ online, optIn }) : null) : lock,
    isMainnetPrivateKeyText,
    base58checkDecode,
    hodlCoreWallet: { parseWalletDat: () => fixture },
    doc: null,
    file: {},
    fileName: "wallet.dat",
    added: 0,
    t: (text) => text,
  });
  vm.runInContext([
    ...coreLockSource(),
    constSlice(coreSource, "fileLock", false),
    constSlice(coreSource, "loadBytes"),
    "this.loadBytes = loadBytes;",
  ].join("\n"), context);
  if (preview) {
    const assignment = coreSource.match(/file\.hodlWalletInfo = [^\n]+;/)?.[0];
    assert.ok(assignment);
    vm.runInContext(assignment, context);
  }
  return { context, bytes, file: context.file, run: () => context.loadBytes(bytes, "wallet.dat") };
}

test("wallet.dat follows its recorded chain, wipes refused bytes, and preserves watch-only/release loads", () => {
  for (const fixture of [
    walletDoc("mainnet", { privateKeys: true }),
    walletDoc("mainnet", { encrypted: true }),
    // An encrypted descriptor key whose descriptor is missing never attaches
    // to a descriptor; its record name alone must refuse it (Bitcoin Core
    // writes "walletdescriptorckey").
    walletDoc("mainnet", { records: [{ name: "walletdescriptorckey", orphan: true }] }),
    walletDoc("mainnet", { records: [{ name: "ckey" }] }),
    // A record name Core does not write fails closed.
    walletDoc("mainnet", { records: [{ name: "somethingelse" }] }),
    walletDoc(undefined),
  ]) {
    const refused = coreLoadHarness(fixture);
    assert.throws(refused.run, (error) => {
      assert.equal(error?.code, "online-lock");
      assert.equal(error?.message, REFUSAL);
      return true;
    });
    assert.ok(refused.bytes.every((byte) => byte === 0), "the refused file bytes were not zeroed");
    assert.equal(refused.context.doc, null);
  }

  const watchOnly = coreLoadHarness(walletDoc("mainnet", { records: [{ name: "walletdescriptor" }, { name: "walletdescriptorcache" }, { name: "bestblock" }, { name: "name" }, { name: "tx" }] }));
  watchOnly.run();
  assert.equal(watchOnly.context.doc.network, "mainnet");

  // A preview build without the lock fails closed, even for a test network.
  const noLock = coreLoadHarness(walletDoc("testnet", { privateKeys: true }), { lockPresent: false });
  assert.throws(noLock.run, (error) => error?.code === "online-lock");
  assert.equal(noLock.context.doc, null);
  const releaseNoLock = coreLoadHarness(walletDoc("mainnet", { privateKeys: true }), { lockPresent: false, preview: false });
  releaseNoLock.run();
  assert.equal(releaseNoLock.context.doc.network, "mainnet");

  for (const [fixture, options] of [
    [walletDoc("testnet", { privateKeys: true }), {}],
    [walletDoc("mainnet", { privateKeys: true }), { online: false }],
    [walletDoc("mainnet", { privateKeys: true }), { optIn: true }],
    [walletDoc("mainnet", { privateKeys: true }), { preview: false }],
  ]) {
    const loaded = coreLoadHarness(fixture, options);
    loaded.run();
    assert.equal(loaded.context.doc, fixture);
  }
});

test("a wallet.dat read that settles after a wipe loads and clears nothing", () => {
  // CodeRabbit on #1771: every wipe bumps the generation, and the change
  // handler compares it after the await, before loadBytes and in its catch.
  const handler = coreSource.slice(coreSource.indexOf('file.addEventListener("change"'));
  const body = handler.slice(0, handler.indexOf("\n  });") + 6);
  const captured = body.indexOf("const generation = loadGeneration;");
  const read = body.indexOf("await chosen.arrayBuffer()");
  const stale = body.indexOf("if (generation !== loadGeneration) {");
  const load = body.indexOf("loadBytes(bytes, chosen.name)");
  assert.ok(captured >= 0 && captured < read && read < stale && stale < load, "the generation is not checked between the read and the load");
  assert.match(body.slice(stale, load), /bytes\.fill\(0\);\s*return;/);
  assert.match(body.slice(body.indexOf("catch (exception)")), /^catch \(exception\) \{\s*if \(generation !== loadGeneration\) return;\s*doc = null;/);
  for (const name of ["wipe.onclick = () => {", "const teardown = () => {"]) {
    const start = coreSource.indexOf(name);
    assert.match(coreSource.slice(start, start + 200), /loadGeneration \+= 1;/, name);
  }
});

test("wallet.dat descriptor text and key networks use the real fileAllowed decision", () => {
  for (const [label, fixture] of [
    ["an xprv only in the descriptor text", descriptorWallet("mainnet", XPRV_DESCRIPTOR)],
    ["a WIF only in the descriptor text", descriptorWallet("mainnet", WIF_DESCRIPTOR)],
    ["a mainnet xprv in a testnet-chain wallet", descriptorWallet("testnet", XPRV_DESCRIPTOR)],
    ["a mainnet xpub naming the network of a key record", descriptorWallet("testnet", XPUB_DESCRIPTOR, [{}])],
    ["a walletdescriptor record whose text could not be read", walletDoc("testnet", { records: [{ name: "walletdescriptor", error: "truncated" }] })],
    // GLM 5.3 on #1771: a character glued to a key must not hide it.
    ["a WIF with a trailing character in a testnet wallet", descriptorWallet("testnet", `wpkh(${MAINNET_WIF}h)`)],
    ["an xprv with a leading character in a testnet wallet", descriptorWallet("testnet", `wpkh(1${MAINNET_XPRV}/0/*)`)],
    ["an xprv hidden behind an xpub prefix", descriptorWallet("testnet", `wpkh(xpub${MAINNET_XPRV}/0/*)`)],
    // CodeRabbit on #1771: an xpub-shaped run must decode as one.
    ["a WIF inside an xpub-shaped run", descriptorWallet("testnet", `wpkh(xpub${MAINNET_WIF}${"a".repeat(55)}/0/*)`)],
    ["a mainnet WIF inside a testnet-WIF-shaped run", descriptorWallet("testnet", `wpkh(c${MAINNET_UNCOMPRESSED_WIF})`)],
  ]) {
    const refused = coreLoadHarness(fixture, { lock: realFileLock() });
    assert.throws(refused.run, (error) => {
      assert.equal(error?.code, "online-lock", label);
      assert.equal(error?.message, REFUSAL, label);
      return true;
    }, label);
    assert.ok(refused.bytes.every((byte) => byte === 0), label);
    assert.equal(refused.context.doc, null, label);
  }

  // Public shapes still load online: an xpub with an origin and checksum,
  // addr() with a bech32 address, raw() hex, and hex public keys.
  for (const descriptor of [
    `wpkh([d34db33f/84h/0h/0h]${MAINNET_XPUB}/0/*)#qwer1234`,
    "addr(bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4)#abcdefgh",
    "raw(6a0b68656c6c6f20776f726c64deadbeefdeadbeefdeadbeefdeadbeefdeadbeef)",
    "multi(1,0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798,79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798)",
  ]) {
    const publicOnly = coreLoadHarness(descriptorWallet("mainnet", descriptor), { lock: realFileLock() });
    publicOnly.run();
    assert.equal(publicOnly.context.doc.network, "mainnet", descriptor);
  }

  // A real test-network WIF still decodes as one and loads online.
  const testnetKey = coreLoadHarness(descriptorWallet("testnet", `wpkh(${TESTNET_WIF})`), { lock: realFileLock() });
  testnetKey.run();
  assert.equal(testnetKey.file.hodlWalletInfo().network, "testnet");
  assert.equal(testnetKey.file.hodlWalletInfo().privateMaterial, true);

  const watchOnly = coreLoadHarness(descriptorWallet("mainnet", XPUB_DESCRIPTOR), { lock: realFileLock() });
  watchOnly.run();
  assert.equal(watchOnly.context.doc.network, "mainnet");
  const watchInfo = watchOnly.file.hodlWalletInfo();
  // Compare primitives: hodlWalletInfo returns an object from the vm realm,
  // whose prototype is intentionally not the test realm's Object.prototype.
  assert.equal(watchInfo.network, "mainnet");
  assert.equal(watchInfo.privateMaterial, false);

  const mixed = coreLoadHarness(descriptorWallet("testnet", XPRV_DESCRIPTOR), { lock: realFileLock({ online: false }) });
  mixed.run();
  const mixedInfo = mixed.file.hodlWalletInfo();
  assert.equal(mixedInfo.network, "mainnet");
  assert.equal(mixedInfo.privateMaterial, true);
});

function coreAddHarness(unit, { online = true, optIn = false, preview = true, lockPresent = true, network = "testnet" } = {}) {
  const appended = [];
  const error = { textContent: "" };
  const addText = { value: unit.privateDescriptor || unit.descriptor };
  const addGo = {};
  const initialDoc = { network };
  const context = vm.createContext({
    __ENTROPYLAB_PREVIEW__: preview,
    onlineLock: lockPresent ? realFileLock({ online, optIn }) : null,
    isMainnetPrivateKeyText,
    base58checkDecode,
    doc: initialDoc,
    added: 0,
    addText,
    addInternal: { checked: false },
    addActive: { checked: false },
    addGo,
    deps: {},
    hodlCoreWallet: {
      unitFromDescriptor: () => unit,
      appendDescriptorRows: (current, addedUnit) => {
        appended.push({ doc: current, unit: addedUnit });
        return [["appended"]];
      },
      buildWalletDat: (current, rows) => ({ current, rows }),
      parseWalletDat: (built) => ({ network: built.current.network, rows: built.rows }),
    },
    setError: (message) => { error.textContent = message || ""; },
    syncAddGo() {},
    render() {},
    t: (text) => text,
  });
  vm.runInContext([
    ...coreLockSource(),
    constSlice(coreSource, "fileLock", false),
    assignmentSlice(coreSource, "addGo.onclick ="),
  ].join("\n"), context);
  return { context, appended, error, addText, initialDoc, run: () => addGo.onclick() };
}

test("Add descriptor applies the live lock to the new unit before appending", () => {
  const privateUnit = { descriptor: XPUB_DESCRIPTOR, privateDescriptor: XPRV_DESCRIPTOR };
  const refused = coreAddHarness(privateUnit);
  refused.run();
  assert.equal(refused.appended.length, 0, "a mainnet private descriptor was appended online");
  assert.strictEqual(refused.context.doc, refused.initialDoc);
  assert.equal(refused.context.added, 0);
  assert.equal(refused.error.textContent, REFUSAL);
  assert.equal(refused.addText.value, "");

  const noLock = coreAddHarness(privateUnit, { lockPresent: false });
  noLock.run();
  assert.equal(noLock.appended.length, 0, "a preview add without the lock was not refused");
  assert.strictEqual(noLock.context.doc, noLock.initialDoc);
  assert.equal(noLock.addText.value, "");
  assert.notEqual(noLock.error.textContent, "");

  const watchOnly = coreAddHarness({ descriptor: XPUB_DESCRIPTOR, privateDescriptor: null }, { network: "mainnet" });
  watchOnly.run();
  assert.equal(watchOnly.appended.length, 1);
  assert.equal(watchOnly.context.added, 1);
  assert.equal(watchOnly.error.textContent, "");

  for (const options of [{ online: false }, { optIn: true }, { preview: false, lockPresent: false }]) {
    const loaded = coreAddHarness(privateUnit, options);
    loaded.run();
    assert.equal(loaded.appended.length, 1, JSON.stringify(options));
    assert.equal(loaded.context.added, 1, JSON.stringify(options));
    assert.equal(loaded.error.textContent, "", JSON.stringify(options));
  }
});

test("the shared preview wipe calls the Core teardown without a pagehide", () => {
  const core = vm.createContext({
    doc: walletDoc("mainnet", { privateKeys: true }),
    added: 1,
    loadGeneration: 0,
    addText: { value: "private descriptor" },
    reveal: { checked: true },
    setError() {},
    render() {},
    wipe: {},
  });
  vm.runInContext([
    assignmentSlice(coreSource, "wipe.onclick ="),
    constSlice(coreSource, "teardown"),
    "this.teardown = teardown;",
  ].join("\n"), core);
  const coreFile = { hodlWipe: core.teardown };
  const context = vm.createContext({
    __ENTROPYLAB_PREVIEW__: true,
    document: {
      getElementById: (id) => id === "core-file" ? coreFile : null,
      querySelectorAll: () => [],
    },
    addEventListener() {},
    hodlWalletResult: null,
    hodlKeys: [],
    hodlKeyManagerPending: [],
    hodlCommittedResults: new Set(),
  });
  vm.runInContext(`${functionSlice(appSource, "hodlInitSecretFieldAutoClear")}\nhodlInitSecretFieldAutoClear();\nhodlClearSecretFields();`, context);
  assert.equal(core.doc, null, "the parsed wallet survived the shared wipe");
  assert.equal(core.added, 0);
  assert.equal(core.addText.value, "");
  assert.equal(core.reveal.checked, false);
  assert.match(coreSource, /file\.hodlWipe = teardown;/);
  assert.match(coreSource, /file\.hodlWalletInfo = \(\) =>/);
});

function journalHarness({ online = true, optIn = false, preview = true, lockPresent = true, kind = "mainnet", goOnlineDuringDialog = false } = {}) {
  let isOnline = online;
  const status = [], logs = [], judged = [], derived = [];
  let decisionCalls = 0, deriveCalls = 0, capacityCalls = 0, renderCalls = 0, sharedWipes = 0, refusalCalls = 0;
  const secretBytes = Uint8Array.from([7, 8, 9]);
  const mainnetEntry = {
    name: "mainnet-import",
    fields: { seed: MAINNET_WIF, network: "mainnet", pass: secretBytes, privateKeys: { wif: MAINNET_WIF } },
  };
  const archivedEntry = {
    name: "mainnet-archived",
    fields: { seed: MAINNET_WIF, network: "mainnet", privateKeys: { wif: MAINNET_WIF } },
  };
  const testnetEntry = {
    name: "testnet-import",
    fields: { seed: TESTNET_WIF, network: "testnet", privateKeys: { wif: TESTNET_WIF } },
  };
  const proposed = kind === "testnet"
    ? { keys: [testnetEntry], ignoredKeys: [] }
    : { keys: [mainnetEntry], ignoredKeys: [archivedEntry] };
  const pendingBefore = {
    name: "pending-before",
    fields: { seed: TESTNET_WIF, network: "testnet", privateKeys: { wif: TESTNET_WIF } },
  };
  const stationBefore = {
    name: "station-before",
    fields: { seed: TESTNET_WIF, network: "testnet", privateKeys: { wif: TESTNET_WIF } },
    result: { network: "testnet" },
  };
  const ignoredBefore = {
    name: "ignored-before",
    fields: { seed: TESTNET_WIF, network: "testnet", privateKeys: { wif: TESTNET_WIF } },
  };
  const context = vm.createContext({
    __ENTROPYLAB_PREVIEW__: preview,
    hodlJournalGeneration: 7,
    hodlKeyManagerFileRequest: 0,
    hodlActiveDerivation: null,
    hodlJournalKeyDerivation: null,
    hodlJournalMaxFileLength: 1024,
    hodlJournalUnlocked: () => true,
    hodlJournalKeys: {},
    hodlJournalOpenExport: async () => ({ kind: "key-manager", content: "vault" }),
    parseKeyVault: () => proposed,
    hodlKeyManagerCapacityError: () => {
      capacityCalls++;
      return null;
    },
    hodlKeyManagerDecision: async () => {
      decisionCalls++;
      if (goOnlineDuringDialog) isOnline = true;
      return "derive";
    },
    hodlKeyManagerPending: [pendingBefore],
    hodlKeyManagerIgnored: [ignoredBefore],
    hodlKeys: [stationBefore],
    hodlKeyManagerIds: new Set(["existing"]),
    hodlKeyManagerActiveId: "existing",
    hodlKeyManagerStates: () => [stationBefore, pendingBefore],
    hodlKeyManagerImportedState: (entry) => entry,
    keyVaultIdentity: (state) => state.name,
    hodlKeyManagerRender: () => { renderCalls++; },
    hodlKeyManagerStatus: (message, isError) => status.push({ message, isError }),
    hodlJournalLog: (...entry) => logs.push(entry),
    hodlKeyManagerDeriveInputs: async (states) => {
      deriveCalls++;
      derived.push([...states]);
    },
    hodlClearSecretFields: () => { sharedWipes++; },
    hodlTText: (text) => text,
  });
  if (lockPresent) {
    context.hodlFileLock = {
      journalImportAllowed: (states) => {
        judged.push([...states]);
        if (!isOnline || optIn) return true;
        return states.every((state) => {
          const fields = state?.fields && typeof state.fields === "object" ? state.fields : {};
          const values = Object.values(fields);
          if (fields.privateKeys && typeof fields.privateKeys === "object") values.push(...Object.values(fields.privateKeys));
          if (values.includes(MAINNET_WIF)) return false;
          return !fields.seed || TEST_NETWORKS.includes(fields.network);
        });
      },
      fileRefusal: () => {
        refusalCalls++;
        return REFUSAL;
      },
    };
  }
  vm.runInContext(`${functionSlice(appSource, "hodlKeyManagerImportFile")}\nthis.importFile = hodlKeyManagerImportFile;`, context);
  const file = { size: 4, text: async () => "encrypted export" };
  return {
    context, proposed, pendingBefore, stationBefore, ignoredBefore, secretBytes,
    status, logs, judged, derived,
    counts: () => ({ decisionCalls, deriveCalls, capacityCalls, renderCalls, sharedWipes, refusalCalls }),
    run: () => context.importFile(file, true),
  };
}

test("a refused Journal import adds nothing, never derives, and leaves the existing session untouched", async () => {
  const harness = journalHarness();
  await harness.run();
  const mainnetEntry = harness.proposed.keys[0], archivedEntry = harness.proposed.ignoredKeys[0];
  assert.equal(harness.context.hodlKeyManagerPending.length, 1);
  assert.strictEqual(harness.context.hodlKeyManagerPending[0], harness.pendingBefore);
  assert.equal(harness.context.hodlKeyManagerIgnored.length, 1);
  assert.strictEqual(harness.context.hodlKeyManagerIgnored[0], harness.ignoredBefore);
  assert.strictEqual(harness.context.hodlKeys[0], harness.stationBefore);
  assert.equal(harness.judged.length, 1);
  assert.deepEqual(harness.judged[0], [mainnetEntry, archivedEntry]);
  assert.equal(harness.counts().capacityCalls, 0, "the capacity check ran before the refusal");
  assert.equal(harness.counts().decisionCalls, 0, "the preview decision dialog opened");
  assert.equal(harness.counts().deriveCalls, 0, "the refused import derived keys");
  assert.equal(harness.counts().renderCalls, 0);
  assert.equal(harness.counts().sharedWipes, 0, "the import called the shared session wipe");
  assert.equal(harness.context.hodlKeyManagerActiveId, "existing");
  assert.deepEqual([...harness.context.hodlKeyManagerIds], ["existing"]);
  assert.equal(harness.status.length, 1);
  assert.equal(harness.status[0].message, REFUSAL);
  assert.equal(harness.status[0].isError, true);
  assert.equal(harness.counts().refusalCalls, 1);
  assert.deepEqual(harness.logs, [["key-manager-import-error", "online-lock", "journal"]]);
  assert.equal(mainnetEntry.fields.seed, "");
  assert.equal(mainnetEntry.fields.privateKeys.wif, "");
  assert.equal(mainnetEntry.fields.pass, "");
  assert.ok(harness.secretBytes.every((byte) => byte === 0), "an imported byte field was not zeroed");
  assert.equal(archivedEntry.fields.seed, "");
  assert.equal(archivedEntry.fields.privateKeys.wif, "");
  assert.equal(harness.pendingBefore.fields.seed, TESTNET_WIF);
  assert.equal(harness.pendingBefore.fields.privateKeys.wif, TESTNET_WIF);
  assert.equal(harness.stationBefore.fields.seed, TESTNET_WIF);
  assert.equal(harness.stationBefore.result.network, "testnet");
  assert.equal(harness.ignoredBefore.fields.privateKeys.wif, TESTNET_WIF);
});

test("a testnet-only Journal file imports through the real importer", async () => {
  const harness = journalHarness({ kind: "testnet" });
  await harness.run();
  const entry = harness.proposed.keys[0];
  assert.equal(harness.judged.length, 2, "judged before and after the review dialog");
  assert.deepEqual(harness.judged[0], [entry]);
  assert.deepEqual(harness.judged[1], [entry]);
  assert.equal(harness.context.hodlKeyManagerPending.length, 2);
  assert.strictEqual(harness.context.hodlKeyManagerPending[0], harness.pendingBefore);
  assert.strictEqual(harness.context.hodlKeyManagerPending[1], entry);
  assert.equal(harness.context.hodlKeyManagerIgnored.length, 1);
  assert.equal(harness.counts().decisionCalls, 1);
  assert.equal(harness.counts().deriveCalls, 1);
  assert.equal(harness.counts().capacityCalls, 2);
  assert.strictEqual(harness.derived[0][0], entry);
  assert.equal(entry.fields.seed, TESTNET_WIF);
  assert.notEqual(harness.status.at(-1).isError, true);
  assert.equal(harness.counts().sharedWipes, 0);
});

test("going online during the Journal review dialog refuses the import before anything is added", async () => {
  // Offline at the first check; the computer goes online while the dialog is
  // open. The going-online wipe runs only when mainnet material is already on
  // the page, so the importer must judge the file again after the dialog.
  const harness = journalHarness({ online: false, goOnlineDuringDialog: true });
  await harness.run();
  assert.equal(harness.judged.length, 2, "the file was judged again after the dialog");
  assert.equal(harness.counts().decisionCalls, 1);
  assert.equal(harness.counts().deriveCalls, 0, "a file refused after the dialog was derived");
  assert.equal(harness.counts().capacityCalls, 1);
  assert.deepEqual(harness.context.hodlKeyManagerPending, [harness.pendingBefore]);
  assert.deepEqual(harness.context.hodlKeyManagerIgnored, [harness.ignoredBefore]);
  assert.deepEqual([...harness.context.hodlKeyManagerIds], ["existing"]);
  assert.equal(harness.status.at(-1).message, REFUSAL);
  assert.equal(harness.status.at(-1).isError, true);
  assert.equal(harness.proposed.keys[0].fields.seed, "");
  assert.equal(harness.counts().sharedWipes, 0);
});

test("Journal mainnet files import offline or with opt-in", async () => {
  for (const options of [{ online: false }, { optIn: true }]) {
    const harness = journalHarness(options);
    await harness.run();
    assert.equal(harness.judged.length, 2, JSON.stringify(options));
    assert.equal(harness.context.hodlKeyManagerPending.length, 2, JSON.stringify(options));
    assert.equal(harness.context.hodlKeyManagerIgnored.length, 2, JSON.stringify(options));
    assert.equal(harness.proposed.keys[0].fields.seed, MAINNET_WIF, JSON.stringify(options));
    assert.equal(harness.counts().decisionCalls, 1, JSON.stringify(options));
    assert.equal(harness.counts().deriveCalls, 1, JSON.stringify(options));
    assert.notEqual(harness.status.at(-1).isError, true, JSON.stringify(options));
  }
});

test("a missing preview Journal lock fails closed", async () => {
  const harness = journalHarness({ kind: "testnet", lockPresent: false });
  await harness.run();
  assert.equal(harness.context.hodlKeyManagerPending.length, 1);
  assert.strictEqual(harness.context.hodlKeyManagerPending[0], harness.pendingBefore);
  assert.equal(harness.judged.length, 0);
  assert.equal(harness.counts().capacityCalls, 0);
  assert.equal(harness.counts().decisionCalls, 0);
  assert.equal(harness.counts().deriveCalls, 0);
  assert.equal(harness.counts().sharedWipes, 0);
  assert.equal(harness.status.at(-1).isError, true);
  assert.deepEqual(harness.logs, [["key-manager-import-error", "online-lock", "journal"]]);
  assert.equal(harness.proposed.keys[0].fields.seed, "");
  assert.equal(harness.pendingBefore.fields.seed, TESTNET_WIF);
});

test("release Journal imports never consult the preview lock", async () => {
  const harness = journalHarness({ preview: false });
  await harness.run();
  assert.equal(harness.judged.length, 0);
  assert.equal(harness.counts().refusalCalls, 0);
  assert.equal(harness.context.hodlKeyManagerPending.length, 2);
  assert.equal(harness.context.hodlKeyManagerIgnored.length, 2);
  assert.equal(harness.proposed.keys[0].fields.seed, MAINNET_WIF);
  assert.ok(harness.secretBytes.some((byte) => byte !== 0));
  assert.equal(harness.counts().decisionCalls, 1);
  assert.equal(harness.counts().deriveCalls, 1);
  assert.notEqual(harness.status.at(-1).isError, true);
});

const runKeyManagerOnchange = async (preview) => {
  const bytes = Uint8Array.from([118, 97, 117, 108, 116]);
  let seenText = null;
  const file = {
    size: bytes.length,
    arrayBuffer: async () => bytes.buffer,
    text: async () => new TextDecoder().decode(bytes),
  };
  const keyManagerFile = { files: [file], value: "chosen" };
  const context = vm.createContext({
    __ENTROPYLAB_PREVIEW__: preview,
    TextDecoder,
    keyManagerFile,
    hodlKeyManagerImportFile: async (picked) => {
      seenText = await picked.text();
    },
  });
  vm.runInContext(`this.onchange = async () => {${keyManagerBody}\n};`, context);
  await context.onchange();
  return { bytes, seenText, keyManagerFile };
};

test("the Journal onchange zeroes preview byte copies and leaves release reads as today", async () => {
  const preview = await runKeyManagerOnchange(true);
  assert.equal(preview.seenText, "vault");
  assert.ok(preview.bytes.every((byte) => byte === 0), "the preview byte copy was not zeroed");
  assert.equal(preview.keyManagerFile.value, "");

  const release = await runKeyManagerOnchange(false);
  assert.equal(release.seenText, "vault");
  assert.ok(release.bytes.some((byte) => byte !== 0), "the release handler changed the file bytes");
  assert.equal(release.keyManagerFile.value, "");
});
