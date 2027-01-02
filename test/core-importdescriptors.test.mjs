// Tests for src/js/core-importdescriptors.js — watch-only Bitcoin Core
// importdescriptors JSON. Calculator export, not a generator.
// Run with: node --test test/core-importdescriptors.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { inspectPolicy, delayedRecovery, policyHasPrivateKey } from "../src/js/watch-policy.js";
import vm from "node:vm";
import { MiniDocument } from "./mini-dom.mjs";
import { mountWatchPolicy } from "../src/js/watch-policy-view.js";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "url";
import { HDKey } from "@scure/bip32";
import { mnemonicToSeedSync } from "@scure/bip39";
import { NETWORK, TEST_NETWORK, Script, p2pkh, p2sh, p2tr, p2wpkh, p2wsh } from "@scure/btc-signer";
import { BITCOIND, CHAIN_FIXTURES, withChainNode } from "./bitcoind-harness.mjs";
import {
  CORE_IMPORT_RANGE_END,
  assertMatchingWatchDescriptors,
  buildDeriveAddressesCommands,
  buildImportDescriptorsJson,
  canonicalizeWatchDescriptor,
  coreDeriveAddressesHelp,
  coreImportDescriptorsFilename,
  descriptorChecksum,
  stripDescriptorChecksum,
} from "../src/js/core-importdescriptors.js";
import { b58checkDecode, b58checkEncode, descriptorChecksum as harnessChecksum, loadModule } from "./wallet-export-harness.mjs";

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const read = (path) => readFileSync(join(root, path), "utf8");
const codec = { decode: b58checkDecode, encode: b58checkEncode };

const seed = mnemonicToSeedSync(
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
);
const master = HDKey.fromMasterSeed(seed);
const fingerprint = master.fingerprint.toString(16).padStart(8, "0");
const nodeA = master.derive("m/48'/0'/0'/2'");
const nodeB = master.derive("m/48'/0'/1'/2'");
const nodeC = master.derive("m/48'/0'/2'/2'");
const keyA = `[${fingerprint}/48h/0h/0h/2h]${nodeA.publicExtendedKey}`;
const keyB = `[${fingerprint}/48h/0h/1h/2h]${nodeB.publicExtendedKey}`;
const keyC = `[${fingerprint}/48h/0h/2h/2h]${nodeC.publicExtendedKey}`;
const receiveBody = `wsh(sortedmulti(2,${keyA}/0/*,${keyB}/0/*,${keyC}/0/*))`;
const changeBody = `wsh(sortedmulti(2,${keyA}/1/*,${keyB}/1/*,${keyC}/1/*))`;
const receive = `${receiveBody}#${descriptorChecksum(receiveBody)}`;
const change = `${changeBody}#${descriptorChecksum(changeBody)}`;

const bip84 = master.derive("m/84'/0'/0'");
const bip84ReceiveBody = `wpkh([${fingerprint}/84h/0h/0h]${bip84.publicExtendedKey}/0/*)`;
const bip84ChangeBody = `wpkh([${fingerprint}/84h/0h/0h]${bip84.publicExtendedKey}/1/*)`;
const bip84Receive = `${bip84ReceiveBody}#${harnessChecksum(bip84ReceiveBody)}`;
const bip84Change = `${bip84ChangeBody}#${harnessChecksum(bip84ChangeBody)}`;

const parse = (json) => JSON.parse(json);

// Exercise the application adapter with independently derived public fixtures.
function keyExportHarness() {
  const source = read("src/js/app.js");
  const context = vm.createContext({ buildImportDescriptorsJson, buildDeriveAddressesCommands, hodlBase58Check: codec,
    hodlWalletExport: loadModule(), hodlDescriptorChecksum: descriptorChecksum, hodlT: text => text, hodlTText: text => text,
    hodlWalletDatBirthday: "genesis", hodlAccountId: "bip84", hodlWalletResult: null });
  for (const name of ["hodlError", "hodlFormatErrorSpec", "hodlMsigCoreImportCodec", "hodlCoreImportDescriptorsWallet", "hodlCoreDescriptorUnits", "hodlCoreImportDescriptorsJson", "hodlCoreDeriveAddressesText", "hodlCoreImportDescriptorsPublicWallet", "hodlCoreImportDescriptorsError", "hodlCopyCoreImportDescriptors", "hodlCopyCoreDeriveAddresses", "hodlCopyCoreText", "hodlDownloadCoreImportDescriptors", "hodlKeyCoreImportDescriptorsMarkup", "hodlMsigCoreImportDescriptorsMarkup", "hodlCoreImportDescriptorsNote", "hodlCoreImportDescriptorsButtons", "hodlCoreDeriveAddressesNote"]) {
    const match = source.match(new RegExp(`^function ${name}\\([^]*?^}`, "m"));
    assert.ok(match, `application export adapter ${name} exists`);
    vm.runInContext(match[0], context);
  }
  return context;
}

test("Key Station exports only the selected public account with the existing birthday and range rules", () => {
  const ui = keyExportHarness();
  const accounts = [44, 49, 84, 86].map((purpose) => {
    const node = master.derive(`m/${purpose}'/0'/0'`);
    const wrap = body => purpose === 49 ? `sh(wpkh(${body}))` : `${purpose === 44 ? "pkh" : purpose === 86 ? "tr" : "wpkh"}(${body})`;
    const descriptor = branch => {
      const body = wrap(`[${fingerprint}/${purpose}h/0h/0h]${node.publicExtendedKey}/${branch}/*`);
      return `${body}#${harnessChecksum(body)}`;
    };
    return { def: { id: `bip${purpose}` }, receiveDescriptor: descriptor(0), changeDescriptor: descriptor(1),
      addressBranches: [{ branch: 0, rows: [{ index: 5000 }] }, { branch: 1, rows: [{ index: 5002 }] }],
      get privateNode() { throw new Error("private material read"); },
      get receiveDescriptorPriv() { throw new Error("private descriptor read"); },
      get changeDescriptorPriv() { throw new Error("private descriptor read"); } };
  });
  ui.hodlWalletResult = { kind: "hd", accounts, get seed() { throw new Error("seed read"); } };
  for (const account of accounts) for (const birthday of ["genesis", "now"]) {
    ui.hodlAccountId = account.def.id;
    ui.hodlWalletDatBirthday = birthday;
    ui.hodlRevealPrivate = true;
    assert.deepEqual(parse(ui.hodlCoreImportDescriptorsJson("calc")), [false, true].map(internal => ({
      desc: internal ? account.changeDescriptor : account.receiveDescriptor,
      active: true, internal, timestamp: birthday === "now" ? "now" : 0, range: [0, internal ? 6002 : 6000],
    })));
  }
  ui.hodlAccountId = "stale-account";
  assert.throws(() => ui.hodlCoreImportDescriptorsJson("calc"), /account/i, "a stale selection must not export a fallback account");
  ui.hodlAccountId = "bip84";
  accounts[2].receiveDescriptor = `wpkh(${master.privateExtendedKey}/0/*)`;
  assert.throws(() => ui.hodlCoreImportDescriptorsJson("calc"), /private key/);
  ui.hodlWalletResult = null;
  assert.equal(ui.hodlCoreImportDescriptorsJson("calc"), "");
  ui.hodlWalletResult = { kind: "single" };
  assert.equal(ui.hodlCoreImportDescriptorsJson("calc"), "");
});

test("Key Station refuses missing selected accounts without copying or downloading", () => {
  const ui = keyExportHarness();
  const error = { textContent: "" };
  let copies = 0, downloads = 0;
  ui.document = { getElementById: id => id === "key-core-importdescriptors-error" ? error : null };
  ui.hodlErrorSpecFrom = error => ({ raw: error.message });
  ui.copyText = () => { copies++; return Promise.resolve(false); };
  ui.Blob = class { constructor() { downloads++; } };
  const accounts = [84, 86].map(purpose => customAccount(purpose, "mainnet", 0, 2).account);
  ui.hodlAccountId = "stale-account";
  for (const available of [accounts, [accounts[1]], []]) {
    ui.hodlWalletResult = { kind: "hd", accounts: available };
    assert.throws(() => ui.hodlCoreImportDescriptorsJson("calc"), /account/i);
    for (const handler of [ui.hodlCopyCoreImportDescriptors, ui.hodlDownloadCoreImportDescriptors]) {
      error.textContent = "";
      handler("calc");
      assert.ok(error.textContent, "missing account must produce a visible refusal");
      assert.equal(copies, 0);
      assert.equal(downloads, 0);
    }
  }
});

// The expected branch mapping is stated independently of the adapter: only
// branch 1 in a window starting at 0 is internal; the first external branch
// is active, and additional external branches stay watched but inactive.
const CUSTOM_WINDOWS = [[0, 1], [1, 1], [2, 1], [0, 4], [1, 3], [3, 2]];
function customAccount(purpose, network, start, count, hardened = false) {
  const mainnet = network === "mainnet";
  const node = HDKey.fromMasterSeed(seed, mainnet ? undefined : { public: 0x043587cf, private: 0x04358394 })
    .derive(`m/${purpose}'/${mainnet ? 0 : 1}'/0'`);
  const wrap = key => purpose === 49 ? `sh(wpkh(${key}))` : `${purpose === 44 ? "pkh" : purpose === 86 ? "tr" : "wpkh"}(${key})`;
  const addressBranches = Array.from({ length: count }, (_, offset) => {
    const branch = start + offset;
    const key = hardened ? `${node.deriveChild(branch + 0x80000000).publicExtendedKey}/*` : `${node.publicExtendedKey}/${branch}/*`;
    const body = wrap(key);
    return { branch, publicDescriptor: `${body}#${harnessChecksum(body)}`, rows: [{ index: branch + 2,
      get privateKey() { throw new Error("row private key read"); } }],
      get privateDescriptor() { throw new Error("branch private descriptor read"); } };
  });
  const account = { def: { id: `bip${purpose}` }, branchStart: start, branchHardened: hardened, addressBranches,
    receiveDescriptor: addressBranches.find(entry => entry.branch === 0)?.publicDescriptor ?? null,
    changeDescriptor: addressBranches.find(entry => entry.branch === 1)?.publicDescriptor ?? null,
    get privateNode() { throw new Error("private node read"); },
    get receiveDescriptorPriv() { throw new Error("private descriptor read"); },
    get changeDescriptorPriv() { throw new Error("private descriptor read"); } };
  const net = mainnet ? NETWORK : { ...TEST_NETWORK, bech32: network === "regtest" ? "bcrt" : "tb" };
  const expectedAddress = (branch, index) => {
    const key = node.deriveChild(branch + (hardened ? 0x80000000 : 0)).deriveChild(index).publicKey;
    return (purpose === 44 ? p2pkh(key, net) : purpose === 49 ? p2sh(p2wpkh(key, net), net) : purpose === 86 ? p2tr(key.slice(1), undefined, net) : p2wpkh(key, net)).address;
  };
  return { account, expectedAddress };
}
for (const [start, count] of CUSTOM_WINDOWS) {
  test(`Key Station preserves branch window ${start}+${count} without reading private getters`, () => {
    const ui = keyExportHarness();
    const { account } = customAccount(84, "mainnet", start, count);
    ui.hodlWalletResult = { kind: "hd", accounts: [account] };
    const entries = parse(ui.hodlCoreImportDescriptorsJson("calc"));
    assert.deepEqual(entries, account.addressBranches.map((entry, offset) => ({
      desc: entry.publicDescriptor, internal: start === 0 && entry.branch === 1,
      active: offset === 0 || (start === 0 && entry.branch === 1), timestamp: 0, range: [0, 1002 + entry.branch],
    })));
    assert.ok(ui.hodlKeyCoreImportDescriptorsMarkup(account), "custom-only windows must offer an export control");
  });
}
test("branch-aware exports retain the refusal of unrelated unhardened branch keys", () => {
  const ui = keyExportHarness();
  const { account } = customAccount(84, "mainnet", 0, 2);
  const body = `wpkh(${master.derive("m/84'/0'/1'").publicExtendedKey}/1/*)`;
  account.addressBranches[1].publicDescriptor = `${body}#${harnessChecksum(body)}`;
  account.changeDescriptor = account.addressBranches[1].publicDescriptor;
  ui.hodlWalletResult = { kind: "hd", accounts: [account] };
  assert.throws(() => ui.hodlCoreImportDescriptorsJson("calc"), /different keys/);
});

test("export refuses an unrepresentable custom branch instead of silently omitting it", () => {
  const ui = keyExportHarness();
  const { account } = customAccount(84, "mainnet", 0, 3);
  account.addressBranches[2].publicDescriptor = null;
  ui.hodlWalletResult = { kind: "hd", accounts: [account] };
  assert.throws(() => ui.hodlCoreImportDescriptorsJson("calc"), /public descriptor/);
});
test("Key Station export failures reach the result's error slot without copying or downloading", () => {
  const ui = keyExportHarness();
  const elements = { error: { textContent: "", hidden: true }, "key-core-importdescriptors-error": { textContent: "" } };
  ui.document = { getElementById: id => elements[id] };
  ui.hodlErrorSpecFrom = error => ({ raw: error.message });
  ui.hodlSetWorkspaceError = (_, spec) => { elements.error.textContent = spec?.raw ?? ""; };
  let copies = 0, downloads = 0;
  ui.copyText = () => { copies++; return Promise.resolve(false); };
  ui.Blob = class { constructor() { downloads++; } };
  const { account } = customAccount(84, "mainnet", 0, 2);
  account.receiveDescriptor = "invalid";
  account.addressBranches[0].publicDescriptor = "invalid";
  ui.hodlWalletResult = { kind: "hd", accounts: [account] };
  for (const handler of [ui.hodlCopyCoreImportDescriptors, ui.hodlDownloadCoreImportDescriptors]) {
    elements["key-core-importdescriptors-error"].textContent = "";
    handler("calc");
    assert.ok(elements["key-core-importdescriptors-error"].textContent, "failure was sent to a hidden input panel");
    assert.equal(copies, 0);
    assert.equal(downloads, 0);
  }
  ui.hodlCoreImportDescriptorsError("calc", null);
  assert.equal(elements["key-core-importdescriptors-error"].textContent, "", "the real formatter must clear a prior error");
  assert.equal(ui.hodlFormatErrorSpec(null), "");
});

// BIP32 CKDpub cannot derive a hardened child. Hardened key origins are
// metadata; a branch xpub derived privately before export can still use /*.
test("watch-only JSON refuses hardened steps after every public key", () => {
  for (const version of [0x0488b21e, 0x043587cf, 0x04b24746, 0x02aa7ed3]) {
    const raw = b58checkDecode(nodeB.publicExtendedKey);
    new DataView(raw.buffer, raw.byteOffset, raw.byteLength).setUint32(0, version);
    const key = b58checkEncode(raw);
    for (const tail of ["0h/*", "0H/*", "0'/*", "0/1h/*", "*h", "*H", "*'"]) {
      for (const body of [`wpkh(${key}/${tail})`, `wsh(sortedmulti(2,${keyA}/0/*,${key}/${tail}))`]) {
        const descriptor = `${body}#${harnessChecksum(body)}`;
        const unit = { descriptor, internal: false, active: true, rangeEnd: 1000 };
        const reason = /hardened.*public key/i;
        assert.throws(() => canonicalizeWatchDescriptor(descriptor, codec), reason);
        assert.throws(() => buildImportDescriptorsJson({ receiveDescriptor: descriptor, ...codec }), reason);
        assert.throws(() => buildImportDescriptorsJson({ descriptorUnits: [unit], branchHardened: true, ...codec }), reason);
      }
    }
  }
});

test("Key Station refuses hardened public paths but keeps prederived hardened branches", () => {
  const ui = keyExportHarness();
  const { account } = customAccount(84, "mainnet", 2, 2, true);
  ui.hodlWalletResult = { kind: "hd", accounts: [account] };
  assert.deepEqual(parse(ui.hodlCoreImportDescriptorsJson("calc")).map(entry => entry.desc), account.addressBranches.map(entry => entry.publicDescriptor));
  const body = `wpkh([${fingerprint}/84h/0h/0h]${nodeA.publicExtendedKey}/0h/*)`;
  account.addressBranches[1].publicDescriptor = `${body}#${harnessChecksum(body)}`;
  assert.throws(() => ui.hodlCoreImportDescriptorsJson("calc"), /hardened.*public key/i);
});

test("a hardened step anywhere in a multipath path is refused", () => {
  const key = nodeB.publicExtendedKey;
  const rows = [
    ["a wildcard hardened with h", "/<0;1>/*h", "/<0;1>/*"],
    ["a wildcard hardened with an apostrophe", "/<0;1>/*'", "/<0;1>/*"],
    ["hardened multipath alternatives", "/<0h;1h>/*", "/<0;1>/*"],
    ["an uppercase hardened multipath alternative", "/<0;1H>/*", "/<0;1>/*"],
    ["a hardened step after multipath", "/<0;1>/2h/*", "/<0;1>/2/*"],
  ];
  for (const [label, tail, controlTail] of rows) {
    const bodies = [
      [`wpkh(${key}${tail})`, `wpkh(${key}${controlTail})`],
      [
        `wsh(sortedmulti(2,${key}${tail},${keyA}/0/*))`,
        `wsh(sortedmulti(2,${key}${controlTail},${keyA}/0/*))`,
      ],
    ];
    for (const [body, control] of bodies) {
      assert.throws(() => canonicalizeWatchDescriptor(body), /hardened.*public key/i, label);
      assert.ok(
        canonicalizeWatchDescriptor(control).startsWith(`${control}#`),
        label,
      );
    }
  }
});

test("watch-only JSON preserves hardened origins and unhardened multi-step public paths", () => {
  const branch = master.derive("m/84'/0'/0'/2'");
  for (const body of [
    `wpkh([${fingerprint}/84h/0h/0h/2h]${branch.publicExtendedKey}/*)`,
    `sh(sortedmulti(1,${keyA}/0/0/*))`,
    // A key without an origin, then one whose origin is hardened.
    `wsh(sortedmulti(2,${nodeB.publicExtendedKey}/0/*,${keyA}/0/*))`,
  ]) {
    const descriptor = `${body}#${harnessChecksum(body)}`;
    assert.equal(parse(buildImportDescriptorsJson({ receiveDescriptor: descriptor }))[0].desc, descriptor);
  }
});

// Contract: export public descriptors for the selected script and wallet kind;
// refuse malformed keys, unsupported shapes, and a different spending policy.
// Rejection conditions follow the wallet.dat guard added in #1039.
test("Key Station refuses descriptors that disagree with its account or Core's supported shapes", () => {
  const ui = keyExportHarness();
  const xpub = master.derive("m/84'/0'/0'").publicExtendedKey;
  const withChecksum = body => `${body}#${harnessChecksum(body)}`;
  for (const [body, reason] of [
    [`pkh(${xpub}/0/*)`, /script type/],
    [`wsh(sortedmulti(1,${xpub}/0/*))`, /wallet kind|descriptor family/],
    [`wpkh(tr(${xpub}/0/*))`, /descriptor shape/],
    [`${xpub}/0/*`, /descriptor shape/],
    [`wpkh(${xpub}/2147483648/*)`, /2\^31/],
    [`wpkh([00000000/084h]${xpub}/0/*)`, /leading zeros/],
    [`wpkh(${xpub.slice(0, -1)}${xpub.endsWith("1") ? "2" : "1"}/0/*)`, /valid extended key/],
  ]) {
    ui.hodlWalletResult = { kind: "hd", accounts: [{ def: { id: "bip84" }, receiveDescriptor: withChecksum(body) }] };
    assert.throws(() => ui.hodlCoreImportDescriptorsJson("calc"), error => {
      assert.match(error.message, reason);
      assert.ok(!error.message.includes(xpub), "refusal must not disclose key material");
      return true;
    }, body.split("(")[0]);
  }
  ui.hodlWalletResult = { kind: "msig", script: "p2wsh", receiveDescriptor: withChecksum(`wpkh(${xpub}/0/*)`) };
  assert.throws(() => ui.hodlCoreImportDescriptorsJson("msig"), /wallet kind|descriptor family/);
});

test("checksum matches the independent Core reference", () => {
  assert.equal(descriptorChecksum(receiveBody), harnessChecksum(receiveBody));
});

test("Key Station handles imported watch-only keys and never reuses a previous wallet's export", () => {
  const ui = keyExportHarness();
  const makeAccount = (node) => {
    const descriptor = branch => {
      const body = `wpkh(${node.publicExtendedKey}/${branch}/*)`;
      return `${body}#${harnessChecksum(body)}`;
    };
    return { def: { id: "bip84" }, receiveDescriptor: descriptor(0), changeDescriptor: descriptor(1), receive: [{ index: 0 }] };
  };
  const first = makeAccount(master.derive("m/84'/0'/0'"));
  const second = makeAccount(master.derive("m/84'/0'/1'"));
  // An imported zpub carries the same public payload as its Core xpub.
  const xpub = master.derive("m/84'/0'/0'").publicExtendedKey;
  const raw = b58checkDecode(xpub);
  raw.set([0x04, 0xb2, 0x47, 0x46]);
  const zpub = b58checkEncode(raw);
  const imported = { ...first };
  for (const name of ["receiveDescriptor", "changeDescriptor"]) {
    const body = stripDescriptorChecksum(first[name]).replace(xpub, zpub);
    imported[name] = `${body}#${harnessChecksum(body)}`;
  }
  ui.hodlWalletResult = { kind: "hd", accounts: [imported] };
  const beforeSwitch = parse(ui.hodlCoreImportDescriptorsJson("calc"));
  assert.deepEqual(beforeSwitch.map(entry => entry.desc), [first.receiveDescriptor, first.changeDescriptor]);
  ui.hodlWalletResult = { kind: "hd", accounts: [second] };
  assert.equal(parse(ui.hodlCoreImportDescriptorsJson("calc"))[0].desc, second.receiveDescriptor);
  assert.equal(ui.hodlCoreImportDescriptorsJson("msig"), "", "a stale multisig control cannot export the active key");
  second.receive[0].index = 998999;
  assert.deepEqual(parse(ui.hodlCoreImportDescriptorsJson("calc"))[0].range, [0, 999999]);
  second.receive[0].index = 999000;
  assert.throws(() => ui.hodlCoreImportDescriptorsJson("calc"), /importdescriptors refuses a range span/);
  ui.hodlWalletResult = { kind: "msig", script: "p2wsh", receiveDescriptor: receive, changeDescriptor: change };
  assert.equal(ui.hodlCoreImportDescriptorsJson("calc"), "", "a stale key control cannot export the active multisig");
  assert.equal(parse(ui.hodlCoreImportDescriptorsJson("msig"))[0].desc, receive);
});

test("JSON.parse of the export is an array of length 2", () => {
  const entries = parse(buildImportDescriptorsJson({ receiveDescriptor: receive, changeDescriptor: change }));
  assert.equal(entries.length, 2);
});

test("receive is external, change is internal, both active, default range matches wallet.dat", () => {
  const walletSrc = read("src/js/wallet-export.js");
  const range = walletSrc.match(/const RANGE_END = (\d+)/);
  assert.equal(CORE_IMPORT_RANGE_END, Number(range[1]));
  const [external, internal] = parse(buildImportDescriptorsJson({ receiveDescriptor: receive, changeDescriptor: change }));
  assert.equal(external.internal, false);
  assert.equal(internal.internal, true);
  assert.equal(external.active, true);
  assert.equal(internal.active, true);
  // No displayed-window number handed over: the range keeps Core's default
  // lookahead, ending at 0 + RANGE_END, exactly as wallet-export.js's
  // branchRangeFromRows reports a wallet it was given no rows for.
  assert.deepEqual(external.range, [0, CORE_IMPORT_RANGE_END]);
  assert.deepEqual(internal.range, [0, CORE_IMPORT_RANGE_END]);
});

test("the import range runs past the displayed address window like the wallet.dat export (audit B7b)", () => {
  // The wallet.dat side pins this arithmetic outright (wallet-export.test.mjs
  // "descriptor ranges cover displayed addresses plus a recovery gap"): rows
  // indexed 5000..5002 are watched through 5002 + 1000 = 6002, start pinned
  // to 0 so a fresh Core wallet's first getnewaddress is receive index 0.
  // The msig screen can display address windows up to 2^31-1; an export that
  // still said [0, 1000] would leave every shown address above 1000 unwatched.
  const [external, internal] = parse(buildImportDescriptorsJson({ receiveDescriptor: receive, changeDescriptor: change, rangeEnd: 5002 }));
  assert.deepEqual(external.range, [0, 6002]);
  assert.deepEqual(internal.range, [0, 6002]);
  // A window ending at 0 is exactly Core's default range.
  const [zero] = parse(buildImportDescriptorsJson({ receiveDescriptor: receive, rangeEnd: 0 }));
  assert.deepEqual(zero.range, [0, CORE_IMPORT_RANGE_END]);
  // The deepest windows (up to the last unhardened BIP32 child index) are
  // refused outright: Core's own import bound — a range span under
  // 1,000,000 — is tighter than the index bound, so [0, 2^31-1] would be
  // JSON the online node rejects. The Core-bound test below pins the exact
  // refusal boundary (999,000) against a port of ParseDescriptorRange.
});

test("a displayed window the export cannot cover is refused (audit B7b)", () => {
  // Core can watch at most 0..2^31-1; deeper or malformed window ends must
  // fail loudly instead of shipping an import that misses displayed rows.
  for (const rangeEnd of [-1, 0.5, Number.NaN, "5002", 2147483648, Number.POSITIVE_INFINITY, Number.MAX_SAFE_INTEGER]) {
    assert.throws(
      () => buildImportDescriptorsJson({ receiveDescriptor: receive, changeDescriptor: change, rangeEnd }),
      /a whole number from 0 to 2,147,483,647/,
    );
  }
});

// Bitcoin Core's own import bound (ParseDescriptorRange, src/rpc/util.cpp,
// applied by importdescriptors): a range whose span reaches 1,000,000 is
// refused at import with "Range is too large". The range start is pinned at
// 0, so a displayed end of 999,000 would export [0, 1000000] — JSON Core
// rejects on the online node. Refuse those ends at build time (#861 review).
// coreRangeError is a port of Core's check, the independent oracle.
const coreRangeError = ([low, high]) =>
  low < 0 ? "Range should be greater or equal than 0"
  : Math.floor(high / 2 ** 31) !== 0 ? "End of range is too high"
  : low > high ? "Range specified as [begin,end] must not have begin after end"
  : high - low >= 1000000 ? "Range is too large"
  : null;
test("a window Core's importdescriptors would refuse at import is refused at export (audit B7b)", () => {
  for (const rangeEnd of [5002, 998998, 998999]) {
    const [entry] = parse(buildImportDescriptorsJson({ receiveDescriptor: receive, rangeEnd }));
    assert.equal(coreRangeError(entry.range), null, `shown end ${rangeEnd} produces a range Core accepts`);
  }
  for (const rangeEnd of [999000, 5000000, 2147482647, 2147483647]) {
    assert.throws(
      () => buildImportDescriptorsJson({ receiveDescriptor: receive, changeDescriptor: change, rangeEnd }),
      /importdescriptors refuses a range span/,
      `shown end ${rangeEnd} must be refused, not exported as JSON Core rejects`,
    );
  }
});

test("default timestamp is number 0; now mode is the string now", () => {
  const genesis = parse(buildImportDescriptorsJson({ receiveDescriptor: receive, changeDescriptor: change }));
  assert.equal(genesis[0].timestamp, 0);
  assert.equal(typeof genesis[0].timestamp, "number");
  const created = parse(buildImportDescriptorsJson({ receiveDescriptor: receive, changeDescriptor: change, timestamp: "now" }));
  assert.equal(created[0].timestamp, "now");
  assert.equal(created[1].timestamp, "now");
  assert.throws(
    () => buildImportDescriptorsJson({ receiveDescriptor: receive, changeDescriptor: change, timestamp: 1710000000 }),
    /timestamp must be 0 or "now"/,
  );
});

test("desc strings include a matching BIP-380 checksum", () => {
  const [external, internal] = parse(buildImportDescriptorsJson({ receiveDescriptor: receive, changeDescriptor: change }));
  for (const entry of [external, internal]) {
    const hash = entry.desc.lastIndexOf("#");
    assert.ok(hash > 0);
    assert.equal(entry.desc.slice(hash + 1), descriptorChecksum(entry.desc.slice(0, hash)));
  }
});

test("bodies are the msig receive and change descriptors with origins kept", () => {
  const [external, internal] = parse(buildImportDescriptorsJson({ receiveDescriptor: receive, changeDescriptor: change }));
  assert.equal(stripDescriptorChecksum(external.desc), receiveBody);
  assert.equal(stripDescriptorChecksum(internal.desc), changeBody);
  assert.match(external.desc, new RegExp(`\\[${fingerprint}/48h/0h/0h/2h\\]`));
  assert.match(external.desc, /sortedmulti\(2,/);
});

test("the JSON never contains xprv-family keys, a mnemonic, or a seed", () => {
  const json = buildImportDescriptorsJson({ receiveDescriptor: receive, changeDescriptor: change });
  assert.doesNotMatch(json, /[xyztuvYZUV]prv/);
  assert.doesNotMatch(json, /abandon/);
  assert.doesNotMatch(json, /mnemonic|passphrase|seed phrase/i);
});

test("receive and change only differ by /0/* vs /1/*", () => {
  const [external, internal] = parse(buildImportDescriptorsJson({ receiveDescriptor: receive, changeDescriptor: change }));
  assert.equal(
    stripDescriptorChecksum(external.desc).replaceAll("/0/*", "/1/*"),
    stripDescriptorChecksum(internal.desc),
  );
  assertMatchingWatchDescriptors(external.desc, internal.desc);
});

test("a receive-only wallet still exports one external descriptor", () => {
  const entries = parse(buildImportDescriptorsJson({ receiveDescriptor: receive }));
  assert.equal(entries.length, 1);
  assert.equal(entries[0].internal, false);
  assert.equal(entries[0].desc, receive);
});

test("deriveaddresses commands cover receive and change with the displayed window", () => {
  const commands = buildDeriveAddressesCommands({ receiveDescriptor: bip84Receive, changeDescriptor: bip84Change, displayedEnd: 19 });
  assert.equal(commands, `deriveaddresses "${bip84Receive}" "[0,19]"\nderiveaddresses "${bip84Change}" "[0,19]"\n`);
  const [jsonReceive, jsonChange] = parse(buildImportDescriptorsJson({ receiveDescriptor: bip84Receive, changeDescriptor: bip84Change }));
  assert.equal(commands.split("\n")[0], `deriveaddresses "${jsonReceive.desc}" "[0,19]"`);
  assert.equal(commands.split("\n")[1], `deriveaddresses "${jsonChange.desc}" "[0,19]"`);
});

test("deriveaddresses commands keep descriptor-unit order and per-unit windows", () => {
  const units = [
    { descriptor: bip84Receive, internal: false, active: true, displayedEnd: 5 },
    { descriptor: bip84Change, internal: true, active: true, displayedEnd: 7 },
  ];
  const commands = buildDeriveAddressesCommands({ descriptorUnits: units });
  assert.equal(commands, `deriveaddresses "${bip84Receive}" "[0,5]"\nderiveaddresses "${bip84Change}" "[0,7]"\n`);
  const [jsonReceive, jsonChange] = parse(buildImportDescriptorsJson({ descriptorUnits: units }));
  assert.equal(commands.split("\n")[0], `deriveaddresses "${jsonReceive.desc}" "[0,5]"`);
  assert.equal(commands.split("\n")[1], `deriveaddresses "${jsonChange.desc}" "[0,7]"`);
});

test("branch-aware deriveaddresses needs an explicit displayed window and ignores the lookahead rangeEnd", () => {
  // The projection's units carry rangeEnd (displayed end plus Core's
  // importdescriptors lookahead); deriveaddresses must check the displayed
  // window only, and never fall back to [0,19] for a unit without one.
  const units = [
    { descriptor: bip84Receive, internal: false, active: true, rangeEnd: 5002 },
    { descriptor: bip84Change, internal: true, active: true, rangeEnd: 5003 },
  ];
  assert.throws(() => buildDeriveAddressesCommands({ descriptorUnits: units }), /displayedEnd/);
  // A top-level displayedEnd does not stand in for a branch's own window.
  assert.throws(() => buildDeriveAddressesCommands({ descriptorUnits: units, displayedEnd: 5000 }), /displayedEnd/);
  const withOne = [{ ...units[0], displayedEnd: 5000 }, units[1]];
  assert.throws(() => buildDeriveAddressesCommands({ descriptorUnits: withOne, displayedEnd: 5000 }), /displayedEnd/);
  assert.equal(
    buildDeriveAddressesCommands({ descriptorUnits: [{ ...units[0], displayedEnd: 5000 }, { ...units[1], displayedEnd: 5002 }] }),
    `deriveaddresses "${bip84Receive}" "[0,5000]"\nderiveaddresses "${bip84Change}" "[0,5002]"\n`,
  );
});

test("deriveaddresses rewrites SLIP-132 zpub to xpub", () => {
  const raw = b58checkDecode(bip84.publicExtendedKey);
  raw.set([0x04, 0xb2, 0x47, 0x46]);
  const zpub = b58checkEncode(raw);
  const body = `wpkh([${fingerprint}/84h/0h/0h]${zpub}/0/*)`;
  const descriptor = `${body}#${harnessChecksum(body)}`;
  const commands = buildDeriveAddressesCommands({ receiveDescriptor: descriptor, displayedEnd: 19, decode: codec.decode, encode: codec.encode });
  assert.equal(commands, `deriveaddresses "${bip84Receive}" "[0,19]"\n`);
  assert.doesNotMatch(commands, /zpub/);
});

test("deriveaddresses refuses an extended private key without echoing it", () => {
  const xprv = bip84.privateExtendedKey;
  const body = `wpkh(${xprv}/0/*)`;
  const descriptor = `${body}#${harnessChecksum(body)}`;
  assert.throws(() => buildDeriveAddressesCommands({ receiveDescriptor: descriptor }), error => {
    assert.match(error.message, /extended private key/);
    assert.ok(!error.message.includes(xprv));
    return true;
  });
});

test("deriveaddresses refuses mismatched receive/change keys unless branchHardened", () => {
  const other = master.derive("m/84'/0'/1'");
  const otherBody = `wpkh([${fingerprint}/84h/0h/1h]${other.publicExtendedKey}/1/*)`;
  const otherChange = `${otherBody}#${harnessChecksum(otherBody)}`;
  assert.throws(() => buildDeriveAddressesCommands({ receiveDescriptor: bip84Receive, changeDescriptor: otherChange }), /different keys/);
  const commands = buildDeriveAddressesCommands({ receiveDescriptor: bip84Receive, changeDescriptor: otherChange, branchHardened: true, displayedEnd: 19 });
  assert.equal(commands, `deriveaddresses "${bip84Receive}" "[0,19]"\nderiveaddresses "${otherChange}" "[0,19]"\n`);
});

test("deriveaddresses range defaults, overrides and refuses unsafe windows", () => {
  // No implied window: the check must cover exactly what the page shows.
  assert.throws(() => buildDeriveAddressesCommands({ receiveDescriptor: bip84Receive }), /displayedEnd/);
  assert.throws(() => buildDeriveAddressesCommands({ receiveDescriptor: bip84Receive, rangeEnd: 1019 }), /displayedEnd/);
  assert.match(buildDeriveAddressesCommands({ receiveDescriptor: bip84Receive, displayedEnd: 42 }), /"\[0,42\]"/);
  const units = [
    { descriptor: bip84Receive, internal: false, active: true, displayedEnd: 3 },
    { descriptor: bip84Change, internal: true, active: true, displayedEnd: 8 },
  ];
  const lines = buildDeriveAddressesCommands({ descriptorUnits: units }).trimEnd().split("\n");
  assert.match(lines[0], /"\[0,3\]"/);
  assert.match(lines[1], /"\[0,8\]"/);
  assert.throws(() => buildDeriveAddressesCommands({ receiveDescriptor: bip84Receive, displayedEnd: 999999 }), /deriveaddresses refuses a range span/);
  for (const displayedEnd of [-1, 1.5, "19", Number.NaN, Number.POSITIVE_INFINITY, null, 2147483648]) {
    assert.throws(() => buildDeriveAddressesCommands({ receiveDescriptor: bip84Receive, displayedEnd }), /a whole number from 0 to 2,147,483,647/);
  }
});

test("deriveaddresses output is one paste-safe line per descriptor with a trailing newline", () => {
  const commands = buildDeriveAddressesCommands({ receiveDescriptor: bip84Receive, changeDescriptor: bip84Change, displayedEnd: 4 });
  assert.ok(commands.endsWith("\n"));
  assert.ok(!commands.endsWith("\n\n"));
  const lines = commands.trimEnd().split("\n");
  assert.equal(lines.length, 2);
  for (const line of lines) assert.match(line, /^deriveaddresses "[^"\n]+" "\[0,\d+\]"$/);
});

test("deriveaddresses refuses descriptors that would break the command line", () => {
  for (const bad of [
    `wpkh(${bip84.publicExtendedKey}/0/*)"`,
    `wpkh(${bip84.publicExtendedKey}/0/*)\n`,
    `wpkh(${bip84.publicExtendedKey}/0/*)\``,
    `wpkh(${bip84.publicExtendedKey}/0/*)$`,
    `wpkh(${bip84.publicExtendedKey}/0/*)\\`,
    `wpkh(${bip84.publicExtendedKey}/0/*)!`,
  ]) {
    assert.throws(() => buildDeriveAddressesCommands({ receiveDescriptor: bad }), /double quote or newline|shell metacharacter/);
  }
});

// The app's copy reads the same public units as the Core JSON, each branch
// over exactly its displayed window (the deepest row shown), never the
// importdescriptors range with its lookahead.
for (const [start, count] of CUSTOM_WINDOWS) {
  test(`Key Station deriveaddresses covers branch window ${start}+${count} exactly as displayed`, () => {
    const ui = keyExportHarness();
    const { account } = customAccount(84, "mainnet", start, count);
    ui.hodlWalletResult = { kind: "hd", accounts: [account] };
    assert.equal(ui.hodlCoreDeriveAddressesText("calc"),
      account.addressBranches.map(entry => `deriveaddresses "${entry.publicDescriptor}" "[0,${entry.branch + 2}]"\n`).join(""));
  });
}

test("deriveaddresses follows each branch's deepest displayed row, for Key Station and multisig", () => {
  const ui = keyExportHarness();
  const account = { def: { id: "bip84" }, receiveDescriptor: bip84Receive, changeDescriptor: bip84Change,
    addressBranches: [{ branch: 0, rows: [{ index: 5000 }, { index: 5019 }, { index: 5007 }] }, { branch: 1, rows: [{ index: 3 }] }],
    get receiveDescriptorPriv() { throw new Error("private descriptor read"); },
    get changeDescriptorPriv() { throw new Error("private descriptor read"); } };
  ui.hodlWalletResult = { kind: "hd", accounts: [account] };
  assert.equal(ui.hodlCoreDeriveAddressesText("calc"), `deriveaddresses "${bip84Receive}" "[0,5019]"\nderiveaddresses "${bip84Change}" "[0,3]"\n`);
  assert.equal(ui.hodlCoreDeriveAddressesText("msig"), "", "a stale multisig control cannot copy the active key");
  ui.hodlWalletResult = { kind: "msig", script: "p2wsh", receiveDescriptor: receive, changeDescriptor: change,
    receive: [{ index: 0 }, { index: 1 }, { index: 2 }], change: [{ index: 0 }] };
  assert.equal(ui.hodlCoreDeriveAddressesText("msig"), `deriveaddresses "${receive}" "[0,2]"\nderiveaddresses "${change}" "[0,0]"\n`);
  assert.equal(ui.hodlCoreDeriveAddressesText("calc"), "", "a stale key control cannot copy the active multisig");
  // A branch that shows no rows has no window to check: refuse, never [0,0].
  ui.hodlWalletResult = { kind: "msig", script: "p2wsh", receiveDescriptor: receive, changeDescriptor: change,
    receive: [{ index: 0 }], change: [] };
  assert.throws(() => ui.hodlCoreDeriveAddressesText("msig"), /displayedEnd/);
});

test("Copy Core deriveaddresses copies the lines and flashes Copied; a refusal copies nothing", async () => {
  const ui = keyExportHarness();
  const button = { textContent: "Copy Core deriveaddresses", isConnected: true, classList: { add() {}, remove() {} } };
  const elements = { "key-core-importdescriptors-error": { textContent: "" }, "key-copy-deriveaddresses": button };
  ui.document = { getElementById: id => elements[id] ?? null };
  ui.hodlErrorSpecFrom = error => ({ raw: error.message });
  ui.setTimeout = () => 0;
  ui.clearTimeout = () => {};
  const copied = [];
  ui.copyText = text => { copied.push(text); return Promise.resolve(true); };
  const { account } = customAccount(84, "mainnet", 0, 2);
  ui.hodlWalletResult = { kind: "hd", accounts: [account] };
  ui.hodlCopyCoreDeriveAddresses("calc");
  await Promise.resolve();
  // Expected text from the fixture, not from the code under test.
  assert.deepEqual(copied, [account.addressBranches.map(entry => `deriveaddresses "${entry.publicDescriptor}" "[0,${entry.branch + 2}]"\n`).join("")]);
  assert.equal(button.textContent, "Copied");
  account.addressBranches[0].publicDescriptor = "invalid";
  account.receiveDescriptor = "invalid";
  ui.hodlCopyCoreDeriveAddresses("calc");
  assert.ok(elements["key-core-importdescriptors-error"].textContent, "the refusal reaches the result's error slot");
  assert.equal(copied.length, 1, "a refused export copies nothing");
});

test("the deriveaddresses copy and its note show in every build", () => {
  const ui = keyExportHarness();
  const { account } = customAccount(84, "mainnet", 0, 2);
  const msig = { kind: "msig", script: "p2wsh", receiveDescriptor: receive, changeDescriptor: change, receive: [{ index: 0 }], change: [{ index: 0 }] };
  // A test-hook build without the preview flag: the Key Station export and the copy.
  ui.__ENTROPYLAB_TEST_HOOKS__ = true;
  ui.__ENTROPYLAB_PREVIEW__ = false;
  assert.match(ui.hodlKeyCoreImportDescriptorsMarkup(account), /id="key-copy-importdescriptors"/);
  assert.match(ui.hodlKeyCoreImportDescriptorsMarkup(account), /id="key-copy-deriveaddresses"/);
  ui.hodlWalletResult = msig;
  assert.match(ui.hodlMsigCoreImportDescriptorsMarkup(), /id="msig-copy-deriveaddresses"/);
  // A plain release build (no test hooks, no preview flag) shows both blocks
  // with the button beside the importdescriptors copy and the agreed note.
  ui.__ENTROPYLAB_TEST_HOOKS__ = false;
  for (const [prefix, markup] of [["key", ui.hodlKeyCoreImportDescriptorsMarkup(account)], ["msig", ui.hodlMsigCoreImportDescriptorsMarkup()]]) {
    assert.match(markup, new RegExp(`id="${prefix}-copy-importdescriptors"[^]*?</button>\\s*<button class="btn secondary" id="${prefix}-copy-deriveaddresses" type="button" aria-describedby="${prefix}-core-deriveaddresses-help">Copy Core deriveaddresses</button>`));
    assert.ok(markup.includes(`<p class="edge-note is-public" id="${prefix}-core-deriveaddresses-help">${coreDeriveAddressesHelp()}</p>`), `${prefix}: the agreed note`);
  }
  const app = read("src/js/app.js");
  assert.match(app, /\["copy-deriveaddresses", hodlCopyCoreDeriveAddresses\]/, "the button is bound with the other Core exports");
});

test("deriveaddresses help points at the Core console and the same network", () => {
  const help = coreDeriveAddressesHelp();
  assert.equal(typeof help, "string");
  assert.match(help, /Window → Console/);
  assert.match(help, /same network/);
});

test("SLIP-132 Zpub is rewritten to xpub when the codec is supplied", () => {
  const zpub = (() => {
    const raw = b58checkDecode(nodeA.publicExtendedKey);
    raw[0] = 0x02; raw[1] = 0xaa; raw[2] = 0x7e; raw[3] = 0xd3;
    return b58checkEncode(raw);
  })();
  assert.match(zpub, /^Zpub/);
  const slipBody = `wsh(sortedmulti(2,[${fingerprint}/48h/0h/0h/2h]${zpub}/0/*,${keyB}/0/*))`;
  const slip = `${slipBody}#${descriptorChecksum(slipBody)}`;
  assert.throws(() => canonicalizeWatchDescriptor(slip), /SLIP-132|Base58Check codec/);
  const canonical = canonicalizeWatchDescriptor(slip, codec);
  assert.match(canonical, /xpub/);
  assert.doesNotMatch(canonical, /Zpub/);
  const json = buildImportDescriptorsJson({ receiveDescriptor: slip, decode: codec.decode, encode: codec.encode });
  assert.match(json, /xpub/);
  assert.doesNotMatch(json, /Zpub/);
});

test("an extended private key is refused", () => {
  const xprv = nodeA.privateExtendedKey;
  const body = `wsh(sortedmulti(1,[${fingerprint}/48h/0h/0h/2h]${xprv}/0/*))`;
  const descriptor = `${body}#${descriptorChecksum(body)}`;
  assert.throws(
    () => buildImportDescriptorsJson({ receiveDescriptor: descriptor, changeDescriptor: change }),
    /extended private key/,
  );
});

test("capital SLIP-132 multisig private keys are refused", () => {
  // Yprv, Zprv (mainnet), Uprv, Vprv (testnet) — the private counterparts of
  // the capital public prefixes this module rewrites.
  for (const version of [0x0295b005, 0x02aa7a99, 0x024285b5, 0x02575048]) {
    const raw = b58checkDecode(nodeA.privateExtendedKey);
    raw[0] = version >>> 24 & 255; raw[1] = version >>> 16 & 255; raw[2] = version >>> 8 & 255; raw[3] = version & 255;
    const key = b58checkEncode(raw);
    assert.match(key, /^[YZUV]prv/);
    const body = `wsh(sortedmulti(1,${key}/0/*))`;
    const descriptor = `${body}#${descriptorChecksum(body)}`;
    assert.throws(() => buildImportDescriptorsJson({ receiveDescriptor: descriptor }), /extended private key/);
  }
});

test("mismatched receive/change keys are refused", () => {
  const other = `wsh(sortedmulti(2,${keyA}/1/*,${keyB}/1/*))`;
  const otherDesc = `${other}#${descriptorChecksum(other)}`;
  assert.throws(
    () => buildImportDescriptorsJson({ receiveDescriptor: receive, changeDescriptor: otherDesc }),
    /different keys/,
  );
});

test("missing descriptors and a bad checksum are refused", () => {
  assert.throws(() => buildImportDescriptorsJson({}), /No watch-only descriptors/);
  const corrupted = receive.slice(0, -1) + (receive.endsWith("0") ? "1" : "0");
  assert.throws(() => buildImportDescriptorsJson({ receiveDescriptor: corrupted }), /checksum does not match/);
});

test("branch-unit serialization preserves explicit flags and rejects private or invalid exports", () => {
  const unit = { descriptor: receive, internal: false, active: false, rangeEnd: 999999 };
  assert.deepEqual(parse(buildImportDescriptorsJson({ descriptorUnits: [unit] })), [{
    desc: receive, internal: false, active: false, timestamp: 0, range: [0, 999999],
  }]);
  assert.throws(() => buildImportDescriptorsJson({ descriptorUnits: [] }), /No watch-only descriptors/);
  assert.throws(() => buildImportDescriptorsJson({ descriptorUnits: [{ ...unit, active: "false" }] }), /explicit internal and active/);
  assert.throws(() => buildImportDescriptorsJson({ descriptorUnits: [{ ...unit, rangeEnd: 1000000 }] }), /range span/);
  assert.throws(() => buildImportDescriptorsJson({ descriptorUnits: [{ ...unit, descriptor: `wpkh(${master.privateExtendedKey}/0/*)` }] }), /private key/);
  const corrupted = receive.slice(0, -1) + (receive.endsWith("0") ? "1" : "0");
  assert.throws(() => buildImportDescriptorsJson({ descriptorUnits: [{ ...unit, descriptor: corrupted }] }), /checksum/);
});

test("the time of an import is 0 unless it is now", () => {
  const readTimestamp = (timestamp) => parse(buildImportDescriptorsJson({
    receiveDescriptor: bip84Receive,
    timestamp,
  }))[0].timestamp;
  const accepted = [
    ["undefined", undefined],
    ["zero", 0],
    ["genesis", "genesis"],
  ];
  for (const [label, timestamp] of accepted) {
    assert.equal(readTimestamp(timestamp), 0, label);
  }
  assert.equal(readTimestamp("now"), "now", "now");
  const refused = [
    ["null", null],
    ["one", 1],
    ["string zero", "0"],
    ["capitalized now", "Now"],
    ["empty string", ""],
  ];
  for (const [label, timestamp] of refused) {
    assert.equal(readTimestamp(0), 0, `${label} control`);
    assert.throws(() => buildImportDescriptorsJson({
      receiveDescriptor: bip84Receive,
      timestamp,
    }), undefined, label);
  }
});

test("the file name needs both numbers of the policy", () => {
  assert.equal(
    coreImportDescriptorsFilename({ m: 2, n: 3 }),
    "entropylab-msig-2of3-importdescriptors.json",
    "complete policy",
  );
  const fallback = coreImportDescriptorsFilename({});
  const rows = [
    ["missing n", { m: 2 }],
    ["missing m", { n: 3 }],
    ["string n", { m: 2, n: "3" }],
  ];
  for (const [label, policy] of rows) {
    assert.equal(coreImportDescriptorsFilename(policy), fallback, label);
  }
});

test("the checksum matches published and separately computed values", () => {
  const key = "xpub6FC1fXFP1GXLX5TKtcjHGT4q89SDRehkQLtbKJ2PzWcvbBHtyDsJPLtpLtkGqYNYZdVVAjRQ5kug9CsapegmmeRutpP7PW4u4wVF9JfkDhw";
  // The first value is BIP 380's own test vector; the others were computed with BIP 380's reference code.
  // The body lengths leave 1, 2, 0, 2, 1 and 1 characters over when divided by 3. What is left over adds
  // the group of its characters to the checksum: 0 for a closing bracket, 2 for the "w" that ends the last text.
  const rows = [
    ["BIP 380 vector", "raw(deadbeef)", "89f8spxm"],
    ["separately computed pkh of a compressed key", "pkh(02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5)", "8fhd9pwu"],
    ["separately computed wpkh of a compressed key", "wpkh(02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9)", "8zl0zxma"],
    ["separately computed pkh vector", `pkh(${key})`, "aptwsna3"],
    ["separately computed ranged wpkh vector", `wpkh(${key}/0/*)`, "umh52mla"],
    ["separately computed checksum of a text cut off behind its key", `pkh(${key}`, "2ejap28f"],
  ];
  for (const [label, body, expected] of rows) {
    assert.equal(descriptorChecksum(body), expected, label);
  }
  assert.throws(() => descriptorChecksum("pkh(é)"), undefined, "invalid descriptor character");
});

test("both Core exports refuse a unit without its flags, a blank descriptor and an empty list", () => {
  const builders = [
    ["json", units => buildImportDescriptorsJson({ descriptorUnits: units })],
    ["lines", units => buildDeriveAddressesCommands({ descriptorUnits: units })],
  ];
  const good = { descriptor: bip84Receive, internal: false, active: true, rangeEnd: 1000, displayedEnd: 5 };
  const refusals = [
    ["empty list", []],
    ["null unit", [null]],
    ["missing internal", [{ ...good, internal: undefined }]],
    ["missing active", [{ ...good, active: undefined }]],
    ["non-boolean internal", [{ ...good, internal: "false" }]],
    ["blank descriptor", [{ ...good, descriptor: "  " }]],
    ["later unit missing internal", [good, { ...good, internal: undefined }]],
  ];
  for (const [name, build] of builders) {
    assert.doesNotThrow(() => build([good]), `${name}: complete unit control`);
    assert.doesNotThrow(() => build([good, good]), `${name}: complete units control`);
    // Units that are no list are refused like an empty one, not by chance further on.
    const messageOf = (units) => { try { build(units); } catch (error) { return error.message; } return null; };
    const empty = messageOf([]);
    assert.notEqual(empty, null, `${name}: empty list`);
    for (const units of ["abc", null, { length: 1, 0: good }]) assert.equal(messageOf(units), empty, `${name}: ${JSON.stringify(units).slice(0, 20)}`);
    for (const [label, units] of refusals) {
      assert.throws(() => build(units), undefined, `${name}: ${label}`);
    }
  }
});

test("units of different keys need branchHardened in both Core exports", () => {
  const otherBody = `wpkh(${master.derive("m/84'/0'/1'").publicExtendedKey}/1/*)`;
  const other = `${otherBody}#${harnessChecksum(otherBody)}`;
  const base = { active: true, rangeEnd: 1000, displayedEnd: 5 };
  const receive = { ...base, descriptor: bip84Receive, internal: false };
  const change = { ...base, descriptor: bip84Change, internal: true };
  const foreign = { ...base, descriptor: other, internal: true };
  const builders = [
    ["json", (units, options = {}) => buildImportDescriptorsJson({ descriptorUnits: units, ...options })],
    ["lines", (units, options = {}) => buildDeriveAddressesCommands({ descriptorUnits: units, ...options })],
  ];
  for (const [name, build] of builders) {
    const accept = (units, options, label) => {
      const output = options === undefined ? build(units) : build(units, options);
      if (name === "json") {
        assert.equal(parse(output).length, units.length, label);
      } else {
        assert.equal(output.trimEnd().split("\n").length, units.length, label);
      }
    };
    accept([receive, change], undefined, `${name}: matching branches`);
    assert.throws(() => build([receive, foreign]), undefined, `${name}: different keys without branchHardened`);
    assert.throws(() => build([receive, foreign], { branchHardened: false }), undefined, `${name}: different keys with branchHardened false`);
    accept([receive, foreign], { branchHardened: true }, `${name}: different keys with branchHardened true`);
    assert.throws(() => build([receive, change, foreign]), undefined, `${name}: later different keys without branchHardened`);
    accept([receive, change, foreign], { branchHardened: true }, `${name}: later different keys with branchHardened true`);
  }
});

test("a change descriptor alone is exported as change", () => {
  const expected = [{ desc: bip84Change, active: true, internal: true, timestamp: 0, range: [0, 1000] }];
  assert.deepEqual(parse(buildImportDescriptorsJson({ changeDescriptor: bip84Change })), expected, "change-only json");
  assert.deepEqual(parse(buildImportDescriptorsJson({ receiveDescriptor: "  ", changeDescriptor: bip84Change })), expected, "blank receive with change json");
  assert.equal(
    buildDeriveAddressesCommands({ changeDescriptor: bip84Change, displayedEnd: 5 }),
    `deriveaddresses "${bip84Change}" "[0,5]"\n`,
    "change-only deriveaddresses",
  );
  const receiveOnly = parse(buildImportDescriptorsJson({ receiveDescriptor: bip84Receive, changeDescriptor: "  " }));
  assert.equal(receiveOnly.length, 1, "blank change leaves one receive entry");
  assert.throws(() => buildImportDescriptorsJson({}), undefined, "json without descriptors");
  assert.throws(() => buildDeriveAddressesCommands({ displayedEnd: 5 }), undefined, "lines without descriptors");
});

test("hardened steps of any length after a public key are refused", () => {
  const key = bip84.publicExtendedKey;
  const rows = [
    ["one h step", "/10h/*", "/10/*"],
    ["one quoted step", "/10'/*", "/10/*"],
    ["hardened second step", "/10/5h/*", "/10/5/*"],
    ["hardened step after a long path", "/1234/10h/*", "/1234/10/*"],
    ["hardened wildcard", "/10/*h", "/10/*"],
  ];
  for (const [label, tail, controlTail] of rows) {
    assert.throws(() => canonicalizeWatchDescriptor(`wpkh(${key}${tail})`), undefined, label);
    const control = canonicalizeWatchDescriptor(`wpkh(${key}${controlTail})`);
    assert.ok(control.startsWith(`wpkh(${key}${controlTail})#`), `${label} control`);
  }
});

test("only the last step in front of the wildcard may differ between receive and change", () => {
  const key = bip84.publicExtendedKey;
  const rows = [
    ["different address branches", "/10/*", "/11/*", false],
    ["different last steps after a shared prefix", "/3/0/*", "/3/1/*", false],
    ["full unhardened index range", "/0/*", "/2147483647/*", false],
    ["different earlier steps", "/3/0/*", "/4/0/*", true],
    ["different earlier and last steps", "/3/10/*", "/4/11/*", true],
  ];
  for (const [label, receiveTail, changeTail, refused] of rows) {
    const receive = `wpkh(${key}${receiveTail})`;
    const change = `wpkh(${key}${changeTail})`;
    if (refused) {
      assert.throws(() => assertMatchingWatchDescriptors(receive, change), undefined, label);
    } else {
      assert.doesNotThrow(() => assertMatchingWatchDescriptors(receive, change), label);
    }
  }
});

test("a SLIP-132 key needs a whole codec whose decoder gives exactly 78 bytes", () => {
  const raw = new Uint8Array(b58checkDecode(bip84.publicExtendedKey));
  raw.set([0x04, 0xb2, 0x47, 0x46], 0);
  const zpub = b58checkEncode(raw);
  assert.ok(zpub.startsWith("zpub"));
  const descriptor = `wpkh(${zpub}/0/*)`;
  assert.ok(
    canonicalizeWatchDescriptor(descriptor, codec).startsWith(`wpkh(${bip84.publicExtendedKey}/0/*)#`),
    "codec rewrites the SLIP-132 key",
  );
  const tooLong = new Uint8Array(79);
  tooLong.set(raw);
  const rows = [
    ["77-byte decode", () => raw.slice(0, 77)],
    ["79-byte decode", () => tooLong],
    ["array decode", () => Array.from(raw)],
  ];
  for (const [label, decode] of rows) {
    assert.throws(
      () => canonicalizeWatchDescriptor(descriptor, { decode, encode: b58checkEncode }),
      undefined,
      label,
    );
  }
  const messageOf = (given) => { try { canonicalizeWatchDescriptor(descriptor, given); } catch (error) { return error.message; } return null; };
  const missing = messageOf(undefined);
  assert.notEqual(missing, null, "missing codec");
  for (const half of [{ decode: b58checkDecode }, { encode: b58checkEncode }]) {
    assert.equal(messageOf(half), missing, "half a codec is refused like none");
  }
});

test("the Core export drops white space around a pasted descriptor; white space inside it or a wrong text behind it is refused", () => {
  for (const text of [
    `${bip84Receive}\n`,
    `\n${bip84Receive}`,
    `  ${bip84Receive}\r\n`,
    `${bip84ReceiveBody}\n`,
  ]) {
    assert.equal(canonicalizeWatchDescriptor(text, codec), bip84Receive, JSON.stringify(text));
  }
  for (const text of [
    `${bip84ReceiveBody}\n#${harnessChecksum(bip84ReceiveBody)}`,
    `${bip84Receive}x`,
    `${bip84ReceiveBody}#`,
    `${bip84Receive}#${harnessChecksum(bip84ReceiveBody)}`,
    `${bip84ReceiveBody.replace("/0/*", "\n/0/*")}`,
  ]) {
    assert.throws(() => canonicalizeWatchDescriptor(text, codec), undefined, JSON.stringify(text));
  }
});

test("filename includes the m-of-n policy when present", () => {
  assert.equal(coreImportDescriptorsFilename({ m: 3, n: 7 }), "entropylab-msig-3of7-importdescriptors.json");
  assert.equal(coreImportDescriptorsFilename({}), "entropylab-importdescriptors.json");
});

test("the builder never talks to the network", () => {
  const source = read("src/js/core-importdescriptors.js");
  assert.doesNotMatch(source, /\bfetch\b|XMLHttpRequest|WebSocket|RTCPeerConnection|sendBeacon|WebTransport/);
});

test("MS Station result markup renders every documented export; no new workspace tab", () => {
  const app = read("src/js/app.js");
  const shell = read("src/shell.html");
  // Audit B7a: README.md/llms.txt promise the msig wallet.dat, the watch-only
  // policy sheet (print + save) and the BIP 388 policy (copy + save); every
  // one of those controls must appear in the markup hodlShowMsig renders, and
  // hodlShowMsig must interpolate each builder, not a copy of it.
  assert.match(app, /id="\$\{prefix\}-copy-importdescriptors"/);
  assert.match(app, /id="\$\{prefix\}-save-importdescriptors"/);
  assert.match(app, /id="msig-download-wallet-dat"/);
  assert.match(app, /id="msig-print-policy-sheet"/);
  assert.match(app, /id="msig-save-policy-sheet"/);
  assert.match(app, /id="msig-copy-bip388"/);
  assert.match(app, /id="msig-save-bip388"/);
  assert.match(app, /hodlT\("Copy Core importdescriptors"\)/);
  assert.match(app, /hodlT\("Save Core Watch-only JSON"\)/);
  assert.match(app, /buildImportDescriptorsJson/);
  assert.match(app, /hodlCoreImportDescriptorsButtons\("msig"\)/);
  const showStart = app.indexOf("function hodlShowMsig(");
  const show = app.slice(showStart, app.indexOf("\nvar ", showStart));
  assert.match(show, /\$\{hodlMsigCoreImportDescriptorsMarkup\(\)\}/);
  assert.match(show, /\$\{hodlMsigPolicySheetMarkup\(\)\}/);
  assert.match(show, /\$\{hodlMsigBip388Markup\(\)\}/);
  assert.doesNotMatch(shell, /msig-copy-importdescriptors|msig-save-importdescriptors/);
  assert.doesNotMatch(shell, /id="workspace-tabs"[\s\S]{0,2000}importdescriptors/);
  assert.match(shell, /id="workspace-tabs"/);
});

test("wallet.dat export accepts watch-only msig and still ignores private material", () => {
  const source = read("src/js/wallet-export.js");
  assert.match(source, /kind === "msig"/);
  assert.match(source, /multiKey: true/);
  assert.match(source, /privateDescriptor: null/);
});

// Core is the consumer of this JSON. Independently derived scure addresses
// check both branches, including index 0 when the displayed window starts at 2.
test("Bitcoin Core and JSON export refuse hardened derivation from xpub", { skip: !BITCOIND, timeout: 120000 }, async () => {
  await withChainNode("regtest", cli => {
    const rpc = (...args) => JSON.parse(cli(args).stdout);
    rpc("-named", "createwallet", "wallet_name=refusals", "disable_private_keys=true", "blank=true");
    const node = HDKey.fromMasterSeed(seed, { public: 0x043587cf, private: 0x04358394 }).derive("m/84'/1'/0'");
    for (const tail of ["0h/*", "0'/*", "*h"]) {
      const body = `wpkh([${fingerprint}/84h/1h/0h]${node.publicExtendedKey}/${tail})`;
      const descriptor = `${body}#${harnessChecksum(body)}`;
      const [result] = rpc("-rpcwallet=refusals", "importdescriptors", JSON.stringify([
        { desc: descriptor, active: true, internal: false, timestamp: 0, range: [0, 1] },
      ]));
      assert.equal(result.success, false, "Core cannot derive hardened children from a public key");
      assert.match(result.error.message, /hardened/i);
      assert.throws(() => buildImportDescriptorsJson({ receiveDescriptor: descriptor }), /hardened.*public key/i);
    }
  });
});

for (const network of Object.keys(CHAIN_FIXTURES)) {
  test(`Bitcoin Core imports Key Station JSON on ${network}`, { skip: !BITCOIND, timeout: 120000 }, async () => {
    const ui = keyExportHarness(), mainnet = network === "mainnet";
    const net = mainnet ? NETWORK : { ...TEST_NETWORK, bech32: network === "regtest" ? "bcrt" : "tb" };
    const versions = mainnet ? undefined : { public: 0x043587cf, private: 0x04358394 };
    await withChainNode(network, (cli) => {
      const rpc = (...args) => JSON.parse(cli(args).stdout);
      for (const purpose of [44, 49, 84, 86]) {
        const node = HDKey.fromMasterSeed(seed, versions).derive(`m/${purpose}'/${mainnet ? 0 : 1}'/0'`);
        const descriptor = branch => {
          const key = `${node.publicExtendedKey}/${branch}/*`;
          const body = purpose === 49 ? `sh(wpkh(${key}))` : `${purpose === 44 ? "pkh" : purpose === 86 ? "tr" : "wpkh"}(${key})`;
          return `${body}#${harnessChecksum(body)}`;
        };
        const expected = (branch, index) => {
          const key = node.deriveChild(branch).deriveChild(index).publicKey;
          return (purpose === 44 ? p2pkh(key, net) : purpose === 49 ? p2sh(p2wpkh(key, net), net) : purpose === 86 ? p2tr(key.slice(1), undefined, net) : p2wpkh(key, net)).address;
        };
        ui.hodlAccountId = `bip${purpose}`;
        ui.hodlRevealPrivate = true;
        ui.hodlWalletResult = { kind: "hd", accounts: [{ def: { id: ui.hodlAccountId },
          receiveDescriptor: descriptor(0), changeDescriptor: descriptor(1), receive: [{ index: 2 }], change: [{ index: 2 }],
          get privateNode() { throw new Error("private material read"); },
          get receiveDescriptorPriv() { throw new Error("private descriptor read"); },
          get changeDescriptorPriv() { throw new Error("private descriptor read"); } }] };
        for (const birthday of ["genesis", "now"]) {
          ui.hodlWalletDatBirthday = birthday;
          const name = `key-${purpose}-${birthday}`, wallet = `-rpcwallet=${name}`;
          rpc("-named", "createwallet", `wallet_name=${name}`, "disable_private_keys=true", "blank=true");
          assert.ok(rpc(wallet, "importdescriptors", ui.hodlCoreImportDescriptorsJson("calc")).every(entry => entry.success));
          const stored = rpc(wallet, "listdescriptors").descriptors;
          assert.equal(stored.length, 2);
          assert.equal(rpc(wallet, "getwalletinfo").private_keys_enabled, false);
          for (const entry of stored) {
            assert.deepEqual(entry.range, [0, 1002]);
            // Core v31.1 rpc/backup.cpp clamps 0 to 1 and resolves "now"
            // to the current chain tip's median time, not the wall clock.
            assert.equal(entry.timestamp, birthday === "genesis" ? 1 : rpc("getblockchaininfo").mediantime);
            assert.equal(rpc("getdescriptorinfo", entry.desc).hasprivatekeys, false);
            assert.deepEqual(rpc("deriveaddresses", entry.desc, "[2,2]"), [expected(entry.internal ? 1 : 0, 2)]);
          }
          const type = { 44: "legacy", 49: "p2sh-segwit", 84: "bech32", 86: "bech32m" }[purpose];
          assert.equal(cli([wallet, "getnewaddress", "", type]).stdout.trim(), expected(0, 0));
          assert.equal(cli([wallet, "getrawchangeaddress", type]).stdout.trim(), expected(1, 0));
        }
      }
    });
  });
}

for (const network of Object.keys(CHAIN_FIXTURES)) {
  test(`Bitcoin Core preserves Key Station custom branches on ${network}`, { skip: !BITCOIND, timeout: 120000 }, async () => {
    const ui = keyExportHarness();
    await withChainNode(network, cli => {
      const rpc = (...args) => JSON.parse(cli(args).stdout);
      for (const purpose of [44, 49, 84, 86]) for (const [start, count, hardened] of [...CUSTOM_WINDOWS, [2, 2, true]]) {
        const { account, expectedAddress } = customAccount(purpose, network, start, count, hardened);
        ui.hodlAccountId = account.def.id;
        ui.hodlWalletResult = { kind: "hd", accounts: [account] };
        const entries = parse(ui.hodlCoreImportDescriptorsJson("calc"));
        assert.equal(entries.length, count, "no selected branch may be omitted");
        assert.deepEqual(entries.map(entry => entry.internal), Array.from({ length: count }, (_, offset) => start === 0 && start + offset === 1));
        assert.deepEqual(entries.map(entry => entry.active), Array.from({ length: count }, (_, offset) => offset === 0 || (start === 0 && start + offset === 1)));
        const wallet = `-rpcwallet=custom-${purpose}-${start}-${count}-${Boolean(hardened)}`;
        rpc("-named", "createwallet", `wallet_name=${wallet.slice(11)}`, "disable_private_keys=true", "blank=true");
        assert.ok(rpc(wallet, "importdescriptors", JSON.stringify(entries)).every(entry => entry.success));
        const stored = rpc(wallet, "listdescriptors").descriptors;
        assert.equal(stored.length, count);
        for (let offset = 0; offset < count; offset++) {
          const branch = start + offset;
          const entry = stored.find(entry => entry.desc === account.addressBranches[offset].publicDescriptor);
          assert.ok(entry, "Core must retain every displayed descriptor");
          // Core's help documents internal only for active descriptors. Actual
          // external/change issuance is independently checked below; ischange
          // in getaddressinfo is an address-book heuristic, not this flag.
          if (entry.active) assert.equal(entry.internal, start === 0 && branch === 1);
          assert.equal(entry.active, offset === 0 || (start === 0 && branch === 1));
          assert.deepEqual(entry.range, [0, 1002 + branch]);
          assert.deepEqual(rpc("deriveaddresses", entry.desc, `[${branch + 2},${branch + 2}]`), [expectedAddress(branch, branch + 2)]);
          const info = rpc(wallet, "getaddressinfo", expectedAddress(branch, branch + 2));
          assert.equal(info.ismine, true, "Core must actually watch the branch");
        }
        const type = { 44: "legacy", 49: "p2sh-segwit", 84: "bech32", 86: "bech32m" }[purpose];
        assert.equal(cli([wallet, "getnewaddress", "", type]).stdout.trim(), expectedAddress(start, 0));
        if (start === 0 && count > 1) assert.equal(cli([wallet, "getrawchangeaddress", type]).stdout.trim(), expectedAddress(1, 0));
        else assert.notEqual(cli([wallet, "getrawchangeaddress", type], { check: false }).status, 0, "no change branch may be invented");
      }
    });
  });
}

// Core runs the copied lines: each prints the branch's addresses from index 0
// through the deepest displayed row, matching independently derived ones.
for (const network of Object.keys(CHAIN_FIXTURES)) {
  test(`Bitcoin Core runs the Key Station deriveaddresses copy on ${network}`, { skip: !BITCOIND, timeout: 120000 }, async () => {
    const ui = keyExportHarness();
    await withChainNode(network, cli => {
      const rpc = (...args) => JSON.parse(cli(args).stdout);
      for (const purpose of [44, 49, 84, 86]) for (const [start, count, hardened] of [...CUSTOM_WINDOWS, [2, 2, true]]) {
        const { account, expectedAddress } = customAccount(purpose, network, start, count, hardened);
        ui.hodlAccountId = account.def.id;
        ui.hodlWalletResult = { kind: "hd", accounts: [account] };
        const lines = ui.hodlCoreDeriveAddressesText("calc").trimEnd().split("\n");
        assert.equal(lines.length, count, "one line per displayed branch");
        lines.forEach((line, offset) => {
          const [, descriptor, range] = line.match(/^deriveaddresses "([^"]+)" "(\[0,\d+\])"$/);
          const branch = start + offset;
          assert.deepEqual(rpc("deriveaddresses", descriptor, range), Array.from({ length: branch + 3 }, (_, index) => expectedAddress(branch, index)));
        });
      }
    });
  });
}

// Public Miniscript policy inspection and fixed Core imports.
{
  // SEC2 generator and its double. Miniscript or_d(pk(A),and_v(v:older(144),pk(B)))
  // compiled directly per BIP379, encoded independently by @scure/btc-signer.
  const A = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
  const B = "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
  const X = "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8";
  const body = `wsh(or_d(pk(${A}),and_v(v:older(144),pk(${B}))))`;

  test("immediate owner or delayed recovery gives a fixed inactive Core import and independent script", () => {
    const r = delayedRecovery(A, B, "144", "mainnet");
    const script = Script.encode([Buffer.from(A,"hex"),"CHECKSIG","IFDUP","NOTIF",144,"CHECKSEQUENCEVERIFY","VERIFY",Buffer.from(B,"hex"),"CHECKSIG","ENDIF"]);
    assert.equal(r.address, p2wsh({ script }).address);
    assert.equal(r.descriptor.split("#")[0], body);
    assert.deepEqual(JSON.parse(r.json), [{ desc: r.descriptor, timestamp: 0, active: false, internal: false }]);
    assert.deepEqual(inspectPolicy(r.descriptor, "mainnet"), r);
    assert.equal(r.tree.children[0].children[1].children[0].op, "v:older");
    assert.match(delayedRecovery(A,B,"65535","regtest").address, /^bcrt1/);
  });

  test("Taproot branches retain internal key, nesting, relative and absolute locks", () => {
    const r = inspectPolicy(`tr(${A.slice(2)},{and_v(v:pk(${B.slice(2)}),after(500000)),and_v(v:pk(${A.slice(2)}),older(5))})`, "testnet");
    assert.match(r.address, /^tb1p/);
    assert.equal(r.tree.children[1].op, "{}");
    assert.equal(r.tree.children[1].children[0].children[1].op, "after");
    assert.equal(inspectPolicy(`wsh(thresh(1,pk(${A}),s:pk(${B})))`, "mainnet").tree.children[0].op, "thresh");
  });

  test("Watch Policy controls stay disabled until every listener is bound", t => {
    const saved = globalThis.document;
    t.after(() => { if (saved === undefined) delete globalThis.document; else globalThis.document = saved; });
    for (const failure of ["missing result", "listener setup", null]) {
      const doc = new MiniDocument();
      globalThis.document = doc;
      doc.body.innerHTML = read("src/shell.html");
      const host = doc.getElementById("watch-policy");
      const field = name => doc.getElementById("watch-policy-" + name);
      const inputs = ["text", "owner", "recovery", "blocks"].map(field);
      const [clear, inspect, build] = ["clear", "inspect", "build"].map(field);
      const controls = [...inputs, clear, inspect, build];
      // Before any mount (including a rejected import), the browser cannot accept pasted input.
      for (const control of controls) assert.equal(control.disabled, true, control.id);
      if (failure) {
        if (failure === "missing result") field("result").remove();
        else build.addEventListener = () => { throw new Error("listener setup failed"); };
        assert.throws(() => mountWatchPolicy(host, text => text, () => "mainnet"));
        for (const control of controls) assert.equal(control.disabled, true, control.id + " after failed mount");
      } else {
        mountWatchPolicy(host, text => text, () => "mainnet");
        for (const control of controls) assert.equal(control.disabled, false, control.id + " after successful mount");
        [body, A, B, "144"].forEach((value, i) => { inputs[i].value = value; });
        inspect.dispatchEvent(new Event("click"));
        assert.ok(field("json"), "the mounted Inspect listener works");
        inputs[3].value = "145";
        build.dispatchEvent(new Event("click"));
        assert.equal(inputs[0].value.split("#")[0], body.replace("older(144)", "older(145)"), "the mounted Build listener works");
        clear.dispatchEvent(new Event("click"));
        assert.deepEqual(inputs.map(input => input.value), ["", "", "", ""]);
        assert.equal(field("result").textContent, "");
      }
    }
  });

  test("policy inspection clears rejected private keys but keeps editable public input", t => {
    const doc = new MiniDocument();
    const saved = globalThis.document;
    globalThis.document = doc;
    t.after(() => { if (saved === undefined) delete globalThis.document; else globalThis.document = saved; });
    doc.body.innerHTML = read("src/shell.html");
    const host = doc.getElementById("watch-policy");
    mountWatchPolicy(host, text => text, () => "mainnet");
    const field = doc.getElementById("watch-policy-text");
    const inspect = doc.getElementById("watch-policy-inspect");
    const xprv = HDKey.fromMasterSeed(Buffer.from("000102030405060708090a0b0c0d0e0f", "hex")).privateExtendedKey;
    for (const key of ["unknown", xprv, "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn"]) {
      const input = `wsh(pk(${key}))`;
      field.value = input;
      inspect.dispatchEvent(new Event("click"));
      assert.equal(field.value, key === "unknown" ? input : "");
      assert.equal(doc.getElementById("watch-policy-result").textContent.includes(key), false);
    }
  });

  test("policy refusal clears every private-key field on Inspect and Build", t => {
    const doc = new MiniDocument();
    const saved = globalThis.document;
    globalThis.document = doc;
    t.after(() => { if (saved === undefined) delete globalThis.document; else globalThis.document = saved; });
    doc.body.innerHTML = read("src/shell.html");
    const mounted = mountWatchPolicy(doc.getElementById("watch-policy"), text => text, () => "mainnet");
    const [descriptor, owner, recovery, blocks] = ["text", "owner", "recovery", "blocks"].map(name => doc.getElementById("watch-policy-" + name));
    const build = doc.getElementById("watch-policy-build");
    const inspect = doc.getElementById("watch-policy-inspect");
    const result = doc.getElementById("watch-policy-result");
    // BIP32 vector 1 and the public SEC2 generator-key WIF fixture.
    const fixtures = [
      HDKey.fromMasterSeed(Buffer.from("000102030405060708090a0b0c0d0e0f", "hex")).privateExtendedKey,
      "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn"
    ];
    const safe = [body, A, B];
    const fields = [descriptor, owner, recovery];
    for (const trigger of [build, inspect]) {
      for (const [i, field] of fields.entries()) {
        for (const key of fixtures) {
          fields.forEach((input, j) => { input.value = safe[j]; });
          // Force refusal on either path even if the pasted field is not used.
          descriptor.value = "wsh(unknown(7))";
          blocks.value = "0";
          const before = fields.map(input => input.value);
          field.value = i === 0 ? `wsh(pk(${key}))` : key;
          trigger.dispatchEvent(new Event("click"));
          fields.forEach((input, j) => assert.equal(input.value, j === i ? "" : before[j]));
          assert.equal(blocks.value, "0");
          assert.match(result.textContent, /private key/i);
          assert.equal(result.textContent.includes(key), false);
        }
      }
    }
    descriptor.value = `wsh(pk(${fixtures[0]}))`;
    owner.value = fixtures[1];
    recovery.value = fixtures[0];
    blocks.value = "144";
    build.dispatchEvent(new Event("click"));
    assert.deepEqual(fields.map(input => input.value), ["", "", ""]);
    assert.equal(blocks.value, "144");
    for (const key of fixtures) assert.equal(result.textContent.includes(key), false);
    descriptor.value = body;
    owner.value = A;
    recovery.value = B;
    build.dispatchEvent(new Event("click"));
    assert.ok(doc.getElementById("watch-policy-json"), "public example still builds");
    mounted.clear();
    assert.deepEqual([descriptor, owner, recovery, blocks].map(input => input.value), ["", "", "", ""]);
    assert.equal(result.textContent, "");
  });

  for (const [name, action, positions] of [
    ["Inspect clears private material from unused example fields before rendering", "inspect", [1, 2]],
    ["Build clears private material from the descriptor before replacing it", "build", [0]],
    ["Inspect clears private material from the delay field before rendering", "inspect", [3]],
    ["Build clears private material from the delay field before rendering", "build", [3]]
  ]) {
    test(name, t => {
      const doc = new MiniDocument();
      const saved = globalThis.document;
      globalThis.document = doc;
      t.after(() => { if (saved === undefined) delete globalThis.document; else globalThis.document = saved; });
      doc.body.innerHTML = read("src/shell.html");
      mountWatchPolicy(doc.getElementById("watch-policy"), text => text, () => "mainnet");
      const fields = ["text", "owner", "recovery", "blocks"].map(name => doc.getElementById("watch-policy-" + name));
      const trigger = doc.getElementById("watch-policy-" + action);
      const result = doc.getElementById("watch-policy-result");
      // BIP32 vector 1 and the public SEC2 generator-key WIF fixture.
      const fixtures = [
        HDKey.fromMasterSeed(Buffer.from("000102030405060708090a0b0c0d0e0f", "hex")).privateExtendedKey,
        "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn"
      ];
      const safe = [body, A, B, "144"];
      for (const position of positions) {
        for (const key of fixtures) {
          fields.forEach((input, i) => { input.value = safe[i]; });
          trigger.dispatchEvent(new Event("click"));
          assert.ok(doc.getElementById("watch-policy-json"), "public-only action succeeds");
          const before = fields.map(input => input.value);
          fields[position].value = key;
          trigger.dispatchEvent(new Event("click"));
          fields.forEach((input, i) => assert.equal(input.value, i === position ? "" : before[i]));
          assert.match(result.textContent, /private key/i);
          assert.equal(result.textContent.includes(key), false);
          assert.equal(doc.getElementById("watch-policy-json"), null, "no result alongside the refusal");
        }
      }
    });
  }

  test("reject raw public keys in the wrong script context", () => {
    for (const invalid of [`wsh(pk(${A.slice(2)}))`, `tr(${A.slice(2)},pk(${B}))`]) {
      assert.throws(() => inspectPolicy(invalid, "mainnet"), { message: "Unsupported watch-only policy" });
    }
    assert.equal(inspectPolicy(`wsh(pk(${A}))`, "mainnet").tree.children[0].children[0].value, A);
    assert.equal(inspectPolicy(`tr(${A.slice(2)},pk(${B.slice(2)}))`, "mainnet").tree.children[1].children[0].value, B.slice(2));
  });

  test("ranged watch-only imports only set a range for wildcard keys", () => {
    const r = inspectPolicy(`wsh(pk([1234abcd/84h/0h/0h]${X}/0/*))`, "mainnet");
    assert.deepEqual(JSON.parse(r.json)[0].range, [0, 1000]);
    assert.throws(() => inspectPolicy(`wsh(pk(${X}/0/*))`, "testnet"));
  });

  test("refuse private material, invalid checksum, injection, deep, malformed or ill-typed policies", () => {
    for (const input of [body+"#qqqqqqqq",body+",",body+"()", "wsh(older(5))", "wsh(pk(KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn))",
      "wsh(pk(xprv123))", "wsh("+"and_v(".repeat(800)+"x", "wsh(unknown(7))", "tr()", "wsh(pk("+X+"/2h))"])
      assert.throws(() => inspectPolicy(input,"mainnet"));
    for (const delay of ["0","65536","1.1","1e3"," 1","-1","1),pk("]) assert.throws(() => delayedRecovery(A,B,delay,"mainnet"));
    for (const key of [A, A.toUpperCase(), "02"+"ff".repeat(32), B+"),pk("+A]) assert.throws(() => delayedRecovery(A,key,"12","mainnet"));
  });

  test("keys in capitals and keys starting with 03 are read", () => {
    const control = delayedRecovery(A, B, "144", "mainnet").address;
    assert.equal(delayedRecovery(A.toUpperCase(), B, "144", "mainnet").address, control, "owner capitals");
    assert.equal(delayedRecovery(A, B.toUpperCase(), "144", "mainnet").address, control, "recovery capitals");
    const negated = "03" + A.slice(2);
    const rows = [
      ["delayed recovery negation", delayedRecovery(negated, B, "144", "mainnet").address, control],
      [
        "policy negation",
        inspectPolicy(`wsh(pk(${negated}))`, "mainnet").address,
        inspectPolicy(`wsh(pk(${A}))`, "mainnet").address,
      ],
    ];
    for (const [label, address, other] of rows) {
      assert.ok(address.startsWith("bc1"), label);
      assert.notEqual(address, other, label);
    }
  });

  test("policyHasPrivateKey knows every Base58 form", () => {
    const payload = new Uint8Array(78);
    payload.set([0x04, 0x88, 0xad, 0xe4]);
    payload.fill(2, 13, 45);
    payload.fill(1, 46);
    const decoded = b58checkDecode(b58checkEncode(payload));
    const extended = (version) => {
      const bytes = new Uint8Array(decoded);
      bytes.set([
        (version >>> 24) & 0xff,
        (version >>> 16) & 0xff,
        (version >>> 8) & 0xff,
        version & 0xff,
      ]);
      return b58checkEncode(bytes);
    };
    const wif = (version, compressed) => {
      const bytes = [version, ...Array(32).fill(1)];
      if (compressed) bytes.push(1);
      return b58checkEncode(Uint8Array.from(bytes));
    };
    const rows = [
      ["xprv", extended(0x0488ade4)],
      ["yprv", extended(0x049d7878)],
      ["zprv", extended(0x04b2430c)],
      ["Yprv", extended(0x0295b005)],
      ["Zprv", extended(0x02aa7a99)],
      ["tprv", extended(0x04358394)],
      ["uprv", extended(0x044a4e28)],
      ["vprv", extended(0x045f18bc)],
      ["Uprv", extended(0x024285b5)],
      ["Vprv", extended(0x02575048)],
      ["c", wif(0xef, true)],
      ["9", wif(0xef, false)],
      ["5", wif(0x80, false)],
      ["K", wif(0x80, true)],
    ];
    for (const [label, secret] of rows) {
      assert.ok(secret.startsWith(label), label);
      assert.equal(policyHasPrivateKey(secret), true, `${label} alone`);
      assert.equal(policyHasPrivateKey(`wsh(pk([1234abcd/0h]${secret}))`), true, `${label} origin`);
    }
    const publicRows = [
      ["compressed public key", A],
      ["x-only public key", A.slice(2)],
      ["public key descriptor", `wsh(pk(${A}))`],
      ["truncated xprv", rows[0][1].slice(0, -30)],
    ];
    for (const [label, value] of publicRows) {
      assert.equal(policyHasPrivateKey(value), false, label);
    }
  });

  test("wrappers and numbers are read by their rules", () => {
    const read = (descriptor) => inspectPolicy(descriptor, "mainnet").address;
    const accepted = [
      ["d", `wsh(and_v(v:pk(${A}),or_d(pk(${B}),dv:older(144))))`],
      ["l and n", `wsh(thresh(2,pk(${A}),s:pk(${B}),sln:older(144)))`],
      ["u", `wsh(thresh(2,pk(${A}),s:pk(${B}),sun:older(144)))`],
      ["j", `wsh(or_b(pk(${A}),aj:and_v(v:pk(${B}),older(144))))`],
    ];
    for (const [label, descriptor] of accepted) {
      assert.ok(read(descriptor).startsWith("bc1"), label);
    }
    assert.ok(read(`wsh(and_v(v:pk(${A}),older(144)))`).startsWith("bc1"), "older control");
    assert.throws(
      () => read(`wsh(and_v(v:pk(${A}),older(0144)))`),
      undefined,
      "older leading zero",
    );
    assert.ok(read(`wsh(and_v(vc:pk_k(${A}),pk(${B})))`).startsWith("bc1"), "vc control");
    assert.throws(
      () => read(`wsh(and_v(v:c:pk_k(${A}),pk(${B})))`),
      undefined,
      "split vc wrapper",
    );
    const a = A.slice(2);
    const b = B.slice(2);
    assert.ok(read(`tr(${a},{pk(${b}),pk(${a})})`).startsWith("bc1"), "tree control");
    assert.throws(
      () => read(`tr(${a},x{pk(${b}),pk(${a})})`),
      undefined,
      "extra tree prefix",
    );
  });

  test("the policy reader itself refuses what it cannot draw", () => {
    // The descriptor parser behind the reader refuses these too; the reader must not count on it. Its refusal is the one an unknown network gets.
    const messageOf = (text, network = "mainnet") => { try { inspectPolicy(text, network); } catch (error) { return error.message; } return null; };
    const own = messageOf(`wsh(pk(${A}))`, "nonet");
    assert.notEqual(own, null);
    const a = A.slice(2), b = B.slice(2);
    const rows = [
      ["lock with a leading zero", `wsh(and_v(v:pk(${A}),after(0144)))`, `wsh(and_v(v:pk(${A}),after(144)))`],
      ["absolute lock 0", `wsh(and_v(v:pk(${A}),after(0)))`, `wsh(and_v(v:pk(${A}),after(1)))`],
      ["name in front of a brace", `tr(${a},x{pk(${b}),pk(${a})})`, `tr(${a},{pk(${b}),pk(${a})})`],
      ["two wrapper groups", `wsh(and_v(v:c:pk_k(${A}),pk(${B})))`, `wsh(and_v(vc:pk_k(${A}),pk(${B})))`],
      ["unknown wrapper letter", `wsh(thresh(1,pk(${A}),z:pk(${B})))`, `wsh(thresh(1,pk(${A}),s:pk(${B})))`],
      ["text behind the policy", `wsh(pk(${A}))x`, `wsh(pk(${A}))`],
    ];
    for (const [label, refused, accepted] of rows) {
      assert.equal(messageOf(refused), own, label);
      assert.equal(messageOf(accepted), null, `${label} control`);
    }
    // Owner and recovery must be two keys, also when one is written in capitals.
    for (const recovery of [A, A.toUpperCase()]) {
      let message = null;
      try { delayedRecovery(A, recovery, "144", "mainnet"); } catch (error) { message = error.message; }
      assert.equal(message, own, recovery.slice(0, 6));
    }
    assert.doesNotThrow(() => delayedRecovery(A, B, "144", "mainnet"), "two keys control");
    assert.equal(inspectPolicy(`wsh(pk(${A}))\n`, "mainnet").descriptor, inspectPolicy(`wsh(pk(${A}))`, "mainnet").descriptor, "a line break behind the policy");
  });

  test("policy text typed into the two key fields is refused", () => {
    const C = "02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9";
    const owner = `${A}),or_i(pk(${C}`;
    const recovery = `${B})`;
    const policy = `wsh(or_d(pk(${A}),or_i(pk(${C}),and_v(v:older(144),pk(${B})))))`;

    assert.ok(inspectPolicy(policy, "mainnet").address.startsWith("bc1"));
    assert.ok(delayedRecovery(A, B, "144", "mainnet").address.startsWith("bc1"));

    assert.throws(
      () => delayedRecovery(owner, recovery, "144", "mainnet"),
      undefined,
      "policy text split across both key fields",
    );
    assert.throws(
      () => delayedRecovery(owner, B, "144", "mainnet"),
      undefined,
      "policy text in the owner key field",
    );
    assert.throws(
      () => delayedRecovery(A, recovery, "144", "mainnet"),
      undefined,
      "policy text in the recovery key field",
    );
  });

  test("every listed operation is read", () => {
    const C = "02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9";
    const a = A.slice(2), b = B.slice(2), c = C.slice(2);
    const rows = [
      ["tr", `tr(${a},pk(${b}))`],
      ["wsh", `wsh(pk(${A}))`],
      ["pk", `wsh(pk(${A}))`],
      ["and_v", `wsh(and_v(v:pk(${A}),older(144)))`],
      ["or_d", `wsh(or_d(pk(${A}),pk(${B})))`],
      ["thresh", `wsh(thresh(2,pk(${A}),s:pk(${B})))`],
      ["after", `wsh(and_v(v:pk(${A}),after(500000)))`],
      ["older", `wsh(and_v(v:pk(${A}),older(144)))`],
      ["pkh", `wsh(pkh(${A}))`],
      ["pk_k", `wsh(c:pk_k(${A}))`],
      ["pk_h", `wsh(c:pk_h(${A}))`],
      ["and_b", `wsh(and_b(pk(${A}),s:pk(${B})))`],
      ["andor", `wsh(andor(pk(${A}),older(144),pk(${B})))`],
      ["or_b", `wsh(or_b(pk(${A}),s:pk(${B})))`],
      ["or_c", `wsh(t:or_c(pk(${A}),v:pk(${B})))`],
      ["or_i", `wsh(or_i(pk(${A}),pk(${B})))`],
      ["multi", `wsh(multi(2,${A},${B}))`],
      ["sortedmulti", `wsh(sortedmulti(2,${A},${B}))`],
      ["multi_a", `tr(${a},multi_a(2,${b},${c}))`],
      ["sortedmulti_a", `tr(${a},sortedmulti_a(2,${b},${c}))`]
    ];
    const collect = (node) => [
      ...(node.op ? [node.op.split(":").at(-1)] : []),
      ...(node.children || []).flatMap(collect)
    ];
    for (const [name, policy] of rows) {
      const r = inspectPolicy(policy, "mainnet");
      assert.match(r.address, /^bc1/, name);
      assert.ok(collect(r.tree).includes(name), name);
    }
  });

  test("a policy's extended keys must belong to the chosen network", () => {
    const bytes = Uint8Array.from(b58checkDecode(X));
    bytes.set([0x04, 0x35, 0x87, 0xcf]);
    const T = b58checkEncode(bytes);
    const rows = [
      ["xpub", X, ["mainnet"], ["testnet", "signet", "regtest"]],
      ["tpub", T, ["testnet", "signet", "regtest"], ["mainnet"]]
    ];
    for (const [label, key, accepted, refused] of rows) {
      for (const network of accepted) {
        assert.ok(inspectPolicy(`wsh(pk(${key}/0/*))`, network).address, `${label} on ${network}`);
      }
      for (const network of refused) {
        assert.throws(() => inspectPolicy(`wsh(pk(${key}/0/*))`, network), undefined, `${label} on ${network}`);
      }
    }
    for (const network of ["mainnet", "testnet", "signet", "regtest"]) {
      assert.ok(inspectPolicy(`wsh(pk(${A}))`, network).address, `plain key on ${network}`);
    }
    const invalidNetworks = [
      ["empty network", ""],
      ["main network", "main"],
      ["toString network", "toString"],
      ["undefined network", undefined]
    ];
    for (const [label, network] of invalidNetworks) {
      assert.throws(() => inspectPolicy(`wsh(pk(${A}))`, network), undefined, label);
    }
  });

  test("relative time locks keep only the units BIP 68 defines", () => {
    const lock = (n) => inspectPolicy(`wsh(and_v(v:pk(${A}),older(${n})))`, "mainnet").tree.children[0].children[1].lock;
    const accepted = [
      ["one block", 1, { kind: "blocks", value: 1 }],
      ["maximum block count", 65535, { kind: "blocks", value: 65535 }],
      ["one time unit", 4194305, { kind: "seconds", value: 512 }],
      ["maximum time value", 4259839, { kind: "seconds", value: 33553920 }]
    ];
    for (const [label, value, expected] of accepted) {
      assert.deepEqual(lock(value), expected, label);
    }
    const refused = [
      ["zero", 0],
      ["block count 65536", 65536],
      ["reserved bit 16", 65537],
      ["seconds flag without a number", 4194304],
      ["seconds flag with reserved bit 16", 4259840],
      ["reserved bit 23", 8388609]
    ];
    for (const [label, value] of refused) {
      assert.throws(() => lock(value), undefined, label);
    }
  });

  test("depth, nodes and length of a policy have exact limits", () => {
    const C = "02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9";
    const chain = (n) => {
      let tail = `pk(${B})`;
      for (let i = 1; i < n; i++) tail = `and_v(v:older(1),${tail})`;
      return `wsh(and_v(v:pk(${A}),${tail}))`;
    };
    assert.ok(inspectPolicy(chain(18), "mainnet").address, "depth 20");
    assert.throws(() => inspectPolicy(chain(19), "mainnet"), undefined, "depth 21");

    const join = (parts) => {
      while (parts.length > 1) {
        const next = [];
        for (let i = 0; i < parts.length; i += 2) {
          next.push(i + 1 < parts.length ? `and_v(${parts[i]},${parts[i + 1]})` : parts[i]);
        }
        parts = next;
      }
      return parts[0];
    };
    const older = Array(41).fill("v:older(1)");
    const at128 = "wsh(" + join([...older, `multi(1,${A},${B})`]) + ")";
    assert.ok(inspectPolicy(at128, "mainnet").address, "128 nodes");
    const at129 = "wsh(" + join([...older, `multi(1,${A},${B},${C})`]) + ")";
    assert.throws(() => inspectPolicy(at129, "mainnet"), undefined, "129 nodes");

    const at4096 = `wsh(pk([1234abcd/10${"/0".repeat(2004)}]${A}))`;
    assert.equal(at4096.length, 4096, "4096 characters");
    assert.ok(inspectPolicy(at4096, "mainnet").address, "4096 characters");
    const at4097 = `wsh(pk([1234abcd/100${"/0".repeat(2004)}]${A}))`;
    assert.equal(at4097.length, 4097, "4097 characters");
    assert.throws(() => inspectPolicy(at4097, "mainnet"), undefined, "4097 characters");
  });

  test("BIP68 units, reserved bits and the consensus locktime threshold are unambiguous", () => {
    const lock = (op, n) => inspectPolicy(`wsh(and_v(v:pk(${A}),${op}(${n})))`, "mainnet").tree.children[0].children[1].lock;
    assert.deepEqual(lock("after", 499999999), { kind: "height", value: 499999999 });
    assert.deepEqual(lock("after", 500000000), { kind: "timestamp", value: 500000000 });
    assert.deepEqual(lock("older", 144), { kind: "blocks", value: 144 });
    assert.deepEqual(lock("older", 4194307), { kind: "seconds", value: 1536 });
    assert.throws(() => lock("older", 65536));
    assert.throws(() => lock("older", 2147483648));
  });

  test("Bitcoin Core imports the delayed recovery policy and derives the same address", { skip: !BITCOIND, timeout: 120000 }, async () => {
    const example = delayedRecovery(A, B, "144", "regtest");
    await withChainNode("regtest", cli => {
      const rpc = (...args) => JSON.parse(cli(args).stdout);
      rpc("-named", "createwallet", "wallet_name=recovery", "disable_private_keys=true", "blank=true");
      const [result] = rpc("-rpcwallet=recovery", "importdescriptors", example.json);
      assert.equal(result.success, true, result.error?.message);
      assert.deepEqual(rpc("deriveaddresses", example.descriptor), [example.address]);
    });
  });
}
