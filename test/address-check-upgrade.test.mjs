import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { Address, NETWORK, TEST_NETWORK } from "@scure/btc-signer";
import { addressQrButtonHtml } from "../src/js/address-qr.js";

const appSource = readFileSync(new URL("../src/js/app.js", import.meta.url), "utf8");

// BIP-84 test vector 1: "abandon" x11, then "about".
const BIP84_RECEIVE_0 = "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu";
const BIP84_CHANGE_0 = "bc1q8c6fshw2dlwun7ekn9qwf37cu2rn755upcp6el";
const BIP84_RECEIVE_1 = "bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g";
// BIP-49 test vector: the same mnemonic's first receive address.
const BIP49_RECEIVE_0 = "37VucYSaXLCAsxYyAPfbSi9eh4iEcbShgf";
const MAINNET = { ...NETWORK, name: "mainnet" };
const TESTNET = { ...TEST_NETWORK, name: "testnet" };
const P2TR_ADDRESS = Address(NETWORK).encode({
  type: "tr",
  pubkey: Buffer.from("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798", "hex"),
});

function extractFunction(name) {
  const start = appSource.indexOf(`function ${name}(`);
  assert.ok(start >= 0, `${name} is missing from src/js/app.js`);
  let depth = 0;
  for (let i = appSource.indexOf("{", start); i < appSource.length; i++) {
    if (appSource[i] === "{") depth++;
    else if (appSource[i] === "}" && --depth === 0) return appSource.slice(start, i + 1);
  }
  throw new Error(`unbalanced braces in ${name}`);
}

function translate(text, values = {}) {
  return String(text).replace(/\{([a-z]+)\}/gi, (match, key) => key in values ? String(values[key]) : match);
}

function keyedTranslate(text, values = {}) {
  return `${text}|${JSON.stringify(values)}`;
}

function decodeHtml(value) {
  return String(value).replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&amp;/g, "&");
}

function previewLines(app) {
  return [...app.status.innerHTML.matchAll(/<span data-address-match-line="([^"]+)">([\s\S]*?)<\/span>/g)]
    .map(match => ({ kind: match[1], text: decodeHtml(match[2]) }));
}

function lineKinds(app) {
  return previewLines(app).map(line => line.kind);
}

function previewLine(app, kind) {
  const line = previewLines(app).find(candidate => candidate.kind === kind);
  assert.ok(line, `missing ${kind} status line`);
  return line;
}

function translation(text) {
  const separator = text.indexOf("|");
  assert.ok(separator > 0, `not a keyed translation: ${text}`);
  return { key: text.slice(0, separator), values: JSON.parse(text.slice(separator + 1)) };
}

function translatedLine(app, kind, key) {
  const result = translation(previewLine(app, kind).text);
  assert.equal(result.key, key);
  return result.values;
}

function nestedKey(value) {
  return translation(value).key;
}

const MATCH_WITH_FINGERPRINT = "Match: {name} [{fingerprint}], {type}, {path}.";
const MATCH_WITHOUT_FINGERPRINT = "Match: {name}, {type}, {path}.";
const NO_ACCOUNT_LINE = "This is a {type} address. This wallet has no {type} account loaded. Nothing was searched, so this address may still belong to this wallet.";

function matchValues(app, fingerprint = true) {
  return translatedLine(app, "match", fingerprint ? MATCH_WITH_FINGERPRINT : MATCH_WITHOUT_FINGERPRINT);
}

function assertTypeLine(app, typeKey, networkKey) {
  const values = translatedLine(app, "type", "{type}, {network}.");
  assert.equal(nestedKey(values.type), typeKey);
  assert.equal(nestedKey(values.network), networkKey);
}

function fakeDocument() {
  const document = { activeElement: null };
  const button = { onclick: null, focus() { document.activeElement = button; } };
  const input = { value: "", oninput: null, focus() { document.activeElement = input; } };
  const status = {
    textContent: "",
    innerHTML: "",
    className: "hint",
    tabIndex: 0,
    focus() { document.activeElement = status; },
    querySelector(selector) {
      if (selector !== "#address-match-search-further") return null;
      return status.innerHTML.includes('id="address-match-search-further"') ? button : null;
    },
  };
  const qr = { textContent: "", innerHTML: "" };
  Object.assign(document, {
    input,
    status,
    qr,
    button,
    getElementById(id) {
      if (id === "address-match") return input;
      if (id === "address-match-status") return status;
      if (id === "address-match-qr") return qr;
      return null;
    },
  });
  return document;
}

function vectorWallet({ network = MAINNET, withLegacy = false, accountFingerprint = null, walletFingerprint = "73c5da0a", imported = false } = {}) {
  const encode = address => Address(network).encode(Address(NETWORK).decode(address));
  const accountPath = imported ? "Imported account key" : "m/84'/0'/0'";
  const receive = [{ index: 0, path: `${accountPath}/0/0`, address: encode(BIP84_RECEIVE_0) }];
  const change = [{ index: 0, path: `${accountPath}/1/0`, address: encode(BIP84_CHANGE_0) }];
  const account = {
    def: { id: "bip84", script: "p2wpkh" },
    accountPath,
    originKnown: !imported,
    network,
    receive,
    change,
    masterFingerprint: accountFingerprint,
  };
  const accounts = [account];
  if (withLegacy) {
    accounts.unshift({
      def: { id: "bip44", script: "p2pkh" },
      accountPath: "m/44'/0'/0'",
      originKnown: true,
      network,
      receive: [{ index: 0, path: "m/44'/0'/0'/0/0", address: "1BoatSLRHtKNngkdXEeobR76b53LETtpyT" }],
      change: [],
      masterFingerprint: "deadbeef",
    });
  }
  return {
    account,
    wallet: {
      kind: "hd",
      network,
      masterFingerprint: walletFingerprint,
      accounts,
    },
  };
}

function multisigWallet(script, address = null) {
  return {
    kind: "msig",
    script,
    network: "mainnet",
    accountPath: "m",
    receive: address ? [{ index: 0, path: "0/0", address }] : [],
    change: [],
  };
}

function addressRows(account) {
  const receive = account?.receive || [], change = account?.change || [];
  return {
    receive,
    change,
    branches: [
      { role: "receive", branch: 0, rows: receive },
      { role: "change", branch: 1, rows: change },
    ],
  };
}

function tenRowCheckRows(equalWindows = true) {
  const rows = (branch, firstAddress) => Array.from({ length: 10 }, (_, index) => ({
    index,
    path: `m/84'/0'/0'/${branch}/${index}`,
    address: index === 0 ? firstAddress : "",
  }));
  const receive = rows(0, BIP84_RECEIVE_0), change = equalWindows ? rows(1, BIP84_CHANGE_0) : [];
  return {
    receive,
    change,
    branches: [
      { role: "receive", branch: 0, rows: receive },
      { role: "change", branch: 1, rows: change },
    ],
  };
}

function setup({
  preview = true,
  value = "",
  network = MAINNET,
  selectedScriptType = "bip84",
  withLegacy = false,
  accountFingerprint = null,
  walletFingerprint = "73c5da0a",
  earlyBeyond = false,
  wallet: customWallet = null,
  walletNetwork,
  imported = false,
  keyedTranslations = false,
  keyName = "BIP-84 vector",
  checkRows = null,
  beyond = null,
} = {}) {
  const document = fakeDocument();
  document.input.value = value;
  const { wallet: hdWallet, account } = vectorWallet({ network, withLegacy, accountFingerprint, walletFingerprint, imported });
  const wallet = customWallet || hdWallet;
  if (walletNetwork !== undefined) wallet.network = walletNetwork;
  const calls = [], msigCalls = [], rowsCalls = [], summaryCalls = [];
  const translateText = keyedTranslations ? keyedTranslate : translate;
  const source = [
    `"use strict";`,
    `const {
      document, hodlWalletResult, hodlKeys, hodlActiveKey, hodlMsigs, hodlActiveMsig,
      hodlAddressCheckRows, hodlSelectedScriptType, hodlMatchHdAddressBeyond,
      hodlMatchMsigAddressBeyond, hodlDisplayDerivationPath, hodlAddressBranchLabel,
      hodlAddressBranchSummary, hodlTText, hodlT, hodlTAttr, hodlAddressQrButton,
      hodlBtcAddress, hodlBtcMainNetwork, hodlBtcTestNetwork
    } = deps;`,
    `const __ENTROPYLAB_PREVIEW__ = deps.preview;`,
    `const hodlMaxAddressIndex = 2147483647;`,
    extractFunction("hodlNormalizeAddressCheck"),
    extractFunction("hodlAddressesEqual"),
    extractFunction("hodlMatchAddressBranches"),
    extractFunction("hodlAddressMatchMarkup"),
    extractFunction("hodlBindAddressMatch"),
    `return { hodlAddressMatchMarkup, hodlBindAddressMatch };`,
  ].join("\n");
  const factory = new Function("deps", source);
  const api = factory({
    document,
    preview,
    hodlWalletResult: wallet,
    hodlKeys: [{ name: keyName }],
    hodlActiveKey: 0,
    hodlMsigs: [],
    hodlActiveMsig: -1,
    hodlAddressCheckRows: (preferredAccount = null) => {
      const selected = wallet.kind === "msig" ? wallet : preferredAccount || wallet.accounts.find(candidate => candidate.def.id === selectedScriptType) || wallet.accounts[0];
      rowsCalls.push(selected);
      return checkRows || addressRows(selected);
    },
    hodlSelectedScriptType: () => selectedScriptType,
    hodlMatchHdAddressBeyond: (address, selectedAccount, start) => {
      calls.push({ address, selectedAccount, start });
      if (earlyBeyond) return { state: "miss", searchedTo: start, searched: false };
      if (beyond) return beyond(address, selectedAccount, start);
      return { state: "miss", searchedTo: Math.min(start + 999, 2147483647) };
    },
    hodlMatchMsigAddressBeyond: (address, start) => {
      msigCalls.push({ address, start });
      return { state: "miss", searchedTo: Math.min(start + 999, 2147483647) };
    },
    hodlDisplayDerivationPath: path => path,
    hodlAddressBranchLabel: branch => branch === 0 ? "Receive" : "Change",
    hodlAddressBranchSummary: branchIds => {
      summaryCalls.push(branchIds.slice());
      return branchIds.map(branch => branch === 0 ? "receive" : branch === 1 ? "change" : `custom branch ${branch}`).join(" and ");
    },
    hodlTText: translateText,
    hodlT: translateText,
    hodlTAttr: translateText,
    hodlAddressQrButton: addressQrButtonHtml,
    hodlBtcAddress: Address,
    hodlBtcMainNetwork: NETWORK,
    hodlBtcTestNetwork: TEST_NETWORK,
  });
  api.hodlBindAddressMatch();
  return {
    wallet,
    account,
    document,
    rowsCalls,
    summaryCalls,
    input: document.input,
    status: document.status,
    qr: document.qr,
    button: document.button,
    calls,
    msigCalls,
    markup: api.hodlAddressMatchMarkup,
    text: () => document.status.innerHTML || document.status.textContent,
  };
}

test("preview matches the BIP-84 vector with its type, fingerprint and displayed path", () => {
  const app = setup({ value: BIP84_RECEIVE_0, keyedTranslations: true });
  assert.match(app.markup(), /id="address-match-qr"/);
  assert.deepEqual(lineKinds(app), ["type", "match"]);
  assertTypeLine(app, "Native SegWit (P2WPKH)", "mainnet");
  const values = matchValues(app);
  assert.equal(values.name, "BIP-84 vector");
  assert.equal(values.fingerprint, "73c5da0a");
  assert.equal(values.path, "m/84'/0'/0'/0/0");
  assert.equal(nestedKey(values.type), "Native SegWit (P2WPKH)");
  assert.ok(app.qr.innerHTML.includes(`data-address-qr="${BIP84_RECEIVE_0}"`));
  assert.equal(app.calls.length, 0, "a shown match needs no beyond search");
});

test("an imported account match uses its relative path and states that the origin is unknown", () => {
  const app = setup({ value: BIP84_RECEIVE_0, imported: true, keyedTranslations: true });
  assert.ok(!app.text().includes("Imported account key"), "the display label was presented as a derivation path");
  assert.deepEqual(lineKinds(app), ["type", "match", "relative-path"]);
  const match = matchValues(app, false);
  assert.equal(match.path, "0/0");
  assert.ok(!Object.hasOwn(match, "fingerprint"));
  assert.ok(!app.text().includes("73c5da0a"), "an imported account borrowed the seed wallet's fingerprint");
  const values = translatedLine(app, "relative-path", "Path under the loaded account key: {path}. The full path is not known.");
  assert.equal(values.path, "0/0");
});

test("a seed-derived account keeps its full path and has no relative-path line", () => {
  const app = setup({ value: BIP84_RECEIVE_0, keyedTranslations: true });
  assert.deepEqual(lineKinds(app), ["type", "match"]);
  const values = matchValues(app);
  assert.equal(values.path, "m/84'/0'/0'/0/0");
  assert.equal(values.fingerprint, "73c5da0a");
});

test("a change-address match adds the change line after the match", () => {
  const app = setup({ value: BIP84_CHANGE_0, keyedTranslations: true });
  assert.deepEqual(lineKinds(app), ["type", "match", "change"]);
  assert.equal(matchValues(app).path, "m/84'/0'/0'/1/0");
  translatedLine(app, "change", "This is a change address. Wallets do not normally give these out for payments.");
});

test("preview reports the real searched range and searches further from its end", () => {
  const app = setup({ value: BIP84_RECEIVE_1, keyedTranslations: true });
  assert.deepEqual(app.calls.map(call => call.start), [1]);
  assert.deepEqual(lineKinds(app), ["type", "none", "range", "caveat"]);
  assertTypeLine(app, "Native SegWit (P2WPKH)", "mainnet");
  translatedLine(app, "none", "No match in the address ranges checked.");
  let values = translatedLine(app, "range", "{type}, receive and change, indexes {from}–{to}.");
  assert.equal(values.from, 0);
  assert.equal(values.to, 1000);
  assert.ok(previewLine(app, "caveat").text.includes("does not show the address is not yours"));
  assert.equal(typeof app.button.onclick, "function");
  app.button.onclick();
  assert.deepEqual(app.calls.map(call => call.start), [1, 1001]);
  values = translatedLine(app, "range", "{type}, receive and change, indexes {from}–{to}.");
  assert.equal(values.from, 0);
  assert.equal(values.to, 2000);
});

test("preview refuses an invalid address without a QR or a search", () => {
  const app = setup({ value: "definitely not a Bitcoin address", keyedTranslations: true });
  assert.deepEqual(lineKinds(app), ["invalid"]);
  translatedLine(app, "invalid", "This is not a valid Bitcoin address.");
  assert.ok(previewLine(app, "invalid").text.includes("not a valid Bitcoin address"));
  assert.equal(app.qr.innerHTML, "");
  assert.equal(app.qr.textContent, "");
  assert.equal(app.calls.length, 0);
  assert.equal(app.msigCalls.length, 0);
});

test("preview refuses another network's address without searching", () => {
  const testnetAddress = Address(TEST_NETWORK).encode(Address(NETWORK).decode(BIP84_RECEIVE_0));
  const app = setup({ value: testnetAddress, keyedTranslations: true });
  assert.deepEqual(lineKinds(app), ["network"]);
  const values = translatedLine(app, "network", "This is a {network} address. This wallet is on {other}. Nothing was searched.");
  assert.equal(nestedKey(values.network), "testnet or signet");
  assert.equal(nestedKey(values.other), "mainnet");
  assert.ok(previewLine(app, "network").text.includes("Nothing was searched"));
  assert.equal(app.qr.innerHTML, "");
  assert.equal(app.calls.length, 0);
  assert.equal(app.msigCalls.length, 0);
});

test("preview labels a Base58 test-version address as testnet, signet or regtest", () => {
  const address = Address(TEST_NETWORK).encode(Address(NETWORK).decode(BIP49_RECEIVE_0));
  const app = setup({ value: address, keyedTranslations: true });
  assert.deepEqual(lineKinds(app), ["network"]);
  const values = translatedLine(app, "network", "This is a {network} address. This wallet is on {other}. Nothing was searched.");
  assert.equal(nestedKey(values.network), "testnet, signet or regtest");
  assert.equal(nestedKey(values.other), "mainnet");
  assert.equal(app.qr.innerHTML, "");
  assert.equal(app.calls.length, 0);
  assert.equal(app.msigCalls.length, 0);
});

test("preview searches the pasted address's script account instead of the selected tab", () => {
  const app = setup({ value: BIP84_RECEIVE_0, withLegacy: true, selectedScriptType: "bip44", keyedTranslations: true });
  assert.equal(matchValues(app).path, "m/84'/0'/0'/0/0");
  assert.equal(app.rowsCalls.at(-1), app.account);
  assert.equal(app.calls.length, 0, "the P2WPKH shown row matches without a beyond search");
});

test("preview does not search another script type when no matching account exists", () => {
  const app = setup({ value: P2TR_ADDRESS, keyedTranslations: true });
  assert.deepEqual(lineKinds(app), ["no-account"]);
  const values = translatedLine(app, "no-account", NO_ACCOUNT_LINE);
  assert.equal(nestedKey(values.type), "Taproot (P2TR)");
  assert.ok(previewLine(app, "no-account").text.includes("Nothing was searched"));
  assert.equal(app.rowsCalls.length, 0);
  assert.equal(app.calls.length, 0);
  assert.equal(app.msigCalls.length, 0);
});

test("preview keeps an unsearched range at the last shown index and hides Search further", () => {
  const app = setup({ value: BIP84_RECEIVE_1, earlyBeyond: true, keyedTranslations: true });
  assert.deepEqual(app.calls.map(call => call.start), [1]);
  const values = translatedLine(app, "range", "{type}, receive and change, indexes {from}–{to}.");
  assert.equal(values.from, 0);
  assert.equal(values.to, 0);
  assert.equal(app.status.querySelector("#address-match-search-further"), null);
  assert.equal(app.button.onclick, null);
});

test("preview labels a tb1 address as testnet or signet", () => {
  const address = Address(TESTNET).encode(Address(NETWORK).decode(BIP84_RECEIVE_1));
  const app = setup({ network: TESTNET, value: address, keyedTranslations: true });
  assertTypeLine(app, "Native SegWit (P2WPKH)", "testnet or signet");
});

test("preview prefers the searched account's master fingerprint and omits an absent one", () => {
  const app = setup({ value: BIP84_RECEIVE_0, accountFingerprint: "aabbccdd", keyedTranslations: true });
  assert.equal(matchValues(app).fingerprint, "aabbccdd");

  const without = setup({ value: BIP84_RECEIVE_0, walletFingerprint: null, keyedTranslations: true });
  const values = matchValues(without, false);
  assert.equal(values.name, "BIP-84 vector");
  assert.equal(values.path, "m/84'/0'/0'/0/0");
  assert.ok(!Object.hasOwn(values, "fingerprint"));
});

test("beyond helpers explicitly mark a search without key material as unsearched", () => {
  const hd = new Function(`return ${extractFunction("hodlMatchHdAddressBeyond")};`)();
  assert.deepEqual(hd(BIP84_RECEIVE_1, null, 7), { state: "miss", searchedTo: 7, searched: false });
  const msig = new Function("hodlWalletResult", `return ${extractFunction("hodlMatchMsigAddressBeyond")};`)({});
  assert.deepEqual(msig(BIP84_RECEIVE_1, 7), { state: "miss", searchedTo: 7, searched: false });
});

test("a miss marked searched false cannot raise the range or offer another search", () => {
  const app = setup({
    value: BIP84_RECEIVE_1,
    keyedTranslations: true,
    beyond: (address, account, start) => ({ state: "miss", searchedTo: start + 500, searched: false }),
  });
  assert.equal(app.status.querySelector("#address-match-search-further"), null);
  const values = translatedLine(app, "range", "{type}, receive and change, indexes {from}–{to}.");
  assert.equal(values.from, 0);
  assert.equal(values.to, 0);
});

test("a thrown further search reports the last checked index instead of a completed miss", () => {
  const app = setup({
    value: BIP84_RECEIVE_1,
    checkRows: tenRowCheckRows(),
    keyedTranslations: true,
    beyond: () => {
      throw new Error("derivation failed");
    },
  });
  assert.deepEqual(app.calls.map(call => call.start), [10]);
  assert.deepEqual(lineKinds(app), ["type", "none", "range", "stopped", "caveat"]);
  const range = translatedLine(app, "range", "{type}, receive and change, indexes {from}–{to}.");
  assert.equal(range.from, 0);
  assert.equal(range.to, 9);
  const stopped = translatedLine(app, "stopped", "The search could not continue past index {to}: the next addresses could not be derived.");
  assert.equal(stopped.to, 9);
  assert.equal(app.status.querySelector("#address-match-search-further"), null);
  assert.equal(app.button.onclick, null);
});

test("a further search that cannot run reports the last checked index", () => {
  const app = setup({
    value: BIP84_RECEIVE_1,
    checkRows: tenRowCheckRows(),
    keyedTranslations: true,
    earlyBeyond: true,
  });
  assert.deepEqual(app.calls.map(call => call.start), [10]);
  assert.deepEqual(lineKinds(app), ["type", "none", "range", "stopped", "caveat"]);
  const stopped = translatedLine(app, "stopped", "The search could not continue past index {to}: the next addresses could not be derived.");
  assert.equal(stopped.to, 9);
  assert.equal(app.status.querySelector("#address-match-search-further"), null);
  assert.equal(app.button.onclick, null);
});

test("a failed search with unequal windows says that nothing was searched", () => {
  const app = setup({
    value: BIP84_RECEIVE_1,
    checkRows: tenRowCheckRows(false),
    keyedTranslations: true,
    beyond: () => {
      throw new Error("derivation failed");
    },
  });
  assert.deepEqual(app.calls.map(call => call.start), [0]);
  assert.deepEqual(lineKinds(app), ["type", "nothing-searched", "caveat"]);
  translatedLine(app, "nothing-searched", "Nothing was searched, so this address may still belong to this wallet.");
  assert.equal(app.status.querySelector("#address-match-search-further"), null);
  assert.ok(!app.text().includes("0–-1"));
});

test("a failed further search after a successful one with no shown rows keeps the checked range", () => {
  const app = setup({
    value: BIP84_RECEIVE_1,
    keyedTranslations: true,
    checkRows: { receive: [], change: [], branches: [
      { role: "receive", branch: 0, rows: [] },
      { role: "change", branch: 1, rows: [] },
    ] },
    beyond: (address, account, start) => {
      if (start === 0) return { state: "miss", searchedTo: 999 };
      throw new Error("derivation failed");
    },
  });
  // The initial render checked 0-999 and offers Search further.
  assert.deepEqual(app.calls.map(call => call.start), [0]);
  assert.equal(typeof app.button.onclick, "function");
  app.button.onclick();
  assert.deepEqual(app.calls.map(call => call.start), [0, 1000]);
  assert.ok(!lineKinds(app).includes("nothing-searched"));
  assert.deepEqual(lineKinds(app), ["type", "none", "range", "stopped", "caveat"]);
  const range = translatedLine(app, "range", "{type}, receive and change, indexes {from}–{to}.");
  assert.equal(range.from, 0);
  assert.equal(range.to, 999);
  const stopped = translatedLine(app, "stopped", "The search could not continue past index {to}: the next addresses could not be derived.");
  assert.equal(stopped.to, 999);
  assert.equal(app.status.querySelector("#address-match-search-further"), null);
});

test("a failed initial beyond search with no shown rows still says that nothing was searched", () => {
  const app = setup({
    value: BIP84_RECEIVE_1,
    keyedTranslations: true,
    checkRows: { receive: [], change: [], branches: [
      { role: "receive", branch: 0, rows: [] },
      { role: "change", branch: 1, rows: [] },
    ] },
    beyond: () => {
      throw new Error("derivation failed");
    },
  });
  assert.deepEqual(app.calls.map(call => call.start), [0]);
  assert.deepEqual(lineKinds(app), ["type", "nothing-searched", "caveat"]);
  translatedLine(app, "nothing-searched", "Nothing was searched, so this address may still belong to this wallet.");
  assert.equal(app.status.querySelector("#address-match-search-further"), null);
  assert.equal(app.button.onclick, null);
});

test("a completed one-index search at the maximum index is recorded", () => {
  const maximum = 2147483647, shown = maximum - 1;
  const row = branch => ({ index: shown, path: `m/84'/0'/0'/${branch}/${shown}`, address: BIP84_RECEIVE_0 });
  const branches = [
    { role: "receive", branch: 0, rows: [row(0)] },
    { role: "change", branch: 1, rows: [row(1)] },
  ];
  const app = setup({
    value: BIP84_RECEIVE_1,
    checkRows: { receive: [], change: [], branches },
    keyedTranslations: true,
    beyond: (address, account, start) => ({ state: "miss", searchedTo: start }),
  });
  assert.deepEqual(app.calls.map(call => call.start), [maximum]);
  assert.ok(app.text().includes(String(maximum)), "the completed final index was discarded");
  const values = translatedLine(app, "range", "{type}, receive and change, indexes {from}–{to}.");
  assert.equal(values.from, shown);
  assert.equal(values.to, maximum);
  assert.equal(app.status.querySelector("#address-match-search-further"), null);
});

test("a shown window ending at the maximum index completes without searching further", () => {
  const maximum = 2147483647;
  const row = branch => ({ index: maximum, path: `m/84'/0'/0'/${branch}/${maximum}`, address: BIP84_RECEIVE_0 });
  const branches = [
    { role: "receive", branch: 0, rows: [row(0)] },
    { role: "change", branch: 1, rows: [row(1)] },
  ];
  const app = setup({
    value: BIP84_RECEIVE_1,
    checkRows: { receive: [], change: [], branches },
    keyedTranslations: true,
  });
  assert.deepEqual(lineKinds(app), ["type", "none", "range", "caveat"]);
  const values = translatedLine(app, "range", "{type}, receive and change, indexes {from}–{to}.");
  assert.equal(values.from, maximum);
  assert.equal(values.to, maximum);
  assert.equal(app.status.querySelector("#address-match-search-further"), null);
  assert.equal(app.button.onclick, null);
  assert.deepEqual(app.calls.map(call => call.start), []);
});

test("a custom-only branch window is not reported as a receive search", () => {
  const branches = [{ role: "custom", branch: 2, rows: [] }];
  const app = setup({ value: BIP84_RECEIVE_1, checkRows: { receive: [], change: [], branches }, keyedTranslations: true });
  assert.deepEqual(app.summaryCalls, [[2]]);
  const values = translatedLine(app, "range", "No match in {branches} indices {from}–{to} of this derivation.");
  assert.equal(values.branches, "custom branch 2");
  assert.equal(values.from, 0);
  assert.equal(values.to, 999);
});

test("a custom branch window names every searched branch", () => {
  const branches = [
    { role: "change", branch: 1, rows: [] },
    { role: "custom", branch: 2, rows: [] },
  ];
  const app = setup({ value: BIP84_RECEIVE_1, checkRows: { receive: [], change: [], branches } });
  assert.deepEqual(app.summaryCalls, [[1, 2]]);
  const range = previewLine(app, "range").text;
  assert.ok(range.includes("change"));
  assert.ok(range.includes("custom branch 2"));
});

test("a further-search miss focuses the replacement Search further button", () => {
  const app = setup({ value: BIP84_RECEIVE_1 });
  app.button.onclick();
  const button = app.status.querySelector("#address-match-search-further");
  assert.ok(button);
  assert.equal(app.document.activeElement, button);
});

test("a further-search match focuses the status", () => {
  const app = setup({
    value: BIP84_RECEIVE_1,
    beyond: (address, account, start) => start === 1
      ? { state: "miss", searchedTo: 1000 }
      : { state: "match", chain: "receive", branch: 0, index: start, path: `m/84'/0'/0'/0/${start}`, beyond: true },
  });
  app.button.onclick();
  assert.equal(app.document.activeElement, app.status);
  assert.equal(app.status.tabIndex, -1);
});

test("a further search that reaches the last index focuses the status", () => {
  const app = setup({
    value: BIP84_RECEIVE_1,
    beyond: (address, account, start) => ({ state: "miss", searchedTo: start === 1 ? 2147483646 : 2147483647 }),
  });
  app.button.onclick();
  assert.equal(app.document.activeElement, app.status);
  assert.equal(app.status.tabIndex, -1);
  assert.equal(app.status.querySelector("#address-match-search-further"), null);
  assert.ok(!lineKinds(app).includes("stopped"));
});

test("typing an address leaves keyboard focus in the input", () => {
  const app = setup();
  app.input.focus();
  app.input.value = BIP84_RECEIVE_0;
  app.input.oninput();
  assert.equal(app.document.activeElement, app.input);
});

test("a hostile key name remains text and cannot add status elements", () => {
  const name = `<img src=x onerror=1>"&`;
  const app = setup({ value: BIP84_RECEIVE_0, keyName: name });
  const html = app.status.innerHTML;
  assert.ok(!/<img\b/i.test(html));
  const tags = [...html.matchAll(/<[^>]+>/g)].map(match => match[0]);
  for (const tag of tags) {
    assert.ok(
      tag === "<br>" || tag === "</span>" || /^<span data-address-match-line="(?:type|match|change|relative-path|none|range|caveat|invalid|network|no-account)">$/.test(tag),
      `unexpected status element: ${tag}`,
    );
  }
  assert.ok(previewLine(app, "match").text.includes(name));
});

test("unequal branch windows restart at the lowest shown index and report only the common search", () => {
  const receive = Array.from({ length: 10 }, (_, index) => ({
    index,
    path: `m/84'/0'/0'/0/${index}`,
    address: index === 0 ? BIP84_RECEIVE_0 : "",
  }));
  const branches = [
    { role: "receive", branch: 0, rows: receive },
    { role: "change", branch: 1, rows: [] },
  ];
  const app = setup({ value: BIP84_RECEIVE_1, checkRows: { receive, change: [], branches }, keyedTranslations: true });
  assert.deepEqual(app.calls.map(call => call.start), [0]);
  const values = translatedLine(app, "range", "{type}, receive and change, indexes {from}–{to}.");
  assert.equal(values.from, 0);
  assert.equal(values.to, 999);
});

test("every HD script type has an address-decoder lookup entry", () => {
  const declaration = appSource.split(/\r?\n/).find(line => line.includes("hodlScriptTypes") && line.includes('script: "'));
  assert.ok(declaration, "hodlScriptTypes is missing from src/js/app.js");
  const scripts = [...declaration.matchAll(/script:\s*"([^"]+)"/g)].map(match => match[1]);
  assert.ok(scripts.length > 0, "no HD script types found");
  const table = appSource.match(/let scriptAddressTypes = (\{[^\n]+\});/);
  assert.ok(table, "the script address-type lookup is missing");
  const mapping = JSON.parse(table[1]);
  for (const script of scripts) {
    assert.ok(Object.hasOwn(mapping, script), `${script} has no address-decoder lookup entry`);
  }
});

test("preview matches a BIP-49 receive address in its own account", () => {
  const app = setup({ keyedTranslations: true });
  const account = {
    def: { id: "bip49", script: "p2sh-p2wpkh" },
    accountPath: "m/49'/0'/0'",
    originKnown: true,
    network: MAINNET,
    receive: [{ index: 0, path: "m/49'/0'/0'/0/0", address: BIP49_RECEIVE_0 }],
    change: [],
    masterFingerprint: null,
  };
  app.wallet.accounts.push(account);
  app.input.value = BIP49_RECEIVE_0;
  app.input.oninput();
  const values = matchValues(app);
  assert.equal(values.path, "m/49'/0'/0'/0/0");
  assert.equal(nestedKey(values.type), "Script hash (P2SH)");
  assert.equal(app.rowsCalls.at(-1), account);
  assert.equal(app.calls.length, 0);
});

test("preview matches an HD Taproot account with the app's script name", () => {
  const app = setup({ keyedTranslations: true });
  const account = {
    def: { id: "bip86", script: "p2tr" },
    accountPath: "m/86'/0'/0'",
    originKnown: true,
    network: MAINNET,
    receive: [{ index: 0, path: "m/86'/0'/0'/0/0", address: P2TR_ADDRESS }],
    change: [],
    masterFingerprint: null,
  };
  app.wallet.accounts.push(account);
  app.input.value = P2TR_ADDRESS;
  app.input.oninput();
  const values = matchValues(app);
  assert.equal(values.path, "m/86'/0'/0'/0/0");
  assert.equal(nestedKey(values.type), "Taproot (P2TR)");
  assert.equal(app.rowsCalls.at(-1), account);
  assert.equal(app.calls.length, 0);
});

test("preview does not search a P2SH address with only a P2WPKH account", () => {
  const app = setup({ value: BIP49_RECEIVE_0, keyedTranslations: true });
  const values = translatedLine(app, "no-account", NO_ACCOUNT_LINE);
  assert.equal(nestedKey(values.type), "Script hash (P2SH)");
  assert.ok(previewLine(app, "no-account").text.includes("Nothing was searched"));
  assert.equal(app.rowsCalls.length, 0);
  assert.equal(app.calls.length, 0);
  assert.equal(app.msigCalls.length, 0);
});

test("preview matches a Taproot multisig receive address", () => {
  const wallet = multisigWallet("p2tr", P2TR_ADDRESS);
  const app = setup({ wallet, value: P2TR_ADDRESS, keyedTranslations: true });
  assert.deepEqual(lineKinds(app), ["type", "match"]);
  const values = matchValues(app, false);
  assert.equal(nestedKey(values.name), "Unnamed key");
  assert.equal(nestedKey(values.type), "Taproot (P2TR)");
  assert.equal(values.path, "0/0");
  assert.equal(app.rowsCalls.at(-1), wallet);
  assert.equal(app.calls.length, 0);
  assert.equal(app.msigCalls.length, 0);
});

test("preview does not search a Taproot address in a P2WSH multisig wallet", () => {
  const app = setup({ wallet: multisigWallet("p2wsh"), value: P2TR_ADDRESS, keyedTranslations: true });
  const values = translatedLine(app, "no-account", NO_ACCOUNT_LINE);
  assert.equal(nestedKey(values.type), "Taproot (P2TR)");
  assert.equal(app.rowsCalls.length, 0);
  assert.equal(app.calls.length, 0);
  assert.equal(app.msigCalls.length, 0);
});

test("preview matches a wrapped-SegWit multisig receive address", () => {
  const wallet = multisigWallet("p2sh-p2wsh", BIP49_RECEIVE_0);
  const app = setup({ wallet, value: BIP49_RECEIVE_0, keyedTranslations: true });
  const values = matchValues(app, false);
  assert.equal(nestedKey(values.type), "Script hash (P2SH)");
  assert.equal(values.path, "0/0");
  assert.equal(app.rowsCalls.at(-1), wallet);
  assert.equal(app.calls.length, 0);
  assert.equal(app.msigCalls.length, 0);
});

test("a BIP-45 multisig match keeps the cosigner step when the account origin is unknown", () => {
  const wallet = {
    ...multisigWallet("p2sh"),
    scriptStandard: "bip45",
    change: [{ index: 10, path: "/0/1/10", address: BIP49_RECEIVE_0 }],
  };
  delete wallet.accountPath;
  const app = setup({ wallet, value: BIP49_RECEIVE_0, keyedTranslations: true });
  assert.deepEqual(lineKinds(app), ["type", "match", "change", "relative-path"]);
  assert.equal(matchValues(app, false).path, "/0/1/10");
  const values = translatedLine(app, "relative-path", "Path under the loaded account key: {path}. The full path is not known.");
  assert.equal(values.path, "/0/1/10");
  assert.equal(app.msigCalls.length, 0);
});

test("preview searches a mainnet address when the wallet stores its network name", () => {
  const app = setup({ walletNetwork: "mainnet", value: BIP84_RECEIVE_1, keyedTranslations: true });
  assertTypeLine(app, "Native SegWit (P2WPKH)", "mainnet");
  translatedLine(app, "none", "No match in the address ranges checked.");
  assert.ok(!lineKinds(app).includes("network"));
  assert.deepEqual(app.calls.map(call => call.start), [1]);
});

test("preview decodes and names testnet, signet and regtest network names", () => {
  const testnetAddress = Address(TEST_NETWORK).encode(Address(NETWORK).decode(BIP84_RECEIVE_0));
  assert.ok(testnetAddress.startsWith("tb1"));
  for (const network of ["testnet", "signet"]) {
    const app = setup({ network: TESTNET, walletNetwork: network, value: testnetAddress, keyedTranslations: true });
    assertTypeLine(app, "Native SegWit (P2WPKH)", "testnet or signet");
    assert.equal(matchValues(app).fingerprint, "73c5da0a", network);
  }

  const regtest = { ...TEST_NETWORK, name: "regtest", bech32: "bcrt" };
  const regtestAddress = Address(regtest).encode(Address(NETWORK).decode(BIP84_RECEIVE_0));
  assert.ok(regtestAddress.startsWith("bcrt1"));
  const app = setup({ network: regtest, walletNetwork: "regtest", value: regtestAddress, keyedTranslations: true });
  assertTypeLine(app, "Native SegWit (P2WPKH)", "regtest");
  assert.equal(matchValues(app).fingerprint, "73c5da0a");
});

test("preview reports a mainnet mismatch against a named testnet wallet", () => {
  const app = setup({ network: TESTNET, walletNetwork: "testnet", value: BIP84_RECEIVE_0, keyedTranslations: true });
  const values = translatedLine(app, "network", "This is a {network} address. This wallet is on {other}. Nothing was searched.");
  assert.equal(nestedKey(values.network), "mainnet");
  assert.equal(nestedKey(values.other), "testnet or signet");
  assert.ok(previewLine(app, "network").text.includes("Nothing was searched"));
  assert.equal(app.qr.innerHTML, "");
  assert.equal(app.calls.length, 0);
  assert.equal(app.msigCalls.length, 0);
});

test("preview refuses an unknown wallet network without a same-network mismatch", () => {
  const app = setup({ walletNetwork: "unknown", value: BIP84_RECEIVE_0, keyedTranslations: true });
  assert.deepEqual(lineKinds(app), ["invalid"]);
  assert.ok(previewLine(app, "invalid").text.includes("not a valid Bitcoin address"));
  assert.equal(app.qr.innerHTML, "");
  assert.equal(app.calls.length, 0);
  assert.equal(app.msigCalls.length, 0);
});

test("release builds keep the existing status text and have no address-check QR span", () => {
  const match = setup({ preview: false, value: BIP84_RECEIVE_0 });
  assert.ok(match.status.textContent.includes("#0"));
  assert.ok(match.status.textContent.includes("m/84'/0'/0'/0/0"));
  assert.doesNotMatch(match.markup(), /id="address-match-qr"/);
  assert.equal(match.qr.innerHTML, "");

  const miss = setup({ preview: false, value: BIP84_RECEIVE_1 });
  assert.ok(miss.status.textContent.includes("receive and change"));
  assert.ok(miss.status.textContent.includes("0–1000"));
});

// The cautions are checked through their data-* hooks and ids, never by
// their copy (AGENTS.md). Keyed translations show each line's text came
// through hodlT (keyedTranslate appends "|{}").
const noteText = (markup, hook) => markup.match(new RegExp(`<p [^>]*${hook}[^>]*>([^<]*)</p>`))?.[1];
const describedBy = (markup) => markup.match(/id="address-match" [^>]*aria-describedby="([^"]*)"/)?.[1].split(" ");

for (const preview of [false, true]) {
  const build = preview ? "preview" : "release";

  test(`${build} HD address check shows the device caution without a multisig caution`, () => {
    const markup = setup({ preview, keyedTranslations: true }).markup();
    assert.ok(noteText(markup, 'id="address-match-note"')?.endsWith("|{}"), "the existing note is still translated text");
    assert.ok(noteText(markup, "data-address-device-note")?.endsWith("|{}"), "the device caution goes through hodlT");
    assert.ok(!markup.includes("data-address-msig-note"));
    assert.deepEqual(describedBy(markup), ["address-match-note", "address-match-device-note"], "the input is described by the note and the caution");
  });

  test(`${build} multisig address check shows both cautions in order`, () => {
    const markup = setup({ preview, keyedTranslations: true, wallet: multisigWallet("p2wsh") }).markup();
    assert.ok(noteText(markup, "data-address-device-note")?.endsWith("|{}"));
    assert.ok(noteText(markup, "data-address-msig-note")?.endsWith("|{}"), "the multisig caution goes through hodlT");
    const note = markup.indexOf('id="address-match-note"');
    const device = markup.indexOf("data-address-device-note");
    const msig = markup.indexOf("data-address-msig-note");
    const input = markup.indexOf('id="address-match"');
    assert.ok(note >= 0 && note < device, "the device caution follows the existing note");
    assert.ok(device < msig, "the multisig caution follows the device caution");
    assert.ok(msig < input, "both cautions precede the address input");
    assert.deepEqual(describedBy(markup), ["address-match-note", "address-match-device-note", "address-match-msig-note"]);
    for (const id of describedBy(markup)) assert.ok(markup.includes(`id="${id}"`), `${id} exists`);
  });
}
