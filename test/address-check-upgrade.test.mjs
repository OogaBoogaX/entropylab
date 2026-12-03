import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { Address, NETWORK, TEST_NETWORK } from "@scure/btc-signer";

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

function fakeDocument() {
  const button = { onclick: null };
  const input = { value: "", oninput: null };
  const status = {
    textContent: "",
    innerHTML: "",
    className: "hint",
    querySelector(selector) {
      if (selector !== "#address-match-search-further") return null;
      return status.innerHTML.includes('id="address-match-search-further"') ? button : null;
    },
  };
  const qr = { textContent: "", innerHTML: "" };
  return {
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
  };
}

function vectorWallet({ network = MAINNET, withLegacy = false, accountFingerprint = null, walletFingerprint = "73c5da0a" } = {}) {
  const encode = address => Address(network).encode(Address(NETWORK).decode(address));
  const receive = [{ index: 0, path: "m/84'/0'/0'/0/0", address: encode(BIP84_RECEIVE_0) }];
  const change = [{ index: 0, path: "m/84'/0'/0'/1/0", address: encode(BIP84_CHANGE_0) }];
  const account = {
    def: { id: "bip84", script: "p2wpkh" },
    accountPath: "m/84'/0'/0'",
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
} = {}) {
  const document = fakeDocument();
  document.input.value = value;
  const { wallet: hdWallet, account } = vectorWallet({ network, withLegacy, accountFingerprint, walletFingerprint });
  const wallet = customWallet || hdWallet;
  if (walletNetwork !== undefined) wallet.network = walletNetwork;
  const calls = [], msigCalls = [], rowsCalls = [];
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
    hodlKeys: [{ name: "BIP-84 vector" }],
    hodlActiveKey: 0,
    hodlMsigs: [],
    hodlActiveMsig: -1,
    hodlAddressCheckRows: (preferredAccount = null) => {
      const selected = wallet.kind === "msig" ? wallet : preferredAccount || wallet.accounts.find(candidate => candidate.def.id === selectedScriptType) || wallet.accounts[0];
      rowsCalls.push(selected);
      return addressRows(selected);
    },
    hodlSelectedScriptType: () => selectedScriptType,
    hodlMatchHdAddressBeyond: (address, selectedAccount, start) => {
      calls.push({ address, selectedAccount, start });
      if (earlyBeyond) return { state: "miss", searchedTo: start };
      return { state: "miss", searchedTo: Math.min(start + 999, 2147483647) };
    },
    hodlMatchMsigAddressBeyond: (address, start) => {
      msigCalls.push({ address, start });
      return { state: "miss", searchedTo: Math.min(start + 999, 2147483647) };
    },
    hodlDisplayDerivationPath: path => path,
    hodlAddressBranchLabel: branch => branch === 0 ? "Receive" : "Change",
    hodlAddressBranchSummary: branchIds => branchIds.map(branch => branch === 0 ? "receive" : "change").join(" and "),
    hodlTText: translate,
    hodlT: translate,
    hodlTAttr: translate,
    hodlAddressQrButton: (address, label) => `<button type="button" data-address-qr="${address}" data-address-qr-label="${label}">QR</button>`,
    hodlBtcAddress: Address,
    hodlBtcMainNetwork: NETWORK,
    hodlBtcTestNetwork: TEST_NETWORK,
  });
  api.hodlBindAddressMatch();
  return {
    wallet,
    account,
    rowsCalls,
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
  const app = setup({ value: BIP84_RECEIVE_0 });
  assert.match(app.markup(), /id="address-match-qr"/);
  assert.ok(app.text().includes("Native SegWit (P2WPKH), mainnet."));
  assert.ok(app.text().includes("Match: BIP-84 vector [73c5da0a], Native SegWit (P2WPKH), m/84'/0'/0'/0/0."));
  assert.match(app.qr.innerHTML, new RegExp(`data-address-qr="${BIP84_RECEIVE_0}"`));
  assert.ok(app.qr.innerHTML.includes("QR of the address above. Compare the characters before you use it."));
  assert.equal(app.calls.length, 0, "a shown match needs no beyond search");
});

test("preview reports the real searched range and searches further from its end", () => {
  const app = setup({ value: BIP84_RECEIVE_1 });
  assert.deepEqual(app.calls.map(call => call.start), [1]);
  assert.ok(app.text().includes("No match in the address ranges checked."));
  assert.ok(app.text().includes("Native SegWit (P2WPKH), receive and change, indexes 0–1000."));
  assert.ok(app.text().includes("This does not show the address is not yours. It may be at a higher index, in another account, behind another passphrase, or in another wallet."));
  assert.equal(typeof app.button.onclick, "function");
  app.button.onclick();
  assert.deepEqual(app.calls.map(call => call.start), [1, 1001]);
  assert.ok(app.text().includes("Native SegWit (P2WPKH), receive and change, indexes 0–2000."));
});

test("preview refuses an invalid address without a QR or a search", () => {
  const app = setup({ value: "definitely not a Bitcoin address" });
  assert.equal(app.text(), "This is not a valid Bitcoin address.");
  assert.equal(app.qr.innerHTML, "");
  assert.equal(app.qr.textContent, "");
  assert.equal(app.calls.length, 0);
  assert.equal(app.msigCalls.length, 0);
});

test("preview refuses another network's address without searching", () => {
  const testnetAddress = Address(TEST_NETWORK).encode(Address(NETWORK).decode(BIP84_RECEIVE_0));
  const app = setup({ value: testnetAddress });
  assert.equal(app.text(), "This is a testnet or signet address. This wallet is on mainnet. Nothing was searched.");
  assert.equal(app.qr.innerHTML, "");
  assert.equal(app.calls.length, 0);
  assert.equal(app.msigCalls.length, 0);
});

test("preview searches the pasted address's script account instead of the selected tab", () => {
  const app = setup({ value: BIP84_RECEIVE_0, withLegacy: true, selectedScriptType: "bip44" });
  assert.ok(app.text().includes("Match: BIP-84 vector [73c5da0a], Native SegWit (P2WPKH), m/84'/0'/0'/0/0."));
  assert.equal(app.rowsCalls.at(-1), app.account);
  assert.equal(app.calls.length, 0, "the P2WPKH shown row matches without a beyond search");
});

test("preview does not search another script type when no matching account exists", () => {
  const app = setup({ value: P2TR_ADDRESS });
  assert.equal(app.text(), "This is a Taproot (P2TR) address. This wallet has no Taproot (P2TR) account loaded. Nothing was searched, so this address may still belong to this wallet.");
  assert.equal(app.rowsCalls.length, 0);
  assert.equal(app.calls.length, 0);
  assert.equal(app.msigCalls.length, 0);
});

test("preview keeps an early-return range at the last shown index and hides Search further", () => {
  const app = setup({ value: BIP84_RECEIVE_1, earlyBeyond: true });
  assert.deepEqual(app.calls.map(call => call.start), [1]);
  assert.ok(app.text().includes("Native SegWit (P2WPKH), receive and change, indexes 0–0."));
  assert.equal(app.status.querySelector("#address-match-search-further"), null);
  assert.equal(app.button.onclick, null);
});

test("preview labels a tb1 address as testnet or signet", () => {
  const address = Address(TESTNET).encode(Address(NETWORK).decode(BIP84_RECEIVE_1));
  const app = setup({ network: TESTNET, value: address });
  assert.ok(app.text().includes("Native SegWit (P2WPKH), testnet or signet."));
});

test("preview prefers the searched account's master fingerprint and omits an absent one", () => {
  const app = setup({ value: BIP84_RECEIVE_0, accountFingerprint: "aabbccdd" });
  assert.ok(app.text().includes("Match: BIP-84 vector [aabbccdd],"));
  assert.ok(!app.text().includes("[73c5da0a]"));

  const without = setup({ value: BIP84_RECEIVE_0, walletFingerprint: null });
  assert.ok(without.text().includes("Match: BIP-84 vector, Native SegWit (P2WPKH),"));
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
  const app = setup();
  const account = {
    def: { id: "bip49", script: "p2sh-p2wpkh" },
    accountPath: "m/49'/0'/0'",
    network: MAINNET,
    receive: [{ index: 0, path: "m/49'/0'/0'/0/0", address: BIP49_RECEIVE_0 }],
    change: [],
    masterFingerprint: null,
  };
  app.wallet.accounts.push(account);
  app.input.value = BIP49_RECEIVE_0;
  app.input.oninput();
  assert.ok(app.text().includes("Match: BIP-84 vector [73c5da0a], Script hash (P2SH), m/49'/0'/0'/0/0."));
  assert.equal(app.rowsCalls.at(-1), account);
  assert.equal(app.calls.length, 0);
});

test("preview matches an HD Taproot account with the app's script name", () => {
  const app = setup();
  const account = {
    def: { id: "bip86", script: "p2tr" },
    accountPath: "m/86'/0'/0'",
    network: MAINNET,
    receive: [{ index: 0, path: "m/86'/0'/0'/0/0", address: P2TR_ADDRESS }],
    change: [],
    masterFingerprint: null,
  };
  app.wallet.accounts.push(account);
  app.input.value = P2TR_ADDRESS;
  app.input.oninput();
  assert.ok(app.text().includes("Match: BIP-84 vector [73c5da0a], Taproot (P2TR), m/86'/0'/0'/0/0."));
  assert.equal(app.rowsCalls.at(-1), account);
  assert.equal(app.calls.length, 0);
});

test("preview does not search a P2SH address with only a P2WPKH account", () => {
  const app = setup({ value: BIP49_RECEIVE_0 });
  assert.equal(app.text(), "This is a Script hash (P2SH) address. This wallet has no Script hash (P2SH) account loaded. Nothing was searched, so this address may still belong to this wallet.");
  assert.equal(app.rowsCalls.length, 0);
  assert.equal(app.calls.length, 0);
  assert.equal(app.msigCalls.length, 0);
});

test("preview matches a Taproot multisig receive address", () => {
  const wallet = multisigWallet("p2tr", P2TR_ADDRESS);
  const app = setup({ wallet, value: P2TR_ADDRESS });
  assert.ok(app.text().includes("Match: Unnamed key, Taproot (P2TR), 0/0."));
  assert.equal(app.rowsCalls.at(-1), wallet);
  assert.equal(app.calls.length, 0);
  assert.equal(app.msigCalls.length, 0);
});

test("preview does not search a Taproot address in a P2WSH multisig wallet", () => {
  const app = setup({ wallet: multisigWallet("p2wsh"), value: P2TR_ADDRESS });
  assert.equal(app.text(), "This is a Taproot (P2TR) address. This wallet has no Taproot (P2TR) account loaded. Nothing was searched, so this address may still belong to this wallet.");
  assert.equal(app.rowsCalls.length, 0);
  assert.equal(app.calls.length, 0);
  assert.equal(app.msigCalls.length, 0);
});

test("preview matches a wrapped-SegWit multisig receive address", () => {
  const wallet = multisigWallet("p2sh-p2wsh", BIP49_RECEIVE_0);
  const app = setup({ wallet, value: BIP49_RECEIVE_0 });
  assert.ok(app.text().includes("Match: Unnamed key, Script hash (P2SH), 0/0."));
  assert.equal(app.rowsCalls.at(-1), wallet);
  assert.equal(app.calls.length, 0);
  assert.equal(app.msigCalls.length, 0);
});

test("preview searches a mainnet address when the wallet stores its network name", () => {
  const app = setup({ walletNetwork: "mainnet", value: BIP84_RECEIVE_1 });
  assert.ok(app.text().includes("Native SegWit (P2WPKH), mainnet."));
  assert.ok(app.text().includes("No match in the address ranges checked."));
  assert.ok(!app.text().includes("This is a mainnet address. This wallet is on mainnet."));
  assert.deepEqual(app.calls.map(call => call.start), [1]);
});

test("preview decodes and names testnet, signet and regtest network names", () => {
  const testnetAddress = Address(TEST_NETWORK).encode(Address(NETWORK).decode(BIP84_RECEIVE_0));
  assert.ok(testnetAddress.startsWith("tb1"));
  for (const network of ["testnet", "signet"]) {
    const app = setup({ network: TESTNET, walletNetwork: network, value: testnetAddress });
    assert.ok(app.text().includes("Native SegWit (P2WPKH), testnet or signet."), network);
    assert.ok(app.text().includes("Match: BIP-84 vector [73c5da0a]"), network);
  }

  const regtest = { ...TEST_NETWORK, name: "regtest", bech32: "bcrt" };
  const regtestAddress = Address(regtest).encode(Address(NETWORK).decode(BIP84_RECEIVE_0));
  assert.ok(regtestAddress.startsWith("bcrt1"));
  const app = setup({ network: regtest, walletNetwork: "regtest", value: regtestAddress });
  assert.ok(app.text().includes("Native SegWit (P2WPKH), regtest."));
  assert.ok(app.text().includes("Match: BIP-84 vector [73c5da0a]"));
});

test("preview reports a mainnet mismatch against a named testnet wallet", () => {
  const app = setup({ network: TESTNET, walletNetwork: "testnet", value: BIP84_RECEIVE_0 });
  assert.equal(app.text(), "This is a mainnet address. This wallet is on testnet or signet. Nothing was searched.");
  assert.equal(app.qr.innerHTML, "");
  assert.equal(app.calls.length, 0);
  assert.equal(app.msigCalls.length, 0);
});

test("preview refuses an unknown wallet network without a same-network mismatch", () => {
  const app = setup({ walletNetwork: "unknown", value: BIP84_RECEIVE_0 });
  assert.equal(app.text(), "This is not a valid Bitcoin address.");
  assert.ok(!app.text().includes("This is a mainnet address. This wallet is on mainnet."));
  assert.equal(app.qr.innerHTML, "");
  assert.equal(app.calls.length, 0);
  assert.equal(app.msigCalls.length, 0);
});

test("release builds keep the existing status text and have no address-check QR span", () => {
  const match = setup({ preview: false, value: BIP84_RECEIVE_0 });
  assert.equal(match.status.textContent, "Receive address #0 of this wallet · m/84'/0'/0'/0/0");
  assert.doesNotMatch(match.markup(), /id="address-match-qr"/);
  assert.equal(match.qr.innerHTML, "");

  const miss = setup({ preview: false, value: BIP84_RECEIVE_1 });
  assert.equal(miss.status.textContent, "No match in receive and change indices 0–1000 of this derivation.");
});
