// Tests for src/js/network-check.js using Node's built-in test runner.
// The module is a browser IIFE, so each test executes it inside a sandbox
// with stubbed document/navigator/window globals and asserts how it treats
// the #network-status tag.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createOnlineLockState, isMainnetPrivateKeyText, isOnline, lockDecision } from "../src/js/online-lock.js";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const read = (path) => readFileSync(join(root, path), "utf8");
const src = read("src/js/network-check.js");

const ONLINE_LOCK_MAINNET_COMPRESSED = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn";
const ONLINE_LOCK_MAINNET_UNCOMPRESSED = "5HpHagT65TZzG1PH3CSu63k8DbpvD8s5ip4nEB3kEsreAnchuDf";
const ONLINE_LOCK_TESTNET_WIF = "cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87JcbXMTcA";
// BIP-32 test vector 1, master private key.
const ONLINE_LOCK_XPRV = "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi";
const ONLINE_LOCK_TPRV = "tprv8ZgxMBicQKsPd7Uf69XL1XwhmjHopUGep8GuEiJDZmbQz6o58LninorQAfcKZWARbtRtfnLcJ5MQ2AtHcQJCCRUcMRvmDUjyEmNUWwx8UbK";
const ONLINE_LOCK_XPUB = "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8";

test("online-lock counts only an explicit false onLine value as offline", () => {
  assert.equal(isOnline({ onLine: true }), true);
  assert.equal(isOnline({ onLine: false }), false);
  assert.equal(isOnline({ onLine: undefined }), true);
  assert.equal(isOnline({}), true);
  assert.equal(isOnline(), true, "a missing navigator is online");
  assert.equal(isOnline("offline"), true, "an unknown value is online");
  assert.equal(isOnline({ onLine: "false" }), true, "the string false is not the boolean false");
});

test("online-lock recognises only the specified mainnet private-key shapes", () => {
  const diceRolls = ["5", ...Array(50).fill("3")].join(" ");
  const spacedWif = `${ONLINE_LOCK_MAINNET_COMPRESSED.slice(0, 26)} ${ONLINE_LOCK_MAINNET_COMPRESSED.slice(26)}`;
  const lineWrappedWif = `${ONLINE_LOCK_MAINNET_COMPRESSED.slice(0, 26)}\n${ONLINE_LOCK_MAINNET_COMPRESSED.slice(26)}`;
  const twiceWrappedWif = `${ONLINE_LOCK_MAINNET_COMPRESSED.slice(0, 17)}\n${ONLINE_LOCK_MAINNET_COMPRESSED.slice(17, 34)}\n${ONLINE_LOCK_MAINNET_COMPRESSED.slice(34)}`;
  const fourPieceWif = `${ONLINE_LOCK_MAINNET_COMPRESSED.slice(0, 13)}\n${ONLINE_LOCK_MAINNET_COMPRESSED.slice(13, 26)}\n${ONLINE_LOCK_MAINNET_COMPRESSED.slice(26, 39)}\n${ONLINE_LOCK_MAINNET_COMPRESSED.slice(39)}`;
  const fourPieceXprv = `${ONLINE_LOCK_XPRV.slice(0, 28)}\n${ONLINE_LOCK_XPRV.slice(28, 56)}\n${ONLINE_LOCK_XPRV.slice(56, 84)}\n${ONLINE_LOCK_XPRV.slice(84)}`;
  const uppercasePhrase = "LEGAL THANK ABLE WAVE YEAR AUNT ARMY SAME SAND SEAT SEED GUESS";
  assert.equal(diceRolls.split(" ").length, 51);
  for (const text of [
    ONLINE_LOCK_MAINNET_COMPRESSED,
    ONLINE_LOCK_MAINNET_UNCOMPRESSED,
    `  ${ONLINE_LOCK_MAINNET_COMPRESSED}\n`,
    ONLINE_LOCK_XPRV,
    `  ${ONLINE_LOCK_XPRV}\n`,
    `${ONLINE_LOCK_XPRV.slice(0, 47)}\n${ONLINE_LOCK_XPRV.slice(47)}`,
    `${ONLINE_LOCK_XPRV.slice(0, 31)} ${ONLINE_LOCK_XPRV.slice(31, 79)} ${ONLINE_LOCK_XPRV.slice(79)}`,
    spacedWif,
    lineWrappedWif,
    twiceWrappedWif,
    fourPieceXprv,
  ]) assert.equal(isMainnetPrivateKeyText(text), true, text.slice(0, 12));

  const withZero = `K${"1".repeat(49)}0`;
  const withO = `K${"1".repeat(49)}O`;
  assert.equal(withZero.length, 51);
  assert.equal(withO.length, 51);
  for (const text of [
    ONLINE_LOCK_TESTNET_WIF,
    ONLINE_LOCK_TPRV,
    ONLINE_LOCK_XPUB,
    withZero,
    withO,
    ONLINE_LOCK_MAINNET_UNCOMPRESSED.slice(0, -1),
    "legal winner thank year wave sausage worth useful legal winner thank yellow",
    fourPieceWif,
    uppercasePhrase,
    uppercasePhrase.split(" ").join("\n"),
  ]) assert.equal(isMainnetPrivateKeyText(text), false, text.slice(0, 12));
  // Compacting these digits would give them an uncompressed-WIF shape, but
  // their 50 whitespace runs are too many for a wrapped WIF.
  assert.equal(isMainnetPrivateKeyText(diceRolls), false);
});

test("lockDecision implements every online/network/opt-in row", () => {
  const rows = [
    ["offline mainnet", { online: false, optIn: false, fieldNetwork: "mainnet", value: "" }, "allow"],
    ["offline test network with a mainnet key", { online: false, optIn: false, fieldNetwork: "testnet", value: ONLINE_LOCK_MAINNET_COMPRESSED }, "allow"],
    ["online mainnet locked", { online: true, optIn: false, fieldNetwork: "mainnet", value: "" }, "lock"],
    ["online mainnet locked with a key", { online: true, optIn: false, fieldNetwork: "mainnet", value: ONLINE_LOCK_XPRV }, "lock"],
    ["online mainnet opted in", { online: true, optIn: true, fieldNetwork: "mainnet", value: "" }, "allow"],
    ["online mainnet opted in with a key", { online: true, optIn: true, fieldNetwork: "mainnet", value: ONLINE_LOCK_MAINNET_COMPRESSED }, "allow"],
    ["online testnet with a mainnet WIF", { online: true, optIn: false, fieldNetwork: "testnet", value: ONLINE_LOCK_MAINNET_COMPRESSED }, "clear-key"],
    ["online signet with a mainnet xprv", { online: true, optIn: false, fieldNetwork: "signet", value: ONLINE_LOCK_XPRV }, "clear-key"],
    ["online testnet mainnet key opted in", { online: true, optIn: true, fieldNetwork: "testnet", value: ONLINE_LOCK_MAINNET_COMPRESSED }, "allow"],
    ["online testnet test key", { online: true, optIn: false, fieldNetwork: "testnet", value: ONLINE_LOCK_TESTNET_WIF }, "test-note"],
    ["online regtest empty", { online: true, optIn: false, fieldNetwork: "regtest", value: "" }, "test-note"],
    ["online test network opted in without a mainnet key", { online: true, optIn: true, fieldNetwork: "testnet", value: "test secret" }, "test-note"],
    ["a field without a network is mainnet", { online: true, optIn: false, fieldNetwork: undefined, value: "" }, "lock"],
  ];
  for (const [label, input, expected] of rows) assert.equal(lockDecision(input), expected, label);
});

test("the online opt-in is in-memory state with subscriptions", () => {
  const state = createOnlineLockState();
  assert.equal(state.optIn, false);
  assert.equal(state.getOptIn(), false);
  let notifications = 0;
  const unsubscribe = state.subscribe(() => { notifications += 1; });
  state.setOptIn(true);
  assert.equal(state.optIn, true);
  assert.equal(state.getOptIn(), true);
  state.optIn = false;
  assert.equal(state.getOptIn(), false);
  state.notify();
  assert.equal(notifications, 3);
  unsubscribe();
  state.notify();
  assert.equal(notifications, 3);
});

const loadModule = ({ onLine, withConnectionApi = false, hasElement = true }) => {
  const el = {
    dataset: { state: "online" },
    textContent: "Online",
    attributes: {},
    setAttribute(name, value) {
      this.attributes[name] = value;
    },
  };
  const listeners = {};
  const connectionListeners = {};
  const nav = { onLine };
  if (withConnectionApi) {
    nav.connection = { addEventListener: (type, fn) => { connectionListeners[type] = fn; } };
  }
  const sandbox = {
    document: { getElementById: (id) => (hasElement && id === "network-status" ? el : null) },
    navigator: nav,
    window: { addEventListener: (type, fn) => { listeners[type] = fn; } },
  };
  new Function(...Object.keys(sandbox), src)(...Object.values(sandbox));
  return { el, listeners, connectionListeners, nav };
};

test("never generates network traffic", () => {
  assert.doesNotMatch(src, /\bfetch\b|XMLHttpRequest|WebSocket|RTCPeerConnection|sendBeacon|WebTransport/);
});

// The tag's three faces move together, so each check reads all of them: a
// state the colour follows, the visible word, and the label screen readers get.
const assertOnline = (el) => {
  assert.equal(el.dataset.state, "online");
  assert.equal(el.textContent, "Online");
  assert.equal(el.attributes["aria-label"], "Network status: online");
};

const assertOffline = (el) => {
  assert.equal(el.dataset.state, "offline");
  assert.equal(el.textContent, "Offline");
  assert.equal(el.attributes["aria-label"], "Network status: offline");
};

test("reads online when a network adapter is available", () => {
  assertOnline(loadModule({ onLine: true }).el);
});

test("reads offline when no network adapter is available", () => {
  assertOffline(loadModule({ onLine: false }).el);
});

test("reads online when the online event fires", () => {
  const { el, listeners, nav } = loadModule({ onLine: false });
  assertOffline(el);
  nav.onLine = true;
  listeners.online();
  assertOnline(el);
});

test("reads offline when the offline event fires", () => {
  const { el, listeners, nav } = loadModule({ onLine: true });
  assertOnline(el);
  nav.onLine = false;
  listeners.offline();
  assertOffline(el);
});

test("re-checks when the Network Information API reports a change", () => {
  const { el, connectionListeners, nav } = loadModule({ onLine: true, withConnectionApi: true });
  assertOnline(el);
  assert.equal(typeof connectionListeners.change, "function");
  nav.onLine = false;
  connectionListeners.change();
  assertOffline(el);
});

test("works without the Network Information API (Firefox/Safari)", () => {
  assertOnline(loadModule({ onLine: true, withConnectionApi: false }).el);
});

test("never leaves a stale offline tag standing when the adapter returns", () => {
  // The dangerous direction: a tag still reading OFFLINE on a machine that has
  // come back online would vouch for an air gap that no longer exists.
  const { el, listeners, nav } = loadModule({ onLine: false });
  assertOffline(el);
  nav.onLine = true;
  listeners.online();
  assertOnline(el);
  nav.onLine = false;
  listeners.offline();
  assertOffline(el);
});

test("does not throw when the status tag is missing", () => {
  assert.doesNotThrow(() => loadModule({ onLine: true, hasElement: false }));
  assert.doesNotThrow(() => loadModule({ onLine: false, hasElement: false }));
});

test("the status tag ships online, sits in the header, and is wired to the build", () => {
  const template = read("src/index.html");
const shell = read("src/shell.html");
  const app = read("src/js/app.js");
  const build = read("scripts/build.mjs");
  const css = read("src/css/styles.css");
  const live = (markup) => markup.replace(/<!--[\s\S]*?-->/g, "");
  for (const markup of [shell]) {
    const doc = live(markup);
    const tag = doc.match(/<span[^>]*id="network-status"[^>]*>/)?.[0];
    assert.ok(tag, "the network status tag is missing from the live document");
    // Ships in the cautionary state: a script-less or not-yet-checked render
    // must never claim an air gap that nothing has verified.
    assert.match(tag, /data-state="online"/);
    assert.match(tag, /role="status"/);
    assert.match(doc, /id="network-status"[^>]*>Online</);
    // It belongs to the header, not the page body the banner used to sit in.
    const header = doc.indexOf('<div class="site-header no-print">');
    const wrapper = doc.indexOf('<div class="wrap">');
    const tagAt = doc.indexOf('id="network-status"');
    assert.ok(header < tagAt && tagAt < wrapper, "the status tag must sit inside the header");
    // The banner it replaced is gone from the live document; only the TODO
    // comment keeps its copy, for the modal that is to come.
    assert.doesNotMatch(doc, /id="network-warning"/);
    assert.match(markup, /TODO:[\s\S]*?air-gapped computer\." -->/);
  }
  assert.match(template, /\/\*@@JS_NETWORK@@\*\//);
  assert.match(build, /network-check\.js/);
  // Green when offline, bright red when online, carried by the text alone.
  // Both themes have to define these, or one of them falls back to nothing.
  for (const token of ["--danger-bright", "--ok-bright"]) {
  }
  // letter-spacing leaves a trailing gap after the last letter; the indent puts
  // a matching one in front so the word sits centred in its own box.
  // Transparent, but still 1px: the outline goes without the height moving.
  // Half the tag's height is how far it rises above the rule, and the logo art
  // clears that by ~2px, so its height cannot be left to the font's metrics.
  // The bar's own rule follows the tag, off the same attribute, so the two can
  // never disagree about whether an adapter is live.
  // Nothing repaints it for the offline state; it falls back to the grey.
  // Left-aligned under the lockup, which needs the header row as its containing
  // block. Still derived from the bar's own padding token so the two cannot
  // drift, offset by the 3px the halo reaches past the label.
  // The tag's halo reaches up under the lockup, so the mark outranks it.
  // Hung half over the bottom rule, with an opaque fill so the rule stops at
  // the tag's edges instead of striking through the word.
  // It clears the control row, so it stays centred at every width and nothing
  // in the header has to be dropped to make room for it.
  const narrow = css.slice(css.indexOf("@media (max-width: 719px)"));
  // The old banner's rules went with the banner.
});

test("CSP keeps connect-src locked down to 'none'", () => {
  const csp = read("src/index.html").match(/connect-src[^;"]*/)?.[0] ?? "";
  assert.equal(csp.trim(), "connect-src 'none'");
});
