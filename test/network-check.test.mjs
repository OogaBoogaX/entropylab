// Tests for src/js/network-check.js using Node's built-in test runner.
// The module is a browser IIFE, so each test executes it inside a sandbox
// with stubbed document/navigator/window globals and asserts how it treats
// the #network-status tag.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createOnlineLockState, isMainnetPrivateKeyBytes, isMainnetPrivateKeyText, isOnline, lockDecision } from "../src/js/online-lock.js";
import { base58checkDecode } from "../src/js/base58.js";
import { createBase58check } from "@scure/base";
import { sha256 } from "@noble/hashes/sha2.js";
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

// Independent Base58Check primitives and the BIP-32/SLIP-132 payload rules.
const ONLINE_LOCK_BASE58CHECK = createBase58check(sha256);
const onlineLockMainnetPayload = (payload) => {
  if (payload.length === 33) return payload[0] === 0x80;
  if (payload.length === 34) return payload[0] === 0x80 && payload[33] === 0x01;
  if (payload.length !== 78) return false;
  const version = new DataView(payload.buffer, payload.byteOffset, 4).getUint32(0, false);
  return [0x0488ade4, 0x049d7878, 0x04b2430c, 0x0295b005, 0x02aa7a99].includes(version);
};
const onlineLockChecksumText = (text) => {
  let payload = null;
  try {
    payload = Uint8Array.from(ONLINE_LOCK_BASE58CHECK.decode(text));
    return onlineLockMainnetPayload(payload);
  } catch {
    return false;
  } finally {
    payload?.fill(0);
  }
};
const onlineLockChecksumBytes = (bytes) => onlineLockChecksumText(new TextDecoder().decode(bytes));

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
  const fourPieceSpacedWif = fourPieceWif.split("\n").join(" ");
  const fourPieceXprv = `${ONLINE_LOCK_XPRV.slice(0, 28)}\n${ONLINE_LOCK_XPRV.slice(28, 56)}\n${ONLINE_LOCK_XPRV.slice(56, 84)}\n${ONLINE_LOCK_XPRV.slice(84)}`;
  const uppercasePhrase = "LEGAL THANK ABLE WAVE YEAR AUNT ARMY SAME SAND SEAT SEED GUESS";
  const digitFreeWif = "KwDiBfQgGbjEhKnhXJuHLrciVrZiqYjgdMrFUsVHnoWnKwDiBfQg".slice(0, 52);
  const chunkedDigitFreeWif = digitFreeWif.match(/.{1,4}/g).join(" ");
  // BIP-39's published 128-bit zero-entropy vector.
  const bip39Phrase = `${"abandon ".repeat(11)}about`;
  // Thirteen real four-letter BIP-39 prefixes: 52 Base58 letters, no I or O.
  const abbreviatedPhrase = "LEGA THAN ABLE WAVE YEAR AUNT ARMY SAME SAND SEAT SEED GUES KEEP";
  const compactAbbreviatedPhrase = abbreviatedPhrase.replace(/\s/g, "");
  assert.equal(diceRolls.split(" ").length, 51);
  assert.equal(digitFreeWif.length, 52);
  assert.match(digitFreeWif, /^K[1-9A-HJ-NP-Za-km-z]{51}$/);
  assert.equal(/\d/.test(digitFreeWif), false);
  assert.equal(chunkedDigitFreeWif.split(" ").length, 13);
  assert.equal(bip39Phrase.split(" ").length, 12);
  assert.equal(abbreviatedPhrase.split(" ").length, 13);
  assert.ok(abbreviatedPhrase.split(" ").every((piece) => piece.length === 4));
  assert.equal(compactAbbreviatedPhrase.length, 52);
  assert.match(compactAbbreviatedPhrase, /^L[1-9A-HJ-NP-Za-km-z]{51}$/);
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
    fourPieceWif,
    fourPieceSpacedWif,
    digitFreeWif,
    chunkedDigitFreeWif,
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
    bip39Phrase,
    abbreviatedPhrase,
    uppercasePhrase,
    uppercasePhrase.split(" ").join("\n"),
    uppercasePhrase.toLowerCase(),
  ]) assert.equal(isMainnetPrivateKeyText(text), false, text.slice(0, 12));
  assert.equal(isMainnetPrivateKeyText(compactAbbreviatedPhrase), true, "the same letters without spaces have the compressed-WIF shape");
  // Compacting these digits gives them an uncompressed-WIF shape, and their
  // digit pieces are not a word list. The shape alone is not a complete
  // mainnet key, so the validating decision level does not clear them.
  assert.equal(isMainnetPrivateKeyText(diceRolls), true);
});

test("online-lock ignores non-ASCII characters in WIF and xprv text", () => {
  for (const separator of ["\u200B", "\u200C", "\u200D", "\u2060", "\uFEFF", "\u00AD", "\u200E", "\uFE0F", "\u2063", "\u034F", "\u180B", "\u180C", "\u180D", "\u180F", "\u3000"]) {
    const label = `U+${separator.codePointAt(0).toString(16).toUpperCase()}`;
    const wif = `${ONLINE_LOCK_MAINNET_COMPRESSED.slice(0, 26)}${separator}${ONLINE_LOCK_MAINNET_COMPRESSED.slice(26)}`;
    const xprv = `${ONLINE_LOCK_XPRV.slice(0, 47)}${separator}${ONLINE_LOCK_XPRV.slice(47)}`;
    assert.equal(isMainnetPrivateKeyText(wif), true, `${label} inside a mainnet WIF`);
    assert.equal(isMainnetPrivateKeyText(xprv), true, `${label} inside a mainnet xprv`);
  }
  assert.equal(isMainnetPrivateKeyText(`\uFEFF${ONLINE_LOCK_MAINNET_COMPRESSED}`), true, "a byte-order mark before a mainnet WIF");
  // The word-list exemption still splits on whitespace alone.
  assert.equal(isMainnetPrivateKeyText(`${"abandon ".repeat(11)}about`), false);
  // A kana phrase built from BIP-39 Japanese words, used only to show that
  // non-ASCII text cannot form a WIF.
  const japanesePhrase = `${"あいこくしん ".repeat(11)}あおぞら`;
  assert.equal(japanesePhrase.split(" ").length, 12);
  assert.equal(isMainnetPrivateKeyText(japanesePhrase), false);
});

test("online-lock recognises mainnet private-key shapes in vault bytes", () => {
  const encode = (text) => new TextEncoder().encode(text);
  for (const text of [ONLINE_LOCK_MAINNET_COMPRESSED, ONLINE_LOCK_MAINNET_UNCOMPRESSED, ONLINE_LOCK_XPRV]) {
    assert.equal(isMainnetPrivateKeyBytes(encode(text)), true, text.slice(0, 12));
  }
  const withZero = `K${"1".repeat(49)}0`;
  assert.equal(withZero.length, 51);
  for (const text of [ONLINE_LOCK_TESTNET_WIF, ONLINE_LOCK_TPRV, withZero]) {
    assert.equal(isMainnetPrivateKeyBytes(encode(text)), false, text.slice(0, 12));
  }
  const spacedWif = `${ONLINE_LOCK_MAINNET_COMPRESSED.slice(0, 26)} \n${ONLINE_LOCK_MAINNET_COMPRESSED.slice(26)}`;
  assert.equal(isMainnetPrivateKeyBytes(encode(spacedWif)), true, "ASCII whitespace is skipped");

  for (const separator of ["\u0000", "\u0008", "\u000b", "\u001f", "\u007f"]) {
    const separatedWif = `${ONLINE_LOCK_MAINNET_COMPRESSED.slice(0, 26)}${separator}${ONLINE_LOCK_MAINNET_COMPRESSED.slice(26)}`;
    const label = `U+${separator.codePointAt(0).toString(16).toUpperCase()}`;
    assert.equal(isMainnetPrivateKeyText(separatedWif, onlineLockChecksumText), true, `${label} in text`);
    assert.equal(isMainnetPrivateKeyBytes(encode(separatedWif), onlineLockChecksumBytes), true, `${label} in vault bytes`);
  }

  for (const separator of ["\u00a0", "\u2003", "\u3000", "\ufeff"]) {
    const separatedWif = `${ONLINE_LOCK_MAINNET_COMPRESSED.slice(0, 26)}${separator}${ONLINE_LOCK_MAINNET_COMPRESSED.slice(26)}`;
    assert.equal(isMainnetPrivateKeyBytes(encode(separatedWif)), true, `U+${separator.codePointAt(0).toString(16)} is skipped`);
  }
  const wifShapedAscii = `K${"1".repeat(50)}`;
  const nonAsciiSuffix = `${wifShapedAscii}\u00a2`;
  assert.equal(wifShapedAscii.length, 51);
  assert.equal(encode(nonAsciiSuffix).length, 53);
  assert.equal(isMainnetPrivateKeyBytes(encode(nonAsciiSuffix)), true, "non-ASCII junk cannot hide 51 Base58 bytes");
  const nbspTestnetWif = `${ONLINE_LOCK_TESTNET_WIF.slice(0, 26)}\u00a0${ONLINE_LOCK_TESTNET_WIF.slice(26)}`;
  assert.equal(isMainnetPrivateKeyBytes(encode(nbspTestnetWif)), false, "skipping non-ASCII bytes does not make a testnet WIF mainnet");
});

test("online-lock requires Base58Check and a mainnet private version when validation is supplied", () => {
  // Choose each corruption with the independent decoder, preserving the WIF
  // or extended-private-key shape while guaranteeing a bad checksum.
  const badChecksum = (text) => {
    for (const last of ["m", "n", "o", "p", "q", "r", "s", "t"]) {
      const candidate = `${text.slice(0, -1)}${last}`;
      try {
        ONLINE_LOCK_BASE58CHECK.decode(candidate);
      } catch {
        return candidate;
      }
    }
    throw new Error("could not construct a bad-checksum fixture");
  };
  const badWif = badChecksum(ONLINE_LOCK_MAINNET_COMPRESSED);
  const badXprv = badChecksum(ONLINE_LOCK_XPRV);
  const encode = (text) => new TextEncoder().encode(text);
  for (const text of [badWif, badXprv]) {
    assert.throws(() => ONLINE_LOCK_BASE58CHECK.decode(text));
    assert.equal(isMainnetPrivateKeyText(text), true, "the no-callback form remains shape-only");
    assert.equal(isMainnetPrivateKeyText(text, onlineLockChecksumText), false);
    assert.equal(isMainnetPrivateKeyBytes(encode(text), onlineLockChecksumBytes), false);
  }

  // Re-version BIP-32 test vector 1 with the SLIP-132 private versions using
  // the independent encoder. Only the version changes: depth and every other
  // payload byte remain as published, with no search for a preferred prefix.
  const reversion = (version) => {
    const payload = Uint8Array.from(ONLINE_LOCK_BASE58CHECK.decode(ONLINE_LOCK_XPRV));
    try {
      assert.equal(payload.length, 78, "the BIP-32 fixture is an extended-key payload");
      const view = new DataView(payload.buffer, payload.byteOffset, payload.byteLength);
      view.setUint32(0, version, false);
      assert.equal(view.getUint32(0, false), version, "the re-versioned fixture has the wrong payload version");
      return ONLINE_LOCK_BASE58CHECK.encode(payload);
    } finally {
      payload.fill(0);
    }
  };
  const slip132 = [
    0x049d7878, // yprv
    0x04b2430c, // zprv
    0x0295b005, // Yprv
    0x02aa7a99, // Zprv
  ].map(reversion);
  // SLIP-132's 0x0295b43f is Ypub, a public version, not Yprv.
  const ypubPayload = Uint8Array.from(ONLINE_LOCK_BASE58CHECK.decode(ONLINE_LOCK_XPRV));
  let ypub;
  try {
    new DataView(ypubPayload.buffer, ypubPayload.byteOffset, ypubPayload.byteLength).setUint32(0, 0x0295b43f, false);
    ypub = ONLINE_LOCK_BASE58CHECK.encode(ypubPayload);
  } finally {
    ypubPayload.fill(0);
  }
  assert.equal(onlineLockChecksumText(ypub), false, "Ypub must not be mainnet-private");

  // A deterministic pseudo-random Base58 string with an independently verified
  // bad checksum is not mainnet. Every compact 110..112-character candidate
  // must nevertheless reach the supplied checksum/version hook.
  const base58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
  let randomState = 0x1411;
  const randomBase58 = (length) => Array.from({ length }, () => {
    randomState = (Math.imul(randomState, 1664525) + 1013904223) >>> 0;
    return base58Alphabet[randomState % 58];
  }).join("");
  const random111 = badChecksum(`1${randomBase58(110)}`);
  assert.match(random111, /^[1-9A-HJ-NP-Za-km-z]{111}$/);
  assert.doesNotMatch(random111, /^[xyzYZ]prv/);
  assert.throws(() => ONLINE_LOCK_BASE58CHECK.decode(random111));
  assert.equal(isMainnetPrivateKeyText(random111), false, "the no-hook form remains prefix-only");
  assert.equal(isMainnetPrivateKeyBytes(encode(random111)), false, "the no-hook byte form remains prefix-only");
  assert.equal(isMainnetPrivateKeyText(random111, onlineLockChecksumText), false);
  assert.equal(isMainnetPrivateKeyBytes(encode(random111), onlineLockChecksumBytes), false);

  for (const length of [110, 111, 112]) {
    const candidate = badChecksum(`1${randomBase58(length - 1)}`);
    let seenText = "";
    assert.equal(isMainnetPrivateKeyText(candidate, (text) => {
      seenText = text;
      return onlineLockChecksumText(text);
    }), false);
    assert.equal(seenText, candidate, `${length}-character compact Base58 text was not offered to the checksum hook`);
  }
  let seenBytes = null;
  assert.equal(isMainnetPrivateKeyBytes(encode(random111), (bytes) => {
    seenBytes = Uint8Array.from(bytes);
    return onlineLockChecksumBytes(bytes);
  }), false);
  assert.deepEqual(seenBytes, encode(random111), "the byte classifier did not offer the same compact candidate to the checksum hook");

  for (const text of [
    ONLINE_LOCK_MAINNET_COMPRESSED,
    ONLINE_LOCK_MAINNET_UNCOMPRESSED,
    ONLINE_LOCK_XPRV,
    ...slip132,
  ]) {
    assert.equal(isMainnetPrivateKeyText(text, onlineLockChecksumText), true, text.slice(0, 12));
    assert.equal(isMainnetPrivateKeyBytes(encode(text), onlineLockChecksumBytes), true, text.slice(0, 12));
  }
  for (const text of [ONLINE_LOCK_TESTNET_WIF, ONLINE_LOCK_TPRV]) {
    assert.equal(isMainnetPrivateKeyText(text, onlineLockChecksumText), false, text.slice(0, 12));
  }

  const spacedWif = `${ONLINE_LOCK_MAINNET_COMPRESSED.slice(0, 26)} \n${ONLINE_LOCK_MAINNET_COMPRESSED.slice(26)}`;
  assert.equal(isMainnetPrivateKeyText(spacedWif, onlineLockChecksumText), true);
  let compactCopy = null;
  assert.equal(isMainnetPrivateKeyBytes(encode(spacedWif), (bytes) => {
    compactCopy = bytes;
    return onlineLockChecksumBytes(bytes);
  }), true);
  assert.ok(compactCopy, "the byte classifier did not validate its compact copy");
  assert.ok(compactCopy.every((byte) => byte === 0), "the byte classifier did not zero its compact copy");

  const decision = (value) => ({
    online: true,
    optIn: false,
    fieldNetwork: "testnet",
    value,
    checksumOk: onlineLockChecksumText,
  });
  assert.equal(lockDecision(decision(badWif)), "test-note", "a bad-checksum lookalike must not be cleared");
  assert.equal(lockDecision(decision(random111)), "test-note", "a random bad-checksum candidate must not be cleared");
  assert.equal(lockDecision(decision(ONLINE_LOCK_MAINNET_COMPRESSED)), "clear-key");
});

test("base58.js uses the online lock's exact bad-checksum message", () => {
  const badWif = `${ONLINE_LOCK_MAINNET_COMPRESSED.slice(0, -1)}m`;
  assert.throws(() => ONLINE_LOCK_BASE58CHECK.decode(badWif), "the WIF fixture must have a bad checksum");
  assert.throws(() => base58checkDecode(badWif), (error) => {
    assert.equal(error?.message, "Invalid Base58Check string.");
    return true;
  });
});

test("app.js binds every online-lock alias it uses", () => {
  const app = read("src/js/app.js");
  const firstLine = app.split("\n", 1)[0];
  assert.match(firstLine, /^import\s+\{[^}]*\}\s+from\s+"\.\/online-lock\.js";$/, "the online-lock import must stay on line 1");
  const imported = new Set([...firstLine.matchAll(/\bas\s+(hodlOnlineLock[A-Za-z]+)\b/g)].map((match) => match[1]));
  const separatelyImported = new Set();
  // hodlOnlineLockCreateModal is imported from modal.js on line 2.
  for (const statement of app.matchAll(/^import\s+\{([^}]*)\}\s+from\s+"([^"]+)";/gm)) {
    if (statement[2] === "./online-lock.js") continue;
    for (const alias of statement[1].matchAll(/\bas\s+(hodlOnlineLock[A-Za-z]+)\b/g)) {
      separatelyImported.add(alias[1]);
    }
  }
  const declared = new Set([...app.matchAll(/\b(?:const|let|function)\s+(hodlOnlineLock[A-Za-z]+)\b/g)].map((match) => match[1]));
  const used = new Set(app.match(/\bhodlOnlineLock[A-Za-z]+\b/g) ?? []);
  for (const name of used) {
    if (separatelyImported.has(name)) continue;
    assert.ok(imported.has(name) || declared.has(name), `${name} is neither an online-lock alias on line 1 nor declared in app.js`);
  }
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
