// Preview screening of non-key text boxes (#1411 phase 2b). The key fixtures
// are published WIF/BIP-32 vectors; Base58Check below is implemented locally
// so the expected classifications do not come from the detector under test.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";
import * as onlineLock from "../src/js/online-lock.js";

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const appSource = readFileSync(join(root, "src/js/app.js"), "utf8");
const MAINNET_WIF = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn";
const MAINNET_UNCOMPRESSED_WIF = "5HpHagT65TZzG1PH3CSu63k8DbpvD8s5ip4nEB3kEsreAnchuDf";
const TESTNET_WIF = "cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87JcbXMTcA";
const XPRV = "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi";
const TPRV = "tprv8ZgxMBicQKsPd7Uf69XL1XwhmjHopUGep8GuEiJDZmbQz6o58LninorQAfcKZWARbtRtfnLcJ5MQ2AtHcQJCCRUcMRvmDUjyEmNUWwx8UbK";
const XPUB = "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8";

// A namespace import and this probe keep the pre-fix failure behavioural:
// the old module has no detector, rather than failing test module loading.
const contains = (text, checksumOk) => typeof onlineLock.containsMainnetPrivateKey === "function"
  ? onlineLock.containsMainnetPrivateKey(text, checksumOk)
  : false;

const ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const encodeBase58 = (bytes) => {
  let value = 0n;
  for (const byte of bytes) value = (value << 8n) | BigInt(byte);
  let text = "";
  while (value > 0n) {
    text = ALPHABET[Number(value % 58n)] + text;
    value /= 58n;
  }
  for (const byte of bytes) {
    if (byte !== 0) break;
    text = `1${text}`;
  }
  return text;
};
const decodeBase58 = (text) => {
  let value = 0n;
  for (const character of text) {
    const digit = ALPHABET.indexOf(character);
    if (digit < 0) throw new Error("Invalid Base58Check string.");
    value = value * 58n + BigInt(digit);
  }
  const bytes = [];
  while (value > 0n) {
    bytes.unshift(Number(value & 0xffn));
    value >>= 8n;
  }
  for (const character of text) {
    if (character !== "1") break;
    bytes.unshift(0);
  }
  return Uint8Array.from(bytes);
};
const sha256d = (bytes) => {
  const first = createHash("sha256").update(bytes).digest();
  const second = createHash("sha256").update(first).digest();
  first.fill(0);
  return second;
};
const decodeCheck = (text) => {
  const framed = decodeBase58(text);
  if (framed.length < 4) {
    framed.fill(0);
    throw new Error("Invalid Base58Check string.");
  }
  const payload = framed.slice(0, -4);
  const hash = sha256d(payload);
  let mismatch = 0;
  for (let index = 0; index < 4; index++) mismatch |= framed[framed.length - 4 + index] ^ hash[index];
  framed.fill(0);
  hash.fill(0);
  if (mismatch) {
    payload.fill(0);
    throw new Error("Invalid Base58Check string.");
  }
  return payload;
};
const encodeCheck = (payload) => {
  const hash = sha256d(payload);
  const framed = Uint8Array.from([...payload, ...hash.subarray(0, 4)]);
  try {
    return encodeBase58(framed);
  } finally {
    framed.fill(0);
    hash.fill(0);
  }
};
const mainnetPayload = (payload) => {
  if (payload.length === 33) return payload[0] === 0x80;
  if (payload.length === 34) return payload[0] === 0x80 && payload[33] === 0x01;
  if (payload.length !== 78) return false;
  const version = new DataView(payload.buffer, payload.byteOffset, 4).getUint32(0, false);
  return [0x0488ade4, 0x049d7878, 0x04b2430c, 0x0295b005, 0x02aa7a99].includes(version);
};
const checksumText = (text) => {
  let payload = null;
  try {
    payload = decodeCheck(text);
    return mainnetPayload(payload);
  } catch {
    return false;
  } finally {
    payload?.fill(0);
  }
};
const reversion = (version) => {
  const payload = decodeCheck(XPRV);
  try {
    new DataView(payload.buffer, payload.byteOffset, payload.byteLength).setUint32(0, version, false);
    return encodeCheck(payload);
  } finally {
    payload.fill(0);
  }
};
const SLIP132_PRIVATE = [
  ["yprv", 0x049d7878],
  ["zprv", 0x04b2430c],
  ["Yprv", 0x0295b005],
  ["Zprv", 0x02aa7a99],
].map(([prefix, version]) => ({ prefix, text: reversion(version) }));
const badChecksum = (text) => {
  for (const last of ["m", "n", "o", "p", "q", "r", "s", "t"]) {
    const candidate = `${text.slice(0, -1)}${last}`;
    try {
      decodeCheck(candidate);
    } catch {
      return candidate;
    }
  }
  throw new Error("could not construct a bad-checksum fixture");
};

const utf8 = (text) => new TextEncoder().encode(text);
const checksumBytes = (bytes) => checksumText(new TextDecoder().decode(bytes));
const wifOf = (version, keyByte, compressed) => encodeCheck(Uint8Array.from([
  version,
  ...Array(32).fill(keyByte),
  ...(compressed ? [0x01] : []),
]));

test("mainnet keys that start with 5, K and L are recognised as text and as bytes", () => {
  const fixtures = [
    { label: "5 uncompressed", prefix: "5", length: 51, keyByte: 0x11, compressed: false },
    { label: "K compressed", prefix: "K", length: 52, keyByte: 0x11, compressed: true },
    { label: "L compressed", prefix: "L", length: 52, keyByte: 0xee, compressed: true },
  ];
  // The same key bytes on testnet are negative controls for every entry point.
  for (const { label, prefix, length, keyByte, compressed } of fixtures) {
    const key = wifOf(0x80, keyByte, compressed);
    const testnetKey = wifOf(0xef, keyByte, compressed);
    assert.ok(key.startsWith(prefix), `${label}: fixture prefix`);
    assert.equal(key.length, length, `${label}: fixture length`);

    assert.equal(onlineLock.isMainnetPrivateKeyText(key), true, `${label}: text without a check`);
    assert.equal(onlineLock.isMainnetPrivateKeyText(key, checksumText), true, `${label}: text with a check`);
    assert.equal(onlineLock.isMainnetPrivateKeyBytes(utf8(key)), true, `${label}: bytes without a check`);
    assert.equal(onlineLock.isMainnetPrivateKeyBytes(utf8(key), checksumBytes), true, `${label}: bytes with a check`);
    const sentence = `note: ${key} end`;
    assert.equal(contains(sentence), true, `${label}: sentence without a check`);
    assert.equal(contains(sentence, checksumText), true, `${label}: sentence with a check`);

    assert.equal(onlineLock.isMainnetPrivateKeyText(testnetKey), false, `${label}: testnet text without a check`);
    assert.equal(onlineLock.isMainnetPrivateKeyText(testnetKey, checksumText), false, `${label}: testnet text with a check`);
    assert.equal(onlineLock.isMainnetPrivateKeyBytes(utf8(testnetKey)), false, `${label}: testnet bytes without a check`);
    assert.equal(onlineLock.isMainnetPrivateKeyBytes(utf8(testnetKey), checksumBytes), false, `${label}: testnet bytes with a check`);
    const testnetSentence = `note: ${testnetKey} end`;
    assert.equal(contains(testnetSentence), false, `${label}: testnet sentence without a check`);
    assert.equal(contains(testnetSentence, checksumText), false, `${label}: testnet sentence with a check`);
  }
});

test("a key of 51 or 52 characters is found in pieces", () => {
  const keys = [
    ["5 key", wifOf(0x80, 0x11, false)],
    ["K key", wifOf(0x80, 0x11, true)],
    ["L key", wifOf(0x80, 0xee, true)],
  ];
  const layouts = [
    ["after 20", (text) => [text.slice(0, 20), text.slice(20)]],
    ["after 17 and 34", (text) => [text.slice(0, 17), text.slice(17, 34), text.slice(34)]],
  ];
  const separators = [
    ["newline", "\n"],
    ["space", " "],
    ["zero-width space", "\u200B"],
  ];
  // Fixed split columns exercise both two-run and three-run joins.
  for (const [keyLabel, key] of keys) {
    const badKey = badChecksum(key);
    for (const [layoutLabel, split] of layouts) {
      for (const [separatorLabel, separator] of separators) {
        const label = `${keyLabel}, ${layoutLabel}, ${separatorLabel}`;
        const text = split(key).join(separator);
        assert.equal(contains(text), true, `${label}: without a check`);
        assert.equal(contains(text, checksumText), true, `${label}: with a check`);
        const badText = split(badKey).join(separator);
        assert.equal(contains(badText, checksumText), false, `${label}: bad checksum`);
      }
    }
  }
});

test("every kind of mainnet extended private key is recognised as bytes", () => {
  const keys = [
    ["xprv", XPRV],
    ...SLIP132_PRIVATE.map(({ prefix, text }) => [prefix, text]),
  ];
  for (const [label, text] of [["xpub", XPUB], ["tprv", TPRV]]) {
    assert.equal(onlineLock.isMainnetPrivateKeyBytes(utf8(text)), false, `${label}: rejected without a check`);
  }
  for (const [label, text] of keys) {
    assert.equal(onlineLock.isMainnetPrivateKeyBytes(utf8(text)), true, `${label}: bytes without a check`);
    assert.equal(onlineLock.isMainnetPrivateKeyBytes(utf8(text), checksumBytes), true, `${label}: bytes with a check`);
    // Nearby Base58 shapes are not extended private keys without validation.
    const variants = [
      ["first character removed", text.slice(1)],
      ["last character removed", text.slice(0, -1)],
      ["trailing 1", `${text}1`],
      ["third character replaced", `${text.slice(0, 2)}1${text.slice(3)}`],
    ];
    for (const [change, candidate] of variants) {
      assert.equal(onlineLock.isMainnetPrivateKeyBytes(utf8(candidate)), false, `${label}: ${change}`);
    }
  }
});

test("a check that throws counts as a key", () => {
  let calls = 0;
  const check = () => {
    calls += 1;
    throw new Error("check failed");
  };
  // A validator failure fails closed, while testnet text never reaches it.
  for (const [label, text] of [
    ["compressed WIF", MAINNET_WIF],
    ["uncompressed WIF", MAINNET_UNCOMPRESSED_WIF],
    ["xprv", XPRV],
  ]) {
    calls = 0;
    assert.equal(onlineLock.isMainnetPrivateKeyText(text, check), true, `${label}: throwing text check`);
    assert.equal(calls, 1, `${label}: text check calls`);
    assert.equal(onlineLock.isMainnetPrivateKeyBytes(utf8(text), check), true, `${label}: throwing byte check`);
    assert.equal(calls, 2, `${label}: byte check calls`);
    assert.equal(contains(text, check), true, `${label}: throwing contains check`);
    assert.equal(calls, 3, `${label}: contains check calls`);
  }
  calls = 0;
  assert.equal(onlineLock.isMainnetPrivateKeyText(TESTNET_WIF, check), false, "testnet WIF: text");
  assert.equal(onlineLock.isMainnetPrivateKeyBytes(utf8(TESTNET_WIF), check), false, "testnet WIF: bytes");
  assert.equal(calls, 0, "testnet WIF: the check is not called");
});

test("one dictionary word among the pieces does not exempt a key", () => {
  const pieces = ["K" + "1".repeat(20), "zoo", "2".repeat(28)];
  assert.equal(pieces.join("").length, 52, "joined fixture length");
  // The word-list exemption applies only when every piece is a word.
  assert.equal(onlineLock.isMainnetPrivateKeyText(pieces.join(" ")), true, "one word among space-separated pieces");
  assert.equal(onlineLock.isMainnetPrivateKeyText(pieces.join("\n")), true, "one word among newline-separated pieces");
  assert.equal(onlineLock.isMainnetPrivateKeyText(pieces.join("")), true, "joined pieces");
  assert.equal(onlineLock.isMainnetPrivateKeyText("zoo zoo zoo"), false, "three dictionary words");
});

test("a longer text that only begins or ends like a key is not a key", () => {
  const fixtures = [["WIF", MAINNET_WIF], ["xprv", XPRV]];
  for (const [name, text] of fixtures) {
    // Check the fixtures before adding visible Base58 characters.
    assert.equal(onlineLock.isMainnetPrivateKeyText(text, checksumText), true, `${name}: valid text fixture`);
    assert.equal(onlineLock.isMainnetPrivateKeyBytes(utf8(text), checksumBytes), true, `${name}: valid byte fixture`);
    const longer = [
      ["one suffix character", text + "1"],
      ["one prefix character", "1" + text],
      ["two suffix characters", text + "11"],
      ["two prefix characters", "11" + text],
    ];
    for (const [change, candidate] of longer) {
      const label = `${name}: ${change}`;
      assert.equal(onlineLock.isMainnetPrivateKeyText(candidate), false, `${label}: text`);
      assert.equal(onlineLock.isMainnetPrivateKeyBytes(utf8(candidate)), false, `${label}: bytes`);
      assert.equal(contains(candidate), false, `${label}: contains`);
    }
  }
});

test("a character outside Base58 inside a key's length is refused, not skipped", () => {
  const text = "K" + "1".repeat(51);
  const replace30 = (character) => text.slice(0, 29) + character + text.slice(30);
  const insert30 = (character) => text.slice(0, 29) + character + text.slice(29);
  assert.equal(text.length, 52, "shape fixture length");
  assert.equal(onlineLock.isMainnetPrivateKeyBytes(utf8(text)), true, "52-character Base58 shape");

  for (const character of "0OIl!~:@[`{/") {
    const label = `non-Base58 ${JSON.stringify(character)}`;
    const replaced = replace30(character);
    const inserted = insert30(character);
    assert.equal(replaced.length, 52, `${label}: replacement length`);
    assert.equal(inserted.length, 53, `${label}: insertion length`);
    assert.equal(onlineLock.isMainnetPrivateKeyBytes(utf8(replaced)), false, `${label}: replacement`);
    assert.equal(onlineLock.isMainnetPrivateKeyBytes(utf8(inserted)), false, `${label}: insertion`);
  }
  for (const character of ALPHABET) {
    assert.equal(
      onlineLock.isMainnetPrivateKeyBytes(utf8(replace30(character))),
      true,
      `Base58 character ${character}: replacement`,
    );
  }
  for (const character of [" ", "\n", "\x7f"]) {
    assert.equal(
      onlineLock.isMainnetPrivateKeyBytes(utf8(insert30(character))),
      true,
      `skipped character ${JSON.stringify(character)}: insertion`,
    );
  }
});

test("extended keys of 110 to 112 characters reach the check, others do not", () => {
  for (const length of [109, 110, 111, 112, 113]) {
    const text = "x" + "1".repeat(length - 1);
    const calls = [];
    const check = (bytes) => {
      // Copy the bytes before the classifier erases its compact buffer.
      calls.push(new TextDecoder().decode(bytes));
      return true;
    };
    const reachesCheck = length >= 110 && length <= 112;
    const label = `extended candidate length ${length}`;
    assert.equal(onlineLock.isMainnetPrivateKeyBytes(utf8(text), check), reachesCheck, `${label}: result`);
    assert.deepEqual(calls, reachesCheck ? [text] : [], `${label}: check calls`);
  }

  const text = "x" + "1".repeat(110);
  assert.equal(
    onlineLock.isMainnetPrivateKeyBytes(utf8(text), () => "yes"),
    false,
    "only literal true accepts a candidate",
  );
});

test("values that are not text or bytes are not a key", () => {
  const values = [
    ["undefined", undefined],
    ["null", null],
    ["number", 42],
    ["object", {}],
    ["array", []],
    ["key-like toString", { toString: () => MAINNET_WIF }],
  ];
  for (const [label, value] of values) {
    assert.equal(onlineLock.isMainnetPrivateKeyText(value), false, `${label}: text`);
    assert.equal(contains(value), false, `${label}: contains`);
    assert.equal(onlineLock.isMainnetPrivateKeyBytes(value), false, `${label}: bytes`);
  }
  assert.equal(onlineLock.isMainnetPrivateKeyBytes(MAINNET_WIF), false, "a string is not a byte view");
  assert.equal(onlineLock.isMainnetPrivateKeyText(utf8(MAINNET_WIF)), false, "bytes are not text");
});

test("an empty or missing field network is mainnet", () => {
  const networks = [
    ["empty", ""],
    ["null", null],
    ["missing", undefined],
    ["mainnet", "mainnet"],
  ];
  for (const [label, fieldNetwork] of networks) {
    const decision = { online: true, optIn: false, fieldNetwork, value: "" };
    assert.equal(onlineLock.lockDecision(decision), "lock", `${label}: default decision`);
    assert.equal(onlineLock.lockDecision({ ...decision, optIn: true }), "allow", `${label}: opted in`);
    assert.equal(onlineLock.lockDecision({ ...decision, online: false }), "allow", `${label}: offline`);
  }
  assert.equal(
    onlineLock.lockDecision({ online: true, optIn: false, fieldNetwork: "testnet", value: "" }),
    "test-note",
    "testnet with an empty value",
  );
});

test("a long text of short Base58 pieces is not reported as a key", () => {
  // Joins stop at 111 characters, keeping this scan below the step limit.
  const text = "K11 ".repeat(1500);
  assert.equal(contains(text, checksumText), false, "repeated short Base58 pieces");
});

function appSlice(name) {
  const start = appSource.indexOf(`function ${name}(`);
  assert.ok(start >= 0, name);
  let depth = 0;
  let end = -1;
  for (let index = appSource.indexOf("{", start); index < appSource.length; index++) {
    if (appSource[index] === "{") depth++;
    else if (appSource[index] === "}") {
      depth--;
      if (depth === 0) {
        end = index + 1;
        break;
      }
    }
  }
  assert.ok(end > start, name);
  return appSource.slice(start, end);
}

class TestEvent {
  constructor(type, options = {}) {
    this.type = type;
    this.bubbles = options.bubbles === true;
    this.cancelable = options.cancelable !== false;
    this.defaultPrevented = false;
    this.propagationStopped = false;
    this.immediatePropagationStopped = false;
    this.target = null;
  }
  preventDefault() { if (this.cancelable) this.defaultPrevented = true; }
  stopPropagation() { this.propagationStopped = true; }
  stopImmediatePropagation() {
    this.immediatePropagationStopped = true;
    this.propagationStopped = true;
  }
}

// A small live DOM model. Window capture listeners run before document
// capture listeners, which run before target listeners. A stopped original
// event never reaches the next phase. Fields resolve through a fresh
// querySelectorAll on every lock decision.
function lockHarness({
  preview = true,
  onLine = true,
  network = "testnet",
  keyNetwork = network,
  optIn = false,
  boxes = [],
  detector = onlineLock.containsMainnetPrivateKey,
  decode = decodeCheck,
  beforeInit = null,
} = {}) {
  const fields = [];
  const elements = new Map();
  const documentListeners = [];
  const windowListeners = [];
  const wipes = [];
  const navigator = { onLine };
  const state = onlineLock.createOnlineLockState();
  if (optIn) state.setOptIn(true);

  const dispatch = (target, event) => {
    if (!event.target) event.target = target;
    const windowPhase = (capture) => {
      for (const entry of [...windowListeners]) {
        if (entry.type !== event.type || entry.capture !== capture) continue;
        if (event.immediatePropagationStopped) break;
        entry.listener(event);
      }
    };
    const documentPhase = (capture) => {
      for (const entry of [...documentListeners]) {
        if (entry.type !== event.type || entry.capture !== capture) continue;
        if (event.immediatePropagationStopped) break;
        entry.listener(event);
      }
    };
    windowPhase(true);
    if (!event.propagationStopped) documentPhase(true);
    if (!event.propagationStopped) {
      for (const listener of [...(target._listeners?.get(event.type) ?? [])]) {
        if (event.immediatePropagationStopped) break;
        listener(event);
      }
    }
    if (event.bubbles && !event.propagationStopped) documentPhase(false);
    return !event.defaultPrevented;
  };

  const element = (tagName = "div") => ({
    tagName: String(tagName).toUpperCase(),
    id: "",
    type: "",
    value: "",
    checked: false,
    readOnly: false,
    disabled: false,
    hidden: false,
    isConnected: false,
    textContent: "",
    className: "",
    children: [],
    dataset: {},
    attributes: {},
    parentElement: null,
    previousElementSibling: null,
    setAttribute(name, value) {
      this.attributes[name] = value;
      if (name.startsWith("data-")) {
        this.dataset[name.slice(5).replace(/-([a-z])/g, (_, character) => character.toUpperCase())] = value;
      }
    },
    removeAttribute(name) { delete this.attributes[name]; },
    getAttribute(name) { return this.attributes[name] ?? null; },
    replaceChildren(...nodes) {
      this.children = [];
      this.append(...nodes);
    },
    append(...nodes) {
      for (const node of nodes) {
        if (!node) continue;
        node.parentElement = this;
        if (this.isConnected) node.isConnected = true;
        if (node.id) elements.set(node.id, node);
        this.children.push(node);
      }
    },
    appendChild(node) {
      this.append(node);
      return node;
    },
    after(node) {
      node.previousElementSibling = this;
      node.isConnected = true;
      this.noteAfter = node;
    },
    querySelector(selector) {
      if (!selector.startsWith("#")) return null;
      const id = selector.slice(1);
      const visit = (node) => {
        if (node.id === id) return node;
        for (const child of node.children ?? []) {
          const found = visit(child);
          if (found) return found;
        }
        return null;
      };
      for (const child of this.children) {
        const found = visit(child);
        if (found) return found;
      }
      return null;
    },
    addEventListener() {},
    dispatchEvent() { return true; },
  });

  const body = element("body");
  body.isConnected = true;
  const document = {
    body,
    getElementById: (id) => elements.get(id) ?? null,
    querySelectorAll: () => [...fields],
    createElement: (tagName) => element(tagName),
    addEventListener: (type, listener, capture = false) => {
      documentListeners.push({ type, listener, capture: capture === true });
    },
  };
  const window = {
    addEventListener: (type, listener, capture = false) => {
      windowListeners.push({ type, listener, capture: capture === true });
    },
  };
  const fireWindow = (type) => {
    for (const entry of [...windowListeners]) {
      if (entry.type === type) entry.listener({ type });
    }
  };
  const addField = (id, { tagName = "INPUT", value = "" } = {}) => {
    const field = element(tagName);
    field.id = id;
    field.type = tagName === "INPUT" ? "text" : "";
    field.value = value;
    field.isConnected = true;
    field._listeners = new Map();
    field.addEventListener = (type, listener) => {
      const listeners = field._listeners.get(type) ?? [];
      listeners.push(listener);
      field._listeners.set(type, listeners);
    };
    field.dispatchEvent = (event) => dispatch(field, event);
    fields.push(field);
    elements.set(id, field);
    return field;
  };
  for (const box of boxes) addField(box.id, box);

  const modalParts = {
    "#online-lock-title": { textContent: "", addEventListener() {} },
    "#online-lock-message": { textContent: "", addEventListener() {} },
    "#online-lock-allow": { textContent: "", addEventListener() {} },
    "#online-lock-cancel": { textContent: "", addEventListener() {} },
  };
  const context = vm.createContext({
    __ENTROPYLAB_PREVIEW__: preview,
    document,
    window,
    navigator,
    setTimeout: () => 0,
    Event: TestEvent,
    TextEncoder,
    TextDecoder,
    hodlOnlineLockCreateState: () => state,
    hodlOnlineLockIsOnline: onlineLock.isOnline,
    hodlOnlineLockDecision: onlineLock.lockDecision,
    hodlOnlineLockIsMainnetKey: onlineLock.isMainnetPrivateKeyText,
    hodlOnlineLockIsMainnetKeyBytes: onlineLock.isMainnetPrivateKeyBytes,
    hodlOnlineLockContainsMainnetKey: detector,
    hodlOnlineLockCreateModal: () => ({
      overlay: { querySelector: (selector) => modalParts[selector] ?? null },
      hide() {},
      show() {},
    }),
    base58checkDecode: decode,
    base58checkDecodeBytes: (bytes) => decode(new TextDecoder().decode(bytes)),
    hodlExtendedKeyVersions: {
      mainnet: {
        x: { prv: 0x0488ade4 },
        y: { prv: 0x049d7878 },
        z: { prv: 0x04b2430c },
      },
    },
    hodlMultisigKeyVersions: [
      { network: "mainnet", private: true, ver: 0x0295b005 },
      { network: "mainnet", private: true, ver: 0x02aa7a99 },
    ],
    hodlTText: (text) => text,
    hodlGetLocale: () => "en",
    hodlNetworkChoice: network,
    hodlSelectedKeyNetwork: () => keyNetwork,
    hodlJournalSuppressSettingAudit: false,
    hodlKeys: [],
    hodlKeyManagerPending: [],
    hodlKeyManagerIgnored: [],
    hodlCommittedResults: new Set(),
    hodlWalletResult: null,
    hodlPsbtPriv: null,
    hodlPsbtHd: null,
    hodlPsbtKeyNetwork: null,
    hodlPsbtLast: null,
    hodlVanityMatches: [],
    hodlBip85Children: [],
    hodlSpAddresses: [],
    hodlBip47Addresses: [],
    hodlClearSecretFields: () => wipes.push("session-wiped"),
    hodlConcealPrivateValues() {},
    hodlBindRecoveryEq() {},
    hodlSyncKeyResultView() {},
  });
  if (beforeInit) beforeInit(document);
  vm.runInContext(`${appSlice("hodlInitOnlineLock")}\nthis.scanAllowed = hodlInitOnlineLock();`, context);

  return {
    context,
    state,
    wipes,
    addField,
    field: (id) => elements.get(id) ?? null,
    note: () => elements.get("online-lock-note") ?? null,
    reevaluate: () => fireWindow("load"),
    dispatch: (field, type, init = {}) => {
      const event = new TestEvent(type, { bubbles: true, ...init });
      Object.assign(event, init);
      field.dispatchEvent(event);
      return event;
    },
    goOnline: () => {
      navigator.onLine = true;
      fireWindow("online");
    },
    goOffline: () => {
      navigator.onLine = false;
      fireWindow("offline");
    },
    endSession: () => fireWindow("pagehide"),
  };
}

const lockLine = (harness, kind) => harness.note()?.children.find(
  (child) => child.dataset?.onlineLock === kind,
);

test("the detector finds published mainnet private keys embedded in text", () => {
  for (const text of [
    MAINNET_WIF,
    MAINNET_UNCOMPRESSED_WIF,
    XPRV,
    ...SLIP132_PRIVATE.map((entry) => entry.text),
  ]) {
    assert.equal(contains(text, checksumText), true, text.slice(0, 12));
  }
  for (const { prefix, text } of SLIP132_PRIVATE) {
    assert.ok(text.startsWith(prefix), `SLIP-132 ${prefix} version`);
    assert.equal(text.length, 111);
  }
  const descriptor = `wpkh([d34db33f/84'/0'/0']${XPRV}/0/*)`;
  assert.equal(contains(descriptor, checksumText), true, "xprv with origin and derivation suffix");
  assert.equal(contains(`before "${MAINNET_WIF}" after`, checksumText), true, "WIF between quotes");
  const base64 = Buffer.from("public psbt-like payload").toString("base64");
  assert.equal(contains(`${base64}\n${MAINNET_WIF}`, checksumText), true, "WIF on a line after base64");
});

test("the detector rejects test-network, public, malformed and non-string input", () => {
  for (const text of [TPRV, TESTNET_WIF, XPUB]) {
    assert.equal(contains(text, checksumText), false, text.slice(0, 12));
  }
  const badWif = badChecksum(MAINNET_WIF);
  assert.throws(() => decodeCheck(badWif));
  assert.equal(contains(badWif, checksumText), false, "bad-checksum WIF");
  const xpubShaped = `xpub${MAINNET_WIF}${"a".repeat(55)}`;
  assert.equal(xpubShaped.length, 111);
  assert.equal(contains(xpubShaped, checksumText), false, "an xpub-shaped 111-character run");
  for (const value of ["", null, undefined, 42, {}, [MAINNET_WIF]]) {
    assert.equal(contains(value, checksumText), false, "empty or non-string input");
  }
});

test("a throwing checksum validator fails closed in the detector", () => {
  assert.equal(contains(MAINNET_WIF, () => { throw new Error("validator unavailable"); }), true);
});

test("the detector joins key pieces only across whitespace and invisible separators", () => {
  const threeLineWif = `${MAINNET_WIF.slice(0, 17)}\n${MAINNET_WIF.slice(17, 34)}\n${MAINNET_WIF.slice(34)}`;
  for (const [label, text] of [
    ["a WIF split by a newline inside prose", `public transcript\n${MAINNET_WIF.slice(0, 26)}\n${MAINNET_WIF.slice(26)}\npublic suffix`],
    ["a WIF split by a zero-width space", `notes ${MAINNET_WIF.slice(0, 26)}\u200B${MAINNET_WIF.slice(26)}`],
    ["a WIF split across three lines inside prose", `public header\n${threeLineWif}\npublic suffix`],
    ["an xprv split across lines inside prose", `public header\n${XPRV.slice(0, 47)}\n${XPRV.slice(47)}\npublic suffix`],
    ["an xprv split by a space inside a descriptor", `wpkh(${XPRV.slice(0, 47)} ${XPRV.slice(47)}/0/*)`],
  ]) assert.equal(contains(text, checksumText), true, label);

  for (const [label, text] of [
    ["a testnet WIF split by a newline", `${TESTNET_WIF.slice(0, 26)}\n${TESTNET_WIF.slice(26)}`],
    ["a tprv split by a space", `${TPRV.slice(0, 47)} ${TPRV.slice(47)}`],
    ["an xpub split by a space", `${XPUB.slice(0, 47)} ${XPUB.slice(47)}`],
    ["base64 PSBT-like text", Buffer.from("public psbt-like payload").toString("base64")],
    ["hex", "01".repeat(32)],
    ["a descriptor with an xpub", `wpkh(${XPUB}/0/*)`],
    ["ordinary prose", "ordinary public notes\nwith a second line"],
    ["public xpubs separated by spaces", Array(8).fill(XPUB).join(" ")],
    ["a WIF split by printable punctuation", `${MAINNET_WIF.slice(0, 26)}/${MAINNET_WIF.slice(26)}`],
  ]) assert.equal(contains(text, checksumText), false, label);

  // Documented limit: glued Base58 characters make one longer run; the
  // detector does not search every substring of that run.
  assert.equal(contains(`a${MAINNET_WIF}`, checksumText), false);
});

const PROSE_PARAGRAPH = "The quick brown fox jumps over the dog and runs through the green grass near the river and a soft wind moves the trees as birds sing above the quiet water and this ordinary paragraph is about a warm day with no secret or key inside it\n";
const repeatedProse = (size) => PROSE_PARAGRAPH.repeat(Math.ceil(size / PROSE_PARAGRAPH.length));
const markedProse = (size) => {
  let text = "";
  // Same-width unique markers keep de-duplication from hiding a missing shape gate.
  for (let index = 0; text.length < size; index++) {
    const marker = `${ALPHABET[Math.floor(index / 58) % 58]}${ALPHABET[index % 58]}1`;
    text += PROSE_PARAGRAPH.replace(/^The/, marker);
  }
  return text;
};

test("run-dense text is refused at the join-step cap within the screening time budget", () => {
  const text = "5 ".repeat(250000).trim();
  const started = Date.now();
  assert.equal(contains(text, checksumText), true);
  const elapsed = Date.now() - started;
  assert.ok(elapsed < 1500, `run-dense screening took ${elapsed} ms`);
});

test("200 KB of ordinary prose stays within the joined-run screening time budget", () => {
  const text = repeatedProse(200 * 1024);
  assert.ok(text.length >= 200 * 1024);
  const started = Date.now();
  assert.equal(contains(text, checksumText), false);
  const elapsed = Date.now() - started;
  assert.ok(elapsed < 1500, `prose screening took ${elapsed} ms`);
});

test("joined prose decodes are shape-gated; removing the shape gate fails this counting test", () => {
  const text = markedProse(20 * 1024);
  assert.ok(text.length >= 20 * 1024);
  let calls = 0;
  const countingValidator = () => {
    calls += 1;
    return false;
  };
  assert.equal(contains(text, countingValidator), false);
  assert.ok(calls < 50, `the validator was called ${calls} times`);
});

const base58Marker = (index, width) => {
  let value = index;
  let marker = "";
  for (let position = 0; position < width; position++) {
    marker = ALPHABET[value % 58] + marker;
    value = Math.floor(value / 58);
  }
  assert.equal(value, 0, "the Base58 marker width is too small");
  return marker;
};

const shapedDecoyText = (count) => {
  const decoys = Array.from({ length: count }, (_, index) => {
    const candidate = `${MAINNET_WIF.slice(0, 45)}${base58Marker(index, 3)}${MAINNET_WIF.slice(48)}`;
    return badChecksum(candidate);
  });
  assert.equal(new Set(decoys).size, count);
  // Printable punctuation isolates each decoy, so each contributes one join.
  return decoys.map((decoy) => `${decoy.slice(0, 26)} ${decoy.slice(26)}`).join(".");
};

test("a 5 MB run-dense paste is refused at the join-step cap", () => {
  const text = "5 ".repeat((5 * 1024 * 1024) / 2);
  assert.equal(text.length, 5 * 1024 * 1024);
  // The old scan retains 2,621,440 matches before either joined-work cap applies.
  assert.equal(contains(text, checksumText), true);
});

test("a split WIF early in a large run-dense paste is still found", () => {
  const dense = "5 ".repeat(500000);
  const text = `${MAINNET_WIF.slice(0, 26)} ${MAINNET_WIF.slice(26)}.${dense}`;
  assert.equal(contains(text, checksumText), true);
});

test("1,000 repeats of one rejected intact xpub cost one validator call", () => {
  let calls = 0;
  const countingValidator = (text) => {
    calls += 1;
    return checksumText(text);
  };
  const text = Array(1000).fill(XPUB).join("\n");
  assert.equal(contains(text, countingValidator), false);
  assert.equal(calls, 1);
});

test("a real WIF after 300 distinct rejected intact candidates is still found", () => {
  const decoys = Array.from({ length: 300 }, (_, index) => badChecksum(
    `xpub${base58Marker(index, 3)}${XPUB.slice(7)}`,
  ));
  assert.equal(new Set(decoys).size, 300);
  assert.ok(decoys.every((decoy) => decoy.length === 111));
  let calls = 0;
  const countingValidator = (text) => {
    calls += 1;
    return checksumText(text);
  };
  const text = `${decoys.join("\n")}\n${MAINNET_WIF}`;
  assert.equal(contains(text, countingValidator), true);
  assert.equal(calls, 301, "the rejection-set cap hid an uncached candidate");
});

test("joined 111-character candidates are shape-gated before validation", () => {
  let calls = 0;
  const countingValidator = (text) => {
    calls += 1;
    return checksumText(text);
  };
  const splitXpub = `${XPUB.slice(0, 47)} ${XPUB.slice(47)}`;
  assert.equal(contains(splitXpub, countingValidator), false);
  // Pins the joined private-key shape guard: removing it lets the xpub reach the validator.
  assert.equal(calls, 0);
  const splitXprv = `${XPRV.slice(0, 47)} ${XPRV.slice(47)}`;
  assert.equal(contains(splitXprv, countingValidator), true);
  assert.equal(calls, 1, "the eligible xprv control was not validated");
});

test("a split WIF after non-key starts is found before the join-step cap", () => {
  const text = `${"a ".repeat(250000)}.${MAINNET_WIF.slice(0, 26)} ${MAINNET_WIF.slice(26)}`;
  // Pins JOINED_KEY_START: without it the "a" runs consume the 200,000-step cap first.
  assert.equal(contains(text, checksumText), true);
});

// Mutation note: removing the joined-check cap makes this repro exceed its
// time budget and lets the counting validator observe far more than 256 calls.
test("60,000 distinct WIF-shaped joins are refused after 256 checks", () => {
  const runs = Array.from({ length: 60000 }, (_, index) => `K${base58Marker(index, 3)}`);
  assert.equal(new Set(runs).size, 60000);
  const text = runs.join(" ");
  const started = Date.now();
  assert.equal(contains(text, checksumText), true);
  const elapsed = Date.now() - started;
  assert.ok(elapsed < 1500, `60,000-run screening took ${elapsed} ms`);

  // No run is 51, 52 or 111 characters, so these are joined-loop calls only.
  let calls = 0;
  const countingValidator = () => {
    calls += 1;
    return false;
  };
  assert.equal(contains(text, countingValidator), true);
  assert.equal(calls, 256, "the joined loop did not stop at its per-call cap");
});

test("a split WIF in ordinary prose is still found below the joined-run cap", () => {
  const text = `ordinary public notes\n${MAINNET_WIF.slice(0, 26)}\n${MAINNET_WIF.slice(26)}\nmore ordinary notes`;
  assert.equal(contains(text, checksumText), true);
});

test("a split WIF after 300 shaped decoy joins is refused at the check cap", () => {
  const decoys = Array.from({ length: 300 }, (_, index) => {
    const candidate = `${MAINNET_WIF.slice(0, 45)}${base58Marker(index, 3)}${MAINNET_WIF.slice(48)}`;
    return badChecksum(candidate);
  });
  assert.equal(new Set(decoys).size, 300);
  // Printable punctuation isolates each decoy, so each contributes one join.
  const decoyText = decoys.map((decoy) => `${decoy.slice(0, 26)} ${decoy.slice(26)}`).join(".");
  const text = `${decoyText}.${MAINNET_WIF.slice(0, 26)} ${MAINNET_WIF.slice(26)}`;
  assert.equal(contains(text, checksumText), true);
});

test("more than 256 distinct shaped decoy joins without a key are refused", () => {
  assert.equal(contains(shapedDecoyText(300), checksumText), true);
});

test("exactly 256 distinct shaped decoy joins complete a clean scan", () => {
  let calls = 0;
  const countingValidator = (text) => {
    calls += 1;
    return checksumText(text);
  };
  assert.equal(contains(shapedDecoyText(256), countingValidator), false);
  assert.equal(calls, 256);
});

test("the 257th distinct shaped decoy join refuses before another validation", () => {
  let calls = 0;
  const countingValidator = (text) => {
    calls += 1;
    return checksumText(text);
  };
  const result = contains(shapedDecoyText(257), countingValidator);
  assert.equal(calls, 256);
  assert.equal(result, true);
});

test("the joined loop shape-gates 111-character candidates that the validator accepts", () => {
  const acceptXpub = (text) => text === XPUB;
  assert.equal(XPUB.length, 111);
  assert.ok(!/^[xyzYZ]prv/.test(XPUB));
  assert.equal(contains(XPUB, acceptXpub), true, "the whole-run wide candidate check changed");
  const split = `${XPUB.slice(0, 47)} ${XPUB.slice(47)}`;
  assert.equal(contains(split, acceptXpub), false, "a joined candidate without an xprv-family prefix was reported");
});

// Mutation pin: removing the capture-phase screening call lets the target
// listener observe the pasted key and leaves field.value non-empty.
for (const id of [
  "psbt-text",
  "nonce-text",
  "msig-descriptor",
  "core-add-text",
  "journal-entry-notes",
  "msig-x-0",
]) {
  test(`online input screening clears ${id} before its target listeners`, () => {
    const dynamic = id === "msig-x-0";
    const harness = lockHarness({ boxes: dynamic ? [] : [{ id }] });
    // This box is created after initialization, as the multisig tool creates
    // msig-x-<n>; the lock must not rely on a cached element list.
    const field = dynamic ? harness.addField(id, { tagName: "TEXTAREA" }) : harness.field(id);
    const seen = [];
    field.addEventListener("input", () => seen.push(field.value));
    const pasted = `public prefix "${MAINNET_WIF}" public suffix`;
    field.value = pasted;
    harness.dispatch(field, "input");
    assert.equal(field.value, "", "the key-bearing text survived the input event");
    assert.ok(seen.length > 0, "the empty value was not re-dispatched to application handlers");
    assert.ok(seen.every((value) => value === ""), "a target listener observed the key text");
    const refusal = lockLine(harness, "refusal");
    assert.ok(refusal, "the refusal line is missing");
    assert.equal(refusal.dataset.onlineLockReason, "key");
    assert.equal(harness.note().hidden, false);
  });
}

test("online input screening refuses text whose joined scan exceeds the check cap", () => {
  const harness = lockHarness({ boxes: [{ id: "psbt-text" }] });
  const field = harness.field("psbt-text");
  const seen = [];
  field.addEventListener("input", () => seen.push(field.value));
  field.value = shapedDecoyText(300);
  harness.dispatch(field, "input");
  assert.equal(field.value, "", "text that could not be fully screened survived the input event");
  assert.ok(seen.length > 0, "the empty value was not re-dispatched to application handlers");
  assert.ok(seen.every((value) => value === ""), "a target listener observed text that was not fully screened");
  assert.ok(lockLine(harness, "refusal"), "the refusal line is missing");
});

test("test-network keys, ordinary text, opt-in, offline and release input remain untouched", () => {
  for (const [label, value, options] of [
    ["a tprv online", TPRV, {}],
    ["ordinary public text online", "ordinary public notes", {}],
    ["mainnet key with opt-in", MAINNET_WIF, { optIn: true }],
    ["mainnet key offline", MAINNET_WIF, { onLine: false }],
    ["mainnet key in a release build", MAINNET_WIF, { preview: false }],
  ]) {
    const harness = lockHarness({ ...options, boxes: [{ id: "journal-search" }] });
    const field = harness.field("journal-search");
    field.value = value;
    harness.dispatch(field, "input");
    assert.equal(field.value, value, label);
    assert.equal(lockLine(harness, "refusal"), undefined, label);
    assert.equal(harness.wipes.length, 0, label);
  }
});

test("change screening runs before a Journal-style document capture listener registered first", () => {
  const audited = [];
  const harness = lockHarness({
    boxes: [{ id: "purpose" }],
    beforeInit: (document) => {
      document.addEventListener("change", (event) => {
        audited.push(String(event.target.value ?? "").slice(0, 80));
      }, true);
    },
  });
  const field = harness.field("purpose");
  field.value = MAINNET_WIF;
  harness.dispatch(field, "change");
  assert.equal(audited.some((value) => value.includes(MAINNET_WIF)), false, "the earlier document listener observed the mainnet WIF");
  assert.equal(field.value, "");
  const refusal = lockLine(harness, "refusal");
  assert.ok(refusal, "the refusal line is missing");
  assert.equal(refusal.dataset.onlineLockReason, "key");
  assert.equal(harness.note().hidden, false);
});

for (const type of ["input", "paste", "beforeinput", "drop"]) {
  test(`${type} screening runs before a document capture listener registered first`, () => {
    const seen = [];
    const observe = (event) => {
      if (type === "paste") return event.clipboardData.getData("text/plain");
      if (type === "drop") return event.dataTransfer.getData("text");
      if (type === "beforeinput") return event.data;
      return event.target.value;
    };
    const harness = lockHarness({
      boxes: [{ id: "purpose", value: "existing text" }],
      beforeInit: (document) => {
        document.addEventListener(type, (event) => seen.push(observe(event)), true);
      },
    });
    const field = harness.field("purpose");
    let init = {};
    if (type === "input") {
      field.value = MAINNET_WIF;
    } else if (type === "paste") {
      init = { clipboardData: { getData: (kind) => kind === "text/plain" ? MAINNET_WIF : "" } };
    } else if (type === "drop") {
      init = { dataTransfer: { getData: (kind) => kind === "text" ? MAINNET_WIF : "" } };
    } else {
      init = { inputType: "insertText", data: MAINNET_WIF, cancelable: true };
    }
    harness.dispatch(field, type, init);
    assert.equal(seen.some((value) => String(value ?? "").includes(MAINNET_WIF)), false, `${type}: the earlier document listener observed the mainnet WIF`);
    assert.equal(field.value, type === "input" ? "" : "existing text", `${type}: the screened box had the wrong content`);
    assert.ok(lockLine(harness, "refusal"), `${type}: the refusal line is missing`);
    assert.equal(harness.note().hidden, false, type);
  });
}

test("change events are screened before target listeners", () => {
  const harness = lockHarness({ boxes: [{ id: "nonce-text" }] });
  const field = harness.field("nonce-text");
  const seen = [];
  field.addEventListener("change", () => seen.push(field.value));
  field.value = MAINNET_WIF;
  harness.dispatch(field, "change");
  assert.equal(field.value, "");
  assert.deepEqual(seen, [], "a target change listener observed the key");
  assert.ok(lockLine(harness, "refusal"));
});

for (const type of ["paste", "drop"]) {
  test(`${type} transfer text is refused before a target handler can parse it`, () => {
    const harness = lockHarness({ boxes: [{ id: "core-add-text", value: "existing text" }] });
    const field = harness.field("core-add-text");
    const transferred = `descriptor prefix ${XPRV}/0/*`;
    const data = {
      getData(kind) {
        if (type === "paste" && kind === "text/plain") return transferred;
        if (type === "drop" && kind === "text") return transferred;
        return "";
      },
    };
    const seen = [];
    field.addEventListener(type, () => seen.push(transferred));
    const event = harness.dispatch(field, type, type === "paste"
      ? { clipboardData: data }
      : { dataTransfer: data });
    assert.deepEqual(seen, [], "the target transfer handler read the key text");
    assert.equal(event.defaultPrevented, true);
    assert.equal(field.value, "existing text", "the refused transfer did not keep the existing text");
    assert.ok(lockLine(harness, "refusal"));
  });
}

test("an empty change after a refusal keeps the refusal until a non-empty clean edit", () => {
  const harness = lockHarness({ boxes: [{ id: "purpose" }] });
  const field = harness.field("purpose");
  field.value = MAINNET_WIF;
  harness.dispatch(field, "input");
  assert.ok(lockLine(harness, "refusal"));
  assert.equal(field.value, "");
  harness.dispatch(field, "change");
  assert.ok(lockLine(harness, "refusal"), "the empty blur change dismissed the refusal");
  assert.equal(harness.note().hidden, false);
  field.value = "ordinary public notes";
  harness.dispatch(field, "input");
  assert.equal(lockLine(harness, "refusal"), undefined);
  assert.equal(field.value, "ordinary public notes");
});

test("a screened refusal is removed on a clean edit, when the lock lifts, and on End Session", () => {
  for (const mode of ["edit", "offline", "opt-in", "end-session"]) {
    const harness = lockHarness({ boxes: [{ id: "journal-entry-notes" }] });
    const field = harness.field("journal-entry-notes");
    field.value = MAINNET_WIF;
    harness.dispatch(field, "input");
    assert.ok(lockLine(harness, "refusal"), mode);
    if (mode === "edit") {
      field.value = "ordinary notes";
      harness.dispatch(field, "input");
      assert.equal(field.value, "ordinary notes");
    } else if (mode === "offline") {
      harness.goOffline();
    } else if (mode === "opt-in") {
      harness.state.setOptIn(true);
    } else {
      harness.endSession();
    }
    assert.equal(lockLine(harness, "refusal"), undefined, mode);
  }
});

test("a missing or throwing preview detector fails closed", () => {
  for (const [label, detector] of [
    ["missing", null],
    ["throwing", () => { throw new Error("detector unavailable"); }],
  ]) {
    const harness = lockHarness({ detector, boxes: [{ id: "journal-search" }] });
    const field = harness.field("journal-search");
    field.value = "non-empty text that cannot be vouched for";
    harness.dispatch(field, "input");
    assert.equal(field.value, "", label);
    assert.ok(lockLine(harness, "refusal"), label);
  }

  const checksum = lockHarness({
    decode: () => { throw new Error("checksum validator unavailable"); },
    boxes: [{ id: "nonce-text" }],
  });
  const field = checksum.field("nonce-text");
  field.value = MAINNET_WIF;
  checksum.dispatch(field, "input");
  assert.equal(field.value, "", "a checksum-validator failure vouched for a WIF");
});

// Mutation pin: restoring the old psbt-text-only relevance check leaves the
// page inactive on reconnect, so wipes remains empty and the key survives.
test("going online wipes a key-bearing screened box and preserves other screened text", () => {
  const harness = lockHarness({
    onLine: false,
    network: "testnet",
    boxes: [
      { id: "nonce-text", value: `public transcript\n${MAINNET_WIF}` },
      { id: "journal-search", value: "public search text" },
    ],
  });
  harness.goOnline();
  assert.equal(harness.wipes.length, 1, "the reconnect wipe did not run");
  assert.equal(harness.field("nonce-text").value, "", "the mainnet key survived reconnect");
  assert.equal(harness.field("journal-search").value, "public search text");
  const cleared = lockLine(harness, "cleared");
  assert.ok(cleared, "the cleared notice is missing");
  assert.equal(cleared.dataset.onlineLockReason, "online");
});

test("withdrawing opt-in wipes key-bearing screened boxes by the key's own network", () => {
  const harness = lockHarness({
    onLine: true,
    optIn: true,
    network: "testnet",
    boxes: [
      { id: "msig-descriptor", value: `wpkh(${XPRV}/0/*)` },
      { id: "journal-search", value: "public search text" },
    ],
  });
  harness.state.setOptIn(false);
  assert.equal(harness.wipes.length, 1, "opt-in withdrawal did not run the wipe");
  assert.equal(harness.field("msig-descriptor").value, "");
  assert.equal(harness.field("journal-search").value, "public search text");
  const cleared = lockLine(harness, "cleared");
  assert.ok(cleared, "the cleared notice is missing");
  assert.equal(cleared.dataset.onlineLockReason, "page");
});

test("a no-wipe reevaluation refuses a screened key placed without an input event", () => {
  const harness = lockHarness({
    onLine: true,
    network: "testnet",
    keyNetwork: "testnet",
    boxes: [{ id: "nonce-text" }],
  });
  const field = harness.field("nonce-text");
  const seen = [];
  field.addEventListener("input", () => seen.push(field.value));
  field.value = MAINNET_WIF;
  harness.reevaluate();
  assert.equal(field.value, "", "the silently placed mainnet WIF survived reevaluation");
  assert.deepEqual(seen, [""], "the empty value was not re-dispatched to application handlers");
  const refusal = lockLine(harness, "refusal");
  assert.ok(refusal, "the refusal line is missing");
  assert.equal(refusal.dataset.onlineLockReason, "key");
  assert.equal(harness.wipes.length, 0, "the no-wipe reevaluation ran a page wipe");
});

test("beforeinput screening stops key data and unreadable transfers before target listeners", () => {
  for (const [label, init] of [
    ["insertText key data", { inputType: "insertText", data: MAINNET_WIF }],
    ["key-bearing transfer text", {
      inputType: "insertFromPaste",
      data: null,
      dataTransfer: { getData: (kind) => kind === "text/plain" ? `public ${XPRV}` : "" },
    }],
    ["an unreadable transfer", {
      inputType: "insertFromPaste",
      data: null,
      dataTransfer: { getData() { throw new Error("transfer unavailable"); } },
    }],
  ]) {
    const harness = lockHarness({ boxes: [{ id: "journal-entry-notes", value: "existing notes" }] });
    const field = harness.field("journal-entry-notes");
    const seen = [];
    field.addEventListener("beforeinput", (event) => seen.push(event.data));
    const event = harness.dispatch(field, "beforeinput", { ...init, cancelable: true });
    assert.deepEqual(seen, [], `${label}: the target beforeinput listener ran`);
    assert.equal(event.defaultPrevented, true, label);
    assert.equal(event.immediatePropagationStopped, true, label);
    const expected = label === "an unreadable transfer" ? "" : "existing notes";
    assert.equal(field.value, expected, `${label}: the refused beforeinput left the wrong existing content`);
    assert.ok(lockLine(harness, "refusal"), `${label}: the refusal line is missing`);
    assert.equal(harness.wipes.length, 0, label);
  }
});

test("clean beforeinput data reaches the target listener untouched", () => {
  const harness = lockHarness({ boxes: [{ id: "journal-entry-notes", value: "existing notes" }] });
  const field = harness.field("journal-entry-notes");
  const seen = [];
  field.addEventListener("beforeinput", (event) => seen.push(event.data));
  const event = harness.dispatch(field, "beforeinput", {
    inputType: "insertText",
    data: "ordinary addition",
    cancelable: true,
  });
  assert.deepEqual(seen, ["ordinary addition"]);
  assert.equal(event.defaultPrevented, false);
  assert.equal(event.immediatePropagationStopped, false);
  assert.equal(field.value, "existing notes");
  assert.equal(lockLine(harness, "refusal"), undefined);
});

test("a clean input elsewhere dismisses a refusal whose field was disconnected", () => {
  const harness = lockHarness({
    boxes: [{ id: "journal-entry-notes" }, { id: "journal-search" }],
  });
  const refused = harness.field("journal-entry-notes");
  refused.value = MAINNET_WIF;
  harness.dispatch(refused, "input");
  assert.ok(lockLine(harness, "refusal"));
  refused.isConnected = false;
  const other = harness.field("journal-search");
  other.value = "ordinary public search";
  harness.dispatch(other, "input");
  assert.equal(other.value, "ordinary public search");
  assert.equal(lockLine(harness, "refusal"), undefined, "the disconnected field's refusal remained");
});

test("a release build has no screened-input or reconnect behaviour", () => {
  const harness = lockHarness({
    preview: false,
    onLine: false,
    boxes: [{ id: "nonce-text", value: MAINNET_WIF }],
  });
  const field = harness.field("nonce-text");
  harness.dispatch(field, "input");
  harness.goOnline();
  assert.equal(field.value, MAINNET_WIF);
  assert.equal(harness.wipes.length, 0);
  assert.equal(harness.note(), null);
});

test("repeated decoy joins do not use up the joined-run cap (only distinct decodes count)", () => {
  const bad = badChecksum(MAINNET_WIF);
  const group = `${bad.slice(0, 26)} ${bad.slice(26)}`;
  const text = `${Array(300).fill(group).join(".")}.${MAINNET_WIF.slice(0, 26)} ${MAINNET_WIF.slice(26)}`;
  let calls = 0;
  const countingValidator = (candidate) => {
    calls += 1;
    return checksumText(candidate);
  };
  assert.equal(contains(text, countingValidator), true);
  // Only the one distinct bad-checksum decoy and the trailing real WIF are validated.
  assert.equal(calls, 2);
});

test("joins start only where a key can start, and the join-step cap refuses run-dense text", () => {
  // Prose whose pieces cannot begin a key costs no join steps at all.
  let calls = 0;
  const counting = (text) => { calls += 1; return checksumText(text); };
  const prose = "the quick brown fox jumps over the lazy dog ".repeat(2000);
  assert.equal(contains(prose, counting), false);
  assert.equal(calls, 0);
  // More than 200,000 join steps of "5 " pieces stop the scan before the split WIF.
  const dense = "5 ".repeat(250000);
  const text = `${dense}.${MAINNET_WIF.slice(0, 26)} ${MAINNET_WIF.slice(26)}`;
  const started = Date.now();
  assert.equal(contains(text, checksumText), true);
  assert.ok(Date.now() - started < 1500, "the join-step cap did not bound the work");
  // The same split WIF without the dense prefix is found.
  assert.equal(contains(`notes ${MAINNET_WIF.slice(0, 26)}\n${MAINNET_WIF.slice(26)}`, checksumText), true);
});

test("the join-step cap refuses an unfinished scan with no key-shaped joins", () => {
  // Repeated "x" runs can start an extended key, but no join has a WIF
  // prefix or an xprv-family prefix, so none reaches the validator.
  const text = "x ".repeat(250000);
  let calls = 0;
  const countingValidator = () => {
    calls += 1;
    return false;
  };
  const started = Date.now();
  assert.equal(contains(text, countingValidator), true);
  assert.ok(Date.now() - started < 1500, "the join-step cap did not bound the work");
  assert.equal(calls, 0);
});

test("an unfinished paste or drop scan keeps the existing screened text", () => {
  const text = shapedDecoyText(300);
  for (const type of ["paste", "drop"]) {
    const harness = lockHarness({ boxes: [{ id: "purpose", value: "existing text" }] });
    const field = harness.field("purpose");
    const data = {
      getData(kind) {
        if (type === "paste" && kind === "text/plain") return text;
        if (type === "drop" && kind === "text") return text;
        return "";
      },
    };
    const event = harness.dispatch(field, type, type === "paste"
      ? { clipboardData: data }
      : { dataTransfer: data });
    assert.equal(event.defaultPrevented, true, type);
    assert.equal(field.value, "existing text", type);
    assert.ok(lockLine(harness, "refusal"), type);
  }
});

test("a refused paste or drop empties a box that already holds a mainnet key", () => {
  for (const type of ["paste", "drop"]) {
    const harness = lockHarness({ boxes: [{ id: "purpose" }] });
    const field = harness.field("purpose");
    const data = {
      getData(kind) {
        if (type === "paste" && kind === "text/plain") return XPRV;
        if (type === "drop" && kind === "text") return XPRV;
        return "";
      },
    };
    field.value = MAINNET_WIF;
    assert.equal(field.value, MAINNET_WIF, type);
    const event = harness.dispatch(field, type, type === "paste"
      ? { clipboardData: data }
      : { dataTransfer: data });
    assert.equal(event.defaultPrevented, true, type);
    assert.equal(field.value, "", type);
    assert.ok(lockLine(harness, "refusal"), type);
  }
});

test("a refused beforeinput empties a box that already holds a mainnet key", () => {
  const harness = lockHarness({ boxes: [{ id: "purpose" }] });
  const field = harness.field("purpose");
  field.value = MAINNET_WIF;
  assert.equal(field.value, MAINNET_WIF);
  const event = harness.dispatch(field, "beforeinput", {
    inputType: "insertText",
    data: XPRV,
    cancelable: true,
  });
  assert.equal(event.defaultPrevented, true);
  assert.equal(field.value, "");
  assert.ok(lockLine(harness, "refusal"));
});

test("a refused paste empties existing text whose scan is unfinished", () => {
  const harness = lockHarness({
    boxes: [{ id: "purpose" }],
  });
  const field = harness.field("purpose");
  const text = shapedDecoyText(300);
  field.value = text;
  assert.equal(field.value, text);
  const event = harness.dispatch(field, "paste", {
    clipboardData: { getData: (kind) => kind === "text/plain" ? MAINNET_WIF : "" },
  });
  assert.equal(event.defaultPrevented, true);
  assert.equal(field.value, "");
  assert.ok(lockLine(harness, "refusal"));
});

test("a refused paste keeps existing clean screened text", () => {
  const harness = lockHarness({ boxes: [{ id: "purpose", value: "existing text" }] });
  const field = harness.field("purpose");
  const event = harness.dispatch(field, "paste", {
    clipboardData: { getData: (kind) => kind === "text/plain" ? MAINNET_WIF : "" },
  });
  assert.equal(event.defaultPrevented, true);
  assert.equal(field.value, "existing text");
  assert.ok(lockLine(harness, "refusal"));
});

for (const type of ["paste", "drop"]) {
  test(`a non-cancelable ${type} refusal empties the screened box`, () => {
    const harness = lockHarness({ boxes: [{ id: "purpose", value: "existing text" }] });
    const field = harness.field("purpose");
    const data = {
      getData(kind) {
        if (type === "paste" && kind === "text/plain") return MAINNET_WIF;
        if (type === "drop" && kind === "text") return MAINNET_WIF;
        return "";
      },
    };
    const event = harness.dispatch(field, type, type === "paste"
      ? { cancelable: false, clipboardData: data }
      : { cancelable: false, dataTransfer: data });
    assert.equal(event.defaultPrevented, false, type);
    assert.equal(field.value, "", type);
    assert.ok(lockLine(harness, "refusal"), type);
  });
}

test("TestEvent only prevents default on cancelable events", () => {
  const cancelable = new TestEvent("paste");
  assert.equal(cancelable.cancelable, true);
  cancelable.preventDefault();
  assert.equal(cancelable.defaultPrevented, true);
  const nonCancelable = new TestEvent("paste", { cancelable: false });
  assert.equal(nonCancelable.cancelable, false);
  nonCancelable.preventDefault();
  assert.equal(nonCancelable.defaultPrevented, false);
});

test("a non-cancelable beforeinput refusal still empties the screened box", () => {
  const harness = lockHarness({ boxes: [{ id: "purpose", value: "existing text" }] });
  const field = harness.field("purpose");
  const event = harness.dispatch(field, "beforeinput", {
    inputType: "insertText",
    data: MAINNET_WIF,
    cancelable: false,
  });
  assert.equal(event.defaultPrevented, false);
  assert.equal(field.value, "");
  assert.ok(lockLine(harness, "refusal"));
});

test("input screening remains the backstop after a refused paste", () => {
  const harness = lockHarness({ boxes: [{ id: "purpose", value: "existing text" }] });
  const field = harness.field("purpose");
  const event = harness.dispatch(field, "paste", {
    clipboardData: { getData: (kind) => kind === "text/plain" ? MAINNET_WIF : "" },
  });
  assert.equal(event.defaultPrevented, true);
  field.value = "existing text " + MAINNET_WIF;
  harness.dispatch(field, "input");
  assert.equal(field.value, "");
  assert.ok(lockLine(harness, "refusal"));
});

test("a split key is caught by input screening after its second half is pasted", () => {
  const first = MAINNET_WIF.slice(0, 26);
  const second = MAINNET_WIF.slice(26);
  const harness = lockHarness({ boxes: [{ id: "purpose", value: first }] });
  const field = harness.field("purpose");
  const event = harness.dispatch(field, "paste", {
    clipboardData: { getData: (kind) => kind === "text/plain" ? second : "" },
  });
  assert.equal(event.defaultPrevented, false);
  assert.equal(field.value, first);
  assert.equal(lockLine(harness, "refusal"), undefined);
  field.value = first + second;
  harness.dispatch(field, "input");
  assert.equal(field.value, "");
  assert.ok(lockLine(harness, "refusal"));
});

test("later key-bearing changes without transfer data end at input screening", () => {
  for (const [label, init] of [
    ["history undo", { inputType: "historyUndo", data: null, cancelable: true }],
    ["history redo", { inputType: "historyRedo", data: null, cancelable: true }],
    ["autofill replacement", { inputType: "insertReplacementText", data: null }],
    ["IME composition", { inputType: "insertCompositionText", data: MAINNET_WIF, cancelable: false }],
  ]) {
    const harness = lockHarness({ boxes: [{ id: "purpose", value: "existing text" }] });
    const field = harness.field("purpose");
    harness.dispatch(field, "beforeinput", init);
    field.value = MAINNET_WIF;
    harness.dispatch(field, "input");
    assert.equal(field.value, "", label);
    assert.ok(lockLine(harness, "refusal"), label);
  }
});

test("a kept-content refusal survives change and is dismissed by a clean edit", () => {
  const harness = lockHarness({ boxes: [{ id: "purpose", value: "existing text" }] });
  const field = harness.field("purpose");
  const event = harness.dispatch(field, "paste", {
    clipboardData: { getData: (kind) => kind === "text/plain" ? MAINNET_WIF : "" },
  });
  assert.equal(event.defaultPrevented, true);
  assert.ok(lockLine(harness, "refusal"));
  harness.dispatch(field, "change");
  assert.ok(lockLine(harness, "refusal"), "the unchanged change dismissed the refusal");
  assert.equal(field.value, "existing text");
  field.value = "ordinary public notes";
  harness.dispatch(field, "input");
  assert.equal(field.value, "ordinary public notes");
  assert.equal(lockLine(harness, "refusal"), undefined);
});

test("a different clean change keeps a kept-content refusal until input", () => {
  const harness = lockHarness({ boxes: [{ id: "purpose", value: "existing text" }] });
  const field = harness.field("purpose");
  const event = harness.dispatch(field, "paste", {
    clipboardData: { getData: (kind) => kind === "text/plain" ? MAINNET_WIF : "" },
  });
  assert.equal(event.defaultPrevented, true);
  assert.equal(field.value, "existing text");
  assert.ok(lockLine(harness, "refusal"));
  field.value = "different clean text";
  harness.dispatch(field, "change");
  assert.ok(lockLine(harness, "refusal"), "a clean change dismissed the refusal");
  assert.equal(field.value, "different clean text");
  harness.dispatch(field, "input");
  assert.equal(lockLine(harness, "refusal"), undefined);
  assert.equal(field.value, "different clean text");
});

test("a clean input with the same kept text dismisses the refusal", () => {
  const harness = lockHarness({ boxes: [{ id: "purpose", value: "existing text" }] });
  const field = harness.field("purpose");
  const event = harness.dispatch(field, "paste", {
    clipboardData: { getData: (kind) => kind === "text/plain" ? MAINNET_WIF : "" },
  });
  assert.equal(event.defaultPrevented, true);
  assert.equal(field.value, "existing text");
  assert.ok(lockLine(harness, "refusal"));
  harness.dispatch(field, "input");
  assert.equal(lockLine(harness, "refusal"), undefined);
  assert.equal(field.value, "existing text");
});

test("a cancelled dialog's empty change keeps the refusal until a clean input", () => {
  const harness = lockHarness({
    boxes: [{ id: "nonce-history-confirm-passphrase", value: "typed passphrase" }],
  });
  const field = harness.field("nonce-history-confirm-passphrase");
  const event = harness.dispatch(field, "paste", {
    clipboardData: { getData: (kind) => kind === "text/plain" ? MAINNET_WIF : "" },
  });
  assert.equal(event.defaultPrevented, true);
  assert.equal(field.value, "typed passphrase");
  assert.ok(lockLine(harness, "refusal"));
  field.value = "";
  harness.dispatch(field, "change");
  assert.ok(lockLine(harness, "refusal"), "the empty change dismissed the refusal");
  assert.equal(field.value, "");
  field.value = "ordinary public notes";
  harness.dispatch(field, "input");
  assert.equal(lockLine(harness, "refusal"), undefined);
  assert.equal(field.value, "ordinary public notes");
});

test("a key-bearing change after a kept-content refusal is still refused", () => {
  const harness = lockHarness({ boxes: [{ id: "purpose", value: "existing text" }] });
  const field = harness.field("purpose");
  const event = harness.dispatch(field, "paste", {
    clipboardData: { getData: (kind) => kind === "text/plain" ? MAINNET_WIF : "" },
  });
  assert.equal(event.defaultPrevented, true);
  assert.equal(field.value, "existing text");
  assert.ok(lockLine(harness, "refusal"));
  field.value = MAINNET_WIF;
  harness.dispatch(field, "change");
  assert.equal(field.value, "");
  assert.ok(lockLine(harness, "refusal"));
});

test("the lock source has no screened refusal text copy", () => {
  assert.equal(appSource.includes("screenedRefusalValue"), false);
});

test("a second refused paste after a clean edit keeps the new content", () => {
  const harness = lockHarness({ boxes: [{ id: "purpose", value: "existing text" }] });
  const field = harness.field("purpose");
  const first = harness.dispatch(field, "paste", {
    clipboardData: { getData: (kind) => kind === "text/plain" ? MAINNET_WIF : "" },
  });
  assert.equal(first.defaultPrevented, true);
  field.value = "ordinary public notes";
  harness.dispatch(field, "input");
  assert.equal(lockLine(harness, "refusal"), undefined);
  const second = harness.dispatch(field, "paste", {
    clipboardData: { getData: (kind) => kind === "text/plain" ? XPRV : "" },
  });
  assert.equal(second.defaultPrevented, true);
  assert.ok(lockLine(harness, "refusal"));
  assert.equal(field.value, "ordinary public notes");
});

const SHORT = MAINNET_WIF.slice(0, -1);
const REFUSAL_NOTE = "send the rest to the shop on Friday, thanks";

for (const [label, earlier] of [
  ["one character short", SHORT],
  ["glued to another Base58 character", `a${MAINNET_WIF}`],
  ["grouped by spaces", SHORT.match(/.{1,10}/g).join(" ")],
  ["grouped by hyphens", SHORT.match(/.{1,13}/g).join("-")],
  ["grouped by zero-width spaces", SHORT.match(/.{1,13}/g).join("\u200B")],
]) {
  test(`a refused paste empties a WIF ${label} that shares a run`, () => {
    const harness = lockHarness({ boxes: [{ id: "purpose" }] });
    const field = harness.field("purpose");
    field.value = earlier;
    harness.dispatch(field, "input");
    assert.equal(field.value, earlier, `${label}: the detector removed the premise`);
    const event = harness.dispatch(field, "paste", {
      clipboardData: { getData: (kind) => kind === "text/plain" ? MAINNET_WIF : "" },
    });
    assert.equal(event.defaultPrevented, true, label);
    assert.equal(field.value, "", label);
    assert.ok(lockLine(harness, "refusal"), label);
  });
}

for (const type of ["paste", "drop", "beforeinput"]) {
  test(`a refused ${type} empties oversized separator-only earlier content`, () => {
    const harness = lockHarness({ boxes: [{ id: "purpose" }] });
    const field = harness.field("purpose");
    const earlier = "!".repeat(65537);
    field.value = earlier;
    harness.dispatch(field, "input");
    assert.equal(field.value, earlier, `${type}: the detector removed the premise`);
    let init;
    if (type === "paste") {
      init = { clipboardData: { getData: (kind) => kind === "text/plain" ? MAINNET_WIF : "" } };
    } else if (type === "drop") {
      init = { dataTransfer: { getData: (kind) => kind === "text" ? MAINNET_WIF : "" } };
    } else {
      init = { inputType: "insertText", data: MAINNET_WIF, cancelable: true };
    }
    const event = harness.dispatch(field, type, init);
    assert.equal(event.defaultPrevented, true, type);
    assert.equal(field.value, "", type);
    assert.ok(lockLine(harness, "refusal"), type);
  });
}

test("a refused oversized paste empties an unrelated clean note", () => {
  const harness = lockHarness({ boxes: [{ id: "purpose" }] });
  const field = harness.field("purpose");
  field.value = REFUSAL_NOTE;
  harness.dispatch(field, "input");
  assert.equal(field.value, REFUSAL_NOTE, "the detector removed the premise");
  const refused = "!".repeat(65537) + " " + MAINNET_WIF;
  const event = harness.dispatch(field, "paste", {
    clipboardData: { getData: (kind) => kind === "text/plain" ? refused : "" },
  });
  assert.equal(event.defaultPrevented, true);
  assert.equal(field.value, "");
  assert.ok(lockLine(harness, "refusal"));
});

test("a refused paste empties oversized alphanumeric earlier content", () => {
  const harness = lockHarness({ boxes: [{ id: "purpose" }] });
  const field = harness.field("purpose");
  const note = REFUSAL_NOTE.replace(/[^0-9A-Za-z]+/g, "");
  // With no separators, the old stripped-length check also empties this control.
  const earlier = note.repeat(Math.ceil(65537 / note.length)).slice(0, 65537);
  assert.equal(earlier.length, 65537);
  field.value = earlier;
  harness.dispatch(field, "input");
  assert.equal(field.value, earlier, "the detector removed the premise");
  const event = harness.dispatch(field, "paste", {
    clipboardData: { getData: (kind) => kind === "text/plain" ? MAINNET_WIF : "" },
  });
  assert.equal(event.defaultPrevented, true);
  assert.equal(field.value, "");
  assert.ok(lockLine(harness, "refusal"));
});

test("a refused paste keeps earlier content at the size limit", () => {
  const harness = lockHarness({ boxes: [{ id: "purpose" }] });
  const field = harness.field("purpose");
  const earlier = REFUSAL_NOTE.padEnd(65536, " ");
  assert.equal(earlier.length, 65536);
  field.value = earlier;
  harness.dispatch(field, "input");
  assert.equal(field.value, earlier, "the detector removed the premise");
  const event = harness.dispatch(field, "paste", {
    clipboardData: { getData: (kind) => kind === "text/plain" ? MAINNET_WIF : "" },
  });
  assert.equal(event.defaultPrevented, true);
  assert.equal(field.value, earlier);
  assert.ok(lockLine(harness, "refusal"));
});

for (const type of ["drop", "beforeinput"]) {
  test(`a refused ${type} empties a short WIF that shares a run`, () => {
    const harness = lockHarness({ boxes: [{ id: "purpose" }] });
    const field = harness.field("purpose");
    field.value = SHORT;
    harness.dispatch(field, "input");
    assert.equal(field.value, SHORT, `${type}: the detector removed the premise`);
    const init = type === "drop"
      ? { dataTransfer: { getData: (kind) => kind === "text" ? MAINNET_WIF : "" } }
      : { inputType: "insertText", data: MAINNET_WIF, cancelable: true };
    const event = harness.dispatch(field, type, init);
    assert.equal(event.defaultPrevented, true, type);
    assert.equal(field.value, "", type);
    assert.ok(lockLine(harness, "refusal"), type);
  });
}

for (const [label, refused] of [
  ["a WIF", MAINNET_WIF],
  ["an XPRV", XPRV],
]) {
  test(`a refused paste of ${label} keeps an unrelated clean note`, () => {
    const harness = lockHarness({ boxes: [{ id: "purpose" }] });
    const field = harness.field("purpose");
    field.value = REFUSAL_NOTE;
    harness.dispatch(field, "input");
    assert.equal(field.value, REFUSAL_NOTE, label);
    const event = harness.dispatch(field, "paste", {
      clipboardData: { getData: (kind) => kind === "text/plain" ? refused : "" },
    });
    assert.equal(event.defaultPrevented, true, label);
    assert.equal(field.value, REFUSAL_NOTE, label);
    assert.ok(lockLine(harness, "refusal"), label);
  });
}

test("an unreadable refused paste empties a clean note", () => {
  const harness = lockHarness({ boxes: [{ id: "purpose" }] });
  const field = harness.field("purpose");
  field.value = REFUSAL_NOTE;
  harness.dispatch(field, "input");
  assert.equal(field.value, REFUSAL_NOTE);
  const event = harness.dispatch(field, "paste", {
    clipboardData: { getData() { throw new Error("transfer unavailable"); } },
  });
  assert.equal(event.defaultPrevented, true);
  assert.equal(field.value, "");
  assert.ok(lockLine(harness, "refusal"));
});

test("long whitespace gaps are read once, so gap-dense text stays fast", () => {
  // 1,500 pieces stay under the 200,000 join steps (each keeps up to 111 joins open).
  const text = Array(1500).fill("5").join("\n".repeat(5000));
  const started = Date.now();
  assert.equal(contains(text, checksumText), false);
  assert.ok(Date.now() - started < 1500, "gap-dense screening was too slow");
  // A split WIF after the gap-dense text is still found.
  assert.equal(contains(`${text}.${MAINNET_WIF.slice(0, 26)}\n\n${MAINNET_WIF.slice(26)}`, checksumText), true);
});
