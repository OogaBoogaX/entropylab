// The expected aggregate values come from the BIP-327 fixture. The small DOM
// below keeps these view tests self-contained; assertions use ids and data-*.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { Address, NETWORK, TEST_NETWORK } from "@scure/btc-signer";
import { keyAggregate } from "@scure/btc-signer/musig2.js";
import { secp256k1 } from "../src/js/secp256k1.js";
import { keyAgg, keySort, plain, taprootOutputKey, xonly } from "../src/js/musig2-verify.js";
import { mountMusig2Check } from "../src/js/musig2-view.js";

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const vectors = JSON.parse(readFileSync(join(root, "test/fixtures/musig2/bip327-key_agg_vectors.json"), "utf8"));
const tweakVectors = JSON.parse(readFileSync(join(root, "test/fixtures/musig2/bip327-tweak_vectors.json"), "utf8"));
const hexToBytes = (hex) => {
  assert.match(hex, /^(?:[0-9a-fA-F]{2})*$/, "fixture hex");
  return Uint8Array.from(hex.match(/../g) ?? [], (byte) => parseInt(byte, 16));
};
const bytesToHex = (bytes) => [...bytes].map((byte) => byte.toString(16).padStart(2, "0")).join("");
const lower = (hex) => hex.toLowerCase();
const taprootAddress = (keys, network = NETWORK) => {
  const aggregate = keyAgg(keys.map(hexToBytes));
  const pubkey = taprootOutputKey(xonly(aggregate), null);
  return Address(network).encode({ type: "tr", pubkey });
};

// Independent BIP-341/BIP-86 oracle: btc-signer supplies the aggregate and
// node:crypto supplies the TapTweak, rather than the view's verification path.
const taggedHash = (tag, bytes) => {
  const tagHash = createHash("sha256").update(tag, "utf8").digest();
  return new Uint8Array(createHash("sha256").update(tagHash).update(tagHash).update(bytes).digest());
};
const bytesToBig = (bytes) => {
  let value = 0n;
  for (const byte of bytes) value = (value << 8n) | BigInt(byte);
  return value;
};
const independentAggregate = (keys, tweaks = [], isXonly = []) => keyAggregate(
  keys.map(hexToBytes),
  tweaks.map((tweak) => hexToBytes(tweak)),
  isXonly,
).aggPublicKey.toBytes(true);
const bip86Address = (keys, tweaks = [], isXonly = []) => {
  const internal = independentAggregate(keys, tweaks, isXonly).slice(1);
  const compressed = new Uint8Array(33);
  compressed[0] = 0x02;
  compressed.set(internal, 1);
  const point = secp256k1.Point.fromBytes(compressed);
  const tweak = bytesToBig(taggedHash("TapTweak", internal));
  const output = tweak === 0n ? point : point.add(secp256k1.Point.BASE.multiply(tweak));
  return Address(NETWORK).encode({ type: "tr", pubkey: output.toBytes(true).slice(1) });
};
const tapTweak = (keys) => bytesToHex(taggedHash(
  "TapTweak",
  independentAggregate(keys).slice(1),
));

class FakeNode {
  constructor(tag, ownerDocument) {
    this.tagName = tag.toUpperCase();
    this.ownerDocument = ownerDocument;
    this.children = [];
    this.attributes = new Map();
    this.parentNode = null;
    this._text = "";
    this._html = "";
    this.value = "";
    this.hidden = false;
    this.listeners = new Map();
  }

  append(...nodes) {
    for (const node of nodes) {
      if (node.parentNode) node.parentNode.removeChild(node);
      this.children.push(node);
      node.parentNode = this;
    }
  }

  appendChild(node) {
    this.append(node);
    return node;
  }

  removeChild(node) {
    const index = this.children.indexOf(node);
    if (index >= 0) this.children.splice(index, 1);
    node.parentNode = null;
    return node;
  }

  replaceChildren(...nodes) {
    for (const child of this.children) child.parentNode = null;
    this.children = [];
    this._text = "";
    this._html = "";
    this.append(...nodes);
  }

  remove() {
    if (this.parentNode) this.parentNode.removeChild(this);
  }

  setAttribute(name, value) {
    const text = String(value);
    this.attributes.set(name, text);
    if (name === "id") this.id = text;
    if (name === "class") this.className = text;
    if (name === "value") this.value = text;
  }

  getAttribute(name) {
    return this.attributes.has(name) ? this.attributes.get(name) : null;
  }

  removeAttribute(name) {
    this.attributes.delete(name);
  }

  addEventListener(type, handler) {
    if (!this.listeners.has(type)) this.listeners.set(type, []);
    this.listeners.get(type).push(handler);
  }

  dispatchEvent(event) {
    const type = typeof event === "string" ? event : event.type;
    for (const handler of this.listeners.get(type) ?? []) handler.call(this, event);
    const handler = this[`on${type}`];
    if (handler) handler.call(this, event);
    return true;
  }

  click() {
    this.dispatchEvent({ type: "click", target: this });
  }

  set textContent(value) {
    for (const child of this.children) child.parentNode = null;
    this.children = [];
    this._text = String(value ?? "");
    this._html = "";
  }

  get textContent() {
    if (this._html) return this._html.replace(/<[^>]*>/g, "");
    return this._text + this.children.map((child) => child.textContent).join("");
  }

  set innerHTML(value) {
    this.textContent = "";
    this._html = String(value ?? "");
  }

  get innerHTML() {
    return this._html;
  }
}

class FakeDocument extends FakeNode {
  constructor() {
    super("document", null);
  }

  createElement(tag) {
    return new FakeNode(tag, this);
  }
}

const walk = (node) => {
  const nodes = [node];
  for (const child of node.children) nodes.push(...walk(child));
  return nodes;
};
const byId = (rootNode, id) => walk(rootNode).find((node) => node.getAttribute("id") === id) ?? null;
const byCheck = (rootNode, name) => {
  const node = walk(rootNode).find((item) => item.getAttribute("data-musig2-check") === name);
  assert.ok(node, `missing ${name} comparison`);
  return node;
};
const byError = (rootNode) => {
  const node = walk(rootNode).find((item) => item.getAttribute("data-musig2-error") === "true");
  assert.ok(node, "missing error");
  return node;
};
const setValue = (node, value) => {
  node.value = value;
  node.dispatchEvent({ type: "input", target: node });
};
const varsTranslator = (text, vars) => `${text}|${JSON.stringify(vars)}`;
const duplicateVars = (rootNode) => walk(rootNode)
  .filter((node) => node.getAttribute("data-musig2-note") === "duplicate")
  .map((node) => JSON.parse(node.textContent.slice(node.textContent.lastIndexOf("|") + 1)));

const setup = (options) => {
  const document = new FakeDocument();
  const host = document.createElement("div");
  const view = mountMusig2Check(host, options);
  const get = (id) => {
    const node = byId(host, id);
    assert.ok(node, `missing #${id}`);
    return node;
  };
  return {
    host,
    view,
    get,
    result: get("musig2-result"),
    keys: get("musig2-keys"),
    expectedKey: get("musig2-expected-key"),
    expectedAddress: get("musig2-expected-address"),
    run: get("musig2-run"),
  };
};

const selectedKeys = (testCase) => testCase.key_indices.map((index) => vectors.pubkeys[index]);

const PLAIN_TWEAK = "00".repeat(31) + "01";
const addViewTweak = (panel, serial, tweak, kind) => {
  panel.get("musig2-add-tweak").click();
  setValue(panel.get(`musig2-tweak-hex-${serial}`), tweak);
  const choice = panel.get(`musig2-tweak-kind-${serial}`);
  choice.value = kind;
  choice.dispatchEvent({ type: "change", target: choice });
};

test("public rows use fieldHtml with translated labels and exact values", () => {
  const testCase = vectors.valid_test_cases[1];
  const keys = selectedKeys(testCase);
  const expectedAggregate = bytesToHex(plain(keyAgg(keys.map(hexToBytes))));
  const expectedAddress = taprootAddress(keys);
  const calls = [];
  const panel = setup({
    translate: (text) => `translated:${text}`,
    fieldHtml: (label, value) => {
      const html = `<span data-field-html="${calls.length}">${label}: ${value}</span>`;
      calls.push({ label, value, html });
      return html;
    },
  });
  setValue(panel.keys, keys.join("\n"));
  panel.get("musig2-order-entered").click();
  panel.run.click();

  const expectedCalls = [
    ...keys.map((key, index) => ({ label: `translated:Participant ${index + 1}`, value: lower(key) })),
    { label: "translated:Calculated aggregate key", value: expectedAggregate },
    { label: "translated:Calculated Taproot address", value: expectedAddress },
  ];
  assert.deepEqual(calls.map(({ label, value }) => ({ label, value })), expectedCalls);

  const participantRows = walk(panel.result).filter((node) => node.getAttribute("data-musig2-participant") !== null);
  assert.equal(participantRows.length, keys.length);
  for (const [index, row] of participantRows.entries()) {
    assert.equal(row.tagName, "DIV");
    assert.equal(row.parentNode, panel.get("musig2-participants"));
    assert.equal(row.innerHTML, calls[index].html);
  }
  const aggregateRow = panel.get("musig2-aggregate");
  assert.equal(aggregateRow.tagName, "DIV");
  assert.equal(aggregateRow.getAttribute("data-musig2-value"), "aggregate");
  assert.equal(aggregateRow.innerHTML, calls[keys.length].html);
  const addressRow = panel.get("musig2-address");
  assert.equal(addressRow.tagName, "DIV");
  assert.equal(addressRow.getAttribute("data-musig2-value"), "address");
  assert.equal(addressRow.innerHTML, calls[keys.length + 1].html);
});

test("the view has one innerHTML assignment for public rows", () => {
  const source = readFileSync(join(root, "src/js/musig2-view.js"), "utf8");
  assert.equal((source.match(/\.innerHTML\s*=/g) ?? []).length, 1);
  assert.match(source, /row\.innerHTML = fieldHtml\(label, value\);/);
});

test("app.js supplies the public field renderer to the MuSig2 view", () => {
  const source = readFileSync(join(root, "src/js/app.js"), "utf8");
  const start = source.indexOf("hodlMusig2Check = module.mountMusig2Check(host, {");
  assert.notEqual(start, -1, "missing MuSig2 mount");
  const end = source.indexOf("});", start);
  assert.notEqual(end, -1, "unterminated MuSig2 mount");
  const binding = source.slice(start, end);
  assert.match(binding, /translate: hodlTText,/);
  assert.match(binding, /network: \(\) => hodlNetworkChoice,/);
  assert.match(binding, /fieldHtml: \(label, value\) => hodlPublicFieldHtml\(label, value\),/);
});

test("the default fieldHtml escapes label markup and uses publicFieldHtml values", () => {
  const keys = selectedKeys(vectors.valid_test_cases[0]);
  const panel = setup({
    translate: (text) => text === "Participant {n}" ? "<b>Participant {n}</b>" : text,
  });
  setValue(panel.keys, keys.join("\n"));
  panel.get("musig2-order-entered").click();
  panel.run.click();

  const row = walk(panel.result).find((node) => node.getAttribute("data-musig2-participant") === "1");
  assert.ok(row, "participant row");
  assert.ok(row.innerHTML.includes("&lt;b&gt;Participant 1&lt;/b&gt;"));
  assert.ok(!row.innerHTML.includes("<b>Participant 1</b>"));
  assert.ok(row.innerHTML.includes("data-copy-group"));
  assert.ok(row.innerHTML.includes("data-public-value"));
  assert.ok(row.innerHTML.includes(lower(keys[0])));
});

test("As entered checks the BIP-327 aggregate and preserves participant order", () => {
  const testCase = vectors.valid_test_cases[1];
  const keys = selectedKeys(testCase);
  const panel = setup();
  setValue(panel.keys, keys.join("\n"));
  panel.get("musig2-order-entered").click();
  setValue(panel.expectedKey, testCase.expected);
  panel.run.click();

  assert.equal(panel.result.getAttribute("data-state"), "checked");
  assert.equal(byCheck(panel.result, "aggregate").getAttribute("data-musig2-state"), "match");
  const participants = walk(panel.result).filter((node) => node.getAttribute("data-musig2-participant") !== null);
  assert.deepEqual(participants.map((node) => node.getAttribute("data-musig2-key")), keys.map(lower));
  assert.deepEqual(participants.map((node) => node.getAttribute("data-musig2-participant")), ["1", "2", "3"]);
});

test("Sorted uses KeySort order and the KeyAgg aggregate", () => {
  const testCase = vectors.valid_test_cases[1];
  const keys = selectedKeys(testCase);
  const sorted = keySort(keys.map(hexToBytes));
  const expectedAggregate = bytesToHex(plain(keyAgg(sorted)));
  const panel = setup();
  setValue(panel.keys, keys.join("\n"));
  panel.run.click();

  const participants = walk(panel.result).filter((node) => node.getAttribute("data-musig2-participant") !== null);
  assert.deepEqual(participants.map((node) => node.getAttribute("data-musig2-key")), sorted.map(bytesToHex));
  assert.ok(panel.get("musig2-aggregate").textContent.includes(expectedAggregate));
});

test("a wrong expected aggregate is a red mismatch, never a match", () => {
  const testCase = vectors.valid_test_cases[1];
  const panel = setup();
  setValue(panel.keys, selectedKeys(testCase).join("\n"));
  panel.get("musig2-order-entered").click();
  setValue(panel.expectedKey, vectors.valid_test_cases[0].expected);
  panel.run.click();

  const mismatch = byCheck(panel.result, "aggregate");
  assert.equal(mismatch.getAttribute("data-musig2-state"), "mismatch");
  assert.ok(mismatch.textContent.includes("Do not sign or fund"));
  const matchStates = walk(panel.result).filter((node) => node.getAttribute("data-musig2-state") === "match");
  assert.equal(matchStates.length, 0);
});

test("a non-key line produces only its line error", () => {
  const panel = setup();
  setValue(panel.keys, `${vectors.pubkeys[0]}\nnot a public key`);
  panel.run.click();

  assert.equal(panel.result.getAttribute("data-state"), "error");
  assert.equal(panel.result.children.length, 1);
  assert.equal(byError(panel.result).getAttribute("data-musig2-error-kind"), "bad-key");
});

test("without targets both comparisons are not checked and the caveats remain", () => {
  const panel = setup();
  setValue(panel.keys, selectedKeys(vectors.valid_test_cases[0]).join("\n"));
  panel.run.click();

  assert.equal(byCheck(panel.result, "aggregate").getAttribute("data-musig2-state"), "not-checked");
  assert.equal(byCheck(panel.result, "address").getAttribute("data-musig2-state"), "not-checked");
  const notes = walk(panel.result).map((node) => node.getAttribute("data-musig2-note"));
  assert.ok(notes.includes("caveat"));
  assert.ok(notes.includes("scope"));
});

test("duplicate notes name the original textarea line numbers", () => {
  const panel = setup({ translate: varsTranslator });
  setValue(panel.keys, [vectors.pubkeys[0], "", vectors.pubkeys[0], vectors.pubkeys[1]].join("\n"));
  panel.run.click();

  assert.deepEqual(duplicateVars(panel.result), [{ a: 1, b: 3 }]);
});

test("each line repeating an earlier key gives one duplicate note", () => {
  const panel = setup({ translate: varsTranslator });
  const [a, b] = vectors.pubkeys;
  setValue(panel.keys, [a, b, a, a].join("\n"));
  panel.run.click();

  assert.deepEqual(duplicateVars(panel.result), [{ a: 1, b: 3 }, { a: 1, b: 4 }]);
});

test("one repeated key line gives one duplicate note", () => {
  const panel = setup({ translate: varsTranslator });
  const [a, b] = vectors.pubkeys;
  setValue(panel.keys, [a, b, a].join("\n"));
  panel.run.click();

  assert.deepEqual(duplicateVars(panel.result), [{ a: 1, b: 3 }]);
});

test("a matching expected Taproot address is a match", () => {
  const testCase = vectors.valid_test_cases[0];
  const keys = selectedKeys(testCase);
  const panel = setup();
  setValue(panel.keys, keys.join("\n"));
  panel.get("musig2-order-entered").click();
  setValue(panel.expectedAddress, taprootAddress(keys));
  panel.run.click();

  assert.equal(panel.result.getAttribute("data-state"), "checked");
  assert.equal(byCheck(panel.result, "address").getAttribute("data-musig2-state"), "match");
});

test("a one-character address change is refused as invalid", () => {
  const keys = selectedKeys(vectors.valid_test_cases[0]);
  const expected = taprootAddress(keys);
  const invalid = expected.slice(0, -1) + (expected.endsWith("q") ? "p" : "q");
  const panel = setup();
  setValue(panel.keys, keys.join("\n"));
  panel.get("musig2-order-entered").click();
  setValue(panel.expectedAddress, invalid);
  panel.run.click();

  assert.equal(panel.result.getAttribute("data-state"), "error");
  assert.equal(panel.result.children.length, 1);
  assert.equal(byError(panel.result).getAttribute("data-musig2-error-kind"), "address-invalid");
});

test("an address made from a different key set is a mismatch", () => {
  const keys = selectedKeys(vectors.valid_test_cases[0]);
  const otherAddress = taprootAddress(selectedKeys(vectors.valid_test_cases[2]));
  const panel = setup();
  setValue(panel.keys, keys.join("\n"));
  panel.get("musig2-order-entered").click();
  setValue(panel.expectedAddress, otherAddress);
  panel.run.click();

  assert.equal(panel.result.getAttribute("data-state"), "checked");
  assert.equal(byCheck(panel.result, "address").getAttribute("data-musig2-state"), "mismatch");
});

test("plain and x-only tweaks reproduce the BIP-327 aggregate", () => {
  // This vector applies a plain tweak followed by an x-only tweak. Its
  // fixture `expected` is a signature, not the tweaked aggregate, so the
  // independent btc-signer implementation supplies the aggregate oracle.
  const testCase = tweakVectors.valid_test_cases[2];
  const keys = testCase.key_indices.map((index) => tweakVectors.pubkeys[index]);
  const expectedAggregate = bytesToHex(keyAggregate(
    keys.map(hexToBytes),
    testCase.tweak_indices.map((index) => hexToBytes(tweakVectors.tweaks[index])),
    testCase.is_xonly.map(Boolean),
  ).aggPublicKey.toBytes(true));
  const panel = setup();
  setValue(panel.keys, keys.join("\n"));
  panel.get("musig2-order-entered").click();
  for (const [index, tweakIndex] of testCase.tweak_indices.entries()) {
    panel.get("musig2-add-tweak").click();
    const serial = index + 1;
    setValue(panel.get(`musig2-tweak-hex-${serial}`), tweakVectors.tweaks[tweakIndex]);
    const kind = panel.get(`musig2-tweak-kind-${serial}`);
    kind.value = testCase.is_xonly[index] ? "xonly" : "plain";
    kind.dispatchEvent({ type: "change", target: kind });
  }
  panel.run.click();

  assert.equal(panel.result.getAttribute("data-state"), "checked");
  const aggregate = panel.get("musig2-aggregate").textContent.match(/0[23][0-9a-f]{64}/)?.[0];
  assert.ok(aggregate, "compressed aggregate hex");
  assert.equal(aggregate, expectedAggregate);
});

for (const [description, kinds] of [
  ["one X-only tweak", ["xonly"]],
  ["X-only followed by plain", ["xonly", "plain"]],
  ["plain followed by X-only", ["plain", "xonly"]],
]) {
  test(`an X-only tweak suppresses the address check: ${description}`, () => {
    const keys = selectedKeys(vectors.valid_test_cases[0]);
    const expectedAddress = bip86Address(keys);
    const xonlyTweak = tapTweak(keys);
    const panel = setup();
    setValue(panel.keys, keys.join("\n"));
    panel.get("musig2-order-entered").click();
    for (const [index, kind] of kinds.entries()) {
      addViewTweak(panel, index + 1, kind === "xonly" ? xonlyTweak : PLAIN_TWEAK, kind);
    }
    setValue(panel.expectedAddress, expectedAddress);
    panel.run.click();

    assert.equal(panel.result.getAttribute("data-state"), "checked");
    const addressStates = walk(panel.result)
      .filter((node) => node.getAttribute("data-musig2-check") === "address")
      .map((node) => node.getAttribute("data-musig2-state"));
    assert.deepEqual(addressStates, ["not-checked"]);
    const addressCheck = byCheck(panel.result, "address");
    assert.ok(addressCheck.textContent.includes("Not checked"));

    const addressRow = panel.get("musig2-address");
    assert.equal(addressRow.tagName, "P");
    assert.equal(addressRow.getAttribute("data-musig2-value"), "address");
    assert.equal(addressRow.getAttribute("data-musig2-address"), "not-checked");
    assert.ok(addressRow.textContent.includes("Not checked"));
    assert.ok(!addressRow.innerHTML.includes("data-copy-group"));
    assert.ok(!addressRow.innerHTML.includes("data-public-value"));
    assert.ok(!panel.result.textContent.includes("bc1p"));
    assert.equal(
      panel.get("musig2-aggregate").getAttribute("data-musig2-label"),
      "aggregate-tweaked",
    );
  });
}

test("plain tweaks keep the public address row and address match", () => {
  const keys = selectedKeys(vectors.valid_test_cases[0]);
  const expectedAddress = bip86Address(keys, [PLAIN_TWEAK], [false]);
  const panel = setup();
  setValue(panel.keys, keys.join("\n"));
  panel.get("musig2-order-entered").click();
  addViewTweak(panel, 1, PLAIN_TWEAK, "plain");
  setValue(panel.expectedAddress, expectedAddress);
  panel.run.click();

  assert.equal(panel.result.getAttribute("data-state"), "checked");
  const addressRow = panel.get("musig2-address");
  assert.equal(addressRow.tagName, "DIV");
  assert.equal(addressRow.getAttribute("data-musig2-value"), "address");
  assert.equal(addressRow.getAttribute("data-musig2-address"), null);
  assert.ok(addressRow.textContent.includes(expectedAddress));
  assert.equal(byCheck(panel.result, "address").getAttribute("data-musig2-state"), "match");
});

test("an X-only tweak still refuses an expected address that does not decode", () => {
  const keys = selectedKeys(vectors.valid_test_cases[0]);
  const expectedAddress = bip86Address(keys);
  const invalid = expectedAddress.slice(0, -1) + (expectedAddress.endsWith("q") ? "p" : "q");
  const panel = setup();
  setValue(panel.keys, keys.join("\n"));
  panel.get("musig2-order-entered").click();
  addViewTweak(panel, 1, tapTweak(keys), "xonly");
  setValue(panel.expectedAddress, invalid);
  panel.run.click();

  assert.equal(panel.result.getAttribute("data-state"), "error");
  assert.equal(panel.result.children.length, 1);
  assert.equal(byError(panel.result).getAttribute("data-musig2-error-kind"), "address-invalid");
});

test("the aggregate label hook records whether tweaks were applied", () => {
  const keys = selectedKeys(vectors.valid_test_cases[0]);
  const panel = setup();
  setValue(panel.keys, keys.join("\n"));
  panel.get("musig2-order-entered").click();
  panel.run.click();

  assert.equal(panel.result.getAttribute("data-state"), "checked");
  assert.equal(panel.get("musig2-aggregate").getAttribute("data-musig2-label"), "aggregate");

  addViewTweak(panel, 1, PLAIN_TWEAK, "plain");
  panel.run.click();

  assert.equal(panel.result.getAttribute("data-state"), "checked");
  assert.equal(
    panel.get("musig2-aggregate").getAttribute("data-musig2-label"),
    "aggregate-tweaked",
  );
});

test("a testnet expected address is refused on mainnet", () => {
  const keys = selectedKeys(vectors.valid_test_cases[0]);
  const panel = setup();
  setValue(panel.keys, keys.join("\n"));
  setValue(panel.expectedAddress, taprootAddress(keys, TEST_NETWORK));
  panel.run.click();

  assert.equal(panel.result.getAttribute("data-state"), "error");
  assert.equal(panel.result.children.length, 1);
  assert.equal(byError(panel.result).getAttribute("data-musig2-error-kind"), "address-other-network");
});

test("more than 100 non-blank key lines are refused before key decoding", () => {
  const panel = setup();
  // These pass the hexadecimal shape check but are not curve points. Reaching
  // point decoding would therefore produce the line-1 error instead.
  const invalidPoint = `02${"ff".repeat(32)}`;
  setValue(panel.keys, Array.from({ length: 101 }, () => invalidPoint).join("\n\n"));
  panel.run.click();

  assert.equal(panel.result.getAttribute("data-state"), "error");
  assert.equal(panel.result.children.length, 1);
  assert.equal(byError(panel.result).getAttribute("data-musig2-error-kind"), "too-many-keys");
});

test("a bc1q P2WPKH expected address is refused as not Taproot", () => {
  const panel = setup();
  setValue(panel.keys, selectedKeys(vectors.valid_test_cases[0]).join("\n"));
  // BIP-173's valid mainnet P2WPKH example is not a Taproot address.
  setValue(panel.expectedAddress, "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4");
  panel.run.click();

  assert.equal(panel.result.getAttribute("data-state"), "error");
  assert.equal(panel.result.children.length, 1);
  assert.equal(byError(panel.result).getAttribute("data-musig2-error-kind"), "address-not-taproot");
});

test("a 65-character expected aggregate key is refused", () => {
  const panel = setup();
  setValue(panel.keys, selectedKeys(vectors.valid_test_cases[0]).join("\n"));
  setValue(panel.expectedKey, "a".repeat(65));
  panel.run.click();

  assert.equal(panel.result.getAttribute("data-state"), "error");
  assert.equal(panel.result.children.length, 1);
  assert.equal(byError(panel.result).getAttribute("data-musig2-error-kind"), "bad-expected-key");
});

test("a network option returning liquid is refused", () => {
  const panel = setup({ network: () => "liquid" });
  setValue(panel.keys, selectedKeys(vectors.valid_test_cases[0]).join("\n"));
  panel.run.click();

  assert.equal(panel.result.getAttribute("data-state"), "error");
  assert.equal(panel.result.children.length, 1);
  assert.equal(byError(panel.result).getAttribute("data-musig2-error-kind"), "unknown-network");
});

test("an unexpected failure hides internal error text", () => {
  const internalMessage = "network option failed with internal details";
  const panel = setup({
    network: () => {
      throw new Error(internalMessage);
    },
  });
  setValue(panel.keys, selectedKeys(vectors.valid_test_cases[0]).join("\n"));
  panel.run.click();

  assert.equal(panel.result.getAttribute("data-state"), "error");
  assert.equal(panel.result.children.length, 1);
  const error = byError(panel.result);
  assert.equal(error.getAttribute("data-musig2-error-kind"), "unexpected");
  assert.ok(!error.textContent.includes(internalMessage));
});

test("a network change clears the result", () => {
  const panel = setup();
  setValue(panel.keys, selectedKeys(vectors.valid_test_cases[0]).join("\n"));
  panel.run.click();
  assert.equal(panel.result.getAttribute("data-state"), "checked");

  panel.host.ownerDocument.dispatchEvent({ type: "hodl:network-default" });

  assert.equal(panel.result.getAttribute("data-state"), "empty");
  assert.equal(panel.result.textContent, "");
});

test("editing clears the result and clear() empties every input", () => {
  const panel = setup();
  setValue(panel.keys, selectedKeys(vectors.valid_test_cases[0]).join("\n"));
  panel.run.click();
  assert.notEqual(panel.result.textContent, "");

  setValue(panel.keys, `${panel.keys.value}\n`);
  assert.equal(panel.result.textContent, "");
  assert.equal(panel.result.getAttribute("data-state"), "empty");

  setValue(panel.keys, vectors.pubkeys[0]);
  setValue(panel.expectedKey, "abcd");
  setValue(panel.expectedAddress, "not an address");
  panel.get("musig2-add-tweak").click();
  setValue(panel.get("musig2-tweak-hex-1"), "00".repeat(32));
  panel.view.clear();

  assert.equal(panel.keys.value, "");
  assert.equal(panel.expectedKey.value, "");
  assert.equal(panel.expectedAddress.value, "");
  assert.equal(byId(panel.host, "musig2-tweak-hex-1"), null);
  assert.equal(panel.result.textContent, "");
  assert.equal(panel.result.getAttribute("data-state"), "empty");
});
