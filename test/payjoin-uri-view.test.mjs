import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import { mountPayjoinUri } from "../src/js/payjoin-uri-view.js";
import { secp256k1Ready } from "../src/js/secp256k1.js";

await secp256k1Ready;

// BIP 77's example. The expected decoded values are the hand-decoded values
// already pinned by test/payjoin-uri.test.mjs, not values produced by the view.
const BIP77_EXAMPLE =
  "bitcoin:tb1q6q6de88mj8qkg0q5lupmpfexwnqjsr4d2gvx2p?amount=0.00666666&pjos=0&pj=HTTPS://PAYJO.IN/TXJCGKTKXLUUZ%23EX1WKV8CEC-OH1QYPM59NK2LXXS4890SUAXXYT25Z2VAPHP0X7YEYCJXGWAG6UG9ZU6NQ-RK1Q0DJS3VVDXWQQTLQ8022QGXSX7ML9PHZ6EDSF6AKEWQG758JPS2EV";

const ADDRESS = "tb1q6q6de88mj8qkg0q5lupmpfexwnqjsr4d2gvx2p";
const OHTTP_KEY = "03ba167657cc6854e57c39d3188b5504a674370bcde264989190eea35c4145cd4c";
const RECEIVER_KEY = "03db28458c699c002fe03bd4a020d037b7f286e2d65b04ebb6cb808f50f20c1596";

class FakeNode {
  constructor(ownerDocument, tag) {
    this.ownerDocument = ownerDocument;
    this.tagName = tag.toUpperCase();
    this.children = [];
    this.parentNode = null;
    this.attributes = {};
    this.listeners = new Map();
    this.id = "";
    this.className = "";
    this.value = "";
    this.hidden = false;
    this._text = "";
  }

  append(...nodes) {
    for (const node of nodes) {
      node.parentNode = this;
      this.children.push(node);
    }
  }

  appendChild(node) {
    this.append(node);
    return node;
  }

  replaceChildren(...nodes) {
    for (const child of this.children) child.parentNode = null;
    this.children = [];
    this._text = "";
    this.append(...nodes);
  }

  contains(node) {
    return node === this || this.children.some((child) => child.contains(node));
  }

  set textContent(value) {
    this._text = String(value);
    this.children = [];
  }

  get textContent() {
    return this._text + this.children.map((child) => child.textContent).join("");
  }

  set innerHTML(value) {
    parseHtml(this, String(value));
  }

  setAttribute(name, value) {
    const text = String(value);
    this.attributes[name] = text;
    if (name === "id") this.id = text;
    if (name === "class") this.className = text;
  }

  getAttribute(name) {
    return Object.prototype.hasOwnProperty.call(this.attributes, name) ? this.attributes[name] : null;
  }

  addEventListener(type, listener) {
    if (!this.listeners.has(type)) this.listeners.set(type, []);
    this.listeners.get(type).push(listener);
  }

  dispatchEvent(event) {
    event.target = this;
    for (const listener of this.listeners.get(event.type) ?? []) listener.call(this, event);
    return true;
  }
}

class FakeDocument {
  createElement(tag) {
    return new FakeNode(this, tag);
  }
}

function decodeHtml(text) {
  const named = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'" };
  return text.replace(/&(?:#(\d+)|#x([\da-f]+)|([a-z]+));/gi, (match, decimal, hex, name) => {
    if (decimal) return String.fromCodePoint(Number(decimal));
    if (hex) return String.fromCodePoint(parseInt(hex, 16));
    return named[name.toLowerCase()] ?? match;
  });
}

function appendHtmlText(parent, text) {
  if (!text) return;
  const node = parent.ownerDocument.createElement("#text");
  node.textContent = decodeHtml(text);
  parent.appendChild(node);
}

// Enough HTML parsing for the trusted public-field builder, including the
// browser's distinction between escaped text and a markup-looking element.
function parseHtml(host, html) {
  host.replaceChildren();
  const stack = [host];
  const voidTags = new Set(["area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr"]);
  const tokens = html.match(/<[^>]*>|[^<]+/g) ?? [];
  for (const token of tokens) {
    if (!token.startsWith("<")) {
      appendHtmlText(stack[stack.length - 1], token);
      continue;
    }
    const closing = token.match(/^<\/\s*([^\s>]+)\s*>$/);
    if (closing) {
      const index = stack.map((node) => node.tagName).lastIndexOf(closing[1].toUpperCase());
      if (index > 0) stack.length = index;
      continue;
    }
    const opening = token.match(/^<\s*([a-z][\w:-]*)([\s\S]*?)\/?\s*>$/i);
    if (!opening) {
      appendHtmlText(stack[stack.length - 1], token);
      continue;
    }
    const element = host.ownerDocument.createElement(opening[1]);
    for (const match of opening[2].matchAll(/([^\s=/>]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+)))?/g)) {
      element.setAttribute(match[1], decodeHtml(match[2] ?? match[3] ?? match[4] ?? ""));
    }
    stack[stack.length - 1].appendChild(element);
    if (!token.endsWith("/>") && !voidTags.has(opening[1].toLowerCase())) stack.push(element);
  }
}

function descendants(node) {
  return [node, ...node.children.flatMap(descendants)];
}

function byId(host, id) {
  const node = descendants(host).find((candidate) => candidate.id === id);
  assert.ok(node, `missing #${id}`);
  return node;
}

function rows(host) {
  return descendants(host)
    .filter((node) => node.getAttribute("data-payjoin-row") !== null)
    .map((row) => {
      const publicValue = descendants(row).find((node) => node.getAttribute("data-public-value") !== null) ?? null;
      const paragraphs = row.children.filter((child) => child.tagName === "P");
      const dd = row.children.find((child) => child.tagName === "DD");
      const value = publicValue?.textContent ?? paragraphs[1]?.textContent ?? dd?.textContent;
      assert.notEqual(value, undefined, "each row has one value");
      return {
        key: row.getAttribute("data-payjoin-row"),
        value,
        publicValue,
        node: row,
      };
    });
}

function notes(host) {
  return descendants(host)
    .filter((node) => node.getAttribute("data-payjoin-note") !== null)
    .map((node) => ({ key: node.getAttribute("data-payjoin-note"), text: node.textContent, node }));
}

function makeFakeTimers() {
  let nextId = 0;
  const pending = new Map();
  return {
    pending,
    setTimeout(callback, delay) {
      const id = ++nextId;
      pending.set(id, { callback, delay });
      return id;
    },
    clearTimeout(id) {
      pending.delete(id);
    },
    fire(id) {
      const timer = pending.get(id);
      assert.ok(timer, "timer is still pending");
      pending.delete(id);
      timer.callback();
    },
  };
}

function mountView(at = 1736218740) {
  const document = new FakeDocument();
  const host = document.createElement("div");
  const clock = { now: at };
  const timers = makeFakeTimers();
  document.defaultView = timers;
  const view = mountPayjoinUri(host, { now: () => clock.now });
  return { host, view, clock, timers };
}

async function decode(host, text) {
  byId(host, "payjoin-uri-text").value = text;
  await byId(host, "payjoin-uri-decode").onclick();
}

test("the BIP-77 example shows the decided rows and values", async () => {
  const { host } = mountView();
  await decode(host, BIP77_EXAMPLE);
  const shown = rows(host);
  assert.deepEqual(shown.map(({ key }) => key), [
    "version",
    "address",
    "network",
    "amount",
    "pjos",
    "expiry",
    "endpoint",
    "mailbox",
    "receiver-key",
    "ohttp-key",
  ]);
  const values = Object.fromEntries(shown.map((row) => [row.key, row.value]));
  assert.equal(byId(host, "payjoin-uri-rows").getAttribute("data-payjoin-uri"), "version-2");
  assert.equal(values.address, ADDRESS);
  assert.equal(values.network, "testnet");
  assert.match(values.amount, /^0\.00666666/);
  assert.match(values.pjos, /pjos=0/);
  assert.equal(values.endpoint, "https://payjo.in");
  assert.equal(values.mailbox, "TXJCGKTKXLUUZ");
  assert.equal(values["receiver-key"], RECEIVER_KEY);
  assert.equal(values["ohttp-key"], OHTTP_KEY);
  assert.equal(byId(host, "payjoin-uri-result").getAttribute("data-state"), "decoded");
  const shownNotes = notes(host);
  assert.equal(shownNotes.some((note) => note.key === "output-substitution"), false);
  assert.equal(shownNotes[shownNotes.length - 1].key, "decoded-only");
  assert.equal(shownNotes[shownNotes.length - 1].node.getAttribute("data-payjoin-uri"), "decoded-only");
});

test("typed or pasted private material is cleared and refused before decoding", async () => {
  const wif = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn";
  const phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
  const inputs = [
    `bitcoin:${ADDRESS}?pj=https://example.com/pj?note=${phrase}`,
    `bitcoin:${ADDRESS}?pjos=0&pj=${encodeURIComponent("https://evil.com/pj?x=" + wif)}`,
    `bitcoin:${ADDRESS}?pjos=0&pj=${encodeURIComponent("https://evil.com/pj?x=" + phrase)}`,
    wif,
  ];
  for (const input of inputs) {
    const { host, timers } = mountView();
    await decode(host, BIP77_EXAMPLE);
    assert.equal(timers.pending.size, 1);
    await decode(host, input);

    assert.equal(byId(host, "payjoin-uri-text").value, "");
    const result = byId(host, "payjoin-uri-result");
    assert.equal(result.getAttribute("data-state"), "error");
    assert.equal(result.children.length, 1);
    const shownNotes = notes(host);
    assert.equal(shownNotes.length, 1);
    assert.equal(shownNotes[0].key, "private-key");
    assert.equal(shownNotes[0].node.getAttribute("data-payjoin-uri"), "private-key");
    assert.equal(rows(host).length, 0);
    assert.equal(descendants(host).some((node) => node.getAttribute("data-public-copy") !== null), false);
    assert.equal(timers.pending.size, 0);
  }
});

test("wrong-kind text carrying a near-seed is cleared before decoding", async () => {
  const phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
  const input = `bitcoin:${ADDRESS}?pj=https://example.com/pj?note=${phrase}.`;
  const { host, timers } = mountView();
  await decode(host, BIP77_EXAMPLE);
  assert.equal(timers.pending.size, 1);
  await decode(host, input);

  assert.equal(byId(host, "payjoin-uri-text").value, "");
  const result = byId(host, "payjoin-uri-result");
  assert.equal(result.getAttribute("data-state"), "error");
  assert.equal(result.children.length, 1);
  const shownNotes = notes(host);
  assert.equal(shownNotes.length, 1);
  assert.equal(shownNotes[0].key, "wrong-kind");
  assert.equal(shownNotes[0].node.getAttribute("data-payjoin-uri"), "wrong-kind");
  assert.equal(rows(host).length, 0);
  assert.equal(descendants(host).some((node) => node.getAttribute("data-public-copy") !== null), false);
  assert.equal(result.textContent.includes(phrase), false);
  assert.equal(result.textContent.includes(input), false);
  assert.equal(timers.pending.size, 0);
});

test("over-long text is cleared and refused before decoding, even with a seed in pj", async () => {
  const phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
  const padding = `&x=${"a".repeat(16400)}`;
  const inputs = [
    `${BIP77_EXAMPLE}${padding}`,
    `bitcoin:${ADDRESS}?pjos=0&pj=${encodeURIComponent("https://evil.com/pj?x=" + phrase)}${padding}`,
  ];
  for (const input of inputs) {
    const { host } = mountView();
    await decode(host, input);

    assert.equal(byId(host, "payjoin-uri-text").value, "");
    const result = byId(host, "payjoin-uri-result");
    assert.equal(result.getAttribute("data-state"), "error");
    assert.equal(result.children.length, 1);
    const shownNotes = notes(host);
    assert.equal(shownNotes.length, 1);
    assert.equal(shownNotes[0].key, "too-long");
    assert.equal(shownNotes[0].node.getAttribute("data-payjoin-uri"), "too-long");
    assert.equal(rows(host).length, 0);
    assert.equal(descendants(host).some((node) => node.getAttribute("data-public-copy") !== null), false);
  }

  const { host } = mountView();
  await decode(host, BIP77_EXAMPLE);
  assert.equal(byId(host, "payjoin-uri-result").getAttribute("data-state"), "decoded");
});

test("public v1 and v2 URIs still decode with private material screening", async () => {
  const v1 = mountView();
  await decode(v1.host, `bitcoin:${ADDRESS}?pjos=0&pj=${encodeURIComponent("https://example.com/pj")}`);
  assert.equal(byId(v1.host, "payjoin-uri-result").getAttribute("data-state"), "decoded");
  assert.equal(byId(v1.host, "payjoin-uri-rows").getAttribute("data-payjoin-uri"), "version-1");

  const v2 = mountView();
  await decode(v2.host, BIP77_EXAMPLE);
  assert.equal(byId(v2.host, "payjoin-uri-result").getAttribute("data-state"), "decoded");
  assert.equal(byId(v2.host, "payjoin-uri-rows").getAttribute("data-payjoin-uri"), "version-2");
});

test("code rows use public readouts and prose rows use plain paragraphs", async () => {
  const { host } = mountView();
  await decode(host, BIP77_EXAMPLE);
  const shown = rows(host);
  for (const key of ["address", "endpoint", "mailbox", "receiver-key", "ohttp-key"]) {
    const row = shown.find((candidate) => candidate.key === key);
    assert.ok(row?.publicValue, `${key} has a public readout`);
    assert.equal(row.publicValue.textContent, row.value);
  }
  for (const key of ["version", "network", "amount", "pjos", "expiry"]) {
    const row = shown.find((candidate) => candidate.key === key);
    assert.ok(row);
    assert.equal(row.publicValue, null);
    assert.deepEqual(row.node.children.map((child) => child.tagName), ["P", "P"]);
  }
});

test("a missing address has no public readout or copy control, while a present address keeps both", async () => {
  const pj = encodeURIComponent("https://example.com/pj");
  const withoutAddress = mountView();
  await decode(withoutAddress.host, `bitcoin:?pj=${pj}`);
  const missing = rows(withoutAddress.host).find((row) => row.key === "address");
  assert.ok(missing);
  assert.equal(missing.publicValue, null);
  assert.deepEqual(missing.node.children.map((child) => child.tagName), ["P", "P"]);
  assert.equal(descendants(missing.node).some((node) => node.getAttribute("data-public-copy") !== null), false);

  const withAddress = mountView();
  await decode(withAddress.host, `bitcoin:${ADDRESS}?pj=${pj}`);
  const present = rows(withAddress.host).find((row) => row.key === "address");
  assert.ok(present?.publicValue);
  assert.equal(present.value, ADDRESS);
  assert.ok(descendants(present.node).some((node) => node.getAttribute("data-public-copy") !== null));
});

test("absent pjos means allowed by default and shows the substitution warning", async () => {
  const { host } = mountView();
  await decode(host, BIP77_EXAMPLE.replace("&pjos=0", ""));
  const substitution = rows(host).find((row) => row.key === "pjos");
  assert.ok(substitution);
  assert.notEqual(substitution.value, "");
  const warning = notes(host).find((note) => note.key === "output-substitution");
  assert.ok(warning);
  const shownNotes = notes(host);
  assert.equal(shownNotes[shownNotes.length - 1].key, "decoded-only");
});

test("a URI endpoint carrying markup-like characters never creates an element", async () => {
  const { host } = mountView();
  const endpointText = "https://example.com/<img src=x>";
  await decode(host, `bitcoin:${ADDRESS}?pj=${encodeURIComponent(endpointText)}`);
  const endpoint = rows(host).find((row) => row.key === "endpoint");
  assert.ok(endpoint?.publicValue);
  // A decoder may retain the supplied URL or apply the URL Standard's
  // normalization; neither result may be parsed as markup.
  assert.ok([endpointText, new URL(endpointText).href].includes(endpoint.value));
  assert.equal(descendants(endpoint.node).some((node) => node.tagName === "IMG"), false);
});

test("a missing code value renders its translated placeholder as plain text", async () => {
  const document = new FakeDocument();
  const host = document.createElement("div");
  mountPayjoinUri(host, {
    translate: () => "<img src=x>",
  });
  await decode(host, `bitcoin:?pj=${encodeURIComponent("https://example.com/pj")}`);
  const address = rows(host).find((row) => row.key === "address");
  assert.ok(address);
  assert.equal(address.publicValue, null);
  assert.deepEqual(address.node.children.map((child) => child.tagName), ["P", "P"]);
  assert.equal(address.value, "<img src=x>");
  assert.equal(descendants(address.node).some((node) => node.tagName === "IMG"), false);
});

test("text that is not a bitcoin request is cleared and refused before decoding", async () => {
  const { host } = mountView();
  const input = "https://example.com/pj";
  await decode(host, input);
  assert.equal(byId(host, "payjoin-uri-text").value, "");
  const result = byId(host, "payjoin-uri-result");
  assert.equal(result.children.length, 1);
  assert.equal(rows(host).length, 0);
  const shownNotes = notes(host);
  assert.equal(shownNotes.length, 1);
  assert.equal(shownNotes[0].key, "wrong-kind");
  assert.equal(shownNotes[0].node.getAttribute("data-payjoin-uri"), "wrong-kind");
  assert.equal(result.getAttribute("data-state"), "error");
  assert.equal(result.textContent.includes(input), false);
});

test("decoding an empty field keeps the existing decode error", async () => {
  const { host } = mountView();
  await decode(host, "");
  assert.equal(byId(host, "payjoin-uri-text").value, "");
  const result = byId(host, "payjoin-uri-result");
  assert.equal(result.getAttribute("data-state"), "error");
  assert.equal(result.children.length, 1);
  assert.equal(rows(host).length, 0);
  const shownNotes = notes(host);
  assert.equal(shownNotes.length, 1);
  assert.equal(shownNotes[0].key, "decode-error");
});

test("an expired request shows its UTC expiry and the expired warning", async () => {
  const { host } = mountView(1736218742);
  await decode(host, BIP77_EXAMPLE);
  const expiry = rows(host).find((row) => row.key === "expiry");
  // EX is 1736218741, independently 2025-01-07 02:59:01 UTC.
  assert.match(expiry.value, /2025-01-07 02:59/);
  const warning = notes(host).find((note) => note.key === "expired");
  assert.ok(warning);
  assert.equal(warning.node.getAttribute("data-payjoin-uri"), "expired");
});

test("re-rendering recomputes expiry from the current clock", async () => {
  const { host, view, clock } = mountView();
  await decode(host, BIP77_EXAMPLE);
  let expiry = rows(host).find((row) => row.key === "expiry");
  assert.match(expiry.value, /^1\D/);
  assert.match(expiry.value, /2025-01-07 02:59/);
  assert.equal(notes(host).some((note) => note.key === "expired"), false);

  clock.now = 1736218742;
  view.retranslate();

  expiry = rows(host).find((row) => row.key === "expiry");
  assert.match(expiry.value, /2025-01-07 02:59/);
  const warning = notes(host).find((note) => note.key === "expired");
  assert.ok(warning);
  assert.equal(warning.node.getAttribute("data-payjoin-uri"), "expired");
});

test("one expiry timer re-renders, is replaced on decode, and is cancelled on Clear", async () => {
  const { host, view, clock, timers } = mountView();
  await decode(host, BIP77_EXAMPLE);
  assert.equal(timers.pending.size, 1);
  const [first] = timers.pending.keys();

  await decode(host, BIP77_EXAMPLE);
  assert.equal(timers.pending.size, 1);
  assert.equal(timers.pending.has(first), false);
  const [second] = timers.pending.keys();
  assert.equal(timers.pending.get(second).delay, 2000);

  clock.now = 1736218742;
  timers.fire(second);
  assert.equal(timers.pending.size, 0);
  const expiry = rows(host).find((row) => row.key === "expiry");
  assert.ok(expiry);
  assert.match(expiry.value, /2025-01-07 02:59/);
  assert.ok(notes(host).some((note) => note.key === "expired"));

  clock.now = 1736218740;
  await decode(host, BIP77_EXAMPLE);
  assert.equal(timers.pending.size, 1);
  view.clear();
  assert.equal(timers.pending.size, 0);
});

test("an expiry more than 24 hours away re-arms daily and expires on the clock", async () => {
  // EX is 1736218741, independently 2025-01-07 02:59:01 UTC.
  const start = 1736218741 - 3 * 86400;
  const { host, view, clock, timers } = mountView(start);
  await decode(host, BIP77_EXAMPLE);
  assert.ok(rows(host).some((row) => row.key === "expiry"));
  assert.equal(notes(host).some((note) => note.key === "expired"), false);
  assert.equal(timers.pending.size, 1);
  const [first] = timers.pending.keys();
  assert.equal(timers.pending.get(first).delay, 24 * 60 * 60 * 1000);

  clock.now = start + 86400;
  timers.fire(first);
  assert.equal(notes(host).some((note) => note.key === "expired"), false);
  assert.equal(timers.pending.size, 1);
  const [second] = timers.pending.keys();
  assert.notEqual(second, first);
  assert.equal(timers.pending.get(second).delay, 24 * 60 * 60 * 1000);

  clock.now = 1736218742;
  timers.fire(second);
  assert.equal(timers.pending.size, 0);
  assert.ok(notes(host).some((note) => note.key === "expired"));
  assert.equal(byId(host, "payjoin-uri-result").getAttribute("data-state"), "decoded");

  clock.now = start;
  await decode(host, BIP77_EXAMPLE);
  assert.equal(timers.pending.size, 1);
  view.clear();
  assert.equal(timers.pending.size, 0);
  assert.equal(byId(host, "payjoin-uri-result").getAttribute("data-state"), "empty");
});

test("time left uses the app's existing units and always rounds down", async () => {
  const cases = [
    [59, 59],
    [1, 1],
    [119, 119],
    [120, 2],
    [7199, 119],
    [7200, 2],
    [172799, 47],
    [172800, 2],
    [5700, 95],
  ];
  // The BIP-77 example's EX is 1736218741, independently 2025-01-07 02:59:01 UTC.
  for (const [seconds, displayedNumber] of cases) {
    const { host } = mountView(1736218741 - seconds);
    await decode(host, BIP77_EXAMPLE);
    const expiry = rows(host).find((row) => row.key === "expiry");
    assert.ok(expiry);
    assert.equal(Number.parseInt(expiry.value, 10), displayedNumber);
    assert.match(expiry.value, /2025-01-07 02:59/);
  }
});

test("editing clears the result, clear empties both, and retranslate keeps the text", async () => {
  const { host, view } = mountView();
  await decode(host, BIP77_EXAMPLE);
  assert.ok(rows(host).length > 0);
  const field = byId(host, "payjoin-uri-text");
  field.value += " ";
  field.dispatchEvent({ type: "input" });
  assert.equal(rows(host).length, 0);
  assert.equal(byId(host, "payjoin-uri-result").children.length, 0);

  await decode(host, BIP77_EXAMPLE);
  const kept = field.value;
  view.retranslate();
  assert.equal(field.value, kept);
  assert.ok(rows(host).length > 0);

  view.clear();
  assert.equal(field.value, "");
  assert.equal(rows(host).length, 0);
  assert.equal(byId(host, "payjoin-uri-result").children.length, 0);
});

test("retranslate does not walk nodes dropped by earlier decodes", async () => {
  const document = new FakeDocument();
  const host = document.createElement("div");
  let calls = 0;
  const view = mountPayjoinUri(host, {
    translate: (text) => {
      calls += 1;
      return text;
    },
  });
  const uri = `bitcoin:${ADDRESS}?pj=${encodeURIComponent("https://example.com/pj")}`;
  await decode(host, uri);
  calls = 0;
  view.retranslate();
  const firstCount = calls;
  assert.ok(firstCount > 0);

  for (let i = 0; i < 4; i += 1) await decode(host, uri);
  calls = 0;
  view.retranslate();
  assert.equal(calls, firstCount);
});

test("the Clear button calls onClear once after emptying the view, but clear() does not", () => {
  const document = new FakeDocument();
  const host = document.createElement("div");
  let calls = 0;
  let valueAtCallback = null;
  const view = mountPayjoinUri(host, {
    onClear: () => {
      calls += 1;
      valueAtCallback = byId(host, "payjoin-uri-text").value;
    },
  });
  byId(host, "payjoin-uri-text").value = BIP77_EXAMPLE;
  byId(host, "payjoin-uri-clear").onclick();
  assert.equal(calls, 1);
  assert.equal(valueAtCallback, "");
  view.clear();
  assert.equal(calls, 1);
});

test("the scan host accepts public bitcoin URIs", () => {
  const { host } = mountView();
  const scanHost = byId(host, "payjoin-uri-scan-host");
  assert.equal(scanHost.getAttribute("data-scan-field"), "payjoin-uri-text");
  assert.equal(scanHost.getAttribute("data-scan-accept"), "bitcoin-uri");
});

test("tool switches close the Payjoin card's text scan panel", () => {
  const source = readFileSync(new URL("../src/js/app.js", import.meta.url), "utf8");
  const start = source.indexOf("function hodlShowPsbtTool(id, focus = false) {");
  const end = source.indexOf("\nfunction hodlInitPsbtToolTabs()", start);
  assert.ok(start >= 0 && end > start, "hodlShowPsbtTool source is present");
  const body = source.slice(start, end);
  assert.match(body, /hodlResetTextScans\("payjoin-card"\)/);
});

test("fieldHtml output is the view's only HTML parsing sink", () => {
  const source = readFileSync(new URL("../src/js/payjoin-uri-view.js", import.meta.url), "utf8");
  const assignments = [...source.matchAll(/\b\w+\.innerHTML\s*=\s*[^;]+;/g)].map(([assignment]) => assignment.trim());
  assert.deepEqual(assignments, ["row.innerHTML = fieldHtml(say(labelText), String(value));"]);
  assert.doesNotMatch(source, /\bouterHTML\b/);
  assert.doesNotMatch(source, /\binsertAdjacentHTML\b/);
});

test("the app supplies its public field builder", () => {
  const source = readFileSync(new URL("../src/js/app.js", import.meta.url), "utf8");
  assert.match(source, /hodlPayjoinUri = module\.mountPayjoinUri\(host, \{\s*translate: hodlTText,\s*fieldHtml: \(label, value\) => hodlPublicFieldHtml\(label, value\),\s*onClear:/);
});
