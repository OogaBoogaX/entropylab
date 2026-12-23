// The fixtures are the ones pinned by test/payjoin-check.test.mjs. The
// payment address and script are the mainnet P2WPKH example from BIP-173.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { Address, NETWORK, OutScript } from "@scure/btc-signer";
import { mountPayjoinCheck } from "../src/js/payjoin-check-view.js";

class FakeElement {
  constructor(doc, tag) {
    this.doc = doc;
    this.tag = tag;
    this.children = [];
    this.attributes = new Map();
    this.listeners = new Map();
    this._text = "";
    this.value = "";
    this.checked = false;
    this.disabled = false;
    this.hidden = false;
  }
  setAttribute(name, value) {
    const text = String(value);
    this.attributes.set(name, text);
    if (name === "id") this.doc.nodes.set(text, this);
  }
  getAttribute(name) {
    return this.attributes.has(name) ? this.attributes.get(name) : null;
  }
  append(...nodes) {
    this.children.push(...nodes);
  }
  replaceChildren(...nodes) {
    this._text = "";
    this.children = [...nodes];
  }
  addEventListener(type, listener) {
    if (!this.listeners.has(type)) this.listeners.set(type, []);
    this.listeners.get(type).push(listener);
  }
  emit(type) {
    for (const listener of this.listeners.get(type) ?? []) listener.call(this, { target: this });
  }
  click() {
    if (!this.disabled) return this.onclick?.();
  }
  set textContent(value) {
    this._text = String(value);
    this.children = [];
  }
  get textContent() {
    return this._text + this.children.map((child) => child.textContent).join("");
  }
}

class FakeDocument {
  constructor() {
    this.nodes = new Map();
  }
  createElement(tag) {
    return new FakeElement(this, tag);
  }
  getElementById(id) {
    return this.nodes.get(id);
  }
  addEventListener() {}
  removeEventListener() {}
}

const concat = (parts) => {
  const out = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
};
const le32 = (n) => {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n, true);
  return b;
};
const le64 = (n) => {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, BigInt(n), true);
  return b;
};
const varint = (n) => {
  assert.ok(n < 0xfd, "fixtures stay below the compact-size marker");
  return Uint8Array.of(n);
};
const spk = (byte) => Uint8Array.of(0x00, 0x14, ...Array(20).fill(byte));
const p2trSpk = (byte) => Uint8Array.of(0x51, 0x20, ...Array(32).fill(byte));
const PAYMENT_SPK = Uint8Array.of(
  0x00, 0x14,
  0x75, 0x1e, 0x76, 0xe8, 0x19, 0x91, 0x96, 0xd4, 0x54, 0x94,
  0x1c, 0x45, 0xd1, 0xb3, 0xa3, 0x23, 0xf1, 0x43, 0x3b, 0xd6,
);
const PAYMENT_ADDRESS = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
const TESTNET_PAYMENT_ADDRESS = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx";
const REGTEST_PAYMENT_ADDRESS = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
const SENDER_SPK = 0xbb, CHANGE = 0xcc, RECEIVER_SPK = 0xee;
const ORIGINAL_PAYMENT_SATS = 50_000;
const UNPAID_ADDRESS = Address(NETWORK).encode(OutScript.decode(spk(RECEIVER_SPK)));

const txin = (txidByte, vout, sequence = 0xfffffffd) =>
  concat([Uint8Array.from(Array(32).fill(txidByte)), le32(vout), varint(0), le32(sequence)]);
const txout = (sats, script) => concat([le64(sats), varint(script.length), script]);
const tx = (inputs, outputs) =>
  concat([le32(2), varint(inputs.length), ...inputs, varint(outputs.length), ...outputs, le32(0)]);
const pair = (key, value) => concat([varint(key.length), key, varint(value.length), value]);
const witnessUtxo = (sats, script) => pair(Uint8Array.of(0x01), concat([le64(sats), varint(script.length), script]));
const finalWitness = () => pair(Uint8Array.of(0x08), Uint8Array.of(0x01, 0x00));
const psbt = (txBytes, inputMaps, outputMaps) =>
  concat([
    Uint8Array.from([0x70, 0x73, 0x62, 0x74, 0xff]),
    pair(Uint8Array.of(0x00), txBytes),
    Uint8Array.of(0x00),
    ...inputMaps.map((map) => concat([...map, Uint8Array.of(0x00)])),
    ...outputMaps.map((map) => concat([...map, Uint8Array.of(0x00)])),
  ]);

const originalBytes = psbt(
  tx([txin(0x11, 0)], [txout(ORIGINAL_PAYMENT_SATS, PAYMENT_SPK), txout(40_000, spk(CHANGE))]),
  [[witnessUtxo(100_000, spk(SENDER_SPK)), finalWitness()]],
  [[], []],
);
const proposalBytes = psbt(
  tx([txin(0x11, 0), txin(0x22, 1)], [txout(80_000, PAYMENT_SPK), txout(39_000, spk(CHANGE))]),
  [[], [witnessUtxo(30_000, spk(RECEIVER_SPK)), finalWitness()]],
  [[], []],
);
const droppedOutputBytes = psbt(
  tx([txin(0x11, 0), txin(0x22, 1)], [txout(80_000, PAYMENT_SPK)]),
  [[], [witnessUtxo(30_000, spk(RECEIVER_SPK)), finalWitness()]],
  [[]],
);

const taprootOriginalBytes = psbt(
  tx([txin(0x11, 0)], [txout(ORIGINAL_PAYMENT_SATS, PAYMENT_SPK), txout(40_000, spk(CHANGE))]),
  [[witnessUtxo(100_000, p2trSpk(SENDER_SPK)), finalWitness()]],
  [[], []],
);
const taprootProposalBytes = psbt(
  tx([txin(0x11, 0), txin(0x22, 1)], [txout(80_000, PAYMENT_SPK), txout(39_000, spk(CHANGE))]),
  [[], [witnessUtxo(30_000, p2trSpk(RECEIVER_SPK)), finalWitness()]],
  [[], []],
);

const base64 = (bytes) => Buffer.from(bytes).toString("base64");

function setup({ mount = mountPayjoinCheck, ...options } = {}) {
  const doc = new FakeDocument();
  const host = doc.createElement("div");
  const view = mount(host, { doc, network: () => "mainnet", ...options });
  return { doc, host, view, field: (id) => doc.getElementById(id) };
}
function set(context, id, value) {
  const field = context.field(id);
  field.value = value;
  field.emit("input");
}
function chooseSubstitution(context, choice = "no") {
  for (const name of ["yes", "no"]) context.field(`pjcheck-substitution-${name}`).checked = name === choice;
  context.field(`pjcheck-substitution-${choice}`).emit("change");
}
function fill(context, proposal = taprootProposalBytes, feeOutput = "1", original = taprootOriginalBytes) {
  set(context, "pjcheck-original", base64(original));
  set(context, "pjcheck-proposal", base64(proposal));
  set(context, "pjcheck-address", PAYMENT_ADDRESS);
  set(context, "pjcheck-max-fee", "1000");
  set(context, "pjcheck-fee-output", feeOutput);
  chooseSubstitution(context);
}
const run = (context) => context.field("pjcheck-run").click();
const hex = (bytes) => Buffer.from(bytes).toString("hex");
const wrap64 = (text) => text.match(/.{1,64}/g).join("\n");
const listedCodes = (context, id) => {
  const list = context.field(id);
  return list ? list.children.map((item) => item.getAttribute("data-code")) : null;
};

async function linkView(t, wasmSource, checkerSource = null) {
  const directory = await mkdtemp(join(dirname(fileURLToPath(import.meta.url)), ".payjoin-check-view-"));
  t.after(() => rm(directory, { recursive: true, force: true }));
  await writeFile(
    join(directory, "payjoin-check-view.js"),
    readFileSync(new URL("../src/js/payjoin-check-view.js", import.meta.url), "utf8"),
  );
  await writeFile(join(directory, "psbt-wasm.js"), wasmSource);
  await writeFile(
    join(directory, "payjoin-check.js"),
    checkerSource ?? `export { checkPayjoinProposal } from ${JSON.stringify(new URL("../src/js/payjoin-check.js", import.meta.url).href)};\n`,
  );
  const wasm = await import(pathToFileURL(join(directory, "psbt-wasm.js")).href);
  const checker = await import(pathToFileURL(join(directory, "payjoin-check.js")).href);
  const { mountPayjoinCheck: mount } = await import(pathToFileURL(join(directory, "payjoin-check-view.js")).href);
  return { mount, wasm, checker };
}

test("a good proposal is ok without a claim line", async () => {
  const context = setup();
  fill(context);
  assert.equal(context.field("pjcheck-run").disabled, false);
  await run(context);
  const result = context.field("pjcheck-result");
  assert.equal(result.getAttribute("data-state"), "ok");
  assert.ok(context.field("pjcheck-headline"));
  assert.equal(context.field("pjcheck-problems"), undefined);
  assert.equal(context.field("pjcheck-unchecked"), undefined);
  assert.equal(context.field("pjcheck-claim"), undefined);
  assert.ok(context.field("pjcheck-experimental"));
  assert.equal(context.field("pjcheck-closing").getAttribute("data-variant"), "default");
  const headline = context.field("pjcheck-headline");
  const paid = context.field("pjcheck-payment");
  assert.ok(paid);
  assert.equal(result.children[result.children.indexOf(headline) + 1], paid);
  assert.ok(paid.textContent.includes(String(ORIGINAL_PAYMENT_SATS)));
  const expectedExtra = (100_000n - 39_000n) - (100_000n - 40_000n);
  const extra = context.field("pjcheck-extra").textContent.match(/\d+/)?.[0];
  assert.equal(extra, expectedExtra.toString());
});

test("two original outputs to the typed address show their sum", async () => {
  const first = 30_000, second = 20_000;
  const splitOriginal = psbt(
    tx(
      [txin(0x11, 0)],
      [txout(first, PAYMENT_SPK), txout(second, PAYMENT_SPK), txout(40_000, spk(CHANGE))],
    ),
    [[witnessUtxo(100_000, p2trSpk(SENDER_SPK)), finalWitness()]],
    [[], [], []],
  );
  const context = setup();
  fill(context, taprootProposalBytes, "2", splitOriginal);
  await run(context);
  const paid = context.field("pjcheck-payment");
  assert.ok(paid);
  assert.ok(paid.textContent.includes(String(first + second)));
});

test("a witness-only receiver amount is incomplete and uses the claim closing", async () => {
  const context = setup();
  fill(context, proposalBytes, "1", originalBytes);
  await run(context);
  const result = context.field("pjcheck-result");
  assert.equal(result.getAttribute("data-state"), "incomplete");
  assert.ok((listedCodes(context, "pjcheck-unchecked") ?? []).includes("fee_decreased"));
  assert.ok(context.field("pjcheck-headline"));
  assert.ok(context.field("pjcheck-claim"));
  assert.ok(context.field("pjcheck-experimental"));
  assert.equal(context.field("pjcheck-closing").getAttribute("data-variant"), "claim");
});

test("an older outcome without claimedRules renders without the claim line", async (t) => {
  const linked = await linkView(
    t,
    `export { psbtInspectDoc, psbtWasmReady } from ${JSON.stringify(new URL("../src/js/psbt-wasm.js", import.meta.url).href)};\n`,
    `export function checkPayjoinProposal() {
  return {
    status: "ok",
    problems: [],
    unchecked: [],
    senderInputs: [0],
    receiverInputs: [1],
    senderSpendBefore: null,
    senderSpendAfter: null,
  };
}
`,
  );
  const context = setup({ mount: linked.mount });
  fill(context);
  await run(context);
  assert.equal(context.field("pjcheck-result").getAttribute("data-state"), "ok");
  assert.equal(context.field("pjcheck-claim"), undefined);
  assert.equal(context.field("pjcheck-closing").getAttribute("data-variant"), "default");
});

const BAD_DOCUMENT_OUTCOME = {
  status: "problems",
  problems: [{ code: "bad_document" }],
  unchecked: [],
  claimedRules: [],
  senderInputs: [],
  receiverInputs: [],
  senderSpendBefore: null,
  senderSpendAfter: null,
  paymentBefore: null,
  paymentAfter: null,
};
const OUTCOME_CHECKER = `export let outcome;
export function setOutcome(value) { outcome = value; }
export function checkPayjoinProposal() { return outcome; }
`;
const linkOutcomeView = (t) => linkView(
  t,
  `export { psbtInspectDoc, psbtWasmReady } from ${JSON.stringify(new URL("../src/js/psbt-wasm.js", import.meta.url).href)};\n`,
  OUTCOME_CHECKER,
);
const PAYMENT_IDS = ["pjcheck-payment", "pjcheck-proposal-payment", "pjcheck-payment-less"];
const assertNoPayments = (context) => {
  for (const id of PAYMENT_IDS) assert.equal(context.field(id), undefined, id);
};

test("a bad document hides payment figures before and after retranslation", async (t) => {
  const linked = await linkOutcomeView(t);
  linked.checker.setOutcome(BAD_DOCUMENT_OUTCOME);
  const context = setup({ mount: linked.mount });
  fill(context);
  await run(context);
  assert.equal(context.field("pjcheck-result").getAttribute("data-state"), "problems");
  assert.deepEqual(listedCodes(context, "pjcheck-problems"), ["bad_document"]);
  assertNoPayments(context);
  assert.ok(context.field("pjcheck-headline"));
  assert.ok(context.field("pjcheck-closing"));

  context.view.retranslate();
  assertNoPayments(context);
  assert.equal(context.field("pjcheck-result").getAttribute("data-state"), "problems");
});

test("a bad document hides an allowed proposal decrease", async (t) => {
  const linked = await linkOutcomeView(t);
  linked.checker.setOutcome({
    ...BAD_DOCUMENT_OUTCOME,
    paymentBefore: "50000",
    paymentAfter: "40000",
  });
  const context = setup({ mount: linked.mount });
  fill(context);
  chooseSubstitution(context, "yes");
  await run(context);
  assert.equal(context.field("pjcheck-result").getAttribute("data-state"), "problems");
  assertNoPayments(context);
});

test("other problems keep the original and proposal payment figures", async (t) => {
  const linked = await linkOutcomeView(t);
  linked.checker.setOutcome({
    ...BAD_DOCUMENT_OUTCOME,
    problems: [{ code: "sender_output_missing", output: 1 }],
    paymentBefore: "50000",
    paymentAfter: "50000",
  });
  const context = setup({ mount: linked.mount });
  fill(context);
  await run(context);
  assert.equal(context.field("pjcheck-result").getAttribute("data-state"), "problems");
  assert.ok(context.field("pjcheck-payment"));
  assert.ok(context.field("pjcheck-proposal-payment"));
});

test("an unchecked rule and the same problem rule use different sentences", async (t) => {
  const linked = await linkView(
    t,
    `export { psbtInspectDoc, psbtWasmReady } from ${JSON.stringify(new URL("../src/js/psbt-wasm.js", import.meta.url).href)};\n`,
    `export let calls = 0;
export function checkPayjoinProposal() {
  calls += 1;
  return {
    status: calls === 1 ? "incomplete" : "problems",
    problems: calls === 1 ? [] : [{ code: "fee_decreased" }],
    unchecked: calls === 1 ? ["fee_decreased"] : [],
    claimedRules: [],
    senderInputs: [0],
    receiverInputs: [1],
    senderSpendBefore: null,
    senderSpendAfter: null,
  };
}
`,
  );

  const uncheckedContext = setup({ mount: linked.mount });
  fill(uncheckedContext);
  await run(uncheckedContext);
  const uncheckedItem = uncheckedContext.field("pjcheck-unchecked").children[0];
  assert.equal(uncheckedItem.getAttribute("data-code"), "fee_decreased");

  const problemContext = setup({ mount: linked.mount });
  fill(problemContext);
  await run(problemContext);
  const problemItem = problemContext.field("pjcheck-problems").children[0];
  assert.equal(problemItem.getAttribute("data-code"), "fee_decreased");
  assert.notEqual(uncheckedItem.textContent, problemItem.textContent);
});

test("the proposal payment is shown and an allowed decrease gets its own note", async (t) => {
  const good = setup();
  fill(good);
  await run(good);
  const goodResult = good.field("pjcheck-result");
  const paid = good.field("pjcheck-payment");
  const proposalPayment = good.field("pjcheck-proposal-payment");
  assert.ok(proposalPayment);
  assert.equal(goodResult.children[goodResult.children.indexOf(paid) + 1], proposalPayment);
  assert.ok(proposalPayment.textContent.includes(String(80_000)));
  assert.equal(good.field("pjcheck-payment-less"), undefined);

  const linked = await linkView(
    t,
    `export { psbtInspectDoc, psbtWasmReady } from ${JSON.stringify(new URL("../src/js/psbt-wasm.js", import.meta.url).href)};\n`,
    `export let outcome;
export function setOutcome(value) { outcome = value; }
export function checkPayjoinProposal() { return outcome; }
`,
  );
  const baseOutcome = {
    status: "ok",
    problems: [],
    unchecked: [],
    claimedRules: [],
    senderInputs: [0],
    receiverInputs: [1],
    senderSpendBefore: null,
    senderSpendAfter: null,
  };
  const loweredOutcome = { ...baseOutcome, paymentBefore: "50000", paymentAfter: "40000" };
  const runOutcome = async (outcome, substitution = "no") => {
    linked.checker.setOutcome(outcome);
    const context = setup({ mount: linked.mount });
    fill(context);
    if (substitution === "yes") chooseSubstitution(context, "yes");
    await run(context);
    return context;
  };

  const allowed = await runOutcome(loweredOutcome, "yes");
  const allowedPayment = allowed.field("pjcheck-proposal-payment");
  const less = allowed.field("pjcheck-payment-less");
  assert.ok(allowedPayment);
  assert.ok(allowedPayment.textContent.includes("40000"));
  assert.ok(less);
  const allowedResult = allowed.field("pjcheck-result");
  assert.equal(allowedResult.children[allowedResult.children.indexOf(allowedPayment) + 1], less);

  const refused = await runOutcome(loweredOutcome);
  assert.ok(refused.field("pjcheck-proposal-payment"));
  assert.equal(refused.field("pjcheck-payment-less"), undefined);

  const older = await runOutcome(baseOutcome);
  assert.equal(older.field("pjcheck-proposal-payment"), undefined);
  assert.equal(older.field("pjcheck-payment-less"), undefined);
});

test("retranslate redraws the claim note and its closing", async () => {
  let translated = false;
  const context = setup({ translate: (text) => translated ? `translated:${text}` : text });
  fill(context, proposalBytes, "1", originalBytes);
  await run(context);
  assert.ok(context.field("pjcheck-claim"));
  const claimBefore = context.field("pjcheck-claim").textContent;
  const closingBefore = context.field("pjcheck-closing").textContent;

  translated = true;
  context.view.retranslate();
  const claimAfter = context.field("pjcheck-claim").textContent;
  const closingAfter = context.field("pjcheck-closing").textContent;
  assert.notEqual(claimAfter, claimBefore);
  assert.notEqual(closingAfter, closingBefore);
  assert.ok(claimAfter.startsWith("translated:"));
  assert.ok(closingAfter.startsWith("translated:"));
  assert.equal(context.field("pjcheck-closing").getAttribute("data-variant"), "claim");
});

test("a dropped sender output is listed with its code", async () => {
  const context = setup();
  fill(context, droppedOutputBytes, "", originalBytes);
  await run(context);
  const result = context.field("pjcheck-result");
  assert.equal(result.getAttribute("data-state"), "problems");
  assert.ok((listedCodes(context, "pjcheck-problems") ?? []).includes("sender_output_missing"));
});

test("the same PSBT twice is refused without a headline", async () => {
  const context = setup();
  fill(context, taprootOriginalBytes);
  await run(context);
  const result = context.field("pjcheck-result");
  assert.equal(result.getAttribute("data-state"), "error");
  assert.equal(context.field("pjcheck-error").getAttribute("data-pjcheck-error"), "identical");
  assert.equal(context.field("pjcheck-headline"), undefined);
  assert.equal(context.field("pjcheck-closing").getAttribute("data-variant"), "default");
});

test("an invalid original PSBT is refused before the checker", async (t) => {
  const linked = await linkView(
    t,
    `export { psbtInspectDoc, psbtWasmReady } from ${JSON.stringify(new URL("../src/js/psbt-wasm.js", import.meta.url).href)};\n`,
    `export let calls = 0;
export function checkPayjoinProposal() {
  calls += 1;
  throw new Error("checker reached");
}
`,
  );
  const context = setup({ mount: linked.mount });
  fill(context);
  set(context, "pjcheck-original", base64(Uint8Array.of(0)));
  await run(context);
  assert.equal(context.field("pjcheck-result").getAttribute("data-state"), "error");
  assert.equal(linked.checker.calls, 0);
  assert.equal(context.field("pjcheck-headline"), undefined);
  assert.equal(context.field("pjcheck-error").getAttribute("data-pjcheck-error"), "invalid-psbt");
});

test("an address the original does not pay is refused before the checker", async (t) => {
  const linked = await linkView(
    t,
    `export { psbtInspectDoc, psbtWasmReady } from ${JSON.stringify(new URL("../src/js/psbt-wasm.js", import.meta.url).href)};\n`,
    `export let calls = 0;
export function checkPayjoinProposal() {
  calls += 1;
  return {
    status: "incomplete",
    problems: [],
    unchecked: ["payment_output", "sender_spend"],
    claimedRules: [],
    senderInputs: [0],
    receiverInputs: [1],
    senderSpendBefore: null,
    senderSpendAfter: null,
  };
}
`,
  );
  const context = setup({ mount: linked.mount });
  fill(context);
  set(context, "pjcheck-address", UNPAID_ADDRESS);
  await run(context);
  const result = context.field("pjcheck-result");
  assert.equal(result.getAttribute("data-state"), "error");
  assert.equal(context.field("pjcheck-error").getAttribute("data-pjcheck-error"), "address-not-paid");
  assert.equal(context.field("pjcheck-headline"), undefined);
  assert.equal(linked.checker.calls, 0);
});

test("an unreadable original document with a fee output is refused without a rejection", async (t) => {
  for (const inspected of [
    `{}`,
    `{ tx: { outputs: [{ scriptPubKey: "00" }, { scriptPubKey: 1 }] } }`,
  ]) {
    const linked = await linkView(t, `
export const psbtWasmReady = Promise.resolve();
export function psbtInspectDoc() {
  return ${inspected};
}
`);
    const context = setup({ mount: linked.mount });
    fill(context);
    await assert.doesNotReject(() => run(context));
    assert.equal(context.field("pjcheck-result").getAttribute("data-state"), "error", inspected);
    const error = context.field("pjcheck-error");
    assert.ok(error, inspected);
    assert.equal(error.getAttribute("data-pjcheck-error"), "invalid-psbt", inspected);
  }
});

test("an address for another network is refused and regtest accepts bcrt1", async () => {
  for (const [network, paymentAddress] of [
    ["mainnet", TESTNET_PAYMENT_ADDRESS],
    ["testnet", PAYMENT_ADDRESS],
  ]) {
    const context = setup({ network: () => network });
    fill(context);
    set(context, "pjcheck-address", paymentAddress);
    await run(context);
    assert.equal(context.field("pjcheck-result").getAttribute("data-state"), "error", network);
    assert.equal(context.field("pjcheck-error").getAttribute("data-pjcheck-error"), "invalid-address", network);
  }

  const context = setup({ network: () => "regtest" });
  fill(context);
  set(context, "pjcheck-address", REGTEST_PAYMENT_ADDRESS);
  await run(context);
  assert.equal(context.field("pjcheck-result").getAttribute("data-state"), "ok");
});

test("a non-numeric minimum fee rate is unchecked, never ok", async () => {
  const context = setup();
  fill(context);
  set(context, "pjcheck-min-fee-rate", "abc");
  await run(context);
  assert.equal(context.field("pjcheck-result").getAttribute("data-state"), "incomplete");
  assert.equal(context.field("pjcheck-problems"), undefined);
  assert.deepEqual(listedCodes(context, "pjcheck-unchecked"), ["below_min_fee_rate"]);
});

const assertFeeOutputRefused = async (value) => {
  const context = setup();
  fill(context);
  set(context, "pjcheck-fee-output", value);
  await run(context);
  assert.equal(context.field("pjcheck-result").getAttribute("data-state"), "error", value);
  const error = context.field("pjcheck-error");
  assert.ok(error, value);
  assert.equal(error.getAttribute("data-pjcheck-error"), "fee-output", value);
  assert.equal(context.field("pjcheck-headline"), undefined, value);
};

test("a malformed or inexact fee-output index is refused before the checker", async () => {
  for (const value of ["abc", "1l", "-1", "1.0", "9007199254740992"]) {
    await assertFeeOutputRefused(value);
  }
});

test("a fee-output index equal to the original output count is refused", async () => {
  await assertFeeOutputRefused("2");
});

test("the payment output index is refused as the fee output", async () => {
  await assertFeeOutputRefused("0");
});

test("an empty fee-output field and a valid change index keep their results", async () => {
  const empty = setup();
  fill(empty);
  set(empty, "pjcheck-fee-output", "");
  await run(empty);
  assert.equal(empty.field("pjcheck-result").getAttribute("data-state"), "problems");
  assert.deepEqual(listedCodes(empty, "pjcheck-problems"), ["sender_output_decreased"]);

  const change = setup();
  fill(change);
  await run(change);
  assert.equal(change.field("pjcheck-result").getAttribute("data-state"), "ok");
});

test("hex PSBTs wrapped at 64 columns decode like unwrapped hex", async () => {
  const unwrapped = setup();
  fill(unwrapped);
  set(unwrapped, "pjcheck-original", hex(taprootOriginalBytes));
  set(unwrapped, "pjcheck-proposal", hex(taprootProposalBytes));
  await run(unwrapped);
  const unwrappedState = unwrapped.field("pjcheck-result").getAttribute("data-state");
  assert.equal(unwrappedState, "ok");

  const wrapped = setup();
  fill(wrapped);
  set(wrapped, "pjcheck-original", wrap64(hex(taprootOriginalBytes)));
  set(wrapped, "pjcheck-proposal", wrap64(hex(taprootProposalBytes)));
  await run(wrapped);
  assert.equal(wrapped.field("pjcheck-result").getAttribute("data-state"), unwrappedState);
});

test("Clear during WASM loading prevents inspection of the old PSBTs", async (t) => {
  const linked = await linkView(t, `
let release;
export const psbtWasmReady = new Promise((resolve) => { release = resolve; });
export const releaseWasm = () => release();
export let inspectCalls = 0;
export function psbtInspectDoc() {
  inspectCalls += 1;
  return {};
}
`);
  const context = setup({ mount: linked.mount });
  fill(context);
  const pending = run(context);
  context.view.clear();
  linked.wasm.releaseWasm();
  await pending;
  assert.equal(linked.wasm.inspectCalls, 0);
  assert.equal(context.field("pjcheck-result").getAttribute("data-state"), "empty");
  assert.equal(context.field("pjcheck-result").textContent, "");
});

test("retranslate redraws the shown result and keeps its state", async () => {
  let translated = false;
  const context = setup({ translate: (text) => translated ? `translated:${text}` : text });
  fill(context);
  await run(context);
  const result = context.field("pjcheck-result");
  assert.equal(result.getAttribute("data-state"), "ok");
  const before = context.field("pjcheck-headline").textContent;

  translated = true;
  context.view.retranslate();
  assert.equal(result.getAttribute("data-state"), "ok");
  const headline = context.field("pjcheck-headline").textContent;
  assert.notEqual(headline, before);
  assert.ok(headline.startsWith("translated:"));
  assert.ok(context.field("pjcheck-closing").textContent.startsWith("translated:"));
  const paid = context.field("pjcheck-payment");
  assert.ok(paid);
  assert.ok(paid.textContent.startsWith("translated:"));
  assert.ok(paid.textContent.includes(String(ORIGINAL_PAYMENT_SATS)));
});

test("Check proposal stays disabled until every required input is present", () => {
  const context = setup();
  const button = context.field("pjcheck-run");
  assert.equal(button.disabled, true);
  set(context, "pjcheck-original", base64(originalBytes));
  set(context, "pjcheck-proposal", base64(proposalBytes));
  set(context, "pjcheck-address", PAYMENT_ADDRESS);
  set(context, "pjcheck-max-fee", "1.5");
  assert.equal(button.disabled, true);
  set(context, "pjcheck-max-fee", "0");
  assert.equal(button.disabled, true, "an unchosen substitution setting keeps it disabled");
  chooseSubstitution(context);
  assert.equal(button.disabled, false);
});

test("an edit clears the result and clear() empties every field", async () => {
  const context = setup();
  fill(context);
  await run(context);
  assert.notEqual(context.field("pjcheck-result").getAttribute("data-state"), "empty");
  const paid = context.field("pjcheck-payment");
  assert.ok(paid);
  set(context, "pjcheck-min-fee-rate", "2");
  assert.equal(context.field("pjcheck-result").getAttribute("data-state"), "empty");
  assert.equal(context.field("pjcheck-result").textContent, "");
  assert.equal(context.field("pjcheck-result").children.includes(paid), false);

  context.view.clear();
  for (const id of ["pjcheck-original", "pjcheck-proposal", "pjcheck-address", "pjcheck-max-fee", "pjcheck-fee-output", "pjcheck-min-fee-rate"]) {
    assert.equal(context.field(id).value, "", id);
  }
  assert.equal(context.field("pjcheck-substitution-yes").checked, false);
  assert.equal(context.field("pjcheck-substitution-no").checked, false);
  assert.equal(context.field("pjcheck-run").disabled, true);
  assert.equal(context.field("pjcheck-missing").hidden, false);
});

test("the Clear button calls onClear once after emptying; clear() does not call it", () => {
  let calls = 0;
  let originalWhenCleared = null;
  const context = setup({
    onClear: () => {
      calls++;
      originalWhenCleared = context.field("pjcheck-original").value;
    },
  });
  fill(context);
  context.view.clear();
  assert.equal(calls, 0);

  fill(context);
  context.field("pjcheck-clear").click();
  assert.equal(calls, 1);
  assert.equal(originalWhenCleared, "");
});


test("the view exposes PSBT scan hosts without text-scan fields", () => {
  const context = setup();
  const stack = [context.host];
  while (stack.length) {
    const node = stack.pop();
    assert.equal(node.getAttribute("data-scan-field"), null, node.getAttribute("id") ?? node.tag);
    stack.push(...node.children);
  }
  assert.ok(context.field("pjcheck-original-scan-host"));
  assert.ok(context.field("pjcheck-proposal-scan-host"));
});

test("the Payjoin check shell station is removed with the preview blocks", () => {
  const shell = readFileSync(new URL("../src/shell.html", import.meta.url), "utf8");
  const preview = /<!-- preview -->[\s\S]*?<!-- \/preview -->/g;
  const blocks = [...shell.matchAll(preview)].map(([block]) => block);
  const ids = ["pjcheck-tool-intro", "psbt-pjcheck-tab", "pjcheck-card"];
  for (const id of ids) {
    assert.ok(blocks.some((block) => block.includes(`id="${id}"`)), `${id} is inside a preview block`);
  }

  const release = shell.replace(preview, "");
  for (const id of ids) assert.ok(!release.includes(`id="${id}"`), `${id} is stripped from a release build`);
  assert.match(release, /id="psbt-inspector-tab"/);
  assert.match(release, /id="psbt-card"/);
});

test("the Payjoin check fields are registered with the PSBT scanner", () => {
  const app = readFileSync(new URL("../src/js/app.js", import.meta.url), "utf8");
  const declaration = app.match(/const hodlPsbtScanHosts = \[([\s\S]*?)\];/);
  assert.ok(declaration);
  assert.match(declaration[1], /\["pjcheck-original-scan-host",\s*"pjcheck-original"\]/);
  assert.match(declaration[1], /\["pjcheck-proposal-scan-host",\s*"pjcheck-proposal"\]/);
});

test("output substitution uses the shared choice boxes without fieldset markup", () => {
  const context = setup();
  const group = context.field("pjcheck-substitution");
  assert.equal(group.tag, "div");

  assert.equal(group.getAttribute("role"), "radiogroup");
  assert.equal(group.getAttribute("aria-labelledby"), "pjcheck-substitution-label");

  const groupLabel = context.field("pjcheck-substitution-label");
  assert.ok(groupLabel);
  assert.equal(groupLabel.tag, "p");

  assert.equal(context.host.children[context.host.children.indexOf(groupLabel) + 1], group);

  assert.equal(group.children.length, 2);
  for (const [index, choice] of ["yes", "no"].entries()) {
    const item = group.children[index];
    const radio = context.field(`pjcheck-substitution-${choice}`);
    assert.equal(item.tag, "label");

    assert.equal(item.children.length, 2);
    assert.equal(item.children[0], radio);
    assert.equal(radio.tag, "input");
    assert.equal(radio.getAttribute("type"), "radio");
    assert.equal(radio.getAttribute("name"), "pjcheck-substitution");
    assert.equal(radio.getAttribute("value"), choice);
    const text = item.children[1];
    assert.equal(text.tag, "span");
    assert.equal(text.children.length, 1);
    assert.equal(text.children[0].tag, "strong");
    assert.notEqual(text.children[0].textContent, "");
  }

  const source = readFileSync(new URL("../src/js/payjoin-check-view.js", import.meta.url), "utf8");
  assert.doesNotMatch(source, /<(?:fieldset|legend)\b/);
  assert.doesNotMatch(source, /make\(\s*["'](?:fieldset|legend)["']/);
});

test("every problem and unchecked code emitted by the checker has view text", () => {
  const viewSource = readFileSync(new URL("../src/js/payjoin-check-view.js", import.meta.url), "utf8");
  const checkerSource = readFileSync(new URL("../src/js/payjoin-check.js", import.meta.url), "utf8");
  const codeText = viewSource.match(/const CODE_TEXT = \{([\s\S]*?)\n\};/);
  assert.ok(codeText, "CODE_TEXT can be read");
  const textCodes = new Set(
    [...codeText[1].matchAll(/^  ([a-z_]+):/gm)].map((match) => match[1]),
  );
  // The checker names its unchecked-code helpers skip() and skipClaimed().
  const emitted = [
    ...checkerSource.matchAll(/\b(?:problem|unchecked|skip|skipClaimed)\(\s*"([a-z_]+)"/g),
  ];
  const emittedCodes = new Set(emitted.map((match) => match[1]));
  assert.ok(emittedCodes.size > 0, "checker codes can be read");
  assert.ok(emittedCodes.has("fee_decreased"), "fee_decreased can be read");
  assert.ok(
    emitted.some((match) => match[1] === "fee_decreased" && match[0].startsWith("skipClaimed(")),
    "skipClaimed codes can be read",
  );
  assert.deepEqual([...emittedCodes].filter((code) => !textCodes.has(code)), []);

  const uncheckedText = viewSource.match(/const UNCHECKED_TEXT = \{([\s\S]*?)\n\};/);
  assert.ok(uncheckedText, "UNCHECKED_TEXT can be read");
  const uncheckedTextCodes = new Set(
    [...uncheckedText[1].matchAll(/^  ([a-z_]+):/gm)].map((match) => match[1]),
  );
  const skippedCodes = new Set(
    [...checkerSource.matchAll(/\b(?:skip|skipClaimed)\(\s*"([a-z_]+)"/g)].map((match) => match[1]),
  );
  assert.deepEqual(
    [...skippedCodes].filter(
      (code) => code !== "sender_spend" && code !== "payment_output" && !uncheckedTextCodes.has(code),
    ),
    [],
  );
});

test("the view source contains no prohibited assurance wording", () => {
  const source = readFileSync(new URL("../src/js/payjoin-check-view.js", import.meta.url), "utf8");
  const withoutComments = source.replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/[^\n]*/g, "");
  for (const forbidden of [/safe/i, /verified/i, /OK to sign/i, /Taproot/i]) {
    assert.doesNotMatch(withoutComments, forbidden);
  }
});
