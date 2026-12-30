// Tests for the Lightning key worker (issue #653): the shipped worker
// string (scripts/ln-worker-source.mjs, which scripts/build.mjs injects as
// __LN_WORKER_SOURCE__) runs under node:worker_threads, and the page side
// (src/js/lightning.js) runs over the mini DOM against the same worker.
//
// Security contract: every Lightning derivation (LND aezeed, LDK BIP-39,
// CLN hsm_secret) runs inside the terminable worker; the worker alone holds
// the decoded entropy, salt, seeds, xprvs and the CLN mnemonic; the page
// receives public fields only (the secret text only while revealed); Clear
// and a format or network change ask the worker to scrub its secrets and
// its WebAssembly memory, then terminate it (on the "scrubbed" answer or a
// short bound); and an answer whose run id is stale is ignored.
//
// Expected values come from the pinned reference libraries (@scure/bip32,
// @scure/bip39) and the CLN v26.06.9 vectors already pinned in
// test/lightning.test.mjs and test/hsm-secret.test.mjs — never from the
// code under test.
// Run with `npm test`.
import { test } from "node:test";
import assert from "node:assert/strict";
import { frameEvent, retireEvent, settingsEvent } from "../src/js/ln-frame-protocol.js";
import { initConcealOnLeave } from "../src/js/conceal-on-leave.js";
import { runInNewContext } from "node:vm";
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { Worker } from "node:worker_threads";
import { HDKey as ScureHDKey } from "@scure/bip32";
import { mnemonicToSeedSync as scureMnemonicToSeed } from "@scure/bip39";
import { MiniDocument } from "./mini-dom.mjs";
import * as wasmLoader from "../src/js/entropylab-wasm.js";
import * as ln from "../src/js/lightning.js";

// The published aezeed characterization mnemonic (test/aezeed-wasm.test.mjs,
// test/lightning.test.mjs): it deciphers to the entropy bytes 00..0f.
const AEZEED_WORDS =
  "ability result leisure oven shiver wedding toe broccoli exclude " +
  "mosquito kind van action waste merit bundle robust source able " +
  "advice core humor kitchen siren";
const AEZEED_ENTROPY_HEX = "000102030405060708090a0b0c0d0e0f";
// The BIP39 test vector (test/lightning.test.mjs).
const LDK_WORDS = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
// CLN v26.06.9, tests/test_wallet.py (test/hsm-secret.test.mjs).
const CLN_WORDS = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const CLN_NODE_ID = "03653e90c1ce4660fd8505dd6d643356e93cfe202af109d382787639dd5890e87d";
const CLN_DESCRIPTORS = [
  "wpkh(xpub6BgBgsespWvERF3LHQu6CnqdvfEvtMcQjYrcRzx53QJjSxarj2afYWcLteoGVky7D3UKDP9QyrLprQ3VCECoY49yfdDEHGCtMMj92pReUsQ/0/*)#hjszq0wk",
  "sh(wpkh(xpub6BgBgsespWvERF3LHQu6CnqdvfEvtMcQjYrcRzx53QJjSxarj2afYWcLteoGVky7D3UKDP9QyrLprQ3VCECoY49yfdDEHGCtMMj92pReUsQ/0/*))#u0t3u3xz",
  "tr(xpub6BgBgsespWvERF3LHQu6CnqdvfEvtMcQjYrcRzx53QJjSxarj2afYWcLteoGVky7D3UKDP9QyrLprQ3VCECoY49yfdDEHGCtMMj92pReUsQ/0/*)#8e7pq23w",
];

const hexToBytes = (text) => new Uint8Array(text.match(/.{2}/g).map((byte) => parseInt(byte, 16)));
const bytesToHex = (bytes) => [...bytes].map((byte) => byte.toString(16).padStart(2, "0")).join("");

// Reference values from the pinned @scure libraries (the same references
// test/lightning.test.mjs checks the derivations against).
const lndExpected = (coinType) => {
  const master = ScureHDKey.fromMasterSeed(hexToBytes(AEZEED_ENTROPY_HEX));
  return { nodePubKey: bytesToHex(master.derive(`m/1017'/${coinType}'/6'/0/0`).publicKey), rootXprv: master.privateExtendedKey };
};
const ldkExpected = () => {
  const master1 = ScureHDKey.fromMasterSeed(scureMnemonicToSeed(LDK_WORDS, ""));
  const node = ScureHDKey.fromMasterSeed(master1.privateKey).deriveChild(0x80000000);
  return { nodePubKey: bytesToHex(node.publicKey), rootXprv: master1.privateExtendedKey };
};
const clnAccount = () => ScureHDKey.fromMasterSeed(scureMnemonicToSeed(CLN_WORDS, "")).derive("m/86'/0'/0'");

const lndMainnet = lndExpected(0);
const lndTestnet = lndExpected(1);
const ldk = ldkExpected();
const clnXprv = clnAccount().privateExtendedKey;

// The test's own bech32 encoder (the one test/lightning.test.mjs validated
// against the BIP173 example), so the expected addresses do not come from
// the code under test.
const BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const bech32Polymod = (values) => {
  const generator = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  let checksum = 1;
  for (const value of values) {
    const top = checksum >>> 25;
    checksum = ((checksum & 0x1ffffff) << 5) ^ value;
    for (let i = 0; i < 5; i++) if ((top >>> i) & 1) checksum ^= generator[i];
  }
  return checksum;
};
const bech32Encode = (hrp, data) => {
  const expanded = [];
  for (const char of hrp) expanded.push(char.charCodeAt(0) >> 5);
  expanded.push(0);
  for (const char of hrp) expanded.push(char.charCodeAt(0) & 31);
  const mod = bech32Polymod([...expanded, ...data, 0, 0, 0, 0, 0, 0]) ^ 1;
  const checksum = [];
  for (let i = 0; i < 6; i++) checksum.push((mod >>> (5 * (5 - i))) & 31);
  return `${hrp}1${[...data, ...checksum].map((value) => BECH32_CHARSET[value]).join("")}`;
};
const convertBits = (bytes, from, to, pad) => {
  let accumulator = 0;
  let bits = 0;
  const out = [];
  const maxValue = (1 << to) - 1;
  for (const byte of bytes) {
    accumulator = (accumulator << from) | byte;
    bits += from;
    while (bits >= to) {
      bits -= to;
      out.push((accumulator >> bits) & maxValue);
    }
  }
  if (pad && bits > 0) out.push((accumulator << (to - bits)) & maxValue);
  return out;
};
const hash160 = (bytes) => {
  const sha = createHash("sha256").update(bytes).digest();
  return new Uint8Array(createHash("ripemd160").update(sha).digest());
};
const p2wpkh = (publicKey, hrp) => bech32Encode(hrp, [0, ...convertBits(hash160(publicKey), 8, 5, true)]);
const clnExpectedAddresses = (network) => {
  const chain = clnAccount().deriveChild(0);
  const hrp = network === "testnet" ? "tb" : "bc";
  return Array.from({ length: 10 }, (_, index) => p2wpkh(chain.deriveChild(index).publicKey, hrp));
};

// A type-2 hsm_secret: 32 zero bytes (the "no passphrase" marker) followed by
// the mnemonic text, exactly as `lightning-hsmtool generatehsm` writes it.
const clnType2File = (mnemonic) => {
  const words = new TextEncoder().encode(mnemonic);
  const file = new Uint8Array(32 + words.length);
  file.set(words, 32);
  return file;
};

test("the test's bech32 encoder matches the BIP173 example", () => {
  const publicKey = hexToBytes("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
  assert.equal(p2wpkh(publicKey, "bc"), "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4");
});

// ── The shipped worker string, under node:worker_threads ────────────────────

// The worker source the build ships; absent before the key worker lands,
// which is the failure the worker tests name.
let workerSource = null;
try {
  workerSource = await (await import("../scripts/ln-worker-source.mjs")).buildLnWorkerSource();
} catch {
  // No key worker in this tree: the worker tests fail on the missing source.
}
// node:worker_threads has no `self`; the prelude adapts the Web Worker
// surface the shipped string expects, so the identical string is what runs.
const PRELUDE = `"use strict";
const { parentPort } = require("worker_threads");
globalThis.self = globalThis;
globalThis.postMessage = (message) => parentPort.postMessage(message);
parentPort.on("message", (data) => globalThis.self.onmessage && globalThis.self.onmessage({ data }));
`;
class NodeWebWorker {
  constructor() {
    this.inner = new Worker(PRELUDE + workerSource, { eval: true });
    this.onmessage = null;
    this.onerror = null;
    this.terminated = false;
    this.run = null; // the run of the last request the page sent
    this.inner.on("message", (data) => this.onmessage?.({ data }));
    this.inner.on("error", (error) => this.onerror?.(error));
  }
  postMessage(message, transfer) {
    if (message && message.run !== undefined) this.run = message.run;
    this.inner.postMessage(message, transfer);
  }
  terminate() {
    this.terminated = true;
    return this.inner.terminate();
  }
}

// One worker, one exchange: init (with the module bytes, as the page sends
// them), then the requests; resolves with the non-ready answers.
async function ask(messages) {
  assert.ok(workerSource, "the build ships no Lightning key worker");
  const worker = new NodeWebWorker();
  try {
    const answers = [];
    const done = new Promise((resolve, reject) => {
      const timeout = setTimeout(() => reject(new Error("the key worker did not answer in time")), 60000);
      worker.onmessage = ({ data }) => {
        answers.push(data);
        if (answers.filter((answer) => answer.type !== "ready").length === messages.length - 1) {
          clearTimeout(timeout);
          resolve();
        }
      };
      worker.onerror = (error) => {
        clearTimeout(timeout);
        reject(error);
      };
    });
    const wasm = wasmLoader.wasmModuleBytes();
    worker.postMessage({ type: "init", wasm: wasm.buffer }, [wasm.buffer]);
    for (const message of messages.slice(1)) worker.postMessage(message);
    await done;
    return answers.filter((answer) => answer.type !== "ready");
  } finally {
    await worker.terminate();
  }
}

test("the key worker derives the published LND node key on mainnet and testnet", async () => {
  const [mainnet] = await ask([{ type: "init" }, { type: "derive", run: 1, format: "aezeed", words: AEZEED_WORDS.split(" "), passphrase: "", coinType: 0 }]);
  assert.equal(mainnet.type, "derived");
  assert.equal(mainnet.result.nodePubKey, lndMainnet.nodePubKey);
  assert.equal(mainnet.result.path, "m/1017'/0'/6'/0/0");
  assert.deepEqual(Object.keys(mainnet.result).sort(), ["birthdayDays", "birthdayTimestamp", "coinType", "format", "internalVersion", "nodePubKey", "path"], "the derived answer carries public fields only");
  assert.ok(!JSON.stringify(mainnet).includes(lndMainnet.rootXprv), "the answer carries the root xprv");
  assert.ok(!JSON.stringify(mainnet).includes(AEZEED_ENTROPY_HEX), "the answer carries the decoded entropy");
  const [testnet] = await ask([{ type: "init" }, { type: "derive", run: 2, format: "aezeed", words: AEZEED_WORDS.split(" "), passphrase: "", coinType: 1 }]);
  assert.equal(testnet.result.nodePubKey, lndTestnet.nodePubKey);
  assert.equal(testnet.result.path, "m/1017'/1'/6'/0/0");
});

test("the key worker derives the LDK two-stage node key", async () => {
  const [derived, revealed] = await ask([{ type: "init" }, { type: "derive", run: 3, format: "bip39", words: LDK_WORDS.split(" "), passphrase: "" }, { type: "reveal", run: 3 }]);
  assert.equal(derived.result.nodePubKey, ldk.nodePubKey);
  assert.equal(derived.result.path, "m/0'");
  assert.deepEqual(Object.keys(derived.result).sort(), ["format", "nodePubKey", "path"], "the derived answer carries public fields only");
  assert.equal(revealed.secrets.rootXprv, ldk.rootXprv);
  assert.equal(revealed.secrets.entropyHex, null, "LDK has no decoded entropy to reveal");
});

test("the key worker derives the CLN node id, descriptors and addresses", async () => {
  const [derived, revealed] = await ask([{ type: "init" }, { type: "derive", run: 11, format: "cln-hsm", words: CLN_WORDS.split(" "), text: CLN_WORDS, passphrase: "", network: "bitcoin" }, { type: "reveal", run: 11 }]);
  assert.equal(derived.type, "derived");
  assert.equal(derived.result.nodePubKey, CLN_NODE_ID);
  assert.deepEqual(derived.result.descriptors, CLN_DESCRIPTORS);
  assert.equal(derived.result.path, "m/86'/0'/0'");
  assert.deepEqual(derived.result.addresses, clnExpectedAddresses("bitcoin"));
  assert.deepEqual(Object.keys(derived.result).sort(), ["addresses", "descriptors", "format", "network", "nodePubKey", "path", "xpub"], "the CLN answer carries public fields only");
  assert.ok(!JSON.stringify(derived).includes(CLN_WORDS), "the answer carries the mnemonic");
  assert.ok(!JSON.stringify(derived).includes(clnXprv), "the answer carries the account xprv");
  assert.equal(revealed.secrets.rootXprv, clnXprv, "reveal returns the BIP86 account xprv");
  assert.equal(revealed.secrets.entropyHex, null, "CLN has no decoded entropy to reveal");
  // The test network keeps the node id and changes the key version and prefix.
  const [testnet] = await ask([{ type: "init" }, { type: "derive", run: 12, format: "cln-hsm", words: CLN_WORDS.split(" "), text: CLN_WORDS, passphrase: "", network: "testnet" }]);
  assert.equal(testnet.result.nodePubKey, CLN_NODE_ID);
  assert.ok(testnet.result.descriptors.every((descriptor) => descriptor.includes("tpub")), "the testnet descriptors use tpub");
  assert.deepEqual(testnet.result.addresses, clnExpectedAddresses("testnet"));
});

test("reveal returns the secret text on request, and nothing without a derivation", async () => {
  const [derived, revealed] = await ask([{ type: "init" }, { type: "derive", run: 21, format: "aezeed", words: AEZEED_WORDS.split(" "), passphrase: "", coinType: 0 }, { type: "reveal", run: 21 }]);
  assert.equal(derived.type, "derived");
  assert.equal(revealed.type, "revealed");
  assert.equal(revealed.secrets.entropyHex, AEZEED_ENTROPY_HEX);
  assert.equal(revealed.secrets.rootXprv, lndMainnet.rootXprv);
  assert.match(revealed.secrets.saltHex, /^[0-9a-f]{10}$/);
  const [empty] = await ask([{ type: "init" }, { type: "reveal", run: 22 }]);
  assert.equal(empty.secrets, null, "a worker that never derived has no secret to reveal");
});

test("load-hsm takes the type-2 file bytes and the page never receives the mnemonic", async () => {
  const [loaded, derived] = await ask([
    { type: "init" },
    { type: "load-hsm", run: 31, bytes: clnType2File(CLN_WORDS) },
    { type: "derive", run: 31, format: "cln-hsm", words: [], text: "", passphrase: "", network: "bitcoin" },
  ]);
  assert.equal(loaded.type, "hsm-loaded");
  assert.deepEqual(Object.keys(loaded).sort(), ["request", "run", "type"], "the loaded answer carries no mnemonic");
  assert.equal(derived.result.nodePubKey, CLN_NODE_ID, "the worker derived from the file's words");
  const wire = JSON.stringify([loaded, derived]);
  assert.ok(!wire.includes("abandon"), "no word of the mnemonic reached the page");
  assert.ok(!wire.includes(clnXprv), "the account xprv reached the page");
});

test("the worker answers scrubbed after dropping its secrets and retiring its WebAssembly", async () => {
  const [derived, revealed, scrubbed, emptyReveal, after] = await ask([
    { type: "init" },
    { type: "derive", run: 51, format: "aezeed", words: AEZEED_WORDS.split(" "), passphrase: "", coinType: 0 },
    { type: "reveal", run: 51 },
    { type: "scrub" },
    { type: "reveal", run: 52 },
    { type: "derive", run: 53, format: "aezeed", words: AEZEED_WORDS.split(" "), passphrase: "", coinType: 0 },
  ]);
  assert.equal(derived.type, "derived");
  assert.equal(revealed.secrets.rootXprv, lndMainnet.rootXprv, "the worker held no secret before the scrub");
  assert.equal(scrubbed.type, "scrubbed", "the worker did not answer the scrub");
  assert.equal(emptyReveal.secrets, null, "the scrub left a secret to reveal");
  // The scrub retired the worker's own WebAssembly instance: a later derive
  // is refused, as after End Session on the page.
  assert.equal(after.type, "error");
  assert.match(after.error.message, /session has ended/);
});

test("refusals carry the same keyed codes as today", async () => {
  // A bad BIP39 checksum (LDK): today's keyed error carries no code.
  const bad = "abandon ".repeat(12).trim();
  const [checksum] = await ask([{ type: "init" }, { type: "derive", run: 41, format: "bip39", words: bad.split(" "), passphrase: "" }]);
  assert.equal(checksum.type, "error");
  assert.match(checksum.error.key, /checksum/i);
  assert.equal(checksum.error.code, undefined, "today's bad-checksum refusal carries no code");
  // CLN typed words with a bad checksum: hsm-secret.js's code.
  const [clnBad] = await ask([{ type: "init" }, { type: "derive", run: 42, format: "cln-hsm", words: bad.split(" "), text: bad, passphrase: "", network: "bitcoin" }]);
  assert.equal(clnBad.type, "error");
  assert.equal(clnBad.error.code, "hsm-secret-invalid-mnemonic");
  // A type-3 hsm_secret file: the page's own keyed refusal, now from the worker.
  const withPassphrase = clnType2File(CLN_WORDS);
  withPassphrase[0] = 0x42;
  const [refused] = await ask([{ type: "init" }, { type: "load-hsm", run: 43, bytes: withPassphrase }]);
  assert.equal(refused.type, "error");
  assert.equal(refused.request, "load-hsm");
  assert.equal(refused.error.code, "hsm-secret-passphrase");
  // A wrong aezeed passphrase: the aezeed.js taxonomy, unchanged.
  const [wrong] = await ask([{ type: "init" }, { type: "derive", run: 44, format: "aezeed", words: AEZEED_WORDS.split(" "), passphrase: "wrong", coinType: 0 }]);
  assert.equal(wrong.type, "error");
  assert.match(wrong.error.key ?? wrong.error.message, /passphrase/i);
});

// ── The page side: what the Lightning card holds ────────────────────────────

const spawned = [];
const nodeFactory = () => {
  const worker = new NodeWebWorker();
  spawned.push(worker);
  return { worker, url: null };
};

// The full Lightning card over a mini DOM (the fixture test/lightning.test.mjs
// uses), with the shipped worker string injected as the worker factory.
function lnPage(network = "mainnet") {
  const page = new MiniDocument();
  globalThis.document = page;
  page.body.innerHTML = '<select id="ln-format"><option value="aezeed" selected>aezeed · LND cipher seed</option><option value="bip39">BIP-39 · LDK (ldk-node)</option><option value="cln-hsm">Core Lightning hsm_secret</option></select>'
    + '<label id="ln-network-field">Network<output id="ln-network-value"></output><span id="ln-network-note"></span></label>'
    + '<button class="btn secondary" id="ln-hsm-upload" type="button">Choose hsm_secret</button><input type="file" id="ln-hsm-file" hidden>'
    + '<textarea id="ln-seed"></textarea><input id="ln-pass" type="password">'
    + '<button id="ln-go" type="button"></button><button id="ln-wipe" type="button"></button>'
    + '<p id="ln-session"></p><p id="ln-error"></p><div id="ln-out"></div>'
    + '<span id="ln-seed-help"></span>';
  if (ln.hodlLnSetWorkerFactory) ln.hodlLnSetWorkerFactory(nodeFactory);
  ln.hodlInitLn({ journalLog() {}, copyIcon: () => "", pageNetwork: typeof network === "function" ? network : () => network });
  return page;
}

const until = async (condition, what) => {
  for (let i = 0; i < 400; i++) {
    if (condition()) return;
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  assert.fail(`timed out waiting for ${what}`);
};

const cleanup = async () => {
  // Retire first: it stops the live worker (confirmed or by the bound),
  // adopts any stop still waiting on its bound, and reports — then forgets —
  // an unconfirmed stop this test left behind. Terminating the raw workers
  // alone would leave the stop unconfirmed and the next retire test would
  // read it as its own.
  await ln.hodlLnRetireWorker();
  ln.hodlLnWipeMem();
  for (const worker of spawned.splice(0)) await worker.terminate();
  delete globalThis.document;
};

test("the page derives in the worker and holds the secret text only while revealed", async () => {
  const page = lnPage();
  try {
    page.getElementById("ln-seed").value = AEZEED_WORDS;
    page.getElementById("ln-go").onclick();
    await until(() => page.getElementById("ln-out").innerHTML.includes(lndMainnet.nodePubKey), "the derived node key");
    const worker = spawned.at(-1);
    assert.ok(worker, "the derivation ran in a key worker");
    const html = page.getElementById("ln-out").innerHTML;
    assert.ok(!html.includes(lndMainnet.rootXprv), "the page shows the root xprv while hidden");
    assert.ok(!html.includes(AEZEED_ENTROPY_HEX), "the page shows the decoded entropy while hidden");
    // Reveal asks the worker for the secret text; hiding drops it again.
    const reveal = page.getElementById("ln-reveal");
    reveal.checked = true;
    reveal.dispatchEvent({ type: "change" });
    await until(() => page.getElementById("ln-root-xprv"), "the revealed xprv");
    assert.ok(page.getElementById("ln-out").innerHTML.includes(lndMainnet.rootXprv));
    assert.ok(page.getElementById("ln-out").innerHTML.includes(AEZEED_ENTROPY_HEX));
    const hide = page.getElementById("ln-reveal");
    hide.checked = false;
    hide.dispatchEvent({ type: "change" });
    assert.equal(page.getElementById("ln-root-xprv"), null, "hiding removes the secret text");
    assert.ok(!page.getElementById("ln-out").innerHTML.includes(lndMainnet.rootXprv));
    // A reveal answer that lands after the user hid again is dropped.
    worker.onmessage?.({ data: { type: "revealed", run: worker.run, secrets: { entropyHex: "00", saltHex: "00", rootXprv: lndMainnet.rootXprv } } });
    assert.equal(page.getElementById("ln-root-xprv"), null, "a reveal answer that arrived after hiding was kept");
    assert.ok(!page.getElementById("ln-out").innerHTML.includes(lndMainnet.rootXprv));
  } finally {
    await cleanup();
  }
});

test("Clear and a network change terminate the worker, and its late answers are ignored", async () => {
  let network = "mainnet";
  const page = lnPage(() => network);
  try {
    page.getElementById("ln-seed").value = AEZEED_WORDS;
    page.getElementById("ln-go").onclick();
    await until(() => page.getElementById("ln-out").innerHTML.includes(lndMainnet.nodePubKey), "the node key");
    const first = spawned.at(-1);
    assert.ok(first, "the derivation ran in a key worker");
    network = "testnet";
    page.dispatchEvent(new Event("hodl:network-default"));
    await until(() => first.terminated, "the network change terminating the worker");
    assert.equal(page.getElementById("ln-node-pubkey"), null, "the result survived the network change");
    // A late answer from the stopped worker must not bring the old result back.
    first.onmessage?.({ data: { type: "derived", run: first.run, result: { format: "aezeed", coinType: 0, nodePubKey: "02" + "00".repeat(32), path: "m/1017'/0'/6'/0/0", internalVersion: 0, birthdayDays: 0, birthdayTimestamp: 1231006505 } } });
    assert.equal(page.getElementById("ln-node-pubkey"), null, "a stopped worker's answer was rendered");
    // Deriving again spawns a fresh worker; Clear terminates it too.
    page.getElementById("ln-go").onclick();
    await until(() => page.getElementById("ln-out").innerHTML.includes(lndTestnet.nodePubKey), "the testnet key");
    const second = spawned.at(-1);
    assert.ok(second && second !== first, "a new worker was spawned");
    page.getElementById("ln-wipe").onclick();
    await until(() => second.terminated, "Clear terminating the worker");
    assert.equal(page.getElementById("ln-out").innerHTML, "", "Clear left the result on screen");
  } finally {
    await cleanup();
  }
});

test("the page terminates the worker on its scrubbed answer, ahead of the bound", async () => {
  const page = lnPage();
  try {
    page.getElementById("ln-seed").value = AEZEED_WORDS;
    page.getElementById("ln-go").onclick();
    await until(() => page.getElementById("ln-out").innerHTML.includes(lndMainnet.nodePubKey), "the node key");
    const worker = spawned.at(-1);
    assert.ok(worker, "the derivation ran in a key worker");
    let terminatedOnScrubbed = null;
    const pageHandler = worker.onmessage;
    worker.onmessage = (event) => {
      pageHandler(event);
      if (event.data && event.data.type === "scrubbed") terminatedOnScrubbed = worker.terminated;
    };
    page.getElementById("ln-wipe").onclick();
    assert.equal(worker.terminated, false, "the worker was terminated before it answered the scrub");
    await until(() => worker.terminated, "the scrubbed worker's termination");
    assert.equal(terminatedOnScrubbed, true, "the termination did not follow the scrubbed answer");
  } finally {
    await cleanup();
  }
});

test("the page terminates a worker that never answers the scrub after a bound", async () => {
  const page = lnPage();
  const silent = [];
  ln.hodlLnSetWorkerFactory(() => {
    const worker = {
      onmessage: null,
      onerror: null,
      terminated: false,
      postMessage() {}, // never answers: no scrubbed answer ever comes
      terminate() {
        this.terminated = true;
      },
    };
    silent.push(worker);
    spawned.push(worker);
    return { worker, url: null };
  });
  try {
    page.getElementById("ln-seed").value = AEZEED_WORDS;
    page.getElementById("ln-go").onclick();
    const worker = silent.at(-1);
    assert.ok(worker, "the derive spawned no worker");
    page.getElementById("ln-wipe").onclick();
    assert.equal(worker.terminated, false, "a worker that never answered was terminated before the bound");
    await until(() => worker.terminated, "the bound termination of the silent worker");
  } finally {
    ln.hodlLnSetWorkerFactory(nodeFactory);
    // Consume the unconfirmed stop the bound left behind, or the next retire test sees it.
    await ln.hodlLnRetireWorker();
    await cleanup();
  }
});

test("a crashed worker is terminated and its blob URL revoked at once", async () => {
  const page = lnPage();
  const revoked = [];
  const originalRevoke = URL.revokeObjectURL;
  URL.revokeObjectURL = (url) => {
    revoked.push(url);
  };
  ln.hodlLnSetWorkerFactory(() => {
    const worker = new NodeWebWorker();
    spawned.push(worker);
    return { worker, url: "blob:ln-key-worker-test" };
  });
  try {
    page.getElementById("ln-seed").value = AEZEED_WORDS;
    page.getElementById("ln-go").onclick();
    await until(() => page.getElementById("ln-out").innerHTML.includes(lndMainnet.nodePubKey), "the node key");
    const worker = spawned.at(-1);
    worker.onerror?.({ message: "boom" });
    assert.equal(worker.terminated, true, "the crashed worker was not terminated at once");
    assert.deepEqual(revoked, ["blob:ln-key-worker-test"], "the crashed worker's blob URL was not revoked");
    assert.equal(page.getElementById("ln-error").textContent, "boom");
  } finally {
    URL.revokeObjectURL = originalRevoke;
    ln.hodlLnSetWorkerFactory(nodeFactory);
    // Consume the unconfirmed stop the crash left behind, or the next retire test sees it.
    await ln.hodlLnRetireWorker();
    await cleanup();
  }
});

test("the page resets the file input after the transfer detaches the hsm_secret buffer", async () => {
  const page = lnPage();
  try {
    page.getElementById("ln-format").value = "cln-hsm";
    const fileInput = page.getElementById("ln-hsm-file");
    const bytes = clnType2File(CLN_WORDS);
    fileInput.files = [{ arrayBuffer: async () => bytes.buffer }];
    // node:worker_threads honours the transfer list: the post detaches the
    // page's view of the bytes, so wiping it would throw a TypeError and
    // skip the input reset (the browser failure this pins).
    await fileInput.onchange();
    assert.equal(bytes.byteLength, 0, "the worker did not detach the transferred buffer");
    assert.equal(fileInput.value, "", "the file input was not reset");
    await until(() => page.getElementById("ln-session").textContent.length > 0, "the hsm-loaded status");
    page.getElementById("ln-go").onclick();
    await until(() => page.getElementById("ln-out").innerHTML.includes(CLN_NODE_ID), "the derived node id");
  } finally {
    await cleanup();
  }
});

test("picking a new hsm_secret file drops a Derive queued for the earlier one", async () => {
  const page = lnPage();
  try {
    page.getElementById("ln-format").value = "cln-hsm";
    const fileInput = page.getElementById("ln-hsm-file");
    const idle = page.getElementById("ln-session").textContent;
    let finishA;
    fileInput.files = [{ arrayBuffer: () => new Promise((resolve) => { finishA = () => resolve(clnType2File(CLN_WORDS).buffer); }) }];
    const readingA = fileInput.onchange();
    page.getElementById("ln-go").onclick(); // queued behind file A's read
    fileInput.files = [{ arrayBuffer: async () => clnType2File(CLN_WORDS).buffer }];
    await fileInput.onchange();
    await until(() => page.getElementById("ln-session").textContent !== idle, "file B's loaded status");
    finishA();
    await readingA;
    await new Promise((resolve) => setTimeout(resolve, 1500));
    assert.equal(page.getElementById("ln-out").innerHTML, "", "a Derive queued for file A ran against file B without a click");
  } finally {
    await cleanup();
  }
});

test("a worker crash during an hsm_secret read does not leave Derive waiting for that read", async () => {
  const page = lnPage();
  try {
    // A live worker from an earlier derive, for the crash to retire.
    page.getElementById("ln-seed").value = AEZEED_WORDS;
    page.getElementById("ln-go").onclick();
    await until(() => page.getElementById("ln-out").innerHTML.includes(lndMainnet.nodePubKey), "the node key");
    page.getElementById("ln-format").value = "cln-hsm";
    const fileInput = page.getElementById("ln-hsm-file");
    let finishRead;
    const bytes = clnType2File(CLN_WORDS);
    fileInput.files = [{ arrayBuffer: () => new Promise((resolve) => { finishRead = () => resolve(bytes.buffer); }) }];
    const reading = fileInput.onchange();
    spawned.at(-1).onerror?.({ message: "boom" });
    finishRead();
    await reading;
    page.getElementById("ln-go").onclick();
    // The click must be answered (a keyed refusal for the dropped file), not
    // queued behind a read the crash superseded.
    await until(() => (page.getElementById("ln-error").dataset.code || "").length > 0, "an answer to the Derive click");
    assert.equal(page.getElementById("ln-out").innerHTML, "", "a derive ran from a read the crash superseded");
  } finally {
    await cleanup();
  }
});

test("a refused hsm_secret file does not leave the earlier file's read status", async () => {
  const page = lnPage();
  try {
    page.getElementById("ln-format").value = "cln-hsm";
    const fileInput = page.getElementById("ln-hsm-file");
    const idle = page.getElementById("ln-session").textContent;
    fileInput.files = [{ arrayBuffer: async () => clnType2File(CLN_WORDS).buffer }];
    await fileInput.onchange();
    await until(() => page.getElementById("ln-session").textContent !== idle, "the hsm-loaded status");
    const readStatus = page.getElementById("ln-session").textContent;
    const refused = clnType2File(CLN_WORDS);
    refused[0] = 0x42; // a type-3 (passphrase) file: the worker refuses it
    fileInput.files = [{ arrayBuffer: async () => refused.buffer }];
    await fileInput.onchange();
    await until(() => page.getElementById("ln-error").dataset.code === "hsm-secret-passphrase", "the type-3 refusal");
    assert.notEqual(page.getElementById("ln-session").textContent, readStatus, "the dropped file's read status is still shown");
  } finally {
    await cleanup();
  }
});

test("a file that cannot be read does not leave the earlier file's read status", async () => {
  const page = lnPage();
  try {
    page.getElementById("ln-format").value = "cln-hsm";
    const fileInput = page.getElementById("ln-hsm-file");
    const idle = page.getElementById("ln-session").textContent;
    fileInput.files = [{ arrayBuffer: async () => clnType2File(CLN_WORDS).buffer }];
    await fileInput.onchange();
    await until(() => page.getElementById("ln-session").textContent !== idle, "the hsm-loaded status");
    const readStatus = page.getElementById("ln-session").textContent;
    fileInput.files = [{ arrayBuffer: async () => { throw new Error("NotReadableError"); } }];
    await fileInput.onchange();
    assert.ok(page.getElementById("ln-error").textContent.length > 0, "the read failure was not reported");
    assert.notEqual(page.getElementById("ln-session").textContent, readStatus, "the dropped file's read status is still shown");
  } finally {
    await cleanup();
  }
});

function renderInlineLnFrame(text, css = "", template = "<style>/*FRAME_CSS*/</style><script>/*FRAME_JS*/</script>") {
  const source = readFileSync(new URL("../scripts/build.mjs", import.meta.url), "utf8");
  const frame = source.slice(source.indexOf('let lnFrame ='), source.indexOf('const jsMain ='));
  return runInNewContext("(async () => {" + frame + "return lnFrame;})()", {
    preview: true, SRC: "", join: (_, path) => path, css, lnWorker: "",
    build: async () => ({ outputFiles: [{ text }] }),
    read: () => template,
  });
}

test("the inline Lightning frame rejects both HTML script boundaries", async () => {
  assert.equal(await renderInlineLnFrame("void 0"), "<style></style><script>void 0</script>");
  for (const text of ["</ScRiPt>", "<!--"]) await assert.rejects(renderInlineLnFrame(text), /unsafe/);
});

test("the inline Lightning frame template requires each marker exactly once and rejects injected markers", async () => {
  const template = "<style>/*FRAME_CSS*/</style><script>/*FRAME_JS*/</script>";
  const text = 'void "$&"', css = 'body::after { content: "$&"; }';
  assert.equal(await renderInlineLnFrame(text, css, template),
    "<style>" + css + "</style><script>" + text + "</script>");
  for (const marker of ["/*FRAME_CSS*/", "/*FRAME_JS*/"]) {
    await assert.rejects(renderInlineLnFrame(text, css, template.replace(marker, "")), /marker/);
    await assert.rejects(renderInlineLnFrame(text, css, template + marker), /marker/);
    await assert.rejects(renderInlineLnFrame(text, css + marker, template), /marker/);
    await assert.rejects(renderInlineLnFrame(text + marker, css, template), /marker/);
  }
});

test("scripts/build.mjs injects the bundled worker source as __LN_WORKER_SOURCE__", () => {
  const build = readFileSync(new URL("../scripts/build.mjs", import.meta.url), "utf8");
  assert.match(build, /__LN_WORKER_SOURCE__: JSON\.stringify\(/, "the page bundle must carry the key worker source");
});

// An hsm_secret file over 1 KiB is refused before it is read whole, as every
// other file input checks its size first (red-team sweep 0eed735, lightning #1).
test("an oversized hsm_secret file is refused without being read", async () => {
  const page = lnPage();
  try {
    page.getElementById("ln-format").value = "cln-hsm";
    const fileInput = page.getElementById("ln-hsm-file");
    let read = false;
    fileInput.files = [{ size: 5_000_000, arrayBuffer: async () => { read = true; return new ArrayBuffer(8); } }];
    await fileInput.onchange();
    assert.equal(read, false, "the oversized file was read whole");
    assert.equal(page.getElementById("ln-error").dataset.code, "hsm-secret-too-large");
    assert.equal(fileInput.value, "", "the file input was not reset");
    // A real type-2 file, with its size, still loads. This test runs before
    // the End Session one, which retires the module for the rest of the run.
    const bytes = clnType2File(CLN_WORDS);
    fileInput.files = [{ size: bytes.length, arrayBuffer: async () => bytes.buffer }];
    const idle = page.getElementById("ln-session").textContent;
    await fileInput.onchange();
    await until(() => page.getElementById("ln-session").textContent !== idle, "the hsm-loaded status");
    assert.equal(page.getElementById("ln-error").dataset.code, "", "the earlier refusal is cleared");
  } finally {
    await cleanup();
  }
});

// End Session's retire (hodlLnRetireWorker): the worker gets its bounded
// chance to confirm the scrub, and End Session's synthetic pagehide leaves
// an awaited worker to its answer; a browser-made pagehide still kills at
// once. These derive, so they run before the module-retiring test below.

test("hodlLnRetireWorker resolves true when the worker confirms its wipe", async () => {
  const page = lnPage();
  try {
    page.getElementById("ln-seed").value = AEZEED_WORDS;
    page.getElementById("ln-go").onclick();
    await until(() => page.getElementById("ln-out").innerHTML.includes(lndMainnet.nodePubKey), "the node key");
    const worker = spawned.at(-1);
    assert.ok(worker, "the derivation ran in a key worker");
    let terminatedOnScrubbed = null;
    const pageHandler = worker.onmessage;
    worker.onmessage = (event) => {
      pageHandler(event);
      if (event.data && event.data.type === "scrubbed") terminatedOnScrubbed = worker.terminated;
    };
    assert.equal(await ln.hodlLnRetireWorker(), true, "a confirmed wipe was not accepted");
    assert.equal(terminatedOnScrubbed, true, "the worker was terminated before it answered the scrub");
  } finally {
    await cleanup();
  }
});

test("End Session's synthetic pagehide leaves an awaited worker to its answer", async () => {
  const page = lnPage();
  try {
    page.getElementById("ln-seed").value = AEZEED_WORDS;
    page.getElementById("ln-go").onclick();
    await until(() => page.getElementById("ln-out").innerHTML.includes(lndMainnet.nodePubKey), "the node key");
    const worker = spawned.at(-1);
    assert.ok(worker, "the derivation ran in a key worker");
    const retiring = ln.hodlLnRetireWorker();
    ln.hodlLnPagehide({ isTrusted: false });
    assert.equal(worker.terminated, false, "the synthetic pagehide killed the worker End Session is waiting on");
    assert.equal(await retiring, true, "the worker did not confirm its wipe");
    assert.equal(worker.terminated, true, "the answered worker was not terminated");
  } finally {
    await cleanup();
  }
});

test("a browser-made pagehide terminates an awaited worker in the same turn", async () => {
  const page = lnPage();
  try {
    page.getElementById("ln-seed").value = AEZEED_WORDS;
    page.getElementById("ln-go").onclick();
    await until(() => page.getElementById("ln-out").innerHTML.includes(lndMainnet.nodePubKey), "the node key");
    const worker = spawned.at(-1);
    assert.ok(worker, "the derivation ran in a key worker");
    const retiring = ln.hodlLnRetireWorker();
    ln.hodlLnPagehide({ isTrusted: true });
    assert.equal(worker.terminated, true, "a real pagehide did not terminate the worker at once");
    assert.equal(await retiring, false, "a worker killed before its answer counted as confirmed");
  } finally {
    await cleanup();
  }
});

test("hodlLnRetireWorker resolves false after the bound for a worker that never answers", async () => {
  const page = lnPage();
  const silent = [];
  ln.hodlLnSetWorkerFactory(() => {
    const worker = {
      onmessage: null,
      onerror: null,
      terminated: false,
      postMessage() {}, // never answers: no scrubbed answer ever comes
      terminate() {
        this.terminated = true;
      },
    };
    silent.push(worker);
    spawned.push(worker);
    return { worker, url: null };
  });
  try {
    page.getElementById("ln-seed").value = AEZEED_WORDS;
    page.getElementById("ln-go").onclick();
    const worker = silent.at(-1);
    assert.ok(worker, "the derive spawned no worker");
    const started = Date.now();
    assert.equal(await ln.hodlLnRetireWorker(), false, "a silent worker counted as confirmed");
    assert.ok(Date.now() - started >= 200, "the termination did not wait for the bound");
    assert.equal(worker.terminated, true, "the silent worker was not terminated");
  } finally {
    ln.hodlLnSetWorkerFactory(nodeFactory);
    await cleanup();
  }
});

test("hodlLnRetireWorker resolves true when there is no worker", async () => {
  const page = lnPage();
  try {
    assert.equal(await ln.hodlLnRetireWorker(), true, "nothing to wipe counted as unconfirmed");
  } finally {
    await cleanup();
  }
});

// A worker stopped without its "scrubbed" answer earlier in the session is
// remembered: the next End Session retire reports it once, then starts clean.
test("hodlLnRetireWorker reports a worker the Clear bound terminated earlier", async () => {
  const page = lnPage();
  const silent = [];
  ln.hodlLnSetWorkerFactory(() => {
    const worker = {
      onmessage: null,
      onerror: null,
      terminated: false,
      postMessage() {}, // never answers: no scrubbed answer ever comes
      terminate() {
        this.terminated = true;
      },
    };
    silent.push(worker);
    spawned.push(worker);
    return { worker, url: null };
  });
  try {
    page.getElementById("ln-seed").value = AEZEED_WORDS;
    page.getElementById("ln-go").onclick();
    const worker = silent.at(-1);
    assert.ok(worker, "the derive spawned no worker");
    page.getElementById("ln-wipe").onclick();
    await until(() => worker.terminated, "the bound termination of the silent worker");
    assert.equal(await ln.hodlLnRetireWorker(), false, "a worker the bound terminated unscrubbed counted as wiped");
  } finally {
    ln.hodlLnSetWorkerFactory(nodeFactory);
    await ln.hodlLnRetireWorker(); // consume the unconfirmed stop if the assertion above did not
    await cleanup();
  }
});

test("the retire after an unconfirmed stop starts clean", async () => {
  const page = lnPage();
  const silent = [];
  ln.hodlLnSetWorkerFactory(() => {
    const worker = {
      onmessage: null,
      onerror: null,
      terminated: false,
      postMessage() {}, // never answers: no scrubbed answer ever comes
      terminate() {
        this.terminated = true;
      },
    };
    silent.push(worker);
    spawned.push(worker);
    return { worker, url: null };
  });
  try {
    page.getElementById("ln-seed").value = AEZEED_WORDS;
    page.getElementById("ln-go").onclick();
    const worker = silent.at(-1);
    assert.ok(worker, "the derive spawned no worker");
    page.getElementById("ln-wipe").onclick();
    await until(() => worker.terminated, "the bound termination of the silent worker");
    assert.equal(await ln.hodlLnRetireWorker(), false, "a worker the bound terminated unscrubbed counted as wiped");
    assert.equal(await ln.hodlLnRetireWorker(), true, "the unconfirmed stop was reported more than once");
  } finally {
    ln.hodlLnSetWorkerFactory(nodeFactory);
    await ln.hodlLnRetireWorker(); // consume the unconfirmed stop if the assertions above did not
    await cleanup();
  }
});

test("hodlLnRetireWorker reports a worker that crashed earlier in the session", async () => {
  const page = lnPage();
  try {
    page.getElementById("ln-seed").value = AEZEED_WORDS;
    page.getElementById("ln-go").onclick();
    await until(() => page.getElementById("ln-out").innerHTML.includes(lndMainnet.nodePubKey), "the node key");
    const crashed = spawned.at(-1);
    assert.ok(crashed, "the derivation ran in a key worker");
    crashed.onerror?.({ message: "boom" });
    assert.equal(crashed.terminated, true, "the crashed worker was not terminated at once");
    assert.ok(!page.getElementById("ln-out").innerHTML.includes(lndMainnet.nodePubKey), "the crash cleared the first derivation's node key");
    page.getElementById("ln-go").onclick();
    await until(() => spawned.length > 1, "the new derivation's worker");
    await until(() => page.getElementById("ln-out").innerHTML.includes(lndMainnet.nodePubKey), "the second derivation's node key");
    const worker = spawned.at(-1);
    assert.notEqual(worker, crashed, "the new derivation reused the crashed worker");
    assert.equal(await ln.hodlLnRetireWorker(), false, "a worker that crashed unscrubbed earlier counted as wiped");
    assert.equal(worker.terminated, true, "the healthy worker was not terminated");
    assert.equal(await ln.hodlLnRetireWorker(), true, "the unconfirmed stop was reported more than once");
  } finally {
    await ln.hodlLnRetireWorker(); // consume the unconfirmed stop if the assertions above did not
    await cleanup();
  }
});

test("hodlLnRetireWorker resolves true after a Clear the worker confirmed", async () => {
  const page = lnPage();
  try {
    page.getElementById("ln-seed").value = AEZEED_WORDS;
    page.getElementById("ln-go").onclick();
    await until(() => page.getElementById("ln-out").innerHTML.includes(lndMainnet.nodePubKey), "the node key");
    const worker = spawned.at(-1);
    assert.ok(worker, "the derivation ran in a key worker");
    page.getElementById("ln-wipe").onclick();
    await until(() => worker.terminated, "the confirmed worker's termination");
    assert.equal(await ln.hodlLnRetireWorker(), true, "a Clear the worker confirmed counted as unconfirmed");
  } finally {
    await cleanup();
  }
});

// End Session retires the WebAssembly module for the rest of this process,
// so this test must stay last: nothing after it can derive.
test("after End Session the Lightning tool refuses to derive and terminates its live worker", async () => {
  const page = lnPage();
  try {
    page.getElementById("ln-seed").value = AEZEED_WORDS;
    page.getElementById("ln-go").onclick();
    await until(() => page.getElementById("ln-out").innerHTML.includes(lndMainnet.nodePubKey), "the node key");
    const live = spawned.at(-1);
    assert.ok(live, "the derivation ran in a key worker");
    const before = spawned.length;
    wasmLoader.retireWasm();
    assert.equal(wasmLoader.wasmRetired(), true, "the retired predicate does not report the retired session");
    assert.throws(() => wasmLoader.wasmModuleBytes(), /session has ended/, "the module bytes are still handed out after End Session");
    page.getElementById("ln-go").onclick();
    // The refusal's stable marker is its error code, not the English copy.
    assert.equal(page.getElementById("ln-error").dataset.code, "session-ended", "the refusal is not the session-ended error");
    assert.ok(page.getElementById("ln-error").textContent.length > 0, "the refusal is not shown in #ln-error");
    assert.equal(page.getElementById("ln-out").innerHTML, "", "a retired session derived a node key");
    assert.equal(spawned.length, before, "a key worker was spawned after End Session");
    await until(() => live.terminated, "the retired session's live worker was terminated");
  } finally {
    await cleanup();
  }
});

// Isolated Lightning frame message protocol.
{
  const source = {};
  const pubkey = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
  const result = { type: "node", pubkey };
  const read = (data, from = source, origin = "null") => frameEvent({ data, source: from, origin }, source);

  test("only the current opaque frame may report one public node key or bounded lifecycle events", () => {
    for (const data of [result, { type: "clear" }, { type: "reset" }, { type: "ready" }, { type: "size", height: 640 }])
      assert.deepEqual(read(data), data);
    for (const data of [null, 3, [], {}, { type: "size", height: 5000 }, { type: "size", height: NaN },
      { ...result, secrets: {} }, { ...result, pubkey: "04"+pubkey.slice(2) }, { ...result, pubkey: "xprv" },
      { type: "error", message: "private" }, { type: "clear", words: [] }])
      assert.equal(read(data), null);
    assert.equal(read(result, {}), null);
    assert.equal(read(result, source, "https://example.org"), null);
    assert.equal(frameEvent({ data: result, source: null, origin: "null" }, null), null);
  });

  test("frame accepts only bounded translated text, selected network and theme from its parent", () => {
    const config = { type: "settings", theme: "dark", network: "mainnet", lang: "en",
      labels: ["Seed", "Passphrase", "Derive", "Clear", "Format", "Failed", "Go offline", "Working"] };
    const accept = (data, from = source) => settingsEvent({ source: from, data }, source);
    assert.deepEqual(accept(config), config);
    const sparse = config.labels.slice();
    delete sparse[0];
    sparse.extra = "unexpected";
    assert.equal(accept({ ...config, labels: sparse }), null);
    assert.equal(accept(config, {}), null);
    for (const diff of [{ lang: 1 }, { theme: "red" }, { network: "other" }, { labels: [] },
      { labels: Array(8).fill({}) }, { labels: Array(8).fill("X".repeat(1025)) }, { words: [] }, { type: "derive" }])
      assert.equal(accept({ ...config, ...diff }), null);
  });
}

function isolatedFrameFixture({ createObjectURL = () => { throw new Error("unexpected worker creation"); }, Worker, setTimeout, clearTimeout } = {}) {
  const messages = [], timers = new Map(), nodes = new Map();
  let timerId = 0;
  const window = new EventTarget(), document = new EventTarget();
  const parent = { postMessage: message => messages.push(JSON.parse(JSON.stringify(message))) };
  window.setTimeout = (fn, ms) => { timers.set(++timerId, { fn, ms }); return timerId; };
  window.clearTimeout = id => timers.delete(id);
  document.visibilityState = "visible";
  document.documentElement = { dataset: {} };
  document.getElementById = id => {
    if (!nodes.has(id)) nodes.set(id, Object.assign(new EventTarget(), { value: "", disabled: false, textContent: "" }));
    return nodes.get(id);
  };
  const code = readFileSync(new URL("../src/js/ln-frame.js", import.meta.url), "utf8").replace(/^import .*;$/gm, "");
  runInNewContext(code, { window, document, parent, navigator: { onLine: false }, settingsEvent, retireEvent, initConcealOnLeave,
    ResizeObserver: class { observe() {} }, URL: { createObjectURL, revokeObjectURL() {} }, Blob, Worker, setTimeout, clearTimeout,
    atob, ENTROPYLAB_WASM_B64: "", __LN_WORKER_SOURCE__: "" });
  const settings = network => window.dispatchEvent(Object.assign(new Event("message"), {
    source: parent, data: { type: "settings", network, lang: "en", theme: "dark", labels: ["", "", "", "", "", "Failed", "", ""] },
  }));
  const retire = (from = parent) => window.dispatchEvent(Object.assign(new Event("message"), { source: from, data: { type: "retire" } }));
  settings("mainnet");
  return { window, document, messages, timers, get: document.getElementById, settings, retire };
}

test("isolated Lightning input is wiped on blur, tab hide, print and idle", () => {
  const triggers = [
    f => f.window.dispatchEvent(new Event("blur")),
    f => { f.document.visibilityState = "hidden"; f.document.dispatchEvent(new Event("visibilitychange")); },
    f => f.window.dispatchEvent(new Event("beforeprint")),
    f => {
      const timer = [...f.timers.values()].find(timer => timer.ms === 5 * 60 * 1000);
      assert.ok(timer, "frame idle timer not armed");
      timer.fn();
    },
  ];
  for (const trigger of triggers) {
    const f = isolatedFrameFixture();
    f.get("words").value = "dummy input";
    f.get("pass").value = "dummy passphrase";
    const count = f.messages.length;
    trigger(f);
    assert.deepEqual([f.get("words").value, f.get("pass").value], ["", ""]);
    assert.deepEqual(f.messages.slice(count), [], "concealment must not reset the already-public node key");
  }
});

test("a network change wipes and locks the retiring Lightning frame", () => {
  const f = isolatedFrameFixture();
  assert.equal(f.get("derive").disabled, false);
  f.get("words").value = "dummy input";
  f.get("pass").value = "dummy passphrase";
  f.settings("testnet");
  assert.deepEqual([f.get("words").value, f.get("pass").value], ["", ""]);
  for (const id of ["words", "pass", "format", "derive"]) assert.equal(f.get(id).disabled, true, id);
  assert.deepEqual(f.messages.at(-1), { type: "clear" });
  f.settings("testnet");
  f.get("derive").dispatchEvent(new Event("click"));
  assert.equal(f.get("derive").disabled, true);
  assert.ok(!f.messages.some(message => message.type === "node"));
  assert.deepEqual(f.messages, [{ type: "ready" }, { type: "reset" }, { type: "clear" }, { type: "reset" }]);
});

test("isolated Lightning input edits and explicit Clear invalidate the public result", () => {
  const f = isolatedFrameFixture();
  f.get("words").dispatchEvent(new Event("input"));
  f.get("format").dispatchEvent(new Event("change"));
  f.get("clear").dispatchEvent(new Event("click"));
  assert.deepEqual(f.messages, [
    { type: "ready" }, { type: "reset" }, { type: "reset" }, { type: "reset" }, { type: "clear" },
  ]);
});


test("isolated Lightning reports a worker URL creation failure without a public key", () => {
  const f = isolatedFrameFixture({ createObjectURL() { throw new Error("blob URL unavailable"); } });
  f.get("words").value = LDK_WORDS;
  f.get("derive").dispatchEvent(new Event("click"));
  assert.equal(f.get("status").textContent, "Failed");
  assert.equal(f.get("derive").disabled, false);
  assert.deepEqual(f.messages, [{ type: "ready" }, { type: "reset" }]);
});

// End Session's retire handshake with the isolated frame: the host asks the
// frame to wipe and stop, counts it wiped only on the frame's own "retired"
// confirmation inside a bound, and then removes it.

test("frameEvent accepts a retired confirmation only from the current opaque frame", () => {
  const source = {};
  const read = (data, from = source, origin = "null") => frameEvent({ data, source: from, origin }, source);
  assert.deepEqual(read({ type: "retired" }), { type: "retired" });
  assert.equal(read({ type: "retired", secrets: {} }), null);
  assert.equal(read({ type: "retired" }, {}), null);
  assert.equal(read({ type: "retired" }, source, "https://example.org"), null);
});

test("retireEvent accepts only an exact retire request from the current source", () => {
  const source = {};
  const retire = (data, from = source, current = source) => retireEvent({ data, source: from }, current);
  assert.equal(retire({ type: "retire" }), true);
  assert.equal(retire({ type: "retire", extra: 1 }), false);
  assert.equal(retire({ type: "settings" }), false);
  assert.equal(retire({ type: "retire" }, {}), false);
  assert.equal(retire({ type: "retire" }, source, null), false);
});

test("a retire wipes the idle isolated frame and confirms exactly once", () => {
  const f = isolatedFrameFixture();
  f.get("words").value = "dummy input";
  f.get("pass").value = "dummy passphrase";
  f.retire();
  assert.deepEqual([f.get("words").value, f.get("pass").value], ["", ""]);
  assert.deepEqual(f.messages.filter(message => message.type === "retired"), [{ type: "retired" }]);
  assert.ok(!f.messages.some(message => message.type === "clear"), "the retire asked the host to replace the frame");
  f.retire();
  assert.deepEqual(f.messages.filter(message => message.type === "retired"), [{ type: "retired" }], "a repeated retire posted a second retired");
});

// A Worker fake that records what the frame posts to it and its termination,
// plus a clock the test fires by hand, so a derivation can be in flight.
function fakeWorkerContext() {
  const workers = [], timers = new Map();
  let timerId = 0;
  class FakeWorker {
    constructor() {
      this.onmessage = null;
      this.onerror = null;
      this.sent = [];
      this.terminated = false;
      workers.push(this);
    }
    postMessage(message) { this.sent.push(JSON.parse(JSON.stringify(message))); }
    terminate() { this.terminated = true; }
  }
  return { workers, timers, Worker: FakeWorker,
    setTimeout: (fn, ms) => { timers.set(++timerId, { fn, ms }); return timerId; },
    clearTimeout: id => timers.delete(id) };
}

test("the isolated frame confirms its retire only after the worker answers the scrub", () => {
  const fake = fakeWorkerContext();
  const f = isolatedFrameFixture({ createObjectURL: () => "blob:ln-frame-test", ...fake });
  f.get("words").value = LDK_WORDS;
  f.get("derive").dispatchEvent(new Event("click"));
  const worker = fake.workers.at(-1);
  assert.ok(worker, "the derive click spawned no worker");
  assert.equal(worker.terminated, false);
  f.retire();
  assert.deepEqual(worker.sent.filter(message => message.type === "scrub"), [{ type: "scrub" }], "the retire did not ask the worker to scrub");
  assert.ok(!f.messages.some(message => message.type === "retired"), "retired was posted before the worker confirmed");
  assert.ok(!f.messages.some(message => message.type === "clear"), "the retire asked the host to replace the frame");
  worker.onmessage({ data: { type: "scrubbed" } });
  assert.equal(worker.terminated, true, "the answered worker was not terminated");
  assert.deepEqual(f.messages.filter(message => message.type === "retired"), [{ type: "retired" }], "the confirmed wipe was not reported exactly once");
});

test("the isolated frame never confirms a retire its worker did not answer", () => {
  const fake = fakeWorkerContext();
  const f = isolatedFrameFixture({ createObjectURL: () => "blob:ln-frame-test", ...fake });
  f.get("words").value = LDK_WORDS;
  f.get("derive").dispatchEvent(new Event("click"));
  const worker = fake.workers.at(-1);
  assert.ok(worker, "the derive click spawned no worker");
  f.retire();
  const bound = [...fake.timers.values()].find(timer => timer.ms === 500);
  assert.ok(bound, "the scrub's bound timer is not armed");
  bound.fn();
  assert.equal(worker.terminated, true, "the silent worker was not terminated at the bound");
  assert.ok(!f.messages.some(message => message.type === "retired"), "a worker that never answered counted as wiped");
  worker.onmessage({ data: { type: "scrubbed" } });
  assert.ok(!f.messages.some(message => message.type === "retired"), "a late scrubbed answer posted retired");
});

test("the isolated frame never confirms a retire after an earlier unconfirmed termination", () => {
  const fake = fakeWorkerContext();
  const f = isolatedFrameFixture({ createObjectURL: () => "blob:ln-frame-test", ...fake });
  f.get("words").value = LDK_WORDS;
  f.get("derive").dispatchEvent(new Event("click"));
  const worker = fake.workers.at(-1);
  assert.ok(worker, "the derive click spawned no worker");
  f.get("clear").dispatchEvent(new Event("click"));
  assert.deepEqual(worker.sent.filter(message => message.type === "scrub"), [{ type: "scrub" }], "the clear did not ask the worker to scrub");
  const bound = [...fake.timers.values()].find(timer => timer.ms === 500);
  assert.ok(bound, "the scrub's bound timer is not armed");
  bound.fn();
  assert.equal(worker.terminated, true, "the silent worker was not terminated at the bound");
  f.retire();
  assert.ok(!f.messages.some(message => message.type === "retired"), "a worker terminated unconfirmed before the retire still counted as wiped");
});

test("the isolated frame never confirms a retire after a scrub post that threw", () => {
  const fake = fakeWorkerContext();
  class ThrowingScrub extends fake.Worker {
    postMessage(message) {
      if (message && message.type === "scrub") throw new Error("the scrub post failed");
      super.postMessage(message);
    }
  }
  const f = isolatedFrameFixture({ createObjectURL: () => "blob:ln-frame-test", ...fake, Worker: ThrowingScrub });
  f.get("words").value = LDK_WORDS;
  f.get("derive").dispatchEvent(new Event("click"));
  const worker = fake.workers.at(-1);
  assert.ok(worker, "the derive click spawned no worker");
  f.get("clear").dispatchEvent(new Event("click"));
  assert.equal(worker.terminated, true, "a worker whose scrub post threw was not terminated");
  f.retire();
  assert.ok(!f.messages.some(message => message.type === "retired"), "a worker whose scrub post threw counted as wiped");
});

test("the isolated frame confirms a retire after an earlier confirmed scrub", () => {
  const fake = fakeWorkerContext();
  const f = isolatedFrameFixture({ createObjectURL: () => "blob:ln-frame-test", ...fake });
  f.get("words").value = LDK_WORDS;
  f.get("derive").dispatchEvent(new Event("click"));
  const worker = fake.workers.at(-1);
  assert.ok(worker, "the derive click spawned no worker");
  f.get("clear").dispatchEvent(new Event("click"));
  worker.onmessage({ data: { type: "scrubbed" } });
  assert.equal(worker.terminated, true, "the answered worker was not terminated");
  f.retire();
  assert.deepEqual(f.messages.filter(message => message.type === "retired"), [{ type: "retired" }], "the confirmed wipe was not reported exactly once");
});

test("the End Session call retires both the lightning worker and the isolated frame", () => {
  const source = readFileSync(new URL("../src/js/app.js", import.meta.url), "utf8");
  assert.match(source, /retireWorkers:\s*\[\s*hodlLnRetireWorker\s*,[^\]]*hodlLnFrame\.retire\(\)/, "End Session does not retire both the lightning worker and the isolated frame");
});

test("a retire message from another source is ignored by the isolated frame", () => {
  const f = isolatedFrameFixture();
  f.get("words").value = "dummy input";
  f.get("pass").value = "dummy passphrase";
  f.retire({});
  assert.deepEqual([f.get("words").value, f.get("pass").value], ["dummy input", "dummy passphrase"]);
  assert.deepEqual(f.messages, [{ type: "ready" }]);
});

test("a retired isolated frame stays locked for later settings", () => {
  const f = isolatedFrameFixture();
  f.retire();
  assert.equal(f.get("derive").disabled, true, "the frame is not locked after the retire");
  const count = f.messages.length;
  f.settings("testnet");
  assert.equal(f.get("derive").disabled, true, "a later settings message unlocked the frame");
  assert.deepEqual(f.messages.slice(count), [], "a later settings message was applied");
});

// The host side of the retire handshake, over a fake DOM.
function lnFrameHostFixture() {
  const frames = [], listeners = new Map(), nodes = new Map(), timers = new Map();
  let timerId = 0;
  const window = new EventTarget(), document = new EventTarget();
  const add = window.addEventListener.bind(window);
  window.addEventListener = (type, fn) => { listeners.set(type, fn); add(type, fn); };
  document.getElementById = id => {
    if (!nodes.has(id)) nodes.set(id, Object.assign(new EventTarget(), { textContent: "", hidden: false }));
    return nodes.get(id);
  };
  document.documentElement = { lang: "en", dataset: {} };
  document.createElement = () => {
    const frame = { posted: [], removed: 0, setAttribute() {} };
    frame.contentWindow = { postMessage: message => frame.posted.push(JSON.parse(JSON.stringify(message))) };
    frame.remove = () => { frame.removed += 1; };
    frames.push(frame);
    return frame;
  };
  const code = readFileSync(new URL("../src/js/ln-frame-host.js", import.meta.url), "utf8")
    .replace(/^import .*;$/gm, "")
    .replace("export function mountLnFrame", "function mountLnFrame");
  const context = { window, document, navigator: { onLine: false }, frameEvent, hodlNetworkNames: {},
    MutationObserver: class { observe() {} }, __LN_FRAME_SOURCE__: "",
    setTimeout: (fn, ms) => { timers.set(++timerId, { fn, ms }); return timerId; },
    clearTimeout: id => timers.delete(id) };
  runInNewContext(code + ";globalThis.mountLnFrame = mountLnFrame;", context);
  const api = context.mountLnFrame({ replaceChildren() {} }, text => text, () => "mainnet");
  const message = (frame, data, { source = frame.contentWindow, origin = "null" } = {}) =>
    window.dispatchEvent(Object.assign(new Event("message"), { source, origin, data }));
  return { window, frames, timers, listeners, api, message };
}

test("the host retires the isolated frame on its retired confirmation", async () => {
  const h = lnFrameHostFixture();
  const frame = h.frames.at(-1);
  assert.ok(frame, "no frame was mounted");
  h.message(frame, { type: "ready" });
  const retiring = h.api.retire();
  const again = h.api.retire();
  assert.deepEqual(frame.posted.filter(message => message.type === "retire"), [{ type: "retire" }], "the host did not post an exact retire request");
  h.message(frame, { type: "retired" });
  assert.equal(await retiring, true, "the confirmation did not settle the retire");
  assert.equal(await again, true, "a second retire while one is pending did not share its result");
  assert.equal(frame.removed, 1, "the frame was not removed exactly once");
  assert.equal(await h.api.retire(), true, "with no frame mounted a later retire did not resolve true");
});

test("the host settles the retire false at the bound when no valid confirmation arrives", async () => {
  const h = lnFrameHostFixture();
  const frame = h.frames.at(-1);
  h.message(frame, { type: "ready" });
  const retiring = h.api.retire();
  h.message(frame, { type: "retired" }, { source: {} });
  h.message(frame, { type: "retired" }, { origin: "https://example.org" });
  h.message(frame, { type: "retired", extra: 1 });
  assert.equal(frame.removed, 0, "a malformed confirmation removed the frame");
  const bound = [...h.timers.values()].find(timer => timer.ms === 400);
  assert.ok(bound, "the retire bound is not armed");
  bound.fn();
  assert.equal(await retiring, false, "a missing confirmation counted as wiped");
  assert.equal(frame.removed, 1, "the frame was not removed at the bound");
});

test("a synthetic pagehide leaves a retiring frame, a trusted one disposes it", async () => {
  const h = lnFrameHostFixture();
  const frame = h.frames.at(-1);
  h.message(frame, { type: "ready" });
  const retiring = h.api.retire();
  h.window.dispatchEvent(new Event("pagehide"));
  assert.equal(frame.removed, 0, "End Session's synthetic pagehide removed the frame it is waiting on");
  h.listeners.get("pagehide")({ isTrusted: true });
  assert.equal(frame.removed, 1, "a browser pagehide did not remove the frame");
  assert.equal(await retiring, false, "a frame removed before its answer counted as wiped");
});

test("after retire the host mounts no new frame", async () => {
  const h = lnFrameHostFixture();
  const frame = h.frames.at(-1);
  h.message(frame, { type: "ready" });
  const retiring = h.api.retire();
  h.message(frame, { type: "clear" });
  h.window.dispatchEvent(new Event("online"));
  assert.equal(h.frames.length, 1, "a new frame was mounted after the retire");
  const bound = [...h.timers.values()].find(timer => timer.ms === 400);
  assert.ok(bound, "the retire bound is not armed");
  bound.fn();
  assert.equal(await retiring, false, "the replaced frame's retire did not settle");
});

test("retire resolves true when the frame is already gone", async () => {
  const h = lnFrameHostFixture();
  h.api.dispose();
  assert.equal(await h.api.retire(), true, "a missing frame counted as unconfirmed");
  assert.equal(h.frames.length, 1, "a new frame was mounted");
});

test("a ready frame is asked to retire before it is replaced", async () => {
  const h = lnFrameHostFixture();
  const frame = h.frames.at(-1);
  h.message(frame, { type: "ready" });
  h.message(frame, { type: "clear" });
  assert.deepEqual(frame.posted.filter(message => message.type === "retire"), [{ type: "retire" }], "the host did not ask the replaced frame to retire");
  assert.equal(frame.removed, 0, "the ready frame was removed before its answer");
  assert.equal(frame.hidden, true, "the replaced frame was not hidden while its answer is awaited");
  assert.equal(h.frames.length, 1, "a new frame was mounted before the old one confirmed");
  h.message(frame, { type: "retired" });
  assert.equal(frame.removed, 1, "the confirmed frame was not removed exactly once");
  assert.equal(h.frames.length, 2, "the replacement frame was not mounted");
});

test("a replacement that ends without confirmation is remembered by a later retire", async () => {
  const h = lnFrameHostFixture();
  const frame = h.frames.at(-1);
  h.message(frame, { type: "ready" });
  h.message(frame, { type: "clear" });
  const bound = [...h.timers.values()].find(timer => timer.ms === 400);
  assert.ok(bound, "the replacement retire bound is not armed");
  bound.fn();
  assert.equal(frame.removed, 1, "the unanswered frame was not removed at the bound");
  assert.equal(h.frames.length, 2, "the replacement frame was not mounted at the bound");
  const next = h.frames.at(-1);
  h.message(next, { type: "ready" });
  const retiring = h.api.retire();
  h.message(next, { type: "retired" });
  assert.equal(await retiring, false, "an unconfirmed replacement was not remembered");
  assert.equal(next.removed, 1, "the confirmed frame was not removed exactly once");
});

test("a confirmed replacement lets a later confirmed retire resolve true", async () => {
  const h = lnFrameHostFixture();
  const frame = h.frames.at(-1);
  h.message(frame, { type: "ready" });
  h.message(frame, { type: "clear" });
  h.message(frame, { type: "retired" });
  assert.equal(h.frames.length, 2, "the replacement frame was not mounted");
  const next = h.frames.at(-1);
  h.message(next, { type: "ready" });
  const retiring = h.api.retire();
  h.message(next, { type: "retired" });
  assert.equal(await retiring, true, "a confirmed replacement counted as unconfirmed");
});

test("the offline listener retires a ready frame before replacing it, posting once", async () => {
  const h = lnFrameHostFixture();
  const frame = h.frames.at(-1);
  h.message(frame, { type: "ready" });
  h.listeners.get("offline")();
  h.listeners.get("offline")();
  h.listeners.get("offline")();
  assert.deepEqual(frame.posted.filter(message => message.type === "retire"), [{ type: "retire" }], "a pending replacement posted a second retire");
  assert.equal(frame.removed, 0, "the ready frame was removed before its answer");
  assert.equal(h.frames.length, 1, "a pending replacement mounted an extra frame");
  h.message(frame, { type: "retired" });
  assert.equal(frame.removed, 1, "the confirmed frame was not removed exactly once");
  assert.equal(h.frames.length, 2, "the replacement frame was not mounted");
});

test("a frame that never announced ready is replaced at once", async () => {
  const h = lnFrameHostFixture();
  const frame = h.frames.at(-1);
  h.listeners.get("offline")();
  assert.equal(frame.removed, 1, "a frame that never announced ready was not replaced at once");
  assert.equal(h.frames.length, 2, "the replacement frame was not mounted");
  assert.deepEqual(frame.posted.filter(message => message.type === "retire"), [], "a never-ready frame was asked to retire");
  const retiring = h.api.retire();
  assert.equal(await retiring, true, "retire on a never-ready frame did not resolve true");
  assert.equal(h.frames.at(-1).removed, 1, "the never-ready frame was not removed");
});

test("retire during a pending replacement shares the request and mounts nothing after", async () => {
  const h = lnFrameHostFixture();
  const frame = h.frames.at(-1);
  h.message(frame, { type: "ready" });
  h.message(frame, { type: "clear" });
  const retiring = h.api.retire();
  assert.deepEqual(frame.posted.filter(message => message.type === "retire"), [{ type: "retire" }], "End Session posted a second retire to the replaced frame");
  h.message(frame, { type: "retired" });
  assert.equal(await retiring, true, "the shared confirmed request did not resolve true");
  assert.equal(frame.removed, 1, "the confirmed frame was not removed exactly once");
  assert.equal(h.frames.length, 1, "a new frame was mounted after End Session");
});

test("a forged retired does not complete a pending replacement", async () => {
  const h = lnFrameHostFixture();
  const frame = h.frames.at(-1);
  h.message(frame, { type: "ready" });
  h.message(frame, { type: "clear" });
  h.message(frame, { type: "retired" }, { source: {} });
  h.message(frame, { type: "retired" }, { origin: "https://example.org" });
  h.message(frame, { type: "retired", extra: 1 });
  assert.equal(frame.removed, 0, "a forged confirmation removed the frame");
  assert.equal(h.frames.length, 1, "a forged confirmation mounted the replacement");
  const bound = [...h.timers.values()].find(timer => timer.ms === 400);
  assert.ok(bound, "the replacement retire bound is not armed");
  bound.fn();
  assert.equal(frame.removed, 1, "the frame was not removed at the bound");
  assert.equal(h.frames.length, 2, "the replacement frame was not mounted at the bound");
});

test("a real pagehide that kills a ready frame is remembered by a later retire", async () => {
  const h = lnFrameHostFixture();
  const frame = h.frames.at(-1);
  h.message(frame, { type: "ready" });
  h.listeners.get("pagehide")({ isTrusted: true });
  assert.equal(frame.removed, 1, "a browser pagehide did not remove the frame");
  assert.deepEqual(frame.posted.filter(message => message.type === "retire"), [], "the host asked the killed frame to retire");
  h.listeners.get("pageshow")({ persisted: true });
  assert.equal(h.frames.length, 2, "a persisted pageshow did not mount a new frame");
  const next = h.frames.at(-1);
  h.message(next, { type: "ready" });
  const retiring = h.api.retire();
  h.message(next, { type: "retired" });
  assert.equal(await retiring, false, "a ready frame killed by a real pagehide counted as wiped");
});

test("a real pagehide that kills a never-ready frame is not remembered by a later retire", async () => {
  const h = lnFrameHostFixture();
  const frame = h.frames.at(-1);
  h.listeners.get("pagehide")({ isTrusted: true });
  assert.equal(frame.removed, 1, "a browser pagehide did not remove the frame");
  h.listeners.get("pageshow")({ persisted: true });
  assert.equal(h.frames.length, 2, "a persisted pageshow did not mount a new frame");
  const next = h.frames.at(-1);
  h.message(next, { type: "ready" });
  const retiring = h.api.retire();
  h.message(next, { type: "retired" });
  assert.equal(await retiring, true, "a never-ready frame killed by a real pagehide counted as unconfirmed");
});

test("a synthetic pagehide that kills a ready frame is not remembered by a later retire", async () => {
  const h = lnFrameHostFixture();
  const frame = h.frames.at(-1);
  h.message(frame, { type: "ready" });
  h.listeners.get("pagehide")({ isTrusted: false });
  assert.equal(frame.removed, 1, "a synthetic pagehide did not dispose the frame");
  h.listeners.get("pageshow")({ persisted: true });
  assert.equal(h.frames.length, 2, "a persisted pageshow did not mount a new frame");
  const next = h.frames.at(-1);
  h.message(next, { type: "ready" });
  const retiring = h.api.retire();
  h.message(next, { type: "retired" });
  assert.equal(await retiring, true, "a synthetic pagehide counted as unconfirmed");
});
