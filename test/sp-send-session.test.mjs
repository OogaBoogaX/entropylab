// Issue #331: the Silent Payment send flow derives each eligible input's key
// from the loaded session root — never from a pasted scalar — resolving by
// explicit origin path or the session ownership index, verifying the derived
// key against the prevout script, and rejecting foreign fingerprints.
// Run with `npm test` (part of the default and CI suites).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { HDKey } from "../src/js/hdkey.js";
import { mnemonicToSeedSync } from "../src/js/bip39.js";
import { indexHdKey, matchOwnership } from "../src/js/ownership.js";
import { p2pkhScript, p2shP2wpkhScript, p2trKeyScript, p2wpkhScript } from "../src/js/addresses.js";
import {
  createSilentPaymentOutputs,
  deriveSilentPaymentKeys,
  encodeSilentPaymentAddress,
  extractInputPubKey,
  isP2pkh,
  isP2sh,
  isP2tr,
  isP2wpkh,
  normalizeVinWitness,
  scanSilentPaymentOutputs,
  taprootOutputPrivateKey,
  spendPrivForOutput,
  vinHasSpendData,
  vinPrevoutScript,
  bytesToHex,
} from "../src/js/bip352.js";
import { secp256k1 } from "../src/js/secp256k1.js";
import { parseRecipientLines } from "../src/js/bip321.js";
import { decodeSilentPaymentAddress, p2trAddressFromXonly } from "../src/js/bip352.js";
import { tHtml, tAttr, t as tText } from "../src/js/i18n.js";
import { loadAppFunctions } from "./app-slice-harness.mjs";

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const app = readFileSync(join(root, "src/js/app.js"), "utf8");

function loadSlice(name) {
  const start = app.indexOf(`function ${name}(`);
  assert.ok(start >= 0, name);
  let depth = 0;
  for (let i = app.indexOf("{", start); i < app.length; i++) {
    if (app[i] === "{") depth++;
    else if (app[i] === "}") {
      depth--;
      if (depth === 0) return app.slice(start, i + 1);
    }
  }
  throw new Error(name);
}

// The session: the published empty-entropy test wallet on testnet.
const SEED = mnemonicToSeedSync("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about", "");
const SESSION = HDKey.fromMasterSeed(SEED); // fingerprint 73c5da0a
// Its own P2TR address at m/86'/1'/0'/0/0 (computed with the shipped WASM).
const OWNED_SCRIPT = "51203b82b2b2a9185315da6f80da5f06d0440d8a5e1457fa93387c2d919c86ec8786";

// Drive the app's resolver with the module globals it reads faked in.
const makeResolver = (tweak = taprootOutputPrivateKey) => new Function(
  "indexHdKey", "matchOwnership", "extractInputPubKey", "vinPrevoutScript",
  "isP2pkh", "isP2sh", "isP2tr", "isP2wpkh",
  "p2pkhScript", "p2shP2wpkhScript", "p2trKeyScript", "p2wpkhScript",
  "taprootOutputPrivateKey", "vinHasSpendData", "normalizeVinWitness",
  `${loadSlice("hodlFingerprintHex")}; ${loadSlice("hodlSpWipeVinKeys")}; ${loadSlice("hodlSpDeriveVinKeys")}; return hodlSpDeriveVinKeys;`,
)(
  indexHdKey, matchOwnership, extractInputPubKey, vinPrevoutScript,
  isP2pkh, isP2sh, isP2tr, isP2wpkh,
  p2pkhScript, p2shP2wpkhScript, p2trKeyScript, p2wpkhScript,
  tweak, vinHasSpendData, normalizeVinWitness,
);
const hodlSpDeriveVinKeys = makeResolver();
const hodlSpWipeVinKeys = new Function(`${loadSlice("hodlSpWipeVinKeys")}; return hodlSpWipeVinKeys;`)();

const vinOf = (scriptHex, extra = {}) => ({
  txid: "00".repeat(32),
  vout: 0,
  scriptSig: "",
  txinwitness: "01" + "40" + "5a".repeat(64), // one dummy 64-byte witness item
  prevout: { scriptPubKey: { hex: scriptHex } },
  ...extra,
});

const setup = () => {
  globalThis.hodlSpHd = SESSION;
  globalThis.document = { getElementById: (id) => (id === "sp-network" ? { value: "testnet" } : id === "sp-session" ? { textContent: "" } : null) };
  globalThis.hodlSpEnsureHd = () => {};
  globalThis.hodlSpNetwork = () => "testnet";
  globalThis.hodlSpBytesToHex = bytesToHex;
};

test("an owned input resolves through the ownership index, and the derived key matches the prevout", () => {
  setup();
  const [resolved] = hodlSpDeriveVinKeys([vinOf(OWNED_SCRIPT)]);
  assert.ok(resolved.private_key instanceof Uint8Array);
  assert.equal(resolved.private_key.length, 32);
  const pub = secp256k1.getPublicKey(resolved.private_key, true);
  // The injected key is the key of the taproot OUTPUT key (BIP-341 tweaked,
  // as BIP-352 sending requires): its x-only public key is the prevout
  // program itself, which is what the recipient extracts from the input.
  assert.equal(bytesToHex(pub.slice(1)), OWNED_SCRIPT.slice(4));
  // Same result via an explicit path.
  const [byPath] = hodlSpDeriveVinKeys([vinOf(OWNED_SCRIPT, { path: "m/86'/1'/0'/0/0" })]);
  assert.deepEqual(byPath.private_key, resolved.private_key);
  // And the fingerprint guard accepts the session's own fingerprint.
  const [byOrigin] = hodlSpDeriveVinKeys([vinOf(OWNED_SCRIPT, { path: "m/86'/1'/0'/0/0", fingerprint: "73c5da0a" })]);
  assert.deepEqual(byOrigin.private_key, resolved.private_key);
});

test("session derivation refuses pasted scalars, foreign origins, and unowned scripts (issue #331)", () => {
  setup();
  assert.throws(() => hodlSpDeriveVinKeys([vinOf(OWNED_SCRIPT, { private_key: "01".repeat(32) })]), /derives each input's key from the loaded session/);
  assert.throws(() => hodlSpDeriveVinKeys([vinOf(OWNED_SCRIPT, { path: "m/86'/1'/0'/0/0", fingerprint: "deadbeef" })]), /not this session's 73c5da0a/);
  // A different session's P2TR output is not found under this session.
  const foreign = HDKey.fromMasterSeed(new Uint8Array(64).fill(9)).derive("m/86'/1'/0'/0/0");
  const foreignScript = bytesToHex(p2trKeyScript(foreign.publicKey.slice(1)));
  assert.throws(() => hodlSpDeriveVinKeys([vinOf(foreignScript)]), /not found under this session/);
  // A path that derives the wrong key for the script is a hard error.
  assert.throws(() => hodlSpDeriveVinKeys([vinOf(OWNED_SCRIPT, { path: "m/86'/1'/0'/0/1" })]), /does not produce the prevout's scriptPubKey/);
});

test("a session-resolved send equals the same inputs keyed by hand (vector-mode parity)", () => {
  setup();
  const [resolved] = hodlSpDeriveVinKeys([vinOf(OWNED_SCRIPT)]);
  const keys = deriveSilentPaymentKeys(SEED, { coinType: 1, account: 0 });
  const recipient = encodeSilentPaymentAddress(keys.scanPoint, keys.spendPoint, "tsp");
  const bySession = createSilentPaymentOutputs([resolved], [{ address: recipient, count: 1 }], { hrp: "tsp" });
  const byHand = createSilentPaymentOutputs([vinOf(OWNED_SCRIPT, { private_key: resolved.private_key })], [{ address: recipient, count: 1 }], { hrp: "tsp" });
  assert.deepEqual(bySession.outputs, byHand.outputs);
  assert.equal(bySession.outputs.length, 1);
});

test("a session send spending a tweaked P2TR input is detectable by the recipient", () => {
  // Regression: the injected key must be the key of the taproot OUTPUT key
  // (BIP-341 tweaked) — the raw internal key produced outputs scanning could
  // never find (silent funds loss), and the input-key match check rejects it.
  setup();
  const [resolved] = hodlSpDeriveVinKeys([vinOf(OWNED_SCRIPT)]);
  const keys = deriveSilentPaymentKeys(SEED, { coinType: 1, account: 0 });
  const recipient = encodeSilentPaymentAddress(keys.scanPoint, keys.spendPoint, "tsp");
  const send = createSilentPaymentOutputs([resolved], [{ address: recipient, count: 1 }], { hrp: "tsp" });
  assert.equal(send.outputs.length, 1);
  const scan = scanSilentPaymentOutputs({
    scanPriv: keys.scanPriv,
    spendPub: keys.spendPoint,
    vins: [vinOf(OWNED_SCRIPT)],
    outputs: send.outputs,
    labels: [],
  });
  assert.equal(scan.outputs.length, 1, "the recipient cannot detect the output: the input key is not the output key's");
  const spend = spendPrivForOutput(keys.spendPriv, scan.outputs[0].priv_key_tweak);
  try { assert.equal(bytesToHex(secp256k1.getPublicKey(spend, true).slice(1)), send.outputs[0]); }
  finally { spend.fill(0); hodlSpWipeVinKeys([resolved]); }
  // Current rock already rejects the old untweaked input. Keep that guard;
  // a pre-guard sender would use the internal public key in its ECDH sum.
  const node = SESSION.derive("m/86'/1'/0'/0/0");
  try {
    assert.throws(() => createSilentPaymentOutputs([vinOf(OWNED_SCRIPT, {private_key: node.privateKey})], [{address: recipient}], {hrp:"tsp"}), /does not match/);
    // Emulate the old sender's internal-key ECDH via a synthetic internal-key
    // prevout; scan against the REAL tweaked prevout, which must find nothing.
    const old = createSilentPaymentOutputs([vinOf("5120" + bytesToHex(node.publicKey.slice(1)), {private_key: node.privateKey})], [{address: recipient}], {hrp:"tsp"});
    assert.equal(scanSilentPaymentOutputs({scanPriv:keys.scanPriv, spendPub:keys.spendPoint, vins:[vinOf(OWNED_SCRIPT)], outputs:old.outputs}).outputs.length, 0);
  } finally { node.wipePrivateData(); }
});

// The library keeps raw private_key support for the published BIP-352
// vectors — the separation the issue asks for is the UI rejecting them.
test("the shell copy points at session-derived inputs, not pasted keys", () => {
  const shell = readFileSync(join(root, "src/shell.html"), "utf8");
  assert.doesNotMatch(shell, /Each eligible input needs its private key/);
  assert.match(shell, /derived from the loaded session key/);
});



test("partial resolution wipes earlier copies and leaves the session usable", () => {
  setup(); const copies=[];
  const resolve=makeResolver(key=>{const copy=taprootOutputPrivateKey(key);copies.push(copy);return copy;});
  assert.throws(()=>resolve([vinOf(OWNED_SCRIPT),vinOf(OWNED_SCRIPT,{fingerprint:"deadbeef"})]),/not this session/);
  assert.equal(copies.length,1);
  assert.ok(copies[0].every(b=>b===0));
  const resolved=resolve([vinOf(OWNED_SCRIPT)]);
  assert.ok(resolved[0].private_key.some(b=>b!==0));
  hodlSpWipeVinKeys(resolved);
  assert.ok(copies.every(copy=>copy.every(b=>b===0)));
});

// Issue #389: HDKey.privateKey returns a fresh copy on every read, and the
// resolver used to read it twice (existence check, then the tweak/copy for
// the resolved scalar) — node.wipePrivateData() can never reach those copies.
test("the sender-key wipe covers every privateKey getter copy (issue #389)", () => {
  setup();
  const retained = [];
  const original = Object.getOwnPropertyDescriptor(HDKey.prototype, "privateKey");
  Object.defineProperty(HDKey.prototype, "privateKey", {
    configurable: true,
    get() {
      const copy = original.get.call(this);
      if (copy) retained.push(copy);
      return copy;
    },
  });
  try {
    const [resolved] = hodlSpDeriveVinKeys([vinOf(OWNED_SCRIPT)]);
    assert.ok(resolved.private_key.some((b) => b !== 0), "the resolved scalar is live until the vin wipe");
    assert.equal(retained.length, 1, "one getter read per resolution, not one per use");
    assert.ok(retained[0].every((b) => b === 0), "the single retained copy is wiped after the tweak is built");
    hodlSpWipeVinKeys([resolved]);
    assert.ok(resolved.private_key.every((b) => b === 0));
    // Same guarantee on a non-Taproot input, where the resolved scalar is a
    // straight copy of the getter's buffer.
    retained.length = 0;
    const path = "m/84'/1'/0'/0/0", pub = SESSION.derive(path).publicKey;
    const [plain] = hodlSpDeriveVinKeys([vinOf(bytesToHex(p2wpkhScript(pub)), { path, txinwitness: "0121" + bytesToHex(pub) })]);
    assert.equal(retained.length, 1);
    assert.ok(retained[0].every((b) => b === 0), "the getter copy is wiped even though the resolved scalar outlives it");
    assert.ok(plain.private_key.some((b) => b !== 0));
    hodlSpWipeVinKeys([plain]);
  } finally {
    Object.defineProperty(HDKey.prototype, "privateKey", original);
  }
});

test("UI construction wipes byte keys on success and throw, and suppresses the scalar sum", () => {
  setup();
  for(const fail of [false,true]){
    let saved;
    const render=new Function("hodlSpParseRecipients","hodlSpHrp","hodlSpNetwork","decodeSilentPaymentAddress","hodlSpParseVins","hodlSpDeriveVinKeys","hodlSpWipeVinKeys","createSilentPaymentOutputs","hodlT","hodlAddressQrButton",
      `let hodlSpSendLast = null; ${loadSlice("hodlRenderSpSend")}; ${loadSlice("hodlPaintSpSend")}; return hodlRenderSpSend;`)(
      ()=>({recipients:[]}),()=>"tsp",()=>"testnet",()=>{},()=>[vinOf(OWNED_SCRIPT)],hodlSpDeriveVinKeys,hodlSpWipeVinKeys,
      (vins,recipients,options)=>{saved=vins;assert.equal(options.includePrivateKeySum,false);if(fail)throw new Error("construction failed");return {outputs:[]};},(text)=>text,()=>"");
    const original=document.getElementById;document.getElementById=id=>id==="sp-out"?{}:original(id);
    if(fail)assert.throws(render,/construction failed/);else render();
    assert.ok(saved[0].private_key.every(b=>b===0));
  }
});

test("SP send discloses unused fallback text safely and keeps the published outputs (#399 F4)", async () => {
  const vector = JSON.parse(readFileSync(join(root, "test/fixtures/bip352-send-and-receive.json"), "utf8"))[0].sending[0];
  const sp = vector.given.recipients[0].address;
  const fallback = "175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W"; // BIP-321 example
  const output = { innerHTML: "" };
  const recipients = { value: "" };
  const document = { getElementById: (id) => id === "sp-out" ? output : id === "sp-recipients" ? recipients : null };
  let actualOutputs;
  // Run the app's real renderer and parser against published BIP-352 inputs.
  // Only session-key lookup is replaced: these are fixed public test scalars.
  const readouts = await loadAppFunctions(["hodlPublicInlineHtml", "hodlSpCopyGroupHtml"]);
  const render = new Function(
    "document", "hodlSpParseRecipients", "hodlSpHrp", "hodlSpNetwork", "decodeSilentPaymentAddress",
    "hodlSpParseVins", "hodlSpDeriveVinKeys", "hodlSpWipeVinKeys", "createSilentPaymentOutputs",
    "p2trAddressFromXonly", "hodlT", "hodlTAttr", "hodlTText", "hodlPublicInlineHtml", "hodlSpCopyGroupHtml", "hodlAddressQrButton",
    `let hodlSpSendLast = null; ${loadSlice("hodlSpEscape")}; ${loadSlice("hodlRenderSpSend")}; ${loadSlice("hodlPaintSpSend")}; return hodlRenderSpSend;`,
  )(
    document, parseRecipientLines, () => "sp", () => "mainnet", decodeSilentPaymentAddress,
    () => vector.given.vin, (vins) => vins, hodlSpWipeVinKeys,
    (vins, rows, options) => {
      const result = createSilentPaymentOutputs(vins, rows, options);
      actualOutputs = result.outputs;
      return result;
    },
    p2trAddressFromXonly, tHtml, tAttr, tText, readouts.hodlPublicInlineHtml, readouts.hodlSpCopyGroupHtml, () => "",
  );
  for (const path of ["", fallback, '<img src=x onerror="alert(1)">']) {
    recipients.value = `bitcoin:${path}?sp=${sp}`;
    render();
    assert.deepEqual(actualOutputs, vector.expected.outputs[0], "fallback metadata must not affect outputs");
    if (path) {
      assert.match(output.innerHTML, /not used/i); // Safety disclosure, not full presentation copy.
      if (path === fallback) assert.ok(output.innerHTML.includes(fallback));
      else {
        assert.ok(output.innerHTML.includes("?img?src?x?onerror??alert?1???"), "the note shows the fallback filtered by shown()");
        assert.ok(!output.innerHTML.includes("&lt;img"), "the raw path never reaches the renderer, so there is nothing to escape");
        assert.ok(!output.innerHTML.includes('"alert'), "no quote from the path survives the filter");
        assert.ok(!output.innerHTML.includes("<img"), "untrusted fallback must not become markup");
      }
    } else {
      assert.doesNotMatch(output.innerHTML, /not used/i);
    }
  }
  recipients.value = `bitcoin:?sp=${sp}`;
  render();
  assert.doesNotMatch(output.innerHTML, /not used/i, "a later plain URI must not retain the fallback warning");
});

test("non-Taproot session scalars retain their exact bytes", () => {
  setup();
  const path="m/84'/1'/0'/0/0", node=SESSION.derive(path), pub=node.publicKey;
  try {
    for(const [script,scriptSig,witness] of [
      [p2pkhScript(pub),"21"+bytesToHex(pub),""],
      [p2wpkhScript(pub),"","0121"+bytesToHex(pub)],
      [p2shP2wpkhScript(pub),"16"+bytesToHex(p2wpkhScript(pub)),"0121"+bytesToHex(pub)],
    ]){
      const vins=hodlSpDeriveVinKeys([vinOf(bytesToHex(script),{path,scriptSig,txinwitness:witness})]);
      assert.deepEqual(vins[0].private_key,node.privateKey);
      hodlSpWipeVinKeys(vins);
    }
  } finally {node.wipePrivateData();}
});

test("a hex-string witness array resolves like its txinwitness form", () => {
  // The library path (normalizeVin) reads a witness array of hex strings;
  // the send flow must accept the same pasted shape instead of refusing it
  // with "witness key does not hash" before the items are read as bytes.
  setup();
  const path="m/84'/1'/0'/0/0", node=SESSION.derive(path), pub=node.publicKey;
  try {
    const script=bytesToHex(p2wpkhScript(pub)), keyHex=bytesToHex(pub);
    const byArray=hodlSpDeriveVinKeys([vinOf(script,{path,txinwitness:"",witness:["00".repeat(71),keyHex]})]);
    const byHex=hodlSpDeriveVinKeys([vinOf(script,{path,txinwitness:"0121"+keyHex})]);
    assert.deepEqual(byArray[0].private_key,node.privateKey);
    assert.deepEqual(byArray[0].private_key,byHex[0].private_key);
    hodlSpWipeVinKeys([byArray[0],byHex[0]]);
  } finally {node.wipePrivateData();}
});

test("UI send mode never returns the private scalar sum", () => {
  setup();const vins=hodlSpDeriveVinKeys([vinOf(OWNED_SCRIPT)]);
  const keys=deriveSilentPaymentKeys(SEED,{coinType:1});const address=encodeSilentPaymentAddress(keys.scanPoint,keys.spendPoint,"tsp");
  try{
    for(const count of [1,2324]){
      const result=createSilentPaymentOutputs(vins,[{address,count}],{hrp:"tsp",includePrivateKeySum:false});
      assert.equal(result.inputPrivateKeySum,null);
    }
  }finally{hodlSpWipeVinKeys(vins);}
});

test("P2TR tweak matches BIP-86 output scripts for both internal parities", () => {
  const parities = new Set();
  for (const n of [1, 6]) {
    const secret = new Uint8Array(32); secret[31] = n;
    const pub = secp256k1.getPublicKey(secret, true);
    parities.add(pub[0]);
    const tweaked = taprootOutputPrivateKey(secret);
    try {
      assert.equal(bytesToHex(secp256k1.getPublicKey(tweaked, true).slice(1)), bytesToHex(p2trKeyScript(pub.slice(1))).slice(4));
      assert.equal(secret[31], n, "tweaking must not mutate the caller's key");
    } finally { secret.fill(0); tweaked.fill(0); }
  }
  assert.deepEqual([...parities].sort(), [2, 3]);
});

// Audit M6: derive("m") returns the session root itself. The resolver's
// finally used to wipe that root, so a pasted path of "m" broke every later
// operation. Refuse the root path (and never wipe it defensively).
test("a path of 'm' is refused instead of wiping the session root", () => {
  setup();
  assert.throws(() => hodlSpDeriveVinKeys([vinOf(OWNED_SCRIPT, { path: "m" })]), /path must name a child/);
  assert.throws(() => hodlSpDeriveVinKeys([vinOf(OWNED_SCRIPT, { path: "m'" })]), /path must name a child/);
  assert.equal(SESSION.hasPrivateKey, true, "the session root must survive a rejected path");
});

test("a language switch paints the last send and scan again from what they kept", async () => {
  // A marking translator stands in for a page language. The send keeps only
  // its public result, so the repaint needs no session key, and what is left
  // outside the marks is data: addresses, amounts, keys, K_max.
  const mark = (key, vars) => "⟦" + String(key).replace(/\{(\w+)\}/g, (whole, name) => (vars?.[name] == null ? whole : String(vars[name]))) + "⟧";
  const elements = { "sp-out": { innerHTML: "" }, "sp-session": { textContent: "" }, "sp-address-view": { hidden: true } };
  let derived = 0;
  const sp = await loadAppFunctions(["hodlRefreshSpLocale"], {
    settable: ["hodlSpSendLast", "hodlSpVerifyMatches", "hodlSpSessionShown"],
    stubs: {
      document: { getElementById: (id) => elements[id] ?? null },
      hodlT: mark, hodlTText: mark, hodlTAttr: mark,
      hodlSpCopyGroupHtml: (label, id, address, extra = "") => `<div>${label} ${address}${extra}</div>`,
      hodlAddressQrButton: () => "",
      hodlPublicInlineHtml: (value) => value,
      hodlPrivacyBarMarkup: () => "",
      hodlPrivateFieldHtml: (label) => mark(label),
      hodlPrivateFieldMarkup: (label) => label,
      hodlPrivacyEyeMarkup: () => "",
      hodlPrivateValue: () => "",
      p2trAddressFromXonly: () => "bc1pdata",
      spendPrivForOutput: () => { derived += 1; return new Uint8Array(32); },
      hodlSpBytesToHex: () => "",
      hodlRenderSpAddress: () => {},
      hodlSpDeriveVinKeys: () => { derived += 1; return []; },
      hodlSpDeriveSessionKeys: () => { derived += 1; },
      hodlSpAddresses: [],
      hodlActiveSp: 0,
    },
  });
  const english = (html) => html.replace(/<[^>]*>/g, " ").replace(/⟦(?:[^⟦⟧]|⟦[^⟧]*⟧)*⟧/g, " ").split(/[\s·:()…,.=]+/)
    .filter((word) => /[A-Za-z]/.test(word) && !/^(?:bc1pdata|sp1qdata|bc1qdata|BTC|K|max|[0-9a-f]+)$/.test(word));

  const sendInputs = [{ txid: "01".repeat(32), vout: 4 }, { txid: "02".repeat(32), vout: 5 }];
  sp.__set.hodlSpSendLast({ network: "mainnet", inputs: sendInputs, outputs: ["aa", "aa"], outputRecipients: [0, 0], alternatives: 2, lightning: true,
    recipients: [{ address: "sp1qdata", fallbackAddress: "bc1qdata", amountSats: 1000, count: 2 }] });
  sp.__set.hodlSpSessionShown({ key: "Session key from {name} (BIP39 seed). Kept in page memory only.", vars: { name: { key: "existing key" } } });
  sp.hodlRefreshSpLocale();
  assert.deepEqual(english(elements["sp-out"].innerHTML), [], "the send repaints through the translator");
  assert.match(elements["sp-out"].innerHTML, /⟦2 taproot outputs\.⟧/);
  assert.match(elements["sp-out"].innerHTML, /⟦1 repeated output kept on purpose/);
  const sendPaint = elements["sp-out"].innerHTML;
  assert.deepEqual([...sendPaint.matchAll(/data-sp-send-input="([^"]+)"/g)].map((match) => match[1]), sendInputs.map((input) => `${input.txid}:${input.vout}`));
  assert.deepEqual([...sendPaint.matchAll(/data-sp-output-copy="([^"]+)"/g)].map((match) => match[1]), ["1", "2"]);
  sp.hodlRefreshSpLocale();
  assert.equal(elements["sp-out"].innerHTML, sendPaint, "a repaint keeps the same inputs and copy numbers");
  assert.equal(elements["sp-session"].textContent, "⟦Session key from ⟦existing key⟧ (BIP39 seed). Kept in page memory only.⟧");

  sp.__set.hodlSpSendLast({ network: "mainnet", inputs: [], outputs: [], alternatives: 0, lightning: false, recipients: [] });
  sp.hodlRefreshSpLocale();
  assert.match(elements["sp-out"].innerHTML, /exceeded K<sub>max<\/sub> = 2323\.⟧/, "K_max keeps its markup outside the catalog string");

  sp.__set.hodlSpSendLast(null);
  sp.__set.hodlSpVerifyMatches({ network: "mainnet", rows: [], reveal: false });
  sp.hodlRefreshSpLocale();
  assert.match(elements["sp-out"].innerHTML, /⟦No matching silent payment outputs/);
  sp.__set.hodlSpVerifyMatches({ network: "mainnet", rows: [{ pub_key: "bb", label: 0, priv_key_tweak: "cc" }], reveal: false });
  sp.hodlRefreshSpLocale();
  assert.deepEqual(english(elements["sp-out"].innerHTML), [], "the scan repaints through the translator");
  assert.match(elements["sp-out"].innerHTML, /⟦label m = 0 \(change\)⟧/);
  assert.equal(derived, 0, "a repaint derives no key and scans nothing");
});

// Both paste parsers run JSON.parse (vins) or a whole-string split (outputs)
// before any derivation, and a scan then derives per item. A pasted wall of
// text or a huge array of tiny items locks the tab, so the parsers are
// bounded before the expensive step.
test("SP paste parsers refuse oversized input before the expensive step", async () => {
  const slice = await loadAppFunctions([
    "hodlSpParseVins", "hodlSpParseOutputs",
    "hodlSpMaxVinText", "hodlSpMaxVins", "hodlSpMaxOutputText", "hodlSpMaxOutputs",
  ]);

  assert.deepEqual(slice.hodlSpParseVins('[{"txid":"00"}]'), [{ txid: "00" }], "a normal vin paste still parses");
  assert.throws(
    () => slice.hodlSpParseVins(`[${" ".repeat(slice.hodlSpMaxVinText)}]`),
    /too large/,
    "the text cap comes before JSON.parse",
  );
  const vins = `[${new Array(slice.hodlSpMaxVins + 1).fill("{}").join(",")}]`;
  assert.throws(() => slice.hodlSpParseVins(vins), /at most/i, "the vin count is capped");
  assert.equal(slice.hodlSpParseVins(`[${new Array(slice.hodlSpMaxVins).fill("{}").join(",")}]`).length, slice.hodlSpMaxVins, "the cap itself is accepted");

  assert.deepEqual(slice.hodlSpParseOutputs("aa bb"), ["aa", "bb"]);
  assert.throws(
    () => slice.hodlSpParseOutputs("ab".repeat(slice.hodlSpMaxOutputText / 2 + 1)),
    /too large/,
    "the output text cap comes before the split",
  );
  assert.throws(
    () => slice.hodlSpParseOutputs(new Array(slice.hodlSpMaxOutputs + 1).fill("aa").join(" ")),
    /at most/i,
    "the output count is capped",
  );
});

test("an unsigned session-owned input resolves and sends like its signed form", () => {
  // A sender has no signatures yet: the session-owned P2TR input with an
  // empty scriptSig and witness resolves by ownership and the lie check, and
  // produces the same outputs as the signed shape already tested.
  setup();
  const [unsigned] = hodlSpDeriveVinKeys([vinOf(OWNED_SCRIPT, { txinwitness: "" })]);
  const [signed] = hodlSpDeriveVinKeys([vinOf(OWNED_SCRIPT)]);
  try {
    assert.ok(unsigned.private_key instanceof Uint8Array);
    assert.deepEqual(unsigned.private_key, signed.private_key);
    const keys = deriveSilentPaymentKeys(SEED, { coinType: 1, account: 0 });
    const recipient = encodeSilentPaymentAddress(keys.scanPoint, keys.spendPoint, "tsp");
    const byUnsigned = createSilentPaymentOutputs([unsigned], [{ address: recipient, count: 1 }], { hrp: "tsp" });
    const bySigned = createSilentPaymentOutputs([signed], [{ address: recipient, count: 1 }], { hrp: "tsp" });
    assert.equal(byUnsigned.outputs.length, 1);
    assert.deepEqual(byUnsigned.outputs, bySigned.outputs);
  } finally {
    hodlSpWipeVinKeys([unsigned, signed]);
  }
});

test("an unsigned input outside the session is refused", () => {
  setup();
  const foreign = HDKey.fromMasterSeed(new Uint8Array(64).fill(9)).derive("m/86'/1'/0'/0/0");
  const foreignScript = bytesToHex(p2trKeyScript(foreign.publicKey.slice(1)));
  assert.throws(() => hodlSpDeriveVinKeys([vinOf(foreignScript, { txinwitness: "" })]), /not found under this session/);
});

test("an unsigned P2WSH input is passed through without a key", () => {
  setup();
  const p2wsh = vinOf("0020" + "ab".repeat(32), { txinwitness: "" });
  const [passed] = hodlSpDeriveVinKeys([p2wsh]);
  assert.equal(passed, p2wsh);
  assert.equal(passed.private_key, undefined);
});

test("SP session loading refuses a refused or lost passphrase instead of deriving blank", async () => {
  const guards = ["hodlKeyPassphraseUnusable", "hodlThrowIfKeyPassphraseUnusable"]
    .filter((name) => app.includes(`function ${name}(`));
  const previous = globalThis.hodlFileLock;
  globalThis.hodlFileLock = { fileRefusal: () => "online lock refusal" };
  try {
    let roots = 0, wipes = 0;
    const api = await loadAppFunctions(["hodlSpUseKey", ...guards], {
      stubs: {
        hodlSpWipeKeys: () => { wipes += 1; },
        hodlResultHasSeed: () => true,
        hodlResultHasRoot: () => false,
        hodlSeedSessionRoot: (_result, passphrase) => {
          roots += 1;
          assert.equal(passphrase, "");
          return { root: true };
        },
        hodlNote: (text) => text,
        hodlError: (text) => new Error(String(text)),
      },
      settable: ["hodlSpHd", "hodlSpNote", "hodlSpSource", "hodlSpParentFingerprint"],
    });
    const state = (overrides = {}) => ({
      id: 7,
      name: "Session",
      fields: { pass: "" },
      result: { kind: "hd", passphraseUsed: false },
      ...overrides,
    });
    assert.throws(() => api.hodlSpUseKey(state({ passphraseRefused: true })), /online lock refusal/);
    assert.equal(roots, 0, "a refused key reached the session-root builder");
    assert.throws(() => api.hodlSpUseKey(state({
      fields: { pass: new Uint8Array(0) },
      result: { kind: "hd", passphraseUsed: true },
    })), /online lock refusal/);
    assert.equal(roots, 0, "a lost passphrase was retried as blank");
    assert.equal(wipes, 0, "a refused pick wiped the loaded session");
    // A derived wallet keeps its own root: the stored passphrase is not read,
    // so a refusal of the emptied box does not block it.
    api.hodlSpUseKey(state({ passphraseRefused: true, result: { kind: "hd", passphraseUsed: true, rootNode: {} } }));
    assert.equal(roots, 1, "a refused key with its derived root was not loaded");
    api.hodlSpUseKey(state());
    assert.equal(roots, 2, "an intentionally empty, unrefused passphrase must still load");
  } finally {
    if (previous === undefined) delete globalThis.hodlFileLock;
    else globalThis.hodlFileLock = previous;
  }
});

// The Send result names which typed recipient each output pays: the builder
// groups by scan key, so recipients typed A, B, A come out A, A, B, and
// funding "Output 2" as the second typed recipient would pay the wrong
// person. The painter names the recipient under each output and warns once
// when the outputs are not in the typed order.
const spSendPainter = async (parsed, result, { network = "mainnet", vins = [], calculate = () => result } = {}) => {
  const readouts = await loadAppFunctions(["hodlPublicInlineHtml", "hodlSpCopyGroupHtml"]);
  const output = { innerHTML: "" };
  const document = { getElementById: (id) => (id === "sp-out" ? output : id === "sp-recipients" ? { value: "" } : id === "sp-send-vins" ? { value: "" } : null) };
  const api = new Function(
    "document", "hodlSpParseRecipients", "hodlSpHrp", "hodlSpNetwork", "decodeSilentPaymentAddress",
    "hodlSpParseVins", "hodlSpDeriveVinKeys", "hodlSpWipeVinKeys", "createSilentPaymentOutputs",
    "p2trAddressFromXonly", "hodlT", "hodlTAttr", "hodlTText", "hodlPublicInlineHtml", "hodlSpCopyGroupHtml", "hodlAddressQrButton",
    `let hodlSpSendLast = null; ${loadSlice("hodlSpEscape")}; ${loadSlice("hodlRenderSpSend")}; ${loadSlice("hodlPaintSpSend")}; return { render: hodlRenderSpSend, paint: hodlPaintSpSend, last: () => hodlSpSendLast, setLast: (value) => { hodlSpSendLast = value; } };`,
  )(
    document, () => parsed, () => "sp", () => network, () => {},
    () => vins, (vins) => vins, () => {}, calculate,
    p2trAddressFromXonly, tHtml, tAttr, tText, readouts.hodlPublicInlineHtml, readouts.hodlSpCopyGroupHtml, () => "",
  );
  return { output, ...api };
};
const spSendParsed = () => {
  const addressA = "sp1q" + "a".repeat(44);
  const addressB = "sp1q" + "b".repeat(44);
  return {
    addressA,
    addressB,
    parsed: {
      alternatives: 0,
      lightning: false,
      recipients: [
        { address: addressA, fallbackAddress: null, amountSats: null },
        { address: addressB, fallbackAddress: null, amountSats: null },
        { address: addressA, fallbackAddress: null, amountSats: null },
      ],
    },
  };
};

test("SP send names the recipient each output pays and warns when the order is not the typed order", async () => {
  const { addressA, addressB, parsed } = spSendParsed();
  const result = { outputs: ["aa".repeat(32), "bb".repeat(32), "cc".repeat(32)], outputRecipients: [0, 2, 1] };
  const { output, render } = await spSendPainter(parsed, result);
  render();
  const html = output.innerHTML;
  const at = (n) => html.indexOf(`data-sp-output-recipient="${n}"`);
  const line = (n) => html.slice(at(n), html.indexOf("</p>", at(n)));
  assert.ok(at(1) !== -1 && at(3) !== -1 && at(2) !== -1, "every output names its recipient");
  assert.ok(at(1) < at(3) && at(3) < at(2), "the lines follow the outputs: recipients 1, 3, 2");
  assert.equal((html.match(/data-sp-output-recipient="/g) || []).length, 3, "one recipient line per output");
  assert.ok(line(1).includes(addressA.slice(0, 20)), "output 1 pays the first typed recipient");
  assert.ok(line(3).includes(addressA.slice(0, 20)), "output 2 pays the third typed recipient");
  assert.ok(line(2).includes(addressB.slice(0, 20)), "output 3 pays the second typed recipient");
  assert.equal((html.match(/data-sp-output-order/g) || []).length, 1, "one note warns about the order");
});

test("SP send in typed order paints the recipient lines and no order note", async () => {
  const { parsed } = spSendParsed();
  const result = { outputs: ["aa".repeat(32), "bb".repeat(32), "cc".repeat(32)], outputRecipients: [0, 0, 1] };
  const { output, render } = await spSendPainter(parsed, result);
  render();
  const html = output.innerHTML;
  assert.ok(html.includes('data-sp-output-recipient="1"'));
  assert.ok(html.includes('data-sp-output-recipient="2"'));
  assert.ok(!html.includes("data-sp-output-order"), "no order note when the outputs follow the typed order");
});

test("SP send without a mapping, or with an out-of-range index, names no recipient for those outputs", async () => {
  const { parsed } = spSendParsed();
  const noMapping = await spSendPainter(parsed, { outputs: ["aa".repeat(32)] });
  noMapping.render();
  assert.ok(!noMapping.output.innerHTML.includes("data-sp-output-recipient"), "no mapping, no recipient line");
  assert.ok(!noMapping.output.innerHTML.includes("data-sp-output-order"), "no mapping, no order claim");
  const outOfRange = await spSendPainter(parsed, { outputs: ["aa".repeat(32), "bb".repeat(32), "cc".repeat(32)], outputRecipients: [0, 5, 1] });
  outOfRange.render();
  const html = outOfRange.output.innerHTML;
  assert.ok(html.includes('data-sp-output-recipient="1"'));
  assert.ok(html.includes('data-sp-output-recipient="2"'));
  assert.equal((html.match(/data-sp-output-recipient="/g) || []).length, 2, "the out-of-range output names no recipient");
});

test("SP send keeps only the public input outpoints and each recipient count", async () => {
  const { addressA, addressB } = spSendParsed();
  const privateKey = "11".repeat(32), path = "m/86'/0'/0'/0/0", fingerprint = "deadbeef";
  const vins = [
    { txid: "AB".repeat(32), vout: 7, private_key: privateKey, path, fingerprint },
    { txid: "02".repeat(32), vout: 3 },
  ];
  const parsed = {
    alternatives: 0,
    lightning: false,
    recipients: [
      { address: addressA, count: 2, fallbackAddress: null, amountSats: null },
      { address: addressB, count: 1, fallbackAddress: null, amountSats: null },
    ],
  };
  const { render, last } = await spSendPainter(parsed, { outputs: ["aa".repeat(32), "bb".repeat(32), "cc".repeat(32)], outputRecipients: [0, 0, 1] }, { vins });
  render();
  const kept = last();
  assert.deepEqual(kept.inputs, [{ txid: "ab".repeat(32), vout: 7 }, { txid: "02".repeat(32), vout: 3 }]);
  assert.deepEqual(kept.recipients.map((recipient) => recipient.count), [2, 1]);
  assert.deepEqual(Object.keys(kept).sort(), ["network", "outputs", "outputRecipients", "alternatives", "lightning", "recipients", "inputs"].sort());
  for (const input of kept.inputs) assert.deepEqual(Object.keys(input).sort(), ["txid", "vout"]);
  for (const recipient of kept.recipients) assert.deepEqual(Object.keys(recipient).sort(), ["address", "amountSats", "count", "fallbackAddress"]);
  const keptText = JSON.stringify(kept);
  for (const secret of [privateKey, path, fingerprint]) assert.ok(!keptText.includes(secret), "the kept result contains key-origin material");
});

test("SP send with no outputs keeps an empty input list and paints the note, even when a vin has no txid", async () => {
  const { parsed } = spSendParsed();
  for (const vins of [
    [{ vout: 0 }],
    [{ txid: "AB".repeat(32), vout: 7 }],
  ]) {
    const { output, render, last } = await spSendPainter(parsed, { outputs: [], outputRecipients: [] }, { vins });
    render();
    assert.deepEqual(last().inputs, []);
    assert.match(output.innerHTML, /No silent payment outputs\./);
    assert.ok(!output.innerHTML.includes("data-sp-send-input"), "a no-output result paints no input outpoints");
  }
});

test("SP send lets the real calculation refuse malformed outpoints and keeps nothing", async () => {
  const vector = JSON.parse(readFileSync(join(root, "test/fixtures/bip352-send-and-receive.json"), "utf8"))[0].sending[0];
  const parsed = {
    alternatives: 0,
    lightning: false,
    recipients: vector.given.recipients.map((recipient) => ({ address: recipient.address, fallbackAddress: null, amountSats: null, count: 1 })),
  };
  for (const override of [
    { txid: "a".repeat(62) },
    { vout: -1 },
    { vout: 4294967296 },
    { vout: "1" },
  ]) {
    const vins = vector.given.vin.map((vin, index) => index === 0 ? { ...vin, ...override } : vin);
    let calculations = 0;
    const calculate = (...args) => {
      calculations += 1;
      return createSilentPaymentOutputs(...args);
    };
    const { output, render, last } = await spSendPainter(parsed, null, { vins, calculate });
    assert.throws(() => render(), /Outpoint (?:txid|vout)/);
    assert.equal(calculations, 1, "the real calculation, not a renderer precheck, refuses the outpoint");
    assert.equal(last(), null, "a refused calculation keeps no result");
    assert.equal(output.innerHTML, "", "a refused calculation paints nothing");
  }
});

test("SP send paints the spent inputs in pasted order before the outputs, with the network option text", async () => {
  const { parsed } = spSendParsed();
  const vins = [{ txid: "01".repeat(32), vout: 4 }, { txid: "02".repeat(32), vout: 5 }];
  const outpoints = vins.map((input) => `${input.txid}:${input.vout}`);
  const result = { outputs: ["aa".repeat(32)], outputRecipients: [0] };
  for (const [network, expectedNetwork, otherNetwork] of [
    ["mainnet", tText("Bitcoin mainnet"), tText("Testnet (practice)")],
    ["testnet", tText("Testnet (practice)"), tText("Bitcoin mainnet")],
  ]) {
    const { output, render } = await spSendPainter(parsed, result, { network, vins });
    render();
    const html = output.innerHTML;
    const noteAt = html.indexOf("data-sp-send-inputs"), firstOutputAt = html.indexOf('data-sp-output-recipient="1"');
    assert.ok(noteAt !== -1, "the input-set note is missing");
    assert.ok(firstOutputAt !== -1, "the fixture has no named first output");
    assert.ok(noteAt < firstOutputAt, "the input-set note follows an output");
    const note = html.slice(noteAt, html.indexOf("</p>", noteAt));
    assert.ok(note.includes(expectedNetwork), "the note uses the other network's option text");
    assert.ok(!note.includes(otherNetwork), "the note names both networks");
    const rows = [...html.matchAll(/data-sp-send-input="([^"]+)"[^>]*>([\s\S]*?)<\/p>/g)];
    assert.deepEqual(rows.map((row) => row[1]), outpoints);
    assert.deepEqual(rows.map((row) => row[2].replace(/<[^>]*>/g, "")), outpoints);
    assert.ok(rows.every((row) => row.index > noteAt && row.index < firstOutputAt), "an input row is outside the block before the outputs");
  }
});

test("SP send numbers copies per counted recipient and leaves a count-one output unnumbered", async () => {
  const { addressA, addressB } = spSendParsed();
  const parsed = {
    alternatives: 0,
    lightning: false,
    recipients: [
      { address: addressA, count: 2, fallbackAddress: null, amountSats: null },
      { address: addressB, count: 1, fallbackAddress: null, amountSats: null },
    ],
  };
  // The counted recipient's second copy is output 3, not output 2: copy
  // numbers count outputs paying that recipient, not all outputs.
  const result = { outputs: ["aa".repeat(32), "bb".repeat(32), "cc".repeat(32)], outputRecipients: [0, 1, 0] };
  const { output, render } = await spSendPainter(parsed, result);
  render();
  const lines = [...output.innerHTML.matchAll(/<p[^>]*data-sp-output-recipient="(\d+)"([^>]*)>([\s\S]*?)<\/p>/g)];
  assert.equal(lines.length, 3);
  assert.deepEqual(lines.map((line) => line[1]), ["1", "2", "1"]);
  assert.deepEqual(lines.map((line) => line[2].match(/data-sp-output-copy="(\d+)"/)?.[1] ?? null), ["1", null, "2"]);
});

test("SP send numbers copies independently for each counted recipient", async () => {
  const { addressA, addressB } = spSendParsed();
  const parsed = {
    alternatives: 0,
    lightning: false,
    recipients: [
      { address: addressA, count: 2, fallbackAddress: null, amountSats: null },
      { address: addressB, count: 2, fallbackAddress: null, amountSats: null },
    ],
  };
  const result = { outputs: ["aa".repeat(32), "bb".repeat(32), "cc".repeat(32), "dd".repeat(32)], outputRecipients: [0, 1, 1, 0] };
  const { output, render } = await spSendPainter(parsed, result);
  render();
  const lines = [...output.innerHTML.matchAll(/<p[^>]*data-sp-output-recipient="(\d+)"([^>]*)>([\s\S]*?)<\/p>/g)];
  assert.equal(lines.length, 4);
  assert.deepEqual(lines.map((line) => line[1]), ["1", "2", "2", "1"]);
  assert.deepEqual(lines.map((line) => line[2].match(/data-sp-output-copy="(\d+)"/)?.[1] ?? null), ["1", "1", "2", "2"]);
});

test("a hand-made SP send result without inputs paints no output", async () => {
  const { output, paint, setLast } = await spSendPainter(spSendParsed().parsed, { outputs: [] });
  output.innerHTML = "stale output";
  setLast({ network: "mainnet", outputs: ["aa".repeat(32)], outputRecipients: [], alternatives: 0, lightning: false, recipients: [] });
  paint();
  assert.equal(output.innerHTML, "");
});

test("SP address derivation checks the payment name before moving keys or resetting", async () => {
  const addresses = [];
  const fields = {
    "sp-label": { value: "" },
    "sp-payname": { value: "not a payment name" },
  };
  const keys = { fingerprint: "73c5da0a", scanPub: Uint8Array.of(2), spendPub: Uint8Array.of(3) };
  let lookupError = new Error("bad payment name");
  let lookups = 0, resets = 0, selections = 0;
  const api = await loadAppFunctions(["hodlDeriveSpAddress"], {
    stubs: {
      document: { getElementById: (id) => fields[id] ?? null },
      bip353Lookup: (name) => {
        lookups += 1;
        assert.equal(name, fields["sp-payname"].value);
        if (lookupError) throw lookupError;
        return null;
      },
      hodlSpDeriveSessionKeys: () => {},
      hodlSpAccount: () => 0,
      hodlSpNetwork: () => "mainnet",
      hodlSpAddresses: addresses,
      hodlEq: () => false,
      hodlSpSource: "manual",
      hodlSpParentFingerprint: null,
      hodlSpHd: { chainCode: new Uint8Array(), publicKey: new Uint8Array() },
      hodlHex: { encode: () => "00" },
      hodlSpResetStation: () => { resets += 1; },
      hodlSpNote: null,
      hodlSelectSp: () => { selections += 1; },
    },
    settable: ["hodlSpKeys"],
  });
  api.__set.hodlSpKeys(keys);

  assert.throws(() => api.hodlDeriveSpAddress(), /bad payment name/);
  assert.equal(lookups, 1);
  assert.deepEqual(addresses, [], "a refused name adds no tab");
  assert.equal(resets, 0, "a refused name does not reset the station");
  assert.equal(selections, 0);

  // The same keys still derive a tab once the name is accepted.
  fields["sp-payname"].value = "good.name";
  lookupError = null;
  api.hodlDeriveSpAddress();
  assert.equal(lookups, 2);
  assert.equal(addresses.length, 1);
  assert.equal(addresses[0].payname, "good.name");
  assert.equal(addresses[0].keys, keys);
  assert.equal(resets, 1);
  assert.equal(selections, 1);
});

// A pending text change belongs before the run, not behind it. These are the
// real initialiser and retirement functions; only the DOM and calculation are
// recorded stand-ins.
const spInitHarness = () => {
  const order = [], startup = [], elements = {};
  let card, syncs = 0;
  const makeElement = (id, tag = "button", insideCard = true) => {
    const listeners = {};
    const node = {
      id,
      value: "",
      innerHTML: "",
      textContent: "",
      onclick: null,
      insideCard,
      addEventListener(type, listener) { (listeners[type] ??= []).push(listener); },
      contains(target) { return target === card || Boolean(target?.insideCard); },
      matches(selector) { return selector === "textarea, input" && (tag === "textarea" || tag === "input"); },
      closest() { return null; },
      blur() {
        order.push(`blur:${id}`);
        if (document.activeElement === node) document.activeElement = null;
      },
      dispatch(type, target) {
        const event = { target, composedPath: () => [target, card] };
        for (const listener of listeners[type] ?? []) listener(event);
      },
    };
    elements[id] = node;
    return node;
  };
  card = makeElement("sp-card", "div", false);
  for (const id of ["sp-key", "sp-pass", "sp-derive", "sp-send-go", "sp-verify-go", "sp-wipe", "add-sp", "delete-sp", "sp-out", "sp-error"]) makeElement(id);
  const field = makeElement("sp-recipients", "textarea");
  const input = makeElement("sp-label", "input");
  const outside = makeElement("outside-sp", "input", false);
  const document = { activeElement: null, getElementById: (id) => elements[id] ?? null, querySelectorAll: () => [] };
  const api = new Function(
    "document", "hodlRunSp", "hodlSyncSpControls", "hodlRefreshStationKeyPickers", "hodlSpSetMode",
    "hodlSpWipeKeys", "hodlSpClearResults", "hodlNote", "hodlPaintSpSession", "hodlSpResetStation",
    "hodlSelectStationBench", "hodlDeleteActiveSp", "copyText",
    `let hodlSpMode = "receive";
    let hodlSpSendLast = null;
    let hodlSpVerifyMatches = null;
    let hodlSpSource = "";
    let hodlSpNote = null;
    let hodlSpTabs = [];
    ${loadSlice("hodlSpRetireResult")}
    ${loadSlice("hodlInitSp")}
    hodlInitSp();
    return {
      mode: () => hodlSpMode,
      showResult: () => {
        hodlSpSendLast = { network: "testnet", outputs: [{}] };
        hodlSpVerifyMatches = { network: "testnet", rows: [{}], reveal: false };
      },
      sendLast: () => hodlSpSendLast,
      verifyMatches: () => hodlSpVerifyMatches,
    };`,
  )(
    document, () => { order.push("run"); }, () => { syncs += 1; },
    () => { startup.push("refresh"); }, (mode) => { startup.push(`mode:${mode}`); },
    () => {}, () => {}, (text) => text, () => {}, () => {}, () => {}, () => {}, () => {},
  );
  return { api, card, document, elements, field, input, outside, order, startup, syncs: () => syncs };
};

test("SP Send and Verify commit only a focused card field before calculating", () => {
  for (const [button, mode] of [["sp-send-go", "send"], ["sp-verify-go", "verify"]]) {
    for (const [focus, expected] of [
      ["field", ["blur:sp-recipients", "run"]],
      ["input", ["blur:sp-label", "run"]],
      ["none", ["run"]],
      ["button", ["run"]],
      ["outside", ["run"]],
    ]) {
      const h = spInitHarness();
      if (focus === "field") h.document.activeElement = h.field;
      else if (focus === "input") h.document.activeElement = h.input;
      else if (focus === "button") h.document.activeElement = h.elements[button];
      else if (focus === "outside") h.document.activeElement = h.outside;
      h.elements[button].onclick();
      assert.deepEqual(h.order, expected, `${mode} with ${focus} focused`);
      assert.equal(h.api.mode(), mode);
    }
  }
});

test("a change inside #sp-card still retires a shown result through the installed listener", () => {
  const h = spInitHarness();
  h.elements["sp-send-go"].onclick();
  h.api.showResult();
  h.elements["sp-out"].innerHTML = "painted result";
  h.elements["sp-error"].textContent = "painted error";
  h.card.dispatch("change", h.field);
  assert.equal(h.api.sendLast(), null);
  assert.equal(h.api.verifyMatches(), null);
  assert.equal(h.elements["sp-out"].innerHTML, "");
  assert.equal(h.elements["sp-error"].textContent, "");
  assert.equal(h.syncs(), 1);
});
