// Regression guard for #194: hodlDeclaredOutput() used to return after the
// first PSBT_OUT_BIP32_DERIVATION record in an output map. A PSBT creator
// controls the record order, so a foreign-fingerprint record placed first hid
// a later false claim naming the session wallet: the output was labeled
// "other-wallet" and the "PSBT lies ... Do not sign" warning never appeared.
// The verdict must depend on the set of derivation records, not their order.
// Also guards audit finding B8 (security.md): a verified record on a
// script-hash output is an unverifiable claim ("unknown") — never a red
// banner for honest multisig change — and key membership in the attached
// witness/redeem script is reported with it only as information: appearing
// in a script is not controlling the output (#851 review: a 1-of-N
// multisig, a quorum the attacker reaches without the user, or a
// "<user> OP_DROP <attacker> OP_CHECKSIG" are all attacker-spendable while
// containing the session key). A record is a "lie" only when the key
// mismatches or the output provably pays one other key.
// Run with `npm test`.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, unlinkSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { HDKey } from "../src/js/hdkey.js";
import { mnemonicToSeedSync } from "../src/js/bip39.js";
import { indexHdKey } from "../src/js/ownership.js";
import { multisigScript, p2pkhScript, p2shScript, p2wpkhScript, p2wshScript } from "../src/js/addresses.js";
import { loadAppFunctions } from "./app-slice-harness.mjs";

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const app = readFileSync(join(root, "src/js/app.js"), "utf8");
const ownershipSource = readFileSync(join(root, "src/js/ownership.js"), "utf8");

function slice(name, source = app) {
  const start = source.indexOf(`function ${name}(`);
  assert.ok(start >= 0, name);
  let depth = 0;
  for (let index = source.indexOf("{", start); index < source.length; index++) {
    if (source[index] === "{") depth++;
    else if (source[index] === "}" && --depth === 0) return source.slice(start, index + 1);
  }
  throw new Error(`Could not extract ${name}`);
}

// The reference rule remains private in ownership.js. Evaluate the real
// function so this test also runs against the pre-fix source without a new
// export or a stand-in implementation.
const ownershipCoinType = new Function(`${slice("coinType", ownershipSource)}; return coinType;`)();

const source = [
  `import { hex as hodlHex } from "../src/js/coders.js";`,
  `import { hash160 as hodlHash160 } from "../src/js/hashes.js";`,
  `import { matchOwnership, pathLabel } from "../src/js/ownership.js";`,
  `import { addressFor, addressFromScript, p2shScript, p2wshScript } from "../src/js/addresses.js";`,
  `import { tHtml as hodlT } from "../src/js/i18n.js";`,
  "const hodlSats = (value) => (Number(value) / 1e8).toFixed(8);",
  "let hodlPsbtHd = null;",
  "let hodlPsbtHdScriptKind = null;",
  "export function hodlSetSession(key) { hodlPsbtHd = key; }",
  "export function hodlSetSessionKind(kind) { hodlPsbtHdScriptKind = kind; }",
  slice("hodlFingerprintHex"),
  slice("hodlEq"),
  slice("hodlFind"),
  slice("hodlAddr"),
  slice("hodlAddressOrThrow"),
  slice("hodlAddressesEqual"),
  slice("hodlBytesContain"),
  slice("hodlScriptMembership"),
  slice("hodlForeignSingleKeyScript"),
  slice("hodlWatchedOutputPath"),
  // On the pre-fix source there is no helper to slice, so the new assertions
  // fail on the missing near verdict rather than on test setup.
  app.includes("function hodlNearOwnPath(") ? slice("hodlNearOwnPath") : "",
  slice("hodlDeclaredOutput"),
  slice("hodlOwnershipWarning"),
  "export { hodlWatchedOutputPath, hodlDeclaredOutput, hodlOwnershipWarning };",
].join("\n");

const modulePath = join(root, "test", `.psbt-output-derivation-${process.pid}.mjs`);
writeFileSync(modulePath, source);
let hodlWatchedOutputPath, hodlDeclaredOutput, hodlOwnershipWarning, hodlSetSession, hodlSetSessionKind;
try {
  ({ hodlWatchedOutputPath, hodlDeclaredOutput, hodlOwnershipWarning, hodlSetSession, hodlSetSessionKind } = await import(pathToFileURL(modulePath).href));
} finally {
  unlinkSync(modulePath);
}

const H = 0x80000000;
const concat = (...parts) => {
  const out = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
  let offset = 0;
  for (const part of parts) { out.set(part, offset); offset += part.length; }
  return out;
};
const u32le = (n) => {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n >>> 0, true);
  return b;
};
// BIP174 record values: the master fingerprint as its raw 4 bytes (big-endian
// display order, what hodlHex.encode reproduces) then little-endian path indices.
const u32be = (n) => {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n >>> 0, false);
  return b;
};
const derivation = (key, fingerprint, path) => ({
  type: 2, // PSBT_OUT_BIP32_DERIVATION
  keydata: key.publicKey,
  val: concat(u32be(fingerprint), ...path.map(u32le)),
});

function permutations(items) {
  if (items.length <= 1) return [items];
  return items.flatMap((item, index) =>
    permutations([...items.slice(0, index), ...items.slice(index + 1)]).map((rest) => [item, ...rest]));
}

const seed = mnemonicToSeedSync("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about", "");
const hd = HDKey.fromMasterSeed(seed);
const foreign = HDKey.fromMasterSeed(new Uint8Array(32).fill(7));
const cosigner = HDKey.fromMasterSeed(new Uint8Array(32).fill(9));

const changePath = [84 | H, 0 | H, 0 | H, 1, 5];
const receivePath = [84 | H, 0 | H, 0 | H, 0, 0];
const changeNode = hd.derive("m/84'/0'/0'/1/5");
const receiveNode = hd.derive("m/84'/0'/0'/0/0");
const foreignNode = foreign.derive("m/84'/0'/0'/0/0");
const cosignerNode = cosigner.derive("m/48'/0'/0'/2'/0/0");

const changeScript = p2wpkhScript(changeNode.publicKey);
const foreignScript = p2wpkhScript(foreignNode.publicKey);

// An honest record from another wallet.
const foreignRecord = derivation(foreignNode, foreign.fingerprint, receivePath);
// A record naming the session wallet whose keydata the claimed path does not
// produce: the pubkey belongs to the foreign wallet.
const falseKeyRecord = derivation(foreignNode, hd.fingerprint, receivePath);
// A record naming the session wallet with the correct pubkey for the claimed
// path, but the output script pays someone else.
const falseScriptRecord = { type: 2, keydata: receiveNode.publicKey, val: concat(u32be(hd.fingerprint), ...receivePath.map(u32le)) };
// An honest record from the session wallet for the genuine change output.
const validChangeRecord = derivation(changeNode, hd.fingerprint, changePath);

// Multisig-change fixtures (audit B8): the session wallet's cosigner key and
// a 2-of-2 change witness script it participates in alongside the cosigner.
// Mainstream coordinators (Sparrow, Coldcard) attach exactly this
// construction script plus a per-cosigner derivation record to change
// outputs.
const msigPath = [48 | H, 0 | H, 0 | H, 2 | H, 0, 0];
const msigNode = hd.derive("m/48'/0'/0'/2'/0/0");
const msigWitness = multisigScript(2, [msigNode.publicKey, cosignerNode.publicKey]);
const msigRecord = derivation(msigNode, hd.fingerprint, msigPath);
const cosignerRecord = derivation(cosignerNode, cosigner.fingerprint, msigPath);
// PSBT_OUT_WITNESS_SCRIPT (0x01) / PSBT_OUT_REDEEM_SCRIPT (0x00) fields use
// empty keydata.
const witnessField = { type: 1, keydata: new Uint8Array(), val: msigWitness };
const redeemField = { type: 0, keydata: new Uint8Array(), val: msigWitness };

hodlSetSession(hd);

test("a false claim hiding behind a foreign record is still a lie (the #194 attack)", () => {
  assert.equal(hodlDeclaredOutput([foreignRecord, falseKeyRecord], foreignScript, "mainnet").state, "lie");
  assert.equal(hodlDeclaredOutput([falseKeyRecord, foreignRecord], foreignScript, "mainnet").state, "lie");
});

test("a claim whose pubkey matches but whose output script does not is a lie in every order", () => {
  for (const records of permutations([foreignRecord, falseScriptRecord])) {
    assert.equal(hodlDeclaredOutput(records, foreignScript, "mainnet").state, "lie");
  }
});

test("a valid claim hiding behind a foreign record still verifies as ours", () => {
  for (const records of permutations([foreignRecord, validChangeRecord])) {
    const declared = hodlDeclaredOutput(records, changeScript, "mainnet");
    assert.equal(declared.state, "ours");
    assert.equal(declared.role, "change");
    assert.equal(declared.path, "m/84h/0h/0h/1/5");
  }
});

test("every matching-fingerprint claim is validated, even after one verifies", () => {
  for (const records of permutations([validChangeRecord, falseKeyRecord])) {
    assert.equal(hodlDeclaredOutput(records, changeScript, "mainnet").state, "lie");
  }
});

test("multisig cosigner records give the same verdict in every permutation", () => {
  const multisig = p2wshScript(multisigScript(2, [foreignNode.publicKey, cosignerNode.publicKey]));
  const records = [
    derivation(foreignNode, foreign.fingerprint, receivePath),
    cosignerRecord,
  ];
  for (const order of permutations(records)) {
    assert.equal(hodlDeclaredOutput(order, multisig, "mainnet").state, "other-wallet");
  }
  // A verified record naming the session key on a script-hash output whose
  // construction script is not attached is unverifiable, not a lie: the key
  // may participate via the unseen witness script (audit B8). The verdict is
  // the same in every order.
  const withSessionKey = [...records, derivation(changeNode, hd.fingerprint, changePath)];
  const verdicts = new Set(permutations(withSessionKey).map((order) => hodlDeclaredOutput(order, multisig, "mainnet").state));
  assert.deepEqual([...verdicts], ["unknown"]);
});

test("a multisig change output the session key participates in is unverifiable, with the membership noted", () => {
  // Honest 2-of-2 change: no red banner (B8), but no green either — the app
  // cannot prove the wallet's policy from one key, so the membership fact
  // rides the muted "cannot be verified" line (#851 review).
  const wshChange = p2wshScript(msigWitness);
  for (const records of permutations([msigRecord, cosignerRecord])) {
    const declared = hodlDeclaredOutput([...records, witnessField], wshChange, "mainnet");
    assert.equal(declared.state, "unknown");
    assert.equal(declared.member, true);
    assert.equal(declared.path, "m/48h/0h/0h/2h/0/0");
  }
});

test("a P2SH-wrapped multisig change output is unverifiable the same way", () => {
  const declared = hodlDeclaredOutput([msigRecord, redeemField], p2shScript(msigWitness), "mainnet");
  assert.equal(declared.state, "unknown");
  assert.equal(declared.member, true);
  assert.equal(declared.path, "m/48h/0h/0h/2h/0/0");
});

// #851 review: scripts the session key appears in but cannot spend from.
// Each is attacker-spendable while containing the key (or its bytes): a
// 1-of-2 multisig the attacker signs alone, a 2-of-3 the two attacker keys
// reach quorum on, and <user> OP_DROP <attacker> OP_CHECKSIG, where the
// dropped key never signs. Membership verdicts for these were green
// "(verified)" on the unreviewed head; rock said "lie" via !encoded. They
// must be unknown, never ours.
const attackerRoot = HDKey.fromMasterSeed(new Uint8Array(32).fill(0x66));
const attackerKey1 = attackerRoot.derive("m/0/1").publicKey;
const attackerKey2 = attackerRoot.derive("m/0/2").publicKey;
const attackScripts = {
  "a 1-of-2 multisig the attacker signs alone": multisigScript(1, [msigNode.publicKey, attackerKey1]),
  "a 2-of-3 multisig the two attacker keys reach quorum on": multisigScript(2, [msigNode.publicKey, attackerKey1, attackerKey2]),
  "<user> OP_DROP <attacker> OP_CHECKSIG": concat(Uint8Array.of(0x21), msigNode.publicKey, Uint8Array.of(0x75, 0x21), attackerKey1, Uint8Array.of(0xac)),
};
test("a script the session key appears in but does not control is never ours (#851 review)", () => {
  for (const [label, attackWitness] of Object.entries(attackScripts)) {
    const declared = hodlDeclaredOutput(
      [msigRecord, { type: 1, keydata: new Uint8Array(), val: attackWitness }],
      p2wshScript(attackWitness), "mainnet");
    assert.equal(declared.state, "unknown", label);
    assert.notEqual(declared.state, "ours", label);
  }
});

test("an attached script that does not prove membership changes nothing", () => {
  // Linked script, key absent: no membership, and still not a lie (a
  // script-hash output is not a provably different single-key construction).
  const foreignWitness = multisigScript(2, [foreignNode.publicKey, cosignerNode.publicKey]);
  const linkedForeign = hodlDeclaredOutput(
    [msigRecord, { type: 1, keydata: new Uint8Array(), val: foreignWitness }],
    p2wshScript(foreignWitness), "mainnet");
  assert.equal(linkedForeign.state, "unknown");
  assert.ok(!linkedForeign.member, "no key membership — the informational note must stay off");
  // Unlinked script containing the key: the attached script must hash to the
  // output script, otherwise any stray script carrying our key could claim
  // the output.
  const stray = multisigScript(2, [msigNode.publicKey, foreignNode.publicKey]);
  const unlinked = hodlDeclaredOutput(
    [msigRecord, { type: 1, keydata: new Uint8Array(), val: stray }],
    p2wshScript(msigWitness), "mainnet");
  assert.equal(unlinked.state, "unknown");
  assert.ok(!unlinked.member, "a stray script against another output proves nothing");
});

test("a claim on a foreign wrapped single-key output is a lie once its redeem script proves it", () => {
  // P2SH alone is ambiguous (it may wrap a multisig), so a bare claim is
  // only unverifiable; the redeem script turns it into a proven
  // single-key construction paying someone else. The native P2WPKH form is
  // pinned by "a claim whose pubkey matches but whose output script does
  // not" above.
  const wrapped = p2shScript(p2wpkhScript(foreignNode.publicKey));
  const record = { type: 2, keydata: receiveNode.publicKey, val: concat(u32be(hd.fingerprint), ...receivePath.map(u32le)) };
  assert.equal(hodlDeclaredOutput([record], wrapped, "mainnet").state, "unknown");
  const foreignRedeem = { type: 0, keydata: new Uint8Array(), val: p2wpkhScript(foreignNode.publicKey) };
  assert.equal(hodlDeclaredOutput([record, foreignRedeem], wrapped, "mainnet").state, "lie");
});

test("genuine change does not mask a false claim on another output", () => {
  const outputs = [{ script: changeScript }, { script: foreignScript }];
  const map = indexHdKey(hd, "mainnet", { gap: 10, accounts: 1 });
  // The global ownership warning stays quiet because one output is ours...
  const warning = hodlOwnershipWarning(outputs, "mainnet", map);
  assert.match(warning, /outputs compared against/);
  assert.doesNotMatch(warning, /No output belongs to this session wallet/);
  // ...so only the per-output verdict can catch the false claim, and it must.
  assert.equal(hodlDeclaredOutput([validChangeRecord], changeScript, "mainnet").state, "ours");
  assert.equal(hodlDeclaredOutput([foreignRecord, falseKeyRecord], foreignScript, "mainnet").state, "lie");
});

test("only foreign records report other-wallet only when no record claims the wallet", () => {
  const declared = hodlDeclaredOutput([foreignRecord], foreignScript, "mainnet");
  assert.equal(declared.state, "other-wallet");
  assert.match(declared.fingerprint, /^[0-9a-f]{8}$/);
  assert.equal(hodlDeclaredOutput([], foreignScript, "mainnet"), null);
});

test("malformed derivation records are skipped, not an order-dependent verdict", () => {
  const truncated = { type: 2, keydata: foreignNode.publicKey, val: new Uint8Array(3) };
  const ragged = { type: 2, keydata: foreignNode.publicKey, val: new Uint8Array(9) };
  assert.equal(hodlDeclaredOutput([truncated, ragged], foreignScript, "mainnet"), null);
  for (const records of permutations([truncated, validChangeRecord])) {
    assert.equal(hodlDeclaredOutput(records, changeScript, "mainnet").state, "ours");
  }
});

test("no session key declares nothing", () => {
  hodlSetSession(null);
  try {
    assert.equal(hodlDeclaredOutput([falseKeyRecord], foreignScript, "mainnet"), null);
  } finally {
    hodlSetSession(hd);
  }
});

// Audit M3: the output-derivation walk is attacker-controlled. The render
// budget must stop before deriving an oversized path, and every private node
// the walk creates must be wiped even when the claim is later verified.
test("an output derivation path over budget is left unverified, not derived", () => {
  const calls = [];
  const original = HDKey.prototype.deriveChild;
  HDKey.prototype.deriveChild = function (index) {
    calls.push(index);
    return original.call(this, index);
  };
  try {
    hodlSetSession(hd);
    // 20 steps: past the output's 16-step reserve as well as the budget.
    const deep = derivation(changeNode, hd.fingerprint, [...changePath, ...Array(15).fill(0)]);
    const result = hodlDeclaredOutput([deep], changeScript, "mainnet", { remaining: 2 });
    assert.equal(result.state, "unknown");
    assert.equal(result.budget, true);
    assert.equal(calls.length, 0, "no CKD step may run for an over-budget path");
  } finally {
    HDKey.prototype.deriveChild = original;
  }
});

// Red-team sweep of 0eed735 (part09 #8): a skipped record costs nothing, so
// it must not empty the shared budget. Zeroing it let one free record under
// the session fingerprint turn every later output's "PSBT lies" into a grey
// "cannot be verified" (the input side was fixed the same way in 99194f47).
test("a record past 255 levels is a lie and spends nothing", () => {
  hodlSetSession(hd);
  const budget = { remaining: 4096 };
  const tooDeep = derivation(changeNode, hd.fingerprint, Array.from({ length: 256 }, () => 0));
  assert.equal(hodlDeclaredOutput([tooDeep], changeScript, "mainnet", budget).state, "lie", "no key exists past 255 levels");
  assert.equal(budget.remaining, 4096, "a record that is never derived spends nothing");
  assert.equal(hodlDeclaredOutput([falseKeyRecord], foreignScript, "mainnet", budget).state, "lie",
    "the lying output after it is still reported as a lie");
});

test("a record over the remaining budget does not empty it for later outputs", () => {
  hodlSetSession(hd);
  const budget = { remaining: receivePath.length + 1 };
  const overBudget = derivation(changeNode, hd.fingerprint, [...changePath, ...Array(15).fill(0)]);
  assert.equal(hodlDeclaredOutput([overBudget], changeScript, "mainnet", budget).budget, true);
  assert.equal(budget.remaining, receivePath.length + 1, "the skipped record spent nothing");
  assert.equal(hodlDeclaredOutput([falseKeyRecord], foreignScript, "mainnet", budget).state, "lie");
});

// #1457 gate (MiniMax): an attacker who knows the account xpub can spend the
// main budget with valid deep records. Each output can still draw up to 16
// steps from the render's reserve pool, so a lie at a real wallet's depth
// stays red. The pool is shared and capped (#1457 r2 red team), so the render
// stays bounded by the main budget plus the pool.
test("a spent budget still checks an ordinary claim from the reserve pool", () => {
  hodlSetSession(hd);
  const spent = { remaining: 0, reserve: 4096 };
  assert.equal(hodlDeclaredOutput([falseKeyRecord], foreignScript, "mainnet", spent).state, "lie");
  assert.equal(hodlDeclaredOutput([validChangeRecord], changeScript, "mainnet", spent).state, "ours");
  assert.equal(spent.remaining, 0, "the main budget is not touched once spent");
  assert.equal(spent.reserve, 4096 - receivePath.length - changePath.length, "reserve steps are counted against the pool");
});

test("the reserve pool is capped across outputs, and an unchecked claim is flagged", () => {
  const calls = [];
  const original = HDKey.prototype.deriveChild;
  HDKey.prototype.deriveChild = function (index) {
    calls.push(index);
    return original.call(this, index);
  };
  try {
    hodlSetSession(hd);
    const budget = { remaining: 0, reserve: changePath.length * 2 };
    for (let output = 0; output < 2; output++) {
      assert.equal(hodlDeclaredOutput([validChangeRecord], changeScript, "mainnet", budget).state, "ours");
    }
    const unchecked = hodlDeclaredOutput([falseKeyRecord], foreignScript, "mainnet", budget);
    assert.equal(unchecked.state, "unknown");
    assert.equal(unchecked.budget, true);
    assert.equal(unchecked.deep, false, "an ordinary-depth claim left unchecked is not called deep");
    assert.equal(calls.length, changePath.length * 2, "no derivation runs past the pool");
    const deep = derivation(changeNode, hd.fingerprint, [...changePath, ...Array(15).fill(0)]);
    assert.equal(hodlDeclaredOutput([deep], changeScript, "mainnet", { remaining: 0, reserve: 4096 }).deep, true);
  } finally {
    HDKey.prototype.deriveChild = original;
  }
});

// #1457 r3 gate (GLM, Kimi): an unverifiable record after an unchecked one
// must not turn the red "Not checked" verdict into the grey note.
test("a later unverifiable record cannot downgrade an unchecked claim", () => {
  hodlSetSession(hd);
  const deep = derivation(changeNode, hd.fingerprint, [...changePath, ...Array(15).fill(0)]);
  const budget = { remaining: 0, reserve: 1024 };
  const result = hodlDeclaredOutput([deep, msigRecord, witnessField], p2wshScript(msigWitness), "mainnet", budget);
  assert.equal(result.state, "unknown");
  assert.equal(result.budget, true, "the unchecked claim keeps its verdict");
  assert.equal(result.deep, true);
});

// The render's derivation bound stays at audit M3's 4096 steps in all: the
// shared budget and the reserve pool split it.
test("the render derives at most 4096 output steps in all", () => {
  assert.match(app, /derivationBudget = \{ remaining: 3072, reserve: 1024 \}/);
  assert.match(app, /index < outputsFrom && \(derivationBudget\.remaining > 0 \|\| derivationBudget\.reserve > 0\); index\+\+/, "Show more spends both parts the same way");
});

test("every private node created by an output derivation is wiped", () => {
  const created = [];
  const original = HDKey.prototype.deriveChild;
  HDKey.prototype.deriveChild = function (index) {
    const node = original.call(this, index);
    created.push(node);
    return node;
  };
  try {
    hodlSetSession(hd);
    const result = hodlDeclaredOutput([validChangeRecord], changeScript, "mainnet", { remaining: 100 });
    assert.equal(result.state, "ours");
    assert.ok(created.length >= changePath.length, "the path's nodes were created");
    for (const node of created) assert.equal(node.hasPrivateKey, false, "a derived private node survived the walk");
    assert.equal(hd.hasPrivateKey, true, "the session root is not a disposable node");
  } finally {
    HDKey.prototype.deriveChild = original;
  }
});

// ---------------------------------------------------------------------------
// "Verified" must mean "a wallet restored from the session key watches this":
// the path AND the address type. A coordinator holding the account xpub can
// pay the user's own key where no wallet looks — a Legacy address for a
// BIP-84 path, an index past the gap limit, a stray branch — and the row used
// to print green "change (verified)" for it. The coins would leave the
// wallet's view; a hardware wallet refuses such change.
hodlSetSession(hd);

test("hodlWatchedOutputPath: a master key watches m/purpose'/coin'/account'/0|1/index with the purpose's type", () => {
  assert.equal(hodlWatchedOutputPath([84 | H, 0 | H, 0 | H, 1, 5], "p2wpkh", 0), null);
  assert.equal(hodlWatchedOutputPath([84 | H, 0 | H, 0 | H, 1, 5], "p2pkh", 0), "type");
  assert.equal(hodlWatchedOutputPath([84 | H, 0 | H, 0 | H, 1, 5], "p2sh-p2wpkh", 0), "type");
  assert.equal(hodlWatchedOutputPath([84 | H, 0 | H, 0 | H, 1, 5], "p2tr", 0), "type");
  assert.equal(hodlWatchedOutputPath([44 | H, 0 | H, 0 | H, 0, 0], "p2pkh", 0), null);
  assert.equal(hodlWatchedOutputPath([49 | H, 0 | H, 2 | H, 1, 7], "p2sh-p2wpkh", 0), null);
  assert.equal(hodlWatchedOutputPath([86 | H, 0 | H, 0 | H, 1, 999999], "p2tr", 0), null);
  assert.equal(hodlWatchedOutputPath([84 | H, 0 | H, 0 | H, 1, 1000000], "p2wpkh", 0), "path");
  assert.equal(hodlWatchedOutputPath([84 | H, 0 | H, 0 | H, 2, 5], "p2wpkh", 0), "path");
  assert.equal(hodlWatchedOutputPath([84 | H, 0 | H, 0 | H, 1, 5 | H], "p2wpkh", 0), "path");
  assert.equal(hodlWatchedOutputPath([84 | H, 0 | H, 0 | H, 1 | H, 5], "p2wpkh", 0), "path");
  assert.equal(hodlWatchedOutputPath([84 | H, 0 | H, 0, 1, 5], "p2wpkh", 0), "path");
  assert.equal(hodlWatchedOutputPath([84 | H, 0 | H, 0 | H, 9, 4, 1, 7], "p2wpkh", 0), "path");
  assert.equal(hodlWatchedOutputPath([84 | H, 0 | H, 0 | H, 5], "p2wpkh", 0), "path");
  assert.equal(hodlWatchedOutputPath([1, 5], "p2wpkh", 0), "path");
  assert.equal(hodlWatchedOutputPath([], "p2wpkh", 0), "path");
  assert.equal(hodlWatchedOutputPath([48 | H, 0 | H, 0 | H, 1, 5], "p2wpkh", 0), "type");
  assert.equal(hodlWatchedOutputPath([0 | H, 0 | H, 0 | H, 1, 5], "p2wpkh", 0), "type");
});

test("hodlWatchedOutputPath: an imported account key watches 0|1/index below it when the key's address type matches", () => {
  for (const scriptType of ["p2pkh", "p2sh-p2wpkh", "p2wpkh", "p2tr"]) {
    assert.equal(hodlWatchedOutputPath([1, 5], scriptType, 3, scriptType), null);
    assert.equal(hodlWatchedOutputPath([0, 0], scriptType, 3, scriptType), null);
  }
  assert.equal(hodlWatchedOutputPath([2, 5], "p2wpkh", 3), "path");
  assert.equal(hodlWatchedOutputPath([1, 5 | H], "p2wpkh", 3), "path");
  assert.equal(hodlWatchedOutputPath([1, 1000000], "p2wpkh", 3), "path");
  assert.equal(hodlWatchedOutputPath([84 | H, 0 | H, 0 | H, 1, 5], "p2wpkh", 3), "path");
  assert.equal(hodlWatchedOutputPath([], "p2wpkh", 3), "path");
});

// The honest change key paid as a Legacy (1...) address: a BIP-84 wallet only
// watches the bc1q... form.
const legacyChangeScript = p2pkhScript(changeNode.publicKey);
// The session key at m/84'/0'/0'/1/2000000000 (no wallet scans that index)
// and at m/84'/0'/0'/9/4/1/7 (no wallet looks down that branch), each paid as
// Native SegWit.
const deepIndexPath = [84 | H, 0 | H, 0 | H, 1, 2000000000];
const deepIndexNode = hd.derive("m/84'/0'/0'/1/2000000000");
const deepIndexRecord = derivation(deepIndexNode, hd.fingerprint, deepIndexPath);
const deepIndexScript = p2wpkhScript(deepIndexNode.publicKey);
const strayPath = [84 | H, 0 | H, 0 | H, 9, 4, 1, 7];
const strayNode = hd.derive("m/84'/0'/0'/9/4/1/7");
const strayRecord = derivation(strayNode, hd.fingerprint, strayPath);
const strayScript = p2wpkhScript(strayNode.publicKey);
// Honest change further out, still watched: m/84'/0'/7'/1/300, Native SegWit.
const account7Path = [84 | H, 0 | H, 7 | H, 1, 300];
const account7Node = hd.derive("m/84'/0'/7'/1/300");
const account7Record = derivation(account7Node, hd.fingerprint, account7Path);
const account7Script = p2wpkhScript(account7Node.publicKey);

test("an honest change record on a watched path and type is still ours", () => {
  const declared = hodlDeclaredOutput([validChangeRecord], changeScript, "mainnet");
  assert.equal(declared.state, "ours");
  assert.equal(declared.role, "change");
  assert.equal(declared.path, "m/84h/0h/0h/1/5");
});

test("the change key paid as a Legacy address is unwatched (wrong type for a BIP-84 path)", () => {
  const declared = hodlDeclaredOutput([validChangeRecord], legacyChangeScript, "mainnet");
  assert.equal(declared.state, "unwatched");
  assert.equal(declared.reason, "type");
  assert.equal(declared.path, "m/84h/0h/0h/1/5");
});

test("the change key at an index past the gap limit is unwatched (path)", () => {
  const declared = hodlDeclaredOutput([deepIndexRecord], deepIndexScript, "mainnet");
  assert.equal(declared.state, "unwatched");
  assert.equal(declared.reason, "path");
  assert.equal(declared.path, "m/84h/0h/0h/1/2000000000");
});

test("the session key down a stray branch is unwatched (path)", () => {
  const declared = hodlDeclaredOutput([strayRecord], strayScript, "mainnet");
  assert.equal(declared.state, "unwatched");
  assert.equal(declared.reason, "path");
  assert.equal(declared.path, "m/84h/0h/0h/9/4/1/7");
});

test("an unwatched verdict is not replaced by a foreign record, in either order", () => {
  for (const records of permutations([foreignRecord, validChangeRecord])) {
    const declared = hodlDeclaredOutput(records, legacyChangeScript, "mainnet");
    assert.equal(declared.state, "unwatched");
    assert.equal(declared.reason, "type");
  }
});

test("a lie still beats an unwatched record, in either order", () => {
  for (const records of permutations([falseKeyRecord, validChangeRecord])) {
    assert.equal(hodlDeclaredOutput(records, legacyChangeScript, "mainnet").state, "lie");
  }
});

test("honest change at account 7, index 300 is still ours", () => {
  const declared = hodlDeclaredOutput([account7Record], account7Script, "mainnet");
  assert.equal(declared.state, "ours");
  assert.equal(declared.role, "change");
  assert.equal(declared.path, "m/84h/0h/7h/1/300");
});

// Fault 2: dust back to a receive address must not pass for change. The map
// is the one the page itself builds from the session key.
const ownershipMap = indexHdKey(hd, "mainnet");
const firstReceiveScript = p2wpkhScript(receiveNode.publicKey);
const secondForeignScript = p2pkhScript(foreignNode.publicKey);

test("a payment plus the wallet's change shows no ownership warning", () => {
  const warning = hodlOwnershipWarning([{ script: foreignScript }, { script: changeScript }], "mainnet", ownershipMap);
  assert.doesNotMatch(warning, /data-ownership-warning/);
});

function assertForeignOutputsWarning(warning, expected) {
  const tag = warning.match(/<p[^>]*data-ownership-warning=['"]foreign-outputs['"][^>]*>/);
  assert.ok(tag, "the foreign-output caution is present");
  const attribute = (name) => {
    const match = tag[0].match(new RegExp(name + "=['\"]([0-9]+)['\"]"));
    assert.ok(match, name + " is present");
    return match[1];
  };
  assert.equal(attribute("data-foreign-count"), String(expected.count));
  const foreignSats = attribute("data-foreign-sats");
  const ownSats = attribute("data-own-sats");
  assert.equal(foreignSats, String(expected.foreignSats));
  assert.equal(ownSats, String(expected.ownSats));
  assert.equal(BigInt(foreignSats) + BigInt(ownSats), expected.total);
  const paragraphs = [...warning.matchAll(/<p[^>]*>/g)];
  assert.equal(paragraphs.length, 2, "the existing paragraph remains after the caution");
  const tagAt = warning.indexOf(tag[0]);
  const closeAt = warning.indexOf("</p>", tagAt);
  assert.ok(closeAt > tagAt);
  assert.equal(paragraphs[1].index, closeAt + 4, "the existing paragraph immediately follows the caution");
}

test("two foreign outputs with change dust are flagged, while one foreign output stays quiet", () => {
  const warning = hodlOwnershipWarning([
    { script: foreignScript, amount: 30000n },
    { script: secondForeignScript, amount: 20000n },
    { script: changeScript, amount: 546n },
  ], "mainnet", ownershipMap);
  assertForeignOutputsWarning(warning, { count: 2, foreignSats: 50000n, ownSats: 546n, total: 50546n });

  const oneForeign = hodlOwnershipWarning([
    { script: foreignScript, amount: 1000n },
    { script: changeScript, amount: 2000n },
    { script: changeScript, amount: 3000n },
  ], "mainnet", ownershipMap);
  assert.doesNotMatch(oneForeign, /data-ownership-warning/);
});

test("honest batches and data outputs are included in the foreign count", () => {
  const batch = hodlOwnershipWarning([
    { script: foreignScript, amount: 1000n },
    { script: secondForeignScript, amount: 2000n },
    { script: changeScript, amount: 4000n },
  ], "mainnet", ownershipMap);
  assertForeignOutputsWarning(batch, { count: 2, foreignSats: 3000n, ownSats: 4000n, total: 7000n });

  const withData = hodlOwnershipWarning([
    { script: foreignScript, amount: 1000n },
    { script: secondForeignScript, amount: 2000n },
    { script: Uint8Array.of(0x6a, 0x00), amount: 0n },
    { script: changeScript, amount: 4000n },
  ], "mainnet", ownershipMap);
  assertForeignOutputsWarning(withData, { count: 3, foreignSats: 3000n, ownSats: 4000n, total: 7000n });
});

test("foreign outputs plus dust to a receive address is flagged receive-only", () => {
  const warning = hodlOwnershipWarning(
    [{ script: foreignScript }, { script: secondForeignScript }, { script: firstReceiveScript, amount: 546n }],
    "mainnet", ownershipMap);
  assert.match(warning, /data-ownership-warning=['"]receive-only['"]/);
  assert.doesNotMatch(warning, /data-ownership-warning=['"]foreign-outputs['"]/);
});

test("a single output to a receive address shows no receive-only warning", () => {
  const warning = hodlOwnershipWarning([{ script: firstReceiveScript }], "mainnet", ownershipMap);
  assert.doesNotMatch(warning, /data-ownership-warning/);
});

test("a receive-branch and a change-branch output together show no receive-only warning", () => {
  const warning = hodlOwnershipWarning([{ script: firstReceiveScript }, { script: changeScript }], "mainnet", ownershipMap);
  assert.doesNotMatch(warning, /data-ownership-warning/);
});

test("two foreign outputs keep the existing red banner, unchanged", () => {
  const withChange = hodlOwnershipWarning([{ script: foreignScript }, { script: changeScript }], "mainnet", ownershipMap);
  const noneOwned = hodlOwnershipWarning([{ script: foreignScript }, { script: secondForeignScript }], "mainnet", ownershipMap);
  assert.doesNotMatch(noneOwned, /data-ownership-warning/);
  assert.notEqual(noneOwned, withChange);
});

// The row itself, rendered by the app's own hodlRenderOutputHtml (loaded from
// app.js by the slice harness; only the address-inline and QR-button helpers
// are stubbed — they are not under test — and the session key is set through
// the harness's __set). An empty ownership map keeps the scan from answering
// first, so the declared-output branch decides the row.
const renderSlice = await loadAppFunctions([
  "hodlRenderOutputHtml",
  // Keep the pre-fix row tests loading so the new map assertion fails on behaviour.
  ...(app.includes("function hodlNearOwnPath(") ? ["hodlNearOwnPath"] : []),
], {
  stubs: {
    hodlPublicInlineHtml: () => "",
    hodlAddressQrButton: () => "",
  },
  settable: ["hodlPsbtHd", "hodlPsbtHdScriptKind"],
});
renderSlice.__set.hodlPsbtHd(hd);
const { hodlRenderOutputHtml } = renderSlice;

test("an unwatched output's row carries data-declared-output='unwatched'", () => {
  const emptyMap = new Map();
  const wrongType = hodlRenderOutputHtml({ script: legacyChangeScript, amount: 1000n }, 0, "mainnet", emptyMap, [validChangeRecord]);
  assert.match(wrongType, /data-declared-output=['"]unwatched['"]/);
  const deepIndex = hodlRenderOutputHtml({ script: deepIndexScript, amount: 1000n }, 1, "mainnet", emptyMap, [deepIndexRecord]);
  assert.match(deepIndex, /data-declared-output=['"]unwatched['"]/);
  const watched = hodlRenderOutputHtml({ script: account7Script, amount: 1000n }, 2, "mainnet", emptyMap, [account7Record]);
  assert.doesNotMatch(watched, /data-declared-output=['"]unwatched['"]/);
});

// ---------------------------------------------------------------------------
// Imported account key (depth != 0): the path below it names no purpose, so
// the address type is checked against the session key's own family
// (hodlPsbtHdScriptKind, from the SLIP-132 prefix: z/v = BIP 84 Native
// SegWit, y/u = BIP 49 wrapped SegWit; xprv/tprv and the multisig prefixes
// name no family). Before the fix any of the four types verified green, so a
// coordinator holding the account xpub could pay "change" to 1/100 as Legacy
// under a Native SegWit account and the wallet would never show the coins.
// The account key at m/84'/0'/0' with the relative path [1, 5] names the same
// key as m/84'/0'/0'/1/5 from the master (BIP 32), so the existing
// changeNode/changeScript/legacyChangeScript fixtures are reused.
const accountNode = hd.derive("m/84'/0'/0'");
const accountChangeRecord = derivation(changeNode, accountNode.fingerprint, [1, 5]);

test("hodlWatchedOutputPath: below an imported account key the session key's address type decides", () => {
  // Expected values from BIP 44/49/84 and SLIP-132, written out by hand.
  assert.equal(hodlWatchedOutputPath([1, 100], "p2pkh", 3, "p2wpkh"), "type");
  assert.equal(hodlWatchedOutputPath([1, 100], "p2wpkh", 3, "p2wpkh"), null);
  assert.equal(hodlWatchedOutputPath([0, 5], "p2sh-p2wpkh", 3, "p2sh-p2wpkh"), null);
  assert.equal(hodlWatchedOutputPath([1, 100], "p2wpkh", 3, null), "type-unchecked");
  assert.equal(hodlWatchedOutputPath([1, 100], "p2wpkh", 3), "type-unchecked");
  assert.equal(hodlWatchedOutputPath([2, 0], "p2wpkh", 3, "p2wpkh"), "path");
  // Depth 0 ignores the fourth argument: the path's purpose names the type.
  assert.equal(hodlWatchedOutputPath([84 | H, 0 | H, 0 | H, 1, 5], "p2wpkh", 0, "p2pkh"), null);
  assert.equal(hodlWatchedOutputPath([84 | H, 0 | H, 0 | H, 1, 5], "p2pkh", 0, "p2wpkh"), "type");
  assert.equal(hodlWatchedOutputPath([84 | H, 0 | H, 0 | H, 1, 1000000], "p2wpkh", 0, "p2wpkh"), "path");
});

test("an imported account key verifies green only when its address type matches the output", () => {
  hodlSetSession(accountNode);
  try {
    // The session key's depth (3) must reach hodlWatchedOutputPath: passing a
    // literal 0 would take the master-key branch, where a two-element path is
    // no m/purpose'/coin'/account'/branch/index path, and turn this first
    // case into "unwatched".
    hodlSetSessionKind("p2wpkh");
    const watched = hodlDeclaredOutput([accountChangeRecord], changeScript, "mainnet");
    assert.equal(watched.state, "ours");
    assert.equal(watched.role, "change");
    assert.ok(!watched.typeUnchecked, "a fully checked record carries no typeUnchecked flag");
    // The reviewer's attack: the same change key paid as Legacy (BIP 44 type)
    // under a Native SegWit (BIP 84) account is the red "Unusual address
    // type" row, not green "change (verified)".
    const wrongType = hodlDeclaredOutput([accountChangeRecord], legacyChangeScript, "mainnet");
    assert.equal(wrongType.state, "unwatched");
    assert.equal(wrongType.reason, "type");
    // An account key whose family is unknown (xprv/tprv) still verifies, but
    // with the type unchecked, for either address type.
    hodlSetSessionKind(null);
    const uncheckedSegwit = hodlDeclaredOutput([accountChangeRecord], changeScript, "mainnet");
    assert.equal(uncheckedSegwit.state, "ours");
    assert.equal(uncheckedSegwit.typeUnchecked, true);
    const uncheckedLegacy = hodlDeclaredOutput([accountChangeRecord], legacyChangeScript, "mainnet");
    assert.equal(uncheckedLegacy.state, "ours");
    assert.equal(uncheckedLegacy.typeUnchecked, true);
  } finally {
    hodlSetSessionKind(null);
    hodlSetSession(hd);
  }
});

test("the type-unchecked row keeps its hook; a checked declared row outside the scan is outside-compared", () => {
  const emptyMap = new Map();
  renderSlice.__set.hodlPsbtHd(accountNode);
  renderSlice.__set.hodlPsbtHdScriptKind(null);
  try {
    const row = hodlRenderOutputHtml({ script: changeScript, amount: 1000n }, 0, "mainnet", emptyMap, [accountChangeRecord]);
    assert.match(row, /data-declared-output=['"]type-unchecked['"]/);
    assert.match(row, /class='psbt-warn'/);
    assert.doesNotMatch(row, /psbt-ok/);
  } finally {
    renderSlice.__set.hodlPsbtHdScriptKind(null);
    renderSlice.__set.hodlPsbtHd(hd);
  }
  renderSlice.__set.hodlPsbtHd(accountNode);
  renderSlice.__set.hodlPsbtHdScriptKind("p2wpkh");
  try {
    const row = hodlRenderOutputHtml({ script: changeScript, amount: 1000n }, 0, "mainnet", emptyMap, [accountChangeRecord]);
    assert.match(row, /data-declared-output=['"]outside-compared['"]/);
    assert.ok(row.includes("m/1/5"), "the verified relative path is shown");
  } finally {
    renderSlice.__set.hodlPsbtHdScriptKind(null);
    renderSlice.__set.hodlPsbtHd(hd);
  }
});

// ---------------------------------------------------------------------------
// The ownership SCAN must not preempt the declared verdict with a wrong-type
// green. With an imported account key whose SLIP-132 prefix names its family
// (zprv -> p2wpkh), hodlSessionOwnership now scans that one type, so the
// change key paid as Legacy falls through to the declared "unwatched" row.
test("under a family-known account key the scan no longer paints a wrong-type output green", () => {
  const familyMap = indexHdKey(accountNode, "mainnet", { family: "p2wpkh" });
  renderSlice.__set.hodlPsbtHd(accountNode);
  renderSlice.__set.hodlPsbtHdScriptKind("p2wpkh");
  try {
    // The reviewer's reproduction: on the base this row is psbt-ok, because
    // the scan indexed all four types below the account key.
    const wrongType = hodlRenderOutputHtml({ script: legacyChangeScript, amount: 1000n }, 0, "mainnet", familyMap, [accountChangeRecord]);
    assert.match(wrongType, /data-declared-output=['"]unwatched['"]/);
    assert.doesNotMatch(wrongType, /psbt-ok/);
    const rightType = hodlRenderOutputHtml({ script: changeScript, amount: 1000n }, 1, "mainnet", familyMap, [accountChangeRecord]);
    assert.match(rightType, /class='psbt-ok'/);
    assert.doesNotMatch(rightType, /data-declared-output=/);
  } finally {
    renderSlice.__set.hodlPsbtHdScriptKind(null);
    renderSlice.__set.hodlPsbtHd(hd);
  }
});

// With no known family (an xprv account key) the scan still owns all four
// types, but each hit is marked familyUnknown and is always amber: the key
// is verified, the address type cannot be, and nothing the PSBT says about
// itself can change that. The receive key at 0/3 is indexed as receive.
const accountReceiveNode = hd.derive("m/84'/0'/0'/0/3");
const accountReceiveScript = p2wpkhScript(accountReceiveNode.publicKey);

test("a familyUnknown scan hit is always amber", () => {
  const unknownMap = indexHdKey(accountNode, "mainnet");
  renderSlice.__set.hodlPsbtHd(accountNode);
  renderSlice.__set.hodlPsbtHdScriptKind(null);
  try {
    for (const [script, entries, at] of [
      [changeScript, [accountChangeRecord], 0],
      [legacyChangeScript, [accountChangeRecord], 1],
      [accountReceiveScript, null, 2],
    ]) {
      const row = hodlRenderOutputHtml({ script, amount: 1000n }, at, "mainnet", unknownMap, entries);
      assert.match(row, /data-declared-output=['"]type-unchecked['"]/);
      assert.match(row, /class='psbt-warn'/);
      assert.doesNotMatch(row, /psbt-ok/);
    }
  } finally {
    renderSlice.__set.hodlPsbtHdScriptKind(null);
    renderSlice.__set.hodlPsbtHd(hd);
  }
});

// The reviewer's lie row: the output pays the change key 1/5 as Legacy, and
// the one derivation record names the account fingerprint and path 0/0 with
// 0/0's honest public key, so the output provably pays another key. The red
// row must carry no data-declared-output attribute of any value.
test("a PSBT-lies row under a familyUnknown scan hit carries no data-declared-output attribute", () => {
  const unknownMap = indexHdKey(accountNode, "mainnet");
  renderSlice.__set.hodlPsbtHd(accountNode);
  renderSlice.__set.hodlPsbtHdScriptKind(null);
  try {
    const lieRecord = derivation(receiveNode, accountNode.fingerprint, [0, 0]);
    const row = hodlRenderOutputHtml({ script: legacyChangeScript, amount: 1000n }, 0, "mainnet", unknownMap, [lieRecord]);
    assert.match(row, /class='psbt-bad'/);
    assert.doesNotMatch(row, /data-declared-output=/);
  } finally {
    renderSlice.__set.hodlPsbtHdScriptKind(null);
    renderSlice.__set.hodlPsbtHd(hd);
  }
});

// The mechanism must not come back: evidence a PSBT supplies about itself
// can never carry a green verdict.
test("app.js contains no owned-input evidence mechanism", () => {
  assert.ok(!app.includes("hodlPsbtOwnedInputTypes"));
});

test("a master-key scan row renders exactly as before, with no type-unchecked attribute", () => {
  renderSlice.__set.hodlPsbtHd(hd);
  renderSlice.__set.hodlPsbtHdScriptKind(null);
  const row = hodlRenderOutputHtml({ script: changeScript, amount: 1000n }, 0, "mainnet", ownershipMap, null);
  assert.match(row, /class='psbt-ok'/);
  assert.doesNotMatch(row, /data-declared-output=/);
});

// ---------------------------------------------------------------------------
// A verified record outside the scan is not the same verdict as a scan hit.
// These paths and roles come from BIP 44/84 and the scan's documented bounds:
// accounts 0-2 and indices 0-49. Expected labels are written out independently
// of pathLabel and of the renderer.
const masterOutputAt = (pathText, path) => {
  const node = hd.derive(pathText);
  return {
    record: derivation(node, hd.fingerprint, path),
    script: p2wpkhScript(node.publicKey),
  };
};
const renderMasterOutput = (fixture, network, map) =>
  hodlRenderOutputHtml({ script: fixture.script, amount: 1000n }, 0, network, map, [fixture.record]);
// The row's opening <p> carries the verdict held in className; later class
// attributes belong to its children.
const rowVerdict = (row) => row.match(/^<p class='([^']+)'/)?.[1];

test("verified records beyond the compared accounts and indices are outside-compared, while an in-window scan hit is unchanged", () => {
  const emptyMap = new Map();
  renderSlice.__set.hodlPsbtHd(accountNode);
  renderSlice.__set.hodlPsbtHdScriptKind(null);
  let typeUncheckedVerdict;
  try {
    const row = hodlRenderOutputHtml({ script: changeScript, amount: 1000n }, 0, "mainnet", emptyMap, [accountChangeRecord]);
    typeUncheckedVerdict = rowVerdict(row);
  } finally {
    renderSlice.__set.hodlPsbtHdScriptKind(null);
    renderSlice.__set.hodlPsbtHd(hd);
  }

  // Index 3 is inside the scan and supplies the ordinary change-row control.
  const inside = masterOutputAt("m/84'/0'/0'/1/3", [84 | H, 0 | H, 0 | H, 1, 3]);
  const ordinaryChangeVerdict = rowVerdict(
    hodlRenderOutputHtml({ script: inside.script, amount: 1000n }, 0, "mainnet", ownershipMap, null));

  for (const [pathText, path, label, role] of [
    ["m/84'/0'/0'/1/50", [84 | H, 0 | H, 0 | H, 1, 50], "m/84h/0h/0h/1/50", "change"],
    ["m/84'/0'/3'/1/0", [84 | H, 0 | H, 3 | H, 1, 0], "m/84h/0h/3h/1/0", "change"],
    ["m/84'/0'/0'/1/999999", [84 | H, 0 | H, 0 | H, 1, 999999], "m/84h/0h/0h/1/999999", "change"],
    ["m/84'/0'/0'/0/50", [84 | H, 0 | H, 0 | H, 0, 50], "m/84h/0h/0h/0/50", "receive"],
    ["m/84'/0'/3'/0/0", [84 | H, 0 | H, 3 | H, 0, 0], "m/84h/0h/3h/0/0", "receive"],
    ["m/84'/0'/0'/0/999999", [84 | H, 0 | H, 0 | H, 0, 999999], "m/84h/0h/0h/0/999999", "receive"],
  ]) {
    const fixture = masterOutputAt(pathText, path);
    const declared = hodlDeclaredOutput([fixture.record], fixture.script, "mainnet");
    assert.equal(declared.state, "ours", label);
    assert.equal(declared.role, role, label);
    assert.equal(declared.path, label);
    const row = renderMasterOutput(fixture, "mainnet", ownershipMap);
    assert.match(row, /data-declared-output=['"]outside-compared['"]/, label);
    assert.ok(row.includes(label), "the verified path is shown");
    const verdict = rowVerdict(row);
    assert.ok(verdict, label);
    assert.equal(verdict, typeUncheckedVerdict, label);
    assert.notEqual(verdict, ordinaryChangeVerdict, label);
  }

  // A scan hit takes the existing row whether or not the output also carries
  // its honest derivation record.
  for (const entries of [null, [inside.record]]) {
    const row = hodlRenderOutputHtml({ script: inside.script, amount: 1000n }, 0, "mainnet", ownershipMap, entries);
    assert.doesNotMatch(row, /data-declared-output=/);
    assert.ok(row.includes("m/84h/0h/0h/1/3"));
  }
});

const masterCoinPath = (coin) => [84 | H, coin | H, 0 | H, 1, 0];

test("hodlWatchedOutputPath: a master key requires coin type 0 on mainnet and 1 on every test network", () => {
  for (const network of ["mainnet", "testnet", "signet", "regtest"]) {
    // BIP-44's registered Bitcoin and test-network coin types.
    const expected = network === "mainnet" ? 0 : 1;
    assert.equal(hodlWatchedOutputPath(masterCoinPath(expected), "p2wpkh", 0, null, network), null, network);
    assert.equal(hodlWatchedOutputPath(masterCoinPath(expected ^ 1), "p2wpkh", 0, null, network), "path", network);
  }
  // A missing network means mainnet too.
  for (const network of [null, undefined]) {
    assert.equal(hodlWatchedOutputPath(masterCoinPath(0), "p2wpkh", 0, null, network), null, String(network));
    assert.equal(hodlWatchedOutputPath(masterCoinPath(1), "p2wpkh", 0, null, network), "path", String(network));
  }
});

test("hodlWatchedOutputPath's coin-type rule agrees with ownership.js on every network", () => {
  for (const network of ["mainnet", "testnet", "signet", "regtest"]) {
    const scannedCoin = ownershipCoinType(network);
    assert.equal(hodlWatchedOutputPath(masterCoinPath(scannedCoin), "p2wpkh", 0, null, network), null, network);
    assert.equal(hodlWatchedOutputPath(masterCoinPath(scannedCoin ^ 1), "p2wpkh", 0, null, network), "path", network);
  }
  // The two-step imported-account branch names no coin type and is unchanged.
  assert.equal(hodlWatchedOutputPath([1, 60], "p2wpkh", 3, "p2wpkh", "regtest"), null);
});

const testnetOwnershipMap = indexHdKey(hd, "testnet");
const signetOwnershipMap = indexHdKey(hd, "signet");

test("a master-key record on the other network's coin type is unwatched on mainnet and testnet", () => {
  for (const [network, map, pathText, path, label] of [
    ["mainnet", ownershipMap, "m/84'/1'/0'/1/0", [84 | H, 1 | H, 0 | H, 1, 0], "m/84h/1h/0h/1/0"],
    ["testnet", testnetOwnershipMap, "m/84'/0'/0'/1/0", [84 | H, 0 | H, 0 | H, 1, 0], "m/84h/0h/0h/1/0"],
  ]) {
    const fixture = masterOutputAt(pathText, path);
    const declared = hodlDeclaredOutput([fixture.record], fixture.script, network);
    assert.equal(declared.state, "unwatched", label);
    assert.equal(declared.reason, "path", label);
    const row = renderMasterOutput(fixture, network, map);
    assert.match(row, /data-declared-output=['"]unwatched['"]/, label);
    assert.ok(row.includes(label));
  }
});

test("testnet and signet records on coin type 1 outside the scan are outside-compared", () => {
  const path = [84 | H, 1 | H, 0 | H, 1, 60];
  const fixture = masterOutputAt("m/84'/1'/0'/1/60", path);
  for (const [network, map] of [["testnet", testnetOwnershipMap], ["signet", signetOwnershipMap]]) {
    const declared = hodlDeclaredOutput([fixture.record], fixture.script, network);
    assert.equal(declared.state, "ours", network);
    assert.equal(declared.role, "change", network);
    const row = renderMasterOutput(fixture, network, map);
    assert.match(row, /data-declared-output=['"]outside-compared['"]/, network);
    assert.ok(row.includes("m/84h/1h/0h/1/60"));
  }
});

test("an imported account key's record at 1/60 is outside-compared, or type-unchecked when its family is unknown", () => {
  // The depth-3 account key with the p2wpkh family is the zprv session case.
  const outsideNode = hd.derive("m/84'/0'/0'/1/60");
  const outsideScript = p2wpkhScript(outsideNode.publicKey);
  const outsideRecord = derivation(outsideNode, accountNode.fingerprint, [1, 60]);
  const knownMap = indexHdKey(accountNode, "mainnet", { family: "p2wpkh" });
  const unknownMap = indexHdKey(accountNode, "mainnet");
  hodlSetSession(accountNode);
  hodlSetSessionKind("p2wpkh");
  renderSlice.__set.hodlPsbtHd(accountNode);
  renderSlice.__set.hodlPsbtHdScriptKind("p2wpkh");
  try {
    const declared = hodlDeclaredOutput([outsideRecord], outsideScript, "mainnet");
    assert.equal(declared.state, "ours");
    assert.equal(declared.role, "change");
    assert.ok(!declared.typeUnchecked);
    const row = hodlRenderOutputHtml({ script: outsideScript, amount: 1000n }, 0, "mainnet", knownMap, [outsideRecord]);
    assert.match(row, /data-declared-output=['"]outside-compared['"]/);
    assert.ok(row.includes("m/1/60"));

    hodlSetSessionKind(null);
    renderSlice.__set.hodlPsbtHdScriptKind(null);
    const unchecked = hodlDeclaredOutput([outsideRecord], outsideScript, "mainnet");
    assert.equal(unchecked.state, "ours");
    assert.equal(unchecked.typeUnchecked, true);
    const uncheckedRow = hodlRenderOutputHtml({ script: outsideScript, amount: 1000n }, 0, "mainnet", unknownMap, [outsideRecord]);
    assert.match(uncheckedRow, /data-declared-output=['"]type-unchecked['"]/);
    assert.ok(uncheckedRow.includes("m/1/60"));
  } finally {
    hodlSetSessionKind(null);
    hodlSetSession(hd);
    renderSlice.__set.hodlPsbtHdScriptKind(null);
    renderSlice.__set.hodlPsbtHd(hd);
  }
});

// Summary ownership has wider, but still bounded, limits than the scan. The
// boundaries here are the panel's stated rule, not values derived from app.js.
const nearChange50 = masterOutputAt("m/84'/0'/0'/1/50", [84 | H, 0 | H, 0 | H, 1, 50]);
const nearAccount99 = masterOutputAt("m/84'/0'/99'/1/0", [84 | H, 0 | H, 99 | H, 1, 0]);
const nearIndex9999 = masterOutputAt("m/84'/0'/0'/1/9999", [84 | H, 0 | H, 0 | H, 1, 9999]);
const farAccount100 = masterOutputAt("m/84'/0'/100'/1/0", [84 | H, 0 | H, 100 | H, 1, 0]);
const farIndex10000 = masterOutputAt("m/84'/0'/0'/1/10000", [84 | H, 0 | H, 0 | H, 1, 10000]);
const nearReceive50 = masterOutputAt("m/84'/0'/0'/0/50", [84 | H, 0 | H, 0 | H, 0, 50]);

test("hodlDeclaredOutput marks the near account and index boundaries", () => {
  hodlSetSession(hd);
  for (const [fixture, expected, label] of [
    [nearChange50, true, "m/84'/0'/0'/1/50"],
    [nearAccount99, true, "m/84'/0'/99'/1/0"],
    [nearIndex9999, true, "m/84'/0'/0'/1/9999"],
    [farAccount100, false, "m/84'/0'/100'/1/0"],
    [farIndex10000, false, "m/84'/0'/0'/1/10000"],
  ]) {
    const declared = hodlDeclaredOutput([fixture.record], fixture.script, "mainnet");
    assert.equal(declared.state, "ours", label);
    assert.equal(declared.near, expected, label);
  }
});

test("hodlDeclaredOutput applies the near index bound below an account key with known and unknown families", () => {
  const nearNode = hd.derive("m/84'/0'/0'/1/9999");
  const farNode = hd.derive("m/84'/0'/0'/1/10000");
  const fixtures = [
    [derivation(nearNode, accountNode.fingerprint, [1, 9999]), nearIndex9999.script, true, "1/9999"],
    [derivation(farNode, accountNode.fingerprint, [1, 10000]), farIndex10000.script, false, "1/10000"],
  ];
  hodlSetSession(accountNode);
  try {
    for (const family of ["p2wpkh", null]) {
      hodlSetSessionKind(family);
      for (const [record, script, expected, path] of fixtures) {
        const label = `${family || "unknown family"} ${path}`;
        const declared = hodlDeclaredOutput([record], script, "mainnet");
        assert.equal(declared.state, "ours", label);
        assert.equal(declared.near, expected, label);
        assert.equal(Boolean(declared.typeUnchecked), family === null, label);
      }
    }
  } finally {
    hodlSetSessionKind(null);
    hodlSetSession(hd);
  }
});

test("the row renderer fills verifiedOwn only for a near checked output the scan missed", () => {
  renderSlice.__set.hodlPsbtHd(hd);
  renderSlice.__set.hodlPsbtHdScriptKind(null);
  const verifiedOwn = new Map();
  hodlRenderOutputHtml({ script: nearChange50.script, amount: 1000n }, 7, "mainnet", new Map(), [nearChange50.record], null, verifiedOwn);
  assert.deepEqual(verifiedOwn.get(7), { role: "change" });
  assert.equal(verifiedOwn.size, 1);

  for (const [label, script, scanMap, entries] of [
    ["a scan hit", changeScript, ownershipMap, [validChangeRecord]],
    ["a far checked output", farAccount100.script, new Map(), [farAccount100.record]],
    ["a lie", foreignScript, new Map(), [falseKeyRecord]],
    ["an unwatched record", legacyChangeScript, new Map(), [validChangeRecord]],
    ["an output without a record", nearChange50.script, new Map(), null],
  ]) {
    const map = new Map();
    hodlRenderOutputHtml({ script, amount: 1000n }, 0, "mainnet", scanMap, entries, null, map);
    assert.equal(map.size, 0, label);
  }
});

test("verifiedOwn joins the owned side of the foreign-output accounting", () => {
  const oneForeign = hodlOwnershipWarning([
    { script: changeScript, amount: 1000n },
    { script: nearChange50.script, amount: 2000n },
    { script: nearAccount99.script, amount: 3000n },
    { script: foreignScript, amount: 4000n },
  ], "mainnet", ownershipMap, new Map([
    [1, { role: "change" }],
    [2, { role: "change" }],
  ]));
  assert.doesNotMatch(oneForeign, /data-ownership-warning=['"]foreign-outputs['"]/);
  const plainCompared = hodlOwnershipWarning([
    { script: changeScript, amount: 1000n },
    { script: foreignScript, amount: 4000n },
  ], "mainnet", ownershipMap);
  assert.equal(oneForeign, plainCompared, "one foreign output stays on the plain compared line");

  const twoForeign = hodlOwnershipWarning([
    { script: changeScript, amount: 1000n },
    { script: nearChange50.script, amount: 2000n },
    { script: foreignScript, amount: 3000n },
    { script: secondForeignScript, amount: 4000n },
  ], "mainnet", ownershipMap, new Map([[1, { role: "change" }]]));
  assertForeignOutputsWarning(twoForeign, { count: 2, foreignSats: 7000n, ownSats: 3000n, total: 10000n });
});

test("a near checked change output prevents the no-owned-output result only when it is in the map", () => {
  const outputs = [
    { script: nearChange50.script, amount: 2000n },
    { script: foreignScript, amount: 3000n },
  ];
  const withNear = hodlOwnershipWarning(outputs, "mainnet", ownershipMap, new Map([[0, { role: "change" }]]));
  const comparedChange = hodlOwnershipWarning([
    { script: changeScript, amount: 2000n },
    { script: foreignScript, amount: 3000n },
  ], "mainnet", ownershipMap);
  assert.equal(withNear, comparedChange, "the near change output is owned, so this is not the no-owned-output case");
  assert.equal(
    hodlOwnershipWarning(outputs, "mainnet", ownershipMap, new Map()),
    hodlOwnershipWarning(outputs, "mainnet", ownershipMap),
    "an empty verifiedOwn map preserves the old result exactly",
  );
});

test("near checked receive and single-output cases follow the owned-output rules", () => {
  const receiveOnly = hodlOwnershipWarning([
    { script: nearReceive50.script, amount: 2000n },
    { script: foreignScript, amount: 3000n },
  ], "mainnet", ownershipMap, new Map([[0, { role: "receive" }]]));
  assert.match(receiveOnly, /data-ownership-warning=['"]receive-only['"]/);
  assert.doesNotMatch(receiveOnly, /data-ownership-warning=['"]foreign-outputs['"]/);

  const singleNear = hodlOwnershipWarning(
    [{ script: nearChange50.script, amount: 2000n }],
    "mainnet", ownershipMap, new Map([[0, { role: "change" }]]));
  const singleCompared = hodlOwnershipWarning(
    [{ script: changeScript, amount: 2000n }],
    "mainnet", ownershipMap);
  assert.equal(singleNear, singleCompared, "a single near checked output is not the not-in-session-wallet result");
});
