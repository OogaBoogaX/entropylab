// Issue #87: finalized PSBT inputs carry ECDSA signatures in
// PSBT_IN_FINAL_SCRIPTSIG (0x07) / PSBT_IN_FINAL_SCRIPTWITNESS (0x08), not in
// partial-signature records. These tests run the app's real decoders against
// synthetic finalized inputs, including a same-key/same-nonce pair that must
// trigger the same reused-nonce warning as partial signatures.
// Run with: npm test
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync, unlinkSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { Transaction, p2pk, p2sh, p2wpkh, p2wsh } from "@scure/btc-signer";
import { loadAppFunctions } from "./app-slice-harness.mjs";
import { psbtWasmReady } from "../src/js/psbt-wasm.js";

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const app = readFileSync(join(root, "src/js/app.js"), "utf8");

function loadSlice(name) {
  const start = app.indexOf(`function ${name}(`);
  assert.ok(start >= 0, name);
  let depth = 0;
  let end = -1;
  for (let i = app.indexOf("{", start); i < app.length; i++) {
    if (app[i] === "{") depth++;
    else if (app[i] === "}") {
      depth--;
      if (depth === 0) {
        end = i + 1;
        break;
      }
    }
  }
  assert.ok(end > start, name);
  return app.slice(start, end);
}

// Execute the app's own decoders in a module scope whose curve, hash, and
// script/address helpers are the app's real WASM facades (never a
// reimplementation). hodlBip143 itself now calls rust-bitcoin's SighashCache
// through the WASM boundary. The curve is bound under app.js's own name: under
// a stale one, hodlFinalSigs' verify throws inside its try, and every
// signature falls back to the single-candidate rule unnoticed.
const harnessSource = `
import { secp256k1 as hodlSecp256k1 } from "../src/js/secp256k1.js";
import { hex as hodlHex } from "../src/js/coders.js";
import { p2shScript, p2wshScript } from "../src/js/addresses.js";
import { wasmExports as hodlWasm, withInput as hodlWasmIn, withOutput as hodlWasmOut } from "../src/js/entropylab-wasm.js";
import { serializeTx } from "../src/js/tx.js";
import { isP2tr } from "../src/js/bip352.js";
import { hodlTapWitnessShape } from "../src/js/psbt-schnorr.js";
${[
  "hodlPsbtNeed",
  "hodlR32",
  "hodlR64",
  "hodlVarInt",
  "hodlEq",
  "hodlConcatBytes",
  "hodlBip143",
  "hodlInputScriptCode",
  "hodlScriptHasCodeSeparator",
  "hodlScriptPushes",
  "hodlWitnessStackItems",
  "hodlLooksPubkey",
  "hodlLooksSignature",
  "hodlSigParts",
  "hodlDerRLoose",
  "hodlFinalSigs",
  "hodlCompareNonces",
]
  .map((name) => app.slice(app.indexOf(`function ${name}(`), (() => { let d = 0, s = app.indexOf("{", app.indexOf(`function ${name}(`)); for (let i = s; i < app.length; i++) { if (app[i] === "{") d++; else if (app[i] === "}" && !--d) return i + 1; } })()))
  .join("\n")}
const hodlFind = (entries, type) => entries.filter((entry) => entry.type === type);
export { hodlScriptPushes, hodlWitnessStackItems, hodlFinalSigs, hodlCompareNonces, hodlBip143, hodlInputScriptCode };
`;
// Kept inside test/ only for the import instant so bare vendor imports
// resolve; unlinked immediately after (same pattern as descriptor.test.mjs).
const harnessPath = join(root, "test", `.psbt-final-nonce-${Math.random().toString(16).slice(2)}.mjs`);
writeFileSync(harnessPath, harnessSource);
const harness = await import(pathToFileURL(harnessPath).href);
unlinkSync(harnessPath);

// --- synthetic key, fixed-nonce ECDSA, and P2WPKH fixtures -----------------

const FIELD_P = BigInt("0x" + "f".repeat(55) + "efffffc2f");
const ORDER_N = BigInt("0x" + "f".repeat(31) + "ebaaedce6af48a03bbfd25e8cd0364141");
const BASE_G = [
  BigInt("0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"),
  BigInt("0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8"),
];
const modPow = (base, exp, mod) => {
  let result = 1n;
  base %= mod;
  while (exp) {
    if (exp & 1n) result = (result * base) % mod;
    base = (base * base) % mod;
    exp >>= 1n;
  }
  return result;
};
const pointAdd = (p, q) => {
  if (p === null) return q;
  if (q === null) return p;
  if (p[0] === q[0] && (p[1] + q[1]) % FIELD_P === 0n) return null;
  const inv = (a) => modPow(((a % FIELD_P) + FIELD_P) % FIELD_P, FIELD_P - 2n, FIELD_P);
  const l = p[0] === q[0]
    ? (3n * p[0] * p[0] * inv(2n * p[1])) % FIELD_P
    : ((q[1] - p[1]) * inv(q[0] - p[0])) % FIELD_P;
  const x = ((l * l - p[0] - q[0]) % FIELD_P + FIELD_P) % FIELD_P;
  return [x, ((l * (p[0] - x) - p[1]) % FIELD_P + FIELD_P) % FIELD_P];
};
const pointMul = (scalar) => {
  let k = ((scalar % ORDER_N) + ORDER_N) % ORDER_N;
  let result = null;
  let point = BASE_G;
  while (k) {
    if (k & 1n) result = pointAdd(result, point);
    point = pointAdd(point, point);
    k >>= 1n;
  }
  return result;
};
const bytes32 = (value) => Uint8Array.from(Buffer.from(value.toString(16).padStart(64, "0"), "hex"));

// Private key 7, fixed nonce k — the classic repeated-nonce laboratory.
const PRIV = 7n;
const NONCE = 0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdefn;
const PUB_POINT = pointMul(PRIV);
const PUBKEY = Uint8Array.of(PUB_POINT[1] & 1n ? 3 : 2, ...bytes32(PUB_POINT[0]));

const derEncode = (r, s) => {
  const enc = (v) => {
    let raw = bytes32(v);
    while (raw.length > 1 && raw[0] === 0 && raw[1] < 0x80) raw = raw.slice(1);
    if (raw[0] >= 0x80) raw = Uint8Array.of(0, ...raw);
    return Uint8Array.of(2, raw.length, ...raw);
  };
  const body = Uint8Array.of(...enc(r), ...enc(s));
  return Uint8Array.of(0x30, body.length, ...body);
};
const derEncodeLooseR = (r, s) => {
  const strict = derEncode(r, s);
  return Uint8Array.of(strict[0], strict[1] + 1, strict[2], strict[3] + 1, 0, ...strict.slice(4));
};

// Sign a 32-byte digest with an explicit nonce (test-only; the app never
// generates or fixes nonces itself).
const signWithNonce = (digest, k) => {
  const z = BigInt("0x" + Buffer.from(digest).toString("hex"));
  const r = pointMul(k)[0] % ORDER_N;
  const s = (modPow(k, ORDER_N - 2n, ORDER_N) * ((z + r * PRIV) % ORDER_N)) % ORDER_N;
  return { der: derEncode(r, s), r: bytes32(r) };
};

const P2WPKH_SCRIPT = (() => {
  const sha = createHash("sha256").update(Buffer.from(PUBKEY)).digest();
  const h160 = createHash("ripemd160").update(sha).digest();
  return Uint8Array.of(0x00, 0x14, ...h160);
})();

const witnessUtxoEntry = (amount, script) => ({
  type: 1,
  keydata: new Uint8Array(),
  val: Uint8Array.of(
    ...[...Array(8)].map((_, i) => Number((BigInt(amount) >> BigInt(8 * i)) & 0xffn)),
    script.length,
    ...script,
  ),
});

const finalWitnessEntry = (items) => ({
  type: 8,
  keydata: new Uint8Array(),
  val: Uint8Array.of(items.length, ...items.flatMap((item) => [item.length, ...item])),
});

const makeTx = (vout) => ({
  version: 2,
  inputs: [{ txid: new Uint8Array(32).fill(0x11), vout, sequence: 0xfffffffd }],
  outputs: [{ amount: 900n, script: P2WPKH_SCRIPT }],
  locktime: 0,
});

test("final scriptWitness fields decode into analyzed ECDSA signatures", () => {
  const tx = makeTx(0);
  const entries = [witnessUtxoEntry(1000, P2WPKH_SCRIPT)];
  const witnessUtxo = { amount: 1000n, script: P2WPKH_SCRIPT };
  const scriptCode = harness.hodlInputScriptCode(entries, witnessUtxo);
  assert.ok(scriptCode, "scriptCode");
  const digest = harness.hodlBip143(tx, 0, scriptCode, witnessUtxo.amount, 1);
  const { der } = signWithNonce(digest, NONCE);
  const signed = Uint8Array.of(...der, 1);
  entries.push(finalWitnessEntry([signed, PUBKEY]));

  const result = harness.hodlFinalSigs(entries, witnessUtxo, tx, 0);
  assert.equal(result.uninspected, 0);
  assert.equal(result.malformed, false);
  assert.equal(result.signatures.length, 1);
  // Ownership came from cryptographic verification, not stack position.
  assert.deepEqual([...result.signatures[0].pubkey], [...PUBKEY]);
  assert.deepEqual([...result.signatures[0].der], [...der]);
  assert.equal(result.signatures[0].sighash, 1);
});

test("a finalized same-key/same-r pair is flagged exactly like partial signatures", () => {
  const witnessUtxo = { amount: 1000n, script: P2WPKH_SCRIPT };
  const rValues = [];
  for (const vout of [0, 1]) {
    const tx = makeTx(vout);
    const entries = [witnessUtxoEntry(1000, P2WPKH_SCRIPT)];
    const scriptCode = harness.hodlInputScriptCode(entries, witnessUtxo);
    const digest = harness.hodlBip143(tx, 0, scriptCode, witnessUtxo.amount, 1);
    const { der, r } = signWithNonce(digest, NONCE);
    entries.push(finalWitnessEntry([Uint8Array.of(...der, 1), PUBKEY]));
    const result = harness.hodlFinalSigs(entries, witnessUtxo, tx, 0);
    assert.equal(result.signatures.length, 1);
    rValues.push({ input: vout, r, pubkey: result.signatures[0].pubkey, sighash: digest, valid: true });
  }
  assert.deepEqual([...rValues[0].r], [...rValues[1].r], "fixture must reuse r");
  const scan = harness.hodlCompareNonces(rValues);
  assert.equal(scan.reused.length, 1);
  assert.equal(scan.possible.length, 0);
});

test("final scriptSig pushes decode with a single unambiguous candidate key", () => {
  // No witness UTXO: the digest cannot be reconstructed, but a lone pubkey
  // candidate still claims the signature so r comparison stays possible.
  const sig = Uint8Array.of(...derEncode(1n, 2n), 1);
  const entries = [{
    type: 7,
    keydata: new Uint8Array(),
    val: Uint8Array.of(sig.length, ...sig, 33, ...PUBKEY),
  }];
  const result = harness.hodlFinalSigs(entries, null, makeTx(0), 0);
  assert.equal(result.signatures.length, 1);
  assert.deepEqual([...result.signatures[0].pubkey], [...PUBKEY]);
  assert.equal(result.uninspected, 0);
});

test("multiple candidate keys without a verifiable digest stay uninspected", () => {
  // A multisig-sized stack where ownership cannot be established
  // cryptographically must never produce a clean verdict.
  const other = Uint8Array.of(3, ...bytes32(42n));
  const sig = Uint8Array.of(...derEncode(1n, 2n), 1);
  const entries = [{
    type: 7,
    keydata: new Uint8Array(),
    val: Uint8Array.of(sig.length, ...sig, 33, ...PUBKEY, 33, ...other),
  }];
  const result = harness.hodlFinalSigs(entries, null, makeTx(0), 0);
  assert.equal(result.signatures.length, 0);
  assert.equal(result.uninspected, 1);
});

test("an unattributable final signature returns its readable r as keyless material", () => {
  const other = Uint8Array.of(3, ...bytes32(42n));
  const strict = Uint8Array.of(...derEncode(1n, 2n), 1);
  // The non-minimal leading zero is rejected by strict DER parsing, while the
  // loose reader can still recover r; its s must remain unknown.
  const loose = Uint8Array.of(0x30, 7, 2, 2, 0, 1, 2, 1, 2, 1);
  const entries = [{
    type: 7,
    keydata: new Uint8Array(),
    val: Uint8Array.of(
      strict.length, ...strict,
      loose.length, ...loose,
      33, ...PUBKEY,
      33, ...other,
    ),
  }];
  const result = harness.hodlFinalSigs(entries, null, makeTx(0), 0);
  assert.equal(result.signatures.length, 0);
  assert.equal(result.uninspected, 2);
  assert.equal(result.malformed, false);
  assert.equal(result.keyless?.length, 2);
  assert.equal(result.keyless[0].input, 0);
  assert.deepEqual([...result.keyless[0].r], [...bytes32(1n)]);
  assert.deepEqual([...result.keyless[0].s], [...bytes32(2n)]);
  assert.equal(result.keyless[0].hex, Buffer.from(bytes32(1n)).toString("hex"));
  assert.deepEqual([...result.keyless[1].r], [...bytes32(1n)]);
  assert.equal(result.keyless[1].s, null);

  // The existing single-candidate ownership rule is unchanged.
  const keyed = harness.hodlFinalSigs([{
    type: 7,
    keydata: new Uint8Array(),
    val: Uint8Array.of(strict.length, ...strict, 33, ...PUBKEY),
  }], null, makeTx(0), 0);
  assert.equal(keyed.signatures.length, 1);
  assert.deepEqual([...keyed.signatures[0].pubkey], [...PUBKEY]);
  assert.equal(keyed.uninspected, 0);
  assert.deepEqual(keyed.keyless, []);
});

test("malformed final fields fail safely under explicit bounds", () => {
  const truncated = harness.hodlFinalSigs(
    [{ type: 8, keydata: new Uint8Array(), val: Uint8Array.of(1, 72, 0x30, 1) }],
    null,
    makeTx(0),
    0,
  );
  assert.equal(truncated.malformed, true);
  assert.equal(truncated.signatures.length, 0);
  const overstuffed = harness.hodlFinalSigs(
    [{ type: 8, keydata: new Uint8Array(), val: Uint8Array.of(101) }],
    null,
    makeTx(0),
    0,
  );
  assert.equal(overstuffed.malformed, true);
  const trailing = harness.hodlFinalSigs(
    [{ type: 8, keydata: new Uint8Array(), val: Uint8Array.of(0, 0) }],
    null,
    makeTx(0),
    0,
  );
  assert.equal(trailing.malformed, true);
});

test("a Taproot-only final witness yields no ECDSA material", () => {
  const schnorr = new Uint8Array(64).fill(7);
  const result = harness.hodlFinalSigs([finalWitnessEntry([schnorr])], null, makeTx(0), 0);
  assert.equal(result.signatures.length, 0);
  assert.equal(result.uninspected, 0);
  // With no previous output the witness is recognized as Taproot by its
  // shape and skipped, not swallowed as an error (Kimi K3 review of #1051).
  assert.equal(result.malformed, false);
});

test("the render loop merges final fields and never issues a clean verdict for unanalyzed final signatures", () => {
  const render = loadSlice("hodlRenderPsbt");
  // The fifth argument is the render's shared digest-reconstruction budget
  // (audit C3-3); the wiring being guarded is that final fields merge in.
  assert.match(render, /hodlFinalSigs\(entries, witnessUtxo, tx, index, signatureChecks\)/);
  assert.match(render, /uninspected \+= finalMaterial\.uninspected/);
  assert.match(render, /finalMaterial\.malformed/);
  // An unsupported finalized input forces the incomplete-coverage warning,
  // read from the final material alone: a partial signature beside it is not
  // what was finalized (#1479 r4 gate, Gemini).
  assert.match(render, /!finalMaterial\.signatures\.length && !finalMaterial\.uninspected/);
  assert.match(app, /signatures carried by finalized scriptSig\/witness fields/);
});

// --- finalized inputs whose script survives only in the final fields --------
//
// A finalizer removes the redeem (0x04) and witness (0x05) script fields
// (BIP-174). The spend still carries both: the final scriptSig's last push and
// the final witness's last item. Until they were read from there, a finalized
// wrapped or P2WSH input had no digest, so its RFC 6979 check was skipped and a
// reused nonce read as "possible" or "incomplete", never as reuse.

const hash160 = (bytes) => createHash("ripemd160").update(createHash("sha256").update(Buffer.from(bytes)).digest()).digest();
const p2shOf = (redeem) => Uint8Array.of(0xa9, 0x14, ...hash160(redeem), 0x87);
const p2wshOf = (script) => Uint8Array.of(0x00, 0x20, ...createHash("sha256").update(Buffer.from(script)).digest());
const push = (bytes) => Uint8Array.of(bytes.length, ...bytes);
const unkeyed = (type, val) => ({ type, keydata: new Uint8Array(), val });
// The P2WPKH program's BIP-143 scriptCode, built here, not by the app.
const P2WPKH_SCRIPT_CODE = Uint8Array.of(0x76, 0xa9, 0x14, ...P2WPKH_SCRIPT.slice(2), 0x88, 0xac);
const compressed = (priv) => {
  const point = pointMul(priv);
  return Uint8Array.of(point[1] & 1n ? 3 : 2, ...bytes32(point[0]));
};
// signWithNonce for any key, returned with its SIGHASH_ALL byte.
const signAs = (priv, digest, k) => {
  const z = BigInt("0x" + Buffer.from(digest).toString("hex"));
  const r = pointMul(k)[0] % ORDER_N;
  const s = (modPow(k, ORDER_N - 2n, ORDER_N) * ((z + r * priv) % ORDER_N)) % ORDER_N;
  return Uint8Array.of(...derEncode(r, s), 1);
};

test("a finalized 2-of-2 P2WSH input's keys come from its final witness script", () => {
  const otherPriv = 11n, other = compressed(otherPriv);
  const witnessScript = Uint8Array.of(0x52, 33, ...PUBKEY, 33, ...other, 0x52, 0xae);
  const redeem = p2wshOf(witnessScript);
  for (const [label, outputScript, scriptSig] of [["P2WSH", redeem, []], ["P2SH-P2WSH", p2shOf(redeem), [unkeyed(7, push(redeem))]]]) {
    const witnessUtxo = { amount: 1000n, script: outputScript };
    const tx = makeTx(0);
    const digest = harness.hodlBip143(tx, 0, witnessScript, witnessUtxo.amount, 1);
    const stack = [new Uint8Array(), signAs(PRIV, digest, NONCE), signAs(otherPriv, digest, NONCE + 1n), witnessScript];
    const entries = [witnessUtxoEntry(1000, outputScript), ...scriptSig, finalWitnessEntry(stack)];
    assert.deepEqual(harness.hodlInputScriptCode(entries, witnessUtxo), witnessScript, label);
    // Two keys, so only verification can say which one made each signature.
    const result = harness.hodlFinalSigs(entries, witnessUtxo, tx, 0);
    assert.equal(result.uninspected, 0, label);
    assert.deepEqual(result.signatures.map((signature) => [...signature.pubkey]), [[...PUBKEY], [...other]], label);
  }
});

test("a final-field script that does not hash to the previous output is not used", () => {
  const otherPriv = 11n;
  const committed = Uint8Array.of(33, ...PUBKEY, 0xac), carried = Uint8Array.of(33, ...compressed(otherPriv), 0xac);
  const tx = makeTx(0);
  const wshUtxo = { amount: 1000n, script: p2wshOf(committed) };
  const signature = signAs(otherPriv, harness.hodlBip143(tx, 0, carried, wshUtxo.amount, 1), NONCE);
  const wsh = [witnessUtxoEntry(1000, wshUtxo.script), finalWitnessEntry([signature, carried])];
  assert.equal(harness.hodlInputScriptCode(wsh, wshUtxo), null);
  const result = harness.hodlFinalSigs(wsh, wshUtxo, tx, 0);
  assert.equal(result.signatures.length, 0);
  assert.equal(result.uninspected, 1);
  const shUtxo = { amount: 1000n, script: p2shOf(P2WPKH_SCRIPT) };
  const otherProgram = Uint8Array.of(0x00, 0x14, ...hash160(compressed(otherPriv)));
  assert.equal(harness.hodlInputScriptCode([witnessUtxoEntry(1000, shUtxo.script), unkeyed(7, push(otherProgram))], shUtxo), null);
});

// The whole inspector, as the PSBT tab runs it.
const view = await loadAppFunctions(["hodlParsePsbt", "hodlRenderPsbt", "hodlKeylessNonceMatches"], {
  stubs: { document: { getElementById: () => null }, hodlPsbtRecordNonceInspection: () => {} },
  settable: ["hodlPsbtPriv"],
});
await psbtWasmReady;
const renderPsbt = (bytes) => view.hodlRenderPsbt(view.hodlParsePsbt(bytes), new Uint8Array(), new Date().toISOString(), "all");
const compactSize = (n) => (n < 0xfd ? [n] : [0xfd, n & 0xff, n >> 8]);
const varBytes = (bytes) => [...compactSize(bytes.length), ...bytes];
const psbtOf = (unsignedTx, inputs, outputCount) => Uint8Array.from([
  0x70, 0x73, 0x62, 0x74, 0xff, ...varBytes([0x00]), ...varBytes(unsignedTx), 0x00,
  ...inputs.flatMap((entries) => [...entries.flatMap((entry) => [...varBytes([entry.type, ...entry.keydata]), ...varBytes(entry.val)]), 0x00]),
  ...Array(outputCount).fill(0x00),
]);
const twoInputSpend = (payment) => {
  const tx = new Transaction();
  for (const index of [0, 1]) tx.addInput({ txid: "11".repeat(32), index, witnessUtxo: { script: payment.script, amount: 50_000n }, redeemScript: payment.redeemScript, witnessScript: payment.witnessScript });
  tx.addOutputAddress("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", 90_000n);
  return tx;
};

test("a finalized wrapped or P2WSH spend keeps its RFC 6979 verdicts", () => {
  const payments = [p2sh(p2wpkh(PUBKEY)), p2wsh(p2pk(PUBKEY)), p2sh(p2wsh(p2pk(PUBKEY)))];
  const tx = new Transaction();
  payments.forEach((payment, index) => tx.addInput({ txid: "11".repeat(32), index, witnessUtxo: { script: payment.script, amount: 50_000n }, redeemScript: payment.redeemScript, witnessScript: payment.witnessScript }));
  tx.addOutputAddress("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", 140_000n);
  tx.sign(bytes32(PRIV));
  tx.finalize();
  // @scure/btc-signer, the independent finalizer, cleared both script fields.
  payments.forEach((_, index) => {
    assert.equal(tx.getInput(index).redeemScript, undefined);
    assert.equal(tx.getInput(index).witnessScript, undefined);
  });
  view.__set.hodlPsbtPriv(bytes32(PRIV));
  const html = renderPsbt(tx.toPSBT());
  assert.equal((html.match(/Matches RFC 6979/g) || []).length, payments.length);
  assert.match(html, /Nonce analysis<\/span> — <span class='psbt-ok'>Completed<\/span>/);
});

test("a finalized wrapped or P2WSH pair that reuses a nonce is reported as reuse", () => {
  view.__set.hodlPsbtPriv(null);
  const wrapped = p2sh(p2wpkh(PUBKEY)), native = p2wsh(p2pk(PUBKEY));
  for (const [label, payment, scriptCode, finalFields] of [
    ["P2SH-P2WPKH", wrapped, P2WPKH_SCRIPT_CODE, (signature) => [unkeyed(7, push(wrapped.redeemScript)), finalWitnessEntry([signature, PUBKEY])]],
    ["P2WSH", native, native.witnessScript, (signature) => [finalWitnessEntry([signature, native.witnessScript])]],
  ]) {
    const unsigned = twoInputSpend(payment).unsignedTx;
    const inputs = [0, 1].map((index) => [
      witnessUtxoEntry(50_000, payment.script),
      ...finalFields(signAs(PRIV, harness.hodlBip143({ raw: unsigned }, index, scriptCode, 50_000n, 1), NONCE)),
    ]);
    const html = renderPsbt(psbtOf(unsigned, inputs, 1));
    assert.match(html, /Reused nonce detected for the same public key/, label);
    assert.doesNotMatch(html, /Possible repeated nonce|Incomplete nonce coverage/, label);
  }
});

// Two candidate keys and no previous output leave these finalized signatures
// unattributable while their independently constructed DER r/s remain readable.
const keylessFinalEntry = (...signatures) => unkeyed(7, Uint8Array.from([
  ...signatures.flatMap(([r, s, encode = derEncode]) => [...push(Uint8Array.of(...encode(r, s), 1))]),
  ...push(PUBKEY),
  ...push(compressed(11n)),
]));
const keylessPsbt = (inputs) => ({
  tx: {
    version: 2, locktime: 0, segwit: false,
    inputs: inputs.map((_, vout) => ({ txid: new Uint8Array(32).fill(0x11), vout, sequence: 0xffffffff, scriptSig: new Uint8Array() })),
    outputs: [{ amount: 90_000n, script: P2WPKH_SCRIPT }],
  },
  inputs,
  outputs: [[]],
});
const renderKeylessPsbt = (psbt) => {
  const collected = [];
  const html = view.hodlRenderPsbt(psbt, new Uint8Array(), new Date().toISOString(), "nonce", { collect: (payload) => collected.push(payload) });
  return { html, collected };
};
const unknownFindingText = (html) => {
  const finding = html.match(/<p[^>]*data-nonce-finding='ecdsa-unknown'[^>]*>[\s\S]*?<\/p>/);
  assert.ok(finding, "a keyless repeated-r finding is rendered");
  return finding[0].replace(/<[^>]*>/g, " ");
};

test("two keyless finalized signatures sharing r warn without entering keyed nonce history", () => {
  const { html, collected } = renderKeylessPsbt(keylessPsbt([
    [keylessFinalEntry([1n, 2n])],
    [keylessFinalEntry([1n, 3n])],
  ]));
  assert.deepEqual(unknownFindingText(html).match(/\d+/g), ["0", "1"]);
  assert.equal(collected.length, 1);
  assert.equal(collected[0].verdict, "possible");
  assert.deepEqual(collected[0].rValues, []);
  assert.match(html, /Incomplete nonce coverage\./);
  assert.doesNotMatch(html, /No repeated ECDSA nonce/);
});

test("a keyless finalized r matching a keyed signature in another input is reported", () => {
  const keyed = { type: 2, keydata: PUBKEY, val: Uint8Array.of(...derEncode(1n, 2n), 1) };
  const { html, collected } = renderKeylessPsbt(keylessPsbt([
    [keyed],
    [keylessFinalEntry([1n, 3n])],
  ]));
  assert.deepEqual(unknownFindingText(html).match(/\d+/g), ["0", "1"]);
  assert.equal(collected[0].verdict, "possible");
  assert.equal(collected[0].rValues.length, 1);
  assert.equal(collected[0].rValues[0].input, 0);
  assert.deepEqual([...collected[0].rValues[0].r], [...bytes32(1n)]);
});

test("a same-input keyed and keyless copy of a loose signature is deduplicated", () => {
  const keyed = () => ({ type: 2, keydata: PUBKEY, val: Uint8Array.of(...derEncodeLooseR(1n, 2n), 1) });
  const finalCopy = () => keylessFinalEntry([1n, 2n, derEncodeLooseR]);
  const same = renderKeylessPsbt(keylessPsbt([[keyed(), finalCopy()]]));
  assert.doesNotMatch(same.html, /data-nonce-finding='ecdsa-unknown'/);
  assert.equal(same.collected.length, 1);
  assert.equal(same.collected[0].verdict, "incomplete");

  const repeated = renderKeylessPsbt(keylessPsbt([
    [keyed(), finalCopy()],
    [keylessFinalEntry([1n, 3n, derEncodeLooseR])],
  ]));
  const findings = repeated.html.match(/<p[^>]*data-nonce-finding='ecdsa-unknown'[^>]*>[\s\S]*?<\/p>/g) || [];
  assert.equal(findings.length, 1);
  assert.match(findings[0], /data-nonce-signatures='2'/);
  assert.deepEqual(unknownFindingText(repeated.html).match(/\d+/g), ["0", "1"]);
  assert.equal(repeated.collected[0].verdict, "possible");
});

test("different loose keyed and keyless signatures sharing r in one input still warn", () => {
  const keyed = { type: 2, keydata: PUBKEY, val: Uint8Array.of(...derEncodeLooseR(1n, 2n), 1) };
  const { html, collected } = renderKeylessPsbt(keylessPsbt([[
    keyed,
    keylessFinalEntry([1n, 3n, derEncodeLooseR]),
  ]]));
  assert.match(html, /data-nonce-finding='ecdsa-unknown'/);
  assert.match(html, /data-nonce-signatures='2'/);
  assert.equal(collected[0].verdict, "possible");
});

test("keyless matching deduplicates a keyed loose-signature record by DER", () => {
  const der = Uint8Array.of(...derEncodeLooseR(1n, 2n), 1);
  const keyed = { input: 0, r: bytes32(1n), s: null, der };
  const copy = { input: 0, r: bytes32(1n), s: null, der: der.slice() };
  assert.deepEqual(view.hodlKeylessNonceMatches([keyed], [copy]), []);

  const different = { ...copy, der: Uint8Array.of(...derEncodeLooseR(1n, 3n), 1) };
  assert.equal(view.hodlKeylessNonceMatches([keyed], [different]).length, 1);
});

test("keyless comparison ignores a same-input identical copy and distinct r values without hiding incomplete coverage", () => {
  const samePsbt = keylessPsbt([[keylessFinalEntry([1n, 2n], [1n, 2n])], []]);
  const sameMaterial = harness.hodlFinalSigs(samePsbt.inputs[0], null, samePsbt.tx, 0);
  assert.equal(sameMaterial.uninspected, 2);
  assert.equal(sameMaterial.keyless?.length, 2);
  const same = renderKeylessPsbt(samePsbt);
  assert.doesNotMatch(same.html, /data-nonce-finding='ecdsa-unknown'/);
  assert.match(same.html, /Incomplete nonce coverage\./);
  assert.equal(same.collected[0].verdict, "incomplete");

  const distinctPsbt = keylessPsbt([
    [keylessFinalEntry([1n, 2n])],
    [keylessFinalEntry([2n, 3n])],
  ]);
  assert.equal(harness.hodlFinalSigs(distinctPsbt.inputs[0], null, distinctPsbt.tx, 0).keyless?.length, 1);
  const distinct = renderKeylessPsbt(distinctPsbt);
  assert.doesNotMatch(distinct.html, /data-nonce-finding='ecdsa-unknown'/);
  assert.match(distinct.html, /Incomplete nonce coverage\./);
  assert.equal(distinct.collected[0].verdict, "incomplete");
});

test("the inspect view escalates keyless repeated r in its nonce row and overall line", async () => {
  const inspectView = await loadAppFunctions(["hodlParsePsbt", "hodlRenderPsbt", "hodlKeylessNonceMatches"], {
    stubs: {
      document: { getElementById: () => null },
      hodlPsbtRecordNonceInspection: () => {},
      // Keep the synthetic fixture's unrelated reference-layer row complete
      // so the overall attribute measures the nonce escalation.
      hodlPsbtReferenceVerdict: () => ({ state: "complete", problems: [], unlisted: 0 }),
    },
    settable: ["hodlPsbtPriv"],
  });
  const renderInspect = (psbt) => inspectView.hodlRenderPsbt(psbt, new Uint8Array(), new Date().toISOString(), "inspect", {});
  const nonceRow = (html) => {
    const row = html.split("<li ").find((part) => part.includes("Nonce analysis"));
    assert.ok(row, "the Nonce analysis row is rendered");
    return row;
  };
  const repeated = renderInspect(keylessPsbt([
    [keylessFinalEntry([1n, 2n])],
    [keylessFinalEntry([1n, 3n])],
  ]));
  const repeatedRow = nonceRow(repeated);
  assert.match(repeatedRow, /^data-psbt-check-state='problem'/);
  assert.match(repeatedRow, /Repeated ECDSA nonce r, signer unknown\./);
  assert.match(repeated, /data-psbt-analysis-overall='problem'/);

  const distinct = renderInspect(keylessPsbt([
    [keylessFinalEntry([1n, 2n])],
    [keylessFinalEntry([2n, 3n])],
  ]));
  assert.match(nonceRow(distinct), /^data-psbt-check-state='incomplete'/);
  assert.match(distinct, /data-psbt-analysis-overall='incomplete'/);
});

test("too many keyless pairs refuse the inspection before any verdict is recorded", () => {
  // 257 * 256 / 2 = 32,896 pairs, past the published 32,768-pair budget.
  const psbt = keylessPsbt(Array.from({ length: 257 }, () => [keylessFinalEntry([1n, 2n])]));
  const collected = [];
  assert.throws(() => view.hodlRenderPsbt(psbt, new Uint8Array(), new Date().toISOString(), "nonce", { collect: (payload) => collected.push(payload) }), /Nonce comparison limit exceeded/);
  assert.equal(collected.length, 0);
});

// Every repeated keyless r value must remain visible in both report views.
// The expected counts and input lists come from these fixtures and the
// grouping rules, not from the renderer's output.
const everyValueRawView = await loadAppFunctions(["hodlRenderRawTx", "hodlSighashProblems", "hodlSighashLabel"], {
  stubs: {
    document: { getElementById: () => null },
    hodlSessionOwnership: () => new Map(),
    hodlRenderOutputHtml: () => "",
    hodlOwnershipWarning: () => "",
    hodlPublicInlineHtml: (text) => text,
    hodlPsbtReferenceVerdict: () => ({ state: "incomplete" }),
    hodlPrivForPub: () => null,
    hodlPrivFromPath: () => null,
    hodlPsbtMasterFingerprint: () => null,
    hodlPsbtRecordNonceInspection: () => {},
  },
});
const everyValueScript = Uint8Array.of(0x52, 0x21, ...PUBKEY, 0x21, ...PUBKEY, 0x52, 0xae);
const everyValueRawTx = (inputs) => ({
  version: 2,
  locktime: 0,
  segwit: true,
  inputs: inputs.map((signatures, vout) => {
    const witness = [new Uint8Array()];
    for (const [r, s, encode = derEncode] of signatures) witness.push(Uint8Array.of(...encode(r, s), 1));
    witness.push(everyValueScript);
    return {
      txid: new Uint8Array(32).fill(0x30 + vout),
      vout,
      sequence: 0xffffffff,
      scriptSig: new Uint8Array(),
      witness,
    };
  }),
  outputs: [{ amount: 900n, script: P2WPKH_SCRIPT }],
});
const everyValueRaw = (inputs) => everyValueRawView.hodlRenderRawTx(everyValueRawTx(inputs), undefined, undefined, "nonce");
const everyValuePsbt = (inputs) => renderKeylessPsbt(keylessPsbt(inputs.map((signatures) => [keylessFinalEntry(...signatures)]))).html;
const everyValueParagraphs = (html) => html.match(/<p\b[^>]*data-nonce-finding='ecdsa-unknown'[^>]*>[\s\S]*?<\/p>/g) || [];
const everyValueNumbers = (paragraph) => paragraph.replace(/<[^>]*>/g, " ").match(/\d+/g) || [];
const everyValueSignatureCount = (paragraph) => {
  const match = paragraph.match(/data-nonce-signatures='(\d+)'/);
  assert.ok(match, "the finding carries its deduplicated signature count");
  return Number(match[1]);
};
const everyValueCheck = (html, count, numbers) => {
  const paragraphs = everyValueParagraphs(html);
  assert.equal(paragraphs.length, 1);
  assert.equal(everyValueSignatureCount(paragraphs[0]), count);
  assert.deepEqual(everyValueNumbers(paragraphs[0]), numbers);
};
const everyValueRepeatedInputs = (count) => Array.from({ length: count }, (_, index) => BigInt(index + 1)).flatMap((r) => [
  [[r, 10n]],
  [[r, 11n]],
]);

test("the raw view counts a loose signature with and without its key once", () => {
  const sig = Uint8Array.of(...derEncodeLooseR(1n, 2n), 1);
  const tx = everyValueRawTx([[]]);
  tx.inputs[0].witness = [sig, sig, PUBKEY];
  const render = () => everyValueRawView.hodlRenderRawTx(tx, undefined, undefined, "nonce");

  assert.equal(everyValueParagraphs(render()).length, 0);

  tx.inputs[0].witness[0] = Uint8Array.of(...derEncodeLooseR(1n, 3n), 1);
  const paragraphs = everyValueParagraphs(render());
  assert.equal(paragraphs.length, 1);
  assert.equal(everyValueSignatureCount(paragraphs[0]), 2);
});

for (const [label, render] of [["PSBT", everyValuePsbt], ["raw", everyValueRaw]]) {
  test(`every repeated keyless r value is named in the ${label} view`, () => {
    // Two signatures in two inputs.
    everyValueCheck(render([
      [[1n, 2n]],
      [[1n, 3n]],
    ]), 2, ["0", "1"]);

    // Three inputs sharing one r.
    everyValueCheck(render([
      [[1n, 2n]],
      [[1n, 3n]],
      [[1n, 4n]],
    ]), 3, ["3", "0", "1", "2"]);

    // Three signatures over two inputs still count every signature.
    everyValueCheck(render([
      [[1n, 2n], [1n, 3n]],
      [[1n, 4n]],
    ]), 3, ["3", "0", "1"]);

    // Groups are ordered by their lowest input, not by r hex.
    const ordered = everyValueParagraphs(render([
      [[2n, 20n]],
      [[1n, 10n]],
      [[1n, 11n]],
      [[2n, 21n]],
    ]));
    assert.equal(ordered.length, 2);
    assert.deepEqual(ordered.map(everyValueSignatureCount), [2, 2]);
    assert.deepEqual(everyValueNumbers(ordered[0]), ["0", "3"]);
    assert.deepEqual(everyValueNumbers(ordered[1]), ["1", "2"]);

    // Two different signatures in one input name that input once.
    everyValueCheck(render([
      [[1n, 2n], [1n, 3n]],
    ]), 2, ["2", "0"]);

    // An identical copy in one input is not a third signature.
    everyValueCheck(render([
      [[1n, 2n], [1n, 2n]],
      [[1n, 3n]],
    ]), 2, ["0", "1"]);

    // Equal r and s in different inputs are two signatures, not one copy.
    everyValueCheck(render([
      [[1n, 2n]],
      [[1n, 2n]],
    ]), 2, ["0", "1"]);

    // Five groups are printed; later groups are represented only by the
    // specified overflow count.
    for (const [count, more] of [[5, null], [6, "1"], [7, "2"]]) {
      const html = render(everyValueRepeatedInputs(count));
      const paragraphs = everyValueParagraphs(html);
      assert.equal(paragraphs.length, 5);
      assert.deepEqual(paragraphs.map(everyValueSignatureCount), [2, 2, 2, 2, 2]);
      const overflow = html.match(/data-nonce-unknown-more='(\d+)'/);
      if (more === null) assert.equal(overflow, null);
      else assert.equal(overflow && overflow[1], more);
    }

    // Twenty-one distinct inputs produce twenty listed input numbers and
    // the count of the one remaining input.
    const expected = ["21"].concat(Array.from({ length: 20 }, (_, index) => String(index)), ["1"]);
    everyValueCheck(render(Array.from({ length: 21 }, (_, index) => [[1n, BigInt(index + 2)]])), 21, expected);
  });
}

const looseSignature = (r, s) => [r, s, derEncodeLooseR];

for (const [label, render] of [["PSBT", everyValuePsbt], ["raw", everyValueRaw]]) {
  test(`identical loose copies are one signature only within one input in the ${label} view`, () => {
    assert.equal(everyValueParagraphs(render([
      [looseSignature(1n, 2n), looseSignature(1n, 2n)],
    ])).length, 0);

    everyValueCheck(render([
      [looseSignature(1n, 2n), looseSignature(1n, 3n)],
    ]), 2, ["2", "0"]);

    everyValueCheck(render([
      [looseSignature(1n, 2n)],
      [looseSignature(1n, 2n)],
    ]), 2, ["0", "1"]);

    everyValueCheck(render([
      [looseSignature(1n, 2n), looseSignature(1n, 2n)],
      [looseSignature(1n, 3n)],
    ]), 2, ["0", "1"]);
  });
}

test("hodlKeylessNonceMatches still pairs records without DER or with only one readable s", () => {
  const looseRecord = { input: 0, r: bytes32(1n), s: null };
  assert.equal(view.hodlKeylessNonceMatches([], [looseRecord, { ...looseRecord }]).length, 1);
  assert.equal(view.hodlKeylessNonceMatches([], [looseRecord, { ...looseRecord, s: bytes32(2n) }]).length, 1);
});

test("hodlKeylessNonceHtml returns empty output for no matches and sorts groups by lowest input", async () => {
  const interpolate = (text, vars = {}) => String(text).replace(/\{(\w+)\}/g, (match, key) => Object.hasOwn(vars, key) ? String(vars[key]) : match);
  const direct = await loadAppFunctions(["hodlKeylessNonceHtml"], {
    stubs: { hodlT: interpolate, hodlTText: interpolate },
  });
  assert.equal(direct.hodlKeylessNonceHtml([]), "");
  const record = (input, r, s) => ({ input, r: bytes32(BigInt(r)), s: bytes32(BigInt(s)) });
  // The group whose lowest input is 1 is deliberately supplied first.
  const html = direct.hodlKeylessNonceHtml([
    [record(1, 2, 3), record(3, 2, 4)],
    [record(0, 1, 1), record(2, 1, 2)],
  ]);
  const paragraphs = everyValueParagraphs(html);
  assert.equal(paragraphs.length, 2);
  assert.deepEqual(everyValueNumbers(paragraphs[0]), ["0", "2"]);
  assert.deepEqual(everyValueNumbers(paragraphs[1]), ["1", "3"]);

  // Three records in three pairs are three signatures, not six pair entries.
  const nullSRecords = [0, 1, 2].map((input) => ({ input, r: bytes32(1n), s: null }));
  const nullSHtml = direct.hodlKeylessNonceHtml([
    [nullSRecords[0], nullSRecords[1]],
    [nullSRecords[0], nullSRecords[2]],
    [nullSRecords[1], nullSRecords[2]],
  ]);
  everyValueCheck(nullSHtml, 3, ["3", "0", "1", "2"]);
});
