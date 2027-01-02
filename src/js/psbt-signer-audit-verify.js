// Per-signature verification for the PSBT Signer Audit (engine:
// psbt-signer-audit.js; wiring: hodlPsbtPrependSignerAudit in app.js).
//
// Why this module exists (approved plan, option b): the psbt-wasm verify
// layer (psbt-wasm/src/verify.rs) already verifies every partial and
// taproot signature, but the inspect document carries only its problems —
// a signature that verified and one that was never checked (a missing UTXO
// claim skips the input silently; an exhausted budget skips the signature
// silently) leave the same absence, so "no problem" cannot soundly be read
// as "valid" across the WASM boundary, and exposing per-signature outcomes
// would be a Rust change plus a rebuilt artifact. The soundest source
// available to JS is recomputation: every digest is rebuilt here and every
// signature is verified with the app's own secp256k1 (src/js/secp256k1.js).
//
// The contract is fail closed. `valid` is true only when the signature
// verified against the exact consensus digest for that input and sighash
// type; false only when verification ran and failed (a malformed DER blob
// or key fails the same way consensus would, mirroring verify.rs); null
// whenever the digest cannot be computed soundly — a missing or
// conflicting UTXO claim, an OP_CODESEPARATOR, an unsupported sighash or
// script type, the exhausted check budget, or a secp256k1 facade that is
// not ready. Never true on a guess, and never truer than the Inspector's own
// check of the same input (decoderCaps below).
//
// Every entry names the exact PSBT key it verified — the pair's keydata
// with its type byte ("02"+pubkey for a partial signature, "13" for a
// key-path signature, "14"+xonly+leafHash for a script-path one). The
// engine's Phase F matches an entry only on index + name + that exact key,
// so an entry without one never counts.
//
// The finalized shapes are verified too, or a returned PSBT that a signer
// correctly finalized would read as unverified: a final entry covers its
// whole field (key "07"/"08") and is true only when every signature in the
// stack verified. Only the shapes an ordinary finalizer produces are
// reconstructed — P2WPKH, P2WSH and P2SH-wrapped P2PK/P2PKH/multisig, and a
// P2TR key path. A tapscript leaf or an unknown script stays unverified.
//
// Digests: segwit v0 SIGHASH_ALL comes from the same crypto-WASM export
// the Inspector's BIP-143 path uses; legacy SIGHASH_ALL and BIP-341 (key
// path, and script path with no OP_CODESEPARATOR, sighash DEFAULT/ALL)
// preimages are hashed here from the BIP specs and pinned against
// @scure/btc-signer in test/psbt-signer-audit-verify.test.mjs. Weak
// sighash types are not reconstructed: the engine's sighash-policy phase
// already fails the audit on them, so an unverified report loses nothing.
//
// BIP-340 verification runs only through the libsecp256k1 WASM facade
// (src/js/secp256k1.js, secp256k1.schnorr.verify). The page never does
// curve math in JavaScript.
import { sha256 as hodlSha256, hash160 as hodlHash160 } from "./hashes.js";
import { secp256k1 as hodlSecp256k1 } from "./secp256k1.js";
import { hex as hodlHex } from "./coders.js";
import { hodlTapLeafKeys, hodlLooksControlBlock, hodlTapScriptPathSigs } from "./psbt-schnorr.js";
import { wasmExports as hodlWasm, withInput as hodlWasmIn, withOutput as hodlWasmOut } from "./entropylab-wasm.js";

// One budget per audit run, mirroring the consensus layer's
// MAX_SIGNATURE_CHECKS (psbt-wasm/src/verify.rs) and the Inspector's
// per-file check budget: past it, signatures are unverified, never valid.
export const SIGNER_AUDIT_MAX_SIGNATURE_CHECKS = 256;
// BIP-322 uses the same audited transaction layout and full-commitment digests.
export { bip143AllDigest, bip341Digest, bip341Shared, legacyAllDigest, serializeDocTx,
  taggedHash, varintBytes, concatBytes, eqBytes, inputClaim };
// And its separate MAX_LEGACY_DIGEST_BYTES: the bytes hashed to resolve
// scripts and build digests are bounded too, so a few huge scripts cannot
// stall the page under the check count (Wicked's review of #1118).
export const SIGNER_AUDIT_MAX_DIGEST_BYTES = 32 * 1024 * 1024;
// Consensus MAX_SCRIPT_SIZE (Bitcoin Core): a legacy scriptCode is an
// executed script, so one longer than this can never verify. Refusing it
// up front keeps its length out of the byte search and digest work below.
const MAX_SCRIPT_SIZE = 10000;

const SIG_NAMES = new Set(["PSBT_IN_PARTIAL_SIG", "PSBT_IN_TAP_KEY_SIG", "PSBT_IN_TAP_SCRIPT_SIG"]);
// A finalizer moves the signatures out of those records into the final
// scriptSig/witness (BIP-174 Input Finalizer), so a returned, signed PSBT is
// normally only carrying these. They are verified here too, or every
// successfully finalized input would read as unverified.
const FINAL_FIELD_NAMES = new Set(["PSBT_IN_FINAL_SCRIPTSIG", "PSBT_IN_FINAL_SCRIPTWITNESS"]);
// BIP-341's defined appended sighash bytes; SIGHASH_DEFAULT exists only as
// the 64-byte implicit form (mirrors psbt-schnorr.js).
const TAPROOT_SIGHASH_BYTES = new Set([0x01, 0x02, 0x03, 0x81, 0x82, 0x83]);

const lower = (value) => String(value ?? "").toLowerCase();
const hexBytes = (value) => {
  const text = lower(value);
  if (text.length % 2 || !/^[0-9a-f]*$/.test(text)) return null;
  try {
    return hodlHex.decode(text);
  } catch {
    return null;
  }
};
const eqBytes = (a, b) => a.length === b.length && a.every((byte, index) => byte === b[index]);
// Concatenate a list of byte arrays without spreading them into one call:
// a PSBT with very many inputs produces tens of thousands of parts, and
// `f(...parts)` throws RangeError past the engine's argument limit, which
// would downgrade the whole audit to unverified.
const concatBytes = (parts) => {
  const out = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
  let at = 0;
  for (const part of parts) {
    out.set(part, at);
    at += part.length;
  }
  return out;
};
const containsBytes = (haystack, needle) => {
  if (!needle.length) return false;
  for (let i = 0; i + needle.length <= haystack.length; i++) {
    let match = true;
    for (let j = 0; j < needle.length; j++) if (haystack[i + j] !== needle[j]) { match = false; break; }
    if (match) return true;
  }
  return false;
};
const u32le = (n) => { const out = new Uint8Array(4); new DataView(out.buffer).setUint32(0, n >>> 0, true); return out; };
const i32le = (n) => { const out = new Uint8Array(4); new DataView(out.buffer).setInt32(0, n, true); return out; };
const u64le = (v) => { const out = new Uint8Array(8); new DataView(out.buffer).setBigUint64(0, v, true); return out; };
const varintBytes = (n) => {
  if (n < 0xfd) return Uint8Array.of(n);
  if (n <= 0xffff) return Uint8Array.of(0xfd, n & 0xff, (n >> 8) & 0xff);
  if (n <= 0xffffffff) {
    const out = new Uint8Array(5);
    out[0] = 0xfe;
    new DataView(out.buffer).setUint32(1, n, true);
    return out;
  }
  const out = new Uint8Array(9);
  out[0] = 0xff;
  new DataView(out.buffer).setBigUint64(1, BigInt(n), true);
  return out;
};
// The inspect document serializes u64 amounts as decimal strings (issue
// #351); anything that is not a non-negative integer is not an amount.
const satsOf = (value) => {
  if (typeof value === "string" && /^\d+$/.test(value)) return BigInt(value);
  if (typeof value === "number" && Number.isSafeInteger(value) && value >= 0) return BigInt(value);
  if (typeof value === "bigint" && value >= 0n) return value;
  return null;
};
const mapPairs = (doc, index) => {
  const map = doc?.inputs?.[index];
  return Array.isArray(map) ? map : [];
};

// The unsigned transaction as consensus bytes, rebuilt from the inspect
// document (display-order txids reverse to wire order; amounts are the
// document's decimal strings). Null when any field is not soundly
// serializable — every digest then reports unverified. `scriptAt`
// overrides each input's scriptSig (the legacy digest empties all but one).
const serializeDocTx = (tx, scriptAt) => {
  if (!tx || !Array.isArray(tx.inputs) || !Array.isArray(tx.outputs)) return null;
  const version = Number(tx.version), locktime = Number(tx.locktime);
  if (!Number.isInteger(version) || !Number.isInteger(locktime) || locktime < 0 || locktime > 0xffffffff) return null;
  const parts = [i32le(version), varintBytes(tx.inputs.length)];
  for (let index = 0; index < tx.inputs.length; index++) {
    const input = tx.inputs[index];
    const txid = hexBytes(input?.txid);
    if (!txid || txid.length !== 32) return null;
    txid.reverse();
    const vout = Number(input.vout), sequence = Number(input.sequence);
    if (!Number.isInteger(vout) || vout < 0 || vout > 0xffffffff) return null;
    if (!Number.isInteger(sequence) || sequence < 0 || sequence > 0xffffffff) return null;
    const script = scriptAt ? scriptAt(index) : hexBytes(input.scriptSig);
    if (!script) return null;
    parts.push(txid, u32le(vout), varintBytes(script.length), script, u32le(sequence));
  }
  parts.push(varintBytes(tx.outputs.length));
  for (const output of tx.outputs) {
    const value = satsOf(output?.value), script = hexBytes(output?.scriptPubKey);
    if (value === null || !script || value > 0xffffffffffffffffn) return null;
    parts.push(u64le(value), varintBytes(script.length), script);
  }
  parts.push(u32le(locktime));
  return concatBytes(parts);
};

// One input's UTXO claim, from the witness declaration or the non-witness
// one (the inspect document only fills `prevout` when the embedded
// transaction's txid matches the input's prevout). A conflict between the
// two is itself a consensus problem (verify.rs utxo_claim_conflict): no
// verdict may rest on a disputed output, so the claim is nothing.
const inputClaim = (doc, index) => {
  let witness = null, nonWitness = null;
  for (const pair of mapPairs(doc, index)) {
    if (!pair || pair.decodeError || !pair.decoded) continue;
    if (pair.name === "PSBT_IN_WITNESS_UTXO") {
      const value = satsOf(pair.decoded.value), scriptPubKey = hexBytes(pair.decoded.scriptPubKey);
      if (value !== null && scriptPubKey) witness = { value, scriptPubKey };
    } else if (pair.name === "PSBT_IN_NON_WITNESS_UTXO") {
      const value = satsOf(pair.decoded.prevout?.value), scriptPubKey = hexBytes(pair.decoded.prevout?.scriptPubKey);
      if (value !== null && scriptPubKey) nonWitness = { value, scriptPubKey };
    }
  }
  if (witness && nonWitness && (witness.value !== nonWitness.value || !eqBytes(witness.scriptPubKey, nonWitness.scriptPubKey))) return null;
  return witness ?? nonWitness;
};

// Whether a script carries an OP_CODESEPARATOR (0xab) opcode. BIP-143 and
// BIP-342 commit from just past the last executed separator, which this
// module does not reconstruct, so such a signature is never verified here
// (the Inspector's hodlScriptHasCodeSeparator walk, mirrored).
const hasCodeSeparator = (script) => {
  let pc = 0;
  while (pc < script.length) {
    let op = script[pc], left = script.length - pc - 1, header = 0, data = 0;
    if (op >= 1 && op <= 75) data = op;
    else if (op === 0x4c) { if (left < 1) break; header = 1; data = script[pc + 1]; }
    else if (op === 0x4d) { if (left < 2) break; header = 2; data = script[pc + 1] + script[pc + 2] * 256; }
    else if (op === 0x4e) { if (left < 4) break; header = 4; data = script[pc + 1] + script[pc + 2] * 256 + script[pc + 3] * 65536 + script[pc + 4] * 16777216; }
    else if (op === 0xab) return true;
    if (data > left - header) break;
    pc += 1 + header + data;
  }
  return false;
};

const isP2wpkh = (s) => s.length === 22 && s[0] === 0x00 && s[1] === 0x14;
const isP2wsh = (s) => s.length === 34 && s[0] === 0x00 && s[1] === 0x20;
const isP2tr = (s) => s.length === 34 && s[0] === 0x51 && s[1] === 0x20;
const isP2sh = (s) => s.length === 23 && s[0] === 0xa9 && s[1] === 0x14 && s[22] === 0x87;
// Any BIP-141 witness program: OP_0 or OP_1..OP_16, then a single 2-40 byte
// push and nothing else. Only P2WPKH, P2WSH and P2TR are understood here;
// any other program (a future version, or a v0 program of the wrong
// length) is not signed with a legacy digest, so it must never reach the
// legacy fallback (Wicked's review of #1118).
const isWitnessProgram = (s) =>
  s.length >= 4 && s.length <= 42 && (s[0] === 0x00 || (s[0] >= 0x51 && s[0] <= 0x60)) && s[1] >= 2 && s[1] <= 40 && s[1] === s.length - 2;
const p2pkhScriptCode = (keyHash) => concatBytes([Uint8Array.of(0x76, 0xa9, 0x14), keyHash, Uint8Array.of(0x88, 0xac)]);

const decodedField = (doc, index, name) => {
  for (const pair of mapPairs(doc, index)) {
    if (pair && pair.name === name && !pair.decodeError && pair.decoded) {
      const bytes = hexBytes(pair.decoded.hex);
      if (bytes) return bytes;
    }
  }
  return null;
};
// The witness script, only when it hashes to the program it must match
// (the BIP-174 signer check; verify.rs witness_script_mismatch).
const witnessScriptFor = (doc, index, program) => {
  const script = decodedField(doc, index, "PSBT_IN_WITNESS_SCRIPT");
  return script && eqBytes(hodlSha256(script), program) ? script : null;
};

// The scriptCode an ECDSA partial signature on this input can be checked
// against, and the digest kind. Null when nothing sound remains (a taproot
// claim, a missing or hash-mismatched script).
const ecdsaScriptCode = (doc, index, claim) => {
  const spk = claim.scriptPubKey;
  if (isP2wpkh(spk)) return { kind: "bip143", scriptCode: p2pkhScriptCode(spk.slice(2)), amount: claim.value };
  if (isP2wsh(spk)) {
    const script = witnessScriptFor(doc, index, spk.slice(2));
    return script ? { kind: "bip143", scriptCode: script, amount: claim.value } : null;
  }
  if (isP2tr(spk)) return null; // taproot signs with Schnorr; an ECDSA partial here has no digest
  if (isP2sh(spk)) {
    const redeem = decodedField(doc, index, "PSBT_IN_REDEEM_SCRIPT");
    if (!redeem || !eqBytes(hodlHash160(redeem), spk.slice(2, 22))) return null;
    if (isP2wpkh(redeem)) return { kind: "bip143", scriptCode: p2pkhScriptCode(redeem.slice(2)), amount: claim.value };
    if (isP2wsh(redeem)) {
      const script = witnessScriptFor(doc, index, redeem.slice(2));
      return script ? { kind: "bip143", scriptCode: script, amount: claim.value } : null;
    }
    if (isWitnessProgram(redeem)) return null; // wrapped, but not a program this module verifies
    return { kind: "legacy", scriptCode: redeem };
  }
  if (isWitnessProgram(spk)) return null; // a witness program this module does not verify
  return { kind: "legacy", scriptCode: spk };
};

// BIP-143 segwit v0 SIGHASH_ALL digest from the crypto WASM module — the
// same export the Inspector's hodlBip143 uses.
const bip143AllDigest = (rawTx, index, scriptCode, amount) => {
  try {
    return hodlWasmIn(rawTx, (txPtr) =>
      hodlWasmIn(scriptCode, (scriptPtr) =>
        hodlWasmOut(32, (out) =>
          hodlWasm().el_sighash_segwit_v0(txPtr, rawTx.length, index, scriptPtr, scriptCode.length, amount, out)))) ?? null;
  } catch {
    return null;
  }
};

// Legacy SIGHASH_ALL digest (Bitcoin Core's SignatureHash): every
// scriptSig emptied but this input's scriptCode, the four-byte hash type
// appended, double SHA-256. Core also FindAndDelete's the signature itself
// from the scriptCode; a script that embeds it is refused instead.
const legacyAllDigest = (tx, index, scriptCode, signature) => {
  if (containsBytes(scriptCode, signature)) return null;
  const raw = serializeDocTx(tx, (at) => (at === index ? scriptCode : new Uint8Array()));
  return raw ? hodlSha256(hodlSha256(concatBytes([raw, u32le(1)]))) : null;
};

const taggedHash = (tag, ...messages) => {
  const tagHash = hodlSha256(new TextEncoder().encode(tag));
  return hodlSha256(concatBytes([tagHash, tagHash, ...messages]));
};

// The bytes the transaction-wide BIP-341 hashes cover (prevouts, amounts,
// scriptPubKeys, sequences, outputs), counted before any hashing so the
// digest budget can refuse them first. Null when a field cannot be read.
const bip341SharedBytes = (tx, claims) => {
  if (!claims.every(Boolean)) return null;
  let bytes = tx.inputs.length * (36 + 8 + 4);
  for (const claim of claims) bytes += 9 + claim.scriptPubKey.length;
  for (const output of tx.outputs) bytes += 8 + 9 + String(output?.scriptPubKey ?? "").length / 2;
  return bytes;
};

// The transaction-wide BIP-341 hashes, computed once per audit: every
// Taproot signature in a transaction shares them, so recomputing them per
// signature repeats the outputs' hashing (Wicked's review of #1118).
const bip341Shared = (tx, claims) => {
  if (!claims.every(Boolean)) return null;
  const prevouts = [], amounts = [], scriptPubKeys = [], sequences = [], outputs = [];
  for (let i = 0; i < tx.inputs.length; i++) {
    const txid = hexBytes(tx.inputs[i]?.txid);
    if (!txid || txid.length !== 32) return null;
    prevouts.push(txid.reverse(), u32le(Number(tx.inputs[i].vout)));
    amounts.push(u64le(claims[i].value));
    scriptPubKeys.push(varintBytes(claims[i].scriptPubKey.length), claims[i].scriptPubKey);
    sequences.push(u32le(Number(tx.inputs[i].sequence)));
  }
  for (const output of tx.outputs) {
    const value = satsOf(output?.value), script = hexBytes(output?.scriptPubKey);
    if (value === null || !script) return null;
    outputs.push(u64le(value), varintBytes(script.length), script);
  }
  return {
    version: i32le(Number(tx.version)),
    locktime: u32le(Number(tx.locktime)),
    hashes: [prevouts, amounts, scriptPubKeys, sequences, outputs].map((parts) => hodlSha256(concatBytes(parts))),
  };
};

// BIP-341 SigMsg digest for SIGHASH_DEFAULT/ALL (the only full-commitment
// taproot types; anything else is refused and the engine's sighash-policy
// phase names it). Key path (ext null) and BIP-342 script path with no
// executed OP_CODESEPARATOR (codesep_pos 0xffffffff). Every input needs a
// resolved claim — the message commits to all of them, through `shared`.
const bip341Digest = (shared, index, sighashType, ext) => {
  if (sighashType !== 0 && sighashType !== 1) return null;
  if (!shared) return null;
  const message = concatBytes([
    Uint8Array.of(sighashType),
    shared.version,
    shared.locktime,
    ...shared.hashes,
    Uint8Array.of(ext ? 2 : 0), // spend_type: ext_flag << 1, no annex
    u32le(index),
  ]);
  const extension = ext ? concatBytes([ext.leafHash, Uint8Array.of(0), u32le(0xffffffff)]) : new Uint8Array();
  return taggedHash("TapSighash", Uint8Array.of(0), message, extension);
};

// Verification ran and failed is false. A verifier that cannot parse its
// inputs returns null — unverified, which the engine treats as critical —
// never true: a facade that is not ready cannot verify at all, and a throw
// is not evidence that the signature is invalid.
const verifyEcdsa = (der, digest, pubkey) => {
  try {
    return hodlSecp256k1.verify(der, digest, pubkey, { prehash: false, format: "der", lowS: false }) === true;
  } catch {
    return null;
  }
};

// BIP-340 verification runs only through the libsecp256k1 WASM facade
// (src/js/secp256k1.js). The page never does curve math in JavaScript.
// A facade that is not ready cannot verify: the entry is unverified
// (null), never valid. A verifier that parses its inputs and rejects the
// signature returns false, as consensus would.
const schnorrVerify = (signature, digest, xonly) => {
  try {
    return hodlSecp256k1.schnorr.verify(signature, digest, xonly) === true;
  } catch {
    return null;
  }
};

const verifyPartialSig = (ctx, index, pair) => {
  const value = hexBytes(pair.value);
  // A real ECDSA signature with its sighash byte is at most 73 bytes (the
  // finalized path's looksDerSignature uses the same bound); a longer value
  // is malformed all the same, and refusing it here — before the budget is
  // taken — keeps its length out of the legacy script search below.
  if (!value || value.length < 9 || value.length > 73) return null; // malformed; the engine names it
  const sighash = value[value.length - 1];
  if (sighash !== 1) return null; // only SIGHASH_ALL is reconstructed; weak types are the engine's finding
  const claim = ctx.claims[index];
  if (!claim) return null;
  // Charged before any script decoding or hashing, so every exit below (a
  // separator, a missing script) still spends a check; the script itself is
  // resolved once per input.
  if (!ctx.takeBudget()) return null;
  const resolved = ctx.scriptCodeFor(index, claim);
  if (!resolved || resolved.codeSeparator) return null;
  // A legacy scriptCode past the consensus MAX_SCRIPT_SIZE can never
  // verify; refuse it before the search and digest work its length costs.
  if (resolved.kind === "legacy" && resolved.scriptCode.length > MAX_SCRIPT_SIZE) return null;
  if (!ctx.takeDigestBytes(ctx.rawTx.length + resolved.scriptCode.length)) return null;
  const digest = resolved.kind === "bip143"
    ? bip143AllDigest(ctx.rawTx, index, resolved.scriptCode, resolved.amount)
    : legacyAllDigest(ctx.tx, index, resolved.scriptCode, value);
  if (!digest) return null;
  const pubkey = hexBytes(pair.decoded?.pubkey ?? lower(pair.key).slice(2));
  if (!pubkey) return null;
  return verifyEcdsa(value.slice(0, -1), digest, pubkey);
};

const tapSigBytes = (pair) => {
  const value = hexBytes(pair.value);
  if (!value || (value.length !== 64 && value.length !== 65)) return null;
  const sighash = value.length === 65 ? value[64] : 0;
  if (value.length === 65 && !TAPROOT_SIGHASH_BYTES.has(sighash)) return null; // malformed; the engine names it
  return { signature: value.slice(0, 64), sighash };
};

const verifyTapKeySig = (ctx, index, pair) => {
  const parsed = tapSigBytes(pair);
  if (!parsed) return null;
  if (parsed.sighash !== 0 && parsed.sighash !== 1) return null; // weak types are the engine's finding
  // The spent output is the SENT document's claim, the same source the
  // engine uses for Taproot-ness. A missing claim is unverified; a claim
  // that is not P2TR makes a Taproot signature invalid, never unverified.
  const claim = ctx.beforeClaims[index];
  if (!claim) return null;
  if (!isP2tr(claim.scriptPubKey)) return false;
  if (!ctx.takeBudget()) return null;
  const digest = bip341Digest(ctx.bip341Shared(), index, parsed.sighash, null);
  if (!digest) return null;
  return schnorrVerify(parsed.signature, digest, claim.scriptPubKey.slice(2));
};

// --- finalized inputs -------------------------------------------------------
//
// A final field carries the executed scriptSig / witness stack instead of
// named signature records. The signatures are read back out and checked
// against the same digests as a partial signature; the shapes below are the
// ones a finalizer produces, and any other shape stays unverified (null)
// rather than guessed. The engine matches a final entry on the field's own
// name and (empty) key, so one entry covers the whole field and is true only
// when every signature in it verified.

// The data pushes of a push-only script, or null when the script is not
// push-only, a push overruns it, or there are too many to check cheaply.
const finalScriptPushes = (script, limit = 128) => {
  const items = [];
  for (let at = 0; at < script.length;) {
    const op = script[at++];
    let size;
    if (op === 0x00) size = 0; // OP_0 pushes the empty element (CHECKMULTISIG's dummy)
    else if (op >= 0x01 && op <= 0x4b) size = op;
    else if (op === 0x4c) { if (at >= script.length) return null; size = script[at++]; }
    else if (op === 0x4d) { if (at + 1 >= script.length) return null; size = script[at] | (script[at + 1] << 8); at += 2; }
    else if (op === 0x4e) { if (at + 3 >= script.length) return null; size = new DataView(script.buffer, script.byteOffset + at, 4).getUint32(0, true); at += 4; }
    else return null;
    if (size > script.length - at) return null;
    items.push(script.subarray(at, at + size));
    at += size;
    if (items.length > limit) return null;
  }
  return items;
};

// The items of a serialized witness stack (CompactSize count, then a
// length-prefixed item each), or null when malformed.
const finalWitnessItems = (value, limit = 128) => {
  const readVarInt = (at) => {
    const first = value[at];
    if (first === undefined) return null;
    if (first < 0xfd) return [first, at + 1];
    const size = first === 0xfd ? 2 : first === 0xfe ? 4 : 8;
    if (at + 1 + size > value.length) return null;
    let out = 0;
    for (let i = 0; i < size; i++) out += value[at + 1 + i] * 2 ** (8 * i);
    // Bitcoin Core (ReadCompactSize) refuses a length that has a shorter form.
    if (out < (size === 2 ? 0xfd : 2 ** (4 * size))) return null;
    return [out, at + 1 + size];
  };
  const [count, start] = readVarInt(0) ?? [];
  if (count === undefined || count > limit) return null;
  const items = [];
  let at = start;
  for (let i = 0; i < count; i++) {
    const next = readVarInt(at);
    if (!next) return null;
    const [size, from] = next;
    if (size > value.length - from) return null;
    items.push(value.subarray(from, from + size));
    at = from + size;
  }
  return at === value.length ? items : null;
};

const looksDerSignature = (item) => item.length >= 9 && item.length <= 73 && item[0] === 0x30;

// The keys a legacy or witness script names as check targets: one for
// <key> OP_CHECKSIG, the listed keys for OP_m ... OP_n OP_CHECKMULTISIG, and
// the key hash for OP_DUP OP_HASH160 <hash> OP_EQUALVERIFY OP_CHECKSIG.
// Null for any other script.
const finalScriptKeys = (script) => {
  if (script.length === 35 && script[0] === 0x21 && script[34] === 0xac) return { kind: "p2pk", keys: [script.subarray(1, 34)] };
  if (script.length === 67 && script[0] === 0x41 && script[66] === 0xac) return { kind: "p2pk", keys: [script.subarray(1, 66)] };
  if (script.length === 25 && script[0] === 0x76 && script[1] === 0xa9 && script[2] === 0x14 && script[23] === 0x88 && script[24] === 0xac) {
    return { kind: "p2pkh", hash: script.subarray(3, 23) };
  }
  if (script[script.length - 1] !== 0xae) return null;
  // OP_m <key>... OP_n OP_CHECKMULTISIG
  let at = 0;
  if (script[at] < 0x51 || script[at] > 0x60) return null;
  const required = script[at++] - 0x50;
  const keys = [];
  while (at < script.length && script[at] >= 0x21 && script[at] <= 0x41) {
    const size = script[at++];
    if (size > script.length - at) return null;
    keys.push(script.subarray(at, at + size));
    at += size;
  }
  if (at !== script.length - 2 || script[at] < 0x51 || script[at] > 0x60) return null;
  const declared = script[at] - 0x50;
  if (keys.length !== declared || required < 1 || required > declared) return { kind: "invalid" };
  return { kind: "multi", required, keys };
};

// Verify every signature in `sigs` against the remaining keys in script
// order, as OP_CHECKMULTISIG requires, all against one digest. `scriptCode`
// is the preimage script and `amount` the witness value (null for a legacy
// digest). Any signature that matches no remaining key makes the field
// invalid, never merely unverified.
const finalEcdsa = (ctx, index, scriptCode, amount, sigs, keys) => {
  if (!sigs.length || !keys.length) return null;
  if (sigs.some((sig) => sig[sig.length - 1] !== 1)) return null; // only SIGHASH_ALL is reconstructed
  if (sigs.some((sig) => containsBytes(scriptCode, sig))) return null;
  if (!ctx.takeDigestBytes(ctx.rawTx.length + scriptCode.length)) return null;
  const digest = amount === null
    ? legacyAllDigest(ctx.tx, index, scriptCode, sigs[0])
    : bip143AllDigest(ctx.rawTx, index, scriptCode, amount);
  if (!digest) return null;
  let firstKey = 0;
  let all = true;
  for (const sig of sigs) {
    // One budget unit per signature, as a partial signature costs: a single
    // final field can carry a whole multisig.
    if (!ctx.takeBudget()) return null;
    let matched = false;
    for (let at = firstKey; at < keys.length && !matched; at++) {
      const verdict = verifyEcdsa(sig.subarray(0, -1), digest, keys[at]);
      if (verdict === null) return null;
      if (verdict) { firstKey = at + 1; matched = true; }
    }
    if (!matched) all = false;
  }
  return all;
};

// A witness script (P2WSH's last item, or a P2SH redeemScript) and the
// stack items that precede it.
const verifyFinalScript = (ctx, index, scriptCode, stack, amount) => {
  if (!ctx.takeDigestBytes(scriptCode.length)) return null;
  const shape = finalScriptKeys(scriptCode);
  if (!shape) return null;
  if (shape.kind === "invalid") return false;
  // BIP-141 requires a clean witness stack; legacy consensus checks only
  // its consumed tail (Core's CLEANSTACK flag is policy there). Keep the
  // CHECKMULTISIG dummy immediately below the signatures, not at stack[0].
  const consumed = shape.kind === "p2pk" ? 1 : shape.kind === "p2pkh" ? 2 : shape.required + 1;
  if (stack.length < consumed || (amount !== null && stack.length !== consumed)) return false;
  stack = stack.slice(-consumed);
  if (shape.kind === "p2pk") {
    if (stack.length !== 1) return false;
    return finalEcdsa(ctx, index, scriptCode, amount, stack, shape.keys);
  }
  if (shape.kind === "p2pkh") {
    if (stack.length !== 2) return false;
    if (!eqBytes(hodlHash160(stack[1]), shape.hash)) return false;
    return finalEcdsa(ctx, index, scriptCode, amount, [stack[0]], [stack[1]]);
  }
  // OP_CHECKMULTISIG pops a dummy element first. BIP-147 NULLDUMMY requires
  // it to be empty for every spend, legacy and witness alike: Bitcoin Core's
  // GetBlockScriptFlags sets SCRIPT_VERIFY_NULLDUMMY for all scripts once
  // segwit is active, and the interpreter's check ignores sigversion.
  if (stack.length < 2 || stack[0].length !== 0) return false;
  const sigs = stack.slice(1);
  if (sigs.length !== shape.required || sigs.some((sig) => !looksDerSignature(sig))) return false;
  return finalEcdsa(ctx, index, scriptCode, amount, sigs, shape.keys);
};

// The verdict for one added final field. False only when the field was read
// and disagreed with consensus; null whenever a shape or digest is beyond
// this module (a tapscript leaf, an unknown script, a missing claim).
const verifyFinalField = (ctx, index, pair) => {
  const claim = ctx.claims[index], spent = ctx.beforeClaims[index];
  if (!ctx.rawTx || !claim || !spent) return null;
  // Do not combine the sent output's script with a returned amount. The
  // engine also reports UTXO_DECLARATION_CHANGED (psbt-signer-audit.js);
  // these standalone results must not verify against conflicting claims.
  if (claim.value !== spent.value || !eqBytes(claim.scriptPubKey, spent.scriptPubKey)) return null;
  const data = ctx.finalDataFor(index, pair);
  if (!data) return null;
  const witness = pair.name === "PSBT_IN_FINAL_SCRIPTWITNESS" ? data.items : null;
  const scriptSig = pair.name === "PSBT_IN_FINAL_SCRIPTSIG" ? data.items : null;
  if (!witness && !scriptSig) return null;
  const spk = spent.scriptPubKey;
  // Every scriptSig stack element has the consensus 520-byte limit, including
  // elements other than the redeem script.
  if (scriptSig && (data.bytes.length > 10000 || scriptSig.some((item) => item.length > 520))) return false;
  // A final field can already be in the sent PSBT and have no added entry
  // of its own. Verify the actual sibling, not just its parseability; cache
  // both fields so a wrapped spend charges its signatures only once.
  const fields = mapPairs(ctx.afterDoc, index);
  const witnessVerdict = () => {
    const sibling = fields.find((field) => field?.name === "PSBT_IN_FINAL_SCRIPTWITNESS");
    if (!sibling) return false;
    const parsed = ctx.finalDataFor(index, sibling);
    if (!parsed) return null;
    return parsed.items ? ctx.finalFieldFor(index, sibling) : false;
  };
  if (isP2wpkh(spk) || isP2wsh(spk) || isP2tr(spk)) {
    const sibling = fields.find((field) => field?.name === "PSBT_IN_FINAL_SCRIPTSIG");
    if (sibling) {
      const parsed = ctx.finalDataFor(index, sibling);
      if (!parsed) return null;
      // BIP-141/341 require literally no scriptSig bytes, not merely an
      // empty parsed stack. This also rejects non-push scriptSigs.
      if (parsed.bytes.length) return false;
    }
  }

  if (isP2wpkh(spk)) {
    if (scriptSig && scriptSig.length) return false;
    if (!witness) return witnessVerdict();
    if (witness.length !== 2) return false;
    const [sig, pub] = witness;
    if (!eqBytes(hodlHash160(pub), spk.subarray(2))) return false;
    return finalEcdsa(ctx, index, p2pkhScriptCode(spk.subarray(2)), claim.value, [sig], [pub]);
  }
  if (isP2wsh(spk)) {
    if (scriptSig && scriptSig.length) return false;
    if (!witness) return witnessVerdict();
    if (!witness.length) return false;
    const script = witness[witness.length - 1];
    if (!ctx.takeDigestBytes(script.length)) return null;
    if (!eqBytes(hodlSha256(script), spk.subarray(2))) return false;
    return verifyFinalScript(ctx, index, script, witness.slice(0, -1), claim.value);
  }
  if (isP2tr(spk)) {
    // Key path only, with no annex: a script path carries the leaf and
    // control block, while an annex changes the BIP-341 digest. Both stay
    // unverified rather than being checked against the wrong message.
    if (scriptSig && scriptSig.length) return false;
    if (!witness) return witnessVerdict();
    if (witness.length !== 1) return null;
    const sig = witness[0];
    if (sig.length !== 64 && sig.length !== 65) return false;
    const sighash = sig.length === 65 ? sig[64] : 0;
    if (sig.length === 65 && !TAPROOT_SIGHASH_BYTES.has(sighash)) return false;
    if (sighash !== 0 && sighash !== 1) return null;
    if (!ctx.takeBudget()) return null;
    const digest = bip341Digest(ctx.bip341Shared(), index, sighash, null);
    if (!digest) return null;
    return schnorrVerify(sig.subarray(0, 64), digest, spk.subarray(2));
  }
  // A native witness program this module does not reconstruct.
  if (isWitnessProgram(spk)) return null;
  const legacyVerdict = (script, stack) => {
    const sibling = fields.find((field) => field?.name === "PSBT_IN_FINAL_SCRIPTWITNESS");
    if (sibling) {
      const parsed = ctx.finalDataFor(index, sibling);
      if (!parsed?.items) return null;
      // BIP-141 / Core WITNESS_UNEXPECTED: even a valid legacy scriptSig
      // cannot spend with a nonempty witness. An empty witness is allowed.
      if (parsed.items.length) return false;
    }
    return stack ? verifyFinalScript(ctx, index, script, stack, null) : null;
  };
  if (isP2sh(spk)) {
    // Wrapped segwit: the scriptSig is exactly the redeemScript push and the
    // witness is the real stack, so each field is checked on its own. When
    // the witness field is checked alone, the redeemScript still comes from
    // the input's final scriptSig (a finalizer drops PSBT_IN_REDEEM_SCRIPT).
    const siblingField = pair.name === "PSBT_IN_FINAL_SCRIPTSIG" ? pair : mapPairs(ctx.afterDoc, index).find((field) => field?.name === "PSBT_IN_FINAL_SCRIPTSIG");
    const siblingData = siblingField ? ctx.finalDataFor(index, siblingField) : null;
    if (siblingField && !siblingData) return null;
    const rawScriptSig = siblingData?.bytes;
    const pushes = scriptSig ?? siblingData?.items;
    // A finalized P2SH spend must actually push its redeem script. Metadata
    // cannot stand in for an absent/malformed scriptSig (or justify decoding
    // an unbounded PSBT_IN_REDEEM_SCRIPT fallback).
    const redeem = pushes?.length ? pushes[pushes.length - 1] : null;
    if (!redeem) return null;
    if (!ctx.takeDigestBytes(redeem.length)) return null;
    if (!eqBytes(hodlHash160(redeem), spk.subarray(2, 22))) return false;
    // BIP-16 executes the redeem script as a stack element, so the consensus
    // 520-byte element limit applies here (but not to a P2WSH witness script).
    if (redeem.length > 520) return false;
    const canonicalRedeemPush = rawScriptSig?.length === redeem.length + 1 && rawScriptSig[0] === redeem.length && eqBytes(rawScriptSig.subarray(1), redeem);
    if (isP2wpkh(redeem)) {
      if (!pushes || pushes.length !== 1 || !canonicalRedeemPush) return false;
      if (!witness) return witnessVerdict();
      if (witness.length !== 2) return false;
      const [sig, pub] = witness;
      if (!eqBytes(hodlHash160(pub), redeem.subarray(2))) return false;
      return finalEcdsa(ctx, index, p2pkhScriptCode(redeem.subarray(2)), claim.value, [sig], [pub]);
    }
    if (isP2wsh(redeem)) {
      if (!pushes || pushes.length !== 1 || !canonicalRedeemPush) return false;
      if (!witness) return witnessVerdict();
      if (!witness.length) return false;
      const script = witness[witness.length - 1];
      if (!ctx.takeDigestBytes(script.length)) return null;
      if (!eqBytes(hodlSha256(script), redeem.subarray(2))) return false;
      return verifyFinalScript(ctx, index, script, witness.slice(0, -1), claim.value);
    }
    if (isWitnessProgram(redeem)) return null;
    return legacyVerdict(redeem, scriptSig?.slice(0, -1));
  }
  // Legacy bare output: the scriptPubKey is the scriptCode.
  return legacyVerdict(spk, scriptSig);
};

const verifyTapScriptSig = (ctx, index, pair) => {
  const parsed = tapSigBytes(pair);
  if (!parsed) return null;
  if (parsed.sighash !== 0 && parsed.sighash !== 1) return null;
  const claim = ctx.beforeClaims[index];
  if (!claim) return null;
  if (!isP2tr(claim.scriptPubKey)) return false;
  const xonly = hexBytes(pair.decoded?.xonly ?? lower(pair.key).slice(2, 66));
  const leafHash = hexBytes(pair.decoded?.leafHash ?? lower(pair.key).slice(66, 130));
  if (!xonly || xonly.length !== 32 || !leafHash || leafHash.length !== 32) return null;
  // Charged before the leaf lookup hashes any script.
  if (!ctx.takeBudget()) return null;
  const leaf = ctx.tapLeafFor(index, leafHash);
  if (!leaf || leaf.codeSeparator) return null;
  const digest = bip341Digest(ctx.bip341Shared(), index, parsed.sighash, { leafHash });
  if (!digest) return null;
  return schnorrVerify(parsed.signature, digest, xonly);
};

// The Inspector's own verdicts cap this module's (Wicked's review of #1118).
// psbt-wasm/src/verify.rs applies Core's script and scriptCode rules, so
// where it found a signature invalid, or could not check it (an unsupported
// witness program, a script that cannot execute, an ECDSA signature on a
// Taproot input), that signature is never reported valid here. Each problem
// names its signature's key ("pubkey <16 hex>…", "xonly <16 hex>…", or a
// key-path one), and the cap applies to that signature only: another
// signer's signature in the same input is not blamed. A problem that names
// no key, or an exhausted decoder budget, makes the input's other results
// uncertain: none is called valid, and one found invalid here stays invalid.
// One that names no input does that for every input. "No problem" still
// proves nothing (the header), so the recomputation above stays the only
// source of `true`; a cap can only lower a result, never raise one.
const SIG_PROBLEMS = {
  partial_sig_invalid: ["partial", "invalid"],
  partial_sig_unchecked: ["partial", "unchecked"],
  partial_sig_on_taproot: ["partial", "unchecked"],
  tap_sig_invalid: ["tap", "invalid"],
};
const decoderCaps = (doc) => {
  const caps = new Map(), problems = Array.isArray(doc?.problems) ? doc.problems : [];
  let budget = false, placeless = false;
  for (const problem of problems) {
    if (problem?.code === "verification_budget") budget = true;
    const kind = SIG_PROBLEMS[problem?.code];
    if (!kind) continue;
    const match = /^input (\d+)$/.exec(String(problem.scope ?? ""));
    if (!match) {
      placeless = true;
      continue;
    }
    const [family, verdict] = kind, index = Number(match[1]), message = String(problem.message ?? "");
    const cap = caps.get(index) ?? { keyed: [], keyPath: null, unattributed: new Set() };
    // Exactly the decoder's form, anchored at the start of its own sentence
    // ("[ECDSA ]partial signature (pubkey <16 hex>…)" or "script-path
    // signature (xonly <16 hex>…)", verify.rs `short`), so text later in a
    // message can never pass for a key name.
    const named = /^(?:ECDSA )?(?:partial|script-path) signature \((?:pubkey|xonly) ([0-9a-fA-F]{16})…\)/.exec(message);
    if (named) cap.keyed.push({ family, prefix: named[1].toLowerCase(), verdict });
    else if (family === "tap" && /^key-path\b/.test(message)) cap.keyPath = verdict;
    else cap.unattributed.add(family);
    caps.set(index, cap);
  }
  return { caps, budget, placeless };
};
// The cap for one signature: the verdict of a problem that names its key
// (invalid wins over unchecked), else "uncertain" when an unattributed
// problem touches its family in this input, else none. A script-path
// signature's identity is its x-only key AND its leaf, but the decoder names
// only the key: when the same key signs in more than one leaf of the input,
// a named problem cannot say which leaf it means, so it makes those
// signatures uncertain, never invalid (Wicked's recheck of #1118).
// `sameKeyLeaves` counts the input's script-path signatures per key.
const capFor = (cap, pair, sameKeyLeaves) => {
  if (!cap) return null;
  const family = pair.name === "PSBT_IN_PARTIAL_SIG" ? "partial" : "tap";
  if (pair.name === "PSBT_IN_TAP_KEY_SIG" && cap.keyPath) return cap.keyPath;
  const pubkey = entryPubkey(pair);
  const verdicts = pubkey ? cap.keyed.filter((k) => k.family === family && pubkey.startsWith(k.prefix)).map((k) => k.verdict) : [];
  if (verdicts.length && pair.name === "PSBT_IN_TAP_SCRIPT_SIG" && (sameKeyLeaves.get(pubkey) ?? 0) > 1) return "uncertain";
  if (verdicts.includes("invalid")) return "invalid";
  if (verdicts.length) return "unchecked";
  return cap.unattributed.has(family) ? "uncertain" : null;
};
const capped = (valid, cap, uncertain) => {
  if (cap === "invalid") return false;
  if (cap === "unchecked") return null;
  return (cap === "uncertain" || uncertain) && valid === true ? null : valid;
};

// The pubkey the engine's Phase F reports: the partial signature's keydata,
// the script-path signature's x-only key, and null for a key-path signature
// (the engine's own pubkeyForEvent does the same).
const entryPubkey = (pair) => {
  if (pair.name === "PSBT_IN_TAP_KEY_SIG") return null;
  if (pair.name === "PSBT_IN_TAP_SCRIPT_SIG") return lower(pair.decoded?.xonly ?? lower(pair.key).slice(2, 66));
  return lower(pair.decoded?.pubkey ?? lower(pair.key).slice(2));
};

// The signatures the returned PSBT adds, each verified against the returned
// document's own transaction and UTXO claims (Taproot-ness and the BIP-341
// prevouts come from the sent document, as in the engine). "Added" is a key
// the same input map did not carry before — the engine's diff keys on the
// same pair identity, and on a reordered transaction (already a critical
// finding) an entry that matches no engine event is simply never read, so
// the per-index comparison can never turn a fail into a pass.
export function psbtSignerAuditVerification(beforeDoc, afterDoc) {
  const signatures = [];
  let complete = true;
  const tx = afterDoc?.tx;
  const rawTx = serializeDocTx(tx);
  const inputCount = Array.isArray(tx?.inputs) ? tx.inputs.length : 0;
  const claims = [], beforeClaims = [];
  for (let index = 0; index < inputCount; index++) {
    claims.push(inputClaim(afterDoc, index));
    beforeClaims.push(inputClaim(beforeDoc, index));
  }
  let budgetLeft = SIGNER_AUDIT_MAX_SIGNATURE_CHECKS, digestBytesLeft = SIGNER_AUDIT_MAX_DIGEST_BYTES;
  const ctx = { afterDoc, tx, rawTx, claims, beforeClaims, budgetExhausted: false };
  ctx.takeBudget = () => {
    if (budgetLeft > 0) {
      budgetLeft -= 1;
      return true;
    }
    ctx.budgetExhausted = true;
    return false;
  };
  ctx.takeDigestBytes = (bytes) => {
    if (bytes <= digestBytesLeft) {
      digestBytesLeft -= bytes;
      return true;
    }
    digestBytesLeft = 0;
    ctx.budgetExhausted = true;
    return false;
  };
  // Charge final-field decoding and parsing before allocating the bytes.
  // Script hashing/shape resolution is charged at its own call site too,
  // including unknown scripts that never reach signature verification.
  const finalData = new Map(), finalVerdicts = new Map();
  ctx.finalDataFor = (index, pair) => {
    const key = `${index}:${pair.name}`;
    if (!finalData.has(key)) {
      const value = typeof pair.value === "string" && ctx.takeDigestBytes(pair.value.length / 2) ? hexBytes(pair.value) : null;
      finalData.set(key, value && {
        bytes: value,
        items: pair.name === "PSBT_IN_FINAL_SCRIPTSIG" ? finalScriptPushes(value) : finalWitnessItems(value),
      });
    }
    return finalData.get(key);
  };
  ctx.finalFieldFor = (index, pair) => {
    const key = `${index}:${pair.name}`;
    if (!finalVerdicts.has(key)) finalVerdicts.set(key, verifyFinalField(ctx, index, pair));
    return finalVerdicts.get(key);
  };
  // Script resolution (decoding, hashing a witness or redeem script) and the
  // separator walk run once per input, however many signatures it carries;
  // the bytes hashed count against the digest budget.
  const scriptCodes = new Map(), tapLeaves = new Map();
  ctx.scriptCodeFor = (index, claim) => {
    if (!scriptCodes.has(index)) {
      const witness = decodedField(afterDoc, index, "PSBT_IN_WITNESS_SCRIPT"), redeem = decodedField(afterDoc, index, "PSBT_IN_REDEEM_SCRIPT");
      const resolved = ctx.takeDigestBytes((witness?.length ?? 0) + (redeem?.length ?? 0)) ? ecdsaScriptCode(afterDoc, index, claim) : null;
      scriptCodes.set(index, resolved && { ...resolved, codeSeparator: hasCodeSeparator(resolved.scriptCode) });
    }
    return scriptCodes.get(index);
  };
  // The declared tapscript leaf whose hash is the signature's leaf-hash
  // keydata, or null. The BIP-342 message commits to the leaf hash and the
  // position of the last executed OP_CODESEPARATOR; only a declared leaf
  // pins that position (the caller refuses separators), so an undeclared or
  // mismatched leaf is never verified here.
  ctx.tapLeafFor = (index, leafHash) => {
    if (!tapLeaves.has(index)) {
      const leaves = new Map();
      for (const pair of mapPairs(afterDoc, index)) {
        if (!pair || pair.name !== "PSBT_IN_TAP_LEAF_SCRIPT" || pair.decodeError || !pair.decoded) continue;
        const script = hexBytes(pair.decoded.script), version = hexBytes(pair.decoded.leafVersion);
        if (!script || !version || version.length !== 1 || !ctx.takeDigestBytes(script.length)) continue;
        leaves.set(lower(hodlHex.encode(taggedHash("TapLeaf", version, varintBytes(script.length), script))), { script, codeSeparator: hasCodeSeparator(script) });
      }
      tapLeaves.set(index, leaves);
    }
    return tapLeaves.get(index).get(lower(hodlHex.encode(leafHash))) ?? null;
  };
  // The transaction-wide BIP-341 hashes, once per audit, charged to the
  // digest budget before any of them is computed; each signature's own
  // SigMsg is charged as it is built.
  let bip341 = undefined;
  ctx.bip341Shared = () => {
    if (bip341 === undefined) {
      const bytes = bip341SharedBytes(tx, beforeClaims);
      bip341 = bytes !== null && ctx.takeDigestBytes(bytes) ? bip341Shared(tx, beforeClaims) : null;
    }
    return bip341 && ctx.takeDigestBytes(256) ? bip341 : null;
  };
  const { caps, budget: decoderBudget, placeless } = decoderCaps(afterDoc);
  if (decoderBudget) complete = false;
  const uncertain = decoderBudget || placeless;
  for (let index = 0; index < inputCount; index++) {
    const beforeKeys = new Set(mapPairs(beforeDoc, index).map((pair) => lower(pair?.key)));
    const sameKeyLeaves = new Map();
    for (const pair of mapPairs(afterDoc, index)) {
      // A synthetic field (psbtTaprootVerification, preview) is not one the
      // decoder checked, so it never widens a named problem's scope.
      if (pair?.name !== "PSBT_IN_TAP_SCRIPT_SIG" || pair.synthetic) continue;
      const xonly = entryPubkey(pair);
      sameKeyLeaves.set(xonly, (sameKeyLeaves.get(xonly) ?? 0) + 1);
    }
    for (const pair of mapPairs(afterDoc, index)) {
      if (!pair || beforeKeys.has(lower(pair.key))) continue;
      if (FINAL_FIELD_NAMES.has(pair.name)) {
        const valid = capped(ctx.finalFieldFor(index, pair), null, uncertain);
        if (ctx.budgetExhausted) complete = false;
        signatures.push({ index, name: pair.name, key: lower(pair.key), pubkey: null, valid });
        continue;
      }
      if (!SIG_NAMES.has(pair.name)) continue;
      const recomputed = !rawTx ? null
        : pair.name === "PSBT_IN_PARTIAL_SIG" ? verifyPartialSig(ctx, index, pair)
        : pair.name === "PSBT_IN_TAP_KEY_SIG" ? verifyTapKeySig(ctx, index, pair)
        : verifyTapScriptSig(ctx, index, pair);
      const valid = capped(recomputed, pair.synthetic ? null : capFor(caps.get(index), pair, sameKeyLeaves), uncertain);
      if (ctx.budgetExhausted) complete = false;
      signatures.push({ index, name: pair.name, key: lower(pair.key), pubkey: entryPubkey(pair), valid });
    }
  }
  return { complete, signatures };
}

// Verify every Taproot signature already present in one document. Keeping all
// other pairs in the base document leaves ECDSA verification and its budget
// to the Signer Audit, while retaining the UTXO claims needed by BIP-341.
export function psbtTaprootVerification(doc) {
  const claims = doc.inputs.map((_, index) => inputClaim(doc, index));
  const xonlyFor = (index) => {
    const claim = claims[index];
    return claim && isP2tr(claim.scriptPubKey) ? lower(hodlHex.encode(claim.scriptPubKey.slice(2, 34))) : null;
  };
  // Reconstruct final script-path fields in a copy, so the ordinary verifier
  // supplies the digest, budget, caps and signature checks. Without a claim
  // the leaf still attributes the key, but verification necessarily returns null.
  const afterInputs = doc.inputs.map((pairs) => pairs.slice());
  const finalScriptInputs = new Set();
  const finalScriptPairs = new Set();
  for (let index = 0; index < doc.inputs.length; index++) {
    const claim = claims[index];
    if (claim && !isP2tr(claim.scriptPubKey)) continue;
    const finals = doc.inputs[index].filter((pair) => pair?.name === "PSBT_IN_FINAL_SCRIPTWITNESS");
    if (finals.length !== 1 || lower(finals[0].key) !== "08" || finals[0].decodeError) continue;
    const value = hexBytes(finals[0].value);
    const stack = value && finalWitnessItems(value);
    if (!stack || stack.length < 2) continue;
    const last = stack[stack.length - 1];
    const annex = last.length > 0 && last[0] === 0x50;
    const items = annex ? stack.slice(0, -1) : stack;
    if (items.length < 2) continue;
    // A multi-item witness is not the final key-path shape. Do not leave a
    // final-key placeholder when script-path checking declines it below.
    finalScriptInputs.add(index);
    const controlBlock = items[items.length - 1];
    if (!hodlLooksControlBlock(controlBlock)) continue;
    if (annex) continue; // the annex changes the BIP-341 message
    const script = items[items.length - 2];
    if (!hodlTapLeafKeys(script)) continue;
    const records = hodlTapScriptPathSigs(items);
    if (!records) continue;
    // Records are in leaf-key order; the witness carries the signatures in
    // reverse order, with empty items for keys that did not sign.
    const signatureItems = items.slice(0, -2).reverse().filter((item) => item.length);
    if (signatureItems.length !== records.length) continue;
    const leafHash = taggedHash("TapLeaf", Uint8Array.of(0xc0), varintBytes(script.length), script);
    const leafHashHex = lower(hodlHex.encode(leafHash));
    afterInputs[index].push({
      name: "PSBT_IN_TAP_LEAF_SCRIPT",
      key: "15" + hodlHex.encode(controlBlock),
      value: hodlHex.encode(concatBytes([script, Uint8Array.of(0xc0)])),
      decoded: { script: hodlHex.encode(script), leafVersion: "c0" },
    });
    records.forEach((record, at) => {
      const xonly = lower(hodlHex.encode(record.pubkey));
      const key = "14" + xonly + leafHashHex, value = lower(hodlHex.encode(signatureItems[at]));
      // A finalizer that kept the declared field holds the same signature
      // there: it is checked once, from the field (CodeRabbit on #1747).
      if (doc.inputs[index].some((pair) => pair?.name === "PSBT_IN_TAP_SCRIPT_SIG" && lower(pair.key) === key && lower(pair.value ?? "") === value)) return;
      // synthetic: the decoder never saw this field, so its problems are
      // never attributed to it (CodeRabbit on #1747).
      const pair = { name: "PSBT_IN_TAP_SCRIPT_SIG", key, value, decoded: { xonly, leafHash: leafHashHex }, synthetic: true };
      finalScriptPairs.add(pair);
      afterInputs[index].push(pair);
    });
  }
  const afterDoc = { ...doc, inputs: afterInputs };
  const base = {
    ...doc,
    inputs: doc.inputs.map((pairs, index) => {
      const p2tr = Boolean(claims[index] && isP2tr(claims[index].scriptPubKey));
      return pairs.filter((pair) => {
        if (pair?.name === "PSBT_IN_TAP_KEY_SIG" || pair?.name === "PSBT_IN_TAP_SCRIPT_SIG") return false;
        return !(p2tr && pair?.name === "PSBT_IN_FINAL_SCRIPTWITNESS");
      });
    }),
  };
  const { complete, signatures } = psbtSignerAuditVerification(base, afterDoc);
  // The audit returns pair identities, not object identities. Preserve the
  // occurrence order so a declared 0x14 with the same key cannot be mistaken
  // for a synthetic one (and duplicate synthetic keys both remain entries).
  const finalScriptQueues = new Map();
  for (let index = 0; index < afterDoc.inputs.length; index++) {
    const beforeKeys = new Set(mapPairs(base, index).map((pair) => lower(pair?.key)));
    for (const pair of mapPairs(afterDoc, index)) {
      if (!pair || pair.name !== "PSBT_IN_TAP_SCRIPT_SIG" || beforeKeys.has(lower(pair.key))) continue;
      const key = index + ":" + lower(pair.key);
      const queue = finalScriptQueues.get(key) ?? [];
      queue.push(finalScriptPairs.has(pair));
      finalScriptQueues.set(key, queue);
    }
  }
  const entries = [];
  for (const signature of signatures) {
    const finalScript = signature.name === "PSBT_IN_TAP_SCRIPT_SIG" && finalScriptQueues.get(signature.index + ":" + signature.key)?.shift() === true;
    if (signature.name === "PSBT_IN_TAP_KEY_SIG" && signature.key === "13") {
      entries.push({ index: signature.index, kind: "key", xonly: xonlyFor(signature.index), leafHash: null, valid: signature.valid });
    } else if (signature.name === "PSBT_IN_TAP_SCRIPT_SIG" && signature.key?.length === 130) {
      entries.push({
        index: signature.index,
        kind: finalScript ? "final-script" : "script",
        xonly: signature.key.slice(2, 66),
        leafHash: signature.key.slice(66, 130),
        valid: signature.valid,
      });
    } else if (signature.name === "PSBT_IN_FINAL_SCRIPTWITNESS" && signature.key === "08" && claims[signature.index] && isP2tr(claims[signature.index].scriptPubKey) && !finalScriptInputs.has(signature.index)) {
      entries.push({ index: signature.index, kind: "final-key", xonly: xonlyFor(signature.index), leafHash: null, valid: signature.valid });
    }
  }
  return { complete, entries };
}

// The QR observer reuses the same UTXO/script resolution and BIP143 WASM
// digest as the audit. Caller must bound total work and check key membership.
export function psbtSegwitV0Context(doc, index) {
  if (!Number.isInteger(index) || index < 0 || index >= doc?.tx?.inputs?.length) return null;
  const claim = inputClaim(doc, index);
  if (!claim) return null;
  const resolved = ecdsaScriptCode(doc, index, claim);
  if (!resolved || resolved.kind !== "bip143" || hasCodeSeparator(resolved.scriptCode)) return null;
  const raw = serializeDocTx(doc.tx);
  if (!raw) return null;
  try {
    const digest = bip143AllDigest(raw, index, resolved.scriptCode, resolved.amount);
    const wrapped = isP2sh(claim.scriptPubKey);
    const program = wrapped ? decodedField(doc, index, "PSBT_IN_REDEEM_SCRIPT") : claim.scriptPubKey;
    const kind = isP2wpkh(program) ? "p2wpkh" : isP2wsh(program) ? "p2wsh" : null;
    return digest && kind ? { digest, scriptCode: resolved.scriptCode, form: (wrapped ? "p2sh-" : "") + kind } : null;
  } finally { raw.fill(0); }
}
