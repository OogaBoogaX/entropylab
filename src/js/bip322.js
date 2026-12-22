// BIP-322 v2.1 verifier. Restrict success to exact, fully understood
// satisfaction templates. A signature match alone is never script execution.
import { bech32m } from "@scure/base";
import { Address, NETWORK, TEST_NETWORK, OutScript, RawWitness, Script, ScriptNum } from "@scure/btc-signer";
import { sha256, hash160 } from "./hashes.js";
import { secp256k1 as secp } from "./secp256k1.js";
import { base64, hex } from "./coders.js";
import { serializeTx, parseRawTx } from "./tx.js";
import { psbtBuildBytes, psbtInspectDoc } from "./psbt-wasm.js";
import { bip143AllDigest, bip341Digest, bip341Shared, legacyAllDigest, serializeDocTx,
  taggedHash, varintBytes, concatBytes, eqBytes, inputClaim } from "./psbt-signer-audit-verify.js";

const utf8 = new TextEncoder();
const hash256 = bytes => sha256(sha256(bytes));
const empty = new Uint8Array();
const unsupported = Symbol("unsupported");
function check(condition) {
  if (!condition) throw new Error("Invalid proof");
}
// Classify only scripts whose original bytes match the supported canonical
// template. Check before a witness program is expanded into its scriptCode.
function canonicalProgram(script) {
  const program = OutScript.decode(script);
  if (!eqBytes(OutScript.encode(program), script)) throw unsupported;
  return program;
}
function challengeScript(text) {
  check(text && text.length <= 20000);
  if (/^[0-9a-f]+$/i.test(text)) {
    const script = hex.decode(text);
    canonicalProgram(script);
    return script;
  }
  check(text.length <= 90);
  const net = /^bcrt1/i.test(text) ? { ...TEST_NETWORK, bech32: "bcrt" }
    : /^(tb1|[mn2])/i.test(text) ? TEST_NETWORK : NETWORK;
  let decoded;
  try {
    decoded = Address(net).decode(text);
  } catch (error) {
    if (isUnrecognizedWitnessAddress(text, net.bech32)) throw unsupported;
    throw error;
  }
  return OutScript.encode(decoded);
}

function isUnrecognizedWitnessAddress(text, hrp) {
  try {
    const { prefix, words } = bech32m.decode(text, 90);
    if (prefix !== hrp || !(words[0] >= 1 && words[0] <= 16)) return false;
    const { length } = bech32m.fromWords(words.slice(1));
    return length >= 2 && length <= 40;
  } catch {
    return false;
  }
}

function legacy(message, script, signature) {
  const header = signature[0] - 27;
  check(header >= 0 && header < 8);
  const digest = hash256(concatBytes([Uint8Array.of(24), utf8.encode("Bitcoin Signed Message:\n"), varintBytes(message.length), message]));
  const key = secp.recover(digest, signature.slice(1), header & 3);
  check(key && eqBytes(script, OutScript.encode({ type: "pkh", hash: hash160(
    header < 4 ? secp.Point.fromBytes(key).toBytes(false) : key) })));
}

function witness(bytes) {
  const items = RawWitness.decode(bytes);
  check(items.length <= 1000 && eqBytes(RawWitness.encode(items), bytes));
  return items;
}
// Preview keeps #303's printable-ASCII subset of the COLDCARD PoR
// signer policy (which also allows tabs and newlines), not a BIP322 rule.
// https://github.com/coldcard/firmware/blob/8ba875bd8c253572133be3b560c5309b1b1dcafc/docs/proof-of-reserves-bip-322.md
function proofMessage(message) {
  return /^[ -~]{2,330}$/.test(message) && !/^ | $|   /.test(message);
}
function proofDoc(bytes, message) {
  const doc = psbtInspectDoc(bytes);
  check(!doc.rustBitcoinError && !doc.txSanityError && !doc.inputConflicts?.length);
  const field = doc.globals.find(pair => pair.type === 9);
  let embedded;
  if (field) {
    check(field.key === "09");
    // BIP322 specifies UTF-8. Preserve BOM bytes as part of the message.
    embedded = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(hex.decode(field.value));
    check(!message || embedded === message);
  }
  return { doc, embedded };
}

function txLayout(tx) {
  return {
    version: tx.version, locktime: tx.locktime,
    inputs: tx.inputs.map(i => ({ txid: hex.encode(i.txid.slice().reverse()), vout: i.vout, sequence: i.sequence, scriptSig: "" })),
    outputs: tx.outputs.map(o => ({ value: String(o.amount), scriptPubKey: hex.encode(o.script) })),
  };
}

function relativeLock(version, sequence) {
  return version === 2 && !(sequence & 0x80000000) && (sequence & 0xffff) !== 0;
}

// Require resolved UTXOs, including the actual previous transaction for
// non-witness spends. A previous input may already carry that transaction.
function proofInputs(doc, challenge, result) {
  const previous = new Map(), seen = new Set();
  let total = 0n;
  const inputs = doc.inputs.map((pairs, i) => {
    const { txid, vout } = doc.tx.inputs[i], outpoint = txid + ":" + vout;
    check(!seen.has(outpoint) && !pairs.some(p => p.decodeError));
    seen.add(outpoint);
    const get = key => pairs.find(p => p.key === key)?.value;
    const scriptSig = hex.decode(get("07") ?? "");
    const stack = get("08") === undefined ? [] : witness(hex.decode(get("08")));
    check(scriptSig.length || stack.length);
    let claim = inputClaim(doc, i);
    if (get("00") !== undefined) {
      const prior = parseRawTx(hex.decode(get("00")));
      check(hex.encode(hash256(serializeTx(prior)).reverse()) === txid);
      previous.set(txid, prior.outputs);
    }
    if (!claim && previous.has(txid)) {
      const output = previous.get(txid)[vout];
      check(output && get("01") === undefined);
      claim = { value: output.amount, scriptPubKey: output.script };
    }
    if (!i) {
      if (get("00") !== undefined || get("01") !== undefined)
        check(claim?.value === 0n && eqBytes(claim.scriptPubKey, challenge));
      claim = { value: 0n, scriptPubKey: challenge };
    } else {
      check(claim && (previous.has(txid) || stack.length));
      total += claim.value;
      check(total <= 2100000000000000n);
      const entry = { outpoint, sats: String(claim.value) };
      // Only the challenge input contributes S. Later locks are advisory.
      const { sequence } = doc.tx.inputs[i];
      if (relativeLock(doc.tx.version, sequence)) entry.sequence = sequence;
      result.claims.push(entry);
    }
    return { claim, scriptSig, stack };
  });
  // A later input may supply evidence contradicting an earlier witness
  // claim. It cannot supply a missing earlier UTXO under BIP322.
  inputs.forEach(({ claim }, i) => {
    const { txid, vout } = doc.tx.inputs[i];
    if (!previous.has(txid)) return;
    const output = previous.get(txid)[vout];
    check(output && claim.value === output.amount && eqBytes(claim.scriptPubKey, output.script));
  });
  return inputs;
}

// Exact BIP322 delayed-key shape. Enforce MINIMALIF and CSV (BIP112)
// before checking the signature against the public key of the chosen arm.
function delayedKey(script, args, tx, index, keySize) {
  const ops = Script.decode(script);
  const [start, immediate, alternate, operand, csv, drop, delayed, end, sig] = ops;
  if (ops.length !== 9 || start !== "IF" || alternate !== "ELSE" ||
      csv !== "CHECKSEQUENCEVERIFY" || drop !== "DROP" || end !== "ENDIF" ||
      sig !== "CHECKSIG" || immediate?.length !== keySize || delayed?.length !== keySize ||
      !(immediate instanceof Uint8Array) || !(delayed instanceof Uint8Array)) throw unsupported;
  check(args.length === 2 && eqBytes(Script.encode(ops), script));
  // Validate the whole supported template, regardless of the selected arm.
  if (typeof operand !== "number" && !(operand instanceof Uint8Array)) throw unsupported;
  const delay = typeof operand === "number" ? operand : Number(ScriptNum(5, true).decode(operand));
  check(Number.isInteger(delay) && delay >= 0 && delay <= 0x7fffffff);
  check(delay > 16 || typeof operand === "number");
  const selector = args[1];
  if (selector.length) {
    check(selector.length === 1 && selector[0] === 1);
    return immediate;
  }
  const sequence = tx.inputs[index].sequence;
  check(tx.version >= 2 && !(sequence & 0x80000000));
  check((delay & 0x400000) === (sequence & 0x400000) && (delay & 0xffff) <= (sequence & 0xffff));
  return delayed;
}

// Route the exact witness and claimed output through the Inspector's
// rust-bitcoin control-block check. Its trace proves inclusion and parity,
// while the BIP342 digest below independently binds the executed leaf.
function tapLeaf(tx, index, claim, stack) {
  const control = stack.at(-1);
  if (control[0] === 0x50) throw unsupported; // annex
  check(control.length >= 33 && control.length <= 4129 && (control.length - 33) % 32 === 0);
  if ((control[0] & 0xfe) !== 0xc0) throw unsupported;
  const amount = new Uint8Array(8);
  new DataView(amount.buffer).setBigUint64(0, claim.value, true);
  const inputs = tx.inputs.map((_, i) => i === index ? [
    { key: "01", value: hex.encode(amount) + "22" + hex.encode(claim.scriptPubKey) },
    { key: "08", value: hex.encode(RawWitness.encode(stack)) },
  ] : []);
  const bytes = psbtBuildBytes({ tx, inputs, globals: [], outputs: [[]] });
  const doc = psbtInspectDoc(bytes, { taprootCommitments: true });
  const trace = doc.taprootCommitments?.find(item => item.input === index);
  check(trace?.verified === true && trace.leafHash?.length === 64);
  return hex.decode(trace.leafHash);
}

function strictEcdsaDer(sig) {
  check(sig.at(-1) === 1 && sig.length <= 73);
  const der = sig.slice(0, -1);
  check(eqBytes(secp.Signature.fromBytes(der, "der").toBytes("der"), der));
  return der;
}

function verifyInput(ctx, index, { claim, scriptSig, stack }) {
  let script = claim.scriptPubKey;
  let program = canonicalProgram(script);
  const pushes = Script.decode(scriptSig).map(item => item === 0 ? empty : item);
  check(pushes.every(item => item instanceof Uint8Array && item.length <= 520));
  check(eqBytes(Script.encode(pushes.map(item => item.length ? item : 0)), scriptSig));
  const wrapped = program.type === "sh";
  if (wrapped) {
    script = pushes.pop();
    check(script && eqBytes(hash160(script), program.hash));
    program = canonicalProgram(script);
    if (!["wsh", "wpkh", "ms", "pkh", "pk"].includes(program.type)) throw unsupported;
  }
  const segwit = ["wsh", "wpkh", "tr"].includes(program.type);
  if (segwit) check(!pushes.length);
  if (program.type === "tr") {
    check(stack.length);
    let key = program.pubkey, extension = null;
    if (stack.length > 1) {
      if (stack.length !== 4) throw unsupported;
      extension = { leafHash: tapLeaf(ctx.tx, index, claim, stack) };
      key = delayedKey(stack[2], stack.slice(0, 2), ctx.tx, index, 32);
    }
    const sig = stack[0];
    check(sig.length === 64 || (sig.length === 65 && sig[64] === 1));
    const digest = bip341Digest(ctx.tap, index, sig[64] ?? 0, extension);
    check(digest && secp.schnorr.verify(sig.slice(0, 64), digest, key));
    return;
  }
  if (program.type === "wsh") {
    script = stack.pop();
    check(script && script.length <= 10000 && eqBytes(sha256(script), program.hash));
    if (script[0] === 0x63) {
      const key = delayedKey(script, stack, ctx.tx, index, 33);
      const der = strictEcdsaDer(stack[0]);
      const digest = bip143AllDigest(ctx.raw, index, script, claim.value);
      check(digest && secp.verify(der, digest, key, { prehash: false, format: "der", lowS: true }));
      return;
    }
    program = canonicalProgram(script);
    if (!["ms", "pkh", "pk"].includes(program.type)) throw unsupported;
  } else if (program.type === "wpkh") {
    program = { type: "pkh", hash: program.hash };
    script = OutScript.encode(program);
  }
  if (!["ms", "pkh", "pk"].includes(program.type)) throw unsupported;
  check(eqBytes(OutScript.encode(program), script));
  if (!segwit) check(!stack.length);
  const args = segwit ? stack : pushes;
  let keys;
  if (program.type === "ms") {
    check(args.length === program.m + 1 && args.shift().length === 0);
    keys = program.pubkeys;
  } else if (program.type === "pkh") {
    check(args.length === 2 && eqBytes(hash160(args[1]), program.hash));
    keys = [args.pop()];
  } else {
    check(args.length === 1);
    keys = [program.pubkey];
  }
  const digest = segwit ? bip143AllDigest(ctx.raw, index, script, claim.value) :
    legacyAllDigest(ctx.tx, index, script, args[0]);
  check(digest);
  let k = 0;
  for (const sig of args) {
    const der = strictEcdsaDer(sig);
    for (;;) {
      const key = keys[k++];
      check(key && (key.length === 33 || (!segwit && key.length === 65 && key[0] === 4)));
      if (--ctx.budget < 0) throw unsupported;
      if (secp.verify(der, digest, key, { prehash: false, format: "der", lowS: true })) break;
    }
  }
}

export function verifyBip322(message, address, signature) {
  const prefix = /^(smp|ful|pof)/.exec(signature)?.[1];
  const result = { state: "invalid", prefix: prefix || "smp", message_hash: null, claims: [] };
  try {
    check(typeof message === "string" && message.length <= 65536 && signature.length <= 350000);
    // In Unicode mode only unpaired surrogates match. TextEncoder would replace them.
    check(!/[\ud800-\udfff]/u.test(message));
    if (/^(?:smp|ful|pof)[:/]/.test(signature) || /^[a-z]{3}\//.test(signature)) {
      result.prefix = "unknown";
      return result;
    }
    const text = signature.slice(prefix?.length ?? 0);
    const bytes = Uint8Array.from(atob(text), c => c.charCodeAt(0));
    check(bytes.length && base64.encode(bytes) === text);
    const script = challengeScript(address);
    const type = OutScript.decode(script).type;
    result.challenge_type = "p2" + type;
    if (!prefix && bytes.length === 65 && type === "pkh") {
      result.prefix = "legacy";
      legacy(utf8.encode(message), script, bytes);
      result.state = "valid";
      return result;
    }
    const { doc, embedded } = prefix === "pof" ? proofDoc(bytes, message) : {};
    const exactMessage = embedded ?? message;
    const missingMessage = doc && embedded === undefined && !message;
    const outsideMessagePolicy = doc && !missingMessage && !proofMessage(exactMessage);
    if (embedded !== undefined && !outsideMessagePolicy) result.embedded = embedded;
    let txid;
    if (!missingMessage) {
      const hash = taggedHash("BIP0322-signed-message", utf8.encode(exactMessage));
      result.message_hash = hex.encode(hash);
      const spend = serializeTx({
        version: 0, locktime: 0,
        inputs: [{ txid: new Uint8Array(32), vout: 0xffffffff, sequence: 0, scriptSig: concatBytes([Uint8Array.of(0, 32), hash]) }],
        outputs: [{ amount: 0n, script }],
      });
      txid = hex.encode(hash256(spend).reverse());
    }
    const full = prefix === "ful" ? parseRawTx(bytes) : null;
    const tx = doc?.tx ?? (full ? txLayout(full) : {
      version: 0, locktime: 0, inputs: [{ txid, vout: 0, sequence: 0, scriptSig: "" }],
      outputs: [{ value: "0", scriptPubKey: "6a" }],
    });
    check(tx.inputs[0]?.vout === 0 && tx.inputs.length <= 64);
    if (!missingMessage) check(tx.inputs[0].txid === txid);
    check(tx.outputs.length === 1 && tx.outputs[0].scriptPubKey === "6a" && BigInt(tx.outputs[0].value) === 0n);
    if (!doc) check(tx.inputs.length === 1);
    if (!full && !doc) {
      if (type === "unknown" && script[0] >= 0x51 && script[0] <= 0x60) throw unsupported;
      check(["tr", "wpkh", "wsh"].includes(type));
    }
    const inputs = doc ? proofInputs(doc, script, result) : [{
      claim: { value: 0n, scriptPubKey: script },
      scriptSig: full?.inputs[0].scriptSig ?? empty, stack: full?.inputs[0].witness ?? witness(bytes),
    }];
    const future = ![0, 2].includes(tx.version);
    // Do not interpret an unknown full transaction. For a PSBT, also
    // reject inconsistent claims/signatures before reporting an upgrade.
    if (full && future) throw unsupported;
    const ctx = { tx, raw: serializeDocTx(tx, () => empty), tap: bip341Shared(tx, inputs.map(i => i.claim)), budget: 256 };
    inputs.forEach((input, i) => verifyInput(ctx, i, input));
    // A missing message prevents checking its commitment. Check the
    // transaction and available signatures before reporting that limitation.
    if (missingMessage || outsideMessagePolicy) {
      result.error = missingMessage ? "MESSAGE_REQUIRED" : "ASCII";
      throw unsupported;
    }
    if (future) throw unsupported;
    const T = tx.locktime, S = tx.inputs[0].sequence;
    const active = (T !== 0 && tx.inputs.some(i => i.sequence !== 0xffffffff)) ||
      relativeLock(tx.version, S);
    result.time_locks = { T, S, active };
    result.state = active ? "inconclusive" : "valid";
  } catch (error) {
    result.claims = [];
    if (error === unsupported) result.state = "inconclusive";
  }
  return result;
}
