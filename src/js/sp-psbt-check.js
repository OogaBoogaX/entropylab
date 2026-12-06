// BIP375 silent-payment PSBT validation; no DOM, private keys, ECDH generation,
// or proof generation is used here.
// Contract: accept only well-formed PSBTv2 silent-payment data whose shares,
// proofs, inputs, and BIP352 scripts verify; refuse malformed or inconsistent
// data, and treat absent silent-payment output scripts solely as incomplete.
import {
  BIP352_K_MAX,
  NUMS_H,
  Point,
  bytesToHex,
  isP2pkh,
  isP2sh,
  isP2tr,
  isP2wpkh,
  parseWitnessHex,
  scalarFromBytes,
  serUint32,
  taggedHash,
} from "./bip352.js";
import { hash160 } from "./hashes.js";

const ORDER = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const OUTPUTS_NOT_COMPUTED = "outputs-not-computed";
const MAX_SAFE_BIGINT = BigInt(Number.MAX_SAFE_INTEGER);

const concatBytes = (...chunks) => {
  const out = new Uint8Array(chunks.reduce((total, chunk) => total + chunk.length, 0));
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.length;
  }
  return out;
};

const equalBytes = (a, b) => {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array) || a.length !== b.length) return false;
  let difference = 0;
  for (let i = 0; i < a.length; i++) difference |= a[i] ^ b[i];
  return difference === 0;
};

const compareBytes = (a, b) => {
  const length = Math.min(a.length, b.length);
  for (let i = 0; i < length; i++) {
    if (a[i] !== b[i]) return a[i] - b[i];
  }
  return a.length - b.length;
};

const bytesToBig = (bytes) => {
  let value = 0n;
  for (const byte of bytes) value = (value << 8n) | BigInt(byte);
  return value;
};

const readUint32LE = (bytes) => {
  if (!(bytes instanceof Uint8Array) || bytes.length !== 4) throw new Error("A 32-bit little-endian value must be 4 bytes.");
  return (bytes[0] + bytes[1] * 0x100 + bytes[2] * 0x10000 + bytes[3] * 0x1000000) >>> 0;
};

const pointFromCompressed = (bytes) => {
  if (!(bytes instanceof Uint8Array) || bytes.length !== 33 || (bytes[0] !== 2 && bytes[0] !== 3)) {
    throw new Error("A public key must be a 33-byte compressed secp256k1 point.");
  }
  return Point.fromBytes(bytes);
};

const compressedPointOrNull = (bytes) => {
  try {
    return pointFromCompressed(bytes);
  } catch {
    return null;
  }
};

const negatePoint = (point) => {
  const bytes = point.toBytes(true);
  bytes[0] = bytes[0] === 2 ? 3 : 2;
  return Point.fromBytes(bytes);
};

const multiplyPoint = (point, scalar) => {
  if (!point) return null;
  const reduced = scalar % ORDER;
  if (reduced === 0n) return null;
  try {
    return point.multiply(reduced);
  } catch {
    return null;
  }
};

const addPoints = (a, b) => {
  if (!a) return b;
  if (!b) return a;
  try {
    return a.add(b);
  } catch {
    return null;
  }
};

const sumPoints = (points) => {
  let sum = null;
  for (const point of points) {
    if (point) sum = addPoints(sum, point);
  }
  // Null is the point at infinity here. Do not stop after an intermediate
  // infinity: adding later points can produce a non-infinite final sum.
  return sum;
};

// BIP374 VerifyProof with the secp256k1 generator by default. G is also
// accepted because the published verification CSV exercises custom generators.
export function verifyDleqProof(input) {
  try {
    const { A, B, C, proof, message, G } = input || {};
    if (!(proof instanceof Uint8Array) || proof.length !== 64) return false;
    if (message !== undefined && (!(message instanceof Uint8Array) || message.length !== 32)) return false;
    const a = pointFromCompressed(A);
    const b = pointFromCompressed(B);
    const c = pointFromCompressed(C);
    const generator = G === undefined ? Point.BASE : pointFromCompressed(G);
    const e = bytesToBig(proof.slice(0, 32));
    const s = bytesToBig(proof.slice(32, 64));
    if (e >= ORDER || s >= ORDER) return false;

    const eA = multiplyPoint(a, e);
    const eC = multiplyPoint(c, e);
    const r1 = addPoints(multiplyPoint(generator, s), eA ? negatePoint(eA) : null);
    const r2 = addPoints(multiplyPoint(b, s), eC ? negatePoint(eC) : null);
    if (!r1 || !r2) return false;

    const challenge = taggedHash(
      "BIP0374/challenge",
      a.toBytes(true),
      b.toBytes(true),
      c.toBytes(true),
      generator.toBytes(true),
      r1.toBytes(true),
      r2.toBytes(true),
      message === undefined ? new Uint8Array() : message,
    );
    return e === bytesToBig(challenge) % ORDER;
  } catch {
    return false;
  }
}

const readBytes = (bytes, state, length, what) => {
  if (!Number.isSafeInteger(length) || length < 0 || length > bytes.length - state.offset) {
    throw new Error(`${what} is truncated or larger than the remaining bytes.`);
  }
  const result = bytes.slice(state.offset, state.offset + length);
  state.offset += length;
  return result;
};

const readCompactSize = (bytes, state, what = "CompactSize") => {
  const first = readBytes(bytes, state, 1, what)[0];
  if (first < 0xfd) return first;
  const width = first === 0xfd ? 2 : first === 0xfe ? 4 : 8;
  const raw = readBytes(bytes, state, width, what);
  let value = 0n;
  for (let i = 0; i < width; i++) value |= BigInt(raw[i]) << (8n * BigInt(i));
  const minimum = first === 0xfd ? 0xfdn : first === 0xfe ? 0x10000n : 0x100000000n;
  if (value < minimum) throw new Error(`${what} is not minimally encoded.`);
  if (value > MAX_SAFE_BIGINT) throw new Error(`${what} is too large.`);
  return Number(value);
};

const readSingleton = (map, type, what) => {
  const fields = map.filter((entry) => entry.type === type);
  if (!fields.length) return null;
  if (fields.length !== 1 || fields[0].keyData.length !== 0) throw new Error(`${what} must occur once with empty key data.`);
  return fields[0].value;
};

const readMap = (bytes, state) => {
  const entries = [];
  const seen = new Set();
  for (;;) {
    if (state.offset >= bytes.length) throw new Error("PSBT map is truncated before its separator.");
    const keyLength = readCompactSize(bytes, state, "PSBT key length");
    if (keyLength === 0) return entries;
    const key = readBytes(bytes, state, keyLength, "PSBT key");
    const keyState = { offset: 0 };
    const type = readCompactSize(key, keyState, "PSBT key type");
    const keyData = key.slice(keyState.offset);
    const encoded = bytesToHex(key);
    if (seen.has(encoded)) throw new Error("Duplicate PSBT key.");
    seen.add(encoded);
    const valueLength = readCompactSize(bytes, state, "PSBT value length");
    const value = readBytes(bytes, state, valueLength, "PSBT value");
    entries.push({ type, keyData, value });
  }
};

const readCompactSizeValue = (value, what) => {
  const state = { offset: 0 };
  const result = readCompactSize(value, state, what);
  if (state.offset !== value.length) throw new Error(`${what} has trailing bytes.`);
  return result;
};

// Enough transaction parsing for v0 input counts/outpoints and for looking up
// an output in PSBT_IN_NON_WITNESS_UTXO. Witness serialization is accepted for
// non-witness UTXOs; every byte is still consumed and checked.
const parseTransaction = (bytes) => {
  const state = { offset: 0 };
  readBytes(bytes, state, 4, "Transaction version");
  let segwit = false;
  if (state.offset + 1 < bytes.length && bytes[state.offset] === 0 && bytes[state.offset + 1] !== 0) {
    if (bytes[state.offset + 1] !== 1) throw new Error("Unsupported transaction witness flag.");
    segwit = true;
    state.offset += 2;
  }
  const inputCount = readCompactSize(bytes, state, "Transaction input count");
  if (inputCount > Math.floor((bytes.length - state.offset) / 41)) {
    throw new Error("Transaction input count exceeds the remaining bytes.");
  }
  const inputs = [];
  for (let i = 0; i < inputCount; i++) {
    const outpoint = readBytes(bytes, state, 36, "Transaction outpoint");
    const scriptLength = readCompactSize(bytes, state, "Transaction scriptSig length");
    readBytes(bytes, state, scriptLength, "Transaction scriptSig");
    readBytes(bytes, state, 4, "Transaction sequence");
    inputs.push({ outpoint, vout: readUint32LE(outpoint.slice(32, 36)) });
  }
  const outputCount = readCompactSize(bytes, state, "Transaction output count");
  if (outputCount > Math.floor((bytes.length - state.offset) / 9)) {
    throw new Error("Transaction output count exceeds the remaining bytes.");
  }
  const outputs = [];
  for (let i = 0; i < outputCount; i++) {
    const value = readBytes(bytes, state, 8, "Transaction output amount");
    const scriptLength = readCompactSize(bytes, state, "Transaction output script length");
    const script = readBytes(bytes, state, scriptLength, "Transaction output script");
    outputs.push({ value, script });
  }
  if (segwit) {
    for (let i = 0; i < inputCount; i++) {
      const itemCount = readCompactSize(bytes, state, "Transaction witness item count");
      if (itemCount > bytes.length - state.offset) throw new Error("Transaction witness count exceeds the remaining bytes.");
      for (let j = 0; j < itemCount; j++) {
        const itemLength = readCompactSize(bytes, state, "Transaction witness item length");
        readBytes(bytes, state, itemLength, "Transaction witness item");
      }
    }
  }
  readBytes(bytes, state, 4, "Transaction locktime");
  if (state.offset !== bytes.length) throw new Error("Transaction has trailing bytes.");
  return { inputs, outputs };
};

const readPsbt = (bytes) => {
  if (!(bytes instanceof Uint8Array)) throw new Error("PSBT must be a Uint8Array.");
  const magic = Uint8Array.of(0x70, 0x73, 0x62, 0x74, 0xff);
  if (bytes.length < magic.length || !equalBytes(bytes.slice(0, 5), magic)) throw new Error("Invalid PSBT magic.");
  const state = { offset: 5 };
  const globals = readMap(bytes, state);
  const versionValue = readSingleton(globals, 0xfb, "PSBT_GLOBAL_VERSION");
  if (versionValue !== null && versionValue.length !== 4) throw new Error("PSBT_GLOBAL_VERSION must be 4 bytes.");
  const version = versionValue === null ? 0 : readUint32LE(versionValue);
  const unsignedValue = readSingleton(globals, 0x00, "PSBT_GLOBAL_UNSIGNED_TX");
  let unsignedTx = null;
  let inputCount;
  let outputCount;
  let outpoints;
  if (version === 0) {
    if (unsignedValue === null) throw new Error("A v0 PSBT is missing its unsigned transaction.");
    unsignedTx = parseTransaction(unsignedValue);
    inputCount = unsignedTx.inputs.length;
    outputCount = unsignedTx.outputs.length;
    outpoints = unsignedTx.inputs.map((input) => ({ raw: input.outpoint, vout: input.vout }));
  } else if (version === 2) {
    if (unsignedValue !== null) throw new Error("A v2 PSBT must not contain PSBT_GLOBAL_UNSIGNED_TX.");
    const inputCountValue = readSingleton(globals, 0x04, "PSBT_GLOBAL_INPUT_COUNT");
    const outputCountValue = readSingleton(globals, 0x05, "PSBT_GLOBAL_OUTPUT_COUNT");
    if (inputCountValue === null || outputCountValue === null) throw new Error("A v2 PSBT is missing its input or output count.");
    inputCount = readCompactSizeValue(inputCountValue, "PSBT_GLOBAL_INPUT_COUNT");
    outputCount = readCompactSizeValue(outputCountValue, "PSBT_GLOBAL_OUTPUT_COUNT");
  } else {
    throw new Error(`Unsupported PSBT version ${version}.`);
  }

  const remaining = bytes.length - state.offset;
  if (inputCount > remaining || outputCount > remaining - inputCount) {
    throw new Error("PSBT map counts exceed the remaining bytes.");
  }
  const inputs = [];
  const outputs = [];
  for (let i = 0; i < inputCount; i++) inputs.push(readMap(bytes, state));
  for (let i = 0; i < outputCount; i++) outputs.push(readMap(bytes, state));
  if (state.offset !== bytes.length) throw new Error("PSBT has trailing bytes.");

  if (version === 2) {
    outpoints = inputs.map((map) => {
      const txid = readSingleton(map, 0x0e, "PSBT_IN_PREVIOUS_TXID");
      const index = readSingleton(map, 0x0f, "PSBT_IN_OUTPUT_INDEX");
      if (txid === null || txid.length !== 32) throw new Error("PSBT_IN_PREVIOUS_TXID must be 32 bytes.");
      if (index === null || index.length !== 4) throw new Error("PSBT_IN_OUTPUT_INDEX must be 4 bytes.");
      return { raw: concatBytes(txid, index), vout: readUint32LE(index) };
    });
  }
  return { version, globals, inputs, outputs, outpoints, unsignedTx };
};

export function readPsbtMaps(bytes) {
  const { version, globals, inputs, outputs } = readPsbt(bytes);
  return { version, globals, inputs, outputs };
}

const isFutureWitnessProgram = (script) => script.length >= 4 && script.length <= 42
  && script[0] >= 0x52 && script[0] <= 0x60
  && script[1] >= 2 && script[1] <= 40 && script[1] === script.length - 2;

// Push-only script parsing is needed for a finalized P2SH redeem push and for
// locating finalized ECDSA signatures. Non-push scripts return null.
const scriptPushes = (script) => {
  const pushes = [];
  let offset = 0;
  while (offset < script.length) {
    const opcode = script[offset++];
    if (opcode === 0x4f) {
      pushes.push(Uint8Array.of(0x81));
      continue;
    }
    if (opcode >= 0x51 && opcode <= 0x60) {
      pushes.push(Uint8Array.of(opcode - 0x50));
      continue;
    }
    let length;
    if (opcode === 0) length = 0;
    else if (opcode <= 0x4b) length = opcode;
    else if (opcode === 0x4c || opcode === 0x4d || opcode === 0x4e) {
      const width = opcode === 0x4c ? 1 : opcode === 0x4d ? 2 : 4;
      if (offset + width > script.length) return null;
      length = 0;
      for (let i = width - 1; i >= 0; i--) length = length * 256 + script[offset + i];
      offset += width;
    } else {
      return null;
    }
    if (length > script.length - offset) return null;
    pushes.push(script.slice(offset, offset + length));
    offset += length;
  }
  return pushes;
};

const prevoutScript = (psbt, index) => {
  const map = psbt.inputs[index];
  const witnessUtxo = readSingleton(map, 0x01, "PSBT_IN_WITNESS_UTXO");
  const nonWitnessUtxo = readSingleton(map, 0x00, "PSBT_IN_NON_WITNESS_UTXO");
  let nonWitnessScript = null;
  if (nonWitnessUtxo !== null) {
    const transaction = parseTransaction(nonWitnessUtxo);
    const vout = psbt.outpoints[index].vout;
    if (vout >= transaction.outputs.length) throw new Error("The non-witness UTXO has no output at this input's index.");
    nonWitnessScript = transaction.outputs[vout].script;
  }
  let witnessScript = null;
  if (witnessUtxo !== null) {
    if (witnessUtxo.length < 9) throw new Error("PSBT_IN_WITNESS_UTXO is truncated.");
    const state = { offset: 8 };
    const scriptLength = readCompactSize(witnessUtxo, state, "Witness UTXO script length");
    witnessScript = readBytes(witnessUtxo, state, scriptLength, "Witness UTXO script");
    if (state.offset !== witnessUtxo.length) throw new Error("PSBT_IN_WITNESS_UTXO has trailing bytes.");
  }
  if (witnessScript !== null && nonWitnessScript !== null && !equalBytes(witnessScript, nonWitnessScript)) {
    throw new Error("Witness and non-witness UTXOs disagree about the prevout script.");
  }
  return witnessScript !== null ? witnessScript : nonWitnessScript;
};

const compactSizeBytes = (value) => {
  if (value < 0xfd) return Uint8Array.of(value);
  if (value <= 0xffff) {
    const out = new Uint8Array(3);
    out[0] = 0xfd;
    new DataView(out.buffer).setUint16(1, value, true);
    return out;
  }
  if (value <= 0xffffffff) {
    const out = new Uint8Array(5);
    out[0] = 0xfe;
    new DataView(out.buffer).setUint32(1, value, true);
    return out;
  }
  const out = new Uint8Array(9);
  out[0] = 0xff;
  let remaining = BigInt(value);
  for (let i = 1; i < out.length; i++) {
    out[i] = Number(remaining & 0xffn);
    remaining >>= 8n;
  }
  return out;
};

const verifyNumsControlBlock = (prevout, stack) => {
  const control = stack[stack.length - 1];
  const pathBytes = control.length - 33;
  if (pathBytes < 0 || pathBytes % 32 !== 0 || pathBytes / 32 > 128) {
    throw new Error("A NUMS taproot control block must be 33 + 32m bytes, with m at most 128.");
  }
  const script = stack[stack.length - 2];
  let root = taggedHash(
    "TapLeaf",
    Uint8Array.of(control[0] & 0xfe),
    compactSizeBytes(script.length),
    script,
  );
  for (let offset = 33; offset < control.length; offset += 32) {
    const node = control.slice(offset, offset + 32);
    const rootFirst = compareBytes(root, node) <= 0;
    root = taggedHash(
      "TapBranch",
      rootFirst ? root : node,
      rootFirst ? node : root,
    );
  }
  const internal = control.slice(1, 33);
  const tweak = bytesToBig(taggedHash("TapTweak", internal, root));
  if (tweak >= ORDER) throw new Error("The NUMS taproot tweak is out of range.");
  const internalPoint = pointFromCompressed(concatBytes(Uint8Array.of(2), internal));
  const outputPoint = tweak === 0n
    ? internalPoint
    : addPoints(internalPoint, Point.BASE.multiply(tweak));
  if (!outputPoint) throw new Error("The NUMS taproot output key is the point at infinity.");
  const output = outputPoint.toBytes(true);
  if (!equalBytes(output.slice(1), prevout.slice(2, 34)) || output[0] !== 2 + (control[0] & 1)) {
    throw new Error("A NUMS taproot control block does not commit to its prevout output key.");
  }
};

const analyzeInput = (psbt, index) => {
  const map = psbt.inputs[index];
  const finalWitnessValue = readSingleton(map, 0x08, "PSBT_IN_FINAL_SCRIPTWITNESS");
  const finalScriptSigValue = readSingleton(map, 0x07, "PSBT_IN_FINAL_SCRIPTSIG");
  const finalWitness = finalWitnessValue === null ? [] : parseWitnessHex(bytesToHex(finalWitnessValue));
  const finalScriptSig = finalScriptSigValue === null ? new Uint8Array() : finalScriptSigValue;
  const prevout = prevoutScript(psbt, index);
  const info = {
    index,
    eligible: prevout === null ? null : false,
    key: null,
    prevout,
    future: false,
    isTaproot: false,
    isWpkh: false,
    finalWitness,
    finalScriptSig,
  };
  if (prevout === null) return info;
  if (isFutureWitnessProgram(prevout)) {
    info.future = true;
    return info;
  }

  const resolveHashKey = (keyHash, finalKey) => {
    info.eligible = true;
    if (finalKey !== null) {
      if (!equalBytes(hash160(finalKey), keyHash)) throw new Error("A finalized input key does not hash to its prevout key hash.");
      if (finalKey.length === 33) {
        info.key = pointFromCompressed(finalKey);
        return;
      }
      if (finalKey.length === 65) {
        info.eligible = false;
        return;
      }
      throw new Error("A finalized input key has an invalid encoding.");
    }
    let uncompressedMatch = false;
    for (const entry of map) {
      if (entry.type !== 0x06 && entry.type !== 0x02) continue;
      const candidate = entry.keyData;
      if (!equalBytes(hash160(candidate), keyHash)) continue;
      if (candidate.length === 33) {
        info.key = pointFromCompressed(candidate);
        return;
      }
      if (candidate.length === 65) uncompressedMatch = true;
    }
    if (uncompressedMatch) info.eligible = false;
  };

  if (isP2tr(prevout)) {
    info.isTaproot = true;
    const internal = readSingleton(map, 0x17, "PSBT_IN_TAP_INTERNAL_KEY");
    if (internal !== null && internal.length !== 32) throw new Error("PSBT_IN_TAP_INTERNAL_KEY must be 32 bytes.");
    const stack = finalWitness.slice();
    if (stack.length > 1 && stack[stack.length - 1].length && stack[stack.length - 1][0] === 0x50) stack.pop();
    if (stack.length > 1) {
      const control = stack[stack.length - 1];
      // A script-path spend with H as its internal key is expressly ineligible,
      // but only after the control block proves that H and this script/path
      // actually tweak to the prevout output key (BIP341). Otherwise a fake
      // script-path witness could hide a key-path-spendable input from ECDH.
      if (control.length >= 33 && equalBytes(control.slice(1, 33), NUMS_H)) {
        verifyNumsControlBlock(prevout, stack);
        return info;
      }
    }
    // A key-path spend cannot have a usable private key when H is the internal
    // key. Trust that exclusion only when H actually tweaks to the prevout;
    // otherwise an arbitrary P2TR input could escape ECDH coverage by carrying
    // a false NUMS internal-key field.
    if (internal !== null && equalBytes(internal, NUMS_H)) {
      const merkleRoot = readSingleton(map, 0x18, "PSBT_IN_TAP_MERKLE_ROOT");
      if (merkleRoot !== null && merkleRoot.length !== 32) throw new Error("PSBT_IN_TAP_MERKLE_ROOT must be 32 bytes.");
      const tweak = bytesToBig(taggedHash("TapTweak", internal, merkleRoot === null ? new Uint8Array() : merkleRoot));
      if (tweak >= ORDER) throw new Error("The NUMS taproot tweak is out of range.");
      const internalPoint = pointFromCompressed(concatBytes(Uint8Array.of(2), internal));
      const outputPoint = addPoints(internalPoint, multiplyPoint(Point.BASE, tweak));
      if (!outputPoint || !equalBytes(outputPoint.toBytes(true).slice(1), prevout.slice(2, 34))) {
        throw new Error("A NUMS taproot internal key does not tweak to its prevout output key.");
      }
      return info;
    }
    info.eligible = true;
    info.key = pointFromCompressed(concatBytes(Uint8Array.of(2), prevout.slice(2, 34)));
    return info;
  }

  if (isP2wpkh(prevout)) {
    info.isWpkh = true;
    resolveHashKey(prevout.slice(2, 22), finalWitness.length ? finalWitness[finalWitness.length - 1] : null);
    return info;
  }

  if (isP2pkh(prevout)) {
    const keyHash = prevout.slice(3, 23);
    if (finalScriptSig.length) {
      for (let i = finalScriptSig.length; i >= 33; i--) {
        const candidate = finalScriptSig.slice(i - 33, i);
        if (!equalBytes(hash160(candidate), keyHash)) continue;
        const point = compressedPointOrNull(candidate);
        if (point) {
          info.eligible = true;
          info.key = point;
          return info;
        }
      }
      for (let i = finalScriptSig.length; i >= 65; i--) {
        if (equalBytes(hash160(finalScriptSig.slice(i - 65, i)), keyHash)) return info;
      }
      throw new Error("A finalized P2PKH scriptSig does not reveal its prevout key.");
    }
    resolveHashKey(keyHash, null);
    return info;
  }

  if (isP2sh(prevout)) {
    let redeem = readSingleton(map, 0x04, "PSBT_IN_REDEEM_SCRIPT");
    if (redeem === null && finalScriptSig.length) {
      const pushes = scriptPushes(finalScriptSig);
      if (!pushes || !pushes.length) throw new Error("A finalized P2SH scriptSig is not push-only.");
      redeem = pushes[pushes.length - 1];
    }
    if (redeem === null) {
      info.eligible = null;
      return info;
    }
    if (!equalBytes(hash160(redeem), prevout.slice(2, 22))) {
      throw new Error("The redeem script does not hash to its P2SH prevout.");
    }
    if (isP2wpkh(redeem)) {
      info.isWpkh = true;
      resolveHashKey(redeem.slice(2, 22), finalWitness.length ? finalWitness[finalWitness.length - 1] : null);
    }
    return info;
  }
  return info;
};

const looksLikeEcdsaSignature = (bytes) => bytes.length >= 9 && bytes[0] === 0x30 && bytes[1] === bytes.length - 3;

const checkSighash = (psbt, info, fail) => {
  const bad = (message) => fail("sighash-not-all", message, { input: info.index });
  const map = psbt.inputs[info.index];
  const sighashValue = readSingleton(map, 0x03, "PSBT_IN_SIGHASH_TYPE");
  if (sighashValue !== null) {
    if (sighashValue.length !== 4) bad("PSBT_IN_SIGHASH_TYPE must be a four-byte sighash type.");
    else {
      const sighash = readUint32LE(sighashValue);
      // BIP375 requires ALL. BIP340's DEFAULT is the taproot ALL sighash;
      // it is not an ECDSA sighash and is not accepted for other inputs.
      if (sighash !== 1 && !(sighash === 0 && info.isTaproot)) bad("A silent-payment input has a sighash other than SIGHASH_ALL.");
    }
  }

  const checkEcdsa = (signature) => {
    if (!looksLikeEcdsaSignature(signature)) {
      bad("An ECDSA signature is malformed.");
      return;
    }
    if (signature[signature.length - 1] !== 1) bad("An ECDSA signature does not use SIGHASH_ALL.");
  };
  const checkTaproot = (signature) => {
    if (signature.length === 64) return; // SIGHASH_DEFAULT.
    if (signature.length !== 65) {
      bad("A taproot signature has an invalid length.");
      return;
    }
    if (signature[64] !== 1) bad("A taproot signature does not use SIGHASH_ALL or SIGHASH_DEFAULT.");
  };

  for (const entry of map) {
    if (entry.type === 0x02) checkEcdsa(entry.value);
    if (entry.type === 0x13 || entry.type === 0x14) checkTaproot(entry.value);
  }

  if (info.finalWitness.length && info.isWpkh) checkEcdsa(info.finalWitness[0]);
  if (info.finalWitness.length && info.isTaproot) {
    const stack = info.finalWitness.slice();
    if (stack.length > 1 && stack[stack.length - 1].length && stack[stack.length - 1][0] === 0x50) stack.pop();
    if (stack.length === 1) checkTaproot(stack[0]);
    // In a script-path witness, 64-byte items are DEFAULT signatures or data;
    // a 65-byte item commits to an explicit sighash and can be checked.
    if (stack.length > 2) {
      for (const item of stack.slice(0, -2)) if (item.length === 65) checkTaproot(item);
    }
  }

  if (info.finalScriptSig.length && info.prevout && (isP2pkh(info.prevout) || isP2sh(info.prevout))) {
    const pushes = scriptPushes(info.finalScriptSig);
    if (pushes) for (const push of pushes) if (looksLikeEcdsaSignature(push)) checkEcdsa(push);
  }
};

const invalid = (code, message, where = {}) => {
  const error = new Error(message);
  error.code = code;
  error.where = where;
  throw error;
};

const readSpFieldMaps = (map, where = {}) => {
  const shares = new Map();
  const proofs = new Map();
  for (const entry of map) {
    const isShare = entry.type === 0x1d || entry.type === 0x07;
    const isProof = entry.type === 0x1e || entry.type === 0x08;
    // Global types 0x07/0x08 and input types 0x1d/0x1e are disjoint in the
    // maps passed here; explicitly select by the expected map kind below.
    if (!isShare && !isProof) continue;
    if (entry.keyData.length !== 33) invalid("invalid-sp-field", "An SP ECDH share or DLEQ key must contain a 33-byte scan key.", where);
    pointFromCompressed(entry.keyData);
    const scanHex = bytesToHex(entry.keyData);
    if (isShare) {
      if (entry.value.length !== 33) invalid("invalid-sp-field", "An SP ECDH share must be 33 bytes.", where);
      shares.set(scanHex, {
        scan: entry.keyData,
        value: entry.value,
        point: pointFromCompressed(entry.value),
      });
    } else {
      if (entry.value.length !== 64) invalid("invalid-sp-field", "An SP DLEQ proof must be 64 bytes.", where);
      proofs.set(scanHex, entry.value);
    }
  }
  return { shares, proofs };
};

const checkPsbt = (bytes) => {
  const psbt = readPsbt(bytes);
  const applies = psbt.globals.some((entry) => entry.type === 0x07 || entry.type === 0x08)
    || psbt.inputs.some((map) => map.some((entry) => entry.type === 0x1d || entry.type === 0x1e))
    || psbt.outputs.some((map) => map.some((entry) => entry.type === 0x09 || entry.type === 0x0a));
  if (!applies) return { applies: false, overall: "ok", outputs: [], problems: [] };

  const problems = [];
  const outputs = [];
  const spOutputs = [];
  let failed = false;
  let incomplete = false;
  const fail = (code, message, where = {}) => {
    failed = true;
    problems.push({ code, message, ...where });
  };
  const finish = () => ({
    applies: true,
    overall: failed ? "fail" : incomplete ? "incomplete" : "ok",
    outputs,
    problems,
  });

  if (psbt.version === 0) fail("sp-field-in-v0", "BIP375 fields are excluded from PSBTv0.");

  for (const [index, map] of psbt.outputs.entries()) {
    const infoValue = readSingleton(map, 0x09, "PSBT_OUT_SP_V0_INFO");
    const labelValue = readSingleton(map, 0x0a, "PSBT_OUT_SP_V0_LABEL");
    let actualScript = readSingleton(map, 0x04, "PSBT_OUT_SCRIPT");
    if (actualScript === null && psbt.version === 0) actualScript = psbt.unsignedTx.outputs[index].script;
    if (labelValue !== null && labelValue.length !== 4) {
      invalid("invalid-sp-field", "PSBT_OUT_SP_V0_LABEL must be four bytes.", { output: index });
    }
    if (infoValue === null) {
      if (labelValue !== null) fail("label-without-sp-info", "PSBT_OUT_SP_V0_LABEL requires PSBT_OUT_SP_V0_INFO.", { output: index });
      if (psbt.version === 2 && actualScript === null) {
        fail("missing-output-script", "A non-silent-payment v2 output is missing PSBT_OUT_SCRIPT.", { output: index });
      }
      continue;
    }
    if (infoValue.length !== 66) invalid("invalid-sp-field", "PSBT_OUT_SP_V0_INFO must be 66 bytes.", { output: index });
    const scan = infoValue.slice(0, 33);
    const spend = infoValue.slice(33, 66);
    const scanPoint = pointFromCompressed(scan);
    const spendPoint = pointFromCompressed(spend);
    const entry = {
      index,
      scanKey: bytesToHex(scan),
      spendKey: bytesToHex(spend),
      label: labelValue === null ? null : readUint32LE(labelValue),
      expectedScript: null,
      actualScript: actualScript === null ? null : bytesToHex(actualScript),
      matches: null,
    };
    outputs.push(entry);
    spOutputs.push({
      entry,
      index,
      scan,
      spend,
      scanPoint,
      spendPoint,
      scanHex: bytesToHex(scan),
      actualScript,
    });
  }

  const txModifiable = readSingleton(psbt.globals, 0x06, "PSBT_GLOBAL_TX_MODIFIABLE");
  if (txModifiable !== null) {
    if (txModifiable.length !== 1) invalid("invalid-sp-field", "PSBT_GLOBAL_TX_MODIFIABLE must be one byte.");
    if (txModifiable[0] !== 0 && spOutputs.some((output) => output.actualScript !== null)) {
      fail("tx-modifiable", "PSBT_GLOBAL_TX_MODIFIABLE must be zero once an SP output script is set.");
    }
  }

  // No further BIP375 role is defined for v0. The exclusion above is already
  // a failure; do not accidentally validate it under v2 rules.
  if (psbt.version === 0) return finish();

  const globalSp = readSpFieldMaps(psbt.globals);
  const inputSp = psbt.inputs.map((map, input) => {
    const shares = new Map();
    const proofs = new Map();
    for (const entry of map) {
      if (entry.type !== 0x1d && entry.type !== 0x1e) continue;
      if (entry.keyData.length !== 33) invalid("invalid-sp-field", "An input SP key must contain a 33-byte scan key.", { input });
      pointFromCompressed(entry.keyData);
      const scanHex = bytesToHex(entry.keyData);
      if (entry.type === 0x1d) {
        if (entry.value.length !== 33) invalid("invalid-sp-field", "PSBT_IN_SP_ECDH_SHARE must be 33 bytes.", { input });
        shares.set(scanHex, { scan: entry.keyData, value: entry.value, point: pointFromCompressed(entry.value) });
      } else {
        if (entry.value.length !== 64) invalid("invalid-sp-field", "PSBT_IN_SP_DLEQ must be 64 bytes.", { input });
        proofs.set(scanHex, entry.value);
      }
    }
    return { shares, proofs };
  });

  const groups = new Map();
  for (const output of spOutputs) {
    let group = groups.get(output.scanHex);
    if (!group) {
      group = { scanHex: output.scanHex, scan: output.scan, outputs: [] };
      groups.set(output.scanHex, group);
    }
    group.outputs.push(output);
  }

  const pairingProblems = (sp, where = {}) => {
    for (const scanHex of sp.shares.keys()) {
      if (!sp.proofs.has(scanHex)) fail("missing-dleq-proof", "An ECDH share is missing its DLEQ proof.", where);
    }
    for (const scanHex of sp.proofs.keys()) {
      if (!sp.shares.has(scanHex)) fail("missing-ecdh-share", "A DLEQ proof has no matching ECDH share.", where);
    }
  };
  pairingProblems(globalSp);
  inputSp.forEach((sp, input) => pairingProblems(sp, { input }));

  const noteUnused = (sp, where = {}) => {
    for (const scanHex of new Set([...sp.shares.keys(), ...sp.proofs.keys()])) {
      if (!groups.has(scanHex)) fail("unused-ecdh-share", "An ECDH share or proof names a scan key no SP output uses.", where);
    }
  };
  noteUnused(globalSp);
  inputSp.forEach((sp, input) => noteUnused(sp, { input }));
  if (!groups.size) return finish();

  const infos = psbt.inputs.map((_, index) => analyzeInput(psbt, index));
  const signatureTypes = new Set([0x02, 0x07, 0x08, 0x13, 0x14]);
  const missingSpScript = spOutputs.some((output) => output.actualScript === null);
  for (const info of infos) {
    if (info.future) fail("future-segwit-input", "An input spends a SegWit version greater than one while SP outputs exist.", { input: info.index });
    // Partial/taproot signatures and finalization fields are all prohibited
    // until every SP output script has been computed.
    if (missingSpScript && psbt.inputs[info.index].some((entry) => signatureTypes.has(entry.type))) {
      fail("signed-before-sp-output", "An input is signed while a silent-payment output script is still missing.", { input: info.index });
    }
    checkSighash(psbt, info, fail);
  }

  let keySumAttempted = false;
  let keySumValue = null;
  let keySumError = null;
  const getKeySum = () => {
    if (keySumAttempted) return keySumValue;
    keySumAttempted = true;
    try {
      if (infos.some((info) => info.eligible === null)) throw new Error("An input's prevout or redeem script is unavailable, so eligibility cannot be determined.");
      const eligible = infos.filter((info) => info.eligible === true);
      if (!eligible.length) throw new Error("Silent-payment derivation needs at least one eligible input.");
      if (eligible.some((info) => !info.key)) throw new Error("An eligible input's public key is unavailable from its PSBT fields.");
      const A = sumPoints(eligible.map((info) => info.key));
      if (!A) throw new Error("The eligible input public-key sum is the point at infinity.");
      const smallest = psbt.outpoints.map((outpoint) => outpoint.raw).slice().sort(compareBytes)[0];
      const inputHash = scalarFromBytes(taggedHash("BIP0352/Inputs", smallest, A.toBytes(true)));
      keySumValue = { A, inputHash };
    } catch (error) {
      keySumError = error.message;
    }
    return keySumValue;
  };
  const requireKeySum = (where = {}) => {
    const value = getKeySum();
    if (!value) fail("input-key-unavailable", keySumError || "The eligible input key sum is unavailable.", where);
    return value;
  };

  for (const [scanHex, share] of globalSp.shares) {
    const proof = globalSp.proofs.get(scanHex);
    if (!proof || !groups.has(scanHex)) continue;
    const sum = requireKeySum();
    if (!sum) continue;
    if (!verifyDleqProof({ A: sum.A.toBytes(true), B: share.scan, C: share.value, proof })) {
      fail("invalid-dleq-proof", "The global DLEQ proof is invalid for its ECDH share.");
    }
  }

  for (const info of infos) {
    const sp = inputSp[info.index];
    for (const [scanHex, share] of sp.shares) {
      if (!groups.has(scanHex)) continue;
      // BIP375 derives from shares of eligible inputs only. Ignore shares on
      // other inputs instead of rejecting the PSBT; completePerInput below
      // still prevents those shares from satisfying ECDH coverage.
      if (info.eligible !== true) continue;
      const proof = sp.proofs.get(scanHex);
      if (!proof) continue;
      if (!info.key) {
        fail("input-key-unavailable", "The input public key needed to verify its DLEQ proof is unavailable.", { input: info.index });
        continue;
      }
      if (!verifyDleqProof({ A: info.key.toBytes(true), B: share.scan, C: share.value, proof })) {
        fail("invalid-dleq-proof", "A per-input DLEQ proof is invalid for its ECDH share.", { input: info.index });
      }
    }
  }

  for (const [scanHex, group] of groups) {
    if (group.outputs.length > BIP352_K_MAX) {
      fail("sp-output-limit", "A scan-key group exceeds BIP352 K_max.", { output: group.outputs[0].index });
      continue;
    }
    const globalShare = globalSp.shares.get(scanHex);
    const eligible = infos.filter((info) => info.eligible === true);
    const perInputShares = [];
    for (const info of eligible) {
      const share = inputSp[info.index].shares.get(scanHex);
      if (share) perInputShares.push(share.point);
    }
    const completePerInput = !infos.some((info) => info.eligible === null)
      && eligible.length > 0
      && eligible.every((info) => info.key)
      && perInputShares.length === eligible.length;
    const needsScript = group.outputs.some((output) => output.actualScript !== null);

    // BIP375 expressly permits global and per-input shares together, including
    // for one scan key. The global share wins for derivation; without one,
    // every eligible input must contribute before a script may be computed.
    if (!globalShare && needsScript && !completePerInput) {
      fail("missing-ecdh-share", "A computed SP output lacks complete ECDH coverage for its scan key.", { output: group.outputs[0].index });
    }
    if (!globalShare && !completePerInput) continue;

    const sum = requireKeySum({ output: group.outputs[0].index });
    if (!sum) continue;
    const sharePoint = globalShare ? globalShare.point : sumPoints(perInputShares);
    if (!sharePoint) {
      fail("missing-ecdh-share", "The ECDH share sum is the point at infinity.", { output: group.outputs[0].index });
      continue;
    }
    const sharedSecret = multiplyPoint(sharePoint, sum.inputHash);
    if (!sharedSecret) {
      fail("output-derivation-failed", "The BIP352 shared secret could not be computed.", { output: group.outputs[0].index });
      continue;
    }

    // BIP375 overrides output-index ordering: codes sharing a scan key are
    // sorted lexicographically (therefore by spend key here), and only an
    // identical scan/spend subgroup is ordered by output index.
    const ordered = group.outputs.slice().sort((a, b) => compareBytes(a.spend, b.spend) || a.index - b.index);
    for (const [k, output] of ordered.entries()) {
      const tweak = scalarFromBytes(taggedHash("BIP0352/SharedSecret", sharedSecret.toBytes(true), serUint32(k)));
      const tweaked = addPoints(output.spendPoint, Point.BASE.multiply(tweak));
      if (!tweaked) {
        fail("output-derivation-failed", "A derived silent-payment output is the point at infinity.", { output: output.index });
        continue;
      }
      // BIP375 0.1.3 puts the labeled spend key B_m in SP_V0_INFO. The label
      // is change metadata; applying another BIP352 label tweak here would
      // contradict the BIP (and would require the scan private key).
      const expected = concatBytes(Uint8Array.of(0x51, 0x20), tweaked.toBytes(true).slice(1));
      output.entry.expectedScript = bytesToHex(expected);
      if (output.actualScript !== null) {
        output.entry.matches = equalBytes(expected, output.actualScript);
        if (!output.entry.matches) {
          fail("output-mismatch", "PSBT_OUT_SCRIPT does not match the derived silent-payment output.", { output: output.index });
        }
      }
    }
  }

  for (const output of spOutputs) {
    if (output.actualScript === null) {
      incomplete = true;
      problems.push({
        code: OUTPUTS_NOT_COMPUTED,
        message: "The silent-payment output script has not yet been computed.",
        output: output.index,
      });
    }
  }
  return finish();
};

export function checkSilentPaymentPsbt(bytes) {
  try {
    return checkPsbt(bytes);
  } catch (error) {
    const where = error && error.where ? error.where : {};
    return {
      applies: true,
      overall: "fail",
      outputs: [],
      problems: [{
        code: error && error.code ? error.code : "check-failed",
        message: error instanceof Error ? error.message : "Unexpected silent-payment PSBT validation failure.",
        ...where,
      }],
    };
  }
}
