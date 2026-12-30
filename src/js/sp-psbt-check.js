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
import { hash160, sha256 } from "./hashes.js";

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

const assertValidUncompressedKey = (key) => {
  // A SEC1 hybrid prefix's low bit must match the y-coordinate parity.
  if (!(key instanceof Uint8Array) || key.length !== 65
    || (key[0] !== 4 && key[0] !== 6 && key[0] !== 7)
    || (key[0] !== 4 && (key[0] & 1) !== (key[64] & 1))) {
    throw new Error("A 65-byte input key must be a valid uncompressed secp256k1 point.");
  }
  // Point.fromBytes validates the shared body under the uncompressed prefix.
  const uncompressed = Uint8Array.from(key);
  uncompressed[0] = 4;
  return Point.fromBytes(uncompressed);
};

// BIP174 permits a compressed or uncompressed SEC1 public key as the key
// data of PSBT_IN_PARTIAL_SIG and PSBT_IN_BIP32_DERIVATION; anything else,
// including a byte string of a permitted length that is not a curve point,
// is malformed.
const isValidSec1Key = (key) => {
  if (key.length === 33) return compressedPointOrNull(key) !== null;
  if (key.length === 65) {
    try {
      assertValidUncompressedKey(key);
      return true;
    } catch {
      return false;
    }
  }
  return false;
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
const parseTransaction = (bytes, { psbtUnsigned = false } = {}) => {
  const state = { offset: 0 };
  readBytes(bytes, state, 4, "Transaction version");
  let segwit = false;
  // BIP174 fixes the unsigned transaction to non-witness serialization. A
  // zero-input transaction can begin 00 01 (no inputs, one output), which is
  // not a segwit marker and flag in this context.
  if (!psbtUnsigned && state.offset + 1 < bytes.length && bytes[state.offset] === 0 && bytes[state.offset + 1] !== 0) {
    if (bytes[state.offset + 1] !== 1) throw new Error("Unsupported transaction witness flag.");
    segwit = true;
    state.offset += 2;
  }
  const bodyOffset = state.offset;
  const inputCount = readCompactSize(bytes, state, "Transaction input count");
  if (inputCount > Math.floor((bytes.length - state.offset) / 41)) {
    throw new Error("Transaction input count exceeds the remaining bytes.");
  }
  const inputs = [];
  for (let i = 0; i < inputCount; i++) {
    const outpoint = readBytes(bytes, state, 36, "Transaction outpoint");
    const scriptLength = readCompactSize(bytes, state, "Transaction scriptSig length");
    const scriptSig = readBytes(bytes, state, scriptLength, "Transaction scriptSig");
    if (psbtUnsigned && scriptSig.length) {
      throw new Error("PSBT_GLOBAL_UNSIGNED_TX must have an empty scriptSig for every input.");
    }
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
  const bodyEnd = state.offset;
  if (segwit) {
    let hasWitness = false;
    for (let i = 0; i < inputCount; i++) {
      const itemCount = readCompactSize(bytes, state, "Transaction witness item count");
      if (itemCount > bytes.length - state.offset) throw new Error("Transaction witness count exceeds the remaining bytes.");
      if (itemCount > 0) hasWitness = true;
      for (let j = 0; j < itemCount; j++) {
        const itemLength = readCompactSize(bytes, state, "Transaction witness item length");
        readBytes(bytes, state, itemLength, "Transaction witness item");
      }
    }
    // BIP144 requires the old serialization when every witness stack is empty.
    if (!hasWitness) {
      invalid("psbt-structure", "A transaction with only empty witness stacks has a superfluous witness record.");
    }
  }
  const locktimeOffset = state.offset;
  readBytes(bytes, state, 4, "Transaction locktime");
  if (state.offset !== bytes.length) {
    // Preserve the specific diagnosis when an actual marker/flag serialization
    // leaves its witness bytes behind under the required non-witness reading.
    if (psbtUnsigned && bytes.length > 5 && bytes[4] === 0 && bytes[5] !== 0) {
      throw new Error("PSBT_GLOBAL_UNSIGNED_TX must use non-witness serialization.");
    }
    throw new Error("Transaction has trailing bytes.");
  }
  // A txid commits to the serialization without marker, flag, or witness.
  // The resulting digest is already in the byte order used by an outpoint;
  // only its display representation is reversed.
  const nonWitnessBytes = segwit
    ? concatBytes(bytes.slice(0, 4), bytes.slice(bodyOffset, bodyEnd), bytes.slice(locktimeOffset, locktimeOffset + 4))
    : bytes;
  return { inputs, outputs, txid: sha256(sha256(nonWitnessBytes)) };
};

const readPsbt = (bytes, inspector = false) => {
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
    unsignedTx = parseTransaction(unsignedValue, { psbtUnsigned: true });
    inputCount = unsignedTx.inputs.length;
    outputCount = unsignedTx.outputs.length;
    outpoints = unsignedTx.inputs.map((input) => ({ raw: input.outpoint, vout: input.vout }));
  } else if (version === 2) {
    if (unsignedValue !== null) throw new Error("A v2 PSBT must not contain PSBT_GLOBAL_UNSIGNED_TX.");
    const txVersionValue = readSingleton(globals, 0x02, "PSBT_GLOBAL_TX_VERSION");
    if (txVersionValue === null || txVersionValue.length !== 4) throw new Error("PSBT_GLOBAL_TX_VERSION must be 4 bytes.");
    const inputCountValue = readSingleton(globals, 0x04, "PSBT_GLOBAL_INPUT_COUNT");
    const outputCountValue = readSingleton(globals, 0x05, "PSBT_GLOBAL_OUTPUT_COUNT");
    if (inputCountValue === null || outputCountValue === null) throw new Error("A v2 PSBT is missing its input or output count.");
    inputCount = readCompactSizeValue(inputCountValue, "PSBT_GLOBAL_INPUT_COUNT");
    outputCount = readCompactSizeValue(outputCountValue, "PSBT_GLOBAL_OUTPUT_COUNT");
  } else {
    throw new Error(`Unsupported PSBT version ${version}.`);
  }

  const remaining = bytes.length - state.offset;
  if (inspector && (inputCount > 256 || outputCount > 256)) invalid("inspection-limit", "Too many PSBT maps.");
  if (inputCount > remaining || outputCount > remaining - inputCount) {
    throw new Error("PSBT map counts exceed the remaining bytes.");
  }
  const inputs = [];
  const outputs = [];
  for (let i = 0; i < inputCount; i++) inputs.push(readMap(bytes, state));
  for (let i = 0; i < outputCount; i++) outputs.push(readMap(bytes, state));
  if (state.offset !== bytes.length) throw new Error("PSBT has trailing bytes.");

  if (version === 0) {
    const rejectV2Only = (map, types, what) => {
      if (map.some((entry) => types.includes(entry.type))) {
        throw new Error(`A v0 PSBT must not contain v2-only ${what} fields.`);
      }
    };
    rejectV2Only(globals, [0x02, 0x03, 0x04, 0x05, 0x06], "global");
    for (const map of inputs) {
      rejectV2Only(map, [0x0e, 0x0f, 0x10, 0x11, 0x12], "input");
    }
    for (const map of outputs) rejectV2Only(map, [0x03, 0x04], "output");
  }

  if (version === 2) {
    const fallbackLocktime = readSingleton(globals, 0x03, "PSBT_GLOBAL_FALLBACK_LOCKTIME");
    if (fallbackLocktime !== null && fallbackLocktime.length !== 4) {
      throw new Error("PSBT_GLOBAL_FALLBACK_LOCKTIME must be 4 bytes.");
    }
    let hasTimeOnly = false;
    let hasHeightOnly = false;
    for (const map of inputs) {
      let requiredTime = null;
      let requiredHeight = null;
      for (const [type, what] of [
        [0x10, "PSBT_IN_SEQUENCE"],
        [0x11, "PSBT_IN_REQUIRED_TIME_LOCKTIME"],
        [0x12, "PSBT_IN_REQUIRED_HEIGHT_LOCKTIME"],
      ]) {
        const value = readSingleton(map, type, what);
        if (value === null) continue;
        if (value.length !== 4) throw new Error(`${what} must be 4 bytes.`);
        if (type === 0x10) continue;
        const locktime = readUint32LE(value);
        if (type === 0x11) {
          if (locktime < 500000000) {
            throw new Error("PSBT_IN_REQUIRED_TIME_LOCKTIME must be at least 500000000.");
          }
          requiredTime = locktime;
        } else {
          if (locktime < 1 || locktime >= 500000000) {
            throw new Error("PSBT_IN_REQUIRED_HEIGHT_LOCKTIME must be between 1 and 499999999.");
          }
          requiredHeight = locktime;
        }
      }
      if (requiredTime !== null && requiredHeight === null) hasTimeOnly = true;
      if (requiredHeight !== null && requiredTime === null) hasHeightOnly = true;
    }
    if (hasTimeOnly && hasHeightOnly) {
      throw new Error("PSBT inputs require conflicting lock time types.");
    }
    for (const map of outputs) {
      const amount = readSingleton(map, 0x03, "PSBT_OUT_AMOUNT");
      if (amount === null || amount.length !== 8) throw new Error("PSBT_OUT_AMOUNT must be 8 bytes.");
      const script = readSingleton(map, 0x04, "PSBT_OUT_SCRIPT");
      const spInfo = readSingleton(map, 0x09, "PSBT_OUT_SP_V0_INFO");
      if (script === null && spInfo === null) {
        throw new Error("A v2 output must contain PSBT_OUT_SCRIPT or PSBT_OUT_SP_V0_INFO.");
      }
    }
    outpoints = inputs.map((map) => {
      const txid = readSingleton(map, 0x0e, "PSBT_IN_PREVIOUS_TXID");
      const index = readSingleton(map, 0x0f, "PSBT_IN_OUTPUT_INDEX");
      if (txid === null || txid.length !== 32) throw new Error("PSBT_IN_PREVIOUS_TXID must be 32 bytes.");
      if (index === null || index.length !== 4) throw new Error("PSBT_IN_OUTPUT_INDEX must be 4 bytes.");
      return { raw: concatBytes(txid, index), vout: readUint32LE(index) };
    });
  }
  const seenOutpoints = new Set();
  for (const outpoint of outpoints) {
    const key = bytesToHex(outpoint.raw);
    if (seenOutpoints.has(key)) throw new Error("Two inputs spend the same outpoint.");
    seenOutpoints.add(key);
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

const isNestedWitnessProgram = (script) => {
  const program = script.length >= 4 && script.length <= 42
    && (script[0] === 0x00 || (script[0] >= 0x51 && script[0] <= 0x60))
    && script[1] >= 2 && script[1] <= 40 && script[1] === script.length - 2;
  if (program && script[0] === 0x00 && script[1] !== 0x14 && script[1] !== 0x20) {
    throw new Error("A nested version-0 witness program must be 20 or 32 bytes.");
  }
  return program;
};

// BIP375 prohibits SegWit versions greater than 1. A P2SH-wrapped v1
// program is not native P2TR; it is ineligible, not a future-version spend.
const isNestedFutureWitnessProgram = (script) => isFutureWitnessProgram(script);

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
  let nonWitnessAmount = null;
  if (nonWitnessUtxo !== null) {
    const transaction = parseTransaction(nonWitnessUtxo);
    if (!equalBytes(transaction.txid, psbt.outpoints[index].raw.slice(0, 32))) {
      invalid("non-witness-utxo-mismatch", "The non-witness UTXO txid does not match this input's previous txid.", { input: index });
    }
    const vout = psbt.outpoints[index].vout;
    if (vout >= transaction.outputs.length) throw new Error("The non-witness UTXO has no output at this input's index.");
    nonWitnessScript = transaction.outputs[vout].script;
    nonWitnessAmount = transaction.outputs[vout].value;
  }
  let witnessScript = null;
  if (witnessUtxo !== null) {
    if (witnessUtxo.length < 9) throw new Error("PSBT_IN_WITNESS_UTXO is truncated.");
    const state = { offset: 8 };
    const scriptLength = readCompactSize(witnessUtxo, state, "Witness UTXO script length");
    witnessScript = readBytes(witnessUtxo, state, scriptLength, "Witness UTXO script");
    if (state.offset !== witnessUtxo.length) throw new Error("PSBT_IN_WITNESS_UTXO has trailing bytes.");
  }
  if (witnessScript !== null && nonWitnessScript !== null) {
    if (!equalBytes(witnessScript, nonWitnessScript)) {
      throw new Error("Witness and non-witness UTXOs disagree about the prevout script.");
    }
    if (!equalBytes(witnessUtxo.slice(0, 8), nonWitnessAmount)) {
      invalid("utxo-amount-mismatch", "Witness and non-witness UTXOs disagree about the prevout amount.", { input: index });
    }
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
  return root;
};

const analyzeInput = (psbt, index) => {
  const map = psbt.inputs[index];
  // BIP371 fixes every taproot input field's shape before a spend path is chosen.
  for (const entry of map) {
    if (entry.type === 0x06 && (entry.value.length < 4 || entry.value.length % 4 !== 0)) {
      throw new Error("PSBT_IN_BIP32_DERIVATION must be a 4-byte fingerprint and 4-byte path elements.");
    }
    if (entry.type === 0x02 && !isValidSec1Key(entry.keyData)) {
      throw new Error("PSBT_IN_PARTIAL_SIG key data must be a valid public key.");
    }
    if (entry.type === 0x06 && !isValidSec1Key(entry.keyData)) {
      throw new Error("PSBT_IN_BIP32_DERIVATION key data must be a valid public key.");
    }
    if (entry.type === 0x13) {
      if (entry.keyData.length !== 0) {
        throw new Error("PSBT_IN_TAP_KEY_SIG must have empty key data.");
      }
      if (entry.value.length !== 64 && entry.value.length !== 65) {
        throw new Error("PSBT_IN_TAP_KEY_SIG must be 64 or 65 bytes.");
      }
    }
    if (entry.type === 0x14) {
      if (entry.keyData.length !== 64) {
        throw new Error("PSBT_IN_TAP_SCRIPT_SIG key data must be exactly 64 bytes.");
      }
      if (!validXOnlyKey(entry.keyData.slice(0, 32))) {
        throw new Error("PSBT_IN_TAP_SCRIPT_SIG must be a valid x-only public key.");
      }
      if (entry.value.length !== 64 && entry.value.length !== 65) {
        throw new Error("PSBT_IN_TAP_SCRIPT_SIG must be 64 or 65 bytes.");
      }
    }
    if (entry.type === 0x15) {
      const pathBytes = entry.keyData.length - 33;
      if (!entry.value.length || pathBytes < 0 || pathBytes % 32 !== 0 || pathBytes / 32 > 128) {
        throw new Error("PSBT_IN_TAP_LEAF_SCRIPT must contain a valid control block, script, and leaf version.");
      }
    }
    if (entry.type === 0x16) {
      if (entry.keyData.length !== 32) {
        throw new Error("PSBT_IN_TAP_BIP32_DERIVATION key data must be exactly 32 bytes.");
      }
      if (!validXOnlyKey(entry.keyData)) {
        throw new Error("PSBT_IN_TAP_BIP32_DERIVATION must be a valid x-only public key.");
      }
      let pathLength = -1;
      try {
        const state = { offset: 0 };
        const leafCount = readCompactSize(entry.value, state, "PSBT_IN_TAP_BIP32_DERIVATION leaf hash count");
        const remaining = entry.value.length - state.offset;
        if (leafCount <= Math.floor(remaining / 32)) {
          pathLength = remaining - leafCount * 32;
        }
      } catch {
        // Malformed counts and truncated hash lists fail the same value rule.
      }
      if (pathLength < 4 || pathLength % 4 !== 0) {
        throw new Error("PSBT_IN_TAP_BIP32_DERIVATION must list 32-byte leaf hashes, then a 4-byte fingerprint and 4-byte path elements.");
      }
    }
    if (entry.type === 0x17) {
      if (entry.keyData.length !== 0) {
        throw new Error("PSBT_IN_TAP_INTERNAL_KEY must have empty key data.");
      }
      if (entry.value.length !== 32) {
        throw new Error("PSBT_IN_TAP_INTERNAL_KEY must be 32 bytes.");
      }
      if (!validXOnlyKey(entry.value)) {
        throw new Error("PSBT_IN_TAP_INTERNAL_KEY must be a valid x-only public key.");
      }
    }
    if (entry.type === 0x18) {
      if (entry.keyData.length !== 0) {
        throw new Error("PSBT_IN_TAP_MERKLE_ROOT must have empty key data.");
      }
      if (entry.value.length !== 32) {
        throw new Error("PSBT_IN_TAP_MERKLE_ROOT must be 32 bytes.");
      }
    }
  }
  const finalWitnessValue = readSingleton(map, 0x08, "PSBT_IN_FINAL_SCRIPTWITNESS");
  const finalScriptSigValue = readSingleton(map, 0x07, "PSBT_IN_FINAL_SCRIPTSIG");
  if (finalWitnessValue !== null && finalWitnessValue.length === 0) {
    throw new Error("PSBT_IN_FINAL_SCRIPTWITNESS must contain a serialized witness stack.");
  }
  const finalWitness = finalWitnessValue === null ? [] : parseWitnessHex(bytesToHex(finalWitnessValue));
  const finalScriptSig = finalScriptSigValue === null ? new Uint8Array() : finalScriptSigValue;
  // Consensus limits on a finalized scriptSig apply to every input type:
  // the 10,000-byte MAX_SCRIPT_SIZE, and MAX_STACK_SIZE for push-only data.
  if (finalScriptSig.length > 10000) {
    throw new Error("A finalized scriptSig exceeds the 10,000-byte script size limit.");
  }
  if (finalScriptSig.length) {
    const pushes = scriptPushes(finalScriptSig);
    if (pushes && pushes.length > 1000) {
      throw new Error("A finalized scriptSig pushes more than 1,000 stack items.");
    }
  }
  const prevout = prevoutScript(psbt, index);
  const hasNonWitnessUtxo = map.some((entry) => entry.type === 0x00);
  const info = {
    index,
    eligible: prevout === null ? null : false,
    key: null,
    prevout,
    redeemScript: null,
    future: false,
    isTaproot: false,
    isWpkh: false,
    finalWitness,
    finalScriptSig,
    finalWitnessPresent: finalWitnessValue !== null,
    finalScriptSigPresent: finalScriptSigValue !== null,
  };
  if (prevout === null) return info;
  if (isFutureWitnessProgram(prevout)) {
    info.future = true;
    return info;
  }
  // BIP141 makes a native version-0 witness program unspendable unless it is
  // exactly 20 or 32 bytes; such a prevout is refused, not treated as an
  // unknown ineligible script.
  if (prevout[0] === 0x00 && prevout[1] >= 2 && prevout[1] <= 40
    && prevout[1] === prevout.length - 2 && prevout[1] !== 0x14 && prevout[1] !== 0x20) {
    throw new Error("A version-0 witness program must be 20 or 32 bytes.");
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
        info.key = assertValidUncompressedKey(finalKey);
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
      if (candidate.length === 65) {
        info.key = assertValidUncompressedKey(candidate);
        uncompressedMatch = true;
      }
    }
    if (uncompressedMatch) info.eligible = false;
  };

  if (isP2tr(prevout)) {
    info.isTaproot = true;
    const internal = readSingleton(map, 0x17, "PSBT_IN_TAP_INTERNAL_KEY");
    const stack = finalWitness.slice();
    if (stack.length > 1 && stack[stack.length - 1].length && stack[stack.length - 1][0] === 0x50) stack.pop();
    const hasKeyPathSignature = map.some((entry) => entry.type === 0x13);
    const keyPathSpend = stack.length === 1 || hasKeyPathSignature;
    // BIP352 excludes only script-path spends whose control block uses H. A
    // key-path signature with H cannot be valid: nobody knows H's discrete log.
    if (keyPathSpend && internal !== null && equalBytes(internal, NUMS_H)) {
      invalid("nums-key-path-spend", "A taproot key-path spend cannot use the NUMS internal key H.", { input: index });
    }
    if (stack.length > 1) {
      const control = stack[stack.length - 1];
      // Every script-path control block must commit to the prevout before its
      // leaf is interpreted. H is excluded only after that BIP341 check;
      // otherwise a fake script-path witness could hide a key-path-spendable
      // input from ECDH.
      const root = verifyNumsControlBlock(prevout, stack);
      const isNumsInternal = equalBytes(control.slice(1, 33), NUMS_H);
      if (isNumsInternal) {
        // The verified control block proves H even without the separate
        // internal-key field; a key-path signature record contradicts it.
        if (hasKeyPathSignature) {
          invalid("nums-key-path-spend", "A taproot key-path spend cannot use the NUMS internal key H.", { input: index });
        }
        // A separate internal-key field naming another key contradicts the
        // H the control block just proved, mirroring the leaf-record rule.
        if (internal !== null && !equalBytes(internal, NUMS_H)) {
          throw new Error("PSBT_IN_TAP_INTERNAL_KEY contradicts the finalized NUMS control block.");
        }
      } else if (internal !== null && !equalBytes(internal, control.slice(1, 33))) {
        throw new Error("PSBT_IN_TAP_INTERNAL_KEY contradicts the finalized control block.");
      }
      const merkleRoot = readSingleton(map, 0x18, "PSBT_IN_TAP_MERKLE_ROOT");
      if (merkleRoot !== null && !equalBytes(merkleRoot, root)) {
        throw new Error("PSBT_IN_TAP_MERKLE_ROOT contradicts the finalized control block.");
      }
      if (isNumsInternal) return info;
      info.eligible = true;
      info.key = pointFromCompressed(concatBytes(Uint8Array.of(2), prevout.slice(2, 34)));
      return info;
    }
    const numsLeaves = [];
    for (const entry of map) {
      if (entry.type !== 0x15) continue;
      const control = entry.keyData;
      const leafVersion = entry.value[entry.value.length - 1];
      if ((control[0] & 0xfe) !== leafVersion) {
        throw new Error("PSBT_IN_TAP_LEAF_SCRIPT leaf version does not match its control block.");
      }
      if (equalBytes(control.slice(1, 33), NUMS_H)) {
        numsLeaves.push({ control, script: entry.value.slice(0, -1) });
      }
    }
    const numsLeafCommitment = () => {
      let failure = null;
      for (const leaf of numsLeaves) {
        try {
          const root = verifyNumsControlBlock(prevout, [leaf.script, leaf.control]);
          return { commits: true, root, failure: null };
        } catch (error) {
          if (failure === null) failure = error;
        }
      }
      return { commits: false, failure };
    };
    // A committing H leaf proves the internal key is H, so a separate non-H
    // internal-key field makes the PSBT contradict itself.
    if (internal !== null && !equalBytes(internal, NUMS_H) && numsLeaves.length) {
      if (numsLeafCommitment().commits) {
        throw new Error("PSBT_IN_TAP_INTERNAL_KEY contradicts a committing NUMS leaf.");
      }
    }
    // Without the optional internal-key field, a committing leaf record proves
    // the same NUMS exclusion as a finalized script-path witness.
    if (internal === null && numsLeaves.length) {
      const commitment = numsLeafCommitment();
      if (!commitment.commits) throw commitment.failure;
      const merkleRoot = readSingleton(map, 0x18, "PSBT_IN_TAP_MERKLE_ROOT");
      if (merkleRoot !== null && !equalBytes(merkleRoot, commitment.root)) {
        throw new Error("PSBT_IN_TAP_MERKLE_ROOT does not match the committing NUMS leaf's merkle root.");
      }
      if (keyPathSpend) {
        invalid("nums-key-path-spend", "A taproot key-path spend cannot use the NUMS internal key H.", { input: index });
      }
      return info;
    }
    if (keyPathSpend) {
      info.eligible = true;
      info.key = pointFromCompressed(concatBytes(Uint8Array.of(2), prevout.slice(2, 34)));
      return info;
    }
    // Without a key-path spend, trust the NUMS exclusion only when H actually
    // tweaks to the prevout; otherwise an arbitrary P2TR input could escape
    // ECDH coverage by carrying a false NUMS internal-key field.
    if (internal !== null && equalBytes(internal, NUMS_H)) {
      const merkleRoot = readSingleton(map, 0x18, "PSBT_IN_TAP_MERKLE_ROOT");
      // Prefer a committing leaf when no separate root is supplied. The
      // empty-root check below remains necessary for a key-path-only NUMS
      // prevout, whose unrelated leaf records need not commit to it.
      if (merkleRoot === null && numsLeaves.length && numsLeafCommitment().commits) return info;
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
    if (!hasNonWitnessUtxo) {
      invalid("missing-non-witness-utxo", "A P2PKH input requires PSBT_IN_NON_WITNESS_UTXO.", { input: index });
    }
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
        const candidate = finalScriptSig.slice(i - 65, i);
        if (!equalBytes(hash160(candidate), keyHash)) continue;
        info.key = assertValidUncompressedKey(candidate);
        return info;
      }
      throw new Error("A finalized P2PKH scriptSig does not reveal its prevout key.");
    }
    resolveHashKey(keyHash, null);
    return info;
  }

  if (isP2sh(prevout)) {
    let redeem = readSingleton(map, 0x04, "PSBT_IN_REDEEM_SCRIPT");
    const pushes = finalScriptSig.length ? scriptPushes(finalScriptSig) : null;
    if (finalScriptSig.length && (!pushes || !pushes.length)) {
      invalid("non-push-only-script-sig", "A finalized P2SH scriptSig is not push-only.", { input: index });
    }
    if (redeem === null && pushes) {
      redeem = pushes[pushes.length - 1];
    }
    if (redeem === null) {
      info.eligible = null;
      return info;
    }
    if (!equalBytes(hash160(redeem), prevout.slice(2, 22))) {
      throw new Error("The redeem script does not hash to its P2SH prevout.");
    }
    info.redeemScript = redeem;
    if (isNestedFutureWitnessProgram(redeem)) {
      info.future = true;
      return info;
    }
    if (isP2wpkh(redeem)) {
      info.isWpkh = true;
      resolveHashKey(redeem.slice(2, 22), finalWitness.length ? finalWitness[finalWitness.length - 1] : null);
    }
    if (!isNestedWitnessProgram(redeem) && !hasNonWitnessUtxo) {
      invalid("missing-non-witness-utxo", "A legacy P2SH input requires PSBT_IN_NON_WITNESS_UTXO.", { input: index });
    }
    return info;
  }
  // The valid BIP375 vector "two mixed input types - only eligible inputs
  // contribute ECDH shares (bare OP_2 excluded, not a segwit v2 witness
  // program)" has only PSBT_IN_WITNESS_UTXO for its bare OP_2 input.
  return info;
};

const looksLikeEcdsaSignature = (bytes) => bytes.length >= 9 && bytes[0] === 0x30 && bytes[1] === bytes.length - 3;

// Bitcoin's strict DER encoding rules, with the trailing sighash byte included
// in the size checks (the same layout as IsValidSignatureEncoding in Core).
const hasStrictDerEncoding = (signature) => {
  // Bitcoin Core's IsValidSignatureEncoding bound: a DER signature plus its
  // sighash byte is at least 9 bytes.
  if (signature.length < 9) return false;
  if (!looksLikeEcdsaSignature(signature) || signature.length > 73) return false;
  const lengthR = signature[3];
  if (5 + lengthR >= signature.length) return false;
  const lengthS = signature[5 + lengthR];
  if (lengthR + lengthS + 7 !== signature.length) return false;
  if (signature[2] !== 0x02 || lengthR === 0) return false;
  if (signature[4] & 0x80) return false;
  if (lengthR > 1 && signature[4] === 0 && !(signature[5] & 0x80)) return false;
  if (signature[4 + lengthR] !== 0x02 || lengthS === 0) return false;
  if (signature[6 + lengthR] & 0x80) return false;
  if (lengthS > 1 && signature[6 + lengthR] === 0 && !(signature[7 + lengthR] & 0x80)) return false;
  return true;
};

const isP2wsh = (script) => script.length === 34 && script[0] === 0x00 && script[1] === 0x20;

const bareMultisigParams = (script) => {
  if (script.length < 37 || script[script.length - 1] !== 0xae) return null;
  const mOpcode = script[0];
  const nOpcode = script[script.length - 2];
  if (mOpcode < 0x51 || mOpcode > 0x60 || nOpcode < 0x51 || nOpcode > 0x60) return null;
  const m = mOpcode - 0x50;
  const n = nOpcode - 0x50;
  if (m > n || script.length !== 3 + 34 * n) return null;
  for (let i = 0; i < n; i++) {
    const offset = 1 + 34 * i;
    if (script[offset] !== 0x21 || !compressedPointOrNull(script.slice(offset + 1, offset + 34))) return null;
  }
  return { m, n };
};

const validXOnlyKey = (key) => compressedPointOrNull(concatBytes(Uint8Array.of(2), key)) !== null;

// Return the signature count, script keys, and any multi_a threshold only for
// tapscript templates whose CHECKSIG/CHECKSIGADD operands are unambiguous.
// BIP342 validates a key only when its paired signature item is non-empty;
// keep that check distinct from an unrecognized template, whose signature
// positions are merely unverified.
const taprootSignatureTemplate = (script) => {
  if (script.length === 34 && script[0] === 0x20 && script[33] === 0xac) {
    return { count: 1, threshold: null, keys: [script.slice(1, 33)] };
  }
  if (script.length < 36 || script[0] !== 0x20 || script[33] !== 0xac) return null;
  let offset = 34;
  let count = 1;
  const keys = [script.slice(1, 33)];
  while (offset + 34 <= script.length && script[offset] === 0x20 && script[offset + 33] === 0xba) {
    keys.push(script.slice(offset + 1, offset + 33));
    offset += 34;
    count += 1;
  }
  if (offset >= script.length) return null;
  const opcode = script[offset++];
  let threshold;
  // Zero has no signature to check. A one-byte push of 1..16 is not minimal
  // (MINIMALDATA is tapscript policy, not consensus), but it still names an
  // unambiguous threshold, so its signature positions must be checked.
  if (opcode === 0x00) return null;
  if (opcode >= 0x51 && opcode <= 0x60) threshold = opcode - 0x50;
  else if (opcode === 0x01 && offset < script.length) {
    threshold = script[offset++];
    if (threshold === 0 || (threshold & 0x80)) return null;
  } else return null;
  if (threshold > count || offset !== script.length - 1 || script[offset] !== 0x9c) return null;
  return { count, threshold, keys };
};

const checkSighash = (psbt, info, fail) => {
  const bad = (message) => fail("sighash-not-all", message, { input: info.index });
  const map = psbt.inputs[info.index];
  const sighashValue = readSingleton(map, 0x03, "PSBT_IN_SIGHASH_TYPE");
  let declaredSighash = null;
  if (sighashValue !== null) {
    if (sighashValue.length !== 4) bad("PSBT_IN_SIGHASH_TYPE must be a four-byte sighash type.");
    else {
      const sighash = readUint32LE(sighashValue);
      declaredSighash = sighash;
      // BIP375 requires ALL. BIP340's DEFAULT is the taproot ALL sighash;
      // it is not an ECDSA sighash and is not accepted for other inputs.
      if (sighash !== 1 && !(sighash === 0 && info.isTaproot)) bad("A silent-payment input has a sighash other than SIGHASH_ALL.");
    }
  }

  let unverified = false;
  const checkEcdsa = (signature) => {
    if (!hasStrictDerEncoding(signature)) {
      bad("An ECDSA signature is malformed.");
      return;
    }
    if (signature[signature.length - 1] !== 1) bad("An ECDSA signature does not use SIGHASH_ALL.");
  };
  const checkTaproot = (signature) => {
    // BIP174: a present PSBT_IN_SIGHASH_TYPE must match the signature's own
    // type: 0 for a 64-byte SIGHASH_DEFAULT signature, else its last byte.
    if (signature.length === 64) {
      if (declaredSighash !== null && declaredSighash !== 0) {
        fail("sighash-type-mismatch", "A taproot signature's sighash type differs from PSBT_IN_SIGHASH_TYPE.", { input: info.index });
      }
      return; // SIGHASH_DEFAULT.
    }
    if (signature.length !== 65) {
      bad("A taproot signature has an invalid length.");
      return;
    }
    if (signature[64] !== 1) bad("A taproot signature does not use SIGHASH_ALL or SIGHASH_DEFAULT.");
    if (declaredSighash !== null && declaredSighash !== signature[64]) {
      fail("sighash-type-mismatch", "A taproot signature's sighash type differs from PSBT_IN_SIGHASH_TYPE.", { input: info.index });
    }
  };
  const checkMultisigItems = (items, m, n, allowLeading = false) => {
    // Legacy CLEANSTACK is policy, so leading items below the dummy are
    // ignored there. SegWit keeps the exact stack count (consensus CLEANSTACK).
    const stack = allowLeading ? items.slice(-(m + 1)) : items;
    // BIP147 NULLDUMMY makes a non-empty dummy invalid, so this is a failure,
    // not a signature position whose sighash cannot be verified.
    if (!stack.length || stack[0].length !== 0) {
      bad("A finalized multisig spend is missing its leading empty item.");
    }
    const signatures = stack.length ? stack.slice(1) : [];
    if (signatures.length !== m) {
      bad("A finalized multisig spend has the wrong number of signatures for its script.");
    }
    for (const signature of signatures) checkEcdsa(signature);
  };

  // PSBT signature fields identify their own positions even before an input
  // is finalized, so they are checked independently of the script template.
  for (const entry of map) {
    if (entry.type === 0x02) checkEcdsa(entry.value);
    if (entry.type === 0x13 || entry.type === 0x14) checkTaproot(entry.value);
  }

  const redeem = info.redeemScript;
  const wshProgram = info.prevout && isP2wsh(info.prevout)
    ? info.prevout
    : redeem && isP2wsh(redeem) ? redeem : null;
  const hasFinalWitness = info.finalWitnessPresent;
  const hasFinalScriptSig = info.finalScriptSigPresent;
  const finalized = hasFinalWitness || hasFinalScriptSig;
  const p2shPrevout = info.prevout !== null && isP2sh(info.prevout);
  const p2pkhPrevout = info.prevout !== null && isP2pkh(info.prevout);
  const nestedWitness = p2shPrevout && redeem !== null && isNestedWitnessProgram(redeem);
  const witnessTemplate = info.isTaproot || info.isWpkh || wshProgram !== null || nestedWitness;

  // Presence, rather than stack length, determines whether an input is
  // finalized. Required fields and forbidden non-empty fields are fatal;
  // fields that cannot be read against their template are unverified.
  if (finalized) {
    if (witnessTemplate && !hasFinalWitness) {
      bad("A finalized witness input is missing its final witness.");
    }
    if ((p2shPrevout || p2pkhPrevout) && !hasFinalScriptSig) {
      bad("A finalized legacy or P2SH input is missing its final scriptSig.");
    }
    if (!p2shPrevout && witnessTemplate && hasFinalScriptSig && info.finalScriptSig.length) {
      bad("A native witness input must not have a non-empty final scriptSig.");
    }
    if ((p2pkhPrevout || (p2shPrevout && !witnessTemplate)) && hasFinalWitness) {
      bad("A legacy input must not have a final witness.");
    }
  }
  if (nestedWitness && hasFinalScriptSig) {
    const minimalRedeemPush = redeem !== null && redeem.length <= 0x4b
      && info.finalScriptSig.length === redeem.length + 1
      && info.finalScriptSig[0] === redeem.length
      && equalBytes(info.finalScriptSig.slice(1), redeem);
    if (!minimalRedeemPush) {
      fail(
        "invalid-p2sh-script-sig",
        "A finalized P2SH-wrapped SegWit scriptSig must be exactly one minimal push of its redeem script.",
        { input: info.index },
      );
    }
  }

  let finalHandled = false;
  if (info.isWpkh) {
    finalHandled = true;
    if (hasFinalWitness) {
      if (info.finalWitness.length !== 2) unverified = true;
      else checkEcdsa(info.finalWitness[0]);
    }
  }

  if (info.isTaproot) {
    finalHandled = true;
    if (hasFinalWitness) {
      const stack = info.finalWitness.slice();
      if (stack.length > 1 && stack[stack.length - 1].length && stack[stack.length - 1][0] === 0x50) stack.pop();
      if (!stack.length) {
        unverified = true;
      } else if (stack.length === 1) {
        checkTaproot(stack[0]);
      } else {
        const items = stack.slice(0, -2);
        // BIP341 executes only 0xc0 leaves as tapscript. Other leaf versions
        // have no signature positions for this checker to read.
        const leafVersion = stack[stack.length - 1][0] & 0xfe;
        const template = leafVersion === 0xc0
          ? taprootSignatureTemplate(stack[stack.length - 2])
          : null;
        if (template === null) {
          // An arbitrary item can be data or a signature; never infer from its
          // length. An unknown leaf is not fully read even with no arguments.
          unverified = true;
        } else if (items.length !== template.count) {
          unverified = true;
        } else {
          const nonEmptySignatures = items.filter((item) => item.length).length;
          if (template.threshold !== null && nonEmptySignatures !== template.threshold) {
            bad("A finalized CHECKSIGADD spend must have exactly as many non-empty signatures as its threshold.");
          }
          // The last witness item pairs with the first script key. Empty items
          // do not trigger BIP342 key validation; a lone CHECKSIG still cannot
          // succeed on an empty item.
          for (const [position, item] of items.entries()) {
            const key = template.keys[template.count - 1 - position];
            if (item.length && !validXOnlyKey(key)) {
              bad("A tapscript signature template contains an invalid x-only public key.");
            }
            if (item.length || template.threshold === null) checkTaproot(item);
          }
        }
      }
    }
  }

  if (wshProgram) {
    finalHandled = true;
    if (hasFinalWitness) {
      if (!info.finalWitness.length) {
        unverified = true;
      } else {
        const script = info.finalWitness[info.finalWitness.length - 1];
        if (!equalBytes(sha256(script), wshProgram.slice(2, 34))) {
          throw new Error("A finalized P2WSH witness script does not hash to its prevout.");
        }
        const items = info.finalWitness.slice(0, -1);
        const multisig = bareMultisigParams(script);
        const singleCheckSig = script.length === 35 && script[0] === 0x21 && script[34] === 0xac
          && compressedPointOrNull(script.slice(1, 34)) !== null;
        if (multisig) {
          checkMultisigItems(items, multisig.m, multisig.n);
        } else if (singleCheckSig) {
          // The sole witness argument is the ECDSA signature for <key> CHECKSIG.
          if (items.length !== 1) unverified = true;
          else checkEcdsa(items[0]);
        } else {
          unverified = true;
        }
      }
    }
  }

  if (info.prevout && isP2pkh(info.prevout)) {
    finalHandled = true;
    if (hasFinalScriptSig) {
      const pushes = scriptPushes(info.finalScriptSig);
      const keyHash = info.prevout.slice(3, 23);
      // P2PKH consumes only the last two stack items: signature and key.
      // Extra leading items are consensus-valid (CLEANSTACK is policy), but
      // anything after the key breaks OP_EQUALVERIFY. Non-push malleation is
      // not guessed at and remains unverified.
      if (!pushes) unverified = true;
      else if (pushes.length < 2 || !equalBytes(hash160(pushes[pushes.length - 1]), keyHash)) {
        fail(
          "invalid-p2pkh-script-sig",
          "A finalized P2PKH scriptSig must end with its signature and public key pushes.",
          { input: info.index },
        );
      } else checkEcdsa(pushes[pushes.length - 2]);
    }
  }

  if (info.prevout && isP2sh(info.prevout) && !info.isWpkh && wshProgram === null) {
    finalHandled = true;
    if (hasFinalScriptSig) {
      const pushes = scriptPushes(info.finalScriptSig);
      if (!pushes || !pushes.length || !redeem || !equalBytes(pushes[pushes.length - 1], redeem)) {
        unverified = true;
      } else {
        const items = pushes.slice(0, -1);
        const multisig = bareMultisigParams(redeem);
        if (multisig) checkMultisigItems(items, multisig.m, multisig.n, true);
        else unverified = true;
      }
    }
  }

  if (!finalHandled && finalized) unverified = true;
  return unverified;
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
    // This helper reads globals only. Input and output maps use their own
    // BIP375 type numbers; unknown keys in a map are ignored (BIP174).
    const isShare = entry.type === 0x07;
    const isProof = entry.type === 0x08;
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

export const hasSilentPaymentFields = (globals, inputs, outputs) =>
  globals.some((entry) => entry.type === 0x07 || entry.type === 0x08)
  || inputs.some((map) => map.some((entry) => entry.type === 0x1d || entry.type === 0x1e))
  || outputs.some((map) => map.some((entry) => entry.type === 0x09 || entry.type === 0x0a));

const checkPsbt = (bytes, inspection) => {
  let psbt;
  try {
    psbt = readPsbt(bytes, !!inspection);
  } catch (error) {
    if (error.code === "inspection-limit") throw error;
    invalid("psbt-structure", error instanceof Error ? error.message : "The PSBT could not be parsed.");
  }
  const applies = hasSilentPaymentFields(psbt.globals, psbt.inputs, psbt.outputs);
  if (!applies) return { applies: false, overall: "ok", outputs: [], problems: [], unprovenPrevouts: [] };

  const problems = [];
  const outputs = [];
  const spOutputs = [];
  const unprovenPrevouts = [];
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
    unprovenPrevouts,
  });

  // A witness UTXO asserts the prevout but does not bind it to the outpoint
  // txid. This is informational: BIP375 does not require NON_WITNESS_UTXO.
  for (const [input, map] of psbt.inputs.entries()) {
    if (map.some((entry) => entry.type === 0x01) && !map.some((entry) => entry.type === 0x00)) {
      unprovenPrevouts.push(input);
      problems.push({
        code: "prevout-unproven",
        message: "The prevout comes only from PSBT_IN_WITNESS_UTXO and is not proven by a previous transaction.",
        input,
      });
    }
  }

  if (psbt.version === 0) fail("sp-field-in-v0", "BIP375 fields are excluded from PSBTv0.");

  let outputTotal = 0n;
  for (const [index, map] of psbt.outputs.entries()) {
    let amount;
    if (inspection && psbt.version === 2) {
      // BIP370 amounts are signed. Include ordinary change in Core's
      // cumulative MoneyRange check before displaying any recipient.
      const value = readSingleton(map, 0x03, "PSBT_OUT_AMOUNT");
      amount = new DataView(value.buffer, value.byteOffset, 8).getBigInt64(0, true);
      outputTotal += amount;
      if (amount < 0n || outputTotal > 2_100_000_000_000_000n) {
        invalid("output-amount-range", "Output amounts are outside Bitcoin's money range.", { output: index });
      }
    }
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
    if (amount !== undefined) entry.amount = amount;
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

  if (inspection) {
    inspection.outputCount = psbt.outputs.length;
    let fields = psbt.globals.filter((e) => e.type === 0x07 || e.type === 0x08).length;
    for (const map of psbt.inputs) fields += map.filter((e) => e.type === 0x1d || e.type === 0x1e).length;
    if (fields > 512) invalid("inspection-limit", "Too many share and proof fields.");
  }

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

  // Pair by scope and scan key. Track the exact proof byte arrays checked
  // below, never infer verification from a share's presence or an output.
  const byProof = new Map();
  if (inspection) {
    const collect = ({ shares, proofs }, input) => {
      for (const scanKey of new Set([...shares.keys(), ...proofs.keys()])) {
        const share = shares.get(scanKey), proof = proofs.get(scanKey);
        const row = { input, scanKey, share: share ? bytesToHex(share.value) : null,
          proof: proof ? bytesToHex(proof) : null, status: proof ? "unchecked" : "missing" };
        inspection.proofs.push(row);
        if (proof) byProof.set(proof, row);
      }
    };
    collect(globalSp, null);
    inputSp.forEach(collect);
  }
  const verify = (args, listed = false) => {
    const valid = verifyDleqProof(args);
    // Failure against a partial list of candidate keys is inconclusive.
    if (inspection && (valid || !listed)) {
      const row = byProof.get(args.proof);
      row.status = valid ? "verified" : "invalid";
      // Display metadata only: do not change proof coverage or the verdict.
      // A match against a listed key on an ineligible input is not a
      // contributing share, even when the mathematical proof fits that key.
      if (valid && listed) row.listedKeyOnly = true;
    }
    return valid;
  };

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
      // BIP375 has no unused-share exclusion; this note is not a failure.
      if (!groups.has(scanHex)) {
        problems.push({
          code: "unused-ecdh-share",
          message: "An ECDH share or proof names a scan key no SP output uses.",
          ...where,
        });
      }
    }
  };
  noteUnused(globalSp);
  inputSp.forEach((sp, input) => noteUnused(sp, { input }));

  const infos = psbt.inputs.map((_, index) => analyzeInput(psbt, index));
  for (const info of infos) {
    if (info.eligible !== null) continue;
    const sp = inputSp[info.index];
    if (!sp.shares.size && !sp.proofs.size) continue;
    incomplete = true;
    problems.push({
      code: "input-eligibility-unknown",
      message: "An input carrying an ECDH share or DLEQ proof has unknown eligibility, so its proof cannot be verified.",
      input: info.index,
    });
  }
  const signatureTypes = new Set([0x02, 0x07, 0x08, 0x13, 0x14]);
  const missingSpScript = spOutputs.some((output) => output.actualScript === null);
  // BIP341 DEFAULT/ALL (without ANYONECANPAY) commits to every input's
  // previous script and amount. This is only a signing assumption, not
  // proof of the claimed prevouts. Require evidence of a policy on each
  // Taproot input and let checkSighash reject conflicting/unknown policies.
  let taprootPrevoutCommitment = infos.length > 0 && infos.every((info) => {
    const map = psbt.inputs[info.index];
    return info.isTaproot && !map.some((entry) => entry.type === 0x02)
      && map.some((entry) => [0x03, 0x08, 0x13, 0x14].includes(entry.type));
  });
  const failSighash = (code, message, where) => {
    taprootPrevoutCommitment = false;
    fail(code, message, where);
  };
  for (const info of infos) {
    if (info.future) fail("future-segwit-input", "An input spends a SegWit version greater than one while SP outputs exist.", { input: info.index });
    // Partial/taproot signatures and finalization fields are all prohibited
    // until every SP output script has been computed.
    if (missingSpScript && psbt.inputs[info.index].some((entry) => signatureTypes.has(entry.type))) {
      fail("signed-before-sp-output", "An input is signed while a silent-payment output script is still missing.", { input: info.index });
    }
    if (checkSighash(psbt, info, failSighash)) {
      taprootPrevoutCommitment = false;
      incomplete = true;
      problems.push({
        code: "sighash-unverified",
        message: "A finalized input has signatures whose sighash types cannot be determined from its script.",
        input: info.index,
      });
    }
  }

  // The independent BIP375 checker deliberately remains informational
  // about witness-only claims. The keyless Inspector cannot know which
  // input a user will sign, so a mixed (or unknown-policy) transaction
  // cannot have a complete verdict even if its scripts match those claims.
  if (inspection && unprovenPrevouts.length) {
    inspection.taprootPrevoutCommitment = taprootPrevoutCommitment;
    if (!taprootPrevoutCommitment) incomplete = true;
  }

  const eligibleInputs = infos.filter((info) => info.eligible === true);
  let keySumAttempted = false;
  let keySumValue = null;
  let keySumError = null;
  const getKeySum = () => {
    if (keySumAttempted) return keySumValue;
    keySumAttempted = true;
    try {
      if (infos.some((info) => info.eligible === null)) throw new Error("An input's prevout or redeem script is unavailable, so eligibility cannot be determined.");
      if (!eligibleInputs.length) throw new Error("Silent-payment derivation needs at least one eligible input.");
      if (eligibleInputs.some((info) => !info.key)) throw new Error("An eligible input's public key is unavailable from its PSBT fields.");
      const A = sumPoints(eligibleInputs.map((info) => info.key));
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

  const verifiedGlobalShares = new Set();
  const verifiedInputShares = inputSp.map(() => new Set());
  // Eligible and known-key proofs are one per share. Only listed-key trials
  // need a separate budget, shared by every keyless ineligible input.
  let listedKeyProofBudget = 200;
  for (const [scanHex, share] of globalSp.shares) {
    const proof = globalSp.proofs.get(scanHex);
    if (!proof) continue;
    const sum = requireKeySum();
    if (!sum) continue;
    if (!verify({ A: sum.A.toBytes(true), B: share.scan, C: share.value, proof })) {
      fail("invalid-dleq-proof", "The global DLEQ proof is invalid for its ECDH share.");
    } else {
      verifiedGlobalShares.add(scanHex);
    }
  }

  for (const info of infos) {
    const sp = inputSp[info.index];
    // Collect listed keys once per keyless ineligible input, de-duplicated by
    // their 33-byte compressed encoding; any malformed entry fails its shares.
    const listedKeys = [];
    let malformedListedKey = false;
    if (info.eligible === false && !info.key && sp.shares.size) {
      const seenListedKeys = new Set();
      for (const entry of psbt.inputs[info.index]) {
        if (entry.type !== 0x06 && entry.type !== 0x16) continue;
        let point = null;
        if (entry.type === 0x06 && entry.keyData.length === 33) {
          point = compressedPointOrNull(entry.keyData);
        } else if (entry.type === 0x06 && entry.keyData.length === 65) {
          // BIP174 also permits an uncompressed key here; it is malformed
          // only if it is not a valid point.
          try {
            point = assertValidUncompressedKey(entry.keyData);
          } catch {
            point = null;
          }
        } else if (entry.type === 0x16 && entry.keyData.length === 32) {
          // X-only key: lift to even y before verification.
          point = compressedPointOrNull(concatBytes(Uint8Array.of(2), entry.keyData));
        }
        if (!point) {
          malformedListedKey = true;
          continue;
        }
        const encoded = bytesToHex(point.toBytes(true));
        if (seenListedKeys.has(encoded)) continue;
        seenListedKeys.add(encoded);
        listedKeys.push(point);
      }
    }
    for (const [scanHex, share] of sp.shares) {
      const proof = sp.proofs.get(scanHex);
      if (!proof) continue;
      // BIP375 derives from shares of eligible inputs only. A paired proof
      // on an ineligible input is still checked when its single input public
      // key is known; without that key, the unverifiable proof is only noted
      // and does not change the verdict. The ineligible share is never summed.
      if (info.eligible !== true) {
        if (info.eligible !== false) continue;
        if (info.key) {
          if (!verify({
            A: info.key.toBytes(true), B: share.scan, C: share.value, proof,
          })) {
            fail("invalid-dleq-proof", "A per-input DLEQ proof is invalid for its ECDH share.", { input: info.index });
            continue;
          }
        } else {
          // Updaters can list only a partial key set, so a non-match is not
          // proof of invalidity. No keys and over-cap key sets stay note-only.
          const keysToCheck = listedKeys.length <= 20 ? listedKeys : [];
          if (malformedListedKey) {
            fail("invalid-dleq-proof", "A per-input DLEQ proof is invalid for its ECDH share.", { input: info.index });
            continue;
          }
          if (keysToCheck.length) {
            let matches = false;
            if (keysToCheck.length > listedKeyProofBudget) {
              // Once a share would exceed the budget, do not resume listed-key
              // verification for later shares.
              listedKeyProofBudget = 0;
            } else {
              matches = keysToCheck.some((point) => {
                listedKeyProofBudget -= 1;
                return verify({
                  A: point.toBytes(true), B: share.scan, C: share.value, proof,
                }, true);
              });
            }
            if (!matches) {
              incomplete = true;
              problems.push({
                code: "unverified-dleq-proof",
                message: "A per-input DLEQ proof could not be verified against the input's listed keys.",
                input: info.index,
              });
              continue;
            }
          }
        }
        problems.push({
          code: "share-on-ineligible-input",
          message: info.key
            ? "An ineligible input's ECDH share has a valid DLEQ proof and is excluded from derivation."
            : "An ineligible input's ECDH share cannot be verified without a single input public key and is excluded from derivation.",
          input: info.index,
        });
        continue;
      }
      if (!info.key) {
        fail("input-key-unavailable", "The input public key needed to verify its DLEQ proof is unavailable.", { input: info.index });
        continue;
      }
      if (!verify({ A: info.key.toBytes(true), B: share.scan, C: share.value, proof })) {
        fail("invalid-dleq-proof", "A per-input DLEQ proof is invalid for its ECDH share.", { input: info.index });
      } else {
        verifiedInputShares[info.index].add(scanHex);
      }
    }
  }

  // A share without an SP output still has its proof verified above.
  if (!groups.size) return finish();

  for (const [scanHex, group] of groups) {
    if (group.outputs.length > BIP352_K_MAX) {
      fail("sp-output-limit", "A scan-key group exceeds BIP352 K_max.", { output: group.outputs[0].index });
      continue;
    }
    const globalShare = globalSp.shares.get(scanHex);
    const useGlobalShare = !!globalShare && verifiedGlobalShares.has(scanHex);
    const perInputShares = [];
    for (const info of eligibleInputs) {
      const share = inputSp[info.index].shares.get(scanHex);
      if (share && verifiedInputShares[info.index].has(scanHex)) perInputShares.push(share.point);
    }
    const completePerInput = !infos.some((info) => info.eligible === null)
      && eligibleInputs.length > 0
      && eligibleInputs.every((info) => info.key)
      && perInputShares.length === eligibleInputs.length;
    const needsScript = group.outputs.some((output) => output.actualScript !== null);

    // BIP375 expressly permits global and per-input shares together. A
    // verified global share wins; without one, every eligible input must
    // contribute a verified share. A present global share with a missing or
    // invalid proof never feeds outputs and is not silently replaced by a
    // per-input fallback.
    if (globalShare && !useGlobalShare) continue;
    if (!useGlobalShare && needsScript && !completePerInput) {
      fail("missing-ecdh-share", "A computed SP output lacks complete ECDH coverage for its scan key.", { output: group.outputs[0].index });
    }
    if (!useGlobalShare && !completePerInput) continue;

    const sum = requireKeySum({ output: group.outputs[0].index });
    if (!sum) continue;
    const sharePoint = useGlobalShare ? globalShare.point : sumPoints(perInputShares);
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
    // An actual script with no derivation from verified shares is not a match.
    if (output.actualScript !== null && output.entry.expectedScript === null) {
      output.entry.matches = false;
    }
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

function runCheck(bytes, inspection) {
  try {
    return checkPsbt(bytes, inspection);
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
      unprovenPrevouts: [],
    };
  }
}

export function checkSilentPaymentPsbt(bytes) {
  return runCheck(bytes);
}

// Preview report only. Keep the independent checker's contract intact,
// including its informational treatment of unused shares. An Inspector
// match additionally requires actual outputs and complete proof coverage.
export function inspectSilentPaymentPsbt(bytes) {
  const inspection = { outputCount: 0, proofs: [] };
  if (bytes.length > 262144) return { ...inspection, applies: true, overall: "incomplete",
    problems: [{ code: "inspection-limit" }], outputs: [], unprovenPrevouts: [] };
  const report = runCheck(bytes, inspection);
  if (report.problems.some((p) => p.code === "inspection-limit")) report.overall = "incomplete";
  if (report.applies && report.overall === "ok" && (!report.outputs.length || !inspection.proofs.length
    || inspection.proofs.some((p) => p.status !== "verified")
    || report.outputs.some((o) => o.matches !== true || !o.expectedScript || o.actualScript !== o.expectedScript))) {
    report.overall = "incomplete";
  }
  return { ...report, ...inspection };
}
