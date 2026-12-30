// Bounds checks for transaction and witness counts before the compiled
// decoders can preallocate for bytes that are not there. The PSBT walk
// follows the decoder's order through each input field and takes the first
// claim it cannot satisfy; a count that overruns by no more than the slack
// does not end the walk. Small overruns are counted up to a limit, while one
// far overrun refuses the file. It never validates a whole file.

export const PSBT_UNFIT_FIELD_LIMIT = 16;
export const PSBT_UNFIT_SLACK = 1024;

// Reads a compact size for its value, including non-canonical encodings.
// Returning null means that the size is truncated or needs more than 32 bits.
// cursor.shortfall is then the missing byte count, or Infinity for a 9-byte
// value whose upper four bytes are nonzero. Null does not identify a
// non-canonical encoding.
const readCompactSize = (bytes, cursor, end) => {
  const start = cursor.offset;
  cursor.shortfall = 0;
  if (start >= end) {
    cursor.shortfall = 1;
    return null;
  }
  const marker = bytes[start];
  if (marker < 0xfd) {
    cursor.offset = start + 1;
    return marker;
  }
  const length = marker === 0xfd ? 2 : marker === 0xfe ? 4 : 8;
  if (length > end - start - 1) {
    cursor.shortfall = start + 1 + length - end;
    return null;
  }
  const at = start + 1;
  if (marker === 0xff) {
    // The compiled wasm32 transaction decoder keeps only the low 32 bits of
    // such a script length, witness count or item length; an input or output
    // count is kept whole and the decoder runs out of data instead. Bitcoin
    // Core rejects the size. Either way, treat it as a far overrun.
    for (let i = 4; i < 8; i++) {
      if (bytes[at + i] !== 0) {
        cursor.shortfall = Infinity;
        return null;
      }
    }
  }
  const valueLength = marker === 0xff ? 4 : length;
  let value = 0;
  for (let i = 0; i < valueLength; i++) {
    value += bytes[at + i] * (2 ** (8 * i));
  }
  cursor.offset = at + length;
  return value;
};

const skip = (cursor, amount, end) => {
  const remaining = end - cursor.offset;
  if (amount > remaining) {
    cursor.shortfall = amount - remaining;
    return false;
  }
  cursor.offset += amount;
  return true;
};

const validRange = (bytes, start, end) =>
  bytes != null && Number.isSafeInteger(bytes.length) && bytes.length >= 0 &&
  Number.isInteger(start) && Number.isInteger(end) &&
  start >= 0 && end >= start && end <= bytes.length;

const rawTxShortfall = (bytes, start, end) => {
  if (!validRange(bytes, start, end)) return Infinity;
  const cursor = { offset: start, shortfall: 0 };
  if (!skip(cursor, 4, end)) return cursor.shortfall;

  let segwit = false;
  if (cursor.offset < end && bytes[cursor.offset] === 0x00) {
    cursor.offset++;
    if (!skip(cursor, 1, end)) return cursor.shortfall;
    segwit = true;
  }

  const inputCount = readCompactSize(bytes, cursor, end);
  if (inputCount === null) return cursor.shortfall;
  // Each input needs at least 41 bytes, so only a count that overruns by
  // more than the slack returns without iterating through it.
  if (inputCount > Math.floor((end - cursor.offset) / 41)) {
    const shortfall = inputCount * 41 - (end - cursor.offset);
    if (shortfall > PSBT_UNFIT_SLACK) return shortfall;
  }
  for (let i = 0; i < inputCount; i++) {
    if (!skip(cursor, 36, end)) return cursor.shortfall;
    const scriptLength = readCompactSize(bytes, cursor, end);
    if (scriptLength === null) return cursor.shortfall;
    if (!skip(cursor, scriptLength, end)) return cursor.shortfall;
    if (!skip(cursor, 4, end)) return cursor.shortfall;
  }

  const outputCount = readCompactSize(bytes, cursor, end);
  if (outputCount === null) return cursor.shortfall;
  // Each output needs at least its eight-byte amount and one length byte.
  if (outputCount > Math.floor((end - cursor.offset) / 9)) {
    const shortfall = outputCount * 9 - (end - cursor.offset);
    if (shortfall > PSBT_UNFIT_SLACK) return shortfall;
  }
  for (let i = 0; i < outputCount; i++) {
    if (!skip(cursor, 8, end)) return cursor.shortfall;
    const scriptLength = readCompactSize(bytes, cursor, end);
    if (scriptLength === null) return cursor.shortfall;
    if (!skip(cursor, scriptLength, end)) return cursor.shortfall;
  }

  if (segwit) {
    for (let i = 0; i < inputCount; i++) {
      const itemCount = readCompactSize(bytes, cursor, end);
      if (itemCount === null) return cursor.shortfall;
      // Every witness item needs at least its one-byte length.
      if (itemCount > end - cursor.offset) {
        const shortfall = itemCount - (end - cursor.offset);
        if (shortfall > PSBT_UNFIT_SLACK) return shortfall;
      }
      for (let j = 0; j < itemCount; j++) {
        const itemLength = readCompactSize(bytes, cursor, end);
        if (itemLength === null) return cursor.shortfall;
        if (!skip(cursor, itemLength, end)) return cursor.shortfall;
      }
    }
  }

  // Trailing bytes after the locktime are left to the decoder's own rules.
  if (!skip(cursor, 4, end)) return cursor.shortfall;
  return 0;
};

const witnessShortfall = (bytes, start, end) => {
  if (!validRange(bytes, start, end)) return Infinity;
  const cursor = { offset: start, shortfall: 0 };
  const itemCount = readCompactSize(bytes, cursor, end);
  if (itemCount === null) return cursor.shortfall;
  // Every witness item needs at least its one-byte length.
  if (itemCount > end - cursor.offset) {
    const shortfall = itemCount - (end - cursor.offset);
    if (shortfall > PSBT_UNFIT_SLACK) return shortfall;
  }
  for (let i = 0; i < itemCount; i++) {
    const itemLength = readCompactSize(bytes, cursor, end);
    if (itemLength === null) return cursor.shortfall;
    if (!skip(cursor, itemLength, end)) return cursor.shortfall;
  }
  // A bare witness can be followed by bytes belonging to another structure.
  return 0;
};

export function rawTxFits(bytes, start = 0, end = bytes?.length) {
  return rawTxShortfall(bytes, start, end) === 0;
}

export function witnessFits(bytes, start = 0, end = bytes?.length) {
  return witnessShortfall(bytes, start, end) === 0;
}

// Reads one PSBT pair into cursor, or a zero-length key for the map
// terminator. False means that the file ended inside the pair or that a
// compact size needs more than 32 bits.
const readPair = (bytes, cursor) => {
  const keyLength = readCompactSize(bytes, cursor, bytes.length);
  if (keyLength === null) return false;
  if (keyLength === 0) {
    cursor.keyLength = 0;
    return true;
  }
  if (keyLength > bytes.length - cursor.offset) return false;
  const keyStart = cursor.offset;
  cursor.offset += keyLength;
  const valueLength = readCompactSize(bytes, cursor, bytes.length);
  if (valueLength === null || valueLength > bytes.length - cursor.offset) return false;
  const valueStart = cursor.offset;
  cursor.offset += valueLength;
  cursor.keyStart = keyStart;
  cursor.keyLength = keyLength;
  cursor.valueStart = valueStart;
  cursor.valueLength = valueLength;
  return true;
};

export function psbtUnfitFieldCount(bytes) {
  // Without the magic the compiled parser refuses the file before decoding
  // any field, so there is nothing for this guard to count.
  if (!bytes || bytes.length < 5 ||
      bytes[0] !== 0x70 || bytes[1] !== 0x73 || bytes[2] !== 0x62 ||
      bytes[3] !== 0x74 || bytes[4] !== 0xff) return 0;

  const cursor = { offset: 5, shortfall: 0, keyStart: 0, keyLength: 0, valueStart: 0, valueLength: 0 };
  let version = 0;
  let unsigned = null;
  let v2InputCount = null;
  for (;;) {
    // A broken global map is refused before input-field decoding. Stop with
    // the count so far, which is zero here, rather than guessing a layout.
    if (!readPair(bytes, cursor)) return 0;
    if (cursor.keyLength === 0) break;
    if (cursor.keyLength !== 1) continue;
    const type = bytes[cursor.keyStart];
    if (type === 0xfb) {
      // A malformed version is likewise a whole-file refusal before inputs.
      if (cursor.valueLength !== 4) return 0;
      version = bytes[cursor.valueStart] +
        bytes[cursor.valueStart + 1] * 0x100 +
        bytes[cursor.valueStart + 2] * 0x10000 +
        bytes[cursor.valueStart + 3] * 0x1000000;
    } else if (type === 0x00 && unsigned === null) {
      unsigned = { start: cursor.valueStart, length: cursor.valueLength };
    } else if (type === 0x04 && v2InputCount === null) {
      v2InputCount = { start: cursor.valueStart, length: cursor.valueLength };
    }
  }

  let inputCount;
  if (version === 0) {
    // A missing or unreadable unsigned-transaction count makes the compiled
    // parser refuse the file before input maps, so this walk stops at zero.
    if (unsigned === null || unsigned.length < 5) return 0;
    const countCursor = { offset: unsigned.start + 4, shortfall: 0 };
    inputCount = readCompactSize(bytes, countCursor, unsigned.start + unsigned.length);
    if (inputCount === null) return 0;
  } else if (version === 2) {
    // The same early-stop direction applies to a missing or truncated v2
    // input-count field: do not invent input maps after a global parse error.
    if (v2InputCount === null) return 0;
    const countCursor = { offset: v2InputCount.start, shortfall: 0 };
    inputCount = readCompactSize(bytes, countCursor, v2InputCount.start + v2InputCount.length);
    if (inputCount === null) return 0;
  } else {
    // Unsupported versions are refused before any input field is decoded.
    return 0;
  }

  let count = 0;
  for (let i = 0; i < inputCount; i++) {
    for (;;) {
      // A truncation stops the walk and preserves the fields already counted;
      // the compiled parser refuses such a file before decoding those fields.
      if (!readPair(bytes, cursor)) return count;
      if (cursor.keyLength === 0) break;
      if (cursor.keyLength !== 1) continue;
      const type = bytes[cursor.keyStart];
      if (type !== 0x00 && type !== 0x08) continue;
      const valueEnd = cursor.valueStart + cursor.valueLength;
      const shortfall = type === 0x00
        ? rawTxShortfall(bytes, cursor.valueStart, valueEnd)
        : witnessShortfall(bytes, cursor.valueStart, valueEnd);
      if (shortfall === 0) continue;
      // One far claim is unsafe even without any other unfit fields.
      if (shortfall > PSBT_UNFIT_SLACK) return Infinity;
      count++;
      // Once over the limit the caller will refuse; do not walk the rest.
      if (count > PSBT_UNFIT_FIELD_LIMIT) return count;
    }
  }
  // Output maps are not scanned: output key 00 is a redeem script.
  return count;
}
