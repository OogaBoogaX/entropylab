// Silent-payment PSBT checks (BIP 374/375) for src/js/sp-psbt-check.js, split out of
// test/bip352.test.mjs.
import { MiniDocument } from "./mini-dom.mjs";
import { loadAppFunctions } from "./app-slice-harness.mjs";
import { applyPreviewBlocks } from "../scripts/preview-blocks.mjs";
import testR27, { test, test as spRound28Test, test as r30Test, test as numsRootTest } from "node:test";
import spRound28Assert, {
  default as assert,
  default as assertR27,
  default as numsRootAssert,
} from "node:assert/strict";
import {
  Point as SpRound28Point,
  taggedHash as spRound28TaggedHash,
  Point as R30Point,
  scalarFromBytes as r30ScalarFromBytes,
  serUint32 as r30SerUint32,
  taggedHash as r30TaggedHash,
  NUMS_H as NUMS_H_R27,
  Point as PointR27,
  taggedHash as taggedHashR27,
  NUMS_H as numsRootH,
  Point as numsRootPoint,
  taggedHash as numsRootTaggedHash,
  BIP352_K_MAX,
  NUMS_H,
  createLabeledSilentPaymentAddress,
  createSilentPaymentOutputs,
  decodeSilentPaymentAddress,
  deriveSilentPaymentKeys,
  eligibleInputKeys,
  encodeSilentPaymentAddress,
  encodeSpscan,
  encodeSpspend,
  extractInputPubKey,
  formatSpDescriptor,
  generateLabel,
  hrpForNetwork,
  p2trAddressFromXonly,
  scanSilentPaymentOutputs,
  spendPrivForOutput,
  taprootOutputPrivateKey,
  taggedHash,
  inputHash,
  parseWitnessHex,
  serUint32,
  scalarFromBytes,
  Point,
  hexToBytes,
  bytesToHex,
  vinHasSpendData,
} from "../src/js/bip352.js";
import {
  hash160 as spRound28Hash160,
  sha256 as spRound28Sha256,
  hash160 as r30Hash160,
  hash160,
  sha256,
} from "../src/js/hashes.js";
import {
  checkSilentPaymentPsbt as spRound28Check,
  readPsbtMaps as spRound28Read,
  checkSilentPaymentPsbt as r30Check,
  checkSilentPaymentPsbt as checkSilentPaymentPsbtR27,
  checkSilentPaymentPsbt as numsRootCheck,
  checkSilentPaymentPsbt,
  readPsbtMaps,
  verifyDleqProof,
} from "../src/js/sp-psbt-check.js";
import { readFileSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { secp256k1 } from "../src/js/secp256k1.js";

const spRound28Order = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const spRound28Concat = (...chunks) => {
  const out = new Uint8Array(chunks.reduce((total, chunk) => total + chunk.length, 0));
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.length;
  }
  return out;
};
const spRound28Compact = (value) => {
  if (value < 0xfd) return Uint8Array.of(value);
  if (value <= 0xffff) return Uint8Array.of(0xfd, value & 0xff, (value >> 8) & 0xff);
  return Uint8Array.of(
    0xfe,
    value & 0xff,
    (value >> 8) & 0xff,
    (value >> 16) & 0xff,
    (value >>> 24) & 0xff,
  );
};
const spRound28U32le = (value) => Uint8Array.of(
  value & 0xff,
  (value >> 8) & 0xff,
  (value >> 16) & 0xff,
  (value >>> 24) & 0xff,
);
const spRound28Field = (type, value, keyData = new Uint8Array()) => {
  const key = spRound28Concat(spRound28Compact(type), keyData);
  return spRound28Concat(
    spRound28Compact(key.length),
    key,
    spRound28Compact(value.length),
    value,
  );
};
const spRound28Map = (fields) => spRound28Concat(...fields, Uint8Array.of(0));
const spRound28Psbt = (extraGlobals, inputs, outputs) => {
  const globals = [
    spRound28Field(0xfb, spRound28U32le(2)),
    spRound28Field(0x02, spRound28U32le(2)),
    spRound28Field(0x04, spRound28Compact(inputs.length)),
    spRound28Field(0x05, spRound28Compact(outputs.length)),
    ...extraGlobals,
  ];
  return spRound28Concat(
    Uint8Array.of(0x70, 0x73, 0x62, 0x74, 0xff),
    spRound28Map(globals),
    ...inputs.map(spRound28Map),
    ...outputs.map(spRound28Map),
  );
};
const spRound28Input = (txid) => [
  spRound28Field(0x0e, txid),
  spRound28Field(0x0f, spRound28U32le(0)),
];
const spRound28Output = (fields) => [
  spRound28Field(0x03, new Uint8Array(8)),
  ...fields,
];
const spRound28WitnessUtxo = (script) => spRound28Concat(
  new Uint8Array(8),
  spRound28Compact(script.length),
  script,
);
const spRound28P2sh = (redeem) => spRound28Concat(
  Uint8Array.of(0xa9, 0x14),
  spRound28Hash160(redeem),
  Uint8Array.of(0x87),
);
const spRound28PreviousTransaction = (script) => spRound28Concat(
  spRound28U32le(2),
  spRound28Compact(1),
  new Uint8Array(36),
  Uint8Array.of(0),
  Uint8Array.of(0xff, 0xff, 0xff, 0xff),
  spRound28Compact(1),
  new Uint8Array(8),
  spRound28Compact(script.length),
  script,
  new Uint8Array(4),
);
const spRound28Witness = (items) => spRound28Concat(
  spRound28Compact(items.length),
  ...items.map((item) => spRound28Concat(spRound28Compact(item.length), item)),
);
const spRound28Big = (bytes) => {
  let value = 0n;
  for (const byte of bytes) value = (value << 8n) | BigInt(byte);
  return value;
};
const spRound28Big32 = (value) => {
  const out = new Uint8Array(32);
  for (let i = 31; i >= 0; i--) {
    out[i] = Number(value & 0xffn);
    value >>= 8n;
  }
  return out;
};
// Independently construct a BIP374 proof with k=1; no checker code generates
// the proof or the expected validation result.
const spRound28Proof = (a, B) => {
  const G = SpRound28Point.BASE;
  const A = G.multiply(a);
  const C = B.multiply(a);
  const k = 1n;
  const R1 = G.multiply(k);
  const R2 = B.multiply(k);
  const e = spRound28Big(spRound28TaggedHash(
    "BIP0374/challenge",
    A.toBytes(true),
    B.toBytes(true),
    C.toBytes(true),
    G.toBytes(true),
    R1.toBytes(true),
    R2.toBytes(true),
    new Uint8Array(),
  )) % spRound28Order;
  const s = (k + e * a) % spRound28Order;
  return {
    A: A.toBytes(true),
    C: C.toBytes(true),
    proof: spRound28Concat(spRound28Big32(e), spRound28Big32(s)),
  };
};

spRound28Test("PSBTv2 rejects non-four-byte sequence and locktime fields", () => {
  const cases = [
    ["global", 0x03],
    ["input", 0x10],
    ["input", 0x11],
    ["input", 0x12],
  ];
  for (const [scope, type] of cases) {
    const build = (length) => {
      let value = new Uint8Array(length);
      if (length === 4 && type === 0x11) value = spRound28U32le(500000000);
      if (length === 4 && type === 0x12) value = spRound28U32le(1);
      const extra = spRound28Field(type, value);
      const input = [
        ...spRound28Input(new Uint8Array(32).fill(0x11)),
        ...(scope === "input" ? [extra] : []),
      ];
      return spRound28Psbt(
        scope === "global" ? [extra] : [],
        [input],
        [spRound28Output([spRound28Field(0x04, Uint8Array.of(0x51))])],
      );
    };
    spRound28Assert.equal(spRound28Read(build(4)).version, 2);
    for (const length of [0, 3, 5]) {
      spRound28Assert.throws(() => spRound28Read(build(length)));
    }
  }
});

spRound28Test("P2SH-wrapped v1 is ineligible rather than a future SegWit input", () => {
  const generator = SpRound28Point.BASE;
  const scan = generator.multiply(2n);
  const spend = generator.multiply(3n);
  const share = spRound28Proof(1n, scan);
  const redeem = spRound28Concat(
    Uint8Array.of(0x51, 0x20),
    new Uint8Array(32).fill(0x42),
  );
  const previous = spRound28PreviousTransaction(spRound28P2sh(redeem));
  const previousTxid = spRound28Sha256(spRound28Sha256(previous));
  const scanBytes = scan.toBytes(true);
  const psbt = spRound28Psbt(
    [
      spRound28Field(0x07, share.C, scanBytes),
      spRound28Field(0x08, share.proof, scanBytes),
    ],
    [
      [
        ...spRound28Input(new Uint8Array(32).fill(0x11)),
        spRound28Field(0x01, spRound28WitnessUtxo(spRound28Concat(
          Uint8Array.of(0x51, 0x20),
          share.A.slice(1),
        ))),
      ],
      [
        ...spRound28Input(previousTxid),
        spRound28Field(0x00, previous),
        spRound28Field(0x04, redeem),
      ],
    ],
    [spRound28Output([
      spRound28Field(0x09, spRound28Concat(scanBytes, spend.toBytes(true))),
    ])],
  );
  const result = spRound28Check(psbt);
  spRound28Assert.equal(result.overall, "incomplete");
  spRound28Assert.equal(result.outputs.length, 1);
  spRound28Assert.notEqual(result.outputs[0].expectedScript, null);
  spRound28Assert.equal(
    result.problems.some((problem) => problem.code === "future-segwit-input"),
    false,
  );
  spRound28Assert.equal(
    result.problems.some((problem) => problem.code === "input-key-unavailable"),
    false,
  );
});

spRound28Test("P2SH-P2WSH multisig witness signatures require SIGHASH_ALL", () => {
  const generator = SpRound28Point.BASE;
  const scan = generator.multiply(2n);
  const spend = generator.multiply(3n);
  const signature = spRound28Concat(
    Uint8Array.of(0x30, 0x44, 0x02, 0x20),
    new Uint8Array(32).fill(1),
    Uint8Array.of(0x02, 0x20),
    new Uint8Array(32).fill(2),
    Uint8Array.of(0x02), // SIGHASH_NONE
  );
  const witnessScript = spRound28Concat(
    Uint8Array.of(0x51, 0x21),
    generator.multiply(7n).toBytes(true),
    Uint8Array.of(0x51, 0xae),
  );
  const redeem = spRound28Concat(
    Uint8Array.of(0x00, 0x20),
    spRound28Sha256(witnessScript),
  );
  const psbt = spRound28Psbt(
    [],
    [[
      ...spRound28Input(new Uint8Array(32).fill(0x33)),
      spRound28Field(0x01, spRound28WitnessUtxo(spRound28P2sh(redeem))),
      spRound28Field(0x04, redeem),
      spRound28Field(0x07, spRound28Concat(Uint8Array.of(redeem.length), redeem)),
      spRound28Field(0x08, spRound28Witness([
        new Uint8Array(),
        signature,
        witnessScript,
      ])),
    ]],
    [spRound28Output([
      spRound28Field(0x09, spRound28Concat(scan.toBytes(true), spend.toBytes(true))),
      spRound28Field(0x04, spRound28Concat(
        Uint8Array.of(0x51, 0x20),
        spend.toBytes(true).slice(1),
      )),
    ])],
  );
  const result = spRound28Check(psbt);
  spRound28Assert.equal(result.overall, "fail");
  spRound28Assert.equal(
    result.problems.some((problem) => problem.code === "sighash-not-all" && problem.input === 0),
    true,
  );
});

const r30Order = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const r30Amount = Uint8Array.of(0xe8, 0x03, 0, 0, 0, 0, 0, 0);
const r30Concat = (...chunks) => {
  const out = new Uint8Array(chunks.reduce((total, chunk) => total + chunk.length, 0));
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.length;
  }
  return out;
};
const r30Compact = (value) => {
  if (value >= 0xfd) throw new Error("The test fixture needs a wider CompactSize encoder.");
  return Uint8Array.of(value);
};
const r30U32 = (value) => {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, value, true);
  return out;
};
const r30Field = (type, value, keyData = new Uint8Array()) => {
  const key = r30Concat(r30Compact(type), keyData);
  return r30Concat(r30Compact(key.length), key, r30Compact(value.length), value);
};
const r30Map = (...fields) => r30Concat(...fields, Uint8Array.of(0));
const r30Push = (bytes) => r30Concat(r30Compact(bytes.length), bytes);
const r30Witness = (items) => r30Concat(r30Compact(items.length), ...items.map(r30Push));
const r30Big32 = (value) => {
  const out = new Uint8Array(32);
  for (let i = 31; i >= 0; i--) {
    out[i] = Number(value & 0xffn);
    value >>= 8n;
  }
  return out;
};
const r30Big = (bytes) => {
  let value = 0n;
  for (const byte of bytes) value = (value << 8n) | BigInt(byte);
  return value;
};
const r30Proof = (secret, A, B, C) => {
  const nonce = 5n;
  const r1 = R30Point.BASE.multiply(nonce);
  const r2 = B.multiply(nonce);
  const e = r30Big(r30TaggedHash(
    "BIP0374/challenge",
    A.toBytes(true),
    B.toBytes(true),
    C.toBytes(true),
    R30Point.BASE.toBytes(true),
    r1.toBytes(true),
    r2.toBytes(true),
    new Uint8Array(),
  )) % r30Order;
  return r30Concat(r30Big32(e), r30Big32((nonce + e * secret) % r30Order));
};
const r30Fixture = (version) => {
  const key = R30Point.BASE.toBytes(true);
  const wpkh = r30Concat(Uint8Array.of(0x00, 0x14), r30Hash160(key));
  const signature = Uint8Array.of(0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x01);
  const redeem = version === 0
    ? wpkh
    : r30Concat(Uint8Array.of(0x51, 0x20), new Uint8Array(32).fill(7));
  const finalWitness = version === 0
    ? r30Witness([signature, key])
    : r30Witness([new Uint8Array()]);
  const p2sh = r30Concat(Uint8Array.of(0xa9, 0x14), r30Hash160(redeem), Uint8Array.of(0x87));
  const txid0 = new Uint8Array(32).fill(0x11);
  const txid1 = new Uint8Array(32).fill(0x22);
  const outpoint0 = r30Concat(txid0, r30U32(0));
  const secret = version === 0 ? 2n : 1n;
  const A = R30Point.BASE.multiply(secret);
  const scan = R30Point.BASE.multiply(3n);
  const spend = R30Point.BASE.multiply(4n);
  const share = scan.multiply(secret);
  const proof = r30Proof(secret, A, scan, share);
  const inputHash = r30ScalarFromBytes(r30TaggedHash("BIP0352/Inputs", outpoint0, A.toBytes(true)));
  const sharedSecret = share.multiply(inputHash);
  const tweak = r30ScalarFromBytes(r30TaggedHash(
    "BIP0352/SharedSecret",
    sharedSecret.toBytes(true),
    r30SerUint32(0),
  ));
  const outputKey = spend.add(R30Point.BASE.multiply(tweak));
  const outputScript = r30Concat(Uint8Array.of(0x51, 0x20), outputKey.toBytes(true).slice(1));
  const utxo = (script) => r30Concat(r30Amount, r30Push(script));
  const globals = r30Map(
    r30Field(0xfb, r30U32(2)),
    r30Field(0x02, r30U32(2)),
    r30Field(0x04, r30Compact(2)),
    r30Field(0x05, r30Compact(1)),
    r30Field(0x07, share.toBytes(true), scan.toBytes(true)),
    r30Field(0x08, proof, scan.toBytes(true)),
  );
  const input0 = r30Map(
    r30Field(0x0e, txid0),
    r30Field(0x0f, r30U32(0)),
    r30Field(0x01, utxo(wpkh)),
    r30Field(0x06, Uint8Array.of(0, 0, 0, 0), key),
  );
  const input1 = r30Map(
    r30Field(0x0e, txid1),
    r30Field(0x0f, r30U32(1)),
    r30Field(0x01, utxo(p2sh)),
    r30Field(0x04, redeem),
    r30Field(0x07, r30Push(redeem)),
    r30Field(0x08, finalWitness),
  );
  const output = r30Map(
    r30Field(0x03, r30Amount),
    r30Field(0x04, outputScript),
    r30Field(0x09, r30Concat(scan.toBytes(true), spend.toBytes(true))),
  );
  return r30Concat(Uint8Array.of(0x70, 0x73, 0x62, 0x74, 0xff), globals, input0, input1, output);
};

r30Test("BIP375 treats a finalized nested v1 program as an unverified witness spend", () => {
  const result = r30Check(r30Fixture(1));
  assert.ok(!result.problems.some((problem) => problem.code === "sighash-not-all" && problem.input === 1));
  assert.equal(result.outputs[0].matches, true);
  assert.ok(result.problems.some((problem) => problem.code === "sighash-unverified" && problem.input === 1));
  assert.equal(result.overall, "incomplete");
});

r30Test("BIP375 keeps finalized P2SH-P2WPKH checking unchanged", () => {
  const result = r30Check(r30Fixture(0));
  assert.equal(result.outputs[0].matches, true);
  assert.equal(result.overall, "ok");
  assert.ok(!result.problems.some((problem) => problem.code === "sighash-unverified"));
});

const concatR27 = (...chunks) => {
  const out = new Uint8Array(chunks.reduce((total, chunk) => total + chunk.length, 0));
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.length;
  }
  return out;
};

// Every CompactSize in these fixtures is below 0xfd.
const compactR27 = (value) => {
  if (value >= 0xfd) throw new Error("Round 27 test fixture is too large.");
  return Uint8Array.of(value);
};

const fieldR27 = (type, value, keyData = new Uint8Array()) => {
  const key = concatR27(compactR27(type), keyData);
  return concatR27(compactR27(key.length), key, compactR27(value.length), value);
};

const mapR27 = (...fields) => concatR27(...fields, Uint8Array.of(0));

const inputR27 = (script, txidByte, fields) => mapR27(
  fieldR27(0x01, concatR27(new Uint8Array(8), compactR27(script.length), script)),
  fieldR27(0x0e, new Uint8Array(32).fill(txidByte)),
  fieldR27(0x0f, Uint8Array.of(0, 0, 0, 0)),
  ...fields,
);

const psbtR27 = (inputs) => concatR27(
  Uint8Array.of(0x70, 0x73, 0x62, 0x74, 0xff),
  mapR27(
    fieldR27(0x02, Uint8Array.of(2, 0, 0, 0)),
    fieldR27(0x04, compactR27(inputs.length)),
    fieldR27(0x05, compactR27(0)),
    fieldR27(0xfb, Uint8Array.of(2, 0, 0, 0)),
  ),
  ...inputs,
);

const generatorR27 = PointR27.BASE.toBytes(true);
// These fields make the check applicable. Their proof is deliberately not
// verified because the carrying inputs below are ineligible and have no key.
const spFieldsR27 = () => [
  fieldR27(0x1d, generatorR27, generatorR27),
  fieldR27(0x1e, new Uint8Array(64), generatorR27),
];

const assertShortRootFailsR27 = (psbt) => {
  const result = checkSilentPaymentPsbtR27(psbt);
  assertR27.equal(result.overall, "fail");
  assertR27.ok(result.problems.some((problem) => problem.message.includes("PSBT_IN_TAP_MERKLE_ROOT")));
};

testR27("BIP371 rejects a one-byte merkle root before the key-path return", () => {
  const prevout = concatR27(Uint8Array.of(0x51, 0x20), generatorR27.slice(1));
  const psbt = psbtR27([
    inputR27(prevout, 0, [
      fieldR27(0x13, new Uint8Array(64)),
      fieldR27(0x18, Uint8Array.of(0)),
    ]),
    inputR27(Uint8Array.of(0x52), 1, spFieldsR27()),
  ]);
  assertShortRootFailsR27(psbt);
});

testR27("BIP371 rejects a one-byte merkle root before the finalized NUMS return", () => {
  // Independently construct a BIP341 NUMS script-path prevout. The current
  // checker returns this input as ineligible before reading field 0x18.
  const leafScript = Uint8Array.of(0x51);
  const leafRoot = taggedHashR27(
    "TapLeaf",
    Uint8Array.of(0xc0),
    compactR27(leafScript.length),
    leafScript,
  );
  const internalPoint = PointR27.fromBytes(concatR27(Uint8Array.of(2), NUMS_H_R27));
  const tweakBytes = taggedHashR27("TapTweak", NUMS_H_R27, leafRoot);
  let tweak = 0n;
  for (const byte of tweakBytes) tweak = (tweak << 8n) | BigInt(byte);
  const outputPoint = tweak === 0n
    ? internalPoint
    : internalPoint.add(PointR27.BASE.multiply(tweak));
  const outputKey = outputPoint.toBytes(true);
  const control = concatR27(Uint8Array.of(0xc0 | (outputKey[0] & 1)), NUMS_H_R27);
  const prevout = concatR27(Uint8Array.of(0x51, 0x20), outputKey.slice(1));
  const witness = concatR27(
    compactR27(2),
    compactR27(leafScript.length),
    leafScript,
    compactR27(control.length),
    control,
  );
  const psbt = psbtR27([
    inputR27(prevout, 2, [
      fieldR27(0x08, witness),
      fieldR27(0x18, Uint8Array.of(0)),
      ...spFieldsR27(),
    ]),
  ]);
  assertShortRootFailsR27(psbt);
});

const numsRootConcat = (...chunks) => {
  const out = new Uint8Array(chunks.reduce((total, chunk) => total + chunk.length, 0));
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.length;
  }
  return out;
};

const numsRootCompactSize = (value) => {
  numsRootAssert.ok(value >= 0 && value < 0xfd);
  return Uint8Array.of(value);
};

const numsRootField = (type, value, keyData = new Uint8Array()) => {
  const key = numsRootConcat(Uint8Array.of(type), keyData);
  return numsRootConcat(
    numsRootCompactSize(key.length),
    key,
    numsRootCompactSize(value.length),
    value,
  );
};

const numsRootMap = (...fields) => numsRootConcat(...fields, Uint8Array.of(0));

const numsRootU32 = (value) => {
  const bytes = new Uint8Array(4);
  new DataView(bytes.buffer).setUint32(0, value, true);
  return bytes;
};

// Construct the leaf root and output key directly from BIP341, independently
// of the control-block verification in sp-psbt-check.js.
const numsRootScript = Uint8Array.of(0x51);
const numsRootLeafVersion = 0xc0;
const numsRootRoot = numsRootTaggedHash(
  "TapLeaf",
  Uint8Array.of(numsRootLeafVersion),
  Uint8Array.of(numsRootScript.length),
  numsRootScript,
);
const numsRootTweakBytes = numsRootTaggedHash("TapTweak", numsRootH, numsRootRoot);
let numsRootTweak = 0n;
for (const byte of numsRootTweakBytes) numsRootTweak = (numsRootTweak << 8n) | BigInt(byte);
const numsRootInternal = numsRootPoint.fromBytes(numsRootConcat(Uint8Array.of(2), numsRootH));
const numsRootOutputPoint = numsRootTweak === 0n
  ? numsRootInternal
  : numsRootInternal.add(numsRootPoint.BASE.multiply(numsRootTweak));
const numsRootOutput = numsRootOutputPoint.toBytes(true);
const numsRootControl = numsRootConcat(
  Uint8Array.of(numsRootLeafVersion | (numsRootOutput[0] & 1)),
  numsRootH,
);
const numsRootPrevout = numsRootConcat(Uint8Array.of(0x51, 0x20), numsRootOutput.slice(1));
const numsRootSpInfo = numsRootConcat(
  numsRootPoint.BASE.toBytes(true),
  numsRootPoint.BASE.multiply(2n).toBytes(true),
);

const numsRootPsbt = (merkleRoot) => {
  const inputFields = [
    numsRootField(0x0e, new Uint8Array(32)),
    numsRootField(0x0f, new Uint8Array(4)),
    numsRootField(0x01, numsRootConcat(
      new Uint8Array(8),
      numsRootCompactSize(numsRootPrevout.length),
      numsRootPrevout,
    )),
    numsRootField(
      0x15,
      numsRootConcat(numsRootScript, Uint8Array.of(numsRootLeafVersion)),
      numsRootControl,
    ),
  ];
  if (merkleRoot !== null) inputFields.push(numsRootField(0x18, merkleRoot));
  return numsRootConcat(
    Uint8Array.of(0x70, 0x73, 0x62, 0x74, 0xff),
    numsRootMap(
      numsRootField(0xfb, numsRootU32(2)),
      numsRootField(0x02, numsRootU32(2)),
      numsRootField(0x04, Uint8Array.of(1)),
      numsRootField(0x05, Uint8Array.of(1)),
    ),
    numsRootMap(...inputFields),
    numsRootMap(
      numsRootField(0x03, new Uint8Array(8)),
      numsRootField(0x09, numsRootSpInfo),
    ),
  );
};

numsRootTest("BIP375 leaf-only NUMS rejects a short taproot merkle root", () => {
  numsRootAssert.equal(numsRootCheck(numsRootPsbt(null)).overall, "incomplete");
  const result = numsRootCheck(numsRootPsbt(Uint8Array.of(0)));
  numsRootAssert.equal(result.overall, "fail");
  numsRootAssert.ok(result.problems.some((problem) => problem.code === "check-failed"));
});

numsRootTest("BIP375 leaf-only NUMS rejects a mismatched taproot merkle root", () => {
  numsRootAssert.equal(numsRootCheck(numsRootPsbt(null)).overall, "incomplete");
  const wrongRoot = numsRootRoot.slice();
  wrongRoot[0] ^= 1;
  const result = numsRootCheck(numsRootPsbt(wrongRoot));
  numsRootAssert.equal(result.overall, "fail");
  numsRootAssert.ok(result.problems.some((problem) => problem.code === "check-failed"));
});

numsRootTest("BIP375 leaf-only NUMS accepts its matching taproot merkle root", () => {
  const baseline = numsRootCheck(numsRootPsbt(null));
  numsRootAssert.equal(baseline.overall, "incomplete");
  numsRootAssert.deepEqual(numsRootCheck(numsRootPsbt(numsRootRoot)), baseline);
});

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const vectors = JSON.parse(readFileSync(join(root, "test/fixtures/bip352-send-and-receive.json"), "utf8"));

const parseCsvByHeader = (text) => {
  const rows = [];
  let row = [];
  let field = "";
  let quoted = false;
  const source = text.replace(/^\uFEFF/, "");
  for (let i = 0; i < source.length; i++) {
    const character = source[i];
    if (quoted) {
      if (character === '"' && source[i + 1] === '"') {
        field += '"';
        i++;
      } else if (character === '"') quoted = false;
      else field += character;
      continue;
    }
    if (character === '"' && field === "") quoted = true;
    else if (character === ",") {
      row.push(field);
      field = "";
    } else if (character === "\n") {
      row.push(field);
      rows.push(row);
      row = [];
      field = "";
    } else if (character !== "\r") field += character;
  }
  if (field || row.length) {
    row.push(field);
    rows.push(row);
  }
  const headers = rows.shift().map((header) => header.trim().toLowerCase());
  return rows.filter((cells) => cells.some((cell) => cell.trim())).map((cells) => Object.fromEntries(
    headers.map((header, index) => [header, (cells[index] || "").trim()]),
  ));
};

const bip374Rows = parseCsvByHeader(readFileSync(join(root, "test/fixtures/bip375/bip374-verify-proof.csv"), "utf8"));
const csvCell = (row, names, optional = false) => {
  for (const name of names) {
    if (Object.hasOwn(row, name)) return row[name];
  }
  if (optional) return "";
  throw new Error(`Missing CSV column: ${names.join("/")}`);
};
const csvBytes = (row, names, optional = false) => {
  const value = csvCell(row, names, optional).replace(/^0x/, "");
  if (!value) return undefined;
  try {
    return hexToBytes(value);
  } catch {
    // Malformed encodings are inputs to VerifyProof, not a reason for the
    // vector runner itself to throw; the API must return false for them.
    return value;
  }
};

for (const [index, row] of bip374Rows.entries()) {
  const comment = csvCell(row, ["comment"], true) || `row ${index}`;
  test(`BIP-374 verify-proof row ${index}: ${comment}`, () => {
    const input = {
      A: csvBytes(row, ["point_a"]),
      B: csvBytes(row, ["point_b"]),
      C: csvBytes(row, ["point_c"]),
      G: csvBytes(row, ["point_g"]),
      proof: csvBytes(row, ["proof"]),
      // An empty message cell maps to undefined: no optional message.
      message: csvBytes(row, ["message"]),
    };
    const expected = csvCell(row, ["result_success"]).toUpperCase() === "TRUE";
    assert.equal(verifyDleqProof(input), expected, comment);
  });
}

const bip375Vectors = JSON.parse(readFileSync(join(root, "test/fixtures/bip375/bip375-test-vectors.json"), "utf8"));
const vectorEntries = (value) => Array.isArray(value)
  ? value
  : Object.values(value || {}).flatMap((entry) => Array.isArray(entry) ? entry : [entry]);
const vectorDescription = (vector, index) => vector.description || vector.comment || vector.name || `entry ${index}`;
const vectorPsbt = (vector) => {
  const encoded = vector.psbt || vector.base64 || vector.psbt_base64;
  assert.equal(typeof encoded, "string", "vector must carry its base64 PSBT");
  return new Uint8Array(Buffer.from(encoded, "base64"));
};

// All four sequential BIP375 validation steps are implemented: structure,
// ECDH coverage/DLEQ, input eligibility, and output derivation. The v1.2.0
// "task" field records the expected downstream task; it does not select which
// validation steps run. "supplementary" is deliberately never consulted.
// Pin every published vector to one verdict. Each reason is a fact about the
// vector, not a result obtained by running the checker: the three incomplete
// vectors leave PSBT_OUT_SCRIPT unset; the other in-progress vectors have
// computed scripts and no unreadable finalized input.
const bip375ValidExpectations = new Map([
  ["Can Finalize: one P2PKH input single-signer", ["ok", "Can Finalize; every SP output script is set"]],
  ["Can Finalize: one P2WPKH input with PSBT_GLOBAL_TX_MODIFIABLE omitted", ["ok", "Can Finalize; every SP output script is set"]],
  ["Can Finalize: two inputs single-signer using global ECDH share", ["ok", "Can Finalize; every SP output script is set"]],
  ["Can Finalize: two inputs single-signer using per-input ECDH shares", ["ok", "Can Finalize; every SP output script is set"]],
  ["Can Finalize: two inputs / two sp outputs with mixed global and per-input ECDH shares", ["ok", "Can Finalize; every SP output script is set"]],
  ["Can Finalize: one input / one sp output with both global and per-input ECDH shares", ["ok", "Can Finalize; every SP output script is set"]],
  ["Can Finalize: three sp outputs (different scan keys) with multiple global ECDH shares", ["ok", "Can Finalize; every SP output script is set"]],
  ["Can Finalize: one P2TR input signed with SIGHASH_DEFAULT", ["ok", "Can Finalize; every SP output script is set"]],
  ["Can Finalize: one P2WPKH input / two mixed outputs - labeled sp output and BIP 32 change", ["ok", "Can Finalize; every SP output script is set"]],
  ["Can Finalize: one input / two sp outputs - output 0 has no label / output 1 uses label=0 convention for sp change", ["ok", "Can Finalize; every SP output script is set"]],
  ["Can Finalize: three sp outputs (same scan key) - output 0 uses label=1, outputs 1 and 2 uses label=2 (same spend key)", ["ok", "Can Finalize; every SP output script is set"]],
  ["Can Finalize: two inputs using per-input ECDH shares - only eligible inputs contribute shares (P2SH excluded)", ["ok", "Can Finalize; every SP output script is set"]],
  ["Can Finalize: two inputs using global ECDH share - only eligible inputs contribute shares (P2SH excluded)", ["ok", "Can Finalize; every SP output script is set"]],
  ["Can Finalize: two mixed input types - only eligible inputs contribute ECDH shares (NUMS internal key excluded)", ["ok", "Can Finalize; every SP output script is set"]],
  ["Can Finalize: two mixed input types - only eligible inputs contribute ECDH shares (uncompressed P2PKH excluded)", ["ok", "Can Finalize; every SP output script is set"]],
  ["Can Finalize: P2WPKH input with ineligible P2SH multisig input declaring SIGHASH_ALL", ["ok", "Can Finalize; every SP output script is set"]],
  ["Can Finalize: three sp outputs (same scan key) - each output has distinct k value", ["ok", "Can Finalize; every SP output script is set"]],
  ["Can Finalize: three sp outputs (same scan key) / two regular outputs - k values assigned independently of output index", ["ok", "Can Finalize; every SP output script is set"]],
  ["Can Finalize: P2WPKH with decoy PSBT_IN_BIP32_DERIVATION before the matching key", ["ok", "Can Finalize; every SP output script is set"]],
  ["Can Finalize: P2PKH with decoy PSBT_IN_BIP32_DERIVATION before the matching key", ["ok", "Can Finalize; every SP output script is set"]],
  ["In Progress: two P2TR inputs, neither is signed", ["ok", "No SP output script is missing; neither P2TR input is signed"]],
  ["In Progress: one P2TR input / one sp output with no ECDH shares when PSBT_OUT_SCRIPT field is not set", ["incomplete", "The SP output has no PSBT_OUT_SCRIPT"]],
  ["In Progress: two inputs / one sp output, input 1 missing ECDH share when PSBT_OUT_SCRIPT field is not set", ["incomplete", "The SP output has no PSBT_OUT_SCRIPT"]],
  ["In Progress: one input / two sp outputs, input 0 missing ECDH share for output 0 when PSBT_OUT_SCRIPT field is not set", ["incomplete", "The vector leaves PSBT_OUT_SCRIPT unset"]],
  ["In Progress: two mixed input types - only eligible inputs contribute ECDH shares (bare OP_2 excluded, not a segwit v2 witness program)", ["ok", "No SP output script is missing; bare OP_2 is ineligible, not a future witness input"]],
  ["In Progress: large PSBT with nine mixed inputs / six outputs - some inputs signed", ["ok", "No SP output script is missing; only some inputs are signed"]],
].map(([description, expectation]) => [description.toLowerCase(), expectation]));

for (const [index, vector] of vectorEntries(bip375Vectors.valid).entries()) {
  const description = vectorDescription(vector, index);
  const expectation = bip375ValidExpectations.get(description.toLowerCase());
  test(`BIP-375 valid: ${description}`, () => {
    assert.ok(expectation, `no pinned expected overall for ${description}`);
    const [expectedOverall, reason] = expectation;
    const report = checkSilentPaymentPsbt(vectorPsbt(vector));
    assert.equal(report.applies, true, description);
    assert.equal(report.overall, expectedOverall, `${description}: ${reason}; ${JSON.stringify(report.problems)}`);
    const failures = report.problems.filter((problem) => !["outputs-not-computed", "sighash-unverified", "prevout-unproven", "share-on-ineligible-input"].includes(problem.code));
    assert.deepEqual(failures, [], `${description}: ${reason}`);
  });
}

const bip375CategoryCodes = {
  "psbt structure": [
    "psbt-structure",
    "check-failed",
    "invalid-sp-field",
    "label-without-sp-info",
    "missing-output-script",
    "sp-field-in-v0",
  ],
  "ecdh coverage": [
    "missing-ecdh-share",
    "missing-dleq-proof",
    "invalid-dleq-proof",
    "input-key-unavailable",
    "unused-ecdh-share",
  ],
  "input eligibility": [
    "future-segwit-input",
    "sighash-not-all",
    "tx-modifiable",
    "signed-before-sp-output",
  ],
  "output scripts": ["output-mismatch", "output-derivation-failed"],
};

/*
 * The NUMS internal-key and non-P2WPKH redeem-script vectors report
 * "check-failed" because input analysis rejects their prevout inconsistencies.
 * The NUMS-only output-derivation vector reports "missing-ecdh-share"
 * because it has no eligible input. Both point-at-infinity key-sum vectors
 * report "input-key-unavailable" because key-sum construction fails before
 * global-proof or output-script validation.
 */
const bip375EarlyProblemCodes = [
  [/P2TR input 1 with a NUMS PSBT_IN_TAP_INTERNAL_KEY/i, "check-failed"],
  [/P2SH-P2WPKH input 1 with a non-P2WPKH PSBT_IN_REDEEM_SCRIPT/i, "check-failed"],
  [/P2TR input with NUMS internal key cannot derive sp output/i, "missing-ecdh-share"],
  [/eligible input keys sum to the point at infinity/i, "input-key-unavailable"],
];

for (const [index, vector] of vectorEntries(bip375Vectors.invalid).entries()) {
  const description = vectorDescription(vector, index);
  test(`BIP-375 invalid: ${description}`, () => {
    const report = checkSilentPaymentPsbt(vectorPsbt(vector));
    assert.equal(report.overall, "fail", description);
    assert.ok(report.problems.length > 0, description);

    const early = bip375EarlyProblemCodes.find(([pattern]) => pattern.test(description));
    if (early) {
      assert.ok(
        report.problems.some((problem) => problem.code === early[1]),
        `${description}: ${JSON.stringify(report.problems)}`,
      );
      return;
    }

    const match = /^([^:]+):/.exec(description);
    const category = match && match[1].trim().toLowerCase();
    const codes = bip375CategoryCodes[category];
    assert.ok(codes, `unknown BIP-375 category: ${description}`);
    assert.ok(
      report.problems.some((problem) => codes.includes(problem.code)),
      `${description}: expected one of ${codes.join(", ")}; got ${JSON.stringify(report.problems)}`,
    );
  });
}

test("BIP-375 reports a PSBT truncated after its magic as a structure failure", () => {
  const report = checkSilentPaymentPsbt(hexToBytes("70736274ff"));
  assert.equal(report.overall, "fail", JSON.stringify(report.problems));
  assert.ok(
    report.problems.some((problem) => problem.code === "psbt-structure"),
    JSON.stringify(report.problems),
  );
});

test("BIP-375 rejects a signature before every SP output script is set", () => {
  const description = "input signed before every sp output has PSBT_OUT_SCRIPT";
  const vector = vectorEntries(bip375Vectors.invalid).find((entry) => (
    /signed before every sp output/i.test(vectorDescription(entry, 0))
  ));
  assert.ok(vector, description);
  const report = checkSilentPaymentPsbt(vectorPsbt(vector));
  assert.equal(report.overall, "fail", description);
  assert.ok(
    report.problems.some((problem) => problem.code === "signed-before-sp-output"),
    `${description}: ${JSON.stringify(report.problems)}`,
  );
});

const joinTestBytes = (...chunks) => {
  const result = new Uint8Array(chunks.reduce((length, chunk) => length + chunk.length, 0));
  let offset = 0;
  for (const chunk of chunks) {
    result.set(chunk, offset);
    offset += chunk.length;
  }
  return result;
};

const encodeTestCompactSize = (value) => {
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

const serializeTestWitness = (items) => joinTestBytes(
  encodeTestCompactSize(items.length),
  ...items.flatMap((item) => [encodeTestCompactSize(item.length), item]),
);

const encodeTestPsbtMap = (map) => {
  const chunks = [];
  for (const entry of map) {
    const key = joinTestBytes(encodeTestCompactSize(entry.type), entry.keyData);
    chunks.push(
      encodeTestCompactSize(key.length),
      key,
      encodeTestCompactSize(entry.value.length),
      entry.value,
    );
  }
  chunks.push(Uint8Array.of(0));
  return joinTestBytes(...chunks);
};

const serializeTestPsbt = (psbt) => joinTestBytes(
  Uint8Array.of(0x70, 0x73, 0x62, 0x74, 0xff),
  encodeTestPsbtMap(psbt.globals),
  ...psbt.inputs.map(encodeTestPsbtMap),
  ...psbt.outputs.map(encodeTestPsbtMap),
);

const setTestPsbtField = (map, type, value) => {
  for (let i = map.length - 1; i >= 0; i--) {
    if (map[i].type === type) map.splice(i, 1);
  }
  if (value !== null) map.push({ type, keyData: new Uint8Array(), value });
};

// Give a legacy input a real prevout transaction without changing the valid
// vector's BIP352 input_hash. The other input is made witness-UTXO-only and
// carries the old smallest outpoint; the new legacy outpoint is chosen above
// it. Thus the eligible key sum, smallest outpoint, ECDH shares, and SP scripts
// stay valid.
const setTestTwoInputLegacyPrevout = (psbt, input, prevout) => {
  assert.equal(psbt.inputs.length, 2, "this fixture mutation needs its two-input outpoint anchor");
  const anchorIndex = input === 0 ? 1 : 0;
  const anchor = psbt.inputs[anchorIndex];
  const target = psbt.inputs[input];
  assert.ok(anchor.some((entry) => entry.type === 0x01), "the outpoint anchor must have a witness UTXO");
  // The anchor is the vector's native P2WPKH input. Its full previous
  // transaction can be dropped, and must be dropped if its outpoint changes.
  setTestPsbtField(anchor, 0x00, null);
  const outpoint = (map) => {
    const txid = map.find((entry) => entry.type === 0x0e);
    const index = map.find((entry) => entry.type === 0x0f);
    assert.ok(txid && index, "both inputs must carry their v2 outpoint");
    return joinTestBytes(txid.value, index.value);
  };
  const targetOutpoint = outpoint(target);
  const anchorOutpoint = outpoint(anchor);
  const smallest = bytesToHex(targetOutpoint) < bytesToHex(anchorOutpoint) ? targetOutpoint : anchorOutpoint;
  const smallestHex = bytesToHex(smallest);
  setTestPsbtField(anchor, 0x0e, smallest.slice(0, 32));
  setTestPsbtField(anchor, 0x0f, smallest.slice(32, 36));

  for (let nonce = 0; nonce < 0x100000000; nonce++) {
    const locktime = new Uint8Array(4);
    new DataView(locktime.buffer).setUint32(0, nonce, true);
    const transaction = joinTestBytes(
      Uint8Array.of(2, 0, 0, 0),
      Uint8Array.of(1),
      new Uint8Array(36),
      Uint8Array.of(0),
      Uint8Array.of(0xff, 0xff, 0xff, 0xff),
      Uint8Array.of(1),
      new Uint8Array(8),
      encodeTestCompactSize(prevout.length),
      prevout,
      locktime,
    );
    const txid = sha256(sha256(transaction));
    const index = new Uint8Array(4);
    const candidate = joinTestBytes(txid, index);
    if (bytesToHex(candidate) <= smallestHex) continue;
    setTestPsbtField(target, 0x0e, txid);
    setTestPsbtField(target, 0x0f, index);
    setTestPsbtField(target, 0x00, transaction);
    setTestPsbtField(target, 0x01, null);
    return;
  }
  throw new Error("Could not preserve the fixture's smallest outpoint.");
};

const numsMixedPsbt = () => {
  const vector = vectorEntries(bip375Vectors.valid).find((entry) => (
    /NUMS internal key excluded/.test(vectorDescription(entry, 0))
  ));
  assert.ok(vector, "the valid mixed-input NUMS vector must exist");
  const psbt = readPsbtMaps(vectorPsbt(vector));
  const numsHex = bytesToHex(NUMS_H);
  const index = psbt.inputs.findIndex((map) => map.some((entry) => (
    entry.type === 0x17 && bytesToHex(entry.value) === numsHex
  )));
  assert.notEqual(index, -1, "the valid vector must contain its NUMS input");
  const map = psbt.inputs[index];
  // The excluded input deliberately has no ECDH share. If it were counted as
  // eligible, the computed SP outputs would lose coverage and validation fail.
  for (let i = map.length - 1; i >= 0; i--) {
    if (map[i].type === 0x1d || map[i].type === 0x1e) map.splice(i, 1);
  }
  return { psbt, index };
};

const setTestNumsPrevout = (map, outputPoint) => {
  const utxo = map.find((entry) => entry.type === 0x01);
  assert.ok(utxo, "the NUMS input must have a witness UTXO");
  assert.equal(utxo.value.length, 43);
  assert.equal(utxo.value[8], 0x22);
  assert.equal(utxo.value[9], 0x51);
  assert.equal(utxo.value[10], 0x20);
  utxo.value.set(outputPoint.toBytes(true).slice(1), 11);
};

const testNumsOutputPoint = (merkleRoot) => {
  const internalPoint = Point.fromBytes(joinTestBytes(Uint8Array.of(2), NUMS_H));
  const tweak = scalarFromBytes(taggedHash("TapTweak", NUMS_H, merkleRoot));
  return internalPoint.add(Point.BASE.multiply(tweak));
};

const numsScriptPathPsbt = (mutate = null, leafScript = null, witnessItems = [], leafVersion = 0xc0) => {
  const { psbt, index } = numsMixedPsbt();
  const map = psbt.inputs[index];
  const script = leafScript || Uint8Array.of(0x51); // OP_TRUE.
  const leafHash = taggedHash(
    "TapLeaf",
    Uint8Array.of(leafVersion),
    Uint8Array.of(script.length),
    script,
  );
  const pathNode = hexToBytes("42".repeat(32));
  const rootFirst = bytesToHex(leafHash) < bytesToHex(pathNode);
  const merkleRoot = taggedHash(
    "TapBranch",
    rootFirst ? leafHash : pathNode,
    rootFirst ? pathNode : leafHash,
  );
  const outputPoint = testNumsOutputPoint(merkleRoot);
  const parity = outputPoint.toBytes(true)[0] === 0x03 ? 1 : 0;
  const control = joinTestBytes(Uint8Array.of(leafVersion | parity), NUMS_H, pathNode);
  if (mutate) mutate(script, control);

  setTestNumsPrevout(map, outputPoint);
  setTestPsbtField(map, 0x17, null);
  setTestPsbtField(map, 0x18, null);
  setTestPsbtField(map, 0x07, null);
  setTestPsbtField(map, 0x08, serializeTestWitness([...witnessItems, script, control]));
  return serializeTestPsbt(psbt);
};

test("BIP-375 verifies a NUMS script-path control block before excluding its input", () => {
  const accepted = checkSilentPaymentPsbt(numsScriptPathPsbt());
  // OP_TRUE is not a recognised signature template, even with no arguments.
  assert.equal(accepted.overall, "incomplete", JSON.stringify(accepted.problems));
  assert.ok(accepted.problems.some((problem) => problem.code === "sighash-unverified"), JSON.stringify(accepted.problems));

  const invalid = [
    ["a changed path node", (script, control) => { control[33] ^= 1; }],
    ["a changed leaf script", (script) => { script[0] = 0x00; }],
    ["a flipped output parity bit", (script, control) => { control[0] ^= 1; }],
  ];
  for (const [description, mutate] of invalid) {
    const report = checkSilentPaymentPsbt(numsScriptPathPsbt(mutate));
    assert.equal(report.overall, "fail", `${description}: ${JSON.stringify(report.problems)}`);
  }
});

test("BIP-375 accepts NUMS internal-key exclusions with and without a merkle root", () => {
  for (const merkleRoot of [null, hexToBytes("33".repeat(32))]) {
    const { psbt, index } = numsMixedPsbt();
    const map = psbt.inputs[index];
    setTestPsbtField(map, 0x07, null);
    setTestPsbtField(map, 0x08, null);
    setTestPsbtField(map, 0x18, merkleRoot);
    const root = merkleRoot === null ? new Uint8Array() : merkleRoot;
    setTestNumsPrevout(map, testNumsOutputPoint(root));

    const report = checkSilentPaymentPsbt(serializeTestPsbt(psbt));
    const label = merkleRoot === null ? "without a merkle root" : "with a merkle root";
    assert.equal(report.overall, "ok", `${label}: ${JSON.stringify(report.problems)}`);
  }
});

const finalizedP2wshMultisigPsbt = (secondSighash, secondSignature = null) => {
  const vector = vectorEntries(bip375Vectors.valid).find((entry) => (
    /P2WPKH input with ineligible P2SH multisig input declaring SIGHASH_ALL/.test(vectorDescription(entry, 0))
  ));
  assert.ok(vector, "the valid P2SH multisig vector must exist");
  const psbt = readPsbtMaps(vectorPsbt(vector));
  const input = psbt.inputs.findIndex((map) => map.some((entry) => entry.type === 0x04));
  assert.notEqual(input, -1, "the vector must contain its P2SH input");
  const map = psbt.inputs[input];
  for (const type of [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x07, 0x08]) {
    setTestPsbtField(map, type, null);
  }

  // A standard 2-of-2 bare multisig witness script. Both compressed keys are
  // published constants already used by the BIP test cases above.
  const script = joinTestBytes(
    Uint8Array.of(0x52, 0x21),
    hexToBytes("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"),
    Uint8Array.of(0x21),
    hexToBytes("03ad1d8e89212f0b92c74d23bb710c00662ad1470198ac48c43f7d6f93a2a26873"),
    Uint8Array.of(0x52, 0xae),
  );
  const prevout = joinTestBytes(Uint8Array.of(0x00, 0x20), sha256(script));
  // Strict DER with r=s=1; only the trailing sighash byte is under test.
  const signature = (sighash) => hexToBytes(`3006020101020101${sighash}`);
  const witness = [
    new Uint8Array(),
    signature("01"),
    secondSignature || signature(secondSighash),
    script,
  ];
  setTestPsbtField(map, 0x01, joinTestBytes(new Uint8Array(8), encodeTestCompactSize(prevout.length), prevout));
  setTestPsbtField(map, 0x05, script);
  setTestPsbtField(map, 0x08, serializeTestWitness(witness));
  return { bytes: serializeTestPsbt(psbt), input };
};

test("BIP-375 checks strict DER and sighash bytes in finalized P2WSH multisig signatures", () => {
  const all = finalizedP2wshMultisigPsbt("01");
  const allReport = checkSilentPaymentPsbt(all.bytes);
  assert.equal(allReport.overall, "ok", JSON.stringify(allReport.problems));

  const none = finalizedP2wshMultisigPsbt("02");
  const noneReport = checkSilentPaymentPsbt(none.bytes);
  assert.equal(noneReport.overall, "fail", JSON.stringify(noneReport.problems));
  assert.ok(noneReport.problems.some((problem) => (
    problem.code === "sighash-not-all" && problem.input === none.input
  )), JSON.stringify(noneReport.problems));

  // The non-minimal leading zero in R is not strict DER, despite the
  // structurally plausible sequence length and trailing SIGHASH_ALL byte.
  const nonDer = finalizedP2wshMultisigPsbt("01", hexToBytes("30070202000102010101"));
  const derReport = checkSilentPaymentPsbt(nonDer.bytes);
  assert.equal(derReport.overall, "fail", JSON.stringify(derReport.problems));
  assert.ok(derReport.problems.some((problem) => (
    problem.code === "sighash-not-all" && problem.input === nonDer.input
  )), JSON.stringify(derReport.problems));
});

const finalizedWshTemplatePsbt = (script, items, nested) => {
  const vector = vectorEntries(bip375Vectors.valid).find((entry) => (
    /P2WPKH input with ineligible P2SH multisig input declaring SIGHASH_ALL/.test(vectorDescription(entry, 0))
  ));
  assert.ok(vector, "the valid P2SH multisig vector must exist");
  const psbt = readPsbtMaps(vectorPsbt(vector));
  const input = psbt.inputs.findIndex((map) => map.some((entry) => entry.type === 0x04));
  assert.notEqual(input, -1, "the vector must contain its P2SH input");
  const map = psbt.inputs[input];
  for (const type of [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x07, 0x08]) {
    setTestPsbtField(map, type, null);
  }

  const witnessProgram = joinTestBytes(Uint8Array.of(0x00, 0x20), sha256(script));
  const prevout = nested
    ? joinTestBytes(Uint8Array.of(0xa9, 0x14), hash160(witnessProgram), Uint8Array.of(0x87))
    : witnessProgram;
  setTestPsbtField(map, 0x01, joinTestBytes(
    new Uint8Array(8),
    encodeTestCompactSize(prevout.length),
    prevout,
  ));
  setTestPsbtField(map, 0x05, script);
  if (nested) {
    setTestPsbtField(map, 0x04, witnessProgram);
    setTestPsbtField(map, 0x07, joinTestBytes(Uint8Array.of(witnessProgram.length), witnessProgram));
  }
  setTestPsbtField(map, 0x08, serializeTestWitness([...items, script]));
  return { bytes: serializeTestPsbt(psbt), input };
};

test("BIP-375 checks native and nested P2WSH CHECKSIG signature sighashes", () => {
  const script = joinTestBytes(
    Uint8Array.of(0x21),
    hexToBytes("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"),
    Uint8Array.of(0xac),
  );
  const signature = (sighash) => hexToBytes(`3006020101020101${sighash}`);
  for (const nested of [false, true]) {
    const all = finalizedWshTemplatePsbt(script, [signature("01")], nested);
    const allReport = checkSilentPaymentPsbt(all.bytes);
    assert.equal(allReport.overall, "ok", JSON.stringify(allReport.problems));

    const none = finalizedWshTemplatePsbt(script, [signature("02")], nested);
    const noneReport = checkSilentPaymentPsbt(none.bytes);
    assert.equal(noneReport.overall, "fail", JSON.stringify(noneReport.problems));
    assert.ok(noneReport.problems.some((problem) => (
      problem.code === "sighash-not-all" && problem.input === none.input
    )), JSON.stringify(noneReport.problems));
  }
});

test("BIP-375 checks nested P2SH-P2WSH bare-multisig signatures", () => {
  const script = joinTestBytes(
    Uint8Array.of(0x52, 0x21),
    hexToBytes("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"),
    Uint8Array.of(0x21),
    hexToBytes("03ad1d8e89212f0b92c74d23bb710c00662ad1470198ac48c43f7d6f93a2a26873"),
    Uint8Array.of(0x52, 0xae),
  );
  const signature = (sighash) => hexToBytes(`3006020101020101${sighash}`);
  const all = finalizedWshTemplatePsbt(
    script,
    [new Uint8Array(), signature("01"), signature("01")],
    true,
  );
  const allReport = checkSilentPaymentPsbt(all.bytes);
  assert.equal(allReport.overall, "ok", JSON.stringify(allReport.problems));

  const none = finalizedWshTemplatePsbt(
    script,
    [new Uint8Array(), signature("01"), signature("02")],
    true,
  );
  const noneReport = checkSilentPaymentPsbt(none.bytes);
  assert.equal(noneReport.overall, "fail", JSON.stringify(noneReport.problems));
  assert.ok(noneReport.problems.some((problem) => (
    problem.code === "sighash-not-all" && problem.input === none.input
  )), JSON.stringify(noneReport.problems));
});

const finalizedP2shMultisigPsbt = (secondSighash, dummy = new Uint8Array()) => {
  const vector = vectorEntries(bip375Vectors.valid).find((entry) => (
    /P2WPKH input with ineligible P2SH multisig input declaring SIGHASH_ALL/.test(vectorDescription(entry, 0))
  ));
  assert.ok(vector, "the valid P2SH multisig vector must exist");
  const psbt = readPsbtMaps(vectorPsbt(vector));
  const input = psbt.inputs.findIndex((map) => map.some((entry) => entry.type === 0x04));
  assert.notEqual(input, -1, "the vector must contain its P2SH input");
  const map = psbt.inputs[input];
  for (const type of [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x07, 0x08]) {
    setTestPsbtField(map, type, null);
  }

  // A legacy P2SH 2-of-2 bare-multisig spend. The redeem script is deliberately
  // carried only by the final scriptSig's last push, so the scriptSig branch
  // must recover it before checking the two signatures.
  const script = joinTestBytes(
    Uint8Array.of(0x52, 0x21),
    hexToBytes("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"),
    Uint8Array.of(0x21),
    hexToBytes("03ad1d8e89212f0b92c74d23bb710c00662ad1470198ac48c43f7d6f93a2a26873"),
    Uint8Array.of(0x52, 0xae),
  );
  const prevout = joinTestBytes(Uint8Array.of(0xa9, 0x14), hash160(script), Uint8Array.of(0x87));
  // Strict DER with r=s=1; only the trailing sighash byte is under test.
  const signature = (sighash) => hexToBytes(`3006020101020101${sighash}`);
  const firstSignature = signature("01");
  const secondSignature = signature(secondSighash);
  const scriptSig = joinTestBytes(
    Uint8Array.of(dummy.length),
    dummy,
    Uint8Array.of(firstSignature.length),
    firstSignature,
    Uint8Array.of(secondSignature.length),
    secondSignature,
    Uint8Array.of(script.length),
    script,
  );
  setTestTwoInputLegacyPrevout(psbt, input, prevout);
  setTestPsbtField(map, 0x07, scriptSig);
  return { bytes: serializeTestPsbt(psbt), input, script };
};

test("BIP-375 checks legacy P2SH bare-multisig scriptSig sighashes and NULLDUMMY", () => {
  const all = finalizedP2shMultisigPsbt("01");
  const allReport = checkSilentPaymentPsbt(all.bytes);
  assert.equal(allReport.overall, "ok", JSON.stringify(allReport.problems));

  const none = finalizedP2shMultisigPsbt("02");
  const noneReport = checkSilentPaymentPsbt(none.bytes);
  assert.equal(noneReport.overall, "fail", JSON.stringify(noneReport.problems));
  assert.ok(noneReport.problems.some((problem) => (
    problem.code === "sighash-not-all" && problem.input === none.input
  )), JSON.stringify(noneReport.problems));

  // BIP147 NULLDUMMY makes a non-empty dummy invalid; it must not be
  // downgraded to sighash-unverified.
  const nonEmptyDummy = finalizedP2shMultisigPsbt("01", Uint8Array.of(1));
  const dummyReport = checkSilentPaymentPsbt(nonEmptyDummy.bytes);
  assert.equal(dummyReport.overall, "fail", JSON.stringify(dummyReport.problems));
  assert.ok(dummyReport.problems.some((problem) => (
    problem.code === "sighash-not-all" && problem.input === nonEmptyDummy.input
  )), JSON.stringify(dummyReport.problems));
  assert.ok(!dummyReport.problems.some((problem) => (
    problem.code === "sighash-unverified" && problem.input === nonEmptyDummy.input
  )), JSON.stringify(dummyReport.problems));
});

const finalizedP2pkhPsbt = (prefix = new Uint8Array(), suffix = new Uint8Array()) => {
  const vector = vectorEntries(bip375Vectors.valid).find((entry) => (
    /one P2PKH input single-signer/.test(vectorDescription(entry, 0))
  ));
  assert.ok(vector, "the single-input P2PKH valid vector must exist");
  const psbt = readPsbtMaps(vectorPsbt(vector));
  const map = psbt.inputs[0];
  const partial = map.find((entry) => entry.type === 0x02);
  assert.ok(partial, "the P2PKH input must carry its partial signature");
  setTestPsbtField(map, 0x02, null);
  setTestPsbtField(map, 0x07, joinTestBytes(
    prefix,
    encodeTestCompactSize(partial.value.length),
    partial.value,
    encodeTestCompactSize(partial.keyData.length),
    partial.keyData,
    suffix,
  ));
  return serializeTestPsbt(psbt);
};

test("BIP-375 rejects a partial ECDSA signature that is not strict DER", () => {
  const vector = vectorEntries(bip375Vectors.valid).find((entry) => (
    /one P2PKH input single-signer/.test(vectorDescription(entry, 0))
  ));
  assert.ok(vector, "the single-input P2PKH valid vector must exist");
  const psbt = readPsbtMaps(vectorPsbt(vector));
  const partial = psbt.inputs[0].find((entry) => entry.type === 0x02);
  assert.ok(partial, "the P2PKH input must carry its partial signature");
  // The redundant leading zero in R violates BIP 66 even though the sequence
  // length and trailing SIGHASH_ALL byte are consistent.
  partial.value = hexToBytes("30070202000102010101");
  const report = checkSilentPaymentPsbt(serializeTestPsbt(psbt));
  assert.equal(report.overall, "fail", JSON.stringify(report.problems));
  assert.ok(report.problems.some((problem) => (
    problem.code === "sighash-not-all" && problem.input === 0
  )), JSON.stringify(report.problems));
});

test("BIP-375 leaves a non-push-only P2PKH scriptSig sighash-unverified", () => {
  const pushOnly = checkSilentPaymentPsbt(finalizedP2pkhPsbt());
  assert.equal(pushOnly.overall, "ok", JSON.stringify(pushOnly.problems));

  // OP_NOP is consensus-valid in a P2PKH scriptSig but violates standard
  // push-only policy. Its signature position must not be guessed at.
  const report = checkSilentPaymentPsbt(finalizedP2pkhPsbt(Uint8Array.of(0x61)));
  assert.equal(report.overall, "incomplete", JSON.stringify(report.problems));
  assert.ok(report.problems.some((problem) => (
    problem.code === "sighash-unverified" && problem.input === 0
  )), JSON.stringify(report.problems));
});

test("BIP-375 rejects a non-push-only finalized P2SH scriptSig", () => {
  const finalized = finalizedP2shMultisigPsbt("01");
  const psbt = readPsbtMaps(finalized.bytes);
  const map = psbt.inputs[finalized.input];
  // Supplying the redeem script separately keeps input analysis from rejecting
  // the scriptSig before the sighash branch on the unfixed implementation.
  setTestPsbtField(map, 0x04, finalized.script);
  const pushOnly = checkSilentPaymentPsbt(serializeTestPsbt(psbt));
  assert.equal(pushOnly.overall, "ok", JSON.stringify(pushOnly.problems));

  const finalScriptSig = map.find((entry) => entry.type === 0x07);
  assert.ok(finalScriptSig, "the P2SH input must have its final scriptSig");
  setTestPsbtField(map, 0x07, joinTestBytes(Uint8Array.of(0x61), finalScriptSig.value));
  const report = checkSilentPaymentPsbt(serializeTestPsbt(psbt));
  assert.equal(report.overall, "fail", JSON.stringify(report.problems));
  assert.ok(report.problems.some((problem) => (
    problem.code === "non-push-only-script-sig" && problem.input === finalized.input
  )), JSON.stringify(report.problems));
});

test("BIP-375 does not treat an arbitrary 65-byte tapscript item as a signature", () => {
  // OP_DROP OP_TRUE validly spends with one data argument. Its 65-byte zero
  // argument is not in a signature position defined by a supported template.
  const report = checkSilentPaymentPsbt(numsScriptPathPsbt(
    null,
    Uint8Array.of(0x75, 0x51),
    [new Uint8Array(65)],
  ));
  assert.equal(report.overall, "incomplete", JSON.stringify(report.problems));
  assert.ok(report.problems.some((problem) => problem.code === "sighash-unverified"), JSON.stringify(report.problems));
  assert.ok(!report.problems.some((problem) => problem.code === "sighash-not-all"), JSON.stringify(report.problems));
});

// Each leaf below is wrapped in the published valid mixed-input vector by
// numsScriptPathPsbt(). The helper constructs the TapLeaf/TapBranch root,
// output key, parity, and control block, and the round-3 NUMS control-block
// check verifies it; the vector's other eligible input preserves ECDH
// coverage. The NUMS input is only the valid-vector wrapper: checkSighash
// still examines its finalized witness and exercises these templates.
const testTaprootSignature = (sighash) => {
  const signature = new Uint8Array(sighash === undefined ? 64 : 65).fill(0x5a);
  if (sighash !== undefined) signature[64] = sighash;
  return signature;
};

const testCheckSigLeaf = joinTestBytes(
  Uint8Array.of(0x20),
  hexToBytes("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"),
  Uint8Array.of(0xac),
);

const testCheckSigAddLeaf = joinTestBytes(
  Uint8Array.of(0x20),
  hexToBytes("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"),
  Uint8Array.of(0xac),
  Uint8Array.of(0x20),
  hexToBytes("c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"),
  Uint8Array.of(0xba),
  Uint8Array.of(0x20),
  hexToBytes("ad1d8e89212f0b92c74d23bb710c00662ad1470198ac48c43f7d6f93a2a26873"),
  Uint8Array.of(0xba),
  Uint8Array.of(0x52, 0x9c),
);

test("BIP-375 checks sighash bytes in a tapscript CHECKSIG leaf", () => {
  const accepted = checkSilentPaymentPsbt(numsScriptPathPsbt(
    null,
    testCheckSigLeaf,
    [testTaprootSignature()],
  ));
  assert.equal(accepted.overall, "ok", JSON.stringify(accepted.problems));

  const rejected = checkSilentPaymentPsbt(numsScriptPathPsbt(
    null,
    testCheckSigLeaf,
    [testTaprootSignature(0x02)],
  ));
  assert.equal(rejected.overall, "fail", JSON.stringify(rejected.problems));
  assert.ok(rejected.problems.some((problem) => problem.code === "sighash-not-all"), JSON.stringify(rejected.problems));
});

test("BIP-375 checks all signature positions in a CHECKSIGADD leaf", () => {
  const accepted = checkSilentPaymentPsbt(numsScriptPathPsbt(
    null,
    testCheckSigAddLeaf,
    [new Uint8Array(), testTaprootSignature(), testTaprootSignature()],
  ));
  assert.equal(accepted.overall, "ok", JSON.stringify(accepted.problems));

  for (const items of [
    // The first case puts the only unsafe sighash byte in the first signature
    // position; its empty middle item keeps the spend at the threshold of two.
    [testTaprootSignature(0x83), new Uint8Array(), testTaprootSignature()],
    [new Uint8Array(), testTaprootSignature(), testTaprootSignature(0x83)],
    [new Uint8Array(), testTaprootSignature(0x83), testTaprootSignature()],
  ]) {
    const rejected = checkSilentPaymentPsbt(numsScriptPathPsbt(
      null,
      testCheckSigAddLeaf,
      items,
    ));
    assert.equal(rejected.overall, "fail", JSON.stringify(rejected.problems));
    assert.ok(rejected.problems.some((problem) => problem.code === "sighash-not-all"), JSON.stringify(rejected.problems));
  }
});

test("BIP-375 rejects a CHECKSIGADD leaf below its signature threshold", () => {
  // One non-empty signature cannot satisfy this 2-of-3 multi_a leaf.
  const report = checkSilentPaymentPsbt(numsScriptPathPsbt(
    null,
    testCheckSigAddLeaf,
    [new Uint8Array(), new Uint8Array(), testTaprootSignature()],
  ));
  assert.equal(report.overall, "fail", JSON.stringify(report.problems));
  assert.ok(report.problems.some((problem) => problem.code === "sighash-not-all"), JSON.stringify(report.problems));
});

test("BIP-375 rejects a CHECKSIGADD leaf above its signature threshold", () => {
  // Three non-empty 64-byte signatures cannot satisfy this 2-of-3 multi_a leaf.
  const report = checkSilentPaymentPsbt(numsScriptPathPsbt(
    null,
    testCheckSigAddLeaf,
    [testTaprootSignature(), testTaprootSignature(), testTaprootSignature()],
  ));
  assert.equal(report.overall, "fail", JSON.stringify(report.problems));
  assert.ok(report.problems.some((problem) => problem.code === "sighash-not-all"), JSON.stringify(report.problems));
});

test("BIP-375 leaves an almost-matching tapscript leaf sighash-unverified", () => {
  // The extra OP_DROP prevents template recognition. Its 65-byte item must not
  // be guessed to be a signature or rejected because of its trailing byte.
  const almostLeaf = joinTestBytes(testCheckSigLeaf, Uint8Array.of(0x75));
  const report = checkSilentPaymentPsbt(numsScriptPathPsbt(
    null,
    almostLeaf,
    [testTaprootSignature(0x02)],
  ));
  assert.equal(report.overall, "incomplete", JSON.stringify(report.problems));
  assert.ok(report.problems.some((problem) => problem.code === "sighash-unverified"), JSON.stringify(report.problems));
  assert.ok(!report.problems.some((problem) => problem.code === "sighash-not-all"), JSON.stringify(report.problems));
});

test("BIP-375 rejects an empty signature in a tapscript CHECKSIG leaf", () => {
  const report = checkSilentPaymentPsbt(numsScriptPathPsbt(
    null,
    testCheckSigLeaf,
    [new Uint8Array()],
  ));
  assert.equal(report.overall, "fail", JSON.stringify(report.problems));
  assert.ok(report.problems.some((problem) => problem.code === "sighash-not-all"), JSON.stringify(report.problems));
});

test("BIP-375 requires exactly m signatures in native and nested P2WSH multisig", () => {
  const script = joinTestBytes(
    Uint8Array.of(0x51, 0x21),
    hexToBytes("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"),
    Uint8Array.of(0x21),
    hexToBytes("03ad1d8e89212f0b92c74d23bb710c00662ad1470198ac48c43f7d6f93a2a26873"),
    Uint8Array.of(0x52, 0xae),
  );
  const signature = hexToBytes("300602010102010101");
  for (const nested of [false, true]) {
    const label = nested ? "P2SH-P2WSH" : "P2WSH";
    const one = finalizedWshTemplatePsbt(script, [new Uint8Array(), signature], nested);
    const oneReport = checkSilentPaymentPsbt(one.bytes);
    assert.equal(oneReport.overall, "ok", `${label}: ${JSON.stringify(oneReport.problems)}`);

    const two = finalizedWshTemplatePsbt(script, [new Uint8Array(), signature, signature], nested);
    const twoReport = checkSilentPaymentPsbt(two.bytes);
    assert.equal(twoReport.overall, "fail", `${label}: ${JSON.stringify(twoReport.problems)}`);
    assert.ok(twoReport.problems.some((problem) => (
      problem.code === "sighash-not-all" && problem.input === two.input
    )), `${label}: ${JSON.stringify(twoReport.problems)}`);
  }
});

test("BIP-375 leaves a committed non-0xc0 leaf sighash-unverified", () => {
  const report = checkSilentPaymentPsbt(numsScriptPathPsbt(
    null,
    testCheckSigLeaf,
    [testTaprootSignature(0x02)],
    0xc2,
  ));
  assert.equal(report.overall, "incomplete", JSON.stringify(report.problems));
  assert.ok(report.problems.some((problem) => problem.code === "sighash-unverified"), JSON.stringify(report.problems));
  assert.ok(!report.problems.some((problem) => problem.code === "sighash-not-all"), JSON.stringify(report.problems));
});

test("BIP-375 rejects a non-witness UTXO whose txid does not match its outpoint", () => {
  const vector = vectorEntries(bip375Vectors.valid).find((entry) => (
    /one P2PKH input single-signer/.test(vectorDescription(entry, 0))
  ));
  assert.ok(vector, "the single-input P2PKH valid vector must exist");
  const psbt = readPsbtMaps(vectorPsbt(vector));
  assert.equal(psbt.inputs.length, 1);
  const utxo = psbt.inputs[0].find((entry) => entry.type === 0x00);
  assert.ok(utxo, "the P2PKH input must have a non-witness UTXO");
  // Change only the last locktime byte. The prevout script and every PSBT
  // signature/share remain untouched, but the transaction txid changes.
  utxo.value[utxo.value.length - 1] ^= 1;
  const report = checkSilentPaymentPsbt(serializeTestPsbt(psbt));
  assert.equal(report.overall, "fail", JSON.stringify(report.problems));
  assert.ok(report.problems.some((problem) => problem.code === "non-witness-utxo-mismatch"), JSON.stringify(report.problems));
});

const testTransactionOutput = (bytes, wanted) => {
  const state = { offset: 4 };
  if (bytes[state.offset] === 0 && bytes[state.offset + 1] === 1) state.offset += 2;
  const readCount = () => {
    const first = bytes[state.offset++];
    if (first < 0xfd) return first;
    const width = first === 0xfd ? 2 : first === 0xfe ? 4 : 8;
    let value = 0n;
    for (let i = 0; i < width; i++) {
      value |= BigInt(bytes[state.offset++]) << (8n * BigInt(i));
    }
    return Number(value);
  };
  const inputCount = readCount();
  for (let i = 0; i < inputCount; i++) {
    state.offset += 36;
    const scriptLength = readCount();
    state.offset += scriptLength + 4;
  }
  const outputCount = readCount();
  for (let i = 0; i < outputCount; i++) {
    const amount = bytes.slice(state.offset, state.offset + 8);
    state.offset += 8;
    const scriptLength = readCount();
    const script = bytes.slice(state.offset, state.offset + scriptLength);
    state.offset += scriptLength;
    if (i === wanted) return { amount, script };
  }
  throw new Error("The test transaction has no such output.");
};

const useOnlyTestWitnessUtxo = (map) => {
  const nonWitness = map.find((entry) => entry.type === 0x00);
  const previousIndex = map.find((entry) => entry.type === 0x0f);
  assert.ok(nonWitness && previousIndex, "the input must carry its prevout data");
  const vout = new DataView(
    previousIndex.value.buffer,
    previousIndex.value.byteOffset,
    previousIndex.value.byteLength,
  ).getUint32(0, true);
  const output = testTransactionOutput(nonWitness.value, vout);
  setTestPsbtField(map, 0x01, joinTestBytes(
    output.amount,
    encodeTestCompactSize(output.script.length),
    output.script,
  ));
  setTestPsbtField(map, 0x00, null);
};

test("BIP-375 requires a non-witness UTXO for P2PKH", () => {
  const vector = vectorEntries(bip375Vectors.valid).find((entry) => (
    /one P2PKH input single-signer/.test(vectorDescription(entry, 0))
  ));
  assert.ok(vector, "the single-input P2PKH valid vector must exist");
  const psbt = readPsbtMaps(vectorPsbt(vector));
  useOnlyTestWitnessUtxo(psbt.inputs[0]);
  const report = checkSilentPaymentPsbt(serializeTestPsbt(psbt));
  assert.equal(report.overall, "fail", JSON.stringify(report.problems));
  assert.ok(report.problems.some((problem) => (
    problem.code === "missing-non-witness-utxo" && problem.input === 0
  )), JSON.stringify(report.problems));
});

test("BIP-375 requires a non-witness UTXO for legacy P2SH", () => {
  const finalized = finalizedP2shMultisigPsbt("01");
  const psbt = readPsbtMaps(finalized.bytes);
  useOnlyTestWitnessUtxo(psbt.inputs[finalized.input]);
  const report = checkSilentPaymentPsbt(serializeTestPsbt(psbt));
  assert.equal(report.overall, "fail", JSON.stringify(report.problems));
  assert.ok(report.problems.some((problem) => (
    problem.code === "missing-non-witness-utxo" && problem.input === finalized.input
  )), JSON.stringify(report.problems));
});

test("BIP-375 rejects witness and non-witness UTXOs with different amounts", () => {
  const vector = vectorEntries(bip375Vectors.valid).find((entry) => (
    /one P2PKH input single-signer/.test(vectorDescription(entry, 0))
  ));
  assert.ok(vector, "the single-input P2PKH valid vector must exist");
  const psbt = readPsbtMaps(vectorPsbt(vector));
  const map = psbt.inputs[0];
  const nonWitness = map.find((entry) => entry.type === 0x00);
  const previousIndex = map.find((entry) => entry.type === 0x0f);
  assert.ok(nonWitness && previousIndex, "the P2PKH input must carry its prevout data");
  const vout = new DataView(
    previousIndex.value.buffer,
    previousIndex.value.byteOffset,
    previousIndex.value.byteLength,
  ).getUint32(0, true);
  const output = testTransactionOutput(nonWitness.value, vout);
  const witnessUtxo = joinTestBytes(
    output.amount,
    encodeTestCompactSize(output.script.length),
    output.script,
  );

  setTestPsbtField(map, 0x01, witnessUtxo);
  const matching = checkSilentPaymentPsbt(serializeTestPsbt(psbt));
  assert.equal(matching.overall, "ok", JSON.stringify(matching.problems));

  // Flipping the low amount bit changes the value by exactly one satoshi while
  // leaving the transaction, output script, signatures, and shares untouched.
  const wrongAmount = witnessUtxo.slice();
  wrongAmount[0] ^= 1;
  setTestPsbtField(map, 0x01, wrongAmount);
  const report = checkSilentPaymentPsbt(serializeTestPsbt(psbt));
  assert.equal(report.overall, "fail", JSON.stringify(report.problems));
  assert.ok(report.problems.some((problem) => (
    problem.code === "utxo-amount-mismatch" && problem.input === 0
  )), JSON.stringify(report.problems));
});

test("readPsbtMaps rejects truncation, duplicate keys, and trailing bytes", () => {
  // Minimal BIP370 v2 PSBT: version=2, transaction version=2, zero inputs/outputs.
  const minimal = hexToBytes("70736274ff01fb040200000001020402000000010401000105010000");
  assert.equal(readPsbtMaps(minimal).version, 2);
  assert.throws(() => readPsbtMaps(minimal.slice(0, -1)), /truncated|remaining bytes/i);
  const duplicateInputCount = joinTestBytes(minimal.slice(0, -1), hexToBytes("01040100"), Uint8Array.of(0));
  assert.throws(() => readPsbtMaps(duplicateInputCount), /duplicate/i);
  assert.throws(() => readPsbtMaps(joinTestBytes(minimal, Uint8Array.of(0))), /trailing bytes/i);
});

test("readPsbtMaps requires BIP370 v2 transaction version and output amounts", () => {
  const vector = vectorEntries(bip375Vectors.valid)[0];
  const psbt = readPsbtMaps(vectorPsbt(vector));
  assert.ok(psbt.globals.some((entry) => entry.type === 0x02), "the valid vector must carry PSBT_GLOBAL_TX_VERSION");
  assert.ok(psbt.outputs.length > 0, "the valid vector must have an output");
  assert.ok(
    psbt.outputs.every((map) => map.some((entry) => entry.type === 0x03)),
    "every output must carry PSBT_OUT_AMOUNT",
  );

  const withoutTxVersion = {
    ...psbt,
    globals: psbt.globals.filter((entry) => entry.type !== 0x02),
  };
  assert.throws(() => readPsbtMaps(serializeTestPsbt(withoutTxVersion)), /PSBT_GLOBAL_TX_VERSION/);

  const withoutAmount = {
    ...psbt,
    outputs: psbt.outputs.map((map, index) => index === 0 ? map.filter((entry) => entry.type !== 0x03) : map),
  };
  assert.throws(() => readPsbtMaps(serializeTestPsbt(withoutAmount)), /PSBT_OUT_AMOUNT/);
});

test("BIP-375 rejects a present empty final witness and accepts an absent field", () => {
  const { psbt, index } = numsMixedPsbt();
  const map = psbt.inputs[index];
  setTestPsbtField(map, 0x07, null);
  setTestPsbtField(map, 0x08, new Uint8Array());
  const present = checkSilentPaymentPsbt(serializeTestPsbt(psbt));
  assert.equal(present.overall, "fail", JSON.stringify(present.problems));

  setTestPsbtField(map, 0x08, null);
  const absent = checkSilentPaymentPsbt(serializeTestPsbt(psbt));
  assert.equal(absent.overall, "ok", JSON.stringify(absent.problems));
});

test("BIP-375 decodes SP type numbers only in their own PSBT maps", () => {
  const vector = vectorEntries(bip375Vectors.valid).find((entry) => (
    /one P2PKH input single-signer/.test(vectorDescription(entry, 0))
  ));
  assert.ok(vector, "the single-input P2PKH valid vector must exist");
  const psbt = readPsbtMaps(vectorPsbt(vector));
  const unknown = (type) => ({ type, keyData: new Uint8Array(), value: new Uint8Array() });

  // These are valid unknown key-value pairs in the maps where they do not
  // belong. In particular, global 0x1d/0x1e must not be read as input shares.
  psbt.globals.push(unknown(0x1d), unknown(0x1e), unknown(0x09), unknown(0x0a));
  psbt.inputs[0].push(unknown(0x09), unknown(0x0a));
  psbt.outputs[0].push(unknown(0x07), unknown(0x08), unknown(0x1d), unknown(0x1e));
  const report = checkSilentPaymentPsbt(serializeTestPsbt(psbt));
  assert.equal(report.overall, "ok", JSON.stringify(report.problems));
});

const ordinaryFixturePsbt = () => {
  const files = [];
  const walk = (directory) => {
    for (const entry of readdirSync(directory, { withFileTypes: true })) {
      const path = join(directory, entry.name);
      if (entry.isDirectory()) walk(path);
      else if (/psbt/i.test(path)) files.push(path);
    }
  };
  walk(join(root, "test/fixtures"));
  const candidates = [];
  for (const path of files) {
    const raw = readFileSync(path);
    if (raw.length >= 5 && raw.subarray(0, 5).equals(Buffer.from([0x70, 0x73, 0x62, 0x74, 0xff]))) {
      candidates.push(new Uint8Array(raw));
    }
    const text = raw.toString("utf8");
    for (const match of text.matchAll(/cHNidP[A-Za-z0-9+/=]+/g)) {
      candidates.push(new Uint8Array(Buffer.from(match[0], "base64")));
    }
  }
  for (const bytes of candidates) {
    try {
      const maps = readPsbtMaps(bytes);
      const hasSp = maps.globals.some((entry) => entry.type === 0x07 || entry.type === 0x08)
        || maps.inputs.some((map) => map.some((entry) => entry.type === 0x1d || entry.type === 0x1e))
        || maps.outputs.some((map) => map.some((entry) => entry.type === 0x09 || entry.type === 0x0a));
      if (!hasSp) return bytes;
    } catch {
      // Invalid and adversarial PSBT fixtures are not candidates for this
      // ordinary, no-SP-fields smoke test.
    }
  }
  throw new Error("No ordinary PSBT fixture without BIP375 fields was found.");
};

test("checkSilentPaymentPsbt does not apply to an ordinary PSBT fixture", () => {
  const report = checkSilentPaymentPsbt(ordinaryFixturePsbt());
  assert.equal(report.applies, false);
  assert.deepEqual(report.problems, []);
});

test("BIP-375 rejects a finalized 2-of-2 P2WSH spend with too few signatures", () => {
  const complete = finalizedP2wshMultisigPsbt("01");
  const psbt = readPsbtMaps(complete.bytes);
  const map = psbt.inputs[complete.input];
  const finalWitness = map.find((entry) => entry.type === 0x08);
  assert.ok(finalWitness, "the multisig input must have a final witness");
  const items = parseWitnessHex(bytesToHex(finalWitness.value));
  assert.equal(items.length, 4);
  // Keep the dummy, one valid signature, and the 2-of-2 witness script.
  setTestPsbtField(map, 0x08, serializeTestWitness([items[0], items[1], items[3]]));
  const report = checkSilentPaymentPsbt(serializeTestPsbt(psbt));
  assert.equal(report.overall, "fail", JSON.stringify(report.problems));
  assert.ok(report.problems.some((problem) => (
    problem.code === "sighash-not-all" && problem.input === complete.input
  )), JSON.stringify(report.problems));
});

test("BIP-375 marks argument-free unrecognized P2WSH and P2SH scripts sighash-unverified", () => {
  const wsh = finalizedP2wshMultisigPsbt("01");
  const wshPsbt = readPsbtMaps(wsh.bytes);
  const wshMap = wshPsbt.inputs[wsh.input];
  const wshScript = Uint8Array.of(0x51); // OP_TRUE, with no witness arguments.
  const wshPrevout = joinTestBytes(Uint8Array.of(0x00, 0x20), sha256(wshScript));
  setTestPsbtField(wshMap, 0x01, joinTestBytes(
    new Uint8Array(8),
    encodeTestCompactSize(wshPrevout.length),
    wshPrevout,
  ));
  setTestPsbtField(wshMap, 0x05, wshScript);
  setTestPsbtField(wshMap, 0x08, serializeTestWitness([wshScript]));
  const wshReport = checkSilentPaymentPsbt(serializeTestPsbt(wshPsbt));

  const sh = finalizedP2shMultisigPsbt("01");
  const shPsbt = readPsbtMaps(sh.bytes);
  const shMap = shPsbt.inputs[sh.input];
  const shScript = Uint8Array.of(0x51); // Only the redeem push is present.
  const shPrevout = joinTestBytes(Uint8Array.of(0xa9, 0x14), hash160(shScript), Uint8Array.of(0x87));
  setTestPsbtField(shMap, 0x04, null);
  setTestPsbtField(shMap, 0x07, joinTestBytes(Uint8Array.of(shScript.length), shScript));
  setTestTwoInputLegacyPrevout(shPsbt, sh.input, shPrevout);
  const shReport = checkSilentPaymentPsbt(serializeTestPsbt(shPsbt));

  for (const [report, input] of [[wshReport, wsh.input], [shReport, sh.input]]) {
    assert.equal(report.overall, "incomplete", JSON.stringify(report.problems));
    assert.ok(report.problems.some((problem) => (
      problem.code === "sighash-unverified" && problem.input === input
    )), JSON.stringify(report.problems));
  }
});

const numsKeypathFieldScriptPathPsbt = (control) => {
  const { psbt, index } = numsMixedPsbt();
  const map = psbt.inputs[index];
  // The separate key-path NUMS field makes the pre-fix implementation accept
  // this input without examining the script-path control block.
  setTestNumsPrevout(map, testNumsOutputPoint(new Uint8Array()));
  setTestPsbtField(map, 0x17, NUMS_H);
  setTestPsbtField(map, 0x18, null);
  setTestPsbtField(map, 0x07, null);
  setTestPsbtField(map, 0x08, serializeTestWitness([
    testTaprootSignature(),
    testCheckSigLeaf,
    control,
  ]));
  return serializeTestPsbt(psbt);
};

test("BIP-375 verifies every taproot script-path control block before using its leaf", () => {
  const wrongControl = joinTestBytes(Uint8Array.of(0xc0), new Uint8Array(32).fill(1));
  for (const [description, control] of [
    ["an empty control block", new Uint8Array()],
    ["a non-committing control block", wrongControl],
  ]) {
    const report = checkSilentPaymentPsbt(numsKeypathFieldScriptPathPsbt(control));
    assert.equal(report.overall, "fail", `${description}: ${JSON.stringify(report.problems)}`);
  }
});

const finalizedNativeP2wpkhPsbt = () => {
  const vector = vectorEntries(bip375Vectors.valid).find((entry) => (
    /one P2WPKH input with PSBT_GLOBAL_TX_MODIFIABLE omitted/i.test(vectorDescription(entry, 0))
  ));
  assert.ok(vector, "the valid native P2WPKH vector must exist");
  const psbt = readPsbtMaps(vectorPsbt(vector));
  assert.equal(psbt.inputs.length, 1);
  const map = psbt.inputs[0];
  // This Can Finalize vector carries a partial signature, not finalization
  // fields. Finalize it explicitly using that signature and its public key.
  const partial = map.find((entry) => entry.type === 0x02);
  assert.ok(partial, "the P2WPKH input must carry its partial signature");
  assert.equal(partial.keyData.length, 33);
  setTestPsbtField(map, 0x02, null);
  setTestPsbtField(map, 0x07, null);
  setTestPsbtField(map, 0x08, serializeTestWitness([partial.value, partial.keyData]));
  return { psbt, input: 0, key: partial.keyData };
};

test("BIP-375 separates final scriptSig and final witness requirements", () => {
  const ordinary = finalizedNativeP2wpkhPsbt();
  const ordinaryReport = checkSilentPaymentPsbt(serializeTestPsbt(ordinary.psbt));
  assert.equal(ordinaryReport.overall, "ok", JSON.stringify(ordinaryReport.problems));

  const forbidden = finalizedNativeP2wpkhPsbt();
  setTestPsbtField(forbidden.psbt.inputs[forbidden.input], 0x07, Uint8Array.of(0));
  const forbiddenReport = checkSilentPaymentPsbt(serializeTestPsbt(forbidden.psbt));
  assert.equal(forbiddenReport.overall, "fail", JSON.stringify(forbiddenReport.problems));

  const missing = finalizedNativeP2wpkhPsbt();
  const map = missing.psbt.inputs[missing.input];
  setTestPsbtField(map, 0x08, null);
  // An explicitly present empty scriptSig makes this a finalized input without
  // its required witness. Keep the key available so the pre-fix checker does
  // not fail early for an unrelated unavailable-key reason.
  setTestPsbtField(map, 0x07, new Uint8Array());
  for (let i = map.length - 1; i >= 0; i--) {
    if (map[i].type === 0x06) map.splice(i, 1);
  }
  map.push({ type: 0x06, keyData: missing.key, value: new Uint8Array(4) });
  const missingReport = checkSilentPaymentPsbt(serializeTestPsbt(missing.psbt));
  assert.equal(missingReport.overall, "fail", JSON.stringify(missingReport.problems));
});

const finalizedNestedWitnessPsbt = (scriptSig = null, redeemOverride = null) => {
  const { psbt, input } = finalizedNativeP2wpkhPsbt();
  const map = psbt.inputs[input];
  // The native vector can carry both UTXO forms. The synthetic nested prevout
  // is witness-based, so retain only its witness UTXO rather than leaving a
  // full transaction whose output still contains the native P2WPKH script.
  setTestPsbtField(map, 0x00, null);
  const utxo = map.find((entry) => entry.type === 0x01);
  assert.ok(utxo, "the nested input must start from its witness UTXO");
  assert.equal(utxo.value[8], 0x16);
  const redeem = redeemOverride || utxo.value.slice(9);
  const prevout = joinTestBytes(Uint8Array.of(0xa9, 0x14), hash160(redeem), Uint8Array.of(0x87));
  setTestPsbtField(map, 0x01, joinTestBytes(
    utxo.value.slice(0, 8),
    encodeTestCompactSize(prevout.length),
    prevout,
  ));
  setTestPsbtField(map, 0x04, redeem);
  setTestPsbtField(map, 0x07, scriptSig === null
    ? joinTestBytes(Uint8Array.of(redeem.length), redeem)
    : scriptSig);
  return { psbt, input, redeem };
};

test("BIP-375 requires exactly one minimal redeem push for finalized P2SH-P2WPKH", () => {
  const valid = finalizedNestedWitnessPsbt();
  const validReport = checkSilentPaymentPsbt(serializeTestPsbt(valid.psbt));
  assert.equal(validReport.overall, "ok", JSON.stringify(validReport.problems));

  const wrong = finalizedNestedWitnessPsbt(Uint8Array.of(0x01, 0x51));
  const wrongReport = checkSilentPaymentPsbt(serializeTestPsbt(wrong.psbt));
  assert.equal(wrongReport.overall, "fail", JSON.stringify(wrongReport.problems));
  assert.ok(wrongReport.problems.some((problem) => (
    problem.code === "invalid-p2sh-script-sig" && problem.input === wrong.input
  )), JSON.stringify(wrongReport.problems));

  const nonMinimal = finalizedNestedWitnessPsbt(joinTestBytes(
    Uint8Array.of(0x4c, 0x16),
    valid.redeem,
  ));
  const nonMinimalReport = checkSilentPaymentPsbt(serializeTestPsbt(nonMinimal.psbt));
  assert.equal(nonMinimalReport.overall, "fail", JSON.stringify(nonMinimalReport.problems));
  assert.ok(nonMinimalReport.problems.some((problem) => (
    problem.code === "invalid-p2sh-script-sig" && problem.input === nonMinimal.input
  )), JSON.stringify(nonMinimalReport.problems));
});

test("BIP-375 treats P2SH-wrapped v1 programs as ineligible witness spends", async () => {
  const { hash160 } = await import("../src/js/hashes.js");
  const { checkSilentPaymentPsbt } = await import("../src/js/sp-psbt-check.js");
  const concat = (...chunks) => Uint8Array.from(
    Buffer.concat(chunks.map((chunk) => Buffer.from(chunk))),
  );
  const field = (key, value) => concat(
    Uint8Array.of(key.length),
    key,
    Uint8Array.of(value.length),
    value,
  );
  const map = (...fields) => concat(...fields, Uint8Array.of(0));
  const outpoint = (txidByte) => [
    field(Uint8Array.of(0x0e), new Uint8Array(32).fill(txidByte)),
    field(Uint8Array.of(0x0f), new Uint8Array(4)),
  ];
  const witnessUtxo = (script) => field(
    Uint8Array.of(0x01),
    concat(new Uint8Array(8), Uint8Array.of(script.length), script),
  );
  const scan = Uint8Array.from(Buffer.from(
    "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
    "hex",
  ));
  const redeem = concat(Uint8Array.of(0x51, 0x20), new Uint8Array(32));
  const p2sh = concat(Uint8Array.of(0xa9, 0x14), hash160(redeem), Uint8Array.of(0x87));
  const globals = map(
    field(Uint8Array.of(0x02), Uint8Array.of(2, 0, 0, 0)),
    field(Uint8Array.of(0x04), Uint8Array.of(2)),
    field(Uint8Array.of(0x05), Uint8Array.of(1)),
    field(Uint8Array.of(0xfb), Uint8Array.of(2, 0, 0, 0)),
  );
  const nestedV1 = map(
    ...outpoint(0),
    witnessUtxo(p2sh),
    field(Uint8Array.of(0x04), redeem),
    field(concat(Uint8Array.of(0x1d), scan), scan),
    field(concat(Uint8Array.of(0x1e), scan), new Uint8Array(64)),
  );
  const futureV2 = map(
    ...outpoint(1),
    witnessUtxo(Uint8Array.of(0x52, 0x02, 0x00, 0x00)),
  );
  const output = map(
    field(Uint8Array.of(0x03), new Uint8Array(8)),
    field(Uint8Array.of(0x09), concat(scan, scan)),
  );
  const psbt = concat(
    Uint8Array.of(0x70, 0x73, 0x62, 0x74, 0xff),
    globals,
    nestedV1,
    futureV2,
    output,
  );

  const result = checkSilentPaymentPsbt(psbt);
  assert.equal(result.overall, "fail");
  assert(!result.problems.some((problem) => problem.code === "missing-non-witness-utxo"));
  assert(result.problems.some(
    (problem) => problem.code === "share-on-ineligible-input" && problem.input === 0,
  ));
  assert.deepEqual(
    result.problems
      .filter((problem) => problem.code === "future-segwit-input")
      .map((problem) => problem.input),
    [1],
  );
});

test("BIP-375 rejects future witness programs wrapped in P2SH", () => {
  for (const version of [0x52, 0x60]) {
    const redeem = joinTestBytes(Uint8Array.of(version, 0x20), new Uint8Array(32).fill(0x33));
    const future = finalizedNestedWitnessPsbt(null, redeem);
    const report = checkSilentPaymentPsbt(serializeTestPsbt(future.psbt));
    assert.equal(report.overall, "fail", JSON.stringify(report.problems));
    assert.ok(report.problems.some((problem) => (
      problem.code === "future-segwit-input" && problem.input === future.input
    )), JSON.stringify(report.problems));
  }
});

// The secp256k1 field prime is not a valid x coordinate: x must be less than p.
const testInvalidXOnly = hexToBytes("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f");

test("BIP-375 leaves P2WSH CHECKSIG with an invalid compressed key sighash-unverified", () => {
  const script = joinTestBytes(
    Uint8Array.of(0x21, 0x02),
    testInvalidXOnly,
    Uint8Array.of(0xac),
  );
  const signature = hexToBytes("300602010102010101");
  for (const nested of [false, true]) {
    const fixture = finalizedWshTemplatePsbt(script, [signature], nested);
    const report = checkSilentPaymentPsbt(fixture.bytes);
    const context = `${nested ? "nested" : "native"}: ${JSON.stringify(report.problems)}`;
    assert.equal(report.overall, "incomplete", context);
    assert.ok(report.problems.some((problem) => (
      problem.code === "sighash-unverified" && problem.input === fixture.input
    )), context);
  }
});

test("BIP-375 rejects invalid x-only keys in recognized tapscript templates", () => {
  const checkSig = testCheckSigLeaf.slice();
  checkSig.set(testInvalidXOnly, 1);
  const checkSigAdd = testCheckSigAddLeaf.slice();
  // Invalidate the second key, after the first key/CHECKSIG and the push opcode.
  checkSigAdd.set(testInvalidXOnly, 35);
  const cases = [
    [checkSig, [testTaprootSignature()]],
    [checkSigAdd, [new Uint8Array(), testTaprootSignature(), testTaprootSignature()]],
  ];
  for (const [leaf, items] of cases) {
    const report = checkSilentPaymentPsbt(numsScriptPathPsbt(null, leaf, items));
    assert.equal(report.overall, "fail", JSON.stringify(report.problems));
    assert.ok(!report.problems.some((problem) => problem.code === "sighash-unverified"), JSON.stringify(report.problems));
  }
});

const testCurveOrder = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const testBytesToBigInt = (bytes) => {
  let value = 0n;
  for (const byte of bytes) value = (value << 8n) | BigInt(byte);
  return value;
};
const testBigIntToBytes = (value) => {
  const bytes = new Uint8Array(32);
  for (let i = 31; i >= 0; i--) {
    bytes[i] = Number(value & 0xffn);
    value >>= 8n;
  }
  assert.equal(value, 0n);
  return bytes;
};
const testLittleEndian = (value, length) => {
  const bytes = new Uint8Array(length);
  for (let i = 0; i < length; i++) {
    bytes[i] = Number(value & 0xffn);
    value >>= 8n;
  }
  return bytes;
};
const testPointHasEvenY = (point) => point.toBytes(true)[0] === 0x02;
const testXOnly = (point) => point.toBytes(true).slice(1);

// BIP340 signing, deterministic with caller-supplied auxiliary data. The
// secp256k1 facade deliberately exposes verification only, so signing lives
// here in the test rather than in either production module.
const testSchnorrSign = (message, secret, aux) => {
  assert.equal(message.length, 32);
  assert.equal(aux.length, 32);
  assert.ok(secret > 0n && secret < testCurveOrder);
  const publicPoint = Point.BASE.multiply(secret);
  const d = testPointHasEvenY(publicPoint) ? secret : testCurveOrder - secret;
  const publicKey = testXOnly(publicPoint);
  const t = testBigIntToBytes(d);
  const auxHash = taggedHash("BIP0340/aux", aux);
  for (let i = 0; i < 32; i++) t[i] ^= auxHash[i];
  const nonce = testBytesToBigInt(taggedHash("BIP0340/nonce", t, publicKey, message)) % testCurveOrder;
  assert.ok(nonce > 0n);
  const noncePoint = Point.BASE.multiply(nonce);
  const k = testPointHasEvenY(noncePoint) ? nonce : testCurveOrder - nonce;
  const nonceX = testXOnly(noncePoint);
  const challenge = testBytesToBigInt(taggedHash("BIP0340/challenge", nonceX, publicKey, message)) % testCurveOrder;
  const signature = joinTestBytes(nonceX, testBigIntToBytes((k + challenge * d) % testCurveOrder));
  assert.equal(secp256k1.schnorr.verify(signature, message, publicKey), true);
  return signature;
};

// BIP374 GenerateProof without an optional message. This is test-only code;
// production validation continues to verify proofs without generating them.
const testGenerateDleqProof = (secret, publicPoint, aux) => {
  assert.ok(secret > 0n && secret < testCurveOrder);
  assert.equal(aux.length, 32);
  const aPoint = Point.BASE.multiply(secret);
  const cPoint = publicPoint.multiply(secret);
  const t = testBigIntToBytes(secret);
  const auxHash = taggedHash("BIP0374/aux", aux);
  for (let i = 0; i < 32; i++) t[i] ^= auxHash[i];
  const nonce = testBytesToBigInt(taggedHash(
    "BIP0374/nonce",
    t,
    aPoint.toBytes(true),
    cPoint.toBytes(true),
  )) % testCurveOrder;
  assert.ok(nonce > 0n);
  const r1 = Point.BASE.multiply(nonce);
  const r2 = publicPoint.multiply(nonce);
  const challenge = testBytesToBigInt(taggedHash(
    "BIP0374/challenge",
    aPoint.toBytes(true),
    publicPoint.toBytes(true),
    cPoint.toBytes(true),
    Point.BASE.toBytes(true),
    r1.toBytes(true),
    r2.toBytes(true),
  )) % testCurveOrder;
  const s = (nonce + challenge * secret) % testCurveOrder;
  return joinTestBytes(testBigIntToBytes(challenge), testBigIntToBytes(s));
};

test("BIP-375 accepts a committed non-NUMS script-path input with its own ECDH share", () => {
  const internalSecret = 1n;
  const internalPoint = Point.BASE.multiply(internalSecret);
  const internalX = testXOnly(internalPoint);
  assert.notEqual(bytesToHex(internalX), bytesToHex(NUMS_H));
  const leaf = joinTestBytes(Uint8Array.of(0x20), internalX, Uint8Array.of(0xac));
  const leafHash = taggedHash(
    "TapLeaf",
    Uint8Array.of(0xc0),
    encodeTestCompactSize(leaf.length),
    leaf,
  );

  // Independently construct Q = P + hash_TapTweak(P || leaf)G and its control
  // block. The eligible BIP352 key is the even-Y point with Q's x coordinate.
  const internalEvenSecret = testPointHasEvenY(internalPoint)
    ? internalSecret
    : testCurveOrder - internalSecret;
  const evenInternalPoint = Point.BASE.multiply(internalEvenSecret);
  const tapTweak = testBytesToBigInt(taggedHash("TapTweak", internalX, leafHash));
  assert.ok(tapTweak > 0n && tapTweak < testCurveOrder);
  const outputPoint = evenInternalPoint.add(Point.BASE.multiply(tapTweak));
  const outputX = testXOnly(outputPoint);
  const outputParity = outputPoint.toBytes(true)[0] === 0x03 ? 1 : 0;
  const control = joinTestBytes(Uint8Array.of(0xc0 | outputParity), internalX);
  const prevout = joinTestBytes(Uint8Array.of(0x51, 0x20), outputX);
  const outputSecret = (internalEvenSecret + tapTweak) % testCurveOrder;
  assert.ok(outputSecret > 0n);
  const eligibleSecret = testPointHasEvenY(outputPoint)
    ? outputSecret
    : testCurveOrder - outputSecret;
  const eligiblePoint = Point.BASE.multiply(eligibleSecret);
  assert.equal(
    bytesToHex(eligiblePoint.toBytes(true)),
    bytesToHex(joinTestBytes(Uint8Array.of(0x02), outputX)),
  );

  const scanPoint = Point.BASE.multiply(2n);
  const spendPoint = Point.BASE.multiply(3n);
  const sharePoint = scanPoint.multiply(eligibleSecret);
  const proof = testGenerateDleqProof(eligibleSecret, scanPoint, new Uint8Array(32).fill(0x42));
  const previousTxid = new Uint8Array(32).fill(0x11);
  const previousIndex = testLittleEndian(0n, 4);
  const outpoint = joinTestBytes(previousTxid, previousIndex);

  // Recompute the one SP output directly from BIP352, without calling the
  // production output derivation or using a value returned by the checker.
  const inputHashScalar = testBytesToBigInt(taggedHash(
    "BIP0352/Inputs",
    outpoint,
    eligiblePoint.toBytes(true),
  ));
  assert.ok(inputHashScalar > 0n && inputHashScalar < testCurveOrder);
  const sharedSecret = sharePoint.multiply(inputHashScalar);
  const sharedSecretTweak = testBytesToBigInt(taggedHash(
    "BIP0352/SharedSecret",
    sharedSecret.toBytes(true),
    Uint8Array.of(0, 0, 0, 0),
  ));
  assert.ok(sharedSecretTweak > 0n && sharedSecretTweak < testCurveOrder);
  const silentPaymentPoint = spendPoint.add(Point.BASE.multiply(sharedSecretTweak));
  const spScript = joinTestBytes(Uint8Array.of(0x51, 0x20), testXOnly(silentPaymentPoint));

  const prevoutAmount = testLittleEndian(100000n, 8);
  const spAmount = testLittleEndian(90000n, 8);
  const sequence = testLittleEndian(0xfffffffdn, 4);
  // BIP341 script-path SigMsg with SIGHASH_DEFAULT, no annex, one input and
  // one output: ext_flag=1 makes spend_type 2 and appends the leaf data.
  const sigMsg = joinTestBytes(
    Uint8Array.of(0x00),
    testLittleEndian(2n, 4),
    testLittleEndian(0n, 4),
    sha256(outpoint),
    sha256(prevoutAmount),
    sha256(joinTestBytes(encodeTestCompactSize(prevout.length), prevout)),
    sha256(sequence),
    sha256(joinTestBytes(spAmount, encodeTestCompactSize(spScript.length), spScript)),
    Uint8Array.of(0x02),
    testLittleEndian(0n, 4),
    leafHash,
    Uint8Array.of(0x00),
    testLittleEndian(0xffffffffn, 4),
  );
  const sighash = taggedHash("TapSighash", Uint8Array.of(0x00), sigMsg);
  const signature = testSchnorrSign(sighash, internalSecret, new Uint8Array(32));

  const psbt = {
    globals: [
      { type: 0xfb, keyData: new Uint8Array(), value: testLittleEndian(2n, 4) },
      { type: 0x02, keyData: new Uint8Array(), value: testLittleEndian(2n, 4) },
      { type: 0x04, keyData: new Uint8Array(), value: encodeTestCompactSize(1) },
      { type: 0x05, keyData: new Uint8Array(), value: encodeTestCompactSize(1) },
      { type: 0x06, keyData: new Uint8Array(), value: Uint8Array.of(0) },
    ],
    inputs: [[
      {
        type: 0x01,
        keyData: new Uint8Array(),
        value: joinTestBytes(prevoutAmount, encodeTestCompactSize(prevout.length), prevout),
      },
      { type: 0x08, keyData: new Uint8Array(), value: serializeTestWitness([signature, leaf, control]) },
      { type: 0x0e, keyData: new Uint8Array(), value: previousTxid },
      { type: 0x0f, keyData: new Uint8Array(), value: previousIndex },
      { type: 0x10, keyData: new Uint8Array(), value: sequence },
      { type: 0x17, keyData: new Uint8Array(), value: internalX },
      { type: 0x1d, keyData: scanPoint.toBytes(true), value: sharePoint.toBytes(true) },
      { type: 0x1e, keyData: scanPoint.toBytes(true), value: proof },
    ]],
    outputs: [[
      { type: 0x03, keyData: new Uint8Array(), value: spAmount },
      { type: 0x04, keyData: new Uint8Array(), value: spScript },
      {
        type: 0x09,
        keyData: new Uint8Array(),
        value: joinTestBytes(scanPoint.toBytes(true), spendPoint.toBytes(true)),
      },
    ]],
  };
  const report = checkSilentPaymentPsbt(serializeTestPsbt(psbt));
  assert.equal(report.applies, true);
  assert.equal(report.overall, "ok", JSON.stringify(report.problems));
  assert.deepEqual(report.problems.filter((problem) => problem.code !== "prevout-unproven"), []);
  assert.equal(report.outputs.length, 1);
  assert.equal(report.outputs[0].actualScript, bytesToHex(spScript));
  assert.equal(report.outputs[0].expectedScript, bytesToHex(spScript));
  assert.equal(report.outputs[0].matches, true);
});

// One eligible P2WPKH input with a valid per-input share, optionally followed
// by an uncompressed-key P2WPKH input that stays ineligible. All hashes,
// shares, proofs, and the expected SP script are constructed independently
// here from the BIP352/BIP374 rules.
const makeTestSpPsbt = (secondKey = null) => {
  const inputSecret = 1n;
  const inputPoint = Point.BASE.multiply(inputSecret);
  const inputKey = inputPoint.toBytes(true);
  const scanPoint = Point.BASE.multiply(2n);
  const spendPoint = Point.BASE.multiply(3n);
  const sharePoint = scanPoint.multiply(inputSecret);
  const proof = testGenerateDleqProof(inputSecret, scanPoint, new Uint8Array(32).fill(0x42));
  const previousTxid = new Uint8Array(32).fill(0x11);
  const previousIndex = testLittleEndian(0n, 4);
  const outpoint = joinTestBytes(previousTxid, previousIndex);
  const inputHashScalar = testBytesToBigInt(taggedHash("BIP0352/Inputs", outpoint, inputKey));
  assert.ok(inputHashScalar > 0n && inputHashScalar < testCurveOrder);
  const sharedSecret = sharePoint.multiply(inputHashScalar);
  const sharedSecretTweak = testBytesToBigInt(taggedHash(
    "BIP0352/SharedSecret",
    sharedSecret.toBytes(true),
    serUint32(0),
  ));
  assert.ok(sharedSecretTweak > 0n && sharedSecretTweak < testCurveOrder);
  const silentPaymentPoint = spendPoint.add(Point.BASE.multiply(sharedSecretTweak));
  const spScript = joinTestBytes(Uint8Array.of(0x51, 0x20), testXOnly(silentPaymentPoint));
  const sequence = testLittleEndian(0xfffffffdn, 4);
  const utxo = (amount, script) => joinTestBytes(
    testLittleEndian(amount, 8),
    encodeTestCompactSize(script.length),
    script,
  );
  const prevout = joinTestBytes(Uint8Array.of(0x00, 0x14), hash160(inputKey));
  const inputs = [[
    { type: 0x01, keyData: new Uint8Array(), value: utxo(100000n, prevout) },
    { type: 0x06, keyData: inputKey, value: new Uint8Array(4) },
    { type: 0x0e, keyData: new Uint8Array(), value: previousTxid },
    { type: 0x0f, keyData: new Uint8Array(), value: previousIndex },
    { type: 0x10, keyData: new Uint8Array(), value: sequence },
    { type: 0x1d, keyData: scanPoint.toBytes(true), value: sharePoint.toBytes(true) },
    { type: 0x1e, keyData: scanPoint.toBytes(true), value: proof },
  ]];
  if (secondKey !== null) {
    assert.equal(secondKey.length, 65);
    const secondPrevout = joinTestBytes(Uint8Array.of(0x00, 0x14), hash160(secondKey));
    inputs.push([
      { type: 0x01, keyData: new Uint8Array(), value: utxo(50000n, secondPrevout) },
      { type: 0x06, keyData: secondKey, value: new Uint8Array(4) },
      { type: 0x0e, keyData: new Uint8Array(), value: new Uint8Array(32).fill(0x22) },
      { type: 0x0f, keyData: new Uint8Array(), value: testLittleEndian(0n, 4) },
      { type: 0x10, keyData: new Uint8Array(), value: sequence },
    ]);
  }
  const psbt = {
    globals: [
      { type: 0xfb, keyData: new Uint8Array(), value: testLittleEndian(2n, 4) },
      { type: 0x02, keyData: new Uint8Array(), value: testLittleEndian(2n, 4) },
      { type: 0x04, keyData: new Uint8Array(), value: encodeTestCompactSize(inputs.length) },
      { type: 0x05, keyData: new Uint8Array(), value: encodeTestCompactSize(1) },
      { type: 0x06, keyData: new Uint8Array(), value: Uint8Array.of(0) },
    ],
    inputs,
    outputs: [[
      { type: 0x03, keyData: new Uint8Array(), value: testLittleEndian(90000n, 8) },
      { type: 0x04, keyData: new Uint8Array(), value: spScript },
      {
        type: 0x09,
        keyData: new Uint8Array(),
        value: joinTestBytes(scanPoint.toBytes(true), spendPoint.toBytes(true)),
      },
    ]],
  };
  return { psbt, scanPoint, spendPoint, inputHashScalar, spScript };
};

const addTestIneligibleShare = (fixture, proof) => {
  const scanKey = fixture.scanPoint.toBytes(true);
  // The share is 1·B_scan. Whether its proof can be checked depends on the
  // second input, which these fixtures make ineligible under BIP352.
  fixture.psbt.inputs[1].push(
    { type: 0x1d, keyData: scanKey, value: scanKey },
    { type: 0x1e, keyData: scanKey, value: proof },
  );
};

test("readPsbtMaps requires a v2 output script unless BIP375 SP info is present", () => {
  const plain = makeTestSpPsbt();
  setTestPsbtField(plain.psbt.outputs[0], 0x04, null);
  setTestPsbtField(plain.psbt.outputs[0], 0x09, null);
  assert.throws(
    () => readPsbtMaps(serializeTestPsbt(plain.psbt)),
    /PSBT_OUT_SCRIPT or PSBT_OUT_SP_V0_INFO/,
  );

  const silent = makeTestSpPsbt();
  setTestPsbtField(silent.psbt.outputs[0], 0x04, null);
  const maps = readPsbtMaps(serializeTestPsbt(silent.psbt));
  assert.equal(maps.version, 2);
  assert.equal(maps.outputs.length, 1);
  assert.ok(maps.outputs[0].some((entry) => entry.type === 0x09 && entry.value.length === 66));
});

test("BIP-375 notes a valid proof on an ineligible hybrid-key input without summing its share", () => {
  const hybrid = Point.BASE.toBytes(false);
  hybrid[0] = 6; // G has even y, so this is its valid SEC1 hybrid encoding.
  const fixture = makeTestSpPsbt(hybrid);
  const proof = testGenerateDleqProof(1n, fixture.scanPoint, new Uint8Array(32).fill(0x45));
  addTestIneligibleShare(fixture, proof);

  const report = checkSilentPaymentPsbt(serializeTestPsbt(fixture.psbt));
  assert.equal(report.overall, "ok", JSON.stringify(report.problems));
  assert.ok(report.problems.some((problem) => (
    problem.code === "share-on-ineligible-input" && problem.input === 1
  )), JSON.stringify(report.problems));
  assert.equal(report.outputs[0].expectedScript, bytesToHex(fixture.spScript));
  assert.equal(report.outputs[0].matches, true);
});

test("BIP-375 rejects an invalid proof on an ineligible uncompressed-key input", () => {
  const fixture = makeTestSpPsbt(Point.BASE.toBytes(false));
  // With e = s = 0, BIP374's R1 is the point at infinity, so this proof is
  // invalid by specification. It must not be ignored with the ineligible share.
  addTestIneligibleShare(fixture, new Uint8Array(64));

  const report = checkSilentPaymentPsbt(serializeTestPsbt(fixture.psbt));
  assert.equal(report.overall, "fail", JSON.stringify(report.problems));
  assert.ok(report.problems.some((problem) => (
    problem.code === "invalid-dleq-proof" && problem.input === 1
  )), JSON.stringify(report.problems));
  assert.equal(report.outputs[0].expectedScript, bytesToHex(fixture.spScript));
  assert.equal(report.outputs[0].matches, true);
});

test("BIP-375 notes a share on a keyless ineligible input without changing the verdict", () => {
  const fixture = makeTestSpPsbt();
  setTestPsbtField(fixture.psbt.globals, 0x04, encodeTestCompactSize(2));
  fixture.psbt.inputs.push([
    {
      type: 0x01,
      keyData: new Uint8Array(),
      value: joinTestBytes(
        testLittleEndian(50000n, 8),
        encodeTestCompactSize(1),
        Uint8Array.of(0x52), // Bare OP_2: ineligible and no input public key.
      ),
    },
    { type: 0x0e, keyData: new Uint8Array(), value: new Uint8Array(32).fill(0x22) },
    { type: 0x0f, keyData: new Uint8Array(), value: testLittleEndian(0n, 4) },
    { type: 0x10, keyData: new Uint8Array(), value: testLittleEndian(0xfffffffdn, 4) },
  ]);
  const proof = testGenerateDleqProof(1n, fixture.scanPoint, new Uint8Array(32).fill(0x46));
  addTestIneligibleShare(fixture, proof);

  const report = checkSilentPaymentPsbt(serializeTestPsbt(fixture.psbt));
  assert.equal(report.overall, "ok", JSON.stringify(report.problems));
  assert.ok(report.problems.some((problem) => (
    problem.code === "share-on-ineligible-input" && problem.input === 1
  )), JSON.stringify(report.problems));
  assert.equal(report.outputs[0].expectedScript, bytesToHex(fixture.spScript));
  assert.equal(report.outputs[0].matches, true);
});

test("BIP-375 reports witness-only prevouts as unproven without failing", () => {
  const witnessReport = checkSilentPaymentPsbt(serializeTestPsbt(makeTestSpPsbt().psbt));
  assert.equal(witnessReport.overall, "ok", JSON.stringify(witnessReport.problems));
  assert.deepEqual(witnessReport.unprovenPrevouts, [0]);
  assert.ok(witnessReport.problems.some((problem) => (
    problem.code === "prevout-unproven" && problem.input === 0
  )), JSON.stringify(witnessReport.problems));

  const provenVector = vectorEntries(bip375Vectors.valid).find((entry) => (
    /one P2PKH input single-signer/.test(vectorDescription(entry, 0))
  ));
  assert.ok(provenVector, "the single-input P2PKH valid vector must exist");
  const provenBytes = vectorPsbt(provenVector);
  const provenPsbt = readPsbtMaps(provenBytes);
  assert.equal(provenPsbt.inputs.length, 1);
  assert.ok(provenPsbt.inputs[0].some((entry) => entry.type === 0x00));
  const provenReport = checkSilentPaymentPsbt(provenBytes);
  assert.equal(provenReport.overall, "ok", JSON.stringify(provenReport.problems));
  assert.deepEqual(provenReport.unprovenPrevouts, []);
  assert.ok(!provenReport.problems.some((problem) => (
    problem.code === "prevout-unproven"
  )), JSON.stringify(provenReport.problems));
});

const testVectorPrevoutScript = (vin) => hexToBytes(
  typeof vin.prevout === "string" ? vin.prevout : vin.prevout.scriptPubKey.hex,
);

// Build an unsigned BIP375 PSBT from a single-output published send vector.
// P2TR and P2WPKH inputs need only witness UTXOs; every per-input share and
// DLEQ proof is generated here from that vector's own private key.
const makeTestVectorSpPsbt = (sending) => {
  const vins = sending.given.vin;
  const recipients = sending.given.recipients;
  if (!vins.length || recipients.length !== 1 || (recipients[0].count ?? 1) !== 1) return null;
  if (vins.some((vin) => typeof vin.private_key !== "string")) return null;
  const prevouts = vins.map(testVectorPrevoutScript);
  const supported = prevouts.every((script) => (
    (script.length === 34 && script[0] === 0x51 && script[1] === 0x20)
    || (script.length === 22 && script[0] === 0x00 && script[1] === 0x14)
  ));
  if (!supported) return null;
  const keys = eligibleInputKeys(vins);
  if (keys.pubkeys.length !== vins.length || keys.privkeys.length !== vins.length) return null;
  const derived = createSilentPaymentOutputs(vins, recipients, { hrp: "sp" });
  if (derived.outputs.length !== 1) return null;
  const expectedScript = `5120${derived.outputs[0]}`;
  assert.ok(
    sending.expected.outputs.some((candidate) => candidate.length === 1 && candidate[0] === derived.outputs[0]),
    "the released BIP-352 derivation must match the published send vector",
  );

  const { scan, spend } = decodeSilentPaymentAddress(recipients[0].address, "sp");
  const scanKey = scan.toBytes(true);
  const inputs = vins.map((vin, index) => {
    const prevout = prevouts[index];
    const map = [
      {
        type: 0x01,
        keyData: new Uint8Array(),
        value: joinTestBytes(
          testLittleEndian(100000n, 8),
          encodeTestCompactSize(prevout.length),
          prevout,
        ),
      },
      { type: 0x0e, keyData: new Uint8Array(), value: hexToBytes(vin.txid).reverse() },
      { type: 0x0f, keyData: new Uint8Array(), value: testLittleEndian(BigInt(vin.vout), 4) },
      { type: 0x10, keyData: new Uint8Array(), value: testLittleEndian(0xfffffffdn, 4) },
    ];
    const inputKeys = eligibleInputKeys([vin]);
    assert.equal(inputKeys.privkeys.length, 1);
    const inputKey = inputKeys.privkeys[0];
    const scalar = inputKey.isTaproot && !testPointHasEvenY(Point.BASE.multiply(inputKey.scalar))
      ? testCurveOrder - inputKey.scalar
      : inputKey.scalar;
    if (!inputKey.isTaproot) {
      map.push({
        type: 0x06,
        keyData: inputKeys.pubkeys[0].point.toBytes(true),
        value: new Uint8Array(4),
      });
    }
    const share = scan.multiply(scalar);
    const proof = testGenerateDleqProof(scalar, scan, new Uint8Array(32).fill(index + 1));
    map.push(
      { type: 0x1d, keyData: scanKey, value: share.toBytes(true) },
      { type: 0x1e, keyData: scanKey, value: proof },
    );
    return map;
  });
  const psbt = {
    globals: [
      { type: 0xfb, keyData: new Uint8Array(), value: testLittleEndian(2n, 4) },
      { type: 0x02, keyData: new Uint8Array(), value: testLittleEndian(2n, 4) },
      { type: 0x04, keyData: new Uint8Array(), value: encodeTestCompactSize(inputs.length) },
      { type: 0x05, keyData: new Uint8Array(), value: encodeTestCompactSize(1) },
      { type: 0x06, keyData: new Uint8Array(), value: Uint8Array.of(0) },
    ],
    inputs,
    outputs: [[
      { type: 0x03, keyData: new Uint8Array(), value: testLittleEndian(90000n, 8) },
      { type: 0x04, keyData: new Uint8Array(), value: hexToBytes(expectedScript) },
      {
        type: 0x09,
        keyData: new Uint8Array(),
        value: joinTestBytes(scanKey, spend.toBytes(true)),
      },
    ]],
  };
  return { bytes: serializeTestPsbt(psbt), expectedScript };
};

test("BIP-375 expected scripts match bip352.js for two published send vectors", () => {
  const cases = [];
  for (const vector of vectors) {
    for (const sending of vector.sending) {
      const fixture = makeTestVectorSpPsbt(sending);
      if (fixture) cases.push({ comment: vector.comment, fixture });
      if (cases.length === 2) break;
    }
    if (cases.length === 2) break;
  }
  assert.equal(cases.length, 2, "at least two suitable published send vectors are required");
  for (const { comment, fixture } of cases) {
    const report = checkSilentPaymentPsbt(fixture.bytes);
    assert.equal(report.applies, true, comment);
    assert.equal(report.overall, "ok", `${comment}: ${JSON.stringify(report.problems)}`);
    assert.equal(report.outputs.length, 1, comment);
    assert.equal(report.outputs[0].expectedScript, fixture.expectedScript, comment);
    assert.equal(report.outputs[0].actualScript, fixture.expectedScript, comment);
    assert.equal(report.outputs[0].matches, true, comment);
  }
});

test("readPsbtMaps rejects witness serialization and scriptSigs in a v0 unsigned tx", () => {
  const transaction = (scriptSig, segwit) => joinTestBytes(
    Uint8Array.of(2, 0, 0, 0),
    segwit ? Uint8Array.of(0, 1) : new Uint8Array(),
    Uint8Array.of(1),
    new Uint8Array(36),
    encodeTestCompactSize(scriptSig.length),
    scriptSig,
    Uint8Array.of(0xff, 0xff, 0xff, 0xff),
    Uint8Array.of(1),
    new Uint8Array(8),
    Uint8Array.of(0),
    segwit ? Uint8Array.of(0) : new Uint8Array(),
    new Uint8Array(4),
  );
  const psbt = (unsignedTx) => serializeTestPsbt({
    globals: [{ type: 0x00, keyData: new Uint8Array(), value: unsignedTx }],
    inputs: [[]],
    outputs: [[]],
  });
  assert.equal(readPsbtMaps(psbt(transaction(new Uint8Array(), false))).version, 0);
  assert.throws(
    () => readPsbtMaps(psbt(transaction(new Uint8Array(), true))),
    /non-witness serialization/,
  );
  assert.throws(
    () => readPsbtMaps(psbt(transaction(Uint8Array.of(0), false))),
    /empty scriptSig/,
  );
});

test("BIP-375 does not validate an x-only key paired with an empty CHECKSIGADD item", () => {
  const leaf = testCheckSigAddLeaf.slice();
  // The middle script key is invalid. Its middle witness item is empty; the
  // outer items provide the two signatures required by the 2-of-3 threshold.
  leaf.set(testInvalidXOnly, 35);
  const report = checkSilentPaymentPsbt(numsScriptPathPsbt(
    null,
    leaf,
    [testTaprootSignature(), new Uint8Array(), testTaprootSignature()],
  ));
  assert.equal(report.overall, "ok", JSON.stringify(report.problems));
});

test("BIP-375 pairs CHECKSIGADD witness items to script keys in reverse order", () => {
  const leaf = testCheckSigAddLeaf.slice();
  // The third script key is invalid. BIP342 pairs it with the first serialized
  // witness item; two non-empty items meet the 2-of-3 threshold in both cases.
  leaf.set(testInvalidXOnly, 69);
  const accepted = checkSilentPaymentPsbt(numsScriptPathPsbt(
    null,
    leaf,
    [new Uint8Array(), testTaprootSignature(), testTaprootSignature()],
  ));
  assert.equal(accepted.overall, "ok", JSON.stringify(accepted.problems));

  const rejected = checkSilentPaymentPsbt(numsScriptPathPsbt(
    null,
    leaf,
    [testTaprootSignature(), testTaprootSignature(), new Uint8Array()],
  ));
  assert.equal(rejected.overall, "fail", JSON.stringify(rejected.problems));
  assert.ok(rejected.problems.some((problem) => problem.code === "sighash-not-all"), JSON.stringify(rejected.problems));
});

test("BIP-375 never derives outputs from a global share with an invalid proof", () => {
  const fixture = makeTestSpPsbt();
  const maliciousShare = fixture.scanPoint.multiply(2n);
  fixture.psbt.globals.push(
    { type: 0x07, keyData: fixture.scanPoint.toBytes(true), value: maliciousShare.toBytes(true) },
    { type: 0x08, keyData: fixture.scanPoint.toBytes(true), value: new Uint8Array(64) },
  );
  // The attacker chooses a script derived from the unproven global share. The
  // valid per-input share remains present and must not launder that derivation.
  const attackerSecret = maliciousShare.multiply(fixture.inputHashScalar);
  const attackerTweak = testBytesToBigInt(taggedHash(
    "BIP0352/SharedSecret",
    attackerSecret.toBytes(true),
    serUint32(0),
  ));
  assert.ok(attackerTweak > 0n && attackerTweak < testCurveOrder);
  const attackerPoint = fixture.spendPoint.add(Point.BASE.multiply(attackerTweak));
  const attackerScript = joinTestBytes(Uint8Array.of(0x51, 0x20), testXOnly(attackerPoint));
  setTestPsbtField(fixture.psbt.outputs[0], 0x04, attackerScript);

  const report = checkSilentPaymentPsbt(serializeTestPsbt(fixture.psbt));
  assert.equal(report.overall, "fail", JSON.stringify(report.problems));
  assert.equal(report.outputs.length, 1);
  assert.equal(report.outputs[0].expectedScript, null);
  assert.equal(report.outputs[0].matches, false);
});

test("BIP-375 never derives outputs from a per-input share with an invalid proof", () => {
  const fixture = makeTestSpPsbt();
  assert.ok(!fixture.psbt.globals.some((entry) => entry.type === 0x07), "fixture: no global ECDH share");
  const proof = fixture.psbt.inputs[0].find((entry) => entry.type === 0x1e);
  assert.ok(proof, "the input must carry its per-input DLEQ proof");
  // With e = s = 0, BIP374's R1 is the point at infinity, so this proof is
  // invalid by specification rather than by comparison with module output.
  proof.value = new Uint8Array(64);

  const report = checkSilentPaymentPsbt(serializeTestPsbt(fixture.psbt));
  assert.equal(report.overall, "fail", JSON.stringify(report.problems));
  assert.ok(report.problems.some((problem) => (
    problem.code === "invalid-dleq-proof" && problem.input === 0
  )), JSON.stringify(report.problems));
  assert.equal(report.outputs.length, 1);
  assert.equal(report.outputs[0].actualScript, bytesToHex(fixture.spScript));
  assert.equal(report.outputs[0].expectedScript, null);
  assert.equal(report.outputs[0].matches, false);
});

test("BIP-375 rejects a NUMS internal key on either form of taproot key-path spend", () => {
  for (const form of ["final-witness", "key-signature-field"]) {
    const { psbt, index } = numsMixedPsbt();
    const map = psbt.inputs[index];
    setTestPsbtField(map, 0x07, null);
    setTestPsbtField(map, 0x13, null);
    if (form === "final-witness") {
      setTestPsbtField(map, 0x08, serializeTestWitness([testTaprootSignature()]));
    } else {
      setTestPsbtField(map, 0x08, null);
      setTestPsbtField(map, 0x13, testTaprootSignature());
    }
    const report = checkSilentPaymentPsbt(serializeTestPsbt(psbt));
    assert.equal(report.overall, "fail", `${form}: ${JSON.stringify(report.problems)}`);
    assert.ok(report.problems.some((problem) => (
      problem.code === "nums-key-path-spend" && problem.input === index
    )), `${form}: ${JSON.stringify(report.problems)}`);
  }
});

test("BIP-375 rejects a key-path signature record on a verified NUMS script-path input", () => {
  const { index } = numsMixedPsbt();
  const psbt = readPsbtMaps(numsScriptPathPsbt());
  const map = psbt.inputs[index];
  assert.ok(!map.some((entry) => entry.type === 0x17), "the NUMS input must not carry PSBT_IN_TAP_INTERNAL_KEY");
  setTestPsbtField(map, 0x13, testTaprootSignature());

  const report = checkSilentPaymentPsbt(serializeTestPsbt(psbt));
  assert.equal(report.overall, "fail", JSON.stringify(report.problems));
  assert.ok(report.problems.some((problem) => (
    problem.code === "nums-key-path-spend" && problem.input === index
  )), JSON.stringify(report.problems));
});

test("BIP-375 marks an SP proof on an input of unknown eligibility unverified", () => {
  const fixture = makeTestSpPsbt();
  setTestPsbtField(fixture.psbt.globals, 0x04, encodeTestCompactSize(2));
  setTestPsbtField(fixture.psbt.outputs[0], 0x04, null);
  // No UTXO reveals this input's prevout or eligibility. Its share is a valid
  // point, but its all-zero proof cannot be checked without an input key.
  fixture.psbt.inputs.push([
    { type: 0x0e, keyData: new Uint8Array(), value: new Uint8Array(32).fill(0x22) },
    { type: 0x0f, keyData: new Uint8Array(), value: testLittleEndian(0n, 4) },
    { type: 0x10, keyData: new Uint8Array(), value: testLittleEndian(0xfffffffdn, 4) },
    { type: 0x1d, keyData: fixture.scanPoint.toBytes(true), value: fixture.scanPoint.toBytes(true) },
    { type: 0x1e, keyData: fixture.scanPoint.toBytes(true), value: new Uint8Array(64) },
  ]);
  const report = checkSilentPaymentPsbt(serializeTestPsbt(fixture.psbt));
  assert.equal(report.overall, "incomplete", JSON.stringify(report.problems));
  assert.ok(report.problems.some((problem) => (
    problem.code === "input-eligibility-unknown" && problem.input === 1
  )), JSON.stringify(report.problems));
});

test("BIP-375 allows leading P2PKH stack items but rejects pushes after its key", () => {
  // OP_0 below the consumed [signature, public key] tail is consensus-valid:
  // CLEANSTACK is policy for legacy scripts, not consensus.
  const leading = checkSilentPaymentPsbt(finalizedP2pkhPsbt(Uint8Array.of(0)));
  assert.equal(leading.overall, "ok", JSON.stringify(leading.problems));

  // The same OP_0 after the key is what OP_DUP/HASH160/EQUALVERIFY consume,
  // so this is a structural scriptSig failure, not a signature sighash one.
  const trailing = checkSilentPaymentPsbt(finalizedP2pkhPsbt(new Uint8Array(), Uint8Array.of(0)));
  assert.equal(trailing.overall, "fail", JSON.stringify(trailing.problems));
  assert.ok(trailing.problems.some((problem) => (
    problem.code === "invalid-p2pkh-script-sig" && problem.input === 0
  )), JSON.stringify(trailing.problems));
  assert.ok(!trailing.problems.some((problem) => (
    problem.code === "sighash-not-all" && problem.input === 0
  )), JSON.stringify(trailing.problems));
});

test("BIP-375 does not mutate a Buffer-backed PSBT while checking a hybrid key", () => {
  // G has even y, so 0x06 is its valid SEC1 hybrid prefix. The hybrid-key
  // input is ineligible under BIP352, but the PSBT otherwise remains valid.
  const hybrid = Point.BASE.toBytes(false);
  hybrid[0] = 6;
  const bytes = serializeTestPsbt(makeTestSpPsbt(hybrid).psbt);
  const buffer = Buffer.from(bytes);
  const before = Buffer.from(buffer);

  const bufferReport = checkSilentPaymentPsbt(buffer);
  const typedReport = checkSilentPaymentPsbt(Uint8Array.from(before));
  assert.deepEqual(bufferReport, typedReport);
  assert.equal(bufferReport.overall, "ok", JSON.stringify(bufferReport.problems));
  assert.ok(buffer.equals(before), "validation must not rewrite the caller's PSBT bytes");
});

test("BIP-375 treats valid hybrid keys as ineligible without changing the verdict", () => {
  // The secp256k1 generator in its published, valid uncompressed encoding.
  const uncompressed = hexToBytes("0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8");
  const evenHybrid = uncompressed.slice();
  evenHybrid[0] = 6;
  // -G (secret n - 1) has odd y, so its valid SEC1 hybrid prefix is 0x07.
  const oddHybrid = Point.BASE.multiply(testCurveOrder - 1n).toBytes(false);
  oddHybrid[0] = 7;
  for (const key of [uncompressed, evenHybrid, oddHybrid]) {
    const valid = makeTestSpPsbt(key);
    const validReport = checkSilentPaymentPsbt(serializeTestPsbt(valid.psbt));
    assert.equal(validReport.overall, "ok", JSON.stringify(validReport.problems));
    assert.equal(validReport.outputs[0].expectedScript, bytesToHex(valid.spScript));
    assert.equal(validReport.outputs[0].matches, true);
  }

  // (0, 0) is not on secp256k1, and each hybrid prefix must match y's parity.
  const offCurve = new Uint8Array(65);
  offCurve[0] = 4;
  const evenYMismatch = uncompressed.slice();
  evenYMismatch[0] = 7;
  const oddYMismatch = oddHybrid.slice();
  oddYMismatch[0] = 6;
  for (const key of [offCurve, evenYMismatch, oddYMismatch]) {
    const fixture = makeTestSpPsbt(key);
    const report = checkSilentPaymentPsbt(serializeTestPsbt(fixture.psbt));
    assert.equal(report.overall, "fail", JSON.stringify(report.problems));
  }
});

test("BIP-375 only notes a valid ECDH share for an unused scan key", () => {
  const fixture = makeTestSpPsbt();
  // The fixture's eligible P2WPKH input uses secret 1. This independently
  // generates a valid share and BIP374 proof for a scan key no output uses.
  const inputSecret = 1n;
  const unusedScanPoint = Point.BASE.multiply(4n);
  const unusedSharePoint = unusedScanPoint.multiply(inputSecret);
  const unusedProof = testGenerateDleqProof(
    inputSecret,
    unusedScanPoint,
    new Uint8Array(32).fill(0x43),
  );
  fixture.psbt.inputs[0].push(
    { type: 0x1d, keyData: unusedScanPoint.toBytes(true), value: unusedSharePoint.toBytes(true) },
    { type: 0x1e, keyData: unusedScanPoint.toBytes(true), value: unusedProof },
  );

  const report = checkSilentPaymentPsbt(serializeTestPsbt(fixture.psbt));
  assert.equal(report.overall, "ok", JSON.stringify(report.problems));
  assert.ok(report.problems.some((problem) => (
    problem.code === "unused-ecdh-share" && problem.input === 0
  )), JSON.stringify(report.problems));
  assert.equal(report.outputs[0].matches, true);
});

test("BIP-375 rejects an invalid DLEQ proof for an unused scan key", () => {
  for (const global of [false, true]) {
    const fixture = makeTestSpPsbt();
    // The fixture's only eligible secret is 1, so the unused scan point is
    // also its ECDH share. With e = s = 0, BIP374's R1 is the point at
    // infinity, making this proof invalid independently of the checker.
    const unusedScanPoint = Point.BASE.multiply(4n);
    const map = global ? fixture.psbt.globals : fixture.psbt.inputs[0];
    map.push(
      {
        type: global ? 0x07 : 0x1d,
        keyData: unusedScanPoint.toBytes(true),
        value: unusedScanPoint.toBytes(true),
      },
      {
        type: global ? 0x08 : 0x1e,
        keyData: unusedScanPoint.toBytes(true),
        value: new Uint8Array(64),
      },
    );

    const report = checkSilentPaymentPsbt(serializeTestPsbt(fixture.psbt));
    const context = `${global ? "global" : "per-input"}: ${JSON.stringify(report.problems)}`;
    assert.equal(report.overall, "fail", context);
    assert.ok(report.problems.some((problem) => problem.code === "invalid-dleq-proof"), context);
    assert.ok(report.problems.some((problem) => problem.code === "unused-ecdh-share"), context);
  }
});

test("BIP-375 verifies global DLEQ proofs before returning without SP outputs", () => {
  const withoutSpOutputs = (proof) => {
    const fixture = makeTestSpPsbt();
    const map = fixture.psbt.inputs[0];
    for (let i = map.length - 1; i >= 0; i--) {
      if (map[i].type === 0x1d || map[i].type === 0x1e) map.splice(i, 1);
    }
    fixture.psbt.globals.push(
      { type: 0x07, keyData: fixture.scanPoint.toBytes(true), value: fixture.scanPoint.toBytes(true) },
      { type: 0x08, keyData: fixture.scanPoint.toBytes(true), value: proof },
    );
    setTestPsbtField(fixture.psbt.outputs[0], 0x09, null);
    return serializeTestPsbt(fixture.psbt);
  };

  const invalidReport = checkSilentPaymentPsbt(withoutSpOutputs(new Uint8Array(64)));
  assert.equal(invalidReport.overall, "fail", JSON.stringify(invalidReport.problems));
  assert.ok(
    invalidReport.problems.some((problem) => problem.code === "invalid-dleq-proof"),
    JSON.stringify(invalidReport.problems),
  );

  const proof = testGenerateDleqProof(1n, Point.BASE.multiply(2n), new Uint8Array(32).fill(0x44));
  const validReport = checkSilentPaymentPsbt(withoutSpOutputs(proof));
  assert.notEqual(validReport.overall, "fail", JSON.stringify(validReport.problems));
});

test("readPsbtMaps rejects v2-only fields in a v0 PSBT", () => {
  const unsignedTx = joinTestBytes(
    Uint8Array.of(2, 0, 0, 0),
    Uint8Array.of(1),
    new Uint8Array(36),
    Uint8Array.of(0),
    Uint8Array.of(0xff, 0xff, 0xff, 0xff),
    Uint8Array.of(1),
    new Uint8Array(8),
    Uint8Array.of(0),
    new Uint8Array(4),
  );
  const makeV0 = (globalType = null, inputType = null, outputType = null) => {
    const globals = [{ type: 0x00, keyData: new Uint8Array(), value: unsignedTx }];
    const inputs = [[]];
    const outputs = [[]];
    if (globalType !== null) {
      globals.push({ type: globalType, keyData: new Uint8Array(), value: new Uint8Array() });
    }
    if (inputType !== null) {
      inputs[0].push({ type: inputType, keyData: new Uint8Array(), value: new Uint8Array() });
    }
    if (outputType !== null) {
      outputs[0].push({ type: outputType, keyData: new Uint8Array(), value: new Uint8Array() });
    }
    return serializeTestPsbt({ globals, inputs, outputs });
  };

  assert.equal(readPsbtMaps(makeV0()).version, 0);
  for (const type of [0x02, 0x03, 0x04, 0x05, 0x06]) {
    assert.throws(() => readPsbtMaps(makeV0(type)), /v2-only/);
  }
  for (const type of [0x0e, 0x0f, 0x10, 0x11, 0x12]) {
    assert.throws(() => readPsbtMaps(makeV0(null, type)), /v2-only/);
  }
  for (const type of [0x03, 0x04]) {
    assert.throws(() => readPsbtMaps(makeV0(null, null, type)), /v2-only/);
  }
});

test("BIP-375 allows leading legacy P2SH multisig pushes but not P2WSH items", () => {
  const legacy = finalizedP2shMultisigPsbt("01");
  const legacyPsbt = readPsbtMaps(legacy.bytes);
  const legacyMap = legacyPsbt.inputs[legacy.input];
  const oneOfTwo = joinTestBytes(
    Uint8Array.of(0x51, 0x21),
    hexToBytes("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"),
    Uint8Array.of(0x21),
    hexToBytes("03ad1d8e89212f0b92c74d23bb710c00662ad1470198ac48c43f7d6f93a2a26873"),
    Uint8Array.of(0x52, 0xae),
  );
  const signature = hexToBytes("300602010102010101");
  const prevout = joinTestBytes(Uint8Array.of(0xa9, 0x14), hash160(oneOfTwo), Uint8Array.of(0x87));
  setTestTwoInputLegacyPrevout(legacyPsbt, legacy.input, prevout);
  // OP_0(extra), OP_0(dummy), sig_ALL, redeem. The extra item is below the
  // dummy and is permitted for legacy P2SH, whose CLEANSTACK rule is policy.
  setTestPsbtField(legacyMap, 0x07, joinTestBytes(
    Uint8Array.of(0),
    Uint8Array.of(0),
    Uint8Array.of(signature.length),
    signature,
    Uint8Array.of(oneOfTwo.length),
    oneOfTwo,
  ));
  const accepted = checkSilentPaymentPsbt(serializeTestPsbt(legacyPsbt));
  assert.equal(accepted.overall, "ok", JSON.stringify(accepted.problems));

  const wsh = finalizedP2wshMultisigPsbt("01");
  const wshPsbt = readPsbtMaps(wsh.bytes);
  const wshMap = wshPsbt.inputs[wsh.input];
  const finalWitness = wshMap.find((entry) => entry.type === 0x08);
  assert.ok(finalWitness, "the multisig input must have a final witness");
  const items = parseWitnessHex(bytesToHex(finalWitness.value));
  setTestPsbtField(wshMap, 0x08, serializeTestWitness([new Uint8Array(), ...items]));
  const rejected = checkSilentPaymentPsbt(serializeTestPsbt(wshPsbt));
  assert.equal(rejected.overall, "fail", JSON.stringify(rejected.problems));
  assert.ok(
    rejected.problems.some((problem) => problem.code === "sighash-not-all" && problem.input === wsh.input),
    JSON.stringify(rejected.problems),
  );
});

test("BIP-375 enforces BIP371 taproot signature key-data lengths", () => {
  for (const [type, keyData] of [
    [0x13, new Uint8Array()],
    // Round 40: the x-only half of valid 0x14 key data must be a real point;
    // the generator's published x coordinate is used, the leaf-hash half is
    // arbitrary bytes.
    [0x14, joinTestBytes(hexToBytes("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"), new Uint8Array(32))],
  ]) {
    const fixture = makeTestSpPsbt();
    fixture.psbt.inputs[0].push({ type, keyData, value: new Uint8Array(64) });
    const report = checkSilentPaymentPsbt(serializeTestPsbt(fixture.psbt));
    assert.equal(report.overall, "ok", JSON.stringify(report.problems));
  }

  for (const [type, keyData] of [
    [0x13, Uint8Array.of(0)],
    [0x14, new Uint8Array(63)],
    [0x14, new Uint8Array(65)],
  ]) {
    const fixture = makeTestSpPsbt();
    fixture.psbt.inputs[0].push({ type, keyData, value: new Uint8Array(64) });
    const report = checkSilentPaymentPsbt(serializeTestPsbt(fixture.psbt));
    assert.equal(report.overall, "fail", JSON.stringify(report.problems));
  }
});

test("BIP-375 checks SIGHASH_ALL in finalized P2SH-P2WPKH witnesses", () => {
  const fixture = finalizedNestedWitnessPsbt();
  const map = fixture.psbt.inputs[fixture.input];
  const finalWitness = map.find((entry) => entry.type === 0x08);
  assert.ok(finalWitness, "the nested input must have a final witness");
  const items = parseWitnessHex(bytesToHex(finalWitness.value));
  assert.equal(items.length, 2);
  const signature = items[0].slice();
  signature[signature.length - 1] = 0x02; // SIGHASH_NONE.
  setTestPsbtField(map, 0x08, serializeTestWitness([signature, items[1]]));

  const report = checkSilentPaymentPsbt(serializeTestPsbt(fixture.psbt));
  assert.equal(report.overall, "fail", JSON.stringify(report.problems));
  assert.ok(
    report.problems.some((problem) => problem.code === "sighash-not-all" && problem.input === fixture.input),
    JSON.stringify(report.problems),
  );
});

test("BIP-375 keeps k sequences independent for interleaved scan keys", () => {
  const inputPoint = Point.BASE.multiply(1n);
  const inputKey = inputPoint.toBytes(true);
  const previousTxid = new Uint8Array(32).fill(0x11);
  const previousIndex = testLittleEndian(0n, 4);
  const prevout = joinTestBytes(Uint8Array.of(0x00, 0x14), hash160(inputKey));
  const vin = {
    txid: "11".repeat(32),
    vout: 0,
    scriptSig: "",
    txinwitness: "",
    prevout: bytesToHex(prevout),
    private_key: bytesToHex(testBigIntToBytes(1n)),
  };
  const scanA = Point.BASE.multiply(2n);
  const spendA = Point.BASE.multiply(3n);
  const scanB = Point.BASE.multiply(4n);
  const spendB = Point.BASE.multiply(5n);
  const outputsFor = (scan, spend) => {
    const address = encodeSilentPaymentAddress(scan, spend, "sp");
    const result = createSilentPaymentOutputs([vin], [{ address, count: 2 }], { hrp: "sp" });
    assert.equal(result.outputs.length, 2);
    return result.outputs;
  };
  const outputsA = outputsFor(scanA, spendA);
  const outputsB = outputsFor(scanB, spendB);
  // Output indices are A0, B0, A1, B1. Each scan-key group starts at k=0,
  // and the identical scan/spend subgroup uses ascending output indices.
  const expectedScripts = [
    `5120${outputsA[0]}`,
    `5120${outputsB[0]}`,
    `5120${outputsA[1]}`,
    `5120${outputsB[1]}`,
  ];
  const input = [
    {
      type: 0x01,
      keyData: new Uint8Array(),
      value: joinTestBytes(testLittleEndian(100000n, 8), encodeTestCompactSize(prevout.length), prevout),
    },
    { type: 0x06, keyData: inputKey, value: new Uint8Array(4) },
    { type: 0x0e, keyData: new Uint8Array(), value: previousTxid },
    { type: 0x0f, keyData: new Uint8Array(), value: previousIndex },
    { type: 0x10, keyData: new Uint8Array(), value: testLittleEndian(0xfffffffdn, 4) },
  ];
  for (const [index, scan] of [scanA, scanB].entries()) {
    const keyData = scan.toBytes(true);
    input.push(
      { type: 0x1d, keyData, value: keyData },
      {
        type: 0x1e,
        keyData,
        value: testGenerateDleqProof(1n, scan, new Uint8Array(32).fill(0x60 + index)),
      },
    );
  }
  const outputKeys = [
    [scanA, spendA],
    [scanB, spendB],
    [scanA, spendA],
    [scanB, spendB],
  ];
  const psbt = {
    globals: [
      { type: 0xfb, keyData: new Uint8Array(), value: testLittleEndian(2n, 4) },
      { type: 0x02, keyData: new Uint8Array(), value: testLittleEndian(2n, 4) },
      { type: 0x04, keyData: new Uint8Array(), value: encodeTestCompactSize(1) },
      { type: 0x05, keyData: new Uint8Array(), value: encodeTestCompactSize(4) },
      { type: 0x06, keyData: new Uint8Array(), value: Uint8Array.of(0) },
    ],
    inputs: [input],
    outputs: expectedScripts.map((script, index) => [
      { type: 0x03, keyData: new Uint8Array(), value: testLittleEndian(90000n, 8) },
      { type: 0x04, keyData: new Uint8Array(), value: hexToBytes(script) },
      {
        type: 0x09,
        keyData: new Uint8Array(),
        value: joinTestBytes(outputKeys[index][0].toBytes(true), outputKeys[index][1].toBytes(true)),
      },
    ]),
  };

  const report = checkSilentPaymentPsbt(serializeTestPsbt(psbt));
  assert.equal(report.overall, "ok", JSON.stringify(report.problems));
  assert.equal(report.outputs.length, 4);
  for (const [index, expectedScript] of expectedScripts.entries()) {
    assert.equal(report.outputs[index].expectedScript, expectedScript);
    assert.equal(report.outputs[index].actualScript, expectedScript);
    assert.equal(report.outputs[index].matches, true);
  }
});

test("BIP-375 checks a taproot key-signature record alongside the final witness", () => {
  const vector = vectorEntries(bip375Vectors.valid).find((entry) => (
    /one P2TR input signed with SIGHASH_DEFAULT/i.test(vectorDescription(entry, 0))
  ));
  assert.ok(vector, "the valid P2TR SIGHASH_DEFAULT vector must exist");
  const psbt = readPsbtMaps(vectorPsbt(vector));
  assert.equal(psbt.inputs.length, 1);
  const map = psbt.inputs[0];
  setTestPsbtField(map, 0x08, serializeTestWitness([testTaprootSignature()]));
  setTestPsbtField(map, 0x13, testTaprootSignature());
  const control = checkSilentPaymentPsbt(serializeTestPsbt(psbt));
  assert.equal(control.overall, "ok", JSON.stringify(control.problems));

  // The final witness still uses SIGHASH_DEFAULT; the separate key-signature
  // record is 65 bytes and declares SIGHASH_NONE.
  setTestPsbtField(map, 0x13, testTaprootSignature(0x02));
  const report = checkSilentPaymentPsbt(serializeTestPsbt(psbt));
  assert.equal(report.overall, "fail", JSON.stringify(report.problems));
  assert.ok(report.problems.some((problem) => (
    problem.code === "sighash-not-all" && problem.input === 0
  )), JSON.stringify(report.problems));
});

const numsUnfinalizedLeafPsbt = ({ internal = null, corruptControl = false } = {}) => {
  const { index } = numsMixedPsbt();
  const psbt = readPsbtMaps(numsScriptPathPsbt(
    null,
    testCheckSigLeaf,
    [testTaprootSignature()],
  ));
  const map = psbt.inputs[index];
  const finalWitness = map.find((entry) => entry.type === 0x08);
  assert.ok(finalWitness, "the fixture must start from its finalized script-path witness");
  const stack = parseWitnessHex(bytesToHex(finalWitness.value));
  const script = stack[stack.length - 2];
  const control = stack[stack.length - 1];
  if (corruptControl) control[control.length - 1] ^= 1;
  const leafVersion = control[0] & 0xfe;
  const leafHash = taggedHash(
    "TapLeaf",
    Uint8Array.of(leafVersion),
    encodeTestCompactSize(script.length),
    script,
  );

  setTestPsbtField(map, 0x08, null);
  setTestPsbtField(map, 0x13, null);
  setTestPsbtField(map, 0x17, internal);
  setTestPsbtField(map, 0x18, null);
  for (let i = map.length - 1; i >= 0; i--) {
    if (map[i].type === 0x14 || map[i].type === 0x15) map.splice(i, 1);
  }
  map.push(
    {
      type: 0x14,
      keyData: joinTestBytes(script.slice(1, 33), leafHash),
      value: testTaprootSignature(),
    },
    {
      type: 0x15,
      keyData: control,
      value: joinTestBytes(script, Uint8Array.of(leafVersion)),
    },
  );
  return { psbt, index };
};

test("BIP-375 excludes a NUMS input with only unfinalized tap leaf records", () => {
  const finalized = checkSilentPaymentPsbt(numsScriptPathPsbt(
    null,
    testCheckSigLeaf,
    [testTaprootSignature()],
  ));
  assert.equal(finalized.overall, "ok", JSON.stringify(finalized.problems));

  const fixture = numsUnfinalizedLeafPsbt();
  const report = checkSilentPaymentPsbt(serializeTestPsbt(fixture.psbt));
  assert.equal(report.overall, finalized.overall, JSON.stringify(report.problems));

  const signed = numsUnfinalizedLeafPsbt();
  setTestPsbtField(signed.psbt.inputs[signed.index], 0x13, testTaprootSignature());
  const signedReport = checkSilentPaymentPsbt(serializeTestPsbt(signed.psbt));
  assert.equal(signedReport.overall, "fail", JSON.stringify(signedReport.problems));
  assert.ok(signedReport.problems.some((problem) => (
    problem.code === "nums-key-path-spend" && problem.input === signed.index
  )), JSON.stringify(signedReport.problems));
});

test("BIP-375 uses a tap leaf record for a missing NUMS merkle root", () => {
  const fixture = numsUnfinalizedLeafPsbt({ internal: NUMS_H });
  const report = checkSilentPaymentPsbt(serializeTestPsbt(fixture.psbt));
  assert.equal(report.overall, "ok", JSON.stringify(report.problems));
});

test("BIP-375 rejects a non-committing unfinalized NUMS control block", () => {
  const fixture = numsUnfinalizedLeafPsbt({ corruptControl: true });
  const report = checkSilentPaymentPsbt(serializeTestPsbt(fixture.psbt));
  assert.equal(report.overall, "fail", JSON.stringify(report.problems));
  assert.ok(
    report.problems.some((problem) => problem.code === "check-failed"),
    JSON.stringify(report.problems),
  );
});

test("a zero-input v0 unsigned transaction is parsed without segwit marker detection", () => {
  const unsignedTx = joinTestBytes(
    Uint8Array.of(2, 0, 0, 0),
    Uint8Array.of(0), // No inputs.
    Uint8Array.of(1), // One output.
    new Uint8Array(8),
    Uint8Array.of(0),
    new Uint8Array(4),
  );
  const bytes = serializeTestPsbt({
    globals: [{ type: 0x00, keyData: new Uint8Array(), value: unsignedTx }],
    inputs: [],
    outputs: [[]],
  });
  const maps = readPsbtMaps(bytes);
  assert.equal(maps.version, 0);
  assert.equal(maps.inputs.length, 0);
  assert.equal(maps.outputs.length, 1);

  const report = checkSilentPaymentPsbt(bytes);
  assert.equal(report.applies, false, JSON.stringify(report.problems));
  assert.equal(report.overall, "ok");
  assert.deepEqual(report.problems, []);
});

test("BIP-375 rejects a superfluous witness record in a non-witness UTXO", () => {
  const fixture = finalizedP2shMultisigPsbt("01");
  const control = checkSilentPaymentPsbt(fixture.bytes);
  assert.equal(control.overall, "ok", JSON.stringify(control.problems));

  const psbt = readPsbtMaps(fixture.bytes);
  const utxo = psbt.inputs[fixture.input].find((entry) => entry.type === 0x00);
  assert.ok(utxo, "the legacy input must have a non-witness UTXO");
  assert.equal(utxo.value[4], 1, "the fixture's previous transaction must have one input");
  // Marker/flag followed by one empty witness stack leaves the txid unchanged,
  // but BIP144 requires the original non-witness serialization instead.
  utxo.value = joinTestBytes(
    utxo.value.slice(0, 4),
    Uint8Array.of(0, 1),
    utxo.value.slice(4, -4),
    Uint8Array.of(0),
    utxo.value.slice(-4),
  );
  const report = checkSilentPaymentPsbt(serializeTestPsbt(psbt));
  assert.equal(report.overall, "fail", JSON.stringify(report.problems));
  assert.ok(
    report.problems.some((problem) => problem.code === "psbt-structure"),
    JSON.stringify(report.problems),
  );
});

// Round 31: BIP 370 required v2 fields, keyless ineligible-input DLEQ proofs,
// and finalized nested-v1 rejection cases, built with the round 30 helpers.
const r31V2Globals = r30Map(
  r30Field(0xfb, r30U32(2)),
  r30Field(0x02, r30U32(2)),
  r30Field(0x04, r30Compact(1)),
  r30Field(0x05, r30Compact(1)),
);
const r31V2Psbt = (inputMap, outputMap) => r30Concat(
  Uint8Array.of(0x70, 0x73, 0x62, 0x74, 0xff),
  r31V2Globals,
  inputMap,
  outputMap,
);
const r31V2Output = r30Map(r30Field(0x03, r30Amount), r30Field(0x04, new Uint8Array(34)));
const r31V2Input = r30Map(
  r30Field(0x0e, new Uint8Array(32).fill(0x33)),
  r30Field(0x0f, r30U32(0)),
);

test("BIP-370: a v2 PSBT missing PSBT_IN_PREVIOUS_TXID is refused", () => {
  const psbt = r31V2Psbt(r30Map(r30Field(0x0f, r30U32(0))), r31V2Output);
  assert.throws(() => readPsbtMaps(psbt), /PSBT_IN_PREVIOUS_TXID/);
});

test("BIP-370: a v2 PSBT missing PSBT_IN_OUTPUT_INDEX is refused", () => {
  const psbt = r31V2Psbt(r30Map(r30Field(0x0e, new Uint8Array(32).fill(0x33))), r31V2Output);
  assert.throws(() => readPsbtMaps(psbt), /PSBT_IN_OUTPUT_INDEX/);
});

test("BIP-370: a v2 PSBT missing PSBT_OUT_AMOUNT is refused", () => {
  const psbt = r31V2Psbt(r31V2Input, r30Map(r30Field(0x04, new Uint8Array(34))));
  assert.throws(() => readPsbtMaps(psbt), /PSBT_OUT_AMOUNT/);
});

const r31KeylessIneligiblePsbt = (listKey) => {
  const key = R30Point.BASE.toBytes(true);
  const bareMultisig = r30Concat(
    Uint8Array.of(0x52),
    r30Push(key),
    r30Push(R30Point.BASE.multiply(2n).toBytes(true)),
    Uint8Array.of(0x52, 0xae),
  );
  const scan = R30Point.BASE.multiply(3n);
  const spend = R30Point.BASE.multiply(4n);
  const share = scan.multiply(2n);
  const inputFields = [
    r30Field(0x0e, new Uint8Array(32).fill(0x33)),
    r30Field(0x0f, r30U32(0)),
    r30Field(0x01, r30Concat(r30Amount, r30Push(bareMultisig))),
  ];
  if (listKey) inputFields.push(r30Field(0x06, r30U32(0), key));
  inputFields.push(r30Field(0x1d, share.toBytes(true), scan.toBytes(true)));
  inputFields.push(r30Field(0x1e, new Uint8Array(64), scan.toBytes(true)));
  const output = r30Map(
    r30Field(0x03, r30Amount),
    r30Field(0x09, r30Concat(scan.toBytes(true), spend.toBytes(true))),
  );
  return r30Concat(Uint8Array.of(0x70, 0x73, 0x62, 0x74, 0xff), r31V2Globals, r30Map(...inputFields), output);
};

test("BIP-375: an all-zero DLEQ proof on a keyless ineligible input listing a key is unverified", () => {
  const result = checkSilentPaymentPsbt(r31KeylessIneligiblePsbt(true));
  assert.equal(result.overall, "incomplete", JSON.stringify(result.problems));
  assert.ok(
    result.problems.some((problem) => problem.code === "unverified-dleq-proof" && problem.input === 0),
    JSON.stringify(result.problems),
  );
  assert.ok(
    !result.problems.some((problem) => problem.code === "invalid-dleq-proof"),
    JSON.stringify(result.problems),
  );
});

test("BIP-375: a keyless ineligible input listing no keys keeps the note-only behaviour", () => {
  const result = checkSilentPaymentPsbt(r31KeylessIneligiblePsbt(false));
  assert.ok(
    !result.problems.some((problem) => problem.code === "invalid-dleq-proof"),
    JSON.stringify(result.problems),
  );
  assert.ok(
    result.problems.some((problem) => problem.code === "share-on-ineligible-input" && problem.input === 0),
    JSON.stringify(result.problems),
  );
  assert.equal(result.overall, "incomplete", JSON.stringify(result.problems));
});

const r31NestedV1Psbt = ({ extraScriptSigPush = false, finalWitness = true }) => {
  const key = R30Point.BASE.toBytes(true);
  const wpkh = r30Concat(Uint8Array.of(0x00, 0x14), r30Hash160(key));
  const redeem = r30Concat(Uint8Array.of(0x51, 0x20), new Uint8Array(32).fill(7));
  const witnessStack = r30Witness([new Uint8Array()]);
  const p2sh = r30Concat(Uint8Array.of(0xa9, 0x14), r30Hash160(redeem), Uint8Array.of(0x87));
  const txid0 = new Uint8Array(32).fill(0x11);
  const txid1 = new Uint8Array(32).fill(0x22);
  const outpoint0 = r30Concat(txid0, r30U32(0));
  const secret = 1n;
  const A = R30Point.BASE.multiply(secret);
  const scan = R30Point.BASE.multiply(3n);
  const spend = R30Point.BASE.multiply(4n);
  const share = scan.multiply(secret);
  const proof = r30Proof(secret, A, scan, share);
  const inputHash = r30ScalarFromBytes(r30TaggedHash("BIP0352/Inputs", outpoint0, A.toBytes(true)));
  const sharedSecret = share.multiply(inputHash);
  const tweak = r30ScalarFromBytes(r30TaggedHash(
    "BIP0352/SharedSecret",
    sharedSecret.toBytes(true),
    r30SerUint32(0),
  ));
  const outputKey = spend.add(R30Point.BASE.multiply(tweak));
  const outputScript = r30Concat(Uint8Array.of(0x51, 0x20), outputKey.toBytes(true).slice(1));
  const utxo = (script) => r30Concat(r30Amount, r30Push(script));
  const scriptSig = extraScriptSigPush
    ? r30Concat(r30Push(new Uint8Array()), r30Push(redeem))
    : r30Push(redeem);
  const globals = r30Map(
    r30Field(0xfb, r30U32(2)),
    r30Field(0x02, r30U32(2)),
    r30Field(0x04, r30Compact(2)),
    r30Field(0x05, r30Compact(1)),
    r30Field(0x07, share.toBytes(true), scan.toBytes(true)),
    r30Field(0x08, proof, scan.toBytes(true)),
  );
  const input0 = r30Map(
    r30Field(0x0e, txid0),
    r30Field(0x0f, r30U32(0)),
    r30Field(0x01, utxo(wpkh)),
    r30Field(0x06, Uint8Array.of(0, 0, 0, 0), key),
  );
  const input1Fields = [
    r30Field(0x0e, txid1),
    r30Field(0x0f, r30U32(1)),
    r30Field(0x01, utxo(p2sh)),
    r30Field(0x04, redeem),
    r30Field(0x07, scriptSig),
  ];
  if (finalWitness) input1Fields.push(r30Field(0x08, witnessStack));
  const output = r30Map(
    r30Field(0x03, r30Amount),
    r30Field(0x04, outputScript),
    r30Field(0x09, r30Concat(scan.toBytes(true), spend.toBytes(true))),
  );
  return r30Concat(
    Uint8Array.of(0x70, 0x73, 0x62, 0x74, 0xff),
    globals,
    input0,
    r30Map(...input1Fields),
    output,
  );
};

test("BIP-375: an extra push before the redeem script in a finalized nested v1 scriptSig is refused", () => {
  const result = checkSilentPaymentPsbt(r31NestedV1Psbt({ extraScriptSigPush: true }));
  assert.equal(result.overall, "fail", JSON.stringify(result.problems));
  assert.ok(
    result.problems.some((problem) => problem.code === "invalid-p2sh-script-sig" && problem.input === 1),
    JSON.stringify(result.problems),
  );
});

test("BIP-375: a finalized nested v1 input without its final witness is refused", () => {
  const result = checkSilentPaymentPsbt(r31NestedV1Psbt({ finalWitness: false }));
  assert.equal(result.overall, "fail", JSON.stringify(result.problems));
  assert.ok(
    result.problems.some((problem) => problem.code === "sighash-not-all" && problem.input === 1
      && problem.message.includes("missing its final witness")),
    JSON.stringify(result.problems),
  );
});

const r32ListedKeyFields = (count) => Array.from({ length: count }, (_, index) => r30Field(
  0x06,
  r30U32(0),
  R30Point.BASE.multiply(BigInt(index + 1)).toBytes(true),
));

const r32KeylessIneligiblePsbt = (listedFields, shareCount = 1) => {
  const key = R30Point.BASE.toBytes(true);
  const bareMultisig = r30Concat(
    Uint8Array.of(0x52),
    r30Push(key),
    r30Push(R30Point.BASE.multiply(2n).toBytes(true)),
    Uint8Array.of(0x52, 0xae),
  );
  const inputFields = [
    r30Field(0x0e, new Uint8Array(32).fill(0x33)),
    r30Field(0x0f, r30U32(0)),
    r30Field(0x01, r30Concat(r30Amount, r30Push(bareMultisig))),
    ...listedFields,
  ];
  let outputScan = null;
  for (let index = 0; index < shareCount; index++) {
    const scan = R30Point.BASE.multiply(100n + BigInt(index));
    if (outputScan === null) outputScan = scan;
    inputFields.push(r30Field(0x1d, scan.multiply(2n).toBytes(true), scan.toBytes(true)));
    inputFields.push(r30Field(0x1e, new Uint8Array(64), scan.toBytes(true)));
  }
  const output = r30Map(
    r30Field(0x03, r30Amount),
    r30Field(0x09, r30Concat(outputScan.toBytes(true), R30Point.BASE.multiply(4n).toBytes(true))),
  );
  return r31V2Psbt(r30Map(...inputFields), output);
};

test("BIP-375: more than twenty distinct listed keys keep keyless shares note-only", () => {
  const result = checkSilentPaymentPsbt(r32KeylessIneligiblePsbt(r32ListedKeyFields(21)));
  assert.ok(
    !result.problems.some((problem) => problem.code === "invalid-dleq-proof"),
    JSON.stringify(result.problems),
  );
  assert.ok(
    result.problems.some((problem) => problem.code === "share-on-ineligible-input" && problem.input === 0),
    JSON.stringify(result.problems),
  );
  assert.equal(result.overall, "incomplete", JSON.stringify(result.problems));
});

test("BIP-375: compressed and x-only duplicate listed keys count once", () => {
  const listedFields = r32ListedKeyFields(20);
  // G has even y, so this x-only entry lifts to the already listed G encoding.
  // Its value is n = 0 leaf hashes followed by a four-byte fingerprint.
  listedFields.push(r30Field(
    0x16,
    r30Concat(Uint8Array.of(0), r30U32(0)),
    R30Point.BASE.toBytes(true).slice(1),
  ));
  const result = checkSilentPaymentPsbt(r32KeylessIneligiblePsbt(listedFields));
  assert.equal(result.overall, "incomplete", JSON.stringify(result.problems));
  assert.ok(
    result.problems.some((problem) => problem.code === "unverified-dleq-proof" && problem.input === 0),
    JSON.stringify(result.problems),
  );
});

test("BIP-375: a malformed listed key fails a keyless input's share", () => {
  const malformedKey = r30Concat(Uint8Array.of(0x05), new Uint8Array(32));
  const listedFields = [r30Field(0x06, r30U32(0), malformedKey)];
  const result = checkSilentPaymentPsbt(r32KeylessIneligiblePsbt(listedFields));
  assert.equal(result.overall, "fail", JSON.stringify(result.problems));
  assert.ok(
    result.problems.some((problem) => problem.message.includes("PSBT_IN_BIP32_DERIVATION key data must be a valid public key.")),
    JSON.stringify(result.problems),
  );
});

test("BIP-375: over-cap listed keys bound work across fifty keyless shares", () => {
  const result = checkSilentPaymentPsbt(r32KeylessIneligiblePsbt(r32ListedKeyFields(21), 50));
  assert.ok(
    !result.problems.some((problem) => problem.code === "invalid-dleq-proof"),
    JSON.stringify(result.problems),
  );
  assert.equal(
    result.problems.filter((problem) => problem.code === "share-on-ineligible-input" && problem.input === 0).length,
    50,
    JSON.stringify(result.problems),
  );
  assert.equal(result.overall, "incomplete", JSON.stringify(result.problems));
});

// Round 33: a 65-byte uncompressed listed key is valid BIP174 key data, and a
// missing DLEQ proof is not an invalid proof.
const r33UncompressedG = r30Concat(
  Uint8Array.of(0x04),
  Uint8Array.from([
    0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b, 0x07,
    0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98,
  ]),
  Uint8Array.from([
    0x48, 0x3a, 0xda, 0x77, 0x26, 0xa3, 0xc4, 0x65, 0x5d, 0xa4, 0xfb, 0xfc, 0x0e, 0x11, 0x08, 0xa8,
    0xfd, 0x17, 0xb4, 0x48, 0xa6, 0x85, 0x54, 0x19, 0x9c, 0x47, 0xd0, 0x8f, 0xfb, 0x10, 0xd4, 0xb8,
  ]),
);
const r33Scan = R30Point.BASE.multiply(3n);
// The share is 1*scan, so a DLEQ proof for the listed key G (1*G) verifies.
const r33Share = r33Scan.multiply(1n);
const r33ProofForG = r30Proof(1n, R30Point.BASE, r33Scan, r33Share);
const r33ListedG = r30Field(0x06, r30U32(0), r33UncompressedG);

const r33KeylessIneligiblePsbt = (listedFields, proof) => {
  const key = R30Point.BASE.toBytes(true);
  const bareMultisig = r30Concat(
    Uint8Array.of(0x52),
    r30Push(key),
    r30Push(R30Point.BASE.multiply(2n).toBytes(true)),
    Uint8Array.of(0x52, 0xae),
  );
  const inputFields = [
    r30Field(0x0e, new Uint8Array(32).fill(0x33)),
    r30Field(0x0f, r30U32(0)),
    r30Field(0x01, r30Concat(r30Amount, r30Push(bareMultisig))),
    ...listedFields,
    r30Field(0x1d, r33Share.toBytes(true), r33Scan.toBytes(true)),
  ];
  if (proof !== null) inputFields.push(r30Field(0x1e, proof, r33Scan.toBytes(true)));
  const output = r30Map(
    r30Field(0x03, r30Amount),
    r30Field(0x09, r30Concat(r33Scan.toBytes(true), R30Point.BASE.multiply(4n).toBytes(true))),
  );
  return r31V2Psbt(r30Map(...inputFields), output);
};

test("BIP-375: an uncompressed 65-byte listed key is valid key data", () => {
  // Pin the hardcoded encoding of G against the code's generator.
  assert.deepEqual(
    R30Point.fromBytes(r33UncompressedG).toBytes(true),
    R30Point.BASE.toBytes(true),
  );
  const result = checkSilentPaymentPsbt(r33KeylessIneligiblePsbt([r33ListedG], r33ProofForG));
  assert.ok(
    !result.problems.some((problem) => problem.code === "invalid-dleq-proof"),
    JSON.stringify(result.problems),
  );
  assert.ok(
    result.problems.some((problem) => problem.code === "share-on-ineligible-input" && problem.input === 0),
    JSON.stringify(result.problems),
  );
  assert.equal(result.overall, "incomplete", JSON.stringify(result.problems));
});

test("BIP-375: an uncompressed 65-byte listed key is checked, not skipped", () => {
  const result = checkSilentPaymentPsbt(r33KeylessIneligiblePsbt([r33ListedG], new Uint8Array(64)));
  assert.equal(result.overall, "incomplete", JSON.stringify(result.problems));
  assert.ok(
    result.problems.some((problem) => problem.code === "unverified-dleq-proof" && problem.input === 0),
    JSON.stringify(result.problems),
  );
});

test("BIP-375: compressed and uncompressed encodings of one listed key count once", () => {
  // r32ListedKeyFields(20) lists G compressed plus nineteen other keys; the
  // 65-byte G encoding must not push the distinct count past twenty keys.
  const listedFields = [...r32ListedKeyFields(20), r33ListedG];
  const result = checkSilentPaymentPsbt(r32KeylessIneligiblePsbt(listedFields));
  assert.equal(result.overall, "incomplete", JSON.stringify(result.problems));
  assert.ok(
    result.problems.some((problem) => problem.code === "unverified-dleq-proof" && problem.input === 0),
    JSON.stringify(result.problems),
  );
});

test("BIP-375: a 40-byte listed key with a proof fails its input's share", () => {
  const malformedKey = r30Concat(Uint8Array.of(0x04), new Uint8Array(39));
  const result = checkSilentPaymentPsbt(
    r32KeylessIneligiblePsbt([r30Field(0x06, r30U32(0), malformedKey)]),
  );
  assert.equal(result.overall, "fail", JSON.stringify(result.problems));
  assert.ok(
    result.problems.some((problem) => problem.message.includes("PSBT_IN_BIP32_DERIVATION key data must be a valid public key.")),
    JSON.stringify(result.problems),
  );
});

test("BIP-375: a missing proof is not an invalid proof", () => {
  const listedKey = R30Point.BASE.multiply(7n).toBytes(true);
  const result = checkSilentPaymentPsbt(
    r33KeylessIneligiblePsbt([r30Field(0x06, r30U32(0), listedKey)], null),
  );
  assert.ok(
    !result.problems.some((problem) => problem.code === "invalid-dleq-proof"),
    JSON.stringify(result.problems),
  );
  assert.ok(
    result.problems.some((problem) => problem.code === "missing-dleq-proof" && problem.input === 0),
    JSON.stringify(result.problems),
  );
  assert.equal(result.overall, "fail", JSON.stringify(result.problems));
});

// Round 34: BIP370 locktime rules, contradictory taproot NUMS records,
// nested v0 lengths, and the whole-PSBT listed-key DLEQ budget.
const r34V2Psbt = (inputs, fallbackLocktime = null) => {
  const globals = [
    r30Field(0xfb, r30U32(2)),
    r30Field(0x02, r30U32(2)),
    r30Field(0x04, r30Compact(inputs.length)),
    r30Field(0x05, r30Compact(1)),
  ];
  if (fallbackLocktime !== null) globals.push(r30Field(0x03, r30U32(fallbackLocktime)));
  return r30Concat(
    Uint8Array.of(0x70, 0x73, 0x62, 0x74, 0xff),
    r30Map(...globals),
    ...inputs.map((fields) => r30Map(...fields)),
    r31V2Output,
  );
};

const r34V2Input = (txidByte, requiredTime = null, requiredHeight = null) => {
  const fields = [
    r30Field(0x0e, new Uint8Array(32).fill(txidByte)),
    r30Field(0x0f, r30U32(0)),
  ];
  if (requiredTime !== null) fields.push(r30Field(0x11, r30U32(requiredTime)));
  if (requiredHeight !== null) fields.push(r30Field(0x12, r30U32(requiredHeight)));
  return fields;
};

test("Round 34: BIP370 validates required locktime values", () => {
  for (const [time, height] of [[500000000, null], [null, 1]]) {
    const bytes = r34V2Psbt([r34V2Input(0x33, time, height)]);
    assert.equal(readPsbtMaps(bytes).version, 2);
  }
  for (const [time, height] of [[499999999, null], [null, 0], [null, 500000000]]) {
    const bytes = r34V2Psbt([r34V2Input(0x33, time, height)]);
    assert.throws(
      () => readPsbtMaps(bytes),
      /PSBT_IN_REQUIRED_(TIME|HEIGHT)_LOCKTIME/,
    );
  }
});

test("Round 34: BIP370 rejects time-only and height-only input mixes", () => {
  for (const fallback of [null, 500000000]) {
    const conflicting = r34V2Psbt([
      r34V2Input(0x31, 500000000),
      r34V2Input(0x32, null, 1),
    ], fallback);
    assert.throws(() => readPsbtMaps(conflicting), /conflicting lock time types/);

    const compatible = r34V2Psbt([
      r34V2Input(0x33, 500000000),
      r34V2Input(0x34, 500000001, 1),
      r34V2Input(0x35),
    ], fallback);
    assert.equal(readPsbtMaps(compatible).version, 2);
  }
});

test("Round 34: a non-NUMS internal key contradicting a committing NUMS leaf fails", () => {
  const psbt = readPsbtMaps(numsRootPsbt(null));
  psbt.inputs[0].push({
    type: 0x17,
    keyData: new Uint8Array(),
    value: Point.BASE.toBytes(true).slice(1),
  });
  const report = checkSilentPaymentPsbt(serializeTestPsbt(psbt));
  assert.equal(report.overall, "fail", JSON.stringify(report.problems));
  assert.ok(
    report.problems.some((problem) => problem.message.includes("contradicts a committing NUMS leaf")),
    JSON.stringify(report.problems),
  );
});

test("Round 34: a non-NUMS internal key without a committing NUMS leaf stays eligible", () => {
  for (const nonCommittingLeaf of [false, true]) {
    const fixture = makeTestSpPsbt();
    const map = fixture.psbt.inputs[0];
    const internal = Point.BASE.toBytes(true);
    const prevout = joinTestBytes(Uint8Array.of(0x51, 0x20), internal.slice(1));
    setTestPsbtField(map, 0x01, joinTestBytes(
      testLittleEndian(100000n, 8),
      encodeTestCompactSize(prevout.length),
      prevout,
    ));
    setTestPsbtField(map, 0x06, null);
    setTestPsbtField(map, 0x17, internal.slice(1));
    if (nonCommittingLeaf) {
      map.push({
        type: 0x15,
        keyData: joinTestBytes(Uint8Array.of(0xc0), NUMS_H),
        value: Uint8Array.of(0x51, 0xc0),
      });
    }
    const report = checkSilentPaymentPsbt(serializeTestPsbt(fixture.psbt));
    assert.equal(report.overall, "ok", JSON.stringify(report.problems));
    assert.equal(report.outputs[0].matches, true, JSON.stringify(report.problems));
  }
});

test("Round 34: nested v0 programs keep only their BIP141 lengths", () => {
  const invalidPrograms = [
    joinTestBytes(Uint8Array.of(0x00, 0x02), new Uint8Array(2).fill(0x42)),
    joinTestBytes(Uint8Array.of(0x00, 0x15), new Uint8Array(21).fill(0x42)),
  ];
  for (const redeem of invalidPrograms) {
    const fixture = finalizedNestedWitnessPsbt(null, redeem);
    const report = checkSilentPaymentPsbt(serializeTestPsbt(fixture.psbt));
    assert.equal(report.overall, "fail", JSON.stringify(report.problems));
    assert.ok(
      report.problems.some((problem) => problem.message.includes("version-0 witness program must be 20 or 32 bytes")),
      JSON.stringify(report.problems),
    );
  }

  const nested20 = checkSilentPaymentPsbt(serializeTestPsbt(finalizedNestedWitnessPsbt().psbt));
  assert.equal(nested20.overall, "ok", JSON.stringify(nested20.problems));

  const script = joinTestBytes(
    Uint8Array.of(0x21),
    R30Point.BASE.toBytes(true),
    Uint8Array.of(0xac),
  );
  const signature = hexToBytes("300602010102010101");
  const nested32 = finalizedWshTemplatePsbt(script, [signature], true);
  const report32 = checkSilentPaymentPsbt(nested32.bytes);
  assert.equal(report32.overall, "ok", JSON.stringify(report32.problems));
});

test("Round 34: a finalized P2PKH scriptSig is bounded by MAX_SCRIPT_SIZE", () => {
  const standard = checkSilentPaymentPsbt(finalizedP2pkhPsbt());
  assert.equal(standard.overall, "ok", JSON.stringify(standard.problems));

  const psbt = readPsbtMaps(finalizedP2pkhPsbt());
  const map = psbt.inputs[0];
  const finalScriptSig = map.find((entry) => entry.type === 0x07);
  assert.ok(finalScriptSig, "the P2PKH input must have its final scriptSig");
  const oversized = joinTestBytes(
    finalScriptSig.value,
    new Uint8Array(10001 - finalScriptSig.value.length).fill(0x61),
  );
  setTestPsbtField(map, 0x07, oversized);
  const report = checkSilentPaymentPsbt(serializeTestPsbt(psbt));
  assert.equal(report.overall, "fail", JSON.stringify(report.problems));
  assert.ok(
    report.problems.some((problem) => problem.message.includes("10,000-byte script size limit")),
    JSON.stringify(report.problems),
  );
});

test("Round 34: keyless listed-key DLEQ work is capped at 200 calls", () => {
  const bytes = r32KeylessIneligiblePsbt(r32ListedKeyFields(20), 11);
  const allNonMatching = checkSilentPaymentPsbt(bytes);
  assert.equal(allNonMatching.overall, "incomplete", JSON.stringify(allNonMatching.problems));
  assert.equal(
    allNonMatching.problems.filter((problem) => (
      problem.code === "unverified-dleq-proof" && problem.input === 0
    )).length,
    11,
    JSON.stringify(allNonMatching.problems),
  );

  // The first ten zero proofs consume 200 listed-key calls. This eleventh
  // proof is valid for listed key 2G; verifying it would produce the note,
  // so its unverified result independently observes the cutoff.
  const psbt = readPsbtMaps(bytes);
  const scan = R30Point.BASE.multiply(110n);
  const scanKey = scan.toBytes(true);
  const proof = psbt.inputs[0].find((entry) => (
    entry.type === 0x1e && bytesToHex(entry.keyData) === bytesToHex(scanKey)
  ));
  assert.ok(proof, "the eleventh share must have its proof");
  proof.value = r30Proof(2n, R30Point.BASE.multiply(2n), scan, scan.multiply(2n));

  const result = checkSilentPaymentPsbt(serializeTestPsbt(psbt));
  assert.equal(result.overall, "incomplete", JSON.stringify(result.problems));
  assert.equal(
    result.problems.filter((problem) => (
      problem.code === "unverified-dleq-proof" && problem.input === 0
    )).length,
    11,
    JSON.stringify(result.problems),
  );
  assert.ok(
    !result.problems.some((problem) => problem.code === "invalid-dleq-proof"),
    JSON.stringify(result.problems),
  );
  assert.ok(
    !result.problems.some((problem) => (
      problem.code === "share-on-ineligible-input" && problem.input === 0
    )),
    JSON.stringify(result.problems),
  );
});

// Round 36: finalized NUMS contradictions, consensus scriptSig limits,
// native v0 witness-program lengths, and the cross-input listed-key budget.
test("Round 36: a non-H internal key contradicts a finalized NUMS control block", () => {
  const baseline = checkSilentPaymentPsbt(numsScriptPathPsbt());
  assert.equal(baseline.overall, "incomplete", JSON.stringify(baseline.problems));

  const { index } = numsMixedPsbt();
  const psbt = readPsbtMaps(numsScriptPathPsbt());
  const map = psbt.inputs[index];
  assert.ok(!map.some((entry) => entry.type === 0x17), "the NUMS input must not carry PSBT_IN_TAP_INTERNAL_KEY");

  // The verified control block proves the internal key is H; the optional
  // field naming another key contradicts the PSBT itself.
  setTestPsbtField(map, 0x17, Point.BASE.toBytes(true).slice(1));
  const contradicted = checkSilentPaymentPsbt(serializeTestPsbt(psbt));
  assert.equal(contradicted.overall, "fail", JSON.stringify(contradicted.problems));
  assert.ok(
    contradicted.problems.some((problem) => (
      problem.message.includes("contradicts the finalized NUMS control block")
    )),
    JSON.stringify(contradicted.problems),
  );

  // A field equal to H, like an absent field, keeps today's result.
  const withH = readPsbtMaps(numsScriptPathPsbt());
  setTestPsbtField(withH.inputs[index], 0x17, NUMS_H);
  assert.deepEqual(checkSilentPaymentPsbt(serializeTestPsbt(withH)), baseline);
});

test("Round 36: every finalized scriptSig is bounded by MAX_SCRIPT_SIZE", () => {
  const standard = finalizedP2shMultisigPsbt("01");
  const control = checkSilentPaymentPsbt(standard.bytes);
  assert.equal(control.overall, "ok", JSON.stringify(control.problems));

  const psbt = readPsbtMaps(standard.bytes);
  const map = psbt.inputs[standard.input];
  const finalScriptSig = map.find((entry) => entry.type === 0x07);
  assert.ok(finalScriptSig, "the P2SH input must have its final scriptSig");
  // Leading OP_0 pushes are consensus-valid before the multisig dummy, but
  // the whole scriptSig still cannot exceed the 10,000-byte script limit.
  const oversized = joinTestBytes(
    new Uint8Array(10001 - finalScriptSig.value.length),
    finalScriptSig.value,
  );
  assert.equal(oversized.length, 10001);
  setTestPsbtField(map, 0x07, oversized);
  const report = checkSilentPaymentPsbt(serializeTestPsbt(psbt));
  assert.equal(report.overall, "fail", JSON.stringify(report.problems));
  assert.ok(
    report.problems.some((problem) => problem.message.includes("10,000-byte script size limit")),
    JSON.stringify(report.problems),
  );
});

test("Round 36: a push-only finalized scriptSig is bounded by MAX_STACK_SIZE", () => {
  const standard = checkSilentPaymentPsbt(finalizedP2pkhPsbt());
  assert.equal(standard.overall, "ok", JSON.stringify(standard.problems));

  // 998 leading OP_0 pushes plus the signature and key pushes make exactly
  // 1000 stack items, which consensus still accepts.
  const atLimit = checkSilentPaymentPsbt(finalizedP2pkhPsbt(new Uint8Array(998)));
  assert.equal(atLimit.overall, "ok", JSON.stringify(atLimit.problems));

  // One more OP_0 makes 1001 items; executing it would exceed the consensus
  // stack limit, so the finalized scriptSig is refused.
  const overLimit = checkSilentPaymentPsbt(finalizedP2pkhPsbt(new Uint8Array(999)));
  assert.equal(overLimit.overall, "fail", JSON.stringify(overLimit.problems));
  assert.ok(
    overLimit.problems.some((problem) => problem.message.includes("more than 1,000 stack items")),
    JSON.stringify(overLimit.problems),
  );
});

test("Round 36: a native version-0 witness program must be 20 or 32 bytes", () => {
  // The fixture's own eligible input spends a native 20-byte P2WPKH program.
  const base = checkSilentPaymentPsbt(serializeTestPsbt(makeTestSpPsbt().psbt));
  assert.equal(base.overall, "ok", JSON.stringify(base.problems));

  const withPrevout = (script) => {
    const fixture = makeTestSpPsbt();
    setTestPsbtField(fixture.psbt.globals, 0x04, encodeTestCompactSize(2));
    fixture.psbt.inputs.push([
      {
        type: 0x01,
        keyData: new Uint8Array(),
        value: joinTestBytes(testLittleEndian(50000n, 8), encodeTestCompactSize(script.length), script),
      },
      { type: 0x0e, keyData: new Uint8Array(), value: new Uint8Array(32).fill(0x22) },
      { type: 0x0f, keyData: new Uint8Array(), value: testLittleEndian(0n, 4) },
      { type: 0x10, keyData: new Uint8Array(), value: testLittleEndian(0xfffffffdn, 4) },
    ]);
    return checkSilentPaymentPsbt(serializeTestPsbt(fixture.psbt));
  };

  // A native 32-byte program (P2WSH) is ineligible but keeps today's verdict.
  const wsh = withPrevout(joinTestBytes(Uint8Array.of(0x00, 0x20), new Uint8Array(32).fill(0xab)));
  assert.equal(wsh.overall, "ok", JSON.stringify(wsh.problems));
  assert.equal(wsh.outputs[0].matches, true, JSON.stringify(wsh.problems));

  // BIP141 makes a v0 program of any other length unspendable, so it is
  // refused rather than treated as an unknown ineligible script.
  const short = withPrevout(hexToBytes("00024242"));
  assert.equal(short.overall, "fail", JSON.stringify(short.problems));
  assert.ok(
    short.problems.some((problem) => (
      problem.message.includes("A version-0 witness program must be 20 or 32 bytes")
    )),
    JSON.stringify(short.problems),
  );
});

const r36BudgetPsbt = (firstShareCount) => {
  const key = R30Point.BASE.toBytes(true);
  const bareMultisig = r30Concat(
    Uint8Array.of(0x52),
    r30Push(key),
    r30Push(R30Point.BASE.multiply(2n).toBytes(true)),
    Uint8Array.of(0x52, 0xae),
  );
  const utxo = r30Concat(r30Amount, r30Push(bareMultisig));
  const inputFields = (txidByte) => [
    r30Field(0x0e, new Uint8Array(32).fill(txidByte)),
    r30Field(0x0f, r30U32(0)),
    r30Field(0x01, utxo),
  ];
  // Input 1 spends the listed-key budget: twenty listed keys, and shares
  // whose well-formed proofs match none of them (each proves 50*G).
  const first = [...inputFields(0x33), ...r32ListedKeyFields(20)];
  for (let shareIndex = 0; shareIndex < firstShareCount; shareIndex++) {
    const scan = R30Point.BASE.multiply(100n + BigInt(shareIndex));
    const secret = 50n;
    const share = scan.multiply(secret);
    first.push(
      r30Field(0x1d, share.toBytes(true), scan.toBytes(true)),
      r30Field(0x1e, r30Proof(secret, R30Point.BASE.multiply(secret), scan, share), scan.toBytes(true)),
    );
  }
  // Input 2 lists the same keys; its proof is valid for listed key 2*G.
  const second = [...inputFields(0x44), ...r32ListedKeyFields(20)];
  const scan2 = R30Point.BASE.multiply(200n);
  const share2 = scan2.multiply(2n);
  second.push(
    r30Field(0x1d, share2.toBytes(true), scan2.toBytes(true)),
    r30Field(0x1e, r30Proof(2n, R30Point.BASE.multiply(2n), scan2, share2), scan2.toBytes(true)),
  );
  return r30Concat(
    Uint8Array.of(0x70, 0x73, 0x62, 0x74, 0xff),
    r30Map(
      r30Field(0xfb, r30U32(2)),
      r30Field(0x02, r30U32(2)),
      r30Field(0x04, r30Compact(2)),
      r30Field(0x05, r30Compact(1)),
    ),
    r30Map(...first),
    r30Map(...second),
    r31V2Output,
  );
};

test("Round 36: the listed-key DLEQ budget is shared across inputs", () => {
  // Ten non-matching proofs on input 1 consume all 200 listed-key calls, so
  // input 2's valid proof can no longer be verified against its listed keys.
  const exhausted = checkSilentPaymentPsbt(r36BudgetPsbt(10));
  assert.equal(exhausted.overall, "incomplete", JSON.stringify(exhausted.problems));
  assert.ok(
    exhausted.problems.some((problem) => (
      problem.code === "unverified-dleq-proof" && problem.input === 1
    )),
    JSON.stringify(exhausted.problems),
  );
  assert.ok(
    !exhausted.problems.some((problem) => (
      problem.code === "share-on-ineligible-input" && problem.input === 1
    )),
    JSON.stringify(exhausted.problems),
  );

  // With nine shares on input 1 (180 calls), input 2's proof is verified
  // against listed key 2*G and only noted as an ineligible share.
  const verified = checkSilentPaymentPsbt(r36BudgetPsbt(9));
  assert.ok(
    verified.problems.some((problem) => (
      problem.code === "share-on-ineligible-input" && problem.input === 1
    )),
    JSON.stringify(verified.problems),
  );
  assert.ok(
    !verified.problems.some((problem) => (
      problem.code === "unverified-dleq-proof" && problem.input === 1
    )),
    JSON.stringify(verified.problems),
  );
});

// Round 37: zero-threshold tapscripts and finalized script-path metadata.
const r37MerkleRoot = (script, control) => {
  let root = taggedHash(
    "TapLeaf",
    Uint8Array.of(control[0] & 0xfe),
    encodeTestCompactSize(script.length),
    script,
  );
  for (let offset = 33; offset < control.length; offset += 32) {
    const node = control.slice(offset, offset + 32);
    const rootFirst = bytesToHex(root) <= bytesToHex(node);
    root = taggedHash(
      "TapBranch",
      rootFirst ? root : node,
      rootFirst ? node : root,
    );
  }
  return root;
};

// Build a committed non-NUMS script-path input with a valid per-input share.
// Removing SP_V0_INFO leaves no output group, isolating input metadata from
// output derivation while the share and proof still make the checker apply.
const r37NonNumsScriptPathPsbt = () => {
  const fixture = makeTestSpPsbt();
  setTestPsbtField(fixture.psbt.outputs[0], 0x09, null);
  const internalPoint = Point.BASE;
  const internalX = testXOnly(internalPoint);
  assert.notEqual(bytesToHex(internalX), bytesToHex(NUMS_H));
  const leaf = testCheckSigLeaf;
  const root = r37MerkleRoot(
    leaf,
    joinTestBytes(Uint8Array.of(0xc0), internalX),
  );
  const tweak = testBytesToBigInt(taggedHash("TapTweak", internalX, root));
  assert.ok(tweak > 0n && tweak < testCurveOrder);

  // Independently construct Q = G + hash_TapTweak(G.x || root)G. BIP352
  // uses the even-Y lift of Q, whose secret is negated when Q has odd Y.
  const outputPoint = internalPoint.add(Point.BASE.multiply(tweak));
  const outputSecret = (1n + tweak) % testCurveOrder;
  const eligibleSecret = testPointHasEvenY(outputPoint)
    ? outputSecret
    : testCurveOrder - outputSecret;
  const outputX = testXOnly(outputPoint);
  const control = joinTestBytes(
    Uint8Array.of(0xc0 | (outputPoint.toBytes(true)[0] & 1)),
    internalX,
  );
  const prevout = joinTestBytes(Uint8Array.of(0x51, 0x20), outputX);
  const map = fixture.psbt.inputs[0];
  setTestPsbtField(map, 0x01, joinTestBytes(
    testLittleEndian(100000n, 8),
    encodeTestCompactSize(prevout.length),
    prevout,
  ));
  setTestPsbtField(map, 0x06, null);
  setTestPsbtField(map, 0x08, serializeTestWitness([
    testTaprootSignature(),
    leaf,
    control,
  ]));
  const share = map.find((entry) => entry.type === 0x1d);
  const proof = map.find((entry) => entry.type === 0x1e);
  assert.ok(share && proof, "the fixture must keep its per-input share and proof");
  share.value = fixture.scanPoint.multiply(eligibleSecret).toBytes(true);
  proof.value = testGenerateDleqProof(
    eligibleSecret,
    fixture.scanPoint,
    new Uint8Array(32).fill(0x37),
  );
  return { bytes: serializeTestPsbt(fixture.psbt), internalX, root };
};

const r37AssertSighashUnverified = (report, input) => {
  assert.equal(report.overall, "incomplete", JSON.stringify(report.problems));
  assert.ok(
    report.problems.some((problem) => (
      problem.code === "sighash-unverified" && problem.input === input
    )),
    JSON.stringify(report.problems),
  );
};

for (const [label, suffix] of [
  ["OP_0", Uint8Array.of(0x00, 0x9c)],
  ["0x01 0x00", Uint8Array.of(0x01, 0x00, 0x9c)],
]) {
  test(`Round 37: a ${label} zero-threshold tapscript is sighash-unverified`, () => {
    const { index } = numsMixedPsbt();
    const report = checkSilentPaymentPsbt(numsScriptPathPsbt(
      null,
      joinTestBytes(testCheckSigLeaf, suffix),
      [new Uint8Array()],
    ));
    r37AssertSighashUnverified(report, index);
  });
}

test("Round 37: a non-minimal pushed CHECKSIGADD threshold is checked", () => {
  const leaf = joinTestBytes(
    testCheckSigAddLeaf.slice(0, 68),
    Uint8Array.of(0x01, 0x02, 0x9c),
  );
  const accepted = checkSilentPaymentPsbt(numsScriptPathPsbt(
    null,
    leaf,
    [testTaprootSignature(), testTaprootSignature()],
  ));
  assert.equal(accepted.overall, "ok", JSON.stringify(accepted.problems));

  const rejected = checkSilentPaymentPsbt(numsScriptPathPsbt(
    null,
    leaf,
    [testTaprootSignature(0x02), testTaprootSignature()],
  ));
  assert.equal(rejected.overall, "fail", JSON.stringify(rejected.problems));
  assert.ok(
    rejected.problems.some((problem) => problem.code === "sighash-not-all"),
    JSON.stringify(rejected.problems),
  );
});

test("Round 37: OP_1 and OP_2 CHECKSIGADD thresholds keep today's results", () => {
  const prefix = testCheckSigAddLeaf.slice(0, 68);
  const twoOfTwo = checkSilentPaymentPsbt(numsScriptPathPsbt(
    null,
    joinTestBytes(prefix, Uint8Array.of(0x52, 0x9c)),
    [testTaprootSignature(), testTaprootSignature()],
  ));
  assert.equal(twoOfTwo.overall, "ok", JSON.stringify(twoOfTwo.problems));

  const oneOfTwoLeaf = joinTestBytes(prefix, Uint8Array.of(0x51, 0x9c));
  const oneOfTwo = checkSilentPaymentPsbt(numsScriptPathPsbt(
    null,
    oneOfTwoLeaf,
    [new Uint8Array(), testTaprootSignature()],
  ));
  assert.equal(oneOfTwo.overall, "ok", JSON.stringify(oneOfTwo.problems));

  const rejected = checkSilentPaymentPsbt(numsScriptPathPsbt(
    null,
    oneOfTwoLeaf,
    [new Uint8Array(), testTaprootSignature(0x02)],
  ));
  assert.equal(rejected.overall, "fail", JSON.stringify(rejected.problems));
  assert.ok(
    rejected.problems.some((problem) => problem.code === "sighash-not-all"),
    JSON.stringify(rejected.problems),
  );
});

test("Round 37: matching or absent non-NUMS script-path metadata keeps today's result", () => {
  const fixture = r37NonNumsScriptPathPsbt();
  const absent = checkSilentPaymentPsbt(fixture.bytes);
  assert.equal(absent.overall, "ok", JSON.stringify(absent.problems));

  const psbt = readPsbtMaps(fixture.bytes);
  setTestPsbtField(psbt.inputs[0], 0x17, fixture.internalX);
  setTestPsbtField(psbt.inputs[0], 0x18, fixture.root);
  const matching = checkSilentPaymentPsbt(serializeTestPsbt(psbt));
  assert.deepEqual(matching, absent);
});

test("Round 37: a non-NUMS internal-key field must match its finalized control block", () => {
  const fixture = r37NonNumsScriptPathPsbt();
  for (const internal of [NUMS_H, testXOnly(Point.BASE.multiply(2n))]) {
    const psbt = readPsbtMaps(fixture.bytes);
    setTestPsbtField(psbt.inputs[0], 0x17, internal);
    setTestPsbtField(psbt.inputs[0], 0x18, fixture.root);
    const report = checkSilentPaymentPsbt(serializeTestPsbt(psbt));
    assert.equal(report.overall, "fail", JSON.stringify(report.problems));
    assert.ok(
      report.problems.some((problem) => problem.message.includes(
        "PSBT_IN_TAP_INTERNAL_KEY contradicts the finalized control block.",
      )),
      JSON.stringify(report.problems),
    );
  }
});

test("Round 37: a non-NUMS merkle-root field must match its finalized control block", () => {
  const fixture = r37NonNumsScriptPathPsbt();
  const wrongRoot = fixture.root.slice();
  wrongRoot[0] ^= 1;
  const psbt = readPsbtMaps(fixture.bytes);
  setTestPsbtField(psbt.inputs[0], 0x17, fixture.internalX);
  setTestPsbtField(psbt.inputs[0], 0x18, wrongRoot);
  const report = checkSilentPaymentPsbt(serializeTestPsbt(psbt));
  assert.equal(report.overall, "fail", JSON.stringify(report.problems));
  assert.ok(
    report.problems.some((problem) => problem.message.includes(
      "PSBT_IN_TAP_MERKLE_ROOT contradicts the finalized control block.",
    )),
    JSON.stringify(report.problems),
  );
});

test("Round 37: a finalized NUMS script-path input rejects a contradictory merkle root", () => {
  const bytes = numsScriptPathPsbt();
  const baseline = checkSilentPaymentPsbt(bytes);
  assert.equal(baseline.overall, "incomplete", JSON.stringify(baseline.problems));
  const { index } = numsMixedPsbt();
  const psbt = readPsbtMaps(bytes);
  const finalWitness = psbt.inputs[index].find((entry) => entry.type === 0x08);
  assert.ok(finalWitness, "the NUMS input must have its final witness");
  const stack = parseWitnessHex(bytesToHex(finalWitness.value));
  const root = r37MerkleRoot(
    stack[stack.length - 2],
    stack[stack.length - 1],
  );
  const withRoot = (value) => {
    const mutated = readPsbtMaps(bytes);
    setTestPsbtField(mutated.inputs[index], 0x18, value);
    return checkSilentPaymentPsbt(serializeTestPsbt(mutated));
  };
  assert.deepEqual(withRoot(root), baseline);

  const wrongRoot = root.slice();
  wrongRoot[0] ^= 1;
  const report = withRoot(wrongRoot);
  assert.equal(report.overall, "fail", JSON.stringify(report.problems));
  assert.ok(
    report.problems.some((problem) => problem.message.includes(
      "PSBT_IN_TAP_MERKLE_ROOT contradicts the finalized control block.",
    )),
    JSON.stringify(report.problems),
  );
});

// Round 38: restore signature checks on non-minimal-threshold tapscripts.
// MINIMALDATA is tapscript policy, not consensus, so a 0x01 push of 1..16
// still names an unambiguous CHECKSIGADD threshold whose witness items are
// signature positions. Round 37's threshold-0 rule is unchanged.
test("Round 38: a non-minimal threshold enforces its signature count", () => {
  const { index } = numsMixedPsbt();
  const leaf = joinTestBytes(
    testCheckSigAddLeaf.slice(0, 68),
    Uint8Array.of(0x01, 0x02, 0x9c),
  );
  const report = checkSilentPaymentPsbt(numsScriptPathPsbt(
    null,
    leaf,
    [new Uint8Array(), testTaprootSignature()],
  ));
  assert.equal(report.overall, "fail", JSON.stringify(report.problems));
  assert.ok(
    report.problems.some((problem) => (
      problem.code === "sighash-not-all" && problem.input === index
    )),
    JSON.stringify(report.problems),
  );
});

test("Round 38: a non-minimal threshold of one checks its single signature", () => {
  const leaf = joinTestBytes(
    testCheckSigAddLeaf.slice(0, 68),
    Uint8Array.of(0x01, 0x01, 0x9c),
  );
  const accepted = checkSilentPaymentPsbt(numsScriptPathPsbt(
    null,
    leaf,
    [new Uint8Array(), testTaprootSignature()],
  ));
  assert.equal(accepted.overall, "ok", JSON.stringify(accepted.problems));

  const rejected = checkSilentPaymentPsbt(numsScriptPathPsbt(
    null,
    leaf,
    [new Uint8Array(), testTaprootSignature(0x02)],
  ));
  assert.equal(rejected.overall, "fail", JSON.stringify(rejected.problems));
  assert.ok(
    rejected.problems.some((problem) => problem.code === "sighash-not-all"),
    JSON.stringify(rejected.problems),
  );
});

test("Round 38: a non-minimal threshold above its key count stays sighash-unverified", () => {
  const { index } = numsMixedPsbt();
  const leaf = joinTestBytes(
    testCheckSigAddLeaf.slice(0, 68),
    Uint8Array.of(0x01, 0x03, 0x9c),
  );
  const report = checkSilentPaymentPsbt(numsScriptPathPsbt(
    null,
    leaf,
    [testTaprootSignature(), testTaprootSignature()],
  ));
  r37AssertSighashUnverified(report, index);
});

// Round 39: BIP174/BIP371 input derivation values have their specified shape.
const round39Baseline = () => {
  const report = checkSilentPaymentPsbt(serializeTestPsbt(makeTestSpPsbt().psbt));
  assert.equal(report.overall, "ok", JSON.stringify(report.problems));
  return report;
};

const round39DerivationPsbt = (type, value) => {
  const fixture = makeTestSpPsbt();
  const map = fixture.psbt.inputs[0];
  if (type === 0x06) {
    const entry = map.find((candidate) => candidate.type === type);
    assert.ok(entry, "the fixture must carry its BIP32 derivation");
    entry.value = value;
  } else {
    assert.equal(type, 0x16);
    map.push({
      type,
      keyData: Point.BASE.toBytes(true).slice(1),
      value,
    });
  }
  return serializeTestPsbt(fixture.psbt);
};

const round39AssertValueFails = (type, value, message) => {
  const report = checkSilentPaymentPsbt(round39DerivationPsbt(type, value));
  assert.equal(report.overall, "fail", JSON.stringify(report.problems));
  assert.ok(
    report.problems.some((problem) => (
      problem.code === "check-failed" && problem.message.includes(message)
    )),
    JSON.stringify(report.problems),
  );
};

test("Round 39: PSBT_IN_BIP32_DERIVATION values contain a fingerprint and whole path elements", () => {
  const baseline = round39Baseline();
  // BIP174 permits zero path elements (four bytes) or any whole number of
  // additional four-byte elements (twelve bytes here).
  for (const value of [new Uint8Array(4), new Uint8Array(12)]) {
    const report = checkSilentPaymentPsbt(round39DerivationPsbt(0x06, value));
    assert.deepEqual(report, baseline);
  }
  for (const value of [new Uint8Array(), new Uint8Array(5)]) {
    round39AssertValueFails(
      0x06,
      value,
      "PSBT_IN_BIP32_DERIVATION must be a 4-byte fingerprint",
    );
  }
});

test("Round 39: PSBT_IN_TAP_BIP32_DERIVATION values contain their declared leaf hashes", () => {
  const baseline = round39Baseline();
  // n = 0, followed by a four-byte fingerprint and one four-byte path element.
  const withoutLeaves = joinTestBytes(Uint8Array.of(0), new Uint8Array(8));
  assert.deepEqual(
    checkSilentPaymentPsbt(round39DerivationPsbt(0x16, withoutLeaves)),
    baseline,
  );

  // n = 1 requires a complete 32-byte leaf hash before the derivation data.
  const truncatedHash = joinTestBytes(Uint8Array.of(1), new Uint8Array(31));
  round39AssertValueFails(
    0x16,
    truncatedHash,
    "PSBT_IN_TAP_BIP32_DERIVATION must list 32-byte leaf hashes",
  );

  // One complete hash followed by only three bytes cannot contain even the
  // required four-byte fingerprint.
  const shortDerivation = joinTestBytes(
    Uint8Array.of(1),
    new Uint8Array(32),
    new Uint8Array(3),
  );
  round39AssertValueFails(
    0x16,
    shortDerivation,
    "PSBT_IN_TAP_BIP32_DERIVATION must list 32-byte leaf hashes",
  );
});

// Round 40: input key records must encode actual secp256k1 points.
// Thirty-two 0xff bytes exceed the field prime, so neither key encoding is a point.
const round40InvalidXOnly = new Uint8Array(32).fill(0xff);
const round40InvalidCompressed = joinTestBytes(Uint8Array.of(0x02), round40InvalidXOnly);

const round40AssertInvalidKey = (entry, message) => {
  const fixture = makeTestSpPsbt();
  fixture.psbt.inputs[0].push(entry);
  const report = checkSilentPaymentPsbt(serializeTestPsbt(fixture.psbt));
  assert.equal(report.overall, "fail", JSON.stringify(report.problems));
  assert.ok(
    report.problems.some((problem) => (
      problem.code === "check-failed" && problem.message.includes(message)
    )),
    JSON.stringify(report.problems),
  );
};

test("Round 40: partial-signature and BIP32 derivation keys must be valid points", () => {
  round40AssertInvalidKey(
    {
      type: 0x02,
      keyData: round40InvalidCompressed,
      value: hexToBytes("300602010102010101"),
    },
    "PSBT_IN_PARTIAL_SIG key data must be a valid public key.",
  );
  for (const keyData of [round40InvalidCompressed, new Uint8Array(4)]) {
    round40AssertInvalidKey(
      { type: 0x06, keyData, value: new Uint8Array(4) },
      "PSBT_IN_BIP32_DERIVATION key data must be a valid public key.",
    );
  }
});

test("Round 40: taproot x-only keys must be valid points", () => {
  const cases = [
    [
      {
        type: 0x14,
        keyData: joinTestBytes(round40InvalidXOnly, new Uint8Array(32)),
        value: new Uint8Array(64),
      },
      "PSBT_IN_TAP_SCRIPT_SIG must be a valid x-only public key.",
    ],
    [
      {
        type: 0x16,
        keyData: round40InvalidXOnly,
        value: joinTestBytes(Uint8Array.of(0), new Uint8Array(4)),
      },
      "PSBT_IN_TAP_BIP32_DERIVATION must be a valid x-only public key.",
    ],
    [
      { type: 0x17, keyData: new Uint8Array(), value: round40InvalidXOnly },
      "PSBT_IN_TAP_INTERNAL_KEY must be a valid x-only public key.",
    ],
  ];
  for (const [entry, message] of cases) round40AssertInvalidKey(entry, message);
});

test("Round 40: valid input keys keep the fixture's overall verdict", () => {
  const report = checkSilentPaymentPsbt(serializeTestPsbt(makeTestSpPsbt().psbt));
  assert.equal(report.overall, "ok", JSON.stringify(report.problems));
});

// Round 41: BIP174 requires every signature to use the sighash type declared
// by PSBT_IN_SIGHASH_TYPE; Bitcoin Core's nine-byte DER minimum is pinned.
const round41TaprootPsbt = () => {
  const vector = vectorEntries(bip375Vectors.valid).find((entry) => (
    /one P2TR input signed with SIGHASH_DEFAULT/i.test(vectorDescription(entry, 0))
  ));
  assert.ok(vector, "the valid P2TR SIGHASH_DEFAULT vector must exist");
  const psbt = readPsbtMaps(vectorPsbt(vector));
  assert.equal(psbt.inputs.length, 1);
  // Isolate the field under test from the vector's own signature records.
  setTestPsbtField(psbt.inputs[0], 0x13, null);
  setTestPsbtField(psbt.inputs[0], 0x14, null);
  return psbt;
};

const round41DeclareSighash = (psbt, declared) => {
  if (declared !== null) setTestPsbtField(psbt.inputs[0], 0x03, testLittleEndian(declared, 4));
  return psbt;
};

test("Round 41: a taproot key-path signature must agree with PSBT_IN_SIGHASH_TYPE", () => {
  // Declared SIGHASH_ALL (1) with a 64-byte SIGHASH_DEFAULT signature.
  const declaredAll = round41DeclareSighash(round41TaprootPsbt(), 1n);
  setTestPsbtField(declaredAll.inputs[0], 0x08, serializeTestWitness([testTaprootSignature()]));
  const allReport = checkSilentPaymentPsbt(serializeTestPsbt(declaredAll));
  assert.equal(allReport.overall, "fail", JSON.stringify(allReport.problems));
  assert.ok(allReport.problems.some((problem) => (
    problem.code === "sighash-type-mismatch" && problem.input === 0
  )), JSON.stringify(allReport.problems));

  // Declared SIGHASH_DEFAULT (0) with a 65-byte SIGHASH_ALL signature.
  const declaredDefault = round41DeclareSighash(round41TaprootPsbt(), 0n);
  setTestPsbtField(declaredDefault.inputs[0], 0x08, serializeTestWitness([testTaprootSignature(1)]));
  const defaultReport = checkSilentPaymentPsbt(serializeTestPsbt(declaredDefault));
  assert.equal(defaultReport.overall, "fail", JSON.stringify(defaultReport.problems));
  assert.ok(defaultReport.problems.some((problem) => (
    problem.code === "sighash-type-mismatch" && problem.input === 0
  )), JSON.stringify(defaultReport.problems));
});

test("Round 41: a taproot key-signature record must agree with PSBT_IN_SIGHASH_TYPE", () => {
  const psbt = round41DeclareSighash(round41TaprootPsbt(), 1n);
  setTestPsbtField(psbt.inputs[0], 0x08, null);
  setTestPsbtField(psbt.inputs[0], 0x13, testTaprootSignature());
  const report = checkSilentPaymentPsbt(serializeTestPsbt(psbt));
  assert.equal(report.overall, "fail", JSON.stringify(report.problems));
  assert.ok(report.problems.some((problem) => (
    problem.code === "sighash-type-mismatch" && problem.input === 0
  )), JSON.stringify(report.problems));
});

test("Round 41: agreeing or absent sighash declarations keep today's results", () => {
  const cases = [
    ["no declaration with a 64-byte signature", null, testTaprootSignature()],
    ["declared SIGHASH_DEFAULT with a 64-byte signature", 0n, testTaprootSignature()],
    ["declared SIGHASH_ALL with a 65-byte SIGHASH_ALL signature", 1n, testTaprootSignature(1)],
  ];
  for (const [description, declared, signature] of cases) {
    const psbt = round41DeclareSighash(round41TaprootPsbt(), declared);
    setTestPsbtField(psbt.inputs[0], 0x08, serializeTestWitness([signature]));
    const report = checkSilentPaymentPsbt(serializeTestPsbt(psbt));
    assert.equal(report.overall, "ok", `${description}: ${JSON.stringify(report.problems)}`);
    assert.ok(
      !report.problems.some((problem) => problem.code === "sighash-type-mismatch"),
      `${description}: ${JSON.stringify(report.problems)}`,
    );
  }
});

test("Round 41: an eight-byte DER-prefixed partial signature is not strict DER", () => {
  const vector = vectorEntries(bip375Vectors.valid).find((entry) => (
    /one P2PKH input single-signer/.test(vectorDescription(entry, 0))
  ));
  assert.ok(vector, "the single-input P2PKH valid vector must exist");
  const psbt = readPsbtMaps(vectorPsbt(vector));
  const partial = psbt.inputs[0].find((entry) => entry.type === 0x02);
  assert.ok(partial, "the P2PKH input must carry its partial signature");
  // 0x30-prefixed but only eight bytes: below Bitcoin Core's nine-byte
  // minimum for a DER signature plus its sighash byte.
  partial.value = hexToBytes("3005020200010201");
  assert.equal(partial.value.length, 8);
  const report = checkSilentPaymentPsbt(serializeTestPsbt(psbt));
  assert.equal(report.overall, "fail", JSON.stringify(report.problems));
  assert.ok(report.problems.some((problem) => (
    problem.code === "sighash-not-all" && problem.input === 0
  )), JSON.stringify(report.problems));
});

// Round 42: duplicate input outpoints are malformed in either PSBT version.
const round42V2Psbt = (secondIndex) => {
  const txid = new Uint8Array(32).fill(0x42);
  return spRound28Psbt([], [
    spRound28Input(txid),
    [
      spRound28Field(0x0e, txid),
      spRound28Field(0x0f, spRound28U32le(secondIndex)),
    ],
  ], [
    spRound28Output([spRound28Field(0x04, Uint8Array.of(0x51))]),
  ]);
};

const round42AssertDuplicateOutpoint = (bytes) => {
  assert.deepEqual(checkSilentPaymentPsbt(bytes), {
    applies: true,
    overall: "fail",
    outputs: [],
    problems: [{
      code: "psbt-structure",
      message: "Two inputs spend the same outpoint.",
    }],
    unprovenPrevouts: [],
  });
};

test("Round 42: duplicate v2 input outpoints are malformed", () => {
  round42AssertDuplicateOutpoint(round42V2Psbt(0));
});

test("Round 42: equal txids with different output indexes stay accepted", () => {
  assert.deepEqual(checkSilentPaymentPsbt(round42V2Psbt(1)), {
    applies: false,
    overall: "ok",
    outputs: [],
    problems: [],
    unprovenPrevouts: [],
  });
});

test("Round 42: duplicate outpoints in a v0 unsigned transaction are malformed", () => {
  const outpoint = spRound28Concat(
    new Uint8Array(32).fill(0x42),
    spRound28U32le(0),
  );
  const input = spRound28Concat(
    outpoint,
    Uint8Array.of(0),
    Uint8Array.of(0xff, 0xff, 0xff, 0xff),
  );
  const unsignedTx = spRound28Concat(
    spRound28U32le(2),
    spRound28Compact(2),
    input,
    input,
    spRound28Compact(1),
    new Uint8Array(8),
    spRound28Compact(1),
    Uint8Array.of(0x51),
    new Uint8Array(4),
  );
  round42AssertDuplicateOutpoint(spRound28Concat(
    Uint8Array.of(0x70, 0x73, 0x62, 0x74, 0xff),
    spRound28Map([spRound28Field(0x00, unsignedTx)]),
    spRound28Map([]),
    spRound28Map([]),
    spRound28Map([]),
  ));
});

// Round 43: header fields, lengths and limits of the reader.
const r43Header = "70736274ff01fb0402000000010204020000000104010001050100";
const r43WithField = (hex, value = new Uint8Array()) => joinTestBytes(
  hexToBytes(r43Header + hex),
  value,
  Uint8Array.of(0),
);
const r43V2 = () => ({
  globals: [
    { type: 0xfb, keyData: new Uint8Array(), value: testLittleEndian(2n, 4) },
    { type: 0x02, keyData: new Uint8Array(), value: testLittleEndian(2n, 4) },
    { type: 0x04, keyData: new Uint8Array(), value: Uint8Array.of(0) },
    { type: 0x05, keyData: new Uint8Array(), value: Uint8Array.of(0) },
  ],
  inputs: [],
  outputs: [],
});

test("Round 43: lengths and key types are read in their shortest form only", () => {
  for (const [label, hex, length] of [
    ["253 in three bytes", "01fcfdfd00", 253],
    ["65,535 in three bytes", "01fcfdffff", 65535],
    ["65,536 in five bytes", "01fcfe00000100", 65536],
  ]) {
    const value = new Uint8Array(length).fill(0x5a);
    value[length - 1] = 0xa5;
    const field = readPsbtMaps(r43WithField(hex, value)).globals.find((entry) => entry.type === 0xfc);
    assert.ok(field, label);
    assert.ok(Buffer.from(field.value).equals(Buffer.from(value)), label);
  }
  for (const [label, hex, length] of [
    ["252 in three bytes", "01fcfdfc00", 252],
    ["300 in five bytes", "01fcfe2c010000", 300],
    ["65,535 in five bytes", "01fcfeffff0000", 65535],
    ["70,000 in nine bytes", "01fcff7011010000000000", 70000],
  ]) {
    assert.throws(
      () => readPsbtMaps(r43WithField(hex, new Uint8Array(length).fill(0x5a))),
      undefined,
      label,
    );
  }
  const largest = readPsbtMaps(r43WithField("09ffffffffffffff1f0000"));
  assert.ok(largest.globals.some((entry) => entry.type === Number.MAX_SAFE_INTEGER));
  assert.throws(
    () => readPsbtMaps(r43WithField("09ff000000000000200000")),
    undefined,
    "type above the safe numbers",
  );
  assert.ok(readPsbtMaps(r43WithField("010900")).globals.some((entry) => entry.type === 9));
  assert.throws(
    () => readPsbtMaps(r43WithField("03fd090000")),
    undefined,
    "type 9 in three bytes",
  );
});

test("Round 43: a header field occurs once and has no key data", () => {
  assert.equal(readPsbtMaps(serializeTestPsbt(r43V2())).version, 2);
  for (const type of [0xfb, 0x02, 0x04, 0x05]) {
    const label = `field ${type.toString(16)}`;
    const keyed = r43V2();
    keyed.globals.find((entry) => entry.type === type).keyData = Uint8Array.of(1);
    assert.throws(
      () => readPsbtMaps(serializeTestPsbt(keyed)),
      undefined,
      `${label} with key data`,
    );
    // The same key twice is refused while the map is read. A second record with key data is another key:
    // the first record is in order, so only the count of records for this field refuses it.
    for (const keyData of [new Uint8Array(), Uint8Array.of(1)]) {
      const twice = r43V2();
      const entry = twice.globals.find((candidate) => candidate.type === type);
      twice.globals.push({ ...entry, keyData });
      assert.throws(
        () => readPsbtMaps(serializeTestPsbt(twice)),
        undefined,
        `${label} twice, ${keyData.length} bytes of key data in the second`,
      );
    }
  }
  for (const type of [0x04, 0x05]) {
    const count = r43V2();
    count.globals.find((entry) => entry.type === type).value = Uint8Array.of(0, 0);
    assert.throws(
      () => readPsbtMaps(serializeTestPsbt(count)),
      undefined,
      `count ${type} with an extra byte`,
    );
  }
});

test("Round 43: the first five bytes and the fields of fixed length must be exact", () => {
  const good = serializeTestPsbt(r43V2());
  for (let i = 0; i < 5; i++) {
    const changed = good.slice();
    changed[i] ^= 1;
    assert.throws(() => readPsbtMaps(changed), undefined, `byte ${i}`);
  }
  assert.throws(() => readPsbtMaps(good.slice(0, 4)), undefined, "four bytes");
  for (const length of [3, 5]) {
    const transactionVersion = r43V2();
    transactionVersion.globals.find((entry) => entry.type === 0x02).value = new Uint8Array(length);
    assert.throws(
      () => readPsbtMaps(serializeTestPsbt(transactionVersion)),
      undefined,
      `transaction version of ${length} bytes`,
    );
  }
  const both = r43V2();
  both.globals.push({
    type: 0x00,
    keyData: new Uint8Array(),
    value: joinTestBytes(
      testLittleEndian(2n, 4),
      Uint8Array.of(1),
      new Uint8Array(37),
      testLittleEndian(0xffffffffn, 4),
      Uint8Array.of(1),
      new Uint8Array(9),
      new Uint8Array(4),
    ),
  });
  assert.throws(() => readPsbtMaps(serializeTestPsbt(both)), undefined, "unsigned transaction");
  assert.equal(readPsbtMaps(r31V2Psbt(r31V2Input, r31V2Output)).version, 2);
  const rows = [];
  for (const length of [7, 9]) {
    rows.push([
      `amount of ${length} bytes`,
      r31V2Psbt(
        r31V2Input,
        r30Map(r30Field(0x03, new Uint8Array(length)), r30Field(0x04, new Uint8Array(34))),
      ),
    ]);
  }
  for (const length of [31, 33]) {
    rows.push([
      `txid of ${length} bytes`,
      r31V2Psbt(
        r30Map(
          r30Field(0x0e, new Uint8Array(length).fill(0x33)),
          r30Field(0x0f, r30U32(0)),
        ),
        r31V2Output,
      ),
    ]);
  }
  for (const length of [3, 5]) {
    rows.push([
      `output index of ${length} bytes`,
      r31V2Psbt(
        r30Map(
          r30Field(0x0e, new Uint8Array(32).fill(0x33)),
          r30Field(0x0f, new Uint8Array(length)),
        ),
        r31V2Output,
      ),
    ]);
  }
  for (const [label, bytes] of rows) {
    assert.throws(() => readPsbtMaps(bytes), undefined, label);
  }
});

test("Round 43: an input with both lock times, or with none, fits a time-only or a height-only input", () => {
  const flexible = [["both", r34V2Input(0x31, 500000000, 1)], ["none", r34V2Input(0x31)]];
  for (const [label, other] of [
    ["height only", r34V2Input(0x32, null, 1)],
    ["time only", r34V2Input(0x32, 500000000)],
  ]) {
    for (const [name, input] of flexible) {
      assert.equal(readPsbtMaps(r34V2Psbt([input, other])).version, 2, `${name} and ${label}`);
      assert.equal(readPsbtMaps(r34V2Psbt([other, input])).version, 2, `${name} and ${label}`);
    }
  }
});

test("Round 43: the Inspector stops at 257 inputs or outputs, the reader does not", async () => {
  const { inspectSilentPaymentPsbt } = await import("../src/js/sp-psbt-check.js");
  const wide = (inputCount, outputCount) => spRound28Psbt(
    [],
    Array.from({ length: inputCount }, (_, i) => {
      const txid = new Uint8Array(32).fill(0x42);
      txid[0] = i & 0xff;
      txid[1] = i >> 8;
      return spRound28Input(txid);
    }),
    Array.from({ length: outputCount }, () => spRound28Output([
      spRound28Field(0x04, Uint8Array.of(0x51)),
    ])),
  );
  const full = inspectSilentPaymentPsbt(wide(256, 256));
  assert.equal(full.overall, "ok");
  assert.equal(full.problems.length, 0);
  assert.equal(full.applies, false);
  for (const [inputCount, outputCount] of [[257, 1], [1, 257]]) {
    const label = `${inputCount} inputs, ${outputCount} outputs`;
    const bytes = wide(inputCount, outputCount);
    const report = inspectSilentPaymentPsbt(bytes);
    assert.equal(report.overall, "incomplete", label);
    assert.equal(report.problems[0].code, "inspection-limit", label);
    const maps = readPsbtMaps(bytes);
    assert.equal(maps.inputs.length, inputCount, label);
    assert.equal(maps.outputs.length, outputCount, label);
    assert.equal(checkSilentPaymentPsbt(bytes).overall, "ok", label);
  }
});

// Round 44: which outpoint counts, how outputs are numbered, and segwit previous transactions.
// BIP352 written out for input secret 1 and scan secret 2.
const r44Script = (outpoints, spendPoint, k) => {
  const smallest = hexToBytes(outpoints.map((outpoint) => bytesToHex(outpoint)).sort()[0]);
  const inputsHash = testBytesToBigInt(taggedHash("BIP0352/Inputs", smallest, Point.BASE.toBytes(true)));
  const shared = Point.BASE.multiply((2n * inputsHash) % testCurveOrder);
  const tweak = testBytesToBigInt(taggedHash("BIP0352/SharedSecret", shared.toBytes(true), serUint32(k)));
  return joinTestBytes(Uint8Array.of(0x51, 0x20), testXOnly(spendPoint.add(Point.BASE.multiply(tweak))));
};
const r44Mismatch = (report, label) => {
  assert.equal(report.overall, "fail", label);
  assert.ok(report.problems.some((problem) => problem.code === "output-mismatch"), label);
};

test("Round 44: the smallest outpoint is found behind equal first bytes", () => {
  const txid = new Uint8Array(32).fill(0x11);
  const smaller = txid.slice();
  smaller[31] = 0x10;
  const rows = [
    ["last byte of the txid", [txid, 0n], [smaller, 0n]],
    ["output index 256 sorts before 1", [txid, 1n], [txid, 256n]],
  ];
  for (const [label, first, second] of rows) {
    const fixture = makeTestSpPsbt(Point.BASE.toBytes(false));
    const outpoints = [first, second].map(([id, index]) => joinTestBytes(id, testLittleEndian(index, 4)));
    for (let i = 0; i < 2; i += 1) {
      setTestPsbtField(fixture.psbt.inputs[i], 0x0e, outpoints[i].slice(0, 32));
      setTestPsbtField(fixture.psbt.inputs[i], 0x0f, outpoints[i].slice(32));
    }
    setTestPsbtField(fixture.psbt.outputs[0], 0x04, r44Script(outpoints, fixture.spendPoint, 0));
    const report = checkSilentPaymentPsbt(serializeTestPsbt(fixture.psbt));
    assert.equal(report.overall, "ok", label);
    assert.equal(report.outputs[0].matches, true, label);
    setTestPsbtField(fixture.psbt.outputs[0], 0x04, r44Script([outpoints[0]], fixture.spendPoint, 0));
    r44Mismatch(checkSilentPaymentPsbt(serializeTestPsbt(fixture.psbt)), label);
  }
});

test("Round 44: outputs for one scan key are numbered by spend key, not by their place", () => {
  const spends = [];
  for (let n = 3n; spends.length < 2; n += 1n) {
    const point = Point.BASE.multiply(n);
    if (testPointHasEvenY(point)) spends.push(point);
  }
  spends.sort((a, b) => (bytesToHex(a.toBytes(true)) < bytesToHex(b.toBytes(true)) ? 1 : -1));
  const build = (numbers) => {
    const fixture = makeTestSpPsbt();
    const outpoint = joinTestBytes(new Uint8Array(32).fill(0x11), new Uint8Array(4));
    setTestPsbtField(fixture.psbt.globals, 0x05, Uint8Array.of(2));
    fixture.psbt.outputs = spends.map((spend, i) => [
      { type: 0x03, keyData: new Uint8Array(), value: testLittleEndian(40000n, 8) },
      { type: 0x04, keyData: new Uint8Array(), value: r44Script([outpoint], spend, numbers[i]) },
      {
        type: 0x09,
        keyData: new Uint8Array(),
        value: joinTestBytes(fixture.scanPoint.toBytes(true), spend.toBytes(true)),
      },
    ]);
    return checkSilentPaymentPsbt(serializeTestPsbt(fixture.psbt));
  };
  const sorted = build([1, 0]);
  assert.equal(sorted.overall, "ok", JSON.stringify(sorted.problems));
  assert.deepEqual(sorted.outputs.map((output) => output.matches), [true, true]);
  const byPlace = build([0, 1]);
  r44Mismatch(byPlace, "numbered by place");
  assert.deepEqual(byPlace.outputs.map((output) => output.matches), [false, false]);
});

test("Round 44: an output script with a byte more or less does not match", () => {
  const control = makeTestSpPsbt();
  assert.equal(checkSilentPaymentPsbt(serializeTestPsbt(control.psbt)).outputs[0].matches, true);
  const rows = [
    ["one byte more", (script) => joinTestBytes(script, Uint8Array.of(0))],
    ["one byte less", (script) => script.slice(0, -1)],
  ];
  for (const [label, change] of rows) {
    const fixture = makeTestSpPsbt();
    setTestPsbtField(fixture.psbt.outputs[0], 0x04, change(fixture.spScript));
    const report = checkSilentPaymentPsbt(serializeTestPsbt(fixture.psbt));
    r44Mismatch(report, label);
    assert.equal(report.outputs[0].matches, false, label);
  }
});

test("Round 44: a previous transaction in segwit form is read and its txid leaves the witness out", () => {
  const script = joinTestBytes(Uint8Array.of(0x00, 0x14), hash160(Point.BASE.toBytes(true)));
  const build = (witnesses, flag = 1, tail = new Uint8Array()) => {
    const version = testLittleEndian(2n, 4);
    const locktime = testLittleEndian(0x01020304n, 4);
    const body = joinTestBytes(
      Uint8Array.of(witnesses.length),
      ...witnesses.map((_, i) => joinTestBytes(
        new Uint8Array(32).fill(0x70 + i),
        testLittleEndian(BigInt(i), 4),
        Uint8Array.of(0),
        testLittleEndian(0xfffffffdn, 4),
      )),
      Uint8Array.of(2),
      testLittleEndian(100000n, 8),
      Uint8Array.of(script.length),
      script,
      testLittleEndian(5000n, 8),
      Uint8Array.of(1, 0x51),
    );
    const txid = sha256(sha256(joinTestBytes(version, body, locktime)));
    const fixture = makeTestSpPsbt();
    const [input] = fixture.psbt.inputs;
    setTestPsbtField(input, 0x00, joinTestBytes(
      version,
      Uint8Array.of(0, flag),
      body,
      ...witnesses.map(serializeTestWitness),
      locktime,
      tail,
    ));
    setTestPsbtField(input, 0x0e, txid);
    const outpoint = joinTestBytes(txid, new Uint8Array(4));
    setTestPsbtField(fixture.psbt.outputs[0], 0x04, r44Script([outpoint], fixture.spendPoint, 0));
    return checkSilentPaymentPsbt(serializeTestPsbt(fixture.psbt));
  };
  const signature = new Uint8Array(71).fill(0x30);
  const key = Point.BASE.toBytes(true);
  const accepted = [
    ["first input signed", [[signature, key], []]],
    ["second input signed", [[], [signature.slice(0, 64)]]],
    ["a witness for both inputs", [[signature, key], [key]]],
    ["one empty item", [[new Uint8Array()], []]],
  ];
  for (const [label, witnesses] of accepted) {
    const report = build(witnesses);
    assert.equal(report.overall, "ok", `${label}: ${JSON.stringify(report.problems)}`);
    assert.deepEqual(report.unprovenPrevouts, [], label);
  }
  const refused = [
    ["flag 2", build([[signature, key], []], 2)],
    ["a byte behind the lock time", build([[signature, key], []], 1, Uint8Array.of(0))],
  ];
  for (const [label, report] of refused) {
    assert.equal(report.overall, "fail", label);
  }
});

// Round 45: lengths of a DLEQ proof and its message, and the first byte of uncompressed keys.
// BIP374 GenerateProof with a fixed nonce. Its message has 32 bytes; other lengths are only for the refused rows.
const r45Proof = (message = new Uint8Array()) => {
  const secret = 5n;
  const nonce = 7n;
  const publicPoint = Point.BASE.multiply(3n);
  const points = [Point.BASE.multiply(secret), publicPoint, publicPoint.multiply(secret)];
  const challenge = testBytesToBigInt(taggedHash(
    "BIP0374/challenge",
    ...points.map((point) => point.toBytes(true)),
    Point.BASE.toBytes(true),
    Point.BASE.multiply(nonce).toBytes(true),
    publicPoint.multiply(nonce).toBytes(true),
    message,
  )) % testCurveOrder;
  const [A, B, C] = points.map((point) => point.toBytes(true));
  const proof = joinTestBytes(
    testBigIntToBytes(challenge),
    testBigIntToBytes((nonce + challenge * secret) % testCurveOrder),
  );
  return { A, B, C, proof };
};

test("Round 45: a DLEQ proof has 64 bytes, its message 32, and its points must be readable", () => {
  const plain = r45Proof();
  const message = new Uint8Array(32).fill(0x4d);
  const signed = { ...r45Proof(message), message };
  assert.equal(verifyDleqProof(plain), true);
  assert.equal(verifyDleqProof(signed), true);
  const unreadable = joinTestBytes(Uint8Array.of(0x02), new Uint8Array(32).fill(0xff));
  const rows = [
    ["proof with a byte more", { ...plain, proof: joinTestBytes(plain.proof, Uint8Array.of(0)) }],
    ["proof with a byte less", { ...plain, proof: plain.proof.slice(0, 63) }],
    ["proof as a list", { ...plain, proof: Array.from(plain.proof) }],
    ["proof as text", { ...plain, proof: bytesToHex(plain.proof) }],
    ["message of 31 bytes", { ...r45Proof(message.slice(1)), message: message.slice(1) }],
    [
      "message of 33 bytes",
      {
        ...r45Proof(joinTestBytes(message, Uint8Array.of(0))),
        message: joinTestBytes(message, Uint8Array.of(0)),
      },
    ],
    ["empty message", { ...plain, message: new Uint8Array() }],
    ["message as a list", { ...signed, message: Array.from(message) }],
    ["proof for a message, checked without it", { ...signed, message: undefined }],
    ["another message", { ...signed, message: new Uint8Array(32).fill(0x4e) }],
    ["unreadable A", { ...plain, A: unreadable }],
    ["unreadable B", { ...plain, B: unreadable }],
    ["unreadable C", { ...plain, C: unreadable }],
    ["uncompressed A", { ...plain, A: Point.BASE.multiply(5n).toBytes(false) }],
    ["nothing", undefined],
  ];
  for (const [label, input] of rows) {
    assert.equal(verifyDleqProof(input), false, label);
  }
});

test("Round 45: an uncompressed key starts with 04, or with the hybrid byte that fits its y", () => {
  // The generator has an even y, its negative an odd one.
  const even = Point.BASE.toBytes(false);
  const odd = Point.BASE.multiply(testCurveOrder - 1n).toBytes(false);
  const withFirst = (key, first) => joinTestBytes(Uint8Array.of(first), key.slice(1));
  const entry = (keyData) => ({ type: 0x06, keyData, value: new Uint8Array(4) });
  const accepted = [
    ["04, even", even],
    ["04, odd", odd],
    ["06, even", withFirst(even, 6)],
    ["07, odd", withFirst(odd, 7)],
  ];
  for (const [label, key] of accepted) {
    const fixture = makeTestSpPsbt();
    fixture.psbt.inputs[0].push(entry(key));
    const report = checkSilentPaymentPsbt(serializeTestPsbt(fixture.psbt));
    assert.equal(report.overall, "ok", `${label}: ${JSON.stringify(report.problems)}`);
  }
  const offCurve = even.slice();
  offCurve[64] ^= 1;
  const refused = [
    withFirst(odd, 5),
    withFirst(even, 5),
    withFirst(even, 0),
    withFirst(even, 2),
    withFirst(odd, 3),
    withFirst(even, 8),
    withFirst(odd, 6),
    withFirst(even, 7),
    offCurve,
    even.slice(0, 64),
    joinTestBytes(even, Uint8Array.of(0)),
  ];
  for (const key of refused) {
    round40AssertInvalidKey(entry(key), "PSBT_IN_BIP32_DERIVATION key data must be a valid public key.");
  }
});

// Silent Payment verification in the PSBT Inspector.
{
  // Published inputs and expected results pinned in sp-psbt-check.test.mjs.
  // Never read the vectors' supplementary wallet data.

  const read = (file) => readFileSync(new URL(file, import.meta.url), "utf8");
  const vectors = JSON.parse(read("./fixtures/bip375/bip375-test-vectors.json"));
  const valid = Object.values(vectors.valid).flat();
  const invalid = Object.values(vectors.invalid).flat();
  const pick = (rows, part) => rows.find((v) => v.description.includes(part)).psbt;
  const globalShare = pick(valid, "two inputs single-signer using global");
  const mismatch = pick(invalid, "does not match derived sp output");
  const pending = pick(valid, "one sp output with no ECDH shares");
  const ordinary = read("./fixtures/psbt/p2wpkh-1in-2out.b64").trim();
  // Minimal BIP370 transaction without BIP375 fields.
  const v2 = "70736274ff01fb040200000001020402000000010401010105010100010e20" + "11".repeat(32)
    + "010f04000000000001030801000000000000000104015100";
  const shell = read("../src/shell.html");
  const doc = new MiniDocument();
  const el = (id) => doc.getElementById("psbt-" + id);
  const out = () => el("out");
  const verdict = () => out().querySelector("[data-sp-verdict]")?.getAttribute("data-sp-verdict");
  let keyReads = 0, passReads = 0, network = "mainnet";
  const app = await loadAppFunctions(["hodlPsbtPreparePreview", "hodlRunPsbt", "hodlRefreshPsbtLocale", "hodlPsbtRetireResult", "hodlPsbtSpNetworkChanged", "hodlPsbtWipeMem"], {
    stubs: {
      document: doc, hodlInspectorNetwork: () => network, hodlPaintPsbtSession() {},
      hodlLoadPsbtKey() { keyReads++; }, hodlStationPassphraseBytes() { passReads++; return null; },
      hodlStationPassphraseFields: { "psbt-pass": { api: { clear() { el("pass").value = ""; } } } },
      hodlJournalLog() {}, hodlPaintPsbtKeyNotes() {}, hodlPsbtSyncNonceHistoryControls() {},
      hodlPsbtClearSignerAudit() {}, hodlSyncPsbtControls() {},
      hodlPsbtResetNonceInspection() {},
      hodlPsbtPrependSignerAudit() {}, hodlPsbtPrependRbfCheck() {},
      hodlRenderRawTx: () => "", hodlSetNonceError() {},
    },
  });
  function run(text, preview = true, key = "", pass = "") {
    globalThis.__ENTROPYLAB_PREVIEW__ = preview;
    doc.body.innerHTML = applyPreviewBlocks(shell, preview);
    el("text").value = text;
    el("key").value = key;
    el("pass").value = pass;
    return app.hodlRunPsbt();
  }
  test.after(() => { delete globalThis.__ENTROPYLAB_PREVIEW__; });

  test("the real Inspect action displays a keyless report, retains it on repaint and retires it on edits", () => {
    run(globalShare, true, "unused", "unused passphrase");
    assert.equal(verdict(), "ok", el("error").textContent);
    assert.equal(keyReads, 0);
    assert.equal(passReads, 0);
    assert.equal(el("key").value, "");
    assert.equal(el("pass").value, "");
    assert.equal(out().querySelectorAll("[data-sp-proof]").length, 1);
    assert.equal(out().querySelector("[data-sp-proof]").getAttribute("data-sp-scope"), "global");
    assert.ok(out().querySelector("[data-sp-output] [data-sp-recipient]").textContent.startsWith("sp1"));
    // Both input maps supply NON_WITNESS_UTXO. The pending vector below
    // supplies only WITNESS_UTXO and must instead carry the warning.
    assert.equal(out().querySelector("[data-sp-prevouts]"), null);
    app.hodlRefreshPsbtLocale();
    assert.equal(verdict(), "ok");
    app.hodlPsbtRetireResult();
    app.hodlRefreshPsbtLocale();
    assert.equal(verdict(), undefined);
  });

  test("every decoded preview PSBTv2 keyless run clears both manual secret fields and returns true", () => {
    for (const text of [v2, globalShare, Buffer.from(globalShare, "base64").subarray(0, -1).toString("base64")]) {
      const before = [keyReads, passReads];
      assert.equal(run(text, true, "unused", "unused passphrase"), true);
      assert.deepEqual([keyReads, passReads], before);
      assert.equal(el("key").value, "", text.slice(0, 20));
      assert.equal(el("pass").value, "", text.slice(0, 20));
    }
  });

  test("keyless PSBTv2 inspection preserves an online-lock passphrase refusal", () => {
    const previous = globalThis.hodlFileLock;
    const refused = new Set();
    const refusal = "online lock refusal";
    globalThis.hodlFileLock = {
      passphraseRefused: (id) => refused.has(id),
      markPassphraseRefused: (id) => refused.add(id),
      resolvePassphraseRefusal: (id) => refused.delete(id),
      fileRefusal: () => refusal,
    };
    try {
      for (const text of [v2, globalShare, Buffer.from(globalShare, "base64").subarray(0, -1).toString("base64")]) {
        refused.add("psbt-pass");
        const before = [keyReads, passReads];
        assert.equal(run(text, true, "unused", ""), true);
        assert.deepEqual([keyReads, passReads], before);
        assert.equal(el("key").value, "");
        assert.equal(el("pass").value, "");
        assert.equal(refused.has("psbt-pass"), true, "keyless inspection lifted the refusal");
        const mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        assert.equal(run(ordinary, true, mnemonic, ""), false);
        assert.deepEqual([keyReads, passReads], before, "a refused empty passphrase reached the key loader");
        assert.equal(el("error").textContent, refusal);
        assert.equal(refused.has("psbt-pass"), true);
      }
      refused.clear();
      assert.equal(run(globalShare, true, "unused", "unused passphrase"), true);
      assert.equal(refused.has("psbt-pass"), false, "an ordinary clear invented a refusal");
    } finally {
      if (previous === undefined) delete globalThis.hodlFileLock;
      else globalThis.hodlFileLock = previous;
    }
  });

  test("failed early decode follows ordinary key handling and reports the same error as release", () => {
    for (const text of ["not base64!", "70736274ff01fb"]) {
      let error;
      for (const preview of [false, true]) {
        const before = [keyReads, passReads];
        assert.equal(run(text, preview, "unused", "unused passphrase"), true);
        assert.deepEqual([keyReads, passReads], [before[0] + 1, before[1] + 1]);
        assert.equal(el("key").value, "");
        assert.equal(el("pass").value, "");
        assert.equal(verdict(), undefined);
        assert.ok(el("error").textContent);
        if (preview) assert.equal(el("error").textContent, error);
        else error = el("error").textContent;
      }
    }
  });

  test("ordinary v0 inspection still loads and clears manual secret fields", () => {
    const before = [keyReads, passReads];
    run(ordinary, true, "unused", "unused passphrase");
    assert.deepEqual([keyReads, passReads], [before[0] + 1, before[1] + 1]);
    assert.equal(el("key").value, "");
    assert.equal(el("pass").value, "");
    assert.equal(verdict(), undefined);
    assert.ok(out().querySelector("[data-psbt-answer]"), el("error").textContent);
  });

  test("witness-only Inspector results require an all-Taproot ALL or DEFAULT policy", () => {
    // In BIP341 a signature without ANYONECANPAY commits to every spent
    // output script and amount. The published mixed-input vector instead
    // allows a SegWit v0 signer to sign while another input's script is false.
    for (const description of ["two mixed input types - only eligible inputs contribute ECDH shares (NUMS internal key excluded)",
      "large PSBT with nine mixed inputs"]) {
      run(pick(valid, description));
      assert.equal(verdict(), "incomplete", description);
      assert.ok(out().querySelector('[data-sp-prevouts="unproven"]'));
      assert.ok(out().querySelector('[data-sp-comparison="match"]'));
    }
    // The published all-P2WPKH vector carries both UTXO records for each
    // input. Removing just the first previous transaction keeps the script
    // and proof comparison unchanged, but makes its previous output a claim.
    const witnessOnly = readPsbtMaps(Buffer.from(globalShare, "base64"));
    witnessOnly.inputs[0] = witnessOnly.inputs[0].filter((entry) => entry.type !== 0x00);
    const witnessOnlyBytes = serializeTestPsbt(witnessOnly);
    assert.equal(checkSilentPaymentPsbt(witnessOnlyBytes).overall, "ok");
    run(Buffer.from(witnessOnlyBytes).toString("base64"));
    assert.equal(verdict(), "incomplete");
    assert.ok(out().querySelector('[data-sp-prevouts="unproven"]'));
    for (const description of ["one P2TR input signed with SIGHASH_DEFAULT", "two P2TR inputs, neither is signed"]) {
      run(pick(valid, description));
      assert.equal(verdict(), "ok", description);
      assert.ok(out().querySelector('[data-sp-prevouts="taproot"]'));
    }
    // Without a declaration or a signature on an unsigned input, do not
    // assume a particular signing policy. A declared SINGLE is rejected.
    const bytes = Buffer.from(pick(valid, "two P2TR inputs, neither is signed"), "base64");
    const unknown = readPsbtMaps(bytes);
    unknown.inputs[0] = unknown.inputs[0].filter((entry) => entry.type !== 0x03);
    run(Buffer.from(serializeTestPsbt(unknown)).toString("base64"));
    assert.equal(verdict(), "incomplete");
    assert.ok(out().querySelector('[data-sp-prevouts="unproven"]'));
    const single = readPsbtMaps(bytes);
    setTestPsbtField(single.inputs[0], 0x03, Uint8Array.of(3, 0, 0, 0));
    run(Buffer.from(serializeTestPsbt(single)).toString("base64"));
    assert.equal(verdict(), "fail");
    assert.ok(out().querySelector('[data-sp-problem="sighash-not-all"]'));
  });

  test("changing networks retires the previous address before checking the same PSBT again", () => {
    run(globalShare);
    network = "testnet";
    try {
      app.hodlPsbtSpNetworkChanged();
      assert.equal(verdict(), undefined);
      app.hodlRefreshPsbtLocale();
      assert.equal(verdict(), undefined);
      app.hodlRunPsbt();
      assert.ok(out().querySelector("[data-sp-recipient]").textContent.startsWith("tsp1"));
    } finally {
      network = "mainnet";
    }
  });

  test("network change retires a visible Silent Payment report even after the session key wipe", () => {
    run(globalShare);
    assert.equal(verdict(), "ok");
    assert.ok(out().querySelector("[data-sp-recipient]").textContent.startsWith("sp1"));
    app.hodlPsbtWipeMem();
    assert.equal(verdict(), undefined, "session-key change retires the report before switching network");
    network = "testnet";
    try {
      app.hodlPsbtSpNetworkChanged();
      assert.equal(verdict(), undefined);
      app.hodlRefreshPsbtLocale();
      assert.equal(verdict(), undefined);
      app.hodlRunPsbt();
      assert.ok(out().querySelector("[data-sp-recipient]").textContent.startsWith("tsp1"));
    } finally {
      network = "mainnet";
    }
  });

  test("output mismatches, missing scripts and invalid proofs stay distinct in the Inspector", () => {
    run(Buffer.from(mismatch, "base64").toString("hex"));
    assert.equal(verdict(), "fail");
    assert.ok(out().querySelector('[data-sp-problem="output-mismatch"]'));
    assert.ok(out().querySelector('[data-sp-comparison="mismatch"]'));
    app.hodlRefreshPsbtLocale();
    assert.equal(verdict(), "fail");
    run(pending);
    assert.equal(verdict(), "incomplete");
    assert.ok(out().querySelector('[data-sp-comparison="missing"]'));
    assert.ok(out().querySelector("[data-sp-prevouts]"));
    for (const source of ["PSBT_IN_SP_DLEQ", "PSBT_GLOBAL_SP_DLEQ"]) {
      run(pick(invalid, "invalid proof in " + source));
      assert.equal(verdict(), "fail");
      assert.ok(out().querySelector('[data-sp-proof="invalid"]'));
      assert.equal(out().querySelector('[data-sp-comparison="match"]'), null);
    }
  });

  test("BIP375 label zero survives, ordinary outputs are counted and proofs keep their real scope", () => {
    run(pick(valid, "label=0 convention"));
    assert.equal(out().querySelectorAll("[data-sp-output]").length, 2);
    assert.equal(out().querySelectorAll("[data-sp-label]").length, 1);
    assert.equal(out().querySelector("[data-sp-label]").getAttribute("data-sp-label"), "0");
    run(pick(valid, "two inputs single-signer using per-input"));
    assert.deepEqual(Array.from(out().querySelectorAll("[data-sp-proof]"), (p) => p.getAttribute("data-sp-scope")), ["0", "1"]);
    run(pick(valid, "two mixed outputs"));
    assert.equal(out().querySelector("[data-sp-other]").getAttribute("data-sp-other"), "1");
  });

  test("the Inspector enforces Bitcoin Core's output money range including ordinary change", () => {
    // BIP375 mixed-output vector. Change only the two PSBT_OUT_AMOUNT
    // values, leaving the shares, proofs, and scripts intact.
    const bytes = Buffer.from(pick(valid, "two mixed outputs"), "base64");
    const fields = [...bytes.toString("hex").matchAll(/010308(.{16})/g)];
    assert.deepEqual(fields.map((m) => m[1]), ["a086010000000000", "70f3050000000000"]);
    const inspect = (payment, change) => {
      bytes.writeBigInt64LE(payment, fields[0].index / 2 + 3);
      bytes.writeBigInt64LE(change, fields[1].index / 2 + 3);
      run(bytes.toString("base64"));
    };
    const max = 2_100_000_000_000_000n;
    inspect(max, 0n);
    assert.equal(verdict(), "ok");
    for (const [payment, change] of [[-1n, 0n], [max + 1n, 0n], [max, 1n], [1n, -1n]]) {
      inspect(payment, change);
      assert.equal(verdict(), "fail", `payment ${payment}, change ${change}`);
      assert.ok(out().querySelector('[data-sp-problem="output-amount-range"]'));
      assert.equal(out().querySelector("[data-sp-output]"), null);
    }
  });

  test("a proof fitting only an ineligible input's listed key is excluded from displayed proof coverage without changing the verdict", () => {
    const fixture = makeTestSpPsbt(Point.BASE.toBytes(false));
    // Bare OP_2 is ineligible and has no established input public key.
    // Its derivation map lists G, and the proof independently fits G.
    setTestPsbtField(fixture.psbt.inputs[1], 0x01, joinTestBytes(
      testLittleEndian(50000n, 8), encodeTestCompactSize(1), Uint8Array.of(0x52),
    ));
    const proof = testGenerateDleqProof(1n, fixture.scanPoint, new Uint8Array(32).fill(0x45));
    addTestIneligibleShare(fixture, proof);
    // Both witnesses are claims, not verified previous transactions. The
    // independent checker accepts the matching script, but the Inspector
    // must remain incomplete because the inputs are not all Taproot.
    const bytes = serializeTestPsbt(fixture.psbt);
    assert.equal(checkSilentPaymentPsbt(bytes).overall, "ok");
    run(Buffer.from(bytes).toString("base64"));
    assert.equal(verdict(), "incomplete");
    assert.ok(out().querySelector('[data-sp-comparison="match"]'));
    const rows = Array.from(out().querySelectorAll("[data-sp-proof]"));
    assert.deepEqual(rows.map(row => [row.getAttribute("data-sp-scope"), row.getAttribute("data-sp-proof")]), [
      ["0", "verified"], ["1", "listed-key-only"],
    ]);
    const count = out().querySelector("[data-sp-proof-count]");
    assert.equal(count.getAttribute("data-sp-proof-count"), "1/1");
    // A report containing only a listed-key fit has no counted proofs.
    run(Buffer.from(r33KeylessIneligiblePsbt([r33ListedG], r33ProofForG)).toString("base64"));
    assert.equal(verdict(), "incomplete");
    assert.ok(out().querySelector('[data-sp-proof="listed-key-only"]'));
    assert.equal(out().querySelector("[data-sp-proof-count]").getAttribute("data-sp-proof-count"), "0/0");
    // An invalid proof on an excluded input with an established key
    // remains blocking, never reclassified as a listed-key match.
    const invalid = makeTestSpPsbt(Point.BASE.toBytes(false));
    addTestIneligibleShare(invalid, new Uint8Array(64));
    run(Buffer.from(serializeTestPsbt(invalid.psbt)).toString("base64"));
    assert.equal(verdict(), "fail");
    assert.ok(out().querySelector('[data-sp-proof="invalid"]'));
  });

  test("proofs identify outputs by scan key rather than by share position or label", () => {
    run(pick(valid, "three sp outputs (same scan key) - output 0 uses label=1"));
    for (const proof of out().querySelectorAll("[data-sp-proof]")) {
      assert.equal(proof.getAttribute("data-sp-outputs"), "0,1,2");
    }
    assert.ok(out().querySelector("[data-sp-proof]"));
    run(pick(valid, "three sp outputs (different scan keys)"));
    const groups = Array.from(out().querySelectorAll("[data-sp-proof]"), (p) => p.getAttribute("data-sp-outputs"));
    assert.deepEqual(groups.sort(), ["0", "1", "2"]);
  });

  test("proof fields without any Silent Payment output cannot yield a script match", () => {
    // Copy the published global pair to a v2 transaction with an ordinary
    // output. Its input key is unavailable, so the proof cannot establish a match.
    const source = Buffer.from(globalShare, "base64");
    const globals = [];
    for (let at = 5; source[at]; ) {
      const end = at + 1 + source[at];
      const next = end + 1 + source[end];
      if ([7, 8].includes(source[at + 1])) globals.push(source.subarray(at, next));
      at = next;
    }
    assert.equal(globals.length, 2);
    const raw = Buffer.from(v2, "hex");
    run(Buffer.concat([raw.subarray(0, 5), ...globals, raw.subarray(5)]).toString("base64"));
    assert.equal(verdict(), "fail");
    assert.equal(out().querySelector("[data-sp-output]"), null);
    assert.ok(out().querySelector('[data-sp-proof="unchecked"]'));
  });

  test("release and ordinary v2 stay out of the preview path; v0 SP fields block the normal answer", () => {
    run(globalShare, false);
    assert.equal(verdict(), undefined);
    assert.ok(el("error").textContent);
    run(v2);
    assert.equal(verdict(), undefined);
    assert.ok(el("error").textContent);
    run(ordinary);
    assert.equal(verdict(), undefined);
    assert.ok(out().querySelector("[data-psbt-answer]"), el("error").textContent);
    const raw = Buffer.from(ordinary, "base64");
    const withGlobalProof = Buffer.concat([raw.subarray(0, 5), Buffer.from("01080101", "hex"), raw.subarray(5)]);
    run(withGlobalProof.toString("base64"));
    assert.equal(verdict(), "fail", el("error").textContent);
    assert.equal(out().querySelector("[data-psbt-answer]").getAttribute("data-psbt-analysis-overall"), "problem");
    run(ordinary);
    assert.equal(verdict(), undefined);
  });

  test("BIP375 vectors give only scoped successes and never green for partial or rejected PSBTs", async () => {
    const { inspectSilentPaymentPsbt } = await import("../src/js/sp-psbt-check.js");
    for (const { description, psbt } of valid) {
      const report = inspectSilentPaymentPsbt(Uint8Array.from(Buffer.from(psbt, "base64")));
      // The excluded P2SH multisig input supplies a proof but no 0x06 or
      // 0x16 public keys. The script matches, yet proof coverage is partial
      // (see the keyless ineligible input case in sp-psbt-check.test.mjs).
      const excluded = description.includes("per-input ECDH shares - only eligible inputs contribute shares (P2SH excluded)");
      if (excluded) {
        assert.deepEqual(report.proofs.map((p) => [p.input, p.status]), [[0, "verified"], [1, "unchecked"]]);
        assert.equal(report.outputs[0].matches, true);
      }
      const unprovenMixedInputs = /NUMS internal key excluded|large PSBT with nine mixed inputs/.test(description);
      const expected = excluded || unprovenMixedInputs || description.includes("PSBT_OUT_SCRIPT field is not set") ? "incomplete" : "ok";
      assert.equal(report.overall, expected, description);
      if (expected === "ok") {
        assert.ok(report.outputs.length && report.outputs.every((o) => o.matches === true && o.actualScript === o.expectedScript));
        assert.ok(report.proofs.length && report.proofs.every((p) => p.status === "verified"));
      }
    }
    for (const { description, psbt } of invalid) {
      assert.equal(inspectSilentPaymentPsbt(Uint8Array.from(Buffer.from(psbt, "base64"))).overall, "fail", description);
    }
    assert.equal(inspectSilentPaymentPsbt(Buffer.from(v2, "hex")).applies, false);
    const large = new Uint8Array(262145);
    large.set(Buffer.from(globalShare, "base64"));
    assert.equal(inspectSilentPaymentPsbt(large).overall, "incomplete");
    // Declared maps beyond the preview budget must stop before any loop.
    const over = Buffer.from(v2.replace("01040101", "010403fd0101"), "hex");
    assert.equal(inspectSilentPaymentPsbt(over).problems[0].code, "inspection-limit");
  });

  test("v0 detection uses the correct field numbers for each map", async () => {
    const { hasSilentPaymentFields } = await import("../src/js/sp-psbt-check.js");
    const fields = (...types) => types.map((type) => ({ type }));
    assert.equal(hasSilentPaymentFields(fields(9, 10), [fields(7, 8)], [fields(7, 8, 29, 30)]), false);
    for (const type of [7, 8]) assert.ok(hasSilentPaymentFields(fields(type), [], []));
    for (const type of [29, 30]) assert.ok(hasSilentPaymentFields([], [[], fields(type)], []));
    for (const type of [9, 10]) assert.ok(hasSilentPaymentFields([], [], [[], fields(type)]));
  });

  test("rule violations are visible without expanding technical details", () => {
    for (const [description, code] of [["segwit version greater than 1 in transaction", "future-segwit-input"],
      ["non-SIGHASH_ALL signature on input with", "sighash-not-all"], ["signed before every", "signed-before-sp-output"],
      ["missing PSBT_GLOBAL_SP_DLEQ", "missing-dleq-proof"]]) {
      run(pick(invalid, description));
      assert.equal(verdict(), "fail");
      const problem = out().querySelector('[data-sp-problem="' + code + '"]');
      assert.ok(problem, code);
      assert.equal(problem.closest("details"), null);
    }
    run(Buffer.from(globalShare, "base64").subarray(0, -1).toString("base64"));
    assert.equal(verdict(), "fail");
    assert.equal(out().querySelector("[data-sp-output]"), null);
  });
}
