import { test } from "node:test";

import { test as spRound28Test } from "node:test";
import spRound28Assert from "node:assert/strict";
import {
  Point as SpRound28Point,
  taggedHash as spRound28TaggedHash,
} from "../src/js/bip352.js";
import {
  hash160 as spRound28Hash160,
  sha256 as spRound28Sha256,
} from "../src/js/hashes.js";
import {
  checkSilentPaymentPsbt as spRound28Check,
  readPsbtMaps as spRound28Read,
} from "../src/js/sp-psbt-check.js";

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
      const extra = spRound28Field(type, new Uint8Array(length));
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
import assert from "node:assert/strict";
import { test as r30Test } from "node:test";
import {
  Point as R30Point,
  scalarFromBytes as r30ScalarFromBytes,
  serUint32 as r30SerUint32,
  taggedHash as r30TaggedHash,
} from "../src/js/bip352.js";
import { hash160 as r30Hash160 } from "../src/js/hashes.js";
import { checkSilentPaymentPsbt as r30Check } from "../src/js/sp-psbt-check.js";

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
import assertR27 from "node:assert/strict";
import testR27 from "node:test";
import {
  NUMS_H as NUMS_H_R27,
  Point as PointR27,
  taggedHash as taggedHashR27,
} from "../src/js/bip352.js";
import { checkSilentPaymentPsbt as checkSilentPaymentPsbtR27 } from "../src/js/sp-psbt-check.js";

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
import { test as numsRootTest } from "node:test";
import numsRootAssert from "node:assert/strict";
import {
  NUMS_H as numsRootH,
  Point as numsRootPoint,
  taggedHash as numsRootTaggedHash,
} from "../src/js/bip352.js";
import { checkSilentPaymentPsbt as numsRootCheck } from "../src/js/sp-psbt-check.js";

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
import { readFileSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { HDKey } from "@scure/bip32";
import { secp256k1 } from "../src/js/secp256k1.js";
import { hash160, sha256 } from "../src/js/hashes.js";
import {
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
import { checkSilentPaymentPsbt, readPsbtMaps, verifyDleqProof } from "../src/js/sp-psbt-check.js";

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const vectors = JSON.parse(readFileSync(join(root, "test/fixtures/bip352-send-and-receive.json"), "utf8"));

test("K_max matches the published reference (2323)", () => {
  assert.equal(BIP352_K_MAX, 2323);
});

test("a witness stack with trailing bytes is refused, not truncated", () => {
  assert.deepEqual(parseWitnessHex("0100"), [new Uint8Array()]);
  assert.throws(() => parseWitnessHex("010000"), /trailing bytes/);
  // A 0xfe count is read unsigned: 0x80000000 was a negative number before.
  assert.throws(() => parseWitnessHex("fe00000080"), /Witness ended early/);
});

test("tagged hash is BIP-340 style with the BIP-352 tags", () => {
  const digest = taggedHash("BIP0352/Label", new Uint8Array(32), new Uint8Array(4));
  assert.equal(digest.length, 32);
});

test("official receiving addresses encode from the given scan/spend keys", () => {
  const given = vectors[0].receiving[0].given.key_material;
  const expected = vectors[0].receiving[0].expected.addresses[0];
  const scan = hexToBytes(given.scan_priv_key);
  const spend = hexToBytes(given.spend_priv_key);
  const scanPoint = secp256k1.Point.fromBytes(secp256k1.getPublicKey(scan, true));
  const spendPoint = secp256k1.Point.fromBytes(secp256k1.getPublicKey(spend, true));
  const address = encodeSilentPaymentAddress(scanPoint, spendPoint, "sp");
  assert.equal(address, expected);
  const decoded = decodeSilentPaymentAddress(address, "sp");
  assert.equal(bytesToHex(decoded.scan.toBytes(true)), bytesToHex(secp256k1.getPublicKey(scan, true)));
  assert.equal(bytesToHex(decoded.spend.toBytes(true)), bytesToHex(secp256k1.getPublicKey(spend, true)));
});

test("labeled addresses from the even-parity vector match the published set", () => {
  const row = vectors.find((item) => item.comment.startsWith("Receiving with labels: label with even parity"));
  const given = row.receiving[0].given;
  const scan = hexToBytes(given.key_material.scan_priv_key);
  const spend = hexToBytes(given.key_material.spend_priv_key);
  const spendPoint = secp256k1.Point.fromBytes(secp256k1.getPublicKey(spend, true));
  const scanPoint = secp256k1.Point.fromBytes(secp256k1.getPublicKey(scan, true));
  const addresses = [encodeSilentPaymentAddress(scanPoint, spendPoint, "sp")];
  for (const label of given.labels) addresses.push(createLabeledSilentPaymentAddress(scan, spendPoint, label, "sp"));
  assert.deepEqual(addresses, row.receiving[0].expected.addresses);
});

for (const [index, vector] of vectors.entries()) {
  test(`BIP-352 vector ${index}: ${vector.comment} (send)`, () => {
    for (const sending of vector.sending) {
      const vins = sending.given.vin;
      const { pubkeys } = eligibleInputKeys(vins);
      const expectedPubs = sending.expected.input_pub_keys || [];
      assert.deepEqual(pubkeys.map((entry) => bytesToHex(entry.point.toBytes(true))), expectedPubs);
      if (!pubkeys.length) {
        assert.deepEqual(sending.expected.outputs[0], []);
        continue;
      }
      const result = createSilentPaymentOutputs(vins, sending.given.recipients, { hrp: "sp" });
      if (sending.expected.input_private_key_sum && result.inputPrivateKeySum && result.inputPrivateKeySum !== "0".repeat(64)) {
        assert.equal(result.inputPrivateKeySum, sending.expected.input_private_key_sum);
      }
      // Exact counts first, then an order-insensitive multiset match (vectors
      // permit alternative orderings) — never a Set, which would hide a lost
      // duplicate (issue #332).
      const actual = result.outputs;
      const matched = sending.expected.outputs.some((candidate) => {
        return actual.length === candidate.length && [...actual].sort().join(",") === [...candidate].sort().join(",");
      });
      assert.equal(matched, true, `send outputs ${actual.join(",")} did not match any expected set`);
    }
  });

  test(`BIP-352 vector ${index}: ${vector.comment} (receive)`, () => {
    for (const receiving of vector.receiving) {
      const given = receiving.given;
      const expected = receiving.expected;
      const scan = hexToBytes(given.key_material.scan_priv_key);
      const spend = hexToBytes(given.key_material.spend_priv_key);
      const spendPub = secp256k1.getPublicKey(spend, true);
      const scanPoint = secp256k1.Point.fromBytes(secp256k1.getPublicKey(scan, true));
      const spendPoint = secp256k1.Point.fromBytes(spendPub);
      const addresses = [encodeSilentPaymentAddress(scanPoint, spendPoint, "sp")];
      for (const label of given.labels || []) addresses.push(createLabeledSilentPaymentAddress(scan, spendPoint, label, "sp"));
      assert.deepEqual(addresses, expected.addresses);
      const result = scanSilentPaymentOutputs({
        scanPriv: scan,
        spendPub,
        vins: given.vin,
        outputs: given.outputs,
        labels: given.labels || [],
      });
      if (expected.input_pub_key_sum) assert.equal(result.inputPubKeySum, expected.input_pub_key_sum);
      if (expected.tweak) assert.equal(result.tweak, expected.tweak);
      if (expected.shared_secret) assert.equal(result.sharedSecret, expected.shared_secret);
      if (Array.isArray(expected.outputs)) {
        const actual = new Set(result.outputs.map((row) => `${row.pub_key}:${row.priv_key_tweak}`));
        const expect = new Set(expected.outputs.map((row) => `${row.pub_key}:${row.priv_key_tweak}`));
        assert.deepEqual(actual, expect);
        for (const row of result.outputs) {
          const full = spendPrivForOutput(spend, row.priv_key_tweak);
          const pub = secp256k1.getPublicKey(full, true);
          assert.equal(bytesToHex(pub.slice(1)), row.pub_key);
          if (row.label !== null) assert.ok((given.labels || []).includes(row.label), `label ${row.label} must come from the scanned label set`);
        }
      } else if ("n_outputs" in expected) {
        assert.equal(result.outputs.length, expected.n_outputs);
      } else {
        assert.fail("vector is missing outputs / n_outputs");
      }
    }
  });
}

test("hardened BIP-352 paths refuse watch-only seeds", () => {
  const seed = hexToBytes("00".repeat(64));
  const keys = deriveSilentPaymentKeys(seed, { coinType: 0, account: 0 });
  assert.equal(keys.scanPath, "m/352'/0'/0'/1'/0");
  assert.equal(keys.spendPath, "m/352'/0'/0'/0'/0");
  assert.equal(keys.scanPriv.length, 32);
  assert.equal(keys.spendPriv.length, 32);
  const address = encodeSilentPaymentAddress(keys.scanPoint, keys.spendPoint, "sp");
  assert.match(address, /^sp1q/);
  const roundTrip = decodeSilentPaymentAddress(address, "sp");
  assert.equal(bytesToHex(roundTrip.scan.toBytes(true)), bytesToHex(keys.scanPub));
  const xpub = HDKey.fromMasterSeed(seed).derive("m/84'/0'/0'").publicExtendedKey;
  const watch = HDKey.fromExtendedKey(xpub);
  assert.equal(watch.privateKey, null);
  assert.throws(() => watch.derive("m/352'/0'/0'/1'/0"));
  // Bech32m case rules: all-uppercase is a valid encoding, mixed case is not
  // (issue #335) — reject before any lowercasing launders it.
  assert.deepEqual(decodeSilentPaymentAddress(address.toUpperCase(), "sp").hrp, "sp");
  const mixed = address.slice(0, 6) + address[6].toUpperCase() + address.slice(7);
  assert.ok(mixed !== mixed.toLowerCase() && mixed !== mixed.toUpperCase());
  assert.throws(() => decodeSilentPaymentAddress(mixed, "sp"), /mixed case/);
});

test("BIP-392 spscan / spspend encode and wrap in sp()", () => {
  const scan = hexToBytes("0f694e068028a717f8af6b9411f9a133dd3565258714cc226594b34db90c1f2c");
  const spend = hexToBytes("9d6ad855ce3417ef84e836892e5a56392bfba05fa5d97ccea30e266f540e08b3");
  const spendPub = secp256k1.getPublicKey(spend, true);
  const spscan = encodeSpscan(scan, spendPub, "mainnet");
  const spspend = encodeSpspend(scan, spend, "mainnet");
  assert.match(spscan, /^spscan1q/);
  assert.match(spspend, /^spspend1q/);
  assert.equal(formatSpDescriptor(spscan), `sp(${spscan})`);
  const tsp = encodeSpscan(scan, spendPub, "testnet");
  assert.match(tsp, /^tspscan1q/);
});

test("computed silent-payment outputs encode as mainnet P2TR", () => {
  const address = p2trAddressFromXonly("3e9fce73d4e77a4809908e3c3a2e54ee147b9312dc5044a193d1fc85de46e3c1", "mainnet");
  assert.match(address, /^bc1p/);
});

test("NUMS internal-key taproot inputs are skipped by extractInputPubKey", () => {
  const vector = vectors.find((item) => item.comment.includes("NUMS point"));
  const vins = vector.sending[0].given.vin;
  const extracted = vins.map((vin) => extractInputPubKey(vin));
  const present = extracted.filter(Boolean);
  assert.equal(present.length, vector.sending[0].expected.input_pub_keys.length);
});

test("a P2SH-P2WPKH input whose redeem script does not hash to its prevout is refused", () => {
  // BIP143's P2SH-P2WPKH worked example: the redeem script
  // 001479091972186c449eb1ded22b78e40d009bdf0089 hashes (hash160) to
  // 4733f37cf4db86fbc2efed2500b4f4e49f312023.
  const pub = "03ad1d8e89212f0b92c74d23bb710c00662ad1470198ac48c43f7d6f93a2a26873";
  const base = {
    txid: "11".repeat(32),
    vout: 0,
    scriptSig: "16001479091972186c449eb1ded22b78e40d009bdf0089",
    // Only the last witness item is read; the signature placeholder is never parsed.
    txinwitness: "02" + "47" + "00".repeat(71) + "21" + pub,
    prevout: "a9144733f37cf4db86fbc2efed2500b4f4e49f31202387",
  };
  const extracted = extractInputPubKey(base);
  assert.equal(bytesToHex(extracted.point.toBytes(true)), pub);
  // The same unlocking data under a prevout whose hash it does not commit
  // to (a mistyped prevout, say) must be refused: skipping it would leave a
  // key the chain counts out of the sender's sum.
  const mismatchedPrevout = { ...base, prevout: "a914" + "00".repeat(20) + "87" };
  assert.throws(() => extractInputPubKey(mismatchedPrevout), /redeem script its prevout commits to/);
  assert.throws(() => eligibleInputKeys([mismatchedPrevout]), /redeem script its prevout commits to/);
  // Likewise a redeem script the prevout does not commit to, and a push
  // that is not the single 22-byte redeem push.
  assert.throws(() => extractInputPubKey({ ...base, scriptSig: "160014" + "00".repeat(20) }), /redeem script its prevout commits to/);
  // A non-minimal OP_PUSHDATA1 push of the right redeem script.
  assert.throws(() => extractInputPubKey({ ...base, scriptSig: "4c16" + base.scriptSig.slice(2) }), /redeem script its prevout commits to/);
  // The witness key must hash to the redeem script's key hash: another
  // input's key (here the generator point) or a missing witness is refused.
  const otherKey = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
  assert.throws(() => extractInputPubKey({ ...base, txinwitness: "02" + "47" + "00".repeat(71) + "21" + otherKey }), /witness key does not hash/);
  assert.throws(() => extractInputPubKey({ ...base, txinwitness: "" }), /witness key does not hash/);
  // Native P2WPKH under the same key hash: the matching key counts, and a
  // mismatched or missing witness key is refused the same way.
  const native = { ...base, scriptSig: "", prevout: "001479091972186c449eb1ded22b78e40d009bdf0089" };
  assert.equal(bytesToHex(extractInputPubKey(native).point.toBytes(true)), pub);
  assert.throws(() => extractInputPubKey({ ...native, txinwitness: "02" + "47" + "00".repeat(71) + "21" + otherKey }), /witness key does not hash/);
  assert.throws(() => extractInputPubKey({ ...native, txinwitness: "" }), /witness key does not hash/);
  // The redeem script pasted as the scriptSig (missing its push byte) and an
  // empty scriptSig are refused too, not dropped from the key sum.
  assert.throws(() => extractInputPubKey({ ...base, scriptSig: base.scriptSig.slice(2) }), /redeem script its prevout commits to/);
  assert.throws(() => extractInputPubKey({ ...base, scriptSig: "" }), /redeem script its prevout commits to/);
  // A consistent P2SH-P2WSH spend (BIP143's worked example: redeem
  // 0020a16b…cb54 under P2SH a9149993…a587) is ineligible and still skipped.
  const p2shP2wsh = {
    ...base,
    scriptSig: "220020a16b5755f7f6f96dbd65f5f0d6ab9418b89af4b1f14a1bb8a09062c35f0dcb54",
    prevout: "a9149993a429037b5d912407a71c252019287b8d27a587",
  };
  assert.equal(extractInputPubKey(p2shP2wsh), null);
});

test("hrp follows the wallet network", () => {
  assert.equal(hrpForNetwork("mainnet"), "sp");
  assert.equal(hrpForNetwork("testnet"), "tsp");
  assert.equal(hrpForNetwork("signet"), "tsp");
});

test("group sizes beyond K_max fail before any expansion", () => {
  const address = vectors[0].receiving[0].expected.addresses[0];
  const vin = vectors[0].sending[0].given.vin;
  // A pasted count this large would exhaust memory if recipients were
  // expanded before the per-group K_max check; it must fail silently instead.
  const result = createSilentPaymentOutputs(vin, [{ address, count: 1e10 }], { hrp: "sp" });
  assert.deepEqual(result.outputs, []);
  assert.equal(result.sharedSecrets, null);
  assert.throws(() => createSilentPaymentOutputs(vin, [{ address, count: 0 }], { hrp: "sp" }), /positive integer/);
});

test("future SegWit inputs fail sending and make v0 receivers skip the transaction", () => {
  const sending = structuredClone(vectors[0].sending[0].given);
  const futureWitnessInput = {
    txid: "22".repeat(32),
    vout: 1,
    scriptSig: "",
    txinwitness: "",
    prevout: { scriptPubKey: { hex: "5220" + "33".repeat(32) } },
  };
  sending.vin.push(futureWitnessInput);
  assert.throws(
    () => createSilentPaymentOutputs(sending.vin, sending.recipients, { hrp: "sp" }),
    /future SegWit version/i,
  );

  const receiving = vectors[0].receiving[0].given;
  const scan = hexToBytes(receiving.key_material.scan_priv_key);
  const spend = hexToBytes(receiving.key_material.spend_priv_key);
  const result = scanSilentPaymentOutputs({
    scanPriv: scan,
    spendPub: secp256k1.getPublicKey(spend, true),
    vins: [...receiving.vin, futureWitnessInput],
    outputs: vectors[0].sending[0].expected.outputs[0],
    labels: receiving.labels || [],
  });
  assert.deepEqual(result, { outputs: [], inputPubKeySum: null, tweak: null, sharedSecret: null });
});

test("sender rejects a private key that does not match its eligible input", () => {
  const given = structuredClone(vectors[0].sending[0].given);
  given.vin[0].private_key = "00".repeat(31) + "01";
  assert.throws(
    () => createSilentPaymentOutputs(given.vin, given.recipients, { hrp: "sp" }),
    /input 0 private key does not match/i,
  );
});

test("generateLabel is deterministic", () => {
  const scan = hexToBytes("0f694e068028a717f8af6b9411f9a133dd3565258714cc226594b34db90c1f2c");
  const a = generateLabel(scan, 0);
  const b = generateLabel(scan, 0);
  const c = generateLabel(scan, 1);
  assert.equal(a, b);
  assert.notEqual(a, c);
});

test("deliberately coincident generated outputs are both kept (issue #332)", () => {
  // A spend point crafted relative to another spend point and the known
  // per-index tweaks makes two requested outputs coincide: with recipient
  // spend P at k=0, Q = P + (t0 - t1)·G makes Q + t1·G === P + t0·G.
  // Deduplication would silently drop one payment.
  const sending = vectors[0].sending.find((s) => s.given.vin.length && s.expected.outputs[0].length);
  const vins = sending.given.vin;
  const recipient = sending.given.recipients[0];
  const { scan, spend } = decodeSilentPaymentAddress(recipient.address, "sp");
  const base = createSilentPaymentOutputs(vins, [recipient], { hrp: "sp" });
  assert.equal(base.outputs.length, 1);
  const secret = hexToBytes(base.sharedSecrets[0]);
  const t0 = scalarFromBytes(taggedHash("BIP0352/SharedSecret", secret, serUint32(0)));
  const t1 = scalarFromBytes(taggedHash("BIP0352/SharedSecret", secret, serUint32(1)));
  const n = BigInt("0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141"); // secp256k1 group order
  const delta = (((t0 - t1) % n) + n) % n;
  const crafted = spend.add(Point.BASE.multiply(delta));
  const second = { address: encodeSilentPaymentAddress(scan, crafted, "sp"), count: 1 };
  const result = createSilentPaymentOutputs(vins, [recipient, second], { hrp: "sp" });
  assert.equal(result.outputs.length, 2, "both requested outputs must be returned");
  assert.equal(result.outputs[1], result.outputs[0], "the crafted outputs coincide");
  assert.equal(result.outputs[0], base.outputs[0], "the first output is untouched");
});

test("P2SH commitment is checked with or without a witness; legacy P2SH stays ineligible", () => {
  const hash160Hex = (bytes) => bytesToHex(hash160(bytes));
  const key = hexToBytes("03ad1d8e89212f0b92c74d23bb710c00662ad1470198ac48c43f7d6f93a2a26873");
  // BIP143's P2SH-P2WPKH worked example redeem script.
  const redeem = hexToBytes("001479091972186c449eb1ded22b78e40d009bdf0089");
  const base = {
    txid: "11".repeat(32),
    vout: 0,
    scriptSig: "16" + bytesToHex(redeem),
    txinwitness: "02" + "47" + "00".repeat(71) + "21" + bytesToHex(key),
    prevout: "a914" + hash160Hex(redeem) + "87",
  };
  // The BIP143 vector still returns the key, and a consistent P2SH-P2WSH
  // spend (BIP143's redeem 0020a16b…cb54) is still ineligible.
  assert.equal(bytesToHex(extractInputPubKey(base).point.toBytes(true)), bytesToHex(key));
  const p2wshRedeem = hexToBytes("0020a16b5755f7f6f96dbd65f5f0d6ab9418b89af4b1f14a1bb8a09062c35f0dcb54");
  assert.equal(extractInputPubKey({ ...base, scriptSig: "22" + bytesToHex(p2wshRedeem), prevout: "a914" + hash160Hex(p2wshRedeem) + "87" }), null);
  // A pasted vin with no witness and one mangled field must be refused, not
  // silently dropped from the sender's key sum while the chain counts it.
  const noWitness = { ...base, txinwitness: "" };
  assert.throws(() => extractInputPubKey({ ...noWitness, prevout: "a914" + "00".repeat(20) + "87" }), /redeem script its prevout commits to/);
  assert.throws(() => extractInputPubKey({ ...noWitness, scriptSig: bytesToHex(redeem) }), /redeem script its prevout commits to/);
  assert.throws(() => eligibleInputKeys([{ ...noWitness, prevout: "a914" + "00".repeat(20) + "87" }]), /redeem script its prevout commits to/);
  // A legacy P2SH 1-of-1 multisig spend: consistent, ineligible, no witness.
  const multisigKey = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
  const multisigRedeem = hexToBytes("5121" + multisigKey + "51ae");
  const multisig = {
    txid: "33".repeat(32),
    vout: 0,
    scriptSig: "00" + "47" + "30" + "44" + "00".repeat(69) + "25" + bytesToHex(multisigRedeem),
    txinwitness: "",
    prevout: "a914" + hash160Hex(multisigRedeem) + "87",
  };
  assert.equal(extractInputPubKey(multisig), null);
  // The same spend carrying a witness is consensus-invalid (WITNESS_UNEXPECTED).
  assert.throws(() => extractInputPubKey({ ...multisig, txinwitness: "0140" + "5a".repeat(64) }), /redeem script its prevout commits to/);
  // A mistyped prevout, and a non-push opcode in front of the redeem push.
  assert.throws(() => extractInputPubKey({ ...multisig, prevout: "a914" + "00".repeat(20) + "87" }), /redeem script its prevout commits to/);
  assert.throws(() => extractInputPubKey({ ...multisig, scriptSig: "76" + multisig.scriptSig }), /redeem script its prevout commits to/);
});

test("a P2PKH input reveals its key or is refused", () => {
  const hash160Hex = (bytes) => bytesToHex(hash160(bytes));
  const compressed = hexToBytes("03ad1d8e89212f0b92c74d23bb710c00662ad1470198ac48c43f7d6f93a2a26873");
  // The secp256k1 generator point in uncompressed form (published constant).
  const uncompressed = hexToBytes("0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8");
  const scriptSigFor = (keyBytes) => "47" + "30" + "44" + "00".repeat(69) + bytesToHex(Uint8Array.of(keyBytes.length)) + bytesToHex(keyBytes);
  const vinFor = (keyBytes) => ({
    txid: "44".repeat(32),
    vout: 0,
    scriptSig: scriptSigFor(keyBytes),
    txinwitness: "",
    prevout: "76a914" + hash160Hex(keyBytes) + "88ac",
  });
  // A compressed key hashing to the key hash is eligible, as before.
  assert.equal(bytesToHex(extractInputPubKey(vinFor(compressed)).point.toBytes(true)), bytesToHex(compressed));
  // An uncompressed key is consistent but ineligible under BIP-352.
  assert.equal(extractInputPubKey(vinFor(uncompressed)), null);
  // A scriptSig holding a key that does not hash to the prevout's key hash
  // is mangled paste: skipping the input would silently drop it from the
  // key sum while the chain counts it.
  assert.throws(() => extractInputPubKey({ ...vinFor(uncompressed), scriptSig: scriptSigFor(compressed) }), /does not contain the key/);
});

test("a P2TR input with no witness is refused, not skipped", () => {
  const vin = { txid: "55".repeat(32), vout: 0, scriptSig: "", txinwitness: "", prevout: "5120" + "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798" };
  assert.throws(() => extractInputPubKey(vin), /P2TR input has no witness/);
  assert.throws(() => eligibleInputKeys([vin]), /P2TR input has no witness/);
  // With a key-path signature the same input is eligible.
  assert.equal(extractInputPubKey({ ...vin, txinwitness: "0140" + "5a".repeat(64) }).isTaproot, true);
});

test("a large legacy P2SH redeem pushed with OP_PUSHDATA1/2/4 is read little-endian and stays ineligible", () => {
  const key = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
  // 1-of-8 multisig: OP_1 <8 x 33-byte key> OP_8 OP_CHECKMULTISIG, 275 bytes.
  const redeem = hexToBytes("51" + ("21" + key).repeat(8) + "58ae");
  assert.equal(redeem.length, 275);
  const prevout = "a914" + bytesToHex(hash160(redeem)) + "87";
  const sig = "47" + "30" + "44" + "00".repeat(69);
  const vin = (push) => ({ txid: "66".repeat(32), vout: 0, scriptSig: "00" + sig + push + bytesToHex(redeem), txinwitness: "", prevout });
  // 275 = 0x0113: OP_PUSHDATA2 13 01, OP_PUSHDATA4 13 01 00 00.
  assert.equal(extractInputPubKey(vin("4d1301")), null);
  assert.equal(extractInputPubKey(vin("4e13010000")), null);
  // The big-endian reading (0x1301 = 4865) would overrun; so does a length one too long.
  assert.throws(() => extractInputPubKey(vin("4d1401")), /redeem script its prevout commits to/);
  // A 37-byte redeem pushed with OP_PUSHDATA1 is read the same way.
  const small = hexToBytes("5121" + key + "51ae");
  assert.equal(extractInputPubKey({ txid: "66".repeat(32), vout: 1, scriptSig: "00" + sig + "4c25" + bytesToHex(small), txinwitness: "", prevout: "a914" + bytesToHex(hash160(small)) + "87" }), null);
});

test("an unsigned input carrying its private key sends exactly like its signed form", () => {
  // A sender builds the outputs before signing, so its inputs have no
  // scriptSig or witness: eligibility and the key come from the prevout
  // script type and the scalar, and must agree with the later signed spend.
  const scalar = hexToBytes("11".repeat(32));
  const pub = secp256k1.getPublicKey(scalar, true);
  const keyHash = bytesToHex(hash160(pub));
  const tweaked = taprootOutputPrivateKey(scalar);
  const recipient = vectors[0].receiving[0].expected.addresses[0];
  const sigPush = "47" + "30" + "44" + "00".repeat(69);
  const keyPush = "21" + bytesToHex(pub);
  const sigWitness = "02" + "47" + "00".repeat(71) + keyPush;
  const cases = [
    ["P2PKH", "76a914" + keyHash + "88ac", sigPush + keyPush, "", scalar],
    ["P2WPKH", "0014" + keyHash, "", sigWitness, scalar],
    ["P2SH-P2WPKH", "a914" + bytesToHex(hash160(hexToBytes("0014" + keyHash))) + "87", "16" + "0014" + keyHash, sigWitness, scalar],
    ["P2TR", "5120" + bytesToHex(secp256k1.getPublicKey(tweaked, true).slice(1)), "", "01" + "40" + "5a".repeat(64), tweaked],
  ];
  for (const [name, prevout, scriptSig, txinwitness, key] of cases) {
    const base = { txid: "66".repeat(32), vout: 0, prevout };
    const recipients = [{ address: recipient, count: 1 }];
    const unsigned = createSilentPaymentOutputs([{ ...base, scriptSig: "", txinwitness: "", private_key: key }], recipients, { hrp: "sp" });
    const signed = createSilentPaymentOutputs([{ ...base, scriptSig, txinwitness, private_key: key }], recipients, { hrp: "sp" });
    assert.equal(unsigned.outputs.length, 1, name);
    assert.deepEqual(unsigned, signed, name);
  }
});

test("an unsigned input whose private key does not produce its prevout is refused", () => {
  const scalar = hexToBytes("11".repeat(32));
  const wrong = hexToBytes("22".repeat(32));
  const pub = secp256k1.getPublicKey(scalar, true);
  const keyHash = bytesToHex(hash160(pub));
  const tweaked = taprootOutputPrivateKey(scalar);
  const recipient = vectors[0].receiving[0].expected.addresses[0];
  const prevouts = [
    "76a914" + keyHash + "88ac",
    "0014" + keyHash,
    "a914" + bytesToHex(hash160(hexToBytes("0014" + keyHash))) + "87",
    "5120" + bytesToHex(secp256k1.getPublicKey(tweaked, true).slice(1)),
  ];
  for (const prevout of prevouts) {
    const vin = { txid: "77".repeat(32), vout: 0, scriptSig: "", txinwitness: "", prevout, private_key: wrong };
    assert.throws(() => createSilentPaymentOutputs([vin], [{ address: recipient, count: 1 }], { hrp: "sp" }), /does not match its eligible input public key/);
  }
});

test("an unsigned P2WSH input is skipped, and an unsigned input without its key is still refused", () => {
  const scalar = hexToBytes("11".repeat(32));
  const pub = secp256k1.getPublicKey(scalar, true);
  const recipient = vectors[0].receiving[0].expected.addresses[0];
  // P2WSH is not an eligible type: even carrying a key, the input is skipped.
  const p2wsh = { txid: "88".repeat(32), vout: 0, scriptSig: "", txinwitness: "", prevout: "0020" + "ab".repeat(32), private_key: scalar };
  const skipped = createSilentPaymentOutputs([p2wsh], [{ address: recipient, count: 1 }], { hrp: "sp" });
  assert.deepEqual(skipped.outputs, []);
  assert.deepEqual(skipped.inputPubKeys, []);
  // Without a private key an unsigned P2WPKH input keeps the #1018 refusal:
  // there is no witness key to check against the prevout's key hash.
  const p2wpkh = { txid: "99".repeat(32), vout: 0, scriptSig: "", txinwitness: "", prevout: "0014" + bytesToHex(hash160(pub)) };
  assert.throws(() => eligibleInputKeys([p2wpkh]), /witness key does not hash/);
  assert.throws(() => createSilentPaymentOutputs([p2wpkh], [{ address: recipient, count: 1 }], { hrp: "sp" }), /witness key does not hash/);
});

test("unsigned uncompressed-key inputs stay ineligible, and a witness array counts as spend data", () => {
  const scalar = hexToBytes("0000000000000000000000000000000000000000000000000000000000000001");
  const uncompressed = hexToBytes("0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8");
  const compressed = hexToBytes("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
  const unsigned = (prevout) => ({ txid: "77".repeat(32), vout: 0, scriptSig: "", txinwitness: "", prevout, private_key: bytesToHex(scalar) });
  // Paying the uncompressed key: consistent, ineligible (skipped), like the signed form.
  assert.deepEqual(eligibleInputKeys([unsigned("76a914" + bytesToHex(hash160(uncompressed)) + "88ac")]).pubkeys, []);
  assert.deepEqual(eligibleInputKeys([unsigned("0014" + bytesToHex(hash160(uncompressed)))]).pubkeys, []);
  // A key hash of neither form is still refused.
  assert.throws(() => eligibleInputKeys([unsigned("76a914" + "00".repeat(20) + "88ac")]), /does not match its eligible input public key/);
  // A vin given in the witness-array form is spend data: a mismatched
  // witness key is refused rather than replaced by the private key's.
  const p2wpkh = { ...unsigned("0014" + bytesToHex(hash160(compressed))), witness: [hexToBytes("47" + "00".repeat(71)), hexToBytes("03ad1d8e89212f0b92c74d23bb710c00662ad1470198ac48c43f7d6f93a2a26873")] };
  assert.throws(() => eligibleInputKeys([p2wpkh]), /witness key does not hash/);
  assert.equal(eligibleInputKeys([{ ...p2wpkh, witness: [hexToBytes("47" + "00".repeat(71)), compressed] }]).pubkeys.length, 1);
});

test("unsigned P2SH: an uncompressed-key P2SH-P2WPKH match is skipped, other P2SH is refused until its scriptSig is pasted", () => {
  const scalar = "0000000000000000000000000000000000000000000000000000000000000001";
  const uncompressed = hexToBytes("0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8");
  const wrapped = (key) => { const redeem = hexToBytes("0014" + bytesToHex(hash160(key))); return "a914" + bytesToHex(hash160(redeem)) + "87"; };
  const unsigned = (prevout, extra = {}) => ({ txid: "88".repeat(32), vout: 0, scriptSig: "", txinwitness: "", prevout, private_key: scalar, ...extra });
  assert.deepEqual(eligibleInputKeys([unsigned(wrapped(uncompressed))]).pubkeys, []);
  // P2SH-P2WSH: refused while unsigned; with its redeem push pasted it is skipped.
  const p2wshRedeem = hexToBytes("0020a16b5755f7f6f96dbd65f5f0d6ab9418b89af4b1f14a1bb8a09062c35f0dcb54");
  const p2wshPrevout = "a914" + bytesToHex(hash160(p2wshRedeem)) + "87";
  assert.throws(() => eligibleInputKeys([unsigned(p2wshPrevout)]), /does not match its eligible input public key/);
  assert.deepEqual(eligibleInputKeys([unsigned(p2wshPrevout, { scriptSig: "22" + bytesToHex(p2wshRedeem) })]).pubkeys, []);
  // An empty witness array next to hex witness data is spend data, not unsigned.
  const keyhashVin = { txid: "88".repeat(32), vout: 1, scriptSig: "", witness: [], txinwitness: "02" + "47" + "00".repeat(71) + "21" + "03ad1d8e89212f0b92c74d23bb710c00662ad1470198ac48c43f7d6f93a2a26873", prevout: "001479091972186c449eb1ded22b78e40d009bdf0089" };
  assert.equal(vinHasSpendData(keyhashVin), true);
});

test("a witness array of hex strings is read, and an empty array does not hide txinwitness", () => {
  const key = "03ad1d8e89212f0b92c74d23bb710c00662ad1470198ac48c43f7d6f93a2a26873";
  const prevout = "001479091972186c449eb1ded22b78e40d009bdf0089";
  const sig = "00".repeat(71);
  // Hex-string items are spend data and are checked, not dropped.
  assert.equal(eligibleInputKeys([{ txid: "99".repeat(32), vout: 0, scriptSig: "", witness: [sig, key], prevout }]).pubkeys.length, 1);
  assert.throws(() => eligibleInputKeys([{ txid: "99".repeat(32), vout: 0, scriptSig: "", witness: [sig, "02" + key.slice(2)], prevout, private_key: "00".repeat(31) + "01" }]), /witness key does not hash/);
  // An empty witness array next to hex witness data uses the hex data.
  const vin = { txid: "99".repeat(32), vout: 1, scriptSig: "", witness: [], txinwitness: "02" + "47" + sig + "21" + key, prevout };
  assert.equal(bytesToHex(extractInputPubKey(vin).point.toBytes(true)), key);
  assert.equal(eligibleInputKeys([vin]).pubkeys.length, 1);
});

test("unsigned hybrid-key inputs are skipped like their uncompressed form", () => {
  // SEC1 hybrid encoding: the uncompressed body under 0x06 (even y) or 0x07
  // (odd y). G is a published constant with even y; -G (scalar n-1, n
  // published) shares its x with the odd-y prefix.
  const scalar = "0000000000000000000000000000000000000000000000000000000000000001";
  const negScalar = "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140";
  const g = secp256k1.getPublicKey(hexToBytes(scalar), true);
  const negG = secp256k1.getPublicKey(hexToBytes(negScalar), true);
  assert.equal(bytesToHex(g), "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
  assert.equal(bytesToHex(negG), "0379be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
  const hybrid = hexToBytes("06" + "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8");
  const negHybrid = Uint8Array.from(secp256k1.Point.fromBytes(negG).toBytes(false));
  negHybrid[0] = 0x07;
  const wrapped = (key) => { const redeem = hexToBytes("0014" + bytesToHex(hash160(key))); return "a914" + bytesToHex(hash160(redeem)) + "87"; };
  const unsigned = (prevout, key = scalar) => ({ txid: "77".repeat(32), vout: 0, scriptSig: "", txinwitness: "", prevout, private_key: key });
  // The signed form (scriptSig pushing the hybrid key) is skipped, so the
  // unsigned form must be too: consistent but ineligible under BIP-352.
  assert.equal(extractInputPubKey({ txid: "77".repeat(32), vout: 0, scriptSig: "47" + "30" + "44" + "00".repeat(69) + "41" + bytesToHex(hybrid), txinwitness: "", prevout: "76a914" + bytesToHex(hash160(hybrid)) + "88ac" }), null);
  assert.deepEqual(eligibleInputKeys([unsigned("76a914" + bytesToHex(hash160(hybrid)) + "88ac")]).pubkeys, []);
  assert.deepEqual(eligibleInputKeys([unsigned("0014" + bytesToHex(hash160(hybrid)))]).pubkeys, []);
  assert.deepEqual(eligibleInputKeys([unsigned(wrapped(hybrid))]).pubkeys, []);
  assert.deepEqual(eligibleInputKeys([unsigned("76a914" + bytesToHex(hash160(negHybrid)) + "88ac", negScalar)]).pubkeys, []);
  // A key hash matching no encoding of the scalar's key is still refused.
  assert.throws(() => eligibleInputKeys([unsigned("76a914" + "00".repeat(20) + "88ac")]), /does not match its eligible input public key/);
  assert.throws(() => eligibleInputKeys([unsigned("0014" + "00".repeat(20))]), /does not match its eligible input public key/);
  assert.throws(() => eligibleInputKeys([unsigned(wrapped(hexToBytes("02" + "00".repeat(32))))]), /does not match its eligible input public key/);
});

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
  map.push({ type: 0x06, keyData: missing.key, value: new Uint8Array() });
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
    [0x14, new Uint8Array(64)],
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

test("BIP-375: an all-zero DLEQ proof on a keyless ineligible input listing a key is refused", () => {
  const result = checkSilentPaymentPsbt(r31KeylessIneligiblePsbt(true));
  assert.equal(result.overall, "fail", JSON.stringify(result.problems));
  assert.ok(
    result.problems.some((problem) => problem.code === "invalid-dleq-proof" && problem.input === 0),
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
  listedFields.push(r30Field(0x16, r30U32(0), R30Point.BASE.toBytes(true).slice(1)));
  const result = checkSilentPaymentPsbt(r32KeylessIneligiblePsbt(listedFields));
  assert.equal(result.overall, "fail", JSON.stringify(result.problems));
  assert.ok(
    result.problems.some((problem) => problem.code === "invalid-dleq-proof" && problem.input === 0),
    JSON.stringify(result.problems),
  );
});

test("BIP-375: a malformed listed key fails a keyless input's share", () => {
  const malformedKey = r30Concat(Uint8Array.of(0x05), new Uint8Array(32));
  const listedFields = [r30Field(0x06, r30U32(0), malformedKey)];
  const result = checkSilentPaymentPsbt(r32KeylessIneligiblePsbt(listedFields));
  assert.equal(result.overall, "fail", JSON.stringify(result.problems));
  assert.ok(
    result.problems.some((problem) => problem.code === "invalid-dleq-proof" && problem.input === 0),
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
  assert.equal(result.overall, "fail", JSON.stringify(result.problems));
  assert.ok(
    result.problems.some((problem) => problem.code === "invalid-dleq-proof" && problem.input === 0),
    JSON.stringify(result.problems),
  );
});

test("BIP-375: compressed and uncompressed encodings of one listed key count once", () => {
  // r32ListedKeyFields(20) lists G compressed plus nineteen other keys; the
  // 65-byte G encoding must not push the distinct count past twenty keys.
  const listedFields = [...r32ListedKeyFields(20), r33ListedG];
  const result = checkSilentPaymentPsbt(r32KeylessIneligiblePsbt(listedFields));
  assert.equal(result.overall, "fail", JSON.stringify(result.problems));
  assert.ok(
    result.problems.some((problem) => problem.code === "invalid-dleq-proof" && problem.input === 0),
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
    result.problems.some((problem) => problem.code === "invalid-dleq-proof" && problem.input === 0),
    JSON.stringify(result.problems),
  );
});

test("BIP-375: a missing proof is not an invalid proof", () => {
  const malformedKey = r30Concat(Uint8Array.of(0x04), new Uint8Array(39));
  const result = checkSilentPaymentPsbt(
    r33KeylessIneligiblePsbt([r30Field(0x06, r30U32(0), malformedKey)], null),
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
