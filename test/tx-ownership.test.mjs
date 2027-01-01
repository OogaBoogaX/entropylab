import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { p2wpkh, NETWORK, OutScript, Address } from "@scure/btc-signer";
import { HDKey } from "@scure/bip32";
import { mnemonicToSeedSync } from "@scure/bip39";
import { parseRawTx, extractEcdsaSignatures, containsOrdEnvelope, inscriptionHints, isPsbtMagic, scriptPushes, serializeTx } from "../src/js/tx.js";
import { indexHdKey, matchOwnership, addressFromPubkey, OWNERSHIP_GAP } from "../src/js/ownership.js";

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const app = readFileSync(join(root, "src/js/app.js"), "utf8");
const template = readFileSync(join(root, "src/index.html"), "utf8");
const shell = readFileSync(join(root, "src/shell.html"), "utf8");

const concat = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let i = 0;
  for (const p of parts) { out.set(p, i); i += p.length; }
  return out;
};
const u32 = (n) => {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n >>> 0, true);
  return b;
};
const u64 = (n) => {
  const b = new Uint8Array(8);
  let v = BigInt(n);
  for (let i = 0; i < 8; i++) { b[i] = Number(v & 255n); v >>= 8n; }
  return b;
};
const varint = (n) => n < 253 ? Uint8Array.of(n) : Uint8Array.of(253, n & 255, n >> 8);
const slice = (bytes) => concat(varint(bytes.length), bytes);
const push = (bytes) => bytes.length <= 75 ? concat(Uint8Array.of(bytes.length), bytes) : concat(Uint8Array.of(0x4c, bytes.length), bytes);

const MNEMONIC = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const seed = mnemonicToSeedSync(MNEMONIC, "");
const hd = HDKey.fromMasterSeed(seed);

test("BIP-84 test vector receive 0 is labeled receive", () => {
  const map = indexHdKey(hd, "mainnet", { gap: 5, accounts: 1 });
  const node = hd.derive("m/84'/0'/0'/0/0");
  const address = addressFromPubkey("p2wpkh", node.publicKey, "mainnet");
  assert.equal(address, "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu");
  const hit = matchOwnership(map, address);
  assert.equal(hit.state, "ours");
  assert.equal(hit.role, "receive");
  assert.equal(hit.path, "m/84h/0h/0h/0/0");
});

test("BIP-84 first change address is labeled change", () => {
  const map = indexHdKey(hd, "mainnet", { gap: 5, accounts: 1 });
  const node = hd.derive("m/84'/0'/0'/1/0");
  const address = addressFromPubkey("p2wpkh", node.publicKey, "mainnet");
  assert.equal(address, "bc1q8c6fshw2dlwun7ekn9qwf37cu2rn755upcp6el");
  const hit = matchOwnership(map, address);
  assert.equal(hit.state, "ours");
  assert.equal(hit.role, "change");
});

test("an unrelated address is external when a session key is loaded", () => {
  const map = indexHdKey(hd, "mainnet", { gap: 2, accounts: 1 });
  const hit = matchOwnership(map, "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4");
  assert.equal(hit.state, "external");
});

test("no session key does not claim an output is foreign", () => {
  assert.equal(matchOwnership(new Map(), "bc1qcr8te4kr609gcawutmrqneffrxdt543n5s7zkt").state, "no-session");
});

test("parseRawTx reads a segwit one-in one-out transaction", () => {
  const der = Uint8Array.of(
    0x30, 0x44,
    0x02, 0x20, ...new Uint8Array(31).fill(0), 1,
    0x02, 0x20, ...new Uint8Array(31).fill(0), 1,
    0x01,
  );
  const pubkey = Uint8Array.of(2, ...new Uint8Array(32).fill(3));
  const spk = concat(Uint8Array.of(0, 20), new Uint8Array(20).fill(9));
  const tx = concat(
    u32(2),
    Uint8Array.of(0x00, 0x01),
    Uint8Array.of(1),
    new Uint8Array(32), u32(0), slice(new Uint8Array()), u32(0xfffffffd),
    Uint8Array.of(1),
    u64(1000), slice(spk),
    varint(2), slice(der), slice(pubkey),
    u32(0),
  );
  const parsed = parseRawTx(tx);
  assert.equal(parsed.segwit, true);
  assert.equal(parsed.inputs.length, 1);
  assert.equal(parsed.outputs.length, 1);
  assert.equal(parsed.outputs[0].amount, 1000n);
  assert.equal(parsed.inputs[0].sequence, 0xfffffffd);
  const sigs = extractEcdsaSignatures(parsed);
  assert.equal(sigs.length, 1);
  assert.equal(sigs[0].sighash, 1);
  assert.equal(sigs[0].pubkey.length, 33);
});

test("a bare DER signature with no sighash byte reports an unknown sighash", () => {
  const der = Uint8Array.of(
    0x30, 0x44,
    0x02, 0x20, ...new Uint8Array(31).fill(0), 1,
    0x02, 0x20, ...new Uint8Array(31).fill(0), 1,
  );
  const sigs = extractEcdsaSignatures({ inputs: [{ scriptSig: new Uint8Array(), witness: [der, Uint8Array.of(2, ...new Uint8Array(32).fill(3))] }] });
  assert.equal(sigs.length, 1);
  assert.equal(sigs[0].sighash, null, "no sighash byte present, so none may be reported");
  assert.deepEqual([...sigs[0].der], [...der], "the whole item is DER when no sighash byte trails it");
});

test("serializeTx writes wire bytes at every count and script size boundary", () => {
  const size = (n) => {
    if (n < 253) return Uint8Array.of(n);
    if (n <= 65535) {
      return concat(Uint8Array.of(0xfd), Uint8Array.of(n & 255, (n >>> 8) & 255));
    }
    return concat(Uint8Array.of(0xfe), u32(n));
  };
  const expectedBytes = (tx) => concat(
    u32(tx.version),
    size(tx.inputs.length),
    ...tx.inputs.map((input) => concat(
      input.txid,
      u32(input.vout),
      size(input.scriptSig.length),
      input.scriptSig,
      u32(input.sequence),
    )),
    size(tx.outputs.length),
    ...tx.outputs.map((output) => concat(
      u64(output.amount),
      size(output.script.length),
      output.script,
    )),
    u32(tx.locktime),
  );

  const cases = [0, 252, 253, 300, 65535, 65536].map((scriptLength, index) => {
    const script = new Uint8Array(scriptLength).fill(0x6a);
    return {
      label: `script size ${scriptLength}`,
      tx: {
        version: 2,
        inputs: [{
          txid: new Uint8Array(32).fill(index + 1),
          vout: index + 1,
          scriptSig: script,
          sequence: 0xfffffffd,
        }],
        outputs: [{ amount: 1000n + BigInt(index), script }],
        locktime: 500000,
      },
    };
  });

  for (const count of [252, 253]) {
    const empty = new Uint8Array();
    const txid = new Uint8Array(32).fill(0x42);
    cases.push({
      label: `${count} inputs`,
      tx: {
        version: 2,
        inputs: Array.from({ length: count }, (_, vout) => ({
          txid,
          vout,
          scriptSig: empty,
          sequence: 0xfffffffd,
        })),
        outputs: [{ amount: BigInt(count), script: empty }],
        locktime: 500000,
      },
    });
    cases.push({
      label: `${count} outputs`,
      tx: {
        version: 2,
        inputs: [{ txid, vout: count, scriptSig: empty, sequence: 0xfffffffd }],
        outputs: Array.from({ length: count }, (_, index) => ({
          amount: BigInt(index + 1) * 1000n,
          script: empty,
        })),
        locktime: 500000,
      },
    });
  }

  for (const { label, tx } of cases) {
    const expected = expectedBytes(tx);
    const actual = serializeTx(tx);
    assert.ok(
      Buffer.from(actual).equals(Buffer.from(expected)),
      `${label}: serializeTx wire bytes`,
    );

    const parsed = parseRawTx(expected);
    assert.equal(parsed.inputs.length, tx.inputs.length, `${label}: parsed input count`);
    assert.equal(parsed.outputs.length, tx.outputs.length, `${label}: parsed output count`);
    for (let i = 0; i < tx.inputs.length; i++) {
      assert.ok(
        Buffer.from(parsed.inputs[i].scriptSig).equals(Buffer.from(tx.inputs[i].scriptSig)),
        `${label}: parsed input script ${i}`,
      );
    }
    for (let i = 0; i < tx.outputs.length; i++) {
      assert.ok(
        Buffer.from(parsed.outputs[i].script).equals(Buffer.from(tx.outputs[i].script)),
        `${label}: parsed output script ${i}`,
      );
    }
  }
});

test("parseRawTx accepts exact limits and refuses over-limit or non-byte input", () => {
  const size = (n) => {
    if (n < 253) return Uint8Array.of(n);
    if (n <= 65535) {
      return concat(Uint8Array.of(0xfd), Uint8Array.of(n & 255, (n >>> 8) & 255));
    }
    return concat(Uint8Array.of(0xfe), u32(n));
  };

  const emptyTransaction = (inputCount, outputCount) => {
    const inputCountBytes = size(inputCount);
    const outputCountBytes = size(outputCount);
    // Empty scripts make each input 41 bytes and each output 9 bytes.
    const bytes = new Uint8Array(
      4 + inputCountBytes.length + inputCount * 41
        + outputCountBytes.length + outputCount * 9 + 4,
    );
    const view = new DataView(bytes.buffer);
    view.setUint32(0, 2, true);
    let at = 4;
    bytes.set(inputCountBytes, at);
    at += inputCountBytes.length;
    for (let i = 0; i < inputCount; i++) {
      view.setUint32(at + 32, i, true);
      view.setUint32(at + 37, 0xfffffffd, true);
      at += 41;
    }
    bytes.set(outputCountBytes, at);
    at += outputCountBytes.length;
    at += outputCount * 9;
    view.setUint32(at, 500000, true);
    return bytes;
  };

  const inputsAtLimit = emptyTransaction(100000, 1);
  const inputsOverLimit = emptyTransaction(100001, 1);
  assert.equal(
    parseRawTx(inputsAtLimit).inputs.length,
    100000,
    "100,000 inputs are accepted",
  );
  assert.throws(
    () => parseRawTx(inputsOverLimit),
    Error,
    "100,001 inputs are refused",
  );

  const outputsAtLimit = emptyTransaction(1, 100000);
  const outputsOverLimit = emptyTransaction(1, 100001);
  assert.equal(
    parseRawTx(outputsAtLimit).outputs.length,
    100000,
    "100,000 outputs are accepted",
  );
  assert.throws(
    () => parseRawTx(outputsOverLimit),
    Error,
    "100,001 outputs are refused",
  );

  const transactionOfSize = (targetLength) => {
    const oneInput = size(1);
    const fiveOutputs = size(5);
    const millionSize = size(1000000);
    const fixedLength = 4 + oneInput.length + 41 + fiveOutputs.length + 4;
    const largeOutputLength = 8 + millionSize.length + 1000000;
    const fifthSpace = targetLength - fixedLength - 4 * largeOutputLength - 8;
    const fifthLength = fifthSpace - size(fifthSpace).length;
    const fifthSize = size(fifthLength);
    const bytes = new Uint8Array(targetLength);
    const view = new DataView(bytes.buffer);
    let at = 0;

    view.setUint32(at, 2, true);
    at += 4;
    bytes.set(oneInput, at);
    at += oneInput.length;
    view.setUint32(at + 32, 7, true);
    view.setUint32(at + 37, 0xfffffffd, true);
    at += 41;
    bytes.set(fiveOutputs, at);
    at += fiveOutputs.length;

    for (let i = 0; i < 4; i++) {
      bytes.set(u64(i + 1), at);
      at += 8;
      bytes.set(millionSize, at);
      at += millionSize.length;
      bytes.fill(0x6a, at, at + 1000000);
      at += 1000000;
    }
    bytes.set(u64(5), at);
    at += 8;
    bytes.set(fifthSize, at);
    at += fifthSize.length;
    bytes.fill(0x6a, at, at + fifthLength);
    at += fifthLength;
    view.setUint32(at, 500000, true);
    return bytes;
  };

  const atSizeLimit = transactionOfSize(5000000);
  const overSizeLimit = transactionOfSize(5000001);
  assert.equal(atSizeLimit.length, 5000000, "the exact-limit transaction is 5,000,000 bytes");
  assert.equal(overSizeLimit.length, 5000001, "the over-limit transaction is 5,000,001 bytes");
  const parsedAtSizeLimit = parseRawTx(atSizeLimit);
  assert.equal(parsedAtSizeLimit.outputs.length, 5, "a 5,000,000-byte transaction is accepted");
  assert.equal(
    parsedAtSizeLimit.outputs[4].script.length,
    999884,
    "the fifth script fills the exact-limit transaction",
  );
  assert.throws(
    () => parseRawTx(overSizeLimit),
    Error,
    "a 5,000,001-byte transaction is refused",
  );

  const correctBytes = emptyTransaction(1, 1);
  const plainArray = Array.from(correctBytes);
  assert.throws(
    () => parseRawTx(plainArray),
    Error,
    "a plain array of transaction bytes is refused",
  );
  assert.equal(
    parseRawTx(correctBytes).inputs.length,
    1,
    "the same bytes as a Uint8Array are accepted",
  );
});

test("trailing bytes are rejected", () => {
  const spk = concat(Uint8Array.of(0x51));
  const tx = concat(
    u32(1),
    Uint8Array.of(1),
    new Uint8Array(32), u32(0), slice(new Uint8Array()), u32(0xffffffff),
    Uint8Array.of(1),
    u64(1), slice(spk),
    u32(0),
    Uint8Array.of(0xff),
  );
  assert.throws(() => parseRawTx(tx), /trailing/);
});

test("PSBT magic is detected", () => {
  assert.equal(isPsbtMagic(Uint8Array.of(0x70, 0x73, 0x62, 0x74, 0xff, 1)), true);
  assert.equal(isPsbtMagic(Uint8Array.of(2, 0, 0, 0, 0)), false);
});

test("inscription envelope in witness is flagged", () => {
  const envelope = concat(
    Uint8Array.of(0x00, 0x63),
    push(new TextEncoder().encode("ord")),
    push(Uint8Array.of(1)),
    push(new TextEncoder().encode("text/plain")),
    Uint8Array.of(0x00),
    push(new TextEncoder().encode("hi")),
    Uint8Array.of(0x68),
  );
  const spk = concat(Uint8Array.of(0x51));
  const tx = concat(
    u32(2),
    Uint8Array.of(0x00, 0x01),
    Uint8Array.of(1),
    new Uint8Array(32), u32(0), slice(new Uint8Array()), u32(0xffffffff),
    Uint8Array.of(1),
    u64(1), slice(spk),
    varint(3), slice(new Uint8Array(64)), slice(envelope), slice(new Uint8Array(33).fill(0xc0)),
    u32(0),
  );
  const parsed = parseRawTx(tx);
  const hints = inscriptionHints(parsed);
  assert.equal(hints.length, 1);
  assert.equal(hints[0].input, 0);
});

test("scriptPushes reads a P2PKH scriptSig", () => {
  const der = Uint8Array.of(0x30, 0x03, 0x02, 0x01, 0x01, 0x01);
  const pk = Uint8Array.of(2, ...new Uint8Array(32).fill(1));
  const script = concat(push(der), push(pk));
  const pushes = scriptPushes(script);
  assert.equal(pushes.length, 2);
  assert.equal(pushes[1].length, 33);
});

test("scriptPushes handles PUSHDATA4 and surfaces no phantom signatures (audit #365)", () => {
  // An 80-byte PUSHDATA4 payload whose interior opens with a DER-looking
  // 9-byte sequence: a scanner without PUSHDATA4 support walks inside the
  // push and reports those interior bytes as a signature push.
  const derLookalike = Uint8Array.of(0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x01);
  const payload = concat(Uint8Array.of(0x09), derLookalike, new Uint8Array(70).fill(0x42));
  const script = concat(Uint8Array.of(0x4e), u32(payload.length), payload);
  const pushes = scriptPushes(script);
  assert.equal(pushes.length, 1, "the PUSHDATA4 payload is one push");
  assert.deepEqual([...pushes[0]], [...payload]);
  // End to end: the interior DER-looking bytes are not a signature.
  const sigs = extractEcdsaSignatures({ inputs: [{ scriptSig: script, witness: [] }] });
  assert.equal(sigs.length, 0, "no phantom signature from inside a push");
  // A truncated PUSHDATA4 length or payload just stops the scan.
  assert.deepEqual(scriptPushes(Uint8Array.of(0x4e, 0x01, 0x00)), []);
  assert.deepEqual(scriptPushes(concat(Uint8Array.of(0x4e), u32(500), new Uint8Array(10))), []);
});

test("script push parsing reads every push form at its edges", () => {
  const tail = Uint8Array.of(0x01, 0xaa);
  const cases = [];
  const addDataCase = (label, prefix, length) => {
    const data = new Uint8Array(length).fill(0x05);
    cases.push({
      label,
      script: concat(prefix, data, tail),
      expected: [data, Uint8Array.of(0xaa)],
    });
  };

  addDataCase("direct push of 75 bytes", Uint8Array.of(0x4b), 75);
  cases.push({
    label: "OP_0 produces one empty push",
    script: concat(Uint8Array.of(0x00), tail),
    expected: [new Uint8Array(), Uint8Array.of(0xaa)],
  });
  addDataCase("PUSHDATA1 with 76 bytes", Uint8Array.of(0x4c, 76), 76);
  addDataCase("PUSHDATA1 with 255 bytes", Uint8Array.of(0x4c, 255), 255);
  addDataCase("PUSHDATA2 with 256 bytes", Uint8Array.of(0x4d, 0x00, 0x01), 256);
  addDataCase("PUSHDATA2 with 300 bytes", Uint8Array.of(0x4d, 0x2c, 0x01), 300);
  addDataCase(
    "PUSHDATA4 with 65536 bytes",
    Uint8Array.of(0x4e, 0x00, 0x00, 0x01, 0x00),
    65536,
  );
  addDataCase(
    "PUSHDATA4 with 65537 bytes",
    Uint8Array.of(0x4e, 0x01, 0x00, 0x01, 0x00),
    65537,
  );

  for (const { label, script, expected } of cases) {
    const pushes = scriptPushes(script);
    // Avoid deepEqual's huge diff when large pushes differ.
    assert.equal(pushes.length, expected.length, `${label}: number of pushes`);
    assert.deepEqual(
      pushes.map((p) => p.length),
      expected.map((p) => p.length),
      label,
    );
    for (let i = 0; i < pushes.length; i++) {
      assert.ok(
        Buffer.from(pushes[i]).equals(Buffer.from(expected[i])),
        `${label}: push ${i}`,
      );
    }
  }

  for (const opcode of [0x51, 0x76, 0xac]) {
    assert.deepEqual(
      scriptPushes(Uint8Array.of(opcode, 0x01, 0xaa)),
      [Uint8Array.of(0xaa)],
      `opcode ${opcode.toString(16)} pushes nothing`,
    );
  }

  const emptyPushCases = [
    ["PUSHDATA1 empty push at script end", Uint8Array.of(0x4c, 0x00)],
    ["PUSHDATA2 empty push at script end", Uint8Array.of(0x4d, 0x00, 0x00)],
    ["PUSHDATA4 empty push at script end", Uint8Array.of(0x4e, 0x00, 0x00, 0x00, 0x00)],
  ];
  for (const [label, script] of emptyPushCases) {
    assert.deepEqual(scriptPushes(script), [new Uint8Array()], label);
  }

  assert.deepEqual(
    scriptPushes(Uint8Array.of(0x01, 0xaa)),
    [Uint8Array.of(0xaa)],
    "direct push ending exactly at script end",
  );

  const nonByteValues = [
    ["null script", null],
    ["string script", "aa"],
    ["plain array script", [1, 170]],
  ];
  for (const [label, value] of nonByteValues) {
    assert.deepEqual(scriptPushes(value), [], label);
  }
});

test("script push parsing drops a truncated push but keeps earlier pushes", () => {
  const truncatedCases = [
    ["direct push with missing data", Uint8Array.of(0x05, 0xaa, 0xbb)],
    ["PUSHDATA1 without a length", Uint8Array.of(0x4c)],
    ["PUSHDATA1 with missing data", Uint8Array.of(0x4c, 0x03, 0xaa)],
    ["PUSHDATA2 with a truncated length", Uint8Array.of(0x4d, 0x01)],
    ["PUSHDATA2 with missing data", Uint8Array.of(0x4d, 0x03, 0x00, 0xaa)],
    ["PUSHDATA4 with a truncated length", Uint8Array.of(0x4e, 0x01, 0x00, 0x00)],
    ["PUSHDATA4 with missing data", Uint8Array.of(0x4e, 0x03, 0x00, 0x00, 0x00, 0xaa)],
  ];

  for (const [label, suffix] of truncatedCases) {
    const script = concat(Uint8Array.of(0x01, 0xbb), suffix);
    assert.deepEqual(scriptPushes(script), [Uint8Array.of(0xbb)], label);
  }
});

test("signature extraction checks the DER first byte and exact length", () => {
  const shortest = Uint8Array.of(0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x01);
  const longDer = concat(
    Uint8Array.of(0x30, 0x44, 0x02, 0x20),
    new Uint8Array(32).fill(0x11),
    Uint8Array.of(0x02, 0x20),
    new Uint8Array(32).fill(0x22),
  );
  const longWithSighash = concat(longDer, Uint8Array.of(0x01));
  const signaturesFor = (item) => extractEcdsaSignatures({
    inputs: [{ scriptSig: new Uint8Array(), witness: [item] }],
  });

  const accepted = [
    ["shortest signature with its sighash byte", shortest],
    ["71-byte signature with its sighash byte", longWithSighash],
    ["70-byte signature without a sighash byte", longDer],
  ];
  for (const [label, item] of accepted) {
    const result = signaturesFor(item);
    assert.strictEqual(result.length, 1, label);
    assert.deepEqual(result[0].raw, item, label);
  }

  const wrongFirstByte = longWithSighash.slice();
  wrongFirstByte[0] = 0x31;
  const rejected = [
    ["signature first byte 31", wrongFirstByte],
    ["signature with an extra trailing byte", concat(longWithSighash, Uint8Array.of(0x00))],
    ["signature with its last two bytes removed", longWithSighash.slice(0, -2)],
    ["signature shorter than the minimum", Uint8Array.of(0x30, 0x01, 0x00)],
    ["signature with a long-form length", concat(
      Uint8Array.of(0x30, 0x80),
      new Uint8Array(129).fill(0x01),
    )],
    ["empty signature item", new Uint8Array()],
  ];
  for (const [label, item] of rejected) {
    assert.deepEqual(signaturesFor(item), [], label);
  }
});

test("extracted signatures keep their parts, input numbers, and order", () => {
  const derA = Uint8Array.of(0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01);
  const derB = Uint8Array.of(0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02);
  const rawA = concat(derA, Uint8Array.of(0x83));
  const rawB = concat(derB, Uint8Array.of(0x83));

  assert.deepEqual(
    extractEcdsaSignatures({
      inputs: [
        { scriptSig: Uint8Array.of(0x51) },
        { scriptSig: push(rawA), witness: [rawB] },
      ],
    }),
    [
      { input: 1, der: derA, sighash: 0x83, raw: rawA, pubkey: null },
      { input: 1, der: derB, sighash: 0x83, raw: rawB, pubkey: null },
    ],
    "scriptSig signature precedes witness signature and both belong to input 1",
  );

  assert.deepEqual(
    extractEcdsaSignatures({
      inputs: [{ scriptSig: concat(push(rawA), push(rawB)) }],
    }),
    [
      { input: 0, der: derA, sighash: 0x83, raw: rawA, pubkey: null },
      { input: 0, der: derB, sighash: 0x83, raw: rawB, pubkey: null },
    ],
    "consecutive multisig signatures are both returned in order without pubkeys",
  );
});

test("the public key after a signature is kept with it, data that is no key is not", () => {
  const signature = Uint8Array.of(0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x01);
  const makeKey = (length, firstByte) => {
    const key = new Uint8Array(length).fill(0x11);
    key[0] = firstByte;
    return key;
  };
  const extractWithItem = (item) => extractEcdsaSignatures({
    inputs: [{ scriptSig: new Uint8Array(), witness: [signature, item] }],
  });

  const validKeys = [
    ["33-byte public key starting with 02", makeKey(33, 0x02)],
    ["33-byte public key starting with 03", makeKey(33, 0x03)],
    ["65-byte public key starting with 04", makeKey(65, 0x04)],
  ];
  for (const [label, key] of validKeys) {
    const result = extractWithItem(key);
    assert.strictEqual(result.length, 1, label);
    assert.deepEqual(result[0].pubkey, key, label);
  }

  const invalidKeys = [
    ["33-byte item starting with 04", makeKey(33, 0x04)],
    ["33-byte item starting with 05", makeKey(33, 0x05)],
    ["65-byte item starting with 02", makeKey(65, 0x02)],
    ["65-byte item starting with 06", makeKey(65, 0x06)],
    ["32-byte item starting with 02", makeKey(32, 0x02)],
    ["34-byte item starting with 02", makeKey(34, 0x02)],
    ["64-byte item starting with 04", makeKey(64, 0x04)],
    ["66-byte item starting with 04", makeKey(66, 0x04)],
  ];
  for (const [label, item] of invalidKeys) {
    const result = extractWithItem(item);
    assert.strictEqual(result.length, 1, label);
    assert.strictEqual(result[0].pubkey, null, label);
  }
});

test("ord envelope detection requires the exact mark and reports one hint per input", () => {
  const mark = Uint8Array.of(0x00, 0x63, 0x03, 0x6f, 0x72, 0x64);
  const accepted = [
    ["ord mark alone", mark],
    ["ord mark at the very end", concat(Uint8Array.of(0xaa, 0xbb), mark)],
    ["ord mark in the middle", concat(Uint8Array.of(0xaa), mark, Uint8Array.of(0xbb, 0xcc))],
  ];
  for (const [label, bytes] of accepted) {
    assert.strictEqual(containsOrdEnvelope(bytes), true, label);
  }

  assert.strictEqual(containsOrdEnvelope(mark.slice(0, 5)), false, "first five mark bytes");
  for (let index = 0; index < mark.length; index++) {
    const changed = mark.slice();
    changed[index] = changed[index] ^ 0xff;
    assert.strictEqual(containsOrdEnvelope(changed), false, `ord mark byte ${index} changed`);
  }

  const rejected = [
    ["empty byte array", new Uint8Array()],
    ["empty plain array", []],
    ["null value", null],
    ["plain array containing the mark", [0x00, 0x63, 0x03, 0x6f, 0x72, 0x64]],
  ];
  for (const [label, value] of rejected) {
    assert.strictEqual(containsOrdEnvelope(value), false, label);
  }

  const ordinarySignature = Uint8Array.of(0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x01);
  const ordinaryPubkey = new Uint8Array(33).fill(0x11);
  ordinaryPubkey[0] = 0x02;
  const marked20 = new Uint8Array(20);
  marked20.set(mark, 7);
  const marked30 = new Uint8Array(30);
  marked30.set(mark, 12);

  assert.deepEqual(
    inscriptionHints({
      inputs: [
        { scriptSig: new Uint8Array(), witness: [ordinarySignature, ordinaryPubkey] },
        { scriptSig: Uint8Array.of(0x51, 0x01, 0xaa) },
        { witness: [marked20, marked30] },
      ],
    }),
    [{ input: 2, scriptBytes: 20 }],
    "only the first marked witness item in input 2 is reported",
  );
});

test("PSBT magic accepts exactly the five magic bytes and returns booleans", () => {
  const magic = Uint8Array.of(0x70, 0x73, 0x62, 0x74, 0xff);
  assert.strictEqual(isPsbtMagic(magic), true, "exact five-byte PSBT magic");
  assert.strictEqual(isPsbtMagic(magic.slice(0, 4)), false, "four-byte PSBT prefix");

  for (let index = 0; index < magic.length; index++) {
    const changed = concat(magic, Uint8Array.of(0x00));
    changed[index] = changed[index] ^ 0xff;
    assert.strictEqual(isPsbtMagic(changed), false, `PSBT magic byte ${index} changed`);
  }

  assert.strictEqual(isPsbtMagic(null), false, "null PSBT value");
  assert.strictEqual(isPsbtMagic(undefined), false, "undefined PSBT value");
});

test("app inspects raw transactions and labels outputs", () => {
  assert.match(app, /hodlRenderRawTx/);
  assert.match(app, /hodlSessionOwnership/);
  assert.match(app, /addressFromScript/);
  assert.match(app, /not in this wallet/);
  assert.match(app, /No output belongs to this session wallet/);
  assert.match(app, /script " \+ hodlHex\.encode\(script\)/);
  assert.doesNotMatch(app, /debug fp=/);
  for (const markup of [shell]) {
    assert.match(markup, /raw transaction/);
  }
});

test("P2WPKH output scripts encode to the BIP-84 address", () => {
  const node = hd.derive("m/84'/0'/0'/0/0");
  const script = p2wpkh(node.publicKey, NETWORK).script;
  const decoded = OutScript.decode(script);
  const address = Address(NETWORK).encode(decoded);
  assert.equal(address, "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu");
});

test("ownership matches a raw p2wpkh output script, not just the address string", () => {
  const map = indexHdKey(hd, "mainnet", { gap: 2, accounts: 1 });
  const script = p2wpkh(hd.derive("m/84'/0'/0'/1/0").publicKey, NETWORK).script;
  const hit = matchOwnership(map, Uint8Array.from(script));
  assert.equal(hit.state, "ours");
  assert.equal(hit.role, "change");
});

test("ownership gap is the documented window", () => {
  assert.equal(OWNERSHIP_GAP, 50);
});
