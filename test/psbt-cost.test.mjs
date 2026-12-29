import { test } from "node:test";
import assert from "node:assert/strict";
import { psbtCostFacts, psbtCostFactsFromDoc } from "../src/js/psbt-cost.js";
import { psbtVizHtml } from "../src/js/psbt-viz.js";

const witnessUtxo = (value) => ({
  name: "PSBT_IN_WITNESS_UTXO",
  key: "01",
  value: "",
  decoded: { value: String(value), scriptPubKey: "0014" + "11".repeat(20) },
});

const finalWitness = () => ({
  name: "PSBT_IN_FINAL_SCRIPTWITNESS",
  key: "08",
  value: "",
  decoded: { items: ["00".repeat(71), "02" + "22".repeat(32)] },
});

const doc = ({ finalized = true, secondInputAmount = 100000000n } = {}) => ({
  psbtVersion: 0,
  tx: {
    version: 2,
    locktime: 0,
    inputs: [
      { txid: "11".repeat(32), vout: 0, scriptSig: "", sequence: 0xffffffff },
      { txid: "22".repeat(32), vout: 1, scriptSig: "", sequence: 0xffffffff },
    ],
    outputs: [
      { value: "90000000", scriptPubKey: "0014" + "33".repeat(20) },
      { value: "99950000", scriptPubKey: "0014" + "44".repeat(20) },
    ],
  },
  globals: [],
  inputs: [
    finalized ? [witnessUtxo(100000000), finalWitness()] : [witnessUtxo(100000000)],
    finalized ? [witnessUtxo(secondInputAmount), finalWitness()] : [witnessUtxo(secondInputAmount)],
  ],
  outputs: [[], []],
  totalIn: "200000000",
  totalOut: "189950000",
  fee: { known: true, sats: "10050000" },
});

// BIP-174 valid vector 2. It has one finalized legacy input and one
// non-finalized nested-SegWit input, so exact final size is intentionally
// unavailable while the claimed fee is already unknown because input 0 has no
// UTXO amount claim.
const VALID_HEX =
  "70736274ff0100a00200000002ab0949a08c5af7c49b8212f417e2f15ab3f5c33dcf153821a8139f877a5b7be40000000000feffffff" +
  "ab0949a08c5af7c49b8212f417e2f15ab3f5c33dcf153821a8139f877a5b7be40100000000feffffff02603bea0b000000001976a914768a40" +
  "bbd740cbe81d988e71de2a4d5c71396b1d88ac8e240000000000001976a9146f4620b553fa095e721b9ee0efe9fa039cca459788ac00000000" +
  "0001076a47304402204759661797c01b036b25928948686218347d89864b719e1f7fcf57d1e511658702205309eabf56aa4d8891ffd111fdf133" +
  "6f3a29da866d7f8486d75546ceedaf93190121035cdc61fc7ba971c0b501a646a2a83b102cb43881217ca682dc86e2d73fa882920001012000e1" +
  "f5050000000017a9143545e6e33b832c47050f24d3eeb93c9c03948bc787010416001485d13537f2e265405a34dbafa9e3dda01fb82308000000";
const VALID = new Uint8Array(VALID_HEX.match(/.{2}/g).map((b) => parseInt(b, 16)));

test("finalized SegWit PSBT exposes exact fee, weight, vsize, and fee rate", () => {
  const facts = psbtCostFactsFromDoc(doc());
  assert.deepEqual(facts, {
    inputCount: 2,
    outputCount: 2,
    inputAmountSats: "200000000",
    outputAmountSats: "189950000",
    feeSats: "10050000",
    finalized: true,
    weight: 832,
    vsize: 208,
    feeRateSatPerVbyte: 48317.307692307695,
  });
});

test("incomplete PSBT never reports guessed exact weight or vsize", () => {
  const facts = psbtCostFactsFromDoc(doc({ finalized: false }));
  assert.equal(facts.inputAmountSats, "200000000");
  assert.equal(facts.outputAmountSats, "189950000");
  assert.equal(facts.feeSats, "10050000");
  assert.equal(facts.finalized, false);
  assert.equal(facts.weight, null);
  assert.equal(facts.vsize, null);
  assert.equal(facts.feeRateSatPerVbyte, null);
});

test("conflicting input amount declarations make the fee unknown", () => {
  const value = witnessUtxo(100000000);
  const conflicting = {
    name: "PSBT_IN_NON_WITNESS_UTXO",
    decoded: { prevout: { value: "90000000" } },
  };
  const fixture = doc();
  fixture.inputs[0] = [value, conflicting, finalWitness()];
  const facts = psbtCostFactsFromDoc(fixture);
  assert.equal(facts.inputAmountSats, null);
  assert.equal(facts.feeSats, null);
  assert.equal(facts.finalized, true);
  assert.equal(facts.weight, 832);
});

test("missing input amount leaves fee unknown but still permits exact finalized size", () => {
  const fixture = doc();
  fixture.inputs[1] = [finalWitness()];
  const facts = psbtCostFactsFromDoc(fixture);
  assert.equal(facts.inputAmountSats, null);
  assert.equal(facts.feeSats, null);
  assert.equal(facts.finalized, true);
  assert.equal(facts.weight, 832);
  assert.equal(facts.vsize, 208);
});

test("malformed final signing fields fail closed regardless of field order", () => {
  const fixture = doc();
  fixture.inputs[0] = [witnessUtxo(100000000), finalWitness(), {
    name: "PSBT_IN_FINAL_SCRIPTWITNESS",
    key: "08",
    value: "",
    decodeError: "malformed witness",
  }];
  const facts = psbtCostFactsFromDoc(fixture);
  assert.equal(facts.finalized, false);
  assert.equal(facts.weight, null);
  assert.equal(facts.vsize, null);
  assert.equal(facts.feeRateSatPerVbyte, null);
});

test("duplicate final signing fields fail closed", () => {
  const fixture = doc();
  fixture.inputs[0] = [witnessUtxo(100000000), finalWitness(), finalWitness()];
  const facts = psbtCostFactsFromDoc(fixture);
  assert.equal(facts.finalized, false);
  assert.equal(facts.weight, null);
  assert.equal(facts.vsize, null);
  assert.equal(facts.feeRateSatPerVbyte, null);
});

test("rust-bitcoin parse errors fail closed even when final fields look valid", () => {
  const fixture = doc();
  fixture.rustBitcoinError = "duplicate key";
  const facts = psbtCostFactsFromDoc(fixture);
  assert.equal(facts.finalized, false);
  assert.equal(facts.weight, null);
  assert.equal(facts.vsize, null);
  assert.equal(facts.feeRateSatPerVbyte, null);
});

test("any decoded PSBT field error fails closed for exact cost", () => {
  const fixture = doc();
  fixture.inputs[0] = [witnessUtxo(100000000), finalWitness(), {
    name: "PSBT_IN_PARTIAL_SIG",
    value: "",
    decodeError: "malformed signature",
  }];
  const facts = psbtCostFactsFromDoc(fixture);
  assert.equal(facts.finalized, false);
  assert.equal(facts.weight, null);
  assert.equal(facts.vsize, null);
  assert.equal(facts.feeRateSatPerVbyte, null);
});

test("legacy final scriptSig is included in exact transaction size", () => {
  const fixture = doc();
  fixture.inputs[0] = [witnessUtxo(100000000), {
    name: "PSBT_IN_FINAL_SCRIPTSIG",
    key: "07",
    value: "76a914" + "55".repeat(20) + "88ac",
  }];
  fixture.inputs[1] = [witnessUtxo(100000000), {
    name: "PSBT_IN_FINAL_SCRIPTSIG",
    key: "07",
    value: "76a914" + "66".repeat(20) + "88ac",
  }];
  const facts = psbtCostFactsFromDoc(fixture);
  assert.equal(facts.finalized, true);
  assert.equal(facts.weight, 816);
  assert.equal(facts.vsize, 204);
});

test("raw PSBT path uses the real rust-bitcoin inspection document", () => {
  const facts = psbtCostFacts(VALID);
  assert.equal(facts.inputCount, 2);
  assert.equal(facts.outputCount, 2);
  assert.equal(facts.inputAmountSats, null);
  assert.equal(facts.outputAmountSats, "199909358");
  assert.equal(facts.feeSats, null);
  assert.equal(facts.finalized, false);
  assert.equal(facts.weight, null);
  assert.equal(facts.vsize, null);
  assert.equal(facts.feeRateSatPerVbyte, null);
});

test("PSBT visualizer exposes exact size when the transaction is finalized", () => {
  const html = psbtVizHtml(doc(), "mainnet");
  assert.ok(html.includes("208 vB · 832 WU"), "exact serialized size missing from transaction summary");
  assert.ok(html.includes("48317.307692307695 sat/vB (PSBT claim)"), "claimed fee rate missing from transaction summary");
});

test("large witness stacks do not exceed the JavaScript argument limit", () => {
  const fixture = doc();
  fixture.tx.inputs = fixture.tx.inputs.slice(0, 1);
  fixture.inputs = [[witnessUtxo(100000000), {
    name: "PSBT_IN_FINAL_SCRIPTWITNESS",
    key: "08",
    value: "",
    decoded: { items: Array.from({ length: 150_000 }, () => "") },
  }]];
  fixture.tx.outputs = [{ value: "90000000", scriptPubKey: "51" }];
  fixture.outputs = [[]];
  fixture.fee = { known: true, sats: "10000000" };
  const facts = psbtCostFactsFromDoc(fixture);
  assert.equal(facts.finalized, true);
  assert.equal(facts.weight, 150251);
  assert.equal(facts.vsize, 37563);
});

test("fee invalid from inspector -> null fee/rate but size remains (MAX_MONEY)", () => {
  const doc = {
    tx: { version: 2, locktime: 0, inputs: [{ txid: "00".repeat(32), vout: 0, sequence: 4294967295 }], outputs: [{ value: "900", scriptPubKey: "0014"+"00".repeat(20) }] },
    inputs: [[
      { name: "PSBT_IN_WITNESS_UTXO", key: "01", decoded: { value: "2100000000000001" } },
      { name: "PSBT_IN_FINAL_SCRIPTWITNESS", key: "08", value: "02"+"00".repeat(32)+"00".repeat(32), decoded: { items: ["00".repeat(32), "00".repeat(32)] } }
    ]],
    fee: { known: true, sats: null, error: "amounts exceed MAX_MONEY" },
    rustBitcoinError: null,
  };
  const f = psbtCostFactsFromDoc(doc);
  assert.equal(f.feeSats, null);
  assert.equal(f.feeRateSatPerVbyte, null);
  assert.equal(f.finalized, true);
  assert.ok(f.weight !== null && f.vsize !== null);
});

test("duplicate final scriptSig fields fail closed", () => {
  const fixture = doc();
  const scriptSig = () => ({
    name: "PSBT_IN_FINAL_SCRIPTSIG",
    key: "07",
    value: "76a914" + "55".repeat(20) + "88ac",
  });
  fixture.inputs[0] = [witnessUtxo(100000000), scriptSig(), scriptSig()];
  const facts = psbtCostFactsFromDoc(fixture);
  assert.equal(facts.finalized, false);
  assert.equal(facts.weight, null);
  assert.equal(facts.vsize, null);
  assert.equal(facts.feeRateSatPerVbyte, null);
});

test("empty final scriptSig or empty final witness is not a finalized input", () => {
  const empties = [
    { name: "PSBT_IN_FINAL_SCRIPTSIG", key: "07", value: "" },
    { name: "PSBT_IN_FINAL_SCRIPTWITNESS", key: "08", value: "00", decoded: { items: [] } },
  ];
  for (const empty of empties) {
    const fixture = doc();
    fixture.inputs[1] = [witnessUtxo(100000000), empty];
    const facts = psbtCostFactsFromDoc(fixture);
    assert.equal(facts.finalized, false);
    assert.equal(facts.weight, null);
    assert.equal(facts.vsize, null);
    assert.equal(facts.feeRateSatPerVbyte, null);
  }
});

test("mixed legacy and SegWit finals still count the witness section", () => {
  const fixture = doc();
  fixture.inputs[0] = [witnessUtxo(100000000), {
    name: "PSBT_IN_FINAL_SCRIPTSIG",
    key: "07",
    value: "76a914" + "55".repeat(20) + "88ac",
  }];
  const facts = psbtCostFactsFromDoc(fixture);
  assert.equal(facts.finalized, true);
  // Independent BIP-141 calculation: base size 179, full size 289.
  assert.equal(facts.weight, 826);
  assert.equal(facts.vsize, 207);
  assert.equal(facts.feeRateSatPerVbyte, 10050000 / 207);
});

test("an inspector fee error with no known total nulls the fee and rate", () => {
  const fixture = doc();
  fixture.fee = { known: false, error: "input(s) 0 declare conflicting witness and non-witness UTXO amounts" };
  const facts = psbtCostFactsFromDoc(fixture);
  assert.equal(facts.inputAmountSats, "200000000");
  assert.equal(facts.feeSats, null);
  assert.equal(facts.feeRateSatPerVbyte, null);
  assert.equal(facts.finalized, true);
});

test("malformed or unmatched UTXO claims leave the amount unknown without throwing", () => {
  const fixture = doc();
  fixture.inputs[0] = [
    witnessUtxo(100000000),
    { name: "PSBT_IN_NON_WITNESS_UTXO", key: "00", value: "", decoded: { txid: "ab".repeat(32), outputCount: 1 } },
    finalWitness(),
  ];
  fixture.inputs[1] = [
    { name: "PSBT_IN_WITNESS_UTXO", key: "01", value: "00", decoded: null, decodeError: "witness utxo is truncated" },
    { name: "PSBT_IN_NON_WITNESS_UTXO", key: "00", value: "00", decoded: null, decodeError: "non-witness utxo does not decode" },
    finalWitness(),
  ];
  let facts;
  assert.doesNotThrow(() => {
    facts = psbtCostFactsFromDoc(fixture);
  });
  assert.equal(facts.inputAmountSats, null);
  assert.equal(facts.feeSats, null);
  assert.equal(facts.finalized, false);
  assert.equal(facts.weight, null);
  assert.equal(facts.vsize, null);
  assert.equal(facts.feeRateSatPerVbyte, null);
});

test("a zero fee is exact, not unknown", () => {
  const fixture = doc({ secondInputAmount: 89950000n });
  fixture.fee = { known: true, sats: "0" };
  const facts = psbtCostFactsFromDoc(fixture);
  assert.equal(facts.inputAmountSats, "189950000");
  assert.equal(facts.outputAmountSats, "189950000");
  assert.equal(facts.feeSats, "0");
  assert.equal(facts.vsize, 208);
  assert.equal(facts.feeRateSatPerVbyte, 0);
});

test("CompactSize boundaries 253 and 65535 are sized exactly", () => {
  const fixture = doc();
  fixture.inputs[0] = [witnessUtxo(100000000), {
    ...finalWitness(),
    decoded: { items: ["00".repeat(253), "00".repeat(65535)] },
  }];
  const facts = psbtCostFactsFromDoc(fixture);
  assert.equal(facts.finalized, true);
  // Both boundary lengths have three-byte CompactSize prefixes. Independently,
  // base size is 154 and full size is 154 + 2 + 65795 + 107 = 66058.
  assert.equal(facts.weight, 66520);
  assert.equal(facts.vsize, 16630);
});

test("non-hex or odd-length hex fields are rejected, not sized", () => {
  const expectedError = { name: "Error", message: "invalid hexadecimal field" };
  for (const item of ["zz", "abc"]) {
    const fixture = doc();
    fixture.inputs[0] = [witnessUtxo(100000000), {
      ...finalWitness(),
      decoded: { items: [item] },
    }];
    assert.throws(() => psbtCostFactsFromDoc(fixture), expectedError);
  }
  const fixture = doc();
  fixture.tx.inputs[0].txid = "1".repeat(63);
  assert.throws(() => psbtCostFactsFromDoc(fixture), expectedError);
});

test("an unbuildable amount renders unknown size while cost facts stay strict", () => {
  const fixture = doc();
  fixture.tx.outputs[0].value = "0.0005";
  assert.throws(() => psbtCostFactsFromDoc(fixture));
  let html;
  assert.doesNotThrow(() => {
    html = psbtVizHtml(fixture, "mainnet");
  });
  assert.match(html, /size unknown/);
});
