import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { runInNewContext } from "node:vm";
import { Transaction, Script, p2wpkh } from "@scure/btc-signer";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { verifyBip322 } from "../src/js/bip322.js";

const P2TR = "bc1pcquvhrqv0q68t4m0hfq6tpn006qrskyc7yrqnp2uyrf2emg3wynsdjyk38";
const P2TR_MESSAGE = "PURVOQ544B6HUATVBJZN5EZJUU";
const P2TR_SIGNATURE = "AUB6B2Rbupzua8LTQIF06516wzl+cwKy1be8RgoiW0riyXdKwe6GTz/5Hnb37m67pJwIKCh+D5jDueG6KpvYpmu8";

const P2WPKH = "bc1qqthe0hz8klx90e7stf6shclhsvqd5ly96pn53v";
const P2WPKH_MESSAGE = "2V6TUTMSH4VQ3Z7WZWKYD7DFNH";
const P2WPKH_SIGNATURE = "AkgwRQIhALC6hdfxNy1n45d7UXSskRBdfZW0Al259E1kDMpipdYkAiAJPfZqb+WurZuf1apU5xeE6Igui9dvt5tihQLDvxlY1AEhAqbnruyo677ktQjio7XOchO3w51Dh9AbRVngha5jtNfT";

const P2WSH = "bc1qw6g0rgrpuxvj4edkwtvzpmt3c5m08mhp8nuk3mrk4erufvlczp5ssdscjd";
const P2WSH_MESSAGE = "G7ZTXXOVJFHGDD6XYJAGBAMT5A";
const P2WSH_SIGNATURE = "BABIMEUCIQCKl1f9Cj26k0fFWE48+O4ibhYJYPytbDZWJRaaG9BybwIgCbk+3BViWkpuu2RI+41dwtlQ/m/01G860pTFCzDFfokBSDBFAiEA0O77DJsaM7IO+Ht06sp3umzXB64CNNOwf2isZuPfdmwCIGlggOwRSkXsqlPhE1gMdd5hf7ycL33Orfrr4v/XnMGSAUdSIQNsu/OwZurHvJMoiJoSAmmCHLoqIc5Wblh+rek+7rhASCECgYVkUspeAxwRfM6v4GRBhN/gGxTfpPqZuOlBIYZxTJZSrg==";

const FULL_ADDRESS = "bc1qrqtlzcq86850yzgsyq9sssawx2qxlx5yq3xpkd";
const FULL_MESSAGE = "KLE5MMJBTNF4AVZXIO3GIL5UWF";
const FULL_SIGNATURE = "AgAAAAABAUrfzHHOLAKmgCIFSTT3krp+cQxj1BDPBN4GBg3tRmFXAAAAAADgBwAAAQAAAAAAAAAAAWoCSDBFAiEAjYj85zyhQKa9DbMO0reDwdhkNwKJkF3q2qFcijXDgMUCIAaQ75s3fwqrCeYIUJugLvhxZFxQIVquGN90vIKCW3QLASEDMurnDzvc0zABUwVwCADfGXoDx/M3SQnYt7e3IHDoU3PgBwAA";
const FUTURE_VERSION_SIGNATURE = "AwAAAAABAUrfzHHOLAKmgCIFSTT3krp+cQxj1BDPBN4GBg3tRmFXAAAAAADgBwAAAQAAAAAAAAAAAWoCSDBFAiEAjYj85zyhQKa9DbMO0reDwdhkNwKJkF3q2qFcijXDgMUCIAaQ75s3fwqrCeYIUJugLvhxZFxQIVquGN90vIKCW3QLASEDMurnDzvc0zABUwVwCADfGXoDx/M3SQnYt7e3IHDoU3PgBwAA";

const LEGACY_ADDRESS = "14vV3aCHBeStb5bkenkNHbe2YAFinYdXgc";
const LEGACY_MESSAGE = "Hello World";
const LEGACY_SIGNATURE = "IPg+QjkJZe3tgZttQ9tb8q3Me93e1VQbu2zYrYRjpWgFyxHArrut7BGI4yNvkywSXxs74wSG1zVF+qsYrj0iLy0=";

const result = (message, address, signature) => verifyBip322(message, address, signature);

// Independent BIP322 fixtures. Use @scure transactions and the public SEC2
// generator (scalar 1), including freshly signed inconsistent UTXO claims.
const scalar = Buffer.from("00".repeat(31) + "01", "hex");
const hash = (name, data) => createHash(name).update(data).digest();
function messageSpend(script) {
  const tag = hash("sha256", "BIP0322-signed-message");
  const digest = hash("sha256", Buffer.concat([tag, tag, Buffer.from("proof")]));
  const spend = new Transaction({ version: 0, allowUnknownVersion: true });
  spend.addOutput({ script, amount: 0n });
  spend.addInput({ txid: new Uint8Array(32), index: 0xffffffff, sequence: 0,
    finalScriptSig: Script.encode([0, digest]) });
  return spend.id;
}

test("full P2PKH enforces STRICTENC even for a correctly signed hybrid key", () => {
  for (const prefix of [2, 4, 6]) {
    const pub = secp256k1.getPublicKey(scalar, prefix === 2);
    pub[0] = prefix;
    const script = Script.encode(["DUP", "HASH160", hash("ripemd160", hash("sha256", pub)), "EQUALVERIFY", "CHECKSIG"]);
    const tx = new Transaction({ version: 2, allowUnknownOutputs: true });
    tx.addInput({ txid: messageSpend(script), index: 0, sequence: 0 });
    tx.addOutput({ script: Uint8Array.of(0x6a), amount: 0n });
    const der = secp256k1.sign(tx.preimageLegacy(0, script, 1), scalar, { prehash: false, format: "der" });
    tx.updateInput(0, { finalScriptSig: Script.encode([Uint8Array.of(...der, 1), pub]) });
    const checked = result("proof", Buffer.from(script).toString("hex"), "ful" + Buffer.from(tx.hex, "hex").toString("base64"));
    assert.equal(checked.state, prefix === 6 ? "invalid" : "valid", "prefix " + prefix);
  }
});

function sharedProof(claimed, sequence = 0, reverse = false) {
  const { script, address } = p2wpkh(secp256k1.getPublicKey(scalar));
  const previous = new Transaction();
  previous.addInput({ txid: new Uint8Array(32).fill(1), index: 0 });
  for (const amount of [21000n, 42000n]) previous.addOutput({ script, amount });
  const tx = new Transaction({ version: 2, allowUnknownOutputs: true });
  tx.addInput({ txid: messageSpend(script), index: 0, sequence: 0, witnessUtxo: { script, amount: 0n } });
  const claims = [
    { txid: previous.id, index: 0, sequence, witnessUtxo: { script, amount: claimed } },
    { txid: previous.id, index: 1, sequence: 0, nonWitnessUtxo: previous.toBytes(true) },
  ];
  for (const input of reverse ? claims.reverse() : claims) tx.addInput(input);
  tx.addOutput({ script: Uint8Array.of(0x6a), amount: 0n });
  assert.equal(tx.sign(scalar), 3);
  tx.finalize();
  return result("proof", address, "pof" + Buffer.from(tx.toPSBT()).toString("base64"));
}

test("proof reconciles witness claims with a shared previous transaction in either order", () => {
  for (const reverse of [false, true]) {
    assert.equal(sharedProof(21000n, 0, reverse).state, "valid");
    const conflict = sharedProof(23000n, 0, reverse);
    assert.equal(conflict.state, "invalid");
    assert.deepEqual(conflict.claims, []);
  }
});

test("later proof sequences are advisory under BIP322 and leave the challenge verdict intact", () => {
  const checked = sharedProof(21000n, 144);
  assert.equal(checked.state, "valid");
  assert.deepEqual(checked.time_locks, { T: 0, S: 0, active: false });
  assert.equal(checked.claims[0].sequence, 144);
  assert.equal(sharedProof(21000n, 0x80000001).claims[0].sequence, undefined);
});

test("BIP-322 simple verifies an official P2TR vector", async () => {
  const verified = await result(P2TR_MESSAGE, P2TR, P2TR_SIGNATURE);
  assert.equal(verified.state, "valid");
  assert.equal(verified.prefix, "smp");
  assert.equal(verified.challenge_type, "p2tr");
  assert.match(verified.message_hash, /^[0-9a-f]{64}$/);
});

test("canonical smp prefix verifies the same witness", async () => {
  const verified = await result(P2TR_MESSAGE, P2TR, `smp${P2TR_SIGNATURE}`);
  assert.equal(verified.state, "valid");
  assert.equal(verified.prefix, "smp");
});

test("slash-separated smp prefix is rejected", async () => {
  const verified = await result(P2TR_MESSAGE, P2TR, `smp/${P2TR_SIGNATURE}`);
  assert.equal(verified.state, "invalid");
  assert.equal(verified.prefix, "unknown");
});

test("prefixless signature assumes simple variant", async () => {
  const verified = await result(P2TR_MESSAGE, P2TR, P2TR_SIGNATURE);
  assert.equal(verified.prefix, "smp");
});

test("legacy colon prefix is not accepted as a BIP-322 prefix", async () => {
  const verified = await result(P2TR_MESSAGE, P2TR, `smp:${P2TR_SIGNATURE}`);
  assert.equal(verified.state, "invalid");
});

test("malformed explicit prefix is rejected", async () => {
  const verified = await result(P2TR_MESSAGE, P2TR, `wat/${P2TR_SIGNATURE}`);
  assert.equal(verified.state, "invalid");
  assert.equal(verified.prefix, "unknown");
});

test("wrong address invalidates a valid witness", async () => {
  const verified = await result(P2TR_MESSAGE, "bc1p0v6x0v6x0v6x0v6x0v6x0v6x0v6x0v6x0v6x0v6x0v6x0", P2TR_SIGNATURE);
  assert.equal(verified.state, "invalid");
});

test("tampering with the message invalidates the witness", async () => {
  const verified = await result(`${P2TR_MESSAGE}!`, P2TR, P2TR_SIGNATURE);
  assert.equal(verified.state, "invalid");
});

test("exact message hashing rejects unpaired surrogates before UTF-8 replacement", () => {
  for (const message of ["\ud800", "a\udfff", "\ud800b"]) {
    const checked = result(message, P2TR, P2TR_SIGNATURE);
    assert.equal(checked.state, "invalid");
    assert.equal(checked.message_hash, null);
  }
  for (const message of ["\ud83d\udd11", "\ufffd"]) {
    assert.match(result(message, P2TR, P2TR_SIGNATURE).message_hash, /^[0-9a-f]{64}$/);
  }
});

test("BIP-322 simple verifies an official P2WPKH vector", async () => {
  const verified = await result(P2WPKH_MESSAGE, P2WPKH, P2WPKH_SIGNATURE);
  assert.equal(verified.state, "valid");
  assert.equal(verified.prefix, "smp");
  assert.equal(verified.challenge_type, "p2wpkh");
});

test("BIP-322 simple verifies an official P2WSH vector", async () => {
  const verified = await result(P2WSH_MESSAGE, P2WSH, P2WSH_SIGNATURE);
  assert.equal(verified.state, "valid");
  assert.equal(verified.prefix, "smp");
  assert.equal(verified.challenge_type, "p2wsh");
});

test("BIP-322 full verifies an official transaction vector", async () => {
  const verified = await result(FULL_MESSAGE, FULL_ADDRESS, `ful${FULL_SIGNATURE}`);
  // This official vector is version 2 with nLockTime=2016 and nSequence=2016 (difficulty interval),
  // so it is timelocked: "valid at time T and age S" -> inconclusive per BIP-322 spec.
  assert.equal(verified.state, "inconclusive");
  assert.equal(verified.prefix, "ful");
  assert.equal(verified.challenge_type, "p2wpkh");
  assert.equal(verified.time_locks.active, true);
  assert.equal(verified.time_locks.T, 2016);
  assert.equal(verified.time_locks.S, 2016);
});

test("future full transaction version is inconclusive", async () => {
  const verified = await result(FULL_MESSAGE, FULL_ADDRESS, `ful${FUTURE_VERSION_SIGNATURE}`);
  assert.equal(verified.state, "inconclusive");
  assert.equal(verified.prefix, "ful");
});

test("legacy BIP-137 P2PKH signature verifies only through prefixless fallback", async () => {
  const verified = await result(LEGACY_MESSAGE, LEGACY_ADDRESS, LEGACY_SIGNATURE);
  assert.equal(verified.state, "valid");
  assert.equal(verified.prefix, "legacy");
  assert.equal(verified.challenge_type, "p2pkh");
  assert.equal(verified.message_hash, null);
});

test("legacy signature cannot be forced through smp", async () => {
  const verified = await result(LEGACY_MESSAGE, LEGACY_ADDRESS, `smp${LEGACY_SIGNATURE}`);
  assert.equal(verified.state, "invalid");
});

test("pof rejects a non-ASCII message before PSBT verification", async () => {
  const verified = await result("é", P2TR, "pofnot-a-psbt");
  assert.equal(verified.state, "invalid");
  assert.equal(verified.prefix, "pof");
  assert.match(verified.error, /ASCII/);
});

test("pof rejects malformed PSBT input", async () => {
  const verified = await result("proof", P2TR, "pofnot-a-psbt");
  assert.equal(verified.state, "invalid");
  assert.equal(verified.prefix, "pof");
});

// Independent @scure/btc-signer Transaction fixture, Node crypto SHA256,
// public test key 1, version 0, sequence 0, OP_RETURN, fictitious 21000 sat input.
const proof = Buffer.from("cHNidP8BAGYAAAAAAnXoD2fdYTMlZcewtsHSeBizWNxULLXr0D03yPdFAbvkAAAAAAAAAAAAAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEAAAAAAAAAAAABAAAAAAAAAAABagAAAAAAAQEfAAAAAAAAAAAWABR1HnboGZGW1FSUHEXRs6Mj8UM71gEIbAJIMEUCIQCJ/JTpgQyac/fg/NN9oF+97lipIUntrTgVGzz1kSxoSQIgVM+OjY3D8RYc5wfLNdockHlhwc54+HA386zPac738F0BIQJ5vmZ++dy7rFWgYpXOhwsHApv82y3OKNlZ8oFbFvgXmAABAR8IUgAAAAAAABYAFHUedugZkZbUVJQcRdGzoyPxQzvWAQhrAkcwRAIgb+Mhi4zyy51l1swzGpwhD35WivduszAMDYPtJr1KFDUCIA0vaDYv0JEyUtBDeXc0rb2HGmoLQBq7nzUGU1OHtk/OASECeb5mfvncu6xVoGKVzocLBwKb/NstzijZWfKBWxb4F5gAAA==", "base64");
const challenge = "0014751e76e8199196d454941c45d1b3a323f1433bd6";
const pof = (raw, m = "proof") => result(m, challenge, "pof" + raw.toString("base64"));
const withMessage = (m, at = 5) => Buffer.concat([proof.subarray(0, at), Buffer.from([1, 9, m.length]), Buffer.from(m), proof.subarray(at)]);

test("finalized proof verifies every input and binds optional global 09 independent of map order", async () => {
  for (const raw of [proof, withMessage("proof"), withMessage("proof", 110)]) {
    const r = await pof(raw);
    assert.equal(r.state, "valid");
    assert.deepEqual(r.claims, [{ outpoint: "01".repeat(32) + ":0", sats: "21000" }]);
  }
  assert.equal((await pof(withMessage("proof"), "")).state, "valid");
  for (const m of ["proof ", " proof", "a   b", "p", "wrong", "pro\nof"]) {
    assert.equal((await pof(withMessage(m))).state, "invalid");
  }
  assert.equal((await pof(withMessage("wrong"), "")).state, "invalid");
  for (const offset of [10, 115, 159, 260, 300, 355]) {
    const tampered = Buffer.from(proof);
    tampered[offset] ^= 1;
    assert.equal((await pof(tampered)).state, "invalid");
  }
});

test("reject extra bytes, incorrect key commitments and forced simple legacy signatures", async () => {
  assert.equal((await result(P2WPKH_MESSAGE, challenge, P2WPKH_SIGNATURE)).state, "invalid");
  assert.equal((await result(P2WPKH_MESSAGE, P2WPKH, P2WPKH_SIGNATURE + "AAAA")).state, "invalid");
  assert.equal((await result(LEGACY_MESSAGE + " ", LEGACY_ADDRESS, LEGACY_SIGNATURE)).state, "invalid");
  assert.equal((await result("x", "5220" + "01".repeat(32), "smpAQA=")).state, "inconclusive");
});

test("failed verifier readiness survives language changes, input and Clear", async () => {
  const source = readFileSync(new URL("../src/js/bip322-view.js", import.meta.url), "utf8");
  const mount = runInNewContext(source.replace(/^import .*$/gm, "").replace("export function", "function") + "\nmountBip322", {
    wasmReady: Promise.resolve(), psbtWasmReady: Promise.reject(new Error("offline")),
    document: { createElement: () => ({}) },
  });
  const controls = new Map();
  const host = { querySelector(id) {
    if (!controls.has(id)) controls.set(id, {
      dataset: {}, disabled: true, addEventListener(type, fn) { this[type] = fn; },
      replaceChildren() { this.textContent = ""; }, append(node) { this.textContent += node.textContent; },
    });
    return controls.get(id);
  } };
  let translations = 0;
  const view = mount(host, () => String(++translations));
  await new Promise(resolve => setImmediate(resolve));
  const status = controls.get("#bip322-result");
  assert.ok(status.textContent);
  for (const action of [view.invalidate, controls.get("#bip322-message").input, view.clear]) {
    const previous = status.textContent;
    action();
    assert.ok(status.textContent);
    assert.notEqual(status.textContent, previous);
    assert.equal(controls.get("#bip322-verify").disabled, true);
  }
});

// Public fields only, flattened from bitcoin/bips bip-0322/{basic,generated}-test-vectors.json.
// Each signature is a case. Key-generation material is deliberately omitted.
const examples = JSON.parse(readFileSync(new URL("./fixtures/bip322-messages.json", import.meta.url), "utf8"));
for (const [i, v] of examples.entries()) test("BIP322 vector " + i + " " + v.variant + " " + v.type, () => {
  const checked = verifyBip322(v.message, v.address, v.signature);
  if (v.variant === "error") return assert.equal(checked.state, "invalid");
  if (v.variant === "simple") return assert.equal(checked.state, "valid");
  assert.equal(checked.state, "inconclusive");
  assert.deepEqual(checked.time_locks, { active: true, T: v.lock, S: v.seq });
  if (v.variant === "proof_of_funds") assert.ok(checked.claims.length);
});

test("BIP322 CSV paths bind the control parity, selected key and signature", () => {
  for (const v of examples.filter(v => v.variant === "full" && v.type.endsWith("-time-lock"))) {
    const raw = Buffer.from(v.signature.slice(3), "base64");
    for (const offset of v.type.startsWith("p2tr") ? [65, raw.length - 37] : [67]) {
      const damaged = Buffer.from(raw);
      damaged[offset] ^= 1;
      assert.equal(verifyBip322(v.message, v.address, "ful" + damaged.toString("base64")).state, "invalid");
    }
  }
});
