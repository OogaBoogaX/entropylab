import { test } from "node:test";
import assert from "node:assert/strict";
import { Script, p2wsh } from "@scure/btc-signer";
import { inspectPolicy, delayedRecovery } from "../src/js/watch-policy.js";

// SEC2 generator and its double. Miniscript or_d(pk(A),and_v(v:older(144),pk(B)))
// compiled directly per BIP379, encoded independently by @scure/btc-signer.
const A = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
const B = "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
const X = "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8";
const body = `wsh(or_d(pk(${A}),and_v(v:older(144),pk(${B}))))`;

test("immediate owner or delayed recovery gives a fixed inactive Core import and independent script", () => {
  const r = delayedRecovery(A, B, "144", "mainnet");
  const script = Script.encode([Buffer.from(A,"hex"),"CHECKSIG","IFDUP","NOTIF",144,"CHECKSEQUENCEVERIFY","VERIFY",Buffer.from(B,"hex"),"CHECKSIG","ENDIF"]);
  assert.equal(r.address, p2wsh({ script }).address);
  assert.equal(r.descriptor.split("#")[0], body);
  assert.deepEqual(JSON.parse(r.json), [{ desc: r.descriptor, timestamp: 0, active: false, internal: false }]);
  assert.deepEqual(inspectPolicy(r.descriptor, "mainnet"), r);
  assert.equal(r.tree.children[0].children[1].children[0].op, "v:older");
  assert.match(delayedRecovery(A,B,"65535","regtest").address, /^bcrt1/);
});

test("Taproot branches retain internal key, nesting, relative and absolute locks", () => {
  const r = inspectPolicy(`tr(${A.slice(2)},{and_v(v:pk(${B.slice(2)}),after(500000)),and_v(v:pk(${A.slice(2)}),older(5))})`, "testnet");
  assert.match(r.address, /^tb1p/);
  assert.equal(r.tree.children[1].op, "{}");
  assert.equal(r.tree.children[1].children[0].children[1].op, "after");
  assert.equal(inspectPolicy(`wsh(thresh(1,pk(${A}),s:pk(${B})))`, "mainnet").tree.children[0].op, "thresh");
});

test("ranged watch-only imports only set a range for wildcard keys", () => {
  const r = inspectPolicy(`wsh(pk([1234abcd/84h/0h/0h]${X}/0/*))`, "mainnet");
  assert.deepEqual(JSON.parse(r.json)[0].range, [0, 1000]);
  assert.throws(() => inspectPolicy(`wsh(pk(${X}/0/*))`, "testnet"));
});

test("refuse private material, invalid checksum, injection, deep, malformed or ill-typed policies", () => {
  for (const input of [body+"#qqqqqqqq",body+",",body+"()", "wsh(older(5))", "wsh(pk(KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn))",
    "wsh(pk(xprv123))", "wsh("+"and_v(".repeat(800)+"x", "wsh(unknown(7))", "tr()", "wsh(pk("+X+"/2h))"])
    assert.throws(() => inspectPolicy(input,"mainnet"));
  for (const delay of ["0","65536","1.1","1e3"," 1","-1","1),pk("]) assert.throws(() => delayedRecovery(A,B,delay,"mainnet"));
  for (const key of [A, A.toUpperCase(), "02"+"ff".repeat(32), B+"),pk("+A]) assert.throws(() => delayedRecovery(A,key,"12","mainnet"));
});

test("BIP68 units, reserved bits and the consensus locktime threshold are unambiguous", () => {
  const lock = (op, n) => inspectPolicy(`wsh(and_v(v:pk(${A}),${op}(${n})))`, "mainnet").tree.children[0].children[1].lock;
  assert.deepEqual(lock("after", 499999999), { kind: "height", value: 499999999 });
  assert.deepEqual(lock("after", 500000000), { kind: "timestamp", value: 500000000 });
  assert.deepEqual(lock("older", 144), { kind: "blocks", value: 144 });
  assert.deepEqual(lock("older", 4194307), { kind: "seconds", value: 1536 });
  assert.throws(() => lock("older", 65536));
  assert.throws(() => lock("older", 2147483648));
});
