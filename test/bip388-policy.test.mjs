// Tests for src/js/bip388-policy.js — BIP 388 wallet policy from a derived
// watch-only multisig. Calculator export, not a generator.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "url";
import { HDKey } from "@scure/bip32";
import { mnemonicToSeedSync } from "@scure/bip39";
import {
  bip388PolicyFilename,
  buildBip388Policy,
  buildBip388PolicyText,
} from "../src/js/bip388-policy.js";
import { descriptorChecksum } from "../src/js/core-importdescriptors.js";
import { b58checkDecode, b58checkEncode } from "./wallet-export-harness.mjs";

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const read = (path) => readFileSync(join(root, path), "utf8");
const codec = { decode: b58checkDecode, encode: b58checkEncode };

const seed = mnemonicToSeedSync(
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
);
const master = HDKey.fromMasterSeed(seed);
const fingerprint = master.fingerprint.toString(16).padStart(8, "0");
const nodeA = master.derive("m/48'/0'/0'/2'");
const nodeB = master.derive("m/48'/0'/1'/2'");
const nodeC = master.derive("m/48'/0'/2'/2'");
const keyA = `[${fingerprint}/48h/0h/0h/2h]${nodeA.publicExtendedKey}`;
const keyB = `[${fingerprint}/48h/0h/1h/2h]${nodeB.publicExtendedKey}`;
const keyC = `[${fingerprint}/48h/0h/2h/2h]${nodeC.publicExtendedKey}`;
const receiveBody = `wsh(sortedmulti(2,${keyA}/0/*,${keyB}/0/*,${keyC}/0/*))`;
const changeBody = `wsh(sortedmulti(2,${keyA}/1/*,${keyB}/1/*,${keyC}/1/*))`;
const receive = `${receiveBody}#${descriptorChecksum(receiveBody)}`;
const change = `${changeBody}#${descriptorChecksum(changeBody)}`;

test("2-of-3 native sortedmulti becomes @0/** @1/** @2/**", () => {
  const policy = buildBip388Policy({ receiveDescriptor: receive, changeDescriptor: change });
  assert.equal(policy.descriptorTemplate, "wsh(sortedmulti(2,@0/**,@1/**,@2/**))");
  assert.equal(policy.keys.length, 3);
  assert.equal(policy.keys[0], `[${fingerprint}/48'/0'/0'/2']${nodeA.publicExtendedKey}`);
  assert.equal(policy.keys[1], `[${fingerprint}/48'/0'/1'/2']${nodeB.publicExtendedKey}`);
  assert.equal(policy.keys[2], `[${fingerprint}/48'/0'/2'/2']${nodeC.publicExtendedKey}`);
});

test("a valid 2-of-3 with distinct keys keeps the exact template and keys", () => {
  const policy = buildBip388Policy({ receiveDescriptor: receive, changeDescriptor: change });
  assert.equal(policy.descriptorTemplate, "wsh(sortedmulti(2,@0/**,@1/**,@2/**))");
  assert.deepEqual(policy.keys, [
    `[${fingerprint}/48'/0'/0'/2']${nodeA.publicExtendedKey}`,
    `[${fingerprint}/48'/0'/1'/2']${nodeB.publicExtendedKey}`,
    `[${fingerprint}/48'/0'/2'/2']${nodeC.publicExtendedKey}`,
  ]);
});

test("text export is watch-only and names the template", () => {
  const text = buildBip388PolicyText({ receiveDescriptor: receive, changeDescriptor: change });
  assert.match(text, /descriptor_template: wsh\(sortedmulti\(2,@0\/\*\*,@1\/\*\*,@2\/\*\*\)\)/);
  assert.match(text, /@0 \[/);
  assert.match(text, /Cannot spend/);
  assert.doesNotMatch(text, /abandon/);
  assert.doesNotMatch(text, /[xyztuvYZUV]prv/);
  assert.doesNotMatch(text, /\/0\/\*/);
});

test("Zpub is rewritten to xpub in the key vector", () => {
  const raw = b58checkDecode(nodeA.publicExtendedKey);
  raw[0] = 0x02; raw[1] = 0xaa; raw[2] = 0x7e; raw[3] = 0xd3;
  const zpub = b58checkEncode(raw);
  const slipBody = `wsh(sortedmulti(1,[${fingerprint}/48h/0h/0h/2h]${zpub}/0/*))`;
  const slip = `${slipBody}#${descriptorChecksum(slipBody)}`;
  const policy = buildBip388Policy({ receiveDescriptor: slip, decode: codec.decode, encode: codec.encode });
  assert.equal(policy.descriptorTemplate, "wsh(sortedmulti(1,@0/**))");
  assert.match(policy.keys[0], /xpub/);
  assert.doesNotMatch(policy.keys[0], /Zpub/);
});

test("an extended private key is refused", () => {
  const body = `wsh(sortedmulti(1,${nodeA.privateExtendedKey}/0/*))`;
  const descriptor = `${body}#${descriptorChecksum(body)}`;
  assert.throws(() => buildBip388Policy({ receiveDescriptor: descriptor }), /private key/);
});

test("taproot NUMS is refused", () => {
  const inner = `tr(50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0,sortedmulti_a(2,${keyA}/0/*,${keyB}/0/*))`;
  const descriptor = `${inner}#${descriptorChecksum(inner)}`;
  assert.throws(() => buildBip388Policy({ receiveDescriptor: descriptor }), /NUMS/);
});

test("BIP45 two-step tails are refused", () => {
  const inner = `sh(sortedmulti(2,${keyA}/0/0/*,${keyB}/0/0/*))`;
  const descriptor = `${inner}#${descriptorChecksum(inner)}`;
  assert.throws(() => buildBip388Policy({ receiveDescriptor: descriptor }), /no \/0\/\* or \/1\/\*|BIP45/);
});

test("a key repeated in more than one slot is refused", () => {
  const body = `wsh(sortedmulti(2,${keyA}/0/*,${keyA}/1/*,${keyC}/0/*))`;
  const descriptor = `${body}#${descriptorChecksum(body)}`;
  assert.throws(() => buildBip388Policy({ receiveDescriptor: descriptor }), /more than one slot/);
});

test("a receive key on the change branch is refused", () => {
  const body = `wsh(sortedmulti(2,${keyA}/0/*,${keyB}/1/*))`;
  const descriptor = `${body}#${descriptorChecksum(body)}`;
  assert.throws(() => buildBip388Policy({ receiveDescriptor: descriptor }), /every receive key must end in \/0\/\*/);
});

test("receive and change with swapped branches are refused", () => {
  assert.throws(() => buildBip388Policy({ receiveDescriptor: change, changeDescriptor: receive }), /every receive key must end in \/0\/\*/);
});

test("a change key on the receive branch is refused", () => {
  assert.throws(() => buildBip388Policy({ receiveDescriptor: receive, changeDescriptor: receive }), /every receive key must end in \/0\/\*/);
});

test("the same xpub with a different origin in two slots is refused", () => {
  const body = `wsh(sortedmulti(2,${keyA}/0/*,[01234567/48h/0h/0h/2h]${nodeA.publicExtendedKey}/1/*,${keyC}/0/*))`;
  const descriptor = `${body}#${descriptorChecksum(body)}`;
  assert.throws(() => buildBip388Policy({ receiveDescriptor: descriptor }), /more than one slot/);
});

test("the same xpub with a missing origin in two slots is refused", () => {
  const body = `wsh(sortedmulti(2,${nodeA.publicExtendedKey}/0/*,${keyA}/1/*,${keyC}/0/*))`;
  const descriptor = `${body}#${descriptorChecksum(body)}`;
  assert.throws(() => buildBip388Policy({ receiveDescriptor: descriptor }), /more than one slot/);
});

test("a key that gets no placeholder is refused", () => {
  const withSum = (body) => `${body}#${descriptorChecksum(body)}`;
  const RAW = "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
  const RAW_LONG = "04c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee51ae168fea63dc339a3c58419466ceaeef7f632653266d0e1236431a950cfe52a";
  const X = "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
  const HASH = "ab".repeat(32);
  const rows = [
    [
      "an origin without a path",
      `wpkh([${fingerprint}]${nodeA.publicExtendedKey}/0/*)`,
      `wpkh([${fingerprint}/84h/0h/0h]${nodeA.publicExtendedKey}/0/*)`,
      "wpkh(@0/**)",
    ],
    [
      "an origin whose fingerprint is too long",
      `wpkh([${fingerprint}00/84h]${nodeA.publicExtendedKey}/0/*)`,
      `wpkh([${fingerprint}/84h]${nodeA.publicExtendedKey}/0/*)`,
      "wpkh(@0/**)",
    ],
    [
      "a raw compressed public key",
      `wsh(multi(1,${keyA}/0/*,${RAW}))`,
      `wsh(multi(1,${keyA}/0/*,${keyB}/0/*))`,
      "wsh(multi(1,@0/**,@1/**))",
    ],
    [
      "a raw compressed public key starting 03",
      `wsh(multi(1,${keyA}/0/*,03${RAW.slice(2)}))`,
      `wsh(multi(1,${keyA}/0/*,${keyB}/0/*))`,
      "wsh(multi(1,@0/**,@1/**))",
    ],
    [
      "an extended key without a range",
      `wsh(multi(1,${keyA}/0/*,${keyB}))`,
      `wsh(multi(1,${keyA}/0/*,${keyB}/0/*))`,
      "wsh(multi(1,@0/**,@1/**))",
    ],
    [
      "an extended key without an origin and a range",
      `wsh(multi(1,${keyA}/0/*,${nodeB.publicExtendedKey}))`,
      `wsh(multi(1,${keyA}/0/*,${keyB}/0/*))`,
      "wsh(multi(1,@0/**,@1/**))",
    ],
    [
      "a raw uncompressed public key",
      `sh(multi(1,${keyA}/0/*,${RAW_LONG}))`,
      `sh(multi(1,${keyA}/0/*,${keyB}/0/*))`,
      "sh(multi(1,@0/**,@1/**))",
    ],
    [
      "an x-only key in a Taproot tree",
      `tr(${keyA}/0/*,{pk(${keyB}/0/*),pk(${X})})`,
      `tr(${keyA}/0/*,{pk(${keyB}/0/*),pk(${keyC}/0/*)})`,
      "tr(@0/**,{pk(@1/**),pk(@2/**)})",
    ],
    [
      "an x-only key in capitals",
      `tr(${keyA}/0/*,{pk(${keyB}/0/*),pk(${X.toUpperCase()})})`,
      `tr(${keyA}/0/*,{pk(${keyB}/0/*),pk(${keyC}/0/*)})`,
      "tr(@0/**,{pk(@1/**),pk(@2/**)})",
    ],
    [
      "an x-only key behind a hash",
      `tr(${keyA}/0/*,and_v(v:sha256(${HASH}),pk(${X})))`,
      `tr(${keyA}/0/*,and_v(v:sha256(${HASH}),pk(${keyB}/0/*)))`,
      `tr(@0/**,and_v(v:sha256(${HASH}),pk(@1/**)))`,
    ],
    [
      "an x-only key next to a hash",
      `tr(${keyA}/0/*,and_v(v:pk(${X}),sha256(${HASH})))`,
      `tr(${keyA}/0/*,and_v(v:pk(${keyB}/0/*),sha256(${HASH})))`,
      `tr(@0/**,and_v(v:pk(@1/**),sha256(${HASH})))`,
    ],
    [
      "a raw key with a letter in front",
      `wsh(multi(1,${keyA}/0/*,z${RAW}))`,
      `wsh(multi(1,${keyA}/0/*,${keyB}/0/*))`,
      `wsh(multi(1,@0/**,@1/**))`,
    ],
    [
      "a raw key with a letter behind",
      `wsh(multi(1,${keyA}/0/*,${RAW}q))`,
      `wsh(multi(1,${keyA}/0/*,${keyB}/0/*))`,
      `wsh(multi(1,@0/**,@1/**))`,
    ],
    [
      "a raw key with a letter in the middle",
      `wsh(multi(1,${keyA}/0/*,${RAW.slice(0, 33)}q${RAW.slice(33)}))`,
      `wsh(multi(1,${keyA}/0/*,${keyB}/0/*))`,
      `wsh(multi(1,@0/**,@1/**))`,
    ],
    [
      "an x-only key in a shorter hash function",
      `wsh(multi(1,${keyA}/0/*,hash160(${X})))`,
      `wsh(multi(1,${keyA}/0/*,${keyB}/0/*))`,
      `wsh(multi(1,@0/**,@1/**))`,
    ],
    [
      "an origin without its closing bracket",
      `wpkh([${fingerprint}/84h${nodeA.publicExtendedKey}/0/*)`,
      `wpkh([${fingerprint}/84h]${nodeA.publicExtendedKey}/0/*)`,
      `wpkh(@0/**)`,
    ],
    [
      "an origin without its opening bracket",
      `wpkh(${fingerprint}/84h]${nodeA.publicExtendedKey}/0/*)`,
      `wpkh([${fingerprint}/84h]${nodeA.publicExtendedKey}/0/*)`,
      `wpkh(@0/**)`,
    ],
    [
      "an extended key cut short",
      `wsh(multi(1,${keyA}/0/*,${nodeB.publicExtendedKey.slice(0, 12)}))`,
      `wsh(multi(1,${keyA}/0/*,${keyB}/0/*))`,
      `wsh(multi(1,@0/**,@1/**))`,
    ],
  ];
  for (const [label, body, control, descriptorTemplate] of rows) {
    assert.throws(
      () => buildBip388Policy({ receiveDescriptor: withSum(body) }),
      /leftover extended key/,
      label,
    );
    assert.equal(
      buildBip388Policy({ receiveDescriptor: withSum(control) }).descriptorTemplate,
      descriptorTemplate,
      label,
    );
  }
});

test("a hash stays in the policy template", () => {
  const HASH = "ab".repeat(31);
  const rows = [
    ...["02", "03", "04"].map((start) => [
      `sha256 hash starting with ${start}`,
      `wsh(and_v(v:pk(${keyA}/0/*),sha256(${start}${HASH})))`,
      `wsh(and_v(v:pk(@0/**),sha256(${start}${HASH})))`,
    ]),
    ...["02", "03", "04"].map((start) => [
      `hash256 hash starting with ${start}`,
      `wsh(and_v(v:pk(${keyA}/0/*),hash256(${start}${HASH})))`,
      `wsh(and_v(v:pk(@0/**),hash256(${start}${HASH})))`,
    ]),
    [
      "two hashes in one policy",
      `wsh(and_v(v:pk(${keyA}/0/*),and_v(v:sha256(02${HASH}),hash256(03${HASH}))))`,
      `wsh(and_v(v:pk(@0/**),and_v(v:sha256(02${HASH}),hash256(03${HASH}))))`,
    ],
    [
      "40-digit hash160 hash",
      `wsh(and_v(v:pk(${keyA}/0/*),hash160(${"02".repeat(20)})))`,
      `wsh(and_v(v:pk(@0/**),hash160(${"02".repeat(20)})))`,
    ],
    [
      "40-digit ripemd160 hash",
      `wsh(and_v(v:pk(${keyA}/0/*),ripemd160(${"02".repeat(20)})))`,
      `wsh(and_v(v:pk(@0/**),ripemd160(${"02".repeat(20)})))`,
    ],
  ];

  for (const [label, body, template] of rows) {
    const receiveDescriptor = `${body}#${descriptorChecksum(body)}`;
    assert.equal(
      buildBip388Policy({ receiveDescriptor }).descriptorTemplate,
      template,
      label,
    );
  }
});

test("the same key twice in one branch is refused", () => {
  const body = `wsh(sortedmulti(2,${keyA}/0/*,${keyA}/0/*,${keyC}/0/*))`;
  const descriptor = `${body}#${descriptorChecksum(body)}`;
  assert.throws(() => buildBip388Policy({ receiveDescriptor: descriptor }), /more than one slot/);
});

test("a key without a range beside ranged ones is refused", () => {
  const withSum = (body) => `${body}#${descriptorChecksum(body)}`;
  const T = (node) => {
    const bytes = Uint8Array.from(b58checkDecode(node.publicExtendedKey));
    bytes.set([0x04, 0x35, 0x87, 0xcf], 0);
    return b58checkEncode(bytes);
  };
  const rows = [
    { label: "main-network keys", first: keyA, second: keyB },
    { label: "test-network keys", first: T(nodeA), second: T(nodeB) },
  ];
  for (const row of rows) {
    const refused = `wsh(sortedmulti(2,${row.first}/0/*,${row.second}))`;
    const control = `wsh(sortedmulti(2,${row.first}/0/*,${row.second}/0/*))`;
    assert.throws(
      () => buildBip388Policy({ receiveDescriptor: withSum(refused), ...codec }),
      undefined,
      row.label,
    );
    const policy = buildBip388Policy({ receiveDescriptor: withSum(control), ...codec });
    assert.equal(policy.descriptorTemplate, "wsh(sortedmulti(2,@0/**,@1/**))", row.label);
  }
});

test("test-network keys make the same template", () => {
  const withSum = (body) => `${body}#${descriptorChecksum(body)}`;
  const T = (node) => {
    const bytes = Uint8Array.from(b58checkDecode(node.publicExtendedKey));
    bytes.set([0x04, 0x35, 0x87, 0xcf], 0);
    return b58checkEncode(bytes);
  };
  const testA = T(nodeA);
  const testB = T(nodeB);
  const body = `wsh(sortedmulti(2,[${fingerprint}/48h/1h/0h/2h]${testA}/0/*,${testB}/0/*))`;
  const policy = buildBip388Policy({ receiveDescriptor: withSum(body), ...codec });
  assert.equal(policy.descriptorTemplate, "wsh(sortedmulti(2,@0/**,@1/**))");
  assert.deepEqual(policy.keys, [
    `[${fingerprint}/48'/1'/0'/2']${testA}`,
    testB,
  ]);
});

test("every hardened step of an origin is written with an apostrophe", () => {
  const withSum = (body) => `${body}#${descriptorChecksum(body)}`;
  const body = `wsh(sortedmulti(1,[${fingerprint}/48H/10h/0h/25h/3'/7]${nodeA.publicExtendedKey}/0/*))`;
  const policy = buildBip388Policy({ receiveDescriptor: withSum(body) });
  assert.deepEqual(policy.keys, [
    `[${fingerprint}/48'/10'/0'/25'/3'/7]${nodeA.publicExtendedKey}`,
  ]);
});

test("the file name needs both numbers of the policy", () => {
  const fallback = bip388PolicyFilename({});
  const rows = [
    { label: "m without n", wallet: { m: 2 } },
    { label: "n without m", wallet: { n: 3 } },
    { label: "n is a string", wallet: { m: 2, n: "3" } },
  ];
  for (const row of rows) {
    assert.equal(bip388PolicyFilename(row.wallet), fallback, row.label);
  }
  assert.notEqual(bip388PolicyFilename({ m: 2, n: 3 }), fallback, "integer m and n");
});

test("filename names the policy", () => {
  assert.equal(bip388PolicyFilename({ m: 2, n: 3 }), "entropylab-msig-2of3-bip388.txt");
  assert.equal(bip388PolicyFilename({}), "entropylab-bip388.txt");
});
