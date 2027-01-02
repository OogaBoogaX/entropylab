import test from "node:test";
import assert from "node:assert/strict";
import { mnemonicToSeedSync } from "../src/js/bip39.js";
import { HDKey } from "../src/js/hdkey.js";
import { base58checkDecode, base58checkEncode } from "../src/js/base58.js";
import { descriptorChecksum } from "../src/js/core-importdescriptors.js";
import { checkDescriptorKeyReuse } from "../src/js/descriptor-reuse.js";

// BIP-39 test vector: the "abandon … about" mnemonic.
const MNEMONIC = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const master = HDKey.fromMasterSeed(mnemonicToSeedSync(MNEMONIC));
const X = master.derive("m/84'/0'/0'").publicExtendedKey;
const Y = master.derive("m/84'/0'/1'").publicExtendedKey;

const NUMS = "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0";

const hex = (bytes) => Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");

function withVersion(key, version) {
  const raw = base58checkDecode(key);
  const next = new Uint8Array(raw);
  next[0] = version >>> 24 & 255;
  next[1] = version >>> 16 & 255;
  next[2] = version >>> 8 & 255;
  next[3] = version & 255;
  return base58checkEncode(next);
}

function assertCode(fn, code) {
  let message = null;
  try {
    fn();
  } catch (error) {
    message = error.message;
  }
  assert.ok(message !== null, `expected a refusal with ${code}:`);
  assert.ok(message.startsWith(`${code}:`), `expected ${code}:, got ${message}`);
}

test("wpkh(X/<0;1>/*) expands to two branches with no reuse", () => {
  const result = checkDescriptorKeyReuse(`wpkh(${X}/<0;1>/*)`);
  assert.equal(result.branches, 2);
  assert.equal(result.indexes, 20);
  assert.equal(result.keys, 1);
  assert.equal(result.collisionCount, 0);
  assert.deepEqual(result.collisions, []);
});

test("wpkh(X/<0;0>/*) reports the same key in both branches", () => {
  const result = checkDescriptorKeyReuse(`wpkh(${X}/<0;0>/*)`);
  assert.equal(result.branches, 2);
  assert.equal(result.keys, 1);
  assert.equal(result.collisionCount, 20);
  assert.equal(result.collisions.length, 20);
  for (const collision of result.collisions) {
    assert.equal(collision.first.branch, 0);
    assert.equal(collision.second.branch, 1);
    assert.equal(collision.first.slot, 0);
    assert.equal(collision.second.slot, 0);
    assert.equal(collision.first.index, collision.second.index);
  }
});

test("wsh(multi(2,X/<0;1>/*,X/<1;2>/*)) reports cross-branch reuse a branch-0-only check misses", () => {
  const result = checkDescriptorKeyReuse(`wsh(multi(2,${X}/<0;1>/*,${X}/<1;2>/*))`);
  assert.equal(result.branches, 2);
  assert.equal(result.keys, 2);
  assert.equal(result.collisionCount, 20);
  // Branch 0 alone derives X/0/i (slot 0) and X/1/i (slot 1): all distinct,
  // so a Core check that only looks at branch 0 sees nothing wrong.
  const account = HDKey.fromExtendedKey(X);
  const branch0 = new Set();
  for (let i = 0; i < 20; i += 1) {
    branch0.add(hex(account.derive(`m/0/${i}`).publicKey));
    branch0.add(hex(account.derive(`m/1/${i}`).publicKey));
  }
  assert.equal(branch0.size, 40);
  // The reuse is X/1/i: branch 1 slot 0 against branch 0 slot 1.
  for (const collision of result.collisions) {
    assert.equal(collision.first.branch, 0);
    assert.equal(collision.first.slot, 1);
    assert.equal(collision.second.branch, 1);
    assert.equal(collision.second.slot, 0);
  }
});

test("wsh(sortedmulti(2,X/<0;1>/*,Y/<0;1>/*)) has no reuse", () => {
  const result = checkDescriptorKeyReuse(`wsh(sortedmulti(2,${X}/<0;1>/*,${Y}/<0;1>/*))`);
  assert.equal(result.branches, 2);
  assert.equal(result.keys, 2);
  assert.equal(result.collisionCount, 0);
});

test("wsh(multi(2,X/0/*,X/0/*)) reports the same key twice at every index", () => {
  const result = checkDescriptorKeyReuse(`wsh(multi(2,${X}/0/*,${X}/0/*))`);
  assert.equal(result.branches, 1);
  assert.equal(result.keys, 2);
  assert.equal(result.collisionCount, 20);
  for (const collision of result.collisions) {
    assert.equal(collision.first.slot, 0);
    assert.equal(collision.second.slot, 1);
    assert.equal(collision.first.index, collision.second.index);
  }
});

test("tr(NUMS,sortedmulti_a(2,X/<0;1>/*,Y/<0;1>/*)) has no reuse", () => {
  const result = checkDescriptorKeyReuse(`tr(${NUMS},sortedmulti_a(2,${X}/<0;1>/*,${Y}/<0;1>/*))`);
  assert.equal(result.branches, 2);
  assert.equal(result.keys, 2);
  assert.equal(result.collisionCount, 0);
});

test("SLIP-132 spellings behave exactly like the xpub", () => {
  const ypub = withVersion(X, 0x049d7cb2);
  const zpub = withVersion(X, 0x04b24746);
  const expected = checkDescriptorKeyReuse(`wpkh(${X}/<0;1>/*)`);
  assert.deepEqual(checkDescriptorKeyReuse(`wpkh(${ypub}/<0;1>/*)`), expected);
  assert.deepEqual(checkDescriptorKeyReuse(`wpkh(${zpub}/<0;1>/*)`), expected);
});

test("a valid checksum is accepted and a wrong one refused", () => {
  const body = `wpkh(${X}/<0;1>/*)`;
  const checksum = descriptorChecksum(body);
  assert.equal(checkDescriptorKeyReuse(`${body}#${checksum}`).branches, 2);
  const wrong = checksum.slice(0, 7) + (checksum[7] === "q" ? "p" : "q");
  assertCode(() => checkDescriptorKeyReuse(`${body}#${wrong}`), "checksum");
});

test("private key material is refused without echoing the key", () => {
  const xprv = master.derive("m/84'/0'/0'").privateExtendedKey;
  const zprv = withVersion(xprv, 0x04b2430c);
  const wif = base58checkEncode(Uint8Array.from([0x80, ...new Uint8Array(32).fill(1), 0x01]));
  assert.match(wif, /^[5KL9c][1-9A-HJ-NP-Za-km-z]{50,51}$/);
  for (const secret of [xprv, zprv, wif]) {
    let message = null;
    try {
      checkDescriptorKeyReuse(`wpkh(${secret}/0/*)`);
    } catch (error) {
      message = error.message;
    }
    assert.ok(message !== null, "expected a refusal");
    assert.ok(message.startsWith("private:"), message);
    assert.ok(!message.includes(secret), "the message must not echo the key");
  }
});

test("every spelling of a private key is refused as a private key", () => {
  const xprv = master.derive("m/84'/0'/0'").privateExtendedKey;
  const wif = (version, compressed) => {
    const bytes = [version, ...Array(32).fill(1)];
    if (compressed) bytes.push(1);
    return base58checkEncode(Uint8Array.from(bytes));
  };
  const rows = [
    ["yprv", withVersion(xprv, 0x049d7878)],
    ["Yprv", withVersion(xprv, 0x0295b005)],
    ["Zprv", withVersion(xprv, 0x02aa7a99)],
    ["tprv", withVersion(xprv, 0x04358394)],
    ["uprv", withVersion(xprv, 0x044a4e28)],
    ["vprv", withVersion(xprv, 0x045f18bc)],
    ["Uprv", withVersion(xprv, 0x024285b5)],
    ["Vprv", withVersion(xprv, 0x02575048)],
    ["c", wif(0xef, true)],
    ["9", wif(0xef, false)],
    ["5", wif(0x80, false)],
  ];
  for (const [label, secret] of rows) {
    assert.ok(secret.startsWith(label), label);
    assertCode(() => checkDescriptorKeyReuse(`wpkh(${secret}/0/*)`, { indexes: 1 }), "private");
  }
  assert.equal(checkDescriptorKeyReuse(`wpkh(${X}/0/*)`, { indexes: 1 }).keys, 1, "xpub control");
});

test("every supported wrapper gives its keys", () => {
  const twoKeyWrappers = [
    ["wsh(multi)", (a, b) => `wsh(multi(2,${a},${b}))`],
    ["wsh(sortedmulti)", (a, b) => `wsh(sortedmulti(2,${a},${b}))`],
    ["sh(multi)", (a, b) => `sh(multi(2,${a},${b}))`],
    ["sh(sortedmulti)", (a, b) => `sh(sortedmulti(2,${a},${b}))`],
    ["sh(wsh(multi))", (a, b) => `sh(wsh(multi(2,${a},${b})))`],
    ["sh(wsh(sortedmulti))", (a, b) => `sh(wsh(sortedmulti(2,${a},${b})))`],
    ["tr(multi_a)", (a, b) => `tr(${NUMS},multi_a(2,${a},${b}))`],
    ["tr(sortedmulti_a)", (a, b) => `tr(${NUMS},sortedmulti_a(2,${a},${b}))`],
    ["tr with uppercase NUMS", (a, b) => `tr(${NUMS.toUpperCase()},multi_a(2,${a},${b}))`]
  ];
  for (const [label, wrapper] of twoKeyWrappers) {
    const repeated = checkDescriptorKeyReuse(wrapper(`${X}/0/*`, `${X}/0/*`), { indexes: 1 });
    assert.equal(repeated.keys, 2, label);
    assert.equal(repeated.collisionCount, 1, label);
    assert.equal(repeated.collisions[0].first.slot, 0, label);
    assert.equal(repeated.collisions[0].second.slot, 1, label);
    const distinct = checkDescriptorKeyReuse(wrapper(`${X}/0/*`, `${Y}/0/*`), { indexes: 1 });
    assert.equal(distinct.keys, 2, label);
    assert.equal(distinct.collisionCount, 0, label);
  }

  const oneKeyWrappers = [
    ["pkh", (a) => `pkh(${a})`],
    ["wpkh", (a) => `wpkh(${a})`],
    ["sh(wpkh)", (a) => `sh(wpkh(${a}))`],
    ["tr key path", (a) => `tr(${a})`]
  ];
  for (const [label, wrapper] of oneKeyWrappers) {
    const repeated = checkDescriptorKeyReuse(wrapper(`${X}/<0;0>/*`), { indexes: 1 });
    assert.equal(repeated.keys, 1, label);
    assert.equal(repeated.branches, 2, label);
    assert.equal(repeated.collisionCount, 1, label);
    const distinct = checkDescriptorKeyReuse(wrapper(`${X}/<0;1>/*`), { indexes: 1 });
    assert.equal(distinct.collisionCount, 0, label);
  }
});

test("a wrapper that is misshapen or not supported is refused", () => {
  const a = `${X}/0/*`;
  const b = `${Y}/0/*`;
  const rows = [
    ["pkh takes one key", `pkh(${a},${b})`, `pkh(${a})`],
    ["sh takes one argument", `sh(wpkh(${a}),wpkh(${b}))`, `sh(wpkh(${a}))`],
    ["sh(wpkh) takes one key", `sh(wpkh(${a},${b}))`, `sh(wpkh(${a}))`],
    ["sh does not accept pkh", `sh(pkh(${a}))`, `sh(wpkh(${a}))`],
    ["sh(wsh) takes one script", `sh(wsh(multi(1,${a}),multi(1,${b})))`, `sh(wsh(multi(1,${a})))`],
    ["sh(wsh) does not accept thresh", `sh(wsh(thresh(1,${a})))`, `sh(wsh(multi(1,${a})))`],
    ["wsh takes one argument", `wsh(multi(1,${a}),multi(1,${b}))`, `wsh(multi(1,${a}))`],
    ["wsh does not accept thresh", `wsh(thresh(1,${a}))`, `wsh(multi(1,${a}))`],
    ["tr script path requires NUMS", `tr(${a},multi_a(1,${b}))`, `tr(${NUMS},multi_a(1,${b}))`],
    ["tr does not accept thresh", `tr(${NUMS},thresh(1,${a}))`, `tr(${NUMS},multi_a(1,${a}))`],
    ["multi threshold must be numeric", `wsh(multi(x,${a}))`, `wsh(multi(1,${a}))`],
    ["multi needs a key", `wsh(multi(1))`, `wsh(multi(1,${a}))`],
    ["trailing text is not a descriptor", `wpkh(${a})x`, `wpkh(${a})`]
  ];
  for (const [label, refused, control] of rows) {
    assertCode(() => checkDescriptorKeyReuse(refused, { indexes: 1 }), "unsupported");
    assert.ok(checkDescriptorKeyReuse(control, { indexes: 1 }).keys > 0, label);
  }
});

test("a key origin in front of the key is read and a malformed one refused", () => {
  const baseline = checkDescriptorKeyReuse(`wsh(multi(2,${X}/0/*,${X}/0/*))`, { indexes: 1 });
  assert.equal(baseline.collisionCount, 1);
  const origins = [
    ["h suffix origin steps", "[aabbccdd/48h/0h/0h/2h]"],
    ["apostrophe origin steps", "[aabbccdd/48'/0'/0'/2']"],
    ["mixed origin steps", "[aabbccdd/48H/5]"],
    ["fingerprint-only origin", "[aabbccdd]"]
  ];
  for (const [label, origin] of origins) {
    const result = checkDescriptorKeyReuse(`wsh(multi(2,${origin}${X}/0/*,${X}/0/*))`, { indexes: 1 });
    assert.deepEqual(result, baseline, label);
  }

  const malformed = [
    ["seven fingerprint digits", "[aabbccd/48h]"],
    ["non-hex fingerprint digit", "[aabbccdg/48h]"],
    ["letter in an origin step", "[aabbccdd/4x]"],
    ["double hardened suffix", "[aabbccdd/48hh]"],
    ["missing closing bracket", "[aabbccdd/48h"]
  ];
  for (const [label, origin] of malformed) {
    assertCode(() => checkDescriptorKeyReuse(`wpkh(${origin}${X}/0/*)`, { indexes: 1 }), "unsupported");
    const control = checkDescriptorKeyReuse(`wpkh([aabbccdd/48h]${X}/0/*)`, { indexes: 1 });
    assert.ok(control.keys > 0, label);
  }
});

test("steps below the key", () => {
  const rows = [
    ["hardened h in the first step", "/0h/0/*", "hardened", "/0/0/*"],
    ["hardened H in the second step", "/0/0H/*", "hardened", "/0/0/*"],
    ["hardened numeric step", "/2147483648/*", "hardened", "/2147483647/*"],
    ["multipath before another step", "/<0;1>/2/*", "unsupported", "/2/<0;1>/*"],
    ["non-numeric multipath value", "/<0;x>/*", "unsupported", "/<0;1>/*"],
    ["hardened numeric multipath value", "/<0;2147483648>/*", "unsupported", "/<0;2147483647>/*"],
    ["empty path step", "//0/*", "unsupported", "/0/*"],
    ["apostrophe after the key", "'/0/*", "unsupported", "/0/*"]
  ];
  for (const [label, tail, code, controlTail] of rows) {
    assertCode(() => checkDescriptorKeyReuse(`wpkh(${X}${tail})`, { indexes: 1 }), code);
    const control = checkDescriptorKeyReuse(`wpkh(${X}${controlTail})`, { indexes: 1 });
    assert.ok(control.keys > 0, label);
  }
});

test("every SLIP-132 public spelling is read as the same key", () => {
  const rows = [
    ["ypub", 0x049d7cb2],
    ["zpub", 0x04b24746],
    ["Ypub", 0x0295b43f],
    ["Zpub", 0x02aa7ed3],
    ["tpub", 0x043587cf],
    ["upub", 0x044a5262],
    ["vpub", 0x045f1cf6],
    ["Upub", 0x024289ef],
    ["Vpub", 0x02575483]
  ];
  for (const [prefix, version] of rows) {
    const key = withVersion(X, version);
    assert.ok(key.startsWith(prefix), prefix);
    const result = checkDescriptorKeyReuse(`wsh(multi(2,${key}/0/*,${X}/0/*))`, { indexes: 1 });
    assert.equal(result.collisionCount, 1, prefix);
    assert.equal(result.collisions[0].second.path, "xpub…/0/0", prefix);
    assert.equal(result.collisions[0].first.path, `${prefix}…/0/0`, prefix);
  }

  const unknown = withVersion(X, 0x049d7cb3);
  assert.ok(unknown.startsWith("ypub"), "unknown version keeps the ypub spelling");
  assertCode(() => checkDescriptorKeyReuse(`wpkh(${unknown}/0/*)`, { indexes: 1 }), "unsupported");
  const control = checkDescriptorKeyReuse(`wpkh(${withVersion(X, 0x049d7cb2)}/0/*)`, { indexes: 1 });
  assert.ok(control.keys > 0, "known ypub version is the control");
});

test("the limits hold at their exact values", () => {
  const single = `wpkh(${X}/0/*)`;
  const one = checkDescriptorKeyReuse(single, { indexes: 1 });
  assert.equal(one.indexes, 1);
  assert.equal(checkDescriptorKeyReuse(single, { indexes: 1000 }).indexes, 1000);

  const twentyKeys = Array(20).fill(`${X}/0/*`).join(",");
  assert.equal(checkDescriptorKeyReuse(`wsh(multi(1,${twentyKeys}))`, { indexes: 1 }).keys, 20);
  assert.equal(checkDescriptorKeyReuse(`wpkh(${X}/<0;1;2;3;4;5;6;7>/*)`, { indexes: 1 }).branches, 8);
  assert.deepEqual(checkDescriptorKeyReuse(`  \n${single}  \n`, { indexes: 1 }), one);

  const tenKeys = Array(10).fill(`${X}/<0;1>/*`).join(",");
  const descriptor = `wsh(multi(1,${tenKeys}))`;
  // Ten keys need 10 * 2 * (1 + indexes) derivations: 20,000 at 999 and 20,020 at 1000.
  assert.equal(checkDescriptorKeyReuse(descriptor, { indexes: 999 }).keys, 10);
  assertCode(() => checkDescriptorKeyReuse(descriptor, { indexes: 1000 }), "limit");
});

test("a hit names where the key was first seen and every later place", () => {
  const result = checkDescriptorKeyReuse(`wsh(multi(2,${X}/5/<0;1>/*,${X}/5/1/*))`, { indexes: 1 });
  assert.equal(result.branches, 2);
  assert.equal(result.collisionCount, 2);
  const P = { branch: 0, slot: 1, index: 0, path: "xpub…/5/1/0" };
  assert.deepEqual(
    result.collisions.map(({ first, second }) => [first, second]),
    [
      [P, { branch: 1, slot: 0, index: 0, path: "xpub…/5/1/0" }],
      [P, { branch: 1, slot: 1, index: 0, path: "xpub…/5/1/0" }]
    ]
  );
});

test("multipath length mismatch is refused", () => {
  assertCode(() => checkDescriptorKeyReuse(`wsh(multi(2,${X}/<0;1>/*,${Y}/<0;1;2>/*))`), "multipath-length");
});

test("hardened derivation after the extended key is refused", () => {
  assertCode(() => checkDescriptorKeyReuse(`wpkh(${X}/0h/*)`), "hardened");
  assertCode(() => checkDescriptorKeyReuse(`wpkh(${X}/0'/*)`), "hardened");
});

test("a non-ranged key is refused", () => {
  assertCode(() => checkDescriptorKeyReuse(`wpkh(${X}/0)`), "unranged");
  assertCode(() => checkDescriptorKeyReuse(`wpkh(${X})`), "unranged");
});

test("a key that is missing or hardened at its end, and an empty text, are refused with the right reason", () => {
  const rows = [
    ["wpkh(/0/*)", "unsupported"],
    ["wpkh([aabbccdd/84h/0h/0h]/0/*)", "unsupported"],
    [`wpkh(${X}/0/*h)`, "hardened"],
    [`wpkh(${X}/0/*')`, "hardened"],
    ["", "unsupported"],
    ["   ", "unsupported"],
    [undefined, "unsupported"],
  ];
  for (const [text, code] of rows) {
    assertCode(() => checkDescriptorKeyReuse(text, { indexes: 1 }), code);
  }
  assert.equal(checkDescriptorKeyReuse(`wpkh([aabbccdd/84h/0h/0h]${X}/0/*)`, { indexes: 1 }).keys, 1);
  const messageOf = (text) => { try { checkDescriptorKeyReuse(text); } catch (error) { return error.message; } return null; };
  const empty = messageOf("");
  assert.equal(empty, messageOf("   "));
  assert.equal(empty, messageOf(undefined));
  assert.notEqual(empty, null);
  const other = messageOf("no descriptor");
  assert.notEqual(other, null);
  assert.notEqual(empty, other);
});

test("white space around a pasted descriptor is dropped; white space inside it or a wrong text behind it is refused", () => {
  const body = `wpkh(${X}/<0;1>/*)`;
  const pasted = `${body}#${descriptorChecksum(body)}`;
  const control = checkDescriptorKeyReuse(pasted, { indexes: 2 });
  for (const text of [
    `${pasted}\n`,
    `\n${pasted}`,
    `  ${pasted}\r\n`,
  ]) {
    assert.deepEqual(checkDescriptorKeyReuse(text, { indexes: 2 }), control, JSON.stringify(text));
  }
  assert.equal(control.branches, 2);
  assert.equal(checkDescriptorKeyReuse(`${body}\n`, { indexes: 2 }).branches, 2, "a line break and no checksum");
  const rows = [
    [`${body}\n#${descriptorChecksum(body)}`, "unsupported"],
    [`wpkh(${X}\n/<0;1>/*)`, "unsupported"],
    [`${pasted}x`, "checksum"],
    [`${body}#`, "checksum"],
    [`${pasted}#${descriptorChecksum(body)}`, "unsupported"],
  ];
  for (const [text, code] of rows) {
    assertCode(() => checkDescriptorKeyReuse(text, { indexes: 2 }), code);
  }
});

test("limits are refused", () => {
  const descriptor = `wpkh(${X}/<0;1>/*)`;
  assertCode(() => checkDescriptorKeyReuse(descriptor, { indexes: 0 }), "limit");
  assertCode(() => checkDescriptorKeyReuse(descriptor, { indexes: 1001 }), "limit");
  assertCode(() => checkDescriptorKeyReuse(descriptor, { indexes: 1.5 }), "limit");
  const manyKeys = Array.from({ length: 21 }, () => `${X}/0/*`).join(",");
  assertCode(() => checkDescriptorKeyReuse(`wsh(multi(2,${manyKeys}))`), "limit");
  const manyValues = Array.from({ length: 9 }, (_, i) => i).join(";");
  assertCode(() => checkDescriptorKeyReuse(`wpkh(${X}/<${manyValues}>/*)`), "limit");
  const twentyKeys = Array.from({ length: 20 }, () => `${X}/<0;1>/*`).join(",");
  assertCode(() => checkDescriptorKeyReuse(`wsh(multi(2,${twentyKeys}))`, { indexes: 1000 }), "limit");
});

test("the collision list is capped at 20 while the count is complete", () => {
  const result = checkDescriptorKeyReuse(`wsh(multi(2,${X}/0/*,${X}/0/*))`, { indexes: 30 });
  assert.equal(result.collisionCount, 30);
  assert.equal(result.collisions.length, 20);
});

test("reported pubkeys match HDKey derivation", () => {
  const result = checkDescriptorKeyReuse(`wpkh(${X}/<0;0>/*)`, { indexes: 3 });
  assert.equal(result.collisionCount, 3);
  const account = HDKey.fromExtendedKey(X);
  for (const collision of result.collisions) {
    assert.equal(collision.pubkey, hex(account.derive(`m/0/${collision.first.index}`).publicKey));
    // No fixed steps, one multipath value (0), then the index: xpub…/0/i.
    assert.equal(collision.first.path, `xpub…/0/${collision.first.index}`);
    assert.equal(collision.second.path, `xpub…/0/${collision.second.index}`);
  }
});

// Red-team on 94a96ec (DR-3): the budget counts the fixed steps walked to
// each branch node, not only the indexes below it.
test("the derivation budget includes fixed path steps", () => {
  const steps = Array.from({ length: 40 }, (_, i) => String(i)).join("/");
  const keys = Array.from({ length: 20 }, () => `${X}/${steps}/*`).join(",");
  // 20 keys x (40 steps + 990 indexes) = 20,600 > 20,000, though 20 x 990 = 19,800 alone would pass.
  assert.throws(() => checkDescriptorKeyReuse(`wsh(multi(1,${keys}))`, { indexes: 990 }), /^Error: limit:/);
});
