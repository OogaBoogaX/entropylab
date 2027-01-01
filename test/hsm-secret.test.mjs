import test from "node:test";
import assert from "node:assert/strict";
import { createHash, createHmac, hkdfSync } from "node:crypto";
import { mnemonicToSeedSync } from "@scure/bip39";
import { HDKey } from "../src/js/hdkey.js";

import {
  HSM_SECRET_ENCRYPTED,
  HSM_SECRET_INVALID,
  HSM_SECRET_MNEMONIC_NO_PASS,
  HSM_SECRET_MNEMONIC_WITH_PASS,
  HSM_SECRET_PLAIN,
  deriveClnNode,
  detectHsmSecretType,
  hkdfSha256,
  hmacSha256,
  readClnMnemonic,
} from "../src/js/hsm-secret.js";
import { secp256k1Ready } from "../src/js/secp256k1.js";
import { hashesReady } from "../src/js/hashes.js";

await Promise.all([secp256k1Ready, hashesReady]);

// CLN v26.06.9, tests/test_wallet.py: the mnemonic hsm_secret that
// `lightning-hsmtool generatehsm` writes with no passphrase.
const ABANDON = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const RITUAL = "ritual idle hat sunny universe pluck key alpha wing cake have wedding";

const utf8 = (text) => new TextEncoder().encode(text);
const toHex = (bytes) => Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
const fromHex = (text) => Uint8Array.from(text.match(/../g), (byte) => parseInt(byte, 16));

// A type-2 hsm_secret: 32 zero bytes (the "no passphrase" marker) followed by
// the mnemonic text, exactly as `lightning-hsmtool generatehsm` writes it.
const type2File = (mnemonic) => {
  const words = utf8(mnemonic);
  const file = new Uint8Array(32 + words.length);
  file.set(words, 32);
  return file;
};

// Every refusal must be a keyed error: `code` is the stable machine
// identifier and `key` is a non-empty translatable string. Tests never pin
// the English sentence itself (AGENTS.md).
const refusal = (input) => {
  try {
    readClnMnemonic(input);
  } catch (error) {
    assert.equal(typeof error.key, "string", "refusals must carry a translatable key");
    assert.ok(error.key.length > 0, "the refusal key must not be empty");
    return error;
  }
  assert.fail("readClnMnemonic accepted input it must refuse");
};

const wipedDuring = (run) => {
  const counts = new Map();
  const originalFill = Uint8Array.prototype.fill;
  Uint8Array.prototype.fill = function (...args) {
    if (args.length === 1 && args[0] === 0) {
      const hex = toHex(this);
      counts.set(hex, (counts.get(hex) ?? 0) + 1);
    }
    return originalFill.apply(this, args);
  };

  const used = new Set();
  const originalSet = Uint8Array.prototype.set;
  Uint8Array.prototype.set = function (...args) {
    used.add(this);
    if (args[0] instanceof Uint8Array) used.add(args[0]);
    return originalSet.apply(this, args);
  };

  let result;
  let error;
  try {
    result = run();
  } catch (caught) {
    error = caught;
  } finally {
    delete Uint8Array.prototype.fill;
    delete Uint8Array.prototype.set;
  }

  return {
    result,
    error,
    count: (bytes) => counts.get(toHex(bytes)) ?? 0,
    unwiped: (...ours) => {
      // Skip caller/result buffers, WebAssembly memory (>= 64 KiB), and public counters.
      const buffers = new Set(ours.map((bytes) => bytes.buffer));
      return [...used].filter(
        (bytes) =>
          !buffers.has(bytes.buffer) &&
          bytes.buffer.byteLength < 65_536 &&
          bytes.length !== 1 &&
          bytes.some((byte) => byte !== 0),
      );
    },
  };
};

test("detectHsmSecretType mirrors CLN's length and prefix rules", () => {
  assert.equal(detectHsmSecretType(new Uint8Array(31)), HSM_SECRET_INVALID);
  assert.equal(detectHsmSecretType(new Uint8Array(32)), HSM_SECRET_PLAIN);
  assert.equal(detectHsmSecretType(new Uint8Array(73)), HSM_SECRET_ENCRYPTED);
  assert.equal(detectHsmSecretType(type2File(ABANDON)), HSM_SECRET_MNEMONIC_NO_PASS);
  const withPassphrase = type2File(RITUAL);
  withPassphrase[0] = 0x42;
  assert.equal(detectHsmSecretType(withPassphrase), HSM_SECRET_MNEMONIC_WITH_PASS);
});

test("hmacSha256 matches RFC 4231 test case 1", () => {
  const key = new Uint8Array(20).fill(0x0b);
  const mac = hmacSha256(key, utf8("Hi There"));
  assert.equal(toHex(mac), "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
});

test("hkdfSha256 matches RFC 5869 test case 1", () => {
  const ikm = new Uint8Array(22).fill(0x0b);
  const salt = fromHex("000102030405060708090a0b0c");
  const info = fromHex("f0f1f2f3f4f5f6f7f8f9");
  const okm = hkdfSha256(ikm, salt, info, 42);
  assert.equal(
    toHex(okm),
    "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
  );
});

test("hmacSha256 takes keys around the block size as RFC 2104 says", () => {
  const message = utf8("EntropyLab HMAC block-size boundary");
  for (const keyLength of [0, 1, 63, 64, 65, 128]) {
    const key = Uint8Array.from(
      { length: keyLength },
      (_, index) => (index * 7 + 1) & 255,
    );
    const expected = createHmac("sha256", key).update(message).digest("hex");
    assert.equal(
      toHex(hmacSha256(key, message)),
      expected,
      `HMAC differed for a ${keyLength}-byte key`,
    );
  }
});

test("hmacSha256 wipes its key block, pads and hashes", () => {
  const message = utf8("Hi There");
  const sha256 = (bytes) =>
    new Uint8Array(createHash("sha256").update(bytes).digest());

  for (const keyLength of [20, 65]) {
    const key = Uint8Array.from(
      { length: keyLength },
      (_, index) => (index * 7 + 1) & 255,
    );
    const originalKey = key.slice();
    const hashedKey = keyLength > 64 ? sha256(key) : null;
    const block = new Uint8Array(64);
    block.set(hashedKey ?? key);
    const inner = block.map((byte) => byte ^ 0x36);
    const outer = block.map((byte) => byte ^ 0x5c);
    const innerInput = Uint8Array.from([...inner, ...message]);
    const innerHash = sha256(innerInput);
    const outerInput = Uint8Array.from([...outer, ...innerHash]);
    const expected = sha256(outerInput);

    const { result, error, count, unwiped } = wipedDuring(() => hmacSha256(key, message));
    assert.ifError(error, `hmacSha256 threw for a ${keyLength}-byte key`);
    assert.equal(
      toHex(result),
      toHex(expected),
      `HMAC result differed for a ${keyLength}-byte key`,
    );
    assert.deepEqual(
      key,
      originalKey,
      `hmacSha256 modified its ${keyLength}-byte key`,
    );

    const expectedWipes = [
      ["key block", block],
      ["inner pad", inner],
      ["outer pad", outer],
      ["inner input", innerInput],
      ["inner hash", innerHash],
      ["outer input", outerInput],
    ];
    if (hashedKey) expectedWipes.push(["hashed key", hashedKey]);
    for (const [name, bytes] of expectedWipes) {
      assert.ok(
        count(bytes) >= 1,
        `the ${name} was not wiped for a ${keyLength}-byte key`,
      );
    }
    assert.equal(
      unwiped(key, message, result).length,
      0,
      `an array it used still holds data for a ${keyLength}-byte key`,
    );
  }
});

test("hkdfSha256 wipes its key, its blocks and its inputs", () => {
  const ikm = new Uint8Array(22).fill(0x0b);
  const salt = fromHex("000102030405060708090a0b0c");
  const info = fromHex("f0f1f2f3f4f5f6f7f8f9");
  const originalIkm = ikm.slice();
  const originalSalt = salt.slice();
  const originalInfo = info.slice();

  const prk = new Uint8Array(createHmac("sha256", salt).update(ikm).digest());
  const input1 = Uint8Array.from([...info, 0x01]);
  const t1 = new Uint8Array(createHmac("sha256", prk).update(input1).digest());
  const input2 = Uint8Array.from([...t1, ...info, 0x02]);
  const t2 = new Uint8Array(createHmac("sha256", prk).update(input2).digest());
  const expected = Uint8Array.from([...t1, ...t2]).slice(0, 42);

  const { result, error, count, unwiped } = wipedDuring(() =>
    hkdfSha256(ikm, salt, info, 42),
  );
  assert.ifError(error, "HKDF threw for RFC 5869 test case 1");
  assert.equal(
    toHex(result),
    toHex(expected),
    "HKDF output differed from T1 and T2 truncated to 42 bytes",
  );
  assert.deepEqual(ikm, originalIkm, "HKDF modified the RFC 5869 IKM");
  assert.deepEqual(salt, originalSalt, "HKDF modified the RFC 5869 salt");
  assert.deepEqual(info, originalInfo, "HKDF modified the RFC 5869 info");

  for (const [name, bytes] of [
    ["PRK", prk],
    ["T1", t1],
    ["T2", t2],
    ["info plus counter 1", input1],
    ["T1 plus info and counter 2", input2],
  ]) {
    assert.ok(count(bytes) >= 1, `HKDF did not wipe ${name}`);
  }
  assert.equal(
    unwiped(ikm, salt, info, result).length,
    0,
    "HKDF: an array it used still holds data",
  );
});

test("hkdfSha256 wipes the output made so far when a later block fails", () => {
  const ikm = new Uint8Array(22).fill(0x0b);
  const salt = fromHex("000102030405060708090a0b0c");
  const info = fromHex("f0f1f2f3f4f5f6f7f8f9");
  const prk = new Uint8Array(createHmac("sha256", salt).update(ikm).digest());
  const input1 = Uint8Array.from([...info, 0x01]);
  const t1 = new Uint8Array(createHmac("sha256", prk).update(input1).digest());
  const partialOutput = new Uint8Array(42);
  partialOutput.set(t1);

  const infoError = new Error("info failed");
  let reads = 0;
  Object.defineProperty(info, "length", {
    configurable: true,
    get() {
      reads += 1;
      if (reads > 2) throw infoError;
      return 10;
    },
  });

  const { error, count, unwiped } = wipedDuring(() => hkdfSha256(ikm, salt, info, 42));
  assert.equal(error, infoError, "HKDF did not propagate the info.length failure");
  assert.ok(reads >= 3, "HKDF did not reach the failing third info.length read");
  assert.ok(
    count(partialOutput) >= 1,
    "HKDF did not wipe T1 followed by the 10 unwritten zero bytes",
  );
  assert.ok(count(prk) >= 1, "HKDF did not wipe the PRK after the info failure");
  assert.ok(count(t1) >= 1, "HKDF did not wipe T1 after the info failure");
  assert.equal(
    unwiped(ikm, salt, info).length,
    0,
    "HKDF failure: an array it used still holds data",
  );
});

test("deriveClnNode wipes the seed, the node key, the account key and the master key", () => {
  const seed = mnemonicToSeedSync(ABANDON, "");
  const nodeKey = new Uint8Array(
    hkdfSync(
      "sha256",
      seed.subarray(0, 32),
      new Uint8Array(4),
      utf8("nodeid"),
      32,
    ),
  );

  const originalWipe = HDKey.prototype.wipePrivateData;
  const wipedKeys = [];
  HDKey.prototype.wipePrivateData = function (...args) {
    const privateKey = this._privateKey;
    wipedKeys.push({
      depth: this.depth,
      privateKey,
      hadPrivateKey:
        privateKey instanceof Uint8Array &&
        privateKey.length > 0 &&
        privateKey.some((byte) => byte !== 0),
    });
    return originalWipe.apply(this, args);
  };

  let observation;
  try {
    observation = wipedDuring(() => deriveClnNode(ABANDON, "bitcoin"));
  } finally {
    HDKey.prototype.wipePrivateData = originalWipe;
  }

  assert.ifError(
    observation.error,
    "deriveClnNode threw for ABANDON on the bitcoin network",
  );
  assert.ok(
    observation.count(seed) >= 1,
    "deriveClnNode did not wipe the BIP39 seed",
  );
  assert.ok(
    observation.count(nodeKey) >= 2,
    "the node key was not wiped both as an HKDF block and as the returned key",
  );

  // unwiped() lists non-zero set() sources/targets, including public keys and chain codes, so it need not be empty.
  const unwiped = observation.unwiped();
  for (const [name, secret] of [
    ["seed's first half", seed.subarray(0, 32)],
    ["node key", nodeKey],
  ]) {
    const secretHex = toHex(secret);
    assert.equal(
      unwiped.some((bytes) =>
        toHex(new Uint8Array(bytes.buffer)).includes(secretHex),
      ),
      false,
      `an unwiped array still contains the ${name}`,
    );
  }

  for (const [depth, name] of [
    [0, "master"],
    [3, "account"],
  ]) {
    assert.ok(
      wipedKeys.some(
        (entry) => entry.depth === depth && entry.hadPrivateKey,
      ),
      `the ${name} key at depth ${depth} was not wiped with a private key present`,
    );
  }
  for (const { depth, privateKey } of wipedKeys) {
    if (!privateKey) continue;
    assert.ok(
      privateKey.every((byte) => byte === 0),
      `the private-key array noted at depth ${depth} was not zero afterwards`,
    );
  }
});

test("hkdfSha256 refuses an output longer than 255 * 32 bytes (RFC 5869)", () => {
  const ikm = new Uint8Array(22).fill(0x0b);
  const salt = fromHex("000102030405060708090a0b0c");
  const info = fromHex("f0f1f2f3f4f5f6f7f8f9");
  // RFC 5869 §2.3: L <= 255 * HashLen, so 255 * 32 is the largest legal output.
  assert.equal(hkdfSha256(ikm, salt, info, 255 * 32).length, 255 * 32);
  assert.throws(() => hkdfSha256(ikm, salt, info, 255 * 32 + 1), RangeError);
});

test("deriveClnNode reproduces CLN's node id for a type-2 mnemonic", () => {
  const { nodeId } = deriveClnNode(ABANDON, "bitcoin");
  assert.equal(nodeId, "03653e90c1ce4660fd8505dd6d643356e93cfe202af109d382787639dd5890e87d");
});

test("deriveClnNode reproduces CLN's dumponchaindescriptors output", () => {
  const { descriptors } = deriveClnNode(ABANDON, "bitcoin");
  assert.deepEqual(descriptors, [
    "wpkh(xpub6BgBgsespWvERF3LHQu6CnqdvfEvtMcQjYrcRzx53QJjSxarj2afYWcLteoGVky7D3UKDP9QyrLprQ3VCECoY49yfdDEHGCtMMj92pReUsQ/0/*)#hjszq0wk",
    "sh(wpkh(xpub6BgBgsespWvERF3LHQu6CnqdvfEvtMcQjYrcRzx53QJjSxarj2afYWcLteoGVky7D3UKDP9QyrLprQ3VCECoY49yfdDEHGCtMMj92pReUsQ/0/*))#u0t3u3xz",
    "tr(xpub6BgBgsespWvERF3LHQu6CnqdvfEvtMcQjYrcRzx53QJjSxarj2afYWcLteoGVky7D3UKDP9QyrLprQ3VCECoY49yfdDEHGCtMMj92pReUsQ/0/*)#8e7pq23w",
  ]);
});

test("deriveClnNode uses the test-network key version without changing the node id", () => {
  const main = deriveClnNode(ABANDON, "bitcoin");
  const testnet = deriveClnNode(ABANDON, "testnet");
  assert.equal(testnet.nodeId, main.nodeId);
  assert.match(testnet.xpub, /^tpub/);
  assert.ok(testnet.descriptors.every((descriptor) => descriptor.includes(testnet.xpub)));
});

test("signet and regtest derive what testnet derives", () => {
  const testnet = deriveClnNode(ABANDON, "testnet");
  for (const network of ["signet", "regtest"]) {
    const derived = deriveClnNode(ABANDON, network);
    assert.deepEqual(derived, testnet, `${network}: derivation differs from testnet`);
    assert.ok(derived.xpub.startsWith("tpub"), `${network}: xpub does not start with tpub`);
  }
});

test("deriveClnNode without a network means bitcoin", () => {
  assert.deepEqual(
    deriveClnNode(ABANDON),
    deriveClnNode(ABANDON, "bitcoin"),
    "omitting the network did not select bitcoin",
  );
});

test("deriveClnNode takes the words in any case and spacing", () => {
  const words = ABANDON.split(" ");
  const variants = [
    ["capital letters", ABANDON.toUpperCase()],
    [
      "extra spaces and a line break",
      `  ${words.slice(0, 6).join("   ")}\n  ${words.slice(6).join("   ")}  \n`,
    ],
  ];
  const expected = deriveClnNode(ABANDON);
  for (const [name, mnemonic] of variants) {
    assert.deepEqual(deriveClnNode(mnemonic), expected, `${name}: normalization changed the derivation`);
  }
});

test("deriveClnNode refuses words whose checksum does not match", () => {
  const cases = [
    ["twelve abandon words", Array(12).fill("abandon").join(" ")],
    ["last word replaced by zoo", ABANDON.replace(/about$/, "zoo")],
  ];
  for (const [name, mnemonic] of cases) {
    assert.throws(
      () => deriveClnNode(mnemonic),
      (error) => {
        assert.equal(error.code, "hsm-secret-invalid-mnemonic", `${name}: wrong refusal code`);
        assert.equal(typeof error.key, "string", `${name}: refusal key is not a string`);
        assert.ok(error.key.length > 0, `${name}: refusal key is empty`);
        return true;
      },
      `${name}: deriveClnNode accepted an invalid checksum`,
    );
  }
});

test("reading an hsm_secret file wipes its own copy and leaves the file alone", () => {
  // Capitals distinguish the decoded copy from validateMnemonic's lower-case word array.
  const text = ABANDON.toUpperCase();
  const file = type2File(text);
  const originalFile = file.slice();
  const originalFill = Uint8Array.prototype.fill;
  const originalDecode = TextDecoder.prototype.decode;
  const noted = [];
  const decoded = [];
  assert.equal(
    Object.hasOwn(Uint8Array.prototype, "fill"),
    false,
    "the wipe test requires fill to be inherited initially",
  );
  Uint8Array.prototype.fill = function (value, ...args) {
    if (value === 0) noted.push({ array: this, content: this.slice() });
    return originalFill.call(this, value, ...args);
  };
  TextDecoder.prototype.decode = function (input, ...args) {
    if (
      input instanceof Uint8Array &&
      input.buffer.byteLength < 65_536
    ) {
      decoded.push(input);
    }
    return originalDecode.call(this, input, ...args);
  };
  try {
    assert.equal(readClnMnemonic(file), ABANDON, "reading the type-2 file returned different words");
  } finally {
    delete Uint8Array.prototype.fill;
    TextDecoder.prototype.decode = originalDecode;
  }

  const words = utf8(text);
  const wiped = noted.find(({ content }) =>
    content.length === words.length &&
    words.every((byte, index) => content[index] === byte));
  assert.ok(wiped, "no zero-fill call captured a copy containing the mnemonic bytes");
  assert.notEqual(wiped.array, file, "the wiped mnemonic array is the input file itself");
  assert.notEqual(wiped.array.buffer, file.buffer, "the wiped mnemonic copy shares the file's buffer");
  assert.ok(wiped.array.every((byte) => byte === 0), "the mnemonic copy was not completely wiped");
  assert.deepEqual(file, originalFile, "reading the mnemonic changed the hsm_secret file bytes");
  assert.equal(decoded.length, 1, "expected exactly one decoded byte array");
  const [decodedCopy] = decoded;
  assert.equal(
    decodedCopy.length,
    words.length,
    "the decoded array did not have the mnemonic's byte length",
  );
  assert.notEqual(
    decodedCopy.buffer,
    file.buffer,
    "the decoded array shares the file's buffer",
  );
  assert.ok(
    decodedCopy.every((byte) => byte === 0),
    "the decoded array was not completely wiped",
  );
});

test("input that is neither bytes nor text is refused", () => {
  const cases = [
    ["null", null],
    ["undefined", undefined],
    ["a number", 5],
    ["an array of numbers", [1, 2, 3]],
    ["a plain object", {}],
    ["a 40-byte ArrayBuffer", new ArrayBuffer(40)],
    ["a 40-byte Uint8ClampedArray", new Uint8ClampedArray(40)],
  ];
  for (const [name, input] of cases) {
    assert.throws(() => readClnMnemonic(input), TypeError, `readClnMnemonic accepted ${name}`);
    assert.throws(() => detectHsmSecretType(input), TypeError, `detectHsmSecretType accepted ${name}`);
  }
});

test("deriveClnNode refuses inherited object properties as network names", () => {
  for (const network of ["constructor", "__proto__", "toString", "hasOwnProperty"]) {
    assert.throws(
      () => deriveClnNode(ABANDON, network),
      (error) => error.code === "hsm-secret-network" && typeof error.key === "string",
    );
  }
});

test("a type-2 hsm_secret file derives the same node as its words", () => {
  const fromFile = readClnMnemonic(type2File(ABANDON));
  assert.equal(fromFile, ABANDON);
  assert.deepEqual(deriveClnNode(fromFile, "bitcoin"), deriveClnNode(ABANDON, "bitcoin"));
});

test("readClnMnemonic normalizes the words lightning-hsmtool getsecret prints", () => {
  assert.equal(readClnMnemonic(`  ${ABANDON.toUpperCase()}\n`), ABANDON);
});

test("readClnMnemonic refuses every non-type-2 shape with its own code", () => {
  const withPassphrase = type2File(RITUAL);
  withPassphrase[0] = 0x42;
  const cases = [
    ["hsm-secret-plain", new Uint8Array(32).fill(7)],
    ["hsm-secret-encrypted", new Uint8Array(73).fill(7)],
    ["hsm-secret-passphrase", withPassphrase],
    ["hsm-secret-invalid-mnemonic", "abandon ".repeat(12).trim()],
    ["hsm-secret-truncated", type2File("abandon ".repeat(11).trim())],
    ["hsm-secret-trailing", type2File(`${ABANDON} extra`)],
  ];
  for (const [code, input] of cases) {
    const error = refusal(input);
    assert.equal(error.code, code);
  }
});

test("a short hsm_secret file is refused as truncated", () => {
  assert.equal(refusal(new Uint8Array(16)).code, "hsm-secret-truncated");
});
