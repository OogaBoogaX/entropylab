// BIP-138 encrypted backups: the pure module against every official vector,
// then the app-level contract (export, open, refusals).
// Run with: npm test
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createCipheriv, createHash } from "node:crypto";
import * as bip138 from "../src/js/bip138.js";
import { base58checkDecode, base58checkEncode } from "../src/js/base58.js";

const fixture = (name) => JSON.parse(readFileSync(new URL(`./fixtures/bip138/${name}.json`, import.meta.url), "utf8"));
const hex = (bytes) => Buffer.from(bytes).toString("hex");
const bytes = (text) => Uint8Array.from(Buffer.from(text, "hex"));
const utf8 = (text) => new TextEncoder().encode(text);
const code = (fn) => { try { fn(); } catch (error) { return error.code; } return null; };

const XPUB_A = "xpub6FC1fXFP1GXLX5TKtcjHGT4q89SDRehkQLtbKJ2PzWcvbBHtyDsJPLtpLtkGqYNYZdVVAjRQ5kug9CsapegmmeRutpP7PW4u4wVF9JfkDhw";
const XPUB_B = "xpub6EWhjpPa6FqrcaPBuGBZRJVjzGJ1ZsMygRF26RwN932Vfkn1gyCiTbECVitBjRCkexEvetLdiqzTcYimmzYxyR1BZ79KNevgt61PDcukmC7";
const XPUB_C = "xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL";
const MASTER_XPUB = "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8";
const XPRV = "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi";
const WIF = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn";
const NUMS = "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0";
const DESC = "wsh(sortedmulti(2,[6738736c/48'/0'/0'/2']" + XPUB_A + "/<0;1>/*,[b2b1f0cf/48'/0'/0'/2']" + XPUB_B + "/<0;1>/*))";

// An independent path reader, straight from the specification, so the
// expected sorted/deduplicated set never comes from the module under test.
const readPath = (text) => text.replace(/^m\/?/, "").split("/").filter(Boolean).map((part) => {
  const hardened = /['hH]$/.test(part);
  const value = Number(part.replace(/['hH]$/, ""));
  return hardened ? (value + 0x80000000) >>> 0 : value;
});
const comparePaths = (a, b) => {
  for (let i = 0; i < Math.min(a.length, b.length); i++) if (a[i] !== b[i]) return a[i] - b[i];
  return a.length - b.length;
};
const H = (n) => (n | 0x80000000) >>> 0;
const isCommonPath = (path) => {
  for (const coin of [0, 1]) for (let account = 0; account <= 9; account++) {
    for (const script of [1, 2]) if (path.length === 4 && path[0] === H(48) && path[1] === H(coin) && path[2] === H(account) && path[3] === H(script)) return true;
    for (const purpose of [44, 49, 84, 86, 87]) if (path.length === 3 && path[0] === H(purpose) && path[1] === H(coin) && path[2] === H(account)) return true;
  }
  return false;
};

test("payload vectors", () => {
  for (const entry of fixture("payload")) {
    const input = bytes(entry.payload);
    if (entry.valid) {
      const items = bip138.bip138DecodePayload(input).map((item) => ({ type: item.type, content: hex(item.content) }));
      assert.deepEqual(items, entry.items, entry.description);
    } else {
      assert.throws(() => bip138.bip138DecodePayload(input), bip138.Bip138Error, entry.description);
    }
  }
});

test("content type vectors", () => {
  for (const entry of fixture("content_type")) {
    const input = bytes(entry.content);
    if (entry.valid) {
      const decoded = bip138.bip138DecodeContentType(input, 0);
      assert.equal(decoded.next, input.length, entry.description);
      assert.equal(hex(bip138.bip138EncodeContentType(decoded)), entry.content, entry.description);
    } else {
      assert.throws(() => bip138.bip138DecodeContentType(input, 0), bip138.Bip138Error, entry.description);
    }
  }
});

test("chacha20poly1305 vectors", () => {
  for (const entry of fixture("chacha20poly1305_encryption")) {
    const secret = bytes(entry.secret), nonce = bytes(entry.nonce), plaintext = bytes(entry.plaintext);
    if (entry.ciphertext !== null) {
      const ciphertext = bip138.bip138Encrypt(secret, nonce, plaintext);
      assert.equal(hex(ciphertext), entry.ciphertext, entry.description);
      assert.equal(hex(bip138.bip138Decrypt(secret, nonce, ciphertext)), entry.plaintext, entry.description);
      const flipped = ciphertext.slice();
      flipped[0] ^= 1;
      assert.equal(bip138.bip138Decrypt(secret, nonce, flipped), null, entry.description);
    } else {
      assert.throws(() => bip138.bip138Encrypt(secret, nonce, plaintext), bip138.Bip138Error, entry.description);
    }
  }
});

test("encryption secret vectors", () => {
  for (const entry of fixture("encryption_secret")) {
    const keys = entry.keys.map((key) => bytes(key.slice(2)));
    const secret = bip138.bip138DecryptionSecret(keys);
    assert.equal(hex(secret), entry.decryption_secret, entry.description);
    const individual = bip138.bip138IndividualSecrets(secret, keys);
    assert.deepEqual(individual.map(hex), entry.individual_secrets, entry.description);
    const xonly = [...new Set(entry.keys.map((key) => key.slice(2)))].sort();
    for (let i = 0; i < individual.length; i++) {
      const si = bip138.bip138TaggedHash("BIP138_INDIVIDUAL_SECRET", bytes(xonly[i]));
      const back = new Uint8Array(32);
      for (let j = 0; j < 32; j++) back[j] = individual[i][j] ^ si[j];
      assert.equal(hex(back), entry.decryption_secret, entry.description);
    }
  }
});

test("derivation path vectors", () => {
  for (const entry of fixture("derivation_path")) {
    const paths = entry.paths.map((path) => bip138.bip138ParsePath(path));
    if (entry.expected === null) {
      assert.throws(() => bip138.bip138EncodeDerivationPaths(paths), bip138.Bip138Error, entry.description);
      continue;
    }
    const encoded = bip138.bip138EncodeDerivationPaths(paths);
    assert.equal(hex(encoded), entry.expected, entry.description);
    const decoded = bip138.bip138DecodeDerivationPaths(encoded, 0);
    assert.equal(decoded.next, encoded.length, entry.description);
    const expected = [...new Map(entry.paths.map((text) => {
      const path = readPath(text);
      return [path.join(","), path];
    })).values()].sort(comparePaths);
    assert.deepEqual(decoded.paths, expected, entry.description);
  }
});

test("individual secret vectors", () => {
  for (const entry of fixture("individual_secrets")) {
    const secrets = entry.secrets.map(bytes);
    if (entry.expected === null) {
      assert.throws(() => bip138.bip138EncodeIndividualSecrets(secrets), bip138.Bip138Error, entry.description);
      continue;
    }
    assert.equal(hex(bip138.bip138EncodeIndividualSecrets(secrets)), entry.expected, entry.description);
    const decoded = bip138.bip138DecodeIndividualSecrets(bytes(entry.expected), 0);
    assert.equal(decoded.next, bytes(entry.expected).length, entry.description);
    assert.deepEqual(decoded.secrets.map(hex), [...new Set(entry.secrets)].sort(), entry.description);
  }
});

test("encrypted backup vectors", () => {
  for (const entry of fixture("encrypted_backup")) {
    if (entry.valid === false) {
      assert.equal(code(() => bip138.bip138ParseBackup(bytes(entry.expected))), "zero-nonce", entry.description);
      continue;
    }
    const keys = entry.keys.map((key) => bytes(key.slice(2)));
    const items = [{ contentType: bytes(entry.content), content: utf8(entry.plaintext) }];
    for (const extra of entry.extra || []) items.push({ contentType: bytes(extra.content), content: utf8(extra.plaintext) });
    const encoded = bip138.bip138EncodeBackup({
      keys,
      payload: bip138.bip138EncodePayload(items),
      nonce: bytes(entry.nonce),
      decoys: entry.decoy_individual_secrets.map(bytes),
      derivationPaths: entry.derivation_paths.map((path) => bip138.bip138ParsePath(path)),
    });
    assert.equal(hex(encoded), entry.expected, entry.description);
    assert.equal(bip138.bip138ToBase64(encoded), entry.expected_base64, entry.description);
    assert.equal(hex(bip138.bip138BytesFromText(entry.expected_base64)), entry.expected, entry.description);
    const parsed = bip138.bip138ParseBackup(bytes(entry.expected + (entry.trailing || "")));
    assert.equal(parsed.version, 1, entry.description);
    assert.equal(parsed.encryption, 1, entry.description);
    assert.equal(hex(parsed.nonce), entry.nonce, entry.description);
    const expectedPaths = [...new Map(entry.derivation_paths.map((text) => {
      const path = readPath(text);
      return [path.join(","), path];
    })).values()].filter((path) => !isCommonPath(path)).sort(comparePaths);
    assert.deepEqual(parsed.derivationPaths, expectedPaths, entry.description);
    for (const key of keys) {
      const plaintext = bip138.bip138DecryptBackup(parsed, key);
      const decoded = bip138.bip138DecodePayload(plaintext);
      assert.equal(decoded.length, items.length, entry.description);
      for (let i = 0; i < items.length; i++) {
        const contentType = bip138.bip138DecodeContentType(items[i].contentType, 0);
        assert.equal(decoded[i].type, contentType.type, entry.description);
        assert.equal(decoded[i].bip, contentType.bip, entry.description);
        assert.equal(hex(decoded[i].params), hex(contentType.params), entry.description);
        assert.equal(hex(decoded[i].content), hex(items[i].content), entry.description);
      }
    }
  }
});

test("recipient key vectors", () => {
  for (const entry of fixture("recipient_keys")) {
    const { keys } = bip138.bip138RecipientKeys(entry.descriptors);
    assert.deepEqual(keys.map(hex), entry.expected_keys === null ? [] : entry.expected_keys, entry.description);
  }
});

test("descriptor and policy document vectors", () => {
  for (const entry of fixture("bip380_descriptor_backup")) {
    assert.equal(bip138.bip138ValidDescriptorDocument(entry.document), entry.valid, entry.description);
  }
  for (const entry of fixture("bip388")) {
    assert.equal(bip138.bip138ValidPolicyDocument(entry.document), entry.valid, entry.description);
  }
});

test("createDescriptorBackup makes a backup every recipient key opens", () => {
  const built = bip138.bip138CreateDescriptorBackup(DESC);
  assert.equal(built.status, "ok");
  assert.deepEqual(built.exclusions, []);
  const parsed = bip138.bip138ParseBackup(built.bytes);
  assert.equal(parsed.derivationPaths.length, 0);
  assert.equal(parsed.secrets.length, 5);
  const secrets = parsed.secrets.map(hex);
  assert.ok(secrets.includes("63f5769bbb36d77fc5d3251700590c087013ca44284850e88f379f2519190f97"));
  assert.ok(secrets.includes("e5b4cabf8bdb9a04a92fc3e104dd2d8a2cb8e5ea886e143236dd4b04619e796d"));
  assert.ok(!parsed.nonce.every((byte) => byte === 0));
  assert.equal(hex(bip138.bip138CreateDescriptorBackup(DESC).bytes), hex(built.bytes), "the same descriptor always yields the same file");
  const keyA = bip138.bip138KeyFromXpubText(XPUB_A).key;
  const keyB = bip138.bip138KeyFromXpubText(XPUB_B).key;
  const keyC = bip138.bip138KeyFromXpubText(XPUB_C).key;
  assert.equal(bip138.bip138OpenDescriptorBackup(built.bytes, keyA).descriptor, DESC);
  assert.equal(bip138.bip138OpenDescriptorBackup(built.bytes, keyB).descriptor, DESC);
  assert.equal(code(() => bip138.bip138OpenDescriptorBackup(built.bytes, keyC)), "wrong-key");
});

test("a created backup matches one built from the specification with node:crypto", () => {
  const tagged = (tag, data) => {
    const tagHash = createHash("sha256").update(tag, "utf8").digest();
    return createHash("sha256").update(tagHash).update(tagHash).update(data).digest();
  };
  const compact = (value) => {
    if (value <= 0xfc) return Buffer.from([value]);
    return Buffer.from([0xfd, value & 0xff, (value >>> 8) & 0xff]);
  };
  const expectedFile = (text, keys) => {
    const sortedKeys = keys.map((key) => Buffer.from(key)).sort((a, b) => Buffer.compare(a, b));
    const secret = tagged("BIP138_DECRYPTION_SECRET", Buffer.concat(sortedKeys));
    const content = Buffer.from(text, "utf8");
    const payload = Buffer.concat([Buffer.from([1, 1, 0x7c]), compact(content.length), content]);
    const nonce = tagged(
      "ENTROPYLAB_BIP138_NONCE",
      Buffer.concat([secret, payload, Buffer.from([0])])
    ).subarray(0, 12);
    const entries = sortedKeys.map((key) => {
      const individual = tagged("BIP138_INDIVIDUAL_SECRET", key);
      const entry = Buffer.alloc(32);
      for (let i = 0; i < 32; i++) entry[i] = secret[i] ^ individual[i];
      return entry;
    });
    for (let j = 0; entries.length < 5; j++) {
      const number = Buffer.from([
        (j >>> 24) & 0xff,
        (j >>> 16) & 0xff,
        (j >>> 8) & 0xff,
        j & 0xff
      ]);
      const candidate = tagged("ENTROPYLAB_BIP138_DECOY", Buffer.concat([secret, number]));
      if (candidate.every((byte) => byte === 0)) continue;
      if (entries.some((entry) => entry.equals(candidate))) continue;
      entries.push(candidate);
    }
    entries.sort((a, b) => Buffer.compare(a, b));
    const cipher = createCipheriv("chacha20-poly1305", secret, nonce, { authTagLength: 16 });
    const ciphertext = Buffer.concat([cipher.update(payload), cipher.final()]);
    const encrypted = Buffer.concat([ciphertext, cipher.getAuthTag()]);
    return Buffer.concat([
      Buffer.from("BIP138", "ascii"),
      Buffer.from([1, 0, entries.length]),
      ...entries,
      Buffer.from([1]),
      nonce,
      compact(encrypted.length),
      encrypted
    ]);
  };
  const keyA = bip138.bip138KeyFromXpubText(XPUB_A).key;
  const keyB = bip138.bip138KeyFromXpubText(XPUB_B).key;
  const rows = [
    { label: "two keys", text: DESC, keys: [keyA, keyB] },
    { label: "one key", text: "wpkh(" + XPUB_A + "/0/*)", keys: [keyA] }
  ];
  for (const row of rows) {
    const created = bip138.bip138CreateDescriptorBackup(row.text);
    assert.equal(created.status, "ok", row.label);
    assert.equal(hex(created.bytes), expectedFile(row.text, row.keys).toString("hex"), row.label);
  }
});

test("the same keys with different content never share a nonce", () => {
  const firstText = "wpkh(" + XPUB_A + "/0/*)";
  const secondText = "sh(wpkh(" + XPUB_A + "/0/*))";
  const first = bip138.bip138ParseBackup(bip138.bip138CreateDescriptorBackup(firstText).bytes);
  const second = bip138.bip138ParseBackup(bip138.bip138CreateDescriptorBackup(secondText).bytes);
  const entrySet = (parsed) => parsed.secrets.map((secret) => hex(secret)).sort();
  assert.equal(first.secrets.length, second.secrets.length, "entry count");
  assert.deepEqual(entrySet(first), entrySet(second), "entry sets");
  assert.notEqual(hex(first.nonce), hex(second.nonce), "nonces");
});

test("compact sizes are written and read at their borders, and long forms are refused", () => {
  const rows = [
    { label: "zero", value: 0, encoded: "00" },
    { label: "largest one-byte value", value: 252, encoded: "fc" },
    { label: "smallest fd value", value: 253, encoded: "fdfd00" },
    { label: "largest fd value", value: 65535, encoded: "fdffff" },
    { label: "smallest fe value", value: 65536, encoded: "fe00000100" },
    { label: "70000", value: 70000, encoded: "fe70110100" },
    { label: "signed 32-bit boundary", value: 2147483648, encoded: "fe00000080" },
    { label: "largest fe value", value: 4294967295, encoded: "feffffffff" },
    { label: "smallest ff value", value: 4294967296, encoded: "ff0000000001000000" },
    { label: "maximum safe integer", value: 9007199254740991, encoded: "ffffffffffffff1f00" }
  ];
  for (const row of rows) {
    const encoded = bytes(row.encoded);
    assert.equal(hex(bip138.bip138CompactSize(row.value)), row.encoded, row.label);
    const atZero = bip138.bip138ReadCompactSize(encoded, 0);
    assert.equal(atZero.value, row.value, row.label);
    assert.equal(atZero.next, encoded.length, row.label);
    const wrapped = Uint8Array.of(0xaa, 0xbb, ...encoded);
    const atTwo = bip138.bip138ReadCompactSize(wrapped, 2);
    assert.equal(atTwo.value, row.value, row.label);
    assert.equal(atTwo.next, encoded.length + 2, row.label);
  }
  const refusals = [
    { label: "non-minimal fd", encoded: "fdfc00", error: "varint", control: "fc", value: 252 },
    { label: "non-minimal fe", encoded: "feffff0000", error: "varint", control: "fdffff", value: 65535 },
    { label: "non-minimal ff", encoded: "ffffffffff00000000", error: "varint", control: "feffffffff", value: 4294967295 },
    {
      label: "above the safe integer range",
      encoded: "ff0000000000002000",
      error: "truncated",
      control: "ffffffffffffff1f00",
      value: 9007199254740991
    }
  ];
  for (const row of refusals) {
    assert.equal(
      code(() => bip138.bip138ReadCompactSize(bytes(row.encoded), 0)),
      row.error,
      row.label
    );
    const controlBytes = bytes(row.control);
    const control = bip138.bip138ReadCompactSize(controlBytes, 0);
    assert.equal(control.value, row.value, row.label + " control");
    assert.equal(control.next, controlBytes.length, row.label + " control");
  }
  for (const row of rows) {
    const encoded = bytes(row.encoded);
    if (encoded.length === 1) continue;
    assert.equal(
      code(() => bip138.bip138ReadCompactSize(encoded.slice(0, -1), 0)),
      "truncated",
      row.label + " cut"
    );
  }
});

test("a backup cut off anywhere is called truncated, not a wrong key", () => {
  const keyA = bip138.bip138KeyFromXpubText(XPUB_A).key;
  const text = "wpkh(" + XPUB_A + "/0/*)";
  const payload = bip138.bip138EncodePayload([
    { contentType: Uint8Array.of(1, 1, 0x7c), content: utf8(text) }
  ]);
  const file = bip138.bip138EncodeBackup({
    keys: [keyA],
    payload,
    nonce: new Uint8Array(12).fill(1),
    derivationPaths: [[1, 2]]
  });
  for (let n = 0; n < 6; n++) {
    assert.equal(code(() => bip138.bip138ParseBackup(file.slice(0, n))), "magic", String(n));
  }
  for (let n = 6; n < file.length; n++) {
    assert.equal(code(() => bip138.bip138ParseBackup(file.slice(0, n))), "truncated", String(n));
    assert.equal(
      code(() => bip138.bip138OpenDescriptorBackup(file.slice(0, n), keyA)),
      "truncated",
      "open " + n,
    );
  }
  const parsed = bip138.bip138ParseBackup(file);
  assert.deepEqual(parsed.derivationPaths, [[1, 2]], "derivation paths");
  assert.equal(bip138.bip138OpenDescriptorBackup(file, keyA).descriptor, text, "whole file");
  const extended = new Uint8Array(file.length + 3);
  extended.set(file);
  extended.set([0xde, 0xad, 0xbe], file.length);
  assert.equal(bip138.bip138OpenDescriptorBackup(extended, keyA).descriptor, text, "trailing bytes");

  const pathList = Uint8Array.of(1, 2, 0, 0, 0, 1, 0, 0, 0, 2);
  assert.equal(
    code(() => bip138.bip138DecodeDerivationPaths(Uint8Array.of(1), 0)),
    "truncated",
    "path count only"
  );
  assert.equal(
    code(() => bip138.bip138DecodeDerivationPaths(Uint8Array.of(1, 2, 0, 0, 0, 1, 0, 0, 0), 0)),
    "truncated",
    "short path body"
  );
  const decodedPaths = bip138.bip138DecodeDerivationPaths(pathList, 0);
  assert.deepEqual(decodedPaths.paths, [[1, 2]], "path control");
  assert.equal(decodedPaths.next, pathList.length, "path control");

  const secretList = Uint8Array.of(1, ...new Uint8Array(32).fill(0x5a));
  assert.equal(
    code(() => bip138.bip138DecodeIndividualSecrets(secretList.slice(0, -1), 0)),
    "truncated",
    "short secret body"
  );
  const decodedSecrets = bip138.bip138DecodeIndividualSecrets(secretList, 0);
  assert.equal(decodedSecrets.secrets.length, 1, "secret control");
  assert.equal(decodedSecrets.next, secretList.length, "secret control");
  assert.ok(
    Buffer.from(decodedSecrets.secrets[0]).equals(Buffer.from(secretList.slice(1))),
    "secret control"
  );
});

test("content above 65,535 bytes comes back whole", () => {
  const keyA = bip138.bip138KeyFromXpubText(XPUB_A).key;
  const text = "wpkh(" + XPUB_A + "/0/*)";
  const largeContent = new Uint8Array(70000).fill(0x61);
  const payload = bip138.bip138EncodePayload([
    { contentType: Uint8Array.of(1, 1, 0x7c), content: utf8(text) },
    {
      contentType: bip138.bip138EncodeContentType({ type: 3, params: new Uint8Array() }),
      content: largeContent
    }
  ]);
  const file = bip138.bip138EncodeBackup({
    keys: [keyA],
    payload,
    nonce: new Uint8Array(12).fill(1)
  });
  const plaintext = bip138.bip138DecryptBackup(bip138.bip138ParseBackup(file), keyA);
  try {
    const decoded = bip138.bip138DecodePayload(plaintext);
    assert.equal(decoded.length, 2, "item count");
    assert.equal(decoded[1].content.length, 70000, "large content length");
    assert.ok(
      Buffer.from(decoded[1].content).equals(Buffer.from(largeContent)),
      "large content bytes"
    );
  } finally {
    plaintext.fill(0);
  }
  assert.equal(bip138.bip138OpenDescriptorBackup(file, keyA).descriptor, text, "descriptor");
});

test("the NUMS key never becomes a recipient", () => {
  const keyA = bip138.bip138KeyFromXpubText(XPUB_A).key;
  const nums = bytes(NUMS);
  const text = "wpkh(" + XPUB_A + "/0/*)";
  const payload = bip138.bip138EncodePayload([
    { contentType: Uint8Array.of(1, 1, 0x7c), content: utf8(text) }
  ]);
  const nonce = new Uint8Array(12).fill(1);
  assert.equal(
    code(() => bip138.bip138EncodeBackup({ keys: [nums], payload, nonce })),
    "no-keys",
    "NUMS only"
  );
  const file = bip138.bip138EncodeBackup({ keys: [keyA, nums], payload, nonce });
  const parsed = bip138.bip138ParseBackup(file);
  assert.equal(parsed.secrets.length, 1, "one entry");
  assert.equal(bip138.bip138OpenDescriptorBackup(file, keyA).descriptor, text, "key A control");
  assert.equal(code(() => bip138.bip138DecryptBackup(parsed, nums)), "wrong-key", "NUMS key");
});

test("recipient selection excludes literals, bare xpubs and the NUMS key", () => {
  const taproot = `tr(${NUMS},sortedmulti_a(1,${XPUB_A}/<0;1>/*,${XPUB_B}/<0;1>/*))`;
  const built = bip138.bip138CreateDescriptorBackup(taproot);
  assert.equal(built.status, "ok");
  assert.equal(bip138.bip138RecipientKeys([taproot]).keys.length, 2);
  assert.deepEqual(built.exclusions, [{ descriptor: 0, index: null, internal: true, reason: "nums" }]);
  const bare = bip138.bip138CreateDescriptorBackup(`wsh(multi(1,${XPUB_A},${XPUB_B}))`);
  assert.equal(bare.status, "no-keys");
  assert.deepEqual(bare.exclusions.map((entry) => [entry.index, entry.reason]), [[0, "exposed"], [1, "exposed"]]);
  const literal = bip138.bip138CreateDescriptorBackup(`wsh(multi(1,0339a36013301597daef41fbe593a02cc513d0b55527ec2df1050e2e8ff49c85c2,${XPUB_A}/<0;1>/*))`);
  assert.equal(literal.status, "ok");
  assert.deepEqual(literal.exclusions, [{ descriptor: 0, index: 0, internal: false, reason: "literal" }]);
});

// The other tests take their expected keys from this reader, so it is pinned here first.
test("the test keys are read as their written-out x coordinates", () => {
  const rows = [
    ["XPUB_A", XPUB_A, "6f155ae2153b09bb4e1383756723c0879e80d0f32767c7e4875d5de2fb9a400d"],
    ["XPUB_B", XPUB_B, "ee3887104834ec2970bb793abc7fd37661e2c44c49fb48c10745ef7d7c85b17c"],
    ["XPUB_C", XPUB_C, "d2b36900396c9282fa14628566582f206a5dd0bcc8d5e892611806cafb0301f0"],
    ["MASTER_XPUB", MASTER_XPUB, "39a36013301597daef41fbe593a02cc513d0b55527ec2df1050e2e8ff49c85c2"],
  ];
  for (const [label, xpub, x] of rows) {
    assert.equal(hex(bip138.bip138KeyFromXpubText(xpub).key), x, label);
  }
});

test("every descriptor form names its keys", () => {
  const keyA = bip138.bip138KeyFromXpubText(XPUB_A).key;
  const keyB = bip138.bip138KeyFromXpubText(XPUB_B).key;
  const keyC = bip138.bip138KeyFromXpubText(XPUB_C).key;
  const A = `${XPUB_A}/0/*`;
  const B = `${XPUB_B}/0/*`;
  const C = `${XPUB_C}/0/*`;
  const rows = [
    { label: "pk", descriptor: `pk(${A})`, keys: [keyA] },
    { label: "pkh", descriptor: `pkh(${A})`, keys: [keyA] },
    { label: "wpkh", descriptor: `wpkh(${A})`, keys: [keyA] },
    { label: "combo", descriptor: `combo(${A})`, keys: [keyA] },
    { label: "rawtr", descriptor: `rawtr(${A})`, keys: [keyA] },
    { label: "checked pk_k", descriptor: `wsh(c:pk_k(${A}))`, keys: [keyA] },
    { label: "checked pk_h", descriptor: `wsh(c:pk_h(${A}))`, keys: [keyA] },
    { label: "nested wpkh", descriptor: `sh(wpkh(${A}))`, keys: [keyA] },
    { label: "multi", descriptor: `wsh(multi(2,${A},${B}))`, keys: [keyA, keyB] },
    { label: "nested sortedmulti", descriptor: `sh(wsh(sortedmulti(2,${A},${B})))`, keys: [keyA, keyB] },
    { label: "multi_a", descriptor: `tr(${C},multi_a(2,${A},${B}))`, keys: [keyA, keyB, keyC] },
    { label: "sortedmulti_a", descriptor: `tr(${C},sortedmulti_a(2,${A},${B}))`, keys: [keyA, keyB, keyC] },
    { label: "Taproot script leaf", descriptor: `tr(${C},pk(${A}))`, keys: [keyA, keyC] },
  ];
  for (const { label, descriptor, keys } of rows) {
    const result = bip138.bip138RecipientKeys([descriptor]);
    assert.deepEqual(result.keys.map(hex), keys.map(hex).sort(), label);
    assert.deepEqual(result.exclusions, [], label);
    const backup = bip138.bip138CreateDescriptorBackup(descriptor);
    assert.equal(backup.status, "ok", label);
    for (const key of keys) {
      assert.equal(bip138.bip138OpenDescriptorBackup(backup.bytes, key).descriptor, descriptor, label);
    }
  }
});

test("every leaf of a Taproot tree names its keys", () => {
  const keyA = bip138.bip138KeyFromXpubText(XPUB_A).key;
  const keyB = bip138.bip138KeyFromXpubText(XPUB_B).key;
  const keyC = bip138.bip138KeyFromXpubText(XPUB_C).key;
  const A = `${XPUB_A}/0/*`;
  const B = `${XPUB_B}/0/*`;
  const C = `${XPUB_C}/0/*`;
  const M = `${MASTER_XPUB}/0/*`;
  const keyM = bip138.bip138KeyFromXpubText(MASTER_XPUB).key;
  const rows = [
    {
      label: "two leaves",
      descriptor: `tr(${C},{pk(${A}),pk(${B})})`,
      keys: [keyA, keyB, keyC],
    },
    {
      label: "nested leaves",
      descriptor: `tr(${C},{{pk(${A}),pk(${B})},pk(${M})})`,
      keys: [keyA, keyB, keyC, keyM],
    },
  ];
  for (const { label, descriptor, keys } of rows) {
    const result = bip138.bip138RecipientKeys([descriptor]);
    assert.deepEqual(result.keys.map(hex), keys.map(hex).sort(), label);
    assert.deepEqual(result.exclusions, [], label);
  }
  for (const { label, descriptor, keys } of rows) {
    const backup = bip138.bip138CreateDescriptorBackup(descriptor);
    assert.equal(backup.status, "ok", label);
    for (const key of keys) {
      assert.equal(bip138.bip138OpenDescriptorBackup(backup.bytes, key).descriptor, descriptor, label);
    }
  }
});

test("miniscript with time and hash locks names its keys", () => {
  const keyA = bip138.bip138KeyFromXpubText(XPUB_A).key;
  const keyB = bip138.bip138KeyFromXpubText(XPUB_B).key;
  const A = `${XPUB_A}/0/*`;
  const B = `${XPUB_B}/0/*`;
  const H = "11".repeat(32);
  const rows = [
    {
      label: "relative time lock",
      descriptor: `wsh(and_v(v:pk(${A}),older(144)))`,
      keys: [keyA],
    },
    {
      label: "absolute time lock and pkh",
      descriptor: `wsh(or_d(pk(${A}),and_v(v:pkh(${B}),after(900000))))`,
      keys: [keyA, keyB],
    },
    {
      label: "hash lock",
      descriptor: `wsh(and_v(v:sha256(${H}),pk(${A})))`,
      keys: [keyA],
    },
    {
      label: "threshold with wrappers",
      descriptor: `wsh(thresh(2,pk(${A}),s:pk(${B}),sln:older(144)))`,
      keys: [keyA, keyB],
    },
  ];
  for (const { label, descriptor, keys } of rows) {
    const result = bip138.bip138RecipientKeys([descriptor]);
    assert.deepEqual(result.keys.map(hex), keys.map(hex).sort(), label);
    assert.deepEqual(result.exclusions, [], label);
    const backup = bip138.bip138CreateDescriptorBackup(descriptor);
    assert.equal(backup.status, "ok", label);
    for (const key of keys) {
      assert.equal(bip138.bip138OpenDescriptorBackup(backup.bytes, key).descriptor, descriptor, label);
    }
  }
});

test("a checksum behind the descriptor is kept and does not get in the way", () => {
  const keyA = bip138.bip138KeyFromXpubText(XPUB_A).key;
  const keyB = bip138.bip138KeyFromXpubText(XPUB_B).key;
  const text = DESC + "#fd3jrz2x";
  const backup = bip138.bip138CreateDescriptorBackup(text);
  assert.equal(backup.status, "ok", "backup");
  assert.equal(bip138.bip138OpenDescriptorBackup(backup.bytes, keyA).descriptor, text, "key A");
  assert.equal(bip138.bip138OpenDescriptorBackup(backup.bytes, keyB).descriptor, text, "key B");
  assert.equal(bip138.bip138DescriptorNamesKey(text, keyA), true, "names key A");
});

test("descriptors that cannot be read for certain are refused", () => {
  const keyA = bip138.bip138KeyFromXpubText(XPUB_A).key;
  const keyB = bip138.bip138KeyFromXpubText(XPUB_B).key;
  const keyC = bip138.bip138KeyFromXpubText(XPUB_C).key;
  const A = `${XPUB_A}/0/*`;
  const B = `${XPUB_B}/0/*`;
  const rows = [
    { label: "trailing text", text: `wpkh(${A})x`, control: `wpkh(${A})` },
    { label: "extra wpkh argument", text: `wpkh(${A},${B})`, control: `wpkh(${A})` },
    { label: "missing multi threshold", text: `wsh(multi(${A},${B}))`, control: `wsh(multi(1,${A},${B}))` },
    { label: "missing multi keys", text: "wsh(multi(2))", control: `wsh(multi(2,${A},${B}))` },
    {
      label: "top-level musig",
      text: `musig(${A},${B})`,
      control: `tr(musig(${XPUB_A},${XPUB_B})/0/*)`,
    },
    {
      label: "whitespace",
      text: `wsh(multi(1, ${A},${B}))`,
      control: `wsh(multi(1,${A},${B}))`,
    },
    { label: "unclosed wpkh", text: `wpkh(${A}`, control: `wpkh(${A})` },
    {
      label: "nested musig",
      text: `tr(musig(musig(${XPUB_A},${XPUB_B}),${XPUB_C})/0/*)`,
      control: `tr(musig(${XPUB_A},${XPUB_B},${XPUB_C})/0/*)`,
      controlKeys: [keyA, keyB, keyC],
    },
  ];
  for (const { label, text, control, controlKeys } of rows) {
    assert.equal(code(() => bip138.bip138RecipientKeys([text])), "descriptor", label);
    assert.equal(code(() => bip138.bip138CreateDescriptorBackup(text)), "descriptor", label);
    assert.equal(code(() => bip138.bip138RecipientKeys([control])), null, label);
    assert.equal(code(() => bip138.bip138CreateDescriptorBackup(control)), null, label);
    if (controlKeys) {
      const result = bip138.bip138RecipientKeys([control]);
      assert.deepEqual(result.keys.map(hex), controlKeys.map(hex).sort(), label);
    }
  }
});

test("keys anyone can know are no recipients", () => {
  const keyA = bip138.bip138KeyFromXpubText(XPUB_A).key;
  const keyB = bip138.bip138KeyFromXpubText(XPUB_B).key;
  const A = `${XPUB_A}/0/*`;
  const B = `${XPUB_B}/0/*`;
  const hexA = hex(keyA);
  const hexB = hex(keyB);
  const numsKey = bytes(NUMS);
  const payload = base58checkDecode(XPUB_A);
  // An xpub stores its public key at bytes 45..77.
  payload[45] = 2;
  payload.set(numsKey, 46);
  const numsXpub = base58checkEncode(payload);

  const numsDescriptor = `tr(${numsXpub}/0/*,pk(${A}))`;
  const numsResult = bip138.bip138RecipientKeys([numsDescriptor]);
  assert.deepEqual(numsResult.keys.map(hex), [hexA], "NUMS xpub");
  assert.deepEqual(numsResult.exclusions, [
    { descriptor: 0, index: null, internal: true, reason: "nums" },
  ], "NUMS xpub");
  const numsBackup = bip138.bip138CreateDescriptorBackup(numsDescriptor);
  assert.equal(numsBackup.status, "ok", "NUMS xpub");
  assert.equal(
    code(() => bip138.bip138OpenDescriptorBackup(numsBackup.bytes, numsKey)),
    "wrong-key",
    "NUMS xpub",
  );
  assert.equal(
    bip138.bip138OpenDescriptorBackup(numsBackup.bytes, keyA).descriptor,
    numsDescriptor,
    "NUMS xpub",
  );

  const loneResult = bip138.bip138RecipientKeys([`wsh(multi(1,${A},${XPUB_B}))`]);
  assert.deepEqual(loneResult.keys.map(hex), [hexA], "lone xpub");
  assert.deepEqual(
    loneResult.exclusions.map((exclusion) => [exclusion.index, exclusion.reason]),
    [[1, "exposed"]],
    "lone xpub",
  );

  const repeatedDescriptor = `wsh(multi(1,${A},${XPUB_A}))`;
  const repeatedResult = bip138.bip138RecipientKeys([repeatedDescriptor]);
  assert.deepEqual(repeatedResult.keys.map(hex), [], "repeated xpub");
  assert.deepEqual(
    repeatedResult.exclusions.map((exclusion) => [exclusion.index, exclusion.reason]),
    [[0, "exposed"], [1, "exposed"]],
    "repeated xpub",
  );
  assert.equal(bip138.bip138CreateDescriptorBackup(repeatedDescriptor).status, "no-keys", "repeated xpub");

  const slashResult = bip138.bip138RecipientKeys([`wpkh(${XPUB_A}/)`]);
  assert.deepEqual(slashResult.keys.map(hex), [], "empty derivation");
  assert.deepEqual(slashResult.exclusions.map((exclusion) => exclusion.reason), ["exposed"], "empty derivation");

  const literal = "04" + hexA + "11".repeat(32);
  const literalResult = bip138.bip138RecipientKeys([`wsh(multi(1,${literal},${A},${B}))`]);
  assert.deepEqual(literalResult.keys.map(hex), [hexB], "uncompressed literal");
  assert.deepEqual(
    literalResult.exclusions.map((exclusion) => exclusion.reason),
    ["literal", "exposed"],
    "uncompressed literal",
  );

  const numsLiteralResult = bip138.bip138RecipientKeys([`tr(${NUMS},pk(${A}))`]);
  assert.deepEqual(numsLiteralResult.keys.map(hex), [hexA], "NUMS literal");
  assert.deepEqual(
    numsLiteralResult.exclusions.map((exclusion) => [exclusion.internal, exclusion.reason]),
    [[true, "nums"]],
    "NUMS literal",
  );
});

test("descriptors carrying private keys are refused without repeating them", () => {
  for (const descriptor of [`wsh(multi(1,${XPRV}/0/*,${XPUB_A}/0/*))`, `wpkh(${WIF})`]) {
    assert.throws(() => bip138.bip138CreateDescriptorBackup(descriptor), (error) => {
      assert.equal(error.code, "private-key");
      assert.equal(error.message, "private-key");
      assert.ok(!error.message.includes("xprv") && !error.message.includes("KwDi"));
      return true;
    });
  }
});

test("open refuses damaged, unsupported and wrong-key backups", () => {
  const built = bip138.bip138CreateDescriptorBackup(DESC);
  const keyA = bip138.bip138KeyFromXpubText(XPUB_A).key;
  assert.equal(code(() => bip138.bip138OpenDescriptorBackup(utf8("hello"), keyA)), "magic");
  assert.equal(code(() => bip138.bip138OpenDescriptorBackup(built.bytes.slice(0, 40), keyA)), "truncated");
  const version2 = built.bytes.slice(); version2[6] = 2;
  assert.equal(code(() => bip138.bip138OpenDescriptorBackup(version2, keyA)), "unsupported-version");
  const version0 = built.bytes.slice(); version0[6] = 0;
  assert.equal(code(() => bip138.bip138OpenDescriptorBackup(version0, keyA)), "bad-version");
  const encryption2 = built.bytes.slice(); encryption2[169] = 2;
  assert.equal(code(() => bip138.bip138OpenDescriptorBackup(encryption2, keyA)), "unsupported-encryption");
  const zeroNonce = built.bytes.slice(); zeroNonce.fill(0, 170, 182);
  assert.equal(code(() => bip138.bip138OpenDescriptorBackup(zeroNonce, keyA)), "zero-nonce");
  const flipped = built.bytes.slice(); flipped[flipped.length - 1] ^= 1;
  assert.equal(code(() => bip138.bip138OpenDescriptorBackup(flipped, keyA)), "wrong-key");
});

test("open refuses content it cannot use", () => {
  const keyA = bip138.bip138KeyFromXpubText(XPUB_A).key;
  const keyB = bip138.bip138KeyFromXpubText(XPUB_B).key;
  const nonce = new Uint8Array(12).fill(1);
  const build = (items) => bip138.bip138EncodeBackup({ keys: [keyA, keyB], payload: bip138.bip138EncodePayload(items), nonce });
  const stringOnly = build([{ contentType: bip138.bip138EncodeContentType({ type: 3, params: new Uint8Array() }), content: utf8("note") }]);
  assert.equal(code(() => bip138.bip138OpenDescriptorBackup(stringOnly, keyA)), "unsupported-content");
  const privateContent = build([{ contentType: Uint8Array.of(1, 1, 0x7c), content: utf8(`wpkh(${XPRV}/0/*)`) }]);
  assert.equal(code(() => bip138.bip138OpenDescriptorBackup(privateContent, keyA)), "private-key");
  const documents = fixture("bip380_descriptor_backup");
  const multipath = documents.find((entry) => entry.description === "BIP389 multipath descriptor");
  // The document's descriptor names its own keys, so its backup is made for
  // one of them; the same document opened with a key it does not name is a
  // forgery and is refused (the names-the-key check).
  const multipathItems = [{ contentType: Uint8Array.of(1, 1, 0x7c), content: utf8(JSON.stringify(multipath.document)) }];
  const multipathXpub = multipath.document.descriptor_sets[0].descriptor.match(/[xt]pub[1-9A-HJ-NP-Za-km-z]{100,108}/)[0];
  const multipathKey = bip138.bip138KeyFromXpubText(multipathXpub).key;
  const multipathBytes = bip138.bip138EncodeBackup({ keys: [multipathKey], payload: bip138.bip138EncodePayload(multipathItems), nonce });
  assert.equal(bip138.bip138OpenDescriptorBackup(multipathBytes, multipathKey).descriptor, multipath.document.descriptor_sets[0].descriptor);
  assert.equal(code(() => bip138.bip138OpenDescriptorBackup(build(multipathItems), keyA)), "wrong-key");
  const withChange = documents.find((entry) => entry.description === "Descriptor with change descriptor");
  const changeBytes = build([{ contentType: Uint8Array.of(1, 1, 0x7c), content: utf8(JSON.stringify(withChange.document)) }]);
  assert.equal(code(() => bip138.bip138OpenDescriptorBackup(changeBytes, keyA)), "unsupported-content");
  const badUtf8 = build([{ contentType: Uint8Array.of(1, 1, 0x7c), content: Uint8Array.of(0xff, 0xfe) }]);
  assert.equal(code(() => bip138.bip138OpenDescriptorBackup(badUtf8, keyA)), "damaged");
  // Astra (round 1): two descriptor items would lose one, so they are
  // refused; a descriptor next to other content still opens.
  const branches = [0, 1].map((branch) => ({ contentType: Uint8Array.of(1, 1, 0x7c), content: utf8(`wsh(sortedmulti(2,${XPUB_A}/${branch}/*,${XPUB_B}/${branch}/*))`) }));
  assert.equal(code(() => bip138.bip138OpenDescriptorBackup(build(branches), keyA)), "unsupported-content");
  const withNote = build([{ contentType: Uint8Array.of(1, 1, 0x7c), content: utf8(DESC) }, { contentType: bip138.bip138EncodeContentType({ type: 3, params: new Uint8Array() }), content: utf8("note") }]);
  assert.equal(bip138.bip138OpenDescriptorBackup(withNote, keyA).descriptor, DESC);
});

test("a private key in any WIF form or as an xprv is recognised everywhere", () => {
  const rows = [
    { label: "main network uncompressed WIF", text: "5HpHagT65TZzG1PH3CSu63k8DbpvD8s5ip4nEB3kEsreAnchuDf" },
    { label: "main network compressed WIF", text: WIF },
    { label: "test network uncompressed WIF", text: "91avARGdfge8E4tZfYLoxeJ5sGBdNJQH4kvjJoQFacbgwmaKkrx" },
    { label: "test network compressed WIF", text: "cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87JcbXMTcA" },
    { label: "xprv", text: XPRV },
    { label: "tprv", text: "tprv8ZgxMBicQKsPeDgjzdC36fs6bMjGApWDNLR9erAXMs5skhMv36j9MV5ecvfavji5khqjWaWSFhN3YcCUUdiKH6isR4Pwy3U5y5egddBr16m" },
  ];
  for (const { label, text: k } of rows) {
    assert.equal(bip138.bip138HasPrivateKey(k), true, label);
    assert.equal(bip138.bip138HasPrivateKey(`wpkh(${k})`), true, label);
    assert.equal(bip138.bip138HasPrivateKey(`${XPUB_A} ${k}`), true, label);
    assert.equal(bip138.bip138HasPrivateKey(`${XPUB_A.slice(0, -1)}X ${k}`), true, label);
    assert.equal(code(() => bip138.bip138RecipientKeys([`wpkh(${k})`])), "private-key", label);
    assert.equal(code(() => bip138.bip138CreateDescriptorBackup(`wpkh(${k})`)), "private-key", label);
    assert.equal(bip138.bip138KeyFromXpubText(k).status, "private-key", label);
    assert.equal(bip138.bip138KeyFromXpubText(`[6738736c/84'/0'/0']${k}`).status, "private-key", label);
  }

  const label = "xpub control";
  const descriptor = `wpkh(${XPUB_A}/0/*)`;
  assert.equal(bip138.bip138HasPrivateKey(XPUB_A), false, label);
  assert.equal(bip138.bip138HasPrivateKey(descriptor), false, label);
  assert.equal(bip138.bip138HasPrivateKey(`${XPUB_A} ${XPUB_A}`), false, label);
  assert.equal(bip138.bip138HasPrivateKey(`${XPUB_A.slice(0, -1)}X ${XPUB_A}`), false, label);
  assert.equal(code(() => bip138.bip138RecipientKeys([descriptor])), null, label);
  assert.equal(code(() => bip138.bip138CreateDescriptorBackup(descriptor)), null, label);
  assert.equal(bip138.bip138KeyFromXpubText(XPUB_A).status, "ok", label);
  assert.equal(bip138.bip138KeyFromXpubText(`[6738736c/84'/0'/0']${XPUB_A}`).status, "ok", label);
});

test("an extended key with an unknown key byte is refused", () => {
  const extendedKey = (keyByte) => {
    const payload = base58checkDecode(XPUB_A).slice();
    payload[45] = keyByte;
    return base58checkEncode(payload);
  };

  const unknown = extendedKey(4);
  const unknownLabel = "key byte 4";
  assert.equal(bip138.bip138KeyFromXpubText(unknown).status, "invalid", unknownLabel);
  assert.equal(
    code(() => bip138.bip138RecipientKeys([`wpkh(${unknown}/0/*)`])),
    "descriptor",
    unknownLabel,
  );

  const controls = [
    { label: "key byte 2", value: 2 },
    { label: "key byte 3", value: 3 },
  ];
  for (const { label, value } of controls) {
    const text = extendedKey(value);
    const result = bip138.bip138KeyFromXpubText(text);
    const payload = base58checkDecode(text);
    assert.equal(result.status, "ok", label);
    assert.equal(hex(result.key), hex(payload.slice(46, 78)), label);
    assert.equal(
      bip138.bip138DescriptorNamesKey(`wpkh(${text}/0/*)`, result.key),
      true,
      label,
    );
  }
});

test("a descriptor document with any single fault is not valid", () => {
  const D0 = `wpkh(${XPUB_A}/0/*)`;
  const withSet = (extra) => ({
    version: 1,
    descriptor_sets: [{ descriptor: D0, ...extra }],
  });
  const multipath = `wpkh(${XPUB_A}/<0;1>/*)`;
  const valid = [
    { label: "base document", doc: withSet({}) },
    {
      label: "change descriptor",
      doc: withSet({ change_descriptor: `wpkh(${XPUB_B}/1/*)` }),
    },
    { label: "archived false", doc: withSet({ archived: false }) },
    { label: "full range", doc: withSet({ range: [0, 2147483647] }) },
    { label: "one-height range", doc: withSet({ range: [5, 5] }) },
    { label: "birth time zero", doc: withSet({ birth_time: 0 }) },
    { label: "multipath without change descriptor", doc: withSet({ descriptor: multipath }) },
  ];
  for (const { label, doc } of valid) {
    assert.equal(bip138.bip138ValidDescriptorDocument(doc), true, label);
  }

  const invalid = [
    { label: "version 2", doc: { ...withSet({}), version: 2 } },
    { label: "string version", doc: { ...withSet({}), version: "1" } },
    { label: "missing version", doc: { descriptor_sets: [{ descriptor: D0 }] } },
    { label: "missing descriptor sets", doc: { version: 1 } },
    { label: "descriptor sets object", doc: { version: 1, descriptor_sets: {} } },
    { label: "empty descriptor sets", doc: { version: 1, descriptor_sets: [] } },
    { label: "null set", doc: { version: 1, descriptor_sets: [null] } },
    {
      label: "array set",
      doc: { version: 1, descriptor_sets: [Object.assign([], { descriptor: D0 })] },
    },
    { label: "missing descriptor", doc: { version: 1, descriptor_sets: [{}] } },
    { label: "numeric descriptor", doc: withSet({ descriptor: 5 }) },
    { label: "empty descriptor", doc: withSet({ descriptor: "" }) },
    { label: "empty change descriptor", doc: withSet({ change_descriptor: "" }) },
    { label: "numeric change descriptor", doc: withSet({ change_descriptor: 5 }) },
    {
      label: "change descriptor beside multipath",
      doc: withSet({
        descriptor: multipath,
        change_descriptor: `wpkh(${XPUB_A}/1/*)`,
      }),
    },
    { label: "string archived flag", doc: withSet({ archived: "yes" }) },
    { label: "reversed range", doc: withSet({ range: [5, 1] }) },
    { label: "short range", doc: withSet({ range: [1] }) },
    { label: "long range", doc: withSet({ range: [0, 1, 2] }) },
    { label: "negative range", doc: withSet({ range: [-1, 5] }) },
    { label: "range above maximum", doc: withSet({ range: [0, 2147483648] }) },
    { label: "fractional range", doc: withSet({ range: [0.5, 1] }) },
    { label: "string range", doc: withSet({ range: "0,5" }) },
    { label: "negative birth time", doc: withSet({ birth_time: -1 }) },
    { label: "fractional birth time", doc: withSet({ birth_time: 1.5 }) },
    { label: "string birth time", doc: withSet({ birth_time: "0" }) },
    { label: "null document", doc: null },
    { label: "array document", doc: [] },
    { label: "text document", doc: "text" },
  ];
  for (const { label, doc } of invalid) {
    assert.equal(bip138.bip138ValidDescriptorDocument(doc), false, label);
  }
});

test("opening refuses a document it cannot show in full", () => {
  const keyA = bip138.bip138KeyFromXpubText(XPUB_A).key;
  const D0 = `wpkh(${XPUB_A}/0/*)`;
  const set = (extra = {}) => ({ descriptor: D0, ...extra });
  const document = (sets, version = 1) => JSON.stringify({
    version,
    descriptor_sets: sets,
  });
  const open = (text) => {
    const items = [{ contentType: bytes("01017c"), content: utf8(text) }];
    const nonce = new Uint8Array(12).fill(1);
    const file = bip138.bip138EncodeBackup({
      keys: [keyA],
      payload: bip138.bip138EncodePayload(items),
      nonce,
    });
    return bip138.bip138OpenDescriptorBackup(file, keyA);
  };

  const valid = document([set()]);
  assert.equal(open(valid).descriptor, D0, "one descriptor set");
  assert.equal(open(`\n  ${valid}`).descriptor, D0, "leading line break and blanks");

  const rows = [
    {
      label: "two descriptor sets",
      text: document([set(), set()]),
      expected: "unsupported-content",
    },
    {
      label: "change descriptor",
      text: document([set({ change_descriptor: `wpkh(${XPUB_A}/1/*)` })]),
      expected: "unsupported-content",
    },
    { label: "version 2", text: document([set()], 2), expected: "damaged" },
    { label: "malformed JSON", text: "{oops", expected: "damaged" },
    { label: "blank payload", text: "  \n ", expected: "damaged" },
    {
      label: "blank extracted descriptor",
      text: document([set({ descriptor: "   " })]),
      expected: "damaged",
    },
    {
      label: "xprv in document",
      text: document([set({ descriptor: `wpkh(${XPRV}/0/*)` })]),
      expected: "private-key",
    },
    {
      label: "document names another key",
      text: document([set({ descriptor: `wpkh(${XPUB_C}/0/*)` })]),
      expected: "wrong-key",
    },
  ];
  for (const { label, text, expected } of rows) {
    assert.equal(code(() => open(text)), expected, label);
  }
});

test("a policy document with any single fault is not valid", () => {
  const K = `[6738736c/84'/0'/0']${XPUB_A}`;
  const policy = "wpkh(@0/**)";
  const set = (extra = {}) => ({ policy, keys: [K], ...extra });
  const valid = [
    { label: "base document", doc: { version: 1, policy_sets: [set()] } },
    { label: "two policy sets", doc: { version: 1, policy_sets: [set(), set()] } },
    {
      label: "key without origin",
      doc: { version: 1, policy_sets: [set({ keys: [XPUB_A] })] },
    },
    { label: "policy without sets", doc: { policy, keys: [K] } },
  ];
  for (const { label, doc } of valid) {
    assert.equal(bip138.bip138ValidPolicyDocument(doc), true, label);
  }

  const invalid = [
    { label: "version 2", doc: { version: 2, policy_sets: [set()] } },
    { label: "empty policy sets", doc: { version: 1, policy_sets: [] } },
    {
      label: "policy sets object",
      doc: { version: 1, policy_sets: { policy, keys: [K] } },
    },
    {
      label: "second set has empty keys",
      doc: { version: 1, policy_sets: [set(), set({ keys: [] })] },
    },
    { label: "missing keys", doc: { version: 1, policy_sets: [{ policy }] } },
    { label: "empty keys", doc: { version: 1, policy_sets: [set({ keys: [] })] } },
    {
      label: "non-text key",
      doc: { version: 1, policy_sets: [set({ keys: [5] })] },
    },
    {
      label: "literal 66-character hex key",
      doc: { version: 1, policy_sets: [set({ keys: ["02" + "11".repeat(32)] })] },
    },
    { label: "xprv key", doc: { version: 1, policy_sets: [set({ keys: [XPRV] })] } },
    {
      label: "bad key checksum",
      doc: { version: 1, policy_sets: [set({ keys: [K.slice(0, -1) + "X"] })] },
    },
    {
      label: "path behind policy key",
      doc: { version: 1, policy_sets: [set({ keys: [`${K}/0/*`] })] },
    },
    { label: "empty policy", doc: { version: 1, policy_sets: [set({ policy: "" })] } },
    { label: "numeric policy", doc: { version: 1, policy_sets: [set({ policy: 5 })] } },
    { label: "missing policy", doc: { version: 1, policy_sets: [{ keys: [K] }] } },
    {
      label: "string archived flag",
      doc: { version: 1, policy_sets: [set({ archived: "yes" })] },
    },
    { label: "neither policy sets nor policy", doc: { version: 1 } },
    { label: "null document", doc: null },
    { label: "array document", doc: [] },
  ];
  for (const { label, doc } of invalid) {
    assert.equal(bip138.bip138ValidPolicyDocument(doc), false, label);
  }
});

test("keyFromXpubText reads an xpub root and refuses private material", () => {
  const master = bip138.bip138KeyFromXpubText(MASTER_XPUB);
  assert.equal(master.status, "ok");
  assert.equal(hex(master.key), "39a36013301597daef41fbe593a02cc513d0b55527ec2df1050e2e8ff49c85c2");
  const withOrigin = bip138.bip138KeyFromXpubText(`[6738736c/48'/0'/0'/2']${XPUB_A}/<0;1>/*`);
  assert.equal(withOrigin.status, "ok");
  assert.equal(hex(withOrigin.key), "6f155ae2153b09bb4e1383756723c0879e80d0f32767c7e4875d5de2fb9a400d");
  // K3.1 (round 1): a raw private key inside an origin or before a path.
  const raw = "0".repeat(63) + "1";
  for (const text of [XPRV, WIF, "abandon ".repeat(11) + "about", raw, `[00000000]${raw}`, `${raw}/0/*`, `[6738736c/48'/0'/0'/2']${raw}/<0;1>/*`]) {
    assert.equal(bip138.bip138KeyFromXpubText(text).status, "private-key");
  }
  assert.equal(bip138.bip138KeyFromXpubText("").status, "invalid");
  assert.equal(bip138.bip138KeyFromXpubText("xpub123").status, "invalid");
});

test("hasPrivateKey spots xprvs and WIFs but not a watch-only descriptor", () => {
  assert.equal(bip138.bip138HasPrivateKey(`wsh(multi(1,${XPRV}/0/*))`), true);
  assert.equal(bip138.bip138HasPrivateKey(`wpkh(${WIF})`), true);
  assert.equal(bip138.bip138HasPrivateKey(DESC), false);
});

test("text and file inputs", () => {
  const built = bip138.bip138CreateDescriptorBackup(DESC);
  const base64 = bip138.bip138ToBase64(built.bytes);
  const wrapped = base64.slice(0, 20) + "\n  " + base64.slice(20);
  assert.equal(bip138.bip138LooksLikeText(wrapped), true);
  assert.equal(hex(bip138.bip138BytesFromText(wrapped)), hex(built.bytes));
  assert.equal(code(() => bip138.bip138BytesFromText("QklQMTM4!!!!")), "base64");
  assert.equal(code(() => bip138.bip138BytesFromText("aGVsbG8=")), "magic");
  const copy = bip138.bip138BytesFromFile(built.bytes);
  assert.notEqual(copy, built.bytes);
  assert.equal(hex(copy), hex(built.bytes));
  assert.equal(hex(bip138.bip138BytesFromFile(utf8(base64 + "\n"))), hex(built.bytes));
  assert.equal(code(() => bip138.bip138BytesFromFile(utf8("hello"))), "magic");
  assert.equal(code(() => bip138.bip138BytesFromFile(utf8("QklQMTM4AQ"))), "base64");
  assert.equal(code(() => bip138.bip138BytesFromFile(new Uint8Array(1048577))), "too-large");
  // K3.1 (round 1): a pasted backup gets the same limit before decoding.
  const limit = Math.ceil(bip138.BIP138_MAX_FILE_BYTES / 3) * 4;
  assert.equal(code(() => bip138.bip138BytesFromText("QklQMTM4" + "A".repeat(limit))), "too-large");
  assert.equal(code(() => bip138.bip138BytesFromText("QklQMTM4" + "A".repeat(limit - 12) + "AAA=")), "too-large");
  assert.equal(code(() => bip138.bip138BytesFromText(" ".repeat(2 * limit) + "QklQMTM4")), "too-large");
});

test("derivation paths are read exactly", () => {
  const accepted = [
    ["master", "m", []],
    ["one child", "m/0", [0]],
    ["surrounding whitespace", " m/1 ", [1]],
    ["relative master", "0", [0]],
    ["two children", "0/1", [0, 1]],
    ["hardened suffixes", "44'/0h/2H", [2147483692, 2147483648, 2147483650]],
    ["largest non-hardened child", "2147483647", [2147483647]],
    ["largest hardened child", "2147483647'", [4294967295]]
  ];
  for (const [label, text, expected] of accepted) {
    assert.deepEqual(bip138.bip138ParsePath(text), expected, label);
  }
  const refused = [
    ["empty", ""],
    ["whitespace only", "  "],
    ["empty path below master", "m/"],
    ["repeated master", "mm"],
    ["missing master separator", "m1"],
    ["empty middle component", "0//1"],
    ["trailing separator", "0/"],
    ["leading separator", "/0"],
    ["trailing junk", "1x"],
    ["negative child", "-1"],
    ["fractional child", "1.5"],
    ["hexadecimal child", "0x1"],
    ["two hardened suffixes", "1''"],
    ["suffix without digits", "'"],
    ["non-hardened overflow", "2147483648"],
    ["hardened overflow", "2147483648'"],
    ["null input", null],
    ["numeric input", 5]
  ];
  for (const [label, text] of refused) {
    assert.equal(code(() => bip138.bip138ParsePath(text)), "descriptor", label);
  }
});

test("only the standard account paths count as common", () => {
  const h = (n) => n + 2147483648;
  for (const coin of [0, 1]) {
    for (let account = 0; account <= 9; account++) {
      for (const purpose of [44, 49, 84, 86, 87]) {
        const label = `purpose ${purpose}, coin ${coin}, account ${account}`;
        assert.equal(bip138.bip138CommonPath([h(purpose), h(coin), h(account)]), true, label);
      }
      for (const script of [1, 2]) {
        const label = `multisig script ${script}, coin ${coin}, account ${account}`;
        assert.equal(bip138.bip138CommonPath([h(48), h(coin), h(account), h(script)]), true, label);
      }
    }
  }
  const uncommon = [
    ["coin 2", [h(84), h(2), h(0)]],
    ["account 10", [h(84), h(0), h(10)]],
    ["purpose 45", [h(45), h(0), h(0)]],
    ["script 0", [h(48), h(0), h(0), h(0)]],
    ["script 3", [h(48), h(0), h(0), h(3)]],
    ["purpose 48 without a script", [h(48), h(0), h(0)]],
    ["purpose 84 with a script", [h(84), h(0), h(0), h(2)]],
    ["an extra step", [h(84), h(0), h(0), h(0)]],
    ["purpose not hardened", [84, h(0), h(0)]],
    ["coin not hardened", [h(84), 0, h(0)]],
    ["account not hardened", [h(84), h(0), 0]],
    ["script not hardened", [h(48), h(0), h(0), 2]],
    ["empty path", []],
    ["null path", null]
  ];
  for (const [label, path] of uncommon) {
    assert.equal(bip138.bip138CommonPath(path), false, label);
  }
});

test("files and pasted text are taken up to exactly their limits", () => {
  const raw = new Uint8Array(bip138.BIP138_MAX_FILE_BYTES);
  raw.set(utf8("BIP138"));
  raw[raw.length - 1] = 7;
  const check = (actual, label) => {
    assert.equal(actual.length, raw.length, label);
    assert.ok(Buffer.from(actual).equals(Buffer.from(raw)), label);
  };

  const fromFile = bip138.bip138BytesFromFile(raw);
  check(fromFile, "a file at the byte limit");
  assert.ok(fromFile !== raw, "the file bytes are copied");
  fromFile[6] = 1;
  assert.equal(raw[6], 0, "changing the copy leaves the input alone");

  const text = bip138.bip138ToBase64(raw);
  const textLimit = Math.ceil(bip138.BIP138_MAX_FILE_BYTES / 3) * 4;
  assert.equal(text.length, textLimit, "Base64 length at the byte limit");
  check(bip138.bip138BytesFromText(text), "pasted text at the byte limit");
  const fileRaw = raw.slice(0, 786432);
  const fileText = bip138.bip138ToBase64(fileRaw);
  assert.equal(fileText.length, bip138.BIP138_MAX_FILE_BYTES, "Base64 file length at the byte limit");
  const fromFileText = bip138.bip138BytesFromFile(utf8(fileText));
  assert.equal(fromFileText.length, fileRaw.length, "Base64 in a file at the byte limit");
  assert.ok(Buffer.from(fromFileText).equals(Buffer.from(fileRaw)), "Base64 in a file at the byte limit");
  assert.equal(code(() => bip138.bip138BytesFromFile(utf8(fileText + "\n"))), "too-large", "one line break beyond the file limit");

  const padded = text + "\n".repeat(text.length);
  assert.equal(padded.length, 2 * textLimit, "line breaks fill exactly twice the text limit");
  check(bip138.bip138BytesFromText(padded), "pasted text at twice the text limit");
  assert.equal(code(() => bip138.bip138BytesFromText(padded + "\n")), "too-large", "one line break beyond the text limit");

  const oversized = new Uint8Array(raw.length + 1);
  oversized.set(raw);
  assert.equal(code(() => bip138.bip138BytesFromFile(oversized)), "too-large", "one byte beyond the file limit");
  const oversizedText = bip138.bip138ToBase64(oversized);
  assert.equal(code(() => bip138.bip138BytesFromText(oversizedText)), "too-large", "one byte beyond the decoded text limit");
});

test("secret buckets follow the doubling sequence", () => {
  assert.equal(bip138.bip138SecretBucket(1), 5);
  assert.equal(bip138.bip138SecretBucket(5), 5);
  assert.equal(bip138.bip138SecretBucket(6), 10);
  assert.equal(bip138.bip138SecretBucket(11), 20);
  assert.equal(bip138.bip138SecretBucket(200), 255);
  assert.equal(bip138.bip138SecretBucket(255), 255);
  assert.throws(() => bip138.bip138SecretBucket(0), bip138.Bip138Error);
  assert.throws(() => bip138.bip138SecretBucket(256), bip138.Bip138Error);
});

test("open wipes every decoded item, not only the payload", () => {
  // K3.1 (round 1): each item's content is its own plaintext copy.
  const source = readFileSync(new URL("../src/js/bip138.js", import.meta.url), "utf8");
  const open = source.slice(source.indexOf("export function bip138OpenDescriptorBackup("), source.indexOf("export function bip138DescriptorNamesKey("));
  assert.match(open, /finally \{\s*payload\.fill\(0\);[\s\S]*for \(const entry of items\) entry\.content\.fill\(0\);\s*\}/);
});

test("the module never draws randomness and touches no DOM", () => {
  const source = readFileSync(new URL("../src/js/bip138.js", import.meta.url), "utf8");
  for (const needle of ["getRandomValues", "Math.random", "document", "window", "fetch(", "./i18n.js"]) {
    assert.ok(!source.includes(needle), `bip138.js must not contain ${needle}`);
  }
});

// A backup opens for anyone who wrote it with one of the wallet's xpubs; one
// whose descriptor does not even name the key that opened it is refused
// (Claude, from the Kaitiaki review: a backup proves only that its writer
// knew the key).
test("open refuses a backup whose descriptor does not name the key that opened it", () => {
  const keyA = bip138.bip138KeyFromXpubText(XPUB_A).key;
  const keyC = bip138.bip138KeyFromXpubText(XPUB_C).key;
  const forged = "wpkh([0badc0de/84'/0'/0']" + XPUB_C + "/0/*)";
  const payload = bip138.bip138EncodePayload([{ contentType: Uint8Array.of(1, 1, 0x7c), content: utf8(forged) }]);
  const nonce = Uint8Array.from({ length: 12 }, (_, i) => i + 1);
  const bytesForA = bip138.bip138EncodeBackup({ keys: [keyA], payload, nonce });
  assert.equal(code(() => bip138.bip138OpenDescriptorBackup(bytesForA, keyA)), "wrong-key", "it decrypts with A, but names only C");
  const bytesForC = bip138.bip138EncodeBackup({ keys: [keyC], payload, nonce });
  assert.equal(bip138.bip138OpenDescriptorBackup(bytesForC, keyC).descriptor, forged, "the same descriptor opens with the key it names");
  assert.equal(bip138.bip138DescriptorNamesKey(DESC, keyA), true);
  assert.equal(bip138.bip138DescriptorNamesKey(DESC, keyC), false);
  assert.equal(bip138.bip138DescriptorNamesKey("not a descriptor", keyA), false);
});

{
  // Runs fn; returns [its result or the error it threw, a copy of every Uint8Array as it was just before being zero-filled].
  const zeroFills = (fn) => {
    const seen = [], original = Uint8Array.prototype.fill;
    Uint8Array.prototype.fill = function (value, ...rest) {
      if (value === 0) seen.push(Uint8Array.from(this));
      return original.call(this, value, ...rest);
    };
    let out;
    try { out = fn(); } catch (error) { out = error; } finally { delete Uint8Array.prototype.fill; }
    return [out, seen];
  };
  const A = Uint8Array.from({ length: 20 }, (_, i) => 0x41 + i);
  const B = Uint8Array.from({ length: 5 }, (_, i) => 0x61 + i);
  const itemA = [0x01, 0x01, 0x7c, 20, ...A];
  const wiped = (seen, bytes) => seen.some((s) => s.length === bytes.length && hex(s) === hex(bytes));

  test("a payload refused part-way leaves no copy behind", () => {
    const rows = [
      { bytes: [...itemA, 0x01, 0x01, 0x7c, 5, 0xaa, 0xbb], code: "truncated" },
      { bytes: [...itemA, 0x80], code: "content-type" },
      { bytes: [...itemA, 0x01, 0x01], code: "truncated" },
      { bytes: [...itemA, 0x01, 0x01, 0x7c], code: "truncated" },
      { bytes: [...itemA, 0x01, 0x01, 0x7c, 0xfd, 5, 0, ...B], code: "varint" },
    ];
    for (const row of rows) {
      const input = Uint8Array.from(row.bytes);
      const before = hex(input);
      const [out, seen] = zeroFills(() => bip138.bip138DecodePayload(input));
      assert.ok(out instanceof bip138.Bip138Error);
      assert.equal(out.code, row.code);
      assert.equal(wiped(seen, A), true);
      assert.equal(hex(input), before);
    }
  });

  test("the parameters of the item being decoded are wiped too", () => {
    for (const row of [
      [0x02, 0x03, 9, 9, 9, 5, 0xaa],
      [0x02, 0x03, 9, 9, 9],
    ]) {
      const input = Uint8Array.from(row);
      const [out, seen] = zeroFills(() => bip138.bip138DecodePayload(input));
      assert.ok(out instanceof bip138.Bip138Error);
      assert.equal(out.code, "truncated");
      assert.equal(wiped(seen, Uint8Array.of(9, 9, 9)), true);
    }

    const input = Uint8Array.of(0x02, 0x03, 9, 9, 9, 2, 0xaa, 0xbb, 0x80);
    const [out, seen] = zeroFills(() => bip138.bip138DecodePayload(input));
    assert.ok(out instanceof bip138.Bip138Error);
    assert.equal(out.code, "content-type");
    assert.equal(wiped(seen, Uint8Array.of(9, 9, 9)), true);
    assert.equal(wiped(seen, Uint8Array.of(0xaa, 0xbb)), true);
  });

  test("a payload that decodes is left to the caller", () => {
    let input = Uint8Array.from([...itemA, 0x01, 0x01, 0x7c, 5, ...B]);
    let [items, seen] = zeroFills(() => bip138.bip138DecodePayload(input));
    assert.equal(items.length, 2);
    assert.equal(hex(items[0].content), hex(A));
    assert.equal(hex(items[1].content), hex(B));
    assert.equal(seen.length, 0);

    input = Uint8Array.from([...itemA, 0x00, 0xff, 0xff]);
    [items, seen] = zeroFills(() => bip138.bip138DecodePayload(input));
    assert.equal(items.length, 1);
    assert.equal(hex(items[0].content), hex(A));
    assert.equal(seen.length, 0);

    input = Uint8Array.from([0x02, 0x03, 9, 9, 9, 2, 0xaa, 0xbb]);
    [items, seen] = zeroFills(() => bip138.bip138DecodePayload(input));
    assert.equal(items.length, 1);
    assert.equal(items[0].type, 2);
    assert.equal(hex(items[0].params), "090909");
    assert.equal(hex(items[0].content), "aabb");
    assert.equal(seen.length, 0);

    input = Uint8Array.from([0x03, 0x00, 1, 0xaa]);
    [items, seen] = zeroFills(() => bip138.bip138DecodePayload(input));
    assert.equal(items.length, 1);
    assert.equal(items[0].type, 3);
    assert.equal(items[0].params.length, 0);
    assert.equal(seen.length, 0);
  });

  const times = (seen, bytes) => seen.filter((entry) => (
    entry.length === bytes.length && Buffer.from(entry).equals(Buffer.from(bytes))
  )).length;

  test("reading a private key wipes its decoded bytes", () => {
    for (const [name, text] of [["WIF", WIF], ["XPRV", XPRV]]) {
      const decoded = base58checkDecode(text);
      const control = times(zeroFills(() => base58checkDecode(text))[1], decoded);
      const readers = [
        ["private-key scan", () => bip138.bip138HasPrivateKey(text)],
        ["recipient keys", () => bip138.bip138RecipientKeys([`wpkh(${text})`])],
        ["key from text", () => bip138.bip138KeyFromXpubText(text)]
      ];
      for (const [reader, read] of readers) {
        const label = `${name}: ${reader}`;
        const [, seen] = zeroFills(read);
        assert.ok(times(seen, decoded) >= control + 1, label);
      }
    }

    const decoded = base58checkDecode(XPUB_A);
    const control = times(zeroFills(() => base58checkDecode(XPUB_A))[1], decoded);
    const [, seen] = zeroFills(() => bip138.bip138ValidPolicyDocument({
      policy: "wpkh(@0/**)",
      keys: [XPUB_A]
    }));
    assert.ok(times(seen, decoded) >= control + 1, "policy validation wipes the decoded xpub");
  });

  test("the building blocks wipe their copies and leave the caller's arrays alone", () => {
    const keyA = bip138.bip138KeyFromXpubText(XPUB_A).key;
    const keyB = bip138.bip138KeyFromXpubText(XPUB_B).key;
    const ordered = hex(keyA) < hex(keyB) ? [keyA, keyB] : [keyB, keyA];
    const joined = Uint8Array.from([...ordered[0], ...ordered[1]]);
    const secret = bip138.bip138DecryptionSecret([keyA, keyB]);
    const hash = (key) => bip138.bip138TaggedHash("BIP138_INDIVIDUAL_SECRET", key);
    const hashA = hash(keyA);
    const hashB = hash(keyB);
    const payload = bip138.bip138EncodePayload([{
      contentType: Uint8Array.of(1, 1, 0x7c),
      content: utf8("wpkh(A/0/*)")
    }]);
    const nonce = Uint8Array.from({ length: 12 }, () => 1);
    const decoy = Uint8Array.from({ length: 32 }, () => 9);
    const original = {
      keyA: hex(keyA),
      keyB: hex(keyB),
      decoy: hex(decoy),
      secret: hex(secret),
      payload: hex(payload),
      nonce: hex(nonce)
    };

    const [sorted, sortSeen] = zeroFills(() => bip138.bip138SortKeys([keyA, keyA]));
    assert.equal(sorted.length, 1, "duplicate keys collapse to one key");
    assert.equal(hex(sorted[0]), hex(keyA), "the remaining sorted key");
    assert.ok(times(sortSeen, keyA) >= 1, "sorting wipes the duplicate copy");

    const [, decryptionSeen] = zeroFills(() => bip138.bip138DecryptionSecret([keyA, keyB]));
    for (const [label, value] of [
      ["joined keys", joined],
      ["key A", keyA],
      ["key B", keyB]
    ]) {
      assert.ok(times(decryptionSeen, value) >= 1, `decryption secret wipes ${label}`);
    }

    const [entries, individualSeen] = zeroFills(() => bip138.bip138IndividualSecrets(secret, [keyA, keyB]));
    assert.equal(entries.length, 2, "two individual secrets");
    for (const [label, value] of [
      ["key A", keyA],
      ["key B", keyB],
      ["hash of key A", hashA],
      ["hash of key B", hashB]
    ]) {
      assert.ok(times(individualSeen, value) >= 1, `individual secrets wipe ${label}`);
    }

    const [, encryptSeen] = zeroFills(() => bip138.bip138Encrypt(secret, nonce, payload));
    const [encoded, encodeSeen] = zeroFills(() => bip138.bip138EncodeBackup({
      keys: [keyA, keyB],
      payload,
      nonce,
      decoys: [decoy]
    }));
    for (const [label, key] of [["key A", keyA], ["key B", keyB]]) {
      const baseline = times(decryptionSeen, key) + times(individualSeen, key);
      assert.ok(times(encodeSeen, key) >= baseline + 1, `encoding additionally wipes ${label}`);
    }
    entries.forEach((entry, index) => {
      assert.ok(times(encodeSeen, entry) >= 1, `encoding wipes individual secret ${index}`);
    });
    assert.ok(times(encodeSeen, decoy) >= 1, "encoding wipes its decoy copy");
    assert.ok(
      times(encodeSeen, secret) >= times(encryptSeen, secret) + 1,
      "encoding additionally wipes its decryption secret"
    );

    const parsed = bip138.bip138ParseBackup(encoded);
    const [, decryptAloneSeen] = zeroFills(() => (
      bip138.bip138Decrypt(secret, parsed.nonce, parsed.ciphertext)
    ));
    const [, decryptSeen] = zeroFills(() => bip138.bip138DecryptBackup(parsed, keyA));
    assert.ok(times(decryptSeen, hashA) >= 1, "backup decryption wipes the individual hash");
    assert.ok(
      times(decryptSeen, secret) >= times(decryptAloneSeen, secret) + 1,
      "backup decryption additionally wipes the candidate secret"
    );

    for (const [name, value] of Object.entries({ keyA, keyB, decoy, secret, payload, nonce })) {
      assert.equal(hex(value), original[name], `${name} keeps its original contents`);
    }
  });

  test("creating and opening a file wipes what they held", () => {
    const keyA = bip138.bip138KeyFromXpubText(XPUB_A).key;
    const keyB = bip138.bip138KeyFromXpubText(XPUB_B).key;
    const keys = [keyA, keyB];
    const [built, seen] = zeroFills(() => bip138.bip138CreateDescriptorBackup(DESC));
    assert.equal(built.status, "ok", "the descriptor backup is created");
    const parsed = bip138.bip138ParseBackup(built.bytes);
    const secret = bip138.bip138DecryptionSecret(keys);
    const entries = bip138.bip138IndividualSecrets(secret, keys);
    const decoys = parsed.secrets.filter((candidate) => (
      !entries.some((entry) => hex(entry) === hex(candidate))
    ));
    const payload = bip138.bip138EncodePayload([{
      contentType: Uint8Array.of(1, 1, 0x7c),
      content: utf8(DESC)
    }]);

    const [, again] = zeroFills(() => {
      bip138.bip138DecryptionSecret(keys);
      bip138.bip138IndividualSecrets(secret, keys);
      const encoded = bip138.bip138EncodeBackup({
        keys,
        payload,
        nonce: parsed.nonce,
        decoys
      });
      const parsedAgain = bip138.bip138ParseBackup(encoded);
      for (const key of keys) bip138.bip138DecryptBackup(parsedAgain, key);
    });

    const values = [
      ["secret", secret],
      ...entries.map((entry, index) => [`entry ${index}`, entry]),
      ...decoys.map((decoy, index) => [`decoy ${index}`, decoy]),
      ["key A", keyA],
      ["key B", keyB]
    ];
    for (const [label, value] of values) {
      assert.ok(times(seen, value) >= times(again, value) + 1, `creation additionally wipes ${label}`);
    }
    assert.ok(
      times(seen, payload) >= times(again, payload) + 2,
      "creation wipes the verified payload once for each key"
    );

    const [, decryptSeen] = zeroFills(() => bip138.bip138DecryptBackup(parsed, keyA));
    const [opened, openSeen] = zeroFills(() => bip138.bip138OpenDescriptorBackup(built.bytes, keyA));
    assert.ok(
      times(openSeen, payload) >= times(decryptSeen, payload) + 1,
      "opening additionally wipes its payload"
    );
    assert.equal(opened.descriptor, DESC, "opening returns the descriptor");
  });

  test("refusals keep their codes", () => {
    assert.equal(code(() => bip138.bip138DecodePayload(Uint8Array.of(0))), "empty-payload");
    assert.equal(code(() => bip138.bip138DecodePayload(new Uint8Array(0))), "empty-payload");
    const copies = [];
    const recordSlices = (bytes) => {
      bytes.slice = function (...args) {
        const copy = Uint8Array.prototype.slice.apply(this, args);
        copies.push(copy);
        return copy;
      };
    };
    const input = Uint8Array.from([0x03, 0x02, 7, 7, 1, 0xaa]);
    recordSlices(input);
    assert.equal(code(() => bip138.bip138DecodePayload(input)), "content-type");
    const [out] = zeroFills(() => bip138.bip138DecodePayload(input));
    assert.ok(out instanceof bip138.Bip138Error);
    assert.equal(out.code, "content-type");
    assert.equal(copies.length, 0);

    const control = Uint8Array.from([0x02, 0x02, 7, 7, 1, 0xaa]);
    recordSlices(control);
    const [item] = bip138.bip138DecodePayload(control);
    assert.deepEqual(item.params, Uint8Array.of(7, 7));
    assert.ok(copies.includes(item.params));
  });

  test("an opened backup leaves no item copy behind", () => {
    const keyA = bip138.bip138KeyFromXpubText(XPUB_A).key;
    const keyB = bip138.bip138KeyFromXpubText(XPUB_B).key;
    const nonce = new Uint8Array(12).fill(1);
    const build = (items) => bip138.bip138EncodeBackup({ keys: [keyA, keyB], payload: bip138.bip138EncodePayload(items), nonce });
    const descriptorItem = () => ({ contentType: Uint8Array.of(1, 1, 0x7c), content: utf8(DESC) });
    const type2Item = () => ({ contentType: Uint8Array.of(2, 3, 9, 8, 7), content: Uint8Array.of(0xaa, 0xbb, 0xcc) });
    const backup = build([descriptorItem(), type2Item()]);
    const [opened, seen] = zeroFills(() => bip138.bip138OpenDescriptorBackup(backup, keyA));
    assert.equal(opened.descriptor, DESC);
    assert.equal(wiped(seen, Uint8Array.of(9, 8, 7)), true);
    assert.equal(wiped(seen, Uint8Array.of(0xaa, 0xbb, 0xcc)), true);
    assert.equal(wiped(seen, utf8(DESC)), true);

    const unsupported = build([type2Item()]);
    const [refused, seenRefused] = zeroFills(() => bip138.bip138OpenDescriptorBackup(unsupported, keyA));
    assert.ok(refused instanceof bip138.Bip138Error);
    assert.equal(refused.code, "unsupported-content");
    assert.equal(wiped(seenRefused, Uint8Array.of(9, 8, 7)), true);
    assert.equal(wiped(seenRefused, Uint8Array.of(0xaa, 0xbb, 0xcc)), true);
  });
}

test("making and opening a backup leaves no array with its secret, a key or the content", () => {
  const observe = (run) => {
    const OriginalUint8Array = globalThis.Uint8Array;
    const arrays = [];
    const record = (value) => {
      if (value.length > 0 && value.buffer.byteLength < 65536) arrays.push(value);
      return value;
    };
    const proxy = new Proxy(OriginalUint8Array, {
      construct(target, args, newTarget) {
        return record(Reflect.construct(target, args, newTarget === proxy ? target : newTarget));
      },
      get(target, property, receiver) {
        if (property === "from" || property === "of") {
          return (...args) => record(Reflect.apply(target[property], target, args));
        }
        return Reflect.get(target, property, receiver);
      }
    });
    const slice = OriginalUint8Array.prototype.slice;
    const encode = TextEncoder.prototype.encode;
    globalThis.Uint8Array = proxy;
    OriginalUint8Array.prototype.slice = function (...args) {
      return record(slice.apply(this, args));
    };
    TextEncoder.prototype.encode = function (...args) {
      return record(encode.apply(this, args));
    };
    try {
      return { result: run(), arrays };
    } finally {
      globalThis.Uint8Array = OriginalUint8Array;
      delete OriginalUint8Array.prototype.slice;
      TextEncoder.prototype.encode = encode;
    }
  };
  const resultBuffers = (value, buffers = new Set(), seen = new Set()) => {
    if (value instanceof Uint8Array) {
      buffers.add(value.buffer);
    } else if (value && typeof value === "object" && !seen.has(value)) {
      seen.add(value);
      for (const entry of Object.values(value)) resultBuffers(entry, buffers, seen);
    }
    return buffers;
  };
  const keyA = bip138.bip138KeyFromXpubText(XPUB_A).key;
  const keyB = bip138.bip138KeyFromXpubText(XPUB_B).key;
  const keys = [keyA, keyB];
  const values = [
    { name: "decryption secret", value: bip138.bip138DecryptionSecret(keys) },
    { name: "individual secret A", value: bip138.bip138TaggedHash("BIP138_INDIVIDUAL_SECRET", keyA) },
    { name: "individual secret B", value: bip138.bip138TaggedHash("BIP138_INDIVIDUAL_SECRET", keyB) },
    { name: "key A", value: keyA },
    { name: "key B", value: keyB },
    { name: "content", value: utf8(DESC) }
  ];
  const created = observe(() => bip138.bip138CreateDescriptorBackup(DESC));
  assert.ok(created.arrays.length > 50);
  const runs = [
    { name: "create", ...created },
    { name: "open", ...observe(() => bip138.bip138OpenDescriptorBackup(created.result.bytes, keyA)) },
    { name: "decryption secret", ...observe(() => bip138.bip138DecryptionSecret(keys)) },
    { name: "recipient keys", ...observe(() => bip138.bip138RecipientKeys([DESC])) }
  ];
  for (const run of runs) {
    const buffers = resultBuffers(run.result);
    for (const { name, value } of values) {
      const wanted = hex(value);
      const left = run.arrays.some((array) => !buffers.has(array.buffer) && hex(array).includes(wanted));
      assert.equal(left, false, `${run.name}: ${name}`);
    }
  }
  const control = observe(() => keyA.slice());
  assert.equal(control.arrays.length, 1);
  assert.ok(hex(control.arrays[0]).includes(hex(keyA)));
});
