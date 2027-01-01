// Tests for the aezeed (LND cipher seed) WASM facade (src/js/aezeed.js),
// backed by the scrypt crate and the vendored AEZ v5 module in
// entropylab-wasm/. Run with `npm test`.
//
// Three layers of assurance:
//  1. LND's published version-0 vectors (lnd/aezeed/cipherseed_test.go at
//     commit 63bd8e7, MIT). Those vectors were generated with weakened
//     scrypt parameters (n=16, r=8, p=1), so they exercise the raw export
//     with log_n=4; the KDF parameters are caller-fixed for exactly this
//     reason.
//  2. A production-parameter (n=2^15) characterization vector published in
//     guggero/cryptography-toolkit (e2e/aezeed.spec.mjs, MIT), through the
//     production facade.
//  3. Differential scrypt checks against @noble/hashes (pinned dev
//     dependency), anchored by the RFC 7914 section 12 vectors.
import { test } from "node:test";
import assert from "node:assert/strict";
import { scrypt as nobleScrypt } from "@noble/hashes/scrypt.js";
import { pbkdf2 as noblePbkdf2 } from "@noble/hashes/pbkdf2.js";
import { sha256 as nobleSha256 } from "@noble/hashes/sha2.js";
import { aezeedDecode, aezeedWordsToBytes, AEZEED_DEFAULT_PASSPHRASE } from "../src/js/aezeed.js";
import { wordlist } from "../src/js/bip39-english.js";
import { heap, wasmExports, withInput } from "../src/js/entropylab-wasm.js";

const bytesToHex = (bytes) => [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
const textBytes = (text) => new TextEncoder().encode(text);

// CRC-32C (Castagnoli, reflected 0x82F63B78), for crafting taxonomy inputs.
const crc32c = (bytes) => {
  let crc = 0xffffffff;
  for (const byte of bytes) {
    crc ^= byte;
    for (let i = 0; i < 8; i++) crc = (crc >>> 1) ^ (0x82f63b78 & -(crc & 1));
  }
  return (crc ^ 0xffffffff) >>> 0;
};

// Raw export call with caller-chosen scrypt parameters (the facade fixes
// LND's production log_n=15; the LND vectors need the weakened log_n=4).
const decipherRaw = (seed33, passphrase, logN) => {
  const pass = textBytes(passphrase);
  let body = null;
  const code = withInput(seed33, (seedPtr) =>
    withInput(pass, (passPtr) => {
      const wasm = wasmExports();
      const outPtr = wasm.el_alloc(19);
      try {
        const produced = wasm.el_aezeed_decipher(seedPtr, passPtr, pass.length, logN, 8, 1, outPtr);
        if (produced === 19) body = heap().slice(outPtr, outPtr + 19);
        return produced;
      } finally {
        wasm.el_free(outPtr, 19);
      }
    }));
  return { code, body };
};

// LND cipherseed_test.go vectors: entropy 81b637d86359e6960de795e41e0b4cfd,
// salt "salt1", internal version 0.
const LND_ENTROPY = "81b637d86359e6960de795e41e0b4cfd";
const LND_VECTORS = [
  {
    mnemonic:
      "ability liquid travel stem barely drastic pact cupboard apple thrive " +
      "morning oak feature tissue couch old math inform success suggest drink " +
      "motion know royal",
    passphrase: AEZEED_DEFAULT_PASSPHRASE,
    birthday: 0,
  },
  {
    mnemonic:
      "able tree stool crush transfer cloud cross three profit outside hen " +
      "citizen plate ride require leg siren drum success suggest drink " +
      "require fiscal upgrade",
    passphrase: "!very_safe_55345_password*",
    birthday: 3365,
  },
];

test("LND's published aezeed vectors decipher (weakened scrypt, log_n=4)", () => {
  for (const vector of LND_VECTORS) {
    const seed = aezeedWordsToBytes(vector.mnemonic.split(" "));
    const { code, body } = decipherRaw(seed, vector.passphrase, 4);
    assert.equal(code, 19, "the vector deciphers");
    assert.equal(body[0], 0, "internal version");
    assert.equal((body[1] << 8) | body[2], vector.birthday, "birthday");
    assert.equal(bytesToHex(body.slice(3)), LND_ENTROPY, "entropy");
  }
});

// The toolkit's fixed-input characterization vector uses LND's production
// parameters, so it goes through the real facade.
const GOLDEN_MNEMONIC =
  "ability result leisure oven shiver wedding toe broccoli exclude " +
  "mosquito kind van action waste merit bundle robust source able " +
  "advice core humor kitchen siren";

test("a production-parameter vector deciphers through the facade", () => {
  const decoded = aezeedDecode(GOLDEN_MNEMONIC.split(" "), "");
  assert.equal(decoded.internalVersion, 1);
  assert.equal(decoded.birthdayDays, 0);
  assert.equal(decoded.birthdayTimestamp, 1231006505, "birthday 0 is the genesis timestamp");
  assert.equal(bytesToHex(decoded.entropy), "000102030405060708090a0b0c0d0e0f");
  assert.equal(bytesToHex(decoded.salt), "0001020304");
});

test("the error taxonomy distinguishes words, checksum, version, and passphrase", () => {
  const words = GOLDEN_MNEMONIC.split(" ");

  // Wrong count and unknown words fail before any bytes exist.
  assert.throws(() => aezeedDecode(words.slice(0, 23), ""), (e) => e.code === "count");
  const misspelled = [...words];
  misspelled[3] = "ovenn";
  assert.throws(() => aezeedDecode(misspelled, ""), (e) => e.code === "word" && e.vars.n === 4);

  // A swapped word fails the CRC-32C before any KDF work happens. (Words 2
  // and 3, not 1 and 2: the version check reads byte 0, which the first
  // word's high bits fill, and like LND it runs before the checksum.)
  const swapped = [...words];
  [swapped[1], swapped[2]] = [swapped[2], swapped[1]];
  assert.throws(() => aezeedDecode(swapped, ""), (e) => e.code === "checksum");

  // A wrong passphrase passes the checksum but fails AEZ authentication.
  // (Raw call with log_n=4 to keep the failing scrypt runs cheap.)
  const lndSeed = aezeedWordsToBytes(LND_VECTORS[0].mnemonic.split(" "));
  assert.equal(decipherRaw(lndSeed, "wrong-passphrase", 4).code, -4);

  // A nonzero external version is rejected even with a valid checksum.
  const versioned = aezeedWordsToBytes(words);
  versioned[0] = 1;
  const crc = crc32c(versioned.subarray(0, 29));
  new DataView(versioned.buffer).setUint32(29, crc, false);
  assert.equal(decipherRaw(versioned, "", 4).code, -2);

  // And the facade maps the version code to its taxonomy: rebuild the words
  // for the re-versioned bytes and decode through the facade.
  const bits = [...versioned].map((b) => b.toString(2).padStart(8, "0")).join("");
  const versionedWords = bits.match(/.{11}/g).map((chunk) => wordlist[parseInt(chunk, 2)]);
  assert.throws(() => aezeedDecode(versionedWords, ""), (e) => e.code === "version" && e.vars.v === 1);
});

test("the 11-bit word packer round-trips the wordlist boundaries", () => {
  // Index 0 ("abandon") packs to all-zero bytes; index 2047 ("zoo") to all
  // ones. Both are closed-form, so this does not lean on the implementation.
  assert.deepEqual(aezeedWordsToBytes(Array(24).fill("abandon")), new Uint8Array(33));
  assert.deepEqual(aezeedWordsToBytes(Array(24).fill("zoo")), new Uint8Array(33).fill(0xff));
  // And a full round trip through the packer and back.
  const words = GOLDEN_MNEMONIC.split(" ");
  const bytes = aezeedWordsToBytes(words);
  const bits = [...bytes].map((b) => b.toString(2).padStart(8, "0")).join("");
  assert.deepEqual(bits.match(/.{11}/g).map((chunk) => wordlist[parseInt(chunk, 2)]), words);
});

// el_scrypt differential and published vectors. RFC 7914 section 12 lists
// scrypt("password", "NaCl", N=1024, r=8, p=16, 64) and scrypt("", "", N=16,
// r=1, p=1, 64); both must match, and @noble/hashes must agree on the aezeed
// parameter shapes.
const elScrypt = (pass, salt, logN, r, p, dkLen) => {
  const passBytes = textBytes(pass);
  const saltBytes = textBytes(salt);
  let out = null;
  const code = withInput(passBytes, (passPtr) =>
    withInput(saltBytes, (saltPtr) => {
      const wasm = wasmExports();
      const outPtr = wasm.el_alloc(dkLen);
      try {
        const produced = wasm.el_scrypt(passPtr, passBytes.length, saltPtr, saltBytes.length, logN, r, p, outPtr, dkLen);
        if (produced === dkLen) out = heap().slice(outPtr, outPtr + dkLen);
        return produced;
      } finally {
        wasm.el_free(outPtr, dkLen);
      }
    }));
  assert.equal(code, dkLen, "el_scrypt succeeds");
  return out;
};

test("el_scrypt matches the RFC 7914 vectors", () => {
  assert.equal(
    bytesToHex(elScrypt("", "", 4, 1, 1, 64)),
    "77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442" +
      "fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906",
  );
  assert.equal(
    bytesToHex(elScrypt("password", "NaCl", 10, 8, 16, 64)),
    "fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b373162" +
      "2eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640",
  );
});

test("el_scrypt matches @noble/hashes on the aezeed parameter shape", () => {
  for (const [pass, salt, logN] of [
    ["aezeed", "salt1", 4],
    ["!very_safe_55345_password*", "salt1", 4],
    ["aezeed", "  ", 15],
  ]) {
    const expected = nobleScrypt(textBytes(pass), textBytes(salt), { N: 2 ** logN, r: 8, p: 1, dkLen: 32 });
    assert.equal(bytesToHex(elScrypt(pass, salt, logN, 8, 1, 32)), bytesToHex(expected), `scrypt(${pass}, ${salt}, 2^${logN})`);
  }
});

// ── Parameter bounds and heap hygiene (the security-review fixes) ───────────

const elScryptCode = (pass, salt, logN, r, p) => {
  const passBytes = textBytes(pass);
  const saltBytes = textBytes(salt);
  return withInput(passBytes, (passPtr) =>
    withInput(saltBytes, (saltPtr) => {
      const wasm = wasmExports();
      const outPtr = wasm.el_alloc(32);
      try {
        return wasm.el_scrypt(passPtr, passBytes.length, saltPtr, saltBytes.length, logN, r, p, outPtr, 32);
      } finally {
        wasm.el_free(outPtr, 32);
      }
    }));
};

test("el_scrypt rejects working buffers over 32 MiB and p over 16", () => {
  // The working buffer is 128·r·2^log_n bytes and WASM linear memory never
  // shrinks, so an unbounded parameter set is a permanent heap growth (or a
  // trapping allocation failure that kills every export until reload).
  const heapBefore = heap().length;
  assert.equal(elScryptCode("pass", "salt", 16, 8, 1), -1, "log_n=16 is a 64 MiB buffer");
  assert.equal(elScryptCode("pass", "salt", 15, 9, 1), -1, "r=9 at log_n=15 is 36 MiB");
  assert.equal(elScryptCode("pass", "salt", 20, 8, 1), -1, "log_n=20 is 1 GiB");
  assert.equal(elScryptCode("pass", "salt", 4, 8, 17), -1, "p over 16");
  assert.equal(elScryptCode("pass", "salt", 0, 8, 1), -1, "log_n zero");
  assert.equal(heap().length, heapBefore, "rejected calls grow no memory");
  // The aezeed shapes stay accepted.
  assert.equal(elScryptCode("pass", "salt", 15, 8, 1), 32, "production shape");
  assert.equal(elScryptCode("pass", "salt", 4, 8, 1), 32, "weakened test shape");
});

test("el_aezeed_decipher accepts only LND's two parameter sets", () => {
  const seed = aezeedWordsToBytes(LND_VECTORS[0].mnemonic.split(" "));
  assert.equal(decipherRaw(seed, AEZEED_DEFAULT_PASSPHRASE, 4).code, 19, "weakened set deciphers");
  assert.equal(decipherRaw(seed, AEZEED_DEFAULT_PASSPHRASE, 15).code, -4, "production set is accepted (auth fails for this seed)");
  assert.equal(decipherRaw(seed, AEZEED_DEFAULT_PASSPHRASE, 10).code, -1, "no third log_n");
});

// Scans the whole WASM heap for a needle; returns the hit offsets.
const heapHits = (needle) => {
  const haystack = heap();
  const hits = [];
  outer: for (let i = 0; i + needle.length <= haystack.length; i++) {
    for (let j = 0; j < needle.length; j++) if (haystack[i + j] !== needle[j]) continue outer;
    hits.push(i);
  }
  return hits;
};

test("no scrypt or AEZ key material survives a decode in linear memory", () => {
  // The scrypt crate never zeroizes its working buffers, and without the
  // scrub the heap retains (a) V's first block = PBKDF2-HMAC-SHA256(pass,
  // salt, 1), a one-iteration passphrase-guessing oracle, and (b) copies of
  // the derived AEZ key itself. Decode the production-parameter vector and
  // assert none of it is findable afterwards.
  const words = GOLDEN_MNEMONIC.split(" ");
  const salt = aezeedWordsToBytes(words).slice(24, 29);
  const passphrase = textBytes(AEZEED_DEFAULT_PASSPHRASE);
  const scryptKey = nobleScrypt(passphrase, salt, { N: 2 ** 15, r: 8, p: 1, dkLen: 32 });
  const preRomixB = noblePbkdf2(nobleSha256, passphrase, salt, { c: 1, dkLen: 128 * 8 });

  const decoded = aezeedDecode(words, "");
  assert.equal(bytesToHex(decoded.entropy), "000102030405060708090a0b0c0d0e0f", "the decode succeeded");
  decoded.entropy.fill(0);
  decoded.salt.fill(0);

  assert.deepEqual(heapHits(scryptKey), [], "the derived AEZ key is gone");
  assert.deepEqual(heapHits(preRomixB.slice(0, 32)), [], "pre-ROMix B head is gone");
  assert.deepEqual(heapHits(preRomixB.slice(512, 544)), [], "pre-ROMix B mid-block is gone");

  // A second decode must not leave it either (the residue was deterministic).
  const again = aezeedDecode(words, "");
  again.entropy.fill(0);
  again.salt.fill(0);
  assert.deepEqual(heapHits(scryptKey), [], "still gone after a second decode");
  assert.deepEqual(heapHits(preRomixB.slice(0, 32)), [], "B still gone after a second decode");
});

// Published production-parameter vectors from BlueWallet's
// tests/unit/hd-aezeed.test.js (MIT), commit
// 66cf16fba3c663a1bd15ca5a027b319bb63b5011.
const BLUEWALLET_P =
  "able mix price funny host express lawsuit congress antique float pig exchange " +
  "vapor drip wide cup style apple tumble verb fix blush tongue market";
const BLUEWALLET_Q =
  "abstract rhythm weird food attract treat mosquito sight royal actor surround ride " +
  "strike remove guilt catch filter summer mushroom protect poverty cruel chaos pattern";
const BLUEWALLET_Q_ZPUB =
  "zpub6rkAmx9z6PmK7tBpGQatqpRweZvRw7uqiEMRS9KuZA9VFKUSoz3GQeJFtRQsQwduWugh5mGHro1tGnt78ci9AiB8qEH4hCRBWxdMaxadGVy";

let pFixture;
let qFixture;

test("a seed with its own passphrase opens with it and with nothing else", () => {
  const words = BLUEWALLET_P.split(" ");
  const seed = aezeedWordsToBytes(words);
  const expectedSalt = seed.slice(24, 29);
  const raw = decipherRaw(seed, "strongPassword", 15);
  assert.equal(raw.code, 19, "the published seed deciphers through the raw export");
  assert.ok(raw.body);

  const decoded = aezeedDecode(words, "strongPassword");
  assert.deepEqual(decoded.entropy, raw.body.slice(3), "entropy");
  assert.deepEqual(decoded.salt, expectedSalt, "salt is seed bytes 24..28");
  assert.equal(decoded.internalVersion, raw.body[0], "internal version");
  assert.equal(decoded.birthdayDays, (raw.body[1] << 8) | raw.body[2], "birthday days");

  for (const passphrase of ["", undefined, "badpassword", "strongpassword"]) {
    assert.throws(
      () => aezeedDecode(words, passphrase),
      (error) => error.code === "passphrase",
      `passphrase ${String(passphrase)} must be refused`,
    );
  }

  pFixture = { decoded, rawBody: raw.body };
});

test("a published seed gives the published account key", async () => {
  const { HDKey: ScureHDKey } = await import("@scure/bip32");
  const words = BLUEWALLET_Q.split(" ");
  const seed = aezeedWordsToBytes(words);
  // The raw helper does not perform the facade's empty-passphrase substitution.
  const raw = decipherRaw(seed, "aezeed", 15);
  assert.equal(raw.code, 19, "the published seed deciphers through the raw export");
  assert.ok(raw.body);

  const withEmpty = aezeedDecode(words, "");
  const withLiteral = aezeedDecode(words, "aezeed");
  const withOmitted = aezeedDecode(words);
  for (const [label, result] of [
    ["empty", withEmpty],
    ["literal aezeed", withLiteral],
    ["omitted", withOmitted],
  ]) {
    assert.deepEqual(result.entropy, raw.body.slice(3), `${label} passphrase gives the raw entropy`);
  }

  const account = ScureHDKey.fromMasterSeed(withEmpty.entropy, {
    private: 0x04b2430c,
    public: 0x04b24746,
  }).derive("m/84'/0'/0'");
  assert.equal(account.publicExtendedKey, BLUEWALLET_Q_ZPUB);

  qFixture = { decoded: withEmpty, rawBody: raw.body };
});

test("the birthday is counted in days from the genesis block", () => {
  assert.ok(pFixture && qFixture, "the earlier tests supplied their decoded fixtures");

  for (const [name, fixture] of [
    ["P", pFixture],
    ["Q", qFixture],
  ]) {
    const { decoded, rawBody } = fixture;
    const days = (rawBody[1] << 8) | rawBody[2];
    assert.ok(decoded.birthdayDays > 0, `${name} has a real-wallet birthday`);
    assert.equal(decoded.birthdayDays, days, `${name} uses the big-endian birthday bytes`);
    assert.equal(decoded.birthdayTimestamp, 1231006505 + days * 86400, `${name} birthday timestamp`);

    const year = new Date(decoded.birthdayTimestamp * 1000).getUTCFullYear();
    assert.ok(year >= 2018 && year <= 2026, `${name} birthday year ${year} is plausible`);
  }
});

test("the count error says how many words there were", () => {
  const words = BLUEWALLET_Q.split(" ");
  for (const [candidate, n] of [
    [words.slice(0, 23), 23],
    [[...words, words[0]], 25],
  ]) {
    assert.throws(
      () => aezeedDecode(candidate, ""),
      (error) => error.code === "count" && error.vars?.n === n,
      `${n} words must report their count`,
    );
  }
});

test("an opened seed leaves no copy of its bytes behind", () => {
  assert.ok(pFixture, "the earlier test supplied its decoded fixture");
  const words = BLUEWALLET_P.split(" ");
  const seedBytes = aezeedWordsToBytes(words);
  const entropyBytes = pFixture.decoded.entropy.slice();
  const decryptedBytes = pFixture.rawBody.slice();
  const strongPasswordBytes = textBytes("strongPassword");
  const badPasswordBytes = textBytes("badpassword");
  const seedHex = bytesToHex(seedBytes);
  const bodyHex = bytesToHex(decryptedBytes);
  const strongPasswordHex = bytesToHex(strongPasswordBytes);
  const badPasswordHex = bytesToHex(badPasswordBytes);

  const withWipeRecording = (wipes, run) => {
    const inheritedFill = Object.getPrototypeOf(Uint8Array.prototype).fill;
    Uint8Array.prototype.fill = function (...args) {
      if (args.length === 1 && args[0] === 0) {
        wipes.push(bytesToHex(this));
      }
      return inheritedFill.apply(this, args);
    };
    try {
      return run();
    } finally {
      delete Uint8Array.prototype.fill;
    }
  };

  assert.ok(
    withInput(seedBytes, () => heapHits(seedBytes)).length > 0,
    "heapHits finds the seed bytes while withInput holds them",
  );

  const openedWipes = [];
  const opened = withWipeRecording(openedWipes, () => aezeedDecode(words, "strongPassword"));
  for (const [label, hex] of [
    ["19 decrypted bytes", bodyHex],
    ["33 seed bytes", seedHex],
    ["passphrase bytes", strongPasswordHex],
  ]) {
    assert.ok(openedWipes.includes(hex), `${label} are recorded before their wipe`);
  }
  assert.deepEqual(opened.entropy, pFixture.decoded.entropy, "the returned entropy keeps its bytes");
  assert.deepEqual(opened.salt, pFixture.decoded.salt, "the returned salt keeps its bytes");
  assert.deepEqual(heapHits(seedBytes), [], "the opened run leaves no seed bytes in WASM memory");
  assert.deepEqual(heapHits(strongPasswordBytes), [], "the opened run leaves no passphrase bytes in WASM memory");
  assert.deepEqual(heapHits(entropyBytes), [], "the opened run leaves no entropy bytes in WASM memory");
  assert.deepEqual(heapHits(decryptedBytes), [], "the opened run leaves no decrypted bytes in WASM memory");

  const refusedWipes = [];
  assert.throws(
    () => withWipeRecording(refusedWipes, () => aezeedDecode(words, "badpassword")),
    (error) => error.code === "passphrase",
    "the bad passphrase is refused",
  );
  assert.ok(refusedWipes.includes(seedHex), "the refused attempt wipes the seed bytes");
  assert.ok(refusedWipes.includes(badPasswordHex), "the refused attempt wipes the passphrase bytes");
  assert.deepEqual(heapHits(seedBytes), [], "the refused run leaves no seed bytes in WASM memory");
  assert.deepEqual(heapHits(badPasswordBytes), [], "the refused run leaves no passphrase bytes in WASM memory");
});
