// Rendering tests for the PSBT Signer Audit view (src/js/psbt-signer-audit-view.js).
//
// The expected wording is the approved UI plan's per-code lines (the
// specification for this feature), asserted as short stable substrings;
// structural hooks are data-audit-* attributes, never classes. The check
// tones come from the same approved table. The diff-caption expectations
// pin the documented editor default ("before = the PSBT in the editor ·
// after = the pasted PSBT.") against the new optional labels.
// Run with `npm test`.
import test from "node:test";
import assert from "node:assert/strict";
import { createECDH, createHash, pbkdf2Sync } from "node:crypto";
import { readFileSync } from "node:fs";
import { loadAppFunctions } from "./app-slice-harness.mjs";
import { p2pkhScript, p2shScript, p2trKeyScript, p2wpkhScript } from "../src/js/addresses.js";
import { hex } from "../src/js/coders.js";
import { hash160, sha256 } from "../src/js/hashes.js";
import { HDKey } from "../src/js/hdkey.js";
import { auditSigner as hodlAuditSigner, SIGNER_AUDIT_CODES } from "../src/js/psbt-signer-audit.js";
import { secp256k1Ready } from "../src/js/secp256k1.js";
import { comparePsbtDocs } from "../src/js/psbt-diff.js";
import { psbtSignerAuditVerification } from "../src/js/psbt-signer-audit-verify.js";
import { psbtDiffHtml } from "../src/js/psbt-editor.js";
import { psbtSignerAuditErrorHtml, psbtSignerAuditHtml } from "../src/js/psbt-signer-audit-view.js";

const P1 = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
const SCRIPT = "0014" + "22".repeat(20);

// Exercise app.js's own wallet-facts slice with its real address, hash and HD
// dependencies. Expected scripts are constructed independently with Node's
// crypto implementation from the BIP-32 test-vector-1 public keys; the P2TR
// expectation additionally applies BIP-341's even-Y lift and BIP-86's empty
// TapTweak merkle root. No expected script comes from the app slice.
const WALLET_VECTOR_FINGERPRINT = "3442193e";
const walletVectorRoot = () => HDKey.fromMasterSeed(
  Uint8Array.from(Buffer.from("000102030405060708090a0b0c0d0e0f", "hex")),
);

// Published BIP-84/BIP-86 vectors use the same public mnemonic without a
// passphrase. Node performs BIP-39's PBKDF2, and the expected scripts below
// come from decoding the published addresses, never from derived child keys.
const WALLET_PUBLISHED_MNEMONIC = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const walletPublishedVectorRoot = () => HDKey.fromMasterSeed(
  Uint8Array.from(pbkdf2Sync(WALLET_PUBLISHED_MNEMONIC.normalize("NFKD"), "mnemonic", 2048, 64, "sha512")),
);

const WALLET_BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const walletBech32Polymod = (values) => {
  const generators = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  let checksum = 1;
  for (const value of values) {
    const top = checksum >>> 25;
    checksum = ((checksum & 0x1ffffff) << 5) ^ value;
    for (let index = 0; index < 5; index++) {
      if ((top >>> index) & 1) checksum ^= generators[index];
    }
  }
  return checksum >>> 0;
};

// BIP-173/BIP-350 witness-address decoding, including checksum and padding
// validation. This is deliberately independent of the app's script builders.
const walletWitnessScript = (address) => {
  assert.equal(address, address.toLowerCase(), "fixture: the address is lowercase");
  const separator = address.lastIndexOf("1");
  const hrp = address.slice(0, separator);
  assert.equal(hrp, "bc", "fixture: the published vectors are mainnet addresses");
  const data = Array.from(address.slice(separator + 1), (character) => {
    const value = WALLET_BECH32_CHARSET.indexOf(character);
    assert.ok(value >= 0, "fixture: every character is in the bech32 charset");
    return value;
  });
  assert.ok(data.length >= 8, "fixture: the address carries a payload and checksum");
  const values = data.slice(0, -6);
  const version = values[0];
  assert.ok(Number.isInteger(version) && version >= 0 && version <= 16, "fixture: a witness version");
  const expanded = [
    ...Array.from(hrp, (character) => character.charCodeAt(0) >> 5),
    0,
    ...Array.from(hrp, (character) => character.charCodeAt(0) & 31),
    ...data,
  ];
  assert.equal(
    walletBech32Polymod(expanded),
    version === 0 ? 1 : 0x2bc830a3,
    "fixture: the BIP-173/BIP-350 checksum is valid",
  );

  let accumulator = 0, bits = 0;
  const program = [];
  for (const value of values.slice(1)) {
    accumulator = ((accumulator << 5) | value) & 0xfff;
    bits += 5;
    while (bits >= 8) {
      bits -= 8;
      program.push((accumulator >>> bits) & 0xff);
    }
  }
  assert.ok(bits < 5, "fixture: no more than four padding bits");
  assert.equal((accumulator << (8 - bits)) & 0xff, 0, "fixture: zero padding");
  assert.ok(program.length >= 2 && program.length <= 40, "fixture: a witness program length");
  if (version === 0) assert.ok(program.length === 20 || program.length === 32, "fixture: a v0 program length");
  const opcode = version === 0 ? 0 : 0x50 + version;
  return opcode.toString(16).padStart(2, "0") +
    program.length.toString(16).padStart(2, "0") +
    Buffer.from(program).toString("hex");
};

const walletNodeHash160 = (bytes) => createHash("ripemd160")
  .update(createHash("sha256").update(bytes).digest())
  .digest();

const walletNodeBigInt = (bytes) => {
  let value = 0n;
  for (const byte of bytes) value = (value << 8n) | BigInt(byte);
  return value;
};

const walletNodeScalarBytes = (scalar) => {
  const bytes = new Uint8Array(32);
  let value = scalar;
  for (let index = 31; index >= 0; index--) {
    bytes[index] = Number(value & 0xffn);
    value >>= 8n;
  }
  return bytes;
};

const WALLET_SECP256K1_N = BigInt("0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141");

const walletNodeBip86 = (node) => {
  const publicKey = Buffer.from(node.publicKey);
  const tapInternalKey = publicKey.subarray(1);
  const tagHash = createHash("sha256").update("TapTweak").digest();
  const tweakHash = createHash("sha256").update(Buffer.concat([tagHash, tagHash, tapInternalKey])).digest();
  const tweak = walletNodeBigInt(tweakHash);
  assert.ok(tweak < WALLET_SECP256K1_N, "fixture: the BIP-341 tweak is in range");
  let secret = walletNodeBigInt(node.privateKey);
  if (publicKey[0] === 0x03) secret = WALLET_SECP256K1_N - secret;
  const tweaked = (secret + tweak) % WALLET_SECP256K1_N;
  assert.notEqual(tweaked, 0n, "fixture: the tweaked key is valid");
  const ecdh = createECDH("secp256k1");
  ecdh.setPrivateKey(walletNodeScalarBytes(tweaked));
  const outputKey = ecdh.getPublicKey(null, "compressed").subarray(1).toString("hex");
  return { scriptPubKey: "5120" + outputKey, tapInternalKey: tapInternalKey.toString("hex") };
};

const walletVectorFixtures = () => {
  const root = walletVectorRoot();
  try {
    const fingerprint = root.fingerprint.toString(16).padStart(8, "0");
    assert.equal(fingerprint, WALLET_VECTOR_FINGERPRINT, "fixture: BIP-32 test vector 1 master fingerprint");
    const make = (kind, path) => {
      const node = root.derive(path);
      try {
        const publicKey = Buffer.from(node.publicKey);
        const fixture = {
          kind,
          path,
          fingerprint,
          publicKey: publicKey.toString("hex"),
          redeemScript: null,
          tapInternalKey: null,
        };
        if (kind === "p2tr") return Object.assign(fixture, walletNodeBip86(node));
        const keyHash = walletNodeHash160(publicKey).toString("hex");
        if (kind === "p2wpkh") fixture.scriptPubKey = "0014" + keyHash;
        else if (kind === "p2pkh") fixture.scriptPubKey = "76a914" + keyHash + "88ac";
        else {
          fixture.redeemScript = "0014" + keyHash;
          const redeemHash = walletNodeHash160(Buffer.from(fixture.redeemScript, "hex")).toString("hex");
          fixture.scriptPubKey = "a914" + redeemHash + "87";
        }
        return fixture;
      } finally {
        node.wipePrivateData();
      }
    };
    return {
      p2wpkh: make("p2wpkh", "m/84'/0'/0'/1/0"),
      p2wpkhOther: make("p2wpkh", "m/84'/0'/0'/1/1"),
      p2sh: make("p2sh", "m/49'/0'/0'/1/0"),
      p2pkh: make("p2pkh", "m/44'/0'/0'/1/0"),
      p2tr: make("p2tr", "m/86'/0'/0'/0/0"),
    };
  } finally {
    root.wipePrivateData();
  }
};

const WALLET_FIXTURES = walletVectorFixtures();

const walletOutputFacts = (fixture, overrides = {}) => ({
  scriptPubKey: fixture.scriptPubKey,
  pubkey: fixture.kind === "p2tr" ? fixture.tapInternalKey : fixture.publicKey,
  redeemScript: fixture.redeemScript,
  tapInternalKey: fixture.tapInternalKey,
  leafHashCount: fixture.kind === "p2tr" ? 0 : null,
  hasTapTree: false,
  ...overrides,
});

const walletPublishedFixture = (root, path, address) => {
  const node = root.derive(path);
  try {
    const publicKey = Buffer.from(node.publicKey);
    const taproot = path.startsWith("m/86'/");
    return {
      kind: taproot ? "p2tr" : "p2wpkh",
      path,
      fingerprint: root.fingerprint.toString(16).padStart(8, "0"),
      publicKey: publicKey.toString("hex"),
      scriptPubKey: walletWitnessScript(address),
      redeemScript: null,
      tapInternalKey: taproot ? publicKey.subarray(1).toString("hex") : null,
    };
  } finally {
    node.wipePrivateData();
  }
};

const loadWalletFactSlice = (sources = [], stubOverrides = {}) => loadAppFunctions(
  ["hodlPsbtSignerAuditPath", "hodlPsbtSignerAuditDerivedScript", "hodlPsbtSignerAuditWallet"],
  { stubs: {
    hodlSignerReportSources: (target) => {
      target.push(...sources);
      return target;
    },
    hodlHash160: hash160,
    hodlHex: hex,
    hodlSha256: sha256,
    p2pkhScript,
    p2shScript,
    p2trKeyScript,
    p2wpkhScript,
    // HDKey's bytes come from the host realm. Share their constructor so the
    // slice's instanceof check sees those same bytes inside the vm realm.
    Uint8Array,
    ...stubOverrides,
  } },
);

const walletWipeSpy = (root) => {
  const children = [];
  const wrap = (node) => {
    const wrapper = {
      wipes: 0,
      get depth() { return node.depth; },
      get fingerprint() { return node.fingerprint; },
      get hasPrivateKey() { return node.hasPrivateKey; },
      get publicKey() { return node.publicKey; },
      deriveChild(index) {
        const child = wrap(node.deriveChild(index));
        children.push(child);
        return child;
      },
      wipePrivateData() {
        wrapper.wipes += 1;
        node.wipePrivateData();
      },
    };
    return wrapper;
  };
  return { root: wrap(root), children };
};

const walletDerivationValue = (fingerprint, branch) => fingerprint + [
  "54000080",
  "00000080",
  "00000080",
  branch === 0 ? "00000000" : "01000000",
  "00000000",
].join("");

// A decoded PSBT fixture with one corroborating input derivation and one
// candidate change output. The forged case changes only the output script.
const walletChangeDoc = (fixture, scriptPubKey = fixture.scriptPubKey) => ({
  tx: {
    version: 2,
    locktime: 0,
    inputs: [{ txid: "11".repeat(32), vout: 0, scriptSig: "", sequence: 4294967295 }],
    outputs: [
      { value: 100000, scriptPubKey: SCRIPT },
      { value: 40000, scriptPubKey },
    ],
  },
  globals: [{ key: "00", value: "aa", name: "PSBT_GLOBAL_UNSIGNED_TX" }],
  inputs: [[
    {
      key: "01",
      value: "cc",
      name: "PSBT_IN_WITNESS_UTXO",
      decoded: { value: "150000", scriptPubKey: SCRIPT },
    },
    {
      key: "06" + P1,
      value: walletDerivationValue(fixture.fingerprint, 0),
      name: "PSBT_IN_BIP32_DERIVATION",
      decoded: { pubkey: P1, fingerprint: fixture.fingerprint, path: "m/84'/0'/0'/0/0" },
    },
  ]],
  outputs: [[], [{
    key: "02" + fixture.publicKey,
    value: walletDerivationValue(fixture.fingerprint, 1),
    name: "PSBT_OUT_BIP32_DERIVATION",
    decoded: { pubkey: fixture.publicKey, fingerprint: fixture.fingerprint, path: fixture.path },
  }]],
  fee: { known: true, sats: "10000" },
  psbtVersion: 0,
});

const INFO_CODES = new Set(["SIGNATURE_ADDED", "FINALIZED", "METADATA_ENRICHMENT", "CHANGE_VERIFIED", "INPUT_VERIFIED", "INPUT_NOT_CLAIMED"]);
const WARNING_CODES = new Set(["METADATA_CHANGED", "MUSIG2_MATERIAL_ADDED", "METADATA_ADDED", "SIGHASH_DECLARATION_INVALID", "CHANGE_UNVERIFIED", "INPUT_UNVERIFIED", "NONCE_REUSE_POSSIBLE", "NONCE_COVERAGE_INCOMPLETE", "ORIGIN_INCONSISTENT"]);

// One minimal finding per code, carrying the evidence shape the engine
// emits for it (src/js/psbt-signer-audit.js).
const findingFor = (code) => {
  const evidence = {
    DOC_UNDECODABLE: { side: "after", reason: "rust_bitcoin_error" },
    TX_REORDERED: { dimension: "outputs", order: [1, 0] },
    TX_INPUT_CHANGED: { index: 0, field: "input[0].txid", kind: "changed", before: "aa".repeat(32), after: "bb".repeat(32) },
    TX_OUTPUT_CHANGED: { index: 1, field: "output[1].value", kind: "changed", before: 100000, after: 99000 },
    TX_VERSION_CHANGED: { field: "version", kind: "changed", before: 2, after: 1 },
    TX_LOCKTIME_CHANGED: { field: "locktime", kind: "changed", before: 0, after: 800000 },
    UTXO_DECLARATION_CHANGED: { index: 0, name: "PSBT_IN_WITNESS_UTXO", kind: "changed", beforeValue: 150000, afterValue: 149000 },
    UNEXPECTED_SIGNER: { index: 0, name: "PSBT_IN_PARTIAL_SIG", pubkey: P1, expectedKeys: [P1] },
    SIGNATURE_CHANGED: { index: 0, name: "PSBT_IN_PARTIAL_SIG" },
    SIGNATURE_REMOVED: { index: 0, name: "PSBT_IN_PARTIAL_SIG" },
    SIGNATURE_MALFORMED: { index: 0, name: "PSBT_IN_PARTIAL_SIG", decodeError: "signature is too short" },
    SIGNATURE_INVALID: { index: 0, name: "PSBT_IN_PARTIAL_SIG", pubkey: P1 },
    SIGNATURE_UNVERIFIED: { index: 0, name: "PSBT_IN_PARTIAL_SIG", pubkey: P1, reason: "budget_exhausted" },
    SIGHASH_WEAK: { index: 0, name: "PSBT_IN_PARTIAL_SIG", pubkey: P1, appended: 2 },
    SIGHASH_MISMATCH: { index: 0, name: "PSBT_IN_PARTIAL_SIG", pubkey: P1, appended: 2, declared: 1, source: "original" },
    SIGHASH_UNDEFINED: { index: 0, source: "appended", value: 4 },
    SIGHASH_DECLARATION_CHANGED: { index: 0, before: "01000000", after: "02000000" },
    SIGHASH_DECLARATION_ADDED: { index: 0, value: 2 },
    SIGHASH_DECLARATION_INVALID: { index: 0 },
    FINALIZATION_INVALID: { index: 0, reason: "signature_invalid", removedFields: ["PSBT_IN_PARTIAL_SIG"] },
    FINALIZED: { index: 0, finalFields: ["PSBT_IN_FINAL_SCRIPTWITNESS"], removedFields: ["PSBT_IN_PARTIAL_SIG"], signatures: 1 },
    FIELD_REMOVED: { index: 0, key: "06" + P1, name: "PSBT_IN_BIP32_DERIVATION" },
    FINGERPRINT_MISMATCH: { scope: "input-map", index: 0, name: "PSBT_IN_BIP32_DERIVATION", pubkey: P1, fingerprintBefore: "12345678", fingerprintAfter: "87654321" },
    METADATA_REMOVED: { scope: "output-map", index: 1, key: "06" + P1, name: "PSBT_OUT_BIP32_DERIVATION" },
    METADATA_CHANGED: { scope: "global", index: null, key: "01aa", name: "PSBT_GLOBAL_XPUB", before: "aa", after: "bb" },
    METADATA_ADDED: { scope: "input-map", index: 0, key: "0451", name: "PSBT_IN_REDEEM_SCRIPT" },
    METADATA_ENRICHMENT: { scope: "input-map", index: 0, key: "06" + P1, name: "PSBT_IN_BIP32_DERIVATION" },
    CHANGE_NOT_FROM_WALLET: { index: 1, scriptPubKey: SCRIPT, fingerprint: "12345678" },
    CHANGE_TAPROOT_TREE: { index: 1, scriptPubKey: SCRIPT, fingerprint: "12345678", path: "m/86'/0'/0'/1/0" },
    CHANGE_UNCHECKED_SCRIPT: { index: 1, scriptPubKey: SCRIPT, fingerprint: "12345678", path: "m/84'/0'/0'/1/0" },
    CHANGE_SCRIPT_UNMATCHED: { index: 1, scriptPubKey: SCRIPT, fingerprint: "12345678", path: "m/84'/0'/0'/1/0" },
    CHANGE_SCRIPT_MISSING: { index: 1, scriptPubKey: SCRIPT, fingerprint: "12345678", path: "m/84'/0'/0'/1/0" },
    CHANGE_UNUSUAL_PATH: { index: 1, scriptPubKey: SCRIPT, fingerprint: "12345678", path: "m/84'/0'/0'/2/7" },
    CHANGE_UNVERIFIED: { index: 1, scriptPubKey: SCRIPT, fingerprint: "12345678", reason: "derivation" },
    CHANGE_VERIFIED: { index: 1, scriptPubKey: SCRIPT, fingerprint: "12345678" },
    INPUT_NOT_FROM_WALLET: { index: 0, scriptPubKey: SCRIPT, fingerprint: "12345678", path: "m/84'/0'/0'/0/0" },
    INPUT_UNCHECKED_SCRIPT: { index: 0, scriptPubKey: SCRIPT, fingerprint: "12345678", path: "m/84'/0'/0'/0/0", reason: "uncheckedScript" },
    INPUT_UNVERIFIED: { index: 0, scriptPubKey: null, fingerprint: "12345678", path: "m/84'/0'/0'/0/0", reason: "no_utxo" },
    INPUT_NOT_CLAIMED: { index: 0, foreignFingerprint: "87654321" },
    INPUT_VERIFIED: { index: 0, scriptPubKey: SCRIPT, fingerprint: "12345678", path: "m/84'/0'/0'/0/0" },
    NONCE_REUSE: {},
    NONCE_CROSS_KEY: {},
    NONCE_REUSE_POSSIBLE: {},
    NONCE_COVERAGE_INCOMPLETE: {},
    ANTIEXFIL_FAILED: { signer: "jade" },
    SIGNER_UNKNOWN: { index: 0, pubkeys: [P1] },
    MUSIG2_MATERIAL_ADDED: { index: 0, name: "PSBT_IN_MUSIG2_PUB_NONCE" },
    ORIGIN_INCONSISTENT: { scope: "input-map", index: 0, name: "PSBT_IN_BIP32_DERIVATION", fingerprint: "12345678", reason: "mismatch" },
    SIGNATURE_ADDED: { index: 0, name: "PSBT_IN_PARTIAL_SIG", pubkey: P1, sighashAppended: 1 },
  }[code] ?? {};
  const severity = INFO_CODES.has(code) ? "info" : WARNING_CODES.has(code) ? "warning" : "critical";
  return { code, severity, scope: evidence.scope ?? null, index: evidence.index ?? null, field: null, evidence };
};

const reportFor = (findings, overrides = {}) => ({
  verdict: findings.some((f) => f.severity === "critical") ? "fail" : "pass",
  equal: findings.length === 0,
  checks: {
    transactionBody: "unchanged",
    utxoDeclarations: "unchanged",
    signatures: "none_added",
    sighashPolicy: "none",
    signerKeys: "no_new_signatures",
    metadata: "unchanged",
    nonceReuse: "not_checked",
    antiExfil: "not_available",
    changeOutputs: "not_checked",
    walletInputs: "not_checked",
  },
  findings,
  stats: { inputs: 1, outputs: 1, newSignatures: 0, feeBefore: null, feeAfter: null },
  diff: null,
  ...overrides,
});

const versionBumpDocs = () => {
  const before = { tx: { version: 2, locktime: 0, inputs: [], outputs: [] }, globals: [], inputs: [], outputs: [] };
  const after = { tx: { version: 3, locktime: 0, inputs: [], outputs: [] }, globals: [], inputs: [], outputs: [] };
  return { before, after, diff: comparePsbtDocs(before, after) };
};

// Every code renders a non-empty finding row, hooked on data-audit-code.
// The wording itself is not pinned (AGENTS.md: only safety-critical copy may
// be pinned, and only as a short stable substring); the fail headline's
// "Do not broadcast" is the one substring kept, in the tier tests below.
test("every signer-audit code renders a non-empty finding row", () => {
  assert.equal(SIGNER_AUDIT_CODES.length, 49, "fixture: the engine freezes 49 codes");
  for (const code of SIGNER_AUDIT_CODES) {
    const html = psbtSignerAuditHtml(reportFor([findingFor(code)]), null, null, "mainnet");
    const row = html.match(new RegExp(`<li[^>]*data-audit-code="${code}"[^>]*>([\\s\\S]*?)</li>`));
    assert.ok(row, `${code}: the row hook is missing`);
    assert.ok(row[1].replace(/<[^>]*>/g, "").trim().length > 0, `${code}: the finding line is empty`);
  }
});

test("CHANGE_UNUSUAL_PATH renders in the change group with its path and a failing verdict", () => {
  const unusual = findingFor("CHANGE_UNUSUAL_PATH");
  unusual.evidence.path = "m/84'/0'/0'/2/7\u202e<img>";
  const html = psbtSignerAuditHtml(reportFor([findingFor("CHANGE_VERIFIED"), unusual, findingFor("NONCE_REUSE")]), null, null, "mainnet");
  assert.ok(html.includes('data-audit-tier="fail"'), "the critical finding fails the report");
  const at = (code) => html.indexOf(`data-audit-code="${code}"`);
  assert.ok(at("CHANGE_UNUSUAL_PATH") !== -1, "the finding row renders");
  assert.ok(at("CHANGE_UNUSUAL_PATH") < at("CHANGE_VERIFIED"), "the critical finding sorts first in the change group");
  assert.ok(at("CHANGE_VERIFIED") < at("NONCE_REUSE"), "the change group precedes the nonce group");
  assert.ok(html.includes("m/84&#39;/0&#39;/0&#39;/2/7"), "the evidence path renders in the detail line");
  assert.ok(!html.includes("\u202e"), "path controls are neutralized");
  assert.ok(!html.includes("<img>") && html.includes("&lt;img&gt;"), "the path is escaped");
});

test("a missing change path fallback is translated", () => {
  const source = readFileSync(new URL("../src/js/psbt-signer-audit-view.js", import.meta.url), "utf8");
  assert.ok(/ev\.path\s*\?\?\s*T\("unknown"\)/.test(source), "the missing-path fallback must go through T(), not remain a literal English word");
});

test("SIGHASH_DECLARATION_ADDED renders a row at every severity", () => {
  const base = findingFor("SIGHASH_DECLARATION_ADDED");
  for (const severity of ["info", "warning", "critical"]) {
    const html = psbtSignerAuditHtml(reportFor([{ ...base, severity }]), null, null, "mainnet");
    assert.ok(html.includes('data-audit-code="SIGHASH_DECLARATION_ADDED"'), `${severity}: the row hook is missing`);
  }
});

test("the three verdict tiers render their tier hook", () => {
  const clean = psbtSignerAuditHtml(reportFor([]), null, null, "mainnet");
  assert.ok(clean.includes('data-audit-tier="pass"'));
  const warned = psbtSignerAuditHtml(reportFor([findingFor("METADATA_ADDED")]), null, null, "mainnet");
  assert.ok(warned.includes('data-audit-tier="pass-warnings"'));
  const failed = psbtSignerAuditHtml(reportFor([findingFor("TX_LOCKTIME_CHANGED")]), null, null, "mainnet");
  assert.ok(failed.includes('data-audit-tier="fail"'));
  assert.ok(failed.includes("Do not broadcast"));
});

test("a critical CHANGE_UNVERIFIED finding renders the fail tier", () => {
  const finding = findingFor("CHANGE_UNVERIFIED");
  finding.severity = "critical";
  finding.evidence.reason = "exhausted";
  finding.evidence.exhausted = true;
  const html = psbtSignerAuditHtml(reportFor([finding]), null, null, "mainnet");
  assert.ok(html.includes('data-audit-tier="fail"'));
  assert.ok(html.includes('data-audit-verdict="fail"'));
  assert.ok(html.includes('data-audit-code="CHANGE_UNVERIFIED"'));
  assert.ok(!html.includes('data-audit-tier="pass-warnings"'));
});

test("#1670 each unverified-change reason renders its own literal translation source", async () => {
  const detailFor = (reason) => {
    const finding = findingFor("CHANGE_UNVERIFIED");
    if (reason === undefined) delete finding.evidence.reason;
    else finding.evidence.reason = reason;
    const html = psbtSignerAuditHtml(reportFor([finding]), null, null, "mainnet");
    const row = html.match(/<li[^>]*data-audit-code="CHANGE_UNVERIFIED"[^>]*>([\s\S]*?)<\/li>/);
    assert.ok(row, "the finding row renders");
    const parts = row[1].split("<br>");
    assert.equal(parts.length, 2, "the finding has one detail line");
    const detail = parts[1].replace(/<[^>]*>/g, "").trim();
    assert.ok(detail.length > 0, "the detail line is not empty");
    return detail;
  };
  const reasons = ["derivation", "undecodable", "exhausted", "fingerprint-only"];
  const details = reasons.map(detailFor);
  assert.equal(new Set(details).size, reasons.length, "each reason has a distinct detail");
  assert.equal(detailFor(undefined), details[3], "a missing reason uses the fingerprint-only detail");
  assert.equal(detailFor("a-reason-this-view-predates"), details[3], "an unknown reason uses the fingerprint-only detail");

  const { collectSources } = await import("../scripts/i18n-sources.mjs");
  const { fileURLToPath } = await import("node:url");
  const sources = await collectSources(fileURLToPath(new URL("..", import.meta.url)));
  for (const detail of details) assert.ok(sources.has(detail), "every detail is a collected translation source");
});

test("a pass verdict with an unverified or invalid signature check renders the fail tier", () => {
  for (const signatures of ["unverified", "invalid"]) {
    const report = reportFor([], { checks: { ...reportFor([]).checks, signatures } });
    const html = psbtSignerAuditHtml(report, null, null, "mainnet");
    assert.ok(html.includes('data-audit-tier="fail"'), `signatures ${signatures} must render the fail tier`);
    assert.ok(html.includes('data-audit-verdict="fail"'), `signatures ${signatures} must render the fail note`);
    assert.ok(html.includes("Do not broadcast"));
  }
});

test("a missing report or verdict renders the fail tier, never a pass", () => {
  for (const report of [undefined, null, {}, { verdict: undefined }, { verdict: "unknown" }]) {
    const html = psbtSignerAuditHtml(report, null, null, "mainnet");
    assert.ok(html.includes('data-audit-tier="fail"'), `${String(report)} must render the fail tier`);
    assert.ok(html.includes('data-audit-verdict="fail"'), `${String(report)} must render the fail note`);
    assert.ok(!html.includes('data-audit-verdict="pass"'), `${String(report)} must not render the pass note`);
  }
});

test("the closing limitation note always renders", () => {
  for (const findings of [[], [findingFor("METADATA_ADDED")], [findingFor("NONCE_REUSE")]]) {
    const html = psbtSignerAuditHtml(reportFor(findings), null, null, "mainnet");
    assert.ok(html.includes("data-audit-limitation"), "the closing limitation note must always render");
  }
});

test("a group lists at most 8 findings, then one …and N more line; the verdict counts every finding", () => {
  const warnings = Array.from({ length: 10 }, (_, i) => ({
    code: "METADATA_ADDED",
    severity: "warning",
    scope: "input-map",
    index: i,
    field: null,
    evidence: { scope: "input-map", index: i, key: "0451", name: "PSBT_IN_REDEEM_SCRIPT" },
  }));
  const html = psbtSignerAuditHtml(reportFor(warnings), null, null, "mainnet");
  assert.equal((html.match(/data-audit-code="METADATA_ADDED"/g) || []).length, 8);
  assert.ok(html.includes("…and 2 more."));
  // A critical finding anywhere fails the verdict, listed or not: the cap
  // limits only what is shown, never what counts.
  const failed = psbtSignerAuditHtml(reportFor([...warnings, findingFor("TX_VERSION_CHANGED")]), null, null, "mainnet");
  assert.ok(failed.includes('data-audit-tier="fail"'));
  assert.ok(failed.includes("…and 2 more."));
});

test("within a group, critical findings render before warnings and info", () => {
  const html = psbtSignerAuditHtml(reportFor([findingFor("SIGNATURE_ADDED"), findingFor("SIGHASH_DECLARATION_INVALID"), findingFor("FIELD_REMOVED")]), null, null, "mainnet");
  const at = (code) => html.indexOf(`data-audit-code="${code}"`);
  assert.ok(at("FIELD_REMOVED") !== -1 && at("FIELD_REMOVED") < at("SIGHASH_DECLARATION_INVALID"));
  assert.ok(at("SIGHASH_DECLARATION_INVALID") < at("SIGNATURE_ADDED"));
});

test("hostile PSBT strings are escaped and bidi controls are neutralized", () => {
  const hostile = `<img src=x onerror="alert(1)">`;
  const findings = [
    { code: "METADATA_ADDED", severity: "warning", scope: "input-map", index: 0, field: null, evidence: { scope: "input-map", index: 0, key: "0451", name: hostile } },
    { code: "SIGNATURE_MALFORMED", severity: "critical", scope: "input-map", index: 0, field: null, evidence: { index: 0, name: "PSBT_IN_PARTIAL_SIG", decodeError: `bad ‮⁦signature ${hostile}` } },
    { code: "UNEXPECTED_SIGNER", severity: "critical", scope: "input-map", index: 0, field: null, evidence: { index: 0, name: "PSBT_IN_PARTIAL_SIG", pubkey: hostile, expectedKeys: [] } },
    { code: "ANTIEXFIL_FAILED", severity: "critical", scope: null, index: null, field: null, evidence: { signer: hostile } },
    { code: "CHANGE_NOT_FROM_WALLET", severity: "critical", scope: "output", index: 1, field: null, evidence: { index: 1, scriptPubKey: hostile, fingerprint: hostile } },
  ];
  const html = psbtSignerAuditHtml(reportFor(findings), null, null, "mainnet");
  assert.ok(!html.includes("<img"), "raw HTML from a PSBT string must never reach the markup");
  assert.ok(html.includes("&lt;img"), "the escaped form is shown instead");
  assert.ok(!html.includes("‮") && !html.includes("⁦"), "bidi controls are neutralized");
});

// The approved check table: every known value maps to its tone.
const CHECK_TONES = {
  transactionBody: { unchanged: "ok", changed: "bad", reordered: "bad", unknown: "warn" },
  utxoDeclarations: { unchanged: "ok", changed: "bad", unknown: "warn" },
  signatures: { valid: "ok", invalid: "bad", unverified: "bad", removed_or_changed: "bad", none_added: "neutral", unknown: "warn" },
  sighashPolicy: { full_commitment: "ok", weak: "bad", weak_as_requested: "warn", mismatch: "bad", undefined: "bad", none: "neutral", unknown: "warn" },
  signerKeys: { match: "ok", unexpected: "bad", unknown: "bad", no_new_signatures: "neutral" },
  metadata: { unchanged: "ok", additions: "warn", mutated: "bad", unknown: "warn" },
  nonceReuse: { none_found: "ok", reuse: "bad", cross_key: "bad", possible: "warn", incomplete: "warn", not_checked: "neutral", unknown: "warn" },
  antiExfil: { verified: "ok", failed: "bad", not_available: "neutral", unknown: "warn" },
  changeOutputs: { verified: "ok", not_from_wallet: "bad", others_may_spend: "bad", unverified: "warn", none_presented: "neutral", not_checked: "neutral", unknown: "warn" },
};

test("every check value maps to its tone, and an unrecognized value never renders green", () => {
  for (const [key, values] of Object.entries(CHECK_TONES)) {
    for (const [value, tone] of Object.entries(values)) {
      const report = reportFor([]);
      // Unfold the three unwired checks (Unknown on one of the others), so
      // their own neutral values render as rows too.
      report.checks[key === "nonceReuse" ? "antiExfil" : "nonceReuse"] = "unknown";
      report.checks[key] = value;
      const html = psbtSignerAuditHtml(report, null, null, "mainnet");
      assert.ok(html.includes(`data-audit-check="${key}" data-audit-tone="${tone}"`), `${key}.${value} must render tone ${tone}`);
    }
  }
  const report = reportFor([]);
  report.checks.transactionBody = "a_value_this_view_predates";
  const html = psbtSignerAuditHtml(report, null, null, "mainnet");
  assert.ok(html.includes('data-audit-check="transactionBody" data-audit-tone="warn"'));
  assert.ok(!html.includes('data-audit-check="transactionBody" data-audit-tone="ok"'));
});

test("every checklist row, the signature count included, is one label/value row with a toned value", () => {
  // Wicked's review of #1118: one shared row shape. The count is a value
  // like the others, in the neutral tone, distinct from a passed (ok) check.
  const html = psbtSignerAuditHtml(reportFor([], { stats: { inputs: 1, outputs: 1, newSignatures: 1, feeBefore: null, feeAfter: null } }), null, null, "mainnet");
  assert.equal((html.match(/data-audit-value/g) ?? []).length, 7, "six checks plus the signature count");
  assert.ok(html.includes('data-audit-check="newSignatures" data-audit-tone="neutral"'));
});

test("the three unwired checks fold into one Not checked here line; any other value brings their rows back", () => {
  // TC's review of #1118: nonce reuse, anti-exfil and change outputs are not
  // wired into the Inspector run, so they read "not checked" every time and
  // collapse into one line naming all three.
  const folded = psbtSignerAuditHtml(reportFor([]), null, null, "mainnet");
  assert.ok(folded.includes('data-audit-unchecked="nonceReuse antiExfil changeOutputs"'));
  for (const key of ["nonceReuse", "antiExfil", "changeOutputs"]) assert.ok(!folded.includes(`data-audit-check="${key}"`), `${key} is folded`);
  // A result is never folded away: a problem, a pass, or Unknown on any one
  // of them shows all three rows, and no line.
  for (const [key, value, tone] of [["nonceReuse", "reuse", "bad"], ["antiExfil", "verified", "ok"], ["changeOutputs", "none_presented", "neutral"], ["changeOutputs", "unknown", "warn"]]) {
    const report = reportFor([]);
    report.checks[key] = value;
    const html = psbtSignerAuditHtml(report, null, null, "mainnet");
    assert.ok(!html.includes("data-audit-unchecked"), `${key}.${value}: no folded line`);
    assert.ok(html.includes(`data-audit-check="${key}" data-audit-tone="${tone}"`), `${key}.${value} renders its row`);
    assert.equal((html.match(/data-audit-value/g) ?? []).length, 9, `${key}.${value}: all nine checks`);
  }
  // A report without checks folds nothing: all three are Unknown, in the
  // warning tone.
  const bare = psbtSignerAuditHtml({ verdict: "fail" }, null, null, "mainnet");
  assert.ok(!bare.includes("data-audit-unchecked"));
  assert.ok(bare.includes('data-audit-check="nonceReuse" data-audit-tone="warn"'));
});

test("the Not checked here note stays visible outside the folded checks block", () => {
  // TC's point 6: the checks, the note and the next disclosure are three
  // separate pieces. A passing audit folds the checks, so a note inside the
  // block would be hidden — it must render after the disclosure, outside it.
  const html = psbtSignerAuditHtml(reportFor([]), null, null, "mainnet");
  const open = html.indexOf('<details class="derivation-advanced" data-audit-checks');
  const close = html.indexOf("</details>", open);
  assert.ok(open >= 0 && close > open, "fixture: the checks block renders");
  assert.ok(!/\bopen\b/.test(html.slice(open, html.indexOf(">", open))), "fixture: a passing audit folds the checks");
  const note = html.indexOf("data-audit-unchecked");
  assert.ok(note > close, "the note renders after the disclosure, not inside it");
  const depth = (html.slice(0, note).match(/<details\b/g) || []).length - (html.slice(0, note).match(/<\/details>/g) || []).length;
  assert.equal(depth, 0, "the note is outside every details element");
});

test("the checks block's open state comes from the check tones, never the rendered class names", () => {
  const source = readFileSync(new URL("../src/js/psbt-signer-audit-view.js", import.meta.url), "utf8");
  assert.ok(!/\.includes\(\s*["']psbt-(bad|warn)["']\s*\)/.test(source), "the view must not decide folding from psbt-bad/psbt-warn");
});

test("a missing check value renders Unknown in the warning tone, never a table row named undefined", () => {
  // sighashPolicy has an "undefined" value (a real sighash state); a check
  // the report leaves out must not read it.
  const report = reportFor([]);
  delete report.checks.sighashPolicy;
  const html = psbtSignerAuditHtml(report, null, null, "mainnet");
  assert.ok(html.includes('data-audit-check="sighashPolicy" data-audit-tone="warn"'));
  report.checks.signatures = "constructor";
  assert.ok(psbtSignerAuditHtml(report, null, null, "mainnet").includes('data-audit-check="signatures" data-audit-tone="warn"'));
});

test("an undecodable-document report renders the error finding, unknown checks, and no diff", () => {
  const report = {
    verdict: "fail",
    equal: false,
    checks: Object.fromEntries(Object.keys(CHECK_TONES).map((key) => [key, "unknown"])),
    findings: [findingFor("DOC_UNDECODABLE")],
    stats: null,
    diff: null,
  };
  const html = psbtSignerAuditHtml(report, null, null, "mainnet");
  assert.ok(html.includes('data-audit-tier="fail"'));
  assert.ok(html.includes('data-audit-code="DOC_UNDECODABLE"'));
  assert.ok(html.includes('data-audit-check="transactionBody" data-audit-tone="warn"'));
  assert.ok(!html.includes("data-audit-diff"), "no diff block without a diff");
});

test("the read-error note names its case, escapes the parser's message, and carries no verdict", () => {
  // TC's review of #1118: the headline names the PSBT the error is about, so
  // a raw transaction inspected above is never blamed on the PSBT you sent.
  for (const kind of ["returned-raw", "sent-raw", "sent-unreadable", "failed"]) {
    const html = psbtSignerAuditErrorHtml({ kind });
    assert.ok(html.includes("data-audit-section"));
    assert.ok(html.includes(`data-audit-error="${kind}"`), `${kind}: its own headline`);
    assert.ok(!html.includes("data-audit-tier") && !html.includes("data-audit-verdict"), `${kind}: no verdict`);
    assert.ok(!html.includes("data-audit-error-detail"), `${kind}: no detail line without a detail`);
  }
  const html = psbtSignerAuditErrorHtml({ kind: "sent-unreadable", detail: "not base64 <script>alert(1)</script> \u202e" });
  assert.ok(html.includes("data-audit-error-detail"));
  assert.ok(!html.includes("<script>"));
  assert.ok(html.includes("&lt;script&gt;"));
  assert.ok(!html.includes("\u202e"), "bidi controls are neutralized");
  // An unknown kind, or a bare message, is the generic case.
  assert.ok(psbtSignerAuditErrorHtml({ kind: "something-new" }).includes('data-audit-error="failed"'));
  const bare = psbtSignerAuditErrorHtml("boom <b>");
  assert.ok(bare.includes('data-audit-error="failed"') && bare.includes("boom &lt;b&gt;"));
});

// The error kind comes from app.js's own run path (TC's review of #1118):
// each stage's failure is named for the PSBT it is about.
test("the audit run names which PSBT kept it from running", async () => {
  const field = { value: "SENT" };
  const app = await loadAppFunctions(["hodlPsbtPrependSignerAudit", "hodlPsbtSignerAuditMarkup"], { stubs: {
    document: { getElementById: (id) => (id === "psbt-audit-before" ? field : null) },
    hodlPsbtBytesFromText: (text) => { if (text === "BAD") throw new Error("not base64 or hex"); return new Uint8Array(text === "RAWTX" ? [2] : [0x70]); },
    isPsbtMagic: (bytes) => bytes[0] === 0x70,
    psbtInspectDoc: (bytes) => { if (bytes[0] === 0xee) throw new Error("returned decode"); return { bytes }; },
    hodlPsbtSignerAuditVerify: () => undefined,
    hodlSignerInventoryPreview: false,
    hodlPsbtSignerAuditWallet: () => { throw new Error("release builds must not collect wallet facts"); },
    hodlAuditSigner: () => ({ verdict: "pass" }),
    hodlPsbtSignerAuditHtml: () => "REPORT",
    hodlPsbtSignerAuditErrorHtml: (error) => `ERROR ${error.kind}`,
  } });
  const run = (kind, returned = new Uint8Array([0x70])) => {
    const output = { insertAdjacentHTML: (_, html) => { output.html = html; } };
    return { audit: app.hodlPsbtPrependSignerAudit(output, returned, kind, "mainnet"), output };
  };
  assert.equal(run("tx").audit.error.kind, "returned-raw", "a raw transaction above is the returned side's");
  field.value = "RAWTX";
  assert.equal(run("psbt").audit.error.kind, "sent-raw");
  field.value = "BAD";
  const unreadable = run("psbt").audit;
  assert.equal(unreadable.error.kind, "sent-unreadable");
  assert.equal(unreadable.error.detail, "not base64 or hex");
  field.value = "SENT";
  const failed = run("psbt", new Uint8Array([0xee]));
  assert.equal(failed.audit.error.kind, "failed", "a throw past the sent decode is not blamed on the sent PSBT");
  assert.equal(failed.output.html, "ERROR failed");
  assert.equal(run("psbt").output.html, "REPORT");
  field.value = "  ";
  assert.equal(run("psbt").audit, null, "an empty field runs nothing");
});

test("only a preview audit receives Key Station wallet facts; release receives no wallet", async () => {
  const run = async (preview, wallet) => {
    const calls = [];
    let collections = 0;
    const app = await loadAppFunctions(["hodlPsbtPrependSignerAudit"], { stubs: {
      document: { getElementById: (id) => (id === "psbt-audit-before" ? { value: "SENT" } : null) },
      hodlPsbtBytesFromText: () => new Uint8Array([0x70]),
      isPsbtMagic: () => true,
      psbtInspectDoc: (bytes) => ({ bytes }),
      hodlPsbtSignerAuditVerify: () => undefined,
      hodlSignerInventoryPreview: preview,
      hodlPsbtSignerAuditWallet: () => { collections += 1; return wallet; },
      hodlAuditSigner: (beforeDoc, afterDoc, options) => { calls.push(options); return { verdict: "pass" }; },
      hodlPsbtPaintSignerAudit: () => {},
    } });
    const audit = app.hodlPsbtPrependSignerAudit({}, new Uint8Array([0x70]), "psbt", "mainnet");
    return { audit, collections, options: calls[0] };
  };

  const disposals = [];
  const wallet = {
    fingerprints: ["aabbccdd"],
    deriveScript: () => null,
    dispose: () => { disposals.push("dispose"); },
  };
  const preview = await run(true, wallet);
  assert.equal(preview.collections, 1, "preview collects the depth-0 Key Station facts");
  assert.equal(preview.options.wallet, wallet, "the exact wallet facts reach the engine");
  assert.equal(preview.options.checkInputs, true, "a loaded HD key also checks the inputs (#1676)");
  assert.equal(preview.audit.inputNote, false, "a loaded HD key suppresses the no-key input note");
  assert.equal(preview.audit.changeNote, false, "a loaded HD key suppresses the no-key note");
  assert.equal(disposals.length, 1, "the audit disposes its cached wallet nodes");

  const noKey = await run(true, null);
  assert.equal(noKey.collections, 1);
  assert.equal("wallet" in noKey.options, false, "no HD key means no wallet option");
  assert.equal(noKey.audit.changeNote, true, "the preview-only no-key note is requested");
  assert.equal("checkInputs" in noKey.options, false, "no HD key means no input check");
  assert.equal(noKey.audit.inputNote, true, "the preview-only no-key input note is requested");
  assert.equal(disposals.length, 1, "a missing wallet has nothing to dispose");

  const release = await run(false, wallet);
  assert.equal(release.collections, 0, "release never collects Key Station sources");
  assert.equal("wallet" in release.options, false, "the release call has no wallet");
  assert.equal(release.audit.changeNote, false, "release never requests the preview note");
  assert.equal("checkInputs" in release.options, false, "release never checks inputs against Key Station keys");
  assert.equal(release.audit.inputNote, false, "release never requests the preview input note");
  assert.equal(disposals.length, 1, "release never creates or disposes wallet facts");
});

test("the preview no-key input note renders only when asked and only over an empty inputs group", () => {
  const note = (html) => html.includes("data-audit-input-note");
  assert.equal(note(psbtSignerAuditHtml(reportFor([]), null, null, "mainnet")), false, "release renders no input note");
  assert.equal(note(psbtSignerAuditHtml(reportFor([]), null, null, "mainnet", { inputNote: true })), true);
  const checked = psbtSignerAuditHtml(reportFor([findingFor("INPUT_NOT_FROM_WALLET")]), null, null, "mainnet", { inputNote: true });
  assert.equal(note(checked), false, "a checked input replaces the note");
  assert.ok(checked.includes('data-audit-code="INPUT_NOT_FROM_WALLET"'));
});

test("the input check row is hidden only while it did not run, and never renders a non-match as ok", () => {
  const rendered = (value) => {
    const report = reportFor([]);
    report.checks.walletInputs = value;
    return psbtSignerAuditHtml(report, null, null, "mainnet");
  };
  assert.ok(!rendered("not_checked").includes('data-audit-check="walletInputs"'), "a check that did not run adds no row");
  for (const [value, tone] of [["verified", "ok"], ["not_from_wallet", "bad"], ["unchecked_script", "bad"], ["unverified", "warn"], ["partly_checked", "neutral"], ["none_claimed", "neutral"], ["unknown", "warn"], ["a_value_this_view_predates", "warn"]]) {
    assert.ok(rendered(value).includes(`data-audit-check="walletInputs" data-audit-tone="${tone}"`), `${value} renders ${tone}`);
  }
  const missing = reportFor([]);
  delete missing.checks.walletInputs;
  assert.ok(psbtSignerAuditHtml(missing, null, null, "mainnet").includes('data-audit-check="walletInputs" data-audit-tone="warn"'), "an absent value is Unknown, never hidden");
});

test("the real audit markup renders with and without the change note", async () => {
  const app = await loadAppFunctions(["hodlPsbtSignerAuditMarkup"]);
  const audit = { report: reportFor([]), beforeDoc: null, afterDoc: null, network: "mainnet" };
  let normal, noKey;
  assert.doesNotThrow(() => { normal = app.hodlPsbtSignerAuditMarkup(audit); });
  assert.doesNotThrow(() => { noKey = app.hodlPsbtSignerAuditMarkup({ ...audit, changeNote: true }); });
  assert.ok(normal.includes("data-audit-section"), "the real view renders the audit");
  assert.ok(!normal.includes("data-audit-change-note"), "the note is absent without changeNote");
  assert.equal((noKey.match(/data-audit-change-note/g) ?? []).length, 1, "the note renders once when changeNote is true");
});

// TC's review of #1118: every sentence is a translator call with
// placeholders, so the catalog sync picks it up (the view's aliased
// imports, ternary branches and reason tables included).
test("the audit's sentences are translation sources, numbers as placeholders", async () => {
  const { collectSources } = await import("../scripts/i18n-sources.mjs");
  const { fileURLToPath } = await import("node:url");
  const sources = await collectSources(fileURLToPath(new URL("..", import.meta.url)));
  for (const source of [
    "PSBT signer audit",
    "Do not broadcast this PSBT.",
    "No changes to your transaction.",
    "Transaction body",
    "Not checked",
    "Not checked here: nonce reuse, anti-exfil, change outputs.",
    "Input {n} is not what you sent.",
    "An input is not what you sent.",
    "{count} keys named in your PSBT",
    "…and {n} more.",
    "its contents are malformed",
    "The verification budget ran out before this signature could be checked.",
    "unknown pair (type 0x{type})",
    "The payload inspected above is a raw transaction, not a PSBT — the signer audit compares two PSBTs.",
    "Upload sent .psbt",
  ]) assert.ok(sources.has(source), `not a source: ${source}`);
  const viewSource = readFileSync(new URL("../src/js/psbt-signer-audit-view.js", import.meta.url), "utf8");
  const changeNoteText = viewSource.match(/data-audit-change-note>\$\{T\("([^"]+)"\)\}/);
  assert.ok(changeNoteText, "the no-key change note is a literal T() call");
  assert.ok(sources.has(changeNoteText[1]), "the no-key change note is a collected translation key");
  const treeText = viewSource
    .match(/case "CHANGE_TAPROOT_TREE":\s*return \[\s*T\("([^"]+)", n\)/);
  assert.ok(treeText, "the taproot-tree headline is a literal T() call");
  assert.ok(sources.has(treeText[1]), "the taproot-tree headline is a collected translation key");
  const uncheckedText = viewSource
    .match(/case "CHANGE_UNCHECKED_SCRIPT":\s*return \[\s*T\("([^"]+)", n\)/);
  assert.ok(uncheckedText, "the unchecked-script headline is a literal T() call");
  assert.ok(sources.has(uncheckedText[1]), "the unchecked-script headline is a collected translation key");
  const missingText = viewSource
    .match(/case "CHANGE_SCRIPT_MISSING":\s*return \[\s*T\("([^"]+)", n\)/);
  assert.ok(missingText, "the script-missing headline is a literal T() call");
  assert.ok(sources.has(missingText[1]), "the script-missing headline is a collected translation key");
  const unmatchedText = viewSource
    .match(/case "CHANGE_SCRIPT_UNMATCHED":\s*return \[\s*T\("([^"]+)", n\)/);
  assert.ok(unmatchedText, "the script-unmatched headline is a literal T() call");
  assert.ok(sources.has(unmatchedText[1]), "the script-unmatched headline is a collected translation key");
});

test("the no-HD-key change note is opt-in, renders once, and never replaces a finding", () => {
  const release = psbtSignerAuditHtml(reportFor([]), null, null, "mainnet");
  assert.ok(!release.includes("data-audit-change-note"), "the default/release rendering has no preview note");

  const html = psbtSignerAuditHtml(reportFor([]), null, null, "mainnet", { changeNote: true });
  assert.equal((html.match(/data-audit-change-note/g) ?? []).length, 1);
  const noteElement = html.match(/<p[^>]*data-audit-change-note[^>]*>([\s\S]*?)<\/p>/);
  assert.ok(noteElement, "the note element is present when changeNote is true");
  assert.ok(noteElement[1].replace(/<[^>]*>/g, "").trim().length > 0, "the note has non-empty text");
  const note = html.indexOf("data-audit-change-note");
  assert.ok(note > html.indexOf("data-audit-checks"), "the note follows the checks");
  assert.ok(note < html.indexOf("data-audit-limitation"), "the note is in the change area, before the closing limitation");

  const finding = psbtSignerAuditHtml(reportFor([findingFor("CHANGE_VERIFIED")]), null, null, "mainnet", { changeNote: true });
  assert.ok(!finding.includes("data-audit-change-note"), "a change finding is never displaced by the no-key note");
});

test("psbtDiffHtml labels: the default output is byte-identical, custom labels rename the sides", () => {
  const { before, after, diff } = versionBumpDocs();
  const fallback = psbtDiffHtml(diff, before, after, "mainnet");
  assert.ok(fallback.includes("the PSBT in the editor"));
  assert.equal(psbtDiffHtml(diff, before, after, "mainnet", {}), fallback);
  assert.equal(psbtDiffHtml(diff, before, after, "mainnet", { copyIcon: () => "" }), fallback);
  const labeled = psbtDiffHtml(diff, before, after, "mainnet", { beforeLabel: "the PSBT you sent", afterLabel: "the returned PSBT" });
  assert.ok(labeled.includes("the PSBT you sent"));
  assert.ok(labeled.includes("the returned PSBT"));
  assert.ok(!labeled.includes("the PSBT in the editor"));
});

test("the view renders the collapsed technical diff with the sent/returned labels", () => {
  const { before, after, diff } = versionBumpDocs();
  const html = psbtSignerAuditHtml(reportFor([], { diff, equal: false }), before, after, "mainnet");
  assert.ok(html.includes("data-audit-diff"));
  assert.ok(html.includes("the PSBT you sent"));
  assert.ok(html.includes("the returned PSBT"));
  assert.ok(!html.includes("the PSBT in the editor"));
});

// The app-wide session wipe must retire a shown audit verdict with the
// field it was computed from: the rendered section holds change addresses
// and fingerprints derived from the loaded key. A static check of the wipe
// body, as test/secret-field-registry.test.mjs does for its probes.
test("the app-wide session wipe also retires a shown signer-audit verdict", () => {
  const source = readFileSync(new URL("../src/js/app.js", import.meta.url), "utf8");
  const start = source.indexOf("function hodlInitSecretFieldAutoClear()");
  assert.ok(start >= 0, "fixture: hodlInitSecretFieldAutoClear is in app.js");
  const next = source.indexOf("\nfunction ", start + 1);
  const body = source.slice(start, next === -1 ? undefined : next);
  const emptied = body.indexOf('psbtAuditBefore.value = ""');
  assert.ok(emptied >= 0, "fixture: the wipe empties #psbt-audit-before");
  const cleared = body.indexOf("hodlPsbtClearSignerAudit()", emptied);
  assert.ok(cleared > emptied, "the wipe must retire the rendered audit section after emptying #psbt-audit-before");
  assert.ok(cleared - emptied < 400, "the call belongs right after the #psbt-audit-before wipe");
});

// Behavior tests for the audit's UI state (Wicked's review of #1118), run
// on app.js's own functions through the slice harness, not on its text.
const fakeOutput = () => {
  const output = { innerHTML: "", childElementCount: 1 };
  output.insertAdjacentHTML = (where, html) => { output.innerHTML = html + output.innerHTML; };
  // Only the audit section is ever found: Show more's tail and "next" lookups
  // get nothing, as on a page whose lists are fully shown.
  output.querySelector = (selector = "[data-audit-section]") =>
    selector.includes("data-audit-section") && output.innerHTML.startsWith("AUDIT")
      ? { remove: () => { output.innerHTML = output.innerHTML.replace(/^AUDIT[^|]*\|/, ""); } }
      : null;
  return output;
};

test("retiring a shown verdict re-enables Inspect even when the inputs trim back to the inspected ones", async () => {
  const fields = { "psbt-text": { value: "RETURNED" }, "psbt-audit-before": { value: "SENT" } };
  const output = fakeOutput();
  const element = (id) => fields[id] ?? (id === "psbt-out" ? output : { value: "", hidden: false, classList: { toggle: () => {} } });
  const enabled = {};
  const app = await loadAppFunctions(["hodlPsbtClearSignerAudit", "hodlMarkPsbtInspected", "hodlSyncPsbtControls"], { settable: ["hodlPsbtInspected", "hodlPsbtLast"], stubs: {
    document: { getElementById: element },
    hodlSetButtonEnabled: (id, on) => { enabled[id] = on; },
    hodlPsbtBytes: (text) => { if (!String(text).trim()) throw new Error("empty"); return new Uint8Array([1]); },
    hodlStationPassphraseStamp: () => "",
    hodlPsbtPriv: null,
    hodlPsbtHd: null,
    hodlPsbtSessionSpec: { key: "No session key. Inspect-only mode." },
    hodlPsbtNonceHistory: [],
  } });
  const inspected = {};
  app.__set.hodlPsbtInspected(inspected);
  app.__set.hodlPsbtLast(null);
  const showAudit = () => { output.innerHTML = "AUDIT fail|inspection"; };

  // Inspect ran on this pair: the button waits for a change.
  app.hodlMarkPsbtInspected("psbt-go");
  app.hodlSyncPsbtControls();
  assert.equal(enabled["psbt-go"], false);

  // A trailing space retires the verdict; the trimmed inputs still match
  // the old stamp, yet Inspect must come back so the verdict can be restored.
  showAudit();
  fields["psbt-audit-before"].value = "SENT ";
  app.hodlPsbtClearSignerAudit();
  assert.equal(output.querySelector(), null, "the verdict is gone");
  assert.equal(enabled["psbt-go"], true);

  // Edit and revert: the same.
  app.hodlMarkPsbtInspected("psbt-go");
  showAudit();
  fields["psbt-audit-before"].value = "SENTx";
  fields["psbt-audit-before"].value = "SENT";
  app.hodlPsbtClearSignerAudit();
  assert.equal(enabled["psbt-go"], true);

  // A returned PSBT that does not decode still never enables Inspect.
  showAudit();
  fields["psbt-text"].value = "";
  app.hodlPsbtClearSignerAudit();
  assert.equal(enabled["psbt-go"], false);
});

test("a language change paints a failing audit again; a retired one stays gone", async () => {
  const outputs = { "psbt-out": fakeOutput(), "nonce-out": fakeOutput() };
  const app = await loadAppFunctions(["hodlRefreshPsbtLocale", "hodlPsbtClearSignerAudit"], { settable: ["hodlPsbtLast", "hodlNonceLast", "hodlPsbtInspected"], stubs: {
    document: { getElementById: (id) => outputs[id] ?? null },
    hodlPaintPsbtSession: () => {},
    hodlPaintPsbtKeyNotes: () => {},
    hodlSetPsbtError: () => {},
    hodlSetNonceError: () => {},
    hodlPsbtSyncNonceHistoryControls: () => {},
    hodlSyncPsbtControls: () => {},
    hodlRenderPsbt: () => "inspection",
    hodlRenderRawTx: () => "inspection",
    hodlPsbtSignerAuditHtml: (report) => `AUDIT ${report.verdict}|`,
    hodlPsbtSignerAuditErrorHtml: (error) => `AUDIT error ${error.kind}|`,
  } });
  const last = { kind: "psbt", parsed: {}, sourceTag: new Uint8Array([1]), checkedAt: "t", network: "mainnet", audit: { report: { verdict: "fail" }, beforeDoc: {}, afterDoc: {}, network: "mainnet" } };
  app.__set.hodlPsbtLast(last);
  app.__set.hodlNonceLast(null);
  app.__set.hodlPsbtInspected({});
  app.hodlRefreshPsbtLocale();
  assert.equal(outputs["psbt-out"].innerHTML, "AUDIT fail|inspection", "the critical verdict survives the switch");

  app.hodlPsbtClearSignerAudit();
  assert.equal(last.audit, null);
  app.hodlRefreshPsbtLocale();
  assert.equal(outputs["psbt-out"].innerHTML, "inspection", "a retired verdict is not painted back");

  // An audit that could not run (its error) is painted again the same way.
  last.audit = { error: { kind: "sent-raw" } };
  app.hodlRefreshPsbtLocale();
  assert.equal(outputs["psbt-out"].innerHTML, "AUDIT error sent-raw|inspection");
});

test("an audit upload that finishes after the session ends writes nothing back, success or error", async () => {
  const field = { value: "" };
  const errors = [];
  let cleared = 0;
  const app = await loadAppFunctions(["hodlPsbtLoadAuditUpload", "hodlPsbtRetireAuditUploads"], { stubs: {
    document: { getElementById: (id) => (id === "psbt-audit-before" ? field : null) },
    psbtBytesFromUpload: (bytes) => bytes,
    hodlBytesToB64: () => "SENT-B64",
    hodlPsbtClearSignerAudit: () => { cleared += 1; },
    hodlSetPsbtError: (spec) => { errors.push(spec); },
    hodlSyncPsbtControls: () => {},
  } });
  const pending = () => {
    let settle;
    const promise = new Promise((resolve, reject) => { settle = { resolve, reject }; });
    return { chosen: { arrayBuffer: () => promise }, settle };
  };

  // Control: an upload nothing interrupts fills the field.
  let read = pending(), load = app.hodlPsbtLoadAuditUpload(read.chosen);
  read.settle.resolve(new ArrayBuffer(4));
  await load;
  assert.equal(field.value, "SENT-B64");

  // The session ends while the read is pending: nothing comes back.
  field.value = "";
  read = pending();
  load = app.hodlPsbtLoadAuditUpload(read.chosen);
  app.hodlPsbtRetireAuditUploads();
  read.settle.resolve(new ArrayBuffer(4));
  await load;
  assert.equal(field.value, "", "a retired upload does not restore the cleared field");

  // Nor does a retired read that fails show its stale error.
  read = pending();
  load = app.hodlPsbtLoadAuditUpload(read.chosen);
  app.hodlPsbtRetireAuditUploads();
  read.settle.reject(new Error("read failed"));
  await load;
  assert.deepEqual(errors, []);
  assert.equal(cleared, 1, "only the uninterrupted upload retired a verdict");
});

test("an oversized audit file is refused before it is read", async () => {
  const field = { value: "" };
  const errors = [];
  const app = await loadAppFunctions(["hodlPsbtLoadAuditUpload", "hodlPsbtRetireAuditUploads"], { stubs: {
    document: { getElementById: (id) => (id === "psbt-audit-before" ? field : null) },
    psbtBytesFromUpload: (bytes) => bytes,
    hodlBytesToB64: () => "SENT-B64",
    hodlPsbtClearSignerAudit: () => {},
    hodlSetPsbtError: (spec) => { errors.push(spec); },
    hodlSyncPsbtControls: () => {},
  } });
  let reads = 0;
  await app.hodlPsbtLoadAuditUpload({ size: 5e6 + 1, arrayBuffer: async () => { reads++; return new ArrayBuffer(0); } });
  assert.equal(reads, 0, "an oversized file must not be read into memory");
  assert.equal(errors.length, 1, "the refusal is shown");
  assert.equal(field.value, "");
  await app.hodlPsbtLoadAuditUpload({ size: 5e6, arrayBuffer: async () => { reads++; return new ArrayBuffer(4); } });
  assert.equal(reads, 1, "a file at the limit is read");
  assert.equal(field.value, "SENT-B64");
});

test("Show more's full repaint keeps the audit; an edit after a repaint retires the cached one too", async () => {
  // Wicked's recheck: a full Show-more repaint dropped the audit from the
  // page while its report stayed cached, so an edit could not retire it and a
  // language change painted the obsolete verdict back.
  const output = fakeOutput();
  Object.assign(output, { hasAttribute: () => true, setAttribute() {}, focus() {} });
  const app = await loadAppFunctions(["hodlPsbtShowMore", "hodlPsbtClearSignerAudit", "hodlRefreshPsbtLocale"], { settable: ["hodlPsbtLast", "hodlNonceLast", "hodlPsbtInspected"], stubs: {
    document: { getElementById: (id) => (id === "psbt-out" ? output : null) },
    // A string, not a block: Show more paints the whole run again.
    hodlRenderPsbt: () => "inspection",
    hodlRenderRawTx: () => "inspection",
    hodlPsbtSignerAuditHtml: (report) => `AUDIT ${report.verdict}|`,
    hodlPsbtSignerAuditErrorHtml: (error) => `AUDIT error ${error.kind}|`,
    hodlSyncPsbtControls: () => {},
    hodlPaintPsbtSession: () => {},
    hodlPaintPsbtKeyNotes: () => {},
    hodlSetPsbtError: () => {},
    hodlSetNonceError: () => {},
    hodlPsbtSyncNonceHistoryControls: () => {},
  } });
  const last = { kind: "psbt", parsed: {}, sourceTag: new Uint8Array([1]), checkedAt: "t", network: "mainnet", limits: { inputs: 50, outputs: 50, step: 50 }, audit: { report: { verdict: "fail" }, beforeDoc: {}, afterDoc: {}, network: "mainnet" } };
  app.__set.hodlPsbtLast(last);
  app.__set.hodlNonceLast(null);
  app.__set.hodlPsbtInspected({});
  output.innerHTML = "AUDIT fail|inspection";
  app.hodlPsbtShowMore({ target: { closest: () => ({ dataset: { psbtMore: "inputs" } }) } });
  assert.equal(output.innerHTML, "AUDIT fail|inspection", "the full repaint keeps the verdict above the inspection");

  // A repaint that left the verdict off the page, then an edit: the cached
  // report is retired anyway, so a language change cannot bring it back.
  output.innerHTML = "inspection";
  app.hodlPsbtClearSignerAudit();
  assert.equal(last.audit, null, "the cached verdict is retired even when it is not on screen");
  app.hodlRefreshPsbtLocale();
  assert.equal(output.innerHTML, "inspection");
});

test("both session wipes retire pending audit uploads", () => {
  const source = readFileSync(new URL("../src/js/app.js", import.meta.url), "utf8");
  const bodyOf = (name) => {
    const start = source.indexOf(`function ${name}(`);
    assert.ok(start >= 0, `fixture: ${name} is in app.js`);
    const next = source.indexOf("\nfunction ", start + 1);
    return source.slice(start, next === -1 ? undefined : next);
  };
  assert.ok(bodyOf("hodlEndPsbtSession").includes("hodlPsbtRetireAuditUploads()"), "End Session retires pending uploads");
  assert.ok(bodyOf("hodlInitSecretFieldAutoClear").includes("hodlPsbtRetireAuditUploads()"), "the app-wide wipe retires pending uploads");
});

// Item 3: a PSBT with very many inputs must not overflow the argument limit
// in the transaction serializer (concatBytes spread), which would downgrade
// the whole audit to unverified.
test("a PSBT with very many inputs does not overflow the argument limit", () => {
  const count = 50000;
  const inputs = Array.from({ length: count }, () => ({ txid: "ab".repeat(32), vout: 0, scriptSig: "", sequence: 4294967295 }));
  const doc = {
    tx: { version: 2, locktime: 0, inputs, outputs: [{ value: "1000", scriptPubKey: "51" }] },
    globals: [],
    inputs: inputs.map(() => []),
    outputs: [[]],
  };
  const result = psbtSignerAuditVerification(doc, doc);
  assert.equal(result.complete, true);
  assert.deepEqual(result.signatures, []);
});

// Item 4: the technical diff prints each pair's decodeError; that text is
// untrusted, so bidi controls must be neutralized before it reaches the line.
test("the technical diff neutralizes bidi controls in a pair's decodeError", () => {
  const before = { tx: { version: 2, locktime: 0, inputs: [], outputs: [] }, globals: [{ key: "ff00", value: "00", name: null, decodeError: "bad \u202e\u2066 signature" }], inputs: [], outputs: [] };
  const after = { tx: { version: 2, locktime: 0, inputs: [], outputs: [] }, globals: [], inputs: [], outputs: [] };
  const diff = comparePsbtDocs(before, after);
  const html = psbtSignerAuditHtml(reportFor([], { diff, equal: false }), before, after, "mainnet");
  assert.ok(!html.includes("\u202e") && !html.includes("\u2066"), "bidi controls in a decodeError must be neutralized");
});

test("retiring a shown verdict removes the combined overall line", async () => {
  const overall = { removed: false, remove() { this.removed = true; } };
  const section = { removed: false, remove() { this.removed = true; } };
  const output = {
    querySelector(selector) {
      if (selector === "[data-audit-section]") return section;
      if (selector === "[data-psbt-overall]") return overall;
      return null;
    },
  };
  const app = await loadAppFunctions(["hodlPsbtClearSignerAudit"], { settable: ["hodlPsbtLast", "hodlPsbtInspected"], stubs: {
    document: { getElementById: (id) => (id === "psbt-out" ? output : null) },
    hodlSyncPsbtControls: () => {},
  } });
  app.__set.hodlPsbtLast({ audit: { report: { verdict: "pass" } } });
  app.__set.hodlPsbtInspected({});
  app.hodlPsbtClearSignerAudit();
  assert.equal(section.removed, true, "the audit section is removed");
  assert.equal(overall.removed, true, "the overall line is removed with it");
});

test("a language change paints the RBF verdict again, after the audit", async () => {
  const outputs = { "psbt-out": fakeOutput(), "nonce-out": fakeOutput() };
  const painted = [];
  const app = await loadAppFunctions(["hodlRefreshPsbtLocale"], { settable: ["hodlPsbtLast", "hodlNonceLast"], stubs: {
    document: { getElementById: (id) => outputs[id] ?? null },
    hodlPaintPsbtSession: () => {},
    hodlPaintPsbtKeyNotes: () => {},
    hodlSetPsbtError: () => {},
    hodlSetNonceError: () => {},
    hodlPsbtSyncNonceHistoryControls: () => {},
    hodlRenderPsbt: () => "inspection",
    hodlRenderRawTx: () => "inspection",
    hodlPsbtPaintSignerAudit: () => { painted.push("audit"); },
    hodlPsbtPaintRbf: (output, rbf, network) => { painted.push(["rbf", rbf, network]); },
  } });
  const rbf = { verdict: "red", entries: [{ code: "payment-removed", item: { code: "payment-removed" } }] };
  const last = { kind: "psbt", parsed: {}, sourceTag: new Uint8Array([1]), checkedAt: "t", network: "mainnet", audit: { report: { verdict: "fail" } }, rbf };
  app.__set.hodlPsbtLast(last);
  app.__set.hodlNonceLast(null);
  app.hodlRefreshPsbtLocale();
  assert.deepEqual(painted.map((entry) => (Array.isArray(entry) ? entry[0] : entry)), ["audit", "rbf"], "the RBF verdict is painted after the audit");
  assert.equal(painted[1][1], rbf, "the stored record is painted");
  assert.equal(painted[1][2], "mainnet", "with the run's network");

  // A run with no RBF verdict paints none.
  painted.length = 0;
  last.rbf = null;
  app.hodlRefreshPsbtLocale();
  assert.deepEqual(painted, ["audit"]);

  // A retired verdict that held the Overall line off keeps it off: the
  // audit is painted again, and the line it brings back is removed.
  let overallRemoved = 0, lineState = "ok";
  const output = outputs["psbt-out"], find = output.querySelector?.bind(output);
  output.querySelector = (selector) => (selector === "[data-psbt-overall]" ? { dataset: { psbtOverallState: lineState }, remove() { overallRemoved += 1; } } : find ? find(selector) : null);
  app.hodlRefreshPsbtLocale();
  assert.equal(overallRemoved, 0, "nothing is held: the line stays");
  last.overallHeld = "bad";
  painted.length = 0;
  app.hodlRefreshPsbtLocale();
  assert.deepEqual(painted, ["audit"], "the audit is still painted");
  assert.equal(overallRemoved, 1, "a line milder than the held one is removed after the repaint");
  lineState = "warn";
  app.hodlRefreshPsbtLocale();
  assert.equal(overallRemoved, 2, "a warning is still milder than a held do-not-broadcast");
  lineState = "bad";
  app.hodlRefreshPsbtLocale();
  assert.equal(overallRemoved, 2, "a line as severe as the held one stays");
  last.overallHeld = "warn";
  app.hodlRefreshPsbtLocale();
  assert.equal(overallRemoved, 2, "a more severe line than the held one stays");
});

test("Show more's full repaint keeps the RBF verdict, after the audit", async () => {
  const output = fakeOutput();
  Object.assign(output, { hasAttribute: () => true, setAttribute() {}, focus() {} });
  const painted = [];
  const app = await loadAppFunctions(["hodlPsbtShowMore"], { settable: ["hodlPsbtLast"], stubs: {
    document: { getElementById: (id) => (id === "psbt-out" ? output : null) },
    hodlRenderPsbt: () => "inspection",
    hodlRenderRawTx: () => "inspection",
    hodlPsbtPaintSignerAudit: () => { painted.push("audit"); },
    hodlPsbtPaintRbf: (target, rbf, network) => { painted.push(["rbf", rbf, network]); },
  } });
  const rbf = { verdict: "red", entries: [] };
  const last = { kind: "psbt", parsed: {}, sourceTag: new Uint8Array([1]), checkedAt: "t", network: "mainnet", limits: { inputs: 50, outputs: 50, step: 50 }, audit: { report: { verdict: "fail" } }, rbf };
  app.__set.hodlPsbtLast(last);
  app.hodlPsbtShowMore({ target: { closest: () => ({ dataset: { psbtMore: "inputs" } }) } });
  assert.deepEqual(painted.map((entry) => (Array.isArray(entry) ? entry[0] : entry)), ["audit", "rbf"], "the full repaint keeps the RBF verdict above the inspection");
  assert.equal(painted[1][1], rbf, "the stored record is painted");
  assert.equal(painted[1][2], "mainnet", "with the run's network");

  painted.length = 0;
  last.rbf = null;
  app.hodlPsbtShowMore({ target: { closest: () => ({ dataset: { psbtMore: "inputs" } }) } });
  assert.deepEqual(painted, ["audit"]);

  // The same hold on the full Show-more repaint.
  let overallRemoved = 0, lineState = "ok";
  const find = output.querySelector?.bind(output);
  output.querySelector = (selector) => (selector === "[data-psbt-overall]" ? { dataset: { psbtOverallState: lineState }, remove() { overallRemoved += 1; } } : find ? find(selector) : null);
  last.overallHeld = "bad";
  painted.length = 0;
  app.hodlPsbtShowMore({ target: { closest: () => ({ dataset: { psbtMore: "inputs" } }) } });
  assert.deepEqual(painted, ["audit"], "the audit is still painted");
  assert.equal(overallRemoved, 1, "a line milder than the held one is removed after the repaint");
  lineState = "bad";
  app.hodlPsbtShowMore({ target: { closest: () => ({ dataset: { psbtMore: "inputs" } }) } });
  assert.equal(overallRemoved, 1, "a line as severe as the held one stays");
});

test("a language change paints the audit after the answer block and recomputes the overall line", async () => {
  const answer = { inserted: [], insertAdjacentHTML(position, html) { this.inserted.push({ position, html }); } };
  const output = {
    innerHTML: "",
    querySelector(selector) {
      if (selector === "[data-psbt-answer]") return answer;
      return null;
    },
    insertAdjacentHTML(position, html) { this.innerHTML = html + this.innerHTML; },
  };
  let overallCalls = 0;
  const app = await loadAppFunctions(["hodlRefreshPsbtLocale", "hodlPsbtPaintSignerAudit"], { settable: ["hodlPsbtLast", "hodlNonceLast"], stubs: {
    document: { getElementById: (id) => (id === "psbt-out" ? output : null) },
    hodlPaintPsbtSession: () => {},
    hodlPaintPsbtKeyNotes: () => {},
    hodlSetPsbtError: () => {},
    hodlSetNonceError: () => {},
    hodlPsbtSyncNonceHistoryControls: () => {},
    hodlRenderPsbt: () => "inspection",
    hodlRenderRawTx: () => "inspection",
    hodlPsbtSignerAuditMarkup: () => "AUDIT",
    hodlPsbtInsertOverall: () => { overallCalls += 1; },
  } });
  const last = { kind: "psbt", parsed: {}, sourceTag: new Uint8Array([1]), checkedAt: "t", network: "mainnet", audit: { report: { verdict: "pass" } } };
  app.__set.hodlPsbtLast(last);
  app.__set.hodlNonceLast(null);
  app.hodlRefreshPsbtLocale();
  assert.equal(answer.inserted.length, 1, "the audit is inserted after the answer block");
  assert.equal(answer.inserted[0].position, "afterend");
  assert.equal(answer.inserted[0].html, "AUDIT");
  assert.equal(overallCalls, 1, "the overall line is recomputed");
});

test("the app's real wallet derivation matches independent BIP scripts and fails closed", async () => {
  // p2trKeyScript uses the same libsecp256k1 facade that app boot awaits.
  // Without this setup its fail-closed catch would disguise the missing
  // initialization as a derivation refusal.
  await secp256k1Ready;
  const app = await loadWalletFactSlice();
  const fixtures = WALLET_FIXTURES;
  const root = walletVectorRoot();
  let watchOnly;
  try {
    watchOnly = root.neutered();
    assert.deepEqual(app.hodlPsbtSignerAuditPath(fixtures.p2wpkh.path), [
      0x80000054,
      0x80000000,
      0x80000000,
      1,
      0,
    ]);

    assert.equal(
      app.hodlPsbtSignerAuditDerivedScript(root, fixtures.p2wpkh.path, walletOutputFacts(fixtures.p2wpkh)),
      fixtures.p2wpkh.scriptPubKey,
    );
    assert.equal(
      app.hodlPsbtSignerAuditDerivedScript(
        root,
        fixtures.p2wpkh.path,
        walletOutputFacts(fixtures.p2wpkh, { pubkey: null }),
      ),
      null,
      "a missing record key is refused",
    );
    const otherScript = app.hodlPsbtSignerAuditDerivedScript(
      root,
      fixtures.p2wpkhOther.path,
      walletOutputFacts(fixtures.p2wpkhOther),
    );
    assert.equal(otherScript, fixtures.p2wpkhOther.scriptPubKey);
    assert.notEqual(otherScript, fixtures.p2wpkh.scriptPubKey, "a different path must not reuse the change script");

    assert.equal(
      app.hodlPsbtSignerAuditDerivedScript(root, fixtures.p2sh.path, walletOutputFacts(fixtures.p2sh)),
      fixtures.p2sh.scriptPubKey,
    );
    assert.equal(app.hodlPsbtSignerAuditDerivedScript(root, fixtures.p2sh.path, walletOutputFacts(fixtures.p2sh, {
      redeemScript: "0014" + "00".repeat(20),
    })), null, "a wrong redeemScript is not a wallet match");

    assert.equal(
      app.hodlPsbtSignerAuditDerivedScript(root, fixtures.p2pkh.path, walletOutputFacts(fixtures.p2pkh)),
      fixtures.p2pkh.scriptPubKey,
    );
    assert.equal(
      app.hodlPsbtSignerAuditDerivedScript(root, fixtures.p2tr.path, walletOutputFacts(fixtures.p2tr)),
      fixtures.p2tr.scriptPubKey,
      "key-only P2TR follows BIP-86",
    );
    assert.equal(app.hodlPsbtSignerAuditDerivedScript(root, fixtures.p2tr.path, walletOutputFacts(fixtures.p2tr, {
      hasTapTree: true,
    })), null, "a tap tree is outside key-path-only derivation");

    // A script made from the wallet key at the path but of another type is
    // unverified; an unrelated script remains a wallet mismatch.
    const purposeNode = root.derive(fixtures.p2wpkh.path);
    try {
      const p2pkhAt84 = "76a914" + walletNodeHash160(purposeNode.publicKey).toString("hex") + "88ac";
      assert.equal(
        app.hodlPsbtSignerAuditDerivedScript(
          root,
          fixtures.p2wpkh.path,
          walletOutputFacts(fixtures.p2wpkh, { scriptPubKey: p2pkhAt84 }),
        ),
        null,
        "the wallet's own P2PKH script at an 84' path is unverified",
      );
      assert.equal(
        app.hodlPsbtSignerAuditDerivedScript(
          root,
          fixtures.p2wpkh.path,
          walletOutputFacts(fixtures.p2wpkh, {
            scriptPubKey: "76a914" + "00".repeat(20) + "88ac",
          }),
        ),
        fixtures.p2wpkh.scriptPubKey,
        "a forged P2PKH at an 84' path is a wallet mismatch",
      );
      // Keep every P2TR fact consistent with the 84' node: this is the
      // wallet's key under the wrong script type, not a foreign script.
      const p2trAt84Facts = walletNodeBip86(purposeNode);
      const p2trAt84 = walletOutputFacts(fixtures.p2tr, {
        ...p2trAt84Facts,
        pubkey: p2trAt84Facts.tapInternalKey,
      });
      assert.equal(
        app.hodlPsbtSignerAuditDerivedScript(root, fixtures.p2wpkh.path, p2trAt84),
        null,
        "the wallet's own P2TR script at an 84' path is unverified",
      );
    } finally {
      purposeNode.wipePrivateData();
    }
    const legacyNode = root.derive(fixtures.p2pkh.path);
    try {
      const p2wpkhAt44 = "0014" + walletNodeHash160(legacyNode.publicKey).toString("hex");
      assert.equal(
        app.hodlPsbtSignerAuditDerivedScript(
          root,
          fixtures.p2pkh.path,
          walletOutputFacts(fixtures.p2pkh, { scriptPubKey: p2wpkhAt44 }),
        ),
        null,
        "the wallet's own P2WPKH script at a 44' path is unverified",
      );
    } finally {
      legacyNode.wipePrivateData();
    }
    const unsupportedPath = "m/48'/0'/0'/1/0";
    const unsupportedNode = root.derive(unsupportedPath);
    try {
      const unsupportedScript = "0014" + walletNodeHash160(unsupportedNode.publicKey).toString("hex");
      assert.equal(
        app.hodlPsbtSignerAuditDerivedScript(root, unsupportedPath, walletOutputFacts(fixtures.p2wpkh, {
          scriptPubKey: unsupportedScript,
          pubkey: Buffer.from(unsupportedNode.publicKey).toString("hex"),
        })),
        null,
        "an unsupported purpose is unverified",
      );
    } finally {
      unsupportedNode.wipePrivateData();
    }

    assert.deepEqual(
      app.hodlPsbtSignerAuditDerivedScript(root, fixtures.p2wpkh.path, walletOutputFacts(fixtures.p2wpkh, {
        scriptPubKey: "0020" + "ab".repeat(32),
      })),
      { scriptMissing: true },
      "P2WSH without its witness script reports the missing declaration",
    );
    for (const path of ["m/x", "84'/0'"]) {
      assert.equal(app.hodlPsbtSignerAuditPath(path), null, path);
      assert.equal(app.hodlPsbtSignerAuditDerivedScript(root, path, walletOutputFacts(fixtures.p2wpkh)), null, path);
    }

    assert.equal(watchOnly.hasPrivateKey, false, "fixture: the root is neutered");
    assert.equal(
      app.hodlPsbtSignerAuditDerivedScript(watchOnly, fixtures.p2wpkh.path, walletOutputFacts(fixtures.p2wpkh)),
      null,
      "a watch-only root cannot cross a hardened step",
    );
  } finally {
    watchOnly?.wipePrivateData();
    root.wipePrivateData();
  }
});

test("the app's real derivation wipes every child on success and on refusal", async () => {
  await secp256k1Ready;
  const app = await loadWalletFactSlice();
  const fixtures = WALLET_FIXTURES;
  const root = walletVectorRoot();
  try {
    const wrongRedeem = walletOutputFacts(fixtures.p2sh, { redeemScript: "0014" + "00".repeat(20) });
    for (const [fixture, output, expected] of [
      [fixtures.p2wpkh, walletOutputFacts(fixtures.p2wpkh), fixtures.p2wpkh.scriptPubKey],
      [fixtures.p2sh, wrongRedeem, null],
    ]) {
      const spy = walletWipeSpy(root);
      assert.equal(app.hodlPsbtSignerAuditDerivedScript(spy.root, fixture.path, output), expected, fixture.kind);
      assert.equal(spy.children.length, 5, `${fixture.kind}: every path step was derived`);
      assert.deepEqual(spy.children.map((child) => child.wipes), [1, 1, 1, 1, 1], fixture.kind);
      assert.equal(spy.root.wipes, 0, "the caller-owned root is not wiped");
    }
  } finally {
    root.wipePrivateData();
  }
});

test("the real wallet matches the published BIP-84 and BIP-86 address scripts", async () => {
  await secp256k1Ready;
  const root = walletPublishedVectorRoot();
  let wallet;
  try {
    const fingerprint = root.fingerprint.toString(16).padStart(8, "0");
    const app = await loadWalletFactSlice([{ node: root }]);
    wallet = app.hodlPsbtSignerAuditWallet([]);
    assert.ok(wallet);
    assert.deepEqual(wallet.fingerprints, [fingerprint]);

    for (const [path, address] of [
      ["m/84'/0'/0'/0/0", "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"],
      ["m/84'/0'/0'/1/0", "bc1q8c6fshw2dlwun7ekn9qwf37cu2rn755upcp6el"],
      ["m/86'/0'/0'/0/0", "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr"],
    ]) {
      const fixture = walletPublishedFixture(root, path, address);
      const output = walletOutputFacts(fixture);
      assert.equal(wallet.deriveScript(fingerprint, path, output), fixture.scriptPubKey, path);
      const forgedPubkey = fixture.kind === "p2tr" ? P1.slice(2) : P1;
      assert.notEqual(forgedPubkey, output.pubkey, "fixture: the unrelated key differs from the leaf key");
      assert.equal(
        wallet.deriveScript(fingerprint, path, walletOutputFacts(fixture, { pubkey: forgedPubkey })),
        null,
        `${path}: an unrelated record key is refused`,
      );
    }
  } finally {
    wallet?.dispose();
    root.wipePrivateData();
  }
});

test("the real BIP-84/BIP-86 wallet binds change verification to the record key", async () => {
  await secp256k1Ready;
  const root = walletPublishedVectorRoot();
  let wallet;
  try {
    const fingerprint = root.fingerprint.toString(16).padStart(8, "0");
    const app = await loadWalletFactSlice([{ node: root }]);
    wallet = app.hodlPsbtSignerAuditWallet([]);
    assert.ok(wallet);

    const fixture = walletPublishedFixture(
      root,
      "m/84'/0'/0'/1/0",
      "bc1q8c6fshw2dlwun7ekn9qwf37cu2rn755upcp6el",
    );
    const genuineDoc = walletChangeDoc(fixture);
    const genuine = hodlAuditSigner(genuineDoc, genuineDoc, { wallet });
    assert.deepEqual(genuine.findings.map((finding) => [finding.code, finding.severity]), [
      ["CHANGE_VERIFIED", "info"],
    ]);
    assert.equal(genuine.checks.changeOutputs, "verified");

    // A foreign script stays critical even when it has another script type
    // or is not a supported single-key output type.
    for (const [scriptPubKey, code, changeOutputs] of [
      ["76a914" + "00".repeat(20) + "88ac", "CHANGE_NOT_FROM_WALLET", "not_from_wallet"],
      ["0014" + "00".repeat(20), "CHANGE_NOT_FROM_WALLET", "not_from_wallet"],
      ["0020" + "ab".repeat(32), "CHANGE_SCRIPT_MISSING", "others_may_spend"],
    ]) {
      const doc = walletChangeDoc(fixture, scriptPubKey);
      const report = hodlAuditSigner(doc, doc, { wallet });
      assert.deepEqual(report.findings.map((finding) => [finding.code, finding.severity]), [
        [code, "critical"],
      ], scriptPubKey);
      assert.equal(report.checks.changeOutputs, changeOutputs, scriptPubKey);
      assert.equal(report.verdict, "fail", scriptPubKey);
    }

    // The same wallet key encoded as P2PKH at an 84' path is only
    // unverified. Construct that script independently with Node's hashes.
    const changeNode = root.derive(fixture.path);
    let ownP2pkh;
    try {
      ownP2pkh = "76a914" + walletNodeHash160(changeNode.publicKey).toString("hex") + "88ac";
    } finally {
      changeNode.wipePrivateData();
    }
    const ownP2pkhDoc = walletChangeDoc(fixture, ownP2pkh);
    const ownP2pkhReport = hodlAuditSigner(ownP2pkhDoc, ownP2pkhDoc, { wallet });
    assert.deepEqual(ownP2pkhReport.findings.map((finding) => [finding.code, finding.severity]), [
      ["CHANGE_UNVERIFIED", "warning"],
    ]);
    assert.equal(ownP2pkhReport.checks.changeOutputs, "unverified");
    assert.equal(ownP2pkhReport.verdict, "pass");

    assert.notEqual(P1, fixture.publicKey, "fixture: the forged key is unrelated");
    const before = walletChangeDoc(fixture);
    before.outputs[1] = [];
    const forgedDoc = walletChangeDoc(fixture);
    forgedDoc.outputs[1][0].key = "02" + P1;
    forgedDoc.outputs[1][0].decoded.pubkey = P1;
    const forged = hodlAuditSigner(before, forgedDoc, { wallet });
    assert.deepEqual(forged.findings.map((finding) => [finding.code, finding.severity]), [
      ["METADATA_ADDED", "warning"],
      ["CHANGE_UNVERIFIED", "warning"],
    ]);
    assert.equal(forged.findings.some((finding) => finding.code === "METADATA_ENRICHMENT"), false);
    assert.equal(forged.checks.changeOutputs, "unverified");

    const tapFixture = walletPublishedFixture(
      root,
      "m/86'/0'/0'/0/0",
      "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr",
    );
    const tapDoc = walletChangeDoc(tapFixture);
    tapDoc.inputs[0][1].decoded.path = "m/86'/0'/0'/0/0";
    const tapRecord = tapDoc.outputs[1][0];
    tapRecord.key = "07" + tapFixture.tapInternalKey;
    tapRecord.name = "PSBT_OUT_TAP_BIP32_DERIVATION";
    tapRecord.decoded = {
      xonly: tapFixture.tapInternalKey,
      leafHashes: [],
      fingerprint,
      path: tapFixture.path,
    };
    tapDoc.outputs[1].push({
      key: "05",
      value: tapFixture.tapInternalKey,
      name: "PSBT_OUT_TAP_INTERNAL_KEY",
      decoded: { xonly: tapFixture.tapInternalKey },
    });
    const tap = hodlAuditSigner(tapDoc, tapDoc, { wallet });
    assert.deepEqual(tap.findings.map((finding) => [finding.code, finding.severity]), [
      ["CHANGE_VERIFIED", "info"],
    ]);
    assert.equal(tap.checks.changeOutputs, "verified");

    // BIP-174 makes the internal key optional. Absence is acceptable for this
    // independently matched BIP-86 key-path script; a present but unreadable
    // or different key is not.
    const tapWithoutInternalDoc = structuredClone(tapDoc);
    tapWithoutInternalDoc.outputs[1] = tapWithoutInternalDoc.outputs[1]
      .filter((pair) => pair.name !== "PSBT_OUT_TAP_INTERNAL_KEY");
    const tapWithoutInternal = hodlAuditSigner(tapWithoutInternalDoc, tapWithoutInternalDoc, { wallet });
    assert.deepEqual(tapWithoutInternal.findings.map((finding) => [finding.code, finding.severity]), [
      ["CHANGE_VERIFIED", "info"],
    ], "an absent optional internal key verifies");

    assert.notEqual(P1.slice(2), tapFixture.tapInternalKey, "fixture: the different internal key is unrelated");
    for (const internal of [
      { key: "05", value: "00", name: "PSBT_OUT_TAP_INTERNAL_KEY", decodeError: "truncated" },
      { key: "05", value: "00", name: "PSBT_OUT_TAP_INTERNAL_KEY", decoded: { xonly: "00" } },
      { key: "05", value: P1.slice(2), name: "PSBT_OUT_TAP_INTERNAL_KEY", decoded: { xonly: P1.slice(2) } },
    ]) {
      const doc = structuredClone(tapWithoutInternalDoc);
      doc.outputs[1].push(internal);
      const report = hodlAuditSigner(doc, doc, { wallet });
      assert.deepEqual(report.findings.map((finding) => [finding.code, finding.severity]), [
        ["CHANGE_UNVERIFIED", "warning"],
      ]);
    }

    // BIP-371's non-empty leaf-hash list claims script leaves, which this
    // key-path-only check cannot verify. An unreadable list also fails closed.
    for (const leafHashes of [["aa".repeat(32)], null]) {
      const doc = structuredClone(tapDoc);
      doc.outputs[1][0].decoded.leafHashes = leafHashes;
      const report = hodlAuditSigner(doc, doc, { wallet });
      assert.deepEqual(report.findings.map((finding) => [finding.code, finding.severity]), [
        ["CHANGE_UNVERIFIED", "warning"],
      ], String(leafHashes));
    }
    const tapLeavesForeignDoc = structuredClone(tapDoc);
    tapLeavesForeignDoc.outputs[1][0].decoded.leafHashes = ["aa".repeat(32)];
    tapLeavesForeignDoc.tx.outputs[1].scriptPubKey = "5120" + "00".repeat(32);
    const tapLeavesForeign = hodlAuditSigner(tapLeavesForeignDoc, tapLeavesForeignDoc, { wallet });
    assert.deepEqual(tapLeavesForeign.findings.map((finding) => [finding.code, finding.severity]), [
      ["CHANGE_UNCHECKED_SCRIPT", "critical"],
    ], "a leaf-hash list leaves a foreign key-path output unchecked");

    const tapTreeDoc = structuredClone(tapDoc);
    tapTreeDoc.outputs[1].push({
      key: "06",
      value: "00",
      name: "PSBT_OUT_TAP_TREE",
    });
    const tapTree = hodlAuditSigner(tapTreeDoc, tapTreeDoc, { wallet });
    assert.deepEqual(tapTree.findings.map((finding) => [finding.code, finding.severity]), [
      ["CHANGE_UNVERIFIED", "warning"],
    ]);
    assert.equal(tapTree.checks.changeOutputs, "unverified");
    assert.equal(tapTree.verdict, "pass");

    // A tree with the genuine internal key is uncheckable when the script is
    // genuine. A foreign output key makes that unchecked tree commitment a
    // distinct critical finding.
    const genuineInternalForgedDoc = structuredClone(tapTreeDoc);
    genuineInternalForgedDoc.tx.outputs[1].scriptPubKey = "5120" + "00".repeat(32);
    const genuineInternalForged = hodlAuditSigner(genuineInternalForgedDoc, genuineInternalForgedDoc, { wallet });
    assert.deepEqual(genuineInternalForged.findings.map((finding) => [finding.code, finding.severity]), [
      ["CHANGE_TAPROOT_TREE", "critical"],
    ]);
    assert.deepEqual(genuineInternalForged.findings[0].evidence, {
      index: 1,
      scriptPubKey: "5120" + "00".repeat(32),
      fingerprint,
      path: tapFixture.path,
    });
    assert.equal(genuineInternalForged.checks.changeOutputs, "others_may_spend");
    assert.equal(genuineInternalForged.verdict, "fail");
    const treeHtml = psbtSignerAuditHtml({ ...genuineInternalForged, diff: null }, null, null, "mainnet");
    assert.ok(treeHtml.includes('data-audit-code="CHANGE_TAPROOT_TREE"'), "the tree finding renders");
    const treeRow = treeHtml.match(/<li[^>]*data-audit-code="CHANGE_TAPROOT_TREE"[^>]*>([\s\S]*?)<\/li>/);
    assert.ok(treeRow && treeRow[1].replace(/<[^>]*>/g, "").trim().length > 0, "the tree finding shows its text");

    // A tree or an unproven internal key leaves a forged P2TR script unchecked.
    const foreignInternalKey = P1.slice(2);
    assert.notEqual(foreignInternalKey, tapFixture.tapInternalKey, "fixture: the foreign internal key differs");
    const forgedTapDoc = structuredClone(tapTreeDoc);
    forgedTapDoc.tx.outputs[1].scriptPubKey = "5120" + "00".repeat(32);
    forgedTapDoc.outputs[1][1].value = foreignInternalKey;
    forgedTapDoc.outputs[1][1].decoded.xonly = foreignInternalKey;
    const forgedTap = hodlAuditSigner(forgedTapDoc, forgedTapDoc, { wallet });
    assert.deepEqual(forgedTap.findings.map((finding) => [finding.code, finding.severity]), [
      ["CHANGE_UNCHECKED_SCRIPT", "critical"],
    ]);
    assert.equal(forgedTap.checks.changeOutputs, "others_may_spend");
    assert.equal(forgedTap.verdict, "fail");

    // Private key 1 is the published secp256k1 generator P1. Compute its
    // BIP-86 output independently with Node's EC and SHA-256 implementations.
    const foreignTap = walletNodeBip86({
      publicKey: Uint8Array.from(Buffer.from(P1, "hex")),
      privateKey: Uint8Array.from(Buffer.from("00".repeat(31) + "01", "hex")),
    });
    assert.equal(foreignTap.tapInternalKey, foreignInternalKey, "fixture: the declared key is P1");
    assert.notEqual(foreignTap.scriptPubKey, tapFixture.scriptPubKey, "fixture: the foreign output key differs");
    const foreignKeyPathDoc = structuredClone(tapWithoutInternalDoc);
    foreignKeyPathDoc.tx.outputs[1].scriptPubKey = foreignTap.scriptPubKey;
    foreignKeyPathDoc.outputs[1].push({
      key: "05",
      value: foreignTap.tapInternalKey,
      name: "PSBT_OUT_TAP_INTERNAL_KEY",
      decoded: { xonly: foreignTap.tapInternalKey },
    });
    const foreignKeyPath = hodlAuditSigner(foreignKeyPathDoc, foreignKeyPathDoc, { wallet });
    assert.deepEqual(foreignKeyPath.findings.map((finding) => [finding.code, finding.severity]), [
      ["CHANGE_NOT_FROM_WALLET", "critical"],
    ], "a declared foreign BIP-86 key-path output with no tree exposes a different key");
    assert.equal(foreignKeyPath.checks.changeOutputs, "not_from_wallet");
    assert.equal(foreignKeyPath.verdict, "fail");

    const undeclaredTapDoc = structuredClone(tapWithoutInternalDoc);
    undeclaredTapDoc.tx.outputs[1].scriptPubKey = foreignTap.scriptPubKey;
    const undeclaredTap = hodlAuditSigner(undeclaredTapDoc, undeclaredTapDoc, { wallet });
    assert.deepEqual(undeclaredTap.findings.map((finding) => [finding.code, finding.severity]), [
      ["CHANGE_UNCHECKED_SCRIPT", "critical"],
    ], "a foreign P2TR output without a declared internal key stays unchecked");
    assert.equal(undeclaredTap.checks.changeOutputs, "others_may_spend");
    assert.equal(undeclaredTap.verdict, "fail");
  } finally {
    wallet?.dispose();
    root.wipePrivateData();
  }
});

test("the real wallet treats only exact single-key wrapped scripts as unverified", async () => {
  await secp256k1Ready;
  const root = walletPublishedVectorRoot();
  let wallet;
  try {
    const fingerprint = root.fingerprint.toString(16).padStart(8, "0");
    const app = await loadWalletFactSlice([{ node: root }]);
    wallet = app.hodlPsbtSignerAuditWallet([]);
    assert.ok(wallet);
    const fixture = walletPublishedFixture(
      root,
      "m/84'/0'/0'/1/0",
      "bc1q8c6fshw2dlwun7ekn9qwf37cu2rn755upcp6el",
    );

    // Build every expectation independently with Node's hashes: both exact
    // single-key script bodies, bare and in each specified wrapping.
    const publicKey = Buffer.from(fixture.publicKey, "hex");
    const keyHash = walletNodeHash160(publicKey);
    const witnessScripts = [
      ["<pk> OP_CHECKSIG", Buffer.concat([Buffer.from([0x21]), publicKey, Buffer.from([0xac])])],
      ["P2PKH", Buffer.concat([Buffer.from([0x76, 0xa9, 0x14]), keyHash, Buffer.from([0x88, 0xac])])],
    ];
    const ownScripts = [];
    for (const [name, witnessScript] of witnessScripts) {
      const witnessProgram = Buffer.concat([
        Buffer.from([0x00, 0x20]),
        createHash("sha256").update(witnessScript).digest(),
      ]);
      ownScripts.push(
        [`P2WSH ${name}`, witnessProgram.toString("hex")],
        [`P2SH ${name}`, "a914" + walletNodeHash160(witnessScript).toString("hex") + "87"],
        [`P2SH-P2WSH ${name}`, "a914" + walletNodeHash160(witnessProgram).toString("hex") + "87"],
        [`bare ${name}`, witnessScript.toString("hex")],
      );
    }
    assert.equal(ownScripts.length, 8, "fixture: both scripts in all four forms");
    for (const [label, scriptPubKey] of ownScripts) {
      assert.notEqual(scriptPubKey, fixture.scriptPubKey, `fixture: ${label} differs from P2WPKH`);
      const doc = walletChangeDoc(fixture, scriptPubKey);
      const report = hodlAuditSigner(doc, doc, { wallet });
      assert.deepEqual(report.findings.map((finding) => [finding.code, finding.severity]), [
        ["CHANGE_UNVERIFIED", "warning"],
      ], label);
      assert.equal(report.checks.changeOutputs, "unverified", label);
      assert.equal(report.verdict, "pass", label);
    }

    const p2wshScript = (witnessScript) =>
      "0020" + createHash("sha256").update(witnessScript).digest("hex");
    // OP_IF OP_1 OP_ENDIF: sharing the exact single-key prefix is not enough.
    const conditional = Buffer.concat([
      witnessScripts[0][1],
      Buffer.from([0x63, 0x51, 0x68]),
    ]);
    assert.notEqual(P1, fixture.publicKey, "fixture: the second multisig key is foreign");
    const multisig = Buffer.concat([
      Buffer.from([0x51, 0x21]),
      publicKey,
      Buffer.from([0x21]),
      Buffer.from(P1, "hex"),
      Buffer.from([0x52, 0xae]),
    ]);
    for (const [label, scriptPubKey] of [
      ["P2WSH of a conditional single-key script", p2wshScript(conditional)],
      ["P2WSH of a 1-of-2 multisig with a foreign key", p2wshScript(multisig)],
      ["an unrelated P2WSH", "0020" + "ab".repeat(32)],
    ]) {
      const doc = walletChangeDoc(fixture, scriptPubKey);
      const report = hodlAuditSigner(doc, doc, { wallet });
      assert.deepEqual(report.findings.map((finding) => [finding.code, finding.severity]), [
        ["CHANGE_SCRIPT_MISSING", "critical"],
      ], label);
      assert.equal(report.checks.changeOutputs, "others_may_spend", label);
      assert.equal(report.verdict, "fail", label);
    }
  } finally {
    wallet?.dispose();
    root.wipePrivateData();
  }
});

test("#1670 round 28 declared change scripts expose foreign keys or stay unchecked", async () => {
  await secp256k1Ready;
  const root = walletPublishedVectorRoot();
  let wallet;
  try {
    const fingerprint = root.fingerprint.toString(16).padStart(8, "0");
    const app = await loadWalletFactSlice([{ node: root }]);
    wallet = app.hodlPsbtSignerAuditWallet([]);
    assert.ok(wallet);
    const fixture = walletPublishedFixture(
      root,
      "m/84'/0'/0'/1/0",
      "bc1q8c6fshw2dlwun7ekn9qwf37cu2rn755upcp6el",
    );
    const publicKey = Buffer.from(fixture.publicKey, "hex");
    assert.notEqual(P1, fixture.publicKey, "fixture: the second multisig key is foreign");

    // Construct every script and commitment independently with Node's hashes.
    const multisig = (keys) => Buffer.concat([
      Buffer.from([0x51]),
      ...keys.map((key) => Buffer.concat([Buffer.from([0x21]), key])),
      Buffer.from([0x50 + keys.length, 0xae]),
    ]);
    const oneOfOne = multisig([publicKey]);
    const oneOfTwo = multisig([publicKey, Buffer.from(P1, "hex")]);
    const foreign = multisig([Buffer.from(P1, "hex")]);
    const foreignSingleKey = Buffer.concat([Buffer.from([0x21]), Buffer.from(P1, "hex"), Buffer.from([0xac])]);
    const foreignRedeemScript = Buffer.from(
      "0014" + walletNodeHash160(Buffer.from(P1, "hex")).toString("hex"),
      "hex",
    );
    const singleKey = Buffer.concat([Buffer.from([0x21]), publicKey, Buffer.from([0xac])]);
    const csvP2pkh = Buffer.concat([
      Buffer.from([0x01, 0x01, 0xb2, 0x75]),
      Buffer.from([0x76, 0xa9, 0x14]),
      walletNodeHash160(publicKey),
      Buffer.from([0x88, 0xac]),
    ]);
    // OP_CHECKSEQUENCEVERIFY leaves its operand on the stack. OP_DROP must
    // remove it before OP_DUP, or OP_HASH160 hashes that operand instead of
    // the witness public key and the derived key cannot spend the script.
    assert.equal(
      csvP2pkh.toString("hex"),
      "0101b27576a914" + walletNodeHash160(publicKey).toString("hex") + "88ac",
      "fixture: the CSV operand is dropped before the P2PKH check",
    );
    const p2wsh = (script) => "0020" + createHash("sha256").update(script).digest("hex");
    const p2sh = (script) => "a914" + walletNodeHash160(script).toString("hex") + "87";
    const docFor = (scriptPubKey, { witnessScript = null, redeemScript = null } = {}) => {
      const doc = walletChangeDoc(fixture, scriptPubKey);
      if (redeemScript) {
        doc.outputs[1].push({
          key: "00",
          value: redeemScript.toString("hex"),
          name: "PSBT_OUT_REDEEM_SCRIPT",
        });
      }
      if (witnessScript) {
        doc.outputs[1].push({
          key: "01",
          value: witnessScript.toString("hex"),
          name: "PSBT_OUT_WITNESS_SCRIPT",
        });
      }
      return doc;
    };

    const nestedProgram = Buffer.from(p2wsh(oneOfOne), "hex");
    let firstReport = null;
    for (const [label, scriptPubKey, scripts] of [
      ["P2WSH 1-of-1 multisig", p2wsh(oneOfOne), { witnessScript: oneOfOne }],
      ["P2WSH 1-of-2 multisig with a foreign key", p2wsh(oneOfTwo), { witnessScript: oneOfTwo }],
      ["P2WSH CSV plus the derived key's P2PKH script", p2wsh(csvP2pkh), { witnessScript: csvP2pkh }],
      ["P2WSH 1-of-1 multisig of a foreign key", p2wsh(foreign), { witnessScript: foreign }],
      ["P2SH 1-of-1 multisig", p2sh(oneOfOne), { redeemScript: oneOfOne }],
      ["P2SH-P2WSH 1-of-1 multisig", p2sh(nestedProgram), { redeemScript: nestedProgram, witnessScript: oneOfOne }],
    ]) {
      const doc = docFor(scriptPubKey, scripts);
      const report = hodlAuditSigner(doc, doc, { wallet });
      if (!firstReport) firstReport = report;
      assert.deepEqual(report.findings.map((finding) => [finding.code, finding.severity]), [
        ["CHANGE_UNCHECKED_SCRIPT", "critical"],
      ], label);
      assert.deepEqual(report.findings[0].evidence, {
        index: 1,
        scriptPubKey,
        fingerprint,
        path: fixture.path,
      }, label);
      assert.equal(report.checks.changeOutputs, "others_may_spend", label);
      assert.equal(report.verdict, "fail", label);
    }

    const html = psbtSignerAuditHtml({ ...firstReport, diff: null }, null, null, "mainnet");
    assert.ok(html.includes('data-audit-code="CHANGE_UNCHECKED_SCRIPT"'), "the new finding renders");
    assert.ok(html.includes('data-audit-tier="fail"'), "the new finding fails the report");

    for (const [label, scriptPubKey, scripts] of [
      ["P2WSH of a foreign single-key script", p2wsh(foreignSingleKey), { witnessScript: foreignSingleKey }],
      ["P2SH-P2WPKH of a foreign key", p2sh(foreignRedeemScript), { redeemScript: foreignRedeemScript }],
    ]) {
      const doc = docFor(scriptPubKey, scripts);
      const report = hodlAuditSigner(doc, doc, { wallet });
      assert.deepEqual(report.findings.map((finding) => [finding.code, finding.severity]), [
        ["CHANGE_NOT_FROM_WALLET", "critical"],
      ], label);
      assert.equal(report.checks.changeOutputs, "not_from_wallet", label);
      assert.equal(report.verdict, "fail", label);
    }

    for (const [label, scriptPubKey, scripts] of [
      ["P2WSH with a declaration that does not hash to it", p2wsh(oneOfOne), { witnessScript: foreign }],
      ["P2SH with a declaration that does not hash to it", p2sh(oneOfOne), { redeemScript: foreign }],
      ["P2SH-P2WSH with a witness declaration that does not hash to it", p2sh(nestedProgram), { redeemScript: nestedProgram, witnessScript: foreign }],
    ]) {
      const doc = docFor(scriptPubKey, scripts);
      const report = hodlAuditSigner(doc, doc, { wallet });
      assert.deepEqual(report.findings.map((finding) => [finding.code, finding.severity]), [
        ["CHANGE_SCRIPT_UNMATCHED", "critical"],
      ], label);
      assert.deepEqual(report.findings[0].evidence, {
        index: 1,
        scriptPubKey,
        fingerprint,
        path: fixture.path,
      }, label);
      assert.equal(report.checks.changeOutputs, "others_may_spend", label);
      assert.equal(report.verdict, "fail", label);
    }

    for (const [label, scriptPubKey, scripts] of [
      ["P2WSH without its witness script", p2wsh(oneOfOne), {}],
      ["P2SH without its redeem script", p2sh(oneOfTwo), {}],
      ["P2SH-P2WSH without its witness script", p2sh(nestedProgram), { redeemScript: nestedProgram }],
    ]) {
      const doc = docFor(scriptPubKey, scripts);
      const report = hodlAuditSigner(doc, doc, { wallet });
      assert.deepEqual(report.findings.map((finding) => [finding.code, finding.severity]), [
        ["CHANGE_SCRIPT_MISSING", "critical"],
      ], label);
      assert.deepEqual(report.findings[0].evidence, {
        index: 1,
        scriptPubKey,
        fingerprint,
        path: fixture.path,
      }, label);
      assert.equal(report.checks.changeOutputs, "others_may_spend", label);
      assert.equal(report.verdict, "fail", label);
    }

    // The existing exact single-key wrapping remains merely unverified, even
    // when its witness declaration is present.
    const singleKeyDoc = docFor(p2wsh(singleKey), { witnessScript: singleKey });
    const singleKeyReport = hodlAuditSigner(singleKeyDoc, singleKeyDoc, { wallet });
    assert.deepEqual(singleKeyReport.findings.map((finding) => [finding.code, finding.severity]), [
      ["CHANGE_UNVERIFIED", "warning"],
    ]);
    assert.equal(singleKeyReport.checks.changeOutputs, "unverified");
    assert.equal(singleKeyReport.verdict, "pass");
  } finally {
    wallet?.dispose();
    root.wipePrivateData();
  }
});

test("a forged change script stays critical when its record key is forged too", async () => {
  await secp256k1Ready;
  const root = walletVectorRoot();
  let wallet;
  try {
    const app = await loadWalletFactSlice([{ node: root }]);
    wallet = app.hodlPsbtSignerAuditWallet([]);
    assert.ok(wallet);
    const fixture = WALLET_FIXTURES.p2wpkh;
    const otherScript = WALLET_FIXTURES.p2wpkhOther.scriptPubKey;
    assert.notEqual(P1, fixture.publicKey, "fixture: the forged record key is unrelated");
    assert.notEqual(otherScript, fixture.scriptPubKey, "fixture: the forged script differs");

    const forgedScriptDoc = walletChangeDoc(fixture, otherScript);
    forgedScriptDoc.outputs[1][0].key = "02" + P1;
    forgedScriptDoc.outputs[1][0].decoded.pubkey = P1;
    const forgedScript = hodlAuditSigner(forgedScriptDoc, forgedScriptDoc, { wallet });
    assert.deepEqual(forgedScript.findings.map((finding) => [finding.code, finding.severity]), [
      ["CHANGE_NOT_FROM_WALLET", "critical"],
    ]);
    assert.equal(forgedScript.checks.changeOutputs, "not_from_wallet");
    assert.equal(forgedScript.verdict, "fail");

    // Control: once the script is genuine, the same forged key only makes the
    // addition unverified; it must not manufacture a not-from-wallet verdict.
    const before = walletChangeDoc(fixture);
    before.outputs[1] = [];
    const forgedKeyDoc = walletChangeDoc(fixture);
    forgedKeyDoc.outputs[1][0].key = "02" + P1;
    forgedKeyDoc.outputs[1][0].decoded.pubkey = P1;
    const forgedKey = hodlAuditSigner(before, forgedKeyDoc, { wallet });
    assert.deepEqual(forgedKey.findings.map((finding) => [finding.code, finding.severity]), [
      ["METADATA_ADDED", "warning"],
      ["CHANGE_UNVERIFIED", "warning"],
    ]);
    assert.equal(forgedKey.checks.changeOutputs, "unverified");
    assert.equal(forgedKey.verdict, "pass");
  } finally {
    wallet?.dispose();
    root.wipePrivateData();
  }
});

test("the real wallet prefers the private copy of a master loaded watch-only first", async () => {
  await secp256k1Ready;
  const root = walletVectorRoot();
  let watchOnly;
  let wallet;
  try {
    watchOnly = root.neutered();
    assert.equal(watchOnly.hasPrivateKey, false, "fixture: the first copy is watch-only");
    const app = await loadWalletFactSlice([{ node: watchOnly }, { node: root }]);
    wallet = app.hodlPsbtSignerAuditWallet([]);
    assert.ok(wallet);
    assert.deepEqual(wallet.fingerprints, [WALLET_VECTOR_FINGERPRINT]);
    const fixture = WALLET_FIXTURES.p2wpkh;
    assert.equal(
      wallet.deriveScript(fixture.fingerprint, fixture.path, walletOutputFacts(fixture)),
      fixture.scriptPubKey,
      "the private copy can cross the path's hardened steps",
    );
  } finally {
    wallet?.dispose();
    watchOnly?.wipePrivateData();
    root.wipePrivateData();
  }
});

test("the real wallet treats two byte-identical depth-0 roots as one root", async () => {
  await secp256k1Ready;
  const first = walletVectorRoot();
  const second = walletVectorRoot();
  let wallet;
  try {
    const app = await loadWalletFactSlice([{ node: first }, { node: second }]);
    wallet = app.hodlPsbtSignerAuditWallet([]);
    assert.ok(wallet);
    assert.deepEqual(wallet.fingerprints, [WALLET_VECTOR_FINGERPRINT]);
    const fixture = WALLET_FIXTURES.p2wpkh;
    assert.equal(
      wallet.deriveScript(fixture.fingerprint, fixture.path, walletOutputFacts(fixture)),
      fixture.scriptPubKey,
      "loading the same master twice does not make its change unverifiable",
    );
  } finally {
    wallet?.dispose();
    first.wipePrivateData();
    second.wipePrivateData();
  }
});

test("the real wallet refuses to choose between different roots with one fingerprint", async () => {
  const first = walletVectorRoot();
  const second = HDKey.fromMasterSeed(new Uint8Array(32).fill(7));
  try {
    assert.notDeepEqual(
      [...first.publicKey, ...first.chainCode],
      [...second.publicKey, ...second.chainCode],
      "fixture: these are different roots",
    );
    // Simulate the 32-bit collision without a brute-force search: every other
    // root fact, including the public key and chain code, remains genuine.
    const collision = {
      get depth() { return second.depth; },
      get fingerprint() { return first.fingerprint; },
      get publicKey() { return second.publicKey; },
      get chainCode() { return second.chainCode; },
      get hasPrivateKey() { return second.hasPrivateKey; },
      deriveChild(index) { return second.deriveChild(index); },
    };
    const app = await loadWalletFactSlice([{ node: first }, { node: collision }]);
    const wallet = app.hodlPsbtSignerAuditWallet([]);
    assert.ok(wallet);
    assert.deepEqual(wallet.fingerprints, [WALLET_VECTOR_FINGERPRINT]);
    assert.equal(
      wallet.deriveScript(
        WALLET_VECTOR_FINGERPRINT,
        WALLET_FIXTURES.p2wpkh.path,
        walletOutputFacts(WALLET_FIXTURES.p2wpkh),
      ),
      null,
      "a 32-bit fingerprint cannot disambiguate different roots",
    );
    wallet.dispose();
  } finally {
    first.wipePrivateData();
    second.wipePrivateData();
  }
});

test("the real wallet and signer engine verify vector change and reject a forged script", async () => {
  await secp256k1Ready;
  const root = walletVectorRoot();
  try {
    const app = await loadWalletFactSlice([{ node: root }]);
    const wallet = app.hodlPsbtSignerAuditWallet([]);
    assert.ok(wallet);
    const fixture = WALLET_FIXTURES.p2wpkh;
    const otherScript = wallet.deriveScript(
      fixture.fingerprint,
      WALLET_FIXTURES.p2wpkhOther.path,
      walletOutputFacts(WALLET_FIXTURES.p2wpkhOther),
    );
    assert.equal(otherScript, WALLET_FIXTURES.p2wpkhOther.scriptPubKey);
    assert.notEqual(otherScript, fixture.scriptPubKey);

    const verifiedDoc = walletChangeDoc(fixture);
    const verified = hodlAuditSigner(verifiedDoc, verifiedDoc, { wallet });
    assert.deepEqual(verified.findings.map((finding) => [finding.code, finding.severity]), [
      ["CHANGE_VERIFIED", "info"],
    ]);
    assert.equal(verified.findings[0].evidence.fingerprint, fixture.fingerprint);
    assert.equal(verified.checks.changeOutputs, "verified");
    assert.equal(verified.verdict, "pass");

    const forgedDoc = walletChangeDoc(fixture, otherScript);
    const forged = hodlAuditSigner(forgedDoc, forgedDoc, { wallet });
    assert.deepEqual(forged.findings.map((finding) => [finding.code, finding.severity]), [
      ["CHANGE_NOT_FROM_WALLET", "critical"],
    ]);
    assert.equal(forged.findings[0].evidence.scriptPubKey, otherScript);
    assert.equal(forged.checks.changeOutputs, "not_from_wallet");
    assert.equal(forged.verdict, "fail");
  } finally {
    root.wipePrivateData();
  }
});

test("1000 outputs repeating one genuine path do one leaf's EC work without exhaustion", async () => {
  await secp256k1Ready;
  const root = walletVectorRoot();
  const spy = walletWipeSpy(root);
  let wallet;
  try {
    let candidateScripts = 0;
    const app = await loadWalletFactSlice([{ node: spy.root }], {
      p2trKeyScript: (key) => {
        candidateScripts += 1;
        return p2trKeyScript(key);
      },
    });
    wallet = app.hodlPsbtSignerAuditWallet([]);
    assert.ok(wallet);
    const fixture = WALLET_FIXTURES.p2wpkh;
    const doc = walletChangeDoc(fixture);
    const record = doc.outputs[1][0];
    doc.tx.outputs = Array.from({ length: 1000 }, () => ({ value: 40000, scriptPubKey: fixture.scriptPubKey }));
    doc.outputs = Array.from({ length: 1000 }, () => [structuredClone(record)]);

    const report = hodlAuditSigner(doc, doc, { wallet });
    assert.equal(report.findings.length, 1000);
    assert.ok(report.findings.every((finding) => finding.code === "CHANGE_VERIFIED" && finding.severity === "info"));
    assert.equal(report.checks.changeOutputs, "verified");
    assert.equal(report.verdict, "pass");
    assert.equal(candidateScripts, 1, "only the first record builds the leaf's candidate scripts");
    assert.equal(spy.children.length, 5, "the path itself is derived once");
  } finally {
    wallet?.dispose();
    root.wipePrivateData();
  }
});

test("the real wallet cache enforces the 2000-unit budget across 4093 outputs", async () => {
  await secp256k1Ready;
  const root = walletVectorRoot();
  const spy = walletWipeSpy(root);
  let wallet;
  try {
    // Independently construct the expected BIP-84 scripts with Node's hashes.
    const genuine = [];
    const branch = root.derive("m/84'/0'/0'/1");
    try {
      for (let index = 0; index < 4093; index++) {
        const node = branch.deriveChild(index);
        try {
          const publicKey = Buffer.from(node.publicKey);
          genuine.push({
            index,
            fingerprint: WALLET_VECTOR_FINGERPRINT,
            path: `m/84'/0'/0'/1/${index}`,
            publicKey: publicKey.toString("hex"),
            scriptPubKey: "0014" + walletNodeHash160(publicKey).toString("hex"),
          });
        } finally {
          node.wipePrivateData();
        }
      }
    } finally {
      branch.wipePrivateData();
    }

    // The forged output uses the next, uncached leaf: its path and pubkey
    // are genuine wallet facts, and only its transaction script is forged.
    const forged = { ...genuine.pop(), scriptPubKey: "0014" + "00".repeat(20) };
    assert.equal(genuine.length, 4092, "fixture: 4092 genuine outputs precede the forged one");
    const doc = walletChangeDoc(WALLET_FIXTURES.p2wpkh);
    doc.tx.outputs = [{ value: 100000, scriptPubKey: SCRIPT }];
    doc.outputs = [[]];
    for (const fixture of [...genuine, forged]) {
      doc.tx.outputs.push({ value: 40000, scriptPubKey: fixture.scriptPubKey });
      const indexHex = [0, 8, 16, 24]
        .map((shift) => ((fixture.index >>> shift) & 0xff).toString(16).padStart(2, "0"))
        .join("");
      doc.outputs.push([{
        key: "02" + fixture.publicKey,
        value: walletDerivationValue(fixture.fingerprint, 1).slice(0, -8) + indexHex,
        name: "PSBT_OUT_BIP32_DERIVATION",
        decoded: {
          pubkey: fixture.publicKey,
          fingerprint: fixture.fingerprint,
          path: fixture.path,
        },
      }]);
    }

    const app = await loadWalletFactSlice([{ node: spy.root }]);
    wallet = app.hodlPsbtSignerAuditWallet([]);
    assert.ok(wallet);
    const report = hodlAuditSigner(doc, doc, { wallet });
    const forgedFinding = report.findings.filter((finding) =>
      finding.code.startsWith("CHANGE_") && finding.evidence?.index === 4093
    );
    assert.deepEqual(forgedFinding.map((finding) => [finding.code, finding.severity]), [
      ["CHANGE_UNVERIFIED", "critical"],
    ]);
    assert.deepEqual(forgedFinding[0].evidence, {
      index: 4093,
      scriptPubKey: forged.scriptPubKey,
      fingerprint: WALLET_VECTOR_FINGERPRINT,
      reason: "exhausted",
      exhausted: true,
    });

    // The first call costs seven units and each later new leaf three, so 665
    // outputs consume 1999 units and the next new leaf cannot start.
    const verified = report.findings.filter((finding) => finding.code === "CHANGE_VERIFIED");
    assert.equal(verified.length, 665, "only the outputs covered by the budget verify");
    assert.ok(verified.every((finding) => finding.severity === "info"));
    assert.deepEqual(
      verified.map((finding) => finding.evidence.index).sort((a, b) => a - b),
      Array.from({ length: 665 }, (_, index) => index + 1),
    );
    const unverified = report.findings.filter((finding) => finding.code === "CHANGE_UNVERIFIED");
    assert.equal(unverified.length, 3428, "every later output is unverified");
    assert.ok(unverified.every((finding) => finding.severity === "critical" && finding.evidence?.exhausted === true));
    assert.equal(unverified.filter((finding) => finding.severity === "warning").length, 0);
    assert.equal(report.checks.changeOutputs, "unverified");
    assert.equal(report.verdict, "fail");
    assert.ok(spy.children.length > 0, "fixture: the wallet derived its change nodes");
    assert.equal(spy.children.length, 669, "the budget stops every later derivation");

    assert.ok(spy.children.every((child) => child.wipes === 0), "cached nodes live until dispose");
    wallet.dispose();
    assert.ok(spy.children.every((child) => child.wipes === 1), "dispose wipes every cached node once");
    const wipes = spy.children.map((child) => child.wipes);
    wallet.dispose();
    assert.deepEqual(spy.children.map((child) => child.wipes), wipes, "a second dispose is a no-op");
    assert.equal(spy.root.wipes, 0, "dispose does not wipe the caller-owned root");
  } finally {
    wallet?.dispose?.();
    root.wipePrivateData();
  }
});

test("#1670 round 22 60,000 identical own records derive and hash once", async () => {
  await secp256k1Ready;
  const root = walletVectorRoot();
  let wallet;
  try {
    const fixture = WALLET_FIXTURES.p2wpkh;
    const publicKey = Buffer.from(fixture.publicKey, "hex");
    // The key push plus 8,966 one-byte opcodes is a 9,000-byte script.
    const witnessScript = Buffer.concat([
      Buffer.from([0x21]),
      publicKey,
      Buffer.alloc(9000 - 34, 0x51),
    ]);
    const scriptPubKey = "0020" + createHash("sha256").update(witnessScript).digest("hex");
    let declaredHashes = 0;
    const app = await loadWalletFactSlice([{ node: root }], {
      hodlSha256: (bytes) => {
        if (bytes.length === witnessScript.length) declaredHashes += 1;
        return sha256(bytes);
      },
    });
    wallet = app.hodlPsbtSignerAuditWallet([]);
    assert.ok(wallet);
    const deriveScript = wallet.deriveScript;
    let calls = 0;
    wallet.deriveScript = (...args) => {
      calls += 1;
      return deriveScript(...args);
    };

    const doc = walletChangeDoc(fixture, scriptPubKey);
    const record = doc.outputs[1][0];
    doc.outputs[1] = Array.from({ length: 60000 }, () => record);
    doc.outputs[1].push({
      key: "01",
      value: witnessScript.toString("hex"),
      name: "PSBT_OUT_WITNESS_SCRIPT",
    });
    const report = hodlAuditSigner(doc, doc, { wallet });
    assert.equal(calls, 1, "identical records share the first record's result");
    assert.equal(declaredHashes, 1, "the declared witness script is hashed once");
    assert.deepEqual(report.findings.map((finding) => [finding.code, finding.severity]), [
      ["CHANGE_UNCHECKED_SCRIPT", "critical"],
    ]);
    assert.equal(report.verdict, "fail");
  } finally {
    wallet?.dispose();
    root.wipePrivateData();
  }
});

test("#1670 round 22 distinct record keys exhaust the per-call budget critically", async () => {
  await secp256k1Ready;
  const root = walletVectorRoot();
  let wallet;
  try {
    const fixture = WALLET_FIXTURES.p2wpkh;
    const app = await loadWalletFactSlice([{ node: root }]);
    wallet = app.hodlPsbtSignerAuditWallet([]);
    assert.ok(wallet);
    const deriveScript = wallet.deriveScript;
    let calls = 0;
    wallet.deriveScript = (...args) => {
      calls += 1;
      return deriveScript(...args);
    };

    const doc = walletChangeDoc(fixture);
    doc.outputs[1] = Array.from({ length: 3000 }, (_, index) => {
      const pubkey = index === 0 ? fixture.publicKey : "02" + index.toString(16).padStart(64, "0");
      return {
        key: "06" + pubkey,
        value: walletDerivationValue(fixture.fingerprint, 1),
        name: "PSBT_OUT_BIP32_DERIVATION",
        decoded: { pubkey, fingerprint: fixture.fingerprint, path: fixture.path },
      };
    });
    assert.equal(new Set(doc.outputs[1].map((record) => record.decoded.pubkey)).size, 3000, "fixture: every record key is distinct");

    const report = hodlAuditSigner(doc, doc, { wallet });
    assert.ok(calls > 0 && calls <= 2000, `the budget stopped wallet calls at ${calls}`);
    assert.deepEqual(report.findings.map((finding) => [finding.code, finding.severity]), [
      ["CHANGE_UNVERIFIED", "critical"],
    ]);
    assert.equal(report.findings[0].evidence.reason, "exhausted");
    assert.equal(report.findings[0].evidence.exhausted, true);
    assert.equal(report.findings.some((finding) => finding.code === "CHANGE_VERIFIED"), false);
    assert.equal(report.findings.some((finding) => finding.severity === "warning"), false);
    assert.equal(report.checks.changeOutputs, "unverified");
    assert.equal(report.verdict, "fail");
  } finally {
    wallet?.dispose();
    root.wipePrivateData();
  }
});

test("#1670 round 22 non-P2WSH/P2SH mismatches skip declared-script hashing", async () => {
  await secp256k1Ready;
  const root = walletVectorRoot();
  let wallet;
  try {
    let shaCalls = 0;
    let hash160Calls = 0;
    const app = await loadWalletFactSlice([{ node: root }], {
      hodlSha256: (bytes) => {
        shaCalls += 1;
        return sha256(bytes);
      },
      hodlHash160: (bytes) => {
        hash160Calls += 1;
        return hash160(bytes);
      },
    });
    wallet = app.hodlPsbtSignerAuditWallet([]);
    assert.ok(wallet);
    const fixture = WALLET_FIXTURES.p2wpkh;
    assert.equal(
      wallet.deriveScript(fixture.fingerprint, fixture.path, walletOutputFacts(fixture)),
      fixture.scriptPubKey,
    );
    shaCalls = 0;
    hash160Calls = 0;
    const declared = "21" + fixture.publicKey + "ac" + "51".repeat(10000);
    for (const [scriptPubKey, expected] of [
      ["0014" + "00".repeat(20), fixture.scriptPubKey],
      ["76a914" + "00".repeat(20) + "88ac", fixture.scriptPubKey],
      ["5120" + "00".repeat(32), { uncheckedScript: true }],
    ]) {
      assert.deepEqual(wallet.deriveScript(fixture.fingerprint, fixture.path, walletOutputFacts(fixture, {
        scriptPubKey,
        witnessScript: declared,
        redeemScript: declared,
      })), expected);
    }
    assert.equal(shaCalls, 0, "a non-P2WSH output never hashes the witness declaration");
    assert.equal(hash160Calls, 0, "a non-P2SH output never hashes the redeem declaration");
  } finally {
    wallet?.dispose();
    root.wipePrivateData();
  }
});

test("#1670 round 23 over-limit declared scripts are never hashed; round 28 reports them unmatched", async () => {
  await secp256k1Ready;
  const root = walletVectorRoot();
  let wallet;
  try {
    const fixture = WALLET_FIXTURES.p2wpkh;
    const publicKey = Buffer.from(fixture.publicKey, "hex");
    let witnessHashes = 0;
    let redeemHashes = 0;
    const app = await loadWalletFactSlice([{ node: root }], {
      hodlSha256: (bytes) => {
        if (bytes.length === 10001) witnessHashes += 1;
        return sha256(bytes);
      },
      hodlHash160: (bytes) => {
        if (bytes.length === 521) redeemHashes += 1;
        return hash160(bytes);
      },
    });
    wallet = app.hodlPsbtSignerAuditWallet([]);
    assert.ok(wallet);
    const scriptWithKey = (size) => {
      const script = Buffer.concat([
        Buffer.from([0x21]),
        publicKey,
        Buffer.alloc(size - 34, 0x51),
      ]);
      assert.equal(script.length, size, "fixture: the declaration has its intended size");
      return script;
    };
    const witnessScript = scriptWithKey(10001);
    const redeemScript = scriptWithKey(521);

    for (const [label, script, scriptPubKey, key, name] of [
      [
        "10,001-byte witness script",
        witnessScript,
        "0020" + createHash("sha256").update(witnessScript).digest("hex"),
        "01",
        "PSBT_OUT_WITNESS_SCRIPT",
      ],
      [
        "521-byte redeem script",
        redeemScript,
        "a914" + walletNodeHash160(redeemScript).toString("hex") + "87",
        "00",
        "PSBT_OUT_REDEEM_SCRIPT",
      ],
    ]) {
      const doc = walletChangeDoc(fixture, scriptPubKey);
      doc.outputs[1].push({ key, value: script.toString("hex"), name });
      const report = hodlAuditSigner(doc, doc, { wallet });
      assert.deepEqual(report.findings.map((finding) => [finding.code, finding.severity]), [
        ["CHANGE_SCRIPT_UNMATCHED", "critical"],
      ], label);
      assert.equal(report.checks.changeOutputs, "others_may_spend", label);
      assert.equal(report.verdict, "fail", label);
    }
    assert.equal(witnessHashes, 0, "the oversized witness declaration is never hashed");
    assert.equal(redeemHashes, 0, "the oversized redeem declaration is never hashed");
  } finally {
    wallet?.dispose();
    root.wipePrivateData();
  }
});

test("#1670 round 23 distinct records share one declared-script hash", async () => {
  await secp256k1Ready;
  const root = walletVectorRoot();
  let wallet;
  try {
    const fixture = WALLET_FIXTURES.p2wpkh;
    const publicKey = Buffer.from(fixture.publicKey, "hex");
    const witnessScript = Buffer.concat([
      Buffer.from([0x21]),
      publicKey,
      Buffer.alloc(9000 - 34, 0x51),
    ]);
    assert.equal(witnessScript.length, 9000, "fixture: the witness script is within BIP-141's limit");
    const scriptPubKey = "0020" + createHash("sha256").update(witnessScript).digest("hex");
    let declaredHashes = 0;
    const app = await loadWalletFactSlice([{ node: root }], {
      hodlSha256: (bytes) => {
        if (bytes.length === witnessScript.length) declaredHashes += 1;
        return sha256(bytes);
      },
    });
    wallet = app.hodlPsbtSignerAuditWallet([]);
    assert.ok(wallet);
    const deriveScript = wallet.deriveScript;
    let calls = 0;
    wallet.deriveScript = (...args) => {
      calls += 1;
      return deriveScript(...args);
    };

    const doc = walletChangeDoc(fixture, scriptPubKey);
    const record = doc.outputs[1][0];
    doc.outputs[1] = Array.from({ length: 1500 }, (_, index) => {
      const item = structuredClone(record);
      if (index > 0) {
        item.decoded.pubkey = "02" + index.toString(16).padStart(64, "0");
        item.key = "02" + item.decoded.pubkey;
      }
      return item;
    });
    assert.equal(
      new Set(doc.outputs[1].map((item) => item.decoded.pubkey)).size,
      1500,
      "fixture: every record key is distinct",
    );
    doc.outputs[1].push({
      key: "01",
      value: witnessScript.toString("hex"),
      name: "PSBT_OUT_WITNESS_SCRIPT",
    });

    const report = hodlAuditSigner(doc, doc, { wallet });
    assert.equal(calls, 1500, "record dedupe does not collapse distinct keys");
    assert.equal(declaredHashes, 1, "the shared declaration is hash-verified once");
    assert.deepEqual(report.findings.map((finding) => [finding.code, finding.severity]), [
      ["CHANGE_UNCHECKED_SCRIPT", "critical"],
    ]);
    assert.equal(report.checks.changeOutputs, "others_may_spend");
    assert.equal(report.verdict, "fail");
  } finally {
    wallet?.dispose();
    root.wipePrivateData();
  }
});

test("a normal one-account PSBT stays within the derivation budget", async () => {
  await secp256k1Ready;
  const root = walletVectorRoot();
  const spy = walletWipeSpy(root);
  let wallet;
  try {
    const doc = walletChangeDoc(WALLET_FIXTURES.p2wpkh);
    doc.tx.outputs = [{ value: 100000, scriptPubKey: SCRIPT }];
    doc.outputs = [[]];
    for (let index = 0; index < 40; index++) {
      const path = `m/84'/0'/0'/1/${index}`;
      const node = root.derive(path);
      try {
        const publicKey = Buffer.from(node.publicKey);
        const scriptPubKey = "0014" + walletNodeHash160(publicKey).toString("hex");
        const indexHex = [0, 8, 16, 24]
          .map((shift) => ((index >>> shift) & 0xff).toString(16).padStart(2, "0"))
          .join("");
        doc.tx.outputs.push({ value: 40000, scriptPubKey });
        doc.outputs.push([{
          key: "02" + publicKey.toString("hex"),
          value: walletDerivationValue(WALLET_VECTOR_FINGERPRINT, 1).slice(0, -8) + indexHex,
          name: "PSBT_OUT_BIP32_DERIVATION",
          decoded: {
            pubkey: publicKey.toString("hex"),
            fingerprint: WALLET_VECTOR_FINGERPRINT,
            path,
          },
        }]);
      } finally {
        node.wipePrivateData();
      }
    }

    const app = await loadWalletFactSlice([{ node: spy.root }]);
    wallet = app.hodlPsbtSignerAuditWallet([]);
    assert.ok(wallet);
    const report = hodlAuditSigner(doc, doc, { wallet });
    const verified = report.findings.filter((finding) => finding.code === "CHANGE_VERIFIED");
    assert.equal(verified.length, 40);
    assert.ok(verified.every((finding) => finding.severity === "info"));
    assert.equal(report.findings.filter((finding) => finding.code === "CHANGE_UNVERIFIED").length, 0);
    assert.equal(report.checks.changeOutputs, "verified");
    assert.equal(report.verdict, "pass");
    assert.equal(spy.children.length, 44, "five shared steps plus one leaf per later output");
  } finally {
    wallet?.dispose();
    root.wipePrivateData();
  }
});

test("genuine outputs at distinct accounts refuse over-budget paths without partial derivations", async () => {
  await secp256k1Ready;
  const root = walletVectorRoot();
  const spy = walletWipeSpy(root);
  let wallet;
  try {
    const genuine = [];
    for (let account = 0; account < 665; account++) {
      const path = `m/84'/0'/${account}'/1/0`;
      const node = root.derive(path);
      try {
        const publicKey = Buffer.from(node.publicKey);
        genuine.push({
          account,
          path,
          publicKey: publicKey.toString("hex"),
          scriptPubKey: "0014" + walletNodeHash160(publicKey).toString("hex"),
        });
      } finally {
        node.wipePrivateData();
      }
    }

    const doc = walletChangeDoc(WALLET_FIXTURES.p2wpkh);
    doc.tx.outputs = [{ value: 100000, scriptPubKey: SCRIPT }];
    doc.outputs = [[]];
    doc.inputs[0] = [doc.inputs[0][0]];
    for (const fixture of genuine) {
      // Corroborate every account prefix so the test reaches deriveScript
      // rather than stopping at CHANGE_UNUSUAL_PATH.
      doc.inputs[0].push({
        key: "06" + fixture.publicKey,
        value: walletDerivationValue(WALLET_VECTOR_FINGERPRINT, 0),
        name: "PSBT_IN_BIP32_DERIVATION",
        decoded: {
          pubkey: fixture.publicKey,
          fingerprint: WALLET_VECTOR_FINGERPRINT,
          path: `m/84'/0'/${fixture.account}'/0/0`,
        },
      });
      doc.tx.outputs.push({ value: 40000, scriptPubKey: fixture.scriptPubKey });
      doc.outputs.push([{
        key: "02" + fixture.publicKey,
        value: walletDerivationValue(WALLET_VECTOR_FINGERPRINT, 1),
        name: "PSBT_OUT_BIP32_DERIVATION",
        decoded: {
          pubkey: fixture.publicKey,
          fingerprint: WALLET_VECTOR_FINGERPRINT,
          path: fixture.path,
        },
      }]);
    }

    const app = await loadWalletFactSlice([{ node: spy.root }]);
    wallet = app.hodlPsbtSignerAuditWallet([]);
    assert.ok(wallet);
    const report = hodlAuditSigner(doc, doc, { wallet });

    // The first call costs seven units and each later account five, so 399
    // outputs leave three units. Later calls cannot afford another account.
    const verified = report.findings.filter((finding) => finding.code === "CHANGE_VERIFIED");
    assert.equal(verified.length, 399);
    assert.ok(verified.every((finding) => finding.severity === "info"));
    assert.deepEqual(
      verified.map((finding) => finding.evidence.index).sort((a, b) => a - b),
      Array.from({ length: 399 }, (_, index) => index + 1),
    );
    assert.equal(report.findings.filter((finding) => finding.code === "CHANGE_UNUSUAL_PATH").length, 0);
    const unverified = report.findings.filter((finding) => finding.code === "CHANGE_UNVERIFIED");
    assert.equal(unverified.length, 266);
    assert.ok(unverified.every((finding) => finding.severity === "critical" && finding.evidence?.exhausted === true));
    assert.equal(report.checks.changeOutputs, "unverified");
    assert.equal(report.verdict, "fail");
    assert.equal(spy.children.length, 1199);

    // An over-budget call is still refused before its first derivation.
    const overBudget = WALLET_FIXTURES.p2pkh;
    assert.deepEqual(
      wallet.deriveScript(WALLET_VECTOR_FINGERPRINT, overBudget.path, walletOutputFacts(overBudget)),
      { exhausted: true },
    );
    assert.equal(spy.children.length, 1199, "an over-budget call derives no part of its path");

    // The later attempts consumed the remaining call units. Even a memoized
    // leaf now fails closed without doing more EC work.
    const first = genuine[0];
    assert.deepEqual(wallet.deriveScript(WALLET_VECTOR_FINGERPRINT, first.path, {
      scriptPubKey: first.scriptPubKey,
      pubkey: first.publicKey,
      redeemScript: null,
      tapInternalKey: null,
      hasTapTree: false,
    }), { exhausted: true });
    assert.equal(spy.children.length, 1199);
  } finally {
    wallet?.dispose();
    root.wipePrivateData();
  }
});

test("the real wallet refuses a 17-step path before calling deriveChild", async () => {
  await secp256k1Ready;
  const root = walletVectorRoot();
  const spy = walletWipeSpy(root);
  try {
    const app = await loadWalletFactSlice([{ node: spy.root }]);
    const wallet = app.hodlPsbtSignerAuditWallet([]);
    assert.ok(wallet);
    const fixture = WALLET_FIXTURES.p2wpkh;
    // The five-step vector path plus twelve steps is seventeen steps.
    const path = fixture.path + "/0".repeat(12);
    assert.equal(wallet.deriveScript(fixture.fingerprint, path, walletOutputFacts(fixture)), null);
    assert.equal(spy.children.length, 0, "the over-long path must not derive even its first step");
  } finally {
    root.wipePrivateData();
  }
});


