// Reusing one Key Station key for more than one co-signer is only valid with
// a derivation path appended after the extended key (xpub…/1): the descriptor
// derives each co-signer's public keys through that path, so the same account
// key stays one co-signer per distinct path and identical paths still clash.
// Run with: npm test
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { HDKey } from "@scure/bip32";
import { mnemonicToSeedSync } from "@scure/bip39";
import { hex as hodlHex } from "@scure/base";
import { createBase58check } from "@scure/base";
import { sha256 } from "@noble/hashes/sha2.js";

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const app = readFileSync(join(root, "src/js/app.js"), "utf8");

function loadFunction(name) {
  const start = app.indexOf(`function ${name}(`);
  assert.ok(start >= 0, `missing ${name}`);
  let depth = 0;
  for (let i = app.indexOf("{", start); i < app.length; i++) {
    if (app[i] === "{") depth++;
    else if (app[i] === "}" && --depth === 0) return app.slice(start, i + 1);
  }
  throw new Error(`unterminated ${name}`);
}

function extract(startNeedle, endNeedle) {
  const start = app.indexOf(startNeedle);
  const end = app.indexOf(endNeedle, start);
  assert.ok(start >= 0 && end > start, `missing ${startNeedle}`);
  return app.slice(start, end);
}

const codec = createBase58check(sha256);
const hodlBase58Check = { decode: codec.decode, encode: codec.encode };
const hodlExtendedKeyVersions = {
  mainnet: {
    x: { pub: 0x0488b21e, prv: 0x0488ade4, pubName: "xpub", prvName: "xprv" },
    y: { pub: 0x049d7cb2, prv: 0x049d7878, pubName: "ypub", prvName: "yprv" },
    z: { pub: 0x04b24746, prv: 0x04b2430c, pubName: "zpub", prvName: "zprv" },
  },
  testnet: {
    x: { pub: 0x043587cf, prv: 0x04358394, pubName: "tpub", prvName: "tprv" },
    y: { pub: 0x044a5262, prv: 0x044a4e28, pubName: "upub", prvName: "uprv" },
    z: { pub: 0x045f1cf6, prv: 0x045f18bc, pubName: "vpub", prvName: "vprv" },
  },
};
const hodlExtendedKeyPrefixTable = [];
for (const [network, families] of Object.entries(hodlExtendedKeyVersions)) for (const [family, entry] of Object.entries(families)) {
  hodlExtendedKeyPrefixTable.push({ network, family, scope: "singlesig", private: false, ver: entry.pub, name: entry.pubName });
  hodlExtendedKeyPrefixTable.push({ network, family, scope: "singlesig", private: true, ver: entry.prv, name: entry.prvName });
}
const hodlReversionExtendedKey = new Function("hodlBase58Check", `${loadFunction("hodlReversionExtendedKey")}; return hodlReversionExtendedKey;`)(hodlBase58Check);
const hodlReadExtendedKeyVersion = new Function("hodlBase58Check", `${loadFunction("hodlReadExtendedKeyVersion")}; return hodlReadExtendedKeyVersion;`)(hodlBase58Check);
const hodlParseExtendedKey = new Function("hodlBase58Check", "hodlReadExtendedKeyVersion", "hodlReversionExtendedKey", "hodlExtendedKeyPrefixTable", "hodlHDKey", "hodlExtendedKeyVersions", `${loadFunction("hodlNodeHasPrivateKey")}; let hodlParseExtendedKey; ${extract("hodlParseExtendedKey = function(value)", "function hodlAccountExportFamily")}; return hodlParseExtendedKey;`)(hodlBase58Check, hodlReadExtendedKeyVersion, hodlReversionExtendedKey, hodlExtendedKeyPrefixTable, HDKey, hodlExtendedKeyVersions);
const hodlNormalizeOriginPath = new Function(`${loadFunction("hodlNormalizeOriginPath")}; return hodlNormalizeOriginPath;`)();
// The parser throws app errors (hodlError) for the shapes it refuses: the
// English message, as the app shows it before translation.
const hodlError = (key) => new Error(key);
const hodlParseKeyOrigin = new Function("hodlNormalizeOriginPath", "hodlError", `${loadFunction("hodlParseKeyOrigin")}; return hodlParseKeyOrigin;`)(hodlNormalizeOriginPath, hodlError);
const hodlStripDescriptorChecksum = new Function(`${loadFunction("hodlStripDescriptorChecksum")}; return hodlStripDescriptorChecksum;`)();
const hodlDescriptorKeyExpressions = new Function("hodlStripDescriptorChecksum", `${loadFunction("hodlDescriptorKeyExpressions")}; return hodlDescriptorKeyExpressions;`)(hodlStripDescriptorChecksum);
const hodlParseMultisigCosigner = new Function("hodlParseKeyOrigin", "hodlParseExtendedKey", "hodlDescriptorKeyExpressions", `${loadFunction("hodlParseMultisigCosigner")}; return hodlParseMultisigCosigner;`)(hodlParseKeyOrigin, hodlParseExtendedKey, hodlDescriptorKeyExpressions);
const hodlNetworkFamily = new Function(`${loadFunction("hodlNetworkFamily")}; return hodlNetworkFamily;`)();
const hodlSerializeExtendedKey = new Function("hodlReversionExtendedKey", "hodlExtendedKeyVersions", "hodlNetworkFamily", `${loadFunction("hodlSerializeExtendedKey")}; return hodlSerializeExtendedKey;`)(hodlReversionExtendedKey, hodlExtendedKeyVersions, hodlNetworkFamily);
const hodlMultisigKeyToken = new Function("hodlSerializeExtendedKey", `${loadFunction("hodlMultisigKeyToken")}; return hodlMultisigKeyToken;`)(hodlSerializeExtendedKey);
const hodlMsigDerivedNode = new Function(`${loadFunction("hodlMsigDerivedNode")}; return hodlMsigDerivedNode;`)();

// BIP39 "abandon" x11 + "about"; master fingerprint 73c5da0a.
const seed = mnemonicToSeedSync("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about");
const node = HDKey.fromMasterSeed(seed).derive("m/48'/0'/0'/2'");
const EXPORT = `[73c5da0a/48h/0h/0h/2h]${node.publicExtendedKey}`;
const bip45Node = HDKey.fromMasterSeed(seed).derive("m/45'");
const BIP45_EXPORT = `[73c5da0a/45h]${bip45Node.publicExtendedKey}`;

test("a plain co-signer export carries no derivation path", () => {
  const parsed = hodlParseMultisigCosigner(EXPORT);
  assert.equal(parsed.derivationPath, "");
  assert.equal(hodlMultisigKeyToken(parsed, "mainnet"), EXPORT);
});

test("a path after the extended key parses and lands in the descriptor token", () => {
  const parsed = hodlParseMultisigCosigner(`${EXPORT}/1`);
  assert.equal(parsed.derivationPath, "1");
  assert.equal(parsed.origin.fingerprint, "73c5da0a");
  assert.equal(parsed.origin.path, "48h/0h/0h/2h");
  assert.equal(hodlMultisigKeyToken(parsed, "mainnet"), `${EXPORT}/1`);
  const deeper = hodlParseMultisigCosigner(`${EXPORT}/0/2`);
  assert.equal(deeper.derivationPath, "0/2");
  assert.equal(hodlMultisigKeyToken(deeper, "mainnet"), `${EXPORT}/0/2`);
});

test("a pasted descriptor key tail is a branch wildcard, not a co-signer path", () => {
  assert.equal(hodlParseMultisigCosigner(`${EXPORT}/0/*`).derivationPath, "");
  assert.equal(hodlParseMultisigCosigner(`${EXPORT}/0/*`).branch, 0);
  assert.equal(hodlParseMultisigCosigner(`${EXPORT}/<0;1>/*`).derivationPath, "");
  assert.deepEqual(hodlParseMultisigCosigner(`${EXPORT}/<0;1>/*`).branches, [0, 1]);
  // A wildcard path is read the way the descriptor importer reads it: the last
  // plain step ahead of the wildcard is the branch, and only the steps before
  // it are the signer's fixed path — so /1/0/* is branch 0 below /1, not a
  // fixed /1/0 with the form's own branch added underneath.
  assert.equal(hodlParseMultisigCosigner(`${EXPORT}/1/0/*`).derivationPath, "1");
  assert.equal(hodlParseMultisigCosigner(`${EXPORT}/1/0/*`).branch, 0);
  assert.equal(hodlParseMultisigCosigner(`${EXPORT}/0/0/20/*`).derivationPath, "0/0");
  assert.equal(hodlParseMultisigCosigner(`${EXPORT}/0/0/20/*`).branch, 20);
});

test("hardened or out-of-range path steps are rejected with a clear error", () => {
  assert.throws(() => hodlParseMultisigCosigner(`${EXPORT}/1'`), /must be unhardened/);
  assert.throws(() => hodlParseMultisigCosigner(`${EXPORT}/1h`), /must be unhardened/);
  assert.throws(() => hodlParseMultisigCosigner(`${EXPORT}/2147483648`), /out of range/);
});

test("the derived co-signer node follows the appended path", () => {
  const parsed = hodlParseMultisigCosigner(`${EXPORT}/1`);
  assert.equal(hodlHex.encode(hodlMsigDerivedNode(parsed).publicKey), hodlHex.encode(node.derive("m/1").publicKey));
  assert.equal(hodlHex.encode(hodlMsigDerivedNode(hodlParseMultisigCosigner(EXPORT)).publicKey), hodlHex.encode(node.publicKey));
});

test("a manually appended BIP45 child path is not mistaken for descriptor decoration", () => {
  const parsed = hodlParseMultisigCosigner(`${BIP45_EXPORT}/5`);
  assert.equal(parsed.derivationPath, "5");
  assert.equal(hodlMultisigKeyToken(parsed, "mainnet"), `${BIP45_EXPORT}/5`);
  assert.equal(hodlHex.encode(hodlMsigDerivedNode(parsed).publicKey), hodlHex.encode(bip45Node.derive("m/5").publicKey));
});

test("BIP45 public steps compose independently with cosigner, branch and index", () => {
  const publicStep = hodlParseMultisigCosigner(`${BIP45_EXPORT}/0/0/20/*`);
  assert.equal(
    hodlHex.encode(hodlMsigDerivedNode(publicStep).derive("m/0/20/0").publicKey),
    hodlHex.encode(bip45Node.derive("m/0/0/20/0").publicKey),
  );
  const deeper = hodlParseMultisigCosigner(`${BIP45_EXPORT}/7/0/1/*`);
  assert.equal(
    hodlHex.encode(hodlMsigDerivedNode(deeper).derive("m/0/1/0").publicKey),
    hodlHex.encode(bip45Node.derive("m/7/0/1/0").publicKey),
  );
});

test("BIP45 auto-detection requires a depth-1 purpose origin", () => {
  const cosignerNode = HDKey.fromMasterSeed(seed).derive("m/45'/2");
  const parsed = hodlParseMultisigCosigner(`[73c5da0a/45h/2]${cosignerNode.publicExtendedKey}/7/0/1/*`);
  assert.equal(parsed.derivationPath, "7/0");
  assert.equal(parsed.branch, 1);
  assert.equal(
    hodlHex.encode(hodlMsigDerivedNode(parsed).publicKey),
    hodlHex.encode(cosignerNode.derive("m/7/0").publicKey),
  );
  const purpose = hodlParseKeyOrigin(`${BIP45_EXPORT}/0/0/*`);
  assert.equal(purpose.derivationPath, "");
  assert.equal(purpose.branch, 0);
});

test("a depth-2 45h origin accepts a Custom multipath export", () => {
  const sessionNode = HDKey.fromMasterSeed(seed).derive("m/45'/0");
  const parsed = hodlParseMultisigCosigner(`[73c5da0a/45h/0]${sessionNode.publicExtendedKey}/<0;1>/*`);
  assert.equal(parsed.derivationPath, "");
  assert.deepEqual(parsed.branches, [0, 1]);
});

test("a descriptor key expression refuses an origin prefix that was not read", () => {
  for (const text of [
    `wsh([4ba43603/48h/0h/9h/2h ]${node.publicExtendedKey}/<0;1>/*)`,
    `sh(wpkh([4ba4360/45h]${bip45Node.publicExtendedKey}/0/0/*))`,
  ]) {
    assert.throws(
      () => hodlParseMultisigCosigner(text),
      /Part of this descriptor's key expression could not be read\./,
      text,
    );
  }
  const parsed = hodlParseMultisigCosigner(`wsh([73c5da0a/48h/0h/0h/2h]${node.publicExtendedKey}/<0;1>/*)`);
  assert.equal(parsed.origin.fingerprint, "73c5da0a");
  assert.equal(parsed.origin.path, "48h/0h/0h/2h");
  assert.deepEqual(parsed.branches, [0, 1]);
});

// Red-team sweep of 0eed735: the co-signer field dropped ANY first step after
// a BIP45 origin, so /3/0/*, Copay's /2147483647/0/* and /0h/0/* all derived
// cosigner 0's addresses while the field showed the key as valid. The import
// panel already refused these shapes (issue #389); the field now matches.
test("a BIP45 key in the field keeps only plain cosigner 0 ahead of its branch", () => {
  assert.equal(hodlParseMultisigCosigner(`${BIP45_EXPORT}/0/0/*`).derivationPath, "");
  assert.equal(hodlParseMultisigCosigner(`${BIP45_EXPORT}/0/<0;1>/*`).derivationPath, "");
  // A step ahead of cosigner 0 is a public child step (the importer agrees).
  const publicStep = hodlParseMultisigCosigner(`${BIP45_EXPORT}/0/0/20/*`);
  assert.equal(publicStep.derivationPath, "0");
  assert.equal(publicStep.branch, 20);
  for (const tail of ["/3/0/*", "/2147483647/0/*", "/0h/0/*", "/0/*", "/0/3/1/*", "/7/00/0/*", "/1/<0;1>/*"]) {
    assert.throws(() => hodlParseMultisigCosigner(`${BIP45_EXPORT}${tail}`), /must have plain cosigner step 0 before its branch/, tail);
  }
});

test("a BIP45 wildcard tail refuses an empty step without rejecting public steps", () => {
  for (const tail of ["/7//0/0/*", "//0/0/*", "/0/0/*//", "/7/0/0/*/"]) {
    assert.throws(
      () => hodlParseMultisigCosigner(`${BIP45_EXPORT}${tail}`),
      /empty step \(\/\/\)/,
      tail,
    );
  }
  const publicStep = hodlParseMultisigCosigner(`${BIP45_EXPORT}/7/0/0/*`);
  assert.equal(publicStep.derivationPath, "7");
  assert.equal(publicStep.branch, 0);
});

test("a sole hardened step before the wildcard is refused, not dropped as the branch", () => {
  assert.throws(() => hodlParseMultisigCosigner(`${EXPORT}/0h/*`), /must be unhardened/);
  assert.throws(() => hodlParseMultisigCosigner(`${EXPORT}/1'/*`), /must be unhardened/);
  assert.equal(hodlParseMultisigCosigner(`${EXPORT}/1/*`).derivationPath, "", "an unhardened sole step is still the branch marker");
});

test("a trailing path is capped at 16 steps", () => {
  const steps = (n) => Array(n).fill("0").join("/");
  // With 16 steps ahead of the wildcard the 16th is the branch, so the fixed
  // path keeps the 15 steps before it; the cap itself is unchanged.
  assert.equal(hodlParseMultisigCosigner(`${EXPORT}/${steps(16)}/*`).derivationPath, steps(15));
  assert.equal(hodlParseMultisigCosigner(`${EXPORT}/${steps(16)}/*`).branch, 0);
  assert.throws(() => hodlParseMultisigCosigner(`${EXPORT}/${steps(17)}/*`), /at most 16 steps/);
});

// #1460 gate (Gemini, GLM): a multipath step without the wildcard names fixed
// keys, which this tool can't reproduce, so it is refused for every key, and a
// BIP45 /3/<0;1> can no longer slip past the cosigner rule.
test("a multipath step without the wildcard is refused, for BIP45 keys and others", () => {
  for (const pasted of [`${BIP45_EXPORT}/0/<0;1>`, `${BIP45_EXPORT}/3/<0;1>`, `${BIP45_EXPORT}/<0;1>`, `${EXPORT}/<0;1>`, `${EXPORT}/0/<0;1>`]) {
    assert.throws(() => hodlParseMultisigCosigner(pasted), /must be followed by the wildcard/, pasted);
  }
  assert.equal(hodlParseMultisigCosigner(`${BIP45_EXPORT}/0/<0;1>/*`).derivationPath, "");
  assert.equal(hodlParseMultisigCosigner(`${EXPORT}/<0;1>/*`).derivationPath, "");
});

// #1460 r4 gate (GLM): a repeated wildcard reached the path map and crashed
// with a TypeError; it is refused like any other misplaced wildcard.
test("a repeated wildcard is refused, not crashed on", () => {
  for (const tail of ["/*/*", "/0/*/*", "/<0;1>/*/*"]) {
    assert.throws(() => hodlParseMultisigCosigner(`${EXPORT}${tail}`), (error) => !(error instanceof TypeError) && /only allowed as the last trailing path step/.test(error.message), tail);
  }
  assert.throws(() => hodlParseMultisigCosigner(`${BIP45_EXPORT}/0/*/*`), (error) => !(error instanceof TypeError), "BIP45 too");
});

test("an out-of-range index in the trailing path is refused, not dropped", () => {
  for (const tail of ["/2147483648/*", "/<0;2147483648>/*", "/0/2147483648/*"]) {
    assert.throws(() => hodlParseMultisigCosigner(`${EXPORT}${tail}`), /out of range/, tail);
  }
  assert.equal(hodlParseMultisigCosigner(`${EXPORT}/2147483647/*`).derivationPath, "", "the top index is still a branch marker");
});

