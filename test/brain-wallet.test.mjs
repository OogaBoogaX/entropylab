// Brain-wallet passphrase normalization and SHA-256 compatibility.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = dirname(fileURLToPath(import.meta.url));
const app = readFileSync(join(root, "..", "src/js/app.js"), "utf8");
function hodlT(key, vars) {
  let text = key; // English-as-key
  if (vars) text = text.replace(/\{(\w+)\}/g, (_, n) => (vars[n] == null ? `{${n}}` : String(vars[n])));
  return text;
}
function hodlError(key, vars) {
  const err = new Error(hodlT(key, vars));
  err.hodlSpec = vars == null ? { key } : { key, vars };
  return err;
}

function loadSlice(name) {
  // Top-level declarations close at column zero. Braces in default
  // parameters (options = {}) must not be mistaken for the function body.
  const match = app.match(new RegExp(`^(?:async )?function ${name}\\([^]*?^}`, "m"));
  assert.ok(match, name);
  return match[0];
}

const hodlSha256 = (input) => new Uint8Array(createHash("sha256").update(input).digest());
const helpers = new Function(
  "hodlSha256",
  "TextEncoder",
  "hodlError",
  `${loadSlice("hodlBrainWalletPassphrase")};${loadSlice("hodlBrainWalletPrivateKey")};return { hodlBrainWalletPassphrase, hodlBrainWalletPrivateKey };`,
)(hodlSha256, TextEncoder, hodlError);

test("brain-wallet recovery hashes exact text by default", () => {
  const passphrase = " recovery phrase \t\n";
  const expected = createHash("sha256").update(passphrase, "utf8").digest("hex");
  assert.equal(Buffer.from(helpers.hodlBrainWalletPrivateKey(passphrase)).toString("hex"), expected);
  assert.equal(helpers.hodlBrainWalletPassphrase(passphrase), passphrase);
});

test("opt-in trimming removes boundary whitespace before hashing", () => {
  const passphrase = " \trecovery phrase\n ";
  const expected = createHash("sha256").update("recovery phrase", "utf8").digest("hex");
  assert.equal(Buffer.from(helpers.hodlBrainWalletPrivateKey(passphrase, true)).toString("hex"), expected);
  assert.equal(helpers.hodlBrainWalletPassphrase(passphrase, true), "recovery phrase");
});

test("exact mode accepts whitespace while trim mode rejects an empty result", () => {
  assert.equal(helpers.hodlBrainWalletPassphrase(" \t\n"), " \t\n");
  assert.throws(() => helpers.hodlBrainWalletPassphrase(" \t\n", true), /leaves an empty brain-wallet recovery passphrase/);
  assert.throws(() => helpers.hodlBrainWalletPassphrase(""), /Enter the brain-wallet recovery passphrase/);
});

test("the trim toggle invalidates the displayed result and re-syncs mirrors", () => {
  // Trimming changes the hashed bytes — a different wallet — so the handler
  // must retract the live result and re-run the cross-method sync, like the
  // sibling brain-wallet controls.
  const handler = app.match(/getElementById\("brain-wallet-trim"\)[\s\S]{0,600}?hodlInvalidateLiveKeyResult\(\)[\s\S]{0,200}?hodlGlobalSyncFromCurrentInput\(\)/);
  assert.ok(handler, "trim onchange invalidates and re-syncs");
});

const lab = new Function(
  "hodlSha256",
  "hodlHex",
  "hodlNote",
  `${loadSlice("hodlBrainLabEntropy")};return { hodlBrainLabEntropy };`,
)(hodlSha256, { encode: (bytes) => Buffer.from(bytes).toString("hex") }, (key, vars) => hodlT(key, vars));

test("brain-wallet lab hashes exact UTF-8 text as 256-bit BIP39 entropy", () => {
  const text = " recovery phrase \t\n";
  const expected = createHash("sha256").update(text, "utf8").digest("hex");
  const result = lab.hodlBrainLabEntropy(text);
  assert.equal(result.ok, true);
  assert.equal(Buffer.from(result.bytes).toString("hex"), expected);
  assert.equal(result.bits, 256);
  assert.equal(result.sourceBits, 256);
  assert.equal(result.method, "brain-lab");
  assert.equal(result.bytes.length, 32);
  assert.match(result.notes.join(" "), /24 words/);
  assert.match(result.warnings.join(" "), /entropy of this text, not the 24-word count/);
  assert.match(result.warnings.join(" "), /unsalted and fast/);
  assert.match(result.warnings.join(" "), /not a BIP39 passphrase/);
  assert.match(result.warnings.join(" "), /not a Bitcoin Core hdseed/);
  assert.match(result.warnings.join(" "), /not mean it is the same wallet/);
});

test("the lab note says when the hashed text was trimmed (audit #365)", () => {
  // The HD derive path hashes the passphrase after trimming when the trim
  // option is on, so the note must not claim the exact text was hashed.
  const exact = lab.hodlBrainLabEntropy("phrase");
  assert.match(exact.notes.join(" "), /SHA-256 of the exact UTF-8 text/);
  const trimmed = lab.hodlBrainLabEntropy("phrase", true);
  assert.match(trimmed.notes.join(" "), /with boundary whitespace trimmed/);
  assert.doesNotMatch(trimmed.notes.join(" "), /exact UTF-8 text/);
  // The HD derive call passes the live trim flag through to the note.
  assert.match(app, /hodlBrainLabEntropy\(hodlBrainWalletPassphrase\(value, hodlBrainWalletTrimEnabled\(\)\), hodlBrainWalletTrimEnabled\(\)\)/);
});

test("brain-wallet lab rejects empty text and keeps private-key hashing separate", () => {
  assert.equal(lab.hodlBrainLabEntropy("").ok, false);
  const text = "correct horse battery staple";
  const labHex = Buffer.from(lab.hodlBrainLabEntropy(text).bytes).toString("hex");
  const scalarHex = Buffer.from(helpers.hodlBrainWalletPrivateKey(text)).toString("hex");
  assert.equal(labHex, scalarHex);
  assert.match(app, /kind === "brain" && hodlBrainWalletOutput\(\) === "hd"/);
  assert.match(app, /function hodlBrainWalletPrivateKey\(/);
  assert.match(app, /function hodlBrainLabEntropy\(/);
});

test("the brain-wallet HD output has no silent fingerprint or mnemonic preview path", () => {
  // It lives under Private key > Brain wallet rather than in its own mode, so the
  // two uses of the same digest are chosen explicitly instead of by tab.
  assert.match(app, /hodlKeyModes = \["dice", "cards", "hex", "seed", "key"\]/);
  assert.doesNotMatch(app, /"brain-lab" \? "Brain wallet/);
  assert.doesNotMatch(app, /Brain wallet — lab/);
  assert.doesNotMatch(app, /id="brain-lab-details"/);
  assert.match(app, /id="brain-warning"/);
  assert.match(app, /name="bo" value="scalar"/);
  assert.match(app, /name="bo" value="hd"/);
  // The private-key mode never previews a fingerprint or mnemonic, which now
  // covers the HD brain output too.
  assert.match(app, /if \(hodlKeyMode === "key"\) \{\s*preview\.hidden = true;/);
  assert.match(app, /hodlTText\("([\w .-]*\{derive\}[\w .-]*)", \{ derive: hodlTText\("Derive Key"\) \}\)/);
  assert.match(app, /24 words appear only after \{derive\}/);
  assert.match(app, /hodlError\("Acknowledge the lab warning before deriving/);
  // Each output is acknowledged on its own, so one does not unlock the other.
  assert.match(app, /hodlBrainLabAck = \{ scalar: false, hd: false \}/);
  assert.match(app, /hodlBrainLabAck\[output\] = ack\.checked/);
  assert.doesNotMatch(loadSlice("hodlBrainLabEntropy"), /localStorage/);
});

test("a derived brain wallet does not outlive its acknowledgement or its output choice", () => {
  // Unticking "I understand" has to retract what it authorised. Without this the
  // warning can be revoked while the derived private key stays on screen and
  // stays revealable, which is the opposite of what the checkbox promises.
  // Switching output is the same failure wearing a different hat: the two
  // outputs build different wallets from the same text, so a result left over
  // from the other one is a wrong address waiting to be copied.
  const ack = app.slice(app.indexOf('let ack = document.getElementById("brain-lab-ack");'));
  const handler = ack.slice(0, ack.indexOf("};") + 2);
  assert.match(handler, /hodlBrainLabAck\[output\] = ack\.checked;\s*if \(!ack\.checked\) hodlRetractBrainWalletResults\(output\);\s*hodlInvalidateLiveKeyResult\(\);/);

  const radios = app.slice(app.indexOf(`document.querySelectorAll('input[name="bo"]')`));
  const bound = radios.slice(0, radios.indexOf("}));") + 4);
  assert.match(bound, /state\.brainWalletOutput = hodlBrainWalletOutput\(\);\s*hodlInvalidateLiveKeyResult\(\);/);

  // The retraction has to clear the rendered result and the reveal flag, not
  // merely hide the input.
  const invalidate = loadSlice("hodlInvalidateLiveKeyResult");
  assert.match(invalidate, /state\.result = null/);
  assert.match(invalidate, /state\.reveal = false/);
  assert.match(invalidate, /hodlWalletResult = null/);
  assert.match(invalidate, /hodlRevealPrivate = false/);
  assert.match(invalidate, /hodlOutEl\.innerHTML = ""/);

  // A revoked acknowledgement has to reach committed key tabs too: they
  // re-render their stored result without asking again, so every brain-derived
  // result carries a marker and revoking sweeps it from every slot.
  const derive = loadSlice("hodlCalculateKey");
  assert.match(derive, /if \(kind === "brain"\) result\.brainWalletOutput = hodlBrainWalletOutput\(\);/);
  const retract = loadSlice("hodlRetractBrainWalletResults");
  assert.match(retract, /for \(let state of hodlKeys\)/);
  assert.match(retract, /state\?\.result\?\.brainWalletOutput !== output/);
  assert.match(retract, /state\.result = null/);
  assert.match(retract, /state\.reveal = false/);
});

// The brain lab's SHA-256 preview goes when the lab hides: it outlived an edit
// of the brain text while the output was not HD (red-team sweep 0eed735,
// part04 #9).
test("a hidden brain lab keeps no digest", async () => {
  const { MiniDocument } = await import("./mini-dom.mjs");
  const { loadAppFunctions } = await import("./app-slice-harness.mjs");
  const saved = globalThis.document;
  const document = new MiniDocument();
  const add = (tag, id) => Object.assign(document.body.appendChild(document.createElement(tag)), { id });
  add("div", "brain-output");
  add("input", "key").value = "correct horse";
  const hex = add("p", "brain-lab-hex");
  const digest = document.createElement("span");
  digest.dataset.privateValue = "";
  digest.textContent = "9f86d081884c7d659a2feaa0c55ad015";
  hex.appendChild(digest);
  const copy = add("button", "brain-lab-copy");
  copy.disabled = false;
  globalThis.document = document;
  try {
    let output = "scalar";
    const slice = await loadAppFunctions(["hodlSyncBrainOutput"], {
      stubs: { hodlNormalizePrivateKeyKind: () => "brain", hodlBrainWalletOutput: () => output, hodlBrainAcked: () => true },
    });
    slice.hodlSyncBrainOutput();
    assert.equal(hex.querySelector("[data-private-value]"), null, "the digest span is gone");
    assert.ok(!hex.textContent.includes("9f86d081"), "no digest text is left");
    assert.equal(copy.disabled, true, "the hidden lab's copy control is disabled (#1480 r2 gate, Gemini)");
  } finally {
    if (saved === undefined) delete globalThis.document;
    else globalThis.document = saved;
  }
});

test("brain-wallet HD calculation reads both shown windows", () => {
  const derive = loadSlice("hodlCalculateKey");
  assert.match(derive, /addressWindow = hodlKeyMode === "key" && !hodlBrainHdActive\(\) \? \{ start: 0, range: 1 \} : hodlReadAddressWindow\(\)/);
  assert.match(derive, /branchWindow = hodlKeyMode === "key" && !hodlBrainHdActive\(\) \? \{ start: 0, range: 2 \} : hodlReadBranchWindow\(\)/);
});

test("brain-wallet HD validation reads windows but a WIF does not", async () => {
  const { loadAppFunctions } = await import("./app-slice-harness.mjs");
  const state = { brainHd: true, kind: "brain", badBranch: false, badAddress: true, privateKeyValid: false };
  const calls = { plan: 0, branch: 0, address: 0, privateKey: 0 };
  const fields = {
    key: { value: "brain text" },
    network: { value: "mainnet" },
    pass: { value: "" },
  };
  const inert = new Proxy(function () {}, { get: (_, key) => key === Symbol.toPrimitive ? () => "" : key === "then" ? undefined : inert, apply: () => inert, construct: () => inert });
  const kindInput = new Proxy(inert, { get: (target, key) => key === "value" ? state.kind : inert[key] });
  const page = new Proxy(inert, { get: (target, key) => key === "getElementById" ? (id) => fields[id] ?? inert : key === "querySelector" ? () => kindInput : key === "querySelectorAll" ? () => [] : inert[key] });
  const resetCalls = () => {
    for (const name of Object.keys(calls)) calls[name] = 0;
  };
  const stubs = {
    hodlReadDerivationPlan: () => {
      calls.plan++;
      return { network: "mainnet" };
    },
    hodlReadBranchWindow: () => {
      calls.branch++;
      if (state.badBranch) throw new Error("bad branch window");
      return { start: 0, range: 2 };
    },
    hodlReadAddressWindow: () => {
      calls.address++;
      if (state.badAddress) throw new Error("bad address window");
      return { start: 5, range: 1 };
    },
    hodlPassphraseBip39Enabled: () => false,
    hodlAnalyzeBip39Passphrase: () => ({ invalidRanges: [], incomplete: false, trailingSeparator: false }),
    hodlReadCoinType: () => 0,
    hodlSecureDiceApplies: () => false,
    hodlSecureDiceReady: () => false,
    hodlAnalyzeDiceInput: () => ({}),
    hodlDPlusRolls: () => ({}),
    hodlValidateTargetMnemonic: () => ({ ok: false }),
    hodlBitBoxRolls: () => ({}),
    hodlTargetLastWords: () => ({ candidates: [] }),
    hodlDiceEntropy: () => ({ ok: false }),
    hodlSecureCardsApplies: () => false,
    hodlSecureCardsReady: () => false,
    hodlSelectedCardsEntropy: () => ({ ok: false }),
    hodlSelectedEntropy: () => ({ ok: false }),
    hodlSecureSeedApplies: () => false,
    hodlSecureSeedReady: () => false,
    hodlSelectedSeedInput: () => ({ value: "" }),
    hodlUsableSinglesigImport: () => false,
    hodlSelectedNetwork: () => "mainnet",
    hodlParseExtendedKey: () => ({ node: { depth: 0 }, isPrivate: true }),
    hodlReadHardening: () => ({ address: false }),
    hodlSecureKeyApplies: () => false,
    hodlSecureKeyReady: () => false,
    hodlNormalizePrivateKeyKind: () => state.kind,
    hodlBrainAcked: () => true,
    hodlBrainWalletOutput: () => state.brainHd ? "hd" : "scalar",
    hodlBrainLabEntropy: () => ({ ok: true }),
    hodlBrainWalletText: (value) => value,
    hodlPrivateKeyInputIsValid: () => {
      calls.privateKey++;
      return state.privateKeyValid;
    },
    hodlBrainHdActive: () => state.brainHd,
    hodlDiceMethod: "dplus",
    hodlTargetWordCount: 24,
    hodlPickedLastWord: null,
    document: page,
  };
  const slice = await loadAppFunctions(["hodlCanDeriveCurrentKey"], { stubs, settable: ["hodlKeyMode"] });
  slice.__set.hodlKeyMode("key");

  assert.equal(slice.hodlCanDeriveCurrentKey(), false, "a bad brain HD address window disables Derive");
  assert.equal(calls.address, 1);

  resetCalls();
  state.badAddress = false;
  assert.equal(slice.hodlCanDeriveCurrentKey(), true, "valid brain HD input follows the brain branch");
  assert.deepEqual(calls, { plan: 1, branch: 1, address: 1, privateKey: 0 });

  resetCalls();
  state.brainHd = false;
  state.kind = "wif";
  state.badBranch = true;
  state.badAddress = true;
  state.privateKeyValid = true;
  assert.equal(slice.hodlCanDeriveCurrentKey(), true, "a WIF follows private-key validation");
  assert.deepEqual(calls, { plan: 0, branch: 0, address: 0, privateKey: 1 });
});
