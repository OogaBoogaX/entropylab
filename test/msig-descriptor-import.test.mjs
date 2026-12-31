// The multisig descriptor import panel decomposes a full multisig descriptor:
// the wrapper picks the script type, multi/sortedmulti picks the key order,
// and the threshold plus one key expression per co-signer fill the quorum and
// the fields. The #checksum is verified, private keys are refused, and shapes
// the form cannot reproduce (a fixed derivation path, a trailing path deeper
// than the receive/change branch step, a non-NUMS Taproot internal key) fail
// with directions.
// Run with: npm test
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { HDKey } from "@scure/bip32";
import { mnemonicToSeedSync } from "@scure/bip39";
import { createBase58check } from "@scure/base";
import { sha256 } from "@noble/hashes/sha2.js";
import { loadAppFunctions } from "./app-slice-harness.mjs";

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const app = readFileSync(join(root, "src/js/app.js"), "utf8");
const page = readFileSync(join(root, "src/index.html"), "utf8");
const shell = readFileSync(join(root, "src/shell.html"), "utf8");

function loadSlice(name) {
  const start = app.indexOf(`function ${name}(`);
  assert.ok(start >= 0, name);
  let depth = 0;
  let end = -1;
  for (let i = app.indexOf("{", start); i < app.length; i++) {
    if (app[i] === "{") depth++;
    else if (app[i] === "}") {
      depth--;
      if (depth === 0) {
        end = i + 1;
        break;
      }
    }
  }
  assert.ok(end > start, name);
  return app.slice(start, end);
}

const source = [
  loadSlice("hodlDescriptorSymbolValues"),
  loadSlice("hodlDescriptorPolymod"),
  loadSlice("hodlDescriptorChecksum"),
  loadSlice("hodlDescriptorWithChecksum"),
  loadSlice("hodlStripDescriptorChecksum"),
  loadSlice("hodlNormalizeOriginPath"),
  loadSlice("hodlParseKeyOrigin"),
  loadSlice("hodlParseKeyTail"),
  loadSlice("hodlDescriptorKeyExpressions"),
  loadSlice("hodlParseMultisigCosigner"),
  loadSlice("hodlSplitDescriptorArgs"),
  loadSlice("hodlUnwrapDescriptor"),
  loadSlice("hodlMsigDescriptorKeyText"),
  loadSlice("hodlParseMsigDescriptor"),
  loadSlice("hodlMultisigOriginScriptKind"),
  loadSlice("hodlMultisigScriptEvidence"),
  loadSlice("hodlSummarizeMultisigScriptKinds"),
  loadSlice("hodlDetectMsigScriptSummary"),
  loadSlice("hodlMsigDescriptorTypeConflict"),
].join("\n");
// Stub the extended-key decoder: these tests assert which key text the parser
// hands to it and how keys are counted and refused, not base58check itself.
// The checksum charset constants are pulled from their var declaration in
// app.js so the test tracks the real values.
const hodlParseExtendedKey = (key) => ({ receivedKey: key, isPrivate: key.slice(0, 4).toLowerCase().endsWith("prv") });
const charsets = app.match(/var hodlDescriptorInputCharset = "([^"]+)", hodlBech32Charset = "([^"]+)";/);
assert.ok(charsets, "descriptor checksum charsets");
const load = (name) => new Function("hodlParseExtendedKey", "hodlDescriptorInputCharset", "hodlBech32Charset", "hodlMsigSliderLimit", `${source}; return ${name};`)(hodlParseExtendedKey, charsets[1], charsets[2], 15);
const hodlParseMsigDescriptor = load("hodlParseMsigDescriptor");
const hodlDescriptorWithChecksum = load("hodlDescriptorWithChecksum");
const hodlMsigDescriptorTypeConflict = load("hodlMsigDescriptorTypeConflict");

const base58check = createBase58check(sha256);
const seed = mnemonicToSeedSync(
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
);
const master = HDKey.fromMasterSeed(seed);
const fingerprint = master.fingerprint.toString(16).padStart(8, "0");

// Re-encode an extended key with different version bytes (xpub -> Zpub etc.).
const reversion = (xkey, version) => {
  const payload = base58check.decode(xkey);
  payload.set([(version >>> 24) & 0xff, (version >>> 16) & 0xff, (version >>> 8) & 0xff, version & 0xff], 0);
  return base58check.encode(payload);
};
const ZPUB = 0x02aa7ed3;
const ZPRV = 0x02aa7a99;

const nodeA = master.derive("m/48'/0'/0'/2'");
const nodeB = master.derive("m/48'/0'/1'/2'");
const nodeC = master.derive("m/48'/0'/2'/2'");
const zpubA = reversion(nodeA.publicExtendedKey, ZPUB);
const zpubB = reversion(nodeB.publicExtendedKey, ZPUB);
const zpubC = reversion(nodeC.publicExtendedKey, ZPUB);
const zprvA = reversion(nodeA.privateExtendedKey, ZPRV);
const keyA = `[${fingerprint}/48h/0h/0h/2h]${zpubA}`;
const keyB = `[${fingerprint}/48h/0h/1h/2h]${zpubB}`;
const keyC = `[${fingerprint}/48h/0h/2h/2h]${zpubC}`;
const NUMS = "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0";

test("a wsh sortedmulti descriptor decomposes into quorum, kind, order, and keys", () => {
  const descriptor = hodlDescriptorWithChecksum(`wsh(sortedmulti(2,${keyA}/0/*,${keyB}/0/*,${keyC}/0/*))`);
  const parsed = hodlParseMsigDescriptor(descriptor);
  assert.equal(parsed.m, 2);
  assert.equal(parsed.n, 3);
  assert.equal(parsed.sorted, true);
  assert.equal(parsed.kind, "p2wsh");
  assert.deepEqual(parsed.keys, [keyA, keyB, keyC], "the branch wildcard is stripped, origin and key stay intact");
});

test("sh, sh(wsh), and bare multi wrappers map to script kinds", () => {
  const nested = hodlParseMsigDescriptor(hodlDescriptorWithChecksum(`sh(wsh(multi(2,${keyA}/0/*,${keyB}/0/*)))`));
  assert.equal(nested.kind, "p2sh-p2wsh");
  assert.equal(nested.sorted, false);
  const legacy = hodlParseMsigDescriptor(hodlDescriptorWithChecksum(`sh(multi(1,${keyA}/0/*))`));
  assert.equal(legacy.kind, "p2sh");
  assert.equal(legacy.m, 1);
  assert.equal(legacy.n, 1);
  const bare = hodlParseMsigDescriptor(`sortedmulti(2,${keyA}/0/*,${keyB}/0/*)`);
  assert.equal(bare.kind, null, "no wrapper keeps the selected script type");
});

test("a present checksum is verified, not just stripped", () => {
  const descriptor = hodlDescriptorWithChecksum(`wsh(sortedmulti(2,${keyA}/0/*,${keyB}/0/*))`);
  const corrupted = descriptor.slice(0, -1) + (descriptor.endsWith("0") ? "1" : "0");
  assert.throws(() => hodlParseMsigDescriptor(corrupted), /checksum does not match/);
  assert.doesNotThrow(() => hodlParseMsigDescriptor(descriptor));
  assert.doesNotThrow(() => hodlParseMsigDescriptor(descriptor.slice(0, descriptor.lastIndexOf("#"))), "no checksum is accepted too");
});

test("multipath suffixes strip like plain branch wildcards", () => {
  const parsed = hodlParseMsigDescriptor(`wsh(sortedmulti(2,${keyA}/<0;1>/*,${keyB}/<0;1>/*))`);
  assert.deepEqual(parsed.keys, [keyA, keyB]);
});

// Issue #389: the import used to drop every trailing step, so a descriptor
// whose keys ended in /0/20/* imported as …/0/* — the displayed and exported
// wallet silently differed from the imported one. Every shape is now either
// reproduced exactly — public steps before the branch step stay on the key,
// and the branch step sets the form's branch window — or refused.
test("public steps before the branch step stay on the key, and the branch sets the window (issue #389)", () => {
  // /0/20/* is the public step /0 on each key, then branch 20.
  const deeper = hodlParseMsigDescriptor(`wsh(sortedmulti(2,${keyA}/0/20/*,${keyB}/0/20/*))`);
  assert.deepEqual(deeper.keys, [`${keyA}/0`, `${keyB}/0`]);
  assert.deepEqual([deeper.branchStart, deeper.branchRange], [20, 1]);
  // Each key keeps its own public steps; the branch is shared.
  const mixed = hodlParseMsigDescriptor(`wsh(sortedmulti(2,${keyA}/7/<0;1>/*,${keyB}/<0;1>/*))`);
  assert.deepEqual(mixed.keys, [`${keyA}/7`, keyB]);
  assert.deepEqual([mixed.branchStart, mixed.branchRange], [0, 2]);
  // A branch outside receive/change is a one-branch window there.
  const five = hodlParseMsigDescriptor(`wsh(sortedmulti(2,${keyA}/5/*,${keyB}/5/*))`);
  assert.deepEqual(five.keys, [keyA, keyB]);
  assert.deepEqual([five.branchStart, five.branchRange], [5, 1]);
  const pair = hodlParseMsigDescriptor(`wsh(sortedmulti(2,${keyA}/<2;3>/*,${keyB}/<2;3>/*))`);
  assert.deepEqual([pair.branchStart, pair.branchRange], [2, 2]);
});

test("shapes the form still cannot reproduce are refused, not rewritten (issue #389)", () => {
  // A multipath with a gap, or wider than the form's two-branch window.
  assert.throws(
    () => hodlParseMsigDescriptor(`wsh(sortedmulti(2,${keyA}/<0;2>/*,${keyB}/<0;2>/*))`),
    /would change the wallet/,
  );
  assert.throws(
    () => hodlParseMsigDescriptor(`wsh(sortedmulti(2,${keyA}/<0;1;2>/*,${keyB}/<0;1;2>/*))`),
    /would change the wallet/,
  );
  // A hardened step below an extended public key cannot be derived at all.
  assert.throws(() => hodlParseMsigDescriptor(`wsh(sortedmulti(2,${keyA}/1h/0/*,${keyB}/1h/0/*))`));
  assert.throws(() => hodlParseMsigDescriptor(`wsh(sortedmulti(2,${keyA}/5h/*,${keyB}/5h/*))`));
  // A multipath anywhere but the branch step.
  assert.throws(
    () => hodlParseMsigDescriptor(`wsh(sortedmulti(2,${keyA}/<0;1>/0/*,${keyB}/<0;1>/0/*))`),
    /would change the wallet/,
  );
  // No branch step at all: the tool always derives one below the key.
  assert.throws(
    () => hodlParseMsigDescriptor(`wsh(sortedmulti(2,${keyA}/*,${keyB}/*))`),
    /would change the wallet/,
  );
  // A fixed key with no wildcard names one address the form never derives.
  assert.throws(
    () => hodlParseMsigDescriptor(`sh(multi(1,${keyA}))`),
    /no derivation|cannot reproduce/,
  );
});

test("reproducible tails still import: receive, change, and the receive/change multipath", () => {
  for (const [tail, window] of [["/0/*", [0, 1]], ["/1/*", [1, 1]], ["/<0;1>/*", [0, 2]], ["/<1;0>/*", [0, 2]]]) {
    const parsed = hodlParseMsigDescriptor(`wsh(sortedmulti(2,${keyA}${tail},${keyB}${tail}))`);
    assert.deepEqual(parsed.keys, [keyA, keyB], `tail ${tail}`);
    assert.deepEqual([parsed.branchStart, parsed.branchRange], window, `tail ${tail}: branch window`);
  }
});

const bip45A = `[${fingerprint}/45h]${nodeA.publicExtendedKey}`;
const bip45B = `[${fingerprint}/45h]${nodeB.publicExtendedKey}`;
// Plain-xpub twins of keyA/keyB for the rust-miniscript round-trip (the crate
// does not read SLIP-132 versions).
const xkeyA = `[${fingerprint}/48h/0h/0h/2h]${nodeA.publicExtendedKey}`;
const xkeyB = `[${fingerprint}/48h/0h/1h/2h]${nodeB.publicExtendedKey}`;

// Issue #389 follow-up: the per-key tail check alone accepted
// wsh(sortedmulti(2,A/0/*,B/1/*)) — the form derives ONE shared branch window
// below every key, so both reconstructions (all keys on /0/*, or all on /1/*)
// derive different addresses than the imported descriptor.
test("co-signer keys that name different branches are refused (issue #389)", () => {
  assert.throws(
    () => hodlParseMsigDescriptor(`wsh(sortedmulti(2,${keyA}/0/*,${keyB}/1/*))`),
    /different branches.*would change the wallet/,
  );
  // A sole branch step beside a receive/change multipath disagrees the same way.
  assert.throws(
    () => hodlParseMsigDescriptor(`wsh(sortedmulti(2,${keyA}/0/*,${keyB}/<0;1>/*))`),
    /different branches/,
  );
  // The BIP45 cosigner step does not hide a branch disagreement.
  assert.throws(
    () => hodlParseMsigDescriptor(`sh(sortedmulti(1,${bip45A}/0/0/*,${bip45B}/0/1/*))`),
    /different branches/,
  );
});

test("the one-element multipath folds, but multipath element order IS a branch disagreement (issue #389)", () => {
  // <0> and /0 expand identically, so those spellings agree.
  const spelledOut = hodlParseMsigDescriptor(`wsh(sortedmulti(2,${keyA}/<0>/*,${keyB}/0/*))`);
  assert.deepEqual(spelledOut.keys, [keyA, keyB]);
  // BIP-389 expands multipath wildcards positionally: <0;1> beside <1;0>
  // pairs A/0 with B/1 and A/1 with B/0 — no shared branch reproduces it.
  assert.throws(
    () => hodlParseMsigDescriptor(`wsh(sortedmulti(2,${keyA}/<0;1>/*,${keyB}/<1;0>/*))`),
    /different branches/,
  );
});

test("an accepted import reconstructs the descriptor's own addresses (rust-miniscript)", async () => {
  const { descriptorDerive } = await import("../src/js/addresses.js");
  // The tool derives imported keys through its own /branch/* suffix; both
  // branches of a <0;1> import must land on the descriptor's expansions.
  const parsed = hodlParseMsigDescriptor(`wsh(sortedmulti(2,${xkeyA}/<0;1>/*,${xkeyB}/<0;1>/*))`);
  for (const branch of [0, 1]) {
    const reconstructed = `wsh(sortedmulti(2,${parsed.keys.map((key) => `${key}/${branch}/*`).join(",")}))`;
    const expansion = `wsh(sortedmulti(2,${xkeyA}/${branch}/*,${xkeyB}/${branch}/*))`;
    assert.equal(descriptorDerive(reconstructed, 3, "mainnet").address, descriptorDerive(expansion, 3, "mainnet").address, `branch ${branch}`);
  }
  // …and the mixed-branch shape guarded against really was a different
  // wallet under either shared-branch reconstruction.
  const original = descriptorDerive(`wsh(sortedmulti(2,${xkeyA}/0/*,${xkeyB}/1/*))`, 0, "mainnet").address;
  assert.notEqual(descriptorDerive(`wsh(sortedmulti(2,${xkeyA}/0/*,${xkeyB}/0/*))`, 0, "mainnet").address, original, "all-receive reconstruction");
  assert.notEqual(descriptorDerive(`wsh(sortedmulti(2,${xkeyA}/1/*,${xkeyB}/1/*))`, 0, "mainnet").address, original, "all-change reconstruction");
  // The reversed-multipath bypass too: <0;1> beside <1;0> expands in lockstep
  // to (A/0,B/1) and (A/1,B/0) — neither shared-branch reconstruction reaches
  // either original expansion.
  const reversedPairs = [
    descriptorDerive(`wsh(sortedmulti(2,${xkeyA}/0/*,${xkeyB}/1/*))`, 0, "mainnet").address,
    descriptorDerive(`wsh(sortedmulti(2,${xkeyA}/1/*,${xkeyB}/0/*))`, 0, "mainnet").address,
  ];
  const shared = [
    descriptorDerive(`wsh(sortedmulti(2,${xkeyA}/0/*,${xkeyB}/0/*))`, 0, "mainnet").address,
    descriptorDerive(`wsh(sortedmulti(2,${xkeyA}/1/*,${xkeyB}/1/*))`, 0, "mainnet").address,
  ];
  for (const reconstructed of shared) for (const expansion of reversedPairs) assert.notEqual(reconstructed, expansion);
});

test("only a depth-1 45h origin imports with the BIP45 cosigner rule", () => {
  const deepNode = master.derive("m/45'/2");
  const deepKey = `[${fingerprint}/45h/2]${deepNode.publicExtendedKey}`;
  const parsed = hodlParseMsigDescriptor(`sh(sortedmulti(1,${deepKey}/7/0/1/*))`);
  assert.deepEqual(parsed.keys, [`${deepKey}/7/0`], "the depth-2 key keeps 7/0 as public steps; 0 is not a cosigner step");
  assert.deepEqual([parsed.branchStart, parsed.branchRange], [1, 1]);

  const purposeKey = "[4ba43603/45h]xpub68Sk9CE4iDfkycqLqvfH9fYkidbuzPzwnasaazMtJQeR3iNVFFqgtaiECtKbs29FXzordUi1ANqogtZQ9WbgLjer3RuEAWpYjCkGyKdo7Ft";
  const purpose = hodlParseMsigDescriptor(`sh(sortedmulti(1,${purposeKey}/0/0/*))`);
  assert.deepEqual(purpose.keys, [purposeKey], "the depth-1 purpose key still loses cosigner step 0");
});

test("a BIP45 cosigner step ahead of the branch wildcard still imports", () => {
  // sh(multi) over 45-purpose origins: /0/0/* is cosigner 0, receive branch —
  // exactly what the BIP45 compose re-derives.
  const parsed = hodlParseMsigDescriptor(`sh(sortedmulti(1,${bip45A}/0/0/*,${bip45B}/0/0/*))`);
  assert.deepEqual(parsed.keys, [bip45A, bip45B]);
  const bothBranches = hodlParseMsigDescriptor(`sh(sortedmulti(1,${bip45A}/0/<0;1>/*,${bip45B}/0/<0;1>/*))`);
  assert.deepEqual(bothBranches.keys, [bip45A, bip45B]);
  // A cosigner index other than 0 is not what the tool derives.
  assert.throws(() => hodlParseMsigDescriptor(`sh(sortedmulti(1,${bip45A}/1/0/*,${bip45B}/0/0/*))`), /would change the wallet/);
  // And the cosigner step does not excuse a deeper path.
  assert.throws(() => hodlParseMsigDescriptor(`sh(sortedmulti(1,${bip45A}/0/0/20/*,${bip45B}/0/0/*))`), /would change the wallet/);
});

// Issue #389 follow-up: the cosigner step used to be optional — a bare /0/*
// on a 45-purpose key read as "branch 0", so sh(sortedmulti(2,A/0/*,B/0/0/*))
// passed the per-key and cross-key checks, yet the BIP45 compose rebuilt BOTH
// keys as /0/0/*: A derived a different wallet than the descriptor named.
test("a BIP45 key without its cosigner step is refused, not rewritten (issue #389)", () => {
  assert.throws(
    () => hodlParseMsigDescriptor(`sh(sortedmulti(2,${bip45A}/0/*,${bip45B}/0/0/*))`),
    /Co-signer 1: .*BIP45.*\/0\/\*.*would change the wallet/,
  );
  // Both keys bare is the same rewrite twice over, not an agreement.
  assert.throws(
    () => hodlParseMsigDescriptor(`sh(sortedmulti(2,${bip45A}/0/*,${bip45B}/0/*))`),
    /BIP45.*would change the wallet/,
  );
  assert.throws(
    () => hodlParseMsigDescriptor(`sh(sortedmulti(2,${bip45A}/<0;1>/*,${bip45B}/<0;1>/*))`),
    /BIP45.*would change the wallet/,
  );
});

test("an accepted BIP45 import reconstructs the descriptor's own addresses (rust-miniscript)", async () => {
  const { descriptorDerive } = await import("../src/js/addresses.js");
  // The BIP45 compose derives imported keys through its /0/<branch>/* suffix;
  // both branches of a /0/<0;1>/* import must land on the descriptor's expansions.
  const parsed = hodlParseMsigDescriptor(`sh(sortedmulti(2,${bip45A}/0/<0;1>/*,${bip45B}/0/<0;1>/*))`);
  assert.deepEqual(parsed.keys, [bip45A, bip45B]);
  for (const branch of [0, 1]) {
    const reconstructed = `sh(sortedmulti(2,${parsed.keys.map((key) => `${key}/0/${branch}/*`).join(",")}))`;
    const expansion = `sh(sortedmulti(2,${bip45A}/0/${branch}/*,${bip45B}/0/${branch}/*))`;
    assert.equal(descriptorDerive(reconstructed, 3, "mainnet").address, descriptorDerive(expansion, 3, "mainnet").address, `branch ${branch}`);
  }
  // …and the bare-tail shape guarded against really was a different wallet:
  // the compose would have rebuilt A/0/* as A/0/0/*.
  const original = descriptorDerive(`sh(sortedmulti(2,${bip45A}/0/*,${bip45B}/0/0/*))`, 0, "mainnet").address;
  const rebuilt = descriptorDerive(`sh(sortedmulti(2,${bip45A}/0/0/*,${bip45B}/0/0/*))`, 0, "mainnet").address;
  assert.notEqual(rebuilt, original, "cosigner-step reconstruction");
});

test("an extended private key in the descriptor is refused", () => {
  assert.throws(
    () => hodlParseMsigDescriptor(`wsh(sortedmulti(1,[${fingerprint}/48h/0h/0h/2h]${zprvA}/0/*,${keyB}/0/*))`),
    /extended private key/,
  );
});

test("a fixed derivation path after a key is refused with directions", () => {
  assert.throws(
    () => hodlParseMsigDescriptor(`wsh(sortedmulti(2,${keyA}/1,${keyB}/0/*))`),
    /fixed path/,
  );
});

test("a Taproot descriptor imports only over the NUMS internal key", () => {
  const parsed = hodlParseMsigDescriptor(`tr(${NUMS},multi_a(2,${keyA}/<0;1>/*,${keyB}/<0;1>/*))`);
  assert.equal(parsed.kind, "p2tr");
  assert.equal(parsed.m, 2);
  assert.equal(parsed.sorted, false);
  assert.throws(
    () => hodlParseMsigDescriptor(`tr(0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798,sortedmulti_a(2,${keyA}/<0;1>/*,${keyB}/<0;1>/*))`),
    /NUMS/,
  );
});

test("single-sig wrappers and broken thresholds are refused", () => {
  assert.throws(() => hodlParseMsigDescriptor(`wpkh(${keyA}/0/*)`), /not a multisig descriptor/);
  assert.throws(() => hodlParseMsigDescriptor(`wsh(sortedmulti(4,${keyA}/0/*,${keyB}/0/*))`), /exceeds/);
  assert.throws(() => hodlParseMsigDescriptor(""), /Paste a multisig output descriptor first/);
});

test("more keys than the quorum supports are refused", () => {
  const many = Array.from({ length: 16 }, () => `${keyA}/0/*`).join(",");
  assert.throws(() => hodlParseMsigDescriptor(`wsh(sortedmulti(2,${many}))`), /at most 15/);
});

test("both markups ship the multisig wallet descriptor import panel and the app wires it", () => {
  for (const markup of [shell]) {
    assert.ok(markup.includes('id="msig-descriptor"'), "descriptor textarea");
    assert.ok(markup.includes('id="msig-descriptor-import"'), "import button");
    assert.ok(markup.includes('id="msig-descriptor-status"'), "status line");
    assert.ok(markup.includes('id="msig-descriptor-import" type="button" disabled'), "the import button ships disabled — the descriptor field starts empty");
    assert.ok(markup.indexOf('id="msig-import"') < markup.indexOf('class="msig-threshold-labels"'), "descriptor import comes before manual quorum selection");
  }
  assert.ok(app.includes('addEventListener("click", hodlImportMsigDescriptor)'), "the import button is wired");
});

test("a successful descriptor import locks its m-of-n policy until the multisig is cleared", () => {
  const importer = loadSlice("hodlImportMsigDescriptor");
  const lock = loadSlice("hodlSetMsigThresholdLock");
  const reset = loadSlice("hodlResetMsigForm");
  const capture = loadSlice("hodlCaptureMsig");
  const restore = loadSlice("hodlRestoreMsig");
  assert.ok(importer.includes("hodlSetMsigThresholdLock(true)"), "import locks the populated quorum");
  assert.ok(lock.includes("fieldset.disabled = locked"), "the range controls are disabled while locked");
  assert.ok(lock.includes("mNumber.disabled = locked") && lock.includes("nNumber.disabled = locked"), "the numeric quorum controls are disabled while locked");
  assert.ok(reset.includes("hodlSetMsigThresholdLock(false)"), "clearing the multisig restores manual quorum selection");
  assert.ok(capture.includes("state.fields.thresholdLocked"), "the imported lock is captured with its multisig tab");
  assert.ok(restore.includes("Boolean(state.fields.thresholdLocked)"), "the imported lock returns when its multisig tab is restored");
  assert.ok(restore.includes("Imported descriptor locks this multisig quorum."), "the restored status describes the quorum lock without implying every policy control is locked");
});

test("the import button disables while any co-signer field holds text", () => {
  const sync = loadSlice("hodlSyncMsigDescriptorImport");
  assert.ok(sync.includes("button.disabled = occupied || empty"), "occupied fields or an empty descriptor disable the button");
  assert.ok(sync.includes('aria-disabled'), "the disabled state is announced");
  assert.ok(sync.includes("Clear the co-signer fields to import a descriptor."), "the hint explains the disabled state");
  // The sync follows every path that changes what the co-signer fields hold:
  // a fill rebuild, typing or a session-key pick (the textarea oninput), and
  // the reset. The import itself still guards against occupied fields.
  const fill = loadSlice("hodlFillKeys");
  assert.ok(fill.includes("hodlSyncMsigDescriptorImport(true)"), "typing in a co-signer field re-syncs and drops any import result");
  assert.ok(fill.includes("hodlSyncMsigDescriptorImport();"), "rebuilding the fields re-syncs");
  const importer = loadSlice("hodlImportMsigDescriptor");
  assert.ok(importer.includes("already hold keys"), "the import refuses occupied fields even if the button state is bypassed");
  const fillAt = importer.indexOf("hodlFillKeys(imported.keys)"), pickersAt = importer.indexOf("hodlRefreshMsigSessionPickers()");
  assert.ok(fillAt >= 0 && pickersAt > fillAt, "after the fields fill, the session pickers refresh so a co-signer that matches a Key Lab key shows its lifehash and pressed chip, as if picked by hand");
});

// A descriptor whose wrapper names one script type while its key origins —
// read exactly as the form's detection reads the co-signer fields — name
// another (or several) must conflict: the fill re-detects the type from the
// keys, so the import would build a different wallet than the descriptor
// describes while the green status line names the wrapper's type.
test("a descriptor whose key origins name another script type than its wrapper conflicts", () => {
  const keyA1 = keyA.replace("/2h]", "/1h]"), keyB1 = keyB.replace("/2h]", "/1h]");
  const keyA44 = keyA.replace("/48h/0h/0h/2h]", "/44h/0h/0h]"), keyB44 = keyB.replace("/48h/0h/1h/2h]", "/44h/0h/0h]");
  const keyA87 = keyA.replace("/48h/0h/0h/2h]", "/87h/0h/0h]"), keyB87 = keyB.replace("/48h/0h/1h/2h]", "/87h/0h/0h]");
  const conflict = (descriptor) => hodlMsigDescriptorTypeConflict(hodlParseMsigDescriptor(descriptor));
  // Wrapper and key origins agree: nothing to refuse.
  assert.equal(conflict(`wsh(sortedmulti(2,${keyA}/0/*,${keyB}/0/*))`), null, "Native SegWit wrapper over Native SegWit origins");
  assert.equal(conflict(`sh(wsh(sortedmulti(2,${keyA1}/0/*,${keyB1}/0/*)))`), null, "Nested SegWit wrapper over Nested SegWit origins");
  // The wrapper names one type, the keys another: the conflict is the keys' type.
  assert.equal(conflict(`sh(wsh(sortedmulti(2,${keyA}/0/*,${keyB}/0/*)))`), "p2wsh", "Nested SegWit wrapper over Native SegWit origins");
  assert.equal(conflict(`wsh(sortedmulti(2,${keyA1}/0/*,${keyB1}/0/*))`), "p2sh-p2wsh", "Native SegWit wrapper over Nested SegWit origins");
  assert.equal(conflict(`sh(sortedmulti(2,${keyA1}/0/*,${keyB1}/0/*))`), "p2sh-p2wsh", "Legacy wrapper over Nested SegWit origins");
  assert.equal(conflict(`wsh(sortedmulti(2,${keyA44}/0/*,${keyB44}/0/*))`), "p2sh", "Native SegWit wrapper over BIP44 origins");
  // Keys exported for two different script types conflict as "mixed".
  assert.equal(conflict(`wsh(sortedmulti(2,${keyA}/0/*,${keyB1}/0/*))`), "mixed", "Native SegWit wrapper over mixed origins");
  // BIP87 origins point to no type, so the wrapper stands.
  assert.equal(conflict(`wsh(sortedmulti(2,${keyA87}/0/*,${keyB87}/0/*))`), null, "BIP87 origins select no script type");
  // A Taproot wrapper over SegWit-exported keys conflicts the same way.
  assert.equal(conflict(`tr(${NUMS},multi_a(2,${keyA}/<0;1>/*,${keyB}/<0;1>/*))`), "p2wsh", "Taproot wrapper over Native SegWit origins");
});

test("the descriptor type conflict is checked before anything in the form changes", () => {
  const importer = loadSlice("hodlImportMsigDescriptor");
  const conflictAt = importer.indexOf("hodlMsigDescriptorTypeConflict(imported)");
  assert.ok(conflictAt >= 0, "the import checks the descriptor's wrapper against its key origins");
  assert.ok(conflictAt < importer.indexOf("hodlSetMsigScript("), "the conflict check runs before the script type is set");
  assert.ok(conflictAt < importer.indexOf("hodlFillKeys("), "the conflict check runs before the co-signer fields fill");
});

test("the descriptor type conflict refusal is one translatable sentence, not concatenated English", () => {
  const importer = loadSlice("hodlImportMsigDescriptor");
  assert.ok(importer.includes('hodlError("This descriptor is {script}, but its co-signer keys were exported for {other}.'), "the refusal goes through hodlError with the script names as placeholders");
  const refusal = importer.slice(importer.indexOf("if (conflict)"), importer.indexOf("let keyOrder"));
  assert.ok(!refusal.includes('" + hodlMultisigScriptText('), "no English text is joined to a script name inside the conflict branch");
});

const tooLongKeyA = `[${fingerprint}/48h/0h/0h/2h/7]${zpubA}`;
const tooShortKeyA = `[${fingerprint}/48h/0h/0h]${zpubA}`;
const formatImportText = (text, vars = {}) => String(text).replace(/\{(\w+)\}/g, (match, name) => String(vars[name] ?? match));

async function loadImporterStubbed({ xpubs = ["", ""], scriptText = { p2sh: "Legacy", p2wsh: "Native SegWit" } } = {}) {
  const calls = [];
  const fields = {
    script: "p2sh", purpose: 45, keyOrder: "listed", m: "1", n: "2",
    branchStart: "7", branchRange: "1", branchHardened: true,
    xpubs: [...xpubs], locked: false,
  };
  const field = (name) => ({
    get value() { return fields[name]; },
    set value(value) { fields[name] = value; },
    dispatchEvent() {},
  });
  const elements = {
    "msig-key-order": field("keyOrder"),
    "msig-branch-start": field("branchStart"),
    "msig-branch-range": field("branchRange"),
    "msig-branch-start-harden": {
      get checked() { return fields.branchHardened; },
      click() { fields.branchHardened = false; },
    },
  };
  const { hodlImportMsigDescriptor } = await loadAppFunctions(["hodlImportMsigDescriptor"], {
    stubs: {
      hodlReadMsigXpubs: () => fields.xpubs,
      hodlMsigDescriptorTypeConflict: () => null,
      hodlSetMsigScript: (kind) => {
        calls.push(["script", kind]);
        fields.script = kind;
      },
      hodlSetMsigPurpose: (purpose) => {
        fields.purpose = purpose;
      },
      hodlStandardMsigPurpose: () => 48,
      hodlSyncSelect: (select, value) => {
        select.value = value;
      },
      hodlChangeMsigThreshold: (which, value) => {
        fields[which] = value;
      },
      hodlFillKeys: (keys) => {
        calls.push(["fill", keys]);
        fields.xpubs = [...keys];
      },
      hodlSetMsigThresholdLock: (locked) => {
        calls.push(["lock", locked]);
        fields.locked = locked;
      },
      hodlRefreshMsigSessionPickers: () => {},
      hodlValidatedMsigInputs: () => {},
      hodlSyncMsigClearButton: () => {},
      hodlScriptKind: () => fields.script,
      hodlMultisigScriptText: (kind) => scriptText[kind] || kind,
      hodlT: formatImportText,
      hodlTText: formatImportText,
    },
  });
  return { hodlImportMsigDescriptor, calls, elements, snapshot: () => JSON.stringify(fields) };
}

function runImporterStubbed(importer, descriptor, elements = {}) {
  const status = { textContent: "", className: "", hidden: true, dataset: {} };
  const previousDocument = globalThis.document;
  globalThis.document = {
    getElementById(id) {
      if (id === "msig-descriptor") return { value: descriptor };
      if (id === "msig-descriptor-status") return status;
      return elements[id] || null;
    },
  };
  try {
    importer();
  } finally {
    if (previousDocument === undefined) delete globalThis.document;
    else globalThis.document = previousDocument;
  }
  return status;
}

test("a co-signer origin longer or shorter than the key depth leaves the row untouched", async () => {
  const { hodlSyncMsigRowPathFromKey } = await loadAppFunctions(["hodlSyncMsigRowPathFromKey"], {
    stubs: {
      hodlMsigRowSpec: () => "custom",
      hodlDefaultMsigFullPath: () => "m/0'",
      hodlRenderMsigPathComponents: () => {},
      hodlTText: (text) => text,
    },
  });
  const makeRow = (value) => {
    const ta = { value },
      fingerprintField = { value: "deadbeef", classList: { remove() {} }, setAttribute() {} },
      pathInput = { value: "m/9", classList: { remove() {} }, setAttribute() {} },
      help = { textContent: "keep" };
    const row = {
      dataset: { msigOriginDepth: "1", msigOrigin: "m/9" },
      querySelector(selector) {
        return { textarea: ta, ".msig-master-fingerprint": fingerprintField, ".msig-full-path": pathInput, ".msig-full-path-help": help }[selector] || null;
      },
    };
    return { row, ta, fingerprintField, pathInput };
  };
  const long = makeRow(tooLongKeyA);
  hodlSyncMsigRowPathFromKey(long.row);
  assert.equal(long.ta.value, tooLongKeyA, "the key text keeps its origin");
  assert.equal(long.pathInput.value, "m/9", "the path field is not written");
  assert.equal(long.fingerprintField.value, "deadbeef", "the fingerprint is not written");
  assert.equal(long.row.dataset.msigOriginDepth, "1", "the depth dataset is not written");

  const shortNode = master.derive("m/48'/0'/0'/7");
  const shortKey = reversion(shortNode.publicExtendedKey, ZPUB);
  for (const text of [
    `[${fingerprint}/48h/0h/0h]${shortKey}/7/0/*`,
    `[${fingerprint}/48h/0h/0h]${shortKey}`,
  ]) {
    const short = makeRow(text);
    hodlSyncMsigRowPathFromKey(short.row);
    assert.equal(short.ta.value, text, "a short origin leaves the key text unchanged");
    assert.equal(short.pathInput.value, "m/9", "a short origin leaves the path field unchanged");
    assert.equal(short.fingerprintField.value, "deadbeef", "a short origin leaves the fingerprint unchanged");
    assert.equal(short.row.dataset.msigOriginDepth, "1", "a short origin leaves the depth dataset unchanged");
  }

  const valid = makeRow(keyA);
  hodlSyncMsigRowPathFromKey(valid.row);
  assert.equal(valid.ta.value, zpubA);
  assert.equal(valid.fingerprintField.value, fingerprint);
  assert.equal(valid.pathInput.value, "m/48'/0'/0'/2'");
});

test("descriptor import refuses an over-long origin before script, fill, or lock changes", async () => {
  const refused = await loadImporterStubbed();
  const status = runImporterStubbed(refused.hodlImportMsigDescriptor, `wsh(sortedmulti(2,${tooLongKeyA}/0/*,${keyB}/0/*))`);
  assert.match(status.textContent, /origin path has 5 steps/);
  assert.deepEqual(refused.calls, []);

  const accepted = await loadImporterStubbed();
  runImporterStubbed(accepted.hodlImportMsigDescriptor, `wsh(sortedmulti(2,${keyA}/0/*,${keyB}/0/*))`);
  assert.deepEqual(accepted.calls.map(([name]) => name), ["script", "fill", "lock"]);
});

test("descriptor import origin refusals name the co-signer", async () => {
  const third = await loadImporterStubbed();
  const thirdStatus = runImporterStubbed(third.hodlImportMsigDescriptor, `wsh(sortedmulti(2,${keyA}/0/*,${keyB}/0/*,${tooLongKeyA}/0/*))`);
  assert.match(thirdStatus.textContent, /Co-signer 3/);
  assert.match(thirdStatus.textContent, /origin path has 5 steps/);
  assert.deepEqual(third.calls, []);

  const second = await loadImporterStubbed();
  const secondStatus = runImporterStubbed(second.hodlImportMsigDescriptor, `wsh(sortedmulti(2,${keyA}/0/*,${tooShortKeyA}/0/*))`);
  assert.match(secondStatus.textContent, /Co-signer 2/);
  assert.deepEqual(second.calls, []);
});

test("descriptor import skips the origin check for keys without origins", async () => {
  const imported = await loadImporterStubbed();
  const status = runImporterStubbed(imported.hodlImportMsigDescriptor, `wsh(sortedmulti(2,${zpubA}/5/0/*,${zpubB}/5/0/*))`);
  assert.doesNotMatch(status.textContent, /Base58/);
  assert.deepEqual(imported.calls.map(([name]) => name), ["script", "fill", "lock"]);
});

test("a successful descriptor import names the wrapper's script type and fills the form", async () => {
  const scriptText = { p2sh: "token-legacy", "p2sh-p2wsh": "token-nested", p2wsh: "token-native" };
  const expressions = [keyA, keyB, keyC].map((key) => `${key}/0/*`).join(",");
  const cases = [
    [`sh(sortedmulti(2,${expressions}))`, "p2sh", 2, "sorted"],
    [`sh(wsh(multi(2,${expressions})))`, "p2sh-p2wsh", 2, "listed"],
    [`wsh(sortedmulti(2,${expressions}))`, "p2wsh", 2, "sorted"],
    [`wsh(multi(3,${expressions}))`, "p2wsh", 3, "listed"],
  ];
  for (const [descriptor, kind, m, keyOrder] of cases) {
    const imported = await loadImporterStubbed({ scriptText });
    const status = runImporterStubbed(imported.hodlImportMsigDescriptor, descriptor, imported.elements);
    const where = `${kind}, ${m}-of-3`;
    assert.ok(status.textContent.includes(scriptText[kind]), `${where}: wrapper script`);
    for (const [otherKind, token] of Object.entries(scriptText)) {
      if (otherKind !== kind) assert.ok(!status.textContent.includes(token), `${where}: unexpected ${otherKind}`);
    }
    assert.deepEqual(imported.calls, [
      ["script", kind],
      ["fill", [keyA, keyB, keyC]],
      ["lock", true],
    ], where);
    const fields = JSON.parse(imported.snapshot());
    assert.equal(fields.m, String(m), `${where}: m`);
    assert.equal(fields.n, "3", `${where}: n`);
    assert.equal(fields.keyOrder, keyOrder, `${where}: key order`);
    assert.equal(fields.branchStart, "0", `${where}: branch start`);
    assert.equal(fields.branchRange, "1", `${where}: branch range`);
    assert.equal(fields.branchHardened, false, `${where}: branch hardened`);
    assert.equal(status.hidden, false, where);
    assert.equal(status.dataset.result, "1", where);
  }
});

test("wrapper-less multi and sortedmulti descriptors are refused without touching the form", async () => {
  const cases = [
    ["sortedmulti", [keyA, keyB, keyC]],
    ["sortedmulti", [zpubA, zpubB, zpubC]],
    ["multi", [keyA, keyB, keyC]],
    ["multi", [zpubA, zpubB, zpubC]],
  ];
  for (const [operation, keys] of cases) {
    const body = `${operation}(2,${keys.map((key) => `${key}/0/*`).join(",")})`;
    for (const descriptor of [body, hodlDescriptorWithChecksum(body)]) {
      const refused = await loadImporterStubbed();
      const before = refused.snapshot();
      const status = runImporterStubbed(refused.hodlImportMsigDescriptor, descriptor, refused.elements);
      const where = `${operation}, ${keys[0].startsWith("[") ? "origins" : "no origins"}, ${descriptor.includes("#") ? "checksum" : "no checksum"}`;
      assert.match(status.textContent, /no script wrapper/, where);
      assert.equal(status.hidden, false, where);
      assert.equal(status.dataset.result, "1", where);
      assert.deepEqual(refused.calls, [], where);
      assert.equal(refused.snapshot(), before, where);
    }
  }
});

test("the wrapper-less refusal precedes occupied co-signer fields but follows checksum validation", async () => {
  const body = `multi(2,${keyA}/0/*,${keyB}/0/*,${keyC}/0/*)`;
  const occupied = await loadImporterStubbed({ xpubs: ["keep-a", "keep-b"] });
  const before = occupied.snapshot();
  const status = runImporterStubbed(occupied.hodlImportMsigDescriptor, body, occupied.elements);
  assert.match(status.textContent, /no script wrapper/);
  assert.equal(status.hidden, false);
  assert.deepEqual(occupied.calls, []);
  assert.equal(occupied.snapshot(), before);

  const checksummed = hodlDescriptorWithChecksum(body);
  const corrupted = checksummed.slice(0, -1) + (checksummed.endsWith("0") ? "1" : "0");
  const bad = await loadImporterStubbed();
  const badBefore = bad.snapshot();
  const badStatus = runImporterStubbed(bad.hodlImportMsigDescriptor, corrupted, bad.elements);
  assert.match(badStatus.textContent, /checksum does not match/);
  assert.doesNotMatch(badStatus.textContent, /no script wrapper/);
  assert.deepEqual(bad.calls, []);
  assert.equal(bad.snapshot(), badBefore);
});

test("script tab and key order changes clear the descriptor import result", () => {
  const tabsAt = app.indexOf("let kind = button.dataset.msigScript;");
  assert.ok(tabsAt >= 0, "script tab handler");
  const tabs = app.slice(tabsAt, app.indexOf("hodlSyncMsigScriptTabs();", tabsAt));
  assert.ok(tabs.includes("hodlSyncMsigDescriptorImport(true)"), "script tab changes clear the import result");

  const orderAt = app.indexOf('if (keyOrder) keyOrder.addEventListener("change", () => {');
  assert.ok(orderAt >= 0, "key order handler");
  const order = app.slice(orderAt, app.indexOf("coinType?.addEventListener", orderAt));
  assert.ok(order.includes("hodlSyncMsigDescriptorImport(true)"), "key order changes clear the import result");

  const branchAt = app.indexOf('["msig-branch-start", "msig-branch-range"].forEach');
  assert.ok(branchAt >= 0, "branch window handler");
  const branch = app.slice(branchAt, app.indexOf('["msig-address-start", "msig-address-range"]', branchAt));
  assert.ok(branch.includes("hodlSyncMsigDescriptorImport(true)"), "branch window changes clear the import result");

  const legacyAt = app.indexOf('if (legacy) legacy.addEventListener("change", () => {');
  assert.ok(legacyAt >= 0, "standardized accounts handler");
  const legacy = app.slice(legacyAt, app.indexOf("if (keyOrder)", legacyAt));
  assert.ok(legacy.includes("hodlSyncMsigDescriptorImport(true)"), "standardized account changes clear the import result");

  const specAt = app.indexOf('specSelect.addEventListener("change",');
  assert.ok(specAt >= 0, "card spec handler");
  const spec = app.slice(specAt, app.indexOf("ta.oninput", specAt));
  assert.ok(spec.includes("hodlSyncMsigDescriptorImport(true)"), "card spec changes clear the import result");

  const move = loadSlice("hodlMoveMsigKeyRow");
  const moveSyncAt = move.indexOf("hodlSyncMsigDescriptorImport(true)");
  assert.ok(moveSyncAt > move.indexOf("return;"), "a completed card move clears the import result");
});

test("the descriptor import sync keeps or clears a shown import result", async () => {
  let xpubs = [], elements = {};
  const inert = new Proxy(function () {}, { get: (_, key) => key === Symbol.toPrimitive ? () => "" : key === "then" ? undefined : inert, apply: () => inert, construct: () => inert });
  const { hodlSyncMsigDescriptorImport } = await loadAppFunctions(["hodlSyncMsigDescriptorImport"], {
    stubs: {
      hodlReadMsigXpubs: () => xpubs,
      hodlTText: (text) => text,
      hodlMsigBip138Pending: () => false,
      document: {
        getElementById(id) {
          return elements[id] || inert;
        },
      },
    },
  });
  const runSync = (...args) => {
    const button = { disabled: false, setAttribute() {} };
    const field = { value: "wsh(...)" };
    const status = { dataset: { result: "ok" }, textContent: "import result", className: "edge-note is-ok", hidden: false };
    elements = {
      "msig-descriptor-import": button,
      "msig-descriptor": field,
      "msig-descriptor-status": status,
    };
    hodlSyncMsigDescriptorImport(...args);
    return { button, status };
  };

  xpubs = [];
  const plain = runSync();
  assert.equal(plain.status.dataset.result, "ok");
  assert.equal(plain.status.textContent, "import result");
  assert.equal(plain.status.className, "edge-note is-ok");

  const cleared = runSync(true);
  assert.equal("result" in cleared.status.dataset, false);
  assert.equal(cleared.status.textContent, "");
  assert.equal(cleared.status.hidden, true);
  assert.equal(cleared.status.className, "edge-note is-muted");

  xpubs = ["xpub...", ""];
  const occupied = runSync(true);
  assert.equal("result" in occupied.status.dataset, false);
  assert.notEqual(occupied.status.textContent, "");
  assert.notEqual(occupied.status.textContent, "import result");
  assert.equal(occupied.status.hidden, false);
  assert.equal(occupied.button.disabled, true);
});

test("multisig row selection restoration checks focus", () => {
  const rowSyncAt = app.indexOf("function hodlSyncMsigRowPathFromKey(row)");
  assert.ok(rowSyncAt >= 0, "multisig row sync source");
  const pathStepAt = app.lastIndexOf('value.addEventListener("input", (event) => {', rowSyncAt);
  assert.ok(pathStepAt >= 0, "path step input handler");
  const pathSteps = app.slice(pathStepAt, app.indexOf('checkbox.addEventListener("change", () => {', pathStepAt));
  const fingerprintAt = app.indexOf('fingerprintInput.addEventListener("input", () => {');
  assert.ok(fingerprintAt >= 0, "fingerprint input handler");
  const fingerprintSource = app.slice(fingerprintAt, app.indexOf("hodlSyncMsigRowPathFromKey(row);", fingerprintAt));
  const assertGuards = (source, receiver, expected) => {
    const needle = `${receiver}.setSelectionRange(`;
    let at = source.indexOf(needle), count = 0;
    while (at >= 0) {
      count++;
      const before = source.slice(Math.max(0, at - 120), at);
      assert.ok(before.includes(`document.activeElement === ${receiver}`), `${receiver} selection restoration checks focus`);
      at = source.indexOf(needle, at + needle.length);
    }
    assert.equal(count, expected, `${receiver} selection restoration sites`);
  };
  assertGuards(pathSteps, "value", 2);
  assertGuards(fingerprintSource, "fingerprintInput", 1);
  assert.match(fingerprintSource, /if \(document\.activeElement === fingerprintInput\) \{\s*try \{\s*fingerprintInput\.setSelectionRange\([^]*?\);\s*\} catch \{\s*\}\s*\}/);
});

const msigOneOfNNoteKey = "With 1-of-{n}, any one key can spend all funds without the other co-signers.";

function msigOneOfNControls() {
  const control = (value = "") => {
    const listeners = {};
    return {
      value: String(value),
      dataset: {},
      style: { setProperty() {} },
      textContent: "",
      hidden: false,
      addEventListener(type, listener) {
        (listeners[type] ||= []).push(listener);
      },
      fire(type, event = {}) {
        for (const listener of listeners[type] || []) listener({ preventDefault() {}, ...event });
      },
      setAttribute() {},
      replaceChildren() {},
      focus() {},
      select() {},
    };
  };
  const elements = {
    "msig-m": control(2),
    "msig-n": control(3),
    "msig-threshold-slider": control(),
    "msig-threshold-ticks": control(),
    "msig-m-number": control(2),
    "msig-n-number": control(3),
    "msig-threshold-control": control(),
    "msig-threshold-lock": control(),
    "msig-one-of-n-warning": control(),
  };
  elements["msig-threshold-lock"].hidden = true;
  elements["msig-one-of-n-warning"].hidden = true;
  const translations = [];
  const hodlTText = (key, vars) => {
    translations.push({ key, vars });
    return "translated";
  };
  const documentStub = {
    getElementById: (id) => elements[id] || null,
    querySelectorAll: () => [],
    createDocumentFragment: () => ({ appendChild() {} }),
    createElement: () => control(),
  };
  const stubs = {
    document: documentStub,
    hodlMsigSliderBaseMax: 9,
    hodlMsigSliderLimit: 15,
    hodlTText,
    hodlMsigThresholdPointerValue: () => 1,
    hodlMsigs: [],
    hodlActiveMsig: 0,
    hodlMergeMsigXpubs: () => [],
    hodlReadMsigXpubs: () => [],
    hodlFillKeys() {},
    hodlInvalidateMsig() {},
  };
  const source = [
    loadSlice("hodlClampMsigThreshold"),
    loadSlice("hodlMsigKeyCountWaits"),
    loadSlice("hodlRenderMsigThreshold"),
    loadSlice("hodlSetMsigThresholds"),
    loadSlice("hodlChangeMsigThreshold"),
    loadSlice("hodlBindMsigThresholdSlider"),
  ].join("\n");
  const api = new Function("stubs", `
    const { ${Object.keys(stubs).join(", ")} } = stubs;
    ${source}
    return { hodlRenderMsigThreshold, hodlSetMsigThresholds, hodlChangeMsigThreshold, hodlBindMsigThresholdSlider };
  `)(stubs);
  api.hodlBindMsigThresholdSlider();
  api.hodlRenderMsigThreshold();
  return { api, elements, translations, documentStub, hodlTText };
}

function assertMsigOneOfNWarning(harness, shown, n) {
  const warning = harness.elements["msig-one-of-n-warning"];
  assert.equal(warning.hidden, !shown);
  if (!shown) {
    assert.equal(warning.textContent, "");
    return;
  }
  assert.equal(warning.textContent, "translated");
  assert.deepEqual(harness.translations.at(-1), { key: msigOneOfNNoteKey, vars: { n } });
}

test("the pre-derive 1-of-n caution is a polite status immediately after the lock line", () => {
  const lockAt = shell.indexOf('id="msig-threshold-lock"'), warningAt = shell.indexOf('id="msig-one-of-n-warning"');
  assert.ok(lockAt >= 0 && warningAt > lockAt, "the caution follows the quorum lock");
  const tagStart = shell.lastIndexOf("<p", warningAt);
  assert.equal(shell.slice(shell.indexOf("</p>", lockAt) + 4, tagStart).trim(), "", "no other element separates them");
  const tag = shell.slice(tagStart, shell.indexOf(">", warningAt) + 1);
  assert.ok(tag.includes('role="status"') || tag.includes('aria-live="polite"'), "updates are announced politely");
  assert.ok(tag.includes(" hidden"), "the caution ships hidden");
  assert.ok(!tag.includes("tabindex"), "the status is not focusable");
});

test("the committed quorum shows the caution for 1-of-2, 1-of-3, and 1-of-15 only", () => {
  const harness = msigOneOfNControls();
  for (const [m, n, shown] of [[1, 2, true], [1, 3, true], [1, 15, true], [2, 3, false], [3, 3, false], [1, 1, false]]) {
    harness.elements["msig-m"].value = String(m);
    harness.elements["msig-n"].value = String(n);
    harness.translations.length = 0;
    harness.api.hodlRenderMsigThreshold();
    assertMsigOneOfNWarning(harness, shown, n);
  }
});

test("number boxes wait for a committed key count, and boxes and slider agree", () => {
  const quorum = (harness) => [Number(harness.elements["msig-m"].value), Number(harness.elements["msig-n"].value)];
  const typing = msigOneOfNControls();
  typing.elements["msig-n-number"].value = "1";
  typing.elements["msig-n-number"].fire("input");
  assert.deepEqual(quorum(typing), [2, 3], "the first digit of 12 is not committed");
  assertMsigOneOfNWarning(typing, false, 3);
  typing.elements["msig-n-number"].value = "12";
  typing.elements["msig-n-number"].fire("input");
  assertMsigOneOfNWarning(typing, false, 12);
  typing.elements["msig-n-number"].fire("keydown", { key: "Enter" });
  assert.deepEqual(quorum(typing), [2, 12]);
  assertMsigOneOfNWarning(typing, false, 12);
  typing.elements["msig-m-number"].value = "1";
  typing.elements["msig-m-number"].fire("input");
  assert.deepEqual(quorum(typing), [1, 12]);
  assertMsigOneOfNWarning(typing, true, 12);

  const boxes = msigOneOfNControls();
  boxes.elements["msig-n-number"].value = "1";
  boxes.elements["msig-n-number"].fire("change");
  assert.deepEqual(quorum(boxes), [1, 1]);
  assertMsigOneOfNWarning(boxes, false, 1);
  boxes.elements["msig-n-number"].value = "3";
  boxes.elements["msig-n-number"].fire("change");
  assert.deepEqual(quorum(boxes), [1, 3]);
  assertMsigOneOfNWarning(boxes, true, 3);
  boxes.elements["msig-m-number"].value = "2";
  boxes.elements["msig-m-number"].fire("input");
  assert.deepEqual(quorum(boxes), [2, 3]);
  assertMsigOneOfNWarning(boxes, false, 3);

  boxes.elements["msig-m"].value = "1";
  boxes.elements["msig-m"].fire("input");
  assertMsigOneOfNWarning(boxes, true, 3);
  boxes.elements["msig-n"].value = "1";
  boxes.elements["msig-n"].fire("input");
  assert.deepEqual(quorum(boxes), [1, 1]);
  assertMsigOneOfNWarning(boxes, false, 1);
  boxes.elements["msig-n"].value = "3";
  boxes.elements["msig-n"].fire("input");
  assertMsigOneOfNWarning(boxes, true, 3);
  boxes.elements["msig-m"].value = "2";
  boxes.elements["msig-m"].fire("input");
  assertMsigOneOfNWarning(boxes, false, 3);
});

test("an imported 1-of-3 descriptor shows the quorum lock and the caution together", () => {
  const imported = hodlParseMsigDescriptor(`wsh(sortedmulti(1,${keyA}/0/*,${keyB}/0/*,${keyC}/0/*))`);
  const harness = msigOneOfNControls();
  harness.api.hodlChangeMsigThreshold("n", String(imported.n), true);
  harness.api.hodlChangeMsigThreshold("m", String(imported.m), true);
  assertMsigOneOfNWarning(harness, true, 3);
  const lock = new Function("document", "hodlTText", `${loadSlice("hodlSetMsigThresholdLock")}; return hodlSetMsigThresholdLock;`)(harness.documentStub, harness.hodlTText);
  lock(true);
  assert.equal(harness.elements["msig-threshold-lock"].hidden, false);
  assert.equal(harness.elements["msig-one-of-n-warning"].hidden, false);

  const importer = loadSlice("hodlImportMsigDescriptor");
  const nAt = importer.indexOf('hodlChangeMsigThreshold("n", String(imported.n), true)');
  const mAt = importer.indexOf('hodlChangeMsigThreshold("m", String(imported.m), true)');
  const lockAt = importer.indexOf("hodlSetMsigThresholdLock(true)");
  assert.ok(nAt >= 0 && mAt > nAt && lockAt > mAt, "the import commits the quorum before locking it");
});

test("restoring a saved 1-of-3 policy shows the caution, and restoring a 2-of-3 hides it", () => {
  const restore = loadSlice("hodlRestoreMsig");
  assert.ok(restore.includes('hodlSetMsigThresholds(state.fields.m || "2", state.fields.n || "3")'), "a saved quorum is restored through the real setter");
  const harness = msigOneOfNControls();
  harness.api.hodlSetMsigThresholds("1", "3");
  assertMsigOneOfNWarning(harness, true, 3);
  harness.api.hodlSetMsigThresholds("2", "3");
  assertMsigOneOfNWarning(harness, false, 3);
});

async function deriveMsigForOneOfNTest(m, n, { accountWarning = null, customWarning = null } = {}) {
  const error = { textContent: "" };
  const stubs = {
    document: { getElementById: (id) => id === "msig-error" ? error : null },
    hodlValidatedMsigInputs: () => ({
      network: "mainnet",
      coinType: 0,
      count: 1,
      addressStart: 0,
      branchStart: 0,
      branchRange: 1,
      n,
      m,
      kind: "p2wsh",
      purpose: 48,
      hardening: null,
      legacyStandard: "bip48",
      nodes: [],
      xpubs: [],
      keyTokens: [],
      accountSummary: { account: 0, mixed: false },
      accountWarning,
      customWarning,
      specCustom: false,
    }),
    hodlMsigKeysSorted: () => true,
    hodlMsigBranchDescriptor: () => "descriptor",
    hodlMsigAddressRow: (descriptor, kind, network, branch, index) => ({ branch, index }),
    hodlDescriptorWithChecksum: (descriptor) => descriptor,
    hodlAddressBranchRole: (branch) => branch,
    hodlAddressBranchLabel: (branch) => String(branch),
    hodlNote: (key, vars = {}) => ({ key, vars }),
    hodlMsigScriptOrder: () => "sorted",
    hodlWatchOnlyMultipathDescriptor: () => "wallet-descriptor",
    hodlAssertDerivationActive() {},
    hodlCaptureMsig() {},
    hodlSnapshotMsigSummary() {},
    hodlCommitDerivedMsig() {},
    hodlJournalLog() {},
    hodlFocusWalletResult() {},
    hodlSetWorkspaceError() {},
    hodlClearMsigOut() {},
    hodlErrorSpecFrom: () => null,
    HodlDerivationCancelledError: class extends Error {},
    hodlNetworkChoice: "mainnet",
    hodlMsigs: [{}],
    hodlActiveMsig: 0,
    hodlReadCoinType: () => 0,
    hodlNetworkFromCoinType: (coinType) => coinType === 0 ? "mainnet" : "testnet",
    hodlNetworkFamily: (network) => network,
    hodlError: (message) => { throw new Error(message); },
    hodlTText: (text) => text,
    hodlNetworkNames: { mainnet: "Mainnet", testnet: "Testnet" },
  };
  const buildSource = "async " + loadSlice("hodlBuildMsig");
  const harness = new Function("stubs", `
    const { ${Object.keys(stubs).join(", ")} } = stubs;
    let hodlDerivationGeneration = 1, hodlActiveDerivation = {}, hodlWalletResult = null;
    ${buildSource}
    return { build: hodlBuildMsig, wallet: () => hodlWalletResult };
  `)(stubs);
  const ok = await harness.build({ setTotal() {}, step() { return null; } });
  assert.ok(ok, error.textContent || "the multisig build failed");
  assert.equal(harness.wallet().network, "mainnet");
  return harness.wallet();
}

function msigMessagesForOneOfNTest(wallet) {
  const render = new Function(
    "hodlNoteKey",
    "hodlNote",
    "hodlEscapeHtml",
    "hodlFormatNote",
    "hodlTAttr",
    "hodlT",
    `${loadSlice("hodlNonStandardPathWarning")}
${loadSlice("hodlFarPathWarning")}
${loadSlice("hodlWalletMessages")}; return hodlWalletMessages;`,
  )(
    (note) => note.key,
    (key, vars) => ({ key, vars }),
    (text) => text,
    (note) => note.key === msigOneOfNNoteKey ? `one-of-${note.vars.n}` : "other",
    (text) => text,
    (text) => text,
  );
  return render(wallet, "multisig");
}

test("derived 1-of-n wallets carry the warning first, including after a snapshot restore", async () => {
  for (const n of [2, 3, 15]) {
    const wallet = await deriveMsigForOneOfNTest(1, n, {
      accountWarning: { key: "account", vars: {} },
      customWarning: { key: "custom", vars: {} },
    });
    assert.equal(wallet.warnings[0].key, msigOneOfNNoteKey);
    assert.equal(wallet.warnings[0].vars.n, n);
    assert.deepEqual(wallet.warnings.slice(1).map((warning) => warning.key), ["account", "custom"], "existing warnings retain their order after the new first warning");
    const restored = JSON.parse(JSON.stringify(wallet));
    assert.deepEqual(restored.warnings, wallet.warnings, "the warning survives the wallet snapshot round trip");
    if (n === 3) {
      const html = msigMessagesForOneOfNTest(restored), first = html.indexOf("<p>");
      assert.ok(first >= 0);
      assert.equal(html.slice(first + 3, html.indexOf("</p>", first)), "one-of-3", "the restored warning is the result's first paragraph");
    }
  }
  for (const [m, n] of [[2, 3], [3, 3], [1, 1]]) {
    const wallet = await deriveMsigForOneOfNTest(m, n);
    assert.ok(!wallet.warnings.some((warning) => warning.key === msigOneOfNNoteKey), `${m}-of-${n} carries no 1-of-n warning`);
  }
});
