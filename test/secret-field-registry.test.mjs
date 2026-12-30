// Field registry: every text-entry field in the shell is classified, and
// every secret-bearing one has a clearing path the tests can point at.
//
// The completeness sweep is the rule: add a field to src/shell.html without
// listing it in SECRET_FIELDS (with a clearing path) or PUBLIC_FIELDS (with
// a reason) and this suite fails. The clearing-path rows then pin WHERE the
// clear lives, so a refactor that drops one row's wiring fails here even
// when the targeted behavioral test was not watching that field.
// Run with `npm test` (part of the default and CI suites).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const read = (file) => readFileSync(join(root, file), "utf8");
const app = read("src/js/app.js");
const shell = read("src/shell.html");
const expandable = read("src/js/expandable.js");
const psbtEditor = read("src/js/psbt-editor.js");
const coreWallet = read("src/js/core-wallet-ui.js");
const lightning = read("src/js/lightning.js");
const codex32 = read("src/js/codex32.js");
const seedXor = read("src/js/seed-xor.js");

// A named top-level function body in app.js, for "this id is cleared in
// this function" probes.
const fnBody = (name) => {
  const start = app.indexOf(`function ${name}(`);
  assert.ok(start >= 0, `${name} not found`);
  const realStart = app.slice(Math.max(0, start - 6), start) === "async " ? start - 6 : start;
  const next = app.indexOf("\nfunction ", start + 1);
  const asyncNext = app.indexOf("\nasync function ", start + 1);
  const end = Math.min(...[next, asyncNext].filter((value) => value >= 0));
  return app.slice(realStart, end);
};

const lifecycle = fnBody("hodlInitSecretFieldAutoClear");
const journalFields = fnBody("hodlJournalClearFields");
const journalWipe = fnBody("hodlJournalWipeMem");
const journalEditor = fnBody("hodlJournalHideEditor");
const msigRestore = fnBody("hodlRestoreMsig");

// One slice of source around a marker, for "the change handler that reads
// this file input resets it right there" probes.
const around = (source, marker, span = 500) => {
  const at = source.indexOf(marker);
  assert.ok(at >= 0, `marker not found: ${marker}`);
  return source.slice(at, at + span);
};

// An inline `element.onclick = () => { ... };` handler, from the assignment
// to its matching closing brace. Fails loudly if the marker is gone, so a
// rename cannot silently drop the handler from the Undo sweep.
const inlineHandler = (marker) => {
  const at = app.indexOf(marker);
  assert.ok(at >= 0, `inline handler not found: ${marker}`);
  const open = app.indexOf("{", at);
  assert.ok(open >= 0, `inline handler has no body: ${marker}`);
  let depth = 0;
  for (let i = open; i < app.length; i += 1) {
    if (app[i] === "{") depth += 1;
    else if (app[i] === "}") {
      depth -= 1;
      if (depth === 0) return app.slice(at, i + 1);
    }
  }
  assert.fail(`inline handler is not closed: ${marker}`);
};

// id → probe. Every probe is a regex run against the named source; the row
// says in one sentence why the field is security-critical.
const CLEARING_PATHS = [
  {
    ids: ["dice", "hex", "bin", "base4", "base8", "base32", "base64", "seed", "seed-numbers", "key", "pass", "cards", "direct-cards"],
    why: "Key Station: raw entropy transcripts, seed words, passphrases, private keys",
    probe: (id) => assert.ok(lifecycle.includes(`"${id}"`), `#${id} missing from the lifecycle field sweep`),
  },
  {
    ids: ["psbt-key", "psbt-pass", "psbt-text", "psbt-ax-transcript", "psbt-audit-before", "psbt-rbf-original", "nonce-key", "nonce-pass", "nonce-text", "descriptor-reuse-text"],
    why: "PSBT/Nonce stations: session keys, pasted PSBTs (xprvs in proprietary fields), anti-exfil transcript, a descriptor pasted for the key-reuse check (an xprv by mistake)",
    probe: (id) => assert.ok(lifecycle.includes(`"${id}"`) && fnBody("hodlEndPsbtSession").includes(`"${id}"`), `#${id} missing from the PSBT lifecycle/session-end sweeps`),
  },
  {
    ids: ["bip85-key"],
    why: "BIP-85 parent root key (auto-filled from the session pick)",
    probe: (id) => assert.ok(lifecycle.includes(`"${id}"`), `#${id} missing from the lifecycle sweep`),
  },
  {
    ids: ["sp-key", "sp-pass", "sp-recipients", "sp-send-vins", "sp-verify-vins", "sp-verify-outputs", "sp-label", "sp-payname"],
    why: "Silent Payments: session key/passphrase and per-input derivation detail",
    probe: (id) => assert.ok(lifecycle.includes(`"${id}"`), `#${id} missing from the lifecycle sweep`),
  },
  {
    ids: ["bip47-key", "bip47-pass"],
    why: "BIP-47 station: session key and passphrase (preview only)",
    probe: (id) => {
      assert.ok(fnBody("hodlBip47WipeSource").includes(`"${id}"`), `#${id} missing from the BIP-47 wipe`);
      assert.match(fnBody("hodlBip47WipeMem"), /hodlBip47WipeSource\(\)/, "the full BIP-47 wipe includes the source wipe");
      assert.match(lifecycle, /hodlBip47WipeMem\(\)/, "End Session and pagehide must reach the BIP-47 wipe");
    },
  },
  {
    ids: ["bip322-address","bip322-message","bip322-signature"],
    why: "Messages and proofs can reveal linked transactions",
    probe: (id) => {
      assert.ok(lifecycle.includes("hodlBip322?.clear()"));
      const view = read("src/js/bip322-view.js");
      assert.ok(view.includes('"' + id.slice(7) + '"'));
      assert.match(view, /for \(const \w+ of \w+\) \w+\.value = ""/);
    },
  },
  {
    ids: ["ln-seed", "ln-pass", "ln-inv-input"],
    why: "Lightning: aezeed cipher seed and passphrase, and the pasted invoice/offer (a payment request that must not outlive the session)",
    probe: (id) => {
      if (id === "ln-inv-input") {
        assert.match(lightning, /function hodlLnInvWipeMem\(\) \{[\s\S]*?getElementById\("ln-inv-input"\)[\s\S]*?input\.value = ""/, `#${id} must be emptied by the invoice wipe`);
        assert.match(lightning, /export function hodlLnWipeMem\(\) \{[\s\S]*?hodlLnInvWipeMem\(\)/, "hodlLnWipeMem must reach the invoice wipe");
        assert.match(lifecycle, /hodlLnWipeMem\(\)/, "End Session and pagehide must reach the Lightning wipe");
        return;
      }
      assert.ok(lifecycle.includes(`"${id}"`), `#${id} missing from the lifecycle sweep`);
    },
  },
  {
    ids: ["codex32-shares", "codex32-reveal", "codex32-out"],
    why: "Codex32 MS1 shares and secrets typed by the user, and the recovered secret, derived share and master seed shown",
    probe: () => {
      assert.match(lifecycle, /hodlCodex32Wipe\(\)/, "End Session and pagehide must reach the Codex32 wipe");
      assert.match(codex32, /export function hodlCodex32Wipe\(\) \{[\s\S]*?clearResult\(\)/,
        "the Codex32 wipe clears its retained result; populated fields are checked in codex32.test.mjs");
    },
  },
  {
    ids: ["seedxor-original", "seedxor-part-a", "seedxor-part-b", "seedxor-part-c", "seedxor-part-d"],
    why: "Seed XOR original and parts are seed backups (preview only)",
    probe: (id) => {
      assert.match(seedXor, /querySelectorAll\("#seedxor-card textarea"\)/, "the Seed XOR wipe covers every phrase field");
      assert.match(seedXor, /field\.value = ""/, "the Seed XOR wipe clears fields by assignment");
      assert.match(lifecycle, /seedXorWipeMem\(\)/, "End Session and pagehide must reach the Seed XOR wipe");
      assert.ok(seedXor.includes("seedxor-original") && seedXor.includes("seedxor-part-${letter}"), "the original and dynamic part fields are wired into Seed XOR");
    },
  },
  {
    ids: ["journal-create-password", "journal-create-confirm", "journal-open-password", "journal-search", "journal-file"],
    why: "Journal: passwords and saved-record searches",
    probe: (id) => assert.ok(journalFields.includes(`"${id}"`), `#${id} missing from the journal field clear`),
  },
  {
    ids: ["journal-input", "journal-phrase", "journal-label", "journal-entry-notes"],
    why: "Legacy Journal editor: raw recovery input, seed or passphrase, and user-supplied labels and notes",
    probe: (id) => {
      assert.ok(journalEditor.includes(`"${id}"`), `#${id} missing from the saved-record editor clear`);
      assert.match(journalEditor, /field\.value = ""/, "closing the editor must erase its temporary values");
      assert.match(journalWipe, /hodlJournalHideEditor\(\)/, "Journal Clear must close and scrub the saved-record editor");
      assert.match(lifecycle, /hodlJournalWipeMem\(\)/, "End Session and pagehide must reach the Journal wipe");
    },
  },
  {
    ids: ["journal-report-file"],
    why: "Read-only report picker is cleared on consumption and Journal teardown",
    probe: (id) => assert.ok(fnBody("hodlJournalClearReport").includes(`"${id}"`) && /file\.value = ""/.test(fnBody("hodlJournalClearReport"))),
  },
  {
    ids: ["journal-state-text", "journal-state-private", "journal-saved-state-text", "journal-saved-state-private"],
    why: "Session snapshot: with the private box ticked it holds the whole session's recovery texts",
    probe: (id) => {
      assert.ok(journalWipe.includes(`"${id}"`), `#${id} must be dropped by the journal Clear`);
      if (id.endsWith("-text")) assert.match(journalWipe, /field\.textContent = ""/, "Clear must empty the snapshot");
      else assert.match(journalWipe, /privateBox\.checked = false/, "Clear must untick the private box");
    },
  },
  {
    ids: ["journal-notes-text", "journal-log-out"],
    why: "Session notepad and session log — free text; Clear drops them with the password (#522)",
    probe: (id) => {
      assert.ok(journalWipe.includes(`"${id}"`), `#${id} missing from the journal full wipe`);
      assert.match(journalWipe, /wipeJournal\(hodlJournal\)/, "Clear must wipe the journal's in-memory session text");
    },
  },
  {
    ids: ["msig-descriptor"],
    why: "MultiSig descriptor (watch-only, but a session's form does not survive page hide)",
    probe: (id) => assert.ok(msigRestore.includes(`"${id}"`) && /hodlMsigs\s*=\s*hodlMsigs\.map/.test(lifecycle), `#${id} must be re-rendered from a reset state on lifecycle`),
  },
  {
    ids: ["msig-x-0", "msig-x-1", "msig-x-2"],
    why: "MultiSig cosigner key fields (rebuilt from the tab state on restore)",
    probe: () => {
      assert.match(lifecycle, /hodlMsigs\s*=\s*hodlMsigs\.map/, "lifecycle must reset every multisig tab's state");
      assert.match(msigRestore, /hodlFillKeys\(state\.fields\.xpubs \|\| \[\], state\.fields\.specs\)/, "restore must rebuild the cosigner rows from that state");
    },
  },
  {
    ids: ["psbted-text"],
    why: "PSBT editor's working document (base64/hex; may embed an xprv)",
    probe: () => assert.match(psbtEditor, /\$\("psbted-wipe"\)\.onclick[\s\S]*?text\.value = ""[\s\S]*?\$\("psbted-compare-go"\)/, "the editor wipe must empty #psbted-text"),
  },
  {
    ids: ["psbted-compare-text"],
    why: "PSBT editor's comparison paste",
    probe: () => {
      assert.match(psbtEditor, /\$\("psbted-wipe"\)\.onclick[\s\S]*?compareText\.value = ""/, "the editor wipe must empty #psbted-compare-text");
      assert.match(psbtEditor, /\$\("psbted-compare-clear"\)\.addEventListener\("click"[\s\S]*?compareText\.value = ""/, "the compare clear must empty it too");
    },
  },
  {
    ids: ["exp-text"],
    why: "Expand overlay's full-value editor (a PSBT pair value can be a whole previous transaction)",
    probe: () => {
      assert.match(expandable, /const release = \(\) => \{[\s\S]*?text\.value = ""/, "the overlay release must empty #exp-text");
      assert.match(expandable, /const close = \(\) => \{[\s\S]*?release\(\)/, "close must release");
      assert.match(expandable, /addEventListener\("pagehide", teardown\)/, "pagehide must release");
    },
  },
  {
    ids: ["wallet-labels-file"],
    why: "wallet labels can contain private scan keys, including in a pending file read",
    probe: () => {
      const panel = read("src/js/bip329-view.js");
      assert.match(around(panel, 'file.addEventListener("change"'), /reset\(\);/);
      assert.match(around(panel, "function reset("), /file\.value = ""/);
      assert.match(lifecycle, /hodlWalletLabels\?\.wipe\(\)/);
    },
  },
  {
    // File inputs hold no content once consumed, but the reset is what lets
    // "pick the same file again" work AND keeps the fake path off screen.
    ids: ["psbt-file", "psbt-audit-file", "psbt-rbf-file", "nonce-file", "psbt-nonce-history-file", "journal-notes-file", "journal-keymanager-file", "msig-backup-file"],
    why: "file pickers for PSBT / nonce / journal / vault / encrypted multisig backup uploads (reset on consume)",
    probe: (id) => assert.match(around(app, `getElementById("${id}")`), /value = ""/, `#${id} must be reset on consume`),
  },
  {
    ids: ["psbted-file"],
    why: "the PSBT editor's file picker (reset on consume)",
    probe: () => assert.match(around(psbtEditor, `$("psbted-file")`), /file\.value = ""/, "#psbted-file must be reset on consume"),
  },
  {
    ids: ["ln-hsm-file"],
    why: "the Core Lightning hsm_secret file picker (the bytes are zeroed on consume; Clear resets the input)",
    probe: (id) => {
      assert.match(lightning, /bytes\.fill\(0\)/, `#${id}: the file bytes must be zeroed`);
      // The Clear button must reset the picker too: slice its handler so a
      // stray `input.value = ""` elsewhere in the module cannot satisfy it.
      const wipe = lightning.match(/getElementById\("ln-wipe"\)\.onclick = \(\) => \{([\s\S]*?)\n  \};/);
      assert.ok(wipe, "the Clear handler exists");
      assert.ok(wipe[1].includes(`"${id}"`), `#${id} must be reset by the Clear button`);
      assert.match(wipe[1], /field\.value = ""/, `#${id} must be reset by the Clear button`);
    },
  },
  {
    ids: ["watch-policy-text", "watch-policy-owner", "watch-policy-recovery", "watch-policy-blocks"],
    why: "Public keys and policies can link addresses",
    probe: (id) => {
      assert.ok(lifecycle.includes("hodlWatchPolicy?.clear()"));
      const sweep = lifecycle.match(/for \(const id of \[("watch-policy-text"[^\]]*)\]\) \{\s*try \{ const field = document\.getElementById\(id\); if \(field\) field\.value = ""; \} catch \{\}/);
      assert.ok(sweep?.[1].includes('"' + id + '"'), "#" + id + " must clear without a mounted view");
      const view = read("src/js/watch-policy-view.js");
      const inputs = view.match(/const inputs = \[([^\]]*)\]\.map\(field\);/);
      assert.ok(inputs?.[1].includes('"' + id.slice(13) + '"'), "#" + id + " must be in the mounted view's input array");
      assert.match(view, /function clear\(\) \{\s*for \(const input of inputs\) input\.value = ""/);
    },
  },
  {
    ids: ["core-add-text"],
    why: "Core Wallet: the add-descriptor paste may carry an xprv",
    probe: () => assert.match(coreWallet, /wipe\.onclick[\s\S]*?addText\.value = ""/, "the Core Wallet wipe must empty #core-add-text"),
  },
  {
    ids: ["core-file"],
    why: "the Core Wallet file picker (reset on consume)",
    probe: () => assert.match(coreWallet, /file\.addEventListener\("change", \(\) => \{\s*const chosen = file\.files\?\.\[0\];\s*file\.value = "";/, "#core-file must be reset on consume"),
  },
];

const SECRET_FIELDS = CLEARING_PATHS.flatMap((row) => row.ids);

test("every registry id has its clearing path wired", () => {
  for (const row of CLEARING_PATHS) for (const id of row.ids) row.probe(id);
});

// Browser translation sends the page's text to an online service, so the page
// marks every element that shows a secret with translate="no"
// (src/js/text-services.js). A registered element that is not a form control
// displays its secret as page text and must carry the attribute itself.
test("registered elements that display secrets are withheld from browser translation", () => {
  for (const id of SECRET_FIELDS) {
    const tag = shell.match(new RegExp(`<(\\w+)\\b[^>]*\\sid="${id}"[^>]*>`));
    if (!tag || ["input", "textarea", "select"].includes(tag[1])) continue;
    assert.match(tag[0], /\stranslate="no"/, `#${id} shows a secret and must set translate="no"`);
  }
});

// The watch-policy result contains wallet-specific public data, including
// keys, paths and addresses. Keep both translation systems from processing it.
test("the watch-policy result is excluded from browser and application translation", () => {
  const tag = shell.match(/<div\b[^>]*\sid="watch-policy-result"[^>]*>/);
  assert.ok(tag, "the watch-policy result exists");
  assert.match(tag[0], /\sdata-i18n-skip(?:\s|>)/);
  assert.match(tag[0], /\stranslate="no"(?:\s|>)/);
});

// Settings and public helpers. Keep a one-sentence reason per field so the
// next field is classified consciously, not by default.
const PUBLIC_FIELDS = {
  "account": "derivation account index",
  "account-harden": "hardening toggle",
  "address-range": "address window setting",
  "address-start": "address window setting",
  "address-start-harden": "hardening toggle",
  "bip47-contact": "a pasted payment code — public data, decoded offline with no key",
  "bip47-notify-pub": "a manually supplied public key — public data, used only for the unverified override",
  "bip47-notify-tx": "a pasted raw transaction — public data, decoded offline with no key",
  "bip47-start": "BIP-47 payment-address start index setting",
  "bip85-bytes": "BIP-85 length setting",
  "bip85-index": "BIP-85 index setting",
  "bip85-pwdlen": "BIP-85 length setting",
  "branch-range": "address window setting",
  "branch-start": "address window setting",
  "branch-start-harden": "hardening toggle",
  "core-add-active": "editor policy checkbox",
  "core-add-internal": "editor policy checkbox",
  "core-reveal": "privacy reveal toggle — session state, not key material",
  "derivation-path": "public derivation path text",
  "journal-method": "saved-record input-method enum; contains no recovery text",

  "msig-account": "derivation setting",
  "msig-account-harden": "derivation setting",
  "msig-address-range": "derivation setting",
  "msig-address-start": "derivation setting",
  "msig-address-start-harden": "derivation setting",
  "msig-backup-xpub": "one of the multisig's xpubs, typed only to open an encrypted backup; text that looks like a private key or seed is emptied at once",
  "msig-branch-range": "derivation setting",
  "msig-branch-start": "derivation setting",
  "msig-branch-start-harden": "derivation setting",
  "msig-legacy-bip87": "script-policy checkbox",
  "msig-m": "quorum size",
  "msig-m-number": "quorum size",
  "msig-n": "quorum size",
  "msig-n-number": "quorum size",
  "msig-network": "network setting",
  "msig-network-harden": "hardening toggle",
  "msig-purpose": "purpose setting",
  "msig-purpose-harden": "hardening toggle",
  "msig-reuse-session-keys": "session-key checkbox",
  "network": "network setting",
  "network-harden": "hardening toggle",
  "ots-expected-digest": "the digest to compare against, taken from the public file being checked",
  "ots-header-hex": "a public Bitcoin block header",
  "ots-original-file": "the file being checked; hashed in the page, never stored",
  "ots-proof-file": "a public OpenTimestamps proof file",
  "ots-proof-hex": "a public OpenTimestamps proof",
  "psbted-insane": "editor policy checkbox",
  "seedxor-reveal": "privacy reveal toggle — session state, not key material",
  "purpose": "purpose setting",
  "purpose-harden": "hardening toggle",
  "sp-account": "derivation setting",
  "sp-verify-labels": "label index settings",
  "vanity-account-count": "grind range setting",
  "vanity-account-start": "grind range setting",
  "vanity-count": "grind range setting",
  "vanity-first": "stop-on-first checkbox",
  "vanity-length": "grind range setting",
  "vanity-prefix": "the desired address prefix — public output text, not key material",
  "vanity-start": "grind range setting",
  "vanity-workers": "worker-count setting",
  "codex32-index": "target share index character, not key material",
};

test("the registry covers every known secret-bearing field", () => {
  for (const id of ["dice", "pass", "seed", "key", "bip85-key", "sp-key", "psbt-key", "nonce-key", "ln-seed", "journal-search", "journal-input", "journal-phrase", "journal-label", "journal-entry-notes", "journal-state-text", "psbted-text", "msig-descriptor", "exp-text"]) {
    assert.ok(SECRET_FIELDS.includes(id), `#${id} is secret but missing from the registry`);
  }
});

test("every shell field is classified as secret (cleared) or public (settings)", () => {
  const fields = [...shell.matchAll(/<(input|textarea)\b[^>]*>/g)].map(([tag]) => tag.match(/\sid="([^"]*)"/)?.[1]).filter(Boolean);
  const known = new Set([...SECRET_FIELDS, ...Object.keys(PUBLIC_FIELDS)]);
  assert.ok(fields.length > 0, "the sweep read no fields — the shell changed shape");
  for (const id of fields) {
    assert.ok(known.has(id), `#${id} is unclassified: add it to SECRET_FIELDS (with a clearing path) or PUBLIC_FIELDS (with a reason)`);
  }
  // No stale entries either: a removed field must not linger in the lists.
  // (The completeness sweep reads input/textarea tags; a registry id may be
  // another element, like the pre the session log renders into.)
  const inShell = (id) => shell.includes(`id="${id}"`);
  for (const id of known) {
    assert.ok(inShell(id) || ["hex", "bin", "base4", "base8", "base32", "base64", "seed", "seed-numbers", "key", "cards", "direct-cards", "exp-text"].includes(id),
      `#${id} is classified but no longer in the shell`);
  }
});

// Clear must be an assignment. execCommand("delete") and setRangeText both
// leave the old text in the field's Undo history, where execCommand("undo")
// brings it back (measured in Chrome, Edge and Firefox, 2026-10-27). The
// Journal notes field is the one place Undo is intended. The module Clear
// handlers are already pinned to `.value = ""` by their probes above.
const CLEAR_HANDLERS = {
  hodlInitSecretFieldAutoClear: lifecycle,
  hodlEndPsbtSession: fnBody("hodlEndPsbtSession"),
  hodlWipeActiveKey: fnBody("hodlWipeActiveKey"),
  hodlWipeActiveMsig: fnBody("hodlWipeActiveMsig"),
  bip85Wipe: inlineHandler('document.getElementById("bip85-wipe").onclick = () => {'),
  spWipe: inlineHandler('document.getElementById("sp-wipe").onclick = () => {'),
  hodlJournalClearFields: journalFields,
  hodlJournalWipeMem: journalWipe,
  hodlJournalHideEditor: journalEditor,
  hodlJournalClearReport: fnBody("hodlJournalClearReport"),
  hodlRestoreMsig: msigRestore,
};

test("no Clear handler uses an editing command that keeps text in Undo", () => {
  for (const [name, source] of Object.entries(CLEAR_HANDLERS)) {
    assert.ok(!source.includes("execCommand"), `${name} clears with execCommand, which keeps the text in Undo`);
    assert.ok(!source.includes("setRangeText"), `${name} clears with setRangeText, which keeps the text in Undo`);
  }
});

test("app.js calls document.execCommand only in the Journal notes field", () => {
  const journal = fnBody("hodlJournalCommitNoteClock");
  assert.ok(journal.length < app.length / 4, "hodlJournalCommitNoteClock's body must be a bounded slice of app.js");
  const total = app.split("execCommand(").length - 1;
  const inside = journal.split("execCommand(").length - 1;
  assert.equal(total, inside, "app.js calls execCommand outside hodlJournalCommitNoteClock: editing commands keep text in Undo, so Clear must assign .value = \"\"");
});

test("no other module calls document.execCommand except the clipboard's copy fallback", () => {
  const dir = join(root, "src/js");
  for (const name of readdirSync(dir).filter((file) => file.endsWith(".js") && file !== "app.js")) {
    const source = readFileSync(join(dir, name), "utf8");
    const calls = source.match(/execCommand\([^)]*\)/g) || [];
    if (name === "clipboard.js") {
      for (const call of calls) assert.equal(call, 'execCommand("copy")', `clipboard.js may only call execCommand("copy"), found ${call}`);
    } else {
      assert.equal(calls.length, 0, `${name} calls execCommand: editing commands keep text in Undo, so a Clear must assign .value = ""`);
    }
  }
});

// The Key Station's Clear builds a fresh key and re-renders the form, which
// drops the old field nodes. Measured in CI (Firefox, Chrome): a dropped #seed
// still held its text. The handler must empty the fields in place first.
test("the Key Station Clear empties its secret fields in place before the form re-renders", () => {
  const body = fnBody("hodlWipeActiveKey");
  const empty = body.indexOf('el.value = ""');
  const restore = body.indexOf("hodlRestoreKey()");
  assert.ok(empty >= 0 && restore > empty, 'hodlWipeActiveKey must assign "" to the secret fields before hodlRestoreKey re-renders the form');
  for (const id of ["dice", "hex", "bin", "base4", "base8", "base32", "base64", "seed", "seed-numbers", "key", "cards", "direct-cards"]) {
    assert.ok(body.includes(`"${id}"`), `hodlWipeActiveKey must empty #${id} in place`);
  }
  assert.ok(body.includes(".dice-input-highlight"), "hodlWipeActiveKey must empty the highlight mirrors, which repeat the typed text");
  // The transcript panels: whatever the pagehide sweep empties, Clear empties too.
  const sweep = fnBody("hodlInitSecretFieldAutoClear").match(/for \(let id of \[([^\]]+)\]\) \{\s*let panel/);
  assert.ok(sweep, "the pagehide sweep's transcript-panel list was not found");
  const panelIds = [...sweep[1].matchAll(/"([^"]+)"/g)].map((match) => match[1]);
  assert.ok(panelIds.length >= 5, "the pagehide sweep's transcript-panel list looks truncated");
  for (const id of panelIds) {
    assert.ok(body.includes(`"${id}"`), `hodlWipeActiveKey must empty #${id}, which the pagehide sweep empties`);
  }
  assert.ok(body.includes("delete el.dataset.previousValue"), "hodlWipeActiveKey must drop the dice field's previous-text copy");
  assert.ok(body.includes("hodlPassphraseVaultField.clear()") && body.includes("getElementById(\"pass\")"), "hodlWipeActiveKey must empty the BIP39 passphrase field");
});

// MultiSig's Clear re-renders the station the same way (measured in CI: a
// dropped #msig-x-0 still held its text), so it empties the cosigner fields
// in place first.
test("the MultiSig Clear empties its cosigner fields in place before the station re-renders", () => {
  const body = fnBody("hodlWipeActiveMsig");
  const empty = body.indexOf('[id^="msig-x-"]');
  const restore = body.indexOf("hodlRestoreMsig()");
  assert.ok(empty >= 0 && restore > empty, "hodlWipeActiveMsig must empty the msig-x-* fields before hodlRestoreMsig re-renders the station");
  assert.ok(body.includes('el.value = ""'), "hodlWipeActiveMsig must empty the cosigner fields by assignment");
});
