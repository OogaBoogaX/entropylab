// Core Wallet tab UI: upload a Bitcoin Core descriptor-wallet wallet.dat,
// see every record decoded, watch the verifier re-check the file's claims,
// and append further descriptors (watch-only or, into a wallet that already
// signs, private) before downloading the rebuilt database.
//
// All parsing, verification and byte-building lives in the pure
// hodlCoreWallet global (src/js/core-wallet.js); this module only renders
// the document and wires the controls, the same split the PSBT editor keeps
// between psbt-wasm.js and psbt-editor.js.
import { t, tAttr, tHtml } from "./i18n.js";
import { expandableHtml, initExpandable } from "./expandable.js";
import { base58checkDecode } from "./base58.js";
import { isMainnetPrivateKeyText } from "./online-lock.js";

const escapeHtml = (text) =>
  String(text).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");

const bytesToHex = (bytes) => [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");

// Bitcoin Core writes a descriptor record in its public form (the keys sit in
// walletdescriptorkey records), but the file shown here can come from
// anywhere: a descriptor the reader cannot tell is public is shown as a
// private one, so it is redacted until revealed and its copy stays within
// EntropyLab (#1347). The rule is the reader's: fail closed.
export const descriptorHoldsSecret = (text) => !hodlCoreWallet.descriptorIsPublic(text, base58checkDecode);
// A redacted row says how long the value is. The UTF-8 copy made to count a
// text's bytes is zeroed as soon as it is counted.
const utf8ByteCount = (text) => {
  const bytes = new TextEncoder().encode(text);
  const count = bytes.length;
  bytes.fill(0);
  return count;
};

// wallet.dat files of used wallets carry their transaction history; the cap
// keeps a hostile or accidental multi-gigabyte file from stalling the tab.
export const CORE_WALLET_MAX_BYTES = 64 * 1024 * 1024;
const CORE_WALLET_NETWORKS = ["mainnet", "testnet", "signet", "regtest"];
// Record names Bitcoin Core writes that never hold a private or encrypted key
// (walletdb.cpp DBKeys). Every other record (key, wkey, ckey, mkey,
// walletdescriptorkey, walletdescriptorckey, and any name Core does not
// write) counts as private material, so an unknown or orphaned record fails
// closed.
const CORE_WALLET_PUBLIC_RECORDS = new Set([
  "acentry", "activeexternalspk", "activeinternalspk", "bestblock", "bestblock_nomerkle", "cscript", "defaultkey",
  "destdata", "flags", "hdchain", "keymeta", "lockedutxo", "minversion", "name", "orderposnext", "pool", "purpose",
  "settings", "tx", "version", "walletdescriptor", "walletdescriptorcache", "walletdescriptorlhcache", "watchmeta", "watchs",
]);
const OTHER_RECORD_RENDER_LIMIT = 200;

const OUTPUT_TYPE_NAMES = [
  () => t("Legacy (P2PKH)"),
  () => t("Nested SegWit (P2SH-P2WPKH)"),
  () => t("Native SegWit (P2WPKH)"),
  () => t("Taproot (P2TR)"),
];
const outputTypeName = (type) => (OUTPUT_TYPE_NAMES[type] ?? (() => t("unknown type {n}", { n: type })))();

// A u64 creation time can sit outside the Date range; toISOString() would
// throw and blank the whole report.
const createdText = (seconds) => {
  const date = new Date(seconds * 1000);
  return Number.isNaN(date.getTime()) ? t("{n} (outside the date range)", { n: seconds }) : date.toISOString();
};

// A check's tone reads as a verdict word in the inspector's status colours.
const TONE_VERDICT = {
  ok: ["psbt-ok", () => t("Passed")],
  warn: ["psbt-warn", () => t("Warning")],
  bad: ["psbt-bad", () => t("Failed")],
};
const toneVerdict = (tone) => TONE_VERDICT[tone] ?? ["psbt-warn", () => t("Unknown")];

export const initCoreWallet = ({ deps, onImportIntoStation, copyIcon, copiedIcon, onlineLock = null } = {}) => {
  const upload = document.getElementById("core-upload");
  if (!upload) return;
  const $ = (id) => document.getElementById(id);
  const file = $("core-file"), download = $("core-download"), wipe = $("core-wipe");
  const error = $("core-error"), out = $("core-out"), reveal = $("core-reveal");
  const addSection = $("core-add"), addText = $("core-add-text"), addInternal = $("core-add-internal");
  const addActive = $("core-add-active"), addGo = $("core-add-go");

  let doc = null; // parsed wallet document; null when nothing is loaded
  // Bumped by every wipe: a file read still awaiting its bytes when a wipe
  // runs must not load (or clear) anything once it settles (CodeRabbit, #1771).
  let loadGeneration = 0;
  let fileName = "wallet.dat";
  let added = 0; // descriptors appended since upload

  // Unknown chains fail closed. A known mainnet watch-only wallet is not
  // private material; descriptor and legacy private/encrypted key records are.
  // A descriptor can also carry the key in its text, with no key record.
  // Every long letter-and-digit run in the text must be shown to be public;
  // anything else counts as a private key (GLM 5.3 on #1771: a boundary-based
  // pattern let a key with a character glued on, such as a trailing "h",
  // through). Public runs: an extended public key of exactly 111 characters,
  // a run of hex (descriptors take public keys and scripts in hex; their
  // private keys are WIF or extended), or a bech32 address.
  const CORE_WALLET_PUBLIC_EXTENDED = /^(?:[xyztuv]pub|[XYZTUV]pub)[1-9A-HJ-NP-Za-km-z]{107}$/;
  const CORE_WALLET_TESTNET_PUBLIC_EXTENDED = /^(?:[tuv]pub|[TUV]pub)/;
  const CORE_WALLET_BECH32_ADDRESS = /^(?:bc|tb|bcrt)1[02-9ac-hj-np-z]{8,87}$/i;
  // A private run is testnet only when it is plainly test-shaped: a tprv-family
  // extended key, or a WIF that starts with c or 9 at its exact length.
  const CORE_WALLET_TESTNET_PRIVATE = /^(?:[tuv]prv|[TUV]prv)[1-9A-HJ-NP-Za-km-z]{107}$|^c[1-9A-HJ-NP-Za-km-z]{51}$|^9[1-9A-HJ-NP-Za-km-z]{50}$/;
  // A shape match alone is not enough for either exemption (CodeRabbit on
  // #1771: "xpub" + a WIF + filler is 111 Base58 characters). The run must
  // also decode as Base58Check to the key it looks like: an extended key of
  // 78 bytes whose key byte is 02/03 (public) or 00 (private), or a WIF with
  // the test-network version byte. A run that fails stays private and mainnet.
  const coreWalletDecodes = (run, check) => {
    let payload = null;
    try {
      payload = base58checkDecode(run);
      return check(payload) === true;
    } catch {
      return false;
    } finally {
      payload?.fill?.(0);
    }
  };
  const coreWalletIsPublicExtended = (run) => {
    if (!CORE_WALLET_PUBLIC_EXTENDED.test(run)) return false;
    return coreWalletDecodes(run, (payload) => payload.length === 78 && (payload[45] === 2 || payload[45] === 3));
  };
  const coreWalletIsTestnetPrivate = (run) => {
    if (!CORE_WALLET_TESTNET_PRIVATE.test(run)) return false;
    if (run.length === 111) return coreWalletDecodes(run, (payload) => payload.length === 78 && payload[45] === 0);
    return coreWalletDecodes(run, (payload) => payload[0] === 0xef && (payload.length === 33 || (payload.length === 34 && payload[33] === 1)));
  };
  const descriptorTextKeys = (text) => {
    let holdsPrivate = false, mainnetPrivate = false, mainnetPublic = false;
    for (const run of text.match(/[A-Za-z0-9]{40,}/g) ?? []) {
      if (/^[0-9a-fA-F]+$/.test(run) || CORE_WALLET_BECH32_ADDRESS.test(run)) continue;
      if (coreWalletIsPublicExtended(run)) {
        if (!CORE_WALLET_TESTNET_PUBLIC_EXTENDED.test(run)) mainnetPublic = true;
        continue;
      }
      holdsPrivate = true;
      if (!coreWalletIsTestnetPrivate(run)) mainnetPrivate = true;
    }
    return { holdsPrivate, mainnetPrivate, mainnetPublic };
  };
  const descriptorInfo = (entry) => {
    if (typeof entry?.descriptor !== "string") throw new TypeError();
    const texts = [entry.descriptor];
    if (entry.privateDescriptor != null) {
      if (typeof entry.privateDescriptor !== "string") throw new TypeError();
      texts.push(entry.privateDescriptor);
    }
    const keyRecords = entry.keys.length > 0;
    let holdsPrivate = keyRecords;
    let mainnet = false;
    for (const text of texts) {
      const keys = descriptorTextKeys(text);
      const mainnetText = keys.mainnetPrivate || isMainnetPrivateKeyText(text);
      if (mainnetText || keys.holdsPrivate) holdsPrivate = true;
      // A DER key record has no network of its own. Its descriptor's extended
      // public key can establish one; otherwise the wallet's chain decides.
      if (mainnetText || (keyRecords && keys.mainnetPublic)) mainnet = true;
    }
    return { privateMaterial: holdsPrivate, mainnet };
  };
  const privateMaterial = (parsed, details = null) => {
    try {
      let mainnet = false;
      let holdsPrivate = !CORE_WALLET_NETWORKS.includes(parsed?.network);
      for (const record of parsed.records) {
        if (!CORE_WALLET_PUBLIC_RECORDS.has(record.name)) holdsPrivate = true;
        // A walletdescriptor record that could not be decoded has no text to
        // scan; its contents and key network are unknown, so fail closed.
        if (record.name === "walletdescriptor" && record.error) {
          holdsPrivate = true;
          mainnet = true;
        }
      }
      for (const entry of parsed.descriptors) {
        const info = descriptorInfo(entry);
        if (info.privateMaterial) holdsPrivate = true;
        if (info.mainnet) mainnet = true;
      }
      if (details) details.network = mainnet ? "mainnet" : parsed.network;
      return holdsPrivate;
    } catch {
      if (details) details.network = "mainnet";
      return true;
    }
  };
  const walletLockInfo = (parsed) => {
    const info = { network: null, privateMaterial: true };
    info.privateMaterial = privateMaterial(parsed, info);
    return info;
  };
  const fileLock = () => {
    if (typeof __ENTROPYLAB_PREVIEW__ === "undefined" || !__ENTROPYLAB_PREVIEW__) return null;
    return (onlineLock ?? globalThis.hodlFileLock) || null;
  };
  if (typeof __ENTROPYLAB_PREVIEW__ !== "undefined" && __ENTROPYLAB_PREVIEW__) {
    file.hodlWalletInfo = () => doc ? walletLockInfo(doc) : null;
  }

  // The shared overlay's copy button takes the app's icon pair; without it
  // the button is present but blank.
  initExpandable(copyIcon ? { copy: copyIcon, copied: copiedIcon } : {});

  const setError = (message) => {
    error.textContent = message || "";
  };

  // Actions stay disabled until there is something to act on.
  const setEnabled = (button, on) => {
    button.disabled = !on;
    button.setAttribute("aria-disabled", String(!on));
  };
  const syncAddGo = () => setEnabled(addGo, Boolean(doc && addText.value.trim()));

  // A report section opens on the hairline, a label with its count, and a
  // grey line saying what the section holds — the PSBT Inspector's shape.
  // Every value taken from the file goes through this: shown as public only
  // when the reader tells it is (verified, or a public form); otherwise
  // private DOM, redacted until revealed and hidden again on conceal, its
  // copy within EntropyLab.
  const fileValueHtml = (text, { label, isPublic = false, bytes } = {}) => (isPublic
    ? expandableHtml(text, { label })
    : reveal.checked
      ? expandableHtml(text, { label, privateValue: true })
      : `<span class="muted">${tHtml("present — {bytes} bytes, redacted", { bytes: bytes ?? utf8ByteCount(text) })}</span>`);

  const sectionHeadHtml = (label, count, description) =>
    `<hr class="result-divider"><p class="label">${label}${count === undefined ? "" : ` <span class="label-value">(${escapeHtml(String(count))})</span>`}</p><p class="muted label-description">${description}</p>`;

  const checksHtml = (checks) => {
    const bad = checks.filter((item) => item.tone === "bad").length;
    const warned = checks.filter((item) => item.tone === "warn").length;
    const unconfirmed = checks.filter((item) => item.tone === "warn" && item.unconfirmed === true).length;
    const [overallClass, overall] = bad
      ? ["psbt-bad", tHtml("{count} CHECK(S) FAILED", { count: bad })]
      : unconfirmed > 0
        ? ["psbt-warn", tHtml("NOT FULLY CHECKED: {count} KEY CACHE RECORD(S) COULD NOT BE CONFIRMED", { count: unconfirmed })]
        : warned
          ? ["psbt-warn", tHtml("ALL CHECKS PASSED WITH {count} WARNING(S)", { count: warned })]
          : ["psbt-ok", tHtml("ALL CHECKS PASSED")];
    const rows = checks
      .map((item) => {
        const [className, word] = toneVerdict(item.tone);
        return `<li data-tone="${escapeHtml(item.tone)}"><span class="label">${escapeHtml(item.label)}</span> — <span class="${className}">${escapeHtml(word())}</span><br><span class="muted">${escapeHtml(item.detail)}</span></li>`;
      })
      .join("");
    return `<section class="psbt-analysis-summary" data-core-checks aria-label="${tAttr("Wallet verification status")}"><p class="label">${tHtml("Wallet verification")}</p><p class="${overallClass}"><strong>${overall}</strong></p><ul>${rows}</ul><p class="edge-note is-private">${tHtml("Passed means only that the file’s records agree with each other. It does not show that the keys are backed up or that Bitcoin Core will load the file.")}</p></section>`;
  };

  const walletRowsHtml = () => {
    const rows = [];
    const push = (field, valueHtml) => rows.push(`<tr><td>${field}</td><td>${valueHtml}</td></tr>`);
    const privateKeys = doc.descriptors.reduce((count, entry) => count + entry.keys.length, 0);
    const encryptedKeys = doc.records.filter((record) => hodlCoreWallet.isEncryptedKeyRecord(record)).length;
    push(tHtml("Network"), doc.network ? escapeHtml(doc.network) : `<span class="psbted-note-bad">${tHtml("unknown application_id 0x{id}", { id: doc.applicationId.toString(16).padStart(8, "0") })}</span>`);
    push(tHtml("Wallet type"), privateKeys
      ? tHtml("signing ({count} private key record(s))", { count: privateKeys })
      : encryptedKeys
        ? tHtml("encrypted ({count} encrypted key record(s))", { count: encryptedKeys })
        : tHtml("watch-only"));
    push(tHtml("SQLite page size"), tHtml("{count} bytes", { count: doc.pageSize }));
    if (doc.meta.version !== undefined) push(tHtml("Client version"), escapeHtml(String(doc.meta.version)));
    if (doc.meta.minversion !== undefined) push(tHtml("Minimum client version"), escapeHtml(String(doc.meta.minversion)));
    if (doc.meta.flags !== undefined) push(tHtml("Wallet flags"), escapeHtml(hodlCoreWallet.flagNames(doc.meta.flags).join(", ") || t("none")));
    for (const [label, locator] of [[t("Best block"), doc.meta.bestBlock], [t("Best block (no merkle)"), doc.meta.bestBlockNoMerkle]]) {
      if (!locator) continue;
      // A locator hash is public when it is a block hash on its face (the
      // genesis block, or proof-of-work zeros off regtest).
      const proven = locator.hashes.every((hash) => hodlCoreWallet.locatorHashPublic(doc.network, hash));
      const summary = locator.hashes.length
        ? proven
          ? t("{count} hash(es), tip {hash}", { count: locator.hashes.length, hash: locator.hashes[0] })
          : ""
        : t("empty locator");
      push(escapeHtml(label), fileValueHtml(locator.hashes.join(" "), { label: `${label} hashes`, isPublic: proven, bytes: locator.hashes.length * 32 }) + (summary ? `<br><span class="muted">${escapeHtml(summary)}</span>` : ""));
    }
    push(tHtml("Records in main table"), escapeHtml(String(doc.rows.length)));
    if (added) push(tHtml("Added this session"), tHtml("{count} descriptor(s)", { count: added }));
    return `${sectionHeadHtml(tHtml("Wallet"), undefined, tHtml("What the file records about itself"))}
      <table class="psbted-pairs psbted-kv"><colgroup><col class="psbted-col-field"><col></colgroup><tbody>${rows.join("")}</tbody></table>`;
  };

  const descriptorHtml = (entry, index) => {
    // The heading names the descriptor's functions only when each is one
    // (a crafted descriptor can open with any word).
    const functions = entry.functions.length && entry.functions.every((name) => hodlCoreWallet.isDescriptorFunction(name))
      ? entry.functions.join(" → ")
      : t("unknown");
    // Inactive descriptors have no pointer to say which chain they are, so
    // read the branch step in front of the wildcard; the key origin's own
    // path contains /1h/ steps too, hence the wildcard anchor.
    const branch = entry.active
      ? (entry.active.internal ? t("change") : t("external"))
      : /\/1['hH]?\/\*\)/.test(entry.descriptor) ? t("change") : t("external");
    const rows = [];
    const push = (field, valueHtml) => rows.push(`<tr><td>${field}</td><td>${valueHtml}</td></tr>`);
    // A descriptor is public only in a public form under a checksum that
    // matches (the verification sets shownPublic); any other is private DOM
    // like the key records: redacted until revealed, and its copy stays
    // within EntropyLab.
    push(tHtml("Descriptor"), fileValueHtml(entry.descriptor, { label: t("Descriptor {n}", { n: index + 1 }), isPublic: entry.shownPublic === true }));
    // The id is 32 bytes from the record key: public once the verification
    // recomputed it from the descriptor's text.
    push(tHtml("Descriptor ID"), fileValueHtml(entry.id, { label: t("Descriptor {n} id", { n: index + 1 }), isPublic: entry.idVerified === true, bytes: 32 }));
    push(tHtml("Created"), entry.creationTime ? escapeHtml(createdText(entry.creationTime)) : tHtml("0 (epoch — a fresh wallet)"));
    push(tHtml("Next index"), escapeHtml(String(entry.nextIndex)));
    push(tHtml("Range"), escapeHtml(`${entry.rangeStart} … ${entry.rangeEnd}`));
    push(
      tHtml("Active scriptPubKey"),
      entry.active
        ? tHtml("{branch}, {type}", { branch, type: outputTypeName(entry.active.type) })
        : `<span class="muted">${tHtml("not the active descriptor for its type")}</span>`,
    );
    for (const cache of entry.caches) {
      // A cache parent verified from the descriptor's public key, or the file's
      // private key for a hardened path, is public; other bodies stay private.
      push(
        tHtml("Cache parent (provider {n})", { n: cache.keyExpIndex }),
        fileValueHtml(bytesToHex(cache.body), { label: t("Descriptor {n} cache parent", { n: index + 1 }), isPublic: cache.verified === true, bytes: cache.body.length }),
      );
    }
    for (const record of entry.lastHardened) {
      push(
        tHtml("Cache last hardened key (provider {n})", { n: record.keyExpIndex }),
        fileValueHtml(bytesToHex(record.body), { label: t("Descriptor {n} cache last hardened key", { n: index + 1 }), isPublic: record.verified === true, bytes: record.body.length }),
      );
    }
    entry.keys.forEach((keyRecord, keyIndex) => {
      push(tHtml("Private key {n}", { n: keyIndex + 1 }), reveal.checked
        ? expandableHtml(bytesToHex(keyRecord.der), { label: t("Descriptor {n} private key (DER)", { n: index + 1 }), privateValue: true })
        : `<span class="muted">${tHtml("present — {bytes} bytes, redacted", { bytes: keyRecord.der.length })}</span>`);
      // The pubkey is public once the verification derived it from the
      // record's own private key (Astra, round 12).
      push(tHtml("Private key {n} pubkey", { n: keyIndex + 1 }), fileValueHtml(bytesToHex(keyRecord.pubkey), { label: t("Descriptor {n} key pubkey", { n: index + 1 }), isPublic: keyRecord.verified === true, bytes: keyRecord.pubkey.length }));
    });
    return `<section class="card static-card" data-core-descriptor><p class="psbt-kv"><strong>${tHtml("Descriptor {n}", { n: index + 1 })}</strong><br>${escapeHtml(functions)} · ${escapeHtml(branch)}</p>
      <table class="psbted-pairs psbted-kv"><colgroup><col class="psbted-col-field"><col></colgroup><tbody>${rows.join("")}</tbody></table></section>`;
  };

  const otherRecordsHtml = () => {
    if (!doc.others.length) return "";
    const shown = doc.others.slice(0, OTHER_RECORD_RENDER_LIMIT);
    // What an undecoded record holds is unknown, and the file can come from
    // anywhere: its key bytes and its value are private, and so is its type
    // name unless it is one Bitcoin Core writes (Kimi, K3.1, round 12).
    const privateHex = (bytes, label) => fileValueHtml(bytesToHex(bytes), { label, bytes: bytes.length });
    const rows = shown
      .map((record) => {
        const note = record.error ? `<span class="psbted-note-bad">${escapeHtml(record.error)}</span>` : "";
        const name = record.name == null
          ? tHtml("(unnamed)")
          : hodlCoreWallet.recordNamePublic(record.name) ? escapeHtml(record.name) : fileValueHtml(record.name, { label: tHtml("Record") });
        return `<tr>
          <td class="psbted-name">${name}${note ? `<br>${note}` : ""}</td>
          <td class="psbted-hex">${privateHex(record.key, tHtml("Record key (hex)"))}</td>
          <td class="psbted-hex">${privateHex(record.value, tHtml("Record value (hex)"))}</td>
        </tr>`;
      })
      .join("");
    const more = doc.others.length > shown.length
      ? `<p class="muted">${tHtml("…and {count} more record(s) not listed.", { count: doc.others.length - shown.length })}</p>`
      : "";
    return `${sectionHeadHtml(tHtml("Other records"), doc.others.length, tHtml("Records this tool does not decode (transactions, address book, script caches). They are preserved byte-for-byte in the download."))}
      <table class="psbted-pairs"><thead><tr><th>${tHtml("Record")}</th><th>${tHtml("Key (hex)")}</th><th>${tHtml("Value (hex)")}</th></tr></thead><tbody>${rows}</tbody></table>${more}`;
  };

  // The Key Station import section: one import row per proven key the wallet
  // carries (a Core-generated wallet collapses to its single root). Buttons
  // stay disabled while any verification check fails — import is offered only
  // for a file whose claims hold together.
  const IMPORT_REASONS = {
    "encrypted": () => t("This wallet is encrypted in Bitcoin Core; its key records are not usable here. Export its descriptors with listdescriptors to inspect elsewhere."),
    "no-private-keys": () => t("Watch-only wallet — it holds no private keys, so there is nothing to import."),
    "unsupported-key-records": () => t("No private key record in this wallet reassembles into a root or account key of a supported single-signature descriptor at the path the Key Station derives."),
    "unknown-network": () => t("The wallet’s chain is unknown, so a key encoding cannot be chosen safely."),
  };

  const importSectionHtml = (result, failed) => {
    if (!result) return ""; // import analysis threw; the report above stands alone
    let body = "";
    if (result.imports.length) {
      const items = result.imports
        .map((item, index) => {
          const kindLabel = item.kind === "root"
            ? t("Wallet root key — the wallet’s master key, covering every descriptor in it")
            : t("Account key — {type}", { type: outputTypeName({ bip44: 0, bip49: 1, bip84: 2, bip86: 3 }[item.script] ?? -1) });
          const branches = item.internal && item.external ? t("receive and change") : item.internal ? t("change") : t("receive");
          // An account key cannot prove its master: the origin's fingerprint
          // is shown as the descriptor's claim, apart from the key's own.
          const origin = item.kind === "account" && item.originFingerprint
            ? `<br><span class="muted">${tHtml("Descriptor origin claims master {fingerprint}, account {account}' — not provable from the account key", { fingerprint: item.originFingerprint, account: item.account ?? 0 })}</span>`
            : "";
          return `<tr>
            <td><strong>${escapeHtml(kindLabel)}</strong><br><span class="muted">${tHtml("Fingerprint {fingerprint} · {branches}", { fingerprint: item.fingerprint, branches })}</span>${origin}</td>
            <td><button class="btn secondary" type="button" data-core-import-go="${index}" ${failed ? `disabled aria-disabled="true"` : ""}>${tHtml("Import into Key Station")}</button></td>
          </tr>`;
        })
        .join("");
      body = `<table class="psbted-pairs"><tbody>${items}</tbody></table>`
        + `<p class="muted">${tHtml("The Key Station opens with the key filled in, nothing derived yet — press Derive Key there and compare the fingerprint before trusting any address. Only the standard path the Key Station derives is offered; other paths are skipped. Nothing is saved or sent.")}</p>`;
      if (failed) body += `<p class="psbt-warn">${tHtml("Import unlocks when every check above passes or warns.")}</p>`;
      if (result.skipped) body += `<p class="muted">${tHtml("{count} private key record(s) stayed out: their shape or path is not importable.", { count: result.skipped })}</p>`;
    } else {
      body = `<p class="muted">${escapeHtml((IMPORT_REASONS[result?.reason] ?? IMPORT_REASONS["unsupported-key-records"])())}</p>`;
      if (result?.skipped) body += `<p class="muted">${tHtml("{count} private key record(s) stayed out: their shape or path is not importable.", { count: result.skipped })}</p>`;
    }
    return `${sectionHeadHtml(tHtml("Import into Key Station"), result?.imports?.length || undefined, tHtml("Move this wallet’s proven key material into the Key Station to review and derive there"))}${body}`;
  };

  const bindImportButtons = (result, failed) => {
    if (!result?.imports?.length) return;
    out.querySelectorAll("[data-core-import-go]").forEach((button) => {
      button.addEventListener("click", () => {
        // Defense in depth: a disabled button is not a guard; refuse here too.
        if (failed) {
          setError(t("Import unlocks when every check above passes or warns."));
          return;
        }
        const item = result.imports[Number(button.dataset.coreImportGo)];
        if (item && typeof onImportIntoStation === "function") onImportIntoStation(item);
      });
    });
  };

  const render = () => {
    if (!doc) {
      out.innerHTML = "";
      delete out.dataset.added;
      addSection.hidden = true;
      setEnabled(download, false);
      setEnabled(wipe, false);
      syncAddGo();
      return;
    }
    let checks = [];
    try {
      checks = hodlCoreWallet.verifyWalletDoc(doc, deps);
    } catch (exception) {
      checks = [{ tone: "bad", label: t("Verification"), detail: exception.message || String(exception) }];
    }
    let imports = null;
    try {
      imports = hodlCoreWallet.stationImports(doc, deps);
    } catch {
      imports = null; // the verification report above still describes the wallet
    }
    const failed = checks.some((item) => item.tone === "bad");
    out.innerHTML = `
      ${checksHtml(checks)}
      ${walletRowsHtml()}
      ${importSectionHtml(imports, failed)}
      ${sectionHeadHtml(tHtml("Descriptors"), doc.descriptors.length, tHtml("The wallet’s output descriptors, with their key caches and private key records"))}
      ${doc.descriptors.map((entry, index) => descriptorHtml(entry, index)).join("")}
      ${otherRecordsHtml()}`;
    out.dataset.added = String(added);
    bindImportButtons(imports, failed);
    addSection.hidden = false;
    // Download is for a file this page has edited: the user already has the
    // one they uploaded. It is offered only after at least one descriptor was
    // added, and only once every check passes: an addition must never hand
    // out a wallet that verification refuses.
    setEnabled(download, added > 0 && !failed);
    setEnabled(wipe, true);
    syncAddGo();
  };

  const loadBytes = (bytes, name) => {
    if (bytes.length > CORE_WALLET_MAX_BYTES) throw new Error(t("This wallet file is too large to inspect safely."));
    const parsed = hodlCoreWallet.parseWalletDat(bytes);
    const lock = fileLock();
    // A preview build without the lock fails closed, as the Journal import does.
    if (lock || (typeof __ENTROPYLAB_PREVIEW__ !== "undefined" && __ENTROPYLAB_PREVIEW__)) {
      let allowed = false;
      try {
        allowed = !!lock && lock.fileAllowed(walletLockInfo(parsed)) === true;
      } catch {}
      if (!allowed) {
        // The parsed document has not escaped into module state or the DOM.
        bytes.fill(0);
        let refusal = t("Go offline to enter mainnet seeds or private keys. Offline lowers the risk; it does not make this computer safe.");
        try { if (typeof lock?.fileRefusal === "function") refusal = lock.fileRefusal() || refusal; } catch {}
        throw Object.assign(new Error(refusal), { code: "online-lock" });
      }
    }
    doc = parsed;
    fileName = name || "wallet.dat";
    added = 0;
  };

  upload.onclick = () => file.click();
  file.addEventListener("change", () => {
    const chosen = file.files?.[0];
    file.value = "";
    if (!chosen) return;
    const generation = loadGeneration;
    (async () => {
      try {
        setError(null);
        // Check the reported size before materialising an oversized file:
        // arrayBuffer() has already read it all by the time loadBytes runs.
        if (chosen.size > CORE_WALLET_MAX_BYTES) throw new Error(t("This wallet file is too large to inspect safely."));
        const bytes = new Uint8Array(await chosen.arrayBuffer());
        if (generation !== loadGeneration) {
          bytes.fill(0);
          return;
        }
        loadBytes(bytes, chosen.name);
        render();
      } catch (exception) {
        if (generation !== loadGeneration) return;
        doc = null;
        render();
        setError(exception.message || String(exception));
      }
    })();
  });

  addGo.onclick = () => {
    setError(null);
    if (!doc) return;
    try {
      const unit = hodlCoreWallet.unitFromDescriptor(
        addText.value,
        { internal: addInternal.checked, active: addActive.checked },
        deps,
      );
      const lock = fileLock();
      // The added unit is new material: its own key can be mainnet even when
      // the loaded wallet is on a test chain. No preview lock fails closed.
      if (lock || (typeof __ENTROPYLAB_PREVIEW__ !== "undefined" && __ENTROPYLAB_PREVIEW__)) {
        let allowed = false;
        try {
          const info = walletLockInfo({
            network: doc.network,
            descriptors: [
              { descriptor: unit.descriptor, privateDescriptor: unit.privateDescriptor, keys: [] },
              // Also scan the paste itself, before canonicalization or
              // neutering can remove the only remaining private-key text.
              { descriptor: addText.value, keys: [] },
            ],
            records: [],
          });
          allowed = !!lock && lock.fileAllowed(info) === true;
        } catch {}
        if (!allowed) {
          addText.value = "";
          syncAddGo();
          let refusal = t("Go offline to enter mainnet seeds or private keys. Offline lowers the risk; it does not make this computer safe.");
          try { if (typeof lock?.fileRefusal === "function") refusal = lock.fileRefusal() || refusal; } catch {}
          throw Object.assign(new Error(refusal), { code: "online-lock" });
        }
      }
      const rows = hodlCoreWallet.appendDescriptorRows(doc, unit, deps, Math.floor(Date.now() / 1000));
      // Rebuild and re-read the file, so what renders next is exactly what
      // the download contains — a failed round-trip surfaces here, not in Core.
      doc = hodlCoreWallet.parseWalletDat(hodlCoreWallet.buildWalletDat(doc, rows));
      added++;
      addText.value = "";
      syncAddGo();
      render();
    } catch (exception) {
      setError(exception.message || String(exception));
    }
  };

  download.onclick = () => {
    setError(null);
    if (!doc) return;
    try {
      const bytes = hodlCoreWallet.buildWalletDat(doc);
      const url = URL.createObjectURL(new Blob([bytes], { type: "application/octet-stream" }));
      const link = document.createElement("a");
      link.href = url;
      link.download = fileName;
      link.click();
      setTimeout(() => URL.revokeObjectURL(url), 1e3);
    } catch (exception) {
      setError(exception.message || String(exception));
    }
  };

  wipe.onclick = () => {
    loadGeneration += 1;
    doc = null;
    added = 0;
    addText.value = "";
    reveal.checked = false;
    setError(null);
    render();
  };

  reveal.addEventListener("change", () => render());
  addText.addEventListener("input", syncAddGo);

  // A revealed key record is private DOM: leaving the page hides it again and
  // a pagehide drops the parsed wallet entirely, so neither a bfcache restore
  // nor a screen capture after leaving shows old key material.
  // The field keeps a descriptor only when the reader vouches for it as the
  // report does: a public form, under a checksum that matches when it has
  // one (MiniMax, round 14).
  const fieldHoldsSecret = (text) => {
    try {
      if (descriptorHoldsSecret(text)) return true;
      const hash = text.indexOf("#");
      if (hash < 0) return false;
      return deps.checksum(text.slice(0, hash)) !== text.slice(hash + 1);
    } catch {
      return true;
    }
  };
  const concealing = () => {
    // A pasted private descriptor can sit in the field before any wallet is
    // loaded or while nothing is revealed; clear it unless the reader can
    // tell it is public (fail closed: an addr(), raw() or hash descriptor
    // goes too).
    if (addText.value !== "" && fieldHoldsSecret(addText.value)) {
      addText.value = "";
      syncAddGo();
    }
    if (!doc || !reveal.checked) return;
    reveal.checked = false;
    render();
  };
  document.addEventListener("hodl:conceal", concealing);
  const teardown = () => {
    loadGeneration += 1;
    // A pasted descriptor (possibly an xprv) can sit in the field before any
    // wallet is loaded, so clear it even when there is no document to wipe.
    if (!doc) {
      addText.value = "";
      reveal.checked = false;
      return;
    }
    wipe.onclick();
  };
  // The preview lock's shared wipe uses the same teardown without inventing a
  // page-leave event. Release builds do not get this additional entry point.
  if (typeof __ENTROPYLAB_PREVIEW__ !== "undefined" && __ENTROPYLAB_PREVIEW__) file.hodlWipe = teardown;
  addEventListener("pagehide", teardown);
  addEventListener("pageshow", (event) => {
    if (event.persisted) teardown();
  });
};
