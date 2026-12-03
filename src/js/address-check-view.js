// The Verify tab's "Check an address" panel (preview builds only). It handles
// public addresses only: no key material is read, stored, copied or compared.
//
// Security contract: a result is shown only for an address decoded by
// @scure/btc-signer or the strict BIP350 fallback below for mainnet,
// testnet/signet or regtest; private key or seed text is cleared and refused,
// and every other input gets a refusal with no QR.
import { bech32m } from "@scure/base";
import { Address, NETWORK, TEST_NETWORK } from "@scure/btc-signer";
import { t } from "./i18n.js";
import { textHasPrivateMaterial } from "./text-qr-payload.js";

const REGTEST_NETWORK = { ...TEST_NETWORK, bech32: "bcrt" };
const DECODERS = [
  [Address(NETWORK), "mainnet", NETWORK.bech32],
  [Address(TEST_NETWORK), "testnet or signet", TEST_NETWORK.bech32],
  [Address(REGTEST_NETWORK), "regtest", REGTEST_NETWORK.bech32],
];
const ADDRESS_TYPES = {
  pkh: (say) => say("Legacy (P2PKH)", t("Legacy (P2PKH)")),
  sh: (say) => say("Script hash (P2SH)", t("Script hash (P2SH)")),
  wpkh: (say) => say("Native SegWit (P2WPKH)", t("Native SegWit (P2WPKH)")),
  wsh: (say) => say("Native SegWit script (P2WSH)", t("Native SegWit script (P2WSH)")),
  tr: (say) => say("Taproot (P2TR)", t("Taproot (P2TR)")),
};
const NETWORK_LABELS = {
  mainnet: (say) => say("mainnet", t("mainnet")),
  "testnet or signet": (say) => say("testnet or signet", t("testnet or signet")),
  "testnet, signet or regtest": (say) => say("testnet, signet or regtest", t("testnet, signet or regtest")),
  regtest: (say) => say("regtest", t("regtest")),
};

function bareAddress(text) {
  let value = text.trim();
  value = value.replace(/^bitcoin:(?:\/\/)?/i, "");
  const query = value.indexOf("?");
  if (query !== -1) value = value.slice(0, query);
  return value.trim();
}

// btc-signer rejects future versions it cannot classify. Decode only that
// case, with BIP350's Bech32m checksum and strict 5-to-8-bit conversion.
function decodeUnknownWitness(value, hrp) {
  try {
    const { prefix, words } = bech32m.decode(value, 90);
    if (prefix !== hrp || words.length === 0) return null;
    const version = words[0];
    if (!Number.isInteger(version) || version < 2 || version > 16) return null;
    const program = bech32m.fromWords(words.slice(1));
    if (program.length < 2 || program.length > 40) return null;
    return { version };
  } catch {
    return null;
  }
}

function decodeAddress(value) {
  const lower = value.toLowerCase();
  const segwit = lower.startsWith("bc1") || lower.startsWith("tb1") || lower.startsWith("bcrt1");
  // Base58 addresses never start with one of these HRPs, so their ordinary
  // mixture of upper- and lower-case letters is unaffected.
  if (segwit && value !== lower && value !== value.toUpperCase()) return null;
  // Uppercase SegWit QR text decodes in lowercase; Base58 stays as typed.
  const encoded = segwit ? lower : value;
  for (const [decoder, network, hrp] of DECODERS) {
    try {
      const decoded = decoder.decode(encoded);
      if (decoded.type === "unknown") {
        // Future witness versions remain identifiable, but still obey the
        // BIP350 version and 2..40-byte program limits.
        if (!Number.isInteger(decoded.version) || decoded.version < 2 || decoded.version > 16) return null;
        if (!decoded.program || decoded.program.length < 2 || decoded.program.length > 40) return null;
        if (!decodeUnknownWitness(encoded, hrp)) return null;
        return { kind: "unknown", version: decoded.version, network };
      }
      if (!Object.prototype.hasOwnProperty.call(ADDRESS_TYPES, decoded.type)) return null;
      const base58 = decoded.type === "pkh" || decoded.type === "sh";
      const label = base58 && network === "testnet or signet" ? "testnet, signet or regtest" : network;
      return { kind: decoded.type, network: label };
    } catch {
      const decoded = decodeUnknownWitness(encoded, hrp);
      if (decoded) return { kind: "unknown", version: decoded.version, network };
    }
  }
  return null;
}

export function mountAddressCheck(host, { translate = t, qrButtonHtml = () => "", doc = document, onClear = () => {} } = {}) {
  // A translation may or may not fill {placeholders}; fill any it leaves.
  const say = (text, localized, vars) => {
    const translated = String((translate === t ? localized : translate(text, vars)) ?? "");
    if (!vars) return translated;
    return translated.replace(/\{(\w+)\}/g, (token, name) =>
      Object.prototype.hasOwnProperty.call(vars, name) ? String(vars[name]) : token);
  };

  const field = doc.createElement("label");
  field.className = "field";
  field.setAttribute("for", "address-check-input");
  const labelText = doc.createElement("span");
  const input = doc.createElement("input");
  input.id = "address-check-input";
  input.type = "text";
  input.setAttribute("spellcheck", "false");
  input.setAttribute("autocomplete", "off");
  input.setAttribute("autocapitalize", "off");
  input.setAttribute("autocorrect", "off");
  field.append(labelText, input);

  const scan = doc.createElement("div");
  scan.id = "address-check-scan";
  scan.className = "text-scan-host";
  scan.setAttribute("data-scan-field", "address-check-input");
  scan.setAttribute("data-scan-accept", "address");

  const actions = doc.createElement("div");
  actions.className = "row tool-actions";
  const clearButton = doc.createElement("button");
  clearButton.type = "button";
  clearButton.className = "btn red";
  clearButton.id = "address-check-clear";
  actions.append(clearButton);

  const result = doc.createElement("div");
  result.id = "address-check-result";
  result.setAttribute("role", "status");
  result.setAttribute("aria-live", "polite");
  result.setAttribute("data-state", "empty");
  const summary = doc.createElement("p");
  summary.id = "address-check-summary";
  summary.setAttribute("data-address-check", "summary");
  const qr = doc.createElement("div");
  qr.id = "address-check-qr";
  const caption = doc.createElement("p");
  caption.id = "address-check-qr-caption";
  caption.className = "muted field-note";
  const note = doc.createElement("p");
  note.id = "address-check-note";
  note.className = "muted";
  note.setAttribute("data-address-check", "not-compared");
  const unknownWarning = doc.createElement("p");
  unknownWarning.id = "address-check-unknown-warning";
  unknownWarning.className = "edge-note is-private";
  unknownWarning.setAttribute("data-address-check", "unknown-witness");
  const refusal = doc.createElement("p");
  refusal.id = "address-check-refusal";
  refusal.className = "edge-note is-private";
  refusal.setAttribute("data-address-check", "private-key");
  result.append(summary, qr, caption, note, unknownWarning, refusal);
  host.replaceChildren(field, scan, actions, result);

  let privateRefusal = false;
  const render = () => {
    const raw = input.value;
    summary.textContent = "";
    caption.textContent = "";
    note.textContent = "";
    unknownWarning.textContent = "";
    refusal.textContent = "";
    qr.replaceChildren();
    summary.setAttribute("data-address-check", "summary");
    if (privateRefusal || textHasPrivateMaterial(raw)) {
      privateRefusal = true;
      input.value = "";
      refusal.textContent = say("This holds a private key or seed. This field takes public addresses only. The field was cleared.", t("This holds a private key or seed. This field takes public addresses only. The field was cleared."));
      result.setAttribute("data-state", "private-key");
      return;
    }
    const value = bareAddress(raw);
    if (!value) {
      result.setAttribute("data-state", "empty");
      return;
    }
    const decoded = decodeAddress(value);
    if (!decoded) {
      result.setAttribute("data-state", "invalid");
      summary.setAttribute("data-address-check", "invalid");
      summary.textContent = say("This is not a valid Bitcoin address.", t("This is not a valid Bitcoin address."));
      return;
    }
    const type = decoded.kind === "unknown"
      ? say("Unknown witness version {v}", t("Unknown witness version {v}"), { v: decoded.version })
      : ADDRESS_TYPES[decoded.kind](say);
    summary.textContent = say("{type}, {network}.", t("{type}, {network}."), {
      type,
      network: NETWORK_LABELS[decoded.network](say),
    });
    if (decoded.kind === "unknown") {
      unknownWarning.textContent = say("Do not send bitcoin to this address. This witness version has no spending rules yet, so anyone can take the coins.", t("Do not send bitcoin to this address. This witness version has no spending rules yet, so anyone can take the coins."));
      result.setAttribute("data-state", "unknown");
      return;
    }
    // The app's trusted QR helper is the sole source of HTML in this view.
    qr.innerHTML = String(qrButtonHtml(value) ?? "");
    caption.textContent = say("QR of the address above. Compare the characters before you use it.", t("QR of the address above. Compare the characters before you use it."));
    note.textContent = say("This address has not been compared with any key or wallet.", t("This address has not been compared with any key or wallet."));
    result.setAttribute("data-state", "valid");
  };
  const clear = () => {
    privateRefusal = false;
    input.value = "";
    render();
  };
  const retranslate = () => {
    labelText.textContent = say("Address", t("Address"));
    clearButton.textContent = say("Clear", t("Clear"));
    render();
  };

  input.addEventListener("input", () => {
    privateRefusal = false;
    render();
  });
  clearButton.addEventListener("click", () => {
    clear();
    try {
      onClear();
    } catch {
      // A scan-panel failure must not interrupt clearing the public address.
    }
  });
  retranslate();
  return { clear, retranslate };
}
