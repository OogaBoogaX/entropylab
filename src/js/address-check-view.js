// The Verify tab's "Check an address" panel (preview builds only). It handles
// public addresses only: no key material is read, stored, copied or compared.
//
// Security contract: a result is shown only for an address decoded by
// @scure/btc-signer or the strict BIP350 fallback below for mainnet,
// testnet/signet or regtest; every other input gets the refusal line and no QR.
import { bech32m } from "@scure/base";
import { Address, NETWORK, TEST_NETWORK } from "@scure/btc-signer";

const REGTEST_NETWORK = { ...TEST_NETWORK, bech32: "bcrt" };
const DECODERS = [
  [Address(NETWORK), "mainnet", NETWORK.bech32],
  [Address(TEST_NETWORK), "testnet or signet", TEST_NETWORK.bech32],
  [Address(REGTEST_NETWORK), "regtest", REGTEST_NETWORK.bech32],
];
const ADDRESS_TYPES = {
  pkh: "Legacy (P2PKH)",
  sh: "Script hash (P2SH)",
  wpkh: "Native SegWit (P2WPKH)",
  wsh: "Native SegWit script (P2WSH)",
  tr: "Taproot (P2TR)",
};

function bareAddress(text) {
  let value = text.trim();
  if (value.slice(0, 8).toLowerCase() === "bitcoin:") value = value.slice(8);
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
  for (const [decoder, network, hrp] of DECODERS) {
    try {
      const decoded = decoder.decode(value);
      if (decoded.type === "unknown") {
        // Future witness versions remain identifiable, but still obey the
        // BIP350 version and 2..40-byte program limits.
        if (!Number.isInteger(decoded.version) || decoded.version < 2 || decoded.version > 16) return null;
        if (!decoded.program || decoded.program.length < 2 || decoded.program.length > 40) return null;
        return { kind: "unknown", version: decoded.version, network };
      }
      if (!Object.prototype.hasOwnProperty.call(ADDRESS_TYPES, decoded.type)) return null;
      return { kind: decoded.type, network };
    } catch {
      const decoded = decodeUnknownWitness(value, hrp);
      if (decoded) return { kind: "unknown", version: decoded.version, network };
    }
  }
  return null;
}

export function mountAddressCheck(host, { translate = (s) => s, qrButtonHtml = () => "", doc = document } = {}) {
  // A translation may or may not fill {placeholders}; fill any it leaves.
  const say = (text, vars) => {
    const translated = String(translate(text, vars) ?? "");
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
  const qr = doc.createElement("div");
  qr.id = "address-check-qr";
  const caption = doc.createElement("p");
  caption.id = "address-check-qr-caption";
  caption.className = "muted field-note";
  const note = doc.createElement("p");
  note.id = "address-check-note";
  note.className = "muted";
  const unknownWarning = doc.createElement("p");
  unknownWarning.id = "address-check-unknown-warning";
  unknownWarning.className = "edge-note is-private";
  result.append(summary, qr, caption, note, unknownWarning);
  host.replaceChildren(field, scan, actions, result);

  const render = () => {
    const value = bareAddress(input.value);
    summary.textContent = "";
    caption.textContent = "";
    note.textContent = "";
    unknownWarning.textContent = "";
    qr.replaceChildren();
    if (!value) {
      result.setAttribute("data-state", "empty");
      return;
    }
    const decoded = decodeAddress(value);
    if (!decoded) {
      result.setAttribute("data-state", "invalid");
      summary.textContent = say("This is not a valid Bitcoin address.");
      return;
    }
    const type = decoded.kind === "unknown"
      ? say("Unknown witness version {v}", { v: decoded.version })
      : say(ADDRESS_TYPES[decoded.kind]);
    summary.textContent = say("{type}, {network}.", { type, network: say(decoded.network) });
    if (decoded.kind === "unknown") {
      unknownWarning.textContent = say("Do not send bitcoin to this address. This witness version has no spending rules yet, so anyone can take the coins.");
      result.setAttribute("data-state", "unknown");
      return;
    }
    // The app's trusted QR helper is the sole source of HTML in this view.
    qr.innerHTML = String(qrButtonHtml(value) ?? "");
    caption.textContent = say("QR of the address above. Compare the characters before you use it.");
    note.textContent = say("This address has not been compared with any key or wallet.");
    result.setAttribute("data-state", "valid");
  };
  const clear = () => {
    input.value = "";
    render();
  };
  const retranslate = () => {
    labelText.textContent = say("Address");
    clearButton.textContent = say("Clear");
    render();
  };

  input.addEventListener("input", render);
  clearButton.addEventListener("click", clear);
  retranslate();
  return { clear, retranslate };
}
