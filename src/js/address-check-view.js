// The Verify tab's "Check an address" panel (preview builds only). It handles
// public addresses and output scripts only: no key material is read, stored,
// copied or compared.
//
// Security contract: a result is shown only for an address decoded by
// @scure/btc-signer or the strict BIP350 fallback below for mainnet,
// testnet/signet or regtest; private key or seed text is cleared and refused,
// and every other input gets a refusal with no QR.
//
// A pasted scriptPubKey (#1675) is read only as 1 to 10,000 bytes of hex and
// classified by its exact bytes. It is called the same output as the address
// only when the address decodes, on the app's network, to those exact bytes.
import { bech32m } from "@scure/base";
import { Address, NETWORK, TEST_NETWORK } from "@scure/btc-signer";
import { t } from "./i18n.js";
import { isStandardSeedQr, textHasPrivateMaterial } from "./text-qr-payload.js";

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
function decodeUnknownWitness(value, hrp, minVersion = 2) {
  try {
    const { prefix, words } = bech32m.decode(value, 90);
    if (prefix !== hrp || words.length === 0) return null;
    const version = words[0];
    if (!Number.isInteger(version) || version < minVersion || version > 16) return null;
    const program = bech32m.fromWords(words.slice(1));
    if (program.length < 2 || program.length > 40) return null;
    return { version, program };
  } catch {
    return null;
  }
}

// The output script a decoded address stands for. Built from the templates
// directly: OutScript would refuse a Taproot key that is not on the curve,
// which BIP341 still treats as a valid v1 output.
function addressScript(decoded) {
  if (decoded.type === "pkh") return Uint8Array.from([0x76, 0xa9, 0x14, ...decoded.hash, 0x88, 0xac]);
  if (decoded.type === "sh") return Uint8Array.from([0xa9, 0x14, ...decoded.hash, 0x87]);
  if (decoded.type === "tr") return witnessScript(1, decoded.pubkey);
  return witnessScript(0, decoded.hash);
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
        const strict = decodeUnknownWitness(encoded, hrp);
        if (!strict) return null;
        return { kind: "unknown", version: decoded.version, network, script: witnessScript(strict.version, strict.program) };
      }
      if (!Object.prototype.hasOwnProperty.call(ADDRESS_TYPES, decoded.type)) return null;
      const base58 = decoded.type === "pkh" || decoded.type === "sh";
      const label = base58 && network === "testnet or signet" ? "testnet, signet or regtest" : network;
      return { kind: decoded.type, network: label, script: addressScript(decoded) };
    } catch {
      const decoded = decodeUnknownWitness(encoded, hrp);
      if (decoded) return { kind: "unknown", version: decoded.version, network, script: witnessScript(decoded.version, decoded.program) };
    }
  }
  return null;
}


// The scriptPubKey reader. 10,000 bytes is consensus MAX_SCRIPT_SIZE: no
// longer script can ever be spent, every address form is at most 42 bytes,
// and the editor's script builder caps raw hex at the same size.
export const MAX_SCRIPT_BYTES = 10000;
// The app's network picker: testnet and signet share one address format.
const NETWORK_PARAMS = { mainnet: NETWORK, testnet: TEST_NETWORK, signet: TEST_NETWORK, regtest: REGTEST_NETWORK };
// Which address network labels (see decodeAddress) belong to each picker choice.
const NETWORK_FITS = {
  mainnet: ["mainnet"],
  testnet: ["testnet or signet", "testnet, signet or regtest"],
  signet: ["testnet or signet", "testnet, signet or regtest"],
  regtest: ["regtest", "testnet, signet or regtest"],
};
const pickNetwork = (name) => (Object.prototype.hasOwnProperty.call(NETWORK_PARAMS, name) ? name : "mainnet");
const toHex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
const sameBytes = (a, b) => a.length === b.length && a.every((byte, i) => byte === b[i]);

// BIP141: a witness program is OP_0 or OP_1..OP_16 and one direct push of
// 2 to 40 bytes, and nothing else.
function witnessScript(version, program) {
  return Uint8Array.from([version === 0 ? 0 : 0x50 + version, program.length, ...program]);
}

function scriptAddressNetwork(kind, network) {
  if (network === "mainnet") return "mainnet";
  if (network === "regtest") return kind === "pkh" || kind === "sh" ? "testnet, signet or regtest" : "regtest";
  return kind === "pkh" || kind === "sh" ? "testnet, signet or regtest" : "testnet or signet";
}

// Script kinds with an exact address-template shape. A secret of 16 to 32
// random bytes takes one of these shapes only if its first byte is a witness
// version opcode and its second byte is the exact push length (17/256 x 1/256),
// so the private-material screen trusts the shape over the size.
const ADDRESS_TEMPLATE_KINDS = new Set(["pkh", "sh", "wpkh", "wsh", "tr", "witness-v0-invalid", "witness-unknown"]);

// Only defer a single keystroke within a contiguous template. A paste,
// multiple tokens, an explicit redraw or leaving the field always runs the
// full private-material screen. Never present a partial script as a verdict.
function incompleteTemplate(hex) {
  const prefix = hex.toLowerCase();
  if ("76a914".startsWith(prefix) || "a914".startsWith(prefix)) return true;
  if (prefix.startsWith("76a914")) return hex.length < 50;
  if (prefix.startsWith("a914")) return hex.length < 46;
  if (hex.length === 1) return /^[056]$/.test(hex);
  if (!/^(00|5[1-f]|60)/.test(prefix)) return false;
  if (hex.length < 4) return true;
  const length = parseInt(hex.slice(2, 4), 16);
  return length >= 2 && length <= 40 && hex.length < (length + 2) * 2;
}

export function inspectScriptPubKey(text, network = "mainnet") {
  const compact = String(text ?? "").replace(/\s+/g, "");
  if (!compact) return { status: "empty" };
  const hex = compact.replace(/^0x/i, "");
  if (!hex || !/^[0-9a-fA-F]+$/.test(hex)) return { status: "invalid", reason: "not-hex" };
  if (hex.length % 2 !== 0) return { status: "invalid", reason: "odd-length" };
  if (hex.length / 2 > MAX_SCRIPT_BYTES) return { status: "invalid", reason: "too-long" };
  const script = new Uint8Array(hex.length / 2);
  for (let i = 0; i < script.length; i++) script[i] = parseInt(hex.slice(2 * i, 2 * i + 2), 16);
  const lower = hex.toLowerCase();
  const name = pickNetwork(network);
  const params = NETWORK_PARAMS[name];
  const base = { status: "ok", hex: lower, script, address: null };
  const n = script.length;
  if (n === 25 && script[0] === 0x76 && script[1] === 0xa9 && script[2] === 0x14 && script[23] === 0x88 && script[24] === 0xac) {
    const hash = script.slice(3, 23);
    return { ...base, kind: "pkh", hash: toHex(hash), address: Address(params).encode({ type: "pkh", hash }), network: scriptAddressNetwork("pkh", name) };
  }
  if (n === 23 && script[0] === 0xa9 && script[1] === 0x14 && script[22] === 0x87) {
    const hash = script.slice(2, 22);
    return { ...base, kind: "sh", hash: toHex(hash), address: Address(params).encode({ type: "sh", hash }), network: scriptAddressNetwork("sh", name) };
  }
  const versionByte = script[0];
  if (n >= 4 && n <= 42 && (versionByte === 0 || (versionByte >= 0x51 && versionByte <= 0x60)) && script[1] === n - 2) {
    const version = versionByte === 0 ? 0 : versionByte - 0x50;
    const program = script.slice(2);
    const witness = { ...base, version, program: toHex(program), network: scriptAddressNetwork("witness", name) };
    if (version === 0 && program.length === 20) return { ...witness, kind: "wpkh", address: Address(params).encode({ type: "wpkh", hash: program }) };
    if (version === 0 && program.length === 32) return { ...witness, kind: "wsh", address: Address(params).encode({ type: "wsh", hash: program }) };
    // BIP141 fails v0 programs of any other length; BIP173 gives them no address.
    if (version === 0) return { ...witness, kind: "witness-v0-invalid", network: undefined };
    if (version === 1 && program.length === 32) return { ...witness, kind: "tr", address: Address(params).encode({ type: "tr", pubkey: program }) };
    // Any other v1 program and every v2..v16 program: BIP350 Bech32m, no rules yet.
    return { ...witness, kind: "witness-unknown", address: bech32m.encode(params.bech32, [version, ...bech32m.toWords(program)], 90) };
  }
  if (versionByte === 0x6a) return { ...base, kind: "op-return" };
  return { ...base, kind: "nonstandard" };
}

// Compares the bytes an address stands for with a pasted scriptPubKey. The
// address must belong to the selected network before any verdict is given.
export function compareAddressWithScript(addressText, scriptText, network = "mainnet") {
  const inspected = inspectScriptPubKey(scriptText, network);
  if (inspected.status !== "ok") return { state: "no-script" };
  const value = bareAddress(String(addressText ?? ""));
  const decoded = value ? decodeAddress(value) : null;
  if (!decoded) return { state: "no-address" };
  const name = pickNetwork(network);
  if (!NETWORK_FITS[name].includes(decoded.network)) {
    return { state: "wrong-network", addressNetwork: decoded.network, network: name };
  }
  return { state: sameBytes(decoded.script, inspected.script) ? "same" : "different" };
}

export function mountAddressCheck(host, { translate = t, qrButtonHtml = () => "", doc = document, onClear = () => {}, network = () => "mainnet" } = {}) {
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

  // The scriptPubKey field and its result (#1675). Values sit in their own
  // untranslated elements; every value and message is set as textContent.
  const scriptField = doc.createElement("label");
  scriptField.className = "field";
  scriptField.setAttribute("for", "address-check-script-input");
  const scriptLabelText = doc.createElement("span");
  const scriptInput = doc.createElement("textarea");
  scriptInput.id = "address-check-script-input";
  scriptInput.setAttribute("rows", "2");
  scriptInput.setAttribute("spellcheck", "false");
  scriptInput.setAttribute("autocomplete", "off");
  scriptInput.setAttribute("autocapitalize", "off");
  scriptInput.setAttribute("autocorrect", "off");
  scriptField.append(scriptLabelText, scriptInput);

  const valueLine = (id, kind) => {
    const line = doc.createElement("p");
    line.id = id;
    line.setAttribute("data-address-check", kind);
    const label = doc.createElement("span");
    const value = doc.createElement("code");
    value.id = `${id}-value`;
    value.className = "mono";
    value.setAttribute("translate", "no");
    value.setAttribute("data-i18n-skip", "");
    line.append(label, value);
    const set = (labelText, valueText) => {
      label.textContent = labelText ? `${labelText} ` : "";
      value.textContent = valueText;
    };
    return { line, set };
  };
  const scriptResult = doc.createElement("div");
  scriptResult.id = "address-check-script-result";
  scriptResult.setAttribute("role", "status");
  scriptResult.setAttribute("aria-live", "polite");
  scriptResult.setAttribute("data-state", "empty");
  const scriptSummary = doc.createElement("p");
  scriptSummary.id = "address-check-script-summary";
  scriptSummary.setAttribute("data-address-check", "script-summary");
  const scriptData = valueLine("address-check-script-data", "script-data");
  const scriptAddress = valueLine("address-check-script-address", "script-address");
  const scriptWarning = doc.createElement("p");
  scriptWarning.id = "address-check-script-warning";
  scriptWarning.className = "edge-note is-private";
  scriptWarning.setAttribute("data-address-check", "unknown-witness");
  const scriptError = doc.createElement("p");
  scriptError.id = "address-check-script-error";
  scriptError.setAttribute("data-address-check", "script-invalid");
  const scriptRefusal = doc.createElement("p");
  scriptRefusal.id = "address-check-script-refusal";
  scriptRefusal.className = "edge-note is-private";
  scriptRefusal.setAttribute("data-address-check", "private-key");
  const compare = doc.createElement("p");
  compare.id = "address-check-compare";
  compare.setAttribute("data-address-check", "compare");
  compare.setAttribute("data-state", "empty");
  scriptResult.append(scriptSummary, scriptData.line, scriptAddress.line, scriptWarning, scriptError, scriptRefusal, compare);
  host.replaceChildren(field, scan, scriptField, actions, result, scriptResult);

  const PICKER_LABELS = {
    mainnet: (speak) => speak("mainnet", t("mainnet")),
    testnet: (speak) => speak("testnet", t("testnet")),
    signet: (speak) => speak("signet", t("signet")),
    regtest: (speak) => speak("regtest", t("regtest")),
  };
  const scriptType = (inspected) => {
    const bytes = inspected.script.length;
    if (Object.prototype.hasOwnProperty.call(ADDRESS_TYPES, inspected.kind)) return ADDRESS_TYPES[inspected.kind](say);
    if (inspected.kind === "witness-unknown" && inspected.version >= 2) {
      return say("Unknown witness version {v}", t("Unknown witness version {v}"), { v: inspected.version });
    }
    if (inspected.kind === "witness-unknown") {
      return say("Unknown witness program, version {v} ({n} bytes)", t("Unknown witness program, version {v} ({n} bytes)"), { v: inspected.version, n: inspected.program.length / 2 });
    }
    if (inspected.kind === "witness-v0-invalid") {
      return say("Invalid witness version 0 program ({n} bytes)", t("Invalid witness version 0 program ({n} bytes)"), { n: inspected.program.length / 2 });
    }
    if (inspected.kind === "op-return") return say("OP_RETURN data ({n} bytes)", t("OP_RETURN data ({n} bytes)"), { n: bytes });
    return say("Non-standard script ({n} bytes)", t("Non-standard script ({n} bytes)"), { n: bytes });
  };
  const NO_ADDRESS = {
    "op-return": () => say("No address: an OP_RETURN output holds data and cannot be paid to.", t("No address: an OP_RETURN output holds data and cannot be paid to.")),
    "witness-v0-invalid": () => say("No address: a witness version 0 program must be 20 or 32 bytes.", t("No address: a witness version 0 program must be 20 or 32 bytes.")),
    nonstandard: () => say("No address: this script has no standard address form.", t("No address: this script has no standard address form.")),
  };
  const SCRIPT_ERRORS = {
    "not-hex": () => say("This is not scriptPubKey hex. Use only the digits 0-9 and the letters a-f.", t("This is not scriptPubKey hex. Use only the digits 0-9 and the letters a-f.")),
    "odd-length": () => say("This hex has an odd number of digits. Each byte takes two.", t("This hex has an odd number of digits. Each byte takes two.")),
    "too-long": () => say("This is longer than 10,000 bytes, the largest script Bitcoin can spend.", t("This is longer than 10,000 bytes, the largest script Bitcoin can spend.")),
  };

  let scriptPrivateRefusal = false;
  const unsupportedV1 = Symbol("unsupported-v1");
  const renderScript = (addressShown, editing) => {
    const raw = scriptInput.value;
    scriptSummary.textContent = "";
    scriptData.set("", "");
    scriptAddress.set("", "");
    scriptWarning.textContent = "";
    scriptError.textContent = "";
    scriptRefusal.textContent = "";
    compare.textContent = "";
    compare.className = "";
    compare.setAttribute("data-state", "empty");
    // Hex split by whitespace is screened as the one script it is read as, so
    // "5120 <program>" is not taken for a bare 32-byte key; any other text is
    // screened as typed. Hex that is exactly an address template (P2PKH, P2SH
    // or <version> <push n-2> <program>) is a public script even when its size
    // matches seed entropy or a key. Words made only of letters are always
    // screened as typed too, because a seed phrase of a-f words compacts to hex.
    // Hex that is no template is screened both ways, so a whole key token
    // beside other hex is still seen. A standard SeedQR is digits, not random
    // bytes, so its 0016/0022/0028 start never makes it a template.
    const compactHex = raw.replace(/\s+/g, "").replace(/^0x/i, "");
    const isHex = /^[0-9a-fA-F]+$/.test(compactHex);
    const words = raw.trim().split(/[\s　]+/u);
    const letterWords = words.length > 1 && words.every((word) => /^\p{L}+$/u.test(word));
    if (editing && isHex && !/\s/.test(raw) && !isStandardSeedQr(compactHex) && incompleteTemplate(compactHex)) {
      scriptResult.setAttribute("data-state", "incomplete");
      return;
    }
    const template = isHex && !isStandardSeedQr(compactHex) && ADDRESS_TEMPLATE_KINDS.has(inspectScriptPubKey(compactHex).kind);
    const screens = [];
    if (letterWords || !template) screens.push(raw);
    if (isHex && !template) screens.push(compactHex);
    if (scriptPrivateRefusal || screens.some((text) => textHasPrivateMaterial(text))) {
      scriptPrivateRefusal = true;
      scriptInput.value = "";
      scriptRefusal.textContent = say("This holds a private key or seed. This field takes public scripts only. The field was cleared.", t("This holds a private key or seed. This field takes public scripts only. The field was cleared."));
      scriptResult.setAttribute("data-state", "private-key");
      return;
    }
    const selected = pickNetwork(String(network() ?? ""));
    const inspected = inspectScriptPubKey(raw, selected);
    if (inspected.status === "empty") {
      scriptResult.setAttribute("data-state", "empty");
      return;
    }
    if (inspected.status !== "ok") {
      scriptError.textContent = SCRIPT_ERRORS[inspected.reason]();
      scriptResult.setAttribute("data-state", "invalid");
      return;
    }
    scriptSummary.textContent = scriptType(inspected);
    if (inspected.hash) {
      scriptData.set(inspected.kind === "pkh"
        ? say("Public key hash:", t("Public key hash:"))
        : say("Script hash:", t("Script hash:")), inspected.hash);
    } else if (inspected.program !== undefined) {
      scriptData.set(say("Witness version {v} program:", t("Witness version {v} program:"), { v: inspected.version }), inspected.program);
    }
    if (inspected.address) {
      scriptAddress.set(say("Address on {network}:", t("Address on {network}:"), { network: NETWORK_LABELS[inspected.network](say) }), inspected.address);
    } else {
      scriptAddress.set(NO_ADDRESS[inspected.kind](), "");
    }
    if (inspected.kind === "witness-unknown") {
      scriptWarning.textContent = inspected.version === 1
        ? say("Do not send bitcoin to this address. This witness v1 program is outside Taproot and cannot be checked here.", t("Do not send bitcoin to this address. This witness v1 program is outside Taproot and cannot be checked here."))
        : say("Do not send bitcoin to this address. This witness version has no spending rules yet, so anyone can take the coins.", t("Do not send bitcoin to this address. This witness version has no spending rules yet, so anyone can take the coins."));
      scriptResult.setAttribute("data-state", "unknown");
    } else {
      scriptResult.setAttribute("data-state", inspected.address ? "valid" : "no-address");
    }
    if (!addressShown) return;
    if (addressShown === unsupportedV1) {
      if (inspected.address) {
        compare.setAttribute("data-state", "unsupported");
        compare.textContent = say("Comparison is unavailable for this witness v1 program.", t("Comparison is unavailable for this witness v1 program."));
      }
      return;
    }
    const outcome = compareAddressWithScript(addressShown, raw, selected);
    compare.setAttribute("data-state", outcome.state);
    if (outcome.state === "same") {
      compare.className = "edge-note is-public";
      compare.textContent = say("The address and the scriptPubKey are the same output script.", t("The address and the scriptPubKey are the same output script."));
    } else if (outcome.state === "different") {
      compare.className = "edge-note is-private";
      compare.textContent = say("The address and the scriptPubKey are different output scripts.", t("The address and the scriptPubKey are different output scripts."));
    } else if (outcome.state === "wrong-network") {
      compare.className = "edge-note is-private";
      compare.textContent = say("This address is for {address}, but the app is set to {network}. Change the network to compare them.", t("This address is for {address}, but the app is set to {network}. Change the network to compare them."), {
        address: NETWORK_LABELS[outcome.addressNetwork](say),
        network: PICKER_LABELS[outcome.network](say),
      });
    } else {
      compare.setAttribute("data-state", "empty");
    }
  };

  let privateRefusal = false;
  const render = (editing = false) => {
    renderScript(renderAddress(), editing);
  };
  // Draws the address part; returns the address text when one decoded.
  const renderAddress = () => {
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
      // Explain the limit without admitting this encoding to the QR or
      // comparison paths. A malformed checksum still gets the generic error.
      if (DECODERS.some(([, , hrp]) => {
        const witness = decodeUnknownWitness(value, hrp, 1);
        return witness?.version === 1 && witness.program.length !== 32;
      })) {
        summary.textContent = say("This checker supports only 32-byte witness v1 programs (Taproot).", t("This checker supports only 32-byte witness v1 programs (Taproot)."));
        return unsupportedV1;
      }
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
      return value;
    }
    // The app's trusted QR helper is the sole source of HTML in this view.
    qr.innerHTML = String(qrButtonHtml(value) ?? "");
    caption.textContent = say("QR of the address above. Compare the characters before you use it.", t("QR of the address above. Compare the characters before you use it."));
    note.textContent = say("This address has not been compared with any key or wallet.", t("This address has not been compared with any key or wallet."));
    result.setAttribute("data-state", "valid");
    return value;
  };
  const clear = () => {
    privateRefusal = false;
    scriptPrivateRefusal = false;
    input.value = "";
    scriptInput.value = "";
    render();
  };
  const retranslate = () => {
    labelText.textContent = say("Address", t("Address"));
    scriptLabelText.textContent = say("scriptPubKey (hex)", t("scriptPubKey (hex)"));
    clearButton.textContent = say("Clear", t("Clear"));
    render();
  };

  input.addEventListener("input", () => {
    privateRefusal = false;
    render();
  });
  scriptInput.addEventListener("input", (event) => {
    scriptPrivateRefusal = false;
    render((event.inputType === "insertText" && event.data?.length === 1)
      || event.inputType === "deleteContentBackward" || event.inputType === "deleteContentForward");
  });
  scriptInput.addEventListener("blur", () => render());
  // The app's network picker changes which address the script encodes to.
  doc.addEventListener("hodl:network-default", () => render());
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
