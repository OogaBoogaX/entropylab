// Preview-only, read-only Payjoin URI station: only decodePayjoinUri's v1/v2
// results become rows; malformed input and URIs without pj get one refusal
// note and no rows. Public readout markup escapes code values, and prose is
// inserted as text, never markup.

import { decodePayjoinUri } from "./payjoin-uri.js";
import { classifyBitcoinUriText } from "./text-qr-payload.js";
import { secp256k1Ready } from "./secp256k1.js";
import { publicFieldHtml } from "./public-data.js";
import { hodlEscapeHtmlText } from "./i18n-sanitize.js";

const defaultFieldHtml = (label, value) => publicFieldHtml(hodlEscapeHtmlText(label), value);

function sayWith(translate) {
  // A translation may or may not fill {placeholders}; fill any it leaves.
  return (text, vars) => {
    const translated = String(translate(text, vars) ?? "");
    if (!vars) return translated;
    return translated.replace(/\{(\w+)\}/g, (match, name) => (Object.prototype.hasOwnProperty.call(vars, name) ? String(vars[name]) : match));
  };
}

function amountInBtc(amount) {
  const sats = BigInt(amount);
  const whole = sats / 100000000n;
  const fraction = (sats % 100000000n).toString().padStart(8, "0").replace(/0+$/, "");
  return fraction ? `${whole}.${fraction}` : String(whole);
}

function utcMinute(seconds) {
  return new Date(seconds * 1000).toISOString().slice(0, 16).replace("T", " ");
}

function durationText(seconds, say) {
  const s = Math.max(0, Math.floor(seconds));
  if (s < 120) return say(s === 1 ? "{n} second" : "{n} seconds", { n: s });
  if (s < 7200) return say("{n} minutes", { n: Math.floor(s / 60) });
  if (s < 172800) return say("{n} hours", { n: Math.floor(s / 3600) });
  return say("{n} days", { n: Math.floor(s / 86400) });
}

export function mountPayjoinUri(host, { translate = (s) => s, now = () => Math.floor(Date.now() / 1000), onClear, fieldHtml = defaultFieldHtml } = {}) {
  const say = sayWith(translate);
  const doc = host.ownerDocument ?? document;
  const timerHost = host.ownerDocument?.defaultView ?? globalThis;
  const live = new Map();
  const T = (text, vars) => () => say(text, vars);
  const apply = (node, name, value) => {
    if (name === "text") node.textContent = value;
    else if (name === "class") node.className = value;
    else if (name === "hidden") node.hidden = !!value;
    else node.setAttribute(name, value);
  };
  const relabel = (node, name, text) => {
    if (!live.has(node)) live.set(node, new Map());
    live.get(node).set(name, text);
    apply(node, name, text());
  };
  const refresh = (node) => {
    for (const [name, text] of live.get(node) ?? []) apply(node, name, text());
  };
  const make = (tag, props) => {
    const node = doc.createElement(tag);
    if (props) for (const name of Object.keys(props)) {
      if (typeof props[name] === "function") relabel(node, name, props[name]);
      else apply(node, name, props[name]);
    }
    return node;
  };

  const label = make("label", { class: "field", for: "payjoin-uri-text" });
  const labelText = make("span", { id: "payjoin-uri-label", text: T("Payjoin URI") });
  const field = make("textarea", {
    id: "payjoin-uri-text",
    spellcheck: "false",
    autocomplete: "off",
    autocapitalize: "off",
    placeholder: T("bitcoin:…?pj=…"),
  });
  label.append(labelText, field);
  const scanHost = make("div", { id: "payjoin-uri-scan-host", class: "text-scan-host", "data-scan-field": "payjoin-uri-text", "data-scan-accept": "bitcoin-uri" });
  const actions = make("div", { class: "row tool-actions" });
  const decodeButton = make("button", { type: "button", class: "btn primary", id: "payjoin-uri-decode", text: T("Decode") });
  const clearButton = make("button", { type: "button", class: "btn red", id: "payjoin-uri-clear", text: T("Clear") });
  actions.append(decodeButton, clearButton);
  const result = make("div", { id: "payjoin-uri-result", "data-state": "empty" });
  host.replaceChildren(label, scanHost, actions, result);

  let epoch = 0;
  let outcome = null;
  let expiryTimer = null;

  const cancelExpiryTimer = () => {
    if (expiryTimer !== null) {
      timerHost.clearTimeout(expiryTimer);
      expiryTimer = null;
    }
  };

  const addNote = (kind, text, red = false) => {
    result.appendChild(make("p", {
      class: red ? "edge-note is-private" : "edge-note is-muted",
      "data-payjoin-note": kind,
      "data-payjoin-uri": kind,
      text,
    }));
  };

  const addRow = (rows, key, labelText, value) => {
    const row = make("div", { "data-payjoin-row": key });
    row.append(
      make("p", { class: "label", text: say(labelText) }),
      make("p", { text: String(value) }),
    );
    rows.appendChild(row);
  };

  const addCodeRow = (rows, key, labelText, value) => {
    if (value === null || value === undefined || value === "") {
      addRow(rows, key, labelText, say("Not set"));
      return;
    }
    const row = make("div", { "data-payjoin-row": key });
    row.innerHTML = fieldHtml(say(labelText), String(value));
    rows.appendChild(row);
  };

  const renderDecoded = () => {
    const { decoded } = outcome;
    const current = now();
    const v2 = decoded.kind === "v2";
    const rows = make("div", { id: "payjoin-uri-rows", "data-payjoin-uri": v2 ? "version-2" : "version-1" });
    addRow(rows, "version", "Version", say(v2
      ? "Version 2 (BIP-77, through a directory)"
      : "Version 1 (BIP-78, direct to the receiver's server)"));
    addCodeRow(rows, "address", "Address", decoded.address);
    addRow(rows, "network", "Network", decoded.network ?? say("Not set"));
    addRow(rows, "amount", "Amount", decoded.amount === null || decoded.amount === undefined
      ? say("Not set")
      : say("{btc} BTC", { btc: amountInBtc(decoded.amount) }));
    const substitutionAllowed = decoded.pjos !== "0";
    addRow(rows, "pjos", "Output substitution", decoded.pjos === "0"
      ? say("Not allowed (pjos=0)")
      : decoded.pjos === "1"
        ? say("Allowed (pjos=1)")
        : say("Allowed (not set in the URI; allowed by default)"));

    let expired = false;
    if (v2) {
      expired = decoded.expiresAt < current;
      const utc = utcMinute(decoded.expiresAt);
      addRow(rows, "expiry", "Expiry", expired
        ? say("Expired at {utc} UTC by this device's clock.", { utc })
        : say("{duration} left. Ends {utc} UTC by this device's clock.", {
          duration: durationText(decoded.expiresAt - current, say),
          utc,
        }));
    }
    if (v2) addCodeRow(rows, "endpoint", "Directory URL", decoded.directory.origin);
    else addCodeRow(rows, "endpoint", "Endpoint", decoded.endpoint);
    if (v2) {
      addCodeRow(rows, "mailbox", "Mailbox ID", decoded.shortId);
      addCodeRow(rows, "receiver-key", "Receiver key", decoded.receiverKeyHex);
      addCodeRow(rows, "ohttp-key", "Directory OHTTP key", decoded.ohttp.publicKeyHex);
    }
    result.appendChild(rows);

    if (expired) addNote("expired", say("This request has expired by this device's clock. Ask the receiver for a new one."), true);
    if (substitutionAllowed) {
      addNote("output-substitution", say("The receiver may replace its output, so the final transaction can pay a different address than the one shown. Check the outputs on your signer."));
    }
    if (!v2) addNote("v1-direct", say("Version 1: your wallet contacts this server directly, and the server sees your network address."));
    addNote("decoded-only", say("Decoded only. The address was not compared with your loaded keys, and this page cannot tell who runs the directory or holds the receiver key."));
    if (v2 && !expired) {
      const delay = (decoded.expiresAt - current + 1) * 1000;
      expiryTimer = timerHost.setTimeout(() => {
        expiryTimer = null;
        renderOutcome();
      }, Math.min(delay, 24 * 60 * 60 * 1000));
    }
  };

  const renderOutcome = () => {
    cancelExpiryTimer();
    for (const node of live.keys()) {
      if (result.contains(node) && node !== result) live.delete(node);
    }
    result.replaceChildren();
    if (!outcome) {
      result.setAttribute("data-state", "empty");
      return;
    }
    if (outcome.type === "decoded") {
      result.setAttribute("data-state", "decoded");
      renderDecoded();
      return;
    }
    result.setAttribute("data-state", "error");
    if (outcome.type === "private-key") {
      addNote("private-key", say("This holds a private key or seed. This field takes public Payjoin requests only. The field was cleared."), true);
      return;
    }
    if (outcome.type === "too-long") {
      addNote("too-long", say("This is too long for a Payjoin request. The field was cleared."), true);
      return;
    }
    if (outcome.type === "wrong-kind") {
      addNote("wrong-kind", say("This is not a bitcoin: request. The field was cleared."), true);
      return;
    }
    const reason = outcome.type === "none"
      ? say("this URI has no Payjoin (pj) part.")
      : outcome.reason;
    addNote("decode-error", say("Not decoded: {reason}", { reason }), true);
  };

  async function decode() {
    const classification = classifyBitcoinUriText(field.value);
    const ticket = ++epoch;
    if (classification.status === "private-key") {
      field.value = "";
      outcome = { type: "private-key" };
      renderOutcome();
      return;
    }
    if (classification.status === "too-large") {
      field.value = "";
      outcome = { type: "too-long" };
      renderOutcome();
      return;
    }
    if (field.value.trim() !== "" && classification.status !== "ok") {
      field.value = "";
      outcome = { type: "wrong-kind" };
      renderOutcome();
      return;
    }
    outcome = null;
    renderOutcome();
    try {
      await secp256k1Ready;
      if (ticket !== epoch) return;
      const at = now();
      const decoded = decodePayjoinUri(field.value.trim(), at);
      if (ticket !== epoch) return;
      outcome = decoded.kind === "none" ? { type: "none" } : { type: "decoded", decoded };
    } catch (error) {
      if (ticket !== epoch) return;
      outcome = { type: "error", reason: String(error && error.message ? error.message : error) };
    }
    renderOutcome();
  }

  function clear() {
    epoch++;
    field.value = "";
    outcome = null;
    renderOutcome();
  }

  decodeButton.onclick = decode;
  clearButton.onclick = () => {
    clear();
    onClear?.();
  };
  field.addEventListener("input", () => {
    epoch++;
    outcome = null;
    renderOutcome();
  });

  return {
    clear,
    retranslate() {
      for (const node of live.keys()) refresh(node);
      renderOutcome();
    },
  };
}
