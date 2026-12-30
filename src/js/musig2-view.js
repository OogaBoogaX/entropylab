// Security contract: accept only valid compressed participant public keys,
// well-formed tweaks and targets on the selected network, and show a match only
// after cross-checked BIP-327 aggregation and the BIP-341 output-key comparison;
// malformed input or any module error produces one red error and no partial result.
import { Address, NETWORK, TEST_NETWORK } from "@scure/btc-signer";
import { secp256k1 } from "./secp256k1.js";
import { crossCheckKeyAgg, keySort, taprootOutputKey } from "./musig2-verify.js";
import { publicFieldHtml } from "./public-data.js";
import { hodlEscapeHtmlText } from "./i18n-sanitize.js";

const defaultFieldHtml = (label, value) => publicFieldHtml(hodlEscapeHtmlText(label), value);

const COMPRESSED_HEX = /^[0-9a-fA-F]{66}$/;
const TWEAK_HEX = /^[0-9a-fA-F]{64}$/;
const EXPECTED_HEX = /^(?:[0-9a-fA-F]{64}|[0-9a-fA-F]{66})$/;
const REGTEST_NETWORK = { ...TEST_NETWORK, bech32: "bcrt" };

const bytesToHex = (bytes) => [...bytes].map((byte) => byte.toString(16).padStart(2, "0")).join("");
const hexToBytes = (hex) => Uint8Array.from(hex.match(/../g) ?? [], (byte) => parseInt(byte, 16));
const equalBytes = (a, b) => {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
};

const validCompressed = (bytes) => {
  if (bytes.length !== 33 || (bytes[0] !== 0x02 && bytes[0] !== 0x03)) return false;
  try {
    secp256k1.Point.fromBytes(bytes);
    return true;
  } catch {
    return false;
  }
};

function sayWith(translate) {
  // A translation may or may not fill {placeholders}; fill any it leaves.
  return (text, vars) => {
    const translated = String(translate(text, vars) ?? "");
    if (!vars) return translated;
    return translated.replace(/\{(\w+)\}/g, (match, name) => (
      Object.prototype.hasOwnProperty.call(vars, name) ? String(vars[name]) : match
    ));
  };
}

const networkParameters = (name) => {
  if (name === "mainnet") return { current: NETWORK, others: [TEST_NETWORK, REGTEST_NETWORK] };
  if (name === "testnet" || name === "testnet4" || name === "signet") {
    return { current: TEST_NETWORK, others: [NETWORK, REGTEST_NETWORK] };
  }
  if (name === "regtest") return { current: REGTEST_NETWORK, others: [NETWORK, TEST_NETWORK] };
  return null;
};

const comparisonState = (matches) => matches === null ? "not-checked" : matches ? "match" : "mismatch";
const XONLY_ADDRESS_NOT_CHECKED = "Not checked. With an X-only tweak, the address depends on how the tweak was made.";

export function mountMusig2Check(host, { translate = (s) => s, network = () => "mainnet", fieldHtml = defaultFieldHtml } = {}) {
  const doc = host.ownerDocument || document;
  const say = sayWith(translate);
  const live = new Set();
  let order = "sorted";
  let model = null;
  let tweakRows = [];
  let tweakSerial = 0;

  const make = (tag, props = {}) => {
    const node = doc.createElement(tag);
    for (const [name, value] of Object.entries(props)) {
      if (name === "text") node.textContent = value;
      else if (name === "class") node.className = value;
      else if (name === "hidden") node.hidden = !!value;
      else if (name === "value") node.value = value;
      else node.setAttribute(name, value);
    }
    return node;
  };
  const relabel = (node, text, vars) => {
    const entry = { node, text, vars };
    live.add(entry);
    node.textContent = say(text, vars);
    return entry;
  };
  const translated = (tag, props, text, vars) => {
    const node = make(tag, props);
    relabel(node, text, vars);
    return node;
  };
  const on = (node, event, handler) => {
    if (node.addEventListener) node.addEventListener(event, handler);
    else node[`on${event}`] = handler;
  };
  const refuse = (kind, text, vars) => {
    const error = new Error(say(text, vars));
    error.musig2Kind = kind;
    error.musig2Text = text;
    error.musig2Vars = vars;
    return error;
  };

  const keysInput = make("textarea", {
    id: "musig2-keys",
    rows: "6",
    spellcheck: "false",
    autocomplete: "off",
    autocapitalize: "off",
    autocorrect: "off",
  });
  keysInput.spellcheck = false;
  const keysField = make("label", { class: "field", for: "musig2-keys" });
  keysField.append(
    translated("span", {}, "Participant public keys"),
    translated("span", { class: "field-note" }, "One per line, 66 hex characters (compressed)."),
    keysInput,
  );

  const orderLabel = translated("p", { class: "label", id: "musig2-order-label" }, "Key order");
  const orderRow = make("div", {
    class: "row segmented-control",
    id: "musig2-order",
    role: "group",
    "aria-labelledby": "musig2-order-label",
  });
  const sortedButton = translated("button", {
    type: "button",
    class: "tab",
    id: "musig2-order-sorted",
    "data-order": "sorted",
    "data-value": "sorted",
    "aria-pressed": "true",
  }, "Sorted (BIP-327 KeySort)");
  const enteredButton = translated("button", {
    type: "button",
    class: "tab",
    id: "musig2-order-entered",
    "data-order": "entered",
    "data-value": "entered",
    "aria-pressed": "false",
  }, "As entered");
  orderRow.append(sortedButton, enteredButton);

  const expectedKeyInput = make("input", {
    id: "musig2-expected-key",
    type: "text",
    spellcheck: "false",
    autocomplete: "off",
    autocapitalize: "off",
    autocorrect: "off",
    "data-musig2-expected-key": "",
  });
  expectedKeyInput.spellcheck = false;
  const expectedKeyField = make("label", { class: "field", for: "musig2-expected-key" });
  expectedKeyField.append(
    translated("span", {}, "Expected aggregate key (optional)"),
    expectedKeyInput,
  );

  const expectedAddressInput = make("input", {
    id: "musig2-expected-address",
    type: "text",
    spellcheck: "false",
    autocomplete: "off",
    autocapitalize: "off",
    autocorrect: "off",
    "data-musig2-expected-address": "",
  });
  expectedAddressInput.spellcheck = false;
  const expectedAddressField = make("label", { class: "field", for: "musig2-expected-address" });
  expectedAddressField.append(
    translated("span", {}, "Expected Taproot address (optional)"),
    expectedAddressInput,
  );

  const details = make("details", { id: "musig2-advanced" });
  const tweakList = make("div", { id: "musig2-tweaks" });
  const addTweakButton = translated("button", {
    type: "button",
    class: "btn secondary",
    id: "musig2-add-tweak",
  }, "Add tweak");
  const addTweakRow = make("div", { class: "row tool-actions" });
  addTweakRow.append(addTweakButton);
  details.append(translated("summary", {}, "Advanced: tweaks"), tweakList, addTweakRow);

  const runButton = translated("button", {
    type: "button",
    class: "btn primary",
    id: "musig2-run",
  }, "Check keys");
  const clearButton = translated("button", {
    type: "button",
    class: "btn red",
    id: "musig2-clear",
  }, "Clear");
  const actions = make("div", { class: "row tool-actions" });
  actions.append(runButton, clearButton);
  const result = make("div", {
    id: "musig2-result",
    role: "status",
    "aria-live": "polite",
    "data-state": "empty",
  });

  const appendNote = (className, text, attributes = {}) => {
    const node = make("p", { class: className, ...attributes });
    node.textContent = text;
    result.append(node);
    return node;
  };

  const appendPublicRow = (parent, attributes, label, value) => {
    const row = make("div", attributes);
    row.innerHTML = fieldHtml(label, value);
    parent.append(row);
  };

  const render = () => {
    result.replaceChildren();
    if (!model) {
      result.setAttribute("data-state", "empty");
      return;
    }
    if (model.error !== undefined) {
      result.setAttribute("data-state", "error");
      const node = make("p", {
        class: "edge-note is-private",
        role: "alert",
        "data-musig2-error": "true",
        "data-musig2-error-kind": model.errorKind,
      });
      node.textContent = say(model.errorText, model.errorVars);
      result.append(node);
      return;
    }
    result.setAttribute("data-state", "checked");

    const participants = make("div", { id: "musig2-participants" });
    for (const [index, participant] of model.participants.entries()) {
      appendPublicRow(participants, {
        "data-musig2-participant": String(index + 1),
        "data-musig2-line": String(participant.line),
        "data-musig2-key": participant.hex,
      }, say("Participant {n}", { n: index + 1 }), participant.hex);
    }
    result.append(participants);

    for (const duplicate of model.duplicates) {
      appendNote(
        "edge-note is-info",
        say("Keys {a} and {b} are the same.", duplicate),
        { "data-musig2-note": "duplicate" },
      );
    }
    if (model.tweakCount > 0) {
      appendNote("field-note", say("Tweaks applied: {n}", { n: model.tweakCount }), {
        "data-musig2-tweaks": String(model.tweakCount),
      });
    }

    const aggregateLabel = model.tweakCount > 0
      ? "Calculated aggregate key after tweaks"
      : "Calculated aggregate key";
    appendPublicRow(result, {
      id: "musig2-aggregate",
      "data-musig2-value": "aggregate",
      "data-musig2-label": model.tweakCount > 0 ? "aggregate-tweaked" : "aggregate",
    }, say(aggregateLabel), model.aggregateHex);
    if (model.address === null) {
      appendNote("edge-note is-muted", say(XONLY_ADDRESS_NOT_CHECKED), {
        id: "musig2-address",
        "data-musig2-value": "address",
        "data-musig2-address": "not-checked",
      });
    } else {
      appendPublicRow(
        result,
        { id: "musig2-address", "data-musig2-value": "address" },
        say("Calculated Taproot address"),
        model.address,
      );
    }

    const comparison = (name, state, matchText, mismatchText, uncheckedText, vars) => {
      const text = state === "match" ? say(matchText, vars)
        : state === "mismatch" ? say(mismatchText, vars)
          : say(uncheckedText, vars);
      const className = state === "match" ? "edge-note is-public"
        : state === "mismatch" ? "edge-note is-private" : "edge-note is-muted";
      appendNote(className, text, {
        "data-musig2-check": name,
        "data-musig2-state": state,
      });
    };
    comparison(
      "aggregate",
      model.keyState,
      "Keys match. These {n} keys combine to the expected aggregate key.",
      "Mismatch. These keys do not combine to the expected aggregate key. Do not sign or fund.",
      "Not checked. No expected aggregate key was given.",
      { n: model.participants.length },
    );
    comparison(
      "address",
      model.addressState,
      "Address matches. The aggregate key leads to this Taproot address.",
      "Mismatch. The aggregate key does not lead to this address. Do not sign or fund.",
      model.address === null
        ? XONLY_ADDRESS_NOT_CHECKED
        : "Not checked. No Taproot address was given.",
    );
    appendNote(
      "edge-note is-info",
      say("This does not show who holds these keys. Check that your own key is in the list. Compare all remaining keys with your cosigners' keys from a source you trust."),
      { "data-musig2-note": "caveat" },
    );
    appendNote("edge-note is-muted", say("Nonces and partial signatures are not checked here."), {
      "data-musig2-note": "scope",
    });
  };

  const clearResult = () => {
    model = null;
    render();
  };
  const updateOrder = () => {
    sortedButton.setAttribute("aria-pressed", String(order === "sorted"));
    enteredButton.setAttribute("aria-pressed", String(order === "entered"));
  };

  const renumberTweaks = () => {
    for (const [index, row] of tweakRows.entries()) {
      row.n = index + 1;
      row.node.setAttribute("data-musig2-tweak", String(row.n));
      row.labelEntry.vars.n = row.n;
      row.labelEntry.node.textContent = say(row.labelEntry.text, row.labelEntry.vars);
    }
  };
  const removeTweak = (row, clear = true) => {
    const index = tweakRows.indexOf(row);
    if (index >= 0) tweakRows.splice(index, 1);
    for (const entry of row.live) live.delete(entry);
    row.node.remove();
    renumberTweaks();
    if (clear) clearResult();
  };
  const addTweak = () => {
    const serial = ++tweakSerial;
    const row = { live: [], n: tweakRows.length + 1 };
    row.node = make("div", {
      class: "row musig2-tweak-row",
      "data-musig2-tweak": String(row.n),
    });
    const name = make("label", { class: "label", for: `musig2-tweak-hex-${serial}` });
    row.labelEntry = relabel(name, "Tweak {n}", { n: row.n });
    row.live.push(row.labelEntry);
    row.input = make("input", {
      id: `musig2-tweak-hex-${serial}`,
      type: "text",
      spellcheck: "false",
      autocomplete: "off",
      autocapitalize: "off",
      autocorrect: "off",
      "data-musig2-tweak-hex": "",
    });
    row.input.spellcheck = false;
    row.choice = make("select", {
      id: `musig2-tweak-kind-${serial}`,
      "data-musig2-tweak-kind": "",
    });
    const plainOption = make("option", { value: "plain" });
    row.live.push(relabel(plainOption, "Plain"));
    const xonlyOption = make("option", { value: "xonly" });
    row.live.push(relabel(xonlyOption, "X-only"));
    row.choice.append(plainOption, xonlyOption);
    row.choice.value = "plain";
    row.remove = make("button", {
      type: "button",
      class: "btn secondary",
      id: `musig2-tweak-remove-${serial}`,
      "data-musig2-remove-tweak": "",
    });
    row.live.push(relabel(row.remove, "Remove"));
    row.node.append(name, row.input, row.choice, row.remove);
    tweakRows.push(row);
    tweakList.append(row.node);
    on(row.input, "input", clearResult);
    on(row.choice, "change", clearResult);
    on(row.remove, "click", () => removeTweak(row));
    renumberTweaks();
    clearResult();
  };

  const decodeExpectedAddress = (value, selected) => {
    const decode = (parameters) => {
      try {
        const codec = Address(parameters);
        const decoded = codec.decode(value);
        // The round trip also makes the network explicit if a decoder accepts
        // a foreign prefix instead of rejecting it itself.
        const canonical = codec.encode(decoded);
        return typeof canonical === "string" && canonical.toLowerCase() === value.toLowerCase() ? decoded : null;
      } catch {
        return null;
      }
    };
    const decoded = decode(selected.current);
    if (!decoded) {
      for (const other of selected.others) {
        if (decode(other)) throw refuse("address-other-network", "This address is for another network. Nothing was checked.");
      }
      throw refuse("address-invalid", "This is not a valid Bitcoin address. Nothing was checked.");
    }
    if (decoded.type !== "tr" || !(decoded.pubkey instanceof Uint8Array) || decoded.pubkey.length !== 32) {
      throw refuse("address-not-taproot", "This is not a Taproot address. Nothing was checked.");
    }
    return decoded.pubkey;
  };

  const run = () => {
    clearResult();
    try {
      const records = [];
      const lines = keysInput.value.split("\n");
      // Bound the work before decoding any points; blank lines are not keys.
      let keyCount = 0;
      for (const line of lines) {
        if (!line.trim()) continue;
        keyCount += 1;
        if (keyCount > 100) throw refuse("too-many-keys", "More than 100 keys. Nothing was checked.");
      }
      for (let index = 0; index < lines.length; index++) {
        const text = lines[index].trim();
        if (!text) continue;
        if (!COMPRESSED_HEX.test(text)) {
          throw refuse("bad-key", "Line {n} is not a compressed public key. Nothing was checked.", { n: index + 1 });
        }
        const bytes = hexToBytes(text);
        if (!validCompressed(bytes)) {
          throw refuse("bad-key", "Line {n} is not a compressed public key. Nothing was checked.", { n: index + 1 });
        }
        records.push({ bytes, hex: bytesToHex(bytes), line: index + 1 });
      }

      const tweaks = [];
      const isXonlyFlags = [];
      for (const [index, row] of tweakRows.entries()) {
        const text = row.input.value.trim();
        if (!TWEAK_HEX.test(text)) {
          throw refuse("bad-tweak", "Tweak {n} is not 32 bytes of hex. Nothing was checked.", { n: index + 1 });
        }
        if (row.choice.value !== "plain" && row.choice.value !== "xonly") {
          throw refuse("bad-tweak-type", "Tweak {n} has an unknown type. Nothing was checked.", { n: index + 1 });
        }
        tweaks.push(hexToBytes(text));
        isXonlyFlags.push(row.choice.value === "xonly");
      }

      let expectedKey = null;
      const expectedKeyText = expectedKeyInput.value.trim();
      if (expectedKeyText) {
        if (!EXPECTED_HEX.test(expectedKeyText)) {
          throw refuse("bad-expected-key", "Expected aggregate key must be 64 or 66 hex characters. Nothing was checked.");
        }
        expectedKey = hexToBytes(expectedKeyText);
      }
      const selected = networkParameters(network());
      if (!selected) throw refuse("unknown-network", "Unknown Bitcoin network. Nothing was checked.");
      const expectedAddressText = expectedAddressInput.value.trim();
      const expectedOutputKey = expectedAddressText ? decodeExpectedAddress(expectedAddressText, selected) : null;

      let ordered = records;
      if (order === "sorted") {
        const queues = new Map();
        for (const record of records) {
          if (!queues.has(record.hex)) queues.set(record.hex, []);
          queues.get(record.hex).push(record);
        }
        ordered = keySort(records.map((record) => record.bytes)).map((key) => (
          queues.get(bytesToHex(key)).shift()
        ));
      }
      const aggregate = crossCheckKeyAgg(
        ordered.map((record) => record.bytes),
        tweaks,
        isXonlyFlags,
      );
      const aggregateXonly = aggregate.slice(1);
      const xonlyUsed = isXonlyFlags.some(Boolean);
      let outputKey = null;
      let calculatedAddress = null;
      if (!xonlyUsed) {
        outputKey = taprootOutputKey(aggregateXonly, null);
        calculatedAddress = Address(selected.current).encode({ type: "tr", pubkey: outputKey });
        if (typeof calculatedAddress !== "string" || !calculatedAddress) {
          throw refuse("encode-failed", "Could not encode the Taproot address. Nothing was checked.");
        }
      }

      const duplicates = [];
      const firstLines = new Map();
      for (const record of records) {
        if (firstLines.has(record.hex)) {
          duplicates.push({ a: firstLines.get(record.hex), b: record.line });
        } else {
          firstLines.set(record.hex, record.line);
        }
      }
      const keyMatches = expectedKey === null ? null : expectedKey.length === 32
        ? equalBytes(expectedKey, aggregateXonly)
        : equalBytes(expectedKey, aggregate);
      const addressMatches = xonlyUsed || expectedOutputKey === null
        ? null
        : equalBytes(expectedOutputKey, outputKey);
      model = {
        participants: ordered.map(({ hex, line }) => ({ hex, line })),
        duplicates,
        tweakCount: tweaks.length,
        aggregateHex: bytesToHex(aggregate),
        address: calculatedAddress,
        keyState: comparisonState(keyMatches),
        addressState: comparisonState(addressMatches),
      };
    } catch (error) {
      model = {
        error: true,
        errorText: error?.musig2Text ?? "Could not check these keys. Nothing was checked.",
        errorVars: error?.musig2Vars,
        errorKind: error?.musig2Kind ?? "unexpected",
      };
    }
    render();
  };

  const clear = () => {
    keysInput.value = "";
    expectedKeyInput.value = "";
    expectedAddressInput.value = "";
    for (const row of [...tweakRows]) removeTweak(row, false);
    tweakSerial = 0;
    details.open = false;
    order = "sorted";
    updateOrder();
    clearResult();
  };

  on(keysInput, "input", clearResult);
  on(expectedKeyInput, "input", clearResult);
  on(expectedAddressInput, "input", clearResult);
  on(sortedButton, "click", () => {
    order = "sorted";
    updateOrder();
    clearResult();
  });
  on(enteredButton, "click", () => {
    order = "entered";
    updateOrder();
    clearResult();
  });
  on(addTweakButton, "click", addTweak);
  on(runButton, "click", run);
  on(clearButton, "click", clear);
  // A result is meaningful only on the network it was checked against.
  on(doc, "hodl:network-default", clearResult);

  host.replaceChildren(
    keysField,
    orderLabel,
    orderRow,
    expectedKeyField,
    expectedAddressField,
    details,
    actions,
    result,
  );
  updateOrder();
  render();

  return {
    clear,
    retranslate() {
      for (const entry of live) entry.node.textContent = say(entry.text, entry.vars);
      render();
    },
  };
}
