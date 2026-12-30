// Preview-only Payjoin proposal station. Security contract: only two
// different, readable PSBTs, an address on the selected network and a
// whole-number fee cap reach the checker; malformed or identical input gets
// no verdict, and an unchecked rule never produces the no-problems headline.
//
// The PSBTs stay in the fields and this closure. Nothing is stored, copied,
// logged or sent, and an edit invalidates both the shown result and any run
// still waiting for the inspector.

import { Address, NETWORK, OutScript, TEST_NETWORK } from "@scure/btc-signer";
import { psbtInspectDoc, psbtWasmReady } from "./psbt-wasm.js";
import { checkPayjoinProposal } from "./payjoin-check.js";

const RED_NOTE = "Experimental. This check is new and can be wrong. Do not rely on it alone.";
const CLOSING = "This does not prove the proposal is correct. Sign only if your signing device shows the same outputs and fee.";
const CLAIM_NOTE = "The fee rules rest on the receiver's claim about its input amounts. The proposal does not include the previous transactions that would prove them, and your signature does not cover them.";
const CLAIM_CLOSING = "This does not prove the proposal is correct. Sign only if your signing device shows the same outputs. The fee your device shows can rest on the same claim.";
const INVALID_PSBT = "This is not a valid PSBT. Nothing was checked.";
const IDENTICAL_PSBT = "Both fields contain the same PSBT. Nothing was checked.";
const INVALID_ADDRESS = "This address is not valid for the selected network.";
const ADDRESS_NOT_PAID = "Your original PSBT does not pay this address. Nothing was checked.";
const ADDRESS_PAID = "Your original PSBT pays {amount} sats to this address.";
const PROPOSAL_PAID = "The proposal pays {amount} sats to this address.";
const PAYMENT_LESS = "The proposal pays this address less than your original. You allowed the receiver to replace its output, so this is not listed as a problem. This tool did not check where the difference goes.";
const INVALID_FEE_OUTPUT = "Output that may pay the extra fee must be the number of one of your own outputs in the original, counted from 0. Nothing was checked.";
const MISSING = "Paste both PSBTs, enter the address and the maximum extra fee, and choose the output substitution setting.";
const HEADLINES = {
  problems: "Problems found. Do not sign this proposal.",
  incomplete: "Not fully checked. Do not treat this as passed.",
  ok: "No problems found in the checks that ran.",
};

const CODE_TEXT = {
  sender_input_missing: "One of your inputs is missing from the proposal.",
  sender_input_duplicated: "One of your inputs appears twice.",
  sender_input_field_added: "One of your inputs contains an unexpected field.",
  sender_input_finalized: "One of your inputs is already finalized.",
  sender_input_utxo_present: "One of your inputs contains UTXO data it must not include.",
  sender_sequence_changed: "The sequence of one of your inputs changed.",
  sender_sighash_changed: "The sighash type of one of your inputs changed.",
  sender_sighash_not_all: "One of your inputs does not use SIGHASH_ALL.",
  sender_output_missing: "One of your outputs is missing.",
  sender_output_decreased: "One of your outputs pays less than before.",
  sender_overpays: "You would pay more in added fees than the maximum you allowed.",
  payment_output_substituted: "The payment output was replaced, which you did not allow.",
  payment_output_decreased: "The payment output pays less than before.",
  fee_decreased: "The fee is lower than in your original.",
  below_min_fee_rate: "The fee rate is below the minimum you set.",
  contribution_over_max: "The fee taken from your output is more than you allowed.",
  contribution_not_fee: "More was taken from your output than was added to the fee.",
  contribution_over_added_inputs: "The fee taken from you is more than the cost of the inputs the receiver added.",
  receiver_input_no_utxo: "A receiver input has no UTXO data.",
  receiver_input_not_finalized: "A receiver input is not finalized.",
  input_type_mismatch: "An input's signature data does not fit the type of the output it spends.",
  mixed_input_type: "The inputs do not all use the same script type.",
  mixed_sequence: "Inputs use different sequence values.",
  input_keypaths: "An input carries key path data, which a proposal must not contain.",
  output_keypaths: "An output carries key path data, which a proposal must not contain.",
  input_partial_sig: "An input carries a partial signature, which a proposal must not contain.",
  duplicate_input: "An input appears twice.",
  duplicate_key: "A field appears twice.",
  utxo_mismatch: "An input's UTXO data does not match the transaction output it spends.",
  locktime_changed: "The locktime changed.",
  version_changed: "The transaction version changed.",
  original_duplicate_script: "Your original PSBT pays the same script twice, so outputs cannot be told apart.",
  original_field_malformed: "Your original PSBT contains a field that is not formed correctly.",
  proposal_field_malformed: "The proposal contains a field that is not formed correctly.",
  bad_document: "A PSBT could not be read.",
  payment_output: "The payment output could not be found in your original PSBT.",
  sender_spend: "The amount you would pay could not be calculated.",
};

const UNCHECKED_TEXT = {
  fee_decreased: "Could not check whether the fee is lower than in your original.",
  below_min_fee_rate: "Could not check whether the fee rate is below the minimum you set.",
  contribution_over_max: "Could not check whether the fee taken from your output is more than you allowed.",
  contribution_not_fee: "Could not check whether more was taken from your output than was added to the fee.",
  contribution_over_added_inputs: "Could not check whether the fee taken from you is more than the cost of the inputs the receiver added.",
  mixed_input_type: "Could not check whether all inputs use the same script type.",
};

function sayWith(translate) {
  return (text, vars) => {
    const translated = String(translate(text, vars) ?? "");
    if (!vars) return translated;
    return translated.replace(/\{(\w+)\}/g, (match, name) =>
      Object.prototype.hasOwnProperty.call(vars, name) ? String(vars[name]) : match,
    );
  };
}

const toHex = (bytes) => Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
const sameBytes = (a, b) => a.length === b.length && a.every((byte, index) => byte === b[index]);

const decodePsbt = (text) => {
  const value = text.replace(/\s+/g, "");
  if (/^[0-9a-f]+$/i.test(value) && value.length % 2 === 0) {
    const bytes = new Uint8Array(value.length / 2);
    for (let i = 0; i < bytes.length; i++) bytes[i] = Number.parseInt(value.slice(i * 2, i * 2 + 2), 16);
    return bytes;
  }
  const binary = atob(value);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
};

const networkParams = (name) => {
  if (name === "mainnet") return NETWORK;
  if (name === "testnet" || name === "signet") return TEST_NETWORK;
  if (name === "regtest") return { ...TEST_NETWORK, bech32: "bcrt" };
  throw new Error("network");
};

export function mountPayjoinCheck(host, {
  translate = (text) => text,
  network = () => "mainnet",
  onClear = () => {},
  doc = document,
} = {}) {
  const say = sayWith(translate);
  const live = [];
  const T = (text, vars) => () => say(text, vars);
  const make = (tag, props) => {
    const node = doc.createElement(tag);
    if (props) for (const name of Object.keys(props)) {
      const value = props[name];
      if (name === "text") {
        if (typeof value === "function") {
          const update = () => { node.textContent = value(); };
          update();
          live.push(update);
        } else node.textContent = value;
      } else if (name === "class") node.className = value;
      else if (name === "hidden") node.hidden = !!value;
      else node.setAttribute(name, String(value));
    }
    return node;
  };

  const experimental = make("p", { class: "edge-note is-private", id: "pjcheck-experimental", text: T(RED_NOTE) });
  const original = make("textarea", { id: "pjcheck-original", rows: "4", spellcheck: "false", autocomplete: "off", autocapitalize: "off", autocorrect: "off" });
  const originalLabel = make("label", { class: "field", for: "pjcheck-original" });
  originalLabel.append(
    make("span", { text: T("Original PSBT") }),
    make("span", { class: "field-note", text: T("The PSBT you sent to the receiver.") }),
    original,
  );
  const originalScan = make("div", { id: "pjcheck-original-scan-host" });

  const proposal = make("textarea", { id: "pjcheck-proposal", rows: "4", spellcheck: "false", autocomplete: "off", autocapitalize: "off", autocorrect: "off" });
  const proposalLabel = make("label", { class: "field", for: "pjcheck-proposal" });
  proposalLabel.append(
    make("span", { text: T("Payjoin proposal PSBT") }),
    make("span", { class: "field-note", text: T("The PSBT the receiver sent back.") }),
    proposal,
  );
  const proposalScan = make("div", { id: "pjcheck-proposal-scan-host" });

  const address = make("input", { id: "pjcheck-address", type: "text", spellcheck: "false", autocomplete: "off", autocapitalize: "off", autocorrect: "off" });
  const addressLabel = make("label", { class: "field", for: "pjcheck-address" });
  addressLabel.append(
    make("span", { text: T("Address you are paying") }),
    make("span", { class: "field-note", text: T("The receiver's address in your original PSBT.") }),
    address,
  );

  const maxFee = make("input", { id: "pjcheck-max-fee", type: "text", inputmode: "numeric", autocomplete: "off" });
  const maxFeeLabel = make("label", { class: "field", for: "pjcheck-max-fee" });
  maxFeeLabel.append(
    make("span", { text: T("Maximum extra fee you allowed (sats)") }),
    make("span", { class: "field-note", text: T("The maxadditionalfeecontribution you sent. Enter 0 if you allowed none.") }),
    maxFee,
  );

  const feeOutput = make("input", { id: "pjcheck-fee-output", type: "text", inputmode: "numeric", autocomplete: "off" });
  const feeOutputLabel = make("label", { class: "field", for: "pjcheck-fee-output" });
  feeOutputLabel.append(
    make("span", { text: T("Output that may pay the extra fee (optional)") }),
    make("span", { class: "field-note", text: T("The additionalfeeoutputindex you sent: an output number, first is 0. Leave empty if you did not set it.") }),
    feeOutput,
  );

  const minFeeRate = make("input", { id: "pjcheck-min-fee-rate", type: "text", inputmode: "decimal", autocomplete: "off" });
  const minFeeRateLabel = make("label", { class: "field", for: "pjcheck-min-fee-rate" });
  minFeeRateLabel.append(
    make("span", { text: T("Minimum fee rate (sat/vB, optional)") }),
    make("span", { class: "field-note", text: T("The minfeerate you sent. Leave empty if you did not set it.") }),
    minFeeRate,
  );

  const substitutionLabel = make("p", { class: "label", id: "pjcheck-substitution-label", text: T("Output substitution") });
  const substitution = make("div", { class: "choice-grid", id: "pjcheck-substitution", role: "radiogroup", "aria-labelledby": "pjcheck-substitution-label" });
  const substitutionYes = make("input", { id: "pjcheck-substitution-yes", type: "radio", name: "pjcheck-substitution", value: "yes" });
  const substitutionNo = make("input", { id: "pjcheck-substitution-no", type: "radio", name: "pjcheck-substitution", value: "no" });
  const yesLabel = make("label", { class: "choice", for: "pjcheck-substitution-yes" });
  const yesText = make("span");
  yesText.append(make("strong", { text: T("I allowed the receiver to replace the payment output") }));
  yesLabel.append(substitutionYes, yesText);
  const noLabel = make("label", { class: "choice", for: "pjcheck-substitution-no" });
  const noText = make("span");
  noText.append(make("strong", { text: T("I did not allow it (disableoutputsubstitution)") }));
  noLabel.append(substitutionNo, noText);
  substitution.append(yesLabel, noLabel);

  const missing = make("p", { class: "field-note", id: "pjcheck-missing", text: T(MISSING) });
  const runButton = make("button", { type: "button", class: "btn primary", id: "pjcheck-run", text: T("Check proposal") });
  const clearButton = make("button", { type: "button", class: "btn red", id: "pjcheck-clear", text: T("Clear") });
  const actions = make("div", { class: "row tool-actions" });
  actions.append(runButton, clearButton);
  const result = make("div", { id: "pjcheck-result", "data-state": "empty", role: "status", "aria-live": "polite" });

  host.replaceChildren(
    experimental,
    originalLabel, originalScan,
    proposalLabel, proposalScan,
    addressLabel,
    maxFeeLabel,
    feeOutputLabel,
    minFeeRateLabel,
    substitutionLabel,
    substitution,
    missing,
    actions,
    result,
  );

  let revision = 0;
  let shown = null;

  const clearResult = () => {
    shown = null;
    result.replaceChildren();
    result.setAttribute("data-state", "empty");
  };

  const closing = (variant = "default") => make("p", {
    class: "edge-note is-info",
    id: "pjcheck-closing",
    "data-variant": variant,
    text: say(variant === "claim" ? CLAIM_CLOSING : CLOSING),
  });

  function renderShown() {
    result.replaceChildren();
    if (!shown) {
      result.setAttribute("data-state", "empty");
      return;
    }
    if (shown.kind === "error") {
      result.setAttribute("data-state", "error");
      const error = make("p", { class: "edge-note is-private", id: "pjcheck-error", text: say(shown.message) });
      if (shown.dataError) error.setAttribute("data-error", shown.dataError);
      error.setAttribute("data-pjcheck-error", shown.dataError ?? "invalid-psbt");
      result.append(error, closing());
      return;
    }

    const outcome = shown.outcome;
    const badDocument = outcome.problems.some((problem) => problem && problem.code === "bad_document");
    const hasClaim = Array.isArray(outcome.claimedRules) && outcome.claimedRules.length > 0;
    const state = outcome.status === "problems" || outcome.problems.length > 0
      ? "problems"
      : outcome.status !== "ok" || outcome.unchecked.length > 0
        ? "incomplete"
        : "ok";
    result.setAttribute("data-state", state);
    result.append(make("p", {
      class: state === "problems" ? "edge-note is-private" : "edge-note is-info",
      id: "pjcheck-headline",
      text: say(HEADLINES[state]),
    }));
    if (!badDocument) {
      result.append(make("p", {
        id: "pjcheck-payment",
        text: say(ADDRESS_PAID, { amount: shown.paid }),
      }));
    }
    if (!badDocument && typeof outcome.paymentAfter === "string" && /^\d+$/.test(outcome.paymentAfter)) {
      result.append(make("p", {
        id: "pjcheck-proposal-payment",
        text: say(PROPOSAL_PAID, { amount: outcome.paymentAfter }),
      }));
      if (
        shown.allowSubstitution &&
        typeof outcome.paymentBefore === "string" &&
        /^\d+$/.test(outcome.paymentBefore) &&
        BigInt(outcome.paymentAfter) < BigInt(outcome.paymentBefore)
      ) {
        result.append(make("p", {
          class: "edge-note is-private",
          id: "pjcheck-payment-less",
          text: say(PAYMENT_LESS),
        }));
      }
    }

    const addCodes = (title, codes, id, unchecked = false) => {
      if (!codes.length) return;
      result.append(make("p", { class: "label", text: say(title) }));
      const list = make("ul", { id });
      for (const entry of codes) {
        const code = String(entry);
        let sentence = Object.prototype.hasOwnProperty.call(CODE_TEXT, code) ? CODE_TEXT[code] : null;
        if (unchecked && Object.prototype.hasOwnProperty.call(UNCHECKED_TEXT, code)) {
          sentence = UNCHECKED_TEXT[code];
        }
        list.append(make("li", { "data-code": code, text: sentence === null ? code : `${say(sentence)} [${code}]` }));
      }
      result.append(list);
    };
    addCodes("Problems", outcome.problems.map((problem) => problem.code), "pjcheck-problems");
    addCodes("Not checked", outcome.unchecked, "pjcheck-unchecked", true);
    if (hasClaim) {
      result.append(make("p", { class: "edge-note is-private", id: "pjcheck-claim", text: say(CLAIM_NOTE) }));
    }

    let extra = null;
    if (outcome.senderSpendBefore !== null && outcome.senderSpendAfter !== null) {
      try {
        extra = BigInt(outcome.senderSpendAfter) - BigInt(outcome.senderSpendBefore);
      } catch {}
    }
    if (extra !== null) {
      result.append(
        make("p", { class: "label", text: say("What you pay") }),
        make("p", { id: "pjcheck-extra", text: say("Extra you pay compared with the original: {n} sats", { n: extra.toString() }) }),
      );
    }
    result.append(closing(hasClaim ? "claim" : "default"));
  }

  const showError = (ticket, message, dataError = null) => {
    if (ticket !== revision) return;
    shown = { kind: "error", message, dataError };
    renderShown();
  };

  const sync = () => {
    const ready = Boolean(
      original.value.trim() &&
      proposal.value.trim() &&
      address.value.trim() &&
      /^\d+$/.test(maxFee.value.trim()) &&
      (substitutionYes.checked || substitutionNo.checked)
    );
    runButton.disabled = !ready;
    missing.hidden = ready;
  };
  const onEdit = () => {
    revision++;
    clearResult();
    sync();
  };
  for (const field of [original, proposal, address, maxFee, feeOutput, minFeeRate]) field.addEventListener("input", onEdit);
  for (const radio of [substitutionYes, substitutionNo]) radio.addEventListener("change", onEdit);

  const clear = () => {
    revision++;
    for (const field of [original, proposal, address, maxFee, feeOutput, minFeeRate]) field.value = "";
    substitutionYes.checked = false;
    substitutionNo.checked = false;
    clearResult();
    sync();
  };
  clearButton.onclick = () => {
    clear();
    onClear();
  };

  runButton.onclick = async () => {
    if (runButton.disabled) return;
    const ticket = ++revision;
    clearResult();
    try {
      await psbtWasmReady;
    } catch {
      return showError(ticket, INVALID_PSBT);
    }
    if (ticket !== revision) return;

    const originalText = original.value;
    const proposalText = proposal.value;
    const addressText = address.value.trim();
    const maxContribution = maxFee.value.trim();
    const feeOutputText = feeOutput.value.trim();
    const minFeeRateText = minFeeRate.value.trim();
    const allowSubstitution = substitutionYes.checked;

    let originalBytes = null, proposalBytes = null;
    let originalDoc = null, proposalDoc = null;
    let parseFailed = false, identical = false;
    try {
      originalBytes = decodePsbt(originalText);
      originalDoc = psbtInspectDoc(originalBytes);
      proposalBytes = decodePsbt(proposalText);
      proposalDoc = psbtInspectDoc(proposalBytes);
      identical = sameBytes(originalBytes, proposalBytes);
    } catch {
      parseFailed = true;
    } finally {
      originalBytes?.fill(0);
      proposalBytes?.fill(0);
    }
    if (ticket !== revision) return;
    if (parseFailed) return showError(ticket, INVALID_PSBT);
    if (identical) return showError(ticket, IDENTICAL_PSBT, "identical");

    let paymentScript;
    try {
      const decoded = Address(networkParams(network())).decode(addressText);
      paymentScript = toHex(OutScript.encode(decoded));
    } catch {
      return showError(ticket, INVALID_ADDRESS, "invalid-address");
    }

    const outputs = originalDoc?.tx?.outputs;
    if (
      !Array.isArray(outputs) ||
      outputs.some((output) => typeof output?.scriptPubKey !== "string")
    ) {
      return showError(ticket, INVALID_PSBT);
    }
    const paymentOutputs = outputs.filter(
      (output) => output.scriptPubKey.toLowerCase() === paymentScript,
    );
    if (paymentOutputs.length === 0) {
      return showError(ticket, ADDRESS_NOT_PAID, "address-not-paid");
    }
    let paid;
    try {
      if (
        paymentOutputs.some(
          (output) => typeof output.value !== "string" || !/^\d+$/.test(output.value),
        )
      ) {
        return showError(ticket, INVALID_PSBT);
      }
      paid = paymentOutputs.reduce((sum, output) => sum + BigInt(output.value), 0n).toString();
    } catch {
      return showError(ticket, INVALID_PSBT);
    }

    const options = {
      paymentScript,
      maxAdditionalFeeContribution: maxContribution,
      allowOutputSubstitution: allowSubstitution,
    };
    if (feeOutputText !== "") {
      const feeOutputIndex = /^\d+$/.test(feeOutputText) ? Number(feeOutputText) : Number.NaN;
      if (
        !Number.isInteger(feeOutputIndex) ||
        feeOutputIndex > 9_007_199_254_740_991 ||
        feeOutputIndex >= outputs.length ||
        outputs.some(
          (output, index) => index === feeOutputIndex && output.scriptPubKey.toLowerCase() === paymentScript,
        )
      ) {
        return showError(ticket, INVALID_FEE_OUTPUT, "fee-output");
      }
      options.feeOutputIndex = feeOutputIndex;
    }
    if (minFeeRateText !== "") {
      options.minFeeRate = /^(?:\d+(?:\.\d*)?|\.\d+)$/.test(minFeeRateText) ? Number(minFeeRateText) : Number.NaN;
    }

    let outcome;
    try {
      outcome = checkPayjoinProposal(originalDoc, proposalDoc, options);
    } catch {
      return showError(ticket, INVALID_PSBT);
    }
    if (ticket !== revision) return;
    shown = { kind: "result", outcome, paid, allowSubstitution };
    renderShown();
  };

  const onNetwork = () => {
    revision++;
    clearResult();
  };
  doc.addEventListener("hodl:network-default", onNetwork);
  sync();

  return {
    clear,
    retranslate() {
      for (const update of live) update();
      renderShown();
    },
  };
}
