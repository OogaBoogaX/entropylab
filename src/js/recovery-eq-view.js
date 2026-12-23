// The Verify tab's "Compare recovery details" panel (preview builds only).
// It collects the user's records, refuses obvious private material in public
// fields, and renders only verdicts and step names from recovery-equivalence.
// The phrase and passphrase stay in their fields, the compare call's local
// scope and the conceal closure: no result, translation binding, storage,
// clipboard, log or network operation receives them. Step details are never
// rendered, so none can echo secret input. Any edit clears the result;
// conceal() empties and hides every field until its value is restored, and
// clear() empties every field and drops anything held.

import { bech32m } from "@scure/base";
import { Address, NETWORK, TEST_NETWORK } from "@scure/btc-signer";
import { compareRecoveryArtifacts } from "./recovery-equivalence.js";
import { bip39English } from "./bip39.js";
import { slip39Wordlist } from "./slip39-wordlist.js";

// Shape checks intentionally fail closed before the comparison module sees a
// public field. Uppercase SLIP-132 private prefixes are multisig private keys
// and are refused too. A WIF-shaped string is refused without decoding it.
const PRIVATE_EXTENDED = /^(?:[xtyzuv]prv|[YZUV]prv)/;
const DESCRIPTOR_PRIVATE = /\b(?:[xtyzuv]prv|[YZUV]prv)/;
const WIF = /^[5KLc9][1-9A-HJ-NP-Za-km-z]{50,51}$/;
// Within one alphanumeric token, only non-Base58 characters bound a WIF.
// Valid address tokens are exempted by hasEmbeddedWif below.
// A WIF-shaped run made only of hex is part of a public hex key, not a WIF.
// K and L cannot start an all-hex run; only 5, 9 and c need this exclusion.
const DESCRIPTOR_WIF = /(?:^|[^1-9A-HJ-NP-Za-km-z])(?![59c][0-9a-fA-F]{50,51}(?![1-9A-HJ-NP-Za-km-z]))[5KLc9][1-9A-HJ-NP-Za-km-z]{50,51}(?![1-9A-HJ-NP-Za-km-z])/;
// Raw hex is refused only as a whole value: a tr() descriptor can
// legitimately contain a 64-hex x-only public key. Odd lengths include a
// 32-byte key whose leading zero was omitted.
const RAW_HEX_PRIVATE = /^(?:0[xX])?[0-9a-fA-F]{32,128}$/;
const MINI_PRIVATE = /^S[1-9A-HJ-NP-Za-km-z]{21}$|^S[1-9A-HJ-NP-Za-km-z]{25}$|^S[1-9A-HJ-NP-Za-km-z]{29}$/;
// Decimal and binary private keys need not be hex. A run of grouping separators
// between two digits gets one removal pass for a second decimal test, with the
// same hex boundary. A binary key can be decorated with whitespace, which is
// removed before checking its digit run.
const DECIMAL_RUN = /(?:^|[^0-9A-Fa-f])\d{20,}(?![0-9A-Fa-f])/;
const hasLongDigitRun = (text) => DECIMAL_RUN.test(text)
  || DECIMAL_RUN.test(text.replace(/(\d)[\s,._'\u2019]+(?=\d)/g, "$1"))
  || /[01]{64,}/.test(text.replace(/\s/g, ""));
const PHRASE_COUNTS = new Set([12, 15, 18, 21, 24]);
// 12, 15, 18, 21 or 24 letter-words, in any script, are a seed phrase.
// Japanese BIP39 separates words with an ideographic space (U+3000).
const isSeedPhrase = (text) => {
  const words = text.trim().split(/[\s\u3000]+/u);
  if (!PHRASE_COUNTS.has(words.length)) return false;
  for (const word of words) if (!/^\p{L}[\p{L}\p{M}]*$/u.test(word)) return false;
  return true;
};
// Twelve or more letter-only words include backup shares and phrases with an
// extra word. Refuse Codex32 shares by shape too, without decoding them.
const isLongWordListOrCodex32 = (text) => {
  const value = text.trim();
  if (/^ms1[02-9ac-hj-np-z]{45,}$/i.test(value)) return true;
  const words = value.split(/[\s\u3000]+/u);
  if (words.length < 12) return false;
  for (const word of words) if (!/^[\p{L}\p{M}]+$/u.test(word)) return false;
  return true;
};
// A digit typo defeats both letter-only checks and exact wordlist matching.
// Twelve or more tokens with at least eleven containing a letter are still
// seed material; public records are single whitespace-free tokens.
const hasMostlyLetterWords = (text) => {
  const words = text.trim().split(/[\s\u3000]+/u);
  if (words.length < 12) return false;
  return words.filter((word) => /\p{L}/u.test(word)).length >= 11;
};
const SEED_WORDS = new Set([...bip39English, ...slip39Wordlist]);
// Numbering, quotes, punctuation and a trailing word count must not hide seed
// material. A public record never legitimately holds eight or more letter-words.
// Counting exact wordlist tokens also catches a phrase with a digit typo.
const hasDecoratedSeedWords = (text) => {
  const tokens = text.split(/[^\p{L}\p{M}\p{Nd}]+/u)
    .filter((token) => token !== "" && !/^[\p{Nd}]+$/u.test(token));
  let wordlistWords = 0;
  for (const token of tokens) {
    if (SEED_WORDS.has(token.toLowerCase().normalize("NFKD"))) wordlistWords += 1;
  }
  return wordlistWords >= 8
    || (tokens.length >= 8 && tokens.every((token) => /^[\p{L}\p{M}]+$/u.test(token)))
    || isSeedPhrase(tokens.join(" "));
};
const RECORD_KINDS = {
  phrase: "recovery phrase",
  extended: "extended public key",
  descriptor: "output descriptor",
  address: "address",
};

const REGTEST_NETWORK = { ...TEST_NETWORK, bech32: "bcrt" };
const ADDRESS_DECODERS = [
  [Address(NETWORK), "mainnet", NETWORK.bech32],
  [Address(TEST_NETWORK), "testnet or signet", TEST_NETWORK.bech32],
  [Address(REGTEST_NETWORK), "regtest", REGTEST_NETWORK.bech32],
];
const ADDRESS_TYPES = new Set(["pkh", "sh", "wpkh", "wsh", "tr"]);
const APP_NETWORK_LABELS = {
  mainnet: "mainnet",
  testnet: "testnet or signet",
  signet: "testnet or signet",
  regtest: "regtest",
};

// btc-signer handles v1 only as Taproot and rejects other witness forms it
// cannot classify. Decode versions 1..16 only in that case, with BIP350's
// Bech32m checksum and strict 5-to-8-bit conversion; v0 stays with btc-signer.
function decodeUnknownWitness(value, hrp) {
  try {
    const { prefix, words } = bech32m.decode(value, 90);
    if (prefix !== hrp || words.length === 0) return null;
    const version = words[0];
    if (!Number.isInteger(version) || version < 1 || version > 16) return null;
    const program = bech32m.fromWords(words.slice(1));
    if (program.length < 2 || program.length > 40) return null;
    return { version };
  } catch {
    return null;
  }
}

function decodeAddressNetwork(value) {
  // BIP-173 limits SegWit addresses to 90 characters; Base58 is shorter.
  if (value.length > 90) return null;
  const lower = value.toLowerCase();
  const segwit = lower.startsWith("bc1") || lower.startsWith("tb1") || lower.startsWith("bcrt1");
  // Base58 addresses never start with one of these HRPs, so their ordinary
  // mixture of upper- and lower-case letters is unaffected.
  if (segwit && value !== lower && value !== value.toUpperCase()) return null;
  // Uppercase SegWit QR text decodes in lowercase; Base58 stays as typed.
  const encoded = segwit ? lower : value;
  for (const [decoder, network, hrp] of ADDRESS_DECODERS) {
    try {
      const decoded = decoder.decode(encoded);
      if (!ADDRESS_TYPES.has(decoded.type)) {
        if (decodeUnknownWitness(encoded, hrp)) return network;
        continue;
      }
      const base58 = decoded.type === "pkh" || decoded.type === "sh";
      return base58 && network === "testnet or signet" ? "testnet, signet or regtest" : network;
    } catch {
      if (decodeUnknownWitness(encoded, hrp)) return network;
    }
  }
  return null;
}

// Only these prefixes can decode through ADDRESS_DECODERS above. Skipping
// other tokens keeps repeated short public tokens cheap to screen.
const ADDRESS_TOKEN_START = /^(?:[123mn]|bc1|tb1|bcrt1)/i;
// Replace valid address tokens in one pass, with each decode bounded by the
// 90-character address limit. Addresses accepted here are at least 14
// characters, so grouped one-digit tokens never reach a decoder.
// hasEmbeddedWif still scans the original text.
const stripAddressTokens = (value) => value.replace(/[0-9A-Za-z]+/g, (token) => (
  token.length >= 14 && token.length <= 90 && ADDRESS_TOKEN_START.test(token)
    && decodeAddressNetwork(token) !== null ? " " : token
));

// A valid address is public even when its text contains a WIF-shaped run.
// Decode only candidates; the 90-character address limit bounds each decode,
// so tokenization and the bounded WIF expression keep the whole scan linear.
const hasEmbeddedWif = (value) => {
  for (const token of value.match(/[0-9A-Za-z]+/g) ?? []) {
    if (!DESCRIPTOR_WIF.test(token)) continue;
    if (token.length <= 90 && decodeAddressNetwork(token) !== null) continue;
    return true;
  }
  return false;
};

const addressNetworkMatches = (addressNetwork, appNetwork) => {
  if (appNetwork === "mainnet") return addressNetwork === "mainnet";
  if (appNetwork === "testnet" || appNetwork === "signet") {
    return addressNetwork === "testnet or signet"
      || addressNetwork === "testnet, signet or regtest";
  }
  return appNetwork === "regtest"
    && (addressNetwork === "regtest" || addressNetwork === "testnet, signet or regtest");
};

// The fallback scan's success detail is `matched ${label}/${branch}/${i}`.
// Nothing else is branch evidence.
const scanStepBranch = (step) => {
  if (typeof step?.detail !== "string") return null;
  const match = /^matched .+\/([01])\/(?:0|[1-9][0-9]*)$/.exec(step.detail);
  return match ? Number(match[1]) : null;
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

export function mountRecoveryEq(host, { translate = (s) => s, network = () => "mainnet", compare = compareRecoveryArtifacts } = {}) {
  const say = sayWith(translate);
  const doc = host.ownerDocument ?? globalThis.document;
  const live = [];
  const make = (tag, props = {}) => {
    const node = doc.createElement(tag);
    for (const [name, value] of Object.entries(props)) {
      if (name === "class") node.className = value;
      else node.setAttribute(name, value);
    }
    return node;
  };
  const putText = (node, text) => {
    const update = () => { node.textContent = say(text); };
    live.push(update);
    update();
    return node;
  };
  const labelledField = (tag, id, label, props = {}) => {
    const wrapper = make("label", { class: "field", for: id });
    const caption = putText(make("span"), label);
    const input = make(tag, {
      id,
      spellcheck: "false",
      autocomplete: "off",
      autocapitalize: "off",
      autocorrect: "off",
      ...props,
    });
    wrapper.append(caption, input);
    return { wrapper, input };
  };

  const secretHeading = putText(make("h4", { class: "label", id: "recovery-eq-secret-heading" }), "Secret records (optional)");
  const secretNote = putText(make("p", { class: "edge-note is-private", id: "recovery-eq-secret-note" }), "Never share these. Anyone who has them can take the coins.");
  const phrase = labelledField("textarea", "recovery-eq-phrase", "Recovery phrase", { rows: "3" });
  const passphrase = labelledField("input", "recovery-eq-passphrase", "Passphrase", { type: "password" });
  const passphraseHint = putText(make("span", { class: "field-note" }), "Leave empty if the wallet has no passphrase.");
  passphrase.wrapper.append(passphraseHint);
  const secretGroup = make("div", { id: "recovery-eq-secret-records" });
  secretGroup.append(secretHeading, secretNote, phrase.wrapper, passphrase.wrapper);

  const publicHeading = putText(make("h4", { class: "label", id: "recovery-eq-public-heading" }), "Public records");
  const publicNote = putText(make("p", { class: "edge-note is-muted", id: "recovery-eq-public-note" }), "These cannot spend coins, but they reveal your addresses and balances.");
  const extended = labelledField("input", "recovery-eq-extended", "Extended public key (xpub, ypub, zpub)");
  const descriptor = labelledField("textarea", "recovery-eq-descriptor", "Output descriptor", { rows: "3" });
  const address = labelledField("input", "recovery-eq-address", "Address");
  const index = labelledField("input", "recovery-eq-index", "Receive index", { type: "number", min: "0", step: "1" });
  index.input.value = "0";
  const indexHint = putText(make("span", { class: "field-note", id: "recovery-eq-index-hint" }), "Used only with an output descriptor. Without one, the first 20 receive and 20 change addresses are checked.");
  index.wrapper.append(indexHint);
  const publicGroup = make("div", { id: "recovery-eq-public-records" });
  publicGroup.append(publicHeading, publicNote, extended.wrapper, descriptor.wrapper, address.wrapper, index.wrapper);

  const compareButton = putText(make("button", { type: "button", class: "btn primary", id: "recovery-eq-compare" }), "Compare");
  const clearButton = putText(make("button", { type: "button", class: "btn red", id: "recovery-eq-clear" }), "Clear all");
  const actions = make("div", { class: "row tool-actions" });
  actions.append(compareButton, clearButton);
  const result = make("div", { id: "recovery-eq-result", role: "status", "aria-live": "polite", "data-state": "empty" });
  const concealedBlock = make("div", { id: "recovery-eq-concealed" });
  concealedBlock.hidden = true;
  const concealedNote = putText(make("p", { class: "edge-note is-muted" }), "Your recovery details were hidden when you left the page or stopped using it. Show them again to carry on.");
  const concealedActions = make("div", { class: "row tool-actions" });
  const unconcealButton = putText(make("button", { type: "button", class: "btn secondary", id: "recovery-eq-unconceal" }), "Show my recovery details");
  concealedActions.append(unconcealButton);
  concealedBlock.append(concealedNote, concealedActions);
  host.replaceChildren(secretGroup, concealedBlock, publicGroup, actions, result);

  const fields = {
    phrase: phrase.input,
    passphrase: passphrase.input,
    extended: extended.input,
    descriptor: descriptor.input,
    address: address.input,
    index: index.input,
  };
  // Only public rendering state is retained for retranslation. The artifacts
  // object and comparison details are never retained; while concealed, the
  // exact field values are held only in heldSecrets.
  let outcome = null;
  let concealed = false;
  let heldSecrets = null;
  let indexBadInput = false;
  let destroyed = false;

  const layoutConcealment = () => {
    secretGroup.hidden = concealed;
    publicGroup.hidden = concealed;
    result.hidden = concealed;
    compareButton.hidden = concealed;
    concealedBlock.hidden = !concealed;
  };

  const clearResult = () => {
    outcome = null;
    result.replaceChildren();
    result.setAttribute("data-state", "empty");
  };
  doc.addEventListener?.("hodl:network-default", clearResult);
  const appendText = (parent, tag, text, props = {}) => {
    const node = make(tag, props);
    node.textContent = text;
    parent.append(node);
    return node;
  };

  const renderOutcome = () => {
    result.replaceChildren();
    if (!outcome) {
      result.setAttribute("data-state", "empty");
      return;
    }
    if (outcome.kind === "error") {
      result.setAttribute("data-state", "error");
      const note = make("div", { class: "edge-note is-private", "data-recovery-eq-error": outcome.error });
      const vars = outcome.vars
        ? Object.fromEntries(Object.entries(outcome.vars).map(([name, value]) => [name, say(value)]))
        : undefined;
      appendText(note, "p", say(outcome.text, vars));
      result.append(note);
      return;
    }

    if (outcome.kind === "regtest") {
      result.setAttribute("data-state", "insufficient");
      const note = make("div", { class: "edge-note is-muted", "data-recovery-eq-verdict": "insufficient" });
      appendText(note, "p", say("Not checked. Regtest is not supported here."));
      result.append(note);
      return;
    }

    const stepLabel = (name) => name === "Receive address"
      && ((outcome.descriptorUsed === true && outcome.descriptorBranch === 1)
        || outcome.addressScanChange === true)
      ? "Change address" : name;
    const supportFailed = outcome.mismatchAt === "Support"
      || outcome.steps.some((step) => step.name === "Support" && step.ok === false);
    const firstFailedComparison = outcome.steps.find((step) => step.name !== "Support" && step.ok === false);
    const failedSteps = outcome.steps.filter((step) => step.name !== "Support" && step.ok === false);
    const refused = supportFailed && !firstFailedComparison;
    let verdict = refused ? "insufficient"
      : supportFailed && firstFailedComparison ? "inconsistent" : outcome.verdict;
    const keyPathsTried = Array.isArray(outcome.keyPathsTried) ? outcome.keyPathsTried : null;
    const standardKeyPaths = keyPathsTried !== null && keyPathsTried.length > 0
      && Array.from(keyPathsTried).every((purpose) => purpose === 44 || purpose === 49
        || purpose === 84 || purpose === 86);
    // A used descriptor compared the address at its own stated index. That
    // failure is definite, not a bounded-scan or guessed-path miss.
    const definiteAddressMismatch = outcome.descriptorUsed === true
      && failedSteps.some((step) => step.name === "Receive address");
    const keyNotFound = verdict === "inconsistent" && outcome.keyPathMiss === true
      && standardKeyPaths && !definiteAddressMismatch
      && failedSteps.some((step) => step.name === "Account key")
      && failedSteps.every((step) => step.name === "Account key" || step.name === "Receive address");
    if (keyNotFound) verdict = "key-not-found";
    const notFound = verdict === "inconsistent" && !definiteAddressMismatch && failedSteps.length === 1
      && failedSteps[0].name === "Receive address" && outcome.descriptorUsed !== true;
    if (notFound) verdict = "not-found";
    result.setAttribute("data-state", verdict);
    const tone = verdict === "consistent" ? "edge-note"
      : verdict === "inconsistent" ? "edge-note is-private" : "edge-note is-muted";
    const note = make("div", { class: tone, "data-recovery-eq-verdict": verdict });
    const appendScanMiss = () => {
      if (outcome.addressGiven && outcome.descriptorUsed !== true
        && failedSteps.some((step) => step.name === "Receive address")) {
        appendText(note, "p", say("Not found. The address is not among the first 20 receive and 20 change addresses."), {
          "data-recovery-eq-note": "scan-miss",
        });
      }
    };
    if (verdict === "consistent") {
      if (outcome.addressTypeOpen === true) {
        appendText(note, "p", say(outcome.addressTypeSource === "seed"
          ? "Match. The address comes from this phrase."
          : "Match. The address comes from this key."));
      } else {
        appendText(note, "p", say("Match. These records describe the same wallet."));
      }
      const items = outcome.items.map((item) => say(RECORD_KINDS[item])).join(", ");
      appendText(note, "p", say("Compared: {items}.", { items }));
    } else if (verdict === "key-not-found") {
      const paths = keyPathsTried.map((purpose) => `BIP-${purpose}`).join(", ");
      note.setAttribute("data-recovery-eq-paths", keyPathsTried.join(","));
      appendText(note, "p", say("Not found. This phrase does not derive the extended public key at the paths checked: {paths}.", { paths }));
      appendText(note, "p", say("This does not show the key is not yours. Multisig keys and custom paths are not checked here, and a different passphrase gives different keys."));
      appendScanMiss();
    } else if (verdict === "not-found") {
      appendText(note, "p", say("Not found. The address is not among the first 20 receive and 20 change addresses."), {
        "data-recovery-eq-note": "scan-miss",
      });
      appendText(note, "p", say("This does not show the address is not yours. It may be at a higher index, in another account, behind another passphrase, or in another wallet."));
    } else if (verdict === "inconsistent") {
      appendText(note, "p", say("Mismatch. These records do not describe the same wallet."));
      const failedStep = supportFailed
        ? firstFailedComparison?.name
        : outcome.mismatchAt ?? outcome.steps.find((step) => step.ok === false)?.name;
      if (failedStep) appendText(note, "p", say("First failed step: {step}.", { step: say(stepLabel(failedStep)) }));
      appendScanMiss();
    } else {
      const reason = outcome.failed || refused ? "failed"
        : outcome.unsupported ? "unsupported" : "nothing-to-compare";
      appendText(note, "p", say(outcome.failed || refused
        ? "Not checked. The comparison could not be completed."
        : outcome.unsupported
          ? "Not checked. This wallet type is not supported."
          : "Not checked. These records have nothing in common to compare."), {
        "data-recovery-eq-reason": reason,
      });
      appendText(note, "p", say("This is not a pass and not a fail."));
    }

    // Render only steps the module actually returned. A tri-state step from a
    // future module can say Not checked; no missing step is invented here.
    if (verdict !== "insufficient" && outcome.steps.length) {
      const list = make("ul", { id: "recovery-eq-steps" });
      for (const step of outcome.steps) {
        const label = stepLabel(step.name);
        const changeStep = label !== step.name;
        const notFoundStep = step.ok === false && ((verdict === "not-found" && step.name === "Receive address")
          || (verdict === "key-not-found" && (step.name === "Account key" || step.name === "Receive address")));
        const stepState = step.name === "Support" && step.ok === false ? "not-checked"
          : notFoundStep ? "not-found"
          : step.ok === true ? "match" : step.ok === false ? "mismatch" : "not-checked";
        const template = stepState === "match" ? "{step}: Match"
          : stepState === "not-found" ? "{step}: Not found"
          : stepState === "mismatch" ? "{step}: Mismatch" : "{step}: Not checked";
        const props = {
          "data-recovery-eq-step": step.name,
          "data-recovery-eq-step-state": stepState,
        };
        if (changeStep) props["data-recovery-eq-branch"] = "change";
        appendText(list, "li", say(template, { step: say(label) }), props);
      }
      note.append(list);
    }
    if ((verdict === "inconsistent" || verdict === "not-found" || verdict === "key-not-found") && outcome.phraseGiven) {
      appendText(note, "p", say("A wrong passphrase gives a different wallet. Check it first."));
    }
    result.append(note);
    const notChecked = verdict === "insufficient";
    if (!notChecked && outcome.descriptorUsed === true && outcome.addressGiven && outcome.descriptorGiven && Number.isFinite(outcome.receiveIndex)
      && outcome.steps.some((step) => step.name === "Receive address" && (step.ok === true || step.ok === false))) {
      const change = outcome.descriptorBranch === 1;
      const scopeText = change ? "Address compared at change index {n} only."
        : "Address compared at receive index {n} only.";
      appendText(result, "p", say(scopeText, { n: outcome.receiveIndex }), {
        class: "muted",
        "data-recovery-eq-scope": change ? "change-index" : "receive-index",
      });
    } else if (!notChecked
      && outcome.addressGiven && (!outcome.descriptorGiven || outcome.addressScanMatched)
      && outcome.steps.some((step) => step.name === "Receive address" && step.ok === true)) {
      appendText(result, "p", say("Address found among the first 20 receive and 20 change addresses."), {
        class: "muted",
        "data-recovery-eq-scope": "first-20",
      });
    }
    if (verdict === "consistent" && outcome.addressTypeOpen === true) {
      const type = outcome.addressScanScriptType === "p2pkh" ? say("Legacy")
        : outcome.addressScanScriptType === "p2sh-p2wpkh" ? say("Nested SegWit")
        : outcome.addressScanScriptType === "p2wpkh" ? say("Native SegWit")
        : say("Taproot");
      appendText(result, "p", say(outcome.addressTypeSource === "seed"
        ? "This is a {type} address from this phrase. A phrase gives addresses of every type. Check that your wallet uses {type} addresses. A wallet that uses another type may not show coins sent to this address."
        : "This is a {type} address from this key. The key does not say which address type its wallet uses. Check that your wallet uses {type} addresses. A wallet that uses another type may not show coins sent to this address.", { type }), {
        class: "muted",
        "data-recovery-eq-scope": "address-type",
        "data-recovery-eq-type-source": outcome.addressTypeSource,
        "data-recovery-eq-type": outcome.addressScanScriptType,
      });
    }
    appendText(result, "p", say("A match does not prove the backup is complete or that coins are there."), { class: "edge-note is-muted" });
    if (outcome.signet === true) {
      appendText(result, "p", say("Signet and Testnet use the same formats, so this does not show which of the two networks these records are for."), {
        class: "edge-note is-muted",
        "data-recovery-eq-network-note": "signet",
      });
    }
  };

  const showError = (error, text, vars) => {
    outcome = { kind: "error", error, text, vars };
    renderOutcome();
  };
  const refusePrivate = (fieldsToClear) => {
    if (fieldsToClear.includes(fields.index)) indexBadInput = true;
    for (const field of fieldsToClear) field.value = "";
    showError("private", "This holds a private key or seed. This field takes public records only. The field was cleared.");
  };
  const privateMaterialFields = () => {
    const extendedValue = String(fields.extended.value ?? "").trim();
    const descriptorValue = String(fields.descriptor.value ?? "").trim();
    const addressValue = String(fields.address.value ?? "").trim();
    const indexValue = String(fields.index.value ?? "");
    const extendedScreen = stripAddressTokens(extendedValue);
    const descriptorScreen = stripAddressTokens(descriptorValue);
    const privateFields = [];
    if (PRIVATE_EXTENDED.test(extendedValue) || WIF.test(extendedValue)
      || DESCRIPTOR_PRIVATE.test(extendedValue) || hasEmbeddedWif(extendedValue)
      || RAW_HEX_PRIVATE.test(extendedScreen) || MINI_PRIVATE.test(extendedScreen)
      || hasLongDigitRun(extendedScreen)
      || isSeedPhrase(extendedScreen) || isLongWordListOrCodex32(extendedScreen)
      || hasMostlyLetterWords(extendedScreen) || hasDecoratedSeedWords(extendedScreen)) privateFields.push(fields.extended);
    // A whole valid address is public even when its text matches a private shape.
    const addressIsPublic = addressValue !== "" && decodeAddressNetwork(addressValue) !== null;
    if (!addressIsPublic && (PRIVATE_EXTENDED.test(addressValue) || WIF.test(addressValue)
      || DESCRIPTOR_PRIVATE.test(addressValue) || hasEmbeddedWif(addressValue)
      || RAW_HEX_PRIVATE.test(addressValue) || MINI_PRIVATE.test(addressValue)
      || hasLongDigitRun(addressValue)
      || isSeedPhrase(addressValue) || isLongWordListOrCodex32(addressValue)
      || hasMostlyLetterWords(addressValue) || hasDecoratedSeedWords(addressValue))) privateFields.push(fields.address);
    if (DESCRIPTOR_PRIVATE.test(descriptorValue) || hasEmbeddedWif(descriptorValue)
      || RAW_HEX_PRIVATE.test(descriptorScreen) || MINI_PRIVATE.test(descriptorScreen)
      || hasLongDigitRun(descriptorScreen)
      || isSeedPhrase(descriptorScreen) || isLongWordListOrCodex32(descriptorScreen)
      || hasMostlyLetterWords(descriptorScreen) || hasDecoratedSeedWords(descriptorScreen)) privateFields.push(fields.descriptor);
    // A receive index is at most 2^31 - 1, whose decimal text has 10 digits.
    if (indexValue.length > 10) privateFields.push(fields.index);
    return privateFields;
  };
  const currentNetwork = () => {
    let choice;
    try { choice = network(); } catch { return null; }
    if (choice === "regtest") return "regtest";
    if (choice === "signet") return "signet";
    if (choice === "mainnet" || choice === "testnet") return choice;
    return null;
  };

  const runCompare = () => {
    if (destroyed) return;
    // A badInput number field can hide text from value. Remember the rejected
    // index before clearing that unreadable text, which may be private.
    if (fields.index.validity?.badInput) {
      indexBadInput = true;
      fields.index.value = "";
    }
    if (concealed) {
      const privateFields = privateMaterialFields();
      if (privateFields.length) refusePrivate(privateFields);
      return;
    }
    clearResult();
    const value = (field) => String(field.value ?? "");
    const phraseValue = value(fields.phrase);
    const passphraseValue = value(fields.passphrase);
    const extendedValue = value(fields.extended).trim();
    const descriptorValue = value(fields.descriptor).trim();
    const addressValue = value(fields.address).trim();
    const phraseGiven = phraseValue.trim() !== "";

    // These refusals precede every other check and the module call, so every
    // public field holding private material is cleared before the error is shown.
    const privateFields = privateMaterialFields();
    if (privateFields.length) return refusePrivate(privateFields);
    if (passphraseValue !== "" && !phraseGiven) {
      return showError("passphrase-alone", "A passphrase needs a recovery phrase.");
    }

    const appNetwork = currentNetwork();
    if (appNetwork === "regtest") {
      outcome = { kind: "regtest" };
      renderOutcome();
      return;
    }

    const items = [];
    if (phraseGiven) items.push("phrase");
    if (extendedValue) items.push("extended");
    if (descriptorValue) items.push("descriptor");
    if (addressValue) items.push("address");
    if (items.length < 2) return showError("too-few", "Enter at least two records.");

    // A null network keeps the fail-closed outcome below; regtest returned above.
    if (appNetwork !== null && addressValue) {
      const addressNetwork = decodeAddressNetwork(addressValue);
      if (!addressNetwork) {
        return showError("invalid-address", "This is not a valid Bitcoin address.");
      }
      if (!addressNetworkMatches(addressNetwork, appNetwork)) {
        return showError("address-network", "This is a {network} address. This wallet is on {other}. Nothing was searched.", {
          network: addressNetwork,
          other: APP_NETWORK_LABELS[appNetwork],
        });
      }
    }

    const artifacts = {};
    if (phraseGiven) {
      artifacts.mnemonic = phraseValue;
      // BIP-39 passphrases are exact text and are never trimmed.
      artifacts.passphrase = passphraseValue;
    }
    if (extendedValue) artifacts[/^(?:xpub|tpub)/.test(extendedValue) ? "xpub" : "slip132"] = extendedValue;
    if (descriptorValue) artifacts.descriptor = descriptorValue;
    if (addressValue) artifacts.address = addressValue;
    // The index is meaningful only to a descriptor comparison. Without one,
    // the bounded address scan must not be blocked by an unused index field.
    let receiveIndex = 0;
    if (artifacts.descriptor !== undefined) {
      const indexText = value(fields.index).trim();
      // A half-typed number reports badInput with an empty value; concealment
      // remembers that state. NaN follows the same rejected-index path as
      // "1.5" instead of defaulting to zero.
      receiveIndex = (indexBadInput || fields.index.validity?.badInput) ? NaN
        : indexText === "" ? 0 : /^\d+$/.test(indexText) ? Number(indexText) : NaN;
    }

    let compared = null;
    let failed = appNetwork === null;
    try {
      if (!failed) compared = compare(artifacts, { network: appNetwork === "signet" ? "testnet" : appNetwork, receiveIndex });
    } catch {
      failed = true;
    }
    const valid = !failed && compared && ["consistent", "inconsistent", "insufficient"].includes(compared.verdict);
    const steps = valid && Array.isArray(compared.steps)
      ? compared.steps.map((step) => ({ name: String(step?.name ?? ""), ok: step?.ok }))
      : [];
    // A successful fallback scan is the only address comparison the module
    // annotates. Retain its scope and any stated branch, never the detail string.
    const addressScanMatched = Boolean(valid && Array.isArray(compared.steps)
      && compared.steps.some((step) => step?.name === "Receive address" && step?.ok === true
        && typeof step?.detail === "string"));
    const addressScanChange = Boolean(valid && compared.descriptorUsed !== true && Array.isArray(compared.steps)
      && compared.steps.some((step) => step?.name === "Receive address" && step?.ok === true
        && scanStepBranch(step) === 1));
    const addressScanScriptType = valid && ["p2pkh", "p2sh-p2wpkh", "p2wpkh", "p2tr"].includes(compared.addressScanScriptType)
      ? compared.addressScanScriptType : null;
    const addressTypeSource = valid
      ? (compared.addressTypeSource === undefined ? "key" : compared.addressTypeSource)
      : null;
    const addressTypeOpen = Boolean(valid && compared.addressTypeOpen === true && addressScanScriptType !== null
      && (addressTypeSource === "key" || addressTypeSource === "seed"));
    outcome = {
      kind: "verdict",
      signet: appNetwork === "signet",
      verdict: valid ? compared.verdict : "insufficient",
      steps,
      mismatchAt: valid && typeof compared.mismatchAt === "string" ? compared.mismatchAt : null,
      items,
      phraseGiven,
      failed,
      addressGiven: addressValue !== "",
      descriptorGiven: descriptorValue !== "",
      addressScanMatched,
      addressScanChange,
      addressTypeOpen,
      addressScanScriptType,
      addressTypeSource,
      descriptorUsed: valid && compared.descriptorUsed === true,
      keyPathMiss: valid && compared.keyPathMiss === true,
      keyPathsTried: valid && Array.isArray(compared.keyPathsTried)
        ? compared.keyPathsTried.slice() : null,
      descriptorBranch: valid && (compared.descriptorBranch === 0 || compared.descriptorBranch === 1)
        ? compared.descriptorBranch : null,
      receiveIndex,
      unsupported: !failed && (!valid || steps.some((step) => step.name === "Support" && step.ok === false)),
    };
    renderOutcome();
  };

  const conceal = () => {
    if (destroyed) return;
    const privateFields = privateMaterialFields();
    if (privateFields.length) refusePrivate(privateFields);
    if (concealed) return;
    if (fields.index.validity?.badInput) indexBadInput = true;
    const values = {};
    for (const [name, field] of Object.entries(fields)) values[name] = String(field.value ?? "");
    const typed = Object.entries(values).some(([name, value]) => value !== ""
      && (name !== "index" || value !== "0"));
    if (!typed && !indexBadInput) return;
    heldSecrets = values;
    for (const field of Object.values(fields)) field.value = "";
    concealed = true;
    layoutConcealment();
  };
  const unconceal = () => {
    if (destroyed || !concealed) return;
    for (const [name, field] of Object.entries(fields)) field.value = heldSecrets?.[name] ?? "";
    heldSecrets = null;
    concealed = false;
    layoutConcealment();
  };

  const clear = () => {
    if (destroyed) return;
    concealed = false;
    heldSecrets = null;
    indexBadInput = false;
    for (const field of Object.values(fields)) field.value = "";
    clearResult();
    layoutConcealment();
  };
  const destroy = () => {
    if (destroyed) return;
    clear();
    destroyed = true;
    doc.removeEventListener?.("hodl:network-default", clearResult);
    for (const field of Object.values(fields)) field.oninput = null;
    compareButton.onclick = null;
    clearButton.onclick = null;
    unconcealButton.onclick = null;
    host.replaceChildren();
  };
  for (const field of Object.values(fields)) field.oninput = clearResult;
  fields.index.oninput = () => {
    indexBadInput = false;
    clearResult();
  };
  compareButton.onclick = runCompare;
  clearButton.onclick = clear;
  unconcealButton.onclick = unconceal;

  return {
    clear,
    conceal,
    destroy,
    // Relabel without remounting: typed records and the public result state
    // survive a language switch, while no secret enters the live bindings.
    retranslate() {
      if (destroyed) return;
      for (const update of live) update();
      renderOutcome();
    },
  };
}
