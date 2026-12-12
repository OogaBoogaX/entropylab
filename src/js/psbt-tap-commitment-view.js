// The PSBT Inspector's optional step-by-step view of one Taproot script-path
// commitment check (#1674, follow-up to #418): TapLeaf hash, each TapBranch
// step, merkle root, TapTweak, the tweaked output key and its parity, and the
// comparison with the claimed output key and the control block's parity bit.
//
// Pure string building, unit-tested under Node. It computes nothing: every
// value and the verdict come from the psbt-wasm verifier's trace
// (doc.taprootCommitments), which is the computation the problem list's
// control-block verdict is read from, so the view cannot disagree with it.
// Every value is escaped before it reaches the markup, and every sentence is
// a translator call (tHtml escapes its placeholder values). Preview builds
// only; a release build renders nothing.
import { tHtml as T } from "./i18n.js";

const escapeHtml = (text) =>
  String(text).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");

const value = (text) => "<span class='mono'>" + escapeHtml(text ?? "") + "</span>";
const step = (kind, label, body) => "<li data-tap-step='" + kind + "'><span class='label'>" + label + "</span>: " + body + "</li>";
const parityLabel = (parity) => (parity === "odd" ? T("odd") : parity === "even" ? T("even") : T("unknown"));

// Why the check ended where it did, for the closing line of a failed trace.
const failureReason = (trace) => {
  switch (trace.outcome) {
    case "control_block_undecodable":
      return T("The control block does not decode ({bytes} bytes), so no commitment could be checked.", { bytes: trace.controlBlockBytes });
    case "leaf_version_unsupported":
      return T("The control block commits to leaf version {version}. Only tapscript (0xc0) is checked here, so the spend is refused before any hashing.", { version: hexByte(trace.leafVersion) });
    case "parity_mismatch":
      return T("The tweaked key matches the claimed output key, but the control block's parity bit does not match its parity.");
    case "tweak_out_of_range":
      return T("The tweak takes the internal key to the point at infinity.");
    default:
      return T("The tweaked key is not the claimed output key.");
  }
};

const hexByte = (byte) => (Number.isInteger(byte) ? "0x" + byte.toString(16).padStart(2, "0") : "?");

/**
 * One trace from doc.taprootCommitments as a collapsed <details> block, or ""
 * outside a preview build or without a trace.
 */
export const tapCommitmentStepsHtml = (trace, { defer = false } = {}) => {
  if (!(typeof __ENTROPYLAB_PREVIEW__ !== "undefined" && __ENTROPYLAB_PREVIEW__)) return "";
  if (!trace || typeof trace !== "object") return "";
  const verified = trace.verified === true;
  const summary = verified
    ? T("Taproot commitment, step by step (verified)")
    : T("Taproot commitment, step by step (not verified)");
  const input = Number.isInteger(trace.input) ? trace.input : -1;
  return "<details class='derivation-advanced' data-tap-commitment='" + input + "' data-tap-verdict='" + (verified ? "verified" : "failed") + "'>"
    + "<summary>" + summary + "</summary>"
    + "<div data-tap-body>" + (defer ? "" : tapCommitmentBodyHtml(trace)) + "</div>"
    + "</details>";
};

export const tapCommitmentBodyHtml = (trace) => {
  if (!(typeof __ENTROPYLAB_PREVIEW__ !== "undefined" && __ENTROPYLAB_PREVIEW__) || !trace) return "";
  const verified = trace.verified === true;
  const steps = [];
  if (trace.leafHash) {
    steps.push(step("leaf", T("TapLeaf hash (leaf version {version}, script)", { version: hexByte(trace.leafVersion) }), value(trace.leafHash)));
  }
  (Array.isArray(trace.branches) ? trace.branches : []).forEach((branch, index) => {
    const order = branch.nodeFirst
      ? T("this node sorts first, so it is hashed on the left")
      : T("the sibling sorts first, so it is hashed on the left");
    steps.push(step(
      "branch",
      T("TapBranch {n}", { n: index + 1 }),
      T("sibling") + " " + value(branch.sibling) + "<br>" + order + "<br>" + T("result") + " " + value(branch.parent),
    ));
  });
  if (trace.merkleRoot) {
    const lone = !(Array.isArray(trace.branches) && trace.branches.length);
    steps.push(step("root", T("Merkle root"), value(trace.merkleRoot) + (lone ? " " + T("(a single leaf is its own root)") : "")));
  }
  if (trace.internalKey) {
    steps.push(step(
      "internal-key",
      T("Internal key (from the control block)"),
      value(trace.internalKey) + (verified && trace.numsInternalKey ? "<br><span data-tap-nums>" + T("This is the BIP-341 NUMS point. No private key is known for this internal key.") + "</span>" : ""),
    ));
  }
  if (trace.tweak) steps.push(step("tweak", T("TapTweak hash"), value(trace.tweak)));
  if (trace.tweakedKey) {
    steps.push(step("tweaked-key", T("Tweaked output key"), value(trace.tweakedKey) + " · " + T("parity {parity}", { parity: parityLabel(trace.tweakedParity) })));
  }
  const keyMatch = trace.tweakedKey ? trace.tweakedKey === trace.outputKey : null;
  steps.push(step(
    "claimed-key",
    T("Claimed output key (witness program)"),
    value(trace.outputKey) + (keyMatch === null ? "" : " · " + (keyMatch ? T("matches") : T("does not match"))),
  ));
  if (trace.controlParity) {
    const parityMatch = trace.tweakedParity ? trace.tweakedParity === trace.controlParity : null;
    steps.push(step(
      "parity",
      T("Control block parity bit"),
      parityLabel(trace.controlParity) + (parityMatch === null ? "" : " · " + (parityMatch ? T("matches") : T("does not match"))),
    ));
  }
  const verdict = verified
    ? "<p class='psbt-ok' data-tap-step='verdict'>" + T("Verified: the control block proves this script under the claimed output key.") + "</p>"
    : "<p class='psbt-bad' data-tap-step='verdict'>" + T("Not verified: the control block does not prove this script under the claimed output key.") + " " + failureReason(trace) + "</p>";
  return "<ul data-tap-steps>" + steps.join("") + "</ul>"
    + verdict
    + "<p class='muted'>" + T("This checks the one revealed script path only. It does not reconstruct the rest of the Taproot tree or run the script.") + "</p>";
};

/** A note for an input whose trace fell past the display cap. */
// An opened disclosure whose cached run was wiped (a session key change)
// while the result stayed on screen.
export const tapCommitmentRetiredHtml = () =>
  "<p class='muted' data-tap-retired>" + T("Inspect again to show these steps.") + "</p>";

export const tapCommitmentOmittedHtml = () =>
  typeof __ENTROPYLAB_PREVIEW__ !== "undefined" && __ENTROPYLAB_PREVIEW__
    ? "<p class='muted' data-tap-commitment-omitted>" + T("The step-by-step Taproot commitment view is not shown for this input (display limit). The commitment was still checked.") + "</p>"
    : "";
