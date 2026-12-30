// Preview-only, read-only Inspector report. Render just the typed results
// from sp-psbt-check.js, never parser exceptions or arbitrary PSBT fields.
import { tHtml as hodlT, tAttr as hodlTAttr } from "./i18n.js";
import { hodlEscapeHtmlText, hodlEscapeAttribute } from "./i18n-sanitize.js";
import { publicValueHtml } from "./public-data.js";
import { Point, encodeSilentPaymentAddress, hrpForNetwork } from "./bip352.js";

function explanation(code) {
  switch (code) {
    case "inspection-limit": return hodlT("This check supports up to 256 KiB, 256 inputs, 256 outputs and 512 share or proof fields.");
    case "psbt-structure": return hodlT("The PSBT structure is invalid. Request a complete PSBTv2 file.");
    case "invalid-sp-field": return hodlT("A Silent Payment field has an invalid key or value.");
    case "label-without-sp-info": return hodlT("A label is present without the Silent Payment recipient keys.");
    case "missing-output-script": return hodlT("An ordinary output has no script.");
    case "output-amount-range": return hodlT("An output is negative or the total exceeds 21 million BTC.");
    case "outputs-not-computed": return hodlT("The wallet has not supplied the output script yet.");
    case "output-mismatch": return hodlT("The supplied script pays a different destination from the one derived for this recipient.");
    case "output-derivation-failed": return hodlT("The output could not be derived from the supplied shares.");
    case "invalid-dleq-proof": return hodlT("The DLEQ proof is invalid for this ECDH share.");
    case "unverified-dleq-proof": return hodlT("The listed public keys did not establish the DLEQ proof.");
    case "missing-dleq-proof": return hodlT("An ECDH share is missing its DLEQ proof.");
    case "missing-ecdh-share": return hodlT("The required ECDH shares are missing or cannot be combined.");
    case "input-key-unavailable": return hodlT("The eligible input keys could not be established.");
    case "input-eligibility-unknown": return hodlT("The input data is insufficient to establish eligibility.");
    case "unused-ecdh-share": return hodlT("A share or proof refers to a scan key unused by any output.");
    case "share-on-ineligible-input": return hodlT("This input is ineligible. Its share did not contribute to any output.");
    case "future-segwit-input": return hodlT("Silent Payments exclude inputs spending SegWit versions above 1.");
    case "sighash-not-all": return hodlT("The signature policy must commit to all outputs with SIGHASH_ALL or Taproot SIGHASH_DEFAULT.");
    case "sighash-type-mismatch": return hodlT("A signature disagrees with the declared sighash type.");
    case "sighash-unverified": return hodlT("The finalized signature policy could not be checked.");
    case "signed-before-sp-output": return hodlT("An input was signed before every Silent Payment script was supplied.");
    case "tx-modifiable": return hodlT("The transaction still allows changes after a Silent Payment script was set.");
    case "missing-non-witness-utxo": return hodlT("A required previous transaction is missing.");
    case "utxo-amount-mismatch": return hodlT("The supplied previous output amounts disagree.");
    case "non-witness-utxo-mismatch": return hodlT("The previous transaction does not match the input.");
    case "nums-key-path-spend": return hodlT("An input claims a key-path spend with an unspendable internal key.");
    case "non-push-only-script-sig": return hodlT("The input script contains an unexpected operation.");
    default: return hodlT("The supplied fields could not be verified. Request a fresh PSBT from the wallet.");
  }
}

function finding({ code, input, output }) {
  const scope = input != null ? hodlT("Input {n}", { n: input }) : output != null ? hodlT("Output {n}", { n: output }) : "";
  return `<li data-sp-problem="${hodlEscapeAttribute(code)}">${scope ? "<strong>" + scope + "</strong> · " : ""}${explanation(code)}</li>`;
}

function field(label, value) {
  return `<p class="field-note">${label}<br><span class="mono" data-i18n-skip translate="no">${hodlEscapeHtmlText(value)}</span></p>`;
}

function proofRow(row, outputs) {
  const scope = row.input === null ? hodlT("Global") : hodlT("Input {n}", { n: row.input });
  const indexes = outputs.filter((o) => o.scanKey === row.scanKey).map((o) => o.index);
  const targets = indexes.length === 1 ? hodlT("Output {n}", { n: indexes[0] })
    : indexes.length ? hodlT("Outputs {indexes}", { indexes: indexes.join(", ") }) : hodlT("No matching output");
  const displayStatus = row.listedKeyOnly ? "listed-key-only" : row.status;
  const status = displayStatus === "listed-key-only" ? hodlT("Proof fits a listed key (share not used)")
    : row.status === "verified" ? hodlT("Proof verified") : row.status === "invalid" ? hodlT("Invalid proof")
    : row.status === "missing" ? hodlT("Missing proof") : hodlT("Proof not verified");
  return `<details class="derivation-advanced" data-sp-proof="${displayStatus}" data-sp-scope="${row.input ?? "global"}" data-sp-outputs="${indexes.join(",")}">
    <summary>${scope} · ${targets} · ${status}</summary>
    ${field(hodlT("Scan public key"), row.scanKey)}
    ${row.share ? field(hodlT("ECDH share"), row.share) : ""}
    ${row.proof ? field(hodlT("DLEQ proof"), row.proof) : ""}
  </details>`;
}

function outputRow(row, network, sats) {
  const recipient = encodeSilentPaymentAddress(Point.fromHex(row.scanKey), Point.fromHex(row.spendKey), hrpForNetwork(network));
  const comparison = row.actualScript === null ? "missing" : !row.expectedScript ? "unchecked" : row.matches === true ? "match" : "mismatch";
  const status = comparison === "match" ? hodlT("Script matches") : comparison === "mismatch" ? hodlT("Script mismatch")
    : comparison === "missing" ? hodlT("Script missing") : hodlT("Script not verified");
  const tone = comparison === "match" ? "ok" : comparison === "mismatch" ? "bad" : "warn";
  const label = row.label === null ? "" : ` · <span data-sp-label="${row.label}">${hodlT("Label {n} (claimed, not checked)", { n: row.label })}</span>`;
  const actual = row.actualScript;
  return `<li data-sp-output="${row.index}" data-sp-comparison="${comparison}">
    <strong>${hodlT("Output {n}", { n: row.index })}</strong> · <span class="psbt-${tone}">${status}</span>${label}<br>
    <span class="psbt-amount" translate="no">${sats(row.amount)} BTC</span><br>
    <span data-sp-recipient>${publicValueHtml(recipient, { clipboard: false, className: "psbt-address" })}</span>
    <details class="derivation-advanced"${comparison === "mismatch" ? " open" : ""}>
      <summary>${hodlT("Compare scripts and recipient keys")}</summary>
      ${row.expectedScript ? field(hodlT("Derived script"), row.expectedScript) : ""}
      ${actual !== null ? field(hodlT("Script in PSBT"), actual.length > 160 ? actual.slice(0, 160) + "…" : actual || "∅") : ""}
      ${field(hodlT("Scan public key"), row.scanKey)}
      ${field(hodlT("Spend public key"), row.spendKey)}
    </details>
  </li>`;
}

export function silentPaymentHtml(report, network, sats) {
  const { outputs, proofs, problems, unprovenPrevouts } = report;
  const ok = report.overall === "ok", failed = report.overall === "fail";
  const state = failed ? "problem" : ok ? "complete" : "incomplete";
  const title = failed ? hodlT("Silent Payment check failed. Do not sign.") : ok ? hodlT("Silent Payment scripts match.")
    : hodlT("Silent Payment check incomplete. Do not sign yet.");
  const action = ok ? hodlT("Compare each address and amount with the original payment request. The recipient keys come from this PSBT, so a match does not show who requested payment.")
    : failed ? hodlT("Review the problem with the sender and request a corrected PSBT.") : hodlT("Ask the wallet for the complete transaction and proofs before signing.");
  const notes = problems.filter((p) => p.code !== "prevout-unproven");
  const countedProofs = proofs.filter((p) => !p.listedKeyOnly);
  const verified = countedProofs.filter((p) => p.status === "verified").length;
  const matches = outputs.filter((o) => o.matches === true).length;
  const counts = [
    outputs.length ? hodlT("{n} of {total} scripts match", { n: matches, total: outputs.length }) : hodlT("No recipient scripts to compare"),
    proofs.length ? hodlT("{n} of {total} proofs verified", { n: verified, total: countedProofs.length }) : hodlT("No proofs supplied"),
  ];
  const other = report.outputCount - outputs.length;
  const intro = hrpForNetwork(network) === "sp" ? hodlT("Mainnet") : hodlT("Test network");
  return `<section class="psbt-analysis-summary" data-psbt-answer data-sp-verdict="${report.overall}" data-psbt-analysis-overall="${state}" aria-label="${hodlTAttr("Silent Payment verification")}">
    <p class="label psbt-section-label">${hodlT("Silent Payments")} · PSBTv2 · ${intro}</p>
    <p class="psbt-${failed ? "bad" : ok ? "ok" : "warn"}"><strong>${title}</strong></p>
    ${outputs.length || proofs.length ? `<p class="field-note" data-sp-proof-count="${verified}/${countedProofs.length}">${counts.join(" · ")}</p>` : ""}
    ${notes.length ? `<ul>${notes.map(finding).join("")}</ul>` : ""}
    <p class="edge-note ${failed ? "is-private" : "is-info"}">${action}</p>
    ${unprovenPrevouts.length ? `<p class="psbt-warn" data-sp-prevouts="${report.taprootPrevoutCommitment ? "taproot" : "unproven"}">${report.taprootPrevoutCommitment
      ? hodlT("Only witness UTXO claims are available for input(s) {inputs}. This check did not verify them. A script match can be relied on only if every input is Taproot and is actually signed with SIGHASH_DEFAULT or SIGHASH_ALL, which commits to every previous script and amount. Check the previous transactions independently.", { inputs: unprovenPrevouts.join(", ") })
      : hodlT("Only witness UTXO claims are available for input(s) {inputs}. The signing policy does not establish an all-Taproot commitment to every previous script and amount. Check the previous transactions independently.", { inputs: unprovenPrevouts.join(", ") })}</p>` : ""}
    ${outputs.length ? `<p class="label psbt-section-label">${hodlT("Recipients")}</p><ul>${outputs.map((row) => outputRow(row, network, sats)).join("")}</ul>` : ""}
    ${other > 0 && outputs.length ? `<p class="psbt-warn" data-sp-other="${other}">${hodlT("Other outputs outside this check: {n}. Review them separately.", { n: other })}</p>` : ""}
    ${proofs.length ? `<p class="label psbt-section-label">${hodlT("ECDH shares and DLEQ proofs")}</p><p class="field-note">${hodlT("Each proof is listed with the outputs that share its scan key.")}</p>${proofs.map((row) => proofRow(row, outputs)).join("")}` : ""}
    <p class="field-note">${hodlT("This PSBTv2 check uses no wallet key. It does not verify fees, ownership, signatures, nonces, fee bumps or signer changes. A match cannot establish who requested payment.")}</p>
  </section>`;
}
