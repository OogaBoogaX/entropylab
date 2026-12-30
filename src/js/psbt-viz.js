// Transaction-flow visualizer for the PSBT editor: a mempool.space-style
// diagram of the unsigned transaction — one box per input on the left, one
// box per output on the right, the transaction summary in the middle, and a
// bezier connector drawn from every box into the transaction (the
// mempool.space flow look).
//
// The module is pure (document in, HTML string out) so it is unit-tested
// under Node; psbt-editor.js renders it, owns the selection state, binds the
// click targets, and draws the connector paths into the (here empty) SVG
// layer once the boxes have layout. Every box is a button (data-viz=
// "input:N" / "output:N" / "tx"); activating one opens that part's fields in
// the panel under the diagram — the maps for inputs/outputs, the
// version/locktime section for the transaction box. Output amounts are
// editable right in their boxes (the same data-txout-val fields the
// transaction table binds), so the diagram is also the editing surface —
// WYSIWYG.
//
// Amounts on input boxes are the PSBT's own claims (witness / non-witness
// UTXO pairs); like the rest of the editor they are not verified against the
// chain, and the inputs column says so.
import { addressFromScript } from "./addresses.js";
import { hex as hexCoder } from "./coders.js";
import { psbtCostFactsFromDoc } from "./psbt-cost.js";
import { publicValueHtml } from "./public-data.js";

const escapeHtml = (text) =>
  String(text).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");

// Display cap for every PSBT view's per-element rendering (the editor's
// tables and map sections import this). A crafted PSBT passes the 5 MB /
// 100k-element load gates with tens of thousands of inputs, and building one
// box, table row and map section per element hangs the tab (red-team F7).
// Totals, fees, warnings and every analysis still cover ALL elements — only
// rendering stops at the cap, with the elided count noted under the list.
export const PSBT_RENDER_LIMIT = 500;

// The PSBT Inspector shows more per list than the other views. Measured
// 2026-10-22, rendering an input there costs about 0.2 ms on a desktop and
// 1.3 ms with the CPU throttled 4x (a phone), against about 2.7 and 22 ms in
// the Editor. 2,000 keeps every standard transaction (about 1,400 P2WPKH
// inputs fit in 100 kvB) on one screen, and each "Show 2,000 more" button
// grows the window by the same step.
export const PSBT_INSPECTOR_LIMIT = 2000;

// One total render budget per view (red-team F7, round 4): the per-list cap
// bounds one list, but nested lists multiply — 500 capped map sections of
// 200 pairs still render 100,000 rows. The budget bounds the whole view:
// every row, map section and diagram box spends one unit, lists render in
// document order, and when the budget is spent the view stops rendering and
// one muted line notes how much was elided (counted, never rendered).
// Analysis, totals and verdicts still cover every element.
export const PSBT_RENDER_BUDGET = 2000;

export const renderBudget = (units = PSBT_RENDER_BUDGET) => {
  let left = units;
  return {
    // Spend up to `count` units; returns how many were granted (0 once spent).
    take: (count = 1) => {
      const granted = Math.max(0, Math.min(count, left));
      left -= granted;
      return granted;
    },
    get left() {
      return left;
    },
    get spent() {
      return left <= 0;
    },
  };
};

// The one capped-list renderer every PSBT view shares: the first
// PSBT_RENDER_LIMIT items rendered by renderOne, then — when more exist — a
// single muted line noting how many were elided (n as a plain integer).
// Analysis, totals and verdicts are computed by the callers over ALL items
// before this runs; only rendering stops at the cap. app.js passes `line`
// so the elision text goes through hodlT like its existing input/output
// lines; the plain modules use the default line built from `noun`. A caller
// holding the view's render budget passes it as `budget`: the rendered items
// spend from it, and the elision line then also counts what the budget cut.
export const cappedHtml = (items, renderOne, noun, line, budget) => {
  const granted = budget ? budget.take(Math.min(items.length, PSBT_RENDER_LIMIT)) : Math.min(items.length, PSBT_RENDER_LIMIT);
  const shown = items.slice(0, granted).map(renderOne).join("");
  const more = items.length - granted;
  if (more <= 0) return shown;
  const text = line ? line(more) : `…and ${more} more ${noun} (not rendered).`;
  return shown + `<p class="muted">${text}</p>`;
};

// One renderer for the whole app: rust-bitcoin's Address::from_script via
// the entropylab-wasm crate, exactly what the inspector shows — exotic
// witness programs (off-curve v1 keys, v1 ≠ 32 bytes, v2–v16) get their
// bech32m address here too instead of diverging to a hex fallback
// (issue #354). Unknown templates still return null and show the script hex.
// coders' hex.decode is strict: malformed script hex throws here and the box
// falls back to showing the script, instead of zero-filling the bad digits
// into a fabricated address template.
const addressFor = (scriptHex, network) => {
  try {
    return addressFromScript(hexCoder.decode(String(scriptHex ?? "")), network);
  } catch {
    return null;
  }
};

// Middle-ellipsis for the dense boxes: a full address or txid never fits.
const shortenMiddle = (text, head = 10, tail = 8) => {
  const value = String(text ?? "");
  return value.length > head + tail + 1 ? `${value.slice(0, head)}…${value.slice(-tail)}` : value;
};

// Digit grouping for the read-only amounts (a raw 9-digit sat count is
// unscannable). Commas, because any space renders full width in a mono font.
// Editable fields (the output sats inputs) stay raw for typing.
const groupSats = (value) => String(value).replace(/\B(?=(\d{3})+(?!\d))/g, ",");

// Witness programs today's consensus rules leave undefined. A witness program
// is OP_0..OP_16 followed by one direct push of 2-40 bytes (BIP141). Defined:
// v0 with 20 or 32 bytes (BIP141) and v1 with 32 bytes (BIP341). Any other
// v0 length fails every spend, so nothing can ever spend it. v1 at another
// length, and v2-v16 at any length, are spendable by anyone until a soft fork
// defines them (BIP460, for one, proposes v2). v1 <4e73> is pay-to-anchor
// (P2A, BIP-433), spendable by anyone on purpose. A v1-v16 program whose
// bytes are zero-valued is the exception: script evaluation reads it as false
// (all zeros, or zeros ending in 0x80: Bitcoin Core's CastToBool), and
// VerifyScript fails a false result before it looks at the witness program,
// so those coins are burned, not up for grabs (BIP141 footnote 2). These are
// notes, never a block: BIP350 says wallets must be able to pay future
// versions.
const zeroValued = (programHex) => /^(?:00)*(?:00|80)$/.test(programHex);
export const witnessProgramNote = (scriptHex) => {
  const match = /^(00|5[1-9a-f]|60)([0-9a-f]{2})([0-9a-f]*)$/.exec(String(scriptHex ?? "").toLowerCase());
  if (!match) return null;
  const bytes = parseInt(match[2], 16);
  if (bytes < 2 || bytes > 40 || match[3].length !== bytes * 2) return null;
  const version = match[1] === "00" ? 0 : parseInt(match[1], 16) - 0x50;
  if (version === 0) {
    if (bytes === 20 || bytes === 32) return null;
    return { label: `SegWit v0, ${bytes}-byte (unspendable)`, tone: "bad", note: (index) => `Output #${index} is a ${bytes}-byte SegWit v0 program: no one can ever spend it.` };
  }
  if (version === 1 && bytes === 32) return null;
  if (zeroValued(match[3])) return { label: `SegWit v${version}, ${bytes}-byte (unspendable)`, tone: "bad", note: (index) => `Output #${index} pays to a zero-valued SegWit v${version} program, which the script check reads as false: no one can ever spend it.` };
  if (version === 1) {
    if (match[3] === "4e73") return { label: "P2A (anchor)", tone: "info", note: (index) => `Output #${index} is a pay-to-anchor (P2A): anyone can spend it, by design, to bump the fee.` };
    return { label: `SegWit v1, ${bytes}-byte (undefined)`, tone: "warn", note: (index) => `Output #${index} pays to a ${bytes}-byte SegWit v1 program, which Taproot does not define. Until a soft fork does, anyone can spend it.` };
  }
  return { label: `SegWit v${version} (not active)`, tone: "warn", note: (index) => `Output #${index} pays to SegWit v${version}, which no active soft fork defines. Until one does, anyone can spend it.` };
};

// The editor summary's notes for those outputs, one per output, each on its
// own line after the transaction's validity line.
const NOTE_STYLE = { warn: ["psbted-note-warn", "⚠ "], bad: ["psbted-note-bad", "✕ "], info: ["muted", ""] };
export const psbtOutputNotesHtml = (doc, budget) => {
  // Every output is classified (the analysis covers all of them); only the
  // rendered notes are capped — a crafted PSBT can carry an undefined
  // witness program on tens of thousands of outputs (red-team F7).
  const notes = (doc?.tx?.outputs ?? [])
    .map((output, index) => {
      const found = witnessProgramNote(output.scriptPubKey);
      if (!found) return null;
      const [className, mark] = NOTE_STYLE[found.tone];
      return `<br><span class="${className}">${mark}${escapeHtml(found.note(index))}</span>`;
    })
    .filter((note) => note !== null);
  // The caller passes the view's render budget when the notes render inside
  // one (the editor's summary): the notes spend from it like every other
  // list, so they cannot push the view past the budget (red-team F7 round 6).
  return cappedHtml(notes, (note) => note, "notes", undefined, budget);
};

// Well-known script templates, tagged like a block explorer would, then the
// undefined witness programs above. Anything else returns null and the box
// falls back to the raw script hex.
const scriptKind = (scriptHex, asm) => {
  const hex = String(scriptHex ?? "");
  if (/^76a914[0-9a-f]{40}88ac$/i.test(hex)) return "P2PKH";
  if (/^a914[0-9a-f]{40}87$/i.test(hex)) return "P2SH";
  if (/^0014[0-9a-f]{40}$/i.test(hex)) return "P2WPKH";
  if (/^0020[0-9a-f]{64}$/i.test(hex)) return "P2WSH";
  if (/^5120[0-9a-f]{64}$/i.test(hex)) return "P2TR";
  if (/^6a/i.test(hex) || String(asm ?? "").startsWith("OP_RETURN")) return "OP_RETURN";
  return witnessProgramNote(hex)?.label ?? null;
};

// The amount an input claims to spend, resolved as a set so map order cannot
// change the answer (issue #324): when both a witness UTXO and a verified
// non-witness UTXO claim exist they must agree on amount AND scriptPubKey —
// the consensus layer (psbt-wasm verify.rs, utxo_claim_conflict) treats a
// same-amount/different-script pair as conflicting too — otherwise the box
// shows a conflict warning instead of picking one. The verified non-witness
// claim's script wins the label when both are present and consistent. Pairs
// that fail their typed decode claim nothing.
const claimedPrevout = (pairs) => {
  const witnessClaims = pairs.filter((pair) => pair.name === "PSBT_IN_WITNESS_UTXO" && pair.decoded)
    .map((pair) => ({ value: pair.decoded.value, scriptPubKey: pair.decoded.scriptPubKey }));
  const nonWitnessClaims = pairs.filter((pair) => pair.name === "PSBT_IN_NON_WITNESS_UTXO" && pair.decoded?.prevout)
    .map((pair) => ({ value: pair.decoded.prevout.value, scriptPubKey: pair.decoded.prevout.scriptPubKey }));
  // Two pairs of the same type are ambiguous: the verifier takes the last,
  // this diagram used to take the first, so the box and the fee could tell
  // different stories about one input. Say conflicting instead.
  if (witnessClaims.length > 1) return { conflict: [witnessClaims[0].value, witnessClaims[1].value] };
  if (nonWitnessClaims.length > 1) return { conflict: [nonWitnessClaims[0].value, nonWitnessClaims[1].value] };
  const witnessClaim = witnessClaims[0], nonWitnessClaim = nonWitnessClaims[0];
  if (witnessClaim && nonWitnessClaim) {
    const agree = witnessClaim.value === nonWitnessClaim.value && witnessClaim.scriptPubKey === nonWitnessClaim.scriptPubKey;
    return agree ? nonWitnessClaim : { conflict: [witnessClaim.value, nonWitnessClaim.value] };
  }
  return witnessClaim ?? nonWitnessClaim ?? null;
};

const SIGNING_PAIR_NAMES = ["PSBT_IN_PARTIAL_SIG", "PSBT_IN_TAP_KEY_SIG", "PSBT_IN_TAP_SCRIPT_SIG"];
const FINAL_PAIR_NAMES = ["PSBT_IN_FINAL_SCRIPTSIG", "PSBT_IN_FINAL_SCRIPTWITNESS"];

// Signing progress of one input. A pair name only states the field's
// presence; malformed bytes keep the name even when the typed decode failed,
// so "signed"/"finalized" requires a successful decode and a decode failure
// reads as malformed, never as progress (issue #328).
const signingStatus = (pairs) => {
  const decodedOk = (pair) => pair.decoded && !pair.decodeError;
  const keyHex = (pair) => (typeof pair.key === "string" ? pair.key.toLowerCase() : "");
  // A pair's key shape is part of its meaning (issue #328 follow-up, AR-09).
  // `pair.key` is the full serialized key: one type byte then keydata. Final
  // fields carry no keydata; a tap-key signature is keyless by definition; a
  // partial signature carries the signer's public key as keydata (BIP-174);
  // a tap-script signature its x-only key plus leaf hash. A `07aa`-style
  // lookalike, or a keyless partial signature, is a malformed field, not
  // signing progress.
  const shapeOk = (pair) => {
    const key = keyHex(pair);
    if (pair.name === "PSBT_IN_PARTIAL_SIG") {
      const prefix = key.slice(2, 4);
      return (key.length === 68 && (prefix === "02" || prefix === "03"))
        || (key.length === 132 && prefix === "04");
    }
    if (pair.name === "PSBT_IN_TAP_SCRIPT_SIG") return key.length === 130;
    return key.length === 2;
  };
  const finals = pairs.filter((pair) => FINAL_PAIR_NAMES.includes(pair.name));
  if (finals.some((pair) => shapeOk(pair) && decodedOk(pair))) return { text: "finalized", tone: "psbted-note-ok" };
  const sigs = pairs.filter((pair) => SIGNING_PAIR_NAMES.includes(pair.name) && shapeOk(pair) && decodedOk(pair)).length;
  if (sigs) return { text: `${sigs} signature${sigs === 1 ? "" : "s"}`, tone: "" };
  const malformed = finals.length + pairs.filter((pair) => SIGNING_PAIR_NAMES.includes(pair.name)).length;
  if (malformed) return { text: "malformed signing field", tone: "psbted-note-bad" };
  return { text: "unsigned", tone: "psbted-note-bad" };
};

// sats null with every input claimed marks an invalid fee: the document's
// error string says why (negative fee, u64 overflow, or past MAX_MONEY).
const feeHtml = (doc) => {
  if (doc.fee?.known) {
    return doc.fee.sats === null
      ? `<span class="psbted-note-bad">${escapeHtml(doc.fee?.error || "outputs exceed claimed inputs")}</span>`
      : `<span class="psbted-viz-feenum psbt-amount">${groupSats(doc.fee.sats)} sats</span>`;
  }
  return doc.fee?.error
    ? `<span class="psbted-note-bad">${escapeHtml(doc.fee.error)}</span>`
    : `<span class="muted" title="an input carries no amount claim">unknown</span>`;
};

const costHtml = (doc) => {
  let facts;
  try {
    facts = psbtCostFactsFromDoc(doc);
  } catch {
    facts = null;
  }
  if (!facts?.finalized) {
    return `<span class="muted" title="exact transaction size requires final scriptSig/scriptWitness for every input">size unknown — final transaction not reconstructable</span>`;
  }
  const rate = facts.feeRateSatPerVbyte === null ? "" : ` · ${facts.feeRateSatPerVbyte} sat/vB (PSBT claim)`;
  return `<span title="exact serialized transaction size">${facts.vsize} vB · ${facts.weight} WU</span>${rate}`;
};

const inputBox = (doc, index, network, copyIcon) => {
  const input = doc.tx.inputs[index];
  const pairs = doc.inputs[index] ?? [];
  const claim = claimedPrevout(pairs);
  const conflict = claim?.conflict;
  const address = claim && !conflict ? addressFor(claim.scriptPubKey, network) : null;
  // Boxes stay dense: identifiers truncate mid-string (the full text is in
  // the tooltip and the button's aria-label).
  const label = address ? shortenMiddle(address) : claim && !conflict ? shortenMiddle(claim.scriptPubKey, 12, 10) : `${shortenMiddle(input.txid, 8, 6)}:${input.vout}`;
  const status = signingStatus(pairs);
  // The prevout's script template tags the box like a block explorer would.
  const kind = claim && !conflict ? scriptKind(claim.scriptPubKey) : null;
  return `<div class="psbted-viz-box">
    <button type="button" class="psbted-viz-open" data-viz="input:${index}" aria-label="Input ${index}, ${escapeHtml(address ?? label)}: go to this input's PSBT fields">
      <span class="psbted-viz-idx">#${index}</span>
      ${address ? "" : `<span class="psbted-viz-id psbted-viz-in">${escapeHtml(label)}</span>`}
    </button>
    ${address ? publicValueHtml(address, { copyIcon, preview: label, className: "psbted-viz-id psbted-viz-in" }) : ""}
    <p class="psbted-viz-amount psbt-amount">${conflict ? `<span class="psbted-note-bad">conflicting claims: ${conflict[0] === conflict[1] ? "different previous output scripts" : `${groupSats(conflict[0])} vs ${groupSats(conflict[1])} sats`}</span>` : claim ? `${groupSats(claim.value)} sats` : `<span class="muted">no amount claim</span>`}</p>
    <p class="psbted-viz-sub" title="spends ${escapeHtml(input.txid)}:${escapeHtml(String(input.vout))}">${kind ? `<span class="psbted-viz-kind">${escapeHtml(kind)}</span> · ` : ""}<span class="psbted-viz-status ${status.tone}">${escapeHtml(status.text)}</span></p>
  </div>`;
};

const outputBox = (doc, index, network, copyIcon) => {
  const output = doc.tx.outputs[index];
  const address = addressFor(output.scriptPubKey, network);
  const kind = scriptKind(output.scriptPubKey, output.asm);
  const label = address ? shortenMiddle(address) : kind === "OP_RETURN" ? "OP_RETURN" : shortenMiddle(output.scriptPubKey, 12, 10) || "(empty script)";
  // The sub-line adds what the label does not already say: the script
  // template for addressed outputs and for a recognised script without an
  // address (a v0 program of the wrong length), the asm for data-carrier/raw
  // scripts.
  const sub = address || (kind && kind !== "OP_RETURN") ? (kind ?? "script") : shortenMiddle(output.asm || output.scriptPubKey, 24, 12) || "script";
  return `<div class="psbted-viz-box">
    <button type="button" class="psbted-viz-open" data-viz="output:${index}" aria-label="Output ${index}, ${escapeHtml(address ?? label)}: go to this output's PSBT fields">
      <span class="psbted-viz-idx">#${index}</span>
      ${address ? "" : `<span class="psbted-viz-id ${kind !== "OP_RETURN" ? "psbted-viz-out" : "psbted-viz-tag"}">${escapeHtml(label)}</span>`}
    </button>
    ${address ? publicValueHtml(address, { copyIcon, preview: label, className: "psbted-viz-id psbted-viz-out" }) : ""}
    <p class="psbted-viz-amount"><input class="psbted-viz-sats" data-txout-val="${index}" value="${escapeHtml(String(output.value))}" inputmode="numeric" spellcheck="false" autocomplete="off" aria-label="Output ${index} value in sats"> sats</p>
    <p class="psbted-viz-sub"><span class="muted">${escapeHtml(sub)}</span></p>
  </div>`;
};

// The diagram. `doc` is the editor's inspection document (fresh from
// psbtInspectDoc or carrying pending field edits). Every box is a link to
// its own section below, so the diagram holds no selection of its own. The
// SVG layer ships empty: psbt-editor.js measures the laid-out boxes and
// draws the connector paths into it (no layout in this pure module).
export const psbtVizHtml = (doc, network, { copyIcon = () => "" } = {}) => {
  // The boxes spend from one render budget like every PSBT view; with the
  // per-side cap at PSBT_RENDER_LIMIT the two columns can never spend it
  // (2 × PSBT_RENDER_LIMIT < PSBT_RENDER_BUDGET), so the per-side elision
  // lines below remain the only notes the diagram needs.
  const budget = renderBudget();
  const shownInputs = budget.take(Math.min(doc.tx.inputs.length, PSBT_RENDER_LIMIT));
  const shownOutputs = budget.take(Math.min(doc.tx.outputs.length, PSBT_RENDER_LIMIT));
  const inputs = doc.tx.inputs.slice(0, shownInputs).map((_, index) => inputBox(doc, index, network, copyIcon)).join("");
  const outputs = doc.tx.outputs.slice(0, shownOutputs).map((_, index) => outputBox(doc, index, network, copyIcon)).join("");
  const moreInputs = doc.tx.inputs.length - shownInputs;
  const moreOutputs = doc.tx.outputs.length - shownOutputs;
  // Column totals ride in the hint lines; the inputs side can only total
  // when every input carries a claim (doc.totalIn is null otherwise).
  const inputsHint = doc.totalIn === null
    ? "amounts as claimed by the PSBT, not verified"
    : `${groupSats(doc.totalIn)} sats claimed, not verified`;
  return `<div class="psbted-viz">
  <svg class="psbted-viz-svg" aria-hidden="true" focusable="false"></svg>
  <div class="psbted-viz-cols">
    <div class="psbted-viz-col">
      <h3 class="psbted-viz-heading">Inputs <span class="label-value">(${doc.tx.inputs.length})</span></h3>
      <p class="psbted-viz-hint muted">${inputsHint}</p>
      ${inputs || `<div class="psbted-viz-box muted">No inputs.</div>`}
      ${moreInputs ? `<p class="psbted-note-warn">${moreInputs === 1 ? "1 more input not shown, still included in this transaction." : `${moreInputs} more inputs not shown, still included in this transaction.`}</p>` : ""}
    </div>
    <div class="psbted-viz-mid">
      <div class="psbted-viz-arrow" aria-hidden="true"></div>
      <button type="button" class="psbted-viz-tx" data-viz="tx" aria-label="Unsigned transaction: go to the version and locktime fields">
        <span class="psbted-viz-txline"><strong>PSBT v${escapeHtml(String(doc.psbtVersion))}</strong> · unsigned tx</span>
        <span class="psbted-viz-txline muted">version ${escapeHtml(String(doc.tx.version))} · locktime ${escapeHtml(String(doc.tx.locktime))}</span>
        <span class="psbted-viz-txline psbted-viz-fee">fee ${feeHtml(doc)}</span>
        <span class="psbted-viz-txline">${costHtml(doc)}</span>
      </button>
      <div class="psbted-viz-arrow" aria-hidden="true"></div>
    </div>
    <div class="psbted-viz-col">
      <h3 class="psbted-viz-heading">Outputs <span class="label-value">(${doc.tx.outputs.length})</span></h3>
      <p class="psbted-viz-hint muted">${doc.totalOut === null ? "outputs total unknown — amounts overflow u64" : `${groupSats(doc.totalOut)} sats in total`} · editable in the boxes</p>
      ${outputs || `<div class="psbted-viz-box muted">No outputs.</div>`}
      ${moreOutputs ? `<p class="psbted-note-warn">${moreOutputs === 1 ? "1 more output not shown, still included in this transaction." : `${moreOutputs} more outputs not shown, still included in this transaction.`}</p>` : ""}
    </div>
  </div>
</div>`;
};
