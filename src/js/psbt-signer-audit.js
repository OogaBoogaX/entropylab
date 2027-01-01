// Policy layer on top of comparePsbtDocs() for the PSBT Signer Audit.
//
// The engine is DOM-free, deterministic and pure: it reads two PSBT
// inspection documents (the same shape psbtInspectDoc produces) plus caller
// facts about signature verification, nonce history, anti-exfil and wallet
// ownership. It never parses PSBT bytes, never verifies cryptography and
// never decides UI wording. It fails closed: anything unverified is critical.
import { comparePsbtDocs } from "./psbt-diff.js";

const UTXO_FIELDS = new Set(["PSBT_IN_WITNESS_UTXO", "PSBT_IN_NON_WITNESS_UTXO"]);
const SIG_FIELDS = new Set(["PSBT_IN_PARTIAL_SIG", "PSBT_IN_TAP_KEY_SIG", "PSBT_IN_TAP_SCRIPT_SIG"]);
const FINAL_FIELDS = new Set(["PSBT_IN_FINAL_SCRIPTSIG", "PSBT_IN_FINAL_SCRIPTWITNESS"]);
const MUSIG2_FIELDS = new Set([
  "PSBT_IN_MUSIG2_PARTICIPANT_PUBKEYS",
  "PSBT_IN_MUSIG2_PUB_NONCE",
  "PSBT_IN_MUSIG2_PARTIAL_SIG",
]);
const DERIVATION_FIELDS = new Set([
  "PSBT_IN_BIP32_DERIVATION",
  "PSBT_IN_TAP_BIP32_DERIVATION",
  "PSBT_OUT_BIP32_DERIVATION",
  "PSBT_OUT_TAP_BIP32_DERIVATION",
]);
const PROPRIETARY = new Set(["PSBT_IN_PROPRIETARY", "PSBT_OUT_PROPRIETARY", "PSBT_GLOBAL_PROPRIETARY"]);
// BIP-174 fields a finalizer may clear (everything standard except UTXO
// 0x00/0x01, proprietary 0xfc and unknown types), by key type byte.
const FINALIZER_CLEARABLE_TYPES = new Set([
  "02", "03", "04", "05", "06", "09", "0a", "0b", "0c", "0d",
  "13", "14", "15", "16", "17", "18", "1a", "1b", "1c",
]);

export const SIGNER_AUDIT_CODES = Object.freeze([
  "DOC_UNDECODABLE",
  "TX_REORDERED",
  "TX_INPUT_CHANGED",
  "TX_OUTPUT_CHANGED",
  "TX_VERSION_CHANGED",
  "TX_LOCKTIME_CHANGED",
  "UTXO_DECLARATION_CHANGED",
  "UNEXPECTED_SIGNER",
  "SIGNATURE_CHANGED",
  "SIGNATURE_REMOVED",
  "SIGNATURE_MALFORMED",
  "SIGNATURE_INVALID",
  "SIGNATURE_UNVERIFIED",
  "SIGHASH_WEAK",
  "SIGHASH_MISMATCH",
  "SIGHASH_UNDEFINED",
  "SIGHASH_DECLARATION_CHANGED",
  "FINALIZATION_INVALID",
  "FIELD_REMOVED",
  "FINGERPRINT_MISMATCH",
  "METADATA_REMOVED",
  "CHANGE_NOT_FROM_WALLET",
  "CHANGE_TAPROOT_TREE",
  "CHANGE_UNCHECKED_SCRIPT",
  "CHANGE_SCRIPT_UNMATCHED",
  "CHANGE_SCRIPT_MISSING",
  "INPUT_NOT_FROM_WALLET",
  "INPUT_UNCHECKED_SCRIPT",
  "NONCE_REUSE",
  "NONCE_CROSS_KEY",
  "ANTIEXFIL_FAILED",
  "METADATA_CHANGED",
  "SIGHASH_DECLARATION_ADDED",
  "SIGNER_UNKNOWN",
  "MUSIG2_MATERIAL_ADDED",
  "METADATA_ADDED",
  "SIGHASH_DECLARATION_INVALID",
  "CHANGE_UNVERIFIED",
  "CHANGE_UNUSUAL_PATH",
  "INPUT_UNVERIFIED",
  "NONCE_REUSE_POSSIBLE",
  "NONCE_COVERAGE_INCOMPLETE",
  "ORIGIN_INCONSISTENT",
  "SIGNATURE_ADDED",
  "FINALIZED",
  "METADATA_ENRICHMENT",
  "CHANGE_VERIFIED",
  "INPUT_NOT_CLAIMED",
  "INPUT_VERIFIED",
]);

const isObject = (value) => value !== null && typeof value === "object";
const lower = (value) => String(value ?? "").toLowerCase();
const keyType = (key) => lower(key).slice(0, 2);
// psbtInspectDoc serialises u64 sat amounts as decimal strings; the audit
// reports them as numbers so evidence reads like the spec's literals.
const numeric = (value) => (typeof value === "string" && /^\d+$/.test(value) ? Number(value) : value);
const finding = (code, severity, scope, index, field, evidence) => ({ code, severity, scope, index, field, evidence });

const isPairArray = (pairs) => Array.isArray(pairs) && pairs.every(isObject);
const structurallyComplete = (doc) => isObject(doc)
  && isObject(doc.tx)
  && Array.isArray(doc.tx.inputs)
  && doc.tx.inputs.every(isObject)
  && Array.isArray(doc.tx.outputs)
  && doc.tx.outputs.every(isObject)
  && Array.isArray(doc.inputs)
  && doc.inputs.every(isPairArray)
  && doc.inputs.length === doc.tx.inputs.length
  && Array.isArray(doc.outputs)
  && doc.outputs.every(isPairArray)
  && doc.outputs.length === doc.tx.outputs.length
  && Array.isArray(doc.globals)
  && doc.globals.every(isObject);

const unknownChecks = () => ({
  transactionBody: "unknown",
  utxoDeclarations: "unknown",
  signatures: "unknown",
  sighashPolicy: "unknown",
  signerKeys: "unknown",
  metadata: "unknown",
  nonceReuse: "unknown",
  antiExfil: "unknown",
  changeOutputs: "unknown",
  // The opt-in input check never ran on an unreadable document; the view
  // hides a not-checked input row, and the audit has already failed.
  walletInputs: "not_checked",
});

const mapPairs = (doc, scope, index) => {
  if (scope === "global") return doc.globals ?? [];
  if (scope === "input-map") return doc.inputs?.[index] ?? [];
  if (scope === "output-map") return doc.outputs?.[index] ?? [];
  return [];
};

const findPair = (doc, scope, index, key, ordinal) => {
  const pairs = mapPairs(doc, scope, index).filter((pair) => pair.key === key);
  if (ordinal === undefined || ordinal === null) return pairs[0] ?? null;
  return pairs[ordinal] ?? null;
};

const pairForChange = (doc, change, side) => {
  const ordinal = side === "before" ? change.beforeOrdinal : change.afterOrdinal;
  return findPair(doc, change.scope, change.index, change.key, ordinal);
};

const utxoValues = (pair) => {
  if (!pair?.decoded) return {};
  if (pair.name === "PSBT_IN_WITNESS_UTXO") {
    return { value: numeric(pair.decoded.value), scriptPubKey: pair.decoded.scriptPubKey };
  }
  if (pair.name === "PSBT_IN_NON_WITNESS_UTXO") {
    return { value: numeric(pair.decoded.prevout?.value), scriptPubKey: pair.decoded.prevout?.scriptPubKey };
  }
  return {};
};

const parseLittleEndian32 = (value) => {
  const hex = lower(value);
  if (!/^[0-9a-f]{8}$/.test(hex)) return null;
  const bytes = hex.match(/../g).reverse().join("");
  return parseInt(bytes, 16);
};

const sighashPairs = (doc, index) => (doc.inputs?.[index] ?? []).filter((pair) => pair.name === "PSBT_IN_SIGHASH_TYPE");

const declaredSighash = (doc, index) => {
  const pairs = sighashPairs(doc, index);
  for (const pair of pairs) {
    if (pair.decoded && !pair.decodeError && typeof pair.decoded.sighashType === "number") {
      return pair.decoded.sighashType;
    }
  }
  for (const pair of pairs) {
    const parsed = parseLittleEndian32(pair.value);
    if (parsed !== null) return parsed;
  }
  return null;
};

// Taproot-ness comes from the spent output, never from PSBT fields a signer
// can add: only a P2TR scriptPubKey (34 bytes, 5120 || 32-byte x-only key)
// makes SIGHASH_DEFAULT (0x00) defined. A missing UTXO or scriptPubKey is
// not Taproot, so 0x00 stays undefined and fails closed.
const spentScriptPubKey = (doc, index) => {
  const pairs = doc.inputs?.[index] ?? [];
  const witness = pairs.find((pair) => pair.name === "PSBT_IN_WITNESS_UTXO");
  if (witness) {
    const { scriptPubKey } = utxoValues(witness);
    return scriptPubKey !== undefined ? lower(scriptPubKey) : null;
  }
  const nonWitness = pairs.find((pair) => pair.name === "PSBT_IN_NON_WITNESS_UTXO");
  if (nonWitness) {
    const { scriptPubKey } = utxoValues(nonWitness);
    return scriptPubKey !== undefined ? lower(scriptPubKey) : null;
  }
  return null;
};

const taprootish = (doc, index) => {
  const script = spentScriptPubKey(doc, index);
  return typeof script === "string" && /^5120[0-9a-f]{64}$/.test(script);
};

const definedSighash = (value, tap) => {
  if (value === 0x01 || value === 0x02 || value === 0x03 || value === 0x81 || value === 0x82 || value === 0x83) return true;
  return tap && value === 0x00;
};

const weakSighash = (value) => (value & 0x80) !== 0 || (value & 0x7f) === 0x02 || (value & 0x7f) === 0x03;
const fullCommitment = (value, tap) => value === 0x01 || (tap && value === 0x00);

const declaredPolicy = (doc, index, utxoDoc = doc) => {
  if (sighashPairs(doc, index).length === 0) return { value: null, invalid: false };
  const value = declaredSighash(doc, index);
  if (value === null) return { value: null, invalid: true };
  if (!definedSighash(value, taprootish(utxoDoc, index))) return { value, invalid: true };
  return { value, invalid: false };
};

const detectReorder = (before, after, keyOf) => {
  if (before.length !== after.length) return null;
  const left = before.map(keyOf);
  const right = after.map(keyOf);
  const sorted = (values) => values.slice().sort().join("\u0000");
  if (sorted(left) !== sorted(right)) return null;
  const used = new Set();
  const order = [];
  for (const key of right) {
    const at = left.findIndex((candidate, index) => !used.has(index) && candidate === key);
    if (at === -1) return null;
    used.add(at);
    order.push(at);
  }
  if (order.every((value, index) => value === index)) return null;
  return { order };
};

// Wallet facts are only trusted when both lists are absent or arrays. A
// malformed list is ignored entirely (fail closed): no change verification
// and no enrichment allowance, exactly as if no wallet were supplied.
const walletFacts = (wallet) => {
  if (!wallet) return null;
  if (wallet.fingerprints !== undefined && !Array.isArray(wallet.fingerprints)) return null;
  if (wallet.scriptPubKeys !== undefined && !Array.isArray(wallet.scriptPubKeys)) return null;
  return {
    fingerprints: (wallet.fingerprints ?? []).map(lower),
    scripts: (wallet.scriptPubKeys ?? []).map(lower),
    deriveScript: typeof wallet.deriveScript === "function" ? wallet.deriveScript : null,
  };
};

// Without a script list, an own-fingerprint path is only a warning when it
// parses as BIP-32, uses an unhardened receive/change branch and a bounded
// unhardened last index, and shares its prefix and depth with an input
// derivation under the same fingerprint. Anything else fails closed.
const parseChangePath = (path) => {
  if (typeof path !== "string" || !path.startsWith("m/")) return null;
  const steps = [];
  for (const part of path.slice(2).split("/")) {
    const match = /^(\d+)(['hH])?$/.exec(part);
    if (!match) return null;
    const index = Number(match[1]);
    if (!Number.isSafeInteger(index) || index >= 0x80000000) return null;
    steps.push({ index, hardened: match[2] !== undefined });
  }
  return steps;
};

const changePathPrefix = (steps) => JSON.stringify([
  steps.length,
  steps.slice(0, -2).map((step) => [step.index, step.hardened]),
]);

const inputChangePathPrefixes = (beforeDoc) => {
  const prefixes = new Map();
  if (!Array.isArray(beforeDoc?.inputs)) return prefixes;
  for (const pairs of beforeDoc.inputs) {
    for (const pair of pairs) {
      if ((pair.name !== "PSBT_IN_BIP32_DERIVATION" && pair.name !== "PSBT_IN_TAP_BIP32_DERIVATION")
        || !pair.decoded || pair.decodeError || typeof pair.decoded.fingerprint !== "string") continue;
      const steps = parseChangePath(pair.decoded.path);
      if (!steps) continue;
      const fingerprint = lower(pair.decoded.fingerprint);
      if (!prefixes.has(fingerprint)) prefixes.set(fingerprint, new Set());
      prefixes.get(fingerprint).add(changePathPrefix(steps));
    }
  }
  return prefixes;
};

const unusualChangePath = (pair, inputPrefixes) => {
  const steps = parseChangePath(pair.decoded.path);
  if (!steps || steps.length < 2) return true;
  const branch = steps[steps.length - 2];
  const last = steps[steps.length - 1];
  if (branch.hardened || (branch.index !== 0 && branch.index !== 1)) return true;
  if (last.hardened || last.index >= 1000000) return true;
  const prefixes = inputPrefixes.get(lower(pair.decoded.fingerprint));
  return !prefixes || !prefixes.has(changePathPrefix(steps));
};

// The PSBT fields one derivation check reads, per map. An output's tap tree
// and an input's merkle root or leaf scripts all mean a script path exists.
const OUTPUT_SCRIPT_FIELDS = Object.freeze({
  redeem: "PSBT_OUT_REDEEM_SCRIPT", redeemKey: "00",
  witness: "PSBT_OUT_WITNESS_SCRIPT", witnessKey: "01",
  tapInternal: "PSBT_OUT_TAP_INTERNAL_KEY", tapInternalKey: "05",
  tapTree: ["PSBT_OUT_TAP_TREE"],
  derivation: "PSBT_OUT_BIP32_DERIVATION", tapDerivation: "PSBT_OUT_TAP_BIP32_DERIVATION",
});
const INPUT_SCRIPT_FIELDS = Object.freeze({
  redeem: "PSBT_IN_REDEEM_SCRIPT", redeemKey: "04",
  witness: "PSBT_IN_WITNESS_SCRIPT", witnessKey: "05",
  tapInternal: "PSBT_IN_TAP_INTERNAL_KEY", tapInternalKey: "17",
  tapTree: ["PSBT_IN_TAP_MERKLE_ROOT", "PSBT_IN_TAP_LEAF_SCRIPT"],
  derivation: "PSBT_IN_BIP32_DERIVATION", tapDerivation: "PSBT_IN_TAP_BIP32_DERIVATION",
});

// The callback receives only script facts, never a viewed-address list. An
// absent redeem script or internal key stays null. A malformed or ambiguous
// redeem script is marked with a value that never matches; a malformed or
// ambiguous witness script is withheld so the unchecked-script check cannot
// fire. A malformed record key is withheld. Tap leaf counts and any tap tree
// are retained so the caller can refuse script-path outputs and inputs.
const scriptSharedFacts = (pairs, scriptPubKey, fields = OUTPUT_SCRIPT_FIELDS) => {
  const redeem = pairs.find((pair) => pair.name === fields.redeem);
  const redeemCount = redeem
    ? pairs.filter((pair) => pair.name === fields.redeem).length
    : 0;
  const witness = pairs.filter((pair) => pair.name === fields.witness);
  const tapInternal = pairs.find((pair) => pair.name === fields.tapInternal);
  const tapInternalCount = tapInternal
    ? pairs.filter((pair) => pair.name === fields.tapInternal).length
    : 0;
  const xonly = tapInternal && tapInternalCount === 1 && !tapInternal.decodeError
    && tapInternal.key === fields.tapInternalKey
    ? tapInternal.decoded?.xonly ?? tapInternal.value
    : null;
  const witnessValue = witness.length === 1 && !witness[0].decodeError
    && witness[0].key === fields.witnessKey && typeof witness[0].value === "string"
    && /^(?:[0-9a-fA-F]{2})*$/.test(witness[0].value) ? witness[0].value : null;
  let redeemScript = null;
  if (redeem) {
    if (redeemCount !== 1 || redeem.decodeError || redeem.key !== fields.redeemKey || typeof redeem.value !== "string"
      || !/^(?:[0-9a-fA-F]{2})*$/.test(redeem.value)) {
      redeemScript = "";
    } else if (redeem.value.length <= 520 * 2) {
      redeemScript = lower(redeem.value);
    }
  }
  // BIP-141's 10,000-byte witness-script limit and P2SH's 520-byte
  // redeem-script push limit make larger declarations unspendable. Withhold
  // them so no derivation record can make the wallet hash one.
  return {
    scriptPubKey,
    redeemScript,
    witnessScript: witnessValue !== null && witnessValue.length <= 10000 * 2 ? lower(witnessValue) : null,
    // A withheld malformed or over-limit declaration is still declared;
    // only an absent declaration can produce the script-missing sentinel.
    redeemScriptDeclared: redeem !== undefined,
    witnessScriptDeclared: witness.length > 0,
    tapInternalKey: !tapInternal ? null
      : typeof xonly === "string" && /^[0-9a-fA-F]{64}$/.test(xonly) ? lower(xonly) : "",
    hasTapTree: pairs.some((pair) => fields.tapTree.includes(pair.name)),
  };
};

const scriptRecordFacts = (derivation, shared, fields = OUTPUT_SCRIPT_FIELDS) => {
  const tap = derivation?.name === fields.tapDerivation;
  const leafHashes = tap ? derivation?.decoded?.leafHashes : null;
  const recordKey = derivation?.name === fields.derivation ? derivation.decoded?.pubkey
    : tap ? derivation.decoded?.xonly : null;
  const pubkey = typeof recordKey === "string" ? lower(recordKey) : null;
  return {
    scriptPubKey: shared.scriptPubKey,
    pubkey: typeof pubkey === "string" && (tap ? /^[0-9a-f]{64}$/ : /^[0-9a-f]{66}$/).test(pubkey) ? pubkey : null,
    redeemScript: shared.redeemScript,
    witnessScript: shared.witnessScript,
    redeemScriptDeclared: shared.redeemScriptDeclared,
    witnessScriptDeclared: shared.witnessScriptDeclared,
    tapInternalKey: shared.tapInternalKey,
    leafHashCount: tap ? (Array.isArray(leafHashes) ? leafHashes.length : null) : null,
    hasTapTree: shared.hasTapTree,
  };
};

// Derive every own-fingerprint record of one output or input map with the
// wallet's callback and classify the result. Duplicate records share one
// result. An exhausted wallet cannot check any later record, so its sentinel
// is reused without more calls. Every own-fingerprint record must derive the
// script with its own path and record key. Only a non-empty, even-length hex
// string is a derivation result: "verified" needs every record to derive the
// script and every record to decode; one different script is "mismatch",
// which no unavailable derivation can cancel. A sentinel kind names the
// first record that returned it. "exhausted" means the work budget ran out
// before the script was checked; "unavailable" is everything else.
const isSentinel = (value, flag) => {
  if (!isObject(value) || Array.isArray(value)) return false;
  try {
    return value[flag] === true && Object.keys(value).length === 1;
  } catch {
    return false;
  }
};
const deriveOwnRecords = (ownDerivations, pairs, scriptPubKey, undecodable, deriveScript, fields = OUTPUT_SCRIPT_FIELDS) => {
  let sharedFacts = null;
  try {
    sharedFacts = scriptSharedFacts(pairs, scriptPubKey, fields);
  } catch {
    sharedFacts = null;
  }
  const derived = [];
  const derivedByRecord = new Map();
  let exhausted = null;
  for (const record of ownDerivations) {
    if (!sharedFacts) {
      derived.push(null);
      continue;
    }
    if (exhausted) {
      derived.push(exhausted);
      continue;
    }
    try {
      const recordFacts = scriptRecordFacts(record, sharedFacts, fields);
      const recordKey = record.name === fields.derivation
        ? record.decoded?.pubkey : record.decoded?.xonly;
      const cacheKey = JSON.stringify([
        lower(record.decoded.fingerprint),
        record.decoded.path,
        record.name,
        recordKey,
        recordFacts.leafHashCount,
      ]);
      if (!derivedByRecord.has(cacheKey)) {
        let result;
        try {
          result = deriveScript(
            lower(record.decoded.fingerprint),
            record.decoded.path,
            recordFacts,
          );
        } catch {
          result = null;
        }
        derivedByRecord.set(cacheKey, result);
      }
      const result = derivedByRecord.get(cacheKey);
      derived.push(result);
      if (isSentinel(result, "exhausted")) exhausted = result;
    } catch {
      derived.push(null);
    }
  }
  const derivedIsHex = (value) => typeof value === "string" && /^(?:[0-9a-fA-F]{2})+$/.test(value);
  if (!undecodable && derived.every((value) => derivedIsHex(value) && lower(value) === scriptPubKey)) {
    return { kind: "verified", record: null };
  }
  const mismatch = derived.findIndex((value) => derivedIsHex(value) && lower(value) !== scriptPubKey);
  if (mismatch !== -1) return { kind: "mismatch", record: ownDerivations[mismatch] };
  for (const kind of ["taprootTree", "uncheckedScript", "scriptUnmatched", "scriptMissing"]) {
    const at = derived.findIndex((value) => isSentinel(value, kind));
    if (at !== -1) return { kind, record: ownDerivations[at] };
  }
  if (derived.some((value) => isSentinel(value, "exhausted"))) return { kind: "exhausted", record: null };
  return { kind: "unavailable", record: null };
};

const computeChangeFindings = (afterDoc, wallet, beforeDoc) => {
  const findings = [];
  const verified = new Set();
  const derivedVerified = new Set();
  const facts = walletFacts(wallet);
  if (!facts) return { findings, verified, derivedVerified };
  const { fingerprints, scripts } = facts;
  const scriptSet = new Set(scripts);
  const inputPrefixes = scripts.length === 0 && fingerprints.length > 0 ? inputChangePathPrefixes(beforeDoc) : new Map();
  const outputs = afterDoc.tx?.outputs ?? [];
  for (let index = 0; index < outputs.length; index++) {
    const pairs = afterDoc.outputs?.[index] ?? [];
    const derivationPairs = pairs.filter((pair) => pair.name === "PSBT_OUT_BIP32_DERIVATION"
      || pair.name === "PSBT_OUT_TAP_BIP32_DERIVATION");
    const derivations = derivationPairs.filter((pair) => pair.decoded && !pair.decodeError
      && typeof pair.decoded.fingerprint === "string");
    const undecodable = derivationPairs.some((pair) => pair.decodeError || !pair.decoded
      || typeof pair.decoded.fingerprint !== "string");
    const ownDerivations = fingerprints.length > 0
      ? derivations.filter((pair) => fingerprints.includes(lower(pair.decoded.fingerprint)))
      : [];
    const derivation = ownDerivations[0] ?? null;
    // A foreign fingerprint is only meaningful against a non-empty wallet
    // list, and is reported whichever branch verified the output (SA-2).
    const foreign = fingerprints.length > 0
      ? derivations.find((pair) => !fingerprints.includes(lower(pair.decoded.fingerprint)))
      : null;
    const foreignEvidence = foreign ? { foreignFingerprint: lower(foreign.decoded.fingerprint) } : {};
    const undecodableEvidence = undecodable ? { undecodable: true } : {};
    const scriptPubKey = lower(outputs[index].scriptPubKey);
    const scriptMatches = scripts.length > 0 && scriptSet.has(scriptPubKey);
    const fingerprint = derivation ? lower(derivation.decoded.fingerprint) : null;
    if (derivation) {
      if (scripts.length > 0) {
        if (scriptMatches && !undecodable) {
          findings.push(finding("CHANGE_VERIFIED", "info", "output", index, null, { index, scriptPubKey, fingerprint, ...foreignEvidence }));
          verified.add(index);
        } else if (scriptMatches) {
          findings.push(finding("CHANGE_UNVERIFIED", "warning", "output", index, null, {
            index, scriptPubKey, fingerprint, reason: "undecodable", ...undecodableEvidence,
          }));
        } else {
          findings.push(finding("CHANGE_NOT_FROM_WALLET", "critical", "output", index, null, { index, scriptPubKey, fingerprint }));
        }
      } else {
        const unusual = ownDerivations.find((pair) => unusualChangePath(pair, inputPrefixes));
        if (unusual) {
          findings.push(finding("CHANGE_UNUSUAL_PATH", "critical", "output", index, null, {
            index,
            scriptPubKey,
            fingerprint: lower(unusual.decoded.fingerprint),
            path: typeof unusual.decoded.path === "string" ? unusual.decoded.path : null,
          }));
        } else if (facts.deriveScript) {
          const { kind, record } = deriveOwnRecords(ownDerivations, pairs, scriptPubKey, undecodable, facts.deriveScript);
          const code = {
            mismatch: "CHANGE_NOT_FROM_WALLET",
            taprootTree: "CHANGE_TAPROOT_TREE",
            uncheckedScript: "CHANGE_UNCHECKED_SCRIPT",
            scriptUnmatched: "CHANGE_SCRIPT_UNMATCHED",
            scriptMissing: "CHANGE_SCRIPT_MISSING",
          }[kind];
          if (kind === "verified") {
            findings.push(finding("CHANGE_VERIFIED", "info", "output", index, null, { index, scriptPubKey, fingerprint, ...foreignEvidence }));
            verified.add(index);
            derivedVerified.add(index);
          } else if (kind === "mismatch") {
            findings.push(finding(code, "critical", "output", index, null, { index, scriptPubKey, fingerprint }));
          } else if (code) {
            findings.push(finding(code, "critical", "output", index, null, {
              index,
              scriptPubKey,
              fingerprint: lower(record.decoded.fingerprint),
              path: typeof record.decoded.path === "string" ? record.decoded.path : null,
            }));
          } else if (kind === "exhausted") {
            findings.push(finding("CHANGE_UNVERIFIED", "critical", "output", index, null, {
              index, scriptPubKey, fingerprint, reason: "exhausted", exhausted: true, ...undecodableEvidence,
            }));
          } else {
            findings.push(finding("CHANGE_UNVERIFIED", "warning", "output", index, null, {
              index, scriptPubKey, fingerprint, reason: undecodable ? "undecodable" : "derivation", ...undecodableEvidence,
            }));
          }
        } else {
          findings.push(finding("CHANGE_UNVERIFIED", "warning", "output", index, null, {
            index, scriptPubKey, fingerprint, reason: undecodable ? "undecodable" : "fingerprint-only", ...undecodableEvidence,
          }));
        }
      }
    } else if (scriptMatches) {
      // The script match is the authority when every derivation record
      // decoded; a foreign fingerprint still belongs in the evidence (SA-2).
      if (undecodable) {
        findings.push(finding("CHANGE_UNVERIFIED", "warning", "output", index, null, {
          index, scriptPubKey, fingerprint: null, reason: "undecodable", ...undecodableEvidence,
        }));
      } else {
        findings.push(finding("CHANGE_VERIFIED", "info", "output", index, null, {
          index,
          scriptPubKey,
          fingerprint: null,
          ...foreignEvidence,
        }));
        verified.add(index);
      }
    } else if (undecodable && (fingerprints.length > 0 || scripts.length > 0)) {
      // No readable own-fingerprint record means this output was never
      // checked, even when a foreign record decoded; another output's
      // verification cannot stand in for it.
      findings.push(finding("CHANGE_UNVERIFIED", "warning", "output", index, null, {
        index, scriptPubKey, fingerprint: null, reason: "undecodable", undecodable: true,
      }));
    }
  }
  return { findings, verified, derivedVerified };
};

// The script an input spends, only from a UTXO declaration the inspector
// trusts: a single well-formed PSBT_IN_WITNESS_UTXO, and a single
// PSBT_IN_NON_WITNESS_UTXO only when the inspector filled its prevout, which
// it does only after the embedded transaction's txid matched the input's
// prevout (psbt-wasm decode_pair). A malformed, duplicated, txid-mismatched
// or disagreeing declaration leaves nothing to compare.
const spentOutput = (pairs) => {
  // psbt-wasm/src/lib.rs::sats_json emits canonical decimal strings.
  // Compare those directly, without rounding through a JS number.
  let claim = null;
  for (const [name, key] of [["PSBT_IN_WITNESS_UTXO", "01"], ["PSBT_IN_NON_WITNESS_UTXO", "00"]]) {
    const fields = pairs.filter((pair) => pair.name === name);
    if (!fields.length) continue;
    const [pair] = fields;
    if (fields.length !== 1 || pair.decodeError || pair.key !== key) return null;
    const output = key === "01" ? pair.decoded : pair.decoded?.prevout;
    if (typeof output?.value !== "string" || !/^(?:0|[1-9][0-9]{0,19})$/.test(output.value)
      || typeof output.scriptPubKey !== "string" || !/^(?:[0-9a-fA-F]{2})+$/.test(output.scriptPubKey)) return null;
    const scriptPubKey = lower(output.scriptPubKey);
    if (claim && (claim.scriptPubKey !== scriptPubKey || claim.value !== output.value)) return { conflict: true };
    claim = { scriptPubKey, value: output.value };
  }
  return claim;
};

// Phase G2 — each input against the loaded key (#1676). The same derivation
// callback, per-audit work budget and classification as change outputs:
// every own-fingerprint record on an input must derive exactly the script
// its trusted UTXO spends. A different script is critical; a script form
// the callback cannot check is critical, as on change outputs; anything
// else that keeps an own-claimed input from being checked is a warning, or
// critical once the budget is exhausted. An input no record of the loaded
// key claims is reported as not checked, never as a match.
const computeInputFindings = (doc, wallet) => {
  const findings = [];
  const facts = walletFacts(wallet);
  if (!facts?.deriveScript || facts.fingerprints.length === 0) return findings;
  const { fingerprints } = facts;
  const inputs = doc.tx?.inputs ?? [];
  for (let index = 0; index < inputs.length; index++) {
    const pairs = doc.inputs?.[index] ?? [];
    const derivationPairs = pairs.filter((pair) => pair.name === "PSBT_IN_BIP32_DERIVATION"
      || pair.name === "PSBT_IN_TAP_BIP32_DERIVATION");
    const derivations = derivationPairs.filter((pair) => pair.decoded && !pair.decodeError
      && typeof pair.decoded.fingerprint === "string");
    const undecodable = derivationPairs.some((pair) => pair.decodeError || !pair.decoded
      || typeof pair.decoded.fingerprint !== "string");
    const ownDerivations = derivations.filter((pair) => fingerprints.includes(lower(pair.decoded.fingerprint)));
    const record = ownDerivations[0] ?? null;
    const fingerprint = record ? lower(record.decoded.fingerprint) : null;
    const path = record && typeof record.decoded.path === "string" ? record.decoded.path : null;
    const claim = spentOutput(pairs);
    const scriptPubKey = claim?.scriptPubKey ?? null;
    const base = { index, scriptPubKey, fingerprint, path };
    if (!record) {
      if (undecodable) {
        findings.push(finding("INPUT_UNVERIFIED", "warning", "input", index, null, { ...base, reason: "undecodable" }));
      } else {
        const foreign = derivations[0];
        findings.push(finding("INPUT_NOT_CLAIMED", "info", "input", index, null, {
          index, ...(foreign ? { foreignFingerprint: lower(foreign.decoded.fingerprint) } : {}),
        }));
      }
      continue;
    }
    if (claim?.conflict) {
      findings.push(finding("INPUT_UNVERIFIED", "critical", "input", index, null, { ...base, reason: "utxo_conflict" }));
      continue;
    }
    if (scriptPubKey === null) {
      findings.push(finding("INPUT_UNVERIFIED", "warning", "input", index, null, { ...base, reason: "no_utxo" }));
      continue;
    }
    const result = deriveOwnRecords(ownDerivations, pairs, scriptPubKey, undecodable, facts.deriveScript, INPUT_SCRIPT_FIELDS);
    if (result.kind === "verified") {
      findings.push(finding("INPUT_VERIFIED", "info", "input", index, null, base));
    } else if (result.kind === "mismatch") {
      const { fingerprint, path } = result.record.decoded;
      findings.push(finding("INPUT_NOT_FROM_WALLET", "critical", "input", index, null, {
        ...base, fingerprint: lower(fingerprint), path: typeof path === "string" ? path : null,
      }));
    } else if (result.kind === "exhausted") {
      findings.push(finding("INPUT_UNVERIFIED", "critical", "input", index, null, { ...base, reason: "exhausted" }));
    } else if (result.kind === "unavailable") {
      findings.push(finding("INPUT_UNVERIFIED", "warning", "input", index, null, {
        ...base, reason: undecodable ? "undecodable" : "derivation",
      }));
    } else {
      findings.push(finding("INPUT_UNCHECKED_SCRIPT", "critical", "input", index, null, {
        ...base,
        fingerprint: lower(result.record.decoded.fingerprint),
        path: typeof result.record.decoded.path === "string" ? result.record.decoded.path : null,
        reason: result.kind,
      }));
    }
  }
  return findings;
};

const expectedKeysFor = (doc, index) => {
  const keys = new Set();
  for (const pair of doc.inputs?.[index] ?? []) {
    if (pair.decodeError) continue;
    if (pair.name === "PSBT_IN_BIP32_DERIVATION" && pair.decoded?.pubkey) keys.add(lower(pair.decoded.pubkey));
    if ((pair.name === "PSBT_IN_TAP_BIP32_DERIVATION" || pair.name === "PSBT_IN_TAP_INTERNAL_KEY") && pair.decoded?.xonly) {
      keys.add(lower(pair.decoded.xonly));
    }
    if (pair.name === "PSBT_IN_PARTIAL_SIG") keys.add(lower(pair.key).slice(2));
    if (pair.name === "PSBT_IN_TAP_SCRIPT_SIG") keys.add(lower(pair.key).slice(2, 66));
  }
  return keys;
};

const hasTaprootMaterial = (doc, index) => (doc.inputs?.[index] ?? []).some((pair) => (
  pair.name === "PSBT_IN_TAP_INTERNAL_KEY" || pair.name === "PSBT_IN_TAP_BIP32_DERIVATION"
));

const pubkeyForEvent = (event) => {
  if (event.name === "PSBT_IN_TAP_KEY_SIG") return null;
  if (event.name === "PSBT_IN_TAP_SCRIPT_SIG") {
    return lower(event.pair?.decoded?.xonly ?? lower(event.key).slice(2, 66));
  }
  return lower(event.pair?.decoded?.pubkey ?? lower(event.key).slice(2));
};

// BIP-174 PSBT_IN_PARTIAL_SIG is a DER-encoded ECDSA signature followed by a
// one-byte sighash type. Shape only: no low-S, no minimal encoding, no crypto.
// 0x30 <total> 0x02 <lenR> R 0x02 <lenS> S, R and S 1-33 bytes.
const derSignatureShape = (der) => {
  if (der.length < 16 || der.length % 2 !== 0) return false;
  if (der.slice(0, 2) !== "30") return false;
  const total = parseInt(der.slice(2, 4), 16);
  if (total !== der.length / 2 - 2) return false;
  let pos = 4;
  for (let part = 0; part < 2; part++) {
    if (der.slice(pos, pos + 2) !== "02") return false;
    const length = parseInt(der.slice(pos + 2, pos + 4), 16);
    if (!(length >= 1 && length <= 33)) return false;
    pos += 4;
    if (pos + length * 2 > der.length) return false;
    pos += length * 2;
  }
  return pos === der.length;
};

const parseAppendedSighash = (event) => {
  const pair = event.pair;
  if (!pair || pair.decodeError || !pair.decoded) return { malformed: true, decodeError: pair?.decodeError };
  const value = lower(event.value);
  if (!/^[0-9a-f]*$/.test(value) || value.length % 2 !== 0) return { malformed: true };
  const bytes = value.length / 2;
  if (event.name === "PSBT_IN_PARTIAL_SIG") {
    if (bytes < 9 || bytes > 73) return { malformed: true };
    if (!derSignatureShape(value.slice(0, -2))) return { malformed: true };
    return { appended: parseInt(value.slice(-2), 16), tap: false };
  }
  if (event.name === "PSBT_IN_TAP_KEY_SIG" || event.name === "PSBT_IN_TAP_SCRIPT_SIG") {
    if (bytes === 64) return { appended: 0, tap: true };
    if (bytes === 65) {
      const appended = parseInt(value.slice(-2), 16);
      if (appended === 0x00) return { malformed: true };
      return { appended, tap: true };
    }
    return { malformed: true };
  }
  return { malformed: true };
};

export function auditSigner(beforeDoc, afterDoc, options = {}) {
  const findings = [];

  for (const [side, doc] of [["before", beforeDoc], ["after", afterDoc]]) {
    if (!structurallyComplete(doc)) {
      findings.push(finding("DOC_UNDECODABLE", "critical", null, null, null, { side, reason: "malformed_document" }));
      return { verdict: "fail", equal: false, checks: unknownChecks(), findings, stats: null, diff: null };
    }
  }

  for (const [side, doc] of [["before", beforeDoc], ["after", afterDoc]]) {
    if (doc.rustBitcoinError) {
      findings.push(finding("DOC_UNDECODABLE", "critical", null, null, null, { side, reason: "rust_bitcoin_error" }));
    }
    if (doc.txSanityError) {
      findings.push(finding("DOC_UNDECODABLE", "critical", null, null, null, { side, reason: "tx_sanity_error" }));
    }
    if (doc.sanitize?.duplicateKeys?.state === "problem") {
      findings.push(finding("DOC_UNDECODABLE", "critical", null, null, null, { side, reason: "duplicate_keys" }));
    }
  }

  const reorderedInputs = detectReorder(
    beforeDoc.tx.inputs,
    afterDoc.tx.inputs,
    (input) => JSON.stringify([input.txid, input.vout, input.scriptSig, input.sequence]),
  );
  const reorderedOutputs = detectReorder(
    beforeDoc.tx.outputs,
    afterDoc.tx.outputs,
    (output) => JSON.stringify([output.value, output.scriptPubKey]),
  );
  if (reorderedInputs) {
    findings.push(finding("TX_REORDERED", "critical", "transaction", null, null, { dimension: "inputs", order: reorderedInputs.order }));
  }
  if (reorderedOutputs) {
    findings.push(finding("TX_REORDERED", "critical", "transaction", null, null, { dimension: "outputs", order: reorderedOutputs.order }));
  }
  // Identity matching: a reorder is only an artifact when each map follows its
  // outpoint (inputs) or its scriptPubKey+amount (outputs). Pairing by identity
  // and diffing the aligned maps reports every real change on an input or
  // output that is still present exactly as it would be without the reorder.
  // Duplicate identities cannot be paired unambiguously, so they fail closed.
  const inputIdentity = (input) => `${lower(input.txid)}:${input.vout}`;
  const outputIdentity = (output) => `${lower(output.scriptPubKey)}:${output.value}`;
  const hasDuplicateIdentity = (items, identityOf) => {
    const seen = new Set();
    for (const item of items) {
      const key = identityOf(item);
      if (seen.has(key)) return true;
      seen.add(key);
    }
    return false;
  };
  const ambiguousInputs = Boolean(reorderedInputs) && hasDuplicateIdentity(beforeDoc.tx.inputs, inputIdentity);
  const ambiguousOutputs = Boolean(reorderedOutputs) && hasDuplicateIdentity(beforeDoc.tx.outputs, outputIdentity);
  if (ambiguousInputs) {
    findings.push(finding("TX_INPUT_CHANGED", "critical", "input", null, null, { kind: "unpaired", reason: "ambiguous_identity", dimension: "inputs" }));
  }
  if (ambiguousOutputs) {
    findings.push(finding("TX_OUTPUT_CHANGED", "critical", "output", null, null, { kind: "unpaired", reason: "ambiguous_identity", dimension: "outputs" }));
  }
  const inputOrder = reorderedInputs && !ambiguousInputs ? reorderedInputs.order : null;
  const outputOrder = reorderedOutputs && !ambiguousOutputs ? reorderedOutputs.order : null;
  const beforeView = (inputOrder || outputOrder)
    ? {
      ...beforeDoc,
      tx: {
        ...beforeDoc.tx,
        inputs: inputOrder ? inputOrder.map((index) => beforeDoc.tx.inputs[index]) : beforeDoc.tx.inputs,
        outputs: outputOrder ? outputOrder.map((index) => beforeDoc.tx.outputs[index]) : beforeDoc.tx.outputs,
      },
      inputs: inputOrder ? inputOrder.map((index) => beforeDoc.inputs[index]) : beforeDoc.inputs,
      outputs: outputOrder ? outputOrder.map((index) => beforeDoc.outputs[index]) : beforeDoc.outputs,
    }
    : beforeDoc;
  const diff = comparePsbtDocs(beforeView, afterDoc);
  const activeChanges = diff.changes.filter((change) => {
    if (ambiguousInputs && (change.scope === "input" || change.scope === "input-map")) return false;
    if (ambiguousOutputs && (change.scope === "output" || change.scope === "output-map")) return false;
    return true;
  });

  const changeResult = computeChangeFindings(afterDoc, options.wallet, beforeDoc);
  const verifiedChangeOutputs = changeResult.verified;
  const derivationVerifiedChangeOutputs = changeResult.derivedVerified;

  // Pre-pass: pubkeys of every new signature, so the enrichment allowlist can
  // be decided while the phase-C walk keeps its emission order. Key-path
  // signatures take their x-only keys from the same input of the sent PSBT.
  const newSigPubkeys = new Map();
  const newTaprootSigInputs = new Set();
  for (const change of activeChanges) {
    if (change.scope !== "input-map" || change.kind !== "added" || !SIG_FIELDS.has(change.name)) continue;
    const index = change.index;
    if (!newSigPubkeys.has(index)) newSigPubkeys.set(index, new Set());
    const set = newSigPubkeys.get(index);
    if (change.name === "PSBT_IN_TAP_KEY_SIG") {
      newTaprootSigInputs.add(index);
      for (const pair of beforeView.inputs?.[index] ?? []) {
        if (pair.decodeError) continue;
        if ((pair.name === "PSBT_IN_TAP_INTERNAL_KEY" || pair.name === "PSBT_IN_TAP_BIP32_DERIVATION") && pair.decoded?.xonly) {
          set.add(lower(pair.decoded.xonly));
        }
      }
    } else {
      if (change.name === "PSBT_IN_TAP_SCRIPT_SIG") newTaprootSigInputs.add(index);
      const pair = pairForChange(afterDoc, change, "after");
      const pubkey = change.name === "PSBT_IN_TAP_SCRIPT_SIG"
        ? lower(pair?.decoded?.xonly ?? lower(change.key).slice(2, 66))
        : lower(pair?.decoded?.pubkey ?? lower(change.key).slice(2));
      if (pubkey) set.add(pubkey);
    }
  }

  // Pre-pass: finalization candidates and the removals they may explain.
  const beforeHasFinal = (index) => (beforeView.inputs?.[index] ?? []).some((pair) => FINAL_FIELDS.has(pair.name));
  const finalizationCandidates = new Set();
  const addedFinalFieldsByInput = new Map();
  const removedFieldsByInput = new Map();
  for (const change of activeChanges) {
    if (change.scope !== "input-map") continue;
    if (change.kind === "removed") {
      if (!removedFieldsByInput.has(change.index)) removedFieldsByInput.set(change.index, []);
      removedFieldsByInput.get(change.index).push(change.name);
    }
    if (change.kind === "added" && FINAL_FIELDS.has(change.name) && !beforeHasFinal(change.index)) {
      finalizationCandidates.add(change.index);
      if (!addedFinalFieldsByInput.has(change.index)) addedFinalFieldsByInput.set(change.index, []);
      addedFinalFieldsByInput.get(change.index).push({ name: change.name, key: change.key });
    }
  }

  const newSigEvents = [];
  const finalizationEmitted = new Set();
  const weakAsRequested = { value: false };
  const declaredInvalidEmitted = new Set();
  const declaredUndefinedEmitted = new Set();

  const emitDeclaredUndefined = (index, value) => {
    if (declaredUndefinedEmitted.has(index)) return;
    declaredUndefinedEmitted.add(index);
    findings.push(finding("SIGHASH_UNDEFINED", "critical", "input-map", index, null, { index, source: "declared", value }));
  };

  const emitFinalization = (index) => {
    if (finalizationEmitted.has(index)) return;
    finalizationEmitted.add(index);
    const removedFields = removedFieldsByInput.get(index) ?? [];
    const finalFieldEntries = addedFinalFieldsByInput.get(index) ?? [];
    const finalFields = finalFieldEntries.map((field) => field.name);
    const entries = (options.verification?.signatures ?? []).filter((entry) => entry.index === index && FINAL_FIELDS.has(entry.name));
    const covered = finalFieldEntries.every((field) => entries.some((entry) => entry.name === field.name
      && typeof entry.key === "string"
      && lower(entry.key) === lower(field.key)));
    const verified = covered && entries.length > 0 && entries.every((entry) => entry.valid === true);
    if (verified) {
      findings.push(finding("FINALIZED", "info", "input-map", index, null, { index, finalFields, removedFields, signatures: entries.length }));
      return;
    }
    let reason = "no_signatures";
    if (entries.some((entry) => entry.valid === false)) reason = "signature_invalid";
    else if (entries.some((entry) => entry.valid === null)) reason = "unverified";
    findings.push(finding("FINALIZATION_INVALID", "critical", "input-map", index, null, { index, reason, removedFields }));
  };

  const isEnrichment = (change, afterPair) => {
    if (change.name === "PSBT_GLOBAL_XPUB") return true;
    if (change.scope === "input-map") {
      if (change.name === "PSBT_IN_BIP32_DERIVATION" || change.name === "PSBT_IN_TAP_BIP32_DERIVATION") {
        const pubkey = lower(afterPair?.decoded?.pubkey ?? afterPair?.decoded?.xonly ?? "");
        return newSigPubkeys.get(change.index)?.has(pubkey) ?? false;
      }
      if (change.name === "PSBT_IN_TAP_INTERNAL_KEY") {
        const pubkey = lower(afterPair?.decoded?.xonly ?? afterPair?.value);
        return newTaprootSigInputs.has(change.index) &&
          !afterPair?.decodeError &&
          (newSigPubkeys.get(change.index)?.has(pubkey) ?? false);
      }
    }
    if (change.scope === "output-map") {
      if (change.name === "PSBT_OUT_BIP32_DERIVATION" || change.name === "PSBT_OUT_TAP_BIP32_DERIVATION") {
        if (!verifiedChangeOutputs.has(change.index)) return false;
        const facts = walletFacts(options.wallet);
        if (!facts) return false;
        const fingerprint = lower(afterPair?.decoded?.fingerprint);
        const scriptPubKey = lower(afterDoc.tx?.outputs?.[change.index]?.scriptPubKey);
        if (facts.fingerprints.length > 0) return facts.fingerprints.includes(fingerprint);
        return facts.scripts.length > 0 && facts.scripts.includes(scriptPubKey);
      }
      if (change.name === "PSBT_OUT_TAP_INTERNAL_KEY") {
        if (!derivationVerifiedChangeOutputs.has(change.index) || afterPair?.decodeError) return false;
        const scriptPubKey = lower(afterDoc.tx?.outputs?.[change.index]?.scriptPubKey);
        if (!/^5120[0-9a-f]{64}$/.test(scriptPubKey)) return false;
        const facts = walletFacts(options.wallet);
        if (!facts) return false;
        const xonly = lower(afterPair?.decoded?.xonly ?? afterPair?.value);
        if (!/^[0-9a-f]{64}$/.test(xonly)) return false;
        const derivation = (afterDoc.outputs?.[change.index] ?? []).find((pair) => (
          pair.name === "PSBT_OUT_BIP32_DERIVATION" || pair.name === "PSBT_OUT_TAP_BIP32_DERIVATION"
        ) && pair.decoded && !pair.decodeError
          && typeof pair.decoded.fingerprint === "string"
          && facts.fingerprints.includes(lower(pair.decoded.fingerprint)));
        return derivation?.name === "PSBT_OUT_TAP_BIP32_DERIVATION"
          && lower(derivation.decoded.xonly) === xonly;
      }
    }
    return false;
  };

  for (const change of activeChanges) {
    const { scope, index, name, kind } = change;

    if (change.category === "transaction") {
      let code = null;
      if (scope === "transaction") {
        if (change.field === "version") code = "TX_VERSION_CHANGED";
        else if (change.field === "locktime") code = "TX_LOCKTIME_CHANGED";
      } else if (scope === "input") {
        code = "TX_INPUT_CHANGED";
      } else if (scope === "output") {
        code = "TX_OUTPUT_CHANGED";
      }
      if (code) {
        findings.push(finding(code, "critical", scope, index, change.field ?? null, {
          index: index ?? undefined,
          field: change.field ?? undefined,
          kind,
          before: change.before,
          after: change.after,
        }));
      }
      continue;
    }

    if (scope === "input-map" && UTXO_FIELDS.has(name)) {
      const beforePair = pairForChange(beforeView, change, "before");
      const afterPair = pairForChange(afterDoc, change, "after");
      const beforeValues = utxoValues(beforePair);
      const afterValues = utxoValues(afterPair);
      findings.push(finding("UTXO_DECLARATION_CHANGED", "critical", "input-map", index, null, {
        index,
        name,
        kind,
        ...(beforeValues.value !== undefined ? { beforeValue: beforeValues.value } : {}),
        ...(afterValues.value !== undefined ? { afterValue: afterValues.value } : {}),
        ...(beforeValues.scriptPubKey !== undefined ? { beforeScriptPubKey: beforeValues.scriptPubKey } : {}),
        ...(afterValues.scriptPubKey !== undefined ? { afterScriptPubKey: afterValues.scriptPubKey } : {}),
      }));
      continue;
    }

    if (name === "PSBT_IN_SIGHASH_TYPE") {
      if (kind === "added") {
        const value = parseLittleEndian32(change.after);
        const tap = taprootish(beforeView, index);
        if (value === null || !definedSighash(value, tap)) {
          emitDeclaredUndefined(index, value);
        } else if (fullCommitment(value, tap)) {
          findings.push(finding("SIGHASH_DECLARATION_ADDED", "info", "input-map", index, null, { index, value }));
        } else if (weakSighash(value)) {
          const originalDeclared = declaredSighash(beforeView, index);
          const severity = originalDeclared === value ? "warning" : "critical";
          findings.push(finding("SIGHASH_DECLARATION_ADDED", severity, "input-map", index, null, { index, value }));
        }
      } else if (kind === "changed") {
        findings.push(finding("SIGHASH_DECLARATION_CHANGED", "critical", "input-map", index, null, {
          index,
          before: change.before,
          after: change.after,
        }));
      } else if (kind === "removed") {
        if (finalizationCandidates.has(index) && FINALIZER_CLEARABLE_TYPES.has(keyType(change.key))) continue;
        findings.push(finding("SIGHASH_DECLARATION_CHANGED", "critical", "input-map", index, null, {
          index,
          before: change.before,
        }));
      }
      continue;
    }

    if (FINAL_FIELDS.has(name)) {
      if (kind === "added" && !beforeHasFinal(index)) {
        emitFinalization(index);
      } else if (kind === "added" || kind === "changed") {
        findings.push(finding("SIGNATURE_CHANGED", "critical", "input-map", index, null, { index, name }));
      } else if (kind === "removed") {
        findings.push(finding("SIGNATURE_REMOVED", "critical", "input-map", index, null, { index, name }));
      }
      continue;
    }

    if (SIG_FIELDS.has(name)) {
      if (kind === "added") {
        newSigEvents.push({
          index,
          name,
          key: change.key,
          value: change.after,
          pair: pairForChange(afterDoc, change, "after"),
        });
      } else if (kind === "changed") {
        findings.push(finding("SIGNATURE_CHANGED", "critical", "input-map", index, null, { index, name }));
      } else if (kind === "removed") {
        if (finalizationCandidates.has(index) && FINALIZER_CLEARABLE_TYPES.has(keyType(change.key))) continue;
        findings.push(finding("SIGNATURE_REMOVED", "critical", "input-map", index, null, { index, name }));
      }
      continue;
    }

    if (MUSIG2_FIELDS.has(name)) {
      if (kind === "added") {
        findings.push(finding("MUSIG2_MATERIAL_ADDED", "warning", "input-map", index, null, { index, name }));
      } else if (kind === "changed") {
        findings.push(finding("SIGNATURE_CHANGED", "critical", "input-map", index, null, { index, name }));
      } else if (kind === "removed") {
        if (finalizationCandidates.has(index) && FINALIZER_CLEARABLE_TYPES.has(keyType(change.key))) continue;
        findings.push(finding("SIGNATURE_REMOVED", "critical", "input-map", index, null, { index, name }));
      }
      continue;
    }

    if (DERIVATION_FIELDS.has(name) && kind === "changed") {
      const beforePair = pairForChange(beforeView, change, "before");
      const afterPair = pairForChange(afterDoc, change, "after");
      if (beforePair?.decoded && afterPair?.decoded && !beforePair.decodeError && !afterPair.decodeError) {
        const fingerprintBefore = lower(beforePair.decoded.fingerprint);
        const fingerprintAfter = lower(afterPair.decoded.fingerprint);
        const pathBefore = beforePair.decoded.path;
        const pathAfter = afterPair.decoded.path;
        if (fingerprintBefore !== fingerprintAfter || pathBefore !== pathAfter) {
          const pubkey = lower(beforePair.decoded.pubkey ?? beforePair.decoded.xonly ?? afterPair.decoded.pubkey ?? afterPair.decoded.xonly ?? "");
          findings.push(finding("FINGERPRINT_MISMATCH", "critical", scope, index, null, {
            scope,
            index,
            name,
            pubkey,
            ...(fingerprintBefore !== fingerprintAfter ? { fingerprintBefore, fingerprintAfter } : {}),
            ...(pathBefore !== pathAfter ? { pathBefore, pathAfter } : {}),
          }));
          continue;
        }
      }
    }

    if (scope === "input-map" && kind === "removed"
      && finalizationCandidates.has(index)
      && FINALIZER_CLEARABLE_TYPES.has(keyType(change.key))
      && !UTXO_FIELDS.has(name)
      && !FINAL_FIELDS.has(name)
      && !PROPRIETARY.has(name)
      && name !== null) {
      continue;
    }

    if (scope === "input-map" && kind === "removed") {
      findings.push(finding("FIELD_REMOVED", "critical", "input-map", index, null, { index, key: change.key, name }));
      continue;
    }

    if (kind === "added") {
      const afterPair = pairForChange(afterDoc, change, "after");
      if (isEnrichment(change, afterPair)) {
        findings.push(finding("METADATA_ENRICHMENT", "info", scope, index, null, { scope, index, key: change.key, name }));
      } else {
        findings.push(finding("METADATA_ADDED", "warning", scope, index, null, { scope, index, key: change.key, name }));
      }
    } else if (kind === "changed") {
      const severity = PROPRIETARY.has(name) || name === null ? "warning" : "critical";
      findings.push(finding("METADATA_CHANGED", severity, scope, index, null, {
        scope,
        index,
        key: change.key,
        name,
        before: change.before,
        after: change.after,
      }));
    } else if (kind === "removed") {
      findings.push(finding("METADATA_REMOVED", "critical", scope, index, null, { scope, index, key: change.key, name }));
    }
  }

  // Phase D — signer identity of new signatures.
  const unknownPubkeysByInput = new Map();
  for (const event of newSigEvents) {
    const pubkey = pubkeyForEvent(event);
    if (event.name === "PSBT_IN_TAP_KEY_SIG") {
      if (!hasTaprootMaterial(beforeView, event.index)) {
        if (!unknownPubkeysByInput.has(event.index)) unknownPubkeysByInput.set(event.index, []);
        unknownPubkeysByInput.get(event.index).push(pubkey);
        continue;
      }
      const added = finding("SIGNATURE_ADDED", "info", "input-map", event.index, null, {
        index: event.index,
        name: event.name,
        pubkey,
        sighashAppended: null,
      });
      findings.push(added);
      event.identityFinding = added;
      continue;
    }
    const expected = expectedKeysFor(beforeView, event.index);
    if (expected.size === 0) {
      if (!unknownPubkeysByInput.has(event.index)) unknownPubkeysByInput.set(event.index, []);
      unknownPubkeysByInput.get(event.index).push(pubkey);
      continue;
    }
    if (!expected.has(pubkey)) {
      findings.push(finding("UNEXPECTED_SIGNER", "critical", "input-map", event.index, null, {
        index: event.index,
        name: event.name,
        pubkey,
        expectedKeys: [...expected],
      }));
      continue;
    }
    const added = finding("SIGNATURE_ADDED", "info", "input-map", event.index, null, {
      index: event.index,
      name: event.name,
      pubkey,
      sighashAppended: null,
    });
    findings.push(added);
    event.identityFinding = added;
  }
  for (const [index, pubkeys] of unknownPubkeysByInput) {
    findings.push(finding("SIGNER_UNKNOWN", "critical", "input-map", index, null, { index, pubkeys }));
  }

  // Phase E — sighash evaluation of new signatures.
  for (const event of newSigEvents) {
    const parsed = parseAppendedSighash(event);
    // A Taproot signature field only exists for a P2TR spent output; on a
    // known non-P2TR input the field itself is malformed, whatever its length
    // (SA-4). An unknown spent output is left to verification, which fails
    // closed with SIGNATURE_UNVERIFIED.
    if (parsed.malformed || (parsed.tap && spentScriptPubKey(beforeView, event.index) !== null && !taprootish(beforeView, event.index))) {
      findings.push(finding("SIGNATURE_MALFORMED", "critical", "input-map", event.index, null, {
        index: event.index,
        name: event.name,
        ...(parsed.decodeError ? { decodeError: parsed.decodeError } : {}),
      }));
      event.malformed = true;
      continue;
    }
    const appended = parsed.appended;
    const tap = parsed.tap;
    if (event.identityFinding) event.identityFinding.evidence.sighashAppended = appended;

    if (!definedSighash(appended, tap)) {
      findings.push(finding("SIGHASH_UNDEFINED", "critical", "input-map", event.index, null, {
        index: event.index,
        source: "appended",
        value: appended,
      }));
      continue;
    }

    const beforePolicy = declaredPolicy(beforeView, event.index);
    let expected = null;
    if (beforePolicy.invalid) {
      if (!declaredInvalidEmitted.has(event.index)) {
        declaredInvalidEmitted.add(event.index);
        findings.push(finding("SIGHASH_DECLARATION_INVALID", "warning", "input-map", event.index, null, { index: event.index }));
      }
    } else {
      expected = beforePolicy.value;
    }

    const afterPolicy = declaredPolicy(afterDoc, event.index, beforeView);
    if (afterPolicy.invalid && afterPolicy.value !== null) {
      emitDeclaredUndefined(event.index, afterPolicy.value);
    }

    const equivalent = (a, b) => a === b || (tap && ((a === 0x00 && b === 0x01) || (a === 0x01 && b === 0x00)));
    if (expected !== null && !equivalent(appended, expected)) {
      findings.push(finding("SIGHASH_MISMATCH", "critical", "input-map", event.index, null, {
        index: event.index,
        name: event.name,
        pubkey: pubkeyForEvent(event),
        appended,
        declared: expected,
        source: "original",
      }));
    } else if (afterPolicy.value !== null && !equivalent(appended, afterPolicy.value)) {
      findings.push(finding("SIGHASH_MISMATCH", "critical", "input-map", event.index, null, {
        index: event.index,
        name: event.name,
        pubkey: pubkeyForEvent(event),
        appended,
        declared: afterPolicy.value,
        source: "returned",
      }));
    }

    if (weakSighash(appended) && appended !== expected) {
      findings.push(finding("SIGHASH_WEAK", "critical", "input-map", event.index, null, {
        index: event.index,
        name: event.name,
        pubkey: pubkeyForEvent(event),
        appended,
      }));
    } else if (weakSighash(appended) && appended === expected) {
      weakAsRequested.value = true;
    }
  }

  // Phase F — signature verification (fail closed). Each entry names the
  // exact PSBT key it verified; an entry without a key never matches, so the
  // signature stays unverified.
  const verificationEntries = (options.verification?.signatures ?? []).map((entry) => ({ entry, used: false }));
  for (const event of newSigEvents) {
    if (event.malformed) continue;
    const pubkey = pubkeyForEvent(event);
    const verification = options.verification;
    if (!verification) {
      findings.push(finding("SIGNATURE_UNVERIFIED", "critical", "input-map", event.index, null, {
        index: event.index,
        name: event.name,
        pubkey,
        reason: "verification_unavailable",
      }));
      continue;
    }
    const match = verificationEntries.find((candidate) => !candidate.used
      && candidate.entry.index === event.index
      && candidate.entry.name === event.name
      && typeof candidate.entry.key === "string"
      && lower(candidate.entry.key) === lower(event.key));
    if (match) match.used = true;
    const entry = match?.entry;
    if (!entry || entry.valid !== true) {
      if (entry && entry.valid === false) {
        findings.push(finding("SIGNATURE_INVALID", "critical", "input-map", event.index, null, {
          index: event.index,
          name: event.name,
          pubkey,
        }));
      } else {
        findings.push(finding("SIGNATURE_UNVERIFIED", "critical", "input-map", event.index, null, {
          index: event.index,
          name: event.name,
          pubkey,
          reason: verification.complete === false ? "budget_exhausted" : "not_checked",
        }));
      }
    }
  }

  // Phase G — change / wallet verification.
  for (const item of changeResult.findings) findings.push(item);
  // Phase G2 — inputs, only when the caller asks. It runs after the change
  // check on the same wallet, so both share one per-audit work budget.
  const inputFindings = options.checkInputs === true ? computeInputFindings(afterDoc, options.wallet) : [];
  for (const item of inputFindings) findings.push(item);

  // Phase H — origin consistency.
  const origin = afterDoc.sanitize?.xpubDerivesChild;
  if (origin?.state === "problem") {
    for (const item of origin.findings ?? []) {
      findings.push(finding("ORIGIN_INCONSISTENT", "warning", item.scope ?? null, item.index ?? null, item.name ?? null, {
        scope: item.scope,
        index: item.index,
        name: item.name,
        fingerprint: item.fingerprint,
        reason: item.reason,
      }));
    }
  }

  // Phase I — nonce.
  const nonceStatus = options.nonce?.status;
  if (nonceStatus === "reuse") findings.push(finding("NONCE_REUSE", "critical", null, null, null, {}));
  else if (nonceStatus === "cross-key") findings.push(finding("NONCE_CROSS_KEY", "critical", null, null, null, {}));
  else if (nonceStatus === "possible") findings.push(finding("NONCE_REUSE_POSSIBLE", "warning", null, null, null, {}));
  else if (nonceStatus === "incomplete") findings.push(finding("NONCE_COVERAGE_INCOMPLETE", "warning", null, null, null, {}));

  // Phase J — anti-exfil.
  if (options.antiExfil?.status === "failed") {
    findings.push(finding("ANTIEXFIL_FAILED", "critical", null, null, null, { signer: options.antiExfil.signer ?? null }));
  }

  const has = (code, severity) => findings.some((f) => f.code === code && (severity === undefined || f.severity === severity));

  const transactionBody = has("TX_REORDERED")
    ? "reordered"
    : findings.some((f) => f.code.startsWith("TX_") && f.code !== "TX_REORDERED")
      ? "changed"
      : "unchanged";
  const utxoDeclarations = has("UTXO_DECLARATION_CHANGED") ? "changed" : "unchanged";

  let signatures = "none_added";
  if (has("SIGNATURE_CHANGED") || has("SIGNATURE_REMOVED")) signatures = "removed_or_changed";
  else if (has("SIGNATURE_INVALID")) signatures = "invalid";
  else if (has("SIGNATURE_UNVERIFIED") || has("SIGNATURE_MALFORMED")) signatures = "unverified";
  else if (has("FINALIZATION_INVALID")) {
    const invalidFinal = findings.some((f) => f.code === "FINALIZATION_INVALID" && f.evidence?.reason === "signature_invalid");
    signatures = invalidFinal ? "invalid" : "unverified";
  }
  else if (newSigEvents.length > 0 || has("FINALIZED")) signatures = "valid";

  let sighashPolicy = "none";
  if (has("SIGHASH_UNDEFINED")) sighashPolicy = "undefined";
  else if (has("SIGHASH_MISMATCH")) sighashPolicy = "mismatch";
  else if (has("SIGHASH_WEAK")) sighashPolicy = "weak";
  else if (has("SIGHASH_DECLARATION_CHANGED")) sighashPolicy = "mismatch";
  else if (has("SIGHASH_DECLARATION_ADDED", "critical")) sighashPolicy = "weak";
  else if (weakAsRequested.value) sighashPolicy = "weak_as_requested";
  else if (newSigEvents.some((event) => !event.malformed)) sighashPolicy = "full_commitment";

  let signerKeys = "no_new_signatures";
  if (has("UNEXPECTED_SIGNER")) signerKeys = "unexpected";
  else if (has("SIGNER_UNKNOWN")) signerKeys = "unknown";
  else if (has("SIGNATURE_ADDED")) signerKeys = "match";

  let metadata = "unchanged";
  if (findings.some((f) => f.code === "METADATA_CHANGED" || f.code === "METADATA_REMOVED" || f.code === "FINGERPRINT_MISMATCH" || f.code === "FIELD_REMOVED")) {
    metadata = "mutated";
  } else if (has("METADATA_ADDED") || has("METADATA_ENRICHMENT")) {
    metadata = "additions";
  }

  let nonceReuse = "not_checked";
  if (nonceStatus === "clean") nonceReuse = "none_found";
  else if (nonceStatus === "reuse") nonceReuse = "reuse";
  else if (nonceStatus === "cross-key") nonceReuse = "cross_key";
  else if (nonceStatus === "possible") nonceReuse = "possible";
  else if (nonceStatus === "incomplete") nonceReuse = "incomplete";

  let antiExfil = "not_available";
  if (options.antiExfil?.status === "verified") antiExfil = "verified";
  else if (options.antiExfil?.status === "failed") antiExfil = "failed";

  let changeOutputs = "not_checked";
  if (has("CHANGE_NOT_FROM_WALLET")) changeOutputs = "not_from_wallet";
  else if (has("CHANGE_TAPROOT_TREE") || has("CHANGE_UNCHECKED_SCRIPT") || has("CHANGE_SCRIPT_UNMATCHED") || has("CHANGE_SCRIPT_MISSING")) changeOutputs = "others_may_spend";
  else if (has("CHANGE_UNUSUAL_PATH")) changeOutputs = "unverified";
  else if (has("CHANGE_UNVERIFIED")) changeOutputs = "unverified";
  else if (has("CHANGE_VERIFIED")) changeOutputs = "verified";
  else if (walletFacts(options.wallet)) changeOutputs = "none_presented";

  // Verified only when every input was checked and matched; an input the
  // loaded key does not claim keeps the row from reading as a pass.
  let walletInputs = "not_checked";
  if (has("INPUT_NOT_FROM_WALLET")) walletInputs = "not_from_wallet";
  else if (has("INPUT_UNCHECKED_SCRIPT")) walletInputs = "unchecked_script";
  else if (has("INPUT_UNVERIFIED")) walletInputs = "unverified";
  else if (has("INPUT_VERIFIED")) walletInputs = has("INPUT_NOT_CLAIMED") ? "partly_checked" : "verified";
  else if (has("INPUT_NOT_CLAIMED")) walletInputs = "none_claimed";

  const verdict = findings.some((f) => f.severity === "critical") ? "fail" : "pass";
  const stats = {
    inputs: afterDoc.tx.inputs.length,
    outputs: afterDoc.tx.outputs.length,
    newSignatures: newSigEvents.length,
    feeBefore: beforeDoc.fee?.known ? numeric(beforeDoc.fee.sats) : null,
    feeAfter: afterDoc.fee?.known ? numeric(afterDoc.fee.sats) : null,
  };

  return {
    verdict,
    equal: diff.equal && !reorderedInputs && !reorderedOutputs,
    checks: {
      transactionBody,
      utxoDeclarations,
      signatures,
      sighashPolicy,
      signerKeys,
      metadata,
      nonceReuse,
      antiExfil,
      changeOutputs,
      walletInputs,
    },
    findings,
    stats,
    diff,
  };
}
