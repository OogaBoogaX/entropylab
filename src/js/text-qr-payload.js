// Public-text QR payloads. Pure: no DOM, no user-facing strings, status
// codes only. A value is returned only for public text of the accepted kind.
// A private key or seed is refused, and the refusal carries no text.
import { createUrCollector } from "./ur-fountain.js";
import { hodlCborBstrRead, watchOnlyTextHasPrivateKey } from "./psbt-ur.js";
import { parseQuery, parseRecipientLine } from "./bip321.js";
import { base58checkDecode } from "./base58.js";

export const TEXT_SCAN_KINDS = Object.freeze(["lightning", "sp", "payment-code", "descriptor", "xpub", "address", "bitcoin-uri"]);
export const TEXT_SCAN_MAX_CHARS = 16384;

const NUMS_POINT = "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0";
const PHRASE_COUNTS = new Set([12, 15, 18, 21, 24]);
const STANDARD_DIGITS = new Set([48, 60, 72, 84, 96]);
const COMPACT_HEX = new Set([32, 40, 48, 56, 64]);
const COMPACT_BYTES = new Set([16, 20, 24, 28, 32]);

// 12, 15, 18, 21 or 24 letter-words, in any script, are a seed phrase.
// Japanese BIP39 separates words with an ideographic space (U+3000).
const isSeedPhrase = (text) => {
  const words = text.trim().split(/[\s　]+/u);
  if (!PHRASE_COUNTS.has(words.length)) return false;
  for (const word of words) if (!/^\p{L}+$/u.test(word)) return false;
  return true;
};

const refuse = (status) => ({ status });

// Standard SeedQR: four digits per word, each index 0–2047.
export const isStandardSeedQr = (text) => {
  if (!STANDARD_DIGITS.has(text.length) || !/^\d+$/.test(text)) return false;
  for (let i = 0; i < text.length; i += 4) {
    if (Number(text.slice(i, i + 4)) > 2047) return false;
  }
  return true;
};

// Compact SeedQR: entropy as hex (12–24 words), or the byte-mode payload when
// it survived UTF-8 decoding and is not printable text. The NUMS point is the
// one 64-hex value that is not a key.
const isCompactSeedQr = (text) => {
  if (/^[0-9a-fA-F]+$/.test(text) && COMPACT_HEX.has(text.length)) return text.toLowerCase() !== NUMS_POINT;
  if (!COMPACT_BYTES.has(text.length)) return false;
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if (code < 0x20 || code > 0x7e) return true;
  }
  return false;
};

const hasScannedSecret = (text) => watchOnlyTextHasPrivateKey(text) || isSeedPhrase(text) || isStandardSeedQr(text) || isCompactSeedQr(text);

const MINI_PRIVATE_KEY = /^S[1-9A-HJ-NP-Za-km-z]{21}$|^S[1-9A-HJ-NP-Za-km-z]{29}$/;
const BIP38_PRIVATE_KEY = /^6P[1-9A-HJ-NP-Za-km-z]{56}$/;

// These key forms are not address payloads, so the address classifier alone
// does not recognize them as private material.
const hasPrivateKeyToken = (text) => {
  for (const token of text.trim().split(/\s+/)) {
    if (MINI_PRIVATE_KEY.test(token) || BIP38_PRIVATE_KEY.test(token)) return true;
  }
  return false;
};

const isShare = (value) => {
  const trimmed = value.trim();
  if (/^ms1[02-9ac-hj-np-z]{45,}$/i.test(trimmed)) return true;
  const words = trimmed.split(/[\s　]+/u);
  if (words.length !== 20 && words.length !== 33) return false;
  for (const word of words) if (!/^\p{L}+$/u.test(word)) return false;
  return true;
};

const hasLongLetterPhrase = (value) => {
  const words = value.trim().split(/[\s　]+/u);
  if (words.length < 12) return false;
  for (const word of words) if (!/^\p{L}+$/u.test(word)) return false;
  return true;
};

const screenPiece = (value) => hasScannedSecret(value) || hasPrivateKeyToken(value) || isShare(value) || hasLongLetterPhrase(value);

const screenAddressQueryPieces = (text) => {
  let malformed = false;
  for (const piece of text.split(/[?&=#]/)) {
    if (screenPiece(piece) || screenPiece(piece.replace(/\+/g, " "))) return refuse("private-key");
    let decoded;
    try {
      decoded = decodeURIComponent(piece);
    } catch {
      malformed = true;
      continue;
    }
    if (screenPiece(decoded) || screenPiece(decoded.replace(/\+/g, " "))) return refuse("private-key");
  }
  return malformed ? refuse("wrong-kind") : { status: "ok" };
};
// Whole-piece key scans can also see a bare hex key inside a URL. Hide only
// pure 32/64-hex path segments there; the path screen below still checks
// phrases, WIFs, extended private keys and standard SeedQRs.
const maskUriPathHex = (text) => text.replace(/(\/|%2f)(?:[0-9a-fA-F]{64}|[0-9a-fA-F]{32})(?=\/|%2f|[?&#]|%3f|%26|%23|$)/gi, "$1");
const hasUriWholeSecret = (text) => hasScannedSecret(maskUriPathHex(text));

const hasUriPieceSecret = (piece) => {
  const percentSpaced = piece.replace(/%(?![0-9A-Fa-f]{2})/g, " ");
  return hasUriWholeSecret(piece)
    || hasUriWholeSecret(piece.replace(/\+/g, " "))
    || hasUriWholeSecret(percentSpaced)
    || hasUriWholeSecret(percentSpaced.replace(/\+/g, " "));
};

const hasUriPathSecret = (piece) => {
  const percentSpaced = piece.replace(/%(?![0-9A-Fa-f]{2})/g, " ");
  const forms = [piece, piece.replace(/\+/g, " "), percentSpaced, percentSpaced.replace(/\+/g, " ")];
  return forms.some((form) => {
    const bareHex = /^[0-9a-fA-F]+$/.test(form) && (form.length === 32 || form.length === 64);
    return isSeedPhrase(form)
      || isStandardSeedQr(form)
      || (!/^[0-9a-fA-F]+$/.test(form) && isCompactSeedQr(form))
      || (!bareHex && watchOnlyTextHasPrivateKey(maskUriPathHex(form)));
  });
};

const screenUriPieces = (text, depth = 0) => {
  for (const piece of text.split(/[?&=#]/)) {
    if (hasUriPieceSecret(piece)) return refuse("private-key");
    for (const subPiece of piece.split("/")) {
      if (hasUriPathSecret(subPiece)) return refuse("private-key");
    }
    let decoded = piece;
    if (piece.includes("%")) {
      if (depth === 0) {
        try {
          decoded = decodeURIComponent(piece);
        } catch {
          return refuse("wrong-kind");
        }
      } else {
        try {
          decoded = piece.replace(/(?:%[0-9A-Fa-f]{2})+/g, (run) => decodeURIComponent(run));
        } catch {
          return refuse("wrong-kind");
        }
      }
      if (decoded !== piece && depth >= 4) return refuse("wrong-kind");
    }
    if (hasUriPieceSecret(decoded)) return refuse("private-key");
    for (const subPiece of decoded.split("/")) {
      if (hasUriPathSecret(subPiece)) return refuse("private-key");
    }
    if (decoded !== piece) {
      const nested = screenUriPieces(decoded, depth + 1);
      if (nested) return nested;
    }
  }
  return null;
};

const parenthesesBalance = (text) => {
  let depth = 0;
  for (let i = 0; i < text.length; i++) {
    const char = text[i];
    if (char === "(") depth += 1;
    else if (char === ")") {
      depth -= 1;
      if (depth < 0) return false;
    }
  }
  return depth === 0;
};

// Secret first, on every kind, so a scanned seed is never reported as merely
// the wrong shape. Empty and over-long text are refused after that.
const screened = (raw, hasSecret = hasScannedSecret) => {
  const text = String(raw ?? "").trim();
  if (hasSecret(text)) return refuse("private-key");
  if (!text) return refuse("wrong-kind");
  if (text.length > TEXT_SCAN_MAX_CHARS) return refuse("too-large");
  return { status: "ok", text };
};

export function classifyLightningText(raw) {
  const gate = screened(raw);
  if (gate.status !== "ok") return gate;
  let candidate = gate.text;
  const prefixed = /^lightning:(?:\/\/)?(.*)$/i.exec(candidate);
  if (prefixed) candidate = prefixed[1];
  else if (/^bitcoin:/i.test(candidate)) {
    const query = /^bitcoin:(?:\/\/)?[^?]*\?([^#]*)/i.exec(candidate);
    if (!query) return refuse("wrong-kind");
    let params;
    try {
      params = parseQuery(query[1]);
    } catch {
      return refuse("wrong-kind");
    }
    if (params.some((item) => item.key.startsWith("req-"))) return refuse("wrong-kind");
    const chosen = params.find((item) => item.key === "lightning") || params.find((item) => item.key === "lno");
    if (!chosen) return refuse("wrong-kind");
    candidate = chosen.value;
  }
  if (hasScannedSecret(candidate)) return refuse("private-key");
  if (/\s/.test(candidate) || !/^[0-9a-z+]+$/i.test(candidate)) return refuse("wrong-kind");
  const lower = candidate.toLowerCase();
  if (!/^ln(bc|tb|tbs|bcrt)/.test(lower) && !/^ln[ori]/.test(lower)) return refuse("wrong-kind");
  return { status: "ok", text: candidate };
}

export function classifySpText(raw) {
  const gate = screened(raw);
  if (gate.status !== "ok") return gate;
  const text = gate.text;
  if (/\s/.test(text)) return refuse("wrong-kind");
  try {
    parseRecipientLine(text);
  } catch {
    return refuse("wrong-kind");
  }
  return { status: "ok", text };
}

export function classifyPaymentCodeText(raw) {
  const gate = screened(raw);
  if (gate.status !== "ok") return gate;
  const text = gate.text;
  if (/\s/.test(text) || !/^[1-9A-HJ-NP-Za-km-z]+$/.test(text)) return refuse("wrong-kind");
  try {
    const bytes = base58checkDecode(text);
    if (bytes.length !== 81 || bytes[0] !== 0x47) return refuse("wrong-kind");
  } catch {
    return refuse("wrong-kind");
  }
  return { status: "ok", text };
}

export function classifyDescriptorText(raw) {
  const gate = screened(raw);
  if (gate.status !== "ok") return gate;
  const text = gate.text;
  if (/\s/.test(text) || !/^[\x21-\x7e]+$/.test(text) || !/^[a-z_]+\(/.test(text)) return refuse("wrong-kind");
  const body = text.replace(/#[a-z0-9]{8}$/, "");
  if (!body.endsWith(")") || !parenthesesBalance(body)) return refuse("wrong-kind");
  return { status: "ok", text };
}

// One extended public key, with an optional origin and derivation suffix.
// The key is capture 3: capture 2 is only the origin's last path step.
const XPUB_TEXT = /^(\[[0-9a-fA-F]{8}(\/\d+['hH]?)*\])?((?:xpub|tpub|ypub|zpub|upub|vpub|Ypub|Zpub|Upub|Vpub)[1-9A-HJ-NP-Za-km-z]{107,108})(\/(\d+['hH]?|\*|<\d+;\d+>))*$/;

export function classifyXpubText(raw) {
  const gate = screened(raw);
  if (gate.status !== "ok") return gate;
  const matched = XPUB_TEXT.exec(gate.text);
  if (!matched) return refuse("wrong-kind");
  let decoded = null;
  let publicKey = false;
  try {
    decoded = base58checkDecode(matched[3]);
    publicKey = decoded.length === 78 && (decoded[45] === 0x02 || decoded[45] === 0x03);
  } catch {
    publicKey = false;
  } finally {
    try { decoded?.fill?.(0); } catch {}
  }
  if (!publicKey) return refuse("wrong-kind");
  return { status: "ok", text: gate.text };
}

export function classifyAddressText(raw) {
  const gate = screened(raw);
  if (gate.status !== "ok") return gate;
  const text = gate.text;
  if (/\s/.test(text) || !/^[\x21-\x7e]+$/.test(text)) return refuse("wrong-kind");
  let candidate = text;
  let query = "";
  if (/^bitcoin:/i.test(candidate)) {
    candidate = candidate.replace(/^bitcoin:(?:\/\/)?/i, "");
    const queryStart = candidate.indexOf("?");
    if (queryStart !== -1) {
      query = candidate.slice(queryStart + 1);
      candidate = candidate.slice(0, queryStart);
    }
  }
  // A scheme must not allow a WIF or compact seed to bypass the first screen.
  if (hasScannedSecret(candidate)) return refuse("private-key");
  // The query is discarded, but its raw and decoded pieces still need screening.
  if (query) {
    const screenedQuery = screenAddressQueryPieces(query);
    if (screenedQuery.status !== "ok") return screenedQuery;
  }
  if (candidate.length < 14 || candidate.length > 90) return refuse("wrong-kind");
  const lower = candidate.toLowerCase();
  const bech32 = /^(?:bc|tb|bcrt)1[02-9ac-hj-np-z]+$/.test(lower);
  if (bech32) {
    if (candidate !== lower && candidate !== candidate.toUpperCase()) return refuse("wrong-kind");
  } else {
    if (!/^[1-9A-HJ-NP-Za-km-z]+$/.test(candidate)) return refuse("wrong-kind");
    let decoded = null;
    let address = false;
    try {
      decoded = base58checkDecode(candidate);
      address = decoded.length === 21 && (
        decoded[0] === 0x00 || decoded[0] === 0x05 || decoded[0] === 0x6f || decoded[0] === 0xc4
      );
    } catch {
      address = false;
    } finally {
      try { decoded?.fill?.(0); } catch {}
    }
    if (!address) return refuse("wrong-kind");
  }
  // The address view still decodes and validates the accepted result.
  return { status: "ok", text: candidate };
}

export function textHasPrivateMaterial(raw) {
  const text = String(raw ?? "").trim();
  const bitcoinScheme = /^bitcoin:(?:\/\/)?/i;
  const screen = (value) => hasScannedSecret(value) || hasPrivateKeyToken(value) || isShare(value) || hasLongLetterPhrase(value);
  const screenForms = (value, check = screen) => {
    if (check(value) || check(value.replace(/\+/g, " "))) return true;
    try {
      const decoded = decodeURIComponent(value);
      return check(decoded) || check(decoded.replace(/\+/g, " "));
    } catch {
      // A malformed escape only skips this value's decoded forms.
      return false;
    }
  };
  for (const line of text.split(/[\r\n]+/)) {
    const trimmed = line.trim();
    if (trimmed && screen(trimmed)) return true;
  }
  for (const token of text.split(/\s+/)) {
    if (/^ms1[02-9ac-hj-np-z]{45,}$/i.test(token)) return true;
  }
  if (screenForms(text) || screenForms(text.replace(bitcoinScheme, ""))) return true;
  for (const piece of [
    ...text.split(/[?&=#]/),
    ...text.replace(bitcoinScheme, "").split(/[?&=#]/),
  ]) {
    if (screenForms(piece, screenPiece)) return true;
  }
  // Preserve the classifier's screen of a scheme-prefixed key or compact seed.
  return classifyAddressText(text).status === "private-key";
}
export function classifyBitcoinUriText(raw) {
  const gate = screened(raw, hasUriWholeSecret);
  if (gate.status !== "ok") return gate;
  const text = gate.text;
  const early = screenUriPieces(text);
  if (early && early.status === "private-key") return early;
  if (!/^bitcoin:/i.test(text) || /\s/.test(text)) return refuse("wrong-kind");
  const body = text.slice("bitcoin:".length);
  const fragmentAt = body.indexOf("#");
  const beforeFragment = fragmentAt === -1 ? body : body.slice(0, fragmentAt);
  const queryAt = beforeFragment.indexOf("?");
  const recipient = queryAt === -1 ? beforeFragment : beforeFragment.slice(0, queryAt);
  let decodedRecipient = recipient;
  if (recipient.includes("%")) {
    try {
      decodedRecipient = decodeURIComponent(recipient);
    } catch {
      return refuse("wrong-kind");
    }
  }
  if (hasScannedSecret(recipient) || hasScannedSecret(decodedRecipient)) return refuse("private-key");
  if (queryAt !== -1) {
    let params;
    try {
      params = parseQuery(beforeFragment.slice(queryAt + 1));
    } catch {
      return refuse("wrong-kind");
    }
    for (const item of params) {
      if (hasScannedSecret(item.key) || hasUriWholeSecret(item.value)) return refuse("private-key");
    }
  }
  if (fragmentAt !== -1) {
    const fragment = body.slice(fragmentAt + 1);
    let decodedFragment = fragment;
    if (fragment.includes("%")) {
      try {
        decodedFragment = decodeURIComponent(fragment);
      } catch {
        return refuse("wrong-kind");
      }
    }
    if (hasUriWholeSecret(fragment) || hasUriWholeSecret(decodedFragment)) return refuse("private-key");
    const fragmentRefusal = screenUriPieces(fragment);
    if (fragmentRefusal) return fragmentRefusal;
  }
  const bodyRefusal = screenUriPieces(body);
  if (bodyRefusal) return bodyRefusal;
  return { status: "ok", text };
}

const CLASSIFIERS = {
  lightning: classifyLightningText,
  sp: classifySpText,
  "payment-code": classifyPaymentCodeText,
  descriptor: classifyDescriptorText,
  xpub: classifyXpubText,
  address: classifyAddressText,
  "bitcoin-uri": classifyBitcoinUriText,
};

export function classifyText(kind, raw) {
  const classify = CLASSIFIERS[kind];
  if (!classify) throw new Error("Unknown text scan kind.");
  return classify(raw);
}

// The silent-payment field appends one recipient line. Same address, however
// the existing line was written, is refused and the field is left unchanged.
export function appendRecipient(existing, line) {
  const address = parseRecipientLine(line)[0].address;
  for (const row of String(existing ?? "").split(/\r?\n/)) {
    const item = row.trim();
    if (!item) continue;
    try {
      if (parseRecipientLine(item)[0].address === address) return refuse("already-listed");
    } catch {
      // A line the field cannot parse is not this recipient.
    }
  }
  const prior = String(existing ?? "");
  if (!prior.trim()) return { status: "ok", value: line };
  return { status: "ok", value: prior.replace(/\s+$/, "") + "\n" + line };
}

const refusal = (status) => ({ status });

export function createTextQrReader({ accept, maxChars = TEXT_SCAN_MAX_CHARS } = {}) {
  if (!TEXT_SCAN_KINDS.includes(accept)) throw new Error("Unknown text scan kind.");
  const limit = Number.isInteger(maxChars) && maxChars > 0 ? maxChars : TEXT_SCAN_MAX_CHARS;
  const collector = accept === "descriptor" ? createUrCollector({ types: ["bytes"], maxMessageLen: limit + 16 }) : null;
  let done = false;

  const reset = () => {
    if (collector) collector.reset();
    done = false;
  };

  const acceptUrMessage = (message) => {
    let bytes = null;
    let decoded = null;
    let failed = null;
    try {
      let end = -1;
      try {
        const read = hodlCborBstrRead(message, 0);
        bytes = read[0];
        end = read[1];
      } catch {
        failed = "bad-cbor";
      }
      if (!failed && end !== message.length) failed = "bad-cbor";
      if (!failed) {
        try {
          decoded = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
        } catch {
          failed = "wrong-kind";
        }
      }
    } finally {
      try { bytes?.fill?.(0); } catch {}
      try { message?.fill?.(0); } catch {}
    }
    if (failed) {
      try { collector.reset(); } catch {}
      return refusal(failed);
    }
    const classified = classifyDescriptorText(decoded);
    if (classified.status !== "ok") {
      try { collector.reset(); } catch {}
      return refusal(classified.status);
    }
    done = true;
    return { status: "complete", text: classified.text };
  };

  const receiveUr = (text) => {
    let result = null;
    try {
      result = collector.receive(text);
    } catch {
      result = null;
    }
    if (!result || typeof result !== "object") return refusal("bad-part");
    if (result.status === "complete") return acceptUrMessage(result.message);
    switch (result.status) {
      case "progress":
      case "duplicate":
        return { status: "partial" };
      case "wrong-type":
        return refusal("unsupported-format");
      case "mismatch":
      case "conflict":
        return refusal("mismatch");
      case "too-large":
        return refusal("too-large");
      case "done":
        return { status: "done" };
      default:
        return refusal("bad-part");
    }
  };

  const receive = (text) => {
    if (done) return { status: "done" };
    if (typeof text !== "string") return refusal("wrong-kind");
    const trimmed = text.trim();
    if (/^ur:/i.test(trimmed)) {
      if (accept !== "descriptor") return refusal("unsupported-format");
      return receiveUr(trimmed);
    }
    if (/^B\$/.test(trimmed)) return refusal("unsupported-format");
    const result = classifyText(accept, trimmed);
    if (result.status === "ok") {
      done = true;
      return { status: "complete", text: result.text };
    }
    return refusal(result.status);
  };

  const progress = () => {
    if (done || !collector) return null;
    const state = collector.state();
    if (!state || state.seqLen == null) return null;
    return { received: state.received, total: state.seqLen };
  };

  return { receive, progress, reset };
}
