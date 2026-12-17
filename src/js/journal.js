// Offline session journal: notepad, session snapshot, debug log — plus the
// encrypted entropy notebook further below. In-memory only. No network, no
// browser storage, no CSPRNG.
import { hex as hexCoder } from "./coders.js";
import { parseKeyVault, serializeKeyVault } from "./keymanager.js";

export const JOURNAL_LOG_LIMIT = 10_000;
export const JOURNAL_LOG_MAX_BYTES = 512 * 1024;
export const NOTEBOOK_FORMAT = "entropylab-notebook";
export const NOTEBOOK_VERSION = 1;
export const NOTEBOOK_MAX_PAGES = 100;
export const NOTEBOOK_MAX_TEXT_LENGTH = 1024 * 1024;

const JOURNAL_FONTS = new Set(["mono", "sans", "serif"]);
const JOURNAL_SIZES = new Set(["small", "medium", "large"]);
const JOURNAL_SPACINGS = new Set(["compact", "comfortable", "spacious"]);
const KEY_REFERENCE_END = "\u2063";
const KEY_REFERENCE_PATTERN = /(◆◆|◈◈|▣▣(?: ▣▣){0,14}) (?:([^\n◆\u2063]*?) )?\[([0-9a-fA-F]{8}|[1-9]\d?-of-[1-9]\d?: (?:[0-9a-fA-F]{8}|\?{8})(?:,(?:[0-9a-fA-F]{8}|\?{8})){0,14})\](?:\u2063| ◆)/g;
const BIP85_REFERENCE_LABELS = Object.freeze({
  bip39: "BIP-39",
  wif: "WIF",
  xprv: "XPRV",
  hex: "HEX",
  "pwd-base64": "Base64 password",
  "pwd-base85": "Base85 password",
});

function pad2(n) {
  return String(n).padStart(2, "0");
}

export function formatStamp(date = new Date()) {
  if (!(date instanceof Date) || Number.isNaN(date.getTime())) return "";
  return `${date.getFullYear()}-${pad2(date.getMonth() + 1)}-${pad2(date.getDate())} ${pad2(date.getHours())}:${pad2(date.getMinutes())}:${pad2(date.getSeconds())}`;
}

export function defaultJournalPageStyle() {
  return { font: "mono", size: "medium", spacing: "comfortable" };
}

export function normalizeJournalPageStyle(style) {
  return {
    font: JOURNAL_FONTS.has(style?.font) ? style.font : "mono",
    size: JOURNAL_SIZES.has(style?.size) ? style.size : "medium",
    spacing: JOURNAL_SPACINGS.has(style?.spacing) ? style.spacing : "comfortable",
  };
}

export function journalKeyReferenceToken(name, fingerprint) {
  let cleanName = String(name || "Key").replace(/[\r\n]+/g, " ").replace(/◆/g, "◇").replaceAll(KEY_REFERENCE_END, "").replace(/\s+/g, " ").trim().slice(0, 120) || "Key";
  let cleanFingerprint = String(fingerprint || "").trim().toLowerCase();
  if (!/^[0-9a-f]{8}$/.test(cleanFingerprint)) throw new Error("A key reference needs an 8-character hexadecimal fingerprint.");
  if (cleanName.toLowerCase() === cleanFingerprint) return `◆◆ [${cleanFingerprint}]${KEY_REFERENCE_END}`;
  return `◆◆ ${cleanName} [${cleanFingerprint}]${KEY_REFERENCE_END}`;
}

export function journalBip85ReferenceToken(application, fingerprint) {
  let app = String(application || ""), label = BIP85_REFERENCE_LABELS[app];
  let cleanFingerprint = String(fingerprint || "").trim().toLowerCase();
  if (!label) throw new Error("A BIP-85 reference needs a supported application.");
  if (!/^[0-9a-f]{8}$/.test(cleanFingerprint)) throw new Error("A key reference needs an 8-character hexadecimal fingerprint.");
  return `◈◈ BIP-85 · ${label} [${cleanFingerprint}]${KEY_REFERENCE_END}`;
}

function multisigReference(name, m, fingerprints) {
  if (!Array.isArray(fingerprints) || fingerprints.length < 1 || fingerprints.length > 15 || !Number.isSafeInteger(m) || m < 1 || m > fingerprints.length) throw new Error("A multisig reference needs a valid threshold and between 1 and 15 co-signers.");
  if (fingerprints.some((value) => typeof value !== "string" || !/^(?:[0-9a-f]{8})?$/i.test(value))) throw new Error("A co-signer reference needs an 8-character hexadecimal fingerprint or an unknown origin.");
  let cleanName = String(name || "Multisig").replace(/[\r\n]+/g, " ").replace(/◆/g, "◇").replace(/▣/g, "□").replaceAll(KEY_REFERENCE_END, "").replace(/\s+/g, " ").trim().slice(0, 120) || "Multisig";
  return { type: "multisig", name: cleanName, m, fingerprints: fingerprints.map((value) => value.toLowerCase()) };
}

export function journalMultisigReferenceToken(name, m, fingerprints) {
  let reference = multisigReference(name, m, fingerprints);
  return `${reference.fingerprints.map(() => "▣▣").join(" ")} ${reference.name} [${m}-of-${reference.fingerprints.length}: ${reference.fingerprints.map((value) => value || "????????").join(",")}]${KEY_REFERENCE_END}`;
}

function bip85ReferenceApplication(name) {
  let label = String(name || "").match(/^BIP-85 · (.+)$/)?.[1];
  return Object.keys(BIP85_REFERENCE_LABELS).find((app) => BIP85_REFERENCE_LABELS[app] === label) || "";
}

function referenceFromMatch(match) {
  if (match[1].startsWith("▣▣")) {
    let policy = match[3].match(/^(\d+)-of-(\d+): (.+)$/);
    if (!policy) return null;
    let fingerprints = policy[3].split(",").map((value) => value === "????????" ? "" : value);
    if (fingerprints.length !== Number(policy[2]) || match[1].split(" ").length !== fingerprints.length) return null;
    try {
      let reference = multisigReference(match[2], Number(policy[1]), fingerprints);
      // The visual mirror must preserve the editor's exact text positions.
      // Noncanonical pasted text stays ordinary text instead of shrinking.
      return journalMultisigReferenceToken(reference.name, reference.m, reference.fingerprints) === match[0] ? reference : null;
    } catch { return null; }
  }
  if (!/^[0-9a-f]{8}$/i.test(match[3])) return null;
  let fingerprint = match[3].toLowerCase();
  if (match[1] === "◆◆") {
    let name = match[2] || fingerprint;
    return journalKeyReferenceToken(name, fingerprint) === match[0] ? { type: "key", name, fingerprint } : null;
  }
  let application = bip85ReferenceApplication(match[2]);
  if (!application) return null;
  return journalBip85ReferenceToken(application, fingerprint) === match[0] ? { type: "key", name: match[2], fingerprint, source: "bip85", application } : null;
}

export function journalNotebookRuns(text) {
  let source = String(text ?? ""), runs = [], cursor = 0;
  for (let match of source.matchAll(KEY_REFERENCE_PATTERN)) {
    let reference = referenceFromMatch(match);
    if (!reference) continue;
    if (match.index > cursor) runs.push({ type: "text", text: source.slice(cursor, match.index) });
    runs.push(reference);
    cursor = match.index + match[0].length;
  }
  if (cursor < source.length || !runs.length) runs.push({ type: "text", text: source.slice(cursor) });
  return runs;
}

export function journalKeyReferenceRanges(text) {
  return [...String(text ?? "").matchAll(KEY_REFERENCE_PATTERN)].filter(referenceFromMatch).map((match) => ({
    start: match.index,
    end: match.index + match[0].length,
  }));
}

export function journalTextFromRuns(runs) {
  if (!Array.isArray(runs)) throw new Error("A notebook page must contain a content list.");
  let text = "";
  for (let run of runs) {
    if (run?.type === "text" && typeof run.text === "string") text += run.text;
    else if (run?.type === "multisig") text += journalMultisigReferenceToken(run.name, run.m, run.fingerprints);
    else if (run?.type === "key" && run.source === "bip85") text += journalBip85ReferenceToken(run.application, run.fingerprint);
    else if (run?.type === "key") text += journalKeyReferenceToken(run.name, run.fingerprint);
    else throw new Error("The notebook contains an unsupported content item.");
    if (text.length > NOTEBOOK_MAX_TEXT_LENGTH) throw new Error("A notebook page is too large to import.");
  }
  // Textareas expose CRLF and lone CR as LF. Keep the imported model in
  // that same representation before selections and protected edits use it.
  return text.replace(/\r\n?/g, "\n");
}

export function createJournal() {
  return {
    notesText: "",
    pages: [{ id: 1, number: 1, name: "Page 1", notesText: "", style: defaultJournalPageStyle() }],
    activePage: 0,
    nextPageId: 2,
    nextPageNumber: 2,
    log: [],
    logDiscarded: 0,
    stateText: "",
  };
}

export function formatNotebook(text) {
  let cleaned = String(text ?? "").replace(KEY_REFERENCE_PATTERN, (match, marker, name, fingerprint) => {
    let reference = referenceFromMatch([match, marker, name, fingerprint]);
    if (!reference) return match;
    if (reference.type === "multisig") return `[Multisig: ${reference.name} · ${fingerprint.toLowerCase()}]`;
    let cleanFingerprint = fingerprint.toLowerCase();
    if (marker === "◈◈") {
      let application = bip85ReferenceApplication(name);
      return application ? `[BIP-85 ${BIP85_REFERENCE_LABELS[application]}: ${cleanFingerprint}]` : match;
    }
    return !name || name.trim().toLowerCase() === cleanFingerprint
      ? `[Key: ${cleanFingerprint}]`
      : `[Key: ${name} · ${cleanFingerprint}]`;
  }).trimEnd();
  return cleaned || "No notes.";
}

export function journalPageNotesText(page) {
  let text = String(page?.notesText ?? ""), pending = page?.pendingStamp;
  if (!pending || typeof pending.preview !== "string" || pending.preview.length !== 19 ||
      typeof pending.stamp !== "string" || pending.stamp.length !== pending.preview.length ||
      !Number.isSafeInteger(pending.start) || pending.start < 0 || pending.start > text.length ||
      pending.start > 0 && text[pending.start - 1] !== "\n" ||
      text.slice(pending.start) !== pending.stamp + "  ") return text;
  return text.slice(0, pending.start) + pending.preview + "  ";
}

export function serializeNotebook(journal) {
  let pages = journal?.pages?.length ? journal.pages : createJournal().pages;
  if (pages.length > NOTEBOOK_MAX_PAGES) throw new Error(`A notebook must contain between 1 and ${NOTEBOOK_MAX_PAGES} pages.`);
  let document = {
    format: NOTEBOOK_FORMAT,
    version: NOTEBOOK_VERSION,
    activePage: Math.max(0, Math.min(Number(journal?.activePage) || 0, pages.length - 1)),
    pages: pages.map((page, index) => ({
      number: Number.isSafeInteger(page.number) && page.number > 0 ? page.number : index + 1,
      name: String(page.name || `Page ${index + 1}`).slice(0, 120),
      style: normalizeJournalPageStyle(page.style),
      // Version 1 readers preserve a multisig token as ordinary text; newer
      // readers recognize it without making old notebook backups unreadable.
      content: journalNotebookRuns(journalPageNotesText(page)).map((run) => run.type === "multisig"
        ? { type: "text", text: journalMultisigReferenceToken(run.name, run.m, run.fingerprints) }
        : run),
    })),
  };
  for (const page of document.pages) {
    // parseNotebook refuses a page over the read cap; a save that produced
    // one would hand back a file the app cannot open.
    try {
      journalTextFromRuns(page.content);
    } catch {
      throw new Error("A notebook page is too large to save.");
    }
  }
  return JSON.stringify(document, null, 2) + "\n";
}

export function parseNotebook(text) {
  let document;
  try {
    document = JSON.parse(String(text ?? ""));
  } catch {
    throw new Error("This is not valid notebook JSON.");
  }
  if (!document || document.format !== NOTEBOOK_FORMAT || document.version !== NOTEBOOK_VERSION) {
    throw new Error("This file is not a supported EntropyLab notebook.");
  }
  if (!Array.isArray(document.pages) || !document.pages.length || document.pages.length > NOTEBOOK_MAX_PAGES) {
    throw new Error(`A notebook must contain between 1 and ${NOTEBOOK_MAX_PAGES} pages.`);
  }
  let usedNumbers = new Set(), pages = document.pages.map((page, index) => {
    let preferred = Number.isSafeInteger(page?.number) && page.number > 0 ? page.number : index + 1;
    while (usedNumbers.has(preferred)) preferred++;
    usedNumbers.add(preferred);
    let fallbackName = `Page ${preferred}`;
    let name = typeof page?.name === "string" ? page.name.trim().replace(/\s+/g, " ").slice(0, 120) : "";
    return {
      id: index + 1,
      number: preferred,
      name: name || fallbackName,
      notesText: journalTextFromRuns(page?.content),
      style: normalizeJournalPageStyle(page?.style),
    };
  });
  let activePage = Number.isSafeInteger(document.activePage) ? document.activePage : 0;
  activePage = Math.max(0, Math.min(activePage, pages.length - 1));
  return {
    notesText: pages[activePage].notesText,
    pages,
    activePage,
    nextPageId: pages.length + 1,
    nextPageNumber: pages.reduce((latest, page) => Math.max(latest, page.number), 0) + 1,
    log: [],
    logDiscarded: 0,
    stateText: "",
  };
}

export function journalFromPlainText(text) {
  let journal = createJournal(), value = String(text ?? "");
  if (value.length > NOTEBOOK_MAX_TEXT_LENGTH) throw new Error("The notes file is too large to import.");
  value = journalTextFromRuns(journalNotebookRuns(value));
  journal.notesText = value;
  journal.pages[0].notesText = value;
  return journal;
}

export function notebookPageHasContent(text) {
  return String(text ?? "").trim().length > 0;
}

export function mergeNotebookImport(journal, imported) {
  let currentPages = journal?.pages?.length ? journal.pages : createJournal().pages;
  let importedPages = imported?.pages;
  if (!importedPages?.length) throw new Error(`A notebook must contain between 1 and ${NOTEBOOK_MAX_PAGES} pages.`);
  let currentActive = Math.max(0, Math.min(Number(journal?.activePage) || 0, currentPages.length - 1));
  let currentPage = currentPages[currentActive], pending = currentPage?.pendingStamp;
  // Only runtime clock metadata identifies an untouched starter. Notebook
  // parsers never restore it, so a historical timestamp remains user content.
  let untouched = pending?.start === 0 && currentPage.notesText === pending.stamp + "  ";
  let replaceCurrent = untouched || !notebookPageHasContent(currentPage?.notesText);
  let insertion = replaceCurrent ? currentActive : currentActive + 1;
  if (currentPages.length - Number(replaceCurrent) + importedPages.length > NOTEBOOK_MAX_PAGES) {
    throw new Error(`A notebook must contain between 1 and ${NOTEBOOK_MAX_PAGES} pages.`);
  }
  let retained = currentPages.filter((_page, index) => !replaceCurrent || index !== currentActive);
  let usedNames = new Set(retained.map((page) => String(page.name || "").trim().replace(/\s+/g, " ").toLowerCase()).filter(Boolean));
  let maxId = currentPages.reduce((latest, page) => Number.isSafeInteger(page.id) && page.id > latest ? page.id : latest, 0);
  let maxNumber = currentPages.reduce((latest, page) => Number.isSafeInteger(page.number) && page.number > latest ? page.number : latest, 0);
  let nextId = Math.max(Number(journal?.nextPageId) || 1, maxId + 1);
  let nextNumber = Math.max(Number(journal?.nextPageNumber) || 1, maxNumber + 1);
  let mapped = importedPages.map((page, index) => {
    let id = replaceCurrent && index === 0 ? currentPages[currentActive].id : nextId++;
    let number = replaceCurrent && index === 0 ? currentPages[currentActive].number : nextNumber++;
    let importedDefault = String(page.name || "").trim() === `Page ${page.number}`;
    let rootName = (importedDefault ? `Page ${number}` : String(page.name || `Page ${number}`).trim().replace(/\s+/g, " ")).slice(0, 120) || `Page ${number}`;
    let name = rootName, suffix = 2;
    while (usedNames.has(name.toLowerCase())) {
      let ending = ` (${suffix++})`;
      name = rootName.slice(0, 120 - ending.length) + ending;
    }
    usedNames.add(name.toLowerCase());
    return { id, number, name, notesText: String(page.notesText || ""), style: normalizeJournalPageStyle(page.style) };
  });
  let pages = [...currentPages];
  pages.splice(insertion, replaceCurrent ? 1 : 0, ...mapped);
  let importedActive = Math.max(0, Math.min(Number(imported.activePage) || 0, mapped.length - 1));
  let activePage = insertion + importedActive;
  return {
    ...journal,
    pages,
    activePage,
    nextPageId: Math.max(nextId, pages.reduce((latest, page) => Math.max(latest, page.id || 0), 0) + 1),
    nextPageNumber: Math.max(nextNumber, pages.reduce((latest, page) => Math.max(latest, page.number || 0), 0) + 1),
    notesText: pages[activePage].notesText,
  };
}

export function formatNotebookPages(pages) {
  if (!pages?.length) return "No notes.";
  if (pages.length === 1) return formatNotebook(journalPageNotesText(pages[0]));
  return pages.map((page) => `${page.name || `Page ${page.number}`}\n${formatNotebook(journalPageNotesText(page))}`).join("\n\n");
}

// Measure one bounded event at a time, including JSON escaping and UTF-8.
// No file-supplied or cached byte count participates in retention decisions.
function logEventBytes(event) {
  const bytes = encoder.encode(JSON.stringify({ at: event.at, tool: event.tool, action: event.action, detail: event.detail }));
  try { return bytes.length; } finally { wipeBytes(bytes); }
}

export function logUsage(journal) {
  const events = journal.log || [];
  let bytes = 2; // The array brackets, plus commas between events below.
  for (let event of events) bytes += logEventBytes(event);
  bytes += Math.max(0, events.length - 1);
  const discarded = Number.isSafeInteger(journal.logDiscarded) && journal.logDiscarded >= 0 ? journal.logDiscarded : 0;
  return { count: events.length, bytes, discarded };
}

export function appendLog(journal, { at, tool, action, detail } = {}, now = new Date()) {
  const event = {
    at: String(at || formatStamp(now)).slice(0, 300),
    tool: String(tool || "").slice(0, 300),
    action: String(action || "").slice(0, 300),
    detail: String(detail || "").slice(0, 300),
  };
  journal.log.push(event);
  retainLogHistory(journal);
  return event;
}

function retainLogHistory(journal) {
  let discarded = Number.isSafeInteger(journal.logDiscarded) && journal.logDiscarded >= 0 ? journal.logDiscarded : 0;
  const removeOldest = () => {
    const removed = journal.log.shift(), bytes = logEventBytes(removed);
    for (let field of ["at", "tool", "action", "detail"]) removed[field] = "";
    discarded = Math.min(Number.MAX_SAFE_INTEGER, discarded + 1);
    return bytes;
  };
  while (journal.log.length > JOURNAL_LOG_LIMIT) removeOldest();
  let bytes = logUsage(journal).bytes;
  while (bytes > JOURNAL_LOG_MAX_BYTES && journal.log.length) bytes -= removeOldest() + (journal.log.length ? 1 : 0);
  journal.logDiscarded = discarded;
}

// Parsed backup history precedes this session's events. Do not order by
// untrusted timestamps or deduplicate identical events: repeated clicks in
// the same second are real records. Copies survive wiping either source.
export function mergeLogHistory(journal, importedLog, importedDiscarded = 0) {
  const discarded = logUsage(journal).discarded;
  const priorDiscarded = Number.isSafeInteger(importedDiscarded) && importedDiscarded >= 0 ? importedDiscarded : 0;
  journal.log = [...importedLog, ...journal.log].map(({ at, tool, action, detail }) => ({ at, tool, action, detail }));
  journal.logDiscarded = Math.min(Number.MAX_SAFE_INTEGER, discarded + priorDiscarded);
  retainLogHistory(journal);
  return journal.log;
}

// A field may come from an untrusted backup. Keep its literal stored value,
// but make record separators and invisible formatting visible in reports.
export function formatLogField(value) {
  return String(value ?? "").replace(/[\\\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, (character) => {
    if (character === "\\") return "\\\\";
    if (character === "\n") return "\\n";
    if (character === "\r") return "\\r";
    if (character === "\t") return "\\t";
    const code = character.codePointAt(0), hex = code.toString(16);
    return code <= 0xffff ? `\\u${hex.padStart(4, "0")}` : `\\u{${hex}}`;
  });
}

export function formatLog(events, discarded = 0) {
  const prefix = Number.isSafeInteger(discarded) && discarded > 0 ? `Earlier debug events discarded: ${discarded}.\n` : "";
  if (!events.length) return prefix + "No events yet.";
  return prefix + events.map((event) => {
    let detail = event.detail ? `  ${formatLogField(event.detail)}` : "";
    return `${formatLogField(event.at)}\t${formatLogField(event.tool)}\t${formatLogField(event.action)}${detail}`;
  }).join("\n");
}

export function snapshotSession(session, privateSpans = null) {
  // Preview-only nonce wording stays behind the build flag, fail-closed when
  // the define is absent; a release build keeps the prior release's text.
  const noncePreview = typeof __ENTROPYLAB_PREVIEW__ !== "undefined" && __ENTROPYLAB_PREVIEW__;
  let marks = [];
  let lines = [
    "ENTROPYLAB SESSION STATE",
    `Updated: ${session.capturedAt || ""}`,
    `Build: ${session.version || "unknown"}${session.commit ? ` · ${session.commit}` : ""}`,
    `Private material: ${session.includePrivate ? "INCLUDED" : "omitted"}`,
    "",
  ];
  lines.push("KEYS");
  if (!session.keys?.length) lines.push("(none)");
  else for (let key of session.keys) {
    if (!key.derived) {
      lines.push(`- ${key.name || "Key"} · not derived · method ${key.mode || "unknown"}`);
      continue;
    }
    lines.push(`- ${key.name || "Key"}${key.fingerprint ? ` · fingerprint ${key.fingerprint}` : ""}`);
    if (key.sheet) {
      if (privateSpans && session.includePrivate) for (let span of key.sheetSpans || []) marks.push({ ...span, line: lines.length });
      lines.push(key.sheet, "");
    }
  }
  lines.push("", "MULTISIG");
  if (!session.msigs?.length) lines.push("(none)");
  else for (let msig of session.msigs) {
    if (!msig.derived) {
      lines.push(`- ${msig.name || "Multisig"} · not derived`);
      continue;
    }
    lines.push(`- ${msig.name || "Multisig"}${msig.summary ? ` · ${msig.summary}` : ""}`);
    if (msig.sheet) lines.push(msig.sheet, "");
  }
  lines.push("", "BIP-85");
  if (!session.bip85?.length) lines.push("(none)");
  else for (let child of session.bip85) {
    let heading = `- ${child.name || "BIP-85"}${child.fingerprint ? ` · ${child.fingerprint}` : ""}${child.app ? ` · ${child.app}` : ""}`;
    let secret = session.includePrivate ? child.secret : "";
    if (privateSpans && secret) marks.push({ line: lines.length, start: heading.length + 3, end: heading.length + 3 + secret.length, kind: "value" });
    lines.push(heading + (secret ? `\n  ${secret}` : ""));
  }
  lines.push("", "SILENT PAYMENTS");
  lines.push(session.sp?.derived ? `- fingerprint ${session.sp.fingerprint || "unknown"}${session.sp.address ? `\n  ${session.sp.address}` : ""}` : "- not derived");
  lines.push("", "PSBT");
  lines.push(session.psbt?.loaded ? "- payload present in the inspector" : "- inspector empty");
  if (session.psbt?.loaded && session.psbt?.nonce) {
    let kind = session.psbt?.nonceKind === "transaction" ? "raw transaction" : "PSBT";
    if (session.psbt.nonce === "reuse") lines.push(`- nonce verdict: reused nonce detected in this ${kind}; see the Nonce Inspector for the affected signatures`);
    else if (session.psbt.nonce === "possible") lines.push(`- nonce verdict: possible reuse in this ${kind}; verification incomplete`);
    else if (session.psbt.nonce === "cross-key") lines.push(`- nonce verdict: same nonce value claimed under different keys in this ${kind}`);
    // Both builds: release reaches "invalid" through a failed ECDSA
    // signature (panel 12-17), Taproot only in preview.
    else if (session.psbt.nonce === "invalid") lines.push(`- nonce verdict: at least one signature failed verification in this ${kind}; see the Nonce Inspector for the affected signatures`);
    else if (session.psbt.nonce === "incomplete") lines.push(`- nonce verdict: incomplete coverage in this ${kind}`);
    else if (session.psbt.nonce === "clean") lines.push(`- nonce verdict: no repeated nonce found among the signatures compared in this ${kind}; see the Nonce Inspector for coverage`);
  }
  let historyCount = Number.isSafeInteger(session.psbt?.historyCount) && session.psbt.historyCount > 0 ? session.psbt.historyCount : 0;
  lines.push(`- nonce history: ${historyCount} record${historyCount === 1 ? "" : "s"} in memory`);
  if (session.psbt?.loaded && session.psbt?.historyVerdict === "reuse") lines.push(noncePreview ? "- cross-session comparison: reused nonce detected" : "- cross-session comparison: reused ECDSA nonce detected");
  else if (session.psbt?.loaded && session.psbt?.historyVerdict === "possible") lines.push("- cross-session comparison: possible reuse; verification incomplete");
  else if (session.psbt?.loaded && session.psbt?.historyVerdict === "cross-key") lines.push(noncePreview ? "- cross-session comparison: same nonce appears under different keys" : "- cross-session comparison: same r appears under different keys");
  else if (session.psbt?.loaded && session.psbt?.historyVerdict === "clean") lines.push("- cross-session comparison: no matching key and r pair in earlier records");
  else if (session.psbt?.loaded && session.psbt?.historyVerdict === "incomplete") lines.push("- cross-session comparison: incomplete or no earlier records");
  lines.push("", "This snapshot lives in this page until you download it. Closing the tab discards it.");
  if (privateSpans) {
    let offset = 0, next = 0;
    for (let [line, text] of lines.entries()) {
      while (marks[next]?.line === line) {
        let mark = marks[next++];
        privateSpans.push({ start: offset + mark.start, end: offset + mark.end, kind: mark.kind });
      }
      offset += text.length + 1;
    }
  }
  return lines.join("\n");
}

function normalizeSnapshot(value) {
  if (!value || typeof value !== "object" || Array.isArray(value) || typeof value.text !== "string" || typeof value.includePrivate !== "boolean") {
    throw new Error("The journal backup has an invalid session snapshot.");
  }
  if (value.text.length > JOURNAL_MAX_TEXT_LENGTH) throw new Error("The session snapshot is too large. Export the saved snapshot before you remove saved history, or reduce the current session before saving again.");
  const snapshot = { text: value.text, includePrivate: value.includePrivate };
  if (Object.hasOwn(value, "latestStart")) {
    if (!Number.isSafeInteger(value.latestStart) || value.latestStart < 0 || value.latestStart > value.text.length) throw new Error("The journal backup has an invalid session snapshot offset.");
    snapshot.latestStart = value.latestStart;
  }
  return snapshot;
}

// Keep every historical recovery report. Only a new derived state appends a
// report; reopening and saving an empty or unchanged session adds no copy.
// latestStart bounds an equality comparison, never a deletion of saved text.
export function combineSnapshots(saved, current, hasDerived = true) {
  const snapshot = normalizeSnapshot(current);
  if (!saved) return snapshot;
  const previous = normalizeSnapshot(saved);
  if (!hasDerived) return previous;
  const comparable = (text) => text.replace(/^(ENTROPYLAB SESSION STATE\n)Updated: [^\n]*\n/, "$1");
  if (comparable(previous.text.slice(previous.latestStart || 0)) === comparable(snapshot.text)) {
    previous.includePrivate ||= snapshot.includePrivate;
    return previous;
  }
  if (!previous.text) return snapshot;
  return normalizeSnapshot({
    text: previous.text + "\n\n" + snapshot.text,
    includePrivate: previous.includePrivate || snapshot.includePrivate,
    latestStart: previous.text.length + 2,
  });
}

// Older backups contain report text only. Recognize the existing display
// grammar for coloring, not to validate keys, grant reveal/copy access or
// restore application state. Unknown content stays literal and unclassified.
export function snapshotPrivateSpans(text) {
  if (typeof text !== "string" || text.length > JOURNAL_MAX_TEXT_LENGTH) return [];
  const spans = [], sections = new Set(["KEYS", "MULTISIG", "BIP-85", "SILENT PAYMENTS", "PSBT"]);
  const blockLabels = new Set(["YOUR SEED PHRASE", "SEEDQR DIGITS", "BIP39 ENTROPY HEX", "MASTER SEED HEX (BIP39 PBKDF2, 512 bits)"]);
  let session = false, included = false, section = "", recovery = false, privateRecovery = false;
  let nextValue = false, wifRows = false, childValue = false, offset = 0;
  const mark = (kind, start, end) => { if (end > start) spans.push({ kind, start, end }); };
  while (offset < text.length) {
    let start = offset, newline = text.indexOf("\n", start), end = newline < 0 ? text.length : newline;
    offset = newline < 0 ? text.length : newline + 1;
    if (text[end - 1] === "\r") end--;
    let line = text.slice(start, end);
    if (line === "ENTROPYLAB SESSION STATE") {
      session = true; included = false; section = ""; recovery = false; privateRecovery = false;
      nextValue = false; wifRows = false; childValue = false;
      continue;
    }
    if (line === "ENTROPYLAB — RECOVERY SHEET") {
      recovery = true; privateRecovery = false; section = "";
      nextValue = false; wifRows = false; childValue = false;
      continue;
    }
    if (session && !section && line.startsWith("Private material: ")) {
      included = line === "Private material: INCLUDED";
      continue;
    }
    if (sections.has(line)) {
      section = session ? line : ""; recovery = false; privateRecovery = false;
      nextValue = false; wifRows = false; childValue = false;
      continue;
    }
    if (line === "WATCH-ONLY WALLET DATA" || line === "PUBLIC KEYS AND ADDRESSES" || line === "PRIVATE RECOVERY MATERIAL OMITTED" || line === "NO PRIVATE RECOVERY MATERIAL") {
      recovery = false; privateRecovery = false; nextValue = false; wifRows = false; childValue = false;
      continue;
    }
    if (recovery && line === "PRIVATE RECOVERY MATERIAL") {
      privateRecovery = true; nextValue = false; wifRows = false;
      mark("label", start, end);
      continue;
    }
    if (session && included && section === "BIP-85") {
      if (childValue && line.startsWith("  ") && line.slice(2).trim()) mark("value", start + 2, end);
      childValue = line.startsWith("- ") && line.length > 2;
      continue;
    }
    if (!privateRecovery) continue;
    if (blockLabels.has(line) || /^MASTER [XYZTUV]PRV$/.test(line) || /^IMPORTED (?:[XYZTUV]PRV|EXTENDED PRIVATE KEY)$/.test(line)) {
      mark("label", start, end);
      nextValue = true; wifRows = false;
      continue;
    }
    if (line.startsWith("-- ") && line.includes(" (") && line.endsWith(") PRIVATE ACCOUNT MATERIAL --")) {
      mark("label", start, end);
      nextValue = false; wifRows = false;
      continue;
    }
    if (/^(?:RECEIVE|CHANGE|CUSTOM BRANCH [0-9]+)-ADDRESS PRIVATE KEYS \(WIF\)$/.test(line)) {
      mark("label", start, end);
      nextValue = false; wifRows = true;
      continue;
    }
    const inline = /^(WIF compressed:|WIF uncompressed:|Hex private key:|Mini key:|(?:Account|SLIP-132) [xyztuvYZUV]prv:|Spending (?:receive|change|custom branch [0-9]+) descriptor:)( +)/.exec(line);
    if (inline) {
      mark("label", start, start + inline[1].length);
      if (line.slice(inline[0].length).trim()) mark("value", start + inline[0].length, end);
      nextValue = false; wifRows = false;
      continue;
    }
    if (nextValue) {
      if (line.trim()) mark("value", start, end);
      nextValue = false;
    } else if (wifRows) {
      const row = /^  [0-9]+  m(?:\/[0-9]+'?)*  /.exec(line);
      if (row && line.slice(row[0].length).trim()) mark("value", start + row[0].length, end);
      else wifRows = false;
    }
  }
  return spans;
}

export function wipeJournal(journal) {
  if (journal.backup) {
    wipeBackup(journal.backup);
    journal.backup = null;
  }
  journal.notesText = "";
  journal.pages = [{ id: 1, number: 1, name: "Page 1", notesText: "", style: defaultJournalPageStyle() }];
  journal.activePage = 0;
  journal.nextPageId = 2;
  journal.nextPageNumber = 2;
  journal.log.length = 0;
  journal.logDiscarded = 0;
  journal.stateText = "";
  return journal;
}
//
// Encryption is a pure function of the user's password and the entries — the
// journal never calls a CSPRNG. The AES-256-GCM key is PBKDF2-SHA-256
// (600,000 rounds) of the password, with the salt derived from the password
// itself under a domain separator. The IV is HMAC-SHA-256 of the plaintext
// under a second derived key (a synthetic IV), so the same password and the
// same entries always produce the same file.
export const JOURNAL_VERSION = 2;
// Only the decrypted document changes: retaining the v2 envelope preserves
// the encryption protocol, while old readers reject the complete payload
// instead of silently restoring just its entries.
export const JOURNAL_BACKUP_VERSION = 3;
export const JOURNAL_EXPORT_VERSION = 1;
export const JOURNAL_KDF = "PBKDF2-SHA-256";
export const JOURNAL_CIPHER = "AES-256-GCM";
export const JOURNAL_ITERATIONS = 600_000; // OWASP 2023 floor for PBKDF2-HMAC-SHA-256
export const JOURNAL_MIN_ITERATIONS = 100_000; // never open a file cheaper than this
export const JOURNAL_MAX_ITERATIONS = 10_000_000; // a crafted file must not hang the page
// Size caps mirroring the notebook's discipline (NOTEBOOK_MAX_PAGES /
// NOTEBOOK_MAX_TEXT_LENGTH): generous for real journals, hard for hostile
// ones — nothing on the open path may allocate without bound (audit L9).
export const JOURNAL_MAX_ENTRIES = 1000;
export const JOURNAL_MAX_FILE_LENGTH = 4 * 1024 * 1024;
export const JOURNAL_MAX_TEXT_LENGTH = 1024 * 1024;
// Complete documents need room beyond a valid maximum-size legacy journal.
// This logical text cap does not replace the encrypted file's byte cap:
// UTF-8 expansion and the hex envelope can exhaust that cap sooner.
export const JOURNAL_BACKUP_MAX_TEXT_LENGTH = 2 * 1024 * 1024;
export const JOURNAL_SALT_PREFIX = "entropylab-journal-salt-v1:";
export const NONCE_HISTORY_SALT_PREFIX = "entropylab-nonce-history-salt-v1:";
export const IV_BYTES = 12;
export const METHODS = Object.freeze(["dice", "coin", "hex", "brain", "seed", "cards"]);
const JOURNAL_EXPORT_KINDS = new Set(["notebook", "key-manager", "session-state", "session-log"]);
export const METHOD_LABELS = Object.freeze({
  dice: "Dice rolls",
  coin: "Coin flips",
  hex: "Number bases",
  brain: "Brain-wallet text",
  seed: "Manual seed",
  cards: "Playing cards",
});
const ENTRY_VARIANTS = Object.freeze({
  diceMethod: Object.freeze({ coldcard: "COLDCARD / SeedSigner", coleman: "Ian Coleman / Keystone", bitbox: "BitBox diceware", dplus: "D++ direct word selection" }),
  entropyFormat: Object.freeze({ bin: "Binary (Base 2)", base4: "Quaternary (Base 4)", base8: "Base 8", hex: "Hexadecimal (Base 16)", base32: "Base32 (Bech32)", base64: "Base64" }),
  cardMethod: Object.freeze({ hashed: "Hashed transcript", direct: "Direct word selection" }),
  seedMethod: Object.freeze({ words: "Direct words", numbers: "BIP39 word numbers" }),
});

// Each entry method owns at most one variant field. normalizeEntry keeps only
// the field that belongs to the entry's method, so a stale variant cannot
// survive a method switch through replaceEntry's merge of the previous entry.
const METHOD_VARIANT_FIELD = Object.freeze({
  dice: "diceMethod",
  hex: "entropyFormat",
  cards: "cardMethod",
  seed: "seedMethod",
});

function normalizeEntryVariant(field, value) {
  const variant = String(value ?? "");
  return Object.hasOwn(ENTRY_VARIANTS[field], variant) ? variant : "";
}

export function entryMethodLabel(entry) {
  const method = String(entry?.method || "");
  const base = METHOD_LABELS[method] || method;
  const field = METHOD_VARIANT_FIELD[method] || "";
  const variant = field ? ENTRY_VARIANTS[field][normalizeEntryVariant(field, entry?.[field])] : "";
  return variant ? `${base} · ${variant}` : base;
}

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export function wipeBytes(bytes) {
  if (bytes && bytes.fill) bytes.fill(0);
  return bytes;
}

export function wipeEntry(entry) {
  if (!entry) return;
  entry.input = "";
  entry.phrase = "";
  entry.label = "";
  entry.notes = "";
  entry.walletName = "";
  entry.fingerprint = "";
}

export function wipeDocument(doc) {
  if (!doc) return;
  if (doc.backup) {
    wipeBackup(doc.backup);
    doc.backup = null;
  }
  for (const entry of doc.entries || []) wipeEntry(entry);
  doc.entries = [];
  doc.nextId = 1;
}

// Imported source fields can contain nested JSON. Clear their leaves in place
// before dropping ownership, including references retained by a staged import.
export function wipeBackup(backup) {
  const pending = [backup], seen = new Set();
  while (pending.length) {
    const value = pending.pop();
    if (!value || typeof value !== "object" || seen.has(value)) continue;
    seen.add(value);
    if (ArrayBuffer.isView(value)) {
      wipeBytes(value);
      continue;
    }
    for (const key of Object.keys(value)) {
      if (typeof value[key] === "string") value[key] = "";
      else if (typeof value[key] === "number") value[key] = 0;
      else if (typeof value[key] === "boolean") value[key] = false;
      else if (value[key] && typeof value[key] === "object") pending.push(value[key]);
    }
  }
}

export function assertPassword(password, { confirm } = {}) {
  if (typeof password !== "string") throw new Error("Journal password must be text.");
  if (confirm != null && confirm !== password) throw new Error("The two passwords do not match.");
}

function requireSubtle() {
  if (typeof crypto === "undefined" || !crypto.subtle) {
    throw new Error("Web Crypto is unavailable. Open this file in a current browser (a secure context).");
  }
  return crypto.subtle;
}

// The PBKDF2 salt is derived from the password itself (domain-separated), not
// generated: the journal file stays a pure function of what the user typed.
// Salts still differ between passwords, so no precomputed table can be shared
// from one password to the next.
async function deriveMasterBits(password, iterations, saltPrefix = JOURNAL_SALT_PREFIX) {
  const subtle = requireSubtle();
  const ikm = encoder.encode(password);
  const saltInput = encoder.encode(saltPrefix + password);
  let baseKey;
  try {
    const salt = new Uint8Array(await subtle.digest("SHA-256", saltInput));
    try {
      baseKey = await subtle.importKey("raw", ikm, "PBKDF2", false, ["deriveBits"]);
      return new Uint8Array(await subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations }, baseKey, 512));
    } finally {
      wipeBytes(salt);
    }
  } finally {
    wipeBytes(ikm);
    wipeBytes(saltInput);
  }
}

// One PBKDF2 run yields 512 bits: the first half keys AES-GCM, the second
// keys the HMAC that derives IVs. Both are imported non-extractable.
export async function deriveJournalKeys(password, iterations = JOURNAL_ITERATIONS) {
  if (typeof password !== "string") throw new Error("Journal password must be text.");
  if (!Number.isInteger(iterations) || iterations < JOURNAL_MIN_ITERATIONS || iterations > JOURNAL_MAX_ITERATIONS) {
    throw new Error("This journal file uses an unsupported key-derivation cost.");
  }
  const subtle = requireSubtle();
  const master = await deriveMasterBits(password, iterations);
  try {
    const encKey = await subtle.importKey("raw", master.subarray(0, 32), { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
    const ivKey = await subtle.importKey("raw", master.subarray(32), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    return { encKey, ivKey, iterations, passwordProtected: password.length > 0 };
  } finally {
    wipeBytes(master);
  }
}

// The nonce history file uses the Journal's construction under its own salt
// prefix, so its key never equals a Journal key. The salt comes from the
// passphrase, not from randomness (EntropyLab never calls a random-number
// generator), so the same passphrase gives the same key in every file and for
// every user: an attacker can grind common passphrases once for all files, and
// the same history under the same passphrase encrypts to the same file. That is
// the deliberate price of not trusting a random-number generator. Use a long,
// unique passphrase.
export async function deriveNonceHistoryKeys(passphrase, iterations = JOURNAL_ITERATIONS) {
  if (typeof passphrase !== "string" || !passphrase.length) throw new Error("Nonce history passphrase must be text.");
  if (!Number.isInteger(iterations) || iterations < JOURNAL_MIN_ITERATIONS || iterations > JOURNAL_MAX_ITERATIONS) {
    throw new Error("This nonce history file uses an unsupported key-derivation cost.");
  }
  const subtle = requireSubtle();
  const master = await deriveMasterBits(passphrase, iterations, NONCE_HISTORY_SALT_PREFIX);
  try {
    const encKey = await subtle.importKey("raw", master.subarray(0, 32), { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
    const ivKey = await subtle.importKey("raw", master.subarray(32), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    return { encKey, ivKey, iterations, domain: "nonce-history" };
  } finally {
    wipeBytes(master);
  }
}

export function emptyDocument() {
  return { version: JOURNAL_VERSION, nextId: 1, entries: [] };
}

export function normalizeEntry(entry, now = new Date()) {
  const method = String(entry?.method || "").trim();
  if (!METHODS.includes(method)) throw new Error("Journal method must be dice, coin, hex, brain, seed, or cards.");
  const bounded = (value, what) => {
    const text = String(value ?? "");
    if (text.length > JOURNAL_MAX_TEXT_LENGTH) throw new Error(`A journal entry's ${what} is too large.`);
    return text;
  };
  const label = bounded(entry?.label, "label").trim();
  if (!label) throw new Error("Every journal entry needs a label.");
  const created = entry?.created ? String(entry.created) : now.toISOString();
  if (!/^\d{4}-\d{2}-\d{2}T/.test(created)) throw new Error("Journal timestamp must be ISO-8601.");
  const walletId = entry?.walletId == null || entry.walletId === "" ? null : Number(entry.walletId);
  if (walletId != null && (!Number.isInteger(walletId) || walletId < 0)) throw new Error("Session wallet id must be a whole number.");
  const normalized = {
    id: Number.isSafeInteger(entry?.id) && entry.id > 0 ? entry.id : 0,
    method,
    input: bounded(entry?.input, "input"),
    phrase: bounded(entry?.phrase, "phrase"),
    label,
    notes: bounded(entry?.notes, "notes"),
    created,
    walletId,
    walletName: bounded(entry?.walletName, "wallet name"),
    fingerprint: bounded(entry?.fingerprint, "fingerprint").toLowerCase(),
  };
  const variantField = METHOD_VARIANT_FIELD[method] || "";
  for (const field of Object.keys(ENTRY_VARIANTS)) {
    const variant = field === variantField ? normalizeEntryVariant(field, entry?.[field]) : "";
    if (variant) normalized[field] = variant;
  }
  return normalized;
}

export function addEntry(doc, fields, now = new Date()) {
  if (!doc || !Array.isArray(doc.entries)) throw new Error("Journal document is missing.");
  if (doc.entries.length >= JOURNAL_MAX_ENTRIES) throw new Error(`A journal holds at most ${JOURNAL_MAX_ENTRIES} entries.`);
  // The counter is repaired on open, but a document built elsewhere could
  // still carry one below an existing id.
  const highest = doc.entries.reduce((max, entry) => Math.max(max, Number(entry?.id) || 0), 0);
  // Above 2**53 a counter stops advancing; refuse before the document changes
  // so a failed add leaves a saveable state behind.
  const id = Math.max(Number.isSafeInteger(doc.nextId) && doc.nextId > 0 ? doc.nextId : 1, highest + 1);
  if (!Number.isSafeInteger(id)) throw new Error("Journal entry ids are past the safe integer range.");
  const entry = normalizeEntry({ ...fields, id }, now);
  doc.entries = [...doc.entries, entry];
  doc.nextId = entry.id + 1;
  return entry;
}

export function replaceEntry(doc, id, fields) {
  if (!doc || !Array.isArray(doc.entries)) throw new Error("Journal document is missing.");
  const index = doc.entries.findIndex((entry) => entry.id === id);
  if (index < 0) throw new Error("That journal entry is not in this file.");
  const previous = doc.entries[index];
  const entry = normalizeEntry({ ...previous, ...fields, id: previous.id, created: previous.created });
  const next = doc.entries.slice();
  wipeEntry(previous);
  next[index] = entry;
  doc.entries = next;
  return entry;
}

export function removeEntry(doc, id) {
  if (!doc || !Array.isArray(doc.entries)) throw new Error("Journal document is missing.");
  const index = doc.entries.findIndex((entry) => entry.id === id);
  if (index < 0) throw new Error("That journal entry is not in this file.");
  const next = doc.entries.slice();
  wipeEntry(next[index]);
  next.splice(index, 1);
  doc.entries = next;
}

export function searchEntries(doc, query) {
  const entries = doc?.entries || [];
  const needle = String(query ?? "").trim().toLowerCase();
  if (!needle) return entries.slice();
  return entries.filter((entry) => String(entry.label || "").toLowerCase().includes(needle));
}

// The phrase is the key's words as text; app.js builds it from the wallet's
// entropy bytes (#546 B2).
export function snapshotFromKeyState(state, phrase = state?.result?.mnemonic || "") {
  if (!state || state.isLab) return null;
  const fields = state.fields || {};
  const mode = state.mode || "";
  let method = "seed";
  let input = "";
  let variants = {};
  if (mode === "dice") {
    method = "dice";
    variants.diceMethod = normalizeEntryVariant("diceMethod", state.diceMethod) || "coldcard";
    if (state.diceMethod === "dplus") input = fields.dplusDice || "";
    else if (state.diceMethod === "bitbox") input = fields.bitboxDice || "";
    else if (state.diceMethod === "coleman" && Object.prototype.hasOwnProperty.call(fields, "colemanDice")) input = fields.colemanDice || "";
    else input = fields.dice || "";
  } else if (mode === "cards") {
    method = "cards";
    variants.cardMethod = normalizeEntryVariant("cardMethod", state.cardMethod) || "hashed";
    input = state.cardMethod === "direct" ? fields.directCards || "" : fields.cards || "";
  } else if (mode === "hex") {
    method = "hex";
    const format = state.entropyFormat || "hex";
    input = fields[format] || fields.hex || "";
    variants.entropyFormat = fields[format] ? normalizeEntryVariant("entropyFormat", format) || "hex" : "hex";
  } else if (mode === "seed") {
    method = "seed";
    variants.seedMethod = normalizeEntryVariant("seedMethod", state.seedMethod) || "words";
    input = state.seedMethod === "numbers" ? fields.seedNumbers || "" : fields.seed || "";
  } else if (mode === "key") {
    const kind = fields.keyKind || "";
    if (kind === "brain") {
      method = "brain";
      input = (fields.privateKeys && fields.privateKeys.brain) || fields.key || fields.brainLab || "";
    } else {
      method = "seed";
      input = (fields.privateKeys && (fields.privateKeys[kind] || fields.privateKeys.wif)) || fields.key || "";
    }
  }
  if (!String(input).trim() && !String(phrase).trim()) return null;
  return {
    method,
    ...variants,
    input: String(input),
    phrase: String(phrase),
    label: String(state.name || state.result?.masterFingerprint || "").trim(),
    notes: fields.pass ? "BIP-39 passphrase was in effect on the linked key. The passphrase itself is not stored here unless you paste it." : "",
    walletId: state.id,
    walletName: String(state.name || ""),
    fingerprint: String(state.result?.masterFingerprint || "").toLowerCase(),
  };
}

const KEY_SNAPSHOT_MATCH_FIELDS = Object.freeze([
  "method",
  "diceMethod",
  "entropyFormat",
  "cardMethod",
  "seedMethod",
  "input",
  "phrase",
  "label",
  "notes",
  "walletName",
  "fingerprint",
]);

// Session wallet ids are intentionally excluded: they are only meaningful in
// the current page and may be reused when a journal is opened later.
export function keySnapshotMatchesEntry(entry, snapshot) {
  if (!entry || !snapshot) return false;
  return KEY_SNAPSHOT_MATCH_FIELDS.every((field) => {
    let left = String(entry[field] ?? ""), right = String(snapshot[field] ?? "");
    if (field === "fingerprint") {
      left = left.toLowerCase();
      right = right.toLowerCase();
    }
    return left === right;
  });
}

export function syncKeySnapshots(doc, snapshots, associations, now = new Date()) {
  if (!doc || !Array.isArray(doc.entries)) throw new Error("Journal document is missing.");
  if (!(associations instanceof Map)) throw new Error("Journal key associations are missing.");
  const result = { added: 0, updated: 0, matched: 0 };
  const claimedEntryIds = new Set();
  for (const snapshot of snapshots || []) {
    if (!snapshot || snapshot.walletId == null || snapshot.walletId === "") continue;
    const stateId = Number(snapshot.walletId);
    if (!Number.isInteger(stateId) || stateId < 0) continue;
    let entryId = associations.get(stateId);
    let entry = entryId == null || claimedEntryIds.has(entryId) ? null : doc.entries.find((item) => item.id === entryId);
    if (!entry && entryId != null) associations.delete(stateId);
    if (entry) {
      claimedEntryIds.add(entry.id);
      if (keySnapshotMatchesEntry(entry, snapshot)) {
        result.matched++;
      } else {
        entry = replaceEntry(doc, entry.id, snapshot);
        result.updated++;
      }
    } else {
      entry = doc.entries.find((item) => !claimedEntryIds.has(item.id) && keySnapshotMatchesEntry(item, snapshot));
      if (entry) result.matched++;
      else {
        entry = addEntry(doc, snapshot, now);
        result.added++;
      }
      associations.set(stateId, entry.id);
      claimedEntryIds.add(entry.id);
    }
  }
  return result;
}

export function encodeFile({ iv, ciphertext, iterations = JOURNAL_ITERATIONS }) {
  if (!(iv instanceof Uint8Array) || iv.length !== IV_BYTES) throw new Error("Journal IV must be 12 bytes.");
  if (!(ciphertext instanceof Uint8Array) || !ciphertext.length) throw new Error("Journal ciphertext is missing.");
  if (!Number.isInteger(iterations) || iterations < JOURNAL_MIN_ITERATIONS || iterations > JOURNAL_MAX_ITERATIONS) throw new Error("Journal iteration count is out of range.");
  return {
    entropylabJournal: JOURNAL_VERSION,
    kdf: JOURNAL_KDF,
    iterations,
    cipher: JOURNAL_CIPHER,
    iv: hexCoder.encode(iv),
    ciphertext: hexCoder.encode(ciphertext),
  };
}

export function parseFile(text) {
  if (typeof text === "string" && text.length > JOURNAL_MAX_FILE_LENGTH) throw new Error("That journal file is too large to open.");
  let parsed;
  try {
    parsed = typeof text === "string" ? JSON.parse(text) : text;
  } catch {
    throw new Error("That file is not valid JSON.");
  }
  if (!parsed || parsed.entropylabJournal !== JOURNAL_VERSION) throw new Error("That file is not an EntropyLab journal.");
  if (parsed.kdf !== JOURNAL_KDF || parsed.cipher !== JOURNAL_CIPHER) throw new Error("This journal uses an unsupported cipher.");
  if (!Number.isInteger(parsed.iterations) || parsed.iterations < JOURNAL_MIN_ITERATIONS || parsed.iterations > JOURNAL_MAX_ITERATIONS) {
    throw new Error("This journal uses an unsupported key-derivation cost.");
  }
  let iv, ciphertext;
  try {
    iv = hexCoder.decode(String(parsed.iv || ""));
    ciphertext = hexCoder.decode(String(parsed.ciphertext || ""));
  } catch {
    throw new Error("That journal file is missing its IV or ciphertext.");
  }
  if (iv.length !== IV_BYTES || !ciphertext.length) {
    throw new Error("That journal file is missing its IV or ciphertext.");
  }
  return { iv, ciphertext, iterations: parsed.iterations };
}

export function parseDocument(plain) {
  if (plain.length > JOURNAL_BACKUP_MAX_TEXT_LENGTH) throw new Error("The journal file is too large to open.");
  let parsed;
  try {
    parsed = JSON.parse(plain);
  } catch {
    if (plain.length > JOURNAL_MAX_TEXT_LENGTH) throw new Error("The journal file is too large to open.");
    throw new Error("The journal file is corrupt.");
  }
  if (parsed?.version !== JOURNAL_BACKUP_VERSION && plain.length > JOURNAL_MAX_TEXT_LENGTH) throw new Error("The journal file is too large to open.");
  if (!parsed || ![JOURNAL_VERSION, JOURNAL_BACKUP_VERSION].includes(parsed.version) || !Array.isArray(parsed.entries)) {
    throw new Error("The journal file is corrupt.");
  }
  if (parsed.entries.length > JOURNAL_MAX_ENTRIES) {
    throw new Error(`A journal holds at most ${JOURNAL_MAX_ENTRIES} entries.`);
  }
  const nextId = Number.isSafeInteger(parsed.nextId) && parsed.nextId > 0 ? parsed.nextId : 1;
  const entries = parsed.entries.map((entry) => normalizeEntry(entry));
  // The id keys the list: the view, edit and delete paths take the first
  // match, so a repeat would make one entry unreachable, and id 0 is falsy at
  // the editor's add-or-replace fork. An id that is missing or outside the
  // safe range is given the lowest free positive one, which keeps the entry
  // editable in place. `nextId` is only a counter, so a stale one is repaired.
  const ids = new Set();
  for (const entry of entries) {
    if (!entry.id) continue;
    if (ids.has(entry.id)) throw new Error("That journal file has duplicate entry ids.");
    ids.add(entry.id);
  }
  let spare = 0;
  for (const entry of entries) {
    if (entry.id) continue;
    do spare++; while (ids.has(spare));
    entry.id = spare;
    ids.add(spare);
  }
  const highest = Math.max(0, ...ids);
  const doc = { version: parsed.version, nextId: Math.max(nextId, highest + 1), entries };
  if (parsed.version === JOURNAL_BACKUP_VERSION) {
    try {
      doc.backup = parseBackup(parsed.backup);
    } catch (error) {
      wipeDocument(doc);
      throw error;
    } finally {
      wipeBackup(parsed.backup);
    }
  }
  return doc;
}

function parseBackup(value) {
  const record = (item) => item && typeof item === "object" && !Array.isArray(item);
  if (!record(value) || typeof value.notebook !== "string" || typeof value.keyManager !== "string") {
    throw new Error("The complete journal backup is corrupt.");
  }
  const backup = {};
  try {
    backup.notebook = parseNotebook(value.notebook);
    backup.keyManager = parseKeyVault(value.keyManager);
    // Complete restore converts passphrase text to runtime bytes only after
    // parsing succeeds. Do not allow JSON objects to reach that conversion.
    for (const key of [...backup.keyManager.keys, ...backup.keyManager.ignoredKeys]) {
      if (Object.hasOwn(key.fields, "pass") && typeof key.fields.pass !== "string") throw new Error("A journal backup key's passphrase must be text.");
    }
    const validIndex = (index) => Number.isSafeInteger(index) && index >= 0 && index < backup.keyManager.keys.length;
    if (!Array.isArray(value.includedKeys) || !value.includedKeys.every(validIndex) || new Set(value.includedKeys).size !== value.includedKeys.length) {
      throw new Error("The journal backup has an invalid key selection.");
    }
    if (value.activeKey !== null && !validIndex(value.activeKey)) throw new Error("The journal backup has an invalid active key.");
    backup.includedKeys = value.includedKeys.slice();
    backup.activeKey = value.activeKey;
    backup.snapshot = normalizeSnapshot(value.snapshot);
    if (!Array.isArray(value.log) || value.log.length > JOURNAL_LOG_LIMIT) throw new Error("The journal backup has an invalid debug log.");
    const discarded = Object.hasOwn(value, "logDiscarded") ? value.logDiscarded : 0;
    if (!Number.isSafeInteger(discarded) || discarded < 0) throw new Error("The journal backup has an invalid discarded debug event count.");
    backup.logDiscarded = discarded;
    backup.log = [];
    let logBytes = 2;
    for (let event of value.log) {
      if (!record(event) || ["at", "tool", "action", "detail"].some((field) => typeof event[field] !== "string" || event[field].length > 300)) {
        throw new Error("The journal backup has an invalid debug log event.");
      }
      const saved = { at: event.at, tool: event.tool, action: event.action, detail: event.detail };
      backup.log.push(saved);
      logBytes += logEventBytes(saved) + (backup.log.length > 1 ? 1 : 0);
      if (logBytes > JOURNAL_LOG_MAX_BYTES) throw new Error(`The journal backup debug log exceeds the ${JOURNAL_LOG_MAX_BYTES / 1024} KiB limit. Open it in the version that saved it to export or clear the log first.`);
    }
    return backup;
  } catch (error) {
    wipeBackup(backup);
    throw error;
  }
}

// The IV is a synthetic nonce — HMAC-SHA-256 of the plaintext under its own
// derived key. The same password and entries produce the same file; two
// different plaintexts share an IV only on an HMAC collision. No randomness
// is generated, matching the rest of EntropyLab.
async function sealPlainText(plainText, keys) {
  const { iv, ciphertext } = await sealBytesWithKeys(plainText, keys);
  const file = encodeFile({ iv, ciphertext, iterations: keys.iterations });
  // parseFile caps the text it is handed, and every download writes
  // JSON.stringify(file, null, 2) + "\n": a plaintext under the cap can
  // still grow past the file cap through UTF-8 expansion and hex coding.
  // Refuse here so a save never produces a file the reader rejects.
  if (JSON.stringify(file, null, 2).length + 1 > JOURNAL_MAX_FILE_LENGTH) {
    throw new Error("The journal is too large to save as one file.");
  }
  return file;
}

// Shared with nonce-history.js, which seals under its own keys
// (deriveNonceHistoryKeys).
export async function sealBytesWithKeys(plainText, keys) {
  if (!keys?.encKey || !keys?.ivKey) throw new Error("Unlock the journal before saving.");
  const subtle = requireSubtle();
  const plain = encoder.encode(plainText);
  try {
    const tag = new Uint8Array(await subtle.sign("HMAC", keys.ivKey, plain));
    try {
      const iv = tag.slice(0, IV_BYTES);
      const ciphertext = new Uint8Array(await subtle.encrypt({ name: "AES-GCM", iv }, keys.encKey, plain));
      return { iv, ciphertext };
    } finally {
      wipeBytes(tag);
    }
  } finally {
    wipeBytes(plain);
  }
}

export async function openBytesWithKeys({ iv, ciphertext }, keys) {
  if (!keys?.encKey || !keys?.ivKey) throw new Error("Derive the keys before opening the file.");
  const subtle = requireSubtle();
  let plainBytes;
  try {
    plainBytes = new Uint8Array(await subtle.decrypt({ name: "AES-GCM", iv }, keys.encKey, ciphertext));
  } catch {
    const error = new Error("NONCE_HISTORY_WRONG_KEY");
    error.code = "NONCE_HISTORY_WRONG_KEY";
    throw error;
  }
  try {
    return decoder.decode(plainBytes);
  } finally {
    wipeBytes(plainBytes);
  }
}

export async function sealDocument(doc, keys) {
  const plain = JSON.stringify({
    version: JOURNAL_VERSION,
    nextId: doc.nextId,
    entries: doc.entries,
  });
  // parseDocument refuses a plaintext over the read cap, so a save must not
  // create a file that the app then reports as too large to open.
  if (plain.length > JOURNAL_MAX_TEXT_LENGTH) throw new Error("The journal is too large to save as one file.");
  return sealPlainText(plain, keys);
}

export async function sealBackup(doc, keys, backup) {
  // Validate and normalize a private copy before sealing. In particular, the
  // Key Manager parser strips cached outputs and verification claims on save
  // as well as on open; only source inputs/settings belong in a backup.
  const normalized = parseDocument(JSON.stringify({
    version: JOURNAL_BACKUP_VERSION,
    nextId: doc.nextId,
    entries: doc.entries,
    backup,
  }));
  try {
    const saved = normalized.backup;
    const plain = JSON.stringify({
      version: JOURNAL_BACKUP_VERSION,
      nextId: normalized.nextId,
      entries: normalized.entries,
      backup: {
        notebook: serializeNotebook(saved.notebook),
        keyManager: serializeKeyVault(saved.keyManager.keys, saved.keyManager.ignoredKeys),
        includedKeys: saved.includedKeys,
        activeKey: saved.activeKey,
        snapshot: saved.snapshot,
        log: saved.log,
        logDiscarded: saved.logDiscarded,
      },
    });
    if (plain.length > JOURNAL_BACKUP_MAX_TEXT_LENGTH) throw new Error("The journal is too large to save as one file.");
    return await sealPlainText(plain, keys);
  } finally {
    wipeDocument(normalized);
  }
}

export async function sealExport(kind, content, keys) {
  if (!JOURNAL_EXPORT_KINDS.has(kind)) throw new Error("That Journal export type is not supported.");
  const file = await sealPlainText(JSON.stringify({
    entropylabJournalExport: JOURNAL_EXPORT_VERSION,
    kind,
    content: String(content ?? ""),
  }), keys);
  return { ...file, entropylabJournalExport: JOURNAL_EXPORT_VERSION };
}

export async function openExport(file, keys) {
  let outer;
  try {
    outer = typeof file === "string" ? JSON.parse(file) : file;
  } catch {
    throw new Error("That encrypted export is not valid JSON.");
  }
  if (!outer || outer.entropylabJournalExport !== JOURNAL_EXPORT_VERSION) throw new Error("That file is not an encrypted Journal export.");
  if (!keys?.encKey || !keys?.ivKey) throw new Error("Open or create the journal before importing an encrypted export.");
  const parsed = parseFile(outer);
  if (parsed.iterations !== keys.iterations) throw new Error("That encrypted export uses a different journal password.");
  const subtle = requireSubtle();
  let plainBytes;
  try {
    plainBytes = new Uint8Array(await subtle.decrypt({ name: "AES-GCM", iv: parsed.iv }, keys.encKey, parsed.ciphertext));
  } catch {
    throw new Error("That encrypted export uses a different journal password, or the file is damaged.");
  }
  try {
    let payload;
    try {
      payload = JSON.parse(decoder.decode(plainBytes));
    } catch {
      throw new Error("The encrypted Journal export is corrupt.");
    }
    if (!payload || payload.entropylabJournalExport !== JOURNAL_EXPORT_VERSION || !JOURNAL_EXPORT_KINDS.has(payload.kind) || typeof payload.content !== "string") {
      throw new Error("The encrypted Journal export is corrupt.");
    }
    return { kind: payload.kind, content: payload.content };
  } finally {
    wipeBytes(plainBytes);
    wipeBytes(parsed.iv);
    wipeBytes(parsed.ciphertext);
  }
}

export async function openDocument(file, password) {
  const parsed = parseFile(file);
  const keys = await deriveJournalKeys(password, parsed.iterations);
  const subtle = requireSubtle();
  let plainBytes;
  try {
    plainBytes = new Uint8Array(await subtle.decrypt({ name: "AES-GCM", iv: parsed.iv }, keys.encKey, parsed.ciphertext));
  } catch {
    throw new Error("The password is incorrect, or the journal file is damaged.");
  }
  try {
    return { keys, doc: parseDocument(decoder.decode(plainBytes)) };
  } finally {
    wipeBytes(plainBytes);
    wipeBytes(parsed.iv);
    wipeBytes(parsed.ciphertext);
  }
}

export async function createDocument(password, confirm) {
  assertPassword(password, { confirm });
  return { keys: await deriveJournalKeys(password), doc: emptyDocument() };
}
