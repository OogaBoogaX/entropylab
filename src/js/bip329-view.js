// Session-wide, independent of the active multisig. No automatic import,
// storage, Journal entries or attachment to a descriptor (test/bip329.test.mjs).
import { t } from "./i18n.js";
import { LABEL_BYTES, exportLabels, reviewLabels } from "./bip329.js";

export function mountWalletLabels({ doc, allowed, download }) {
  const panel = doc.getElementById("wallet-labels");
  const el = (id) => doc.getElementById("wallet-labels-" + id);
  const file = el("file");
  let current = [], pending = null, index = 0, epoch = 0, reading = false;
  const permitted = () => {
    try { return allowed() === true; } catch { return false; }
  };
  const conceal = () => {
    el("comparison").hidden = true;
    el("reveal").setAttribute("aria-expanded", "false");
    el("reveal").textContent = t("Show conflicts");
    el("before").textContent = el("after").textContent = "";
  };
  function reset(message = "") {
    epoch++;
    reading = false;
    pending = null;
    index = 0;
    file.value = "";
    conceal();
    el("review").hidden = el("backup-warning").hidden = el("thaw").hidden = true;
    el("thaw").textContent = el("issues").textContent = el("position").textContent = "";
    el("export").disabled = el("clear").disabled = !current.length;
    el("count").textContent = t("Session records: {n}. Frozen outputs: {frozen}.", {
      n: current.length, frozen: current.filter((row) => row.spendable === false).length,
    });
    el("status").textContent = message;
  }
  const lockNotice = () => t("Wallet labels may include private scan keys, so this panel works only offline. Any labels held in this session were cleared. Go offline and open your label files or backup again.");
  const wipe = (message) => {
    // The page-wide reconnect wipe runs before recheck(): notice the discarded
    // session here, before reset removes the evidence that anything was held.
    const showLockNotice = message === undefined && (reading || pending || current.length) && !permitted();
    current = [];
    reset(message);
    if (showLockNotice) el("status").textContent = lockNotice();
  };
  const locked = () => wipe(lockNotice());
  const recheck = () => {
    if ((reading || pending || current.length) && !permitted()) locked();
  };

  function offer(sources, { fromBackup = false } = {}) {
    panel.open = true;
    if (!permitted()) return locked();
    reset();
    try {
      pending = reviewLabels(current, sources);
    } catch {
      reset(t("Too much label data. Keep files and the combined export within 1 MiB and 10,000 lines."));
      return;
    }
    const { accepted, conflicts, issues, thawLines } = pending;
    el("status").textContent = t("Ready to import: {n}. Skipped: {skipped}. Conflicts: {conflicts}.", {
      n: accepted, skipped: issues.length, conflicts: conflicts.length,
    });
    el("issues").hidden = !issues.length;
    if (issues.length) {
      const lines = issues.slice(0, 20).map(({ line }) => line).join(", ");
      el("issues").textContent = t("Skipped malformed, unsupported or empty records on lines {lines} (up to 20 shown).", { lines });
    }
    el("thaw").hidden = !thawLines.length;
    el("thaw").textContent = thawLines.length ? t("These lines change a frozen output to spendable: {lines} (up to 20 shown). Check them before you import, or press Cancel.", {
      lines: thawLines.slice(0, 20).join(", "),
    }) : "";
    el("conflicts").hidden = el("replace").hidden = !conflicts.length;
    el("apply").hidden = conflicts.length > 0;
    el("apply").disabled = accepted === 0;
    el("backup-warning").hidden = !fromBackup;
    el("review").hidden = false;
  }

  const show = (n) => {
    if (!pending?.conflicts[n]) return;
    if (!permitted()) return locked();
    index = n;
    const { line, before, after } = pending.conflicts[n];
    el("position").textContent = t("Conflict {n} of {total} on line {line}", { n: n + 1, total: pending.conflicts.length, line });
    // Do not expose a scan key just to distinguish changes to its label.
    const display = (row) => JSON.stringify(row.type === "spscan" ? { ...row, ref: "…" } : row)
      .replace(/[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/g, (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"));
    el("before").textContent = display(before);
    el("after").textContent = display(after);
    el("previous").disabled = n === 0;
    el("next").disabled = n + 1 === pending.conflicts.length;
    el("reveal").textContent = t("Hide conflicts");
    el("reveal").setAttribute("aria-expanded", "true");
    el("comparison").hidden = false;
  };
  const commit = (replace) => {
    if (!pending?.accepted || replace !== Boolean(pending.conflicts.length)) return;
    if (!permitted()) return locked();
    current = pending.records;
    reset(t("Labels imported into this session. Export them before leaving."));
  };

  el("open").onclick = () => permitted() ? file.click() : locked();
  file.addEventListener("change", async () => {
    const chosen = file.files?.[0];
    if (!chosen) return;
    if (!permitted()) return locked();
    reset();
    if (chosen.size > LABEL_BYTES) return reset(t("Choose a label file of at most 1 MiB."));
    const ticket = epoch;
    reading = true;
    el("clear").disabled = false;
    let bytes;
    try {
      bytes = new Uint8Array(await chosen.arrayBuffer());
      if (ticket !== epoch) return;
      if (!permitted()) return locked();
      offer([new TextDecoder("utf-8", { fatal: true }).decode(bytes)]);
    } catch {
      if (ticket === epoch) reset(t("Could not read this file as UTF-8 JSON Lines."));
    } finally {
      bytes?.fill(0);
    }
  });
  el("reveal").onclick = () => el("comparison").hidden ? show(index) : conceal();
  el("previous").onclick = () => show(index - 1);
  el("next").onclick = () => show(index + 1);
  el("apply").onclick = () => commit(false);
  el("replace").onclick = () => commit(true);
  el("cancel").onclick = () => reset();
  el("clear").onclick = () => wipe();
  el("export").onclick = () => {
    if (!current.length) return;
    if (!permitted()) return locked();
    const bytes = new TextEncoder().encode(exportLabels(current));
    try { download(bytes, "wallet-labels.jsonl"); } finally { bytes.fill(0); }
  };
  doc.addEventListener("hodl:conceal", conceal);
  panel.addEventListener("toggle", () => { if (!panel.open) conceal(); });
  reset();
  return { offer, wipe, recheck, permitted };
}
