// The app's one clipboard writer. Every copy control hands its text here at
// the moment of the click (a secret is built for the copy and not kept on the
// control, #546 B3), and shows its own confirmation only when the promise
// says the clipboard really took the text.
//
// The Clipboard API is used when the page has it. Where it is missing or
// refuses (older browsers, some app views, file:// origins), a hidden
// read-only field carries the text just long enough for execCommand("copy"),
// then is emptied and removed, whether the copy worked or threw. A modal
// passes itself as `host` so the field, and the focus select() gives it,
// stay inside its focus trap. Removing the focused field drops focus to the
// body, outside a modal's trap and Escape handler, so focus then goes back
// to whatever held it before the copy.
import { t as hodlTText } from "./i18n.js";
import { appClipboardClear, appClipboardGeneration, appClipboardHas, appClipboardOwnCopy } from "./app-clipboard.js";

const fallbackCopy = (text, host) => {
  const focused = document.activeElement;
  const field = document.createElement("textarea");
  field.value = text;
  field.setAttribute("readonly", "");
  field.style.position = "fixed";
  field.style.left = "-9999px";
  host.append(field);
  field.select();
  try {
    // The copy event this fires is the app's own: the generation check
    // below decides what it ends, not the app clipboard's copy listener.
    return appClipboardOwnCopy(() => document.execCommand("copy")) === true;
  } catch {
    return false;
  } finally {
    field.value = "";
    field.remove();
    if (focused && focused !== document.activeElement) focused.focus?.({ preventScroll: true });
  }
};

// Whether this page has put anything on the clipboard, as far as the page
// can know: a page cannot read the clipboard, so if the user copied
// something else in another app since, End session will replace that newer
// item with "" too. The direction is privacy-safe — it never skips a
// clipboard the page might have written.
let wroteClipboard = false;

// End session is one-way: no new copy may be submitted after it starts, and
// a native write that rejects late must not resurrect its text through the
// fallback. Writes already submitted still settle through the tracking below.
let sessionEnding = false;

// A native write cannot be retracted once submitted. Track it so End session
// waits for its outcome; only a fulfilled write marks the clipboard as ours.
const pendingWrites = new Set();
// The early clear uses this count to tell whether a write re-established
// ownership after that clear started.
let writesLanded = 0;
const trackWrite = (write) => {
  const pending = Promise.resolve(write).then(() => {
    wroteClipboard = true;
    writesLanded += 1;
  }).finally(() => pendingWrites.delete(pending));
  pendingWrites.add(pending);
  return pending;
};

// A write still pending at End session's deadline can put its text back after
// the clear. Each such write gets one late clear if it fulfills.
let lateClear = null;

const clearClipboardNow = async (host) => {
  const writeText = navigator.clipboard?.writeText;
  let cleared = false;
  if (typeof writeText === "function") {
    let timer;
    const deadline = new Promise((resolve) => { timer = setTimeout(() => resolve(false), 1000); });
    try {
      // The clear can stall on the same permission prompt as the copy. Bound
      // it so the fallback still runs and End session can finish.
      cleared = await Promise.race([
        (async () => {
          await writeText.call(navigator.clipboard, "");
          return true;
        })(),
        deadline,
      ]);
    } catch {
      // A refused clear uses the fallback below.
    } finally {
      clearTimeout(timer);
    }
  }
  if (!cleared) cleared = fallbackCopy(" ", host);
  return cleared;
};

// Starting another copy does not disarm the token: the late clear can wipe
// that newer copy too (the user can copy it again), but a stalled private
// write must not survive End session. A second End session replaces the token.
const armLateClear = (host) => {
  const token = { writes: new Set(pendingWrites) };
  lateClear = token;
  for (const write of token.writes) {
    write.then(async () => {
      if (lateClear !== token || !token.writes.has(write)) return;
      token.writes.delete(write);
      // A refused or superseded late clear leaves ownership set so a later clear can retry.
      const landedAtClear = writesLanded;
      if (await clearClipboardNow(host) && writesLanded === landedAtClear) wroteClipboard = false;
    }, () => {
      token.writes.delete(write);
    }).catch(() => {});
  }
};

export const copyText = async (text, { host = document.body, isCurrent = () => true } = {}) => {
  if (!text || sessionEnding || !isCurrent()) return false;
  // Copying something else ends what is on EntropyLab's clipboard, but only
  // what was there when this copy began: a private copy made while the
  // browser decided this one is newer, and stays.
  const generation = appClipboardGeneration();
  const endAppClipboard = () => {
    if (appClipboardHas() && appClipboardGeneration() === generation) appClipboardClear();
  };
  const writeText = navigator.clipboard?.writeText;
  if (typeof writeText === "function") {
    try {
      await trackWrite(writeText.call(navigator.clipboard, text));
      endAppClipboard();
      return true;
    } catch {}
  }
  // A source can be cleared while the browser decides a native request.
  // That request cannot be retracted, but an invalidated source or End
  // session must not start a fresh fallback.
  if (sessionEnding || !isCurrent()) return false;
  const copied = fallbackCopy(text, host);
  if (copied) {
    wroteClipboard = true;
    endAppClipboard();
  }
  return copied;
};

// Image clipboard support is checked where the write happens, so every image
// copy control gets the same answer. A throwing capability check fails closed.
export const canCopyImage = () => {
  try {
    return typeof ClipboardItem === "function" && typeof navigator !== "undefined" &&
      typeof navigator.clipboard?.write === "function" && ClipboardItem.supports?.("image/png") !== false;
  } catch {
    return false;
  }
};

// There is no execCommand fallback for a Blob. Only a completed write marks
// the clipboard as ours; every failure rejects so the caller can show its own
// failure note instead of claiming a copy or silently choosing another export.
export const copyImage = async (blob) => {
  if (sessionEnding) throw new Error("CLIPBOARD_SESSION_ENDING");
  if (!canCopyImage()) throw new Error("CLIPBOARD_IMAGE_UNSUPPORTED");
  const generation = appClipboardGeneration();
  await trackWrite(navigator.clipboard.write([new ClipboardItem({ "image/png": blob })]));
  if (appClipboardHas() && appClipboardGeneration() === generation) appClipboardClear();
};

// End session: replaces the clipboard's current item when this page wrote
// it. The Clipboard API takes an empty string; the fallback needs a
// selection, so it copies one space. Clipboard history and sync keep their
// own copies of earlier items, which no page can reach. Resolves true only
// when the clipboard was cleared and no earlier write is still pending;
// false when there was nothing of ours on it, the browser refused, or a
// pending write can still land after the clear.
export const clearClipboard = async ({ host = document.body } = {}) => {
  sessionEnding = true;
  // If the page already owns the clipboard, submit the first clear in the
  // confirm click's activation. Its result is remembered below; the pending
  // write wait still decides whether another clear is needed.
  const landedAtClear = writesLanded;
  const firstClear = wroteClipboard ? clearClipboardNow(host).then((cleared) => {
    if (cleared && writesLanded === landedAtClear) wroteClipboard = false;
    return cleared;
  }) : null;
  // A write submitted before End session can still land after an early clear.
  // Wait for every such write before deciding whether the clipboard is ours,
  // with one total deadline so an open permission prompt cannot hang the wait.
  const hadPendingWrites = pendingWrites.size > 0;
  if (hadPendingWrites) {
    let timer;
    const deadline = new Promise((resolve) => { timer = setTimeout(resolve, 2000); });
    const settled = (async () => {
      while (pendingWrites.size) await Promise.allSettled([...pendingWrites]);
    })();
    try {
      await Promise.race([settled, deadline]);
    } finally {
      clearTimeout(timer);
    }
  }
  // Only a write still pending at the deadline can land after this clear.
  // If everything settled by rejecting, the clipboard was never ours.
  const pendingAtDeadline = hadPendingWrites && pendingWrites.size > 0;
  if (pendingAtDeadline) armLateClear(host);
  const firstCleared = firstClear ? await firstClear : false;
  if (!wroteClipboard && !pendingAtDeadline) return firstCleared;
  const landedAtFinalClear = writesLanded;
  const cleared = await clearClipboardNow(host);
  if (cleared && writesLanded === landedAtFinalClear) wroteClipboard = false;
  // A pending write can still restore its text after this clear. The late
  // clear remains armed, but the session-ended screen must not claim success.
  return pendingAtDeadline ? false : cleared;
};

// A boxed copy control at rest: the clipboard icon and its label, with any
// pending return from the check cancelled. A dialog calls this when it opens
// again, so a check cut short by closing it does not outlive its timer.
export const resetCopiedIcon = (button, { copyIcon = "", label = hodlTText("Copy") } = {}) => {
  clearTimeout(button.copiedTimer);
  button.classList.remove("is-copied");
  button.innerHTML = copyIcon;
  button.setAttribute("aria-label", label);
  button.title = label;
};

// The icon-button confirmation every boxed copy control shows: the clipboard
// icon turns to a green check for a moment, then back. The icons come from the
// caller (app.js owns the glyphs), and a new copy restarts the timer. The
// labels are set from script, after the boot i18n sweep has run, so they come
// from the translator in the page's language.
export const showCopiedIcon = (button, { copyIcon = "", copiedIcon = "", label = hodlTText("Copy"), copiedLabel = hodlTText("Copied"), ms = 1600 } = {}) => {
  const reset = () => resetCopiedIcon(button, { copyIcon, label });
  clearTimeout(button.copiedTimer);
  button.classList.add("is-copied");
  button.innerHTML = copiedIcon;
  button.setAttribute("aria-label", copiedLabel);
  button.title = copiedLabel;
  button.copiedTimer = setTimeout(() => {
    if (button.isConnected) reset();
  }, ms);
  return reset;
};
