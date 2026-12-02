// Per-address QR codes. Every row of an address table gets a compact QR
// button so any derived address — not just the first one — can be verified
// by scanning it with a signing device, instead of retyping 42 characters
// on an air-gapped machine.
//
// The pattern mirrors expandable.js: the button markup is a pure function
// unit-tested under Node; initAddressQr is the only DOM entry point and
// keeps no state besides the one shared overlay. Buttons carry the address
// in a data attribute, so virtualized table re-renders never leave stale
// registry entries behind.

import { t, tAttr, tHtml } from "./i18n.js";
import { createModal } from "./modal.js";
import { copyText, canCopyImage, copyImage as copyImageToClipboard } from "./clipboard.js";
import { watchOnlyQrButtonOptions } from "./psbt-ur.js";

// An address or an xpub reads in full; a PSBT export does not, so anything
// past this length shows head and tail around an ellipsis. The code and the
// copy control still carry every byte.
const DISPLAY_LIMIT = 256;
const ADDRESS_QR_PNG_WRAP = 48;
const ADDRESS_QR_PNG_MAX_LINES = 8;
const shortenMiddle = (value, head = 32, tail = 20) =>
  value.length > head + tail + 1 ? `${value.slice(0, head)}\u2026${value.slice(-tail)}` : value;

const escapeHtml = (text) =>
  String(text).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");

// The PNG caption uses a fixed character count and a bounded canvas. Every
// code point is returned in reading order; an overlong payload gets no layout
// at all rather than a truncated or ellipsized caption.
export const addressQrPngTextLines = (value) => {
  const characters = Array.from(String(value ?? ""));
  if (!characters.length || characters.length > ADDRESS_QR_PNG_WRAP * ADDRESS_QR_PNG_MAX_LINES) return null;
  const lines = [];
  for (let offset = 0; offset < characters.length; offset += ADDRESS_QR_PNG_WRAP) {
    lines.push(characters.slice(offset, offset + ADDRESS_QR_PNG_WRAP).join(""));
  }
  return lines;
};

// Row markup: a small button rendered next to the address text. `label`
// names the address ("Address #3") for the overlay title and the aria-label.
// Addresses are public data, so the button is also shown in tables that
// include a WIF column — but it only ever encodes the address.
export const addressQrButtonHtml = (address, label, { animate = "", kind = "", note = "", previewOnly = false } = {}) => {
  const value = String(address ?? "");
  if (!value) return "";
  if (previewOnly && !(typeof __ENTROPYLAB_PREVIEW__ !== "undefined" && __ENTROPYLAB_PREVIEW__)) return "";
  const caption = String(label ?? "") || value;
  // `animate` names a payload kind the overlay can ask its frames provider to
  // split — a PSBT past a single code's capacity becomes a UR sequence rather
  // than losing bytes or losing its button.
  const animated = animate ? ` data-address-qr-animate="${escapeHtml(animate)}"` : "";
  const kindValue = String(kind ?? ""), noteValue = String(note ?? "");
  const kindAttribute = kindValue ? ` data-address-qr-kind="${escapeHtml(kindValue)}"` : "";
  const noteAttribute = noteValue ? ` data-address-qr-note="${escapeHtml(noteValue)}"` : "";
  return `<button type="button" class="addr-qr no-print" data-address-qr="${escapeHtml(value)}" data-address-qr-label="${escapeHtml(caption)}"${animated}${kindAttribute}${noteAttribute} aria-label="${tAttr("Show QR code for {label}", { label: caption })}">${tHtml("QR")}</button>`;
};

// The QR button for a watch-only descriptor or BIP-388 policy: a single text
// QR up to the static limit, an animated "watch" sequence past it, and no
// button at all for text carrying private key material (psbt-ur.js decides).
export const watchOnlyQrButtonHtml = (value, label) => {
  const options = watchOnlyQrButtonOptions(value);
  return options ? addressQrButtonHtml(value, label, options) : "";
};

// One shared overlay for every address table. `renderQr` is injected by the
// caller (app.js passes its hodlQrSvg) so the QR options — error correction,
// colors, size — stay defined next to every other QR the app renders. The
// copied tick comes in the same way, so the copy button confirms with the
// glyph every other copy control in the app does.
export const initAddressQr = (renderQr, icons = {}, { frames = null, imageActions = false } = {}) => {
  if (typeof renderQr !== "function" || document.getElementById("addr-qr-overlay")) return;
  let privatePayload = false, copyImageButton = null, saveButton = null;
  // The address text and the copy button both copy. Only the button takes a
  // tab stop, so a keyboard reaches one copy control, not two. The release
  // row keeps Copy left and Close right; preview puts all three exports on a
  // wrapping row, with Close alone at the end of the next row. The address
  // keeps the card's full width. Its label turning to a ticked
  // "Copied" is the visible confirmation; the note speaks it, unseen. Both
  // labels stay in the button, stacked, so it holds the wider one's width.
  const modal = createModal({
    id: "addr-qr-overlay",
    className: "addr-qr-overlay",
    focusables: () => (privatePayload ? [copyButton, closeButton] : [text, copyButton, copyImageButton, saveButton, closeButton])
      .filter((control) => control && !control.hidden && !control.disabled),
    onDismiss: () => close(),
    card: `
    <div class="modal-card addr-qr-card" role="dialog" aria-modal="true" aria-labelledby="addr-qr-title">
      <p class="modal-title addr-qr-title" id="addr-qr-title"></p>
      <div class="qr addr-qr-image" id="addr-qr-image"></div>
      <p class="field-note addr-qr-note" id="addr-qr-note" aria-live="polite"></p>
      <p class="addr-qr-address-row">
        <button type="button" class="mono addr-qr-address" id="addr-qr-address" translate="no" tabindex="-1"></button>
        <span class="sr-only" id="addr-qr-copied" aria-live="polite"></span>
      </p>
      <div class="row modal-actions${imageActions ? " addr-qr-export-actions" : ""}">
        <button type="button" class="btn secondary addr-qr-copy" id="addr-qr-copy"><span class="addr-qr-copy-idle" data-copy-label="idle"></span><span class="addr-qr-copy-done"><span class="addr-qr-copy-tick" data-copy-tick></span><span data-copy-label="done"></span></span></button>
        ${imageActions ? `<button type="button" class="btn secondary" id="addr-qr-copy-image" hidden disabled></button>
        <button type="button" class="btn secondary" id="addr-qr-save" hidden disabled></button>` : `<button class="btn red" id="addr-qr-close" type="button"></button>`}
      </div>${imageActions ? `
      <div class="row modal-actions">
        <div class="modal-actions-end">
          <button class="btn red" id="addr-qr-close" type="button"></button>
        </div>
      </div>` : ""}
    </div>`,
  });
  const overlay = modal.overlay;
  const title = overlay.querySelector("#addr-qr-title"),
    image = overlay.querySelector("#addr-qr-image"),
    note = overlay.querySelector("#addr-qr-note"),
    text = overlay.querySelector("#addr-qr-address"),
    copyButton = overlay.querySelector("#addr-qr-copy"),
    copiedNote = overlay.querySelector("#addr-qr-copied"),
    closeButton = overlay.querySelector("#addr-qr-close");
  if (imageActions) {
    copyImageButton = overlay.querySelector("#addr-qr-copy-image");
    saveButton = overlay.querySelector("#addr-qr-save");
    copyImageButton.textContent = t("Copy QR image");
    saveButton.textContent = t("Save PNG");
  }
  closeButton.textContent = t("Close");
  let copyLabel = t("Copy address");
  copyButton.querySelector('[data-copy-label="idle"]').textContent = t("Copy");
  copyButton.querySelector('[data-copy-label="done"]').textContent = t("Copied");
  copyButton.querySelector("[data-copy-tick]").innerHTML = icons.copied?.() ?? "";
  text.title = copyLabel;
  image.title = copyLabel;
  let payload = "", // the full value; the line above may show it shortened
    noteText = "", // the dialog's own note, retained when an export failure is added
    frameTimer = 0, // cycling a UR sequence, when the payload needs one
    copiedTimer = 0;
  // Every open retires exports started by an earlier dialog, even one that
  // showed the same address.
  let openGeneration = 0;

  const resetCopied = () => {
    clearTimeout(copiedTimer);
    copyButton.classList.remove("is-copied");
    copyButton.setAttribute("aria-label", copyLabel);
    copyButton.title = copyLabel;
    copiedNote.textContent = "";
  };
  const showCopied = () => {
    copyButton.classList.add("is-copied");
    copyButton.setAttribute("aria-label", t("Copied"));
    copyButton.title = t("Copied");
    copiedNote.textContent = t("Copied");
    clearTimeout(copiedTimer);
    copiedTimer = setTimeout(resetCopied, 1600);
  };
  const copy = () => {
    const value = payload;
    if (!value) return;
    // The fallback field goes inside the dialog, and focus comes back to the
    // copy button if removing that field let it fall out of the overlay.
    copyText(value, { host: overlay }).then((copied) => {
      // The overlay may have closed, or moved on to another address, while
      // the clipboard answered: confirm only the copy still on show.
      if (overlay.hidden || payload !== value) return;
      if (copied) showCopied();
      if (!overlay.contains(document.activeElement)) copyButton.focus({ preventScroll: true });
    });
  };
  resetCopied();

  const resetImageActions = () => {
    for (const button of [copyImageButton, saveButton]) {
      if (!button) continue;
      button.hidden = true;
      button.disabled = true;
    }
  };
  // Image export is affirmative-only: an explicit, static "address" kind is
  // required. Never infer eligibility from the payload, which may be a PSBT,
  // descriptor, xpub, or another value that merely resembles an address.
  const syncImageActions = (target, animatedKind) => {
    if (!imageActions) return;
    const applicable = target?.dataset.addressQrKind === "address" && !animatedKind;
    saveButton.hidden = !applicable;
    saveButton.disabled = !applicable;
    const copyAvailable = applicable && canCopyImage();
    copyImageButton.hidden = !copyAvailable;
    copyImageButton.disabled = !copyAvailable;
  };
  const buildPng = async (value) => {
    const lines = addressQrPngTextLines(value);
    if (!lines) throw new Error("ADDRESS_QR_PNG_FIT");
    const qrImage = await new Promise((resolve, reject) => {
      const source = new Image();
      source.onload = () => resolve(source);
      source.onerror = () => reject(new Error("ADDRESS_QR_PNG_RENDER"));
      source.src = `data:image/svg+xml;charset=utf-8,${encodeURIComponent(renderQr(value))}`;
    });
    const canvas = document.createElement("canvas");
    const qrSize = 512, margin = 24, lineHeight = 22, textGap = 20;
    canvas.width = qrSize + margin * 2;
    canvas.height = margin + qrSize + textGap + lines.length * lineHeight + margin;
    const context = canvas.getContext("2d");
    if (!context) throw new Error("ADDRESS_QR_PNG_RENDER");
    context.fillStyle = "#ffffff";
    context.fillRect(0, 0, canvas.width, canvas.height);
    // Draw the complete SVG, including its quiet zone; never crop it to the
    // modules. The caption is laid out separately and is never ellipsized.
    context.imageSmoothingEnabled = false;
    context.drawImage(qrImage, margin, margin, qrSize, qrSize);
    context.fillStyle = "#111111";
    context.font = "16px monospace";
    context.textAlign = "center";
    context.textBaseline = "top";
    lines.forEach((line, index) => {
      if (context.measureText(line).width > qrSize) throw new Error("ADDRESS_QR_PNG_FIT");
      context.fillText(line, canvas.width / 2, margin + qrSize + textGap + index * lineHeight);
    });
    return new Promise((resolve, reject) => {
      canvas.toBlob((blob) => blob ? resolve(blob) : reject(new Error("ADDRESS_QR_PNG_RENDER")), "image/png");
    });
  };
  const imageActionFailed = (value, generation) => {
    if (generation !== openGeneration || overlay.hidden || payload !== value) return;
    const failure = t("The QR image could not be copied. Use Save PNG instead.");
    note.setAttribute("data-address-qr-failure", "copy");
    note.textContent = noteText ? `${noteText} ${failure}` : failure;
  };
  const saveActionFailed = (value, generation) => {
    if (generation !== openGeneration || overlay.hidden || payload !== value) return;
    const failure = t("The PNG could not be saved. You can still scan the QR on screen.");
    note.setAttribute("data-address-qr-failure", "save");
    note.textContent = noteText ? `${noteText} ${failure}` : failure;
  };
  const copyImage = async () => {
    const value = payload, generation = openGeneration;
    if (!value || !copyImageButton || copyImageButton.hidden) return;
    if (!canCopyImage()) {
      imageActionFailed(value, generation);
      return;
    }
    try {
      const blob = await buildPng(value);
      if (generation !== openGeneration || overlay.hidden || payload !== value) return;
      await copyImageToClipboard(blob);
      if (generation !== openGeneration || overlay.hidden || payload !== value) return;
      note.removeAttribute("data-address-qr-failure");
      note.textContent = noteText;
    } catch {
      imageActionFailed(value, generation);
    }
  };
  const savePng = async () => {
    const value = payload, generation = openGeneration;
    if (!value || !saveButton || saveButton.hidden) return;
    try {
      const blob = await buildPng(value);
      if (generation !== openGeneration || overlay.hidden || payload !== value) return;
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      try {
        link.href = url;
        link.download = "address-qr.png";
        link.hidden = true;
        overlay.append(link);
        link.click();
        if (generation !== openGeneration || overlay.hidden || payload !== value) return;
        note.removeAttribute("data-address-qr-failure");
        note.textContent = noteText;
      } finally {
        link.remove();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
      }
    } catch {
      saveActionFailed(value, generation);
    }
  };

  const close = () => {
    modal.hide();
    clearInterval(frameTimer);
    frameTimer = 0;
    note.textContent = "";
    noteText = "";
    note.removeAttribute("data-address-qr-failure");
    resetImageActions();
    // The payload can be an edited PSBT: no textual copy stays either.
    title.textContent = "";
    text.textContent = "";
    image.replaceChildren(); // drop the rendered QR so a closed overlay holds no stale address
    payload = "";
    resetCopied();
  };
  // The overlay is a body-level sibling of every wiped view, so station and
  // editor wipes cannot reach it; it tears itself down with the page.
  const teardown = () => {
    modal.hide({ restoreFocus: false });
    clearInterval(frameTimer);
    frameTimer = 0;
    note.textContent = "";
    noteText = "";
    note.removeAttribute("data-address-qr-failure");
    resetImageActions();
    title.textContent = "";
    text.textContent = "";
    image.replaceChildren();
    payload = "";
  };
  addEventListener("pagehide", teardown);
  addEventListener("pageshow", (event) => {
    if (event.persisted) teardown();
  });
  // Conceal-on-leave and stage wipes dispatch this: an open overlay can hold
  // an entire PSBT (proprietary xprv included) and is a body-level sibling of
  // every view the wipe reaches.
  document.addEventListener("hodl:conceal", teardown);
  const open = (target) => {
    // Row state may have changed since the button's HTML was rendered.
    target.dispatchEvent(new CustomEvent("address-qr:before-open", { detail: { target }, bubbles: true }));
    const value = target.dataset.addressQr ?? "";
    if (!value) return;
    openGeneration += 1;
    clearInterval(frameTimer);
    frameTimer = 0;
    noteText = target.dataset.addressQrNote || "";
    note.removeAttribute("data-address-qr-failure");
    title.textContent = target.dataset.addressQrLabel || value;
    payload = value;
    text.textContent = value.length > DISPLAY_LIMIT ? shortenMiddle(value) : value;
    // A payload the provider splits is scanned as a sequence: one code could
    // not hold it, and a truncated code would hand the signer a broken file.
    const kind = target.dataset.addressQrAnimate || "";
    privatePayload = kind === "psbt";
    syncImageActions(target, kind);
    copyLabel = privatePayload ? t("Copy PSBT") : t("Copy address");
    // A PSBT may contain proprietary private-key fields. Its text and image
    // are readouts; only the copy button deliberately copies the bytes.
    text.setAttribute("data-i18n-skip", "");
    text.setAttribute(privatePayload ? "data-private-value" : "data-public-value", "");
    text.removeAttribute(privatePayload ? "data-public-value" : "data-private-value");
    text.disabled = privatePayload;
    text.title = image.title = privatePayload ? "" : copyLabel;
    text.style.cursor = image.style.cursor = privatePayload ? "default" : "";
    const parts = kind && typeof frames === "function" ? frames(value, kind) : null;
    if (Array.isArray(parts) && parts.length > 1) {
      let frame = 0;
      const draw = () => {
        image.innerHTML = renderQr(parts[frame]);
        note.textContent = t("Animated UR · part {n} of {total}. Keep scanning until your signer has every part.", { n: frame + 1, total: parts.length });
        frame = (frame + 1) % parts.length;
      };
      draw();
      frameTimer = setInterval(draw, 600);
    } else {
      note.textContent = noteText;
      try {
        image.innerHTML = renderQr(value);
      } catch {
        image.replaceChildren();
        note.textContent = t("This value is too large for a single QR code.");
      }
    }
    resetCopied();
    modal.show(closeButton, target);
  };

  document.addEventListener("click", (event) => {
    const target = event.target.closest?.("[data-address-qr]");
    if (target) open(target);
  });
  closeButton.addEventListener("click", close);
  copyImageButton?.addEventListener("click", copyImage);
  saveButton?.addEventListener("click", savePng);
  text.addEventListener("click", () => { if (!privatePayload) copy(); });
  copyButton.addEventListener("click", copy);
  image.addEventListener("click", () => { if (!privatePayload) copy(); });
};
