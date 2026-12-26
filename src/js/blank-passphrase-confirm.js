// Blank-passphrase confirmation for the PSBT and Nonce inspectors.
//
// A typed key load clears the key and passphrase fields. When the previous
// seed words used a passphrase, loading the same words with an empty box
// selects a different wallet. This dialog makes that transition explicit,
// without retaining the passphrase or offering a persistent bypass.

import { t } from "./i18n.js";
import { createModal } from "./modal.js";

export const blankPassphraseCardHtml = () => `
  <div class="modal-card is-warning blank-passphrase-card" id="blank-passphrase-dialog" role="dialog" aria-modal="true" aria-labelledby="blank-passphrase-title" aria-describedby="blank-passphrase-message">
    <svg class="modal-warning-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3 2.5 20h19L12 3z"/><path d="M12 10v4M12 17.5h.01"/></svg>
    <p class="modal-warning-title" id="blank-passphrase-title"></p>
    <p class="blank-passphrase-message" id="blank-passphrase-message"></p>
    <div class="row blank-passphrase-actions tool-actions">
      <button class="btn primary" id="blank-passphrase-enter" type="button"></button>
      <button class="btn secondary" id="blank-passphrase-continue" type="button"></button>
    </div>
  </div>`;

// open(field) resolves true only for an explicit Continue. Every way back
// resolves false and focuses field; teardown can suppress all focus movement.
// The optional callbacks mirror the other decision dialogs.
export const initBlankPassphraseConfirm = () => {
  if (document.getElementById("blank-passphrase-overlay")) return null;
  const modal = createModal({
    id: "blank-passphrase-overlay",
    className: "blank-passphrase-overlay",
    card: blankPassphraseCardHtml(),
    focusables: () => [enterButton, continueButton],
    onDismiss: () => settle(false),
  });
  const overlay = modal.overlay;
  const enterButton = overlay.querySelector("#blank-passphrase-enter"),
    continueButton = overlay.querySelector("#blank-passphrase-continue");
  overlay.querySelector("#blank-passphrase-title").textContent = t("Continue without a passphrase?");
  overlay.querySelector("#blank-passphrase-message").textContent = t("Your last key used a passphrase. The passphrase box is empty. Without that passphrase, the same seed words open a different wallet.");
  enterButton.textContent = t("Enter passphrase");
  continueButton.textContent = t("Continue without passphrase");
  let pending = null;

  const complete = (request, accepted) => {
    request.resolve(accepted);
    (accepted ? request.onProceed : request.onCancel)?.();
  };
  const settle = (accepted, options) => {
    const request = pending;
    if (!request) return;
    pending = null;
    modal.hide(options);
    if (!accepted && options?.restoreFocus !== false) {
      try { request.field?.focus?.(); } catch {}
    }
    complete(request, accepted);
  };
  const close = (options) => settle(false, options);
  const open = (field, onProceed, onCancel) => {
    let resolve;
    const decision = new Promise((done) => { resolve = done; });
    const request = { field, onProceed, onCancel, resolve }, previous = pending;
    pending = request;
    if (previous) {
      modal.hide();
      complete(previous, false);
    }
    if (pending !== request) return decision;
    modal.show(enterButton);
    return decision;
  };
  enterButton.addEventListener("click", () => settle(false));
  continueButton.addEventListener("click", () => {
    if (!pending || !modal.isOpen()) return;
    settle(true);
  });
  return { open, close, isOpen: modal.isOpen };
};
