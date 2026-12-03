// Secure entry: the strict hashed-card pad (panel 12-02). It owns the pad's
// DOM and writes the caller's cards entry only through cardsPush/cardsUndo.
//
// Security contract: no transcript is listed; at most one card is in the DOM,
// and only during single-card review. A card never enters aria-live, a title
// or an input value. The shown review node has no rank/suit data attributes.
// Conceal and destroy remove a shown card without wiping the caller's entry.
// Paste, copy, cut, drop and drag are refused.

import { t } from "./i18n.js";

const DOTS = "•";

// The value order is suitIndex * 13 + rankIndex. These exports are also the
// order app.js uses when converting an entry to the typed card transcript.
export const SECURE_CARD_RANKS = Object.freeze(["A", "2", "3", "4", "5", "6", "7", "8", "9", "10", "J", "Q", "K"]);
export const SECURE_CARD_SUITS = Object.freeze(["S", "H", "D", "C"]);

const RANK_LABEL_TEXT = [
  () => t("A"), () => "2", () => "3", () => "4", () => "5",
  () => "6", () => "7", () => "8", () => "9", () => "10",
  () => t("J"), () => t("Q"), () => t("K"),
];
const RANK_NAME_TEXT = [
  () => t("Ace"), () => "2", () => "3", () => "4", () => "5",
  () => "6", () => "7", () => "8", () => "9", () => "10",
  () => t("Jack"), () => t("Queen"), () => t("King"),
];
const SUIT_TEXT = [
  () => t("♠ Spades"), () => t("♥ Hearts"), () => t("♦ Diamonds"), () => t("♣ Clubs"),
];
const CARD_NAME_TEXT = [
  [
    () => t("Ace of spades"), () => t("2 of spades"), () => t("3 of spades"), () => t("4 of spades"),
    () => t("5 of spades"), () => t("6 of spades"), () => t("7 of spades"), () => t("8 of spades"),
    () => t("9 of spades"), () => t("10 of spades"), () => t("Jack of spades"), () => t("Queen of spades"), () => t("King of spades"),
  ],
  [
    () => t("Ace of hearts"), () => t("2 of hearts"), () => t("3 of hearts"), () => t("4 of hearts"),
    () => t("5 of hearts"), () => t("6 of hearts"), () => t("7 of hearts"), () => t("8 of hearts"),
    () => t("9 of hearts"), () => t("10 of hearts"), () => t("Jack of hearts"), () => t("Queen of hearts"), () => t("King of hearts"),
  ],
  [
    () => t("Ace of diamonds"), () => t("2 of diamonds"), () => t("3 of diamonds"), () => t("4 of diamonds"),
    () => t("5 of diamonds"), () => t("6 of diamonds"), () => t("7 of diamonds"), () => t("8 of diamonds"),
    () => t("9 of diamonds"), () => t("10 of diamonds"), () => t("Jack of diamonds"), () => t("Queen of diamonds"), () => t("King of diamonds"),
  ],
  [
    () => t("Ace of clubs"), () => t("2 of clubs"), () => t("3 of clubs"), () => t("4 of clubs"),
    () => t("5 of clubs"), () => t("6 of clubs"), () => t("7 of clubs"), () => t("8 of clubs"),
    () => t("9 of clubs"), () => t("10 of clubs"), () => t("Jack of clubs"), () => t("Queen of clubs"), () => t("King of clubs"),
  ],
];

export const secureCardToken = (value) => {
  if (!Number.isInteger(value) || value < 0 || value > 51) return "";
  const rank = SECURE_CARD_RANKS[value % 13];
  return (rank === "10" ? "T" : rank) + SECURE_CARD_SUITS[Math.floor(value / 13)];
};

export const secureCardValue = (token) => {
  let value = String(token ?? "").trim().toUpperCase()
    .replace(/\u2660/g, "S").replace(/\u2665/g, "H")
    .replace(/\u2666/g, "D").replace(/\u2663/g, "C");
  if (value.startsWith("10")) value = "T" + value.slice(2);
  if (!/^[A2-9TJQK][SHDC]$/.test(value)) return -1;
  for (let card = 0; card < 52; card += 1) if (secureCardToken(card) === value) return card;
  return -1;
};

export const secureCardName = (value) => {
  if (!Number.isInteger(value) || value < 0 || value > 51) return "";
  return CARD_NAME_TEXT[Math.floor(value / 13)][value % 13]();
};

const TEXT = {
  rank: () => t("Rank"),
  suit: () => t("Suit"),
  rankChosen: (vars) => t("Rank {rank} chosen. Choose a suit.", vars),
  recorded: (vars) => t("{count} cards recorded · Next: card {next}", vars),
  recordedOne: (vars) => t("{count} card recorded · Next: card {next}", vars),
  undone: (vars) => t("Last card removed. {count} cards recorded.", vars),
  undo: () => t("Undo last card"),
  review: () => t("Review one card"),
  hide: () => t("Hide card"),
  positionLabel: (vars) => t("Card position (1 to {count})", vars),
  reviewCard: (vars) => t("Card {i}: {card}", vars),
  repeat: () => t("This card was already dealt from this deck. It was not added. Check the card in your hand."),
};

export function mountSecureCardPad(host, {
  entry,
  cardsPush,
  cardsUndo,
  cardAt,
  deckRule,
  labelledBy = "",
  onChange = () => {},
  doc = document,
} = {}) {
  if (!entry || typeof entry !== "object" || entry.kind !== "cards" || !(entry.cards instanceof Uint8Array) || !Number.isInteger(entry.count) || entry.count < 0 || entry.count > entry.cards.length) throw new Error("A card pad needs a cards entry.");
  if (typeof cardsPush !== "function" || typeof cardsUndo !== "function" || typeof cardAt !== "function" || typeof deckRule !== "function") throw new Error("A card pad needs the cards entry helpers.");

  const make = (tag, props) => {
    const node = doc.createElement(tag);
    if (props) for (const name of Object.keys(props)) {
      const value = props[name];
      if (name === "text") node.textContent = value;
      else if (name === "class") node.className = value;
      else if (name === "hidden") node.hidden = !!value;
      else node.setAttribute(name, value);
    }
    return node;
  };

  const pad = make("div", { id: "secure-card-pad", role: "group" });
  if (labelledBy) pad.setAttribute("aria-labelledby", labelledBy);
  const rankRow = make("div", { class: "card-rank-pad dice-input-pad", role: "group", "aria-label": TEXT.rank() });
  const suitRow = make("div", { class: "card-suit-pad", role: "group", "aria-label": TEXT.suit() });
  const rankButtons = [];
  const suitButtons = [];
  for (let rank = 0; rank < 13; rank += 1) {
    const button = make("button", {
      type: "button",
      "data-secure-card-rank": String(rank),
      "aria-label": RANK_NAME_TEXT[rank](),
      "aria-pressed": "false",
      text: RANK_LABEL_TEXT[rank](),
    });
    button.addEventListener("click", () => chooseRank(rank));
    rankButtons.push(button);
    rankRow.appendChild(button);
  }
  for (let suit = 0; suit < 4; suit += 1) {
    const button = make("button", {
      type: "button",
      "data-secure-card-suit": String(suit),
      "aria-pressed": "false",
      text: SUIT_TEXT[suit](),
    });
    button.addEventListener("click", () => recordSuit(suit));
    suitButtons.push(button);
    suitRow.appendChild(button);
  }
  pad.appendChild(rankRow);
  pad.appendChild(suitRow);

  const status = make("p", { class: "field-note", id: "secure-card-status", role: "status", "aria-live": "polite" });
  const repeat = make("p", { class: "field-note edge-note is-private", id: "secure-card-repeat", "data-secure-card-repeat": "", role: "alert", hidden: true, text: TEXT.repeat() });
  const actions = make("div", { class: "row tool-actions" });
  const undoButton = make("button", { type: "button", class: "btn secondary", id: "secure-card-undo", hidden: true, text: TEXT.undo() });
  const reviewOpen = make("button", { type: "button", class: "btn secondary", id: "secure-card-review-open", hidden: true, text: TEXT.review() });
  actions.appendChild(undoButton);
  actions.appendChild(reviewOpen);

  const review = make("div", { id: "secure-card-review", hidden: true });
  const positionLabel = make("label", { class: "field" });
  const positionText = make("span");
  const positionInput = make("input", {
    type: "number",
    id: "secure-card-review-position",
    min: "1",
    max: String(entry.count),
    step: "1",
    inputmode: "numeric",
    autocomplete: "off",
  });
  positionLabel.appendChild(positionText);
  positionLabel.appendChild(positionInput);
  const cardContainer = make("div", { id: "secure-card-review-card", text: DOTS });
  const hideButton = make("button", { type: "button", class: "btn secondary", id: "secure-card-review-hide", text: TEXT.hide() });
  review.appendChild(positionLabel);
  review.appendChild(cardContainer);
  review.appendChild(hideButton);
  host.replaceChildren(pad, status, repeat, actions, review);

  let selectedRank = -1;
  let reviewing = false;
  let showing = false;
  let reviewPosition = 0;
  let lastAction = "recorded";
  let destroyed = false;

  const notify = () => {
    try {
      onChange({ count: entry.count, capacity: entry.cards.length, full: entry.count === entry.cards.length });
    } catch {}
  };

  const clearSelection = () => {
    selectedRank = -1;
    for (const button of rankButtons) button.setAttribute("aria-pressed", "false");
    for (const button of suitButtons) button.setAttribute("aria-pressed", "false");
  };

  const renderStatus = () => {
    const full = entry.count === entry.cards.length;
    status.setAttribute("data-card-count", String(entry.count));
    status.setAttribute("data-card-state", full ? "full" : "open");
    if (selectedRank >= 0) {
      status.textContent = TEXT.rankChosen({ rank: RANK_NAME_TEXT[selectedRank]() });
    } else if (lastAction === "undone") {
      status.textContent = TEXT.undone({ count: entry.count });
    } else {
      status.textContent = (entry.count === 1 ? TEXT.recordedOne : TEXT.recorded)({ count: entry.count, next: entry.count + 1 });
    }
  };

  const renderCard = () => {
    cardContainer.replaceChildren();
    const named = String(positionInput.value ?? "").trim() === String(reviewPosition + 1);
    if (!reviewing || !showing || !named || entry.wiped || reviewPosition < 0 || reviewPosition >= entry.count) {
      if (showing && !named) showing = false;
      cardContainer.textContent = DOTS;
      return;
    }
    let value;
    try {
      value = cardAt(entry, reviewPosition);
    } catch {
      showing = false;
      cardContainer.textContent = DOTS;
      return;
    }
    if (!Number.isInteger(value) || value < 0 || value > 51) {
      showing = false;
      cardContainer.textContent = DOTS;
      return;
    }
    cardContainer.appendChild(make("span", {
      "data-secure-card-name": "",
      "data-private-value": "",
      translate: "no",
      "data-i18n-skip": "",
      text: TEXT.reviewCard({ i: reviewPosition + 1, card: secureCardName(value) }),
    }));
  };

  const renderReview = () => {
    if (!reviewing) return;
    positionText.textContent = TEXT.positionLabel({ count: entry.count });
    positionInput.setAttribute("max", String(entry.count));
    renderCard();
  };

  const renderVisibility = () => {
    const full = entry.count === entry.cards.length;
    for (const button of [...rankButtons, ...suitButtons]) button.disabled = full;
    pad.hidden = reviewing;
    undoButton.hidden = entry.count === 0 || reviewing;
    reviewOpen.hidden = entry.count === 0 || reviewing;
    review.hidden = !reviewing;
  };

  const render = () => {
    renderStatus();
    renderVisibility();
    if (reviewing) renderReview();
    else renderCard();
  };

  const chooseRank = (rank) => {
    if (destroyed || reviewing || entry.count >= entry.cards.length) return;
    clearSelection();
    selectedRank = rank;
    rankButtons[rank].setAttribute("aria-pressed", "true");
    repeat.hidden = true;
    lastAction = "recorded";
    render();
  };

  const recordSuit = (suit) => {
    if (destroyed || reviewing || selectedRank < 0 || entry.count >= entry.cards.length) return;
    const value = suit * 13 + selectedRank;
    clearSelection();
    let allowed = false;
    try {
      allowed = deckRule(entry, value) === true;
    } catch {
      allowed = false;
    }
    if (!allowed) {
      repeat.hidden = false;
      lastAction = "recorded";
      render();
      return;
    }
    try {
      cardsPush(entry, value);
    } catch {
      render();
      return;
    }
    repeat.hidden = true;
    lastAction = "recorded";
    render();
    notify();
  };

  const onUndo = () => {
    if (destroyed || reviewing) return;
    try {
      cardsUndo(entry);
    } catch {
      render();
      return;
    }
    clearSelection();
    showing = false;
    repeat.hidden = true;
    lastAction = "undone";
    render();
    notify();
    if (entry.count === 0) {
      try { rankButtons[0].focus(); } catch {}
    }
  };

  const openReview = () => {
    if (destroyed || entry.wiped || entry.count === 0) return;
    clearSelection();
    reviewing = true;
    showing = false;
    reviewPosition = -1;
    positionInput.value = "";
    render();
    try { positionInput.focus(); } catch {}
  };

  const closeReview = () => {
    if (!reviewing) return;
    reviewing = false;
    showing = false;
    render();
    try { reviewOpen.focus(); } catch {}
  };

  const onPositionInput = () => {
    if (!reviewing) return;
    showing = false;
    reviewPosition = -1;
    renderCard();
    const raw = String(positionInput.value ?? "").trim();
    if (!/^\d+$/.test(raw)) return;
    const n = Number(raw);
    if (!Number.isInteger(n) || String(n) !== raw || n < 1 || n > entry.count) return;
    reviewPosition = n - 1;
    showing = true;
    renderCard();
  };

  const onPositionChange = () => {
    if (!reviewing) return;
    const raw = String(positionInput.value ?? "").trim();
    if (reviewPosition < 0 || reviewPosition >= entry.count || raw !== String(reviewPosition + 1)) {
      showing = false;
      renderCard();
      return;
    }
    positionInput.value = String(reviewPosition + 1);
    renderCard();
  };

  const onConceal = () => {
    showing = false;
    clearSelection();
    renderStatus();
    renderCard();
  };
  const onVisibility = () => {
    if (doc.visibilityState === "hidden") onConceal();
  };
  const blockClipboard = (event) => event.preventDefault();
  const HOST_BLOCKED = ["copy", "cut", "dragstart", "paste", "drop"];
  const blockSelection = (event) => {
    try {
      const card = cardContainer.querySelector?.("[data-secure-card-name]");
      if (!card) return;
      const selection = doc.getSelection?.();
      if (selection && !selection.isCollapsed && selection.containsNode?.(card, true)) event.preventDefault();
    } catch {}
  };
  const DOC_BLOCKED = ["copy", "cut", "dragstart"];

  undoButton.addEventListener("click", onUndo);
  reviewOpen.addEventListener("click", openReview);
  hideButton.addEventListener("click", closeReview);
  positionInput.addEventListener("input", onPositionInput);
  positionInput.addEventListener("change", onPositionChange);
  positionInput.addEventListener("paste", blockClipboard);
  positionInput.addEventListener("drop", blockClipboard);
  for (const type of HOST_BLOCKED) host.addEventListener(type, blockClipboard);
  for (const type of DOC_BLOCKED) doc.addEventListener(type, blockSelection);
  doc.addEventListener("hodl:conceal", onConceal);
  doc.addEventListener("visibilitychange", onVisibility);

  render();

  const destroy = () => {
    if (destroyed) return;
    destroyed = true;
    try { doc.removeEventListener("hodl:conceal", onConceal); } catch {}
    try { doc.removeEventListener("visibilitychange", onVisibility); } catch {}
    for (const type of HOST_BLOCKED) {
      try { host.removeEventListener(type, blockClipboard); } catch {}
    }
    for (const type of DOC_BLOCKED) {
      try { doc.removeEventListener(type, blockSelection); } catch {}
    }
    showing = false;
    clearSelection();
    try { cardContainer.replaceChildren(); } catch {}
    try { host.replaceChildren(); } catch {}
  };

  const focus = () => {
    if (reviewing) {
      try { positionInput.focus(); } catch {}
      return;
    }
    const first = rankButtons.find((button) => !button.disabled)
      ?? [undoButton, reviewOpen].find((button) => !button.hidden)
      ?? rankButtons[0];
    try { first.focus(); } catch {}
  };

  return { destroy, focus };
}
