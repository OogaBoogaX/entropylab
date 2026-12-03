import test from "node:test";
import assert from "node:assert/strict";
import { MiniDocument } from "./mini-dom.mjs";
import {
  mountSecureCardPad,
  secureCardName,
  secureCardToken,
  secureCardValue,
} from "../src/js/secure-card-pad.js";
import { cardsEntry, cardsPush, cardsUndo, cardAt } from "../src/js/secure-entry.js";

const find = (ctx, id) => ctx.host.querySelector(`#${id}`);
const click = (element) => element.dispatchEvent({ type: "click", target: element, preventDefault() {} });
const input = (element) => element.dispatchEvent({ type: "input", target: element, preventDefault() {} });
const change = (element) => element.dispatchEvent({ type: "change", target: element, preventDefault() {} });

const setup = (options = {}) => {
  const doc = new MiniDocument();
  doc.visibilityState = "visible";
  const host = doc.createElement("div");
  host.id = "secure-cards-host";
  const entry = options.entry || cardsEntry("hashed", options.capacity || 104);
  const changes = [];
  const calls = { push: [], undo: [], cardAt: [] };
  const pad = mountSecureCardPad(host, {
    entry,
    cardsPush: (target, value) => {
      calls.push.push([target, value]);
      return cardsPush(target, value);
    },
    cardsUndo: (target) => {
      calls.undo.push(target);
      return cardsUndo(target);
    },
    cardAt: (target, index) => {
      calls.cardAt.push([target, index]);
      return cardAt(target, index);
    },
    deckRule: options.deckRule || ((target, value) => {
      for (let i = 0; i < target.count; i += 1) if (cardAt(target, i) === value) return false;
      return true;
    }),
    labelledBy: "cards-input-label",
    onChange: (state) => changes.push(state),
    doc,
  });
  return { doc, host, entry, changes, calls, pad };
};

const deal = (ctx, rank, suit) => {
  click(ctx.host.querySelectorAll("[data-secure-card-rank]")[rank]);
  click(ctx.host.querySelectorAll("[data-secure-card-suit]")[suit]);
};

test("the exported order maps rank and suit to the specified values and tokens", () => {
  assert.equal(secureCardToken(0), "AS");
  assert.equal(secureCardToken(9), "TS");
  assert.equal(secureCardToken(12), "KS");
  assert.equal(secureCardToken(13), "AH");
  assert.equal(secureCardToken(51), "KC");
  assert.equal(secureCardValue("10s"), 9);
  assert.equal(secureCardValue("K♣"), 51);
  assert.equal(secureCardValue("not a card"), -1);
  assert.equal(secureCardName(0), "Ace of spades");
  assert.equal(secureCardName(51), "King of clubs");
});

test("a rank tap only selects; rank then suit records one value and clears the selection", () => {
  const ctx = setup();
  const ranks = ctx.host.querySelectorAll("[data-secure-card-rank]");
  const suits = ctx.host.querySelectorAll("[data-secure-card-suit]");
  assert.equal(ranks.length, 13);
  assert.equal(suits.length, 4);
  assert.equal(find(ctx, "secure-card-pad").getAttribute("aria-labelledby"), "cards-input-label");

  click(ranks[0]);
  assert.equal(ctx.entry.count, 0);
  assert.equal(ctx.calls.push.length, 0);
  assert.equal(ranks[0].getAttribute("aria-pressed"), "true");

  click(suits[0]);
  assert.equal(ctx.entry.count, 1);
  assert.equal(ctx.entry.cards[0], 0);
  assert.deepEqual(ctx.changes[0], { count: 1, capacity: 104, full: false });
  for (const button of [...ranks, ...suits]) assert.equal(button.getAttribute("aria-pressed"), "false");

  deal(ctx, 12, 3);
  assert.equal(ctx.entry.count, 2);
  assert.equal(ctx.entry.cards[1], 51);
  assert.equal(find(ctx, "secure-card-status").getAttribute("data-card-count"), "2");
});

test("a refused card adds nothing and the red line does not name the card", () => {
  const ctx = setup({ deckRule: () => false });
  deal(ctx, 4, 2);
  const repeat = find(ctx, "secure-card-repeat");
  assert.equal(ctx.entry.count, 0);
  assert.equal(ctx.calls.push.length, 0);
  assert.equal(repeat.hidden, false);
  assert.equal(repeat.getAttribute("data-secure-card-repeat"), "");
  assert.equal(repeat.textContent.includes(secureCardName(30)), false);
  assert.equal(ctx.host.querySelectorAll("[data-secure-card-name]").length, 0);
});

test("review opens empty and masked, and only a valid position shows one chosen card", () => {
  const ctx = setup();
  deal(ctx, 0, 0);
  deal(ctx, 1, 0);
  const position = find(ctx, "secure-card-review-position");
  const readout = find(ctx, "secure-card-review-card");
  const shown = () => ctx.host.querySelectorAll("[data-secure-card-name]");
  const masked = () => {
    assert.equal(shown().length, 0);
    assert.equal(readout.textContent, "•");
  };
  const outOfRange = String(ctx.entry.count + 1);

  assert.equal(shown().length, 0);
  assert.equal(ctx.host.textContent.includes("Ace of spades"), false);
  assert.equal(ctx.host.textContent.includes("2 of spades"), false);

  click(find(ctx, "secure-card-review-open"));
  assert.equal(find(ctx, "secure-card-review").hidden, false);
  assert.equal(position.value, "");
  masked();

  position.value = "2";
  input(position);
  assert.equal(shown().length, 1);
  assert.equal(cardAt(ctx.entry, 1), 1);
  assert.ok(shown()[0].textContent.includes(secureCardName(cardAt(ctx.entry, 1))));
  assert.equal(shown()[0].getAttribute("data-private-value"), "");
  assert.equal(shown()[0].getAttribute("translate"), "no");

  for (const value of ["", "0", outOfRange, "1.5"]) {
    position.value = value;
    input(position);
    assert.equal(position.value, value);
    masked();
  }

  position.value = "1";
  input(position);
  assert.equal(shown().length, 1);
  assert.equal(cardAt(ctx.entry, 0), 0);
  assert.ok(shown()[0].textContent.includes(secureCardName(cardAt(ctx.entry, 0))));

  position.value = "";
  input(position);
  change(position);
  assert.equal(position.value, "");
  masked();

  for (const value of ["0", outOfRange, "1.5"]) {
    position.value = value;
    input(position);
    change(position);
    assert.equal(position.value, value);
    masked();
  }

  position.value = "2";
  input(position);
  assert.equal(shown().length, 1);
  click(find(ctx, "secure-card-review-hide"));
  assert.equal(find(ctx, "secure-card-review").hidden, true);
  masked();

  click(find(ctx, "secure-card-review-open"));
  assert.equal(position.value, "");
  masked();

  position.value = "1";
  input(position);
  assert.equal(shown().length, 1);
  for (const element of [ctx.host, ...ctx.host.querySelectorAll("*")]) {
    assert.equal(String(element.value ?? "").includes("Ace of spades"), false);
    for (const name of element.getAttributeNames()) {
      assert.equal(String(element.getAttribute(name)).includes("Ace of spades"), false, name);
    }
  }

  ctx.doc.dispatchEvent({ type: "hodl:conceal" });
  masked();
  position.value = "1";
  input(position);
  assert.equal(shown().length, 1);
  click(find(ctx, "secure-card-review-hide"));
  assert.equal(find(ctx, "secure-card-review").hidden, true);
  masked();
});

test("the shown review node has no dealt-card rank or suit data attributes", () => {
  const ctx = setup();
  deal(ctx, 0, 0);
  click(find(ctx, "secure-card-review-open"));
  const position = find(ctx, "secure-card-review-position");
  position.value = "1";
  input(position);

  const shown = ctx.host.querySelectorAll("[data-secure-card-name]");
  assert.equal(shown.length, 1);
  assert.equal(cardAt(ctx.entry, 0), 0);
  assert.ok(shown[0].textContent.includes(secureCardName(cardAt(ctx.entry, 0))));
  const names = shown[0].getAttributeNames();
  assert.equal(names.includes("data-secure-card-rank"), false);
  assert.equal(names.includes("data-secure-card-suit"), false);
  assert.equal(shown[0].getAttribute("data-secure-card-name"), "");
  assert.equal(shown[0].getAttribute("data-private-value"), "");
  assert.equal(shown[0].getAttribute("translate"), "no");
  assert.equal(shown[0].getAttribute("data-i18n-skip"), "");
});

test("conceal clears a chosen rank and its status but keeps the dealt cards", () => {
  const ctx = setup();
  deal(ctx, 0, 0);
  const ranks = ctx.host.querySelectorAll("[data-secure-card-rank]");
  const status = find(ctx, "secure-card-status");
  click(ranks[12]);
  const rankName = ranks[12].getAttribute("aria-label");
  const chosenStatus = status.textContent;
  assert.equal(ranks[12].getAttribute("aria-pressed"), "true");
  assert.ok(chosenStatus.includes(rankName), "fixture: the status names the chosen rank");

  ctx.doc.dispatchEvent({ type: "hodl:conceal" });

  for (const button of ranks) assert.equal(button.getAttribute("aria-pressed"), "false");
  assert.notEqual(status.textContent, chosenStatus);
  assert.equal(status.textContent.includes(rankName), false);
  assert.equal(ctx.entry.count, 1);
  assert.equal(ctx.entry.cards[0], 0);
});

test("a position change after conceal does not reveal the card again", () => {
  const ctx = setup();
  deal(ctx, 0, 0);
  click(find(ctx, "secure-card-review-open"));
  const position = find(ctx, "secure-card-review-position");
  position.value = "1";
  input(position);
  assert.equal(ctx.host.querySelectorAll("[data-secure-card-name]").length, 1);

  ctx.doc.dispatchEvent({ type: "hodl:conceal" });
  assert.equal(ctx.host.querySelectorAll("[data-secure-card-name]").length, 0);
  change(position);
  assert.equal(ctx.host.querySelectorAll("[data-secure-card-name]").length, 0);
});

test("Undo zeroes the removed slot and destroy clears the display but leaves the entry", () => {
  const ctx = setup();
  deal(ctx, 0, 0);
  deal(ctx, 1, 0);
  click(find(ctx, "secure-card-undo"));
  assert.equal(ctx.calls.undo.length, 1);
  assert.equal(ctx.entry.count, 1);
  assert.equal(ctx.entry.cards[1], 0);

  deal(ctx, 1, 0);
  click(find(ctx, "secure-card-review-open"));
  const position = find(ctx, "secure-card-review-position");
  position.value = "2";
  input(position);
  assert.equal(ctx.host.querySelectorAll("[data-secure-card-name]").length, 1);
  const before = Array.from(ctx.entry.cards);
  ctx.pad.destroy();
  assert.equal(ctx.host.childNodes.length, 0);
  assert.equal(ctx.doc.listenerCount("hodl:conceal"), 0);
  assert.equal(ctx.doc.listenerCount("visibilitychange"), 0);
  assert.equal(ctx.host.listenerCount("copy"), 0);
  assert.equal(ctx.entry.count, 2);
  assert.deepEqual(Array.from(ctx.entry.cards), before);
  assert.equal(ctx.entry.wiped, false);
});

test("mount refuses a malformed entry before installing listeners or DOM", () => {
  const doc = new MiniDocument();
  const host = doc.createElement("div");
  assert.throws(() => mountSecureCardPad(host, {
    entry: { kind: "cards", count: 0 },
    cardsPush,
    cardsUndo,
    cardAt,
    deckRule: () => true,
    doc,
  }), /cards entry/);
  assert.equal(host.childNodes.length, 0);
  assert.equal(doc.listenerCount("hodl:conceal"), 0);
});
