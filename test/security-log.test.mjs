// Contract: record only fixed, timestamped security events in page memory;
// report initial connectivity and real changes without making a connection,
// never accept arbitrary text, and discard the history on pagehide.
import { test } from "node:test";
import assert from "node:assert/strict";
import { MiniDocument } from "./mini-dom.mjs";
import { initSecurityLog, SECURITY_LOG_LIMIT } from "../src/js/security-log.js";

const fixture = (...values) => {
  const onLine = values.length ? values[0] : true;
  const doc = new MiniDocument();
  doc.body.innerHTML = '<section id="security-log"><ol id="security-log-output"></ol></section>';
  const win = new EventTarget();
  const nav = { onLine, connection: new EventTarget() };
  let tick = 0;
  const log = initSecurityLog({ doc, win, nav, now: () => new Date(Date.UTC(2026, 9, 4, 12, 0, tick++)) });
  const output = doc.getElementById("security-log-output");
  const codes = () => output.children.map((row) => row.dataset.event);
  return { doc, win, nav, log, output, codes };
};

test("initial status is recorded for online, offline and unavailable browser reports", () => {
  for (const [value, code] of [[true, "network-online"], [false, "network-offline"], [undefined, "network-unknown"]]) {
    const { output, codes } = fixture(value);
    assert.deepEqual(codes(), ["session-started", code]);
    for (const row of output.children) {
      assert.ok(row.querySelector("time").getAttribute("datetime"));
      assert.ok(row.querySelector("[data-security-message]").textContent);
    }
    assert.equal(output.children[1].dataset.level, value === false ? "info" : "warning");
    if (value === false) assert.match(output.textContent, /air gap/i);
  }
});

test("connectivity transitions append in order, repeated notifications do not", () => {
  const { win, nav, output, codes } = fixture();
  win.dispatchEvent(new Event("online"));
  nav.connection.dispatchEvent(new Event("change"));
  assert.equal(output.children.length, 2);
  nav.onLine = false;
  win.dispatchEvent(new Event("offline"));
  nav.onLine = true;
  nav.connection.dispatchEvent(new Event("change"));
  assert.deepEqual(codes(), ["session-started", "network-online", "network-offline", "network-online"]);
  const times = output.children.map((row) => row.querySelector("time").getAttribute("datetime"));
  assert.deepEqual(times, [...times].sort());
});

test("only known events are accepted and no supplied secret can become log text", () => {
  const { log, output, codes } = fixture();
  const secret = "xprv-this-must-never-be-recorded";
  for (const input of [secret, { code: "page-translated", message: secret }, undefined, "toString", "__proto__"]) {
    assert.equal(log.record(input), false);
  }
  assert.equal(log.record("page-translated", secret), true);
  assert.equal(output.textContent.includes(secret), false);
  assert.equal(codes().at(-1), "page-translated");
  assert.equal(output.children.at(-1).dataset.level, "warning");
});

test("history is bounded and evicts the oldest rows", () => {
  const { log, output, codes } = fixture();
  for (let n = 0; n < SECURITY_LOG_LIMIT + 10; n++) log.record("page-translated");
  assert.equal(output.children.length, SECURITY_LOG_LIMIT);
  assert.ok(codes().every((code) => code === "page-translated"));
});

test("pagehide clears the log, stopped sessions reject events, and bfcache starts fresh", () => {
  const { log, win, nav, output, codes } = fixture();
  log.record("page-translated");
  win.dispatchEvent(new Event("pagehide"));
  assert.equal(output.children.length, 0);
  assert.equal(log.record("page-translated"), false);
  nav.onLine = false;
  win.dispatchEvent(new Event("offline"));
  assert.equal(output.children.length, 0);
  const restored = new Event("pageshow");
  Object.defineProperty(restored, "persisted", { value: true });
  win.dispatchEvent(restored);
  assert.deepEqual(codes(), ["session-started", "network-offline"]);
});

test("refresh preserves event order and timestamps and absent markup is harmless", () => {
  const { log, output } = fixture();
  const original = output.textContent;
  log.refresh();
  assert.equal(output.textContent, original);
  assert.equal(initSecurityLog({ doc: new MiniDocument(), win: new EventTarget(), nav: {} }), null);
});

test("each security event has a distinct message and its specified level", () => {
  const { log, output, codes } = fixture();
  const expectedCodes = ["session-started", "network-online", "network-offline", "network-unknown", "page-translated"];
  for (const code of expectedCodes.slice(2)) log.record(code);
  assert.equal(codes().join(","), expectedCodes.join(","));
  const messages = output.children.map((row) => row.querySelector("[data-security-message]").textContent);
  assert.equal(messages.length, expectedCodes.length);
  assert.ok(messages.every((text) => text.length > 0), "all event messages are present");
  assert.equal(new Set(messages).size, messages.length, "event messages are distinct");
  const expectedLevels = {
    "session-started": "info",
    "network-online": "warning",
    "network-offline": "info",
    "network-unknown": "warning",
    "page-translated": "warning",
  };
  for (const row of output.children) {
    const label = `event ${row.dataset.event}`;
    assert.ok(row.querySelector("[data-security-level]").textContent, label);
    assert.equal(row.dataset.level, expectedLevels[row.dataset.event], label);
  }
});

test("refresh redraws the history and stays empty after the page is left", () => {
  const { win, log, output } = fixture();
  log.record("page-translated");
  const before = output.children.map((row) => ({
    code: row.dataset.event,
    time: row.querySelector("time").getAttribute("datetime"),
    text: row.textContent,
  }));
  assert.equal(before.length, 3);
  output.replaceChildren();
  assert.equal(output.children.length, 0);
  log.refresh();
  assert.equal(output.children.length, before.length);
  for (const [index, expected] of before.entries()) {
    const row = output.children[index];
    const label = `row ${index}`;
    assert.equal(row.dataset.event, expected.code, label);
    assert.equal(row.querySelector("time").getAttribute("datetime"), expected.time, label);
    assert.equal(row.textContent, expected.text, label);
  }
  win.dispatchEvent(new Event("pagehide"));
  log.refresh();
  assert.equal(output.children.length, 0);
});

test("the history is capped at the limit and refresh preserves the retained times", () => {
  const { log, output } = fixture();
  for (let i = output.children.length; i < SECURITY_LOG_LIMIT + 10; i++) log.record("page-translated");
  assert.equal(output.children.length, SECURITY_LOG_LIMIT);
  const before = output.children.map((row) => row.querySelector("time").getAttribute("datetime"));
  // Ten entries overflowed, so timestamps 0 through 9 are gone.
  assert.equal(before[0], new Date(Date.UTC(2026, 9, 4, 12, 0, 10)).toISOString());
  log.refresh();
  const after = output.children.map((row) => row.querySelector("time").getAttribute("datetime"));
  assert.equal(after.length, SECURITY_LOG_LIMIT);
  const a = before.join("\n");
  const b = after.join("\n");
  assert.equal(a.length, b.length);
  assert.ok(a === b);

  const exact = fixture();
  for (let i = exact.output.children.length; i < SECURITY_LOG_LIMIT; i++) exact.log.record("page-translated");
  assert.equal(exact.output.children.length, SECURITY_LOG_LIMIT);
  assert.equal(exact.output.children[0].dataset.event, "session-started");
});

test("new events follow the scroll position only near the bottom", () => {
  const { log, output } = fixture();
  output.scrollHeight = 500;
  output.clientHeight = 100;
  // 376 leaves exactly 24 pixels below the viewport; 375 leaves 25.
  for (const [start, expected] of [[400, 500], [376, 500], [375, 375], [0, 0]]) {
    output.scrollTop = start;
    log.record("page-translated");
    assert.equal(output.scrollTop, expected, `scrollTop ${start}`);
  }
});

test("only restored pages restart the log and connection APIs are optional", () => {
  const { win, output, codes, log } = fixture();
  const expected = "session-started,network-online";
  const pageShow = (persisted) => {
    const event = new Event("pageshow");
    if (persisted !== undefined) Object.defineProperty(event, "persisted", { value: persisted });
    return event;
  };
  log.record("page-translated");
  win.dispatchEvent(pageShow());
  assert.equal(codes().join(","), expected + ",page-translated", "no persisted flag");
  win.dispatchEvent(pageShow(false));
  assert.equal(codes().join(","), expected + ",page-translated", "persisted false");
  win.dispatchEvent(new Event("pagehide"));
  win.dispatchEvent(pageShow(true));
  assert.equal(output.children.length, 2);
  assert.equal(codes().join(","), expected);

  const startWith = (nav) => {
    const doc = new MiniDocument();
    doc.body.innerHTML = '<section id="security-log"><ol id="security-log-output"></ol></section>';
    initSecurityLog({ doc, win: new EventTarget(), nav, now: () => new Date(0) });
    return doc.getElementById("security-log-output");
  };
  for (const [label, nav] of [
    ["no connection object", { onLine: true }],
    ["connection without addEventListener", { onLine: true, connection: {} }],
  ]) {
    const started = startWith(nav);
    assert.equal(started.children.length, 2, label);
    assert.equal(started.children.map((row) => row.dataset.event).join(","), expected, label);
  }
});

test("restoring a page retains a latched translation warning in the new history", () => {
  const { doc, win, codes } = fixture();
  doc.body.append(doc.createElement("aside"));
  const warning = doc.body.children.at(-1);
  warning.id = "translated-warning";
  warning.hidden = false;
  win.dispatchEvent(new Event("pagehide"));
  const restored = new Event("pageshow");
  Object.defineProperty(restored, "persisted", { value: true });
  win.dispatchEvent(restored);
  assert.deepEqual(codes(), ["session-started", "network-online", "page-translated"]);
});
