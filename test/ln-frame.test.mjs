import { test } from "node:test";
import assert from "node:assert/strict";
import { frameEvent, settingsEvent } from "../src/js/ln-frame-protocol.js";

const source = {};
const pubkey = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
const result = { type: "node", pubkey };
const read = (data, from = source, origin = "null") => frameEvent({ data, source: from, origin }, source);

test("only the current opaque frame may report one public node key or bounded lifecycle events", () => {
  for (const data of [result, { type: "clear" }, { type: "reset" }, { type: "ready" }, { type: "size", height: 640 }])
    assert.deepEqual(read(data), data);
  for (const data of [null, 3, [], {}, { type: "size", height: 5000 }, { type: "size", height: NaN },
    { ...result, secrets: {} }, { ...result, pubkey: "04"+pubkey.slice(2) }, { ...result, pubkey: "xprv" },
    { type: "error", message: "private" }, { type: "clear", words: [] }])
    assert.equal(read(data), null);
  assert.equal(read(result, {}), null);
  assert.equal(read(result, source, "https://example.org"), null);
  assert.equal(frameEvent({ data: result, source: null, origin: "null" }, null), null);
});

test("frame accepts only bounded translated text, selected network and theme from its parent", () => {
  const config = { type: "settings", theme: "dark", network: "mainnet", lang: "en",
    labels: ["Seed", "Passphrase", "Derive", "Clear", "Format", "Failed", "Go offline", "Working"] };
  const accept = (data, from = source) => settingsEvent({ source: from, data }, source);
  assert.deepEqual(accept(config), config);
  assert.equal(accept(config, {}), null);
  for (const diff of [{ lang: 1 }, { theme: "red" }, { network: "other" }, { labels: [] },
    { labels: Array(8).fill({}) }, { labels: Array(8).fill("X".repeat(1025)) }, { words: [] }, { type: "derive" }])
    assert.equal(accept({ ...config, ...diff }), null);
});
