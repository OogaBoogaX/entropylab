// BIP329 test vectors from https://github.com/bitcoin/bips/blob/master/bip-0329.mediawiki
// (Test Vectors, Craig Raw, BSD-2-Clause), and the official BIP138 fixtures.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import * as backup from "../src/js/bip138.js";

const fixture = (file) => readFileSync(new URL("./fixtures/" + file, import.meta.url), "utf8");
const vectors = fixture("bip329.jsonl");
const rows = vectors.trim().split("\n").map(JSON.parse);
const [tx, address, pubkey, input, frozen, xpub, scan, account] = rows;
const hex = (s) => Uint8Array.from(Buffer.from(s, "hex"));
const encode = (text) => new TextEncoder().encode(text);
const lines = (...items) => items.map((item) => JSON.stringify(item)).join("\n");
const core = Function(readFileSync(new URL("../src/js/core-wallet.js", import.meta.url), "utf8") + "\nreturn hodlCoreWallet;")();
globalThis.hodlCoreWallet = core;
const load = () => import("../src/js/bip329.js");
const encrypted = JSON.parse(fixture("bip138/encrypted_backup.json"));
const labelsOnly = encrypted.find((v) => v.description.includes("BIP329 content"));
const mixed = encrypted.find((v) => v.extra?.[0]?.content === "010149");
const open = (bytes, key) => backup.bip138OpenDescriptorBackup(bytes, key, { includeLabels: true });

test("a mixed restore retains every BIP329 item alongside the matching descriptor", () => {
  // The published mixed vector uses recipient keys outside its descriptor.
  // Pair its label with the named recipient from the BIP389 fixture instead.
  const doc = JSON.parse(fixture("bip138/bip380_descriptor_backup.json")).find((v) => v.description === "BIP389 multipath descriptor").document;
  const descriptor = doc.descriptor_sets[0].descriptor;
  const { key } = backup.bip138KeyFromXpubText(descriptor.match(/[xt]pub[1-9A-HJ-NP-Za-km-z]{100,108}/)[0]);
  const item = (code, text) => ({ contentType: hex(code), content: encode(text) });
  const desc = item("01017c", JSON.stringify(doc));
  const label = item("010149", mixed.extra[0].plaintext);
  const make = (...items) => backup.bip138EncodeBackup({ keys: [key], nonce: hex(mixed.nonce), payload: backup.bip138EncodePayload(items) });
  const bytes = make(label, desc, item("010149", lines(frozen)));
  assert.deepEqual(open(bytes, key), { descriptor, labels: [mixed.extra[0].plaintext, lines(frozen)] });
  assert.deepEqual(open(make(desc), key), { descriptor });
  assert.deepEqual(backup.bip138OpenDescriptorBackup(bytes, key), { descriptor });
  assert.throws(() => open(make(desc, label, desc), key), { code: "unsupported-content" });
  assert.throws(() => open(hex(mixed.expected), hex(mixed.keys[0].slice(2))), { code: "wrong-key" });
  const damaged = { ...label, content: hex("ff") };
  assert.throws(() => open(make(damaged), key), { code: "damaged" });
  assert.deepEqual(open(make(desc, label, damaged), key), { descriptor, labelError: "labels-damaged" });
  const locked = { includeLabels: true, labelsAllowed: false };
  assert.deepEqual(backup.bip138OpenDescriptorBackup(bytes, key, locked), { descriptor, labelError: "labels-locked" });
  assert.throws(() => backup.bip138OpenDescriptorBackup(hex(mixed.expected), hex(mixed.keys[0].slice(2)), locked), { code: "wrong-key" });
});

test("published labels-only BIP138 backup no longer fails as unsupported content in preview", async () => {
  const bytes = hex(labelsOnly.expected);
  const key = hex(labelsOnly.keys[0].slice(2));
  const opened = open(bytes, key);
  assert.deepEqual(opened, { labels: [labelsOnly.plaintext] });
  assert.throws(() => backup.bip138OpenDescriptorBackup(bytes, key), { code: "unsupported-content" });
  const { reviewLabels } = await load();
  assert.deepEqual(reviewLabels([], opened.labels).records, rows.filter((r) => r !== scan));
});

test("all seven published BIP329 types round trip, including frozen outputs and spscan", async () => {
  const { reviewLabels, exportLabels } = await load();
  const result = reviewLabels([], [vectors.replaceAll("\n", "\r\n")]);
  assert.deepEqual(result.records, rows);
  assert.deepEqual(result.issues, []);
  assert.deepEqual(result.conflicts, []);
  const output = exportLabels(result.records);
  assert.ok(output.endsWith("\n"));
  assert.deepEqual(output.trim().split("\n").map(JSON.parse), rows);
  assert.deepEqual(reviewLabels([], [output]).records, rows);
});

test("BIP329 pubkey accepts 32, 33 and 65 bytes and rejects malformed encodings", async () => {
  const { reviewLabels, exportLabels } = await load();
  // SEC 2 secp256k1 generator, as in addresses-wasm.test.mjs.
  const point = "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8";
  const expected = [pubkey.ref.slice(2), "03" + pubkey.ref.slice(2), point].map((ref) => ({ ...pubkey, ref }));
  const invalid = [point + "00", "04" + "00".repeat(64)].map((ref) => ({ ...pubkey, ref }));
  const plan = reviewLabels([], [lines(...expected, ...invalid)]);
  assert.deepEqual(plan.issues.map((i) => i.line), [4, 5]);
  assert.deepEqual(exportLabels(plan.records), lines(...expected) + "\n");
});

test("equivalent public-key encodings require conflict review, but the opposite point stays distinct", async () => {
  const { reviewLabels } = await load();
  const x = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
  const uncompressed = "04" + x + "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8";
  const stored = { ...pubkey, ref: "02" + x, label: "Original" };
  const malformed = { ...pubkey, ref: "not-a-point" };
  for (const ref of [x, uncompressed]) {
    const incoming = { ...stored, ref, label: "Replacement" };
    const plan = reviewLabels([stored, malformed], [lines(incoming)]);
    assert.deepEqual(plan.records, [{ ...stored, label: "Replacement" }, malformed]);
    assert.equal(plan.conflicts.length, 1);
  }
  const opposite = { ...stored, ref: "03" + x, label: "Opposite" };
  assert.deepEqual(reviewLabels([stored], [lines(opposite)]).records, [stored, opposite]);
});

test("label descriptor keypaths validate full SEC points without changing wallet display classification", async () => {
  const { reviewLabels } = await load();
  const invalid = ["wpkh(02" + "ff".repeat(32) + ")", "pk(04" + "00".repeat(64) + ")"];
  for (const keypath of invalid) {
    assert.equal(core.descriptorIsPublic(keypath), true);
    const plan = reviewLabels([], [lines({ ...address, keypath })]);
    assert.deepEqual(plan.records, []);
    assert.deepEqual(plan.issues, [{ line: 1, reason: "invalid" }]);
  }
  for (const keypath of ["wpkh(" + pubkey.ref + ")", "pk(0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8)"]) {
    const row = { ...address, keypath };
    assert.deepEqual(reviewLabels([], [lines(row)]).records, [row]);
  }
});

test("identity includes wallet origin, type and reference; omissions preserve state", async () => {
  const { reviewLabels } = await load();
  const other = { ...tx, origin: account.origin, label: "Other" };
  const sameInput = { ...input, ref: frozen.ref };
  const current = [tx, frozen];
  const incoming = lines(other, sameInput, { type: "output", ref: frozen.ref, label: "New" },
    { type: "tx", ref: tx.ref, origin: tx.origin }, { ...tx, label: "" });
  const plan = reviewLabels(current, [incoming]);
  assert.deepEqual(current, [tx, frozen]);
  assert.deepEqual(plan.records, [{ ...tx, label: "" }, { ...frozen, label: "New" }, other, sameInput]);
  assert.deepEqual(plan.conflicts.map((c) => c.line), [3, 5]);
  const thaw = { type: "output", ref: frozen.ref, spendable: true };
  const conflict = reviewLabels([], [lines(frozen, frozen), lines(thaw)]);
  assert.deepEqual(conflict.records, [{ ...frozen, spendable: true }]);
  assert.deepEqual(conflict.conflicts, [{ line: 3, before: frozen, after: { ...frozen, spendable: true } }]);
});

test("BIP329 additional fields, unicode and empty labels survive export and partial updates", async () => {
  const { reviewLabels, exportLabels } = await load();
  const extended = [
    { ...tx, height: 850000, time: "2025-01-23T11:40:35Z", fee: 120, value: -65536, rate: { USD: 105620.25 } },
    { ...address, label: "⛵ <b>旅</b>", heights: [9, 76], keypath: "/1/123" },
    { ...input, value: 2, fmv: { EUR: 1.15 }, time: "2025-01-23T11:40:35+01:00" },
    { ...frozen, keypath: "wpkh(" + pubkey.ref + ")", height: 100, label: "" },
  ];
  const data = reviewLabels([], [lines(...extended)]);
  assert.deepEqual(data.records, extended);
  assert.deepEqual(reviewLabels(data.records, [lines(tx)]).records, extended);
  assert.deepEqual(reviewLabels([], [exportLabels(data.records)]).records, extended);
});

test("BIP329 time checks the local calendar date before applying the timezone offset", async () => {
  const { reviewLabels } = await load();
  const valid = ["2024-02-29T23:30:00-03:00", "2000-02-29T00:15:00+02:00", "2025-02-28T11:40:35Z"];
  for (const time of valid) {
    const row = { ...tx, time };
    assert.deepEqual(reviewLabels([], [lines(row)]).records, [row]);
  }
  const invalid = ["2025-02-30", "2025-02-29", "1900-02-29", "2024-04-31", "2025-13-01"];
  const plan = reviewLabels([], [lines(...invalid.map((date) => ({ ...tx, time: date + "T11:40:35Z" })))]);
  assert.deepEqual(plan.issues.map((i) => i.line), [1, 2, 3, 4, 5]);
  assert.deepEqual(plan.records, []);
});

test("x-only public keys are scoped to Taproot keypath positions, never the wallet display classifier", async () => {
  const { reviewLabels, exportLabels } = await load();
  const x = "a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd";
  for (const keypath of [`tr(${x})`, `tr([12345678/0]${x},pk(${x}))`]) {
    assert.equal(core.descriptorIsPublic(keypath), false);
    const row = { ...address, keypath };
    assert.equal(exportLabels(reviewLabels([], [lines(row)]).records), lines(row) + "\n");
  }
  const invalid = [x, `pk(${x})`, `wpkh(${x})`, `tr(${"ff".repeat(32)})`, `tr(${x})#00000000`];
  assert.deepEqual(reviewLabels([], [lines(...invalid.map((keypath) => ({ ...address, keypath })))]).records, []);
});

test("report bad records and unsupported types by line, never silently thaw or leak their values", async () => {
  const { reviewLabels } = await load();
  const invalid = [null, [], {}, { ...tx, ref: "x" }, { ...tx, label: 1 }, { ...tx, label: "a\nb" },
    { ...tx, spendable: false }, { ...tx, origin: null }, { ...tx, origin: "wpkh(" + xpub.ref + ")" },
    { ...tx, origin: "wpkh([not-a-fingerprint])" }, { ...tx, origin: "wpkh([d34db33f]/0/*)" },
    { ...tx, fee: -1 }, { ...tx, value: Number.MAX_SAFE_INTEGER + 1 }, { ...tx, rate: { USD: "1" } },
    { ...address, ref: address.ref.slice(0, -1) + "x" }, { ...address, heights: [1, -2] },
    { ...pubkey, ref: "00".repeat(33) }, { ...input, ref: tx.ref + ":4294967296" },
    { ...frozen, spendable: "false" }, { ...frozen, ref: tx.ref + ":-1" }, { ...frozen, value: -1 },
    { ...xpub, ref: xpub.ref.slice(0, -1) + "1" }, { ...scan, ref: scan.ref.slice(0, -1) + "x" },
    { ...xpub, ref: "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi" },
  ];
  const raw = [lines(tx), lines(...invalid), "{", lines({ ...tx, type: "future" }),
    JSON.stringify(frozen).replace('false}', 'false,"spend\\u0061ble":true}'), lines(frozen)].join("\n");
  const plan = reviewLabels([], [raw]);
  assert.deepEqual(plan.records, [tx, frozen]);
  assert.deepEqual(plan.issues.map((i) => i.line), Array.from({ length: invalid.length + 3 }, (_, i) => i + 2));
  assert.equal(plan.issues.at(-2).reason, "unsupported");
  assert.ok(!JSON.stringify(plan.issues).includes(tx.ref));
});

test("oversized files and lines are bounded; accepted output can be read back", async () => {
  const { reviewLabels } = await load();
  assert.throws(() => reviewLabels([], ["a".repeat(1048577)]), RangeError);
  assert.equal(reviewLabels([], [lines({ ...address, label: "a".repeat(65537) })]).issues.length, 1);
  assert.throws(() => reviewLabels([], ["{}\n".repeat(10001)]), RangeError);
});

test("abbreviated origins require every key origin and cannot pass as public descriptors", () => {
  const origin = "wsh(sortedmulti(2,[d34db33f/48h/0h/0h/2h],[01234567/48'/0'/0'/2']))";
  assert.equal(core.descriptorIsPublic(origin), false);
  assert.equal(core.isLabelOrigin(origin), true);
  for (const invalid of ["[01234567]", "wpkh()", "wpkh([01234567/2147483648])", origin + "#checksum",
    "wpkh([01234567]" + pubkey.ref + ")", "wsh(sortedmulti(2,[01234567]," + pubkey.ref + "))"]) {
    assert.equal(core.isLabelOrigin(invalid), false);
  }
});

import { MiniDocument } from "./mini-dom.mjs";
import { applyPreviewBlocks } from "../scripts/preview-blocks.mjs";
import { loadAppFunctions } from "./app-slice-harness.mjs";
const shell = readFileSync(new URL("../src/shell.html", import.meta.url), "utf8");
const tick = async () => { for (let n = 0; n < 4; n++) await new Promise((r) => setImmediate(r)); };

async function setup() {
  const doc = new MiniDocument();
  doc.body.innerHTML = applyPreviewBlocks(shell, true);
  const el = (id) => doc.getElementById("wallet-labels-" + id);
  const press = (id) => el(id).dispatchEvent(new Event("click"));
  const choose = (bytes, read = async () => bytes.buffer) => {
    el("file").files = [{ size: bytes.length, arrayBuffer: read }];
    el("file").dispatchEvent(new Event("change"));
  };
  let online = false;
  const downloads = [];
  const { mountWalletLabels } = await import("../src/js/bip329-view.js");
  const panel = mountWalletLabels({
    doc, allowed: () => !online, download: (bytes, name) => downloads.push({ name, text: new TextDecoder().decode(bytes) }),
  });
  return { panel, doc, el, press, choose, downloads, connect: () => { online = true; } };
}

test("preview file review, conflict disclosure, cancel, replace, export and clear", async () => {
  const release = new MiniDocument();
  release.body.innerHTML = applyPreviewBlocks(shell, false);
  assert.equal(release.getElementById("wallet-labels"), null);
  const { doc, el, press, choose, downloads } = await setup();
  const data = encode(lines(frozen) + "\n{");
  choose(data);
  await tick();
  assert.ok(data.every((b) => b === 0));
  assert.equal(el("backup-warning").hidden, true);
  assert.equal(el("export").disabled, true);
  assert.equal(el("issues").hidden, false);
  assert.equal(el("apply").disabled, false);
  press("apply");
  const incoming = { ...frozen, label: "<img src=x>", spendable: true };
  choose(encode(lines(incoming)));
  await tick();
  assert.equal(el("replace").hidden, false);
  assert.equal(el("apply").hidden, true);
  assert.equal(el("after").textContent, "");
  press("reveal");
  assert.deepEqual(JSON.parse(el("before").textContent), frozen);
  assert.deepEqual(JSON.parse(el("after").textContent), incoming);
  for (const id of ["before", "after"]) assert.equal(el(id).getAttribute("translate"), "no");
  assert.equal(el("after").querySelector("img"), null);
  doc.dispatchEvent(new Event("hodl:conceal"));
  assert.equal(el("after").textContent, "");
  press("cancel");
  press("export");
  assert.deepEqual(JSON.parse(downloads[0].text), frozen);
  choose(encode(lines(incoming)));
  await tick();
  press("replace");
  press("export");
  assert.equal(downloads[1].name, "wallet-labels.jsonl");
  assert.deepEqual(JSON.parse(downloads[1].text), incoming);
  press("clear");
  assert.equal(el("export").disabled, true);
});

test("marking a frozen output spendable warns across origins without conflating records", async () => {
  const { panel, el, press, downloads } = await setup();
  const stored = { ...frozen, origin: tx.origin };
  const noOrigin = { type: "output", ref: frozen.ref, spendable: true };
  const otherOrigin = { ...noOrigin, ref: frozen.ref.toUpperCase(), origin: account.origin };
  const unrelated = { ...noOrigin, ref: frozen.ref.replace(/:1$/, ":2") };
  panel.offer([lines(stored)]);
  press("apply");
  for (const incoming of [noOrigin, otherOrigin]) {
    panel.offer([lines(incoming)]);
    assert.equal(el("conflicts").hidden, true);
    assert.equal(el("thaw").hidden, false);
    assert.equal(el("thaw").parentElement, el("review"));
    assert.equal(el("apply").hidden, false);
    press("cancel");
  }
  panel.offer([lines(unrelated)]);
  assert.equal(el("thaw").hidden, true);
  press("cancel");
  panel.offer([lines(noOrigin, otherOrigin, unrelated)]);
  assert.equal(el("thaw").hidden, false);
  press("apply");
  press("export");
  assert.deepEqual(downloads[0].text.trim().split("\n").map(JSON.parse),
    [stored, noOrigin, otherOrigin, unrelated]);
  press("clear");
  panel.offer([lines(stored, noOrigin)]);
  assert.equal(el("thaw").hidden, false);
  assert.equal(el("conflicts").hidden, true);
  press("cancel");
  assert.equal(el("review").hidden, true);
});

test("bad UTF-8, stale reads, session wipe and reconnect cannot commit or revive labels", async () => {
  const { panel, choose, el, connect, press, downloads } = await setup();
  choose(hex("ff"));
  await tick();
  assert.equal(el("review").hidden, true);
  assert.ok(el("status").textContent);
  let resolve;
  const data = encode(vectors);
  choose(data, () => new Promise((done) => { resolve = done; }));
  panel.wipe();
  resolve(data.buffer);
  await tick();
  assert.ok(data.every((b) => b === 0));
  assert.equal(el("review").hidden, true);
  panel.offer([vectors]);
  press("apply");
  assert.equal(el("export").disabled, false);
  panel.offer([lines({ ...tx, label: "New" })]);
  connect();
  panel.recheck();
  assert.equal(el("export").disabled, true);
  assert.equal(el("review").hidden, true);
  press("replace");
  press("export");
  assert.deepEqual(downloads, []);
  let read = false;
  choose(data, async () => { read = true; });
  await tick();
  assert.equal(read, false);
});

test("the reconnect wipe followed by recheck reports the discarded label session", async () => {
  const notice = "Any labels held in this session were cleared.";
  for (const state of ["imported", "pending", "both", "empty", "offline"]) {
    const { panel, el, press, connect, downloads } = await setup();
    if (["imported", "both", "offline"].includes(state)) {
      panel.offer([vectors]);
      press("apply");
      assert.equal(el("export").disabled, false);
    }
    if (["pending", "both"].includes(state)) {
      panel.offer([lines({ ...tx, label: "New" })]);
      assert.equal(el("review").hidden, false);
    }
    if (state !== "offline") connect();
    // Match the real page-wide wipe, followed by the lock's panel recheck.
    panel.wipe();
    panel.recheck();
    if (["imported", "pending", "both"].includes(state)) {
      assert.ok(el("status").textContent.includes(notice), state);
    } else {
      assert.equal(el("status").textContent.includes(notice), false, state);
    }
    assert.equal(el("review").hidden, true, state);
    assert.equal(el("export").disabled, true, state);
    assert.match(el("count").textContent, /Session records: 0/);
    press("apply");
    press("replace");
    press("export");
    assert.deepEqual(downloads, [], state);
  }
});

test("MS Station opens a labels-only encrypted file for review without overwriting an existing descriptor", async (t) => {
  const { doc, panel, el, press, downloads } = await setup();
  const old = globalThis.document;
  globalThis.document = doc;
  globalThis.__ENTROPYLAB_PREVIEW__ = true;
  t.after(() => { globalThis.document = old; delete globalThis.__ENTROPYLAB_PREVIEW__; });
  const slice = await loadAppFunctions(["hodlInitMsigBip138Open"], {
    stubs: { hodlLoadBip138: () => Promise.resolve(backup), hodlWalletLabels: panel },
  });
  slice.hodlInitMsigBip138Open();
  const descriptor = doc.getElementById("msig-descriptor");
  descriptor.value = "unchanged";
  const field = doc.getElementById("msig-backup-xpub");
  const file = doc.getElementById("msig-backup-file");
  const key = backup.bip138KeyFromXpubText(xpub.ref).key;
  const bytes = backup.bip138EncodeBackup({ keys: [key], nonce: hex(mixed.nonce),
    payload: backup.bip138EncodePayload([{ contentType: hex("010149"), content: encode(lines(frozen)) }]) });
  file.files = [{ size: bytes.length, arrayBuffer: async () => bytes.buffer }];
  file.dispatchEvent(new Event("change"));
  await tick();
  field.value = xpub.ref;
  field.dispatchEvent(new Event("input"));
  assert.equal(descriptor.value, "unchanged");
  assert.equal(el("review").hidden, false);
  assert.equal(el("backup-warning").hidden, false);
  press("apply");
  assert.equal(el("backup-warning").hidden, true);
  press("export");
  assert.deepEqual(JSON.parse(downloads[0].text), frozen);
});

test("MS Station restores a valid descriptor and reports unavailable labels without staging them", async (t) => {
  const { doc, panel, el, connect, press } = await setup();
  const old = globalThis.document;
  globalThis.document = doc;
  globalThis.__ENTROPYLAB_PREVIEW__ = true;
  t.after(() => { globalThis.document = old; delete globalThis.__ENTROPYLAB_PREVIEW__; });
  const slice = await loadAppFunctions(["hodlInitMsigBip138Open"], {
    stubs: { hodlLoadBip138: () => Promise.resolve(backup), hodlWalletLabels: panel },
  });
  slice.hodlInitMsigBip138Open();
  const descriptor = "wpkh(" + xpub.ref + "/0/*)";
  const field = doc.getElementById("msig-backup-xpub");
  const file = doc.getElementById("msig-backup-file");
  const input = doc.getElementById("msig-descriptor");
  const key = backup.bip138KeyFromXpubText(xpub.ref).key;
  for (const [code, content] of [["", encode(lines(frozen))], ["labels-damaged", hex("ff")], ["descriptor-opened-labels-locked", encode(lines(frozen))]]) {
    if (code === "descriptor-opened-labels-locked") connect();
    input.value = "";
    const bytes = backup.bip138EncodeBackup({ keys: [key], nonce: hex(mixed.nonce),
      payload: backup.bip138EncodePayload([{ contentType: hex("010149"), content }, { contentType: hex("01017c"), content: encode(descriptor) }]) });
    file.files = [{ size: bytes.length, arrayBuffer: async () => bytes.buffer }];
    file.dispatchEvent(new Event("change"));
    await tick();
    field.value = xpub.ref;
    field.dispatchEvent(new Event("input"));
    assert.equal(input.value, descriptor);
    if (code) {
      assert.equal(doc.getElementById("msig-backup-status").getAttribute("data-bip138-status"), code);
    }
    assert.equal(el("review").hidden, Boolean(code));
    assert.equal(el("backup-warning").hidden, Boolean(code));
    if (!code) press("cancel");
    assert.equal(el("export").disabled, true);
  }
  // A labels-only backup under the same lock must report total refusal, not
  // a restored descriptor, and preserve the existing field.
  const bytes = backup.bip138EncodeBackup({ keys: [key], nonce: hex(mixed.nonce),
    payload: backup.bip138EncodePayload([{ contentType: hex("010149"), content: encode(lines(frozen)) }]) });
  file.files = [{ size: bytes.length, arrayBuffer: async () => bytes.buffer }];
  file.dispatchEvent(new Event("change"));
  await tick();
  field.value = xpub.ref;
  field.dispatchEvent(new Event("input"));
  assert.equal(input.value, descriptor);
  assert.equal(doc.getElementById("msig-backup-status").getAttribute("data-bip138-status"), "labels-locked");
  assert.equal(el("review").hidden, true);
  assert.equal(el("backup-warning").hidden, true);
  assert.equal(el("export").disabled, true);
});

test("a locked backup leaves labels undecoded while descriptor-only backups still work", () => {
  const options = { includeLabels: true, labelsAllowed: false };
  const key = hex(labelsOnly.keys[0].slice(2));
  assert.throws(() => backup.bip138OpenDescriptorBackup(hex(labelsOnly.expected), key, options), { code: "labels-locked" });
  const descriptor = "wpkh(" + xpub.ref + "/0/*)";
  const built = backup.bip138CreateDescriptorBackup(descriptor);
  assert.deepEqual(backup.bip138OpenDescriptorBackup(built.bytes, backup.bip138KeyFromXpubText(xpub.ref).key, options), { descriptor });
});

test("equivalent hardened path notation and case cannot bypass conflict review", async () => {
  const { reviewLabels } = await load();
  const equivalent = { ...tx, ref: tx.ref.toUpperCase(), origin: "wpkh([D34DB33F/84h/0h/0h])", label: "Elsewhere" };
  const plan = reviewLabels([tx], [lines(equivalent)]);
  assert.equal(plan.conflicts.length, 1);
  assert.deepEqual(plan.records, [{ ...tx, label: equivalent.label }]);
});

test("scan keys stay out of conflict details; new reads supersede old ones", async () => {
  const { panel, el, press, choose, downloads } = await setup();
  let finish;
  const stale = encode(lines(tx));
  choose(stale, () => new Promise((resolve) => { finish = resolve; }));
  panel.offer([lines(scan, { ...scan, label: "Changed" }, frozen, { ...frozen, spendable: true })]);
  finish(stale.buffer);
  await tick();
  press("reveal");
  assert.ok(!el("before").textContent.includes(scan.ref));
  assert.ok(!el("after").textContent.includes(scan.ref));
  press("next");
  assert.deepEqual(JSON.parse(el("before").textContent), frozen);
  assert.ok(el("thaw").textContent);
  press("previous");
  assert.equal(el("previous").disabled, true);
  press("apply");
  assert.equal(el("export").disabled, true);
  press("replace");
  press("export");
  assert.deepEqual(downloads[0].text.trim().split("\n").map(JSON.parse), [{ ...scan, label: "Changed" }, { ...frozen, spendable: true }]);
});

test("malformed JSON numbers cannot be rounded into valid satoshi amounts or currency quotes", async () => {
  const { reviewLabels } = await load();
  const data = lines(tx).slice(0, -1);
  const sources = ['"value":1.0000000000000001', '"fee":1e-400', '"rate":{"USD":1234.123456789012345678}'].map((entry) => data + "," + entry + "}");
  const plan = reviewLabels([], sources);
  assert.deepEqual(plan.records, []);
  assert.equal(plan.issues.length, 3);
});

test("the import form distinguishes an online refusal from damaged ciphertext", async () => {
  const { hodlMsigBip138StatusCode } = await loadAppFunctions(["hodlMsigBip138StatusCode"]);
  assert.equal(hodlMsigBip138StatusCode("labels-locked"), "labels-locked");
  assert.equal(hodlMsigBip138StatusCode("damaged"), "damaged");
});
