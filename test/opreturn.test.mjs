import { test } from "node:test";
import assert from "node:assert/strict";
import { parseOpReturn, inspectPsbtOpReturns, describeOpReturn, buildOpReturnScript, encodeDataPush } from "../src/js/opreturn.js";

const hex = (s) => Uint8Array.from(s.match(/../g).map((b) => parseInt(b, 16)));

test("non-OP_RETURN scripts are ignored", () => {
  assert.equal(parseOpReturn(hex("0014ab".padEnd(44, "0"))), null);
  assert.equal(parseOpReturn(new Uint8Array()), null);
});

test("empty OP_RETURN is detected", () => {
  const parsed = parseOpReturn(hex("6a"));
  assert.equal(parsed.ok, true);
  assert.equal(parsed.payloadBytes, 0);
  assert.equal(parsed.pushes.length, 0);
});

test("single text push is previewed", () => {
  // OP_RETURN PUSH(11) "hello world"
  const parsed = parseOpReturn(hex("6a0b68656c6c6f20776f726c64"));
  assert.equal(parsed.ok, true);
  assert.equal(parsed.payloadBytes, 11);
  const lines = describeOpReturn({ ...parsed, amount: 0n, burned: false });
  assert.ok(lines[0].includes("11 bytes"));
  assert.ok(lines.some((line) => line.includes("hello world")));
});

test("the text preview neutralizes bidi and invisible characters, display only (audit S36-2)", () => {
  // 61 62 63 = "abc", e2 80 ae = U+202E (right-to-left override), 64 65 66 =
  // "def": rendered raw, the override reorders the surrounding report line.
  const parsed = parseOpReturn(hex("6a09616263e280ae646566"));
  assert.equal(parsed.ok, true);
  const lines = describeOpReturn({ ...parsed, amount: 0n, burned: false });
  const preview = lines.find((line) => line.startsWith("text: "));
  assert.ok(preview, "the payload decodes as UTF-8 text");
  assert.ok(!preview.includes("\u202E"), "the preview carries a live bidi override");
  assert.ok(preview.includes("abc\uFFFDdef"), "the override is named by the replacement character");
  // Display-only: the parsed payload keeps the raw bytes, so the transaction's
  // hex/base64 export reads exactly what the script pushes.
  assert.deepEqual([...parsed.payload], [0x61, 0x62, 0x63, 0xe2, 0x80, 0xae, 0x64, 0x65, 0x66]);
});

test("omni and runes-style hints", () => {
  assert.equal(parseOpReturn(hex("6a046f6d6e69")).hint, "omni-prefix");
  // OP_RETURN OP_13 PUSH(1) 00
  assert.equal(parseOpReturn(hex("6a5d0100")).hint, "runes-style (OP_13)");
});

test("every form of a data push is read", () => {
  const toHex = (bytes) => Buffer.from(bytes).toString("hex");
  const run = (n) => Array.from({ length: n }, (_, i) => ((i + 1) & 0xff).toString(16).padStart(2, "0")).join("");
  const rows = [
    ["75-byte direct push", "6a4b" + run(75), [run(75)], false],
    ["PUSHDATA1 and a direct push", "6a4c4c" + run(76) + "020102", [run(76), "0102"], false],
    ["PUSHDATA2 and a direct push", "6a4d0001" + run(256) + "01ff", [run(256), "ff"], false],
    ["PUSHDATA2 of 513 bytes", "6a4d0102" + run(513), [run(513)], false],
    ["empty PUSHDATA2", "6a4d0000", [""], false],
    ["empty PUSHDATA1", "6a4c00", [""], false],
    ["empty OP_0 push", "6a00", [""], false],
    ["number opcodes", "6a5160", ["01", "10"], true],
    ["number opcodes in between", "6a525a5f", ["02", "0a", "0f"], true],
    ["51 as pushed data", "6a0151", ["51"], false],
  ];
  const assertHex = (actual, expected, label) => {
    const actualHex = toHex(actual);
    assert.equal(actualHex.length, expected.length, label);
    assert.ok(Buffer.from(actual).equals(Buffer.from(expected, "hex")), label);
  };
  for (const [label, script, expectedPushes, expectedPushnum] of rows) {
    const parsed = parseOpReturn(hex(script));
    assert.equal(parsed.ok, true, label);
    assert.equal(parsed.pushes.length, expectedPushes.length, label);
    expectedPushes.forEach((expected, index) => assertHex(parsed.pushes[index], expected, label));
    const expectedPayload = expectedPushes.join("");
    assertHex(parsed.payload, expectedPayload, label);
    assert.equal(parsed.payloadBytes, expectedPayload.length / 2, label);
    assert.equal(parsed.pushnum, expectedPushnum, label);
  }
});

test("a cut-off push or another opcode is malformed", () => {
  const rows = [
    ["truncated direct push", "6a050102", "6a020102"],
    ["missing PUSHDATA1 length", "6a4c", "6a4c00"],
    ["truncated PUSHDATA1 payload", "6a4c4c0102", "6a4c020102"],
    ["missing PUSHDATA2 length", "6a4d", "6a4d0000"],
    ["cut PUSHDATA2 length", "6a4d00", "6a4d0000"],
    ["truncated PUSHDATA2 payload", "6a4d00010102", "6a4d02000102"],
    ["non-push opcode", "6a61", "6a60"],
    ["opcode after a valid push", "6a0101ac", "6a0101"],
  ];
  for (const [label, faultyHex, controlHex] of rows) {
    const parsed = parseOpReturn(hex(faultyHex));
    assert.equal(parsed.ok, false, label);
    assert.equal(typeof parsed.error, "string", label);
    assert.ok(parsed.error.length > 0, label);
    assert.equal(parsed.pushes.length, 0, label);
    assert.equal(parsed.payloadBytes, 0, label);
    assert.equal(parsed.hint, null, label);
    const lines = describeOpReturn({ ...parsed, amount: 0n, burned: false });
    assert.equal(lines.length, 2, label);
    assert.ok(lines[1].includes(parsed.error), label);
    const control = parseOpReturn(hex(controlHex));
    assert.equal(control.ok, true, label);
    assert.equal(control.error, null, label);
  }
});

test("a hint needs its marker at the start of the first push", () => {
  const textScript = (text) => buildOpReturnScript([new TextEncoder().encode(text)]);
  const hints = [
    ["omni", textScript("omni"), "omni-prefix"],
    ["upper-case omni", textScript("OMNI x"), "omni-prefix"],
    ["ord", textScript("ord"), "ord-prefix"],
    ["RSKBLOCK", textScript("RSKBLOCK:"), "rsk-prefix"],
    ["OP_13", hex("6a5d"), "runes-style (OP_13)"],
  ];
  for (const [label, script, expectedHint] of hints) {
    const parsed = parseOpReturn(script);
    assert.equal(parsed.ok, true, label);
    assert.equal(parsed.hint, expectedHint, label);
  }
  const secondOrd = buildOpReturnScript([
    new TextEncoder().encode("hello"),
    new TextEncoder().encode("ord"),
  ]);
  const noHints = [
    ["omni not at the start", textScript("my omni")],
    ["ord not at the start", textScript("my ord")],
    ["RSKBLOCK not at the start", textScript("my RSKBLOCK:")],
    ["incomplete RSKBLOCK", textScript("RSKBLOC")],
    ["OP_12", hex("6a5c")],
    ["two-byte runes marker", hex("6a020d01")],
    ["ord only in the second push", secondOrd],
  ];
  for (const [label, script] of noHints) {
    const parsed = parseOpReturn(script);
    assert.equal(parsed.ok, true, label);
    assert.equal(parsed.hint, null, label);
  }
});

test("a push holds at most 65,535 bytes and a script 10,000", () => {
  const toHex = (bytes) => Buffer.from(bytes).toString("hex");
  const maximum = encodeDataPush(new Uint8Array(65535));
  assert.equal(maximum.length, 65538, "65,535-byte push");
  assert.equal(toHex(maximum.slice(0, 3)), "4dffff", "65,535-byte push header");
  assert.throws(() => encodeDataPush(new Uint8Array(65536)), "65,536-byte push");
  assert.throws(() => encodeDataPush("abcd"), "string payload");
  assert.throws(() => encodeDataPush([1, 2]), "array payload");
  assert.equal(toHex(encodeDataPush(Uint8Array.of(1, 2))), "020102", "byte payload");
  const maximumScript = buildOpReturnScript([new Uint8Array(9996)]);
  assert.equal(maximumScript.length, 10000, "10,000-byte script");
  assert.throws(() => buildOpReturnScript([new Uint8Array(9997)]), "10,001-byte script");
  assert.equal(
    buildOpReturnScript([new Uint8Array(4996), new Uint8Array(4997)]).length,
    10000,
  );
  assert.throws(
    () => buildOpReturnScript([new Uint8Array(4997), new Uint8Array(4997)]),
    "10,001-byte script",
  );
});

test("only bytes that start with 6a are a data output", () => {
  const rows = [
    ["undefined input", undefined],
    ["string input", "6a"],
    ["array input", [0x6a]],
    ["empty byte array", new Uint8Array()],
    ["OP_RETURN is not first", hex("516a")],
    ["OP_VERIFY is first", hex("690101")],
    ["OP_TOALTSTACK is first", hex("6b0101")],
  ];
  for (const [label, input] of rows) {
    assert.equal(parseOpReturn(input), null, label);
  }
  assert.equal(parseOpReturn(hex("6a")).ok, true, "bare OP_RETURN");
});

test("the report keeps positions and amounts", () => {
  const emptyReports = [
    ["undefined PSBT", undefined],
    ["empty object", {}],
    ["missing outputs", { tx: {} }],
  ];
  for (const [label, psbt] of emptyReports) {
    const report = inspectPsbtOpReturns(psbt);
    assert.equal(report.count, 0, label);
    assert.equal(report.payloadBytes, 0, label);
    assert.equal(report.burned, false, label);
  }
  const report = inspectPsbtOpReturns({
    tx: {
      outputs: [
        { amount: 5n, script: hex("51") },
        { script: hex("6a0101") },
        { amount: 7, script: hex("6a020102") },
        { amount: 9n },
      ],
    },
  });
  assert.equal(report.count, 2, "mixed outputs");
  assert.equal(report.payloadBytes, 3, "mixed outputs");
  assert.equal(report.burned, true, "mixed outputs");
  assert.deepEqual(
    report.outputs.map(({ output, amount, burned }) => [output, amount, burned]),
    [[1, 0n, false], [2, 7n, true]],
    "mixed outputs"
  );
});

test("the description has a line for each fact and cuts long data", () => {
  const textScript = (text) => buildOpReturnScript([new TextEncoder().encode(text)]);
  const describe = (script, amount = 0n) => describeOpReturn({ ...parseOpReturn(script), amount, burned: amount !== 0n });

  const plainScript = textScript("plain text");
  assert.equal(describe(plainScript).length, 2, "plain text");
  const burnedLines = describe(plainScript, 1000n);
  assert.equal(burnedLines.length, 3, "burned text");
  assert.ok(burnedLines.some((line) => line.includes("1000")), "burned text");

  const ordScript = textScript("ord");
  const ordHint = parseOpReturn(ordScript).hint;
  const ordLines = describe(ordScript);
  assert.equal(ordLines.length, 3, "ord hint");
  assert.ok(ordLines.some((line) => line.includes(ordHint)), "ord hint");

  const numberedLines = describe(hex("6a51"));
  const dataLines = describe(hex("6a0101"));
  assert.equal(numberedLines.length, dataLines.length + 1, "push number line");

  const text160 = "a".repeat(160);
  const lines160 = describe(textScript(text160));
  const last160 = lines160[lines160.length - 1];
  assert.ok(last160.includes(text160), "160-character text");
  assert.ok(!last160.includes("…"), "160-character text");

  const text161 = "a".repeat(161);
  const lines161 = describe(textScript(text161));
  const last161 = lines161[lines161.length - 1];
  assert.ok(last161.includes(text160 + "…"), "161-character text");
  assert.ok(!last161.includes(text161), "161-character text");

  const lines40 = describe(buildOpReturnScript([new Uint8Array(40).fill(0xff)]));
  const last40 = lines40[lines40.length - 1];
  assert.ok(last40.includes("f".repeat(80)), "40 non-text bytes");
  assert.ok(!last40.includes("…"), "40 non-text bytes");

  const lines41 = describe(buildOpReturnScript([new Uint8Array(41).fill(0xff)]));
  const last41 = lines41[lines41.length - 1];
  assert.ok(last41.includes("f".repeat(80) + "…"), "41 non-text bytes");
  assert.ok(!last41.includes("f".repeat(82)), "41 non-text bytes");
});

test("non-push after OP_RETURN is malformed, not silent", () => {
  const parsed = parseOpReturn(hex("6aac"));
  assert.equal(parsed.ok, false);
  assert.match(parsed.error, /non-push/);
});

test("inspectPsbtOpReturns reports burns and skips pay-to-address outputs", () => {
  const report = inspectPsbtOpReturns({
    tx: {
      outputs: [
        { amount: 1000n, script: hex("0014" + "11".repeat(20)) },
        { amount: 546n, script: hex("6a046f6d6e69") },
        { amount: 0n, script: hex("6a0b68656c6c6f20776f726c64") },
      ],
    },
  });
  assert.equal(report.count, 2);
  assert.equal(report.burned, true);
  assert.equal(report.outputs[0].output, 1);
  assert.equal(report.outputs[0].burned, true);
  assert.equal(report.outputs[1].burned, false);
  assert.equal(report.payloadBytes, 4 + 11);
});

import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

test("PUSHDATA4 and OP_1NEGATE are read as the pushes they are", () => {
  const hex = (text) => Uint8Array.from(text.match(/../g), (byte) => parseInt(byte, 16));
  const rows = [
    { label: "PUSHDATA4 with one byte", script: "6a4e0100000041", pushes: ["41"], payload: "41" },
    { label: "PUSHDATA4 with no byte", script: "6a4e00000000", pushes: [""], payload: "" },
    { label: "PUSHDATA4 with 256 bytes", script: "6a4e00010000" + "ab".repeat(256), pushes: ["ab".repeat(256)], payload: "ab".repeat(256) },
    { label: "PUSHDATA4 with 65,536 bytes", script: "6a4e00000100" + "cd".repeat(65536), pushes: ["cd".repeat(65536)], payload: "cd".repeat(65536) },
    { label: "a push after PUSHDATA4", script: "6a4e02000000414201" + "43", pushes: ["4142", "43"], payload: "414243" },
    { label: "OP_1NEGATE", script: "6a4f", pushes: ["81"], payload: "81" },
    { label: "a push after OP_1NEGATE", script: "6a4f0141", pushes: ["81", "41"], payload: "8141" },
  ];
  for (const { label, script, pushes, payload } of rows) {
    const parsed = parseOpReturn(hex(script));
    assert.equal(parsed.ok, true, label);
    assert.equal(parsed.error, null, label);
    assert.equal(parsed.pushnum, false, label);
    assert.equal(parsed.pushes.length, pushes.length, label);
    for (let index = 0; index < pushes.length; index += 1) {
      assert.equal(Buffer.from(parsed.pushes[index]).toString("hex"), pushes[index], label + " push " + index);
    }
    assert.equal(Buffer.from(parsed.payload).toString("hex"), payload, label);
  }
  for (const [script, preview] of [
    ["6a4e0100000041", "text: A"],
    ["6a4f", "hex: 81"],
  ]) {
    const lines = describeOpReturn({
      ...parseOpReturn(hex(script)),
      amount: 0n,
      burned: false,
    });
    assert.ok(lines.includes(preview), `${script}: preview`);
    assert.equal(
      lines.some((line) => line.startsWith("malformed")),
      false,
      `${script}: not malformed`,
    );
    assert.equal(
      lines.some((line) => line.startsWith("uses OP_1")),
      false,
      `${script}: no number note`,
    );
  }
});

test("a cut-off PUSHDATA4 and OP_RESERVED stay malformed", () => {
  const hex = (text) => Uint8Array.from(text.match(/../g), (byte) => parseInt(byte, 16));
  const rows = [
    { label: "no length", script: "6a4e", error: /^truncated PUSHDATA4$/ },
    { label: "three length bytes", script: "6a4e010000", error: /^truncated PUSHDATA4$/ },
    { label: "one byte short", script: "6a4e0200000041", error: /^truncated PUSHDATA4 payload$/ },
    { label: "third length byte counts", script: "6a4e0000010041", error: /^truncated PUSHDATA4 payload$/ },
    { label: "highest length", script: "6a4effffffff41", error: /^truncated PUSHDATA4 payload$/ },
    { label: "highest bit of the length", script: "6a4e0100008041", error: /^truncated PUSHDATA4 payload$/ },
    { label: "OP_RESERVED", script: "6a50", error: /^non-push opcode after OP_RETURN$/ },
  ];
  for (const { label, script, error } of rows) {
    const parsed = parseOpReturn(hex(script));
    assert.equal(parsed.ok, false, label);
    assert.match(parsed.error, error, label);
    assert.equal(parsed.pushes.length, 0, label);
    assert.equal(parsed.payloadBytes, 0, label);
  }
});

test("inspector source decodes OP_RETURN in the shared output renderer", () => {
  const app = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "..", "src/js/app.js"), "utf8");
  assert.match(app, /from "\.\/opreturn\.js"/);
  assert.match(app, /parseOpReturn\(output\.script\)/);
  assert.match(app, /describeOpReturn/);
});
