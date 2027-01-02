// End session retires both WebAssembly modules. Copies the modules cannot
// erase (dependency heap copies such as HMAC engines and bip39::Mnemonic,
// rust-bitcoin's per-pair copies) "remain until heap reuse" (SECURITY.md);
// zeroing the whole linear memory removes them all at once.
//
// Contract: retirement overwrites each module's whole linear memory with the
// patterns 0x55, 0xAA, 0xFF and then 0x00, every pass covering every byte, so
// afterwards every byte is zero; every later call is refused with the
// session-ended error rather than running on the zeroed memory. Its own test file, so retiring the
// modules here cannot affect another suite.
// Run with `npm test`.
import { test } from "node:test";
import assert from "node:assert/strict";
import { makeStackScrub, stackRegion } from "../src/js/wasm-stack-scrub.js";
import { heap, retireWasm, wasmExports } from "../src/js/entropylab-wasm.js";
import { sha256 } from "../src/js/hashes.js";
import { psbtInspectDoc, psbtLoaderHeap, retirePsbtWasm } from "../src/js/psbt-wasm.js";
import { overwriteWithPatterns } from "../src/js/wasm-stack-scrub.js";
import { secp256k1 } from "../src/js/secp256k1.js";

// BIP-174 valid vector 2 (hex form), the published vector the PSBT suites run.
const VALID_PSBT = new Uint8Array(Buffer.from(
  "70736274ff0100a00200000002ab0949a08c5af7c49b8212f417e2f15ab3f5c33dcf153821a8139f877a5b7be40000000000feffffff" +
  "ab0949a08c5af7c49b8212f417e2f15ab3f5c33dcf153821a8139f877a5b7be40100000000feffffff02603bea0b000000001976a914768a40" +
  "bbd740cbe81d988e71de2a4d5c71396b1d88ac8e240000000000001976a9146f4620b553fa095e721b9ee0efe9fa039cca459788ac00000000" +
  "0001076a47304402204759661797c01b036b25928948686218347d89864b719e1f7fcf57d1e511658702205309eabf56aa4d8891ffd111fdf133" +
  "6f3a29da866d7f8486d75546ceedaf93190121035cdc61fc7ba971c0b501a646a2a83b102cb43881217ca682dc86e2d73fa882920001012000e1" +
  "f5050000000017a9143545e6e33b832c47050f24d3eeb93c9c03948bc787010416001485d13537f2e265405a34dbafa9e3dda01fb82308000000",
  "hex",
));
// SHA-256("abc"), FIPS 180-2 appendix B.1.
const ABC_SHA256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
const allZero = (bytes) => bytes.every((b) => b === 0);
// The overwrite passes, in order; the last leaves the memory zeroed.
const PASSES = [0x55, 0xaa, 0xff, 0x00];
// Records each pass and whether it reached every byte of the memory.
const passRecorder = () => {
  const seen = [], lengths = [];
  return {
    seen,
    lengths,
    onPass: (pattern, bytes) => {
      seen.push([pattern, bytes.every((b) => b === pattern)]);
      lengths.push(bytes.length);
    },
  };
};

test("the pattern overwrite writes each pattern over every byte, in order, and ends at zero", () => {
  const bytes = new Uint8Array(4096).map((_, i) => i * 31);
  const { seen, onPass } = passRecorder();
  overwriteWithPatterns(bytes, onPass);
  assert.deepEqual(seen, PASSES.map((pattern) => [pattern, true]));
  assert.ok(allZero(bytes));
});

const WASM_HEADER = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
const uleb = (value) => {
  const bytes = [];
  do {
    let byte = value & 0x7f;
    value >>>= 7;
    if (value !== 0) byte |= 0x80;
    bytes.push(byte);
  } while (value !== 0);
  return bytes;
};
const sleb = (value) => {
  const bytes = [];
  let done = false;
  while (!done) {
    let byte = value & 0x7f;
    value >>= 7;
    done = (value === 0 && (byte & 0x40) === 0)
      || (value === -1 && (byte & 0x40) !== 0);
    if (!done) byte |= 0x80;
    bytes.push(byte);
  }
  return bytes;
};
const wasmSection = (id, content) => [id, ...uleb(content.length), ...content];
const wasmModule = (...sections) => Uint8Array.from([...WASM_HEADER, ...sections.flat()]);
const i32Expression = (value) => [0x41, ...sleb(value), 0x0b];
const wasmGlobal = (type, mutable, expression) => [type, mutable ? 1 : 0, ...expression];
const globalSection = (...globals) => wasmSection(6, [
  ...uleb(globals.length),
  ...globals.flat(),
]);
const stackGlobal = (value) => wasmGlobal(0x7f, true, i32Expression(value));
const moduleWithStack = (value = 1024, ...sections) => wasmModule(
  globalSection(stackGlobal(value)),
  ...sections,
);
const dataSegment = (offset, bytes = []) => [
  0x00,
  ...i32Expression(offset),
  ...uleb(bytes.length),
  ...bytes,
];
const expressionDataSegment = (expression, bytes = []) => [
  0x00,
  ...expression,
  ...uleb(bytes.length),
  ...bytes,
];
const passiveDataSegment = (bytes = []) => [0x01, ...uleb(bytes.length), ...bytes];
const memoryDataSegment = (memoryNumber, offset, bytes = []) => [
  0x02,
  ...uleb(memoryNumber),
  ...i32Expression(offset),
  ...uleb(bytes.length),
  ...bytes,
];
const dataSection = (...segments) => wasmSection(11, [
  ...uleb(segments.length),
  ...segments.flat(),
]);

test("stackRegion reads the mutable i32 stack pointer across LEB sizes and skips other globals and custom sections", () => {
  assert.equal(
    stackRegion(moduleWithStack(1048576)),
    1048576,
    "one mutable i32 global",
  );
  const neighbours = [
    {
      label: "constant i32",
      global: wasmGlobal(0x7f, false, i32Expression(2000000)),
    },
    {
      label: "mutable i64",
      global: wasmGlobal(0x7e, true, [0x42, ...sleb(7), 0x0b]),
    },
    {
      label: "mutable f32",
      global: wasmGlobal(0x7d, true, [0x43, 0x01, 0x02, 0x03, 0x04, 0x0b]),
    },
    {
      label: "mutable f64",
      global: wasmGlobal(0x7c, true, [
        0x44, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x0b,
      ]),
    },
    {
      label: "mutable i32 initialized with global.get",
      global: wasmGlobal(0x7f, true, [0x23, ...uleb(0), 0x0b]),
    },
  ];
  for (const { label, global } of neighbours) {
    assert.equal(
      stackRegion(wasmModule(globalSection(global, stackGlobal(1048576)))),
      1048576,
      `${label} before the stack pointer`,
    );
    assert.equal(
      stackRegion(wasmModule(globalSection(stackGlobal(1048576), global))),
      1048576,
      `${label} after the stack pointer`,
    );
  }
  const allTogether = wasmModule(
    wasmSection(0, [0x00, 0xaa, 0xbb]),
    globalSection(
      neighbours[0].global,
      neighbours[1].global,
      stackGlobal(1048576),
      neighbours[2].global,
      neighbours[3].global,
      neighbours[4].global,
    ),
    wasmSection(0, [0x00, 0xcc]),
  );
  assert.equal(
    stackRegion(allTogether),
    1048576,
    "all global kinds together with custom sections on both sides",
  );
  // 64 and 8192 need an extra signed-LEB byte to keep their sign bit clear.
  for (const value of [16, 64, 1024, 8192, 1048576]) {
    assert.equal(
      stackRegion(moduleWithStack(value)),
      value,
      `stack pointer ${value}`,
    );
  }
});

test("stackRegion refuses modules whose stack pointer cannot be read for certain", () => {
  const control = moduleWithStack(1024);
  const cases = [
    {
      label: "import section",
      bytes: wasmModule(
        wasmSection(2, [0x00]),
        globalSection(stackGlobal(1024)),
      ),
    },
    {
      label: "no mutable i32 global",
      bytes: wasmModule(globalSection()),
    },
    {
      label: "two mutable i32 stack pointers",
      bytes: wasmModule(globalSection(stackGlobal(1024), stackGlobal(2048))),
    },
    {
      label: "zero stack pointer",
      bytes: moduleWithStack(0),
    },
    {
      label: "negative stack pointer",
      bytes: moduleWithStack(-16),
    },
    {
      label: "ref.null initializer",
      bytes: wasmModule(globalSection(
        wasmGlobal(0x7f, true, [0xd0, 0x70, 0x0b]),
      )),
    },
    {
      label: "unsupported initializer opcode after the stack pointer",
      bytes: wasmModule(globalSection(
        stackGlobal(1024),
        wasmGlobal(0x7f, true, [0x01, 0x0b]),
      )),
    },
    {
      label: "initializer with instructions after i32.const",
      bytes: wasmModule(globalSection(
        wasmGlobal(0x7f, true, [0x41, 0x10, 0x41, 0x10, 0x6a, 0x0b]),
      )),
    },
  ];
  for (const { label, bytes } of cases) {
    assert.throws(() => stackRegion(bytes), Error, `${label}: refused`);
    assert.equal(stackRegion(control), 1024, `${label}: accepted control`);
  }
});

test("stackRegion checks every data segment against the stack top", () => {
  const moduleWithData = (...segments) => moduleWithStack(
    1024,
    dataSection(...segments),
  );
  const accepts = (label, ...segments) => {
    assert.equal(stackRegion(moduleWithData(...segments)), 1024, label);
  };
  const refuses = (label, segments, controlSegments) => {
    assert.throws(
      () => stackRegion(moduleWithData(...segments)),
      Error,
      `${label}: refused`,
    );
    assert.equal(
      stackRegion(moduleWithData(...controlSegments)),
      1024,
      `${label}: accepted control`,
    );
  };

  accepts("data at the stack top", dataSegment(1024));
  accepts("data above the stack top", dataSegment(2000));
  refuses("data below the stack top", [dataSegment(1023)], [dataSegment(1024)]);
  refuses(
    "low data segment after a high one",
    [dataSegment(2000), dataSegment(1023)],
    [dataSegment(2000), dataSegment(1024)],
  );
  refuses(
    "low data segment before a high one",
    [dataSegment(1023), dataSegment(2000)],
    [dataSegment(1024), dataSegment(2000)],
  );
  refuses("negative data offset", [dataSegment(-1)], [dataSegment(1024)]);
  const passiveBytes = [0xde, 0xad];
  refuses(
    "passive data segment",
    [passiveDataSegment(passiveBytes)],
    [dataSegment(1024, passiveBytes)],
  );
  // 65 bytes make the length byte 0x41 (i32.const) if the flags check is missing.
  const disguisedPassiveBytes = [
    ...sleb(2000),
    0x0b,
    0x00,
    ...new Array(61).fill(0x00),
  ];
  refuses(
    "passive data segment with an i32.const length byte",
    [passiveDataSegment(disguisedPassiveBytes)],
    [dataSegment(1024, disguisedPassiveBytes)],
  );
  refuses(
    "data offset from global.get",
    [expressionDataSegment([0x23, 0x00, 0x0b])],
    [dataSegment(1024)],
  );
  accepts(
    "memory-zero data segment above the stack top",
    memoryDataSegment(0, 2000),
  );
  refuses(
    "memory-zero data segment below the stack top",
    [memoryDataSegment(0, 1023)],
    [memoryDataSegment(0, 1024)],
  );

  // 200 bytes need a two-byte LEB length; zero payload exposes a misaligned next segment.
  const longPayload = new Array(200).fill(0x00);
  refuses(
    "two-byte data length before a low segment",
    [dataSegment(1024, longPayload), dataSegment(1023)],
    [dataSegment(1024, longPayload), dataSegment(1024)],
  );
  accepts(
    "two-byte data length before a high segment",
    dataSegment(1024, longPayload),
    dataSegment(2000),
  );
});

test("bind refuses a heap below the stack top and accepts other heap layouts", () => {
  const bytes = moduleWithStack(1024);
  const memory = new WebAssembly.Memory({ initial: 1 });
  const instanceWithHeap = (value) => ({
    exports: { memory, __heap_base: { value } },
  });

  const lowHeap = makeStackScrub(bytes);
  assert.equal(lowHeap.stackTop, 1024, "reported stack top");
  assert.throws(
    () => lowHeap.bind(instanceWithHeap(1023)),
    Error,
    "heap below the stack top",
  );
  const boundaryHeap = makeStackScrub(bytes);
  assert.doesNotThrow(
    () => boundaryHeap.bind(instanceWithHeap(1024)),
    "heap at the stack top control",
  );
  const highHeap = makeStackScrub(bytes);
  assert.doesNotThrow(
    () => highHeap.bind(instanceWithHeap(5000)),
    "heap above the stack top",
  );
  const noHeapBase = makeStackScrub(bytes);
  assert.doesNotThrow(
    () => noHeapBase.bind({ exports: { memory } }),
    "exports without __heap_base",
  );
});

test("scrubStack zeroes exactly the stack and guard scrubs once per task after exports", async () => {
  const flushScrub = () => new Promise((resolve) => setImmediate(resolve));
  const scrub = makeStackScrub(moduleWithStack(1024));
  const memory = new WebAssembly.Memory({ initial: 1 });
  const bytes = new Uint8Array(memory.buffer);
  const stackBytes = bytes.subarray(0, 1024);
  bytes.fill(0xa5);
  assert.doesNotThrow(() => scrub.scrubStack(), "scrub before bind does not throw");
  assert.ok(
    bytes.every((byte) => byte === 0xa5),
    "scrub before bind leaves memory unchanged",
  );

  scrub.bind({ exports: { memory } });
  scrub.scrubStack();
  assert.ok(
    stackBytes.every((byte) => byte === 0),
    "scrub zeroes bytes 0 through 1023",
  );
  assert.ok(
    bytes.subarray(1024).every((byte) => byte === 0xa5),
    "scrub leaves every byte from 1024 onward unchanged",
  );

  const received = [];
  const marker = { value: 7 };
  const failure = new Error("export failed");
  const guarded = scrub.guard({
    calculate: (left, right) => {
      received.push(left, right);
      return left + right;
    },
    fail: () => {
      throw failure;
    },
    marker,
  });
  assert.ok(Object.isFrozen(guarded), "guarded exports are frozen");
  assert.ok(guarded.marker === marker, "non-function exports are handed on unchanged");

  bytes.fill(0xa5);
  assert.equal(guarded.calculate(20, 22), 42, "wrapped function return value");
  assert.equal(received.length, 2, "wrapped function argument count");
  assert.equal(received[0], 20, "first wrapped function argument");
  assert.equal(received[1], 22, "second wrapped function argument");
  assert.ok(
    stackBytes.every((byte) => byte === 0xa5),
    "returning export has not scrubbed synchronously",
  );
  await flushScrub();
  assert.ok(
    stackBytes.every((byte) => byte === 0),
    "returning export scrubs after microtasks",
  );

  bytes.fill(0xa5);
  let caught = null;
  try {
    guarded.fail();
  } catch (error) {
    caught = error;
  }
  assert.ok(caught === failure, "throwing export passes its error to the caller");
  assert.ok(
    stackBytes.every((byte) => byte === 0xa5),
    "throwing export has not scrubbed synchronously",
  );
  await flushScrub();
  assert.ok(
    stackBytes.every((byte) => byte === 0),
    "throwing export scrubs after microtasks",
  );

  let reads = 0;
  const realMemory = new WebAssembly.Memory({ initial: 1 });
  const countingMemory = {
    get buffer() {
      reads += 1;
      return realMemory.buffer;
    },
  };
  const batched = makeStackScrub(moduleWithStack(1024));
  batched.bind({ exports: { memory: countingMemory } });
  const run = batched.guard({ run: () => 0 }).run;
  run();
  run();
  assert.equal(reads, 0, "two calls in one task have not scrubbed synchronously");
  await flushScrub();
  assert.equal(reads, 1, "two calls in one task cause one scrub");
  run();
  assert.equal(reads, 1, "a later call has not scrubbed synchronously");
  await flushScrub();
  assert.equal(reads, 2, "a later call causes another scrub");
});

test("retiring the crypto module zeroes its whole memory and refuses every later call", () => {
  assert.equal(Buffer.from(sha256(new TextEncoder().encode("abc"))).toString("hex"), ABC_SHA256);
  assert.ok(!allZero(heap()), "the module's memory holds its data before retirement");
  // Regression: the heap grows during a session, which detaches every earlier
  // view. Retirement must take the memory as it is at the end, so a secret in
  // a page added late cannot sit outside the passes. The new page is marked so
  // that a pass that skipped it would leave nonzero bytes behind.
  const { memory } = wasmExports();
  const grownFrom = memory.buffer.byteLength;
  memory.grow(1);
  new Uint8Array(memory.buffer, grownFrom).fill(0xa5);
  const { seen, lengths, onPass } = passRecorder();
  retireWasm({ onPass });
  assert.deepEqual(lengths, PASSES.map(() => memory.buffer.byteLength), "a pass ran over a stale view of the memory");
  assert.equal(memory.buffer.byteLength, grownFrom + 65536);
  assert.deepEqual(seen, PASSES.map((pattern) => [pattern, true]), "a pass missed part of the memory");
  assert.ok(allZero(new Uint8Array(memory.buffer)), "bytes survived retirement");
  assert.throws(() => wasmExports(), /session has ended/);
  assert.throws(() => sha256(new TextEncoder().encode("abc")), /session has ended/);
});

test("retiring the PSBT module zeroes its whole memory and refuses every later call", () => {
  assert.ok(psbtInspectDoc(VALID_PSBT).inputs?.length, "the published vector must parse before retirement");
  const memory = psbtLoaderHeap();
  assert.ok(!allZero(memory));
  const { seen, onPass } = passRecorder();
  retirePsbtWasm({ onPass });
  assert.deepEqual(seen, PASSES.map((pattern) => [pattern, true]), "a pass missed part of the memory");
  assert.ok(allZero(new Uint8Array(memory.buffer)), "bytes survived retirement");
  assert.throws(() => psbtLoaderHeap(), /session has ended/);
  assert.throws(() => psbtInspectDoc(VALID_PSBT), /session has ended/);
});

test("after End session the signature checks throw instead of answering", () => {
  retireWasm();
  const signature = new Uint8Array(64).fill(0x01);
  const message = new Uint8Array(32).fill(0x02);
  const key = new Uint8Array(Buffer.from("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798", "hex"));
  const xonly = key.slice(1);
  // An answer of false would be shown as an invalid signature, a throw as one that could not be checked.
  assert.throws(() => secp256k1.verify(signature, message, key, { prehash: false }));
  assert.throws(() => secp256k1.recover(message, signature, 0));
  assert.throws(() => secp256k1.schnorr.verify(signature, message, xonly));
});
