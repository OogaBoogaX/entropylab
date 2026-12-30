// test/qr-worker.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { Worker } from "node:worker_threads";
import { encode } from "uqr";
import { QR_WASM_B64 } from "../src/js/qr-wasm-b64.js";
import { buildQrWorkerSource } from "../scripts/qr-worker-source.mjs";
import { createQrDecoder, retireQrDecoders } from "../src/js/qr-scan.js";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");

const wasmBytes = (() => {
  const binary = atob(QR_WASM_B64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
})();

const MODULE_PX = 4;
const BORDER = 4;

// Renders `data` (a string or a number[] of bytes) to an 8-bit luminance
// frame, exactly as test/qr-wasm.test.mjs does. uqr is independent of the
// Rust `qrcode` crate the module was built against.
function render(data) {
  const { size, data: modules } = encode(data, { border: 0 });
  const side = (size + BORDER * 2) * MODULE_PX;
  const pixels = new Uint8Array(side * side).fill(255);
  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      if (!modules[y][x]) continue;
      for (let dy = 0; dy < MODULE_PX; dy++) {
        for (let dx = 0; dx < MODULE_PX; dx++) {
          const px = (BORDER + x) * MODULE_PX + dx;
          const py = (BORDER + y) * MODULE_PX + dy;
          pixels[py * side + px] = 0;
        }
      }
    }
  }
  return { pixels, width: side, height: side };
}

function blit(canvas, canvasWidth, frame, x0, y0) {
  for (let y = 0; y < frame.height; y++) {
    const dst = (y0 + y) * canvasWidth + x0;
    canvas.set(frame.pixels.subarray(y * frame.width, (y + 1) * frame.width), dst);
  }
}

const COMPACT_SEEDQR = [0xf5, 0x5c, 0xf5, 0x87, 0xf2, 0x54, 0x3d, 0x01, 0x09, 0x0d, 0x0a, 0xe7, 0x10, 0xbd, 0x3b, 0x6d];

const workerSource = await buildQrWorkerSource();

// The shipped worker string runs under node:worker_threads behind a minimal
// `self` shim, as test/lightning-worker.test.mjs does. With `echo`, the shim
// sets the worker's test flag so it posts each zeroed frame back.
const shim = (echo) => `
  const { parentPort } = require("node:worker_threads");
  globalThis.self = {
    onmessage: null,
    __entropyLabQrEcho: ${echo},
    postMessage(message, transfer) { parentPort.postMessage(message, transfer); },
  };
  parentPort.on("message", (data) => { if (self.onmessage) self.onmessage({ data }); });
`;

const once = (worker) => new Promise((resolve) => worker.once("message", resolve));

const startWorker = async ({ echo = false, wasm = wasmBytes } = {}) => {
  const worker = new Worker(shim(echo) + workerSource, { eval: true });
  const ready = once(worker);
  const bytes = wasm.slice();
  worker.postMessage({ type: "init", wasm: bytes.buffer }, [bytes.buffer]);
  assert.deepEqual(await ready, { type: "ready" });
  return worker;
};

const decodeFrame = (worker, frame, echo = false) => {
  const gray = frame.pixels.slice();
  const messages = [];
  return new Promise((resolve) => {
    const onMessage = (message) => {
      messages.push(message);
      if ((message.type === "decoded" || message.type === "error") && (!echo || messages.some((m) => m.type === "gray"))) {
        worker.off("message", onMessage);
        resolve(messages);
      }
    };
    worker.on("message", onMessage);
    worker.postMessage(
      { type: "decode", run: 1, width: frame.width, height: frame.height, gray: gray.buffer },
      [gray.buffer],
    );
  });
};

// A module with the decoder's exports whose qr_alloc traps, as the Rust
// module does when an allocation fails (it aborts on out-of-memory).
const TRAPPING_WASM = new Uint8Array([
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  // types: (i32) -> i32, (i32, i32) -> (), (i32 x5) -> i32
  0x01, 0x14, 0x03, 0x60, 0x01, 0x7f, 0x01, 0x7f, 0x60, 0x02, 0x7f, 0x7f, 0x00,
  0x60, 0x05, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x01, 0x7f,
  // three functions, one page of memory
  0x03, 0x04, 0x03, 0x00, 0x01, 0x02,
  0x05, 0x03, 0x01, 0x00, 0x01,
  // exports: memory, qr_alloc, qr_free, qr_decode
  0x07, 0x2b, 0x04,
  0x06, 0x6d, 0x65, 0x6d, 0x6f, 0x72, 0x79, 0x02, 0x00,
  0x08, 0x71, 0x72, 0x5f, 0x61, 0x6c, 0x6c, 0x6f, 0x63, 0x00, 0x00,
  0x07, 0x71, 0x72, 0x5f, 0x66, 0x72, 0x65, 0x65, 0x00, 0x01,
  0x09, 0x71, 0x72, 0x5f, 0x64, 0x65, 0x63, 0x6f, 0x64, 0x65, 0x00, 0x02,
  // code: qr_alloc is `unreachable`, qr_free does nothing, qr_decode returns 0
  0x0a, 0x0d, 0x03, 0x03, 0x00, 0x00, 0x0b, 0x02, 0x00, 0x0b, 0x04, 0x00, 0x41, 0x00, 0x0b,
]);

test("the worker decodes a 16-byte CompactSeedQR exactly", async () => {
  const worker = await startWorker();
  try {
    const [decoded] = await decodeFrame(worker, render(COMPACT_SEEDQR));
    assert.equal(decoded.code, COMPACT_SEEDQR.length);
    assert.deepEqual([...new Uint8Array(decoded.payload)], COMPACT_SEEDQR);
  } finally {
    worker.terminate();
  }
});

test("the worker refuses two different codes side by side", async () => {
  const worker = await startWorker();
  try {
    const a = render(COMPACT_SEEDQR);
    const b = render([
      0x0e, 0x59, 0xdd, 0xe2, 0x76, 0x00, 0x93, 0x17,
      0xf1, 0x27, 0x5f, 0x13, 0x89, 0x88, 0x80, 0x78,
      0xc9, 0x93, 0x68, 0xd1, 0xe8, 0x24, 0x89, 0xb5,
      0xf6, 0x29, 0x53, 0x1f, 0xc5, 0xb6, 0xa5, 0x6e,
    ]);
    const width = a.width + b.width;
    const height = Math.max(a.height, b.height);
    const pixels = new Uint8Array(width * height).fill(255);
    blit(pixels, width, a, 0, 0);
    blit(pixels, width, b, a.width, 0);
    const [decoded] = await decodeFrame(worker, { pixels, width, height });
    assert.equal(decoded.code, -3);
    assert.equal(decoded.payload, null);
  } finally {
    worker.terminate();
  }
});

test("the worker reports a blank frame as not found", async () => {
  const worker = await startWorker();
  try {
    const pixels = new Uint8Array(200 * 200).fill(255);
    const [decoded] = await decodeFrame(worker, { pixels, width: 200, height: 200 });
    assert.equal(decoded.code, -1);
    assert.equal(decoded.payload, null);
  } finally {
    worker.terminate();
  }
});

test("the worker zeroes the received frame after a decode", async () => {
  const worker = await startWorker({ echo: true });
  try {
    const messages = await decodeFrame(worker, render(COMPACT_SEEDQR), true);
    const gray = messages.find((m) => m.type === "gray");
    assert.ok(gray, "the worker posts the zeroed frame back");
    assert.ok(new Uint8Array(gray.gray).every((byte) => byte === 0));
  } finally {
    worker.terminate();
  }
});

test("a decode message cannot turn the frame echo on", async () => {
  const worker = await startWorker();
  try {
    const frame = render(COMPACT_SEEDQR);
    const gray = frame.pixels.slice();
    const reply = once(worker);
    worker.postMessage({ type: "decode", run: 1, width: frame.width, height: frame.height, gray: gray.buffer, echo: true }, [gray.buffer]);
    assert.equal((await reply).type, "decoded", "the first reply is the result, not the frame");
  } finally {
    worker.terminate();
  }
});

test("a WASM trap during a decode zeroes the frame, replies DECODE_FAILED and drops the instance", async () => {
  assert.ok(WebAssembly.validate(TRAPPING_WASM), "the trapping test module is valid WASM");
  const worker = await startWorker({ echo: true, wasm: TRAPPING_WASM });
  try {
    const frame = render(COMPACT_SEEDQR);
    const messages = await decodeFrame(worker, frame, true);
    const gray = messages.find((m) => m.type === "gray");
    assert.ok(gray, "the worker posts the frame back");
    assert.ok(new Uint8Array(gray.gray).every((byte) => byte === 0), "the frame is zeroed after the trap");
    assert.equal(messages.find((m) => m.type === "error")?.error.code, "DECODE_FAILED");
    const [again] = await decodeFrame(worker, frame);
    assert.equal(again.error?.code, "BAD_MESSAGE", "the dropped instance decodes nothing more");
  } finally {
    worker.terminate();
  }
});

test("the worker answers scrub", async () => {
  const worker = await startWorker();
  try {
    const scrubbed = once(worker);
    worker.postMessage({ type: "scrub" });
    assert.deepEqual(await scrubbed, { type: "scrubbed" });
  } finally {
    worker.terminate();
  }
});

class FakeWorker {
  static instances = [];
  constructor(url) {
    this.url = url;
    this.messages = [];
    this.terminated = false;
    this.onmessage = null;
    this.onerror = null;
    this.scrubDelay = null;
    FakeWorker.instances.push(this);
  }
  postMessage(message, transfer) {
    this.messages.push({ message, transfer });
    if (message?.type === "scrub" && this.scrubDelay !== null) {
      setTimeout(() => this.emit({ type: "scrubbed" }), this.scrubDelay);
    }
  }
  terminate() {
    this.terminated = true;
  }
  emit(data) {
    this.onmessage?.({ data });
  }
  sent(type) {
    return this.messages.filter((m) => m.message?.type === type).map((m) => m.message);
  }
}

// The worker is spawned lazily on the first decode, so the instance is read
// only after decode() has been called.
const fakeDecoder = (options = {}) => {
  FakeWorker.instances = [];
  return createQrDecoder({ source: "x", wasmBytes: new Uint8Array([1]), Worker: FakeWorker, timeoutMs: 1000, scrubMs: 5, ...options });
};

test("a stale run reply is dropped and its payload zeroed", async () => {
  const decoder = fakeDecoder();
  try {
    const first = decoder.decode(new Uint8Array(21 * 21), 21, 21);
    const worker = FakeWorker.instances[0];
    const [request] = worker.sent("decode");
    const stalePayload = new Uint8Array([1, 2, 3]).buffer;
    worker.emit({ type: "decoded", run: request.run + 1, code: 3, payload: stalePayload });
    assert.ok(new Uint8Array(stalePayload).every((byte) => byte === 0), "the stale payload is zeroed");
    worker.emit({ type: "decoded", run: request.run, code: 0, payload: null });
    assert.deepEqual(await first, { code: 0, payload: null });
  } finally {
    decoder.stop();
  }
});

test("a concurrent decode is refused with BUSY", async () => {
  const decoder = fakeDecoder();
  try {
    const first = decoder.decode(new Uint8Array(21 * 21), 21, 21);
    const worker = FakeWorker.instances[0];
    await assert.rejects(decoder.decode(new Uint8Array(21 * 21), 21, 21), { code: "BUSY" });
    const [request] = worker.sent("decode");
    worker.emit({ type: "decoded", run: request.run, code: 0, payload: null });
    assert.deepEqual(await first, { code: 0, payload: null });
  } finally {
    decoder.stop();
  }
});

test("the watchdog terminates the worker and rejects TIMEOUT", async () => {
  const decoder = fakeDecoder({ timeoutMs: 10 });
  try {
    const pending = decoder.decode(new Uint8Array(21 * 21), 21, 21);
    const worker = FakeWorker.instances[0];
    await assert.rejects(pending, { code: "TIMEOUT" });
    assert.equal(worker.sent("scrub").length, 1, "the worker is asked to scrub");
    await new Promise((resolve) => setTimeout(resolve, 20));
    assert.equal(worker.terminated, true, "the worker is terminated");
  } finally {
    decoder.stop();
  }
});

test("stop() posts scrub and terminates within scrubMs when the worker is idle", async () => {
  const decoder = fakeDecoder();
  const first = decoder.decode(new Uint8Array(21 * 21), 21, 21);
  const worker = FakeWorker.instances[0];
  const [request] = worker.sent("decode");
  worker.emit({ type: "decoded", run: request.run, code: 0, payload: null });
  await first;
  decoder.stop();
  assert.equal(worker.sent("scrub").length, 1, "the worker is asked to scrub");
  await new Promise((resolve) => setTimeout(resolve, 20));
  assert.equal(worker.terminated, true, "the worker is terminated");
});

test("a decode after stop() is refused with STOPPED", async () => {
  const decoder = fakeDecoder();
  decoder.stop();
  await assert.rejects(decoder.decode(new Uint8Array(21 * 21), 21, 21), { code: "STOPPED" });
});

test("a frame that is not width*height bytes is refused with BAD_ARGS", async () => {
  const decoder = fakeDecoder();
  try {
    await assert.rejects(decoder.decode(new Uint8Array(21 * 21 - 1), 21, 21), { code: "BAD_ARGS" });
    await assert.rejects(decoder.decode(new Uint8Array(20 * 20), 20, 20), { code: "BAD_ARGS" });
    await assert.rejects(decoder.decode(new Uint8Array(0), 4097, 4097), { code: "TOO_LARGE" });
  } finally {
    decoder.stop();
  }
});

test("every frame the wrapper refuses is zeroed", async () => {
  const decoder = fakeDecoder();
  const filled = (length) => new Uint8Array(length).fill(7);
  try {
    const short = filled(21 * 21 - 1);
    await assert.rejects(decoder.decode(short, 21, 21), { code: "BAD_ARGS" });
    const large = filled(16);
    await assert.rejects(decoder.decode(large, 4097, 4097), { code: "TOO_LARGE" });
    const first = decoder.decode(filled(21 * 21), 21, 21);
    const busy = filled(21 * 21);
    await assert.rejects(decoder.decode(busy, 21, 21), { code: "BUSY" });
    const worker = FakeWorker.instances[0];
    const [request] = worker.sent("decode");
    worker.emit({ type: "decoded", run: request.run, code: 0, payload: null });
    await first;
    decoder.stop();
    const stopped = filled(21 * 21);
    await assert.rejects(decoder.decode(stopped, 21, 21), { code: "STOPPED" });
    for (const [name, frame] of Object.entries({ short, large, busy, stopped })) {
      assert.ok(frame.every((byte) => byte === 0), `the ${name} frame is zeroed`);
    }
  } finally {
    decoder.stop();
  }
});

test("an error reply retires the worker and the next decode starts a fresh one", async () => {
  const decoder = fakeDecoder();
  try {
    const first = decoder.decode(new Uint8Array(21 * 21), 21, 21);
    const worker = FakeWorker.instances[0];
    const [request] = worker.sent("decode");
    worker.emit({ type: "error", run: request.run, error: { code: "DECODE_FAILED" } });
    await assert.rejects(first, { code: "DECODE_FAILED" });
    assert.equal(worker.sent("scrub").length, 1, "the failed worker is asked to scrub");
    const second = decoder.decode(new Uint8Array(21 * 21), 21, 21);
    assert.equal(FakeWorker.instances.length, 2, "a fresh worker takes the next decode");
    const fresh = FakeWorker.instances[1];
    const [next] = fresh.sent("decode");
    fresh.emit({ type: "decoded", run: next.run, code: 0, payload: null });
    assert.deepEqual(await second, { code: 0, payload: null });
  } finally {
    decoder.stop();
  }
});

test("stop() waits for an idle worker's scrub acknowledgement", async () => {
  const decoder = fakeDecoder();
  const first = decoder.decode(new Uint8Array(21 * 21), 21, 21);
  const worker = FakeWorker.instances[0];
  const [request] = worker.sent("decode");
  worker.emit({ type: "decoded", run: request.run, code: 0, payload: null });
  await first;
  // Acknowledge by hand, at once: no race between two real timers (a 0 ms
  // acknowledgement against the 5 ms deadline lost once on a loaded CI runner).
  const result = decoder.stop();
  assert.equal(worker.sent("scrub").length, 1, "the worker is asked to scrub");
  worker.emit({ type: "scrubbed" });
  assert.deepEqual(await result, { scrubbed: true });
  assert.equal(worker.terminated, true, "terminated on the acknowledgement");
});

test("stop() waits past scrubMs for a busy worker's acknowledgement", async () => {
  const decoder = fakeDecoder({ timeoutMs: 600, scrubMs: 5 });
  const pending = decoder.decode(new Uint8Array(21 * 21), 21, 21);
  const worker = FakeWorker.instances[0];
  worker.scrubDelay = 200;
  const result = decoder.stop();
  await assert.rejects(pending, { code: "STOPPED" });
  await new Promise((resolve) => setTimeout(resolve, 50));
  assert.equal(worker.terminated, false, "not terminated at scrubMs");
  assert.deepEqual(await result, { scrubbed: true });
  assert.equal(worker.terminated, true, "terminated on the acknowledgement");
});

test("stop() terminates a hung decode at the timeout and reports scrubbed: false", async () => {
  const decoder = fakeDecoder({ timeoutMs: 600, scrubMs: 5 });
  const pending = decoder.decode(new Uint8Array(21 * 21), 21, 21);
  const worker = FakeWorker.instances[0];
  const result = decoder.stop();
  await assert.rejects(pending, { code: "STOPPED" });
  await new Promise((resolve) => setTimeout(resolve, 50));
  assert.equal(worker.terminated, false, "not terminated at scrubMs");
  assert.deepEqual(await result, { scrubbed: false });
  assert.equal(worker.terminated, true, "terminated at the timeout");
});

test("stop() terminates an idle worker at scrubMs and reports scrubbed: false", async () => {
  const decoder = fakeDecoder();
  const first = decoder.decode(new Uint8Array(21 * 21), 21, 21);
  const worker = FakeWorker.instances[0];
  const [request] = worker.sent("decode");
  worker.emit({ type: "decoded", run: request.run, code: 0, payload: null });
  await first;
  assert.deepEqual(await decoder.stop(), { scrubbed: false });
  assert.equal(worker.terminated, true, "terminated at scrubMs");
});

test("stop() on a decoder that never decoded resolves scrubbed: true", async () => {
  const decoder = fakeDecoder();
  assert.deepEqual(await decoder.stop(), { scrubbed: true });
});

test("a second stop() returns the same promise", async () => {
  const decoder = fakeDecoder();
  const first = decoder.stop();
  assert.equal(decoder.stop(), first);
  assert.deepEqual(await first, { scrubbed: true });
});

test("retireQrDecoders() reports scrubbed: false when one worker never acknowledges", async () => {
  FakeWorker.instances = [];
  const a = createQrDecoder({ source: "x", wasmBytes: new Uint8Array([1]), Worker: FakeWorker, timeoutMs: 600, scrubMs: 5 });
  const b = createQrDecoder({ source: "x", wasmBytes: new Uint8Array([1]), Worker: FakeWorker, timeoutMs: 600, scrubMs: 5 });
  const pa = a.decode(new Uint8Array(21 * 21), 21, 21);
  const pb = b.decode(new Uint8Array(21 * 21), 21, 21);
  const wa = FakeWorker.instances[0];
  const wb = FakeWorker.instances[1];
  wa.scrubDelay = 0;
  const result = retireQrDecoders();
  await assert.rejects(pa, { code: "STOPPED" });
  await assert.rejects(pb, { code: "STOPPED" });
  assert.deepEqual(await result, { scrubbed: false });
  assert.equal(wa.terminated, true);
  assert.equal(wb.terminated, true);
});

test("retireQrDecoders() reports scrubbed: true when every worker acknowledges", async () => {
  FakeWorker.instances = [];
  const a = createQrDecoder({ source: "x", wasmBytes: new Uint8Array([1]), Worker: FakeWorker, timeoutMs: 600, scrubMs: 5 });
  const b = createQrDecoder({ source: "x", wasmBytes: new Uint8Array([1]), Worker: FakeWorker, timeoutMs: 600, scrubMs: 5 });
  const pa = a.decode(new Uint8Array(21 * 21), 21, 21);
  const pb = b.decode(new Uint8Array(21 * 21), 21, 21);
  const wa = FakeWorker.instances[0];
  const wb = FakeWorker.instances[1];
  wa.scrubDelay = 0;
  wb.scrubDelay = 0;
  const result = retireQrDecoders();
  await assert.rejects(pa, { code: "STOPPED" });
  await assert.rejects(pb, { code: "STOPPED" });
  assert.deepEqual(await result, { scrubbed: true });
  assert.equal(wa.terminated, true);
  assert.equal(wb.terminated, true);
});

test("retireQrDecoders() resolves scrubbed: true when there are no decoders", async () => {
  assert.deepEqual(await retireQrDecoders(), { scrubbed: true });
});

test("after a decode times out, the retiring worker gets the long deadline and a late acknowledgement counts", async () => {
  const decoder = fakeDecoder({ timeoutMs: 600, scrubMs: 5 });
  const pending = decoder.decode(new Uint8Array(21 * 21), 21, 21);
  const worker = FakeWorker.instances[0];
  worker.scrubDelay = 200;
  await assert.rejects(pending, { code: "TIMEOUT" });
  await new Promise((resolve) => setTimeout(resolve, 50));
  assert.equal(worker.terminated, false, "not terminated at scrubMs");
  // The acknowledgement comes at 200 ms, well before the 600 ms deadline.
  await new Promise((resolve) => setTimeout(resolve, 300));
  assert.equal(worker.terminated, true, "terminated on the late acknowledgement");
  decoder.stop();
});

test("the release boundary: the live observer and the Key Station scans ship", async () => {
  // GLM/MiniMax on #1315: with the decoder in every build, pin who may use it.
  const { applyPreviewBlocks } = await import("../scripts/preview-blocks.mjs");
  const shell = readFileSync(join(root, "src/shell.html"), "utf8");
  const app = readFileSync(join(root, "src/js/app.js"), "utf8");
  const body = (name) => {
    const start = app.indexOf("function " + name + "(");
    assert.ok(start >= 0, name + " exists");
    return app.slice(start, app.indexOf("\nfunction ", start + 1));
  };
  // The observer is in the release shell, and hodlInitPsbt imports it with no
  // preview guard in front of the import.
  assert.match(applyPreviewBlocks(shell, false), /id="nonce-qr-capture"/);
  const init = body("hodlInitPsbt");
  const at = init.indexOf('import("./nonce-qr-capture.js")');
  assert.ok(at >= 0, "hodlInitPsbt imports the observer");
  assert.doesNotMatch(init.slice(0, at), /__ENTROPYLAB_PREVIEW__/);
  // The scans ship in every build; only allowSeed's lock fallback may read the preview flag.
  // The Secure entry switch's host is in the release shell, outside any
  // preview block.
  assert.match(applyPreviewBlocks(shell, false), /id="secure-entry-host"/);
  for (const name of ["hodlKeyScanHostMarkup", "hodlSeedScanHostMarkup", "hodlBindKeyScan"]) {
    assert.doesNotMatch(body(name), /__ENTROPYLAB_PREVIEW__/, name);
  }
  const seedBind = body("hodlBindSeedScan");
  const allowSeedAt = seedBind.indexOf("allowSeed: ");
  assert.ok(allowSeedAt >= 0, "hodlBindSeedScan has an allowSeed option");
  const onSeedAt = seedBind.indexOf("onSeed: hodlSeedScanLoad", allowSeedAt + 1);
  assert.ok(onSeedAt > allowSeedAt, "allowSeed is followed by onSeed");
  const allowSeed = seedBind.slice(allowSeedAt, onSeedAt);
  const rest = seedBind.slice(0, allowSeedAt) + seedBind.slice(onSeedAt);
  assert.doesNotMatch(rest, /__ENTROPYLAB_PREVIEW__/, "hodlBindSeedScan");
  assert.match(allowSeed, /secureEntryAllowed/);
  assert.doesNotMatch(allowSeed, /import\(/);
  assert.ok(body("hodlBindKeyScan").includes('import("./qr-key-scan.js")'));
  assert.ok(body("hodlBindSeedScan").includes('import("./qr-key-scan.js")'));
});

// The temporary baseline belongs only to this throwaway release repository.
const buildRelease = (out) => {
  const tree = mkdtempSync(join(tmpdir(), "entropylab-qr-release-tree-"));
  try {
    for (const path of ["src", "scripts", "assets", "manifest.webmanifest", "package.json"]) {
      cpSync(join(root, path), join(tree, path), { recursive: true });
    }
    writeFileSync(join(tree, ".gitignore"), "node_modules\n");
    symlinkSync(join(root, "node_modules"), join(tree, "node_modules"), "junction");
    const packagePath = join(tree, "package.json");
    const pkg = JSON.parse(readFileSync(packagePath, "utf8"));
    writeFileSync(packagePath, `${JSON.stringify({ ...pkg, version: "1.1.0" }, null, 2)}\n`);
    const git = (...args) => execFileSync("git", [
      "-c", "user.name=test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false",
      "-c", "core.autocrlf=false", ...args,
    ], { cwd: tree, encoding: "utf8" }).trim();
    git("init", "--quiet");
    git("commit", "--allow-empty", "--quiet", "-m", "v1.1.0 baseline");
    const baseline = git("rev-parse", "HEAD");
    const versionPath = join(tree, "scripts/version.mjs");
    const source = readFileSync(versionPath, "utf8");
    const injected = source.replace(
      /const BASELINE = \{ line: "1\.1", commit: "[0-9a-f]{40}" \};/,
      `const BASELINE = { line: "1.1", commit: "${baseline}" };`,
    );
    assert.notEqual(injected, source, "the copied build must use the temporary repository's baseline");
    writeFileSync(versionPath, injected);
    git("add", "-A");
    git("commit", "--quiet", "-m", "sources");
    execFileSync(process.execPath, [join(tree, "scripts/build.mjs"), "--out", out], { cwd: tree, stdio: "pipe" });
  } finally {
    rmSync(tree, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
};

test("a release build ships the QR decoder for the Nonce Inspector's live observer", () => {
  const out = mkdtempSync(join(tmpdir(), "entropylab-release-"));
  try {
    buildRelease(out);
    const page = readFileSync(join(out, "entropylab.html"), "utf8");
    // Fingerprints that survive minification: identifiers such as
    // QR_WASM_B64 are renamed, but a slice of the base64 module and the
    // decoder's export name (only the worker body calls qr_decode) are not.
    assert.ok(workerSource.includes("qr_decode"), "the worker fingerprint is in the bundled worker");
    // The live anti-exfil observer ships in every build since its unhide
    // (owner, 2026-10-29), so its decoder does too. The Key Station's
    // private-key scan stays behind its own preview guard.
    assert.ok(page.includes(QR_WASM_B64.slice(4096, 4160)), "the release build carries the QR WASM module");
    assert.ok(page.includes("qr_decode"), "the release build carries the QR worker source");
  } finally {
    rmSync(out, { recursive: true, force: true });
  }
});


for (const action of ["timeout", "stop"]) {
  test(`${action} retires an unresponsive worker without promising a scrub`, async t => {
    t.mock.timers.enable({ apis: ["setTimeout"] });
    class UnresponsiveWorker extends FakeWorker {
      postMessage(message, transfer) {
        // Actual transfer semantics, but deliberately no processing or scrub ack.
        super.postMessage(structuredClone(message, { transfer }), []);
      }
    }
    const decoder = fakeDecoder({ Worker: UnresponsiveWorker, timeoutMs: 4000, scrubMs: 250 });
    try {
      const frame = new Uint8Array(21 * 21).fill(99);
      const pending = decoder.decode(frame, 21, 21);
      const rejected = assert.rejects(pending, { code: action === "timeout" ? "TIMEOUT" : "STOPPED" });
      const worker = FakeWorker.instances[0], request = worker.sent("decode")[0];
      assert.equal(frame.byteLength, 0, "the page has relinquished frame ownership");
      if (action === "timeout") t.mock.timers.tick(4000);
      else decoder.stop();
      await rejected;
      assert.equal(worker.sent("scrub").length, 1);
      assert.equal(worker.terminated, false);
      t.mock.timers.tick(3999);
      assert.equal(worker.terminated, false);
      t.mock.timers.tick(1);
      assert.equal(worker.terminated, true);
      assert.ok(new Uint8Array(request.gray).every(v => v === 99),
        "termination is not proof that a queued scrub ran on the transferred frame");
      const late = new Uint8Array([65]).buffer;
      worker.emit({ type: "decoded", run: request.run, code: 1, payload: late });
      assert.equal(new Uint8Array(late)[0], 0, "late payload is rejected and wiped");
      if (action === "timeout") {
        const next = decoder.decode(new Uint8Array(21 * 21), 21, 21);
        const fresh = FakeWorker.instances[1], run = fresh.sent("decode")[0].run;
        assert.notEqual(fresh, worker);
        fresh.emit({ type: "decoded", run, code: -1, payload: null });
        assert.deepEqual(await next, { code: -1, payload: null });
      }
    } finally {
      decoder.stop();
      t.mock.timers.tick(4000);
    }
  });
}
test("retireQrDecoders() also waits for a decoder stopped earlier whose worker is still scrubbing", async () => {
  FakeWorker.instances = [];
  const a = createQrDecoder({ source: "x", wasmBytes: new Uint8Array([1]), Worker: FakeWorker, timeoutMs: 600, scrubMs: 5 });
  const pending = a.decode(new Uint8Array(21 * 21), 21, 21);
  const worker = FakeWorker.instances[0];
  const stopped = a.stop();
  await assert.rejects(pending, { code: "STOPPED" });
  const all = await retireQrDecoders();
  assert.equal(worker.terminated, true, "retireQrDecoders resolved only after the hung worker was cut off");
  assert.deepEqual(all, { scrubbed: false });
  assert.deepEqual(await stopped, { scrubbed: false });
});

// Review on 5accf9c3 (Kimi K3, MiniMax, GLM 5.3, DeepSeek V4.1 red team).
test("a decoder's stop() remembers a worker the watchdog cut off unscrubbed", async () => {
  const decoder = fakeDecoder({ timeoutMs: 30, scrubMs: 5 });
  const pending = decoder.decode(new Uint8Array(21 * 21), 21, 21);
  const worker = FakeWorker.instances[0];
  await assert.rejects(pending, { code: "TIMEOUT" });
  // The watchdog gave the busy worker the long deadline; it never answers.
  await new Promise((resolve) => setTimeout(resolve, 300));
  assert.equal(worker.terminated, true);
  assert.deepEqual(await decoder.stop(), { scrubbed: false });
});

test("retireQrDecoders() reports an earlier failed scrub once, then starts clean", async () => {
  await retireQrDecoders();
  const decoder = fakeDecoder({ timeoutMs: 30, scrubMs: 5 });
  const pending = decoder.decode(new Uint8Array(21 * 21), 21, 21);
  const result = decoder.stop();
  await assert.rejects(pending, { code: "STOPPED" });
  assert.deepEqual(await result, { scrubbed: false });
  assert.deepEqual(await retireQrDecoders(), { scrubbed: false }, "the decoder left the registry, but its failed scrub is reported");
  assert.deepEqual(await retireQrDecoders(), { scrubbed: true }, "reported once");
});

test("a stale reply does not make a busy worker look idle", async () => {
  const decoder = fakeDecoder({ timeoutMs: 600, scrubMs: 5 });
  const pending = decoder.decode(new Uint8Array(21 * 21), 21, 21);
  const worker = FakeWorker.instances[0];
  const [request] = worker.sent("decode");
  worker.emit({ type: "decoded", run: request.run + 100, code: -1, payload: null });
  worker.scrubDelay = 200;
  const result = decoder.stop();
  await assert.rejects(pending, { code: "STOPPED" });
  await new Promise((resolve) => setTimeout(resolve, 50));
  assert.equal(worker.terminated, false, "still treated as busy: not terminated at scrubMs");
  assert.deepEqual(await result, { scrubbed: true });
});
