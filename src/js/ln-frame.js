// Runs ONLY in the opaque-origin srcdoc. The parent gets a public node key,
// never the phrase, passphrase, worker errors or a reveal capability.
import { retireEvent, settingsEvent } from "./ln-frame-protocol.js";
import { initConcealOnLeave } from "./conceal-on-leave.js";
import { ENTROPYLAB_WASM_B64 } from "./entropylab-wasm-b64.js";

const get = id => document.getElementById(id);
const send = data => parent.postMessage(data, "*");
const words = get("words"), pass = get("pass"), format = get("format"), derive = get("derive");
const status = get("status");
let config, running, retiring = false;
const scrubbing = new Set();
// retireFailed never resets: a worker terminated without its scrubbed answer blocks every later retire.
let retireRequested = false, retireFailed = false, retireSent = false;
function maybeRetired() {
  if (!retireRequested || retireFailed || retireSent || scrubbing.size > 0) return;
  retireSent = true;
  send({ type: "retired" });
}
function stop() {
  const job = running;
  running = null;
  if (!job) return;
  clearTimeout(job.timer);
  URL.revokeObjectURL(job.url);
  scrubbing.add(job);
  job.worker.onmessage = event => {
    if (event.data?.type !== "scrubbed") return;
    clearTimeout(job.bound);
    if (!scrubbing.delete(job)) return;
    job.worker.terminate();
    maybeRetired();
  };
  try { job.worker.postMessage({ type: "scrub" }); }
  catch {
    if (scrubbing.delete(job)) retireFailed = true;
    job.worker.terminate();
  }
  job.bound = setTimeout(() => {
    if (!scrubbing.delete(job)) return;
    retireFailed = true;
    job.worker.terminate();
  }, 500);
}
function sync() {
  const locked = !config || navigator.onLine !== false;
  for (const control of [words, pass, format]) control.disabled = locked;
  derive.disabled = locked || !!running;
  if (locked && config) status.textContent = config.labels[6];
}
function reset() {
  stop();
  status.textContent = "";
  send({ type: "reset" });
  sync();
}
function concealInputs() {
  words.value = pass.value = status.textContent = "";
  stop();
  sync();
}
function wipeInputs() {
  concealInputs();
  send({ type: "reset" });
}
function clear() {
  wipeInputs();
  send({ type: "clear" });
}
function fail() {
  stop();
  status.textContent = config.labels[5];
  sync();
}
function start() {
  reset();
  if (derive.disabled) return;
  if (!words.value.trim() || words.value.length > 1024 || pass.value.length > 1024) return fail();
  let url;
  try {
    url = URL.createObjectURL(new Blob([__LN_WORKER_SOURCE__], { type: "text/javascript" }));
    const worker = new Worker(url);
    running = { worker, url, timer: setTimeout(fail, 30000) };
    sync();
    status.textContent = config.labels[7];
    worker.onerror = event => {
      event.preventDefault();
      if (running?.worker === worker) fail();
    };
    worker.onmessage = ({ data }) => {
      if (running?.worker !== worker) return;
      if (navigator.onLine !== false) return clear();
      if (data.type === "ready") {
        worker.postMessage({ type: "derive", run: 1, format: format.value,
          words: words.value.trim().split(/\s+/u), passphrase: pass.value,
          coinType: config.network === "mainnet" ? 0 : 1 });
        return;
      }
      const pubkey = data.result?.nodePubKey;
      if (data.type !== "derived" || data.run !== 1 || typeof pubkey !== "string" || !/^0[23][0-9a-f]{64}$/.test(pubkey)) return fail();
      stop();
      words.value = pass.value = status.textContent = "";
      sync();
      send({ type: "node", pubkey });
    };
    const wasm = Uint8Array.from(atob(ENTROPYLAB_WASM_B64), c => c.charCodeAt(0)).buffer;
    worker.postMessage({ type: "init", wasm }, [wasm]);
  } catch {
    if (url && !running) URL.revokeObjectURL(url);
    fail();
  }
}

window.addEventListener("message", event => {
  if (retireEvent(event, parent) && !retireRequested) {
    retireRequested = true;
    retiring = true;
    config = null;
    concealInputs();
    maybeRetired();
    return;
  }
  const next = settingsEvent(event, parent);
  if (!next || retiring) return;
  if (config && config.network !== next.network) {
    // This frame must stay locked until the parent replaces it.
    retiring = true;
    config = null;
    return clear();
  }
  config = next;
  document.documentElement.lang = next.lang;
  document.documentElement.dataset.theme = next.theme;
  ["seed-label", "pass-label", "derive", "clear", "format-label"].forEach((id, i) => get(id).textContent = next.labels[i]);
  sync();
});
for (const field of [words, pass]) field.addEventListener("input", reset);
format.addEventListener("change", () => {
  words.value = pass.value = "";
  reset();
});
derive.addEventListener("click", start);
get("clear").addEventListener("click", clear);
// Listen here so activity and focus in the sandbox count, not just parent input.
initConcealOnLeave({ conceal: concealInputs, idleMs: 5 * 60 * 1000, win: window, doc: document });
window.addEventListener("online", clear);
window.addEventListener("pagehide", () => { words.value = pass.value = ""; stop(); });
new ResizeObserver(() => send({ type: "size", height: Math.ceil(get("inputs").getBoundingClientRect().height) + 2 })).observe(get("inputs"));
send({ type: "ready" });
