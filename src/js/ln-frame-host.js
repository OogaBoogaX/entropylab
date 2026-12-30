import { frameEvent } from "./ln-frame-protocol.js";
import { hodlNetworkNames } from "./i18n-labels.js";

export function mountLnFrame(host, hodlTText, network) {
  const out = document.getElementById("ln-isolated-result");
  const label = document.getElementById("ln-isolated-network");
  let frame, ended = false, retirement = null, ready = false, unconfirmed = false;
  function resetResult() {
    out.textContent = label.textContent = "";
    label.hidden = true;
  }
  function describeResult() {
    label.textContent = hodlTText("Network") + ": " + hodlTText(hodlNetworkNames[network() || "mainnet"]);
    label.hidden = false;
  }
  function dispose() {
    frame?.remove();
    frame = null;
    ready = false;
    resetResult();
    if (retirement) {
      // An outside disposal settles the request without mounting a replacement.
      retirement.replacing = false;
      settle(false);
    }
  }
  function settle(ok) {
    const pending = retirement;
    if (!pending) return;
    retirement = null;
    clearTimeout(pending.timer);
    if (!ok) unconfirmed = true;
    dispose();
    pending.resolve(ok && !unconfirmed);
    if (pending.replacing && !ended) mount();
  }
  function requestRetire(replacing) {
    let resolve;
    const promise = new Promise(done => { resolve = done; });
    retirement = { promise, resolve, replacing, timer: setTimeout(() => settle(false), 400) };
    try {
      frame.contentWindow.postMessage({ type: "retire" }, "*");
    } catch {
      settle(false);
    }
    return promise;
  }
  function retire() {
    ended = true;
    if (retirement) return retirement.promise;
    if (!frame) return Promise.resolve(!unconfirmed);
    if (!ready) {
      dispose();
      return Promise.resolve(!unconfirmed);
    }
    return requestRetire(false);
  }
  function settings() {
    if (!frame) return;
    if (out.textContent) describeResult();
    frame.title = hodlTText("Sandboxed Lightning test inputs");
    frame.contentWindow.postMessage({
      type: "settings", network: network() || "mainnet",
      lang: document.documentElement.lang || "en",
      theme: document.documentElement.dataset.theme === "light" ? "light" : "dark",
      labels: [hodlTText("Seed phrase"), hodlTText("Passphrase (optional)"), hodlTText("Derive node key"),
        hodlTText("Clear"), hodlTText("Seed format"), hodlTText("Unable to derive. Check your test inputs."),
        hodlTText("Disconnect from the network before entering test data."), hodlTText("Working…")],
    }, "*"); // An opaque target has no addressable origin. These settings are public.
  }
  function mount() {
    ready = false;
    frame = document.createElement("iframe");
    frame.setAttribute("sandbox", "allow-scripts");
    frame.setAttribute("referrerpolicy", "no-referrer");
    frame.srcdoc = __LN_FRAME_SOURCE__;
    host.replaceChildren(frame);
  }
  function replace() {
    if (retirement) return;
    if (frame && ready) {
      // A frame that ran script may still be deriving or scrubbing: clear the
      // public result and hide it at once, but remove it only once it confirms.
      resetResult();
      frame.hidden = true;
      requestRetire(true);
      return;
    }
    dispose();
    if (ended) return;
    mount();
  }
  window.addEventListener("message", event => {
    const message = frameEvent(event, frame?.contentWindow);
    if (!message) return;
    if (message.type === "retired" && retirement) settle(true);
    if (message.type === "ready") {
      ready = true;
      settings();
    }
    if (message.type === "size") frame.height = String(message.height);
    if (message.type === "node" && navigator.onLine === false) {
      out.textContent = message.pubkey;
      describeResult();
    }
    if (message.type === "reset") resetResult();
    if (message.type === "clear") replace();
  });
  const refresh = () => { if (frame) replace(); };
  document.addEventListener("hodl:network-default", refresh);
  document.getElementById("ln-wipe").addEventListener("click", refresh);
  window.addEventListener("online", refresh);
  window.addEventListener("offline", refresh);
  window.addEventListener("pagehide", event => {
    if (retirement && event?.isTrusted !== true) return;
    if (event?.isTrusted === true && frame && ready) {
      // The host cannot see whether the killed frame's worker was idle, so it does not claim it.
      unconfirmed = true;
    }
    dispose();
  });
  window.addEventListener("pageshow", event => { if (event.persisted && !frame) replace(); });
  new MutationObserver(settings).observe(document.documentElement, { attributes: true, attributeFilter: ["lang", "data-theme"] });
  replace();
  return { dispose, settings, retire };
}
