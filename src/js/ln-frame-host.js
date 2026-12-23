import { frameEvent } from "./ln-frame-protocol.js";
import { hodlNetworkNames } from "./i18n-labels.js";

export function mountLnFrame(host, hodlTText, network) {
  const out = document.getElementById("ln-isolated-result");
  const label = document.getElementById("ln-isolated-network");
  let frame;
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
    resetResult();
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
  function replace() {
    dispose();
    frame = document.createElement("iframe");
    frame.setAttribute("sandbox", "allow-scripts");
    frame.setAttribute("referrerpolicy", "no-referrer");
    frame.srcdoc = __LN_FRAME_SOURCE__;
    host.replaceChildren(frame);
  }
  window.addEventListener("message", event => {
    const message = frameEvent(event, frame?.contentWindow);
    if (!message) return;
    if (message.type === "ready") settings();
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
  window.addEventListener("pagehide", dispose);
  window.addEventListener("pageshow", event => { if (event.persisted && !frame) replace(); });
  new MutationObserver(settings).observe(document.documentElement, { attributes: true, attributeFilter: ["lang", "data-theme"] });
  replace();
  return { dispose, settings };
}
