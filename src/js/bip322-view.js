import { verifyBip322 } from "./bip322.js";
import { wasmReady } from "./entropylab-wasm.js";
import { psbtWasmReady } from "./psbt-wasm.js";

export function mountBip322(host, hodlTText) {
  const get = name => host.querySelector("#bip322-" + name);
  const fields = ["message", "address", "signature"].map(get);
  const result = get("result");
  let unavailable = false;
  function invalidate() {
    result.replaceChildren();
    delete result.dataset.state;
    if (unavailable) line(hodlTText("Verification is unavailable. Reload the page and try again."));
  }
  function clear() {
    for (const field of fields) field.value = "";
    invalidate();
  }
  function line(text) {
    const p = document.createElement("p");
    p.className = "field-note psbt-kv";
    p.textContent = text;
    result.append(p);
  }
  for (const field of fields) field.addEventListener("input", invalidate);
  get("clear").addEventListener("click", clear);
  Promise.all([wasmReady, psbtWasmReady]).then(() => {
    get("verify").disabled = false;
  }, () => {
    unavailable = true;
    invalidate();
  });
  get("verify").addEventListener("click", () => {
    invalidate();
    const [message, address, signature] = fields;
    const r = verifyBip322(message.value, address.value.trim(), signature.value.trim());
    result.dataset.state = r.state;
    if (r.state === "valid") line(hodlTText("Valid signature"));
    else if (r.time_locks?.active) line(hodlTText("Inconclusive. The signature checks out, but its time locks cannot be checked offline."));
    else if (r.error === "ASCII") line(hodlTText("Inconclusive. This preview checks only proof messages of 2 to 330 printable ASCII characters (plain English letters, digits, common keyboard symbols and spaces), with no space at the start or end and no three spaces in a row."));
    else if (r.error === "MESSAGE_REQUIRED") line(hodlTText("Inconclusive. This proof does not include the signed message. Enter the exact message and verify again."));
    else if (r.state === "inconclusive") line(hodlTText("Inconclusive. This tool cannot check this script, transaction version or proof."));
    else line(hodlTText("Invalid signature or input. Check the exact message, address and signature."));
    if (r.challenge_type) line(r.prefix + " · " + r.challenge_type.toUpperCase());
    if (r.prefix === "legacy") line(hodlTText("Older signature format. This check works only for P2PKH addresses (starting with 1 on mainnet)."));
    if (r.message_hash) line(hodlTText("Message hash") + " · " + r.message_hash);
    if (r.time_locks) line("T = " + r.time_locks.T + " · S = " + r.time_locks.S);
    if (r.embedded) line(hodlTText("Embedded message") + " · " + r.embedded);
    if (r.prefix === "pof") {
      line(hodlTText("Unverified claims only. This does not check whether outputs exist, remain unspent or represent all holdings."));
      if (r.claims.some(claim => claim.sequence !== undefined))
        line(hodlTText("Some claimed outputs can be spent only after a waiting period. This tool cannot check whether it has passed."));
      for (const claim of r.claims) {
        const lock = claim.sequence === undefined ? "" : " · nSequence = " + claim.sequence;
        line(claim.outpoint + " · " + claim.sats + " sat" + lock);
      }
    }
  });
  return { clear, invalidate };
}
