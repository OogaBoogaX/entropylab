import { inspectPolicy, delayedRecovery, policyHasPrivateKey } from "./watch-policy.js";

export function mountWatchPolicy(host, hodlTText, network) {
  const field = name => host.querySelector("#watch-policy-" + name);
  const result = field("result");
  const inputs = ["text", "owner", "recovery", "blocks"].map(field);
  const invalidate = () => result.replaceChildren();
  function clear() {
    for (const input of inputs) input.value = "";
    field("template").open = false;
    invalidate();
  }
  function add(parent, tag, text, style) {
    const node = document.createElement(tag);
    if (style) node.className = style;
    node.textContent = text;
    parent.append(node);
    return node;
  }
  function branch(parent, node) {
    const label = node.op ?? node.value;
    const item = add(parent, "li", label);
    if (!node.children) return;
    const op = node.op.split(":").at(-1);
    let hint;
    const value = node.lock?.value;
    if (node.lock?.kind === "blocks") hint = hodlTText("After the output ages {value} blocks", { value });
    else if (node.lock?.kind === "seconds") hint = hodlTText("After {value} seconds of relative median chain time", { value });
    else if (node.lock?.kind === "height") hint = hodlTText("After block {value}", { value });
    else if (node.lock?.kind === "timestamp") hint = hodlTText("After median chain time passes {time}", { time: new Date(value * 1000).toISOString() });
    else if (op === "pk" || op === "pkh") hint = hodlTText("Signature from this key");
    else if (op.startsWith("and_")) hint = hodlTText("Both conditions");
    else if (op.startsWith("or_") || op === "{}") hint = hodlTText("Alternative paths");
    else if (op === "tr") hint = hodlTText("Internal key followed by any script paths");
    else if (op === "thresh") hint = hodlTText("Required count followed by conditions");
    if (hint) add(item, "span", " · " + hint, "muted");
    const list = add(item, "ul", "", "condition-tree");
    for (const child of node.children) branch(list, child);
  }
  function show(template) {
    invalidate();
    let removed = false;
    for (const input of inputs) {
      if (policyHasPrivateKey(input.value)) {
        input.value = "";
        removed = true;
      }
    }
    if (removed) {
      add(result, "p", hodlTText("Private key material removed from the input fields."), "edge-note is-private");
      return;
    }
    const [text, owner, recovery, blocks] = inputs.map(input => input.value.trim());
    let policy;
    try {
      policy = template ? delayedRecovery(owner, recovery, blocks, network()) : inspectPolicy(text, network());
    } catch {
      add(result, "p", template
        ? hodlTText("Use two different compressed public keys and a delay from 1 to 65,535 whole blocks.")
        : hodlTText("Check the policy, checksum and selected network. Use public keys and a supported wsh() or tr() policy only."), "edge-note is-private");
      return;
    }
    if (template) field("text").value = policy.descriptor;
    add(result, "p", hodlTText("Spending conditions"), "label");
    branch(add(result, "ul", "", "condition-tree"), policy.tree);
    add(result, "p", hodlTText("This shows conditions, not current spendability. A compatible signer is still required."), "field-note");
    add(result, "p", hodlTText("First address") + " · " + network(), "label");
    add(result, "p", policy.address, "psbt-kv");
    add(result, "p", hodlTText("Bitcoin Core watch-only import"), "label");
    add(result, "p", hodlTText("Inactive descriptor. Timestamp zero requests a rescan from genesis. Verify independently before importing."), "field-note");
    const json = add(result, "textarea", policy.json, "field");
    json.id = "watch-policy-json";
    json.readOnly = true;
    json.rows = 6;
    json.setAttribute("aria-label", hodlTText("Bitcoin Core importdescriptors JSON"));
  }
  for (const input of inputs) input.addEventListener("input", invalidate);
  document.addEventListener("hodl:network-default", invalidate);
  field("clear").addEventListener("click", clear);
  field("inspect").addEventListener("click", () => show(false));
  field("build").addEventListener("click", () => show(true));
  return { clear, invalidate };
}
