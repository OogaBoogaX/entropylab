import { inspectPolicy, delayedRecovery, policyHasPrivateKey } from "./watch-policy.js";

export function mountWatchPolicy(host, hodlTText, network) {
  const field = name => host.querySelector("#watch-policy-" + name);
  const result = field("result");
  const template = field("template");
  const inputs = ["text", "owner", "recovery", "blocks"].map(field);
  const [clearButton, inspectButton, buildButton] = ["clear", "inspect", "build"].map(field);
  const controls = [...inputs, clearButton, inspectButton, buildButton];
  if (![result, template, ...controls].every(Boolean)) throw new Error("Incomplete Watch Policy view");
  const invalidate = () => result.replaceChildren();
  function clear() {
    for (const input of inputs) input.value = "";
    template.open = false;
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
    if (node.lock?.kind === "blocks") hint = hodlTText("After the output's age in blocks reaches {value}", { value });
    else if (node.lock?.kind === "seconds") hint = hodlTText("After the output ages {value} seconds in median chain time", { value });
    else if (node.lock?.kind === "height") hint = hodlTText("After block {value}", { value });
    else if (node.lock?.kind === "timestamp") hint = hodlTText("After chain time passes {time}; chain time runs about an hour behind clocks", { time: new Date(value * 1000).toISOString() });
    else if (op === "pk" || op === "pkh") hint = hodlTText("Signature from this key");
    else if (op.startsWith("and_")) hint = hodlTText("Both conditions");
    else if (op.startsWith("or_") || op === "{}") hint = hodlTText("Alternative paths");
    else if (op === "tr") hint = hodlTText("First key can spend alone, or any one script path below");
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
      add(result, "p", hodlTText("A private key was in a box. It was cleared and nothing was inspected. It may still be on your clipboard. Paste public keys or public descriptors only."), "edge-note is-private");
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
    add(result, "p", hodlTText("This shows the rules, not whether you can spend now. Spending still needs a signer that supports this policy."), "field-note");
    add(result, "p", hodlTText("First address") + " · " + network(), "label");
    add(result, "p", policy.address, "psbt-kv");
    add(result, "p", hodlTText("Bitcoin Core watch-only import"), "label");
    add(result, "p", hodlTText("Bitcoin Core won't use this descriptor to generate new addresses. Timestamp zero asks it to scan from the first block. Check the descriptor and address independently before importing."), "field-note");
    const json = add(result, "textarea", policy.json, "field");
    json.id = "watch-policy-json";
    json.readOnly = true;
    json.rows = 6;
    json.setAttribute("aria-label", hodlTText("Bitcoin Core importdescriptors JSON"));
  }
  for (const input of inputs) input.addEventListener("input", invalidate);
  document.addEventListener("hodl:network-default", invalidate);
  clearButton.addEventListener("click", clear);
  inspectButton.addEventListener("click", () => show(false));
  buildButton.addEventListener("click", () => show(true));
  // The static controls stay disabled until every clearing and action listener is bound.
  for (const control of controls) control.disabled = false;
  return { clear, invalidate };
}
