// Read-only display grammar. rust-miniscript remains responsible for descriptor
// syntax, types and derivation. Never send private keys to the descriptor parser.
import { descriptorDerive } from "./addresses.js";
import { canonicalizeWatchDescriptor, stripDescriptorChecksum } from "./core-importdescriptors.js";

const compressed = /^0[23][0-9a-f]{64}$/i;
const publicKey = /^(?:\[[0-9a-fA-F]{8}(?:\/\d{1,10}['hH]?)*\])?(?:[0-9a-fA-F]{64}|0[23][0-9a-fA-F]{64}|([xt]pub)[1-9A-HJ-NP-Za-km-z]{107,108}(?:\/\d{1,10})*(?:\/\*)?)$/;
// Match Base58 private-key forms only. An x-only public key is also 64 hex
// digits, so hex is classified by descriptor context, not as private material.
const base58Private = /^(?:(?:[xyztuvYZUV]prv)[1-9A-HJ-NP-Za-km-z]{90,}|[59][1-9A-HJ-NP-Za-km-z]{50}|[KLc][1-9A-HJ-NP-Za-km-z]{51})$/;
export function policyHasPrivateKey(text) {
  return text.split(/[^0-9A-Za-z]+/).some(token => base58Private.test(token));
}

const operations = new Set(["tr", "wsh", "pk", "pkh", "pk_k", "pk_h", "and_v", "and_b", "andor",
  "or_b", "or_c", "or_d", "or_i", "thresh", "older", "after", "multi", "sortedmulti", "multi_a", "sortedmulti_a"]);

function requirePolicy(ok) {
  if (!ok) throw new Error("Unsupported watch-only policy");
}

function readTree(body, network) {
  let pos = 0, nodes = 0;
  const taproot = body.startsWith("tr(");
  function expression(depth) {
    requirePolicy(depth <= 20 && ++nodes <= 128);
    const start = pos;
    while (pos < body.length && !"(){}, ".includes(body[pos])) pos++;
    const token = body.slice(start, pos);
    const branch = body[pos] === "{";
    if (!branch && body[pos] !== "(") {
      const key = publicKey.exec(token);
      requirePolicy(key || /^(0|[1-9]\d{0,9})$/.test(token));
      if (key?.[1]) requirePolicy(key[1] === (network === "mainnet" ? "xpub" : "tpub"));
      else if (key) {
        const raw = token.slice(token.lastIndexOf("]") + 1);
        // Leave the Taproot internal key to rust-miniscript. Raw script keys
        // must use the encoding for their script context before we draw a tree.
        requirePolicy(taproot ? depth === 1 || raw.length === 64 : compressed.test(raw));
      }
      return { value: token };
    }
    if (branch) requirePolicy(!token);
    else {
      const [name, ...wrappers] = token.split(":").reverse();
      requirePolicy(operations.has(name) && wrappers.length <= 1 &&
        (!wrappers.length || /^[ascdvjnltu]{1,12}$/.test(wrappers[0])));
    }
    pos++;
    const children = [expression(depth + 1)];
    while (body[pos] === ",") {
      pos++;
      children.push(expression(depth + 1));
    }
    requirePolicy(body[pos++] === (branch ? "}" : ")"));
    const node = { op: branch ? "{}" : token, children };
    const operation = token.split(":").at(-1);
    if (operation === "after" || operation === "older") {
      const value = Number(children[0].value);
      requirePolicy(Number.isSafeInteger(value) && value > 0 && value < 0x80000000);
      if (operation === "after") {
        node.lock = { kind: value < 500000000 ? "height" : "timestamp", value };
      } else {
        // BIP68 has a 16-bit magnitude and bit 22 selects 512-second units.
        // Decline reserved bits rather than render their decimal value as blocks.
        requirePolicy((value & ~0x40ffff) === 0 && (value & 0xffff) !== 0);
        node.lock = value & 0x400000 ? { kind: "seconds", value: (value & 0xffff) * 512 }
          : { kind: "blocks", value };
      }
    }
    return node;
  }
  const tree = expression(0);
  requirePolicy(pos === body.length && ["wsh", "tr"].includes(tree.op));
  return tree;
}

export function inspectPolicy(text, network) {
  requirePolicy(typeof text === "string" && text.length <= 4096 && ["mainnet","testnet","signet","regtest"].includes(network));
  requirePolicy(!policyHasPrivateKey(text));
  const descriptor = canonicalizeWatchDescriptor(text);
  const body = stripDescriptorChecksum(descriptor);
  const tree = readTree(body, network);
  const { address } = descriptorDerive(descriptor, 0, network);
  requirePolicy(address);
  const entry = { desc: descriptor, active: false, internal: false, timestamp: 0 };
  if (body.includes("*")) entry.range = [0, 1000];
  return { tree, descriptor, address, json: JSON.stringify([entry], null, 2) };
}

export function delayedRecovery(owner, recovery, blocks, network) {
  requirePolicy(compressed.test(owner) && compressed.test(recovery) && owner.toLowerCase() !== recovery.toLowerCase());
  requirePolicy(/^[1-9]\d{0,4}$/.test(blocks) && Number(blocks) <= 65535);
  return inspectPolicy(`wsh(or_d(pk(${owner}),and_v(v:older(${blocks}),pk(${recovery}))))`, network);
}
