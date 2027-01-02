// The PSBT editor's output-script builder: one input that auto-detects an
// address (encoded to its scriptPubKey), script ASM (assembled with minimal
// pushes), raw script hex (passed through), or OP_RETURN text (the fallback
// and the explicit modes). The ambiguous cases are the point: a mistyped
// address must error, never silently become an OP_RETURN, and digit-only
// hex counts as text unless 0x-prefixed. Run with `npm test`.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { assembleScriptAsm, buildOutputScript } from "../src/js/script-builder.js";
import { buildOpReturnScript, parseOpReturn } from "../src/js/opreturn.js";

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const read = (path) => readFileSync(join(root, path), "utf8");

const textHex = (text) => [...new TextEncoder().encode(text)].map((byte) => byte.toString(16).padStart(2, "0")).join("");

test("addresses encode to their scriptPubKey, labelled by template", () => {
  assert.deepEqual(buildOutputScript("1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH"), {
    scriptHex: "76a914751e76e8199196d454941c45d1b3a323f1433bd688ac",
    kind: "address",
    note: "P2PKH address",
  });
  assert.equal(buildOutputScript("3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy").scriptHex, "a914b472a266d0bd89c13706a4132ccfb16f7c3b9fcb87");
  assert.equal(buildOutputScript("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4").scriptHex, "0014751e76e8199196d454941c45d1b3a323f1433bd6");
  // P2TR, the BIP-350 bech32m encoding of the same well-known program.
  assert.equal(buildOutputScript("bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr").scriptHex, "5120a60869f0dbcf1dc659c9cecbaf8050135ea9e8cdc487053f1dc6880949dc684c");
});

test("the network selector rules which addresses decode", () => {
  assert.equal(buildOutputScript("tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx", { network: "testnet" }).scriptHex, "0014751e76e8199196d454941c45d1b3a323f1433bd6");
  // A testnet address under mainnet (and vice versa) is an error — never a
  // silent OP_RETURN fallback.
  assert.throws(() => buildOutputScript("tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx", { network: "mainnet" }), /does not decode on mainnet/);
  assert.throws(() => buildOutputScript("1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH", { network: "testnet" }), /does not decode on testnet/);
});

test("a mistyped address errors instead of becoming an OP_RETURN", () => {
  // Same shape as a valid bech32 address, corrupted checksum.
  assert.throws(() => buildOutputScript("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5"), /does not decode on mainnet/);
});

test("script ASM assembles with minimal push encoding", () => {
  assert.equal(
    assembleScriptAsm("OP_DUP OP_HASH160 0x00112233445566778899aabbccddeeff00112233 OP_EQUALVERIFY OP_CHECKSIG"),
    "76a91400112233445566778899aabbccddeeff0011223388ac"
  );
  // A 2-of-3 multisig, small integers included.
  const key = "02" + "aa".repeat(32);
  assert.equal(assembleScriptAsm(`2 0x${key} 0x${key} 0x${key} 3 OP_CHECKMULTISIG`), `5221${key}21${key}21${key}53ae`);
  // Small integers, with and without the OP_ prefix; -1 is 1NEGATE.
  assert.equal(assembleScriptAsm("OP_RETURN 0 -1 16"), "6a004f60");
  assert.equal(assembleScriptAsm("0"), "00");
  // Hex data pushes work bare when they cannot read as numbers.
  assert.equal(assembleScriptAsm("OP_RETURN deadbeef"), "6a04deadbeef");
});

test("ASM rejects unknown tokens, naming the offender", () => {
  assert.throws(() => assembleScriptAsm("OP_DUP OP_NOTAREALOP"), /Unknown script token "OP_NOTAREALOP"/);
  assert.throws(() => assembleScriptAsm("42"), /Unknown script token "42"/); // numbers above 16 are not pushes
  assert.throws(() => assembleScriptAsm(""), /Type the script as ASM/);
});

test("raw script hex passes through (0x-prefixed, or containing a-f)", () => {
  assert.equal(buildOutputScript("0x76a914" + "11".repeat(20) + "88ac").scriptHex, "76a914" + "11".repeat(20) + "88ac");
  assert.equal(buildOutputScript("76a914" + "11".repeat(20) + "88ac").kind, "raw");
  assert.equal(buildOutputScript("DEADBEEF").scriptHex, "deadbeef");
});

test("auto mode falls back to OP_RETURN text — including digit-only strings", () => {
  assert.equal(buildOutputScript("Hello, Bitcoin").scriptHex, "6a0e" + textHex("Hello, Bitcoin"));
  assert.equal(buildOutputScript("12345678").scriptHex, "6a08" + textHex("12345678"));
  assert.equal(buildOutputScript("12345678", { mode: "opreturn-hex" }).scriptHex, "6a0412345678");
});

test("explicit OP_RETURN modes override every other interpretation", () => {
  // Text mode treats even address-shaped and hex-shaped input as payload.
  assert.equal(buildOutputScript("deadbeef", { mode: "opreturn-text" }).scriptHex, "6a08" + textHex("deadbeef"));
  assert.equal(buildOutputScript("", { mode: "opreturn-text" }).scriptHex, "6a");
  assert.equal(buildOutputScript("", { mode: "opreturn-hex" }).scriptHex, "6a");
  assert.throws(() => buildOutputScript("xyz", { mode: "opreturn-hex" }), /even number of 0-9\/a-f digits/);
});

test("names and small integers give their opcodes", () => {
  const rows = [
    { label: "-1", token: "-1", hex: "4f" },
    { label: "0", token: "0", hex: "00" },
    { label: "FALSE", token: "FALSE", hex: "00" },
    { label: "OP_FALSE", token: "OP_FALSE", hex: "00" },
    { label: "1", token: "1", hex: "51" },
    { label: "TRUE", token: "TRUE", hex: "51" },
    { label: "OP_TRUE", token: "OP_TRUE", hex: "51" },
    { label: "16", token: "16", hex: "60" },
    { label: "NOP2", token: "NOP2", hex: "b1" },
    { label: "OP_NOP2", token: "OP_NOP2", hex: "b1" },
    { label: "OP_CHECKLOCKTIMEVERIFY", token: "OP_CHECKLOCKTIMEVERIFY", hex: "b1" },
    { label: "NOP3", token: "NOP3", hex: "b2" },
    { label: "OP_NOP3", token: "OP_NOP3", hex: "b2" },
    { label: "OP_CHECKSEQUENCEVERIFY", token: "OP_CHECKSEQUENCEVERIFY", hex: "b2" },
    { label: "op_dup", token: "op_dup", hex: "76" },
    { label: "dup", token: "dup", hex: "76" }
  ];
  for (const { label, token, hex } of rows) {
    assert.equal(assembleScriptAsm(token), hex, label);
  }

  const refused = [
    { label: "17 is not a small integer", token: "17", control: "16", controlHex: "60" },
    { label: "PUSHDATA1 is not an assembler token", token: "PUSHDATA1 aa", control: "aa", controlHex: "01aa" },
    { label: "OP_PUSHDATA1 is not an assembler token", token: "OP_PUSHDATA1 aa", control: "aa", controlHex: "01aa" },
    { label: "OP_PUSHDATA2 is not an assembler token", token: "OP_PUSHDATA2 aa", control: "aa", controlHex: "01aa" },
    { label: "OP_PUSHDATA4 is not an assembler token", token: "OP_PUSHDATA4 aa", control: "aa", controlHex: "01aa" },
    { label: "DUPOP_ is not an opcode", token: "DUPOP_", control: "dup", controlHex: "76" },
    { label: "a0x1 is not hex data", token: "a0x1", control: "0xa1", controlHex: "01a1" }
  ];
  for (const { label, token, control, controlHex } of refused) {
    assert.equal(assembleScriptAsm(control), controlHex, label);
    assert.throws(() => assembleScriptAsm(token), undefined, label);
  }
});

test("ASM of exactly 10,000 bytes is the limit", () => {
  const atLimit = Array(10000).fill("OP_NOP").join(" ");
  const scriptHex = assembleScriptAsm(atLimit);
  const expected = Buffer.alloc(10000, 0x61);
  assert.equal(scriptHex.length, 20000, "10,000 one-byte opcodes");
  assert.ok(Buffer.from(scriptHex, "hex").equals(expected), "10,000 one-byte opcodes");
  assert.throws(() => assembleScriptAsm(`${atLimit} OP_NOP`), undefined, "10,001 one-byte opcodes");
});

test("text that only contains a marker stays text", () => {
  const expectedScript = (text) => {
    const payloadHex = textHex(text);
    const length = (payloadHex.length / 2).toString(16).padStart(2, "0");
    return `6a${length}${payloadHex}`;
  };
  const rows = [
    { label: "bc1 inside a sentence", text: "my bc1 note" },
    { label: "0x inside a token", text: "ab0x12" },
    { label: "OP_ inside a token", text: "STOP_HERE please" },
    { label: "silent payment marker followed by text", text: `sp1${"a".repeat(60)} thanks` },
    { label: "silent payment marker after text", text: `thanks sp1${"a".repeat(60)}` },
    { label: "one character below the address shape", text: `1${"G".repeat(19)}` }
  ];
  for (const { label, text } of rows) {
    const result = buildOutputScript(text);
    assert.equal(result.kind, "opreturn", label);
    assert.equal(result.scriptHex, expectedScript(text), label);
  }

  const refused = [
    { label: "bc1 at the start", text: "bc1 note" },
    { label: "bare BC1Q", text: "BC1Q" },
    { label: "malformed 0x hex", text: "0x1" },
    { label: "OP_ at the start", text: "OP_HERE please" },
    { label: "bare silent payment marker", text: `sp1${"a".repeat(60)}` },
    { label: "address-shaped Base58 text", text: `1${"G".repeat(20)}` }
  ];
  for (const { label, text } of refused) {
    assert.throws(() => buildOutputScript(text), undefined, label);
    const result = buildOutputScript(text, { mode: "opreturn-text" });
    assert.equal(result.kind, "opreturn", label);
    assert.equal(result.scriptHex, expectedScript(text), label);
  }
});

test("an address keeps its meaning with two symbols in front or behind", () => {
  const regtest = `bcrt1p${"q".repeat(58)}`;
  const wrapped = `""${regtest}""`;
  const rows = [
    { label: "two quotes in front", text: `""${regtest}` },
    { label: "two quotes behind", text: `${regtest}""` },
    { label: "two quotes on both sides", text: wrapped },
    { label: "two opening parentheses in front", text: `((${regtest}` },
    { label: "two closing parentheses behind", text: `${regtest}))` },
    { label: "two quotes behind a Base58 address", text: `1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH""` },
    { label: "two quotes in front of a Base58 address", text: `""1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH` },
    { label: "two quotes behind a long address with a mistyped prefix", text: `xp1${"q".repeat(70)}""` },
    { label: "two quotes in front of a long address with a mistyped prefix", text: `""xp1${"q".repeat(70)}` }
  ];
  for (const { label, text } of rows) {
    assert.throws(() => buildOutputScript(text, { network: "regtest" }), undefined, label);
    const result = buildOutputScript(text, { network: "regtest", mode: "opreturn-text" });
    assert.equal(result.kind, "opreturn", label);
  }

  const control = `""${"word-".repeat(12)}word""`;
  assert.equal(control.length, wrapped.length, "same-length control");
  assert.equal(buildOutputScript(control, { network: "regtest" }).kind, "opreturn", "same-length non-address control");
});

test("auto mode rejects the empty description", () => {
  assert.throws(() => buildOutputScript("   "), /Describe the script/);
  assert.throws(() => buildOutputScript("", { mode: "asm" }), /Type the script as ASM/);
});

test("builder output round-trips through the editor's OP_RETURN decoder", () => {
  const built = buildOutputScript("ord — here we go", { mode: "opreturn-text" });
  const parsed = parseOpReturn(Uint8Array.from(built.scriptHex.match(/../g), (hex) => parseInt(hex, 16)));
  assert.equal(parsed.ok, true);
  assert.equal(new TextDecoder().decode(parsed.payload), "ord — here we go");
  assert.equal(parsed.hint, "ord-prefix");
});

test("push encoding picks the smallest opcode at every boundary", () => {
  const scriptAt = (payloadBytes) => buildOpReturnScript([new Uint8Array(payloadBytes)]);
  assert.equal(scriptAt(75)[1], 75);
  assert.equal(scriptAt(76)[1], 0x4c); // PUSHDATA1
  assert.equal(scriptAt(255)[1], 0x4c);
  assert.equal(scriptAt(256)[1], 0x4d); // PUSHDATA2
  assert.throws(() => scriptAt(10000), /10,000-byte maximum/);
});

test("the editor renders the builder on every output row and wires it", () => {
  const editor = read("src/js/psbt-editor.js");
  assert.match(editor, /import \{ buildOutputScript \} from "\.\/script-builder\.js"/);
  assert.match(editor, /data-build-script="\$\{index\}"/);
  assert.match(editor, /data-build-mode="\$\{index\}"/);
  assert.match(editor, /data-build-apply="\$\{index\}"/);
  // The network comes from the header picker's getter, not a local select.
  assert.match(editor, /buildOutputScript\(text, \{ network: network\(\), mode \}\)/);
  const css = read("src/css/styles.css");
});

// Audit M7: address intent is not a full-regex exercise. A mistyped bech32 or
// Base58 address must error, not silently become OP_RETURN text or a raw
// script (which would pay an unspendable or unrelated output).
test("a malformed address-shaped string is an error, never OP_RETURN or raw script", () => {
  assert.throws(() => buildOutputScript("bc1q" + "1".repeat(38)), /does not decode on mainnet/);
  assert.throws(() => buildOutputScript("1" + "a".repeat(51)), /does not decode on mainnet/);
  assert.throws(() => buildOutputScript("1" + "A".repeat(30)), /does not decode on mainnet/);
  assert.throws(() => buildOutputScript("tb1q" + "1".repeat(38), { network: "testnet" }), /does not decode on testnet/);
  // The error points at the way out when the input was meant as text.
  assert.throws(() => buildOutputScript("bc1 rocks"), /OP_RETURN-text mode/);
});

// The Base58 arm stops at 60 characters (just past the longest real
// Base58Check address), so long 0x-less raw hex keeps its raw-script reading.
test("long raw hex starting with 1, 2 or 3 stays a raw script", () => {
  const hex62 = "1" + "a".repeat(61);
  assert.deepEqual(buildOutputScript(hex62), { scriptHex: hex62, kind: "raw", note: "raw script (31 bytes)" });
  const hex70 = "3" + "b".repeat(69);
  assert.deepEqual(buildOutputScript(hex70), { scriptHex: hex70, kind: "raw", note: "raw script (35 bytes)" });
  // 60 characters is still address-shaped and errors rather than degrading.
  assert.throws(() => buildOutputScript("1" + "a".repeat(59)), /does not decode on mainnet/);
});

test("Base58 address typos with a forbidden character do not become outputs", () => {
  const valid = "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH";
  assert.equal(buildOutputScript(valid).kind, "address");
  for (const typo of ["0", "O", "I", "l"]) {
    const input = valid.slice(0, -1) + typo;
    assert.throws(() => buildOutputScript(input), /does not decode/);
    assert.equal(buildOutputScript(input, { mode: "opreturn-text" }).kind, "opreturn");
  }
  // More than one confusable, a punctuation typo, or a trailing paste
  // artefact is still a mistyped address: intent follows the prefix and the
  // shape of the token, not its alphabet. Explicit text mode still works.
  for (const input of [valid.slice(0, -2) + "ll", valid.slice(0, -2) + "lO", valid.slice(0, -1) + "-", valid.slice(0, -1) + "_", valid.slice(0, -1) + "!", valid + ".", valid + ","]) {
    assert.throws(() => buildOutputScript(input), /does not decode/, input);
    assert.equal(buildOutputScript(input, { mode: "opreturn-text" }).kind, "opreturn");
  }
  const testnet = "mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn";
  assert.equal(buildOutputScript(testnet, { network: "testnet" }).kind, "address");
  for (const input of [testnet.slice(0, -2) + "0O", testnet + "."]) assert.throws(() => buildOutputScript(input, { network: "testnet" }), /does not decode on testnet/, input);
  // Text keeps its intent: a short token, and anything carrying whitespace.
  assert.equal(buildOutputScript("1hello").kind, "opreturn");
  assert.equal(buildOutputScript("1 Dec 2026, proof of existence").kind, "opreturn");
  assert.equal(buildOutputScript("1" + "a".repeat(32) + "0").kind, "raw");
});

// Audit M7, first character: a confusable or any other typo in the leading
// character takes the token out of every prefix class, so the shape alone
// must carry the intent. A whitespace-free run of letters and digits the
// length of an address is a mistyped address, never OP_RETURN text.
test("a typo in the first character of an address is still a mistyped address", () => {
  const mainnet = "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH";
  for (const first of ["l", "I", "0", "O", "x"]) {
    const input = first + mainnet.slice(1);
    assert.throws(() => buildOutputScript(input), /does not decode on mainnet/, input);
    assert.equal(buildOutputScript(input, { mode: "opreturn-text" }).kind, "opreturn", input);
  }
  const testnet = "mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn";
  assert.throws(() => buildOutputScript("M" + testnet.slice(1), { network: "testnet" }), /does not decode on testnet/);
  // bech32 with a mistyped human-readable part: P2WPKH (42) and P2TR (62).
  assert.throws(() => buildOutputScript("vc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"), /does not decode on mainnet/);
  assert.throws(() => buildOutputScript("xc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr"), /does not decode on mainnet/);
  // Digits only at address length is refused rather than silently text.
  assert.throws(() => buildOutputScript("4" + "7".repeat(33)), /does not decode on mainnet/);
  // Text keeps its intent below address length and when it carries
  // punctuation; raw script keeps its reading behind a 0x prefix.
  assert.equal(buildOutputScript("x" + "a".repeat(23)).kind, "opreturn");
  assert.equal(buildOutputScript("https://example.com/proof-of-existence").kind, "opreturn");
  assert.equal(buildOutputScript("0x" + "a".repeat(30)).kind, "raw");
});

// Audit M7, symbols: a stray symbol in the first position, or quotes and
// brackets around the token from a chat or spreadsheet paste, must not turn
// a mistyped address into text. Up to two symbols keep the address reading;
// a URL or e-mail separator (/, : or @), or a third symbol, keeps text.
test("a mistyped address wrapped in or starting with a symbol is still a mistyped address", () => {
  const mainnet = "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH";
  const bech32 = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
  for (const input of ["!" + mainnet.slice(1), "\"" + mainnet, "\"" + mainnet + "\"", "“" + mainnet + "”", "(" + mainnet + ")", "<" + mainnet + ">", "'" + bech32 + "'", "!" + bech32.slice(1)]) {
    assert.throws(() => buildOutputScript(input), /does not decode on mainnet/, input);
    assert.equal(buildOutputScript(input, { mode: "opreturn-text" }).kind, "opreturn", input);
  }
  // Two symbols inside the text count as well; a third one makes it text.
  const inside = (symbols) => `x${mainnet.slice(1, 12)}-${mainnet.slice(12, 24)}-${mainnet.slice(24, 30)}${symbols}${mainnet.slice(30)}`;
  assert.throws(() => buildOutputScript(inside("")), /does not decode on mainnet/, "two symbols inside");
  assert.equal(buildOutputScript(inside("-")).kind, "opreturn", "three symbols inside");
  assert.throws(() => buildOutputScript("[mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn]", { network: "testnet" }), /does not decode on testnet/);
  // URLs, e-mail addresses and hyphenated phrases keep their text intent.
  for (const input of ["https://example.com/proof-of-existence", "mailto:someone@example.com", "entropylab-proof-of-existence", "entropylab-reproducible-build-2026-11-03"]) {
    assert.equal(buildOutputScript(input).kind, "opreturn", input);
  }
});

// Red-team sweep 0eed735, script-builder #2, #6, #10, #12, #13: the builder
// refused each of these silently or not at all.
test("a bare 0x is refused: it set an empty, anyone-can-spend script", () => {
  assert.throws(() => buildOutputScript("0x"), /after 0x/);
  assert.throws(() => buildOutputScript("  0X  "), /after 0x/);
  assert.equal(buildOutputScript("0x51").scriptHex, "51", "a one-byte script still passes through");
});

// 0x marks raw script hex: a malformed one is refused, not read as OP_RETURN
// text that burns the output's value (#1478 gate, Kimi).
test("malformed hex after 0x is refused, not turned into OP_RETURN text", () => {
  for (const typed of ["0x5", "0x51z", "0xabc", "0xGG"]) {
    assert.throws(() => buildOutputScript(typed), /even number of 0-9\/a-f digits/, typed);
  }
  assert.equal(buildOutputScript("0x51z", { mode: "opreturn-text" }).kind, "opreturn", "the text mode still takes it");
  assert.equal(buildOutputScript("0x 51 ac").scriptHex, "51ac", "spaced hex still passes through");
});

// Raw script hex that happens to look like "<letters>1<bech32 characters>"
// keeps its raw reading (#1478 r3 gate, Kimi, GLM, DeepSeek, MiniMax, Gemini).
test("raw script hex shaped like a long bech32 string is still raw script", () => {
  for (const raw of ["face1" + "0".repeat(51), "ab1" + "cd".repeat(30) + "e", "deadbeef1" + "0".repeat(51)]) {
    const built = buildOutputScript(raw);
    assert.equal(built.kind, "raw", raw.slice(0, 10));
    assert.equal(built.scriptHex, raw.toLowerCase());
  }
});

test("a decimal opcode value is not an ASM token", () => {
  for (const token of ["118", "172", "106"]) {
    assert.throws(() => assembleScriptAsm(token), /Unknown script token/, token);
  }
});

test("raw script hex has the same 10,000-byte cap as ASM", () => {
  assert.equal(buildOutputScript("0x" + "ab".repeat(10000)).kind, "raw");
  assert.throws(() => buildOutputScript("0x" + "ab".repeat(10001)), /10,000-byte/);
});

test("a data push over 520 bytes is refused outside an OP_RETURN script", () => {
  const data = (n) => "0x" + "ab".repeat(n);
  assert.ok(assembleScriptAsm(`${data(520)} OP_DROP OP_TRUE`), "520 bytes is the limit, still allowed");
  assert.throws(() => assembleScriptAsm(`${data(521)} OP_DROP OP_TRUE`), /exceeds 520 bytes/);
  assert.throws(() => assembleScriptAsm(`OP_TRUE ${data(600)}`), /exceeds 520 bytes/, "anywhere in the script");
  assert.throws(() => buildOutputScript(`OP_DUP ${data(521)}`), /exceeds 520 bytes/, "auto mode's ASM too");
  assert.ok(assembleScriptAsm(`OP_RETURN ${data(600)}`).startsWith("6a4d5802"), "an OP_RETURN script may carry one");
});

test("a bare small integer in auto mode is OP_RETURN text, as every other number is", () => {
  for (const number of ["5", "0", "16", "-1"]) {
    assert.equal(buildOutputScript(number).kind, "opreturn", number);
  }
  assert.equal(buildOutputScript("OP_5").scriptHex, "55", "an OP_ name is still ASM");
  assert.equal(buildOutputScript("5", { mode: "asm" }).scriptHex, "55", "the explicit ASM mode still reads 5 as OP_5");
});

test("a silent payment address is refused, not turned into OP_RETURN text", () => {
  const address = "sp1qqgste7k9hx0qftg6qmwlkqtwuy6cycyavzmzj85c6qdfhjdpdjtdgqjuexzk6murw56suy3e0rd2cgqvycxttddwsvgxe2usfpxumr70xc9pkqwv";
  for (const pasted of [address, "tsp1" + address.slice(3), "sprt1" + address.slice(3), address.toUpperCase()]) {
    assert.throws(() => buildOutputScript(pasted), /Silent payment addresses/, pasted.slice(0, 6));
  }
  assert.equal(buildOutputScript("sp1 is a good name").kind, "opreturn", "text with spaces is still text");
  for (const label of ["TSP1000XL", "sp1abc", "SPRT1-test"]) {
    assert.equal(buildOutputScript(label).kind, "opreturn", `${label}: a short label stays text (#1478 r4 gate, GLM)`);
  }
  // Wrapped by a paste, or with a mistyped prefix (#1478 r2 gate, Kimi).
  for (const wrapped of [`"${address}"`, `<${address}>`, `(${address})`]) {
    assert.throws(() => buildOutputScript(wrapped), /Silent payment addresses/, wrapped.slice(0, 6));
  }
  assert.throws(() => buildOutputScript("xp1" + address.slice(3)), /does not decode/, "a mistyped prefix is an address that does not decode");
  assert.throws(() => buildOutputScript(`"xp1${address.slice(3)}"`), /does not decode/);
  // A mistyped character outside the bech32 alphabet, or a leading digit, still
  // reads as a silent payment address (#1478 r3 gate, Kimi, Gemini, DeepSeek).
  const typo = address.slice(0, 40) + "b" + address.slice(41);
  for (const pasted of [`"${typo}"`, typo, "1" + address, `(1${typo})`]) {
    assert.throws(() => buildOutputScript(pasted), /Silent payment addresses/, pasted.slice(0, 8));
  }
  // A wrapped regtest Taproot address past 64 characters, with a mistyped
  // character, is an address that does not decode (#1478 r3 gate, Gemini).
  const regtest = "bcrt1p" + "q".repeat(58);
  assert.throws(() => buildOutputScript(`"${regtest.slice(0, 20)}b${regtest.slice(21)}"`, { network: "regtest" }), /does not decode/);
  assert.equal(buildOutputScript(address, { mode: "opreturn-text" }).kind, "opreturn", "the explicit text mode still takes it");
});
