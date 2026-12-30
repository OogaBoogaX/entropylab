// BIP-321 URI / BIP-353 TXT helper for Silent Payments.
// Run with `npm test` (part of the default suite).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  bip353Lookup,
  encodeBip353Txt,
  encodeBitcoinUri,
  parseBitcoinUri,
  parseRecipientLine,
  parseRecipientLines,
} from "../src/js/bip321.js";

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const read = (path) => readFileSync(join(root, path), "utf8");
const SP = "sp1qqgste7k9hx0qftg6qmwlkqtwuy6cycyavzmzj85c6qdfhjdpdjtdgqjuexzk6murw56suy3e0rd2cgqvycxttddwsvgxe2usfpxumr70xc9pkqwv";
const URI = `bitcoin:?sp=${SP}`;
// BIP-321's published fallback example (intentionally not a payable address).
const FALLBACK = "175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W";

test("a silent payment address prints as bitcoin:?sp=…", () => {
  assert.equal(encodeBitcoinUri(SP), URI);
  assert.equal(encodeBip353Txt(SP), URI);
  assert.equal(encodeBitcoinUri(SP.toUpperCase()), URI);
});

test("a truncated or on-chain address is refused as an SP URI", () => {
  assert.throws(() => encodeBitcoinUri("sp1q"), /Not a silent payment address/);
  assert.throws(() => encodeBitcoinUri("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"), /Not a silent payment address/);
});

test("parseBitcoinUri reads sp=, ignores Lightning, fails closed on req-", () => {
  const parsed = parseBitcoinUri(`${URI}&lno=lno1ignored&amount=0.01`);
  assert.deepEqual(parsed.silentPayments, [SP]);
  assert.equal(parsed.lightning, true);
  assert.equal(parsed.amount, "0.01");
  assert.equal(parseBitcoinUri("bitcoin://?sp=" + SP).silentPayments[0], SP);
  assert.equal(parseBitcoinUri("BITCOIN:?SP=" + SP).silentPayments[0], SP);
  assert.throws(() => parseBitcoinUri("bitcoin:?req-pop=https://example.com"), /Unsupported required URI parameter: req-pop/);
  assert.equal(parseBitcoinUri("https://example.com/?sp=" + SP), null);
});

test("parseBitcoinUri reads every sp= value (selection happens at the recipient line)", () => {
  const other = SP.replace("sp1qqgste", "sp1qqgsta");
  const parsed = parseBitcoinUri(`bitcoin:?sp=${SP}&sp=${other}`);
  assert.deepEqual(parsed.silentPayments, [SP, other]);
});

test("repeated sp= instructions are alternatives: exactly one is selected, never all (issues #321, #363)", () => {
  const other = SP.replace("sp1qqgste", "sp1qqgsta");
  // Distinct alternatives: the first supported instruction is selected and
  // the choice is surfaced — both are never paid.
  assert.deepEqual(parseRecipientLine(`bitcoin:?sp=${SP}&sp=${other}`), [
    { address: SP, count: 1, lightning: false, amount: null, amountSats: null, alternatives: 2 },
  ]);
  // An identical repeat is the same instruction offered twice: one row.
  assert.deepEqual(parseRecipientLine(`bitcoin:?sp=${SP}&sp=${SP}`), [
    { address: SP, count: 1, lightning: false, amount: null, amountSats: null, alternatives: 0 },
  ]);
  // Mixed sp=/lno= instructions are alternatives too: the silent-payment
  // instruction is selected and the Lightning one stays ignored-and-noted.
  const mixed = parseRecipientLine(`bitcoin:?sp=${SP}&lno=lno1x`);
  assert.equal(mixed[0].address, SP);
  assert.equal(mixed[0].lightning, true);
  // No silent aggregation across lines either.
  const lines = parseRecipientLines(`bitcoin:?sp=${SP}&sp=${other}\nbitcoin:?sp=${other}&sp=${SP}`);
  assert.equal(lines.recipients.length, 2);
  assert.equal(lines.alternatives, 4);
});

test("a bitcoin: URI without sp= is not a silent-payment instruction", () => {
  assert.deepEqual(parseBitcoinUri("bitcoin:bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4?amount=1").silentPayments, []);
  assert.throws(() => parseRecipientLine("bitcoin:bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"), /No silent payment \(sp=\)/);
});

test("recipient lines accept a raw code, a URI, and a trailing count", () => {
  assert.deepEqual(parseRecipientLine(SP), [{ address: SP, count: 1, lightning: false, amount: null, amountSats: null, alternatives: 0 }]);
  assert.deepEqual(parseRecipientLine(`${SP} 2`), [{ address: SP, count: 2, lightning: false, amount: null, amountSats: null, alternatives: 0 }]);
  assert.deepEqual(parseRecipientLine(URI), [{ address: SP, count: 1, lightning: false, amount: null, amountSats: null, alternatives: 0 }]);
  assert.deepEqual(parseRecipientLine(`${URI} 3`), [{ address: SP, count: 3, lightning: false, amount: null, amountSats: null, alternatives: 0 }]);
  const mixed = parseRecipientLines(`${URI}\n${SP} 2`);
  assert.deepEqual(mixed.recipients, [
    { address: SP, count: 1, amount: null, amountSats: null },
    { address: SP, count: 2, amount: null, amountSats: null },
  ]);
  assert.equal(mixed.lightning, false);
});

test("hybrid URIs retain their unused fallback without changing the selected SP instruction (#399 F4)", () => {
  const hybrid = `bitcoin:${FALLBACK}?sp=${SP}&sp=${SP}&lno=lno1ignored&amount=0.01`;
  for (const uri of [hybrid, hybrid.replace("bitcoin:", "BITCOIN://").replaceAll("sp=", "SP=")]) {
    assert.equal(parseBitcoinUri(uri).address, FALLBACK);
    const [recipient] = parseRecipientLine(uri);
    assert.deepEqual(recipient, {
      address: SP, count: 1, lightning: true, amount: "0.01", amountSats: "1000000", alternatives: 0,
      fallbackAddress: FALLBACK,
    });
  }
  const parsed = parseRecipientLines(`${URI}\n${hybrid} 2\n${SP}`);
  assert.deepEqual(parsed.recipients.map((row) => row.fallbackAddress), [undefined, FALLBACK, undefined]);
  assert.deepEqual(parsed.recipients.map((row) => row.address), [SP, SP, SP]);
  assert.deepEqual(parsed.recipients.map((row) => row.count), [1, 2, 1]);
  assert.equal(parsed.recipients[1].amountSats, "1000000");
  assert.equal(parsed.lightning, true);
});

test("a fallback does not bypass SP recipient validation (#399 F4)", () => {
  for (const query of [
    `sp=${SP}&req-unknown=1`,
    `sp=${SP}&amount=-1`,
    `sp=${SP}&amount=1&amount=2`,
    "sp=sp1q",
  ]) {
    assert.throws(() => parseRecipientLines(`${URI}\nbitcoin:${FALLBACK}?${query}`), Error);
  }
});

test("mixed-case silent payment addresses are rejected before normalization (issue #335)", () => {
  // Uppercase one alphabetic character in the middle of a valid vector.
  const mixed = SP.slice(0, 10) + SP[10].toUpperCase() + SP.slice(11);
  assert.ok(mixed !== mixed.toLowerCase() && mixed !== mixed.toUpperCase());
  assert.throws(() => parseBitcoinUri(`bitcoin:?sp=${mixed}`), /mixed case/);
  assert.throws(() => parseRecipientLine(mixed), /mixed case/);
  // All-lowercase and all-uppercase remain valid encodings.
  assert.equal(parseRecipientLine(SP)[0].address, SP);
  assert.equal(parseRecipientLine(SP.toUpperCase())[0].address, SP);
  assert.equal(parseBitcoinUri(`bitcoin:?sp=${SP.toUpperCase()}`).silentPayments[0], SP);
});

test("a Lightning parameter is noted and then ignored", () => {
  const row = parseRecipientLine(`bitcoin:?sp=${SP}&lightning=lnbc1ignored`);
  assert.equal(row[0].address, SP);
  assert.equal(row[0].lightning, true);
  assert.equal(parseRecipientLines(`bitcoin:?sp=${SP}&lno=lno1x`).lightning, true);
});

test("the URI amount parses to exact satoshis or is rejected outright (issue #326)", () => {
  const amountOf = (uri) => parseRecipientLine(uri)[0];
  assert.equal(amountOf(`bitcoin:?sp=${SP}&amount=0.01`).amountSats, "1000000");
  assert.equal(amountOf(`bitcoin:?sp=${SP}&amount=21000000`).amountSats, "2100000000000000");
  assert.equal(amountOf(`bitcoin:?sp=${SP}&amount=0.00000001`).amountSats, "1");
  assert.equal(amountOf(`bitcoin:?sp=${SP}&amount=1.0`).amount, "1.0"); // raw kept for display
  assert.equal(parseBitcoinUri(`${URI}&amount=0.01`).amountSats, "1000000");
  // Duplicates, negatives, exponents, non-numeric, over-limit, sub-satoshi.
  assert.throws(() => parseBitcoinUri(`bitcoin:?sp=${SP}&amount=1&amount=2`), /at most one amount/);
  for (const bad of ["-1", "1e-3", "abc", "", "0.000000001", "21000000.00000001", "21000001", "0.1.2", "1,5"]) {
    assert.throws(() => parseBitcoinUri(`bitcoin:?sp=${SP}&amount=${bad}`), /amount/, bad || "(empty)");
  }
});

test("a payment name is not resolved", () => {
  assert.throws(
    () => parseRecipientLine("steve@silentpayments.net"),
    /does not resolve DNS/,
  );
  assert.throws(
    () => parseRecipientLine("you@example.com"),
    /does not resolve DNS/,
  );
});

test("BIP-353 lookup names stay on the user's domain", () => {
  // matt@mattcorallo.com → matt.user._bitcoin-payment.mattcorallo.com (BIP-353).
  assert.deepEqual(bip353Lookup("you@example.com"), {
    name: "you@example.com",
    lookup: "you.user._bitcoin-payment.example.com",
  });
  assert.deepEqual(bip353Lookup("₿You@Example.COM"), {
    name: "You@Example.COM",
    lookup: "you.user._bitcoin-payment.example.com",
  });
  assert.equal(bip353Lookup(""), null);
  assert.throws(() => bip353Lookup("Example.COM"), /needs a user part/);
  assert.throws(() => bip353Lookup("not a name"), /cannot contain spaces/);
  assert.throws(() => bip353Lookup(URI), /URI, not a payment name/);
});

test("the module never talks to the network, browser storage, or a CSPRNG", () => {
  const src = read("src/js/bip321.js");
  assert.doesNotMatch(src, /\bfetch\s*\(/);
  assert.doesNotMatch(src, /\bWebSocket\b/);
  assert.doesNotMatch(src, /\blocalStorage\b/);
  assert.doesNotMatch(src, /\bsessionStorage\b/);
  assert.doesNotMatch(src, /\bindexedDB\b/);
  assert.doesNotMatch(src, /\bgetRandomValues\b/);
  assert.doesNotMatch(src, /\bMath\.random\b/);
});

test("the Silent Payments tab prints the URI and accepts it on send", () => {
  const app = read("src/js/app.js");
  const shell = read("src/shell.html");
  assert.match(app, /from "\.\/bip321\.js"/);
  assert.match(app, /encodeBitcoinUri/);
  assert.match(app, /parseRecipientLines/);
  assert.match(app, /"sp-bip321-uri"/);
  assert.match(app, /"sp-bip353-txt"/);
  assert.match(app, /does not resolve DNS/);
  assert.match(shell, /id="sp-payname"/);
  assert.match(shell, /bitcoin:\?sp=/);
});

test("a req- name with direction or control characters is refused in printable ASCII", () => {
  // %E2%80%AE is U+202E RIGHT-TO-LEFT OVERRIDE, percent-encoded.
  let message = "";
  try {
    parseBitcoinUri("bitcoin:?req-%E2%80%AEabc=1");
  } catch (err) {
    message = err.message;
  }
  assert.match(message, /^[\x20-\x7E]*$/);
  assert.ok(message.startsWith("Unsupported required URI parameter: req-"));
});

test("a very long req- name is cut short in the error line", () => {
  let message = "";
  try {
    parseBitcoinUri(`bitcoin:?req-${"a".repeat(296)}=1`);
  } catch (err) {
    message = err.message;
  }
  assert.ok(message.length > 0 && message.length <= 90, `unexpected length ${message.length}`);
  assert.ok(message.endsWith("...."), `expected the cut marker and full stop: ${message}`);
});

test("a pasted non-address is shown in the error line as printable ASCII only", () => {
  for (const line of ["\u{202E}evil\u{0007}text-that-is-not-an-address", "\u{1F600}".repeat(20)]) {
    let message = "";
    try {
      parseRecipientLine(line);
    } catch (err) {
      message = err.message;
    }
    assert.match(message, /^[\x20-\x7E]*$/);
    assert.ok(message.startsWith("Not a silent payment address: "));
  }
});

test("no export throws a message carrying non-ASCII pasted text", () => {
  const ascii = /^[\x20-\x7E]*$/;
  const attempts = [
    () => parseBitcoinUri("bitcoin:?req-%E2%80%AEabc=1"),
    () => parseBitcoinUri(`bitcoin:?req-${"a".repeat(296)}=1`),
    () => parseRecipientLine("\u{202E}evil\u{0007}text-that-is-not-an-address"),
    () => parseRecipientLine("\u{1F600}".repeat(20)),
  ];
  for (const mark of ["\u{202E}", "\u{2066}", "\u{0007}", "\u{0000}", "\n", "\u{1F600}"]) {
    const enc = encodeURIComponent(mark);
    attempts.push(
      () => parseBitcoinUri(`bitcoin:?req-${enc}x=1`),
      () => parseBitcoinUri(`bitcoin:?sp=${enc}`),
      () => parseBitcoinUri(`bitcoin:${enc}?sp=${SP}`),
      () => parseRecipientLine(`${mark}not-an-address`),
      () => parseRecipientLines(`${mark}not-an-address`),
    );
  }
  for (const attempt of attempts) {
    try {
      attempt();
    } catch (err) {
      assert.match(err.message, ascii, `non-ASCII error message: ${JSON.stringify(err.message)}`);
    }
  }
});

test("control: refusal sentences keep their wording for ordinary input", () => {
  assert.throws(
    () => parseBitcoinUri("bitcoin:?req-pop=https://example.com"),
    /Unsupported required URI parameter: req-pop\./,
  );
  let message = "";
  try {
    parseRecipientLine("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4");
  } catch (err) {
    message = err.message;
  }
  assert.equal(message, "Not a silent payment address: bc1qw508d6qejxtdg4y5r3za...");
});

test("a hybrid URI's fallback address is filtered to printable ASCII like the error lines", () => {
  const hybrid = `bitcoin:bc1q\u{202E}evil\u{0007}text?sp=${SP}`;
  const [recipient] = parseRecipientLine(hybrid);
  assert.match(recipient.fallbackAddress, /^[\x20-\x7E]*$/);
  assert.ok(!recipient.fallbackAddress.includes("\u{202E}"));
  assert.ok(!recipient.fallbackAddress.includes("\u{0007}"));
});

test("a hybrid URI's overlong fallback address is cut to length", () => {
  const hybrid = `bitcoin:${"a".repeat(300)}?sp=${SP}`;
  const [recipient] = parseRecipientLine(hybrid);
  assert.ok(recipient.fallbackAddress.length <= 93, `unexpected length ${recipient.fallbackAddress.length}`);
  assert.ok(recipient.fallbackAddress.endsWith("..."));
});

test("parseRecipientLines passes the filtered fallback address through", () => {
  const hybrid = `bitcoin:bc1q\u{202E}evil\u{0007}text?sp=${SP}`;
  const { recipients } = parseRecipientLines(hybrid);
  assert.equal(recipients.length, 1);
  assert.match(recipients[0].fallbackAddress, /^[\x20-\x7E]*$/);
  assert.ok(!recipients[0].fallbackAddress.includes("\u{202E}"));
  assert.ok(!recipients[0].fallbackAddress.includes("\u{0007}"));
});
