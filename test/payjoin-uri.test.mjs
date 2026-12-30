import test from "node:test";
import assert from "node:assert/strict";

import { decodePayjoinUri } from "../src/js/payjoin-uri.js";
import { secp256k1Ready } from "../src/js/secp256k1.js";

await secp256k1Ready;

// BIP 77's own example URI. Expected values are decoded by hand from the
// BIP's bech32-no-checksum rules (HRP + right-most '1' + 5-bit words, no
// checksum), not by running the code under test.
const BIP77_EXAMPLE =
  "bitcoin:tb1q6q6de88mj8qkg0q5lupmpfexwnqjsr4d2gvx2p?amount=0.00666666&pjos=0&pj=HTTPS://PAYJO.IN/TXJCGKTKXLUUZ%23EX1WKV8CEC-OH1QYPM59NK2LXXS4890SUAXXYT25Z2VAPHP0X7YEYCJXGWAG6UG9ZU6NQ-RK1Q0DJS3VVDXWQQTLQ8022QGXSX7ML9PHZ6EDSF6AKEWQG758JPS2EV";

const BIP77_PLUS =
  "bitcoin:tb1q6q6de88mj8qkg0q5lupmpfexwnqjsr4d2gvx2p?amount=0.00666666&pjos=0&pj=HTTPS://PAYJO.IN/TXJCGKTKXLUUZ%23EX1WKV8CEC+OH1QYPM59NK2LXXS4890SUAXXYT25Z2VAPHP0X7YEYCJXGWAG6UG9ZU6NQ+RK1Q0DJS3VVDXWQQTLQ8022QGXSX7ML9PHZ6EDSF6AKEWQG758JPS2EV";

const EXPECTED = {
  address: "tb1q6q6de88mj8qkg0q5lupmpfexwnqjsr4d2gvx2p",
  network: "testnet",
  amount: "666666",
  pjos: "0",
  directory: { origin: "https://payjo.in", host: "payjo.in" },
  shortId: "TXJCGKTKXLUUZ",
  expiresAt: 1736218741,
  ohttp: {
    keyId: 1,
    publicKeyHex: "03ba167657cc6854e57c39d3188b5504a674370bcde264989190eea35c4145cd4c",
  },
  receiverKeyHex: "03db28458c699c002fe03bd4a020d037b7f286e2d65b04ebb6cb808f50f20c1596",
};

test("BIP 77 example URI decodes to the spec's values", () => {
  const decoded = decodePayjoinUri(BIP77_EXAMPLE, 1736218740);
  assert.equal(decoded.kind, "v2");
  assert.equal(decoded.address, EXPECTED.address);
  assert.equal(decoded.network, EXPECTED.network);
  assert.equal(decoded.amount, EXPECTED.amount);
  assert.equal(decoded.pjos, EXPECTED.pjos);
  assert.deepEqual(decoded.directory, EXPECTED.directory);
  assert.equal(decoded.shortId, EXPECTED.shortId);
  assert.equal(decoded.expiresAt, EXPECTED.expiresAt);
  assert.deepEqual(decoded.ohttp, EXPECTED.ohttp);
  assert.equal(decoded.receiverKeyHex, EXPECTED.receiverKeyHex);
  assert.deepEqual(decoded.warnings, []);
});

test("the legacy + separator decodes identically and is flagged", () => {
  const decoded = decodePayjoinUri(BIP77_PLUS, 1736218740);
  assert.equal(decoded.kind, "v2");
  assert.equal(decoded.address, EXPECTED.address);
  assert.equal(decoded.network, EXPECTED.network);
  assert.equal(decoded.amount, EXPECTED.amount);
  assert.equal(decoded.pjos, EXPECTED.pjos);
  assert.deepEqual(decoded.directory, EXPECTED.directory);
  assert.equal(decoded.shortId, EXPECTED.shortId);
  assert.equal(decoded.expiresAt, EXPECTED.expiresAt);
  assert.deepEqual(decoded.ohttp, EXPECTED.ohttp);
  assert.equal(decoded.receiverKeyHex, EXPECTED.receiverKeyHex);
  assert.ok(decoded.warnings.includes("plus-separator-legacy"));
});

test("expired vs not expired is decided by the caller-supplied now", () => {
  assert.ok(!decodePayjoinUri(BIP77_EXAMPLE, 1736218740).warnings.includes("expired"));
  assert.ok(!decodePayjoinUri(BIP77_EXAMPLE, 1736218741).warnings.includes("expired"));
  assert.ok(decodePayjoinUri(BIP77_EXAMPLE, 1736218742).warnings.includes("expired"));
});

test("wrong parameter order is refused for the - separator", () => {
  const wrongOrder = BIP77_EXAMPLE.replace(
    "EX1WKV8CEC-OH1QYPM59NK2LXXS4890SUAXXYT25Z2VAPHP0X7YEYCJXGWAG6UG9ZU6NQ",
    "OH1QYPM59NK2LXXS4890SUAXXYT25Z2VAPHP0X7YEYCJXGWAG6UG9ZU6NQ-EX1WKV8CEC"
  );
  assert.throws(() => decodePayjoinUri(wrongOrder, 1736218740));
});

test("duplicate fragment parameters are refused", () => {
  const duplicate = BIP77_EXAMPLE.replace("EX1WKV8CEC-OH1", "EX1WKV8CEC-EX1WKV8CEC-OH1");
  assert.throws(() => decodePayjoinUri(duplicate, 1736218740));
});

test("a missing RK parameter is refused", () => {
  const missingRk = BIP77_EXAMPLE.replace(
    "-RK1Q0DJS3VVDXWQQTLQ8022QGXSX7ML9PHZ6EDSF6AKEWQG758JPS2EV",
    ""
  );
  assert.throws(() => decodePayjoinUri(missingRk, 1736218740));
});

test("an RK value that is not a compressed secp256k1 point is refused", () => {
  // 0x02 followed by 32 zero bytes: x = 0, x^3 + 7 = 7, and 7 is not a
  // quadratic residue mod secp256k1's p, so this is off-curve.
  const badRk = BIP77_EXAMPLE.replace(
    "RK1Q0DJS3VVDXWQQTLQ8022QGXSX7ML9PHZ6EDSF6AKEWQG758JPS2EV",
    "RK1QG" + "Q".repeat(51)
  );
  assert.throws(() => decodePayjoinUri(badRk, 1736218740));
});

test("a Short ID with a nonzero padding bit is refused", () => {
  const badPadding = BIP77_EXAMPLE.replace("TXJCGKTKXLUUZ", "TXJCGKTKXLUUP");
  assert.throws(() => decodePayjoinUri(badPadding, 1736218740));
});

test("a truncated EX value is refused", () => {
  const truncated = BIP77_EXAMPLE.replace("EX1WKV8CEC", "EX1WKV8CE");
  assert.throws(() => decodePayjoinUri(truncated, 1736218740));
});

test("a non-bech32 character in the fragment is refused", () => {
  const nonBech32 = BIP77_EXAMPLE.replace("EX1WKV8CEC", "EX1WKV8BEC");
  assert.throws(() => decodePayjoinUri(nonBech32, 1736218740));
});

test("a lowercase fragment is refused", () => {
  const lowercase = BIP77_EXAMPLE.replace("EX1WKV8CEC", "ex1wkv8cec");
  assert.throws(() => decodePayjoinUri(lowercase, 1736218740));
});

test("a v1 URI reports the endpoint and the direct-post warning", () => {
  const decoded = decodePayjoinUri(
    "bitcoin:12c6DSiU4Rq3P4ZxziKxzrL5LmMBrzjrJX?amount=1&pj=https://example.com/payjoin",
    1736218740
  );
  assert.equal(decoded.kind, "v1");
  assert.equal(decoded.address, "12c6DSiU4Rq3P4ZxziKxzrL5LmMBrzjrJX");
  assert.equal(decoded.network, "mainnet");
  assert.equal(decoded.amount, "100000000");
  assert.equal(decoded.endpoint, "https://example.com/payjoin");
  assert.deepEqual(decoded.warnings, ["v1-direct-endpoint"]);
});

test("a v1 http endpoint is refused unless it is a .onion", () => {
  assert.throws(
    () => decodePayjoinUri("bitcoin:12c6DSiU4Rq3P4ZxziKxzrL5LmMBrzjrJX?pj=http://example.com")
  );
  const onion = decodePayjoinUri(
    "bitcoin:12c6DSiU4Rq3P4ZxziKxzrL5LmMBrzjrJX?pj=http://example.onion/payjoin",
    1736218740
  );
  assert.equal(onion.kind, "v1");
});

test("a v2 mailbox URL must be https or http on .onion", () => {
  const plainHttp = BIP77_EXAMPLE.replace("HTTPS://PAYJO.IN", "HTTP://PAYJO.IN");
  assert.throws(() => decodePayjoinUri(plainHttp, 1736218740));
  const onion = BIP77_EXAMPLE.replace("HTTPS://PAYJO.IN", "HTTP://PAYJO.IN.onion");
  assert.equal(decodePayjoinUri(onion, 1736218740).kind, "v2");
});

test("a URI without pj is not a payjoin request", () => {
  assert.deepEqual(
    decodePayjoinUri("bitcoin:12c6DSiU4Rq3P4ZxziKxzrL5LmMBrzjrJX?amount=1"),
    { kind: "none" }
  );
});

test("duplicate pj and bad pjos are refused", () => {
  assert.throws(
    () => decodePayjoinUri("bitcoin:12c6DSiU4Rq3P4ZxziKxzrL5LmMBrzjrJX?pj=https://a&pj=https://b")
  );
  assert.throws(
    () => decodePayjoinUri("bitcoin:12c6DSiU4Rq3P4ZxziKxzrL5LmMBrzjrJX?pjos=2&pj=https://a")
  );
});

test("v1 endpoint is reported as the WHATWG-normalized URL", () => {
  const decoded = decodePayjoinUri(
    "bitcoin:12c6DSiU4Rq3P4ZxziKxzrL5LmMBrzjrJX?pj=HTTPS://EXAMPLE.COM:443/payjoin",
    1736218740
  );
  assert.equal(decoded.endpoint, "https://example.com/payjoin");
});

test("v1 endpoint with userinfo is refused", () => {
  assert.throws(() =>
    decodePayjoinUri(
      "bitcoin:12c6DSiU4Rq3P4ZxziKxzrL5LmMBrzjrJX?pj=https://user:pass@example.com/payjoin"
    )
  );
});

test("a non-empty address must decode as a Bitcoin address", () => {
  assert.throws(() =>
    decodePayjoinUri("bitcoin:notanaddress?pj=https://example.com/payjoin")
  );
});

test("a v2 mailbox URL with a query string is refused", () => {
  const withQuery = BIP77_EXAMPLE.replace("TXJCGKTKXLUUZ%23", "TXJCGKTKXLUUZ%3Fx=1%23");
  assert.throws(() => decodePayjoinUri(withQuery, 1736218740));
});

test("a v2 mailbox URL with userinfo is refused", () => {
  const withUserinfo = BIP77_EXAMPLE.replace("HTTPS://PAYJO.IN", "HTTPS://user@PAYJO.IN");
  assert.throws(() => decodePayjoinUri(withUserinfo, 1736218740));
});

test("a v2 mailbox URL with a second fragment separator is refused", () => {
  const withHash = BIP77_EXAMPLE.replace("%23EX1WKV8CEC", "%23EX1WKV8CEC%23extra");
  assert.throws(() => decodePayjoinUri(withHash, 1736218740));
});

test("a v2 mailbox URL with a non-default port keeps it in the origin", () => {
  const withPort = BIP77_EXAMPLE.replace("PAYJO.IN", "PAYJO.IN:8443");
  const decoded = decodePayjoinUri(withPort, 1736218740);
  assert.equal(decoded.directory.origin, "https://payjo.in:8443");
});

test("a malformed amount is refused", () => {
  const badAmount = BIP77_EXAMPLE.replace("amount=0.00666666", "amount=0.006666666");
  assert.throws(() => decodePayjoinUri(badAmount, 1736218740));
});

const V1_EXAMPLE =
  "bitcoin:12c6DSiU4Rq3P4ZxziKxzrL5LmMBrzjrJX?amount=1&pj=https://example.com/payjoin";

test("unknown req- parameters are refused for v1 and v2 requests", () => {
  for (const uri of [V1_EXAMPLE, BIP77_EXAMPLE]) {
    assert.throws(
      () => decodePayjoinUri(`${uri}&req-foo=1`, 1736218740),
      /req-foo/
    );
  }
});

test("required parameter names are matched without regard to letter case", () => {
  assert.throws(
    () => decodePayjoinUri(`${V1_EXAMPLE}&REQ-Foo=1`, 1736218740),
    /req-foo/
  );
});

test("a required parameter is refused even without pj", () => {
  assert.throws(
    () => decodePayjoinUri(
      "bitcoin:12c6DSiU4Rq3P4ZxziKxzrL5LmMBrzjrJX?amount=0.01&req-foo=1",
      1736218740
    ),
    /req-foo/
  );
});

test("a required parameter name is sanitized before it is shown", () => {
  assert.throws(
    () => decodePayjoinUri(`${V1_EXAMPLE}&req-%E2%80%AE%0A%3Cb=1`, 1736218740),
    (error) => {
      for (const char of error.message) {
        const codePoint = char.codePointAt(0);
        assert.ok(codePoint >= 0x20 && codePoint <= 0x7e);
      }
      assert.equal(error.message.includes("<"), false);
      return true;
    }
  );
});

test("a long required parameter name is bounded in the error", () => {
  const name = `req-${"a".repeat(196)}`;
  assert.throws(
    () => decodePayjoinUri(`${V1_EXAMPLE}&${name}=1`, 1736218740),
    (error) => {
      assert.ok(error.message.length < 140);
      return true;
    }
  );
});

test("names and values that merely contain req- are still decoded", () => {
  for (const uri of [V1_EXAMPLE, BIP77_EXAMPLE]) {
    const expected = decodePayjoinUri(uri, 1736218740);
    assert.deepEqual(
      decodePayjoinUri(`${uri}&xreq-foo=1`, 1736218740),
      expected
    );
    assert.deepEqual(
      decodePayjoinUri(`${uri}&label=req-foo`, 1736218740),
      expected
    );
  }
});

test("invalid pj fragment characters are named by code point", () => {
  const cases = [
    ["%E2%80%AE", "U+202E"],
    ["%0A", "U+000A"],
    ["%F0%9F%98%80", "U+1F600"],
  ];
  for (const [encoded, codePoint] of cases) {
    const uri = BIP77_EXAMPLE.replace(
      "EX1WKV8CEC",
      `EX1WKV8CEC${encoded}`
    );
    assert.throws(
      () => decodePayjoinUri(uri, 1736218740),
      (error) => {
        assert.match(error.message, /^[\x20-\x7E]*$/);
        assert.ok(error.message.endsWith(codePoint));
        return true;
      }
    );
  }
});

test("payjoin URI errors contain printable ASCII only", () => {
  const hostileInputs = [
    "%E2%80%AE",
    "%0A",
    "%F0%9F%98%80",
    "a",
    "%20",
    "%00",
    "%E2%81%A6",
  ];
  for (const encoded of hostileInputs) {
    const uris = [
      BIP77_EXAMPLE.replace("EX1WKV8CEC", `EX1WKV8CEC${encoded}`),
      `${V1_EXAMPLE}&req-${encoded}=1`,
      `bitcoin:${decodeURIComponent(encoded)}?pj=https://example.com/payjoin`,
    ];
    for (const uri of uris) {
      assert.throws(
        () => decodePayjoinUri(uri, 1736218740),
        (error) => {
          assert.match(error.message, /^[\x20-\x7E]*$/, encoded);
          return true;
        },
        encoded,
      );
    }
  }
});
