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

const EX = "EX1WKV8CEC";
const OH = "OH1QYPM59NK2LXXS4890SUAXXYT25Z2VAPHP0X7YEYCJXGWAG6UG9ZU6NQ";
const RK = "RK1Q0DJS3VVDXWQQTLQ8022QGXSX7ML9PHZ6EDSF6AKEWQG758JPS2EV";

// BIP 77 uses bech32 data words without a checksum.
function nochecksum(bytes) {
  const charset = "QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L";
  let acc = 0;
  let bits = 0;
  let result = "";
  for (const byte of bytes) {
    acc = (acc << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      result += charset[(acc >>> bits) & 31];
    }
  }
  if (bits > 0) result += charset[(acc << (5 - bits)) & 31];
  return result;
}

function fragmentUri(parts, separator = "-") {
  const fragmentStart = BIP77_EXAMPLE.indexOf("%23") + 3;
  return BIP77_EXAMPLE.slice(0, fragmentStart) + parts.join(separator);
}

test("only EX, OH and RK stand in the fragment, each once", () => {
  const unknownCases = [
    ["only the known parameters", [EX, OH, RK], false],
    ["unknown parameter after the known parameters", [EX, OH, RK, "ZZ1Q"], true],
    ["unknown parameter before the known parameters", ["AA1Q", EX, OH, RK], true],
  ];
  for (const [label, parts, refused] of unknownCases) {
    const decode = () => decodePayjoinUri(fragmentUri(parts), 1736218740);
    if (refused) {
      assert.throws(decode, label);
    } else {
      assert.equal(decode().kind, "v2", label);
    }
  }

  // The legacy plus separator permits every parameter order.
  const plusOrders = [
    ["EX OH RK", [EX, OH, RK]],
    ["EX RK OH", [EX, RK, OH]],
    ["OH EX RK", [OH, EX, RK]],
    ["OH RK EX", [OH, RK, EX]],
    ["RK EX OH", [RK, EX, OH]],
    ["RK OH EX", [RK, OH, EX]],
  ];
  for (const [label, parts] of plusOrders) {
    const decoded = decodePayjoinUri(fragmentUri(parts, "+"), 1736218740);
    assert.equal(decoded.expiresAt, EXPECTED.expiresAt, label);
    assert.deepEqual(decoded.ohttp, EXPECTED.ohttp, label);
    assert.equal(decoded.receiverKeyHex, EXPECTED.receiverKeyHex, label);
    assert.deepEqual(decoded.warnings, ["plus-separator-legacy"], label);
  }

  const anotherEx = "EX1" + nochecksum([0x01, 0x02, 0x03, 0x04]);
  const duplicateCases = [
    ["no duplicate", [EX, OH, RK], false],
    ["a second EX", [EX, OH, RK, EX], true],
    ["a second OH", [EX, OH, RK, OH], true],
    ["a second RK", [EX, OH, RK, RK], true],
    ["a different second EX", [EX, OH, RK, anotherEx], true],
  ];
  for (const [label, parts, refused] of duplicateCases) {
    const decode = () => decodePayjoinUri(fragmentUri(parts, "+"), 1736218740);
    if (refused) {
      assert.throws(decode, label);
    } else {
      assert.equal(decode().kind, "v2", label);
    }
  }

  // Dash-separated parameters must be in EX, OH, RK order.
  const dashOrders = [
    ["EX OH RK", [EX, OH, RK], false],
    ["EX RK OH", [EX, RK, OH], true],
    ["OH EX RK", [OH, EX, RK], true],
    ["OH RK EX", [OH, RK, EX], true],
    ["RK EX OH", [RK, EX, OH], true],
    ["RK OH EX", [RK, OH, EX], true],
  ];
  for (const [label, parts, refused] of dashOrders) {
    const decode = () => decodePayjoinUri(fragmentUri(parts), 1736218740);
    if (refused) {
      assert.throws(decode, label);
    } else {
      assert.equal(decode().kind, "v2", label);
    }
  }
});

test("spare bits at the end of a fragment value are zero", () => {
  // Unused bits in the final data word must be zero.
  const cases = [
    ["valid padding", fragmentUri([EX, OH, RK]), false],
    ...["E", "6", "M", "U", "A", "7", "L"].map((ending) => [
      `EX ends in ${ending}`,
      fragmentUri([EX.slice(0, -1) + ending, OH, RK]),
      true,
    ]),
    ...["P", "Z", "Y"].map((ending) => [
      `OH ends in ${ending}`,
      fragmentUri([EX, OH.slice(0, -1) + ending, RK]),
      true,
    ]),
    ["RK ends in D", fragmentUri([EX, OH, RK.slice(0, -1) + "D"]), true],
    ["RK has an extra data word", fragmentUri([EX, OH, RK + "Q"]), true],
  ];
  for (const [label, uri, refused] of cases) {
    const decode = () => decodePayjoinUri(uri, 1736218740);
    if (refused) {
      assert.throws(decode, label);
    } else {
      assert.equal(decode().kind, "v2", label);
    }
  }
});

test("EX, OH and RK have exactly their lengths", () => {
  const exBytes = [0x75, 0x98, 0x7c, 0x67];
  assert.equal("EX1" + nochecksum(exBytes), EX);

  const exCases = [
    ["four EX bytes", EX, false],
    ["zero EX bytes", "EX1", true],
    ["three EX bytes", "EX1" + nochecksum(exBytes.slice(0, 3)), true],
    ["five EX bytes", "EX1" + nochecksum([...exBytes, 0x00]), true],
    ["eight EX bytes", "EX1" + nochecksum([...exBytes, 0x00, 0x00, 0x00, 0x00]), true],
  ];
  for (const [label, ex, refused] of exCases) {
    const decode = () => decodePayjoinUri(fragmentUri([ex, OH, RK]), 1736218740);
    if (refused) {
      assert.throws(decode, label);
    } else {
      assert.equal(decode().expiresAt, EXPECTED.expiresAt, label);
    }
  }

  const compressedGeneratorHex =
    "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
  const uncompressedGeneratorHex =
    "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798" +
    "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8";
  const toBytes = (hex) => hex.match(/../g).map((byte) => Number.parseInt(byte, 16));
  const compressedGenerator = toBytes(compressedGeneratorHex);
  const uncompressedGenerator = toBytes(uncompressedGeneratorHex);
  const validOh = "OH1" + nochecksum([1, ...compressedGenerator]);
  const validRk = "RK1" + nochecksum(compressedGenerator);

  // A valid curve point must still use the required compressed encoding.
  const keyCases = [
    ["compressed generator point in OH and RK", [EX, validOh, validRk], false],
    [
      "uncompressed generator point in OH",
      [EX, "OH1" + nochecksum([1, ...uncompressedGenerator]), validRk],
      true,
    ],
    [
      "uncompressed generator point in RK",
      [EX, validOh, "RK1" + nochecksum(uncompressedGenerator)],
      true,
    ],
    [
      "OH key with an all-zero x coordinate",
      [EX, "OH1" + nochecksum([1, 0x02, ...Array(32).fill(0)]), validRk],
      true,
    ],
  ];
  for (const [label, parts, refused] of keyCases) {
    const decode = () => decodePayjoinUri(fragmentUri(parts), 1736218740);
    if (refused) {
      assert.throws(decode, label);
    } else {
      const decoded = decode();
      assert.equal(decoded.ohttp.keyId, 1, label);
      assert.equal(decoded.ohttp.publicKeyHex, compressedGeneratorHex, label);
      assert.equal(decoded.receiverKeyHex, compressedGeneratorHex, label);
    }
  }
});

test("EX is read as an unsigned little-endian number", () => {
  // EX is an unsigned little-endian 32-bit timestamp.
  const maximumEx = "EX1" + nochecksum([0xff, 0xff, 0xff, 0xff]);
  const cases = [
    ["BIP 77 example", EX, EXPECTED.expiresAt, []],
    [
      "bytes 01 02 03 04",
      "EX1" + nochecksum([0x01, 0x02, 0x03, 0x04]),
      67305985,
      ["expired"],
    ],
    ["four ff bytes", maximumEx, 4294967295, []],
    [
      "four zero bytes",
      "EX1" + nochecksum([0x00, 0x00, 0x00, 0x00]),
      0,
      ["expired"],
    ],
  ];
  for (const [label, ex, expiresAt, warnings] of cases) {
    const decoded = decodePayjoinUri(fragmentUri([ex, OH, RK]), 1736218740);
    assert.equal(decoded.expiresAt, expiresAt, label);
    assert.deepEqual(decoded.warnings, warnings, label);
  }

  const maximumWithoutTime = decodePayjoinUri(fragmentUri([maximumEx, OH, RK]));
  assert.equal(maximumWithoutTime.expiresAt, 4294967295);
  assert.deepEqual(maximumWithoutTime.warnings, []);

  const exampleWithoutTime = decodePayjoinUri(BIP77_EXAMPLE);
  assert.deepEqual(exampleWithoutTime.warnings, ["expired"]);
});

test("the mailbox address is a host and one Short ID", () => {
  const originalMailbox = "HTTPS://PAYJO.IN/TXJCGKTKXLUUZ";
  const withMailbox = (mailbox) => BIP77_EXAMPLE.replace(originalMailbox, mailbox);

  // The mailbox has no userinfo and its path is one Short ID segment.
  const cases = [
    ["valid mailbox", originalMailbox, false],
    [
      "two Short ID path segments",
      "HTTPS://PAYJO.IN/TXJCGKTKXLUUZ/TXJCGKTKXLUUZ",
      true,
    ],
    ["a 14-character Short ID", "HTTPS://PAYJO.IN/TXJCGKTKXLUUZQ", true],
    ["a lower-case Short ID", "HTTPS://PAYJO.IN/TXJCGkTKXLUUZ", true],
    ["a non-bech32 Short ID", "HTTPS://PAYJO.IN/TXJCGBTKXLUUZ", true],
    ["a user name", "HTTPS://user@PAYJO.IN/TXJCGKTKXLUUZ", true],
    ["a password", "HTTPS://:pass@PAYJO.IN/TXJCGKTKXLUUZ", true],
    ["FTP on an onion host", "FTP://PAYJO.ONION/TXJCGKTKXLUUZ", true],
    [
      "HTTP on a host merely containing .onion",
      "HTTP://PAYJO.ONION.EXAMPLE.COM/TXJCGKTKXLUUZ",
      true,
    ],
  ];
  for (const [label, mailbox, refused] of cases) {
    const decode = () => decodePayjoinUri(withMailbox(mailbox), 1736218740);
    if (refused) {
      assert.throws(decode, label);
    } else {
      const decoded = decode();
      assert.deepEqual(decoded.directory, EXPECTED.directory, label);
      assert.equal(decoded.shortId, EXPECTED.shortId, label);
    }
  }

  const onion = decodePayjoinUri(
    withMailbox("HTTP://PAYJO.ONION/TXJCGKTKXLUUZ"),
    1736218740
  );
  assert.deepEqual(onion.directory, {
    origin: "http://payjo.onion",
    host: "payjo.onion",
  });
  assert.equal(onion.shortId, EXPECTED.shortId);

  const trailingSlash = decodePayjoinUri(
    withMailbox("HTTPS://PAYJO.IN/TXJCGKTKXLUUZ/"),
    1736218740
  );
  assert.deepEqual(trailingSlash.directory, EXPECTED.directory);
  assert.equal(trailingSlash.shortId, EXPECTED.shortId);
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

const ADDRESS = "12c6DSiU4Rq3P4ZxziKxzrL5LmMBrzjrJX";
const ENDPOINT = "https://example.com/payjoin";
const NOW = 1736218740;
const V1_URI = `bitcoin:${ADDRESS}?pj=${ENDPOINT}`;
const V1_EXPECTED = {
  kind: "v1",
  address: ADDRESS,
  network: "mainnet",
  amount: null,
  pjos: null,
  endpoint: ENDPOINT,
  directory: { origin: "https://example.com", host: "example.com" },
  warnings: ["v1-direct-endpoint"],
};

function v1Uri(query) {
  return `bitcoin:${ADDRESS}?${query}`;
}

test("a # that is not percent-encoded is refused", () => {
  const cases = [
    { label: "valid v1 link", uri: V1_URI, valid: true },
    { label: "literal fragment after a v1 link", uri: `${V1_URI}#x` },
    { label: "empty literal fragment after a v1 link", uri: `${V1_URI}#` },
  ];
  for (const { label, uri, valid } of cases) {
    if (valid) {
      assert.equal(decodePayjoinUri(uri, NOW).kind, "v1", label);
    } else {
      assert.throws(() => decodePayjoinUri(uri, NOW), label);
    }
  }

  assert.equal(decodePayjoinUri(BIP77_EXAMPLE, NOW).kind, "v2");
  // Without the literal-fragment refusal, this would be shown as a direct v1 endpoint.
  assert.throws(
    () => decodePayjoinUri(BIP77_EXAMPLE.replace("%23", "#"), NOW),
    "literal # in the BIP 77 example"
  );
});

test("amount, pjos and pj stand at most once, and pjos is 0 or 1", () => {
  const accepted = [
    { label: "no pjos", query: `pj=${ENDPOINT}`, pjos: null, amount: null },
    { label: "pjos is zero", query: `pjos=0&pj=${ENDPOINT}`, pjos: "0", amount: null },
    { label: "pjos is one", query: `pjos=1&pj=${ENDPOINT}`, pjos: "1", amount: null },
    {
      label: "uppercase PJ and AMOUNT",
      query: `AMOUNT=1&PJ=${ENDPOINT}`,
      pjos: null,
      amount: "100000000",
    },
  ];
  for (const { label, query, pjos, amount } of accepted) {
    const decoded = decodePayjoinUri(v1Uri(query), NOW);
    assert.equal(decoded.kind, "v1", label);
    assert.equal(decoded.pjos, pjos, label);
    assert.equal(decoded.amount, amount, label);
    assert.equal(decoded.endpoint, ENDPOINT, label);
  }

  const refused = [
    {
      label: "valid amount, pjos and pj",
      query: `amount=1&pjos=1&pj=${ENDPOINT}`,
      valid: true,
    },
    {
      label: "two different amounts",
      query: `amount=1&amount=2&pjos=1&pj=${ENDPOINT}`,
    },
    {
      label: "the same amount twice",
      query: `amount=1&amount=1&pjos=1&pj=${ENDPOINT}`,
    },
    {
      label: "amount repeated as AMOUNT",
      query: `amount=1&AMOUNT=1&pjos=1&pj=${ENDPOINT}`,
    },
    {
      label: "pjos twice",
      query: `amount=1&pjos=1&pjos=1&pj=${ENDPOINT}`,
    },
    {
      label: "pj twice with the same value",
      query: `amount=1&pjos=1&pj=${ENDPOINT}&pj=${ENDPOINT}`,
    },
    { label: "pjos is two", query: `amount=1&pjos=2&pj=${ENDPOINT}` },
    { label: "pjos is empty", query: `amount=1&pjos=&pj=${ENDPOINT}` },
    { label: "pjos has no equals sign", query: `amount=1&pjos&pj=${ENDPOINT}` },
  ];
  for (const { label, query, valid } of refused) {
    const uri = v1Uri(query);
    if (valid) {
      const decoded = decodePayjoinUri(uri, NOW);
      assert.equal(decoded.kind, "v1", label);
      assert.equal(decoded.amount, "100000000", label);
      assert.equal(decoded.pjos, "1", label);
    } else {
      assert.throws(() => decodePayjoinUri(uri, NOW), label);
    }
  }
});

test("a v1 endpoint is https, or http on a .onion host, without a user name", () => {
  const cases = [
    {
      label: "valid https endpoint",
      endpoint: ENDPOINT,
      origin: "https://example.com",
      host: "example.com",
    },
    {
      label: "https with a port",
      endpoint: "https://example.com:8443/payjoin",
      origin: "https://example.com:8443",
      host: "example.com",
    },
    {
      label: "http on an onion host",
      endpoint: "http://example.onion/payjoin",
      origin: "http://example.onion",
      host: "example.onion",
    },
    {
      label: "a user name alone",
      endpoint: "https://name@example.com/payjoin",
      refused: true,
    },
    {
      label: "a password alone",
      endpoint: "https://:secret@example.com/payjoin",
      refused: true,
    },
    {
      label: "ftp on an onion host",
      endpoint: "ftp://example.onion/payjoin",
      refused: true,
    },
    {
      label: "onion text inside a non-onion host",
      endpoint: "http://example.onion.example.com/payjoin",
      refused: true,
    },
    {
      label: "http on a non-onion host",
      endpoint: "http://notonion/payjoin",
      refused: true,
    },
  ];
  for (const { label, endpoint, origin, host, refused } of cases) {
    const uri = v1Uri(`pj=${endpoint}`);
    if (refused) {
      assert.throws(() => decodePayjoinUri(uri, NOW), label);
      continue;
    }
    const decoded = decodePayjoinUri(uri, NOW);
    assert.equal(decoded.kind, "v1", label);
    assert.equal(decoded.endpoint, endpoint, label);
    assert.deepEqual(decoded.directory, { origin, host }, label);
  }
});

test("the address decides the network, and may be missing", () => {
  const cases = [
    {
      label: "regtest address",
      address: "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080",
      network: "regtest",
    },
    {
      label: "mainnet address",
      address: "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
      network: "mainnet",
    },
    {
      label: "testnet address",
      address: "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
      network: "testnet",
    },
    { label: "missing address", address: null, network: null },
  ];
  for (const { label, address, network } of cases) {
    const uri = `bitcoin:${address ?? ""}?pj=${ENDPOINT}`;
    const decoded = decodePayjoinUri(uri, NOW);
    assert.equal(decoded.kind, "v1", label);
    assert.equal(decoded.address, address, label);
    assert.equal(decoded.network, network, label);
  }
});

test("what surrounds a link, and links without a payjoin address", () => {
  const variants = [
    { label: "plain link", text: V1_URI },
    { label: "spaces and a newline around the link", text: ` \n${V1_URI}\n ` },
    { label: "double quotes", text: `"${V1_URI}"` },
    { label: "single quotes", text: `'${V1_URI}'` },
    { label: "uppercase scheme", text: `BITCOIN:${ADDRESS}?pj=${ENDPOINT}` },
    { label: "two slashes after the scheme", text: `bitcoin://${ADDRESS}?pj=${ENDPOINT}` },
  ];
  for (const { label, text } of variants) {
    assert.deepEqual(decodePayjoinUri(text, NOW), V1_EXPECTED, label);
  }

  const notBitcoin = [
    { label: "valid neighbour", text: V1_URI, valid: true },
    { label: "text in front", text: `pay ${V1_URI}` },
    { label: "empty input", text: "" },
    { label: "null input", text: null },
    { label: "undefined input", text: undefined },
    { label: "plain https link", text: ENDPOINT },
  ];
  for (const { label, text, valid } of notBitcoin) {
    if (valid) {
      assert.deepEqual(decodePayjoinUri(text, NOW), V1_EXPECTED, label);
    } else {
      assert.throws(() => decodePayjoinUri(text, NOW), label);
    }
  }

  const withoutPayjoin = [
    { label: "address alone", text: `bitcoin:${ADDRESS}` },
    { label: "address with an empty query", text: `bitcoin:${ADDRESS}?` },
    { label: "label without an equals sign", text: `bitcoin:${ADDRESS}?label` },
  ];
  for (const { label, text } of withoutPayjoin) {
    assert.deepEqual(decodePayjoinUri(text, NOW), { kind: "none" }, label);
  }

  const malformed = [
    { label: "valid neighbour", text: V1_URI, valid: true },
    {
      label: "broken percent-encoding in pj",
      text: v1Uri("pj=https://example.com/%ZZ"),
    },
    {
      label: "broken percent-encoding in a parameter name",
      text: v1Uri(`%ZZ=1&pj=${ENDPOINT}`),
    },
    { label: "pj without an equals sign", text: v1Uri("pj") },
  ];
  for (const { label, text, valid } of malformed) {
    if (valid) {
      assert.deepEqual(decodePayjoinUri(text, NOW), V1_EXPECTED, label);
    } else {
      assert.throws(() => decodePayjoinUri(text, NOW), label);
    }
  }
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
