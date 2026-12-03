import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  TEXT_SCAN_MAX_CHARS,
  classifyLightningText,
  classifySpText,
  classifyPaymentCodeText,
  classifyDescriptorText,
  classifyXpubText,
  classifyText,
  textHasPrivateMaterial,
  appendRecipient,
  createTextQrReader,
} from "../src/js/text-qr-payload.js";
import { hodlCborBstr, hodlUrEncodeMessage, watchOnlyQrPlan } from "../src/js/psbt-ur.js";

const BOLT11 = "lnbc1pvjluezsp5zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygspp5qqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqypqdpl2pkx2ctnv5sxxmmwwd5kgetjypeh2ursdae8g6twvus8g6rfwvs8qun0dfjkxaq9qrsgq357wnc5r2ueh7ck6q93dj32dlqnls087fxdwk8qakdyafkq3yap9us6v52vjjsrvywa6rt52cm9r9zqt8r2t7mlcwspyetp5h2tztugp9lfyql";
const OFFER = "lno1pqps7sjqpgtyzm3qv4uxzmtsd3jjqer9wd3hy6tsw35k7msjzfpy7nz5yqcnygrfdej82um5wf5k2uckyypwa3eyt44h6txtxquqh7lz5djge4afgfjn7k4rgrkuag0jsd5xvxg";
const SP = "sp1qqgste7k9hx0qftg6qmwlkqtwuy6cycyavzmzj85c6qdfhjdpdjtdgqjuexzk6murw56suy3e0rd2cgqvycxttddwsvgxe2usfpxumr70xc9pkqwv";
const SP2 = "sp1qqgrz6j0lcqnc04vxccydl0kpsj4frfje0ktmgcl2t346hkw30226xqupawdf48k8882j0strrvcmgg2kdawz53a54dd376ngdhak364hzcmynqtn";
const ADDRESS = "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2";
const BAD_CHECKSUM_ADDRESS = "175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W";
const ALICE = "PM8TJTLJbPRGxSbc8EJi42Wrr6QbNSaSSVJ5Y3E4pbCYiTHUskHg13935Ubb7q8tx9GVbh2UuRnBc3WSyJHhUrw8KhprKnn9eDznYGieTzFcwQRya4GA";
const BOB = "PM8TJS2JxQ5ztXUpBBRnpTbcUXbUHy2T1abfrb3KkAAtMEGNbey4oumH7Hc578WgQJhPjBxteQ5GHHToTYHE3A1w6p7tU6KSoFmWBVbFGjKPisZDbP97";
const XPUB = "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8";
const XPRV = "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi";
const WIF = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn";
const PHRASE = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const SPANISH = "ábaco ábaco ábaco ábaco ábaco ábaco ábaco ábaco ábaco ábaco ábaco abierto";
const JAPANESE = "あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あおぞら";
const TPUB = "tpubDCHZAX9rt6AMCqXFKo8DTQj3moR5fEozbLupqHq6GrA9s44DdnPSpuNv3fZPR8nAK7mGQFpdGSSF1Ky6Rqjb29JYzaDU998qiv99SWG1pAM";
const PUB = `pkh([420c9ea3/44h/1h/0h]${TPUB}/0/*)#789zdhaw`;
const SH = "sh(wpkh([420c9ea3/49h/1h/0h]tpubDDTTbFgNrTB1UiUHbejR8qpxwxtvwyK4xndVC96RTCfp8jxUT2af1j5QkrTECzV65YRSs5MG3nLu6VvbebxFhaaagieAwTeSmAoMpdjvRUX/0/*))#m7wuf0tf";
const PRIV = "pkh([420c9ea3/44h/1h/0h]tprv8fbX277cjiUgKNVTS9Td414wCmu9Vud623K3YmnnraMm2ZoT1PZreQm3sYtEsmzaz5KifqfkKEm2Q5e7e4wPpWYsbmEKXNzksR8RiJkmM8U/0/*)#jwsdcell";
const NUMS = "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0";
// BIP 77's example, independently pinned by test/payjoin-uri-view.test.mjs.
const BIP77_EXAMPLE = "bitcoin:tb1q6q6de88mj8qkg0q5lupmpfexwnqjsr4d2gvx2p?amount=0.00666666&pjos=0&pj=HTTPS://PAYJO.IN/TXJCGKTKXLUUZ%23EX1WKV8CEC-OH1QYPM59NK2LXXS4890SUAXXYT25Z2VAPHP0X7YEYCJXGWAG6UG9ZU6NQ-RK1Q0DJS3VVDXWQQTLQ8022QGXSX7ML9PHZ6EDSF6AKEWQG758JPS2EV";
const utf8 = (text) => new TextEncoder().encode(text);

const assertRefused = (result, status) => {
  assert.deepEqual(result, { status });
  assert.equal(Object.hasOwn(result, "text"), false);
};

test("lightning text keeps a BOLT11 invoice and a BOLT12 offer", () => {
  assert.deepEqual(classifyLightningText(BOLT11), { status: "ok", text: BOLT11 });
  assert.deepEqual(classifyLightningText(OFFER), { status: "ok", text: OFFER });
  const upper = BOLT11.toUpperCase();
  assert.deepEqual(classifyLightningText("LIGHTNING:" + upper), { status: "ok", text: upper });
  assert.deepEqual(classifyLightningText(`bitcoin:${ADDRESS}?amount=0.001&lightning=${BOLT11}`), { status: "ok", text: BOLT11 });
  assert.deepEqual(classifyLightningText(`BITCOIN:${ADDRESS}?amount=0.001&LIGHTNING=${BOLT11}`), { status: "ok", text: BOLT11 });
  assert.deepEqual(classifyLightningText(`bitcoin:?lno=${OFFER}`), { status: "ok", text: OFFER });
  assert.deepEqual(classifyLightningText(`bitcoin:?lightning=${BOLT11}`), { status: "ok", text: BOLT11 });
  for (const bad of [SP, `bitcoin:${ADDRESS}`, "lnurl1dp68gurn8ghj7um9wfmx", "you@example.com", BOLT11.slice(0, 20) + " " + BOLT11.slice(20), `bitcoin:?lightning=${BOLT11}&req-somethingnew=1`]) {
    assertRefused(classifyLightningText(bad), "wrong-kind");
  }
  assertRefused(classifyLightningText("lnbc" + "q".repeat(TEXT_SCAN_MAX_CHARS)), "too-large");
});

test("a scanned secret is refused for lightning, recipients and payment codes", () => {
  for (const classify of [classifyLightningText, classifySpText, classifyPaymentCodeText]) {
    for (const secret of [WIF, XPRV, PHRASE, SPANISH, JAPANESE]) assertRefused(classify(secret), "private-key");
  }
});

test("silent-payment text accepts an address or a BIP-321 URI", () => {
  assert.deepEqual(classifySpText(SP), { status: "ok", text: SP });
  const uri = `bitcoin:?sp=${SP}`;
  assert.deepEqual(classifySpText(uri), { status: "ok", text: uri });
  const upper = `BITCOIN:?SP=${SP.toUpperCase()}`;
  assert.deepEqual(classifySpText(upper), { status: "ok", text: upper });
  const mixed = SP.slice(0, 4) + SP.slice(4, 5).toUpperCase() + SP.slice(5);
  for (const bad of [`${SP} 2`, BOLT11, mixed, `bitcoin:?req-pop=x&sp=${SP}`, "you@example.com"]) {
    assertRefused(classifySpText(bad), "wrong-kind");
  }
});

test("appendRecipient adds one line and refuses the same address", () => {
  assert.deepEqual(appendRecipient("", SP), { status: "ok", value: SP });
  assert.deepEqual(appendRecipient(`${SP2}\n\n`, SP), { status: "ok", value: `${SP2}\n${SP}` });
  assert.deepEqual(appendRecipient(`bitcoin:?sp=${SP}`, SP), { status: "already-listed" });
  assert.deepEqual(appendRecipient(SP.toUpperCase(), SP), { status: "already-listed" });
  assert.deepEqual(appendRecipient(`${SP} 2`, SP), { status: "already-listed" });
});

test("payment codes accept Alice and Bob and refuse a bad code", () => {
  assert.deepEqual(classifyPaymentCodeText(ALICE), { status: "ok", text: ALICE });
  assert.deepEqual(classifyPaymentCodeText(BOB), { status: "ok", text: BOB });
  assertRefused(classifyPaymentCodeText(ALICE.slice(0, -1) + "B"), "wrong-kind");
  assertRefused(classifyPaymentCodeText(XPUB), "wrong-kind");
  assertRefused(classifyPaymentCodeText(ALICE.slice(0, 10) + " " + ALICE.slice(10)), "wrong-kind");
});

test("descriptor text accepts public descriptors and refuses a key", () => {
  const multi = `wsh(sortedmulti(2,[d34db33f/48h/0h/0h/2h]${XPUB}/0/*,[d34db33f/48h/0h/1h/2h]${XPUB}/0/*))`;
  const tr = `tr(${NUMS},sortedmulti_a(1,${XPUB}/0/*,${XPUB}/1/*))`;
  for (const text of [PUB, SH, multi, tr]) assert.deepEqual(classifyDescriptorText(text), { status: "ok", text });
  for (const secret of [PRIV, `wpkh(${WIF})`, `tr(${"11".repeat(32)})`]) assertRefused(classifyDescriptorText(secret), "private-key");
  for (const bad of [XPUB, `wsh(sortedmulti(2,${XPUB}/0/*)`, `${PUB}\n${SH}`, "cHNidP8BAA=="]) {
    assertRefused(classifyDescriptorText(bad), "wrong-kind");
  }
});

test("xpub text accepts one public key and refuses a private key or a second key", () => {
  const origin = `[d34db33f/48h/0h/0h/2h]${XPUB}`;
  const hardened = `[d34db33f/48'/0'/0'/2']${XPUB}`;
  for (const text of [XPUB, origin, `${origin}/0/*`, `[420c9ea3/44h/1h/0h]${TPUB}`, hardened, `${origin}/<0;1>/*`]) {
    assert.deepEqual(classifyXpubText(text), { status: "ok", text });
  }
  assertRefused(classifyXpubText(XPRV), "private-key");
  assertRefused(classifyXpubText(WIF), "private-key");
  const broken = `${XPUB.slice(0, -1)}9`;
  for (const bad of [`multi(1,${XPUB},${XPUB})`, `{"xpub":"${XPUB}"}`, ALICE, ADDRESS, `wpkh([d34db33f/84h/0h/0h]${XPUB}/0/*)`, broken]) {
    assertRefused(classifyXpubText(bad), "wrong-kind");
  }
});

test("address text accepts public addresses and returns only the address", () => {
  const segwit = "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu";
  const legacy = "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2";
  const scriptHash = "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy";
  const uri = "BITCOIN:BC1QCR8TE4KR609GCAWUTMRZA0J4XV80JY8Z306FYU?amount=1";
  const cases = [
    [segwit, segwit],
    [legacy, legacy],
    [`bitcoin://${legacy}`, legacy],
    [`BITCOIN://${segwit}`, segwit],
    [scriptHash, scriptHash],
    [uri, "BC1QCR8TE4KR609GCAWUTMRZA0J4XV80JY8Z306FYU"],
  ];
  for (const [text, expected] of cases) {
    assert.deepEqual(classifyText("address", text), { status: "ok", text: expected });
  }

  const withSpace = `${segwit.slice(0, 20)} ${segwit.slice(20)}`;
  const mixedCase = "bc1qCr8te4kr609gcawutmrza0j4xv80jy8z306fyu";
  for (const bad of [XPUB, BOLT11, withSpace, mixedCase, "hello", BAD_CHECKSUM_ADDRESS]) {
    assertRefused(classifyText("address", bad), "wrong-kind");
  }
  assertRefused(classifyText("address", WIF), "private-key");
  assertRefused(classifyText("address", `bitcoin:${WIF}`), "private-key");
});

test("address URI queries are screened and never copied to the address", () => {
  assert.deepEqual(classifyText("address", `bitcoin:${ADDRESS}?amount=1&message=hi`), { status: "ok", text: ADDRESS });

  // Sixteen bytes of entropy as hex are a compact SeedQR, not address data.
  const compact = "000102030405060708090a0b0c0d0e0f";
  assertRefused(classifyText("address", `bitcoin:${ADDRESS}?note=${compact}`), "private-key");
  assertRefused(classifyText("address", `bitcoin:${ADDRESS}?note=${WIF}`), "private-key");
  const encodedPhrase = encodeURIComponent(PHRASE);
  assertRefused(classifyText("address", `bitcoin:${ADDRESS}?note=${encodedPhrase}`), "private-key");
  assertRefused(classifyText("address", `bitcoin:${ADDRESS}?note=%`), "wrong-kind");

  assert.deepEqual(classifyText("address", ADDRESS), { status: "ok", text: ADDRESS });
});

test("address URI query screening treats plus as a form-encoded space", () => {
  const formPhrase = PHRASE.replace(/ /g, "+");
  assertRefused(classifyText("address", `bitcoin:${ADDRESS}?note=${formPhrase}`), "private-key");
  assert.deepEqual(classifyText("address", `bitcoin:${ADDRESS}?label=C%2B%2B+book`), { status: "ok", text: ADDRESS });
});

test("address URI queries refuse key and share pieces", () => {
  // Bitcoin Wiki mini-key example and BIP38 no-EC-multiply test vector.
  const mini = "S6c56bnXQiBjk9mqSYE7ykVQ7NzrRy";
  const encrypted = "6PRVWUbkzzsbcVac2qwfssoUJAN1Xhrg6bNk8J7Nzm5H7kxEbn2Nh2ZoGg";
  const codex32 = "ms10testsxxxxxxxxxxxxxxxxxxxxxxxxxx4nzvca9cmczlw";
  const share = "academic acid acne acquire acrobat activity actress adapt adequate adjust admit adorn adult advance advocate afraid again agency agree aide";
  for (const note of [encrypted, mini, codex32, share.replace(/ /g, "+"), encodeURIComponent(share)]) {
    assertRefused(classifyText("address", `bitcoin:${ADDRESS}?note=${note}`), "private-key");
  }
});

test("private material screening covers whole text and URI pieces", () => {
  const literalSpaceUri = `bitcoin:${ADDRESS}?note=${PHRASE}`;
  const plusPhrase = PHRASE.replace(/ /g, "+");
  const encodedPhrase = PHRASE.replace(/ /g, "%20");
  for (const secret of [literalSpaceUri, plusPhrase, encodedPhrase, `bitcoin:${WIF}`]) {
    assert.equal(textHasPrivateMaterial(secret), true);
  }
  for (const publicText of [
    ADDRESS,
    `bitcoin:${ADDRESS}?label=Coffee+shop&amount=0.001`,
    `bitcoin:${ADDRESS}?label=C%2B%2B+book`,
  ]) {
    assert.equal(textHasPrivateMaterial(publicText), false);
  }
});

test("twelve or more plain words in public URI labels and messages are refused by decision", () => {
  // Thirteen words exercise the long-phrase check without triggering the exact twelve-word seed check.
  const donate = "Please+donate+to+our+local+community+center+for+the+new+roof+repair+fund";
  for (const key of ["label", "message"]) {
    const uri = `bitcoin:${ADDRESS}?${key}=${donate}`;
    assert.equal(textHasPrivateMaterial(uri), true);
    assertRefused(classifyText("address", uri), "private-key");
  }
  assert.equal(textHasPrivateMaterial(`bitcoin:${ADDRESS}?note=${PHRASE.replace(/ /g, "+")}`), true);
});

test("a BIP-39 phrase plus one word is refused in plus and percent-encoded URI messages", () => {
  const message = `${PHRASE} word`;
  for (const separator of ["+", "%20"]) {
    const uri = `bitcoin:${ADDRESS}?message=${message.replace(/ /g, separator)}`;
    assertRefused(classifyText("address", uri), "private-key");
    assert.equal(textHasPrivateMaterial(uri), true);
  }
});

test("an eleven-word label is accepted but a twelve-word public message is refused by decision", () => {
  const elevenWords = "Please donate to our local community center for the new roof";
  const label = `bitcoin:${ADDRESS}?label=${elevenWords.replace(/ /g, "+")}`;
  assert.equal(textHasPrivateMaterial(label), false);
  assert.deepEqual(classifyText("address", label), { status: "ok", text: ADDRESS });

  const twelveWords = `${elevenWords} repair`;
  const message = `bitcoin:${ADDRESS}?message=${twelveWords.replace(/ /g, "+")}`;
  assert.equal(textHasPrivateMaterial(message), true);
  assertRefused(classifyText("address", message), "private-key");
});

test("private material screening continues past malformed URI escapes", () => {
  const plusPhrase = PHRASE.replace(/ /g, "+");
  const prefix = `bitcoin:${ADDRESS}?label=%ZZ&note=`;
  assert.equal(textHasPrivateMaterial(`${prefix}${plusPhrase}`), true);
  assert.equal(textHasPrivateMaterial(`${prefix}${WIF}`), true);
  assertRefused(classifyText("address", `${prefix}${WIF}`), "private-key");

  const publicUri = `bitcoin:${ADDRESS}?label=%ZZ`;
  assert.equal(textHasPrivateMaterial(publicUri), false);
  assertRefused(classifyText("address", publicUri), "wrong-kind");
});

test("private material screening checks text after a bitcoin scheme", () => {
  const plusPhrase = PHRASE.replace(/ /g, "+");
  const encodedPhrase = PHRASE.replace(/ /g, "%20");
  assert.equal(textHasPrivateMaterial(`bitcoin:${plusPhrase}`), true);
  assert.equal(textHasPrivateMaterial(`bitcoin:${encodedPhrase}`), true);
  assert.equal(textHasPrivateMaterial(`bitcoin:${plusPhrase}?label=Coffee`), true);
  assert.equal(textHasPrivateMaterial(`bitcoin:${encodedPhrase}?label=Coffee`), true);
});

test("private material screening recognizes SLIP-39 and Codex32 share shapes", () => {
  const twentyWords = "academic acid acne acquire acrobat activity actress adapt adequate adjust admit adorn adult advance advocate afraid again agency agree aide";
  const thirtyThreeWords = `${twentyWords} aircraft airline airport album alcohol alien alpha already alto always amateur amazing ambition`;
  const codex32 = "ms10testsxxxxxxxxxxxxxxxxxxxxxxxxxx4nzvca9cmczlw";
  const codex32Shares = [codex32, codex32.toUpperCase()];
  const otherTwentyWords = twentyWords.split(" ").reverse().join(" ");
  const joinedShares = `${twentyWords} ${otherTwentyWords}`;
  for (const secret of [
    twentyWords,
    thirtyThreeWords,
    // Two 20-word shares have 40 words, or 39 when their junction words merge.
    joinedShares,
    joinedShares.replace("aide aide", "aideaide"),
    // A 20-word and a 33-word share have 53 words when joined.
    `${twentyWords} ${thirtyThreeWords}`,
    // A 12-word phrase with one extra letter-word has 13 words.
    `${PHRASE} extra`,
    `bitcoin:${ADDRESS}?note=${twentyWords.replace(/ /g, "+")}`,
    codex32,
    codex32Shares.join(" "),
    codex32Shares.join("\n"),
    `${twentyWords}\n${otherTwentyWords}`,
  ]) {
    assert.equal(textHasPrivateMaterial(secret), true);
  }
  for (const publicText of [
    ADDRESS,
    `bitcoin:${ADDRESS}?label=Coffee`,
    `bitcoin:${ADDRESS}?label=Coffee+shop`,
    `${ADDRESS}\n3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy`,
    PHRASE.split(" ").slice(0, 11).join(" "),
    PHRASE.replace("about", "about1"),
    "123456789012345678901",
    `ms1${"0".repeat(10)}`,
  ]) {
    assert.equal(textHasPrivateMaterial(publicText), false);
  }
});

test("private material screening recognizes mini and BIP38 key tokens", () => {
  // Bitcoin Wiki mini-key example and BIP38 no-EC-multiply test vector.
  const mini = "S6c56bnXQiBjk9mqSYE7ykVQ7NzrRy";
  const encrypted = "6PRVWUbkzzsbcVac2qwfssoUJAN1Xhrg6bNk8J7Nzm5H7kxEbn2Nh2ZoGg";
  for (const secret of [
    mini,
    encrypted,
    `bitcoin:${mini}`,
    `bitcoin:${ADDRESS}?note=${encrypted}`,
    `bitcoin:${mini}?label=Coffee`,
    `bitcoin:${encrypted}?x=1`,
    `BITCOIN:${mini}?label=Coffee`,
    `bitcoin:${mini}#frag`,
    `bitcoin://${mini}?label=Coffee`,
    `bitcoin://${encrypted}?x=1`,
    `BITCOIN://${mini}`,
    `bitcoin://${WIF}?label=x`,
  ]) {
    assert.equal(textHasPrivateMaterial(secret), true);
  }
  for (const publicText of [
    ADDRESS,
    `bitcoin:${ADDRESS}?label=Coffee`,
    `bitcoin:${ADDRESS}?label=%ZZ`,
    "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy",
    "mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn",
    `bitcoin://${ADDRESS}?label=Coffee`,
    `bitcoin:${ADDRESS}`,
  ]) {
    assert.equal(textHasPrivateMaterial(publicText), false);
  }
});

test("address text refuses encrypted and mini private keys", () => {
  // BIP38 no-EC-multiply test vector and the Bitcoin Wiki mini-key example.
  const encrypted = "6PRVWUbkzzsbcVac2qwfssoUJAN1Xhrg6bNk8J7Nzm5H7kxEbn2Nh2ZoGg";
  const mini = "S6c56bnXQiBjk9mqSYE7ykVQ7NzrRy";
  const cases = [
    // BIP38 is Base58Check, but its payload is not a 21-byte address payload.
    [encrypted, "wrong-kind"],
    // The mini-key form is not a 21-byte Base58Check address payload.
    [mini, "wrong-kind"],
  ];
  for (const [secret, status] of cases) {
    assertRefused(classifyText("address", secret), status);
  }
});

test("the text QR reader knows the address kind", () => {
  assert.doesNotThrow(() => createTextQrReader({ accept: "address" }));
  const reader = createTextQrReader({ accept: "address" });
  assert.deepEqual(reader.receive(ADDRESS), { status: "complete", text: ADDRESS });
});

test("the reader completes one descriptor and then stays done", () => {
  assert.throws(() => classifyText("nope", PUB));
  assert.throws(() => createTextQrReader({ accept: "nope" }));
  const reader = createTextQrReader({ accept: "descriptor" });
  assert.deepEqual(reader.receive(PUB), { status: "complete", text: PUB });
  assert.deepEqual(reader.receive("more"), { status: "done" });
  assert.equal(reader.progress(), null);
});

test("a ur:bytes payload round-trips the descriptor and refuses everything else", () => {
  const one = hodlUrEncodeMessage("bytes", hodlCborBstr(utf8(PUB)));
  assert.equal(one.length, 1);
  const single = createTextQrReader({ accept: "descriptor" });
  assert.deepEqual(single.receive(one[0]), { status: "complete", text: PUB });

  const keys = Array.from({ length: 9 }, (_, i) => `[d34db33f/48h/0h/${i}h/2h]${XPUB}/<0;1>/*`);
  const longText = `wsh(sortedmulti(2,${keys.join(",")}))`;
  assert.ok(longText.length > 1000);
  const plan = watchOnlyQrPlan(longText);
  assert.equal(plan.mode, "ur");
  const animated = createTextQrReader({ accept: "descriptor" });
  for (let i = 0; i < plan.parts.length - 1; i++) {
    assert.equal(animated.receive(plan.parts[i]).status, "partial");
    assert.deepEqual(animated.progress(), { received: i + 1, total: plan.parts.length });
  }
  assert.deepEqual(animated.receive(plan.parts[plan.parts.length - 1]), { status: "complete", text: longText });

  const secretParts = hodlUrEncodeMessage("bytes", hodlCborBstr(utf8(PRIV)));
  const secret = createTextQrReader({ accept: "descriptor" });
  assertRefused(secret.receive(secretParts[0]), "private-key");

  const tagged = createTextQrReader({ accept: "descriptor" });
  const bad = hodlUrEncodeMessage("bytes", Uint8Array.of(0xd9, 0x01, 0x36));
  assertRefused(tagged.receive(bad[0]), "bad-cbor");

  const foreign = createTextQrReader({ accept: "descriptor" });
  const output = hodlUrEncodeMessage("crypto-output", Uint8Array.of(1, 2, 3));
  assertRefused(foreign.receive(output[0]), "unsupported-format");
  assertRefused(createTextQrReader({ accept: "lightning" }).receive(one[0]), "unsupported-format");
  assertRefused(createTextQrReader({ accept: "descriptor" }).receive("B$2U0100"), "unsupported-format");

  const partsA = hodlUrEncodeMessage("bytes", hodlCborBstr(utf8(PUB)), { maxBytes: 40 });
  const partsB = hodlUrEncodeMessage("bytes", hodlCborBstr(utf8(SH)), { maxBytes: 40 });
  const mixed = createTextQrReader({ accept: "descriptor" });
  assert.equal(mixed.receive(partsA[0]).status, "partial");
  assertRefused(mixed.receive(partsB[0]), "mismatch");
});

test("bitcoin URI text keeps public URIs unchanged and refuses secrets or other kinds", () => {
  const classify = (raw) => classifyText("bitcoin-uri", raw);
  assert.deepEqual(classify(BIP77_EXAMPLE), { status: "ok", text: BIP77_EXAMPLE });
  const noPayjoin = `bitcoin:${ADDRESS}?amount=0.001`;
  assert.deepEqual(classify(noPayjoin), { status: "ok", text: noPayjoin });
  const upper = noPayjoin.replace(/^bitcoin:/, "BITCOIN:");
  assert.deepEqual(classify(upper), { status: "ok", text: upper });
  assertRefused(classify(`bitcoin:${WIF}`), "private-key");
  assertRefused(classify(`bitcoin:${ADDRESS}?pj=${encodeURIComponent(PHRASE)}`), "private-key");
  assertRefused(classify(`bitcoin:${encodeURIComponent(PHRASE)}`), "private-key");
  assertRefused(classify(`bitcoin:%4B${WIF.slice(1)}`), "private-key");
  assertRefused(classify(`bitcoin:${ADDRESS}?${encodeURIComponent(PHRASE)}=1`), "private-key");
  assertRefused(classify(`bitcoin:${ADDRESS}#${encodeURIComponent(PHRASE)}`), "private-key");
  assertRefused(classify(`bitcoin:${ADDRESS}#x?seed=${encodeURIComponent(PHRASE)}`), "private-key");
  assertRefused(classify(`bitcoin:${ADDRESS}#note=${WIF}`), "private-key");
  assertRefused(classify(`bitcoin:${ADDRESS}#note%3D${encodeURIComponent(PHRASE)}`), "private-key");
  assertRefused(classify(`bitcoin:${ADDRESS}%3Fseed%3D${encodeURIComponent(PHRASE)}`), "private-key");
  assertRefused(classify(`bitcoin:${ADDRESS}#note%3D${WIF}`), "private-key");
  assertRefused(classify(`bitcoin:${ADDRESS}#seed=${PHRASE.replace(/ /g, "+")}`), "private-key");
  assertRefused(classify(`bitcoin:${ADDRESS}#x=${encodeURIComponent(encodeURIComponent(PHRASE))}`), "private-key");
  const lunch = `bitcoin:${ADDRESS}?label=Lunch%20with%20Bob&amount=0.001`;
  assert.deepEqual(classify(lunch), { status: "ok", text: lunch });
  const percentLabel = `bitcoin:${ADDRESS}?label=50%25%20off`;
  assert.deepEqual(classify(percentLabel), { status: "ok", text: percentLabel });
  const wholePercent = `bitcoin:${ADDRESS}?label=100%25`;
  assert.deepEqual(classify(wholePercent), { status: "ok", text: wholePercent });
  const mixedPhrase = encodeURIComponent("x% y%3D" + encodeURIComponent(PHRASE));
  assertRefused(classify(`bitcoin:${ADDRESS}#${mixedPhrase}`), "private-key");
  const mixedWif = encodeURIComponent("x% y%3D" + encodeURIComponent(WIF));
  assertRefused(classify(`bitcoin:${ADDRESS}#${mixedWif}`), "private-key");
  assertRefused(classify(`bitcoin:${ADDRESS}?label=50%`), "wrong-kind");
  let nestedSecret = `note=${PHRASE}`;
  for (let level = 0; level < 5; level += 1) nestedSecret = encodeURIComponent(nestedSecret);
  const nestedResult = classify(`bitcoin:${ADDRESS}#${nestedSecret}`);
  assert.notEqual(nestedResult.status, "ok");
  assert.equal(Object.hasOwn(nestedResult, "text"), false);
  const harmlessFragment = `bitcoin:${ADDRESS}?label=a#b`;
  assert.deepEqual(classify(harmlessFragment), { status: "ok", text: harmlessFragment });
  assertRefused(classify(`bitcoin:${ADDRESS}%ZZ`), "wrong-kind");
  assertRefused(classify(`lightning:${BOLT11}`), "wrong-kind");
  assertRefused(classify(ADDRESS), "wrong-kind");
  assertRefused(classify(`bitcoin:${ADDRESS} ?amount=0.001`), "wrong-kind");
  assertRefused(classify(`bitcoin:${ADDRESS}?amount=%`), "wrong-kind");
});

test("bitcoin URI screening refuses undecodable nested escapes and keeps valid nested escapes", () => {
  const classify = (raw) => classifyText("bitcoin-uri", raw);
  const hiddenSeeds = [
    `bitcoin:${ADDRESS}#${encodeURIComponent("%FF%3D" + encodeURIComponent(PHRASE))}`,
    `bitcoin:${ADDRESS}#${encodeURIComponent("%FF" + PHRASE.replace(/ /g, "%20"))}`,
  ];
  for (const qr of hiddenSeeds) {
    const result = classify(qr);
    assert.notEqual(result.status, "ok");
    assert.ok(result.status === "wrong-kind" || result.status === "private-key");
    assert.equal(Object.hasOwn(result, "text"), false);
  }
  assert.deepEqual(classify(BIP77_EXAMPLE), { status: "ok", text: BIP77_EXAMPLE });
  const label = `bitcoin:${ADDRESS}?label=caf%25C3%25A9`;
  assert.deepEqual(classify(label), { status: "ok", text: label });
});

test("bitcoin URI screening refuses literal-space secrets before the shape check", () => {
  const classify = (raw) => classifyText("bitcoin-uri", raw);
  const address = "tb1q6q6de88mj8qkg0q5lupmpfexwnqjsr4d2gvx2p";
  const secrets = [
    `bitcoin:${address}?pj=https://example.com/pj?note=${PHRASE}`,
    `bitcoin:${address}?pj=https://example.com/${PHRASE}`,
    `bitcoin:${address}?pj=https://example.com/${SPANISH}`,
    `bitcoin:${address}?label=note ${WIF}`,
  ];
  for (const uri of secrets) assertRefused(classify(uri), "private-key");

  assertRefused(classify(`bitcoin:${address}?label=Coffee shop`), "wrong-kind");
  assert.deepEqual(classify(BIP77_EXAMPLE), { status: "ok", text: BIP77_EXAMPLE });
  const hexId = "0123456789abcdef0123456789abcdef";
  const hexUri = `bitcoin:${address}?pj=${encodeURIComponent("https://pay.example/pj/" + hexId)}`;
  assert.deepEqual(classify(hexUri), { status: "ok", text: hexUri });
});

test("bitcoin URI screening keeps ordinary hex ids in endpoint paths", () => {
  const classify = (raw) => classifyText("bitcoin-uri", raw);
  const hexIds = [
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    "0123456789abcdef0123456789abcdef",
  ];
  for (const hexId of hexIds) {
    const uri = `bitcoin:${ADDRESS}?pj=${encodeURIComponent("https://pay.example/pj/" + hexId)}`;
    assert.deepEqual(classify(uri), { status: "ok", text: uri });
  }
});

test("bitcoin URI screening refuses raw compact SeedQR bytes in endpoint paths", () => {
  const classify = (raw) => classifyText("bitcoin-uri", raw);
  for (const length of [16, 32]) {
    const bytes = Array.from({ length }, (_, index) => (index % 16) + 1);
    const endpoint = "https://pay.example/pj/" + String.fromCharCode(...bytes);
    const uri = `bitcoin:${ADDRESS}?pj=${encodeURIComponent(endpoint)}`;
    assertRefused(classify(uri), "private-key");
  }
  const printable = `bitcoin:${ADDRESS}?pj=${encodeURIComponent("https://pay.example/pj/abcdefghijklmnop")}`;
  assert.deepEqual(classify(printable), { status: "ok", text: printable });
});

test("bitcoin URI screening finds seeds in paths and after stray percent breaks", () => {
  const classify = (raw) => classifyText("bitcoin-uri", raw);
  // BIP 39 word indexes: abandon is 0 and about is 3, making this the
  // 48-digit standard SeedQR for PHRASE.
  const seedQr = "0000".repeat(11) + "0003";
  assert.equal(seedQr.length, 48);
  const pathSecrets = [
    `bitcoin:${ADDRESS}?pj=${encodeURIComponent("https://example.com/" + PHRASE)}`,
    `bitcoin:${ADDRESS}?pj=${encodeURIComponent("https://example.com/" + WIF)}`,
    `bitcoin:${ADDRESS}?pj=${encodeURIComponent("https://example.com/" + seedQr)}`,
  ];
  for (const qr of pathSecrets) assertRefused(classify(qr), "private-key");

  const strayPercent = encodeURIComponent("%G" + encodeURIComponent(PHRASE));
  const strayResult = classify(`bitcoin:${ADDRESS}#${strayPercent}`);
  assert.notEqual(strayResult.status, "ok");
  assert.equal(Object.hasOwn(strayResult, "text"), false);

  assert.deepEqual(classify(BIP77_EXAMPLE), { status: "ok", text: BIP77_EXAMPLE });
  for (const label of ["100%25", "caf%25C3%25A9"]) {
    const uri = `bitcoin:${ADDRESS}?label=${label}`;
    assert.deepEqual(classify(uri), { status: "ok", text: uri });
  }
});

test("the shared reader accepts bitcoin URIs", () => {
  const reader = createTextQrReader({ accept: "bitcoin-uri" });
  assert.deepEqual(reader.receive(BIP77_EXAMPLE), { status: "complete", text: BIP77_EXAMPLE });
  assert.deepEqual(reader.receive(BIP77_EXAMPLE), { status: "done" });
});

test("text QR payload classification opens and contacts nothing", () => {
  const source = readFileSync(new URL("../src/js/text-qr-payload.js", import.meta.url), "utf8");
  for (const forbidden of ["fetch(", "XMLHttpRequest", "window.open", "location."]) {
    assert.equal(source.includes(forbidden), false, forbidden);
  }
});
