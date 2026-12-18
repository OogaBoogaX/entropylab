// pages-release.yml's signature step (#1406) imports signer public keys only
// from the committed keys/ directory, never from the release's KEYS asset:
// v4 OpenPGP fingerprints are SHA-1, so key material that whoever uploads
// release assets supplies must not be trusted even when its fingerprint is
// listed. This runs the real step against throwaway keys.
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (path) => readFileSync(join(root, path), "utf8");

const stepScript = (workflowPath, stepName) => {
  const text = read(workflowPath);
  const start = text.indexOf(`      - name: ${stepName}\n`);
  assert.ok(start >= 0, `${workflowPath} has the step "${stepName}"`);
  const rest = text.slice(start + 1);
  const end = rest.search(/^      - /m);
  const script = (end >= 0 ? rest.slice(0, end) : rest).split(/\n +run: \|\n/)[1];
  assert.ok(script, `"${stepName}" runs a script`);
  return script.replace(/^ {10}/gm, "");
};

const tools = process.platform !== "win32" && ["bash", "gpg"].every((tool) => spawnSync(tool, ["--version"], { stdio: "ignore" }).status === 0);

test("the signature step never imports the release's KEYS asset", () => {
  const script = stepScript(".github/workflows/pages-release.yml", "Check the release signatures");
  assert.doesNotMatch(script, /--import\s+"?KEYS/, "KEYS is never imported");
  assert.match(script, /KEYFILES=\("\$GITHUB_WORKSPACE"\/keys\/\*\.asc\)/, "keys come from the default branch's committed keys/ directory");
  assert.match(script, /SIGNERS="\$GITHUB_WORKSPACE\/\.github\/release-signers\.txt"/, "the signer list is the default branch's");
  assert.doesNotMatch(script, /TAGTREE|REVIEWED/, "no tag's copy of the trust policy is read");
});

test("the release check verifies the signatures against the shipped manifest", () => {
  const script = stepScript(".github/workflows/pages-release.yml", "Check the release signatures");
  assert.match(script, /--verify SHA256SUMS\.asc SHA256SUMS\.txt/, "the manifest the assets ship is the one verified");
});
test("every active signer in release-signers.txt has a committed key", { skip: !tools && "needs bash and gpg" }, () => {
  const home = mkdtempSync(join(tmpdir(), "signer-keys-"));
  try {
    const gpg = (...args) => execFileSync("gpg", ["--batch", "--homedir", home, ...args], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] });
    for (const name of readdirSync(join(root, "keys")).filter((file) => file.endsWith(".asc"))) gpg("--import", join(root, "keys", name));
    const committed = new Set(gpg("--with-colons", "--fingerprint", "--list-keys").split("\n").reduce((out, line, i, all) => {
      if (line.startsWith("pub:")) { const fpr = all.slice(i + 1).find((next) => next.startsWith("fpr:")); if (fpr) out.push(fpr.split(":")[9]); }
      return out;
    }, []));
    for (const line of read(".github/release-signers.txt").split("\n")) {
      const match = line.match(/^([0-9A-F]{40}) (\S+) active$/);
      if (match) assert.ok(committed.has(match[1]), `${match[2]} (${match[1]}) has a key file under keys/`);
    }
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});

// A key marked revoked in the signer list must carry its revocation in the
// committed key file, so a user who imports it as SECURITY.md says sees
// GnuPG mark it revoked (red team of #1757). Each file is imported into its
// own keyring, as a user importing just that file would, so a revoked copy
// in one file cannot mask an unrevoked one. Returns the problems found and
// how many revoked rows were checked.
const revokedSignerProblems = (keysDir, signers) => {
  const validity = new Map();
  for (const name of readdirSync(keysDir).filter((file) => file.endsWith(".asc"))) {
    const home = mkdtempSync(join(tmpdir(), "signer-revoked-"));
    try {
      const gpg = (...args) => execFileSync("gpg", ["--batch", "--homedir", home, ...args], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] });
      gpg("--import", join(keysDir, name));
      const lines = gpg("--with-colons", "--fingerprint", "--list-keys").split("\n");
      lines.forEach((line, i) => {
        if (!line.startsWith("pub:")) return;
        const fpr = lines.slice(i + 1).find((next) => next.startsWith("fpr:"))?.split(":")[9];
        if (fpr) validity.set(fpr, [...(validity.get(fpr) ?? []), [name, line.split(":")[1]]]);
      });
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  }
  const problems = [];
  let checked = 0;
  for (const line of signers.split("\n")) {
    const match = line.match(/^([0-9A-F]{40}) (\S+) revoked$/);
    if (!match) continue;
    checked++;
    if (!validity.has(match[1])) problems.push(`${match[2]} (${match[1]}) has no key file`);
    for (const [name, state] of validity.get(match[1]) ?? []) if (state !== "r") problems.push(`${match[2]}'s key ${match[1]} is not revoked in ${name}`);
  }
  return { problems, checked };
};

test("every revoked signer's committed key carries its revocation", { skip: !tools && "needs bash and gpg" }, () => {
  const { problems, checked } = revokedSignerProblems(join(root, "keys"), read(".github/release-signers.txt"));
  assert.deepEqual(problems, []);
  assert.ok(checked >= 1, "the signer list marks at least one key revoked");
});

test("a revoked signer whose key file lacks the revocation is caught, even beside a revoked copy", { skip: !tools && "needs bash and gpg" }, () => {
  const keyHome = mkdtempSync(join(tmpdir(), "signer-revoked-src-"));
  const keysDir = mkdtempSync(join(tmpdir(), "signer-revoked-keys-"));
  try {
    const gpg = (...args) => execFileSync("gpg", ["--batch", "--homedir", keyHome, "--pinentry-mode", "loopback", "--passphrase", "", ...args], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
    gpg("--quick-gen-key", "R <r@example.invalid>", "ed25519", "sign", "never");
    const fpr = gpg("--with-colons", "--fingerprint", "--list-keys").split("\n").find((line) => line.startsWith("fpr:")).split(":")[9];
    const signers = `${fpr} R revoked\n`;
    writeFileSync(join(keysDir, "R.asc"), gpg("--armor", "--export", fpr));
    // Rejected: the listed key file is not revoked.
    assert.deepEqual(revokedSignerProblems(keysDir, signers).problems, [`R's key ${fpr} is not revoked in R.asc`]);
    // Rejected: a revoked copy in another file does not mask it.
    const cert = readFileSync(join(keyHome, "openpgp-revocs.d", `${fpr}.rev`), "utf8").replace(/^:/m, "");
    writeFileSync(join(keyHome, "cert.rev"), cert);
    gpg("--import", join(keyHome, "cert.rev"));
    writeFileSync(join(keysDir, "zz-R-revoked-copy.asc"), gpg("--armor", "--export", fpr));
    assert.deepEqual(revokedSignerProblems(keysDir, signers).problems, [`R's key ${fpr} is not revoked in R.asc`]);
    // Accepted: once the listed file carries the revocation too.
    writeFileSync(join(keysDir, "R.asc"), gpg("--armor", "--export", fpr));
    assert.deepEqual(revokedSignerProblems(keysDir, signers), { problems: [], checked: 1 });
    // Rejected: a revoked row with no key file at all.
    assert.deepEqual(revokedSignerProblems(keysDir, `${"0".repeat(40)} Z revoked\n`).problems, [`Z (${"0".repeat(40)}) has no key file`]);
  } finally {
    rmSync(keyHome, { recursive: true, force: true });
    rmSync(keysDir, { recursive: true, force: true });
  }
});

// The reason in each revocation decides what it voids. 0x00 (no reason) and
// 0x02 (compromised) are hard: every signature the key ever made is void.
// 0x01 (superseded) and 0x03 (retired) are soft: OpenPGP tools that honour
// the reason keep signatures made before the revocation. A compromised key
// must never carry a soft reason, so each revoked key's reason is pinned
// here; revoking another key means adding its row with the reason chosen.
const EXPECTED_REVOCATION_REASON = new Map([
  // Revoked after the 2026-10-30 machine compromise: hard (no reason given).
  ["64434EE48A96C38E78B7875F4E7E416EE17D237C", "00"],
  // The interim key, retired 2026-12-17 for the YubiKey keys: superseded.
  ["DB19EF73487443AAEAC2668717ABDC5F9867B54F", "01"],
]);

// The key revocations (sigclass 0x20) in `gpg --list-packets` output, as
// [issuer key ID, reason] pairs. Only a reason in the signature's HASHED
// area counts: the unhashed area is not covered by the signature, so anyone
// can append a reason there. A key revocation with no hashed reason reads
// "none"; one with several hashed reasons gives each, so any that differs
// from the pin is caught.
const keyRevocationReasons = (listing) => {
  const found = [];
  let current = null;
  // A key revocation (sigclass 0x20) follows the primary key packet it
  // revokes, so its reason belongs to that key, not to whoever signed it:
  // a designated revoker, or this key revoking another one in the same
  // file, must not lend its reason (GLM 5.3, DeepSeek Flash on #1764).
  let primary = null, readingPrimary = false;
  const close = () => {
    if (!current?.keyRevocation) return;
    const key = current.revoked ?? "NO PRIMARY KEY";
    if (!current.reasons.length) found.push([key, "none"]);
    for (const reason of current.reasons) found.push([key, reason]);
  };
  for (const line of listing.split("\n")) {
    if (/^:\S/.test(line)) {
      close();
      readingPrimary = /^:public key packet:/.test(line);
      if (readingPrimary) primary = null;
      const signature = line.match(/^:signature packet:.*\bkeyid ([0-9A-F]{16})\b/i);
      current = signature ? { revoked: primary, keyRevocation: false, reasons: [] } : null;
    } else if (readingPrimary && /^\s*keyid: ([0-9A-F]{16})\s*$/i.test(line)) {
      primary = line.trim().slice("keyid: ".length).toUpperCase();
    } else if (current && /^\s*version \d+, created \d+, md5len \d+, sigclass 0x20\b/.test(line)) current.keyRevocation = true;
    else if (current) {
      const reason = line.match(/^\s*(?:critical )?hashed subpkt 29 len \d+ \(revocation reason 0x([0-9a-f]{2}) /);
      if (reason) current.reasons.push(reason[1]);
    }
  }
  close();
  return found;
};

test("only a hashed revocation reason counts", () => {
  const key = (id) => [":public key packet:", "\tversion 4, algo 22, created 1790690000, expires 0", "\tpkey[0]: [263 bits]", `\tkeyid: ${id}`];
  const sig = (lines) => [...key("4E7E416EE17D237C"), ":signature packet: algo 22, keyid 4E7E416EE17D237C", "\tversion 4, created 1790690536, md5len 0, sigclass 0x20", ...lines, "\tdigest algo 10, begin of digest 1f 2e"].join("\n");
  // gpg prints hashed subpackets, then unhashed ones without "hashed".
  assert.deepEqual(keyRevocationReasons(sig(["\thashed subpkt 29 len 1 (revocation reason 0x01 ())", "\tsubpkt 29 len 1 (revocation reason 0x00 ())", "\tsubpkt 16 len 8 (issuer key ID 4E7E416EE17D237C)"])), [["4E7E416EE17D237C", "01"]], "an appended unhashed 0x00 does not hide a hashed 0x01");
  assert.deepEqual(keyRevocationReasons(sig(["\tsubpkt 29 len 1 (revocation reason 0x00 ())"])), [["4E7E416EE17D237C", "none"]], "an unhashed reason alone is no reason");
  // The code is the one gpg prints first; the free-text description after
  // it cannot supply another code.
  assert.deepEqual(keyRevocationReasons(sig(["\thashed subpkt 29 len 30 (revocation reason 0x01 (see revocation reason 0x00 ))"])), [["4E7E416EE17D237C", "01"]], "a code inside the description is not read");
  // A reason belongs to the key the revocation follows, not to its signer.
  // P is revoked by a designated revoker Q (hard, 0x02) and P itself revokes
  // X (soft, 0x01): P must read 02 and X 01. Crediting the signer would give
  // P the soft 01 and pass a hard-revoked key pinned 0x01.
  const revocation = (issuer, code) => [`:signature packet: algo 22, keyid ${issuer}`, "\tversion 4, created 1790690536, md5len 0, sigclass 0x20", `\thashed subpkt 29 len 1 (revocation reason 0x${code} ())`, "\tdigest algo 10, begin of digest 1f 2e"];
  const P = "1111111111111111", Q = "2222222222222222", X = "3333333333333333";
  assert.deepEqual(keyRevocationReasons([...key(P), ...revocation(Q, "02"), ":user ID packet: \"P\"", ...key(X), ...revocation(P, "01")].join("\n")), [[P, "02"], [X, "01"]], "a reason went to the signer, not the revoked key");
  // A revocation with no primary key packet before it is credited to no key.
  assert.deepEqual(keyRevocationReasons(revocation(P, "00").join("\n")), [["NO PRIMARY KEY", "00"]]);
  // gpg marks a subpacket with the critical bit as "critical hashed subpkt"
  // (CodeRabbit on #1764); an unhashed one stays ignored even when critical.
  assert.deepEqual(keyRevocationReasons(sig(["\tcritical hashed subpkt 29 len 1 (revocation reason 0x01 ())"])), [["4E7E416EE17D237C", "01"]], "a critical hashed reason is read");
  assert.deepEqual(keyRevocationReasons(sig(["\tcritical subpkt 29 len 1 (revocation reason 0x00 ())"])), [["4E7E416EE17D237C", "none"]], "a critical unhashed reason is not read");
  assert.deepEqual(keyRevocationReasons(sig(["\thashed subpkt 29 len 1 (revocation reason 0x00 ())", "\thashed subpkt 29 len 1 (revocation reason 0x01 ())"])), [["4E7E416EE17D237C", "00"], ["4E7E416EE17D237C", "01"]], "two hashed reasons are both reported");
  // Only gpg's header line sets the class: description text cannot.
  assert.deepEqual(keyRevocationReasons(sig(["\thashed subpkt 29 len 20 (revocation reason 0x02 (not sigclass 0x20 ))"]).replace("sigclass 0x20", "sigclass 0x13")), [], "a class named in a description does not make a key revocation");
  // A certification (not a key revocation) is ignored, reason or not.
  assert.deepEqual(keyRevocationReasons(sig(["\thashed subpkt 29 len 1 (revocation reason 0x02 ())"]).replace("sigclass 0x20", "sigclass 0x13")), []);
});

// Key revocation reasons (sigclass 0x20, subpacket 29) per primary
// fingerprint, from every committed key file. A reason counts only for the
// key whose ID issued the revocation, so one key's reason is never credited
// to another key in the same file. A key revocation without a hashed reason
// is recorded as "none", which matches no pin. Subkey revocations
// (0x28) are not read: revoking the primary covers its subkeys.
const revocationReasons = (keysDir) => {
  const reasons = new Map();
  for (const name of readdirSync(keysDir).filter((file) => file.endsWith(".asc"))) {
    const home = mkdtempSync(join(tmpdir(), "signer-reason-"));
    try {
      const gpg = (...args) => execFileSync("gpg", ["--batch", "--homedir", home, ...args], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] });
      gpg("--import", join(keysDir, name));
      const lines = gpg("--with-colons", "--fingerprint", "--list-keys").split("\n");
      const fprs = lines.flatMap((line, i) => line.startsWith("pub:") ? [lines.slice(i + 1).find((next) => next.startsWith("fpr:"))?.split(":")[9]].filter(Boolean) : []);
      const found = keyRevocationReasons(gpg("--list-packets", join(keysDir, name)));
      for (const fpr of fprs) {
        const own = found.filter(([issuer]) => fpr.endsWith(issuer)).map(([, reason]) => [name, reason]);
        if (own.length) reasons.set(fpr, [...(reasons.get(fpr) ?? []), ...own]);
      }
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  }
  return reasons;
};

// Problems with the revocation reasons: a revoked row with no pinned reason,
// a key file revoked with a reason other than the pinned one, a revoked row
// whose key carries no revocation, and a pin with no revoked row.
const revocationReasonProblems = (keysDir, signers, expected) => {
  const reasons = revocationReasons(keysDir);
  const problems = [], revoked = new Set();
  for (const line of signers.split("\n")) {
    const match = line.match(/^([0-9A-F]{40}) (\S+) revoked$/);
    if (!match) continue;
    revoked.add(match[1]);
    const pinned = expected.get(match[1]);
    if (!pinned) { problems.push(`${match[2]}'s revoked key ${match[1]} has no pinned reason`); continue; }
    const found = reasons.get(match[1]) ?? [];
    if (!found.length) problems.push(`${match[2]}'s key ${match[1]} has no revocation reason`);
    for (const [name, reason] of found) if (reason !== pinned) problems.push(`${name}: ${match[1]} is revoked with reason ${reason === "none" ? "none" : `0x${reason}`}, pinned 0x${pinned}`);
  }
  for (const fpr of expected.keys()) if (!revoked.has(fpr)) problems.push(`${fpr} is pinned but not a revoked row`);
  return problems;
};

test("each revoked signer's key carries the revocation reason pinned for it", { skip: !tools && "needs bash and gpg" }, () => {
  assert.deepEqual(revocationReasonProblems(join(root, "keys"), read(".github/release-signers.txt"), EXPECTED_REVOCATION_REASON), []);
});

test("a revocation reason other than the pinned one is caught, and each key's reason is its own", { skip: !tools && "needs bash and gpg" }, () => {
  const keyHome = mkdtempSync(join(tmpdir(), "signer-reason-src-"));
  const keysDir = mkdtempSync(join(tmpdir(), "signer-reason-keys-"));
  try {
    const gpg = (...args) => execFileSync("gpg", ["--batch", "--homedir", keyHome, "--pinentry-mode", "loopback", "--passphrase", "", ...args], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
    const newKey = (uid) => {
      gpg("--quick-gen-key", uid, "ed25519", "sign", "never");
      return gpg("--with-colons", "--fingerprint", "--list-keys", uid).split("\n").find((line) => line.startsWith("fpr:")).split(":")[9];
    };
    // gpg's revocation menu: 0 no reason (0x00), 1 compromised (0x02),
    // 2 superseded (0x01), 3 no longer used (0x03). It asks on the command
    // fd, so this call leaves out --batch; --no-tty keeps it working on a
    // runner with no terminal (CI).
    const revoke = (fpr, menu) => {
      const out = join(keyHome, `${fpr}-${menu}.rev`);
      execFileSync("gpg", ["--homedir", keyHome, "--pinentry-mode", "loopback", "--passphrase", "", "--no-tty", "--yes", "--command-fd", "0", "--output", out, "--gen-revoke", fpr], { input: `y\n${menu}\n\ny\n`, stdio: ["pipe", "ignore", "ignore"] });
      gpg("--import", out);
    };
    const soft = newKey("S <s@example.invalid>"), hard = newKey("H <h@example.invalid>");
    const signers = `${soft} S revoked\n`;
    // Not yet revoked: the row has a pin but the key carries no revocation.
    writeFileSync(join(keysDir, "S.asc"), gpg("--armor", "--export", soft));
    assert.deepEqual(revocationReasonProblems(keysDir, signers, new Map([[soft, "01"]])), [`S's key ${soft} has no revocation reason`]);
    revoke(soft, 2);
    revoke(hard, 1);
    writeFileSync(join(keysDir, "S.asc"), gpg("--armor", "--export", soft));
    // Accepted: the pinned soft reason matches.
    assert.deepEqual(revocationReasonProblems(keysDir, signers, new Map([[soft, "01"]])), []);
    // Rejected: a hard pin does not match a soft revocation.
    assert.deepEqual(revocationReasonProblems(keysDir, signers, new Map([[soft, "00"]])), [`S.asc: ${soft} is revoked with reason 0x01, pinned 0x00`]);
    // Rejected: a revoked row with no pin, and a pin with no revoked row.
    assert.deepEqual(revocationReasonProblems(keysDir, signers, new Map()), [`S's revoked key ${soft} has no pinned reason`]);
    assert.deepEqual(revocationReasonProblems(keysDir, "", new Map([[soft, "01"]])), [`${soft} is pinned but not a revoked row`]);
    // Two keys in one file: each key gets only its own reason.
    rmSync(join(keysDir, "S.asc"));
    writeFileSync(join(keysDir, "both.asc"), gpg("--armor", "--export", soft, hard));
    const reasons = revocationReasons(keysDir);
    assert.deepEqual(reasons.get(soft), [["both.asc", "01"]]);
    assert.deepEqual(reasons.get(hard), [["both.asc", "02"]]);
    // gpg's automatic certificate reads as 0x00 (no reason).
    const auto = newKey("A <a@example.invalid>");
    writeFileSync(join(keyHome, "auto.rev"), readFileSync(join(keyHome, "openpgp-revocs.d", `${auto}.rev`), "utf8").replace(/^:/m, ""));
    gpg("--import", join(keyHome, "auto.rev"));
    writeFileSync(join(keysDir, "A.asc"), gpg("--armor", "--export", auto));
    assert.deepEqual(revocationReasons(keysDir).get(auto), [["A.asc", "00"]]);
  } finally {
    rmSync(keyHome, { recursive: true, force: true });
    rmSync(keysDir, { recursive: true, force: true });
  }
});

test("a KEYS asset with an extra key cannot add a signer", { skip: !tools && "needs bash and gpg" }, () => {
  const temp = mkdtempSync(join(tmpdir(), "release-sigs-"));
  try {
    // Two throwaway signing keys in their own home, standing in for signers.
    const keyHome = join(temp, "keyhome");
    mkdirSync(keyHome, { mode: 0o700 });
    const gpg = (...args) => execFileSync("gpg", ["--batch", "--homedir", keyHome, "--pinentry-mode", "loopback", "--passphrase", "", ...args], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
    gpg("--quick-gen-key", "A <a@example.invalid>", "ed25519", "sign", "never");
    gpg("--quick-gen-key", "B <b@example.invalid>", "ed25519", "sign", "never");
    // C signs with a subkey, as Portland.HODL and w-s-bitcoin do: gpg's
    // VALIDSIG names the subkey first and the primary last, and the primary is
    // what release-signers.txt lists.
    gpg("--quick-gen-key", "C <c@example.invalid>", "ed25519", "cert", "never");
    const fprs = gpg("--with-colons", "--fingerprint", "--list-keys").split("\n").filter((line) => line.startsWith("fpr:")).map((line) => line.split(":")[9]);
    const primaries = [];
    for (const line of gpg("--with-colons", "--list-keys").split("\n")) if (line.startsWith("pub:")) primaries.push(line.split(":")[4]);
    const [fprA, fprB, fprC] = primaries.map((keyid) => fprs.find((fpr) => fpr.endsWith(keyid)));
    assert.ok(fprA && fprB && fprC && new Set([fprA, fprB, fprC]).size === 3, "three distinct keys");
    gpg("--quick-add-key", fprC, "ed25519", "sign", "never");
    const exportKey = (fpr) => execFileSync("gpg", ["--batch", "--homedir", keyHome, "--armor", "--export", fpr], { encoding: "utf8" });

    const sums = "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9  entropylab.html\n";
    const sumsPath = join(temp, "SHA256SUMS.txt");
    writeFileSync(sumsPath, sums);
    const sigA = execFileSync("gpg", ["--batch", "--homedir", keyHome, "--pinentry-mode", "loopback", "--passphrase", "", "--local-user", fprA, "--detach-sign", "--output", "-", sumsPath]);
    const sigB = execFileSync("gpg", ["--batch", "--homedir", keyHome, "--pinentry-mode", "loopback", "--passphrase", "", "--local-user", fprB, "--detach-sign", "--output", "-", sumsPath]);
    const sigC = execFileSync("gpg", ["--batch", "--homedir", keyHome, "--pinentry-mode", "loopback", "--passphrase", "", "--local-user", fprC, "--detach-sign", "--output", "-", sumsPath]);

    const script = stepScript(".github/workflows/pages-release.yml", "Check the release signatures");
    const run = (name, { listed, committed, keysAsset, min, sigs = [sigA, sigB], extraLines = [] }) => {
      const dir = join(temp, name);
      const workspace = join(dir, "workspace");
      const runnerTemp = join(dir, "runner");
      mkdirSync(join(workspace, "keys"), { recursive: true });
      mkdirSync(join(workspace, ".github"), { recursive: true });
      mkdirSync(join(runnerTemp, "release"), { recursive: true });
      // A listed entry is [fingerprint, name] (written as an active line) or a
      // raw line, so a test can add a malformed or duplicate record.
      const signerLine = (entry) => (typeof entry === "string" ? entry : `${entry[0]} ${entry[1]} active`);
      writeFileSync(join(workspace, ".github/release-signers.txt"), `min-signers ${min}\n${[...listed, ...extraLines].map(signerLine).join("\n")}\n`);
      for (const [index, [fpr, who]] of committed.entries()) writeFileSync(join(workspace, "keys", `${who}-${index}.asc`), exportKey(fpr));
      writeFileSync(join(runnerTemp, "release/SHA256SUMS.txt"), sums);
      writeFileSync(join(runnerTemp, "release/SHA256SUMS.asc"), Buffer.concat(sigs));
      writeFileSync(join(runnerTemp, "release/KEYS"), keysAsset.map(exportKey).join("\n"));
      const result = spawnSync("bash", ["-c", script], { cwd: runnerTemp, env: { ...process.env, RUNNER_TEMP: runnerTemp, GITHUB_WORKSPACE: workspace }, encoding: "utf8" });
      return { status: result.status, log: `${result.stdout}${result.stderr}` };
    };
    const A = [fprA, "A"], B = [fprB, "B"], C = [fprC, "C"];

    // Control: both keys committed and listed, two good signatures.
    const good = run("good", { listed: [A, B], committed: [A, B], keysAsset: [A, B], min: 2 });
    assert.equal(good.status, 0, good.log);
    assert.match(good.log, /Good signature from A/);
    assert.match(good.log, /Good signature from B/);

    // B is listed, but its key is only in the KEYS asset: it must not count,
    // and the deploy fails closed naming B.
    const fromAsset = run("from-asset", { listed: [A, B], committed: [A], keysAsset: [A, B], min: 2 });
    assert.notEqual(fromAsset.status, 0, "a key supplied only by the KEYS asset must not count");
    assert.match(fromAsset.log, /title=Signer keys::active signer B .* has no committed key file/);

    // B is not listed and its key is only in the KEYS asset: its signature is
    // not verifiable from committed keys, and the deploy fails closed.
    const unlisted = run("unlisted", { listed: [A], committed: [A], keysAsset: [A, B], min: 1 });
    assert.notEqual(unlisted.status, 0, "an extra key in the KEYS asset must not add a signer");
    assert.doesNotMatch(unlisted.log, /Good signature from B/);

    // A signer who signs with a subkey is identified by the primary key the
    // list names, so the signature counts.
    const subkey = run("subkey", { listed: [A, C], committed: [A, C], keysAsset: [], min: 2, sigs: [sigA, sigC] });
    assert.equal(subkey.status, 0, subkey.log);
    assert.match(subkey.log, /Good signature from C/);

    // Two keys, one person: the release rule counts distinct people, so two
    // signatures from keys listed under the same name are one signer.
    const sameName = run("same-name", { listed: [[fprA, "A"], [fprB, "A"]], committed: [[fprA, "A"], [fprB, "A"]], keysAsset: [], min: 2, sigs: [sigA, sigB] });
    assert.notEqual(sameName.status, 0, "two keys under one name are one signer");
    assert.match(sameName.log, /title=Too few signers::.*distinct active signer/);

    // The same two keys under one name plus a third person: two distinct
    // people, so min 2 is met and C's good signature is still listed.
    const twoPeople = run("two-people", { listed: [[fprA, "A"], [fprB, "A"], [fprC, "C"]], committed: [[fprA, "A"], [fprB, "A"], [fprC, "C"]], keysAsset: [], min: 2, sigs: [sigA, sigB, sigC] });
    assert.equal(twoPeople.status, 0, twoPeople.log);
    assert.match(twoPeople.log, /Good signature from C/);

    // A stray two-field line must not lend its name to a key: the name comes
    // from the key's active line, so fprB and fprC are one person (B) and the
    // release is under-signed. This is the case that distinguishes the
    // active-line lookup from a first-match lookup.
    const stray = run("stray-line", { listed: [`${fprB} A`, [fprB, "B"], [fprC, "B"]], committed: [[fprB, "B"], [fprC, "B"]], keysAsset: [], min: 2, sigs: [sigB, sigC] });
    assert.notEqual(stray.status, 0, "a stray two-field line must not lend fprB the name A");
    assert.match(stray.log, /title=Too few signers::/);

    // A listed line with no name is refused, not guessed at.
    const noName = run("no-name", { listed: [A], committed: [A, B], keysAsset: [], min: 2, sigs: [sigA, sigB], extraLines: [`${fprB} active`] });
    assert.notEqual(noName.status, 0, "a listed line with no name must be refused");
    assert.match(noName.log, /title=Unknown signer/);

    // The same key listed active and revoked: the revoked record wins, so A
    // does not count and only C's signature remains.
    const activeAndRevoked = run("active-and-revoked", { listed: [A, C], committed: [A, C], keysAsset: [], min: 2, sigs: [sigA, sigC], extraLines: [`${fprA} A revoked`] });
    assert.notEqual(activeAndRevoked.status, 0, "a key listed active and revoked must not count");
    assert.match(activeAndRevoked.log, /title=Too few signers::/);
    const revokedAlone = run("active-and-revoked-min1", { listed: [A, C], committed: [A, C], keysAsset: [], min: 1, sigs: [sigA, sigC], extraLines: [`${fprA} A revoked`] });
    assert.equal(revokedAlone.status, 0, revokedAlone.log);
    assert.match(revokedAlone.log, /Good signature from C/);
    assert.doesNotMatch(revokedAlone.log, /Good signature from A/);
  } finally {
    rmSync(temp, { recursive: true, force: true });
  }
});
