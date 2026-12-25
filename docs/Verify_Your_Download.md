# Verify your download

EntropyLab handles keys, so check that your copy is the real one before you
use it. It takes a few minutes, and you only need to do it once per copy.

**The one rule:** check a file with tools *outside* that file. A tampered copy
of EntropyLab could show you a fake "all good", so never use a copy to check
itself.

Already checked the download? [Verify the Calculations](#verify-the-calculations)
shows how to compare addresses using public test data.

## Which file to get

- **A signed release** (strongest): the
  [GitHub Releases](https://github.com/OogaBoogaX/entropylab/releases) page.
  Download `entropylab.html`, `SHA256SUMS.txt`, `SHA256SUMS.asc`, `KEYS` and
  `entropylab.html.ots` into one folder.
- **The live site** (`entropylab.online`) is the latest signed release. It
  changes only when a new release is published, and its footer shows that
  release's version. Check it like a release: steps 1 to 4 below.
- **The preview site** (`preview.entropylab.online`) is built from `rock` on
  every merge and carries a `-dev` version (for example `v1.1.0-dev`). It has
  no release signatures: it is unreviewed development software, not for real
  funds. If you check it at all, use the `rock` checksum, attestation and
  timestamp (steps 1, 3 and 4). Its `SHA256SUMS.txt` and
  `entropylab.html.ots` are next to `entropylab.html` in the
  [`rock` branch](https://github.com/OogaBoogaX/entropylab/tree/rock), and
  each update replaces all three, so download them at the same time as the
  page.

## Version numbers

`rock` builds show `1.1.N-dev`. They are unsigned; `N` is the number of pull
requests merged since v1.1.0 up to the commit named in the footer, counted
from git history as first-parent merge commits only. A signed release shows a
plain `1.1.N` set by its release commit; the signers check `N` against the
merged pull requests with `scripts/release-version-check.mjs` before signing.

A version number alone never means a build is signed. Only the release
signatures over `SHA256SUMS.txt` prove that (step 2).

## Step 1: check the checksum

The checksum is a fingerprint of the file. If one byte changed, it would be
completely different. Open a terminal in the folder with your downloads.

**Windows** (PowerShell):

```powershell
Get-FileHash .\entropylab.html -Algorithm SHA256
```

Compare the long `Hash` it prints with the line in `SHA256SUMS.txt`. Upper or
lower case doesn't matter. Or let PowerShell compare for you. It prints
`True` when they match:

```powershell
(Get-FileHash .\entropylab.html -Algorithm SHA256).Hash.ToLower() -eq (Get-Content .\SHA256SUMS.txt).Split(" ")[0]
```

**Mac** (Terminal):

```sh
shasum -a 256 -c SHA256SUMS.txt
```

**Linux:**

```sh
sha256sum -c SHA256SUMS.txt
```

### Known issue: v1.0.0

The v1.0.0 **release downloads are consistent**: `entropylab.html` and
`SHA256SUMS.txt` name SHA-256
`bdf048ebbf9286a3b18998f28e1cccef1f9f9a0284a880c1864875f903adeb8d`, and
the release `SHA256SUMS.asc` verifies against that manifest.

The anomaly is in the copies committed inside the v1.0.0 git tag (and its
source archive). That tag-tree page is an earlier build with SHA-256
`3804d57898224b8cfccfcacc8aa7c32cd93d514896de7e045e14ed35c22cf2f7` and
footer commit `108becadc6824b08b59a34a721a33d7fcc6540c6`; its manifest
matches that earlier page and its stale signature file does not verify.
Verify the files downloaded together from the release page, not the tag-tree
copies. Rebuilding source commit
`c1037ba3a20d0c6db1b3265a7385b2944ce827e6` produces the release digest above.
The tag-tree artifact and the release manifest and signatures are pinned by
the [release-record regression test](../test/release-record.test.mjs).

**A good result** on Mac and Linux is `entropylab.html: OK`. Anything else
means the file is not the one that was published. Stop and don't use it.

A checksum alone only proves the file matches `SHA256SUMS.txt`. Someone who
could change the file could change that list too. Step 2 shows who vouches
for the list.

## Step 2: check the team's signatures (GPG, signed releases)

EntropyLab maintainers sign each release. Their signatures cover
`SHA256SUMS.txt`, the file that lists the hash of `entropylab.html`. The
release notes list who signed; v1.0.0 and its release candidates were signed
by all four maintainers below. If the signatures are good and your file's hash
matches that list (step 1), the file you downloaded is the one they signed.

> **Use the files from the release page only.** Download `entropylab.html`,
> `SHA256SUMS.txt`, `SHA256SUMS.asc` and `KEYS` together from the same release
> on the [Releases page](https://github.com/OogaBoogaX/entropylab/releases).
> Don't use `SHA256SUMS.txt` or `SHA256SUMS.asc` from the `rock` branch to
> check a release. Those files change between releases and won't match each
> other.

### 1. Install GPG

- **Windows:** install [Gpg4win](https://www.gpg4win.org/), then use PowerShell.
- **Mac:** install [GPG Suite](https://gpgtools.org/), or run `brew install gnupg`.
- **Linux:** usually installed already. If not, run `sudo apt install gnupg`
  (Debian/Ubuntu) or use your distro's package manager.

### 2. Import the signers' keys

Open a terminal in the folder with your downloads and run:

```sh
gpg --import KEYS
```

The `KEYS` file is a release download. It is not in the repository.

### 3. Verify the signatures

```sh
gpg --verify SHA256SUMS.asc SHA256SUMS.txt
```

You should see one `Good signature from` line for each signer who signed
the release (four for v1.0.0). Count them yourself: accept a release only
with good signatures from at least three different signers in the table
below, whatever the release notes say. Then check that each fingerprint GPG
prints matches this list:

| Signer | Primary key fingerprint |
| --- | --- |
| Portland.HODL (russeree) | `3428 CBB5 4C36 9D8A F14E  F600 C801 EE1D 5285 101E` |
| MrHodlX (YubiKey A) | `C36D 9A83 B04F 7932 3C6B  29B5 DC03 F375 9FF5 6A26` |
| MrHodlX (YubiKey B, spare) | `1354 C347 92FC 6C93 D5D1  B4A7 3C42 D062 7648 C3B5` |
| MrHodlX (interim, signed v1.1.0; revoked, superseded) | `DB19 EF73 4874 43AA EAC2  6687 17AB DC5F 9867 B54F` |
| MrHodlX (revoked) | `6443 4EE4 8A96 C38E 78B7  875F 4E7E 416E E17D 237C` |
| w-s-bitcoin | `542E CCA3 B5CB 74CE C957  29B3 92C2 1496 202E 3774` |
| timechainb | `63EF 760E E641 A585 16D5  4930 F0B7 D606 C6FD 9D52` |

MrHodlX's old key `6443 4EE4 …` is revoked: treat any signature from it as
untrusted, including its block on v1.0.0. MrHodlX signed v1.1.0 with the
interim key above, and signs later releases with a YubiKey key (A, or the
spare B); one signature per signer is expected. The interim key was retired on
2026-12-17 (revoked, reason superseded; it was not compromised). No release
after v1.1.0 should carry a signature from it. Its signature on v1.1.0 still
checks as good. The `KEYS` file in the v1.1.0 release predates the
revocation, so GPG only warns that the key is revoked once you also import
[`keys/MrHodlX-DB19EF73-revoked.asc`](../keys/MrHodlX-DB19EF73-revoked.asc)
from the repository. First check that the fingerprint `gpg --show-keys`
prints for that file matches the interim key's row in the table above. Then
import it and run the `gpg --verify` step again: a check run before the import
cannot show the warning.

MrHodlX's keys count as one signer. A signature does not count toward the
three when its key is marked revoked in the table, when GPG reports the key
or its signing subkey as revoked or expired, or when GPG reports the
signature itself as expired. The interim key's signature on v1.1.0 is one of
these: v1.1.0 now has two counting signatures, so use a current release
instead.

This table is the project's current list. When the project learns that a
signer's key is revoked or replaced, it marks the row here and updates that
signer's file under `keys/` in the repository. Read the table in
[this guide on the `rock` branch](https://github.com/OogaBoogaX/entropylab/blob/rock/docs/Verify_Your_Download.md)
when you check, not in a saved copy of this guide or an older copy shown at
a release tag or commit.

A release's `KEYS` file is frozen when the release is made. To let GPG warn
you as well, import the files from
[`keys/` on the `rock` branch](https://github.com/OogaBoogaX/entropylab/tree/rock/keys) before you verify;
`rock` is the right place for the table and these key files, though not for
the checksum files. First check that the fingerprint `gpg --show-keys`
prints for each file matches its row in the table. If you already ran the
`gpg --verify` step, run it again after the import: a check run before the
import cannot show the warning.

Portland.HODL and w-s-bitcoin sign with subkeys (`C0AF3AD083D6B40A` and
`EFBB6C556124B3DE`). GPG shows the subkey and its primary fingerprint, and the
primary fingerprint is the one to compare.

**What the results mean**

- **Three or more good signatures that count, each from a different signer
  in the table, with matching fingerprints, no `BAD signature` line, and no
  signature that GPG cannot check:**
  the hash list is genuine. With step 1's matching checksum, your file is the
  one they signed.
- **`WARNING: This key is not certified with a trusted signature`:** this is
  normal. It only means you haven't personally marked these keys as trusted in
  GPG. What matters is that the fingerprints match the table.
- **`Can't check signature: No public key`:** GPG does not have the key for
  one of the signatures, so it could not check it. Import the `KEYS` file
  from the same release (step 2) and run the check again. If the line is
  still there, stop. Don't use the file, and report it.
- **`BAD signature`, or fewer than three good signatures that count:** stop.
  Don't use the file. Download the release again and recheck, and if it still
  fails, report it.

Don't rely on fingerprints shown inside a copy of EntropyLab you haven't
verified. Compare them against this guide on GitHub or a maintainer's own
published key.

## Step 3 (optional): check that GitHub's CI built it

With the [GitHub CLI](https://cli.github.com/), version 2.68.0 or later:

```sh
gh attestation verify entropylab.html -R OogaBoogaX/entropylab --signer-workflow OogaBoogaX/entropylab/.github/workflows/ci-cd.yml --source-ref refs/heads/rock
```

A release number is set by the signed release commit and checked in the ceremony by `scripts/release-version-check.mjs`. `-dev` numbers count PR merges up to the footer commit.

A good result says the verification succeeded. It shows that this
repository's CI workflow, running on the `rock` branch, built exactly these
bytes, but not which source it built them from. Rebuilding the file yourself
checks that (see below).

Keep the two extra options. Without `--signer-workflow` and `--source-ref`
the check would also accept an attestation made by any other workflow or
branch in this repository. An older GitHub CLI stops with
`unknown flag: --source-ref`. Update it; do not drop the option.

## Step 4 (optional): check the Bitcoin timestamp

`entropylab.html.ots` proves the file's checksum existed as of a Bitcoin
block, independently of GitHub. With the
[OpenTimestamps client](https://github.com/opentimestamps/opentimestamps-client)
and a Bitcoin Core node (pruned is fine):

```sh
ots verify entropylab.html.ots
```

It checks the `entropylab.html` in the same folder. A freshly published proof can still be *pending*. Wait until
`ots info entropylab.html.ots` shows a Bitcoin attestation. Windows needs one
extra step; see [Verifying the download](../README.md#verifying-the-download)
in the README.

## Already have a verified copy?

You can rebuild the file yourself from the source commit in its footer, and
compare checksums. See the reproducible-build steps in
[Verifying the download](../README.md#verifying-the-download). Independent
rebuilds are listed in [Reproductions](Reproductions.md).

## If something doesn't match

Don't use the file. Download it again from the release page. If it still
doesn't match, report it privately as [SECURITY.md](../SECURITY.md)
describes.

## Verify the Calculations

The checksum, signatures, build attestation, timestamp and independent
rebuild check the file and its history. This optional sixth check asks
whether two independently written tools calculate the same result.

**Use only public test data.** Anyone can spend funds sent to these
addresses. Never fund this example or enter a real seed in a second tool.

1. Choose a separate offline Bitcoin tool that supports BIP39 seed phrases
   and BIP84 addresses. Verify its download using its publisher's instructions.
   Save the [BIP84 test vectors](https://github.com/bitcoin/bips/blob/master/bip-0084.mediawiki#test-vectors)
   for reference. Disconnect from the network and open both tools offline.
2. In EntropyLab, open **Keys** and choose **Seed phrase** and **12 words**.
   Enter the English word `abandon` eleven times followed by `about`.
   Leave the BIP39 passphrase empty.
3. Select **Bitcoin** in the network picker and **Native SegWit** (BIP84,
   single key). Expand **Advanced entry**, enter `0'` in **Account**, and
   confirm **Harden** is checked. Use branch `0` (Receive) and starting
   address index `0`, both unhardened. Choose **Derive Key**.
   Check the first two receive paths against the table and write down the
   corresponding addresses.
4. In the other tool, start from the same words and empty passphrase.
   Match the network, script type and full paths below. For each row, both
   tools should give the exact address shown, from the first character to
   the last.

| Receive index | Derivation path | Expected address |
| --- | --- | --- |
| 0 | `m/84'/0'/0'/0/0` | `bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu` |
| 1 | `m/84'/0'/0'/0/1` | `bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g` |

**Try a second example.** If both tools convert hexadecimal entropy
to English BIP39 words, start a fresh key in **Keys**. Choose **Number bases**,
**Hexadecimal (Base 16)** and **12 words**. In both tools, enter
`ffffffffffffffffffffffffffffffff` (32 f's).
The [BIP39 test vectors](https://github.com/trezor/python-mnemonic/blob/master/vectors.json)
give eleven copies of `zoo` followed by `wrong`. This checks the words only.
For other examples, compare only operations that both tools support.

**Using practice dice rolls?** Identical rolls can produce different words.
Both tools must agree on the number and order of rolls, how faces are
encoded, which results are discarded (rejection sampling) and any hashing.
If those rules differ, start both tools from the same resulting entropy
or use a published example above.

**If results differ, stop.** Check the input, conversion method, passphrase
(including spaces), network, script type and every path component. Check
that you used Receive instead of Change. Avoid assuming either tool is
right. A match gives confidence in these examples only. Other inputs can
still expose bugs, and a compromised machine can display expected results.
