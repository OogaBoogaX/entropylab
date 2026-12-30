# Security Policy

## Supported Versions

Only the most recent release receives security fixes. Users are encouraged to
always use the latest version, available from the
[releases page](https://github.com/OogaBoogaX/entropylab/releases) and the
[official website](https://entropylab.online).

| Version | Supported          |
| ------- | ------------------ |
| 1.1.134  | :white_check_mark: |
| < 1.1.134 | :x:               |

## Security Considerations

The offline AEXB verifier validates canonical message fields and slot-set
constraints on supplied objects, including objects changed after decoding.
Successful signature verification checks the supplied hashes and transcript;
it does not derive transaction hashes from a PSBT or establish an honest
host's randomness, secrecy, or live exchange ordering.

Host randomness (rho) remains sensitive after signing. A malicious signer using
an operator-known base nonce can expose the signing key if its operator later
obtains rho and the signature. With the corresponding account xpub and a
non-hardened derivation path, compromise can extend to the account private key.
Do not save, share or record real transcripts or paste them on a shared/recorded
screen. Clipboard copies can persist outside this page.

In normal and preview builds, tab hide, idle timeout and print clear the pasted
transcript and last-inspection cache and close its disclosure. Plain window blur
preserves them so the opening or PSBT can be copied from another window; other
revealed secrets and visible result panes are still concealed. End Session and
pagehide clear field/cache. Clearing is best-effort; browser/OS copies are outside
reliable erasure. A successful transcript check does not establish that host
randomness stayed secret.

Who EntropyLab defends against, what it checks against each of them, and
what it leaves to you: [docs/Threat_Model.md](docs/Threat_Model.md).

EntropyLab handles Bitcoin private keys, seed phrases, and other secret wallet
material. Original dice/input records plus their recipe can rebuild a wallet
and must be protected like seed phrases. Its security posture rests on the
following model:

- The tool is self-contained and designed for offline, air-gapped use. It does
  not intentionally transmit sensitive data to any server.
- The preview-only feature guide renders bundled, translated lesson text. It
  accepts known lesson IDs and keeps only lesson progress in page memory;
  it reads no wallet inputs, saves nothing in browser storage, and makes no
  network calls. Its download-verification link has a fixed GitHub README
  destination, opens a separate tab only on explicit selection, and sends no
  referrer or wallet data. That external documentation requires a connection;
  it is not required to read the bundled lesson offline. Pagehide (including End Session) clears progress and closes
  it; a back/forward-cache restore starts fresh. Only an explicit Open this
  tool action invokes normal released-tool navigation. A completed lesson
  is not a security verdict or an endorsement of the user's environment.
- The Security log below Important records initial browser-reported
  connectivity, connectivity changes, and detected browser translation.
  Its API accepts only fixed event codes, never arbitrary messages, errors,
  user input or wallet material. The last 100 events and local timestamps
  stay in page memory; pagehide (including End session) clears them. A
  back/forward-cache restore starts fresh and retains any latched translation
  warning. No status probe or log export is sent over the network or saved
  in browser storage. Browser connectivity does not establish internet
  reachability or a physical air gap, and the translation marker does not
  identify the translation service or prove what text it received.
- The hosted site registers a service worker only on the exact HTTPS
  `entropylab.online` or `www.entropylab.online` origin. It stores only the
  self-contained application entry points in a content-versioned cache so an
  iPhone Home Screen web app can reopen without a network. Navigation is served
  only from that current named cache; the worker has no network fallback,
  background sync, push, or notification handling. When the app is opened
  while connected, the browser checks the hosted worker for an update and may
  replace the cached application. Cached availability and the browser's
  Offline label are not proof of a physical air gap.
- The downloaded `entropylab.html` remains the recommended path for sensitive
  use. It is one self-contained file, does not register the hosted service
  worker from `file://` or another host, and should be verified before transfer
  to a dedicated computer that is disconnected from every network. Download
  checksums establish byte integrity; GitHub/Sigstore attestations establish
  build provenance, not device safety.
- The secure-context sanity check remains mandatory even for a downloaded
  file. Mobile file viewers may expose a different browser context from an
  HTTPS tab; success over HTTPS does not establish offline or downloaded-file
  support on that phone. A failed secure-context check points readers back to
  the local file on a trusted, air-gapped computer, not to the hosted calculator.
- EntropyLab's own secp256k1 curve operations (public-key derivation, ECDSA
  signing and verification in PSBT inspection, curve point math) and its
  cryptographic hashes (SHA-256/SHA-512/RIPEMD-160/HMAC/PBKDF2) run on
  bitcoin-core/libsecp256k1 (the library securing Bitcoin Core) and
  rust-bitcoin's bitcoin_hashes, compiled to WebAssembly from the pinned,
  lockfiled Rust crate in `entropylab-wasm/` and executed entirely in-process
  — no network access, and the module never generates randomness (signing is
  RFC 6979 with caller-fixed extra entropy). BIP32 extended-key derivation,
  BIP39 mnemonics, Base58Check, bech32m, and address/script construction run
  on rust-bitcoin's crates in the same module, except that the PSBT editor
  uses `src/js/script-builder.js` and the pinned `@scure/btc-signer` package
  for address-to-output-script conversion. That JavaScript package and its
  bundled dependencies are part of the production audit surface. Script-to-
  address rendering in the editor and flow visualizer uses the WASM facade.
  CI rebuilds the WASM from the committed Rust sources and tests the fresh
  modules before building the
  site. Those same modules are bundled with the HTML candidate for downstream
  source and browser tests, deployment, and the post-merge artifact commit;
  publication does not compile a second WASM copy.
   CI compiles these modules inside the pinned dev image (one linux/amd64
   rootfs, one Ubuntu snapshot, clang 18.1.3) and requires a second build in
   that image to match the bytes it publishes; the artifact commit and the
   Pages deploy wait for that check. Their digests are published in
   `WASM-SHA256SUMS.txt`. A host clang is a different compiler. The
   v1.0.0 `entropylab-wasm` and `vanity-wasm` modules are the bytes that
   three people rebuilt in that image at `cb55bd9` on three machines outside
   GitHub: Windows with WSL2 and bare-metal Linux on x86_64, and macOS on
   ARM64 (the image under Rosetta). v1.0.0's `psbt-wasm` module, and every
   module rock has published since (`qr-wasm` included), have no recorded
   rebuild outside GitHub. A release page's footer names the source commit
   to rebuild it from. The page committed inside the v1.0.0 git tag is an
   earlier build with a different footer and is not the release. See the
   [known issue](docs/Verify_Your_Download.md#known-issue-v100).
   The v1.0.0 release page has been rebuilt from that commit only by its
   author so far, on Windows (on the computer later found to be compromised;
   see [Release signing keys](#release-signing-keys)) and on Linux (in a
   separate hosted environment). No independent rebuild of it is recorded.
   [docs/Reproductions.md](docs/Reproductions.md)
   records each rebuild by commit. Build-host paths are remapped out of the
   binary. The image is the boundary: the page and the modules are
   reproducible inside it. Its Dockerfile pins the base image, the package
   snapshot and the tool versions, but the compilers in it are prebuilt
   binaries, trusted as a seed, and the built image is not itself
   bit-for-bit reproducible. This is not a full-source bootstrap:
   EntropyLab's Rust, clang and WASM toolchain has not been built from
   source, and no one has checked that such a build would give the same
   modules.
  iOS/macOS Lockdown Mode disables WebAssembly. Exclude the site in Safari
  or use a host that can compile WASM. There is no JavaScript secp256k1
  fallback; a host that cannot run the module is treated as broken.
- Vanity wipes its retained final child and fixed parent nodes in place;
  matching a copy of a node and wiping that copy is not sufficient. Regression
  tests scan WASM memory for independently derived nodes, private keys, and
  chain codes after a grind. Passing these vectors does not guarantee erasure
  of every compiler or crypto-library temporary; terminate the worker to
  release its entire WASM instance.
- Clearing a Key or Multisig station invalidates pending derivation work.
  Pagehide and persisted-page restoration also invalidate derivations and
  clear rendered seed-word grids, checksum choices, and brain-lab hex — and
  the secondary renderings of a typed transcript: the dealt-cards strip, the
  "show calculations" work-outs, the die-fairness panel, and the progress
  lines (which quote a rejected word or token in an error cue). The same
  boundary ends the whole PSBT/Nonce session (key bytes, paste fields, the
  parsed report and its rendered views), resets every Multisig tab, and the
  two body-level overlays — the expand editor (whose value can be an entire
  previous transaction) and the QR dialog — release their contents on close
  and on page hide because station wipes cannot reach them. Clearing the
  Journal empties the session's unsecured text: the snapshot (which can
  hold the whole session's recovery texts), the notepad, and the session
  log, including historical snapshots restored from a backup. Opening a
  complete journal file restores its saved sections; entry-only legacy files
  restore only entries. The
  Vanity source block drops the passphrase it displayed the moment the key
  pick is dropped. Journal teardown invalidates pending
  notebook and Key Manager imports at both file-read and decryption
  boundaries, and invalidates a pending complete-backup download. Changing
  the chosen journal file while it decrypts also discards that obsolete open.
  Obsolete completions cannot restore cleared state; this is
  not guaranteed erasure of immutable strings or browser-managed memory.
- Secret byte buffers are overwritten after use, on a best-effort basis. The
  WASM bindings zero every linear-memory buffer before freeing it
  (`el_free`/`psbt_free` use volatile writes) and erase their own secret
  temporaries — private keys, seeds, chain codes, mnemonics, passphrases,
  signing nonces, and HMAC/PBKDF2 blocks. The crypto module's Rust allocator
  also overwrites the full allocation before freeing it, including unused
  capacity and dependency-owned descriptor strings and secret-key map nodes.
  Reallocation copies the live prefix into a new block, then erases and frees
  the old block; allocation failure preserves the original block. This adds
  wiping work and temporarily requires both blocks during a resize. It applies
  to the crypto module, not the separate PSBT or vanity allocators.
  The JavaScript layer zeroes the
  `Uint8Array`s it is done with (`.fill(0)`, `HDKey.wipePrivateData()`),
  including temporary BIP32 serialized key/chain-code views after master
  derivation, child derivation, and extended-key import (also on failure).
  Returned HDKey nodes keep independent copies; this cleanup does not wipe
  caller-owned seed buffers. With the fixes merged in
  [PR #843](https://github.com/OogaBoogaX/entropylab/pull/843), rejected HD
  derivation paths also wipe the last intermediate private child created
  before the error; the caller-owned root remains usable. A derived wallet,
  a BIP-85 child, and each
  station's copy of a key hold their secrets only as byte arrays and HDKey
  nodes; words, WIF, xprv and hex text are built only where a secret is
  shown, copied or exported, or where a tool takes it as text. The layer also
  clears intermediate BIP32 path nodes, per-address child keys, and the
  PSBT/BIP-85/Silent-Payments session roots when a session ends or the page
  unloads (when `pagehide` fires, which browsers do not guarantee). The
  limits are structural: JavaScript strings, BigInts and DOM values
  (revealed secrets, typed input) cannot be overwritten, only dereferenced
  — the "(best effort)" the UI already states. Live dependency objects and
  by-value stack copies are outside the allocator's release boundary. The
  separate PSBT module retains pair-level heap residues inside rust-bitcoin's parsed
  structures and serde_json's value trees (its exports do wipe the
  whole-document copies — the assembled inspection JSON and the rebuilt PSBT
  bytes — before returning, and the suite scans for that; the small per-pair
  copies inside the dependencies remain until heap reuse).
  [What the page can and cannot erase](#what-the-page-can-and-cannot-erase)
  lists each case in plain language. Stack copies are
  handled separately: Rust frames spill arguments and temporaries into the
  WASM shadow stack, which lives in linear memory and is not erased when a
  frame returns, so the loaders of both the crypto module and the PSBT module
  wrap every export to zero the whole stack region once per task after any
  export ran (the Node suite asserts BIP39 entropy, the PBKDF2 passphrase
  salt, HMAC and hash inputs, and WIF keys are absent from linear memory once
  the task settles, and for the PSBT module that its stack region is zeroed
  and that the two whole-document copies its exports assemble — the
  inspection JSON and the rebuilt PSBT bytes — are gone once the task
  settles). None of this protects against a compromised machine.
- The on-screen result of any derivation can only be as trustworthy as the
  code that produced it. Review the source, build from `src/`, and test the
  tool with published vectors before relying on it.
- Wallet security depends on the quality and secrecy of the entropy, seed
  phrase, passphrase, or private key supplied by the user, and on the
  integrity of the machine it runs on.
- Silent Payment sender inputs use BIP-341 tweaked output-key scalars for
  P2TR key-path spends. Session-derived sender keys are handed over as byte
  buffers and wiped on success, construction failure, and partial resolution
  failure. The UI suppresses the vector API's private-key-sum diagnostic.
  Immutable BigInts and internal curve-library representations still depend
  on garbage collection; this is best-effort cleanup, not guaranteed erasure.
- Silent Payments (BIP-352) support is a calculator: it derives reusable
  addresses, sender outputs, and spend tweaks from user-supplied keys and
  pasted transaction data. It does not connect to a node, Electrum server, or
  indexer, and cannot detect payments on its own. BIP-321 URIs and BIP-353 DNS
  TXT records are printed from the derived code so you can publish them on a
  domain you control; the page never resolves names, never fetches
  silentpayments.net, and ignores Lightning parameters in a URI. When a URI
  includes an ordinary Bitcoin fallback address alongside `sp=`, sender
  outputs use the selected Silent Payment instruction and the results show
  the unused fallback as escaped text. That fallback is not validated or
  used to construct an output.
- Inscription envelope detection is a parser of witness/tap-leaf scripts. It
  does not render inscription media, assign sat numbers, or contact an indexer.
- The preview [PSBT Inspector](src/js/app.js) routes PSBTv2 Silent Payments
  to a [keyless BIP375 check](src/js/sp-psbt-check.js) and flags BIP375
  fields in v0. It checks BIP374 proofs and compares BIP352 scripts using
  the supplied recipient and input data. A coordinator can change that
  recipient and supply a consistent script. Compare the address and amount
  against an independent request. A claimed label is not checked; a proof
  fitting only a listed key on an ineligible input is displayed separately
  and excluded from the proof count without changing the headline verdict.
  Its share is not used in output derivation. The Inspector rejects negative amounts
  and totals above 21 million BTC across all outputs, including change.
  Witness-only previous outputs are claims. They prevent a complete
  Inspector verdict unless every input is Taproot with a known
  SIGHASH_DEFAULT or SIGHASH_ALL policy: BIP341 signatures without
  ANYONECANPAY commit to all previous scripts and amounts. That exception
  depends on actual Taproot signing and is not proof of the previous
  outputs. The keyless path requires a decoded global map identifying
  PSBTv2 and clears both manual secret fields without loading the supplied
  key or passphrase. A failed early decode follows ordinary key handling.
  The [report](src/js/sp-psbt-view.js) does not establish ownership, fee,
  signature validity, chain state or the safety of signing. It does not run
  the v0 signer or fee-bump comparisons. Missing scripts, unchecked proofs
  or exceeding the Inspector limits cannot produce a successful verdict.
  See [Inspector cases and transaction vectors](test/sp-psbt-check.test.mjs).
- PSBT analysis is explicitly bounded. EntropyLab does not independently fetch
  or verify previous outputs, its output-ownership search covers only the
  displayed account/address range and supported script types, RFC 6979 replay
  needs a matching session key plus a supported SegWit v0 digest, and a
  signature on a script containing OP_CODESEPARATOR is reported as
  unverifiable rather than verified or replayed. The
  [signer-audit verifier](src/js/psbt-signer-audit-verify.js) checks supported
  legacy and SegWit v0 ECDSA signatures with SIGHASH_ALL, plus Taproot key-path
  and tapscript signature records with SIGHASH_DEFAULT or SIGHASH_ALL. Other
  script shapes and sighash types, finalized Taproot script paths, and
  annex-carrying signatures stay unverified. Finalized-field checks also
  validate sibling scriptSig/witness fields already present in the sent PSBT,
  require matching sent/returned UTXO claims, and never report valid when the
  transaction cannot be serialized or the decoder caps verification. Their
  decoding, script resolution and signatures share bounded work, with sibling
  results reused rather than charging signatures twice. These checks follow
  consensus, not relay policy: uncompressed SegWit v0 keys and unused legacy
  stack items may be valid, while witness CLEANSTACK, NULLDUMMY and scriptSig
  size limits still apply. See the `final follow-up` regression cases in
  [the verifier tests](test/psbt-signer-audit-verify.test.mjs).
  The preview [input audit](src/js/psbt-signer-audit.js) shares the change
  check’s derivation budget and requires every path naming the loaded
  fingerprint to match the declared script. A full previous transaction
  must match the outpoint. When both declarations exist, their amounts
  and scripts must agree. See the [input cases](test/psbt-signer-audit-inputs.test.mjs).
  Repeated BIP340 nonces are still
  checked, although those nonces cannot be replayed like RFC 6979 nonces.
  The report marks these cases
  incomplete; a completed individual check is not a security conclusion for
  the transaction.
- The preview Inspector can request intermediate values from the
  [same commitment check](psbt-wasm/src/verify.rs) used for ordinary
  verification. The [trace tests](test/psbt-tap-commitment.test.mjs) compare
  both modes, including failed proofs. Only a verified commitment can
  support an inference about the internal key of the claimed output.
- With the fixes merged in
  [PR #843](https://github.com/OogaBoogaX/entropylab/pull/843), PSBT and
  raw-transaction nonce analysis refuses an inspection requiring
  more than 32,768 same-r candidate-pair comparisons across all nonce groups.
  This bounds collision-driven pair allocation; it is separate from the
  digest-reconstruction budget. Even benign repeated signatures can exceed
  this resource limit. Refusal clears the attempted report and surfaces an
  error, without recording a nonce verdict. Repeated-nonce warnings suppress
  the no-repeat assurance in both report formats.
- The optional ECDSA nonce-history file is an explicit user download and never
  uses browser storage or the network. It contains check timestamps, master
  fingerprints when available, raw `r` values, domain-separated SHA-256
  identity tags for exact signing keys and verified message digests or source
  contexts, plus verification flags; it does not contain raw PSBTs,
  transactions, signatures, public keys, or digests. This is
  correlation-sensitive metadata and should stay offline. The master
  fingerprint is descriptive; comparisons use the exact signing-key tag, since
  one wallet can have many child keys. A confirmed alert requires the same
  key/`r` pair with different verified message tags; otherwise the result is
  only a warning. The current implementation covers ECDSA, not Schnorr.
- The preview address checker accepts public scripts. Complete address
  templates can have the same length as private material, so the screen
  cannot identify every secret. A single-character edit to an incomplete
  template can temporarily leave ambiguous hex in the field without a
  verdict. Paste, drop and blur run the full screen. Recognized seed text,
  Standard SeedQR and bare keys are refused. Never enter a secret here.
- In auto mode the PSBT editor's output-script builder reads a
  whitespace-free token of 25 to 64 characters with at most two symbols, and
  no `/`, `:` or `@`, as an address and refuses it unless it decodes; a
  token starting with 1, 2, 3, m or n is read as an address from 21
  characters. A mistyped address of that shape errors instead of becoming
  OP_RETURN text. Bare hex counts as a raw script only when it is
  even-length, contains an a-f digit and does not read as a Base58 address;
  a `0x` prefix always marks raw script. Text that carries whitespace, a URL
  or e-mail separator, or three or more symbols is never read as an address,
  and neither is a token shorter than those floors, so a mistyped address
  outside the shape still becomes text; inspect the resulting output before
  use.
- OP_RETURN detection is a parser of output scripts. It does not create
  data-carrier outputs, assign protocol meaning, or contact an indexer.
- The published `CID.txt` is CIDv1 (raw, sha2-256) of the release
  `entropylab.html` — the same digest as `SHA256SUMS.txt`, written as an IPFS
  name. The calculator never speaks IPFS: no node, no gateway, no IPNS, no
  `fetch`. Retrieving the file by CID is an online-machine step; verify
  `SHA256SUMS.txt` before moving the HTML onto an air-gapped computer. Do not
  publish seeds, xprvs, or other private material to IPFS.
- After each merge to `rock`, CI submits the tested `entropylab.html` digest
  to OpenTimestamps calendars and commits `entropylab.html.ots`. A pending
  proof is a calendar receipt, not a Bitcoin timestamp; a scheduled job
  upgrades it once a calendar has a block attestation. Verify upgraded
  proofs with `ots verify` against a local Bitcoin Core node. The calculator
  never stamps, upgrades, or fetches calendars.
- The session Journal (notepad, session snapshot, debug log) lives only in
  this page's memory. It is never written to `localStorage`, IndexedDB, or the
  network. Closing or hiding the page discards it with the other secret
  fields. Notes, Keys, and Session share the Journal's password setting.
  Complete backups and recovery section exports reuse its encryption keys;
  there is no per-section switch to plaintext. Debug log exports use the same
  protection setting. If the Journal was created
  without a password, its encoded downloads have no access protection.
  New log events record tool names, timestamps, public fingerprints, and
  allowlisted settings. Freeform derivation paths record only that a change
  occurred, so a private value pasted into that field is not retained in the
  log. Seed phrases, xprvs, and other secret input fields are excluded.
  Historical events imported from a backup are unverified literal text and
  may contain secrets; this exclusion applies to newly recorded events.
  Displayed/copied/exported fields escape controls, backslashes, and invisible
  Unicode formatting or separators; stored backup fields remain literal.
  Opening a backup combines its events with this session's events without
  trusting timestamps or deduplicating records, then applies the retention
  bounds and combines discarded counts. Entry-only files preserve this
  session's existing log as well.
  The debug history is bounded by 10,000 events and 512 KiB of serialized
  UTF-8 JSON event data, with each event field limited to 300 characters.
  Runtime eviction removes the oldest events and increments a visible
  discarded-event count. Complete-backup parsing rejects invalid counts,
  oversized fields, or a log exceeding either bound; it never silently trims
  an imported log. Older backups without a discarded count default to zero.
  The whole-document and encrypted-file limits are unchanged. The displayed
  400-event page does not limit Copy, Export, or complete backups.
- Inserted multisig note references contain only a descriptive name,
  threshold, and ordered public co-signer fingerprints, with missing origins
  retained as unknowns. They never install wallets or identify keys for
  derivation. Import validates reference thresholds and fingerprint shapes;
  ordinary note text remains untrusted text, never HTML.
- The Journal's **Clear journal** control requires an explicit discard
  choice. Its confirmation also offers a backup download and Cancel; both
  preserve the open Journal. Starting a download does not prove the browser
  saved the file, so it never automatically clears the Journal. Confirmed
  discard wipes the Journal's password, entries, notes, pending and archived
  key inputs, snapshots, and log on a best-effort basis. Keys still open in
  Key Station and its unfinished draft remain available. Pagehide cleanup
  remains unconditional and does not open this confirmation.
- A complete Journal download seals entries, notepad pages, managed/ignored
  source inputs (including an unfinished Key Station form), saved historical
  snapshots, the current private recovery snapshot, and the log in one
  authenticated payload. The on-screen reveal
  controls independently govern current and historical display, copying,
  and separate snapshot exports; they do not omit recovery material from a
  complete backup. Unfinished inputs are captured verbatim and restore as
  unverified pending inputs with fresh IDs; they cannot overwrite an existing
  draft or install cached outputs. Empty forms are excluded. Journal creation,
  opening, and collection refuse an overflowing input inventory or an active
  key derivation before changing state. Standalone derivation has no Journal
  inventory limit. Revealing one report never reveals the other. Live snapshots
  mark private labels and values at their formatting sites; only those explicit
  ranges receive private field styling. Saved and opened snapshots recognize
  the app's report headings and field layout for display styling only. This
  does not validate keys, infer wallet state, or establish trust in the saved
  contents. Unknown report text remains plain, and all text is inserted as
  literal text nodes, never HTML. The entire saved report stays behind its own
  reveal control and private copy path, regardless of individual field colors.
  Formatting preserves the exact report text used by copy and export and adds
  no metadata to the backup or export format. It uses document
  version 3 inside the unchanged version 2 encrypted
  envelope; entry-only version 2 documents remain readable. Every component
  is parsed and bounded before installation. Complete backups allow up to
  2,097,152 UTF-16 code units of combined plaintext, providing room for the new
  sections around legacy records. Legacy documents and individual fields keep
  their existing 1,048,576-unit limits. Downloaded JSON still cannot exceed
  4 MiB; UTF-8 expansion and envelope overhead can exhaust that limit sooner.
  A larger backup is refused
  rather than silently truncated. Imported snapshots are untrusted historical
  text and remain concealed until revealed; they cannot install live wallets
  or session state. Backup-only snapshots omit recomputable HD address/WIF
  rows and multisig address rows while retaining root/seed/account recovery
  material, descriptors, and BIP-85 child secrets. Formatter failure refuses
  the backup. Existing historical text is never truncated. An optional validated
  offset identifies the most recent appended report for comparison only;
  a changed capture time alone or an empty restored session adds no duplicate.
  New derived reports preserve all earlier recovery text within the same limit.
  Historical snapshot text is retained by default. An
  explicit, confirmed removal drops it from this Journal's display and future
  backups without changing the current session, notes, or key inputs. A
  confirmation captured before Journal Clear or replacement cannot remove
  a newer snapshot; downloaded files are unaffected. The no-password
  acknowledgement applies to the entire backup. Restored key inputs still
  require fresh derivation, including when
  the backup was password protected. The whole backup always uses the
  Journal's password setting. Historical entry-only records remain readable
  and are preserved in complete backups; the interface no longer creates
  manual entries or duplicates derived keys into new entry records.
  Editing an existing record is explicit. Temporary fields are scrubbed when
  editing ends, and stale callbacks cannot change a replacement Journal.
  Changing recovery material removes its unverified historical wallet link.
  Complete backup refuses an open record editor so an unsaved draft cannot
  be mistaken for backed-up content. Section exports, including Debug log,
  follow the same Journal password setting. The read-only Session report
  viewer accepts only authenticated snapshot or debug log exports using the
  open Journal's keys, bounded by the same 4 MiB file limit. Report contents
  are untrusted literal text and start concealed, regardless of export kind.
  Revealed text uses the shared private copy path. Close, automatic concealment,
  Journal Clear, and pagehide drop the viewer's text and invalidate pending
  reads; it never installs wallets or appends imported report text to the log.
  Clear debug log offers Export first, Clear, and Cancel. Export first leaves
  the data intact and requires a separate explicit Clear after download handoff;
  dismissing the dialog invalidates its pending export. It rejects stale confirmations after
  Journal replacement or teardown. It scrubs the old events on a best-effort
  basis and starts a fresh log with one clear event. Pending exports cannot
  hand off the old log after Clear, and pending copy/export outcomes cannot
  repopulate it. A pending native clipboard rejection cannot start a fallback
  copy of the cleared log. Clearing cannot retract text already sent to the clipboard
  or files already downloaded. Copy and export capture all retained events
  before recording their own outcome. A download-started event confirms only
  browser handoff, not a saved file. Exports retain the `session-log` envelope
  kind for compatibility.
- Keys lives behind the same unlocked Journal gate. Its `.elkeys`
  exports reuse the Journal's deterministic export encryption and optional password;
  the Key Manager does not generate a salt, nonce, password, or key material.
  Key exports include all available and archived source inputs; there is no
  inclusion selection that silently changes export scope. Version 2 vaults
  store source inputs/settings, not cached wallet results.
  Both version 1 and 2 imports discard cached results, claimed identities,
  file-local IDs, and any claimed verification state. A present portable
  passphrase must be a string; malformed passphrases reject the complete file
  before preview or mutation, including when they occur in archived inputs.
  The import preview names the inputs and counts archived entries. Confirming
  installs them and derives active inputs; archive-only files stay archived.
  Canceling the preview installs
  nothing. Imported and restored inputs, including archived entries, cannot
  supply wallet outputs before fresh derivation. A complete backup restores
  active inputs as pending and keeps archived inputs archived; **Derive all
  pending** starts derivation of the pending inputs. **Restore and derive**
  uses that same fresh-derivation path for one archived input set, preserving
  the restored inputs if derivation fails or stops.
  Derivation uses each input's saved chain and rejects unknown chains or a
  chain incompatible with the input's network family.
  Import matching uses the freshly derived full-root identity or a single
  key's compressed public key, never a four-byte fingerprint or a file's
  claimed identity. Ordinary manual single-key derivation is unchanged.
  Exact setup reuse also requires
  matching network, scripts, derivation paths and ranges, purpose settings,
  and recovery capabilities. It preserves the existing station object and
  archives the imported source inputs. If a reviewed draft changed those
  inputs, reuse also preserves the corrected inputs as a distinct archive
  entry; archive capacity is checked before either source is consumed.
  A different setup requires a choice
  to keep the existing setup, add a separate one, or stop the remaining
  derivations. Keeping the existing setup leaves the imported inputs pending.
  Account-level imports without a comparable full-root identity are appended
  conservatively rather than used to replace a key.
  Failed, skipped, and unprocessed inputs remain pending; completed keys
  remain when a batch stops. Existing low-entropy and fingerprint-collision
  checks still apply.
  Re-derivation proves consistency with the supplied inputs, not that the
  sender lacks a copy of the key or that the inputs have adequate entropy.
  During a batch, the unfinished Key Station draft remains a live owner of
  its secret material while temporary inputs are derived. Completing or
  stopping the batch restores that draft and the previous station selection;
  it must not wipe material the draft still owns. Reviewing an input for
  manual editing asks before replacing a nonempty draft. A reviewed draft
  keeps its saved chain and setup checks after its original inputs are
  archived or cleared from Journal. Exact reuse after Journal Clear keeps
  the reviewed inputs in the draft and uses the existing key without
  creating another tab or reopening Journal. Import, archive, and restore refuse
  competing derivations; obsolete restore callbacks cannot revive removed
  inputs. Journal Clear
  cancels the batch and restores the draft before clearing Journal content.
  End Session and pagehide instead clear the retained draft along with the
  other session secrets. Pending decisions are dismissed and obsolete work
  cannot commit after teardown. Temporary input copies and dropped wallet
  buffers are cleared on a best-effort basis; the browser-memory limits
  below still apply. Archiving is limited to detached inputs and does not
  unload live Key Station keys; restoring them requires fresh derivation.
- The Entropy Journal notebook holds entropy the user
  already produced, not a password manager and not a key generator. The
  AES-256-GCM key is PBKDF2-SHA-256 (600,000 rounds) of the optional password
  the user types, with the salt derived from the password itself; the IV is
  HMAC-SHA-256 of the plaintext under a second derived key. The file is
  therefore a deterministic function of the password and backup content — the
  journal never calls a CSPRNG. The trade-off is brute-force cost: anyone
  holding a password-protected file can test passwords at 600,000 SHA-256
  rounds per guess, so a password should have real length. An empty password
  is allowed to preserve a frictionless local workflow and the same file
  format, but it provides no access protection: anyone with the file can open
  every saved section by leaving the password blank. The plaintext never goes to
  localStorage, IndexedDB, or the network.
- Low-entropy dice and card transcripts are accepted intentionally so the
  calculator can be used for deterministic tests, demonstrations, and
  recovery experiments. EntropyLab does not claim that hashing a short input
  makes it secure. When the entered transcript is below the recommended
  entropy target, the result displays a prominent warning with the estimated
  supplied entropy and says to use it only for testing. Both hashed-dice
  methods recommend 100 rolls for a 24-word seed; 99 rolls still trigger the
  below-recommendation warning. Users who intend to
  secure funds must meet the displayed roll/card recommendation and verify
  their procedure independently.
- Input bit counts are capacity estimates under source assumptions, not
  measurements of unpredictability. Dice estimates assume independent fair
  rolls; card estimates assume uniform shuffles and independent reshuffles.
  The Pearson χ² panel checks only face frequencies: even a predictable
  repeated sequence can receive no frequency warning. Its percentile is not
  a probability that the source is fair. Neither a favorable frequency result
  nor a valid BIP39 checksum certifies safe key material. Hashing does not
  increase the entropy supplied by the user.
- Brain wallet — lab hashes the exact UTF-8 text with unsalted SHA-256 and
  treats the digest as BIP39 entropy. Guessable text is stolen coins. A valid
  24-word mnemonic from that hash is not the same wallet as hashing the text
  as a Bitcoin Core private key, and it is not a backup of a Core hdseed or
  address key. The private-key brain-wallet mode remains a separate scalar
  path.
- The vanity grinder (Vanity tab) is deterministic and works only on a Key
  Station key: a counter either extends that key's BIP39 passphrase (base-62
  odometer characters) or selects its BIP32 account index, and every
  candidate is derived the standard way (PBKDF2 seed, BIP32 path), so it
  invents no entropy and every result is a setting of a wallet the user
  already holds. A found passphrase is still a BIP39 passphrase: the words
  alone no longer recover the wallet, and the tab says so before Update key
  writes it back to the key. The key's seed words (passphrase grind) or the
  parent node above the account (derivation grind) are handed to the page's
  own Web Workers and wiped with the run. Found passphrases live only in page
  memory, are masked until revealed, and are dropped by the same
  pagehide/bfcache clearing as every other secret.
- BIP-85 children are a deterministic transformation of the parent BIP32 root,
  not newly generated entropy. A BIP-39 passphrase, when present, is part of
  that root (the same rule COLDCARD uses). Anyone who has the parent seed,
  the exact passphrase, the application, and the index can reproduce every
  child; protect the parent for the combined value of all derived wallets.
- The preview Lightning pilot keeps phrase and passphrase inputs inside
  a static sandboxed frame with an opaque origin. Its disposable worker
  receives the inputs there. Only a public node key, sizing and lifecycle
  messages cross back to the page. The host validates the sending window,
  opaque origin and payload. Clear, network changes and reconnection
  replace the frame. Page exit and End Session remove it. Offline status
  is a browser signal. A compromised parent could substitute a different
  form, and browsers do not guarantee separate processes or memory erasure.
- The Lightning tab deciphers LND aezeed cipher seeds and derives node
  identity keys in WebAssembly; it never creates seeds. The scrypt KDF runs
  at LND's parameters (N=2^15, r=8, p=1) and both scrypt exports bound the
  parameters — a 32 MiB working-buffer cap and p ≤ 16 on `el_scrypt`, only
  LND's two legitimate parameter sets on `el_aezeed_decipher` — because WASM
  linear memory never shrinks, so an unbounded call would grow the heap
  permanently (32 MiB after the first production decode) or trap on
  allocation failure and take every export down with it. The scrypt crate
  does not zeroize its working buffers, so the exports overwrite them after
  every call by re-allocating and wiping the same sizes; without that scrub,
  the buffer's first block retains one PBKDF2 iteration of the passphrase,
  which would let a later reader of page memory test passphrase guesses
  without paying the scrypt cost. The vendored AEZ v5 module
  (MIT-licensed, not public domain; see `entropylab-wasm/src/aez/mod.rs`)
  erases its expanded key schedule on drop and its key-expansion hasher
  after use, and a wide zeroing stack frame runs before the exports return
  to overwrite spilled frame temporaries. The Node suite asserts the derived
  key and the scrypt buffers are absent from linear memory after a decode;
  closing the tab remains the only guaranteed erasure.
- The Codex32 tab (held back from release navigation) is a BIP-93 MS1
  calculator: checksum completion, secret recovery and share derivation are
  checksum math and Lagrange interpolation over exactly the strings the user
  supplies, so it never splits a fresh seed or reads randomness. Only 16-,
  32- and 64-byte master seeds are accepted, which keeps their complete and
  checksum-free string lengths disjoint: a mistyped complete 16-, 32- or
  64-byte string is refused instead of being completed into a different
  seed, and a failed checksum is never repaired by substituting characters.
  Completing a missing checksum requires the user to choose the expected
  seed size from their source records; a missing or mismatched size is
  refused. A 61-character input is ambiguous between a complete 24-byte
  string and a 32-byte header and payload. Valid 24-byte strings are refused;
  a mistyped one can still complete into a different seed if the user
  incorrectly chooses 32 bytes. The size must not be guessed from the input
  length. Editing the strings, expected size or target index clears the
  previous result and error. Derive
  refuses index `s`, which would reveal the secret; CW1 and CX1 strings are
  refused. Codex32 results start concealed. Revealed results cannot be
  selected and copy only to EntropyLab's clipboard. Conceal removes their
  text from the page and clears that clipboard; End Session and pagehide
  clear the inputs and overwrite the result bytes held by the calculator.
  As elsewhere, this cannot erase browser-managed copies. See
  [Codex32 regression tests](test/codex32.test.mjs) and
  [browser checks](test/browser-suite.html).
- The single-file design inlines all scripts (`script-src 'unsafe-inline'`),
  and the secp256k1 WebAssembly module adds `wasm-unsafe-eval` to the
  content security policy: Chromium and WebKit engines refuse to compile a
  WebAssembly module from JS without it. Application scripts are still all
  bundled at build time, so any inline script injected after packaging is
  outside the threat model this policy addresses.
- Material involving loss of funds (incorrect derivations, exfiltration of
  secret data, injected script execution in the generated HTML, unexpected
  network egress) is treated as a security issue.
- The Android wrapper in `android/` embeds the pinned v1.1.134 release
  `entropylab.html` (vendored bytes, SHA-256
  `196c3631db359ecd183359cab478a438a8e92876aedfa0c256271ade3a4efb5c`).
  The [pin procedure](android/README.md#updating-to-a-future-release)
  verifies the signed checksum against keys and fingerprints from a trusted
  upstream checkout rather than the release's own `KEYS`. Its offline
  guarantee is enforced by the platform: the manifest requests no permissions
  (including `INTERNET`), the WebView blocks network loads and refuses any
  load that is not the bundled asset, backups and device transfer are
  excluded, and a SHA-256 pin check fails closed at build time and again
  before the calculator opens. The wrapper adds the Android WebView
  (Chromium) to the trusted computing base — a WebView or WebView-update
  compromise is a risk the plain HTML path does not carry. It is a
  non-debuggable, unsigned release build with WebView debugging explicitly
  disabled. It has not been tested on a physical device.
  Declared rotation/size/keyboard changes redraw the live WebView without
  persisting its calculator session. Saved-state bundles contain no view or
  calculator state. Genuine backgrounding still removes the task and kills
  the process; destruction detaches and destroys the WebView. Process death
  or unhandled recreation starts at the launch screen. Callback tests use
  Android test doubles; real device lifecycle and erasure remain unproven.

### Preview-only BIP322 message verification

The verifier checks the message commitment and signatures for supported
script templates. It does not execute arbitrary Bitcoin Script. Unsupported
paths and active challenge time locks cannot return a valid result. Relative
locks on additional proof inputs are advisory. The deprecated
compact signature format checks only P2PKH. A finalized proof of funds
can include a message, outpoints and amounts provided by its author.
Verification does not consult the chain, confirm a balance, establish that
outputs are unspent or prove the signer's identity. No signing key is needed.

### Released PSBT QR transport

The existing PSBT reader accepts static base64/hex, UR and PSBT-only BBQr
(`H`, `2`, `Z`). It reuses the existing QR pixel decoder and UR collector;
there is no second camera stack or new runtime dependency. The bounded,
synchronous raw-DEFLATE decoder for BBQr `Z` limits history to the format's
1024-byte window. Compressed input and decoded PSBTs are each capped at
1 MiB, with at most 1000 parts and a separate QR-text limit per frame.
Wrong types, conflicting parts, malformed compression and over-budget input
are refused. A valid static PSBT cannot replace a partial UR/BBQr transfer;
that mismatch stays terminal until reset. Pasted transfers refuse every
token after completion, even an identical duplicate.

QR transfer can avoid mounting shared removable media or connecting a USB
data device to an offline machine. It still feeds untrusted data through
the browser and decoders: it is not protection against a compromised host
or parser vulnerabilities. Payloads are never evaluated as code or rendered
as HTML, and transport completion is not transaction approval.

BBQr has neither an end-to-end checksum nor a transfer ID. Same-header,
same-length fragments from different transfers cannot always be detected.
PSBT magic and a successful parse do not authenticate the source. The
receiving tool's PSBT-version and transaction checks still apply. Independent,
hash-pinned SeedSigner and Coinkite corpora and their development-only
regeneration commands are documented in `test/fixtures/psbt-qr/README.md`.

### Preview-only QR observation

The local QR prototype accepts bounded, checksum-validated AEXT UR messages for
one session; conflicts cannot replace captured stages and no full verdict is
shown before stages 2, 3 and 4 are present. Camera frames and transcripts are
kept in accessible memory only, with no automatic file, clipboard, Journal or
browser-storage writes. Camera access is a separate permission probe whose tracks
are stopped without scanning, including late/cancelled requests. Stop releases
camera tracks; Clear capture, End session and leaving the page retire captured
data. Completion automatically wipes captured buffers and clears the inspector
transcript before showing either result; only non-secret verdict metadata remains. Clearing is best effort
and cannot erase browser/OS copies. The decoded text is untrusted input and is
never rendered as HTML or included in error messages. Transcript metadata is
private, and complete signatures may permit broadcasting the authorized payment.
Stage 3 also contains rho: it must remain confidential after completion. A
malicious signer can use an operator-known base nonce; its operator can recover
the signing key if they later obtain rho and the signature, even when transcript
verification passes. Raw transcript export is therefore excluded from this
prototype. Live capture adds the browser to the trusted environment holding rho;
RAM-only operation reduces retention but does not guarantee erasure.
This remains an observer, not an enforcement boundary against a compromised host.
Camera pixels use the shared quircs WASM decoder and its preview worker. Camera
stop/restart, disconnect, Clear Capture and completion retire the worker through
its scrub/terminate lifecycle; stale replies cannot enter a capture. Accessible
pixel and returned payload buffers are wiped. Retirement requests a scrub, but
waits up to four seconds while busy, or 250 ms while idle, for an acknowledgement.
The shared decoder returns a scrub result, which the observer does not currently
surface; an unresponsive worker may be stopped
before it scrubs transferred frames or WASM memory; termination does not prove
zeroing. Immutable decoded strings and browser/OS copies cannot be reliably
zeroed either. Camera cleanup continues even if decoder retirement throws. The
shared UR collector handles fountain assembly and wipes retained fragments on
completion, conflict, invalid assembly or reset. The observer preserves its
narrower type, frame, fragment and message limits and canonical CBOR envelope
checks. The checksum field additionally accepts the reference encoder's fixed-width
uint32 form even for small values; other fields retain canonical checks and the
assembled message must still match its CRC. Nonzero fountain padding is refused. Clear Capture and End Session reset
the collector. Foundation Devices-derived UR notices remain under `src/licenses/`.

The QR observer's current preview also checks every supplied signature slot
against a BIP143 SIGHASH_ALL digest independently reconstructed from the stage-3
PSBT. A transcript-only pass cannot bypass this check. This validates supplied
slots under the PSBT's UTXO claims, not complete input coverage, wallet ownership,
chain-state availability, destination/fee approval, coordinator policy, or the
actual broadcast transaction. Both results require explicit acknowledgement via
Clear Capture; Escape/backdrop cannot dismiss them. Acknowledgement resets the
result but does not make a failed transaction safe. Optional post-capture transcript
transfer was removed because completed transcripts are no longer retained.

The QR observer supports PSBT v0, SIGHASH_ALL, native P2WPKH, P2SH-P2WPKH,
native P2WSH standard m-of-n multisig and P2SH-P2WSH standard m-of-n multisig.
All input contexts are checked. Already-finalized inputs are refused with
`TRANSACTION_ALREADY_FINALIZED`: a conservative observer scope limit, not a
tamper finding. Existing partial signatures do not by themselves finalize an input.

The pasted transcript follows the confidentiality lifecycle described above:
plain window blur preserves it; tab hide, idle timeout and print retire it.
QR capture still pauses on every conceal trigger, including blur. Incomplete
captured messages remain in memory until Clear Capture, End Session or page exit.
Clearing remains best-effort.
Coverage counts/indexes retained in the result are transaction metadata, not
cryptographic secrets; Clear Capture retires that result too.

### Preview-only wallet labels

[Wallet labels](src/js/bip329-view.js) are session data shared across MS
Station tabs. Treat files as private and untrusted. Anyone who knows the
recipient xpub can write a BIP138 backup. The [reader](src/js/bip138.js)
still requires the descriptor to name the opening key when present. A rejected
descriptor withholds every label. Locked or invalid UTF-8 label data does
not prevent a valid descriptor from opening. Labels alone carry no such
binding, and a matching descriptor does not authenticate labels. The
[review step](src/js/bip329-view.js) warns about this for every backup that
brings labels. It shows counts and conflicts, not all new records. Import only
trusted backups and review the exported records offline before trusting them.
A label, origin or spendability flag proves neither ownership nor permission
to spend.

The [importer](src/js/bip329.js) checks references and metadata, limits
input and merged output, skips malformed records and stages changes before
replacement. It warns when an incoming record marks an output as spendable
and the session or proposed earlier record marks that same output as frozen,
regardless of origin. Distinct origin records stay distinct.
See [accepted and rejected examples](test/bip329.test.mjs).
A BIP392 scan expression contains a private scan key. The [online
lock](src/js/app.js) treats the whole label file as potentially private,
regardless of selected network. The less-safe online override also applies
here. The panel clears on session wipe or when the lock refuses access.
Conflict details use text nodes, request no browser translation, mask scan
references and clear on conceal. Label keypaths accept validated x-only
keys in Taproot descriptors without changing wallet.dat disclosure rules.
Free-form labels can themselves contain secrets. Never put secrets in labels.

File buffers and temporary export bytes are cleared on a best-effort basis.
JavaScript strings, parsed objects, browser-managed copies and downloaded
JSON Lines files cannot be erased by the page. Exports are unencrypted.

### Preview-only Seed XOR

The preview Seed XOR tab restores checksum-valid English BIP39 parts of the same
12-, 18-, or 24-word length by XORing their entropy bytes and calculating the
result's new checksum. It rejects malformed phrases, bad input checksums, and
mixed or unsupported lengths. The library accepts two or more parts, including
duplicate and all-zero-entropy parts as Coldcard does; the tab accepts the two
to four parts Coldcard's Split Existing menu produces. Duplicate parts are not
deduplicated, and an all-zero result warns without being rejected. Published
Coldcard vectors and rejection cases pin this contract in
[`test/seed-xor.test.mjs`](test/seed-xor.test.mjs).

The deterministic split uses Coldcard's double-SHA256 domain and part labels and
is checked against published device outputs. It transforms only the phrase the
user supplied and never generates entropy. Results stay out of the DOM until
revealed; private copies use EntropyLab's clipboard. Editing clears a stale
result, while Clear, End Session, and pagehide empty every phrase field and the
retained result, with the usual best-effort limits for JavaScript strings. The
implementation is [`src/js/seed-xor.js`](src/js/seed-xor.js), and the markup and
navigation are stripped from release builds by the existing preview gates.

### Released PSBT camera lifecycle

PSBT scanning opts into continuous acquisition on the existing camera
controller. Other consumers retain its one-shot default. A capture owns one
stream and one deadline across parts, with at most one decode in flight and
one queued frame. Opening another PSBT scanner releases its predecessor.
Stop, Close, conceal, tool/workspace teardown and completion invalidate the
capture before external callbacks; late grants and decoded payloads cannot
write a field. An existing field still requires explicit replacement.

A visible window blur while camera permission is pending preserves only
that pending request. At activation the document must be visible and report
`hasFocus() === true`; an unavailable or throwing focus API fails closed.
Active blur, tab hide, print, idle and explicit cancellation still stop
capture. The ordinary private-value conceal sweep is not bypassed by the
permission-prompt exception. Supersession and destruction leave the capture
stopped, and activation callbacks that stop it cannot allocate a stale timer.
Browser/OS copies and camera buffers remain outside reliable erasure.

### Preview-only spending policy inspection

The policy viewer accepts a bounded public descriptor grammar and checks
the descriptor with rust-miniscript before displaying an address. It
refuses unknown operations, hardened public derivation, WIF and extended
private keys. The preview input and action controls stay disabled until the
view has bound all clearing and action listeners; a failed import or mount
leaves them disabled. Before parsing on either inspection or example build,
it clears each descriptor, owner, recovery or delay field containing a recognized WIF
or extended private-key token and stops without showing a policy result or
repeating the input. This is not a general secret detector or a guarantee of
browser memory erasure. It cannot determine whether
a lock has expired or prove control of a key. Exported descriptors and addresses can link transactions.
The Core import is inactive and requests a rescan from genesis. The page
never connects to Core and cannot sign from the displayed tree.

### Preview-only SLIP-39 backup check

Check a SLIP-39 backup (Verify tab, `src/js/slip39-check.js`) reads the
SLIP-39 shares a user types, one per field, and combines them with
`src/js/slip39.js`, written from the SLIP-0039 specification. It shares no
code with any wallet and never splits a secret or makes a random value. A
share is read only with a valid RS1024 checksum, a valid length and zero
padding. A set is combined only when every share agrees on identifier,
extendable flag, iteration exponent, group threshold, group count and
length, each group has exactly its threshold of distinct members, there are
exactly the group threshold of groups, and the digest verifies at the member
and the group level; anything else is refused with a reason and shows no
wallet (`test/slip39.test.mjs`, all 45 official SLIP-0039 vectors including
the invalid ones). A backup can also be entered whole: the first threshold
shares of a group, in the order entered, make its split and every later
share must be on it, and likewise for groups past the group threshold at the
group level, or the panel names the share or group and shows no wallet. Only
the first threshold shares of the first groups are combined
(`test/slip39-reference.test.mjs`). The passphrase must be printable ASCII
and is held in a `PassphraseVault` field. The decrypted master secret is the
BIP32 seed: it is used once to derive the master fingerprint and first
receive addresses for every network, then zeroed, so a network change
redraws stored public addresses. Decryption runs PBKDF2-HMAC-SHA256 on the
page's thread, so the panel refuses iteration exponents above 6 instead of
freezing the page.

Its randomness test compares two threshold sets from two throwaway wallets.
It reconstructs each set's random values (the random part R of each digest
share and, where 3 or more shares are needed, the shares drawn at random)
and reports runs of 8 or more bytes repeated between or within the sets,
a repeated identifier or encrypted secret, and trivial values (all zero,
one byte repeated, a short block repeated, a counter). Each pair of values is
matched by hashes of their 8-byte windows before a shared run is measured,
and the search stops after 32 repeats with a note that there are more, so
the largest sets SLIP-39 allows (255 random values each) do not freeze the
page (`test/slip39.test.mjs`). It decrypts nothing
and needs no passphrase, and a share entered in both sets is compared, not
refused: a generator restarted from the same state gives two wallets the
same random share word for word. The rebuilt values are checked against the
draws of the SLIP-0039 reference implementation
(`test/slip39-reference.test.mjs`). It is a tripwire for generators that
repeat or are broken, not a measure of randomness: a generator that never repeats can
still be predictable. The panel tells the user to enter throwaway wallets
only.

Its third mode, Make shares from dice, splits a new master secret into
shares with the user's dice rolls as the only randomness; the page invents
none (`src/js/slip39.js`, `slip39SharesFromDice`). As the Key Station's
hashed rolls, the master secret is the first 16 or 32 bytes of SHA-256 of
the roll digits, after at least 50 rolls for 128 bits or 100 for 256. Every
value the split draws (the identifier, R and the random shares) is read in
order from HKDF-SHA256 keyed with a different hash from the one the master
secret is taken from: SHA-256 of the label "EntropyLab SLIP-39 stream"
followed by the roll digits, so the stream key cannot be worked out from the
master secret. The info is bound to the settings: the secret's length, the
threshold, the count and SHA-256 of the passphrase. The
same rolls and settings make the same set again. At one secret size, the same
rolls with another threshold, count or passphrase make the same wallet in an
unrelated set, with its own identifier and random values. The same rolls at
128 and 256 bits make two different wallets, but not independent ones: the
128-bit master secret is the first 16 bytes of the same hash whose 32 bytes
are the 256-bit secret, so a leaked 128-bit wallet gives away half of the
256-bit one. Rolls used for one size must not be used again for the other.
Without the binding to the settings, a 3-of-N set's first
share would be drawn from the same bytes as a 2-of-N set's R, and one share
of each would give away most of the encrypted secret. Shares below the
threshold therefore keep the secret only as long as the rolls cannot be
guessed, which is the same bound as the secret itself. The split follows the specification's
GenerateShares, and its shares match the reference implementation's word for
word from the same bytes, from dice end to end (`test/slip39-split.test.mjs`).
It writes the original (not extendable) format with iteration exponent 1,
which every SLIP-39 wallet restores. The shares show as bullets until Show
shares, go back to bullets on every conceal trigger, and are dropped when
the rolls or a setting change, when the mode changes, and on Clear. The rolls
are hidden like typed shares, and neither dice box lets them be copied, cut
or dragged out, as the dice pad refuses. Check my written shares opens the
backup check with no share, no passphrase and no rolls, so the written copies
are checked from paper alone; the rolls are cleared too, so a failed check
cannot show the made shares again without typing the rolls again. So it asks
first, in the app's own dialog, whose line says what is cleared for the
action that made the shares (after Replace, the original shares too, and
that the original cards are kept until the new ones pass): Cancel, which has
the focus, Escape and a click outside keep everything, and hiding the panel,
Clear and End session close the question unanswered. It keeps the made
wallet's master fingerprint and a SHA-256 digest of each made share (every
field it carries), in memory only, wiped on Clear, a change to another mode,
End session and the next check from paper; clicking the mode already
selected keeps it, so the old cards are still marked. Each made share read
to take its digest is wiped even if taking the digest fails. The check passes only when every share typed back is one of the
shares just made, every share just made is typed back, and they restore that
wallet: an older backup of the same wallet, such as the shares a replacement
replaces, restores it too and is reported as not the shares just made, with
those shares marked; the shares just made with another passphrase are
reported as a different wallet; and shares just made that restore the wallet
but are fewer than all of them are reported as not finished, in red, naming
the shares left out by number only and asking to destroy nothing until all
are typed back, since the rolls are already cleared and a mistake on a card
never typed back would show only when that card is needed. Cards too few to
restore the wallet, such as one card of a 3-of-5, get the backup check's
usual refusal instead: nothing is combined or compared, so no wallet is shown
and no share is named. Either way the remaining cards can be added to the
same check. In the not-made, different-wallet and not-finished cases the
master fingerprint stays on screen, but the receive addresses, with their
copy and QR controls, are shown only once the check passes, so none from
another wallet can be copied. Replace
these shares is not offered during this check. If making shares from dice
fails or throws, the master secret derived from the rolls is wiped.

Under a backup that combines, Replace these shares makes new shares for the
same wallet (`slip39ResplitFromDice`). It splits the same encrypted master
secret again, so every passphrase opens the same wallet as before and none is
needed. The rolls are the only new randomness: every value the split draws
comes from HKDF-SHA256 keyed with SHA-256 of the re-split's own label,
"EntropyLab SLIP-39 re-split stream", followed by the roll digits, after at
least `ceil(bits / log2(6))` rolls, a fair die giving log2(6), about 2.58
bits a
roll: 50 for a 128-bit secret and 100 for a 256-bit one, as in the Key
Station's table (`slip39DiceRollsNeeded`). The info is bound to the new
settings and to the set being replaced (a digest of its identifier, flags,
encrypted secret and every random value), so other settings give an
unrelated set and replacing the new set again with the same rolls gives
another. For a backup of several groups, which groups are combined can change
the new set: the digest includes member-level random values only from the
combined groups. Every such set is correct for the same wallet
(`test/slip39-split.test.mjs`).
An extendable backup gets a new identifier, so an old share cannot
be mixed in, and a draw of the old identifier is refused; the original format
keeps its identifier, which salts the encryption. There, with the same
threshold and count, an old card and a new one pass every group check, and
only the shares' 4-byte digest refuses them together
(`test/slip39-split.test.mjs`). A backup in the original format replaced by
one share uses no rolls: a one-share split draws nothing and the identifier
and iteration exponent are kept, so any rolls, or none, give the same card,
which matches any earlier single share of this backup. The page asks for no
rolls there and empties and locks the dice box, and its check confirms the
words written, not that the card is new: since an earlier single card passes
it too, the page asks to keep the card that passes and to destroy only the
other shares of the backup. This also holds after a detour: one card in the original format replaced
by a set of several, and that set replaced by one share again, gives back the
first card word for word, whatever rolls the middle step used. So the old card
can pass this check as well, and the card to type in is the one just written.
Making that share empties the locked dice box and never reads it, and
checking clears every dice box as well as the passphrases and the original
shares, as the question before the check says. A set with
nothing random in it, made again as one share, is refused: one share is the
whole encrypted secret, so the new share would hold the same encrypted secret
(under a new identifier in the extendable format, word for word in the
original format), and the card it replaced would stay just as sensitive. A backup combined from all its shares is re-split from the
shares its check combined. The new
shares are read back and must carry the same encrypted secret before they are
shown; they match the reference implementation's `split_ems` word for word
(`test/slip39-split.test.mjs`). The page says plainly that new shares cannot
help if an old share may already have been seen, and asks for every old share
to be destroyed once the new ones are written and checked.

Typed shares, the passphrase and everything combined from them live in page
memory and the panel's DOM only; there are no storage, clipboard or console
writes (`test/slip39-check.test.mjs`). The master fingerprint and addresses
are public readouts and copy like the Key Station's. Every conceal trigger takes the typed
shares off the page until the user asks for them again. Leaving the Verify
workspace puts shares shown with Show shares back to bullets and leaves what
was typed, as the other stations hide what they show when left. Clear, Clear
Fields, End Session and page exit empty the panel. This is best effort, as
below: the fields' own text and the strings handed to the parser cannot be
zeroed.

### Preview-only SeedQR copy check

Save blank grid exports a standalone SVG built solely from the public
grid size (21, 25 or 29). The file and filename contain no seed, user marks,
passphrase or wallet details. Print only this blank file. Once filled by
hand, the paper carries the seed and must be protected like the words.

Check a SeedQR copy (Verify tab) reads a hand-copied Standard or Compact
SeedQR from squares the user taps, or from pasted digits. It has no camera or
photo path. Its reader (`src/js/seedqr-grid.js`) is written from ISO/IEC 18004
and shares no code with the encoder it compares against (uqr) or with any
wallet: format information (BCH), masks, module placement, Reed-Solomon over
GF(256), numeric and byte modes, for 21, 25 and 29 squares at level L. A copy
shows a seed only when the format information decodes unambiguously, at most
2, 4 or 7 codewords need correcting (the limit that keeps the specification's
misdecode-protection codewords), and the payload is a SeedQR with a valid
BIP39 checksum. Past that limit nothing is shown. The reader then re-encodes
what it decoded with the copy's own mask and lists every square that
differs, including squares a scanner would correct silently. A copy that
decodes is still not proof that it is the wallet's seed: a 12-word checksum
is 4 bits, so the panel asks the user to compare the master fingerprint and
first address with the wallet. The entered squares, pasted text, passphrase
and decoded words live in page memory and the panel's DOM only. There are no
storage, clipboard or console writes. Words show only after Show words. Leaving
the Verify workspace hides them again and keeps what was entered, and
every conceal trigger hides them again and also takes the entered
squares, the pasted digits, the picture, the list of wrong squares and the
mask note off the page until the user asks for them again. The passphrase
field shows bullets only, like the Key Station's (see "What the page can and
cannot erase" below). The addresses follow the page's network. Clear, Clear
Fields, End Session and page exit empty the panel and zero its buffers, best
effort as above: the digit string handed to the encoder and the DOM's own
copies cannot be zeroed.

### Preview extended-key scans

The [seed form](src/js/app.js) checks the online lock before opening the
scanner and before loading the key. The [scan panel](src/js/qr-key-scan.js)
also checks a decoded key before review and reveal. Reconnecting or
withdrawing online permission rechecks the pending key even if the seed
field is empty. A blocked key is removed from review and its scan buffer
is zeroed. A permitted testnet key stays in review. Continue uses the
ordinary seed text field. Browser copies of an extended private key in
that field cannot be reliably erased. See the [lock tests](test/network-check.test.mjs)
and [scan tests](test/qr-key-scan.test.mjs).

## What the page can and cannot erase

EntropyLab overwrites the secrets it holds once you are done with them, on a
best-effort basis, but a web page cannot erase everything it touches. This
is where the line is.

**What the page erases.** While a key is loaded, the page holds its secrets as
bytes it can overwrite: the seed's entropy and seed, private keys, HD key
nodes, and a BIP39 passphrase or mini key you typed. Each station that uses
the key holds a copy of its own, kept the same way. Clearing a key, clearing
a station or ending its session overwrites those bytes with zeros; a key two
tabs share is overwritten once neither uses it. Leaving or closing the page
does the same when the browser runs the page's cleanup, which it does not
always do: a mobile browser that ends a tab in the background, or a browser
that crashes, skips it. That same cleanup ends the PSBT/Nonce session
completely (its reports included), resets every Multisig form, and empties
the panels that echo what you typed (dealt cards, the worked calculations,
the fairness tally, the progress lines) and the two dialogs (the value
editor and the QR view) — the dialogs also drop their contents the moment
you close them. Clearing the Journal empties the session snapshot, the
notepad, and the debug log, including imported historical snapshots;
reopening restores only the data held in the saved journal file. The WebAssembly modules overwrite every
buffer passed in or out and their working stacks after they run, and the
PSBT module also wipes the whole-file copies its exports assemble. Vanity
shuts its workers and their module down when a run ends. The
browser can still make copies of its own while it manages memory, which the
page cannot reach.

Private readouts disable browser text selection with `user-select: none`,
including displayed seed words and per-address WIFs. Copying uses a deliberate
clipboard icon beside the label or value's table row; clicking the value itself
does not copy. The controls read the current shown value at activation and do
not keep secrets in their attributes. Concealed values have no displayed copy
control. Editable input fields still support normal selection and editing.
Public derivation values remain selectable and copy when clicked; their labels
offer a clipboard icon when no QR button is available. Public copy controls
read the current value, and shortened public previews copy the complete value.
This reduces accidental selection and copying; it does not hide revealed text
from the browser, extensions, screenshots, or developer tools, and does not
protect clipboard history or sync.

Copying can also leave copies in the browser's own processes after End session
and tab closure. In the Windows 11 measurements described in
[#816](https://github.com/OogaBoogaX/entropylab/issues/816), Edge 154.0.4258.53
retained copied seed words until Edge itself quit. Quit the browser completely
after use; ending its processes releases their memory but does not prove that
every copy was erased.

**What the page cannot erase.** Some copies stay in the browser's memory
until the browser reuses that memory. The page can let go of them, but
cannot overwrite them:

- Text you type or paste. A field's value is text, and the browser's editor,
  undo history, spell checker and on-screen keyboard may keep copies of their
  own. Clear empties a field by assignment, which also drops that field's
  Undo history in Chrome, Edge and Firefox (measured 2026-10-27); earlier
  copies can still sit in browser memory until it is reused. The Key
  Station's BIP39 passphrase field is the exception: it shows one bullet per
  character and keeps the passphrase out of its value. The passphrase is kept
  in a form the page can wipe and reaches the seed as bytes. This reduces
  copies; it does not remove them. Each key still
  arrives as a one-character string, a paste or an input-method word arrives
  as its text once, and showing the passphrase builds it. In
  BIP39-word mode the field holds the text, as other fields do.
- Text the page builds from a secret: revealed seed words, WIFs, xprvs and
  hex, SeedQR, the recovery sheet, downloads, and what a copy button puts on
  the clipboard. The few tools that take the words as text build them too:
  the Silent Payments key field, the Vanity passphrase grind, and the
  Journal.
- The Journal and the Key Manager. The notepad and every entry are text, and
  so is a file once it is decrypted.
- JavaScript numbers. The Silent Payments calculations turn a key into a
  `BigInt`, and briefly into hex text.
- Live copies inside dependency objects, and the per-pair heap copies
  rust-bitcoin and serde_json make while the PSBT module parses or rebuilds
  a file. The crypto module erases freed Rust heap allocations even when a
  dependency exposes no erase API; it cannot erase an object still in use.
  End session overwrites both modules' whole
  memory with the patterns 0x55, 0xAA and 0xFF and then zeroes it, which
  removes these too.
- A Vanity grind stopped mid-run. Its workers are terminated, not wiped:
  termination is a hard kill, so the worker never runs its own wipe and its
  memory — the seed words and passphrase it grinds on — is freed unzeroed.
  Only closing the tab reclaims it. (A grind that finishes or is stopped
  gracefully wipes itself first.)

Other copies are outside the browser, where the page cannot reach them at
all. They can outlast the page and the browser, and some outlast a restart:

- The clipboard. It belongs to the operating system. Clipboard history
  (Win+V), cloud clipboard sync, Apple's Universal Clipboard and clipboard
  managers keep their own copies, possibly on other devices, and EntropyLab
  cannot remove them.
- Anything the operating system writes to disk. Swap, hibernation and crash
  dumps can hold a copy of the browser's memory, and no web page can prevent
  or erase that. Deleting the hibernation file afterwards does not reliably
  erase it on an SSD.

**What the page keeps from other software.** Some browser features and
extensions copy what the page shows or a field holds, and send it off the
computer or keep it where the page cannot erase it. The
Content-Security-Policy cannot stop them, because the browser or the
extension sends the text, not the page. Each offers an opt-out, and
EntropyLab uses it:

- Browser translation. Chrome's and Edge's built-in translators send the
  page's text to Google or Microsoft. Everything that shows a seed word, a
  key or a typed secret is marked `translate="no"`, the preventive opt-out
  for browsers that honor it. EntropyLab warns when it detects Chrome/Google
  translation through `translated-ltr` / `translated-rtl` classes on the
  document root or Edge/Microsoft translation through `_msthash`,
  `_msttexthash`, or `_mstmutation` attributes anywhere in the document.
  It checks at initialization and observes relevant attribute changes and
  inserted subtrees. Detection opens Important, keeps the warning visible
  even if markers disappear, and records one security-log event through the
  detection callback. This is best-effort, browser-marker-based detection
  after the fact, not prevention or proof of which text was sent. The markers
  are not a security boundary or a guaranteed future browser API. Firefox
  translates on the device.
- Writing aids. Edge's text prediction, which sends what you type to
  Microsoft, is off for the whole page. Every field opts out of Grammarly,
  which sends field text to its servers whatever the spell-check setting.
- Password managers. Every field except the Journal's file password opts out
  of 1Password, LastPass, Bitwarden and Dashlane, so a BIP39 passphrase is
  never offered to a cloud-synced vault.
- Session restore. Chrome saves field contents in its session-restore files
  on disk unless a field is marked `autocomplete="off"`. Every field is.
- The screen. Revealed private values are masked again when the window loses
  focus or is hidden, and after five minutes without input, so that Windows
  Recall, a screen share or a phone's app-switcher picture is less likely to
  catch them.

These opt-outs only work when the software honors them. They do not stop an
extension that ignores them, or one written to steal.

**What to do about it.**

- For real funds, use a dedicated computer that stays offline, with full-disk
  encryption on and hibernation off before you load a key. The
  [computer hardening checklist](docs/Computer_Hardening_Checklist.md) gives
  the steps for Windows, macOS and Linux, and the browser settings that copy
  what is on the page.
- Developers can inspect browser-memory residue with the
  [residue audit harness](docs/Residue_Audit.md) (`npm run test:residue`),
  which drives Chrome/Edge with a public fixture, requires a clean baseline
  and positive controls, and scans process captures for actual derived secrets.
  The positive capture precedes output and clipboard verification; those
  checks return digests, never private-key text, through the debugging pipe.
  Missing captures invalidate the run; uncalibrated needles prove nothing.
  Its zero is not proof, and automation can add copies — see the doc.
- Avoid the clipboard for secrets where you can. If you use it, turn off
  clipboard history and sync first.
- When you are done, press End session in the header. It wipes the page,
  zeroes the WebAssembly modules' memory, empties the clipboard if
  EntropyLab copied something there (as far as the page can tell — it
  cannot read the clipboard to check), and asks the browser to close the
  tab.
  Closing the tab releases its resources, but the browser's main process can
  retain copied secrets as described above. A tab you opened straight to the
  file closes; if it stays open,
  close it yourself. Chrome and Edge keep running after the last window
  closes unless "Continue running background apps" is off in their System
  settings.
- Then close the browser and shut the computer down completely: not sleep,
  not hibernate, and not a restart, which can keep memory powered. On
  Windows, hold Shift while you click Shut down, or turn off Fast startup;
  otherwise Shut down saves part of the system to the hibernation file.
  Leave it off for five to ten minutes before you turn it on again; memory
  fades once the power is off. Reconnecting this computer to the internet
  after a session is not advised, and if you do, do this first. It is a
  precaution, not a guarantee: it does not erase what the system already
  wrote to disk, such as swap or a hibernation file.
- None of this protects a computer that is already compromised: malware or a
  malicious browser extension can read a secret as you type it.

## Release signing keys

Releases are verified with the detached signatures in `SHA256SUMS.asc`
(instructions in that file's header). Each signer's public key is committed
under [`keys/`](keys/); the production deploy imports keys only from there,
never from a release's `KEYS` file. The release signers and their keys (v1.0.0
was signed with the first four rows; v1.1.0 by Portland.HODL, w-s-bitcoin and
MrHodlX's interim key):

| Signer | Key fingerprint | Status |
| --- | --- | --- |
| Portland.HODL | `3428 CBB5 4C36 9D8A F14E F600 C801 EE1D 5285 101E` | |
| w-s-bitcoin | `542E CCA3 B5CB 74CE C957 29B3 92C2 1496 202E 3774` | |
| timechainb | `63EF 760E E641 A585 16D5 4930 F0B7 D606 C6FD 9D52` | |
| MrHodlX | `6443 4EE4 8A96 C38E 78B7 875F 4E7E 416E E17D 237C` | **revoked** (announced 2026-10-30) |
| MrHodlX (YubiKey A) | `C36D 9A83 B04F 7932 3C6B 29B5 DC03 F375 9FF5 6A26` | expires 2028-11-18 |
| MrHodlX (YubiKey B, spare) | `1354 C347 92FC 6C93 D5D1 B4A7 3C42 D062 7648 C3B5` | expires 2028-11-18 |
| MrHodlX (interim) | `DB19 EF73 4874 43AA EAC2 6687 17AB DC5F 9867 B54F` | **revoked** (superseded, 2026-12-17) |

**MrHodlX's key 64434EE4… is revoked.** It was kept on a computer later found
to be compromised. Treat any signature from it as untrusted, including its
block on v1.0.0. v1.0.0 remains verifiable with the other three signatures.
Import [`keys/MrHodlX-64434EE4-revoked.asc`](keys/MrHodlX-64434EE4-revoked.asc)
so GnuPG marks the key as revoked. Its revocation certificate was generated
together with the key, so GnuPG shows the revocation dated 2026-09-29 with no
reason given; it is a full revocation all the same, and GnuPG flags every
signature made by the key.

MrHodlX now signs with keys generated on two YubiKeys, which never leave the
hardware: YubiKey A `C36D 9A83 B04F 7932 3C6B 29B5 DC03 F375 9FF5 6A26`
([`keys/MrHodlX-C36D9A83.asc`](keys/MrHodlX-C36D9A83.asc)) and the spare,
YubiKey B `1354 C347 92FC 6C93 D5D1 B4A7 3C42 D062 7648 C3B5`
([`keys/MrHodlX-1354C347.asc`](keys/MrHodlX-1354C347.asc)), both expiring
2028-11-18.

**MrHodlX's interim key DB19EF73… is revoked (reason: superseded).** It
signed v1.1.0. v1.1.72 is the first release signed with YubiKey A, so the interim key was
retired on 2026-12-17, as planned. It was not compromised. Import
[`keys/MrHodlX-DB19EF73-revoked.asc`](keys/MrHodlX-DB19EF73-revoked.asc) so
GnuPG marks the key as revoked. GnuPG still reports its signature on v1.1.0
as good, with a warning that the key is revoked; that signature was made
before the revocation. The release check no longer counts it, so v1.1.0 now
has two counting signatures and cannot be deployed again. Use a current
release instead.

A person counts once toward the required number of signers however many of
their keys sign. Before trusting any new key, confirm its fingerprint with the
maintainers through more than one channel.

## Reporting a Vulnerability

Report suspected security issues, including new red-team findings, through
[GitHub's private vulnerability reporting form](https://github.com/OogaBoogaX/entropylab/security/advisories/new).
Do not publish the details in an issue, PR, branch, comment, or audit report.
If the form is unavailable, contact the project owner or a maintainer through
an established private channel to arrange a private report. If private
reporting is unavailable, reach the maintainers through the
[official website](https://entropylab.online). Do not fall back to a public
issue or include the reproduction in a public request for contact.

Include the affected version or commit, impact, relevant input type and
derivation path, and a minimal reproduction using test-only material. Never
include real seed phrases, private keys, passwords, or funded wallets.
A maintainer will acknowledge the report and coordinate its review.

### Private review and publication

1. Keep any finding that is exploitable in a signed release (any severity),
   is Medium or higher, or whose severity or exposure is uncertain, with its
   reproduction and supporting red-team notes, in a private report or draft
   security advisory while assessing validity, impact, and severity and until
   the responsible maintainer approves disclosure. Lows and hardening
   confined to unreleased code stay in ordinary public PRs. A defect that
   exists only in a pull request's own unmerged changes is ordinary review
   feedback: say it on that pull request. If the same defect also exists on
   rock, the preview site, or any release, or you are unsure whether it does,
   treat it as an unpublished finding. The owner or responsible maintainer
   coordinates the response and invites only the people needed to
   investigate, implement, or independently review the fix. Review GitHub's
   existing advisory access as well as explicit invitations; ordinary
   contribution history is not a reason to grant access.
2. Develop sensitive fixes and regression tests in the advisory's temporary
   private fork. Run the full test suite on a private fix before it merges; an
   advisory's temporary private fork may not run CI. Do not push them to
   public branches or draft PRs, or expose reproductions through public CI
   logs or artifacts, before disclosure is approved. Use only tools and
   workspaces approved for the private material; if an agent lacks private
   access, arrange a private handoff.
3. Record the affected commits/releases, reproduction, decision, fix, and
   independent review in the private discussion. For a code fix, retain the
   existing requirement for a regression that fails before the fix and passes
   afterward. Agree on a disclosure date and revisit it if release is delayed.
4. Coordinate any public fix with the release. Normally publish the advisory
   and reviewed report after the patch is released, with affected and fixed
   versions, user action or mitigations, and verification evidence. Consider
   the time users need to update before releasing detailed exploit material.
   If users need protection before a patch is ready, publish timely protective
   guidance; private handling must not delay a necessary warning.
5. Publish cleared reports in [the audit archive](docs/audits/README.md).
   Refuted findings and accepted limitations may be published after review
   with their rationale and honest status. A mixed report containing
   undisclosed actionable findings stays private; publish only the cleared
   portion, clearly identified as partial, until the remainder is cleared.

Existing public reports, known limitations, and their correction history stay
available. Moving or deleting them cannot recall copies already made.
Newly discovered exploit details about a public limitation still go through
private review. This process does not change repository visibility or make
`docs/audits/` private; access controls come from GitHub's private advisory
workspace.

### Owner setup

The repository owner or an administrator should confirm that **Private
vulnerability reporting** is enabled under **Settings → Code security and analysis**.
If it is disabled, enable it and confirm that **Report a vulnerability** is
available on the repository's Advisories page. These documentation changes
do not enable the setting or grant anyone access. Review the responders and
existing advisory permissions when handling each report.

GitHub documents
[enabling private reports](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/configure-vulnerability-reporting/configure-for-a-repository),
[creating draft advisories](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/fix-reported-vulnerabilities/create-repository-advisory),
and [working on fixes privately](https://docs.github.com/code-security/security-advisories/collaborating-in-a-temporary-private-fork-to-resolve-a-security-vulnerability).

## Disclaimer

This software is provided without warranty of any kind — no express, no
implied, no promise it work or fit any purpose — under
[The Ooga Booga License](LICENSE), which dedicates it to the public domain. The
caveman words mean what The Unlicense means. Keep verified backups, and use it
at your own risk.
