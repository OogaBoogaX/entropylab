# BIP 374 / BIP 375 test vectors

From the bitcoin/bips repository (BSD-2-Clause, per each BIP's header); content unchanged, line endings normalized to LF:

- `bip374-verify-proof.csv`: `bip-0374/test_vectors_verify_proof.csv` at commit fc874dd5d342 (master).
- `bip375-test-vectors.json`: `bip-0375/bip375_test_vectors.json` (version 1.2.0) from the head of bitcoin/bips
  pull request #2389 (commit c91d6c2439), not master. Master's file (8882768f52) gives every P2WPKH input the
  witness program SHA256(pubkey)[:20] instead of HASH160(pubkey); open pull requests #2316 and #2389 fix that.
  Replace this file with master's once one of them is merged.

Used by `test/bip352.test.mjs` (#1482).
