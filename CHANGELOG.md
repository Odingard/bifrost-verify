# Changelog

## 0.2.0 — 2027-01-01

Synced with the current Bifrost verifier export.

### Added

- Verify every artifact format the current exporter supports, including
  corrections (`bifrost-correction+jws`) and work verifications
  (`bifrost-work-verification+jws` plus ES256 field captures).
- Check RFC 6962 Merkle inclusion proofs, signed tree heads
  (`bifrost-sth+jws`), and log leaf kinds `answer`, `review`, `action`,
  `audit_acceptance`, `correction`, and `mandate`.
- Surface signed `computation` claims and `superseded_by` corrections.
- Add `--corrections` on the CLI and the `./correction` and `./field` exports.
- Tests with fixtures generated from live Bifrost receipts, including
  tampered, wrong-algorithm, wrong-key, and truncated-proof cases.
- RFC 6962 Merkle tests for tree sizes 1–8 and a truncated inclusion path.
- Review-packet protocol allow-list coverage, including rejection of
  `bifrost-review/2` as `unsupported_protocol`.
- CI for lint, typecheck, and tests on Linux, macOS, and Windows with
  Node 20 and 22, plus an npm pack dry-run.
- GitHub Release publish workflow that builds, tests, and runs
  `npm publish --provenance --access public`.

### Fixed

- Action-chain correction trust is bound per artifact. A correction whose
  `prior_sha256` is X is checked only against the key that verified X plus
  independently supplied `--org-keys`. Keys that verified other artifacts
  are never pooled, so a forged acceptance or a proposal's embedded `jwk`
  cannot authorize a correction of the decision.
- Action-chain verification pins `alg: EdDSA` for decisions, acceptances,
  executions, and delegations (proposals remain ES256 or EdDSA). Duplicate
  kids are all tried; a correction or chain signature is accepted only if
  one matching key verifies under the pinned algorithm.

### Changed

- Engines: Node.js `>=20.19.0` (was `>=22`) so the Node 20 CI matrix is
  supported without advertising patches that `@noble/curves` / `@noble/hashes`
  reject.
- README states exactly what a valid result proves (integrity and signer
  key) and what it does not (that the answer is true, or who the issuer is
  without independent key recognition).
- Correction verification pins `alg: EdDSA` and trusts only the receipt
  signing key and independently supplied domain keys. Extra keys stuffed
  into an unsigned bundle keyset cannot forge `superseded_by`.
- Receipt, packet, work, and action verification bind to the key that
  actually verified the artifact. A duplicate kid inserted before or after
  the real signer cannot shadow that key or forge a correction.

### Supported formats

| Format / `typ` | Algorithm |
|---|---|
| `bifrost-receipt-bundle/1` + `bifrost-receipt+jws` | EdDSA |
| `bifrost-sth+jws` | EdDSA |
| `bifrost-review-packet+jws` / `bifrost-review-packet-bundle/1` | EdDSA |
| `bifrost-key-cert+jws` | EdDSA |
| `bifrost-action-chain/1` + `bifrost-action-log-bundle/1` | EdDSA (decision/acceptance/execution/delegation); ES256 embedded-JWK proposal |
| `bifrost-audit-acceptance+jws` / `bifrost-audit-acceptance-bundle/1` | EdDSA |
| `bifrost-correction+jws` | EdDSA |
| `bifrost-work-verification+jws` + `bifrost-field-capture/1` | EdDSA receipt; ES256 device |
| W3C VC Data Integrity `eddsa-jcs-2022` | Ed25519 |

## 0.1.2

Previous public release.
