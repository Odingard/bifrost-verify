# Changelog

## 0.2.0 - 2027-01-01

Synced with the current Bifrost verifier export (`packages/verify` on
`Odingard/Bifrost` main) plus tests and CI. Not published to npm.

### Added

- `verifyCorrection` / `supersededBy` (`@odingard/bifrost-verify/correction`)
  for `typ: bifrost-correction+jws`. `verifyBundle` and `verifyActionChain`
  accept `--corrections` / `opts.corrections` and report `superseded_by`.
- `verifyWorkVerification` (`@odingard/bifrost-verify/field`) for
  `typ: bifrost-work-verification+jws` and nested
  `bifrost-field-capture/1` device JWSs.
- Review packet protocol allow-list: `bifrost-review/1` and the frozen
  legacy `bifrost-review/1-local-experimental`.
- Log leaf kinds `correction` and `mandate` on `logLeafInput`.
- `computation` on bundle reports when derivation is `computed`.
- Action-chain `mandate` claim (`within_rule` / `outside_rule`) when the
  decision policy is `mandate@1`.
- Tests with known-good fixtures generated from current Bifrost receipt
  signing (EdDSA JWS + JCS, RFC 6962 inclusion, STH), plus tampered,
  wrong-algorithm, wrong-key, and truncated-proof cases that must fail.
- GitHub Actions CI: lint, typecheck, tests, and `npm pack --dry-run` on
  Linux, macOS, and Windows with Node 20 and 22. No publish workflow.

### Changed

- CLI shebang remains `#!/usr/bin/env node` (exporter rewrites the
  internal `tsx` shebang).
- Engines: Node.js `>=20.19.0` (was `>=22`) so the Node 20 CI matrix is
  supported without advertising patches that `@noble/curves` / `@noble/hashes`
  reject.
- README states exactly what a valid result proves (integrity and signer
  key) and what it does not (that the answer is true, or who the issuer is
  without independent key recognition).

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
