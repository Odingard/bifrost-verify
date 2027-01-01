# Changelog

## 0.2.0 — 2027-01-01

Synced with the current Bifrost verifier export.

- Verify every artifact format the current exporter supports: answer receipt
  bundles (`bifrost-receipt/1`, `bifrost-receipt+jws`, EdDSA), review packets
  and packet bundles (`bifrost-review/1` and the legacy
  `bifrost-review/1-local-experimental` protocol), W3C credentials
  (`eddsa-jcs-2022`), federated action chains (ES256 proposals, EdDSA
  decisions/acceptances/executions/delegations), audit-acceptance bundles,
  corrections (`bifrost-correction+jws`), and work verifications
  (`bifrost-work-verification+jws` plus ES256 field captures).
- Check RFC 6962 Merkle inclusion proofs, signed tree heads
  (`bifrost-sth+jws`), and log leaf kinds `answer`, `review`, `action`,
  `audit_acceptance`, `correction`, and `mandate`.
- Surface signed `computation` claims and `superseded_by` corrections.
- Add `--corrections` on the CLI and the `./correction` and `./field` exports.
- Add tests with fixtures generated from live Bifrost receipts, including
  tampered, wrong-algorithm, wrong-key, and truncated-proof cases.
- Add CI for lint, typecheck, and tests on Linux, macOS, and Windows with
  Node 20 and 22, plus an npm pack dry-run.

## 0.1.2

Previous public release.
