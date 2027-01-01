# @odingard/bifrost-verify

Offline verification for [Bifrost](https://odingard.com) trust artifacts:
signed answer receipts, transparency-log bundles, agent-review packets,
federated action chains, audit acceptances, corrections, field-work
verifications, and W3C verifiable credentials.

Bifrost vendors answer buyer questions against their published evidence and
return a signed receipt. This package lets anyone check those artifacts
independently — no Bifrost account, no network calls unless you ask for them.

## What it verifies

- **Receipt bundle JWS** — Ed25519 (`alg: EdDSA`, `typ: bifrost-receipt+jws`)
  over a JCS-canonical payload, checked against the issuer's published
  trust-domain keys (offline via `--domain-keys`, or fetched from the issuer's
  `did:web` document).
- **Evidence integrity** — the citation Merkle root recomputed from each
  cited chunk's SHA-256 matches the signed root. (Checking those hashes against
  the evidence bytes themselves needs the evidence, which the bundle doesn't carry.)
- **Merkle inclusion and consistency** — RFC 6962 inclusion proof tying the
  receipt leaf (`bifrost-log-leaf/1`: JCS `{v:1, kind, kid, receipt_sha256}`)
  to the signed tree head, and consistency between tree heads.
- **Signed tree head (STH)** — `typ: bifrost-sth+jws`, verified against the
  log key.
- **Witness cosignatures** — optional quorum check over witnessed checkpoints.
- **OpenTimestamps anchors** — optional Bitcoin anchor proofs on checkpoints.
- **Review packets** — `typ: bifrost-review-packet+jws` with protocol
  `bifrost-review/1` (or the frozen legacy `bifrost-review/1-local-experimental`)
  and `bifrost-review-packet-bundle/1` log inclusion (`leaf_kind: review`).
- **Action chains** — `format: bifrost-action-chain/1` with
  `bifrost-delegation+jws`, `bifrost-action-proposal+jws` (ES256, embedded
  `jwk`), `bifrost-action-decision+jws`, `bifrost-action-acceptance+jws`,
  `bifrost-action-execution+jws`, plus `bifrost-action-log-bundle/1`
  inclusion proofs (`leaf_kind: action`).
- **Audit acceptances** — `typ: bifrost-audit-acceptance+jws` and
  `bifrost-audit-acceptance-bundle/1` (`leaf_kind: audit_acceptance`).
- **Corrections** — `typ: bifrost-correction+jws` (`verifyCorrection`); a
  verified correction whose `prior_sha256` matches the receipt is reported as
  `superseded_by`.
- **Field / work verification** — `typ: bifrost-work-verification+jws` over
  `format: bifrost-work-verification/1`, with each capture's ES256
  `bifrost-field-capture/1` device JWS (`verifyWorkVerification`).
- **W3C credentials** — Data Integrity `eddsa-jcs-2022` proofs on `did:web`
  issuers (`verifyReceiptCredential`).
- **Key certificates** — `typ: bifrost-key-cert+jws` when
  `key_custody` is `customer-root`.

## What a valid result proves

A valid result proves **integrity and signer key**:

- **Integrity** — the artifact bytes are exactly what the signing key produced
  (canonical JWS payload or Data Integrity document). Changing any signed byte
  makes verification fail. When a Merkle inclusion proof is present, the same
  bytes are the log leaf committed by the signed tree head.
- **Signer key** — the signature verifies under the public key identified in
  the artifact (and, for a bundle, listed in the bundled keys document).

It does **not** prove:

- that the **answer is true**, complete, or still current;
- **who the issuer is**, unless the relying party independently recognizes the
  signing key (for example by matching it to a known trust-domain key
  document). Keys inside a file only show which key produced the signature,
  not that those keys belong to a particular organization;
- that the signer had authority to make the claim, that any review or
  authorization actually ran, or that a stated action was ever executed.

Trust in the signer's authority is a separate decision made by the relying
party.

## Getting a receipt

Bundles come from the vendor's Bifrost gateway, not from this package:

- `GET /v1/receipts/<receipt-id>/bundle` — the receipt bundle JSON this
  verifier reads. Requires the reviewer's sign-in on that gateway.
- `GET /v1/receipts/<receipt-id>/credential` — the same receipt exported as a
  W3C verifiable credential (for `bifrost-verify credential`).
- `GET /t/<workspace-slug>/did.json` — the vendor's public `did:web` document
  (the key document `--domain-keys` / `didDocument` consume).

The vendor's web console has a verify page where a reviewer can paste or
upload a bundle or credential and see the same report.

## Quickstart (5 minutes)

```sh
npm install -g @odingard/bifrost-verify

# Synthetic sample shipped with the package — verifies offline, exit 0:
bifrost-verify "$(npm root -g)/@odingard/bifrost-verify/examples/bundle.json"
```

```json
{
  "authenticity": "valid",
  "evidence_integrity": "valid",
  "derivation": "model-entailed",
  "logged": true,
  "key_status": "active",
  "key_custody": "bifrost",
  "failures": []
}
```

(Trimmed — the full report also lists domain binding, witness, anchor,
purpose, NDA-agreement, and computation fields.)

```sh
bifrost-verify "$(npm root -g)/@odingard/bifrost-verify/examples/tampered-bundle.json"
# -> "authenticity": "invalid", "failures": ["authenticity"], exit 1
```

Or verify one of your own: `bifrost-verify <bundle.json> [--fetch-domain]`.

`npx @odingard/bifrost-verify <bundle.json>` runs the same CLI. The published
`dist/cli.js` starts with `#!/usr/bin/env node`.

## CLI

```sh
bifrost-verify <bundle.json> [--domain-keys <file>] [--fetch-domain]
    [--root <jwk.json>] [--witness <vkey>]... [--witness-quorum <n>]
    [--btc-header <height>:<hex>] [--check-bitcoin] [--corrections <file.json>]
bifrost-verify credential <vc.json> [--did-doc <file>] [--fetch-did]
bifrost-verify action <chain.json> --org-keys <domain>=<file>... [--status <file>] [--fetch-keys] [--corrections <file.json>]
bifrost-verify audit <acceptance.json> [--keys <file>]
```

Prints the verification report as JSON and exits 0 when there are no
failures, 1 otherwise. By default everything is verified offline;
`--fetch-domain` / `--fetch-did` / `--fetch-keys` opt in to fetching the
issuer's published key document.

## Action chains

A federated action chain (`format: bifrost-action-chain/1`) is one org's signed
request for an action at a counterparty org plus the counterparty's signed
decision, the requesting org's acceptance, and optionally an execution report.
The verifier checks each artifact's signature against the signing org's
published keys, the `prior_sha256` linkage between artifacts, and the decision
envelope against the recorded request:

```sh
bifrost-verify action chain.json --org-keys vendor.example=vendor-keys.json --org-keys buyer.example=buyer-keys.json
# fetch each signing org's published keys instead:
bifrost-verify action chain.json --fetch-keys
```

The report separates four claims, not one:

- `integrity` — every artifact verifies under its claimed signing key and the
  chain linkage is intact.
- `authority` — the delegation credential narrows inside the parent chain the
  way the specs require.
- `authorization` — the decision artifact permits or denies the action
  (`permit` / `deny` / `unknown`).
- `execution` — `reported` means the deciding org *reported* that the action
  ran; it is not independent confirmation that it did.

```ts
import { verifyActionChain } from '@odingard/bifrost-verify';

const report = await verifyActionChain(chainExport, {
  orgKeys: { 'vendor.example': keysDoc },
});
// { integrity, authority, authorization, execution, failures[], details }
```

## API

```ts
import {
  verifyBundle,
  verifyPacket,
  verifyReceiptCredential,
  verifyCorrection,
  verifyWorkVerification,
} from '@odingard/bifrost-verify';

// Receipt bundle (offline — supply the issuer's key document)
const report = await verifyBundle(bundle, { domainKeys: keysDoc });
// or fetch the issuer's keys:
const report2 = await verifyBundle(bundle, { fetchDomain: true });

// Agent-review packet JWS
const packet = await verifyPacket(packetJws, keysDoc.keys);

// W3C verifiable credential (eddsa-jcs-2022, did:web issuer)
const cred = await verifyReceiptCredential(credential, { fetchDid: true });
```

`report.failures` is an empty array when every applicable check passed.
Subpath exports `@odingard/bifrost-verify/core`, `/buyer`, `/vc`, `/action`,
`/audit`, `/correction`, and `/field` expose Merkle, OpenTimestamps,
credential, correction, and work-verification primitives for building your
own checks.

## Wire formats

The bundle, packet, and credential formats are described in
[SPEC.md](SPEC.md) — the Bifrost exchange spec, v1 draft.

## Requirements

Node.js >= 20.19. No build step needed — this package ships compiled ESM in
`dist/` with TypeScript declarations.

## License

Apache-2.0 — see [LICENSE](LICENSE).
