# @odingard/bifrost-verify

Offline verification for [Bifrost](https://odingard.com) trust artifacts:
signed answer receipts, transparency-log bundles, agent-review packets,
federated action chains, audit acceptances, corrections, work verifications,
and W3C verifiable credentials.

Bifrost vendors answer buyer questions against their published evidence and
return a signed receipt. This package lets anyone check those artifacts
independently — no Bifrost account, no network calls unless you ask for them.

## What it verifies

- **Receipt bundle JWS** — Ed25519 (`alg: EdDSA`, `typ: bifrost-receipt+jws`)
  over a `bifrost-receipt/1` payload, checked against the keys carried in the
  bundle (and, when supplied, the issuer's published trust-domain keys).
- **Evidence integrity** — the citation Merkle root recomputed from each
  cited chunk's SHA-256 matches the signed root. Checking those hashes against
  the evidence bytes themselves needs the evidence, which the bundle does not
  carry.
- **Merkle inclusion and consistency** — RFC 6962 inclusion proof tying the
  logged leaf to the signed tree head, and consistency between tree heads.
  Log leaf kinds include `answer`, `review`, `action`, `audit_acceptance`,
  `correction`, and `mandate`.
- **Signed tree head (STH)** — the log's signed commitment (`typ:
  bifrost-sth+jws`), verified against the log key.
- **Witness cosignatures** — optional quorum check over witnessed checkpoints.
- **OpenTimestamps anchors** — optional Bitcoin anchor proofs on checkpoints.
- **Review packets** — `typ: bifrost-review-packet+jws`. Protocols
  `bifrost-review/1` and the legacy `bifrost-review/1-local-experimental`
  both verify.
- **W3C credentials** — Data Integrity `eddsa-jcs-2022` proofs on `did:web`
  issuers (`verifyReceiptCredential`).
- **Action chains** — `bifrost-action-chain/1`: ES256 proposals
  (`bifrost-action-proposal+jws`) and EdDSA decisions, acceptances,
  executions, and delegations, plus RFC 6962 log bundles
  (`bifrost-action-log-bundle/1`).
- **Audit acceptances** — `bifrost-audit-acceptance-bundle/1` with
  `typ: bifrost-audit-acceptance+jws`.
- **Corrections** — `typ: bifrost-correction+jws`, matched to a prior
  artifact hash. A correction is trusted only under the key that verified
  that artifact, or under independently supplied org/domain keys.
- **Work verifications** — `typ: bifrost-work-verification+jws` /
  `bifrost-work-verification/1`, with each capture signed by the enrolled
  device key (`ES256`, `bifrost-field-capture/1`).

## What a valid result proves

A valid result proves **integrity and signer key**: the artifact is
byte-identical to what that signing key produced, and, when a log proof is
present, the artifact was included under the claimed signed tree head.

A valid result does **not** prove that the answer is true. It also does
**not** prove who the issuer is unless the relying party already recognizes
the signing key (for example, by matching it to a known trust domain or DID
document). Authority, review, and execution remain separate relying-party
decisions.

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
purpose, computation, and NDA-agreement fields.)

```sh
bifrost-verify "$(npm root -g)/@odingard/bifrost-verify/examples/tampered-bundle.json"
# -> "authenticity": "invalid", "failures": ["authenticity"], exit 1
```

Or verify one of your own: `npx @odingard/bifrost-verify <bundle.json> [--fetch-domain]`.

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

The published binary starts with `#!/usr/bin/env node`, so
`npx @odingard/bifrost-verify ...` runs the same CLI.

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

The report separates these claims:

- `integrity` — every artifact verifies under its claimed signing key and the
  chain linkage is intact.
- `authority` — the delegation credential narrows inside the parent chain the
  way the specs require.
- `authorization` — the decision artifact permits or denies the action
  (`permit` / `deny` / `unknown`).
- `mandate` — present only when the decision policy is `mandate@1`
  (`within_rule` / `outside_rule`).
- `execution` — `reported` means the deciding org *reported* that the action
  ran; it is not independent confirmation that it did.
- `superseded_by` — present when `--corrections` / `corrections` is supplied.
  A correction of artifact X is accepted only if it is signed by the key
  that verified X, or by a caller-supplied org key. A key that verified a
  different artifact, including a proposal's embedded `jwk`, cannot
  supersede X.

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
  verifyPacketBundle,
  verifyReceiptCredential,
  verifyAuditAcceptance,
  verifyCorrection,
  verifyWorkVerification,
} from '@odingard/bifrost-verify';

// Receipt bundle (offline — the bundle carries the issuer keys)
const report = await verifyBundle(bundle);
// or also bind the issuer's published domain keys:
const bound = await verifyBundle(bundle, { domainKeys: keysDoc.keys });

// Agent-review packet JWS or packet bundle
const packet = await verifyPacket(packetJws, keysDoc.keys);
const packetBundle = await verifyPacketBundle(reviewBundle);

// W3C verifiable credential (eddsa-jcs-2022, did:web issuer)
const cred = await verifyReceiptCredential(credential, { didDocument });

const audit = await verifyAuditAcceptance(acceptanceBundle);
const correction = await verifyCorrection(correctionJws, keysDoc, priorSha256);
const work = await verifyWorkVerification(workJws, receiptKeys);
```

`report.failures` is an empty array when every applicable check passed.
Subpath exports `@odingard/bifrost-verify/core`, `/buyer`, `/vc`, `/action`,
`/audit`, `/correction`, and `/field` expose the Merkle, credential, and
artifact primitives for building your own checks.

## Wire formats

The bundle, packet, and credential formats are described in
[SPEC.md](SPEC.md) — the Bifrost exchange spec, v1 draft.

## Requirements

Node.js >= 20.19. No build step is needed to use a published release — this
package ships compiled ESM in `dist/` with TypeScript declarations.

## License

Apache-2.0 — see [LICENSE](LICENSE).
