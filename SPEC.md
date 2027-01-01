# Bifrost exchange — agent review protocol (v1)

Status: v1.0.0, frozen. The packet protocol string is `bifrost-review/1`.
Answer receipts are specified in
[bifrost-receipt-v1.md](bifrost-receipt-v1.md); this document covers everything
around them: how a buyer's agent connects, asks, assembles a review, and how
anyone verifies the result without a Bifrost account.

Scope: one vendor workspace (the *responder*) and one buyer agent (the
*requester*). Cross-organization delegation chains and action envelopes are
future work and not part of v1.

## 1. Roles and trust boundaries

- **Responder workspace**: a tenant at `https://<gateway-origin>/t/<slug>`.
  Owns its evidence, disclosure policy, NDA and signing keys.
- **Buyer principal**: a reviewer identity verified by email (one-time code)
  or enterprise SSO. Its organization is derived from the verified email
  domain, never from a request field.
- **Buyer agent**: software acting for the buyer principal through a
  delegation bound to the agent's public key.
- **Verifier**: anyone. Verification needs only public endpoints or an
  offline bundle.

The responder never executes a business operation for the requester. It
discloses evidence-backed answers and signs what it disclosed.

## 2. Transport and authentication

### 2.1 Remote MCP (interactive agents)

- Endpoint: `https://<gateway-origin>/t/<slug>/mcp` (MCP streamable HTTP;
  protocol versions `2025-06-18` and later accepted).
- Discovery: `/.well-known/oauth-protected-resource/t/<slug>/mcp`
  (RFC 9728) names the authorization server.
- `capabilities.packs` (optional, Bifrost): `trust.json` may list the
  node's enabled vertical packs as `{id, version, label}`; absent means no
  pack-aware behaviour is advertised.
- Authorization: OAuth 2.1 authorization code + PKCE with dynamic client
  registration. The buyer verifies their email on the consent page.
- Tokens are audience-bound to that MCP endpoint and DPoP-bound (RFC 9449)
  when the workspace requires DPoP (always for the `restricted` tier). A
  request without a valid proof, with a replayed `jti`, or signed by another
  key is rejected.

### 2.2 Agent API (review packets)

Review sessions use the REST agent API. The buyer principal creates a
delegation for the agent key:

```
POST /v1/mcp/delegations   { "jwk": <agent public JWK>, "scopes": [...] }
DELETE /v1/mcp/delegations/:id
```

The returned agent token is bound to the key thumbprint and to the
workspace's agent-policy epoch. Revoking the delegation, disabling agent
access or engaging the kill switch (epoch bump) rejects every later request;
receipts and packets already issued stay verifiable.

## 3. Asking questions (MCP tools)

| Tool | Effect |
|---|---|
| `browse` | Trust page sections visible at the caller's tier: overview, frameworks, controls, subprocessors, documents. |
| `search` | Evidence passages the caller may see. Policy is evaluated before retrieval. |
| `answer_question` | A cited answer with a signed `bifrost-receipt/1`, or a refusal. |
| `get_escalation` | Status of a question routed to the responder's people. |
| `get_document_link` | Short-lived download link for a permitted document. |
| `request_access` | Asks for a higher tier (for example NDA). |
| `list_computed_answers` | Owner only: the tenant's computed-answer definitions. |
| `get_computed_answer` | A deterministically computed answer with a `computed`-derivation receipt, or a refusal. |

Rules every responder MUST enforce:

1. Authorization (Cedar) runs before any evidence is retrieved, using
   verified claims, tier, grants, purpose and NDA state.
2. No uncited answer is released. An answer is either supported by cited
   evidence or returned as a refusal.
3. Content above the caller's tier is withheld, not summarized. An NDA-tier
   answer requires acceptance of the current NDA version, which the receipt
   records in `agreement`.
4. A question the evidence does not cover becomes an escalation for a
   person, never a generated guess. Once the owner answers it, the
   escalation turns into a normal cited answer.

## 4. Review sessions

```
POST /v1/agent-reviews            Idempotency-Key: <1..100 chars>
  { "questions": [string, ...] (1..500), "required_tier": "public"|"nda"|"restricted", "purpose"?: <code> }
POST /v1/agent-reviews/:id/items  { "ordinal", "receipt_id", "expected_revision" }
POST /v1/agent-reviews/:id/close  { "expected_revision" }
GET  /v1/agent-reviews/:id
GET  /v1/agent-reviews/:id/packet
POST /v1/agent-reviews/:id/follow-ups   { "question" }
```

- Each item attaches an existing answer receipt to a question ordinal.
  `expected_revision` makes concurrent writers fail instead of overwriting.
- Closing signs the packet. A session with every question answered closes
  as `closed`; otherwise it closes as `completed_with_exceptions` and lists
  the unanswered questions in `open_items`.
- Retried writes with the same `Idempotency-Key` return the original result.

## 5. Review packet (`bifrost-review-packet+jws`)

A compact Ed25519 JWS, header `{alg:"EdDSA", kid, typ:"bifrost-review-packet+jws"}`.
The body is exactly the JCS canonicalization of:

```
{
  protocol, packet_id, session_id, tenant_id, reviewer_id,
  delegation_id, key_thumbprint, buyer_org, required_tier,
  nda, grants, status: "closed" | "completed_with_exceptions",
  issued_at,
  receipts: [{ ordinal, receipt_id, jws_sha256, jws }],
  receipt_root:  "sha256:" + SHA-256(JCS(receipts without jws)),
  snapshot_root: "sha256:" + Merkle root of cited evidence chunks | null,
  open_items: [{ ordinal, question, reason }],
  key_custody?: "customer-root", key_cert_sha256?
}
```

`key_custody`/`key_cert_sha256` appear when the workspace signs under a
customer-held root; the key certificate chains the signing key to
that root.

## 6. Acceptance and clearance

- **Acceptance**: recorded when the bound buyer agent retrieves the
  packet (`GET /v1/agent-reviews/:id/packet`). Verification calls, owner and
  admin exports never count. Retrieving again records nothing new.
- **Clearance**: an accepted packet with status `closed` and no
  open items clears the review. One clearance per buyer organization per
  responder in 90 days; later packets in that window are accepted but not
  cleared again. A cleared review produces exactly one usage record for
  metering.
- `completed_with_exceptions` packets are accepted but never cleared.

## 7. Verification

Public, no account:

- `GET /.well-known/bifrost-keys`: workspace signing keys with status
  (`active`, `rotated`, `revoked`).
- `GET /.well-known/bifrost-log`: transparency log head.
- `GET /v1/verify/:id`, `POST /v1/verify`, `POST /v1/verify/bulk`: receipt
  status.
- `GET /v1/verify/reviews/:id`: packet status.
- `GET /v1/receipts/:id/bundle`: offline receipt bundle.
- `GET /v1/receipts/:id/credential`: the receipt as a W3C Verifiable
  Credential (`eddsa-jcs-2022`, issuer `did:web`).

A verifier of a packet MUST:

1. Check the header `alg` is `EdDSA` and `typ` is `bifrost-review-packet+jws`,
   and verify the signature under the published key whose `kid` matches.
2. Check the payload bytes equal their JCS canonicalization.
3. Report the key status. A `revoked` key is reported, not hidden.
4. Recompute `receipt_root` from `receipts` (without `jws`) and check that
   each `jws_sha256` matches its `jws`.
5. Verify each embedded receipt as specified in bifrost-receipt-v1.md.
6. Report `status` and `open_items` as stated. A valid signature on a
   `completed_with_exceptions` packet does not mean the review passed.

Changing any byte of the packet makes step 1 or 2 fail.

The reference verifier is `packages/verify` (`verifyPacket`, `verifyBundle`,
`verifyReceiptCredential`). It also runs in the browser at `/verify`.

## 8. What a valid packet does and does not prove

It proves the named workspace key signed exactly these answers, for this
reviewer and delegation, at this tier and NDA state, and that each answer
cites the evidence chunks it commits to. It does not prove the evidence is
true, and it does not prove any business action happened. Bifrost keeps
integrity, authority, authorization and execution as separate claims.

## 9. Action receipts (L2)

Bifrost extends the exchange with federated action approval receipts.
Each artifact is a compact JWS; `typ` names the artifact:

- `bifrost-delegation+jws` — `bifrost-delegation/1` delegation credential:
  `{format, delegation_id, org:{domain, assurance}, issued_by, keys_url,
  status_url, agent, key_thumbprint, actions[], limits{}, exp, iat, chain[]}`;
  `chain[]` lists every delegation root→leaf as `{id, parent_id, actions,
  limits, purpose_code, expires_at, key_thumbprint}`.
- `bifrost-delegation-status+jws` — `{delegation_id, revoked, revoked_at,
  checked_at}`; `revoked` is chain-aware (any ancestor revocation or the org
  kill switch sets it).
- `bifrost-action-proposal+jws` — the agent's request envelope, signed under
  the chain-leaf DPoP key (`header.jwk` present; its thumbprint equals the
  leaf `key_thumbprint`): `{action_type, parameters, parameters_sha256,
  purpose?, agreement_ref?, requester_org, requester_agent,
  delegation_chain[], nonce, expires_at}` with
  `parameters_sha256 = sha256(JCS(parameters))` and `expires_at ≤ now+300 s`.
- `bifrost-action-decision+jws` — `{typ:"action-decision", request_id,
  envelope, parameters_sha256, prior_sha256, claims:{authority:
  {org_domain, assurance, delegation_chain, valid_at}, authorization:
  {verdict, policy, grant_id?, reason?}, execution:"unconfirmed"},
  tenant_id, issuer_domain, iat, acceptance_url}`. `prior_sha256` is the
  SHA-256 of the proposal JWS; `verdict` is `permit` or `deny`; a deny
  carries a `reason` from the closed set in Bifrost.
- `bifrost-action-acceptance+jws` — `{typ:"action-acceptance", request_id,
  prior_sha256, accepted_at}` where `prior_sha256` is the SHA-256 of the
  decision JWS it accepts.
- `bifrost-action-execution+jws` — `{typ:"action-execution", prior_sha256,
  request_id, status, external_ref?, executed_at}`; its `prior_sha256` is
  the acceptance JWS hash.

Endpoints: `POST /t/:slug/v1/actions` (DPoP proof bound to the chain-leaf
key), `GET /t/:slug/v1/delegations/:id/status`, and
`POST /t/:slug/v1/actions/:id/acceptance` are public and rate-limited. A
chain export (`format: bifrost-action-chain/1`) carries the delegation
credential and ordered receipts with their log bundles; the verifier checks
each artifact's signature against the signing org's published keys, the
`prior_sha256` linkage, the decision envelope against the recorded request,
and — when a live status JWS is supplied — surfaces `revoked_after` for a
chain revoked since the decision. Denied requests still produce a signed
decision receipt; malformed or replayed submissions produce none.

## 10. Audit acceptance (`bifrost-audit-acceptance+jws`)

The vendor's auditor-acceptance flow. An owner/admin opens an
engagement, pins evidence versions into scope and assigns a console user
whose role is `auditor`. The auditor decides each item and signs one
acceptance that closes the engagement.

- Payload: `{typ:"bifrost-audit-acceptance+jws", engagement_id, tenant:
  {slug, did}, framework, period:{start,end}, auditor:{user_id},
  auditor_key_jkt, items:[{document_id, version, content_sha256,
  control_ref, decision, note_sha256}], outcome, iat}`. `outcome` is
  `accepted` when every item's latest decision is `accepted`, otherwise
  `exceptions`. It is signed with the tenant's active receipt key and
  appended to the transparency log as an `audit_acceptance` leaf.
- This is the node attesting that an authenticated auditor (session + DPoP
  key) recorded these decisions — not an independent signature from the
  auditor's own organization (L2 federation is the path for that).
- Endpoints: `POST /v1/admin/audits`, `GET /v1/admin/audits`,
  `GET /v1/admin/audits/:id`, `POST /v1/admin/audits/:id/items`,
  `GET /v1/audits`, `GET /v1/audits/:id`,
  `GET /v1/audits/:id/items/:item/original`,
  `POST /v1/audits/:id/items/:item/decision`,
  `POST /v1/audits/:id/acceptance`, `GET /v1/audits/:id/acceptance`.
  The GET returns `{jws, bundle, status, engagement_status}` where `bundle`
  is `format: bifrost-audit-acceptance-bundle/1` (receipt + keys doc +
  inclusion proof + STH); `status` recomputes each item as
  `current|changed|expired|deleted` like `citationState`.
- `bifrost-verify audit <acceptance.json> [--keys <file>]` verifies the
  signature against the keys doc and the log inclusion proof offline.

## 11. Review-packet bundle (`bifrost-review-packet-bundle/1`)

The buyer-workspace import format. `GET
/v1/agent-reviews/:id/packet/bundle` returns the signed review packet JWS
(`bifrost-review-packet+jws`) plus the tenant's published keys and a
transparency-log inclusion proof for the `review` leaf: `{format,
receipt: <packet jws>, issuer_origin?, keys:{keys[]}, log:{log_id,
leaf_kind:"review", sth, leaf_index, tree_size, audit_path, ...}}`.
`verifyPacketBundle` in `packages/verify` checks the packet signature
against the bundle keys and recomputes the log leaf; `parseInput`/`verifyItem`
accept the format and run the live check against
`GET /v1/verify/reviews/:id`. Buyer-workspace imports require exactly
this format — a plain `bifrost-receipt-bundle/1` is rejected — and
require the live vendor key check to succeed (`vendor_unreachable`, 502,
otherwise). The buyer's recheck hits the same endpoint over time;
a fetch failure is `reachable=false`, never a signature failure.

## 12. Agent interoperability (A2A v1.0.0) and authorization API (AuthZEN 1.0)

Per Bifrost, a Bifrost node is discoverable as an A2A v1.0.0 agent and
exposes an OpenID AuthZEN 1.0 policy-decision endpoint.

- **Agent Card.** `GET /t/:slug/.well-known/agent-card.json` returns a
  tenant's card: `supportedInterfaces` declares one JSONRPC interface at
  `${origin}/t/:slug/a2a` with `protocolVersion: "1.0"`. The tenant's
  `/.well-known/trust.json` carries the same URL as `a2a_agent_card`. The
  standard root `/.well-known/agent-card.json` is served only on
  single-tenant self-hosted nodes (`BIF_A2A_ROOT_SLUG`); unset, it 404s.
- **SendMessage.** `POST /t/:slug/a2a` accepts JSON-RPC `SendMessage` with a
  `SendMessageRequest` (`message.role: "ROLE_USER"`, first `{text}` part is
  the question, an optional `{data}` part `{skill?, purpose?, query?, ...}`
  selects `answer_question`/`search`/`browse`). Authentication reuses the
  tenant's MCP protected resource — same access token, same
  `require_dpop` admission, DPoP `htu` bound to `/t/:slug/a2a`. The result
  is a `ROLE_AGENT` `Message`: a text part (answer or `Refused: <reason>`)
  plus a data part with the MCP tool's structured result (answer,
  citations, signed receipt, refusal) — identical guarantees to MCP
  `tools/call`. Requests must carry `A2A-Version: 1.0`.
- **Errors.** Unknown methods → `-32601`; known-but-unserved operations →
  `UNSUPPORTED_OPERATION` (`-32004`) or `PUSH_NOTIFICATION_NOT_SUPPORTED`
  (`-32003`); `raw`/`url` parts → `CONTENT_TYPE_NOT_SUPPORTED` (`-32005`);
  wrong/absent version → `VERSION_NOT_SUPPORTED` (`-32009`); malformed
  envelopes `-32600`, bad params `-32602`. JSON-RPC envelopes return HTTP
  200; authentication failures return 401 + `WWW-Authenticate`.
- **AuthZEN.** `GET /.well-known/authzen-configuration` lists the PDP and
  both endpoints. `POST /access/v1/evaluation` and `/access/v1/evaluations`
  require the `EvaluateAccess` action (owner/admin, Bifrost). Subjects
  resolve inside the caller's tenant (`agent`/`user`/`reviewer`), the
  resource must be the caller's tenant, unknown inputs deny rather than
  error, and every evaluation is audited. Batch requests accept ≤50 items
  with top-level defaults; `evaluations_semantic` accepts `execute_all`,
  `deny_on_first_deny` and `permit_on_first_permit`. The PDP exposes
  decisions only and is never an enforcement point.

## 13. Node directory (L3, Bifrost)

Directory artifacts are compact JWS signed by tenant or directory receipt
keys. The directory is a global registry of domains — no tenant ids and no
payload fields — served only when the node sets `BIF_DIRECTORY_TENANT`.

- **`bifrost-directory-challenge+jws`** — `{nonce, domain, node_origin,
  keys_url, iat, exp}` signed by the registering node's tenant receipt key
  over a directory-issued nonce (`POST /v1/network/directory/challenge`,
  5-minute expiry, single-use). `keys_url` must equal the canonical
  `https?://<domain>/.well-known/bifrost-keys.json`; the directory fetches
  that document and verifies `kid`/signature inside it before upserting
  `network_directory` (`assurance: domain_verified`, `status: active`).
- **`bifrost-directory-entry+jws`** — `{domain, node_origin, keys_url, did,
  assurance, status, verified_at, iat, exp}` signed by the directory
  tenant's receipt key, `exp` = +24h, returned by public
  `GET /v1/network/directory/:domain`. Suspended and stale entries are
  served with their real status — never as `active`.
- **Peer resolution.** With `BIF_DIRECTORY_URL` set, federation resolves a
  counterparty's `keys_url` through the directory entry, verified against
  the pinned `BIF_DIRECTORY_KEYS_URL` document; stale/suspended/invalid
  entries fail closed with `keys_unavailable`. Without it the trust-domain
  fallback is unchanged. All fetches cross the effects boundary and never
  run inside a transaction.
- **Re-verify drain.** The directory node re-fetches every entry's
  `keys_url` daily; unreachable or empty documents mark the entry `stale`
  (`last_error`), recovery marks it `active` again.

## 14. Org verification ladder (L3, Bifrost)

Per Bifrost BIF-N02, the directory can sign an organization-verification
artifact after keyless GLEIF LEI verification or an operator-only registry
attestation. Existing assurance values remain valid; ranks reconcile as
`self_asserted:0 < domain_verified:1 < idp_verified:2 < lei_verified:3 =
legal_entity_verified:3 < registry_verified:4`. Unknown values fail closed.

- **LEI flow.** An owner/admin on a verified member node posts
  `/v1/admin/network/verification/lei` with `{lei, legal_name}`. The node
  obtains a directory challenge and signs
  `bifrost-directory-lei-request+jws` (`nonce`, `domain`, `lei`,
  `legal_name`, five-minute `exp`). The directory verifies the JWS using the
  registered node keys, checks the single-use nonce, and performs a bounded
  GLEIF lookup outside the write transaction. An active entity, allowed
  registration status, and normalized legal-name or `otherNames` match are
  required.
- **`bifrost-org-verification+jws`.** The directory signs
  `{domain, assurance, method, lei?, legal_name, jurisdiction?,
  registration_number?, source_url?, verified_at, iat, exp}` with its
  receipt key; `exp` is one year. Reviewer identity is stored in the global
  database row, never in the JWS. `GET /v1/network/directory/:domain`
  embeds this JWS only while it is unexpired and reports effective assurance
  as `domain_verified` after expiry.
- **Registry attestation.** A directory-tenant owner/admin may post
  `/v1/admin/network/directory/:domain/registry-attestation` with
  jurisdiction, registration number, legal name, and an optional HTTPS
  source URL. The reviewer is the authenticated principal. The matching
  DELETE route removes the attestation and restores `domain_verified`.
- **Global state and drain.** Migration 044 adds global
  `network_org_verifications` (no tenant ids, RLS-free) and extends the
  counterparty-grant assurance constraint. A daily directory drain removes
  expired attestations and drops the corresponding directory assurance to
  `domain_verified`.
- **Federation.** Peer resolution verifies the outer directory entry and its
  nested org-verification JWS against the same pinned directory keys. A
  peer's `org.assurance` credential claim is never trusted above
  `domain_verified`; only a valid, matching, unexpired directory attestation
  can raise the effective assurance for Cedar. With directory resolution
  disabled, no attested assurance is available.

## 15. Revocation monitoring (L3, Bifrost)

Per Bifrost BIF-N03, a tenant's `network_watches` rows record which
counterparty endpoints the node polls: auto-created inside the existing txs
at action acceptance (requester keys + delegation status URL and expiry from
the stored credential), decision acceptance (decider keys_url), buyer packet
import (vendor keys well-known), and manually via the `ManageNetwork` admin
API (`GET/POST/DELETE /v1/admin/network/watches`, 500 per tenant, URL rule
matching the federated fetcher). Re-creation upserts on
`(tenant_id, watch_key)` and never resets `last_*` baselines.

The monitor drain re-fetches each watch's keys doc (canonicalized sha256 +
sorted active kid list), `bifrost-delegation-status+jws` verified against
the just-fetched keys, and the directory entry status — all outside any tx —
then applies one advisory-locked tenant tx per watch. Transitions enqueue
`network.counterparty_key_changed` (once per new sha, `{added_kids,
removed_kids}`), `network.counterparty_revoked` (latched),
`network.counterparty_suspended` (once per check-day) and
`network.delegation_expiring` (once per exp, inside a 7-day window) through
the outbox idempotency keys, fanning out to webhooks and owner/admin
alert_emails. Fetch failures record `last_error` and keep baselines.

## 16. Policy distribution (L3, Bifrost)

Per Bifrost BIF-N04, a verified publisher trust domain signs versioned
`bifrost-policy-template+jws` artifacts. `ManageNetwork` publishes a new
version (`max(version)+1`), lists versions and retires all versions of a
`template_id`. `GET /.well-known/bifrost-policy-templates?domain=<d>` resolves
a unique verified `trust_domains.domain` to its tenant; unknown or ambiguous
domains return `{templates:[]}`. The engine lookup lowercases the requested
domain and runs as `bif_system`; migration 046 replaces the older broad
`trust_domains.system_access` policy with SELECT-only access.

A subscriber resolves the publisher and verifies the template JWS outside a
transaction, then creates a `status='draft'` counterparty grant and upserts a
FORCE-RLS `policy_subscriptions` row in one tenant transaction. Draft grants
are ignored by action authorization; activation is an explicit
`ManageCounterparties` action that sets `expires_at` from `max_ttl_sec` and
revokes the previous active grant from the same template subscription in the
same transaction. A new verified version enqueues
`network.policy_template_updated` and updates `latest_seen_version`; it never
changes or activates a grant. Network fetches stay in Effects and outside
transactions.

## 17. Dispute and correction lifecycle (L3, Bifrost)

Any party to a signed record may file a `bifrost-dispute+jws` at the issuer's
public intake `POST /t/<slug>/v1/disputes`. The dispute claims
`dispute_id,filer,respondent_url,record_kind,record_sha256,reason_code,
statement,nonce,iat,exp≤iat+600`; reason codes are
`inaccurate|outdated|unauthorized|not_executed|other`. The respondent verifies
the signature against `trustDomainKeysUrl(filer)` or the pinned directory keys,
runs a party check inside one tx (action: own-copy `action_receipts` +
`counterparty_domain`; review: `review_packets` + reviewer host; answer:
`answer_receipts` + reviewer host — the reviewer host is the email domain of
`reviewers` joined via the session/row reviewer link), then replays
(dispute_id+sha match → 200, differing sha → `409 dispute_conflict`), caps 50
non-terminal disputes per filer (`429 dispute_limit`), inserts the `received`
row and enqueues `network.dispute_received`. Unknown shas and non-party filers
get the identical `403 dispute_rejected` and no row.

Lifecycle: `open→acknowledged|withdrawn|resolved_upheld|resolved_corrected`,
`acknowledged→resolved_*|withdrawn`; terminal states are immutable by DB
trigger. `POST /t/<slug>/v1/disputes/<id>/withdraw` takes a
`bifrost-dispute-withdrawal+jws`; `GET .../status?filer=<d>` returns a signed
`bifrost-dispute-status+jws`. Resolving `corrected` signs a
`bifrost-correction+jws` (`issuer,dispute_id,prior_sha256,prior_kind,summary,
replacement_sha256?,iat`), appends a `correction` leaf to `receipt_log`, and
serves it from `GET /t/<slug>/v1/corrections?prior_sha256=`. Original records
are never modified — supersession is explicit. Filing and corrected resolution
require a verified trust domain.

`NetworkMonitor` polls `status_url` for filed disputes, verifies the status
document, and on `resolved_corrected` fetches, verifies, and stores the
correction (issuer key + `prior_sha256` match + `dispute_id`), updating the
filed row and enqueueing `network.dispute_updated` in the same tx.
`@odingard/bifrost-verify` 0.1.3 reports verified corrections as
`superseded_by` on `verifyBundle` (`--corrections`), `verifyActionChain`, and
the `./correction` `verifyCorrection` export.

## Versioning and compatibility

- The artifact type strings (`bifrost-review/1`, `bifrost-review-packet+jws`,
  `bifrost-review-packet-bundle/1`) and the fields they carry are fixed for
  v1.
- v1 changes are additive only: new **optional** fields may appear. The
  verifier tolerates unknown fields — `verifyPacket`/`verifyBundle` parse the
  payload and read named fields, never rejecting keys they don't know.
- A breaking change ships as `/2` (new type strings). Nodes and verifiers
  accept both versions for at least 6 months after a `/2` release.
- Packets signed before the freeze carry
  `bifrost-review/1-local-experimental`. That legacy experimental string
  stays verifiable indefinitely — verifiers accept exactly these two
  `protocol` values and reject any other (`unsupported_protocol`).
