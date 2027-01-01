import { createPrivateKey, sign as nodeSign, randomUUID } from 'node:crypto';
import {
  CompactSign,
  calculateJwkThumbprint,
  exportJWK,
  exportPKCS8,
  generateKeyPair,
  type JWK,
  type KeyLike,
} from 'jose';
import canonicalizeModule from 'canonicalize';
import {
  BIFROST_VC_CONTEXT,
  base58btcEncode,
  didDocument,
  didWeb,
  eddsaJcsHashData,
  inclusionProof,
  leafHash,
  logId,
  logLeafInput,
  merkleRoot,
  mth,
  sha256hex,
  type ReceiptBundle,
} from '../src/index.ts';

export { sha256hex };

export const canonicalize = canonicalizeModule as unknown as (value: unknown) => string;

export type EdKey = {
  kid: string;
  privateKey: KeyLike;
  publicJwk: JWK & { kid: string; x: string };
};

export async function ed25519Key(kid = randomUUID()): Promise<EdKey> {
  const pair = await generateKeyPair('Ed25519', { extractable: true });
  const pub = (await exportJWK(pair.publicKey)) as JWK & { x: string };
  return {
    kid,
    privateKey: pair.privateKey,
    publicJwk: { ...pub, kid, kty: 'OKP', crv: 'Ed25519', alg: 'EdDSA', use: 'sig', status: 'active' } as EdKey['publicJwk'],
  };
}

export async function es256Key(kid = randomUUID()) {
  const pair = await generateKeyPair('ES256', { extractable: true });
  const pub = (await exportJWK(pair.publicKey)) as JWK;
  return {
    kid,
    privateKey: pair.privateKey,
    publicJwk: { ...pub, kid, alg: 'ES256', use: 'sig' },
  };
}

export async function signJws(
  payload: unknown,
  key: KeyLike,
  header: Record<string, unknown>,
): Promise<string> {
  return new CompactSign(Buffer.from(canonicalize(payload)))
    .setProtectedHeader(header as { alg: string })
    .sign(key);
}

export function citation(overrides: Partial<{
  chunk_id: string;
  document_id: string;
  version: number;
  locator: string;
  sha256: string;
  title: string;
}> = {}) {
  return {
    chunk_id: overrides.chunk_id ?? randomUUID(),
    document_id: overrides.document_id ?? randomUUID(),
    version: overrides.version ?? 1,
    locator: overrides.locator ?? 'section 1',
    sha256: overrides.sha256 ?? sha256hex('synthetic-chunk'),
    title: overrides.title ?? 'Sample security policy',
  };
}

export function receiptPayload(cites: ReturnType<typeof citation>[], extra: Record<string, unknown> = {}) {
  const root = merkleRoot(
    cites.map((c) => ({
      chunk_id: c.chunk_id,
      document_id: c.document_id,
      version: c.version,
      locator: c.locator,
      sha256: c.sha256,
    })),
  );
  return {
    rcpt: randomUUID(),
    format: 'bifrost-receipt/1',
    tenant: 'verifier-sample.local.bifrost',
    tenant_id: randomUUID(),
    question: 'How is evidence encrypted?',
    answer: 'Acme Synthetic Corp encrypts all evidence at rest with AES-256.',
    assurance: {
      authenticity: 'ed25519-jws',
      evidence_integrity: 'merkle-sha256@1',
      derivation: 'model-entailed',
      entailment: { model: 'synthetic-entail', verdict: 'supported' },
    },
    purpose: { code: 'general-review', label: 'General review' },
    citations: cites.map((c) => ({
      chunk_id: c.chunk_id,
      document_id: c.document_id,
      doc: c.title,
      version: c.version,
      locator: c.locator,
      chunk_sha256: c.sha256,
    })),
    tier: 'public',
    snapshot: { id: randomUUID(), merkle_root: 'sha256:' + root },
    reviewer_org: null,
    issued_at: new Date('2027-01-01T00:00:00.000Z').toISOString(),
    model: 'synthetic-generate',
    policy_version: 'exact-excerpts-and-live-eligibility@1',
    ...extra,
  };
}

export async function signedLog(opts: {
  logKey: EdKey;
  kind: 'answer' | 'review' | 'action' | 'audit_acceptance' | 'correction' | 'mandate';
  kid: string;
  receiptSha256: string;
  treeSize?: number;
  index?: number;
}) {
  const treeSize = opts.treeSize ?? 8;
  const index = opts.index ?? 3;
  const leaves: Buffer[] = [];
  for (let i = 0; i < treeSize; i++) {
    const sha = i === index ? opts.receiptSha256 : sha256hex(`pad-${i}-${opts.receiptSha256}`);
    const kid = i === index ? opts.kid : `pad-kid-${i}`;
    leaves.push(leafHash(logLeafInput(opts.kind, kid, sha)));
  }
  const root = mth(leaves);
  const path = inclusionProof(leaves, index, treeSize);
  const publicJwk = { kty: 'OKP' as const, crv: 'Ed25519' as const, x: opts.logKey.publicJwk.x };
  const payload = {
    log_id: logId(publicJwk),
    tree_size: treeSize,
    root_hash: Buffer.from(root).toString('hex'),
    timestamp: new Date('2027-01-01T00:00:01.000Z').toISOString(),
  };
  const sth = await signJws(payload, opts.logKey.privateKey, {
    alg: 'EdDSA',
    kid: opts.logKey.kid,
    typ: 'bifrost-sth+jws',
  });
  return {
    log_id: payload.log_id,
    public_jwk: publicJwk,
    origin: 'localhost:4310/bifrost-log',
    sth,
    leaf_index: index,
    tree_size: treeSize,
    audit_path: path.map((b) => Buffer.from(b).toString('hex')),
    leaf_kind: opts.kind,
    leaves,
    root,
  };
}

export async function receiptBundle(opts?: { issuer?: { domain: string; keys_url: string } }): Promise<{
  bundle: ReceiptBundle;
  receiptKey: EdKey;
  logKey: EdKey;
  payload: ReturnType<typeof receiptPayload>;
  jws: string;
}> {
  const receiptKey = await ed25519Key();
  const logKey = await ed25519Key();
  const cites = [citation()];
  const payload = receiptPayload(cites, opts?.issuer ? { issuer: opts.issuer } : {});
  const jws = await signJws(payload, receiptKey.privateKey, {
    alg: 'EdDSA',
    kid: receiptKey.kid,
    typ: 'bifrost-receipt+jws',
  });
  const log = await signedLog({
    logKey,
    kind: 'answer',
    kid: receiptKey.kid,
    receiptSha256: sha256hex(jws),
  });
  const bundle: ReceiptBundle = {
    format: 'bifrost-receipt-bundle/1',
    receipt: jws,
    issuer_origin: 'http://localhost:4310',
    keys: { keys: [{ ...receiptKey.publicJwk, status: 'active' }] },
    log: {
      log_id: log.log_id,
      public_jwk: log.public_jwk,
      origin: log.origin,
      sth: log.sth,
      leaf_index: log.leaf_index,
      tree_size: log.tree_size,
      audit_path: log.audit_path,
      leaf_kind: 'answer',
    },
  };
  return { bundle, receiptKey, logKey, payload, jws };
}

export async function reviewPacket(receiptKey: EdKey, protocol = 'bifrost-review/1') {
  const receipts = [{ ordinal: 1, receipt_id: randomUUID(), jws_sha256: sha256hex('r') }];
  const payload = {
    protocol,
    packet_id: randomUUID(),
    session_id: randomUUID(),
    tenant_id: randomUUID(),
    reviewer_id: randomUUID(),
    delegation_id: randomUUID(),
    key_thumbprint: 'synthetic',
    buyer_org: 'buyer.example',
    required_tier: 'public',
    nda: null,
    grants: [],
    status: 'closed',
    issued_at: new Date('2027-01-01T00:00:00.000Z').toISOString(),
    receipts,
    receipt_root: 'sha256:' + sha256hex(canonicalize(receipts)),
    snapshot_root: null,
    open_items: [],
  };
  const jws = await signJws(payload, receiptKey.privateKey, {
    alg: 'EdDSA',
    kid: receiptKey.kid,
    typ: 'bifrost-review-packet+jws',
  });
  return { jws, payload };
}

export async function packetBundle() {
  const receiptKey = await ed25519Key();
  const logKey = await ed25519Key();
  const { jws } = await reviewPacket(receiptKey);
  const log = await signedLog({
    logKey,
    kind: 'review',
    kid: receiptKey.kid,
    receiptSha256: sha256hex(jws),
  });
  const bundle: ReceiptBundle = {
    format: 'bifrost-review-packet-bundle/1',
    receipt: jws,
    keys: { keys: [{ ...receiptKey.publicJwk, status: 'active' }] },
    log: {
      log_id: log.log_id,
      public_jwk: log.public_jwk,
      origin: log.origin,
      sth: log.sth,
      leaf_index: log.leaf_index,
      tree_size: log.tree_size,
      audit_path: log.audit_path,
      leaf_kind: 'review',
    },
  };
  return { bundle, receiptKey };
}

export async function actionChain() {
  const vendorKey = await ed25519Key();
  const buyerKey = await ed25519Key();
  const logKey = await ed25519Key();
  const agent = await es256Key();
  const domainVendor = 'vendor.example';
  const domainBuyer = 'buyer.example';
  const now = Math.floor(Date.parse('2027-01-01T00:00:00.000Z') / 1000);
  const delegationId = randomUUID();
  const thumbprint = await calculateJwkThumbprint(agent.publicJwk);
  const chain = [
    {
      id: delegationId,
      parent_id: null,
      actions: ['vendor.approve_evidence_sharing'],
      limits: { amount: 100 },
      purpose_code: 'evidence-sharing',
      expires_at: (now + 3600) * 1000,
      key_thumbprint: thumbprint,
    },
  ];
  const credentialPayload = {
    format: 'bifrost-delegation/1',
    delegation_id: delegationId,
    org: { domain: domainBuyer, assurance: 'self_asserted' },
    issued_by: 'https://buyer.example',
    keys_url: 'https://buyer.example/.well-known/bifrost-keys.json',
    status_url: 'https://buyer.example/t/buyer/v1/delegations/' + delegationId + '/status',
    agent: 'agent-1',
    key_thumbprint: thumbprint,
    actions: ['vendor.approve_evidence_sharing'],
    limits: { amount: 100 },
    exp: now + 3600,
    iat: now,
    chain,
  };
  const credential = await signJws(credentialPayload, buyerKey.privateKey, {
    alg: 'EdDSA',
    kid: buyerKey.kid,
    typ: 'bifrost-delegation+jws',
  });
  const parameters = { amount: 10, currency: 'USD' };
  const parameters_sha256 = sha256hex(canonicalize(parameters));
  const nonce = randomUUID();
  const envelope = {
    action_type: 'vendor.approve_evidence_sharing',
    parameters,
    parameters_sha256,
    purpose: 'evidence-sharing',
    requester_org: domainBuyer,
    requester_agent: thumbprint,
    delegation_chain: [delegationId],
    nonce,
    expires_at: now + 120,
  };
  const proposalJws = await signJws(envelope, agent.privateKey, {
    alg: 'ES256',
    typ: 'bifrost-action-proposal+jws',
    jwk: agent.publicJwk,
  });
  const proposalSha = sha256hex(proposalJws);
  const grantId = randomUUID();
  const requestId = randomUUID();
  const decisionPayload = {
    typ: 'action-decision',
    request_id: requestId,
    envelope,
    parameters_sha256,
    prior_sha256: proposalSha,
    claims: {
      authority: {
        org_domain: domainBuyer,
        assurance: 'self_asserted',
        delegation_chain: [delegationId],
        valid_at: now,
      },
      authorization: {
        verdict: 'permit',
        policy: 'counterparty-grant@1',
        grant_id: grantId,
      },
      execution: 'unconfirmed',
    },
    tenant_id: randomUUID(),
    issuer_domain: domainVendor,
    iat: now,
    acceptance_url: 'https://vendor.example/t/vendor/v1/actions/' + requestId + '/acceptance',
  };
  const decisionJws = await signJws(decisionPayload, vendorKey.privateKey, {
    alg: 'EdDSA',
    kid: vendorKey.kid,
    typ: 'bifrost-action-decision+jws',
  });
  const decisionSha = sha256hex(decisionJws);

  async function artifact(
    kind: 'proposal' | 'decision',
    jws: string,
    prior: string | null,
    signer: string | null,
    kid: string,
  ) {
    const sha = sha256hex(jws);
    const log = await signedLog({ logKey, kind: 'action', kid, receiptSha256: sha });
    return {
      artifact: {
        jws,
        jws_sha256: sha,
        prior_sha256: prior,
        signer_domain: signer,
        created_at: new Date('2027-01-01T00:00:00.000Z').toISOString(),
      },
      bundle: {
        kind,
        format: 'bifrost-action-log-bundle/1',
        receipt: jws,
        keys: {
          keys: signer === domainVendor ? [{ ...vendorKey.publicJwk }] : [{ ...buyerKey.publicJwk }],
        },
        log: {
          log_id: log.log_id,
          public_jwk: log.public_jwk,
          origin: log.origin,
          sth: log.sth,
          leaf_index: log.leaf_index,
          tree_size: log.tree_size,
          audit_path: log.audit_path,
          leaf_kind: 'action',
        },
      },
    };
  }

  const proposalKid = await calculateJwkThumbprint(agent.publicJwk);
  const proposal = await artifact('proposal', proposalJws, null, domainBuyer, proposalKid);
  const decision = await artifact('decision', decisionJws, proposalSha, domainVendor, vendorKey.kid);

  const chainExport = {
    format: 'bifrost-action-chain/1',
    request: {
      id: requestId,
      counterparty_domain: domainVendor,
      action: 'vendor.approve_evidence_sharing',
      parameters_sha256,
      nonce,
      verdict: 'permit',
      reason: null,
      grant_id: grantId,
    },
    delegation_credential: credential,
    proposal: proposal.artifact,
    decision: decision.artifact,
    acceptance: null,
    execution: null,
    log_bundles: [proposal.bundle, decision.bundle],
  };
  return {
    chain: chainExport,
    orgKeys: {
      [domainVendor]: { keys: [{ ...vendorKey.publicJwk }] },
      [domainBuyer]: { keys: [{ ...buyerKey.publicJwk }] },
    },
    vendorKey,
    decisionSha,
  };
}

export async function auditAcceptance() {
  const receiptKey = await ed25519Key();
  const logKey = await ed25519Key();
  const payload = {
    typ: 'bifrost-audit-acceptance+jws',
    engagement_id: randomUUID(),
    tenant: { slug: 'acme', did: didWeb('acme.example') },
    framework: 'soc2',
    period: { start: '2026-01-01', end: '2026-12-31' },
    auditor: { user_id: 'auditor-1' },
    auditor_key_jkt: 'synthetic',
    items: [
      {
        document_id: randomUUID(),
        version: 1,
        content_sha256: sha256hex('doc'),
        control_ref: 'CC6.1',
        decision: 'accepted',
        note_sha256: null,
      },
    ],
    outcome: 'accepted',
    iat: Math.floor(Date.parse('2027-01-01T00:00:00.000Z') / 1000),
  };
  const jws = await signJws(payload, receiptKey.privateKey, {
    alg: 'EdDSA',
    kid: receiptKey.kid,
    typ: 'bifrost-audit-acceptance+jws',
  });
  const log = await signedLog({
    logKey,
    kind: 'audit_acceptance',
    kid: receiptKey.kid,
    receiptSha256: sha256hex(jws),
  });
  return {
    input: {
      jws,
      bundle: {
        format: 'bifrost-audit-acceptance-bundle/1',
        receipt: jws,
        keys: { keys: [{ ...receiptKey.publicJwk }] },
        log: {
          log_id: log.log_id,
          public_jwk: log.public_jwk,
          sth: log.sth,
          leaf_index: log.leaf_index,
          tree_size: log.tree_size,
          audit_path: log.audit_path,
          leaf_kind: 'audit_acceptance',
        },
      },
    },
    receiptKey,
  };
}

export async function correctionFor(priorSha256: string, key: EdKey) {
  const payload = {
    issuer: 'vendor.example',
    dispute_id: randomUUID(),
    prior_sha256: priorSha256,
    prior_kind: 'answer',
    summary: 'Corrected citation locator.',
    iat: Math.floor(Date.parse('2027-01-01T00:00:00.000Z') / 1000),
  };
  const jws = await signJws(payload, key.privateKey, {
    alg: 'EdDSA',
    kid: key.kid,
    typ: 'bifrost-correction+jws',
  });
  return { jws, payload };
}

export async function workVerification() {
  const receiptKey = await ed25519Key();
  const device = await es256Key();
  const tenantId = randomUUID();
  const workOrderId = randomUUID();
  const capturedAt = '2027-01-01T12:00:00.000Z';
  const sha = sha256hex('photo');
  const capturePayload = {
    format: 'bifrost-field-capture/1',
    kind: 'photo',
    sha256: sha,
    lat: 37.77,
    lon: -122.42,
    accuracy_m: 5,
    captured_at: capturedAt,
    device_id: device.kid,
    work_order_id: workOrderId,
    tenant_id: tenantId,
  };
  const deviceJws = await signJws(capturePayload, device.privateKey, {
    alg: 'ES256',
    kid: device.kid,
    typ: 'bifrost-field-capture+jws',
  });
  const payload = {
    format: 'bifrost-work-verification/1',
    tenant_id: tenantId,
    work_order: {
      id: workOrderId,
      title: 'Site inspection',
      site: { lat: 37.77, lon: -122.42, radius_m: 50 },
      window: { start: '2027-01-01T00:00:00.000Z', end: '2027-01-02T00:00:00.000Z' },
    },
    captures: [
      {
        id: randomUUID(),
        kind: 'photo',
        sha256: sha,
        captured_at: capturedAt,
        lat: 37.77,
        lon: -122.42,
        accuracy_m: 5,
        device: { id: device.kid, public_jwk: device.publicJwk },
        device_jws: deviceJws,
      },
    ],
    verified_by: 'owner',
    verified_at: '2027-01-01T12:01:00.000Z',
  };
  const jws = await signJws(payload, receiptKey.privateKey, {
    alg: 'EdDSA',
    kid: receiptKey.kid,
    typ: 'bifrost-work-verification+jws',
  });
  return {
    jws,
    keys: [{ kid: receiptKey.kid, jwk: receiptKey.publicJwk }],
    payload,
  };
}

export async function receiptCredential() {
  const receiptKey = await ed25519Key();
  const domain = 'vendor.example';
  const cites = [citation()];
  const payload = receiptPayload(cites, {
    issuer: { domain, keys_url: `https://${domain}/.well-known/bifrost-keys.json` },
    tenant: 'acme.local.bifrost',
  });
  const jws = await signJws(payload, receiptKey.privateKey, {
    alg: 'EdDSA',
    kid: receiptKey.kid,
    typ: 'bifrost-receipt+jws',
  });
  const did = didWeb(domain);
  const vc: Record<string, any> = {
    '@context': BIFROST_VC_CONTEXT,
    id: `urn:uuid:${payload.rcpt}`,
    type: ['VerifiableCredential', 'BifrostReceiptCredential'],
    issuer: did,
    validFrom: payload.issued_at,
    credentialSubject: { type: 'BifrostAnswerReceipt', receipt: payload },
    evidence: [{ type: ['BifrostReceiptJws'], jws }],
  };
  const proofConfig = {
    type: 'DataIntegrityProof',
    cryptosuite: 'eddsa-jcs-2022',
    created: payload.issued_at,
    verificationMethod: `${did}#${receiptKey.kid}`,
    proofPurpose: 'assertionMethod',
    '@context': BIFROST_VC_CONTEXT,
  };
  const hashData = eddsaJcsHashData(vc, proofConfig);
  const pkcs8 = await exportPKCS8(receiptKey.privateKey);
  const nodeKey = createPrivateKey(pkcs8);
  const sig = nodeSign(null, Buffer.from(hashData), nodeKey);
  vc.proof = { ...proofConfig, proofValue: 'z' + base58btcEncode(sig) };
  const doc = didDocument(did, [{ kid: receiptKey.kid, x: receiptKey.publicJwk.x }]);
  return { vc, didDocument: doc, jws };
}

export function rewriteJwsHeader(jws: string, mutate: (header: Record<string, unknown>) => void) {
  const parts = jws.split('.');
  const header = JSON.parse(Buffer.from(parts[0]!, 'base64url').toString());
  mutate(header);
  parts[0] = Buffer.from(JSON.stringify(header)).toString('base64url');
  return parts.join('.');
}
