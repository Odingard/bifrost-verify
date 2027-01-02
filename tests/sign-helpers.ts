import { randomUUID } from 'node:crypto';
import {
  CompactSign,
  exportJWK,
  generateKeyPair,
  type CryptoKey,
  type JWK,
} from 'jose';
import canonicalizeModule from 'canonicalize';

export const canonicalize = canonicalizeModule as unknown as (value: unknown) => string;

export type EdKey = {
  kid: string;
  privateKey: CryptoKey;
  publicJwk: JWK & { kid: string; x: string; status?: string };
};

export async function ed25519Key(kid: string = randomUUID()): Promise<EdKey> {
  const pair = await generateKeyPair('Ed25519', { extractable: true });
  const pub = (await exportJWK(pair.publicKey)) as JWK & { x: string };
  return {
    kid,
    privateKey: pair.privateKey,
    publicJwk: {
      ...pub,
      kid,
      kty: 'OKP',
      crv: 'Ed25519',
      alg: 'EdDSA',
      use: 'sig',
      status: 'active',
    },
  };
}

export async function es256Key(kid: string = randomUUID()) {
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
  key: CryptoKey,
  header: Record<string, unknown>,
): Promise<string> {
  return new CompactSign(Buffer.from(canonicalize(payload)))
    .setProtectedHeader(header as { alg: string })
    .sign(key);
}

export async function correctionFor(
  priorSha256: string,
  key: { kid: string; privateKey: CryptoKey },
  alg: 'EdDSA' | 'ES256' = 'EdDSA',
) {
  const payload = {
    issuer: 'vendor.example',
    dispute_id: randomUUID(),
    prior_sha256: priorSha256,
    prior_kind: 'answer',
    summary: 'Corrected citation locator.',
    iat: Math.floor(Date.parse('2027-01-01T00:00:00.000Z') / 1000),
  };
  const jws = await signJws(payload, key.privateKey, {
    alg,
    kid: key.kid,
    typ: 'bifrost-correction+jws',
  });
  return { jws, payload };
}

export async function reviewPacket(receiptKey: EdKey, protocol = 'bifrost-review/1') {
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
    receipts: [],
    receipt_root: 'sha256:' + '0'.repeat(64),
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
