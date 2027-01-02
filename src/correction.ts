import { compactVerify, importJWK, type JWK } from 'jose';
import { decodeJwsHeader, decodeJwsPayload, sha256hex, type JWKish } from './core.ts';

type JsonObject = Record<string, any>;

export type CorrectionReport = {
  valid: boolean;
  superseded_by?: string;
  failures: string[];
};

/** Offline verification of a `bifrost-correction+jws` against a keys doc:
 * typ, signature, and prior_sha256 match. `superseded_by` is the correction's
 * own sha256 — the value verifiers surface on the superseded record. */
export async function verifyCorrection(
  jws: string,
  keysDoc: { keys?: Array<JWKish & { kid?: string }> },
  priorSha256: string,
): Promise<CorrectionReport> {
  const failures: string[] = [];
  const report: CorrectionReport = { valid: false, failures };
  let header: JsonObject;
  try {
    header = decodeJwsHeader(jws);
  } catch {
    failures.push('malformed');
    return report;
  }
  if (header.typ !== 'bifrost-correction+jws') {
    failures.push('typ');
    return report;
  }
  // Bifrost signs corrections with EdDSA only (receipts.signTyped).
  if (header.alg !== 'EdDSA') {
    failures.push('alg');
    return report;
  }
  let payload: JsonObject | undefined;
  for (const jwk of keysDoc.keys ?? []) {
    if (header.kid && jwk.kid && jwk.kid !== header.kid) continue;
    try {
      await compactVerify(jws, await importJWK(jwk as JWK, 'EdDSA'), { algorithms: ['EdDSA'] });
      payload = decodeJwsPayload(jws);
      break;
    } catch {
      continue;
    }
  }
  if (!payload) {
    failures.push('signature_invalid');
    return report;
  }
  if (payload.prior_sha256 !== priorSha256) {
    failures.push('prior_sha256_mismatch');
    return report;
  }
  report.valid = true;
  report.superseded_by = sha256hex(jws);
  return report;
}

/** Keys that may authenticate a correction of one artifact: the key that
 * verified that artifact, plus independently supplied org/domain keys.
 * Keys that verified other artifacts must not be included. Embedded keys
 * from a different artifact (including a proposal `header.jwk`) are never
 * passed in as `artifactKey` for this sha. */
export function correctionTrustKeys(
  artifactKey: JsonObject | undefined,
  independentKeys?: JsonObject[],
): Array<JWKish & { kid?: string }> {
  const out: Array<JWKish & { kid?: string }> = [];
  const seen = new Set<string>();
  const add = (jwk: JsonObject | undefined) => {
    if (!jwk) return;
    const id = `${jwk.kid ?? ''}:${jwk.x ?? ''}:${jwk.crv ?? ''}`;
    if (seen.has(id)) return;
    seen.add(id);
    out.push(jwk as JWKish & { kid?: string });
  };
  add(artifactKey);
  for (const jwk of independentKeys ?? []) add(jwk);
  return out;
}

/** Apply a set of candidate correction JWSs to a record sha against a keys
 * doc — returns the sha256 of each correction that verifies. */
export async function supersededBy(
  corrections: string[],
  keysDoc: { keys?: Array<JWKish & { kid?: string }> },
  priorSha256: string,
): Promise<{ superseded_by: string[]; failures: string[] }> {
  const superseded_by: string[] = [];
  const failures: string[] = [];
  for (const jws of corrections) {
    const report = await verifyCorrection(jws, keysDoc, priorSha256);
    if (report.valid && report.superseded_by) superseded_by.push(report.superseded_by);
    else failures.push(...report.failures.map((f) => `correction:${f}`));
  }
  return { superseded_by, failures };
}
