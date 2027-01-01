// (): offline verification of a bifrost-work-
// verification JWS — receipt signature against the tenant receipt keys,
// then each capture's device_jws against the embedded device public_jwk,
// and each capture's payload fields against the listed values. Time and
// location are attested by the enrolled device key, not independently
// proven.
import { compactVerify, importJWK, type JWK } from 'jose';
import { decodeJwsHeader, decodeJwsPayload } from './core.ts';

type JsonObject = Record<string, any>;

export async function verifyWorkVerification(
  jws: string,
  receiptKeys: JsonObject[],
): Promise<{ valid: boolean; errors: string[] }> {
  const errors: string[] = [];
  let payload: JsonObject;
  try {
    const header = decodeJwsHeader(jws);
    if (header.typ !== 'bifrost-work-verification+jws') throw new Error('typ');
    let ok = false;
    for (const key of receiptKeys) {
      const jwk = (key as { jwk?: JWK; public_jwk?: JWK }).jwk ?? (key as { public_jwk?: JWK }).public_jwk;
      if (!jwk || (header.kid && key.kid && key.kid !== header.kid)) continue;
      try {
        await compactVerify(jws, await importJWK(jwk, String(header.alg ?? 'EdDSA')));
        ok = true;
        break;
      } catch {
        continue;
      }
    }
    if (!ok) throw new Error('signature_invalid');
    payload = decodeJwsPayload(jws);
  } catch (error) {
    return { valid: false, errors: [error instanceof Error ? error.message : 'signature_invalid'] };
  }
  if (payload.format !== 'bifrost-work-verification/1') errors.push('format');
  if (!Array.isArray(payload.captures)) errors.push('captures');
  for (const [i, cap] of (payload.captures ?? []).entries()) {
    try {
      if (!cap.device?.public_jwk) throw new Error('device_key_missing');
      const devKey = await importJWK(cap.device.public_jwk as JWK, 'ES256');
      const v = await compactVerify(String(cap.device_jws), devKey);
      const cp = JSON.parse(Buffer.from(v.payload).toString());
      const fields = [
        ['kind', 'kind'],
        ['sha256', 'sha256'],
        ['lat', 'lat'],
        ['lon', 'lon'],
        ['accuracy_m', 'accuracy_m'],
      ] as const;
      for (const [a, b] of fields)
        if (String(cp[b]) !== String(cap[a]) && !(Number(cp[b]) === Number(cap[a])))
          throw new Error('capture_field_mismatch:' + b);
      // Timestamps compare by instant, not spelling — the receipt's listed
      // value may be a DB-formatted timestamptz ('YYYY-MM-DD HH:MM:SS.sss')
      // while the capture JWS carries ISO 8601.
      // captured_at is stored at second precision in the captures table,
      // so the receipt's listed value drops the signed milliseconds — the
      // instants compare at second resolution.
      const instant = (v: unknown) => {
        const str = String(v);
        const raw = /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}/.test(str)
          ? Date.parse(str.replace(' ', 'T') + 'Z')
          : Date.parse(str);
        return Math.floor(raw / 1000);
      };
      if (instant(cp.captured_at) !== instant(cap.captured_at))
        throw new Error('capture_field_mismatch:captured_at');
      if (cp.format !== 'bifrost-field-capture/1') throw new Error('capture_format');
      if (cp.device_id !== cap.device.id) throw new Error('capture_device_mismatch');
      if (cp.work_order_id !== payload.work_order?.id)
        throw new Error('capture_work_order_mismatch');
      if (cp.tenant_id !== payload.tenant_id) throw new Error('capture_tenant_mismatch');
    } catch (error) {
      errors.push(
        `capture[${i}]:` + (error instanceof Error ? error.message : 'signature_invalid'),
      );
    }
  }
  return { valid: errors.length === 0, errors };
}
