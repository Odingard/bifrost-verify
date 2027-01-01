import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  REVIEW_PACKET_PROTOCOLS,
  verifyActionChain,
  verifyAuditAcceptance,
  verifyCorrection,
  verifyPacket,
  verifyPacketBundle,
  verifyReceiptCredential,
  verifyWorkVerification,
} from '../src/index.ts';
import {
  actionChain,
  auditAcceptance,
  correctionFor,
  ed25519Key,
  packetBundle,
  receiptCredential,
  reviewPacket,
  rewriteJwsHeader,
  sha256hex,
  workVerification,
} from './helpers.ts';

test('REVIEW_PACKET_PROTOCOLS accepts frozen v1 and legacy experimental', () => {
  assert.ok(REVIEW_PACKET_PROTOCOLS.has('bifrost-review/1'));
  assert.ok(REVIEW_PACKET_PROTOCOLS.has('bifrost-review/1-local-experimental'));
  assert.equal(REVIEW_PACKET_PROTOCOLS.size, 2);
});

test('review packet JWS verifies; wrong protocol is rejected', async () => {
  const key = await ed25519Key();
  const good = await reviewPacket(key, 'bifrost-review/1');
  const report = await verifyPacket(good.jws, [{ ...key.publicJwk, status: 'active' }]);
  assert.equal(report.authenticity, 'valid');
  assert.deepEqual(report.failures, []);

  const legacy = await reviewPacket(key, 'bifrost-review/1-local-experimental');
  const legacyReport = await verifyPacket(legacy.jws, [{ ...key.publicJwk, status: 'active' }]);
  assert.equal(legacyReport.authenticity, 'valid');

  const bad = await reviewPacket(key, 'bifrost-review/2');
  const badReport = await verifyPacket(bad.jws, [{ ...key.publicJwk, status: 'active' }]);
  assert.ok(badReport.failures.includes('unsupported_protocol'));
});

test('review packet bundle verifies inclusion; truncated proof fails', async () => {
  const { bundle } = await packetBundle();
  const report = await verifyPacketBundle(bundle);
  assert.equal(report.authenticity, 'valid');
  assert.equal(report.logged, true);
  assert.deepEqual(report.failures, []);

  const truncated = {
    ...bundle,
    log: { ...bundle.log, audit_path: bundle.log.audit_path.slice(0, -1) },
  };
  const bad = await verifyPacketBundle(truncated);
  assert.ok(bad.failures.includes('log_inclusion'));
});

test('action chain generated like current Bifrost verifies', async () => {
  const { chain, orgKeys } = await actionChain();
  const report = await verifyActionChain(chain as never, { orgKeys });
  assert.equal(report.integrity, 'valid');
  assert.equal(report.authority, 'valid');
  assert.equal(report.authorization, 'permit');
  assert.deepEqual(report.failures, []);
});

test('action chain rejects a tampered decision', async () => {
  const { chain, orgKeys } = await actionChain();
  const parts = chain.decision!.jws.split('.');
  parts[1] = Buffer.from(JSON.stringify({ x: 1 })).toString('base64url');
  chain.decision = { ...chain.decision!, jws: parts.join('.') };
  const report = await verifyActionChain(chain as never, { orgKeys });
  assert.equal(report.integrity, 'invalid');
});

test('audit acceptance bundle verifies; wrong key fails', async () => {
  const { input } = await auditAcceptance();
  const report = await verifyAuditAcceptance(input);
  assert.equal(report.signature, 'valid');
  assert.equal(report.logged, true);
  assert.equal(report.outcome, 'accepted');
  assert.deepEqual(report.failures, []);

  const other = await ed25519Key();
  const bad = await verifyAuditAcceptance(input, { keys: [{ ...other.publicJwk }] });
  assert.equal(bad.signature, 'invalid');
});

test('audit truncated proof fails logged', async () => {
  const { input } = await auditAcceptance();
  input.bundle.log!.audit_path = input.bundle.log!.audit_path.slice(0, -1);
  const report = await verifyAuditAcceptance(input);
  assert.equal(report.signature, 'valid');
  assert.equal(report.logged, false);
});

test('correction verifies against prior sha; mismatch and wrong typ fail', async () => {
  const key = await ed25519Key();
  const prior = sha256hex('receipt');
  const { jws } = await correctionFor(prior, key);
  const report = await verifyCorrection(jws, { keys: [{ ...key.publicJwk }] }, prior);
  assert.equal(report.valid, true);
  assert.equal(report.superseded_by, sha256hex(jws));

  const mismatch = await verifyCorrection(jws, { keys: [{ ...key.publicJwk }] }, sha256hex('other'));
  assert.equal(mismatch.valid, false);
  assert.ok(mismatch.failures.includes('prior_sha256_mismatch'));

  const wrongTyp = rewriteJwsHeader(jws, (h) => {
    h.typ = 'JWT';
  });
  const typReport = await verifyCorrection(wrongTyp, { keys: [{ ...key.publicJwk }] }, prior);
  assert.ok(typReport.failures.includes('typ'));
});

test('work verification verifies device captures; tampered capture fails', async () => {
  const { jws, keys, payload } = await workVerification();
  const report = await verifyWorkVerification(jws, keys);
  assert.equal(report.valid, true, JSON.stringify(report.errors));

  const parts = jws.split('.');
  payload.captures[0]!.sha256 = sha256hex('tampered');
  const tampered = parts[0] + '.' + Buffer.from(JSON.stringify(payload)).toString('base64url') + '.' + parts[2];
  const bad = await verifyWorkVerification(tampered, keys);
  assert.equal(bad.valid, false);
});

test('W3C receipt credential verifies under did:web', async () => {
  const { vc, didDocument } = await receiptCredential();
  const report = await verifyReceiptCredential(vc, { didDocument });
  assert.equal(report.proof_valid, true);
  assert.equal(report.jws_valid, true);
  assert.equal(report.receipt_matches, true);
  assert.deepEqual(report.failures, []);
});
