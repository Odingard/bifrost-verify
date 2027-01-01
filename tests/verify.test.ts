import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { join } from 'node:path';
import {
  verifyBundle,
  verifyPacket,
  verifyPacketBundle,
  verifyActionChain,
  verifyAuditAcceptance,
  verifyCorrection,
  verifyWorkVerification,
  verifyReceiptCredential,
  sha256hex,
  REVIEW_PACKET_PROTOCOLS,
} from '../dist/index.js';
import {
  clone,
  decodeHeader,
  examplesDir,
  fixturesDir,
  loadJson,
  rewriteHeader,
  tamperPayload,
  tamperSignature,
} from './helpers.js';
import { correctionFor, ed25519Key, es256Key } from './sign-helpers.js';
import type { ReceiptBundle, ActionChainExport, AuditAcceptanceBundle } from '../dist/index.js';

const receiptBundle = await loadJson<ReceiptBundle>(join(fixturesDir, 'receipt-bundle.json'));
const reviewPacket = await loadJson(join(fixturesDir, 'review-packet.json'));
const reviewBundle = await loadJson<ReceiptBundle>(join(fixturesDir, 'review-packet-bundle.json'));
const credential = await loadJson(join(fixturesDir, 'receipt-credential.json'));
const didDocument = await loadJson(join(fixturesDir, 'did-document.json'));
const actionChain = await loadJson<ActionChainExport>(join(fixturesDir, 'action-chain.json'));
const actionOrgKeys = await loadJson(join(fixturesDir, 'action-org-keys.json'));
const actionStatus = await loadJson<Record<string, string>>(join(fixturesDir, 'action-status.json'));
const auditAcceptance = await loadJson<AuditAcceptanceBundle>(join(fixturesDir, 'audit-acceptance.json'));
const correction = await loadJson(join(fixturesDir, 'correction.json'));
const workVerification = await loadJson(join(fixturesDir, 'work-verification.json'));
const sampleBundle = await loadJson<ReceiptBundle>(join(examplesDir, 'bundle.json'));
const tamperedSample = await loadJson<ReceiptBundle>(join(examplesDir, 'tampered-bundle.json'));

describe('known-good fixtures from current Bifrost', () => {
  test('shipped sample receipt bundle verifies', async () => {
    const report = await verifyBundle(sampleBundle);
    assert.equal(report.authenticity, 'valid');
    assert.equal(report.evidence_integrity, 'valid');
    assert.equal(report.logged, true);
    assert.deepEqual(report.failures, []);
  });

  test('live receipt bundle verifies signature, evidence, and inclusion proof', async () => {
    const report = await verifyBundle(receiptBundle);
    assert.equal(report.authenticity, 'valid');
    assert.equal(report.evidence_integrity, 'valid');
    assert.equal(report.logged, true);
    assert.equal(receiptBundle.log.tree_size >= 2, true);
    assert.equal(receiptBundle.log.audit_path.length > 0, true);
    assert.deepEqual(report.failures, []);
  });

  test('review packet and packet bundle verify', async () => {
    const packet = await verifyPacket(reviewPacket.jws, reviewPacket.keys.keys);
    assert.equal(packet.authenticity, 'valid');
    assert.equal(REVIEW_PACKET_PROTOCOLS.has(packet.payload?.protocol), true);
    assert.deepEqual(packet.failures, []);

    const bundle = await verifyPacketBundle(reviewBundle);
    assert.equal(bundle.authenticity, 'valid');
    assert.equal(bundle.logged, true);
    assert.deepEqual(bundle.failures, []);
  });

  test('W3C receipt credential verifies against the DID document', async () => {
    const report = await verifyReceiptCredential(credential, { didDocument });
    assert.equal(report.proof_valid, true);
    assert.equal(report.jws_valid, true);
    assert.equal(report.receipt_matches, true);
    assert.deepEqual(report.failures, []);
  });

  test('federated action chain verifies', async () => {
    const report = await verifyActionChain(actionChain, {
      orgKeys: actionOrgKeys,
      status: actionStatus,
    });
    assert.equal(report.integrity, 'valid');
    assert.equal(report.authority, 'valid');
    assert.equal(report.authorization, 'permit');
    assert.equal(report.execution, 'reported');
    assert.deepEqual(report.failures, []);
  });

  test('audit acceptance verifies signature and inclusion proof', async () => {
    const report = await verifyAuditAcceptance(auditAcceptance);
    assert.equal(report.signature, 'valid');
    assert.equal(report.logged, true);
    assert.equal(report.outcome, 'accepted');
    assert.deepEqual(report.failures, []);
  });

  test('correction verifies against the issuer keys and prior hash', async () => {
    const report = await verifyCorrection(correction.jws, correction.keys, correction.prior_sha256);
    assert.equal(report.valid, true);
    assert.equal(report.superseded_by, sha256hex(correction.jws));
    assert.deepEqual(report.failures, []);
  });

  test('work verification checks the receipt key and device capture', async () => {
    const report = await verifyWorkVerification(workVerification.jws, workVerification.keys);
    assert.equal(report.valid, true);
    assert.deepEqual(report.errors, []);
  });
});

describe('tampered artifacts fail', () => {
  test('shipped tampered sample fails authenticity', async () => {
    const report = await verifyBundle(tamperedSample);
    assert.equal(report.authenticity, 'invalid');
    assert.equal(report.failures.includes('authenticity'), true);
  });

  test('tampered receipt signature fails', async () => {
    const bundle = clone(receiptBundle);
    bundle.receipt = tamperSignature(bundle.receipt);
    const report = await verifyBundle(bundle);
    assert.equal(report.authenticity, 'invalid');
    assert.equal(report.failures.includes('authenticity'), true);
  });

  test('tampered receipt payload fails', async () => {
    const bundle = clone(receiptBundle);
    bundle.receipt = tamperPayload(bundle.receipt);
    const report = await verifyBundle(bundle);
    assert.equal(report.authenticity, 'invalid');
  });

  test('tampered review packet fails', async () => {
    const packet = await verifyPacket(tamperSignature(reviewPacket.jws), reviewPacket.keys.keys);
    assert.equal(packet.authenticity, 'invalid');
  });

  test('tampered credential proof fails', async () => {
    const vc = clone(credential);
    vc.proof.proofValue = String(vc.proof.proofValue).slice(0, -1) + 'A';
    const report = await verifyReceiptCredential(vc, { didDocument });
    assert.equal(report.failures.length > 0, true);
  });

  test('tampered action decision fails', async () => {
    const chain = clone(actionChain);
    assert.ok(chain.decision);
    chain.decision.jws = tamperSignature(chain.decision.jws);
    const report = await verifyActionChain(chain, { orgKeys: actionOrgKeys, status: actionStatus });
    assert.equal(report.integrity, 'invalid');
    assert.equal(report.failures.length > 0, true);
  });

  test('tampered audit acceptance fails', async () => {
    const input = clone(auditAcceptance);
    input.jws = tamperSignature(input.jws);
    input.bundle.receipt = input.jws;
    const report = await verifyAuditAcceptance(input);
    assert.equal(report.signature, 'invalid');
    assert.equal(report.failures.length > 0, true);
  });

  test('tampered correction fails', async () => {
    const report = await verifyCorrection(
      tamperSignature(correction.jws),
      correction.keys,
      correction.prior_sha256,
    );
    assert.equal(report.valid, false);
    assert.equal(report.failures.includes('signature_invalid'), true);
  });

  test('tampered work verification fails', async () => {
    const report = await verifyWorkVerification(
      tamperSignature(workVerification.jws),
      workVerification.keys,
    );
    assert.equal(report.valid, false);
  });
});

describe('wrong algorithm fails', () => {
  test('receipt with ES256 header fails', async () => {
    const bundle = clone(receiptBundle);
    bundle.receipt = rewriteHeader(bundle.receipt, { alg: 'ES256' });
    const report = await verifyBundle(bundle);
    assert.equal(report.authenticity, 'invalid');
    assert.equal(report.failures.includes('authenticity'), true);
  });

  test('review packet with ES256 header fails', async () => {
    const packet = await verifyPacket(
      rewriteHeader(reviewPacket.jws, { alg: 'ES256' }),
      reviewPacket.keys.keys,
    );
    assert.equal(packet.authenticity, 'invalid');
  });

  test('credential with the wrong cryptosuite fails', async () => {
    const vc = clone(credential);
    vc.proof.cryptosuite = 'ecdsa-rdfc-2019';
    const report = await verifyReceiptCredential(vc, { didDocument });
    assert.equal(report.failures.length > 0, true);
  });

  test('action decision with ES256 header fails', async () => {
    const chain = clone(actionChain);
    assert.ok(chain.decision);
    chain.decision.jws = rewriteHeader(chain.decision.jws, { alg: 'ES256' });
    const report = await verifyActionChain(chain, { orgKeys: actionOrgKeys, status: actionStatus });
    assert.equal(report.integrity, 'invalid');
  });

  test('audit acceptance with ES256 header fails', async () => {
    const input = clone(auditAcceptance);
    input.jws = rewriteHeader(input.jws, { alg: 'ES256' });
    input.bundle.receipt = input.jws;
    const report = await verifyAuditAcceptance(input);
    assert.equal(report.signature, 'invalid');
  });

  test('correction with ES256 header fails', async () => {
    const report = await verifyCorrection(
      rewriteHeader(correction.jws, { alg: 'ES256' }),
      correction.keys,
      correction.prior_sha256,
    );
    assert.equal(report.valid, false);
  });

  test('work verification with ES256 header fails', async () => {
    const report = await verifyWorkVerification(
      rewriteHeader(workVerification.jws, { alg: 'ES256' }),
      workVerification.keys,
    );
    assert.equal(report.valid, false);
  });
});

describe('wrong key fails', () => {
  test('receipt checked against another issuer key fails', async () => {
    const bundle = clone(receiptBundle);
    bundle.keys = clone(correction.keys);
    const report = await verifyBundle(bundle);
    assert.equal(report.authenticity, 'invalid');
  });

  test('review packet checked against another issuer key fails', async () => {
    const packet = await verifyPacket(reviewPacket.jws, correction.keys.keys);
    assert.equal(packet.authenticity, 'invalid');
  });

  test('credential checked against another DID document fails', async () => {
    const other = clone(didDocument);
    other.verificationMethod[0].publicKeyMultibase = 'z6MkiTBz1ymuepAQ4HEHYSF1H8quG5GLVVQR3djdX3mDooWp';
    const report = await verifyReceiptCredential(credential, { didDocument: other });
    assert.equal(report.failures.length > 0, true);
  });

  test('action chain checked against another org key set fails', async () => {
    const report = await verifyActionChain(actionChain, {
      orgKeys: { '127.0.0.1:42113': receiptBundle.keys },
      status: actionStatus,
    });
    assert.equal(report.integrity === 'invalid' || report.authority === 'invalid', true);
    assert.equal(report.failures.length > 0, true);
  });

  test('audit acceptance checked against another issuer key fails', async () => {
    const report = await verifyAuditAcceptance(auditAcceptance, { keys: correction.keys.keys });
    assert.equal(report.signature, 'invalid');
  });

  test('correction checked against another issuer key fails', async () => {
    const report = await verifyCorrection(
      correction.jws,
      receiptBundle.keys,
      correction.prior_sha256,
    );
    assert.equal(report.valid, false);
  });

  test('work verification checked against another receipt key fails', async () => {
    const report = await verifyWorkVerification(workVerification.jws, [
      { kid: correction.keys.keys[0].kid, jwk: correction.keys.keys[0] },
    ]);
    assert.equal(report.valid, false);
  });
});

describe('truncated inclusion proofs fail', () => {
  test('receipt bundle with a truncated audit path fails', async () => {
    const bundle = clone(receiptBundle);
    bundle.log.audit_path = bundle.log.audit_path.slice(0, -1);
    const report = await verifyBundle(bundle);
    assert.equal(report.logged, false);
    assert.equal(report.failures.includes('log_inclusion'), true);
  });

  test('review packet bundle with a truncated audit path fails', async () => {
    const bundle = clone(reviewBundle);
    bundle.log.audit_path = bundle.log.audit_path.slice(0, -1);
    const report = await verifyPacketBundle(bundle);
    assert.equal(report.logged, false);
    assert.equal(report.failures.includes('log_inclusion'), true);
  });

  test('audit acceptance with a truncated audit path fails', async () => {
    const input = clone(auditAcceptance);
    assert.ok(input.bundle.log);
    input.bundle.log.audit_path = (input.bundle.log.audit_path as string[]).slice(0, -1);
    const report = await verifyAuditAcceptance(input);
    assert.equal(report.logged, false);
    assert.equal(report.failures.length > 0, true);
  });

  test('action chain with a truncated decision audit path fails', async () => {
    const chain = clone(actionChain);
    const decision = chain.log_bundles.find((item) => item.kind === 'decision');
    assert.ok(decision?.log);
    decision.log.audit_path = (decision.log.audit_path as string[]).slice(0, -1);
    const report = await verifyActionChain(chain, { orgKeys: actionOrgKeys, status: actionStatus });
    assert.equal(report.integrity, 'invalid');
    assert.equal(report.failures.some((f: string) => f.includes('log_inclusion')), true);
  });
});

describe('forged corrections cannot inject a bundle key', () => {
  test('injected Ed25519 key re-signed correction does not supersede the live receipt', async () => {
    const attacker = await ed25519Key();
    const prior = sha256hex(receiptBundle.receipt);
    const forged = await correctionFor(prior, attacker);
    const bundle = clone(receiptBundle);
    bundle.keys.keys.push(attacker.publicJwk);
    const report = await verifyBundle(bundle, { corrections: [forged.jws] });
    assert.equal(report.authenticity, 'valid');
    assert.equal(report.logged, true);
    assert.deepEqual(report.failures, []);
    assert.deepEqual(report.superseded_by, []);
  });

  test('injected ES256 key re-signed correction does not supersede the live receipt', async () => {
    const attacker = await es256Key();
    const prior = sha256hex(receiptBundle.receipt);
    const forged = await correctionFor(prior, attacker, 'ES256');
    const bundle = clone(receiptBundle);
    bundle.keys.keys.push(attacker.publicJwk);
    const report = await verifyBundle(bundle, { corrections: [forged.jws] });
    assert.equal(report.authenticity, 'valid');
    assert.equal(report.logged, true);
    assert.deepEqual(report.failures, []);
    assert.deepEqual(report.superseded_by, []);
  });

  test('independently supplied domain key can still supersede the live receipt', async () => {
    const rotated = await ed25519Key();
    const prior = sha256hex(receiptBundle.receipt);
    const signed = await correctionFor(prior, rotated);
    const report = await verifyBundle(receiptBundle, {
      corrections: [signed.jws],
      domainKeys: [...receiptBundle.keys.keys, rotated.publicJwk],
    });
    assert.equal(report.authenticity, 'valid');
    assert.deepEqual(report.superseded_by, [sha256hex(signed.jws)]);
  });
});

describe('duplicate kid in an unsigned keyset cannot shadow the real signer', () => {
  async function attackerFor(kid: string) {
    const attacker = await ed25519Key();
    return {
      privateKey: attacker.privateKey,
      publicJwk: { ...attacker.publicJwk, kid },
    };
  }

  for (const place of ['before', 'after'] as const) {
    test(`receipt duplicate kid ${place} the real key keeps authenticity and rejects a forged correction`, async () => {
      const kid = String(decodeHeader(receiptBundle.receipt).kid);
      const attacker = await attackerFor(kid);
      const forged = await correctionFor(sha256hex(receiptBundle.receipt), {
        kid,
        privateKey: attacker.privateKey,
      });
      const bundle = clone(receiptBundle);
      bundle.keys.keys =
        place === 'before'
          ? [attacker.publicJwk, ...bundle.keys.keys]
          : [...bundle.keys.keys, attacker.publicJwk];
      const report = await verifyBundle(bundle, { corrections: [forged.jws] });
      assert.equal(report.authenticity, 'valid');
      assert.equal(report.logged, true);
      assert.deepEqual(report.failures, []);
      assert.deepEqual(report.superseded_by, []);
    });

    test(`action-chain duplicate kid ${place} the real decision key rejects a forged correction`, async () => {
      const chain = clone(actionChain);
      assert.ok(chain.decision);
      const kid = String(decodeHeader(chain.decision.jws).kid);
      const attacker = await attackerFor(kid);
      const forged = await correctionFor(chain.decision.jws_sha256, {
        kid,
        privateKey: attacker.privateKey,
      });
      const decisionBundle = chain.log_bundles.find((item) => item.kind === 'decision');
      assert.ok(decisionBundle?.keys?.keys);
      decisionBundle.keys.keys =
        place === 'before'
          ? [attacker.publicJwk, ...decisionBundle.keys.keys]
          : [...decisionBundle.keys.keys, attacker.publicJwk];
      const report = await verifyActionChain(chain, {
        orgKeys: actionOrgKeys,
        status: actionStatus,
        corrections: [forged.jws],
      });
      assert.equal(report.integrity, 'valid');
      assert.deepEqual(report.failures, []);
      assert.equal(report.superseded_by?.includes(sha256hex(forged.jws)), false);
    });

    test(`review packet duplicate kid ${place} the real key still verifies`, async () => {
      const kid = String(decodeHeader(reviewPacket.jws).kid);
      const attacker = await attackerFor(kid);
      const keys =
        place === 'before'
          ? [attacker.publicJwk, ...reviewPacket.keys.keys]
          : [...reviewPacket.keys.keys, attacker.publicJwk];
      const report = await verifyPacket(reviewPacket.jws, keys);
      assert.equal(report.authenticity, 'valid');
      assert.deepEqual(report.failures, []);
    });

    test(`work verification duplicate kid ${place} the real key still verifies`, async () => {
      const kid = String(workVerification.keys[0].kid);
      const attacker = await attackerFor(kid);
      const injected = { kid, jwk: attacker.publicJwk };
      const keys =
        place === 'before'
          ? [injected, ...workVerification.keys]
          : [...workVerification.keys, injected];
      const report = await verifyWorkVerification(workVerification.jws, keys);
      assert.equal(report.valid, true);
      assert.deepEqual(report.errors, []);
    });
  }
});
