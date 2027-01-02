import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { join } from 'node:path';
import {
  calculateJwkThumbprint,
  exportJWK,
  generateKeyPair,
  type JWK,
} from 'jose';
import {
  canonicalize,
  decodeJwsHeader,
  leafHash,
  logId,
  logLeafInput,
  sha256hex,
  sthPayload,
  verifyActionChain,
  type ActionChainExport,
} from '../dist/index.js';
import { fixturesDir, loadJson, rewriteHeader } from './helpers.js';
import { correctionFor, ed25519Key, es256Key, signJws, type EdKey } from './sign-helpers.js';

const actionChain = await loadJson<ActionChainExport>(join(fixturesDir, 'action-chain.json'));
const actionOrgKeys = await loadJson(join(fixturesDir, 'action-org-keys.json'));
const actionStatus = await loadJson<Record<string, string>>(join(fixturesDir, 'action-status.json'));

async function logBundle(kind: string, jws: string, receiptKey: EdKey, logKey: EdKey, logPub: JWK) {
  const header = decodeJwsHeader(jws);
  const kid = String(
    header.kid ?? (header.jwk ? await calculateJwkThumbprint(header.jwk as JWK) : ''),
  );
  const leaf = leafHash(logLeafInput('action', kid, sha256hex(jws)));
  const rootHash = Buffer.from(leaf).toString('hex');
  const sth = await signJws(
    JSON.parse(
      sthPayload({
        log_id: logId(logPub),
        tree_size: 1,
        root_hash: rootHash,
        timestamp: '2027-01-01T00:00:00.000Z',
      }),
    ),
    logKey.privateKey,
    { alg: 'EdDSA', kid: logKey.kid, typ: 'bifrost-sth+jws' },
  );
  return {
    kind,
    receipt: jws,
    keys: { keys: [receiptKey.publicJwk] },
    log: {
      log_id: logId(logPub),
      public_jwk: logPub,
      sth,
      leaf_index: 0,
      tree_size: 1,
      audit_path: [] as string[],
    },
  };
}

async function signedActionChain(opts?: { attackerAcceptance?: EdKey; eddsaProposal?: boolean }) {
  const receipt = await ed25519Key('decision-kid');
  const proposalEd = opts?.eddsaProposal ? await ed25519Key('proposal-kid') : undefined;
  const proposalPair = proposalEd ? null : await generateKeyPair('ES256', { extractable: true });
  const proposalPub = proposalEd ? proposalEd.publicJwk : await exportJWK(proposalPair!.publicKey);
  const logKey = await ed25519Key('log-kid');
  const logPub = { kty: 'OKP', crv: 'Ed25519', x: logKey.publicJwk.x } as JWK;
  const requestId = randomUUID();
  const parameters = { amount: 1 };
  const envelope = {
    action_type: 'vendor.approve_evidence_sharing',
    parameters,
    parameters_sha256: sha256hex(canonicalize(parameters)),
    nonce: randomUUID(),
    purpose: 'evidence-sharing',
  };
  const proposalJws = await signJws(
    envelope,
    proposalEd ? proposalEd.privateKey : proposalPair!.privateKey,
    {
      alg: proposalEd ? 'EdDSA' : 'ES256',
      typ: 'bifrost-action-proposal+jws',
      jwk: proposalPub,
    },
  );
  const proposalSha = sha256hex(proposalJws);
  const decisionPayload = {
    parameters_sha256: envelope.parameters_sha256,
    prior_sha256: proposalSha,
    envelope,
    claims: { authorization: { verdict: 'permit', grant_id: null } },
    iat: 1_700_000_000,
  };
  const decisionJws = await signJws(decisionPayload, receipt.privateKey, {
    alg: 'EdDSA',
    kid: receipt.kid,
    typ: 'bifrost-action-decision+jws',
  });
  const decisionSha = sha256hex(decisionJws);
  let acceptance: ActionChainExport['acceptance'] = null;
  const log_bundles = [
    await logBundle('proposal', proposalJws, receipt, logKey, logPub),
    await logBundle('decision', decisionJws, receipt, logKey, logPub),
  ];
  if (opts?.attackerAcceptance) {
    const attacker = opts.attackerAcceptance;
    const acceptanceJws = await signJws(
      {
        accepted_at: '2027-01-01T00:00:00.000Z',
        prior_sha256: decisionSha,
        request_id: requestId,
        typ: 'action-acceptance',
      },
      attacker.privateKey,
      { alg: 'EdDSA', kid: attacker.kid, typ: 'bifrost-action-acceptance+jws' },
    );
    const acceptanceSha = sha256hex(acceptanceJws);
    acceptance = {
      jws: acceptanceJws,
      jws_sha256: acceptanceSha,
      prior_sha256: decisionSha,
      signer_domain: null,
      created_at: '2027-01-01T00:00:00.000Z',
    };
    log_bundles.push(await logBundle('acceptance', acceptanceJws, attacker, logKey, logPub));
  }
  const chain: ActionChainExport = {
    format: 'bifrost-action-chain/1',
    request: {
      id: requestId,
      counterparty_domain: 'vendor.example',
      action: envelope.action_type,
      parameters_sha256: envelope.parameters_sha256,
      nonce: envelope.nonce,
      verdict: 'permit',
      reason: null,
      grant_id: null,
    },
    delegation_credential: null,
    proposal: {
      jws: proposalJws,
      jws_sha256: proposalSha,
      prior_sha256: null,
      signer_domain: null,
      created_at: '2027-01-01T00:00:00.000Z',
    },
    decision: {
      jws: decisionJws,
      jws_sha256: decisionSha,
      prior_sha256: proposalSha,
      signer_domain: null,
      created_at: '2027-01-01T00:00:00.000Z',
    },
    acceptance,
    execution: null,
    log_bundles,
  };
  return { chain, receipt, proposalKey: proposalEd };
}

function injectKeys(
  keys: Array<Record<string, unknown>>,
  attacker: Record<string, unknown>,
  place: 'before' | 'after',
) {
  return place === 'before' ? [attacker, ...keys] : [...keys, attacker];
}

describe('live Bifrost action-chain fixtures stay known-good', () => {
  test('live federated action chain still verifies with org keys', async () => {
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
});

describe('action-chain correction trust is bound per artifact', () => {
  test('forged acceptance signed by key A cannot supersede a decision signed by issuer D with no orgKeys', async () => {
    const attacker = await ed25519Key('attacker-kid');
    const { chain, receipt } = await signedActionChain({ attackerAcceptance: attacker });
    const baseline = await verifyActionChain(chain);
    assert.equal(baseline.integrity, 'valid', baseline.failures.join(','));
    assert.deepEqual(baseline.failures, []);

    const decisionSha = chain.decision!.jws_sha256;
    const forged = await correctionFor(decisionSha, attacker);
    const attacked = await verifyActionChain(chain, { corrections: [forged.jws] });
    assert.equal(attacked.superseded_by?.includes(sha256hex(forged.jws)), false);
    assert.equal(
      attacked.integrity === 'invalid' || !attacked.superseded_by?.includes(sha256hex(forged.jws)),
      true,
    );

    const honest = await correctionFor(decisionSha, receipt);
    const ok = await verifyActionChain(chain, { corrections: [honest.jws] });
    assert.equal(ok.integrity, 'valid', ok.failures.join(','));
    assert.equal(ok.superseded_by?.includes(sha256hex(honest.jws)), true);
  });

  test('proposal embedded jwk cannot correct the decision', async () => {
    const { chain, receipt, proposalKey } = await signedActionChain({ eddsaProposal: true });
    assert.ok(proposalKey);
    const baseline = await verifyActionChain(chain);
    assert.equal(baseline.integrity, 'valid', baseline.failures.join(','));
    assert.deepEqual(baseline.failures, []);

    const decisionSha = chain.decision!.jws_sha256;
    const forged = await correctionFor(decisionSha, proposalKey);
    const attacked = await verifyActionChain(chain, { corrections: [forged.jws] });
    assert.equal(attacked.integrity, 'valid', attacked.failures.join(','));
    assert.equal(attacked.superseded_by?.includes(sha256hex(forged.jws)), false);

    const honest = await correctionFor(decisionSha, receipt);
    const ok = await verifyActionChain(chain, { corrections: [honest.jws] });
    assert.equal(ok.superseded_by?.includes(sha256hex(honest.jws)), true);

    const own = await correctionFor(chain.proposal!.jws_sha256, proposalKey);
    const ownReport = await verifyActionChain(chain, { corrections: [own.jws] });
    assert.equal(ownReport.superseded_by?.includes(sha256hex(own.jws)), true);
  });

  test('duplicate kid before or after the real decision key cannot forge a correction', async () => {
    const { chain, receipt } = await signedActionChain();
    const baseline = await verifyActionChain(chain);
    assert.equal(baseline.integrity, 'valid', baseline.failures.join(','));

    const prior = chain.decision!.jws_sha256;
    const dup = await ed25519Key(receipt.kid);
    const forgedDup = await correctionFor(prior, dup);
    const decision = chain.log_bundles.find((item) => item.kind === 'decision')!;
    const originalKeys = [...(decision.keys?.keys ?? [])];
    for (const place of ['before', 'after'] as const) {
      decision.keys = { keys: injectKeys(originalKeys, dup.publicJwk, place) };
      const report = await verifyActionChain(chain, { corrections: [forgedDup.jws] });
      assert.equal(report.integrity, 'valid', `${place}: ${report.failures.join(',')}`);
      assert.equal(report.superseded_by?.includes(sha256hex(forgedDup.jws)), false);
    }

    decision.keys = { keys: originalKeys };
    const honest = await correctionFor(prior, receipt);
    const ok = await verifyActionChain(chain, { corrections: [honest.jws] });
    assert.equal(ok.superseded_by?.includes(sha256hex(honest.jws)), true);
  });

  test('ES256 / alg-confusion correction cannot supersede the decision', async () => {
    const { chain, receipt } = await signedActionChain();
    const prior = chain.decision!.jws_sha256;
    const es = await es256Key(receipt.kid);
    const forged = await correctionFor(prior, es, 'ES256');
    const decision = chain.log_bundles.find((item) => item.kind === 'decision')!;
    decision.keys = { keys: [...(decision.keys?.keys ?? []), es.publicJwk] };

    const report = await verifyActionChain(chain, { corrections: [forged.jws] });
    assert.equal(report.integrity, 'valid', report.failures.join(','));
    assert.equal(report.superseded_by?.includes(sha256hex(forged.jws)), false);

    const honest = await correctionFor(prior, receipt);
    const rewritten = rewriteHeader(honest.jws, { alg: 'ES256' });
    const algReport = await verifyActionChain(chain, { corrections: [rewritten] });
    assert.equal(algReport.superseded_by?.includes(sha256hex(rewritten)), false);

    const ok = await verifyActionChain(chain, { corrections: [honest.jws] });
    assert.equal(ok.superseded_by?.includes(sha256hex(honest.jws)), true);
  });

  test('a decision correction still supersedes when the decision log proof fails', async () => {
    const { chain, receipt } = await signedActionChain();
    const decision = chain.log_bundles.find((item) => item.kind === 'decision')!;
    assert.ok(decision.log);
    decision.log.audit_path = ['00'.repeat(32)];
    const honest = await correctionFor(chain.decision!.jws_sha256, receipt);
    const report = await verifyActionChain(chain, { corrections: [honest.jws] });
    assert.equal(report.integrity, 'invalid');
    assert.equal(report.failures.some((f) => f.includes('log_inclusion')), true);
    assert.equal(report.superseded_by?.includes(sha256hex(honest.jws)), true);
  });

  test('caller-supplied orgKeys can still supersede the decision', async () => {
    const { chain } = await signedActionChain();
    const rotated = await ed25519Key();
    const signed = await correctionFor(chain.decision!.jws_sha256, rotated);
    const report = await verifyActionChain(chain, {
      orgKeys: { 'vendor.example': { keys: [rotated.publicJwk] } },
      corrections: [signed.jws],
    });
    assert.equal(report.integrity, 'valid', report.failures.join(','));
    assert.equal(report.superseded_by?.includes(sha256hex(signed.jws)), true);
  });
});
