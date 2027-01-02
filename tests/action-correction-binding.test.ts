import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { join } from 'node:path';
import { calculateJwkThumbprint, exportJWK, generateKeyPair, type JWK } from 'jose';
import {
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
import { canonicalize, correctionFor, ed25519Key, es256Key, signJws, type EdKey } from './sign-helpers.js';

const liveActionChain = await loadJson<ActionChainExport>(join(fixturesDir, 'action-chain.json'));
const liveActionOrgKeys = await loadJson(join(fixturesDir, 'action-org-keys.json'));
const liveActionStatus = await loadJson<Record<string, string>>(join(fixturesDir, 'action-status.json'));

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

function assertDoesNotSupersede(
  report: Awaited<ReturnType<typeof verifyActionChain>>,
  forgedJws: string,
) {
  const forgedSha = sha256hex(forgedJws);
  const superseded = report.superseded_by?.includes(forgedSha) === true;
  assert.equal(
    report.integrity === 'invalid' || !superseded,
    true,
    `forged correction superseded the decision: ${report.failures.join(',')}`,
  );
  assert.equal(superseded, false);
}

test('live Bifrost action-chain fixture still verifies as known-good', async () => {
  const report = await verifyActionChain(liveActionChain, {
    orgKeys: liveActionOrgKeys,
    status: liveActionStatus,
  });
  assert.equal(report.integrity, 'valid');
  assert.equal(report.authority, 'valid');
  assert.equal(report.authorization, 'permit');
  assert.equal(report.execution, 'reported');
  assert.deepEqual(report.failures, []);
});

test('forged acceptance signed by key A cannot supersede a decision signed by issuer D', async () => {
  const attacker = await ed25519Key('attacker-kid');
  const { chain, receipt } = await signedActionChain({ attackerAcceptance: attacker });
  const decisionSha = chain.decision!.jws_sha256;
  const forged = await correctionFor(decisionSha, attacker);
  const attacked = await verifyActionChain(chain, { corrections: [forged.jws] });
  assertDoesNotSupersede(attacked, forged.jws);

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
  const decisionSha = chain.decision!.jws_sha256;
  const forged = await correctionFor(decisionSha, proposalKey);
  const attacked = await verifyActionChain(chain, { corrections: [forged.jws] });
  assert.equal(attacked.integrity, 'valid', attacked.failures.join(','));
  assertDoesNotSupersede(attacked, forged.jws);

  const honest = await correctionFor(decisionSha, receipt);
  const ok = await verifyActionChain(chain, { corrections: [honest.jws] });
  assert.equal(ok.superseded_by?.includes(sha256hex(honest.jws)), true);
});

test("a proposal's own key can still correct its own proposal sha", async () => {
  const { chain, proposalKey } = await signedActionChain({ eddsaProposal: true });
  assert.ok(proposalKey);
  const baseline = await verifyActionChain(chain);
  assert.equal(baseline.integrity, 'valid', baseline.failures.join(','));
  const own = await correctionFor(chain.proposal!.jws_sha256, proposalKey);
  const report = await verifyActionChain(chain, { corrections: [own.jws] });
  assert.equal(report.integrity, 'valid', report.failures.join(','));
  assert.equal(report.superseded_by?.includes(sha256hex(own.jws)), true);
});

test('duplicate kid on the decision keyset cannot forge a correction', async () => {
  const { chain, receipt } = await signedActionChain();
  const baseline = await verifyActionChain(chain);
  assert.equal(baseline.integrity, 'valid', baseline.failures.join(','));
  const prior = chain.decision!.jws_sha256;
  const attacker = await ed25519Key(receipt.kid);
  const forged = await correctionFor(prior, attacker);
  const decisionBundle = chain.log_bundles.find((item) => item.kind === 'decision');
  assert.ok(decisionBundle?.keys?.keys);
  const originalKeys = [...decisionBundle.keys.keys];

  for (const place of ['before', 'after'] as const) {
    decisionBundle.keys.keys =
      place === 'before' ? [attacker.publicJwk, ...originalKeys] : [...originalKeys, attacker.publicJwk];
    const report = await verifyActionChain(chain, { corrections: [forged.jws] });
    assert.equal(report.integrity, 'valid', `${place}: ${report.failures.join(',')}`);
    assertDoesNotSupersede(report, forged.jws);
  }

  decisionBundle.keys.keys = originalKeys;
  const honest = await correctionFor(prior, receipt);
  const ok = await verifyActionChain(chain, { corrections: [honest.jws] });
  assert.equal(ok.superseded_by?.includes(sha256hex(honest.jws)), true);
});

test('ES256 / alg-confusion correction cannot supersede an EdDSA decision', async () => {
  const { chain } = await signedActionChain();
  const prior = chain.decision!.jws_sha256;
  const attacker = await es256Key();
  const forged = await correctionFor(prior, attacker, 'ES256');
  const decisionBundle = chain.log_bundles.find((item) => item.kind === 'decision');
  assert.ok(decisionBundle?.keys?.keys);
  decisionBundle.keys.keys = [...decisionBundle.keys.keys, attacker.publicJwk];
  const report = await verifyActionChain(chain, { corrections: [forged.jws] });
  assert.equal(report.integrity, 'valid', report.failures.join(','));
  assertDoesNotSupersede(report, forged.jws);
});

test('header-rewritten ES256 correction does not supersede an EdDSA decision', async () => {
  const { chain, receipt } = await signedActionChain();
  const honest = await correctionFor(chain.decision!.jws_sha256, receipt);
  const rewritten = rewriteHeader(honest.jws, { alg: 'ES256' });
  const report = await verifyActionChain(chain, { corrections: [rewritten] });
  assert.equal(report.integrity, 'valid', report.failures.join(','));
  assert.equal(report.superseded_by?.includes(sha256hex(rewritten)), false);
  assert.equal(report.superseded_by?.includes(sha256hex(honest.jws)), false);
});

test('ES256 decision header is rejected under EdDSA pin', async () => {
  const { chain, receipt } = await signedActionChain();
  const attacker = await es256Key(receipt.kid);
  const decision = chain.decision!;
  const payload = JSON.parse(Buffer.from(decision.jws.split('.')[1]!, 'base64url').toString('utf8'));
  const forgedJws = await signJws(payload, attacker.privateKey, {
    alg: 'ES256',
    kid: attacker.kid,
    typ: 'bifrost-action-decision+jws',
  });
  decision.jws = forgedJws;
  decision.jws_sha256 = sha256hex(forgedJws);
  const decisionBundle = chain.log_bundles.find((item) => item.kind === 'decision');
  assert.ok(decisionBundle);
  decisionBundle.receipt = forgedJws;
  decisionBundle.keys = { keys: [attacker.publicJwk] };
  const report = await verifyActionChain(chain);
  assert.equal(report.integrity, 'invalid');
  assert.equal(report.failures.some((f) => f.startsWith('decision:')), true);
});

test('independently supplied orgKeys can still supersede the decision', async () => {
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
