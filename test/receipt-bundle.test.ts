import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { leafHash, logLeafInput, verifyBundle, verifyInclusion } from '../src/index.ts';
import {
  correctionFor,
  ed25519Key,
  receiptBundle,
  rewriteJwsHeader,
  sha256hex,
} from './helpers.ts';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');

test('shipped Bifrost example bundle verifies offline', async () => {
  const bundle = JSON.parse(await readFile(join(root, 'examples/bundle.json'), 'utf8'));
  const report = await verifyBundle(bundle);
  assert.equal(report.authenticity, 'valid');
  assert.equal(report.evidence_integrity, 'valid');
  assert.equal(report.logged, true);
  assert.deepEqual(report.failures, []);
});

test('shipped tampered example fails authenticity', async () => {
  const bundle = JSON.parse(await readFile(join(root, 'examples/tampered-bundle.json'), 'utf8'));
  const report = await verifyBundle(bundle);
  assert.equal(report.authenticity, 'invalid');
  assert.ok(report.failures.includes('authenticity'));
});

test('known-good fixture generated like current Bifrost receipts verifies', async () => {
  const { bundle, payload } = await receiptBundle();
  const report = await verifyBundle(bundle);
  assert.equal(report.authenticity, 'valid');
  assert.equal(report.evidence_integrity, 'valid');
  assert.equal(report.logged, true);
  assert.equal(report.derivation, payload.assurance.derivation);
  assert.equal(report.key_custody, 'bifrost');
  assert.deepEqual(report.failures, []);
  assert.ok((bundle.log.audit_path?.length ?? 0) > 0, 'fixture uses a non-trivial Merkle path');
});

test('tampered payload fails authenticity', async () => {
  const { bundle } = await receiptBundle();
  const parts = bundle.receipt.split('.');
  parts[1] = Buffer.from(JSON.stringify({ x: 1 })).toString('base64url');
  const report = await verifyBundle({ ...bundle, receipt: parts.join('.') });
  assert.equal(report.authenticity, 'invalid');
  assert.ok(report.failures.includes('authenticity'));
});

test('wrong algorithm fails authenticity', async () => {
  const { bundle } = await receiptBundle();
  const report = await verifyBundle({
    ...bundle,
    receipt: rewriteJwsHeader(bundle.receipt, (h) => {
      h.alg = 'HS256';
    }),
  });
  assert.equal(report.authenticity, 'invalid');
  assert.ok(report.failures.includes('authenticity'));
});

test('wrong key fails authenticity', async () => {
  const { bundle } = await receiptBundle();
  const other = await ed25519Key(bundle.keys.keys[0]!.kid);
  const report = await verifyBundle({
    ...bundle,
    keys: { keys: [{ ...other.publicJwk, status: 'active' }] },
  });
  assert.equal(report.authenticity, 'invalid');
  assert.ok(report.failures.includes('authenticity'));
});

test('truncated Merkle inclusion proof fails log_inclusion', async () => {
  const { bundle, jws } = await receiptBundle();
  assert.ok(bundle.log.audit_path.length >= 1);
  const truncated = {
    ...bundle,
    log: { ...bundle.log, audit_path: bundle.log.audit_path.slice(0, -1) },
  };
  const report = await verifyBundle(truncated);
  assert.equal(report.authenticity, 'valid');
  assert.equal(report.logged, false);
  assert.ok(report.failures.includes('log_inclusion'));

  const header = JSON.parse(Buffer.from(bundle.receipt.split('.')[0]!, 'base64url').toString());
  const leaf = leafHash(logLeafInput('answer', String(header.kid), sha256hex(jws)));
  const sthBody = JSON.parse(Buffer.from(bundle.log.sth.split('.')[1]!, 'base64url').toString());
  const fullOk = verifyInclusion(
    leaf,
    bundle.log.leaf_index,
    bundle.log.tree_size,
    bundle.log.audit_path.map((h) => Buffer.from(h, 'hex')),
    Buffer.from(sthBody.root_hash, 'hex'),
  );
  const truncOk = verifyInclusion(
    leaf,
    truncated.log.leaf_index,
    truncated.log.tree_size,
    truncated.log.audit_path.map((h) => Buffer.from(h, 'hex')),
    Buffer.from(sthBody.root_hash, 'hex'),
  );
  assert.equal(fullOk, true);
  assert.equal(truncOk, false);
});

test('wrong format is reported', async () => {
  const { bundle } = await receiptBundle();
  const report = await verifyBundle({ ...bundle, format: 'other' });
  assert.ok(report.failures.includes('format'));
});

test('verified correction is reported as superseded_by', async () => {
  const { bundle, receiptKey, jws } = await receiptBundle();
  const { jws: correction } = await correctionFor(sha256hex(jws), receiptKey);
  const report = await verifyBundle(bundle, { corrections: [correction] });
  assert.deepEqual(report.failures, []);
  assert.deepEqual(report.superseded_by, [sha256hex(correction)]);
});

test('wrong-typ JWS fails authenticity', async () => {
  const { bundle } = await receiptBundle();
  const report = await verifyBundle({
    ...bundle,
    receipt: rewriteJwsHeader(bundle.receipt, (h) => {
      h.typ = 'JWT';
    }),
  });
  assert.equal(report.authenticity, 'invalid');
});
