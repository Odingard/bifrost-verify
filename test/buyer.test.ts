import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseInput, verifyItem, verdict } from '../src/buyer.ts';
import { packetBundle, receiptBundle, receiptCredential } from './helpers.ts';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');

test('parseInput accepts a receipt bundle, packet bundle, credential, and bare JWS', async () => {
  const example = await readFile(join(root, 'examples/bundle.json'), 'utf8');
  const parsed = parseInput(example);
  assert.equal(parsed?.kind, 'bundle');

  const { bundle } = await packetBundle();
  const packet = parseInput(JSON.stringify(bundle));
  assert.equal(packet?.kind, 'bundle');

  const { vc } = await receiptCredential();
  const cred = parseInput(JSON.stringify(vc));
  assert.equal(cred?.kind, 'credential');

  const { jws } = await receiptBundle();
  const bare = parseInput(jws);
  assert.equal(bare?.kind, 'receipt');
});

test('verifyItem on a known-good bundle reports no failures', async () => {
  const { bundle } = await receiptBundle();
  const parsed = parseInput(JSON.stringify(bundle));
  assert.ok(parsed);
  const result = await verifyItem(parsed, { live: false, origin: '' });
  assert.deepEqual(result.failures, []);
  const v = verdict(result);
  assert.notEqual(v.cls, 'error');
});
