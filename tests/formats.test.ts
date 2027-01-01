import { test } from 'node:test';
import assert from 'node:assert/strict';
import { join } from 'node:path';
import { REVIEW_PACKET_PROTOCOLS, verifyPacket } from '../dist/index.js';
import { fixturesDir, loadJson } from './helpers.js';
import { ed25519Key, reviewPacket } from './sign-helpers.js';

const livePacket = await loadJson(join(fixturesDir, 'review-packet.json'));

test('REVIEW_PACKET_PROTOCOLS accepts frozen v1 and legacy experimental', () => {
  assert.ok(REVIEW_PACKET_PROTOCOLS.has('bifrost-review/1'));
  assert.ok(REVIEW_PACKET_PROTOCOLS.has('bifrost-review/1-local-experimental'));
  assert.equal(REVIEW_PACKET_PROTOCOLS.size, 2);
});

test('live Bifrost review packet verifies under the allow-list', async () => {
  const report = await verifyPacket(livePacket.jws, livePacket.keys.keys);
  assert.equal(report.authenticity, 'valid');
  assert.equal(REVIEW_PACKET_PROTOCOLS.has(report.payload?.protocol), true);
  assert.deepEqual(report.failures, []);
});

test('review packet with bifrost-review/2 is unsupported_protocol', async () => {
  const key = await ed25519Key();
  const bad = await reviewPacket(key, 'bifrost-review/2');
  const report = await verifyPacket(bad.jws, [{ ...key.publicJwk, status: 'active' }]);
  assert.equal(report.failures.includes('unsupported_protocol'), true);
});
