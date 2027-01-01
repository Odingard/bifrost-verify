import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  consistencyProof,
  inclusionProof,
  innerHash,
  leafHash,
  mth,
  sha256hex,
  verifyConsistency,
  verifyInclusion,
} from '../dist/index.js';

const leaves = (n: number) => Array.from({ length: n }, (_, i) => leafHash(Buffer.from('leaf-' + i)));

test('sha256hex is stable and changes when the input changes', () => {
  assert.equal(sha256hex('bifrost'), sha256hex(Buffer.from('bifrost')));
  assert.notEqual(sha256hex('bifrost'), sha256hex('Bifrost'));
});

test('leaf and inner hashes use distinct RFC 6962 prefixes', () => {
  const a = Buffer.from('a');
  assert.notDeepEqual(leafHash(a), innerHash(leafHash(a), leafHash(a)));
});

test('empty tree root is SHA-256 of the empty string', () => {
  assert.equal(Buffer.from(mth([])).toString('hex'), sha256hex(Buffer.alloc(0)));
});

test('merkle root, inclusion and consistency hold for trees of size 1..8', () => {
  for (let n = 1; n <= 8; n++) {
    const tree = leaves(n);
    const root = mth(tree);
    for (let i = 0; i < n; i++) {
      const proof = inclusionProof(tree, i, n);
      assert.equal(verifyInclusion(tree[i]!, i, n, proof, root), true, `include ${i}/${n}`);
      const tampered = Buffer.from(tree[i]!);
      tampered[0] ^= 0xff;
      assert.equal(verifyInclusion(tampered, i, n, proof, root), false);
    }
    if (n > 1) {
      const first = n - 1;
      const proof = consistencyProof(tree, first, n);
      assert.equal(verifyConsistency(first, n, proof, mth(tree.slice(0, first)), root), true);
    }
  }
});

test('truncated inclusion proof is rejected', () => {
  const tree = leaves(8);
  const root = mth(tree);
  const proof = inclusionProof(tree, 3, 8);
  assert.ok(proof.length > 0);
  assert.equal(verifyInclusion(tree[3]!, 3, 8, proof.slice(0, -1), root), false);
});
