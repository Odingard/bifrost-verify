import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { examplesDir, fixturesDir, repoRoot } from './helpers.js';

const execFileP = promisify(execFile);
const cli = join(repoRoot, 'dist', 'cli.js');

async function runCli(args: string[]) {
  try {
    const { stdout, stderr } = await execFileP(process.execPath, [cli, ...args], {
      encoding: 'utf8',
    });
    return { code: 0, stdout, stderr };
  } catch (error) {
    const err = error as { code?: number; stdout?: string; stderr?: string };
    return { code: err.code ?? 1, stdout: err.stdout ?? '', stderr: err.stderr ?? '' };
  }
}

test('compiled CLI keeps the node shebang', async () => {
  const source = await readFile(join(repoRoot, 'src', 'cli.ts'), 'utf8');
  const built = await readFile(cli, 'utf8');
  assert.equal(source.startsWith('#!/usr/bin/env node'), true);
  assert.equal(built.startsWith('#!/usr/bin/env node'), true);
});

test('CLI verifies the shipped sample bundle and rejects the tampered sample', async () => {
  const good = await runCli([join(examplesDir, 'bundle.json')]);
  assert.equal(good.code, 0);
  assert.equal(JSON.parse(good.stdout).authenticity, 'valid');

  const bad = await runCli([join(examplesDir, 'tampered-bundle.json')]);
  assert.equal(bad.code, 1);
  assert.equal(JSON.parse(bad.stdout).authenticity, 'invalid');
});

test('CLI verifies a live receipt bundle, credential, action chain, and audit acceptance', async () => {
  const receipt = await runCli([join(fixturesDir, 'receipt-bundle.json')]);
  assert.equal(receipt.code, 0);
  assert.equal(JSON.parse(receipt.stdout).logged, true);

  const dir = await mkdtemp(join(tmpdir(), 'bifrost-verify-'));
  const didPath = join(dir, 'did.json');
  await writeFile(didPath, await readFile(join(fixturesDir, 'did-document.json')));
  const credential = await runCli([
    'credential',
    join(fixturesDir, 'receipt-credential.json'),
    '--did-doc',
    didPath,
  ]);
  assert.equal(credential.code, 0);
  assert.deepEqual(JSON.parse(credential.stdout).failures, []);

  const orgKeys = JSON.parse(await readFile(join(fixturesDir, 'action-org-keys.json'), 'utf8'));
  const domain = Object.keys(orgKeys)[0]!;
  const keysPath = join(dir, 'org-keys.json');
  await writeFile(keysPath, JSON.stringify(orgKeys[domain]));
  const statusPath = join(dir, 'status.json');
  await writeFile(statusPath, await readFile(join(fixturesDir, 'action-status.json')));
  const action = await runCli([
    'action',
    join(fixturesDir, 'action-chain.json'),
    '--org-keys',
    `${domain}=${keysPath}`,
    '--status',
    statusPath,
  ]);
  assert.equal(action.code, 0);
  assert.equal(JSON.parse(action.stdout).integrity, 'valid');

  const audit = await runCli(['audit', join(fixturesDir, 'audit-acceptance.json')]);
  assert.equal(audit.code, 0);
  assert.equal(JSON.parse(audit.stdout).logged, true);
});

test('CLI usage on missing file exits 2', async () => {
  const result = await runCli([]);
  assert.equal(result.code, 2);
  assert.match(result.stderr, /usage: bifrost-verify/);
});

test('CLI rejects a truncated receipt inclusion proof', async () => {
  const bundle = JSON.parse(await readFile(join(fixturesDir, 'receipt-bundle.json'), 'utf8'));
  bundle.log.audit_path = [];
  const dir = await mkdtemp(join(tmpdir(), 'bifrost-verify-'));
  const path = join(dir, 'truncated.json');
  await writeFile(path, JSON.stringify(bundle));
  const result = await runCli([path]);
  assert.equal(result.code, 1);
  assert.equal(JSON.parse(result.stdout).failures.includes('log_inclusion'), true);
});
