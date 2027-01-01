import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { spawn } from 'node:child_process';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');

function runCli(args: string[]) {
  return new Promise<{ code: number | null; stdout: string; stderr: string }>((resolve) => {
    const child = spawn(process.execPath, [join(root, 'dist/cli.js'), ...args], {
      cwd: root,
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (d) => {
      stdout += d;
    });
    child.stderr.on('data', (d) => {
      stderr += d;
    });
    child.on('close', (code) => resolve({ code, stdout, stderr }));
  });
}

test('published CLI has the node shebang', async () => {
  const src = await readFile(join(root, 'src/cli.ts'), 'utf8');
  const dist = await readFile(join(root, 'dist/cli.js'), 'utf8');
  assert.ok(src.startsWith('#!/usr/bin/env node\n') || src.startsWith('#!/usr/bin/env node\r\n'));
  assert.ok(dist.startsWith('#!/usr/bin/env node\n') || dist.startsWith('#!/usr/bin/env node\r\n'));
});

test('CLI verifies the shipped example (exit 0)', async () => {
  const { code, stdout } = await runCli([join(root, 'examples/bundle.json')]);
  assert.equal(code, 0, stdout);
  const report = JSON.parse(stdout);
  assert.equal(report.authenticity, 'valid');
  assert.deepEqual(report.failures, []);
});

test('CLI rejects the tampered example (exit 1)', async () => {
  const { code, stdout } = await runCli([join(root, 'examples/tampered-bundle.json')]);
  assert.equal(code, 1);
  const report = JSON.parse(stdout);
  assert.equal(report.authenticity, 'invalid');
});

test('CLI usage on missing file exits 2', async () => {
  const { code, stderr } = await runCli([]);
  assert.equal(code, 2);
  assert.match(stderr, /usage: bifrost-verify/);
});
