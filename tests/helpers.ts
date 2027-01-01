import { readFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));

export const fixturesDir = join(here, 'fixtures');
export const examplesDir = join(here, '..', 'examples');
export const repoRoot = join(here, '..');

export async function loadJson<T = Record<string, any>>(path: string): Promise<T> {
  return JSON.parse(await readFile(path, 'utf8')) as T;
}

export function clone<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}

export function decodeHeader(jws: string): Record<string, any> {
  return JSON.parse(Buffer.from(jws.split('.')[0]!, 'base64url').toString('utf8'));
}

export function rewriteHeader(jws: string, patch: Record<string, unknown>): string {
  const [, payload, signature] = jws.split('.');
  const next = { ...decodeHeader(jws), ...patch };
  const encoded = Buffer.from(JSON.stringify(next)).toString('base64url');
  return `${encoded}.${payload}.${signature}`;
}

export function tamperSignature(jws: string): string {
  const parts = jws.split('.');
  const sig = parts[2] ?? '';
  const flipped = (sig.at(-1) === 'A' ? 'B' : 'A') + sig.slice(0, -1);
  return `${parts[0]}.${parts[1]}.${flipped}`;
}

export function tamperPayload(jws: string): string {
  const parts = jws.split('.');
  const payload = parts[1] ?? '';
  const flipped = payload.slice(0, -1) + (payload.at(-1) === 'A' ? 'B' : 'A');
  return `${parts[0]}.${flipped}.${parts[2]}`;
}
