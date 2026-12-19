// Sessions against JWTs in Node.js: bytes on the wire per claim profile, and what logout can do.
// Author: Animesh Kumar Dubey
import { SignJWT, generateKeyPair } from 'jose';
import { randomBytes } from 'node:crypto';

export const COOKIE_LIMIT = 4096;
export const HEADER_LINE_LIMIT = 8192;

export function permissions(n) {
  const resources = ['orders', 'invoices', 'customers', 'shipments', 'refunds'];
  const actions = ['read', 'write', 'approve', 'export'];
  return Array.from({ length: n }, (_, i) => `${resources[i % 5]}:${actions[Math.floor(i / 5) % 4]}:region-${String(Math.floor(i / 20)).padStart(2, '0')}`);
}

export const sessionId = () => randomBytes(32).toString('base64url');

export async function sizeRow(count) {
  const { privateKey } = await generateKeyPair('ES256');
  const token = await new SignJWT({ iss: 'https://issuer.lab.test', sub: '7f3c2a10-5b7e-4f8e-9c1d-2a4b6c8d0e1f', aud: 'lab-api', jti: '4b1d0f3e9a8c7b6d5e4f3a2b1c0d9e8f', ...(count ? { permissions: permissions(count) } : {}) })
    .setProtectedHeader({ alg: 'ES256' }).setIssuedAt(1_800_000_000).setExpirationTime(1_800_000_900).sign(privateKey);
  const header = `Authorization: Bearer ${token}`.length;
  return { permissions: count, sessionHeader: `Cookie: sid=${sessionId()}`.length, jwtHeader: header,
    fitsCookie: `at=${token}`.length <= COOKIE_LIMIT, fits8k: header <= HEADER_LINE_LIMIT };
}

export class Sessions {
  constructor() { this.map = new Map(); }

  create(sub) { const sid = sessionId(); this.map.set(sid, sub); return sid; }

  get(sid) { return this.map.get(sid) ?? null; }

  ban(sub) {
    let n = 0;
    for (const [sid, s] of this.map) if (s === sub) { this.map.delete(sid); n += 1; }
    return n;
  }
}
