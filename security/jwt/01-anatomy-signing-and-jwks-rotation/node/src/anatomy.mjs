// JWT anatomy, the four algorithms and a rotating JWKS key ring with jose (Node.js 22).
// Author: Animesh Kumar Dubey
import {
  SignJWT, jwtVerify, generateKeyPair, generateSecret, exportJWK, calculateJwkThumbprint,
  createLocalJWKSet, decodeProtectedHeader, base64url,
} from 'jose';

export const ALGORITHMS = ['HS256', 'RS256', 'ES256', 'EdDSA'];

/** Decode the three segments without verifying (inspection only). */
export function split(token) {
  const parts = token.split('.');
  if (parts.length !== 3) throw new Error(`a compact JWS has 3 segments, this has ${parts.length}`);
  const dec = (s) => JSON.parse(new TextDecoder().decode(base64url.decode(s)));
  return { header: dec(parts[0]), payload: dec(parts[1]), signature: base64url.decode(parts[2]),
    signingInput: `${parts[0]}.${parts[1]}` };
}

/** A fresh key for alg: { alg, signing, verifying }. HS256 uses one secret for both. */
export async function newKey(alg) {
  if (alg === 'HS256') {
    const secret = await generateSecret('HS256', { extractable: true });
    return { alg, signing: secret, verifying: secret };
  }
  if (!ALGORITHMS.includes(alg)) throw new Error(`unsupported algorithm ${alg}`);
  const opts = alg === 'EdDSA' ? { crv: 'Ed25519', extractable: true } : { extractable: true };
  const { privateKey, publicKey } = await generateKeyPair(alg, opts);
  return { alg, signing: privateKey, verifying: publicKey };
}

export async function publicJwk(key, kid) {
  if (key.alg === 'HS256') throw new Error('an HS256 secret must never be published');
  return { ...(await exportJWK(key.verifying)), kid, alg: key.alg, use: 'sig' };
}

export async function sign(key, claims, kid) {
  return new SignJWT(claims).setProtectedHeader({ alg: key.alg, typ: 'JWT', kid }).sign(key.signing);
}

/** Verify with the algorithm of the key, never the one in the header. */
export async function verify(key, token) {
  const { payload } = await jwtVerify(token, key.verifying, { algorithms: [key.alg] });
  return payload;
}

/** Key states: next (published, not signing) -> active -> retiring (published for the overlap). */
export class KeyRing {
  constructor({ alg = 'ES256', now = () => Math.floor(Date.now() / 1000), tokenTtl = 300, maxSkew = 60,
    jwksCacheTtl = 300, issuer = 'https://issuer.lab.test', audience = 'lab-api' } = {}) {
    if (alg === 'HS256') throw new Error('a JWKS key ring needs an asymmetric algorithm');
    Object.assign(this, { alg, now, tokenTtl, maxSkew, jwksCacheTtl, issuer, audience });
    this.keys = [];
    this.serial = 0;
  }

  get overlap() { return this.tokenTtl + this.maxSkew + this.jwksCacheTtl; }

  static async create(opts) {
    const ring = new KeyRing(opts);
    await ring.add('active');
    await ring.add('next');
    return ring;
  }

  async add(state) {
    this.serial += 1;
    const key = await newKey(this.alg);
    const thumb = await calculateJwkThumbprint(await exportJWK(key.verifying));
    const kid = `${this.alg.toLowerCase()}-${String(this.serial).padStart(3, '0')}-${thumb.slice(0, 12)}`;
    this.keys.push({ kid, key, state, publishedAt: this.now(), retireAt: null });
  }

  byState(state) { return this.keys.filter((k) => k.state === state); }

  get active() { return this.byState('active')[0]; }

  async rotate() {
    const now = this.now();
    const next = this.byState('next')[0];
    if (now - next.publishedAt < this.jwksCacheTtl) {
      throw new Error(`rotation too early: ${next.kid} is not in every cached JWKS yet`);
    }
    const old = this.active;
    next.state = 'active';
    old.state = 'retiring';
    old.retireAt = now + this.overlap;
    await this.add('next');
  }

  purge(force = false) {
    const now = this.now();
    const gone = this.keys.filter((k) => k.state === 'retiring' && (force || k.retireAt <= now));
    this.keys = this.keys.filter((k) => !gone.includes(k));
    return gone.map((k) => k.kid);
  }

  async jwks() {
    return { keys: await Promise.all(this.keys.map((k) => publicJwk(k.key, k.kid))) };
  }

  async sign(sub) {
    const now = this.now();
    return new SignJWT({ sub, iss: this.issuer, aud: this.audience, iat: now, exp: now + this.tokenTtl })
      .setProtectedHeader({ alg: this.alg, typ: 'JWT', kid: this.active.kid }).sign(this.active.key.signing);
  }
}

/** A verifier over a JWKS document; the clock is injected so tests can move time. */
export function jwksVerifier(jwks, { issuer, audience, now, leeway = 30 }) {
  const keySet = createLocalJWKSet(jwks);
  return async (token) => {
    const { kid } = decodeProtectedHeader(token);
    if (!kid) throw new Error('token has no kid');
    const { payload } = await jwtVerify(token, keySet, {
      issuer, audience, algorithms: ['RS256', 'ES256', 'EdDSA'], clockTolerance: leeway,
      currentDate: new Date(now() * 1000), requiredClaims: ['exp', 'iat', 'sub'],
    });
    return payload;
  };
}
