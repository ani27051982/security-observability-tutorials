// Short-lived tokens with jose: a jti deny-list that forgets entries when the token would expire,
// per-user versions for "log out everywhere", and the lookup each check costs.
// Author: Animesh Kumar Dubey
import { SignJWT, jwtVerify } from 'jose';
import { randomUUID } from 'node:crypto';

export class DenyList {
  constructor(now, leeway = 30) { Object.assign(this, { now, leeway, entries: new Map(), peak: 0 }); }

  revoke(jti, exp) {
    if (exp + this.leeway > this.now()) {
      this.entries.set(jti, exp + this.leeway);
      this.peak = Math.max(this.peak, this.entries.size);
    }
  }

  has(jti) {
    for (const [k, until] of this.entries) if (until <= this.now()) this.entries.delete(k);
    return this.entries.has(jti);
  }
}

export class TokenService {
  constructor({ key, now, ttl = 300, leeway = 30, checks = true }) {
    Object.assign(this, { key, now, ttl, leeway, checks, lookups: 0 });
    this.deny = new DenyList(now, leeway);
    this.versions = new Map();
  }

  issue(sub) {
    const iat = this.now();
    return new SignJWT({ sub, jti: randomUUID(), ver: this.versions.get(sub) ?? 0, iat, exp: iat + this.ttl })
      .setProtectedHeader({ alg: 'HS256' }).sign(this.key);
  }

  async decode(token) {
    const { payload } = await jwtVerify(token, this.key, {
      algorithms: ['HS256'], clockTolerance: this.leeway, currentDate: new Date(this.now() * 1000),
      requiredClaims: ['jti', 'ver', 'exp', 'sub'],
    });
    return payload;
  }

  async verify(token) {
    const claims = await this.decode(token);
    if (this.checks) {
      this.lookups += 2;
      if (this.deny.has(claims.jti)) throw new Error('token was revoked (jti on the deny-list)');
      if (claims.ver !== (this.versions.get(claims.sub) ?? 0)) throw new Error('token version is outdated');
    }
    return claims;
  }

  async revoke(token) {
    const claims = await this.decode(token);
    this.deny.revoke(claims.jti, claims.exp);
  }

  revokeAll(sub) {
    const v = (this.versions.get(sub) ?? 0) + 1;
    this.versions.set(sub, v);
    return v;
  }
}
