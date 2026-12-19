// JWT validation pitfalls in Node.js: a naive validator built on node:crypto, the forgeries that beat
// it, and a strict validator built on jose's jwtVerify with a pinned algorithm.
// Author: Animesh Kumar Dubey
import { createHmac, createVerify, timingSafeEqual } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { jwtVerify, decodeProtectedHeader, base64url } from 'jose';

const seg = (obj) => base64url.encode(JSON.stringify(obj));
const json = (s) => JSON.parse(new TextDecoder().decode(base64url.decode(s)));

/** NAIVE: trusts alg (and none), uses any bytes as an HMAC secret, trusts kid, checks no claims. */
export function naiveValidator(lookup) {
  return (token) => {
    const [h, p, s] = token.split('.');
    if (s === undefined) throw new Error('not three segments');
    const header = json(h);
    const input = Buffer.from(`${h}.${p}`);
    const sig = Buffer.from(base64url.decode(s));
    if (header.alg.toLowerCase() !== 'none') {
      const key = lookup(header.kid ?? 'rsa-1');
      if (header.alg === 'HS256') {
        const mac = createHmac('sha256', key).update(input).digest();
        if (mac.length !== sig.length || !timingSafeEqual(mac, sig)) throw new Error('bad HMAC');
      } else if (header.alg === 'RS256') {
        if (!createVerify('RSA-SHA256').update(input).verify(key.toString(), sig)) throw new Error('bad signature');
      } else {
        throw new Error(`unsupported alg ${header.alg}`);
      }
    }
    return json(p);
  };
}

/** NAIVE key store: path.join(dir, kid) follows "../". */
export const fileKeyStore = (dir) => (kid) => readFileSync(join(dir, kid));

const KID = /^[A-Za-z0-9_-]{1,64}$/;

/** STRICT: kid is an index into a fixed table, the key decides the algorithm, claims required. */
export function strictValidator(keys, { issuer, audience, leeway = 30, now = () => Math.floor(Date.now() / 1000) }) {
  return async (token) => {
    const { kid, alg } = decodeProtectedHeader(token);
    if (typeof kid !== 'string' || !KID.test(kid)) throw new Error('missing or malformed kid');
    const entry = keys[kid];
    if (!entry) throw new Error('unknown kid');
    if (alg !== entry.alg) throw new Error(`alg ${alg} does not match key ${kid} (${entry.alg})`);
    const { payload } = await jwtVerify(token, entry.key, {
      algorithms: [entry.alg], issuer, audience, clockTolerance: leeway,
      currentDate: new Date(now() * 1000), requiredClaims: ['exp', 'iat', 'sub'],
    });
    if (payload.iat - leeway > now()) throw new Error('issued in the future (clock skew beyond the leeway)');
    return payload;
  };
}

export const forge = {
  none: (claims) => `${seg({ alg: 'none', typ: 'JWT' })}.${seg(claims)}.`,
  hs256: (header, claims, secret) => {
    const input = `${seg(header)}.${seg(claims)}`;
    return `${input}.${base64url.encode(createHmac('sha256', secret).update(input).digest())}`;
  },
};
