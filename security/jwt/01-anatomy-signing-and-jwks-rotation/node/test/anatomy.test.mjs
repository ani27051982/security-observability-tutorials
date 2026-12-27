// node:test suite for the jose version of lesson 01. Author: Animesh Kumar Dubey
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { base64url } from 'jose';
import { ALGORITHMS, KeyRing, jwksVerifier, newKey, publicJwk, sign, split, verify } from '../src/anatomy.mjs';

test('split shows the header, payload and the signing input', async () => {
  const key = await newKey('HS256');
  const token = await sign(key, { sub: 'u1' }, 'k1');
  const parts = split(token);
  assert.deepEqual(parts.header, { alg: 'HS256', typ: 'JWT', kid: 'k1' });
  assert.equal(parts.payload.sub, 'u1');
  assert.equal(parts.signature.length, 32);
  assert.ok(token.startsWith(parts.signingInput));
  assert.throws(() => split('a.b'), /3 segments/);
});

for (const alg of ALGORITHMS) {
  test(`${alg} round trips and detects tampering`, async () => {
    const key = await newKey(alg);
    const token = await sign(key, { sub: 'u1', role: 'user' }, 'k1');
    assert.equal((await verify(key, token)).role, 'user');
    const [h, , s] = token.split('.');
    const forged = base64url.encode(JSON.stringify({ sub: 'u1', role: 'admin' }));
    await assert.rejects(verify(key, `${h}.${forged}.${s}`), /signature verification failed/);
  });
}

test('signature sizes: HS256 32 bytes, ES256 and EdDSA 64, RS256 256', async () => {
  const sizes = {};
  for (const alg of ALGORITHMS) sizes[alg] = split(await sign(await newKey(alg), { sub: 'u' }, 'k1')).signature.length;
  assert.deepEqual(sizes, { HS256: 32, RS256: 256, ES256: 64, EdDSA: 64 });
});

test('secrets are never published, unknown algorithms refused', async () => {
  await assert.rejects(publicJwk(await newKey('HS256'), 'k'), /never be published/);
  await assert.rejects(newKey('HS1'), /unsupported/);
  assert.throws(() => new KeyRing({ alg: 'HS256' }), /asymmetric/);
  const jwk = await publicJwk(await newKey('ES256'), 'k1');
  assert.equal(jwk.d, undefined);
});

test('rotation: pre-publish, overlap, purge', async () => {
  let t = 1_700_000_000;
  const now = () => t;
  const ring = await KeyRing.create({ now });
  assert.equal(ring.overlap, 660);
  assert.equal((await ring.jwks()).keys.length, 2);
  const opts = { issuer: ring.issuer, audience: ring.audience, now };
  const old = await ring.sign('alice');
  await assert.rejects(ring.rotate(), /too early/);
  t += 300;
  await ring.rotate();
  const fresh = await ring.sign('alice');
  const v = jwksVerifier(await ring.jwks(), opts);
  assert.equal((await v(old)).sub, 'alice');
  assert.equal((await v(fresh)).sub, 'alice');
  assert.deepEqual(ring.purge(), []);
  t += 660;
  assert.equal(ring.purge().length, 1);
  await assert.rejects(jwksVerifier(await ring.jwks(), opts)(old), /no applicable key/);
  t += 300;
  await ring.rotate();
  assert.equal(ring.purge(true).length, 1);
});

test('the verifier requires a kid, the right issuer and an unexpired token', async () => {
  let t = 1_700_000_000;
  const now = () => t;
  const ring = await KeyRing.create({ now });
  const v = jwksVerifier(await ring.jwks(), { issuer: ring.issuer, audience: ring.audience, now });
  const token = await ring.sign('u');
  t += 331;
  await assert.rejects(v(token), /"exp" claim timestamp check failed/);
  const other = jwksVerifier(await ring.jwks(), { issuer: 'https://evil.test', audience: ring.audience, now });
  t -= 331;
  await assert.rejects(other(token), /unexpected "iss" claim value/);
  const otherApi = jwksVerifier(await ring.jwks(), { issuer: ring.issuer, audience: 'other-api', now });
  await assert.rejects(otherApi(token), /unexpected "aud" claim value/);
  const noKid = await sign(ring.active.key, { sub: 'u' }, undefined);
  await assert.rejects(v(noKid), /no kid/);
});
