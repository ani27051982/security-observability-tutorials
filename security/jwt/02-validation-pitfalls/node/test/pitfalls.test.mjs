// node:test: the forgeries pass the naive validator and fail the strict one. Author: Animesh Kumar Dubey
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { SignJWT, generateKeyPair, exportSPKI } from 'jose';
import { fileKeyStore, forge, naiveValidator, strictValidator } from '../src/pitfalls.mjs';

const ISS = 'https://issuer.lab.test';
const AUD = 'orders-api';
const ADMIN = { iss: ISS, aud: AUD, sub: 'attacker', role: 'admin' };
const T = 1_800_000_000;

async function lab() {
  const { privateKey, publicKey } = await generateKeyPair('RS256', { extractable: true });
  const pem = await exportSPKI(publicKey);
  const root = mkdtempSync(join(tmpdir(), 'jwt-pitfalls-'));
  mkdirSync(join(root, 'keys'));
  mkdirSync(join(root, 'public'));
  writeFileSync(join(root, 'keys', 'rsa-1'), pem);
  writeFileSync(join(root, 'public', 'robots.txt'), 'User-agent: *\nDisallow:\n');
  const naive = naiveValidator(fileKeyStore(join(root, 'keys')));
  const strict = strictValidator({ 'rsa-1': { alg: 'RS256', key: publicKey } }, { issuer: ISS, audience: AUD, now: () => T });
  const issue = (claims, skew = 0) => new SignJWT({ iss: ISS, aud: AUD, sub: 'alice', iat: T + skew, exp: T + skew + 300, ...claims })
    .setProtectedHeader({ alg: 'RS256', kid: 'rsa-1' }).sign(privateKey);
  return { pem, naive, strict, issue };
}

test('a legitimate token passes both', async () => {
  const { naive, strict, issue } = await lab();
  const t = await issue({});
  assert.equal(naive(t).sub, 'alice');
  assert.equal((await strict(t)).sub, 'alice');
});

test('alg none, algorithm confusion and kid traversal: naive accepts, strict rejects', async () => {
  const { pem, naive, strict } = await lab();
  const forged = [
    forge.none(ADMIN),
    forge.hs256({ alg: 'HS256', kid: 'rsa-1' }, ADMIN, pem),
    forge.hs256({ alg: 'HS256', kid: '../public/robots.txt' }, ADMIN, 'User-agent: *\nDisallow:\n'),
  ];
  for (const t of forged) {
    assert.equal(naive(t).role, 'admin');
    await assert.rejects(strict(t));
  }
  await assert.rejects(strict(forged[1]), /does not match/);
  await assert.rejects(strict(forged[2]), /malformed kid/);
});

test('claims: other audience, expired, clock skew', async () => {
  const { naive, strict, issue } = await lab();
  const otherAud = await issue({ aud: 'billing-api' });
  assert.equal(naive(otherAud).sub, 'alice');
  await assert.rejects(strict(otherAud), /"aud" claim/);
  await assert.rejects(strict(await issue({}, -3600)), /"exp" claim/);
  assert.equal((await strict(await issue({}, 20))).sub, 'alice');
  await assert.rejects(strict(await issue({}, 90)), /future/);
});

test('strict refuses unknown kids; naive rejects only what it cannot parse', async () => {
  const { naive, strict } = await lab();
  await assert.rejects(strict(forge.hs256({ alg: 'HS256', kid: 'rsa-9' }, ADMIN, 'k')), /unknown kid/);
  assert.throws(() => naive('a.b'), /three segments/);
  assert.throws(() => naive(forge.hs256({ alg: 'HS256', kid: 'rsa-1' }, ADMIN, 'wrong')), /bad HMAC/);
  assert.throws(() => naive(forge.hs256({ alg: 'PS256', kid: 'rsa-1' }, ADMIN, 'k')), /unsupported/);
  const rs = forge.hs256({ alg: 'RS256', kid: 'rsa-1' }, ADMIN, 'k');
  assert.throws(() => naive(rs), /bad signature/);
});
