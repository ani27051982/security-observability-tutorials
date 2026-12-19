// node:test for nested JWTs with jose. Author: Animesh Kumar Dubey
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPair } from 'jose';
import { AUDIENCE, ISSUER, encrypt, issueNested, naive, strict } from '../src/nested.mjs';

const NOW = 1_800_000_000;
const claims = (extra = {}) => ({ iss: ISSUER, aud: AUDIENCE, sub: 'alice', email: 'alice@example.test', iat: NOW, exp: NOW + 300, ...extra });

test('nested token: hidden on the wire, verified after decryption', async () => {
  const idp = await generateKeyPair('ES256');
  const rcpt = await generateKeyPair('RSA-OAEP-256');
  const token = await issueNested(idp.privateKey, rcpt.publicKey, claims());
  assert.equal(token.split('.').length, 5);
  assert.ok(!Buffer.from(token.split('.')[3], 'base64url').toString().includes('alice'));
  assert.equal((await strict(rcpt.privateKey, idp.publicKey, token, NOW)).email, 'alice@example.test');
});

test('encryption is not authentication: an unsigned JWE fools only the naive consumer', async () => {
  const idp = await generateKeyPair('ES256');
  const rcpt = await generateKeyPair('RSA-OAEP-256');
  const forged = await encrypt(JSON.stringify(claims({ role: 'admin' })), rcpt.publicKey);
  assert.equal((await naive(rcpt.privateKey, forged)).role, 'admin');
  await assert.rejects(strict(rcpt.privateKey, idp.publicKey, forged, NOW), /cty must be JWT/);
  const withCty = await encrypt(JSON.stringify(claims({ role: 'admin' })), rcpt.publicKey, { cty: 'JWT' });
  await assert.rejects(strict(rcpt.privateKey, idp.publicKey, withCty, NOW), /Invalid Compact JWS|JWS/);
});

test('an inner JWS from another key, a wrong audience or a foreign algorithm is refused', async () => {
  const idp = await generateKeyPair('ES256');
  const mallory = await generateKeyPair('ES256');
  const rcpt = await generateKeyPair('RSA-OAEP-256');
  const forged = await issueNested(mallory.privateKey, rcpt.publicKey, claims({ role: 'admin' }));
  assert.equal((await naive(rcpt.privateKey, forged)).role, 'admin');
  await assert.rejects(strict(rcpt.privateKey, idp.publicKey, forged, NOW), /signature verification failed/);
  const other = await issueNested(idp.privateKey, rcpt.publicKey, claims({ aud: 'other' }));
  await assert.rejects(strict(rcpt.privateKey, idp.publicKey, other, NOW), /"aud" claim/);
  const cbc = await encrypt('x', rcpt.publicKey, { enc: 'A128CBC-HS256', cty: 'JWT' });
  await assert.rejects(strict(rcpt.privateKey, idp.publicKey, cbc, NOW), /not allowed/);
});
