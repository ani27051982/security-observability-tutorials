// Nested JWT with jose: sign (ES256) then encrypt (RSA-OAEP-256 + A256GCM, cty "JWT"), and the
// strict consumer that pins algorithms and verifies the inner signature.
// Author: Animesh Kumar Dubey
import { CompactEncrypt, compactDecrypt, SignJWT, jwtVerify, decodeJwt } from 'jose';

export const ISSUER = 'https://issuer.lab.test';
export const AUDIENCE = 'payments-api';

export async function issueNested(issuerKey, recipientPublic, claims) {
  const jws = await new SignJWT(claims).setProtectedHeader({ alg: 'ES256', typ: 'JWT', kid: 'sig-1' }).sign(issuerKey);
  return encrypt(jws, recipientPublic, { cty: 'JWT' });
}

export function encrypt(plaintext, recipientPublic, extra = {}) {
  return new CompactEncrypt(new TextEncoder().encode(plaintext))
    .setProtectedHeader({ alg: 'RSA-OAEP-256', enc: 'A256GCM', kid: 'enc-1', ...extra }).encrypt(recipientPublic);
}

/** Decrypts and believes: the classic mistake. */
export async function naive(recipientPrivate, token) {
  const { plaintext } = await compactDecrypt(token, recipientPrivate);
  const text = new TextDecoder().decode(plaintext);
  return text.split('.').length === 3 ? decodeJwt(text) : JSON.parse(text);
}

export async function strict(recipientPrivate, issuerPublic, token, now) {
  const { plaintext, protectedHeader } = await compactDecrypt(token, recipientPrivate, {
    keyManagementAlgorithms: ['RSA-OAEP-256'], contentEncryptionAlgorithms: ['A256GCM'],
  });
  if (protectedHeader.cty?.toUpperCase() !== 'JWT') throw new Error('the JWE does not carry a signed JWT (cty must be JWT)');
  const { payload } = await jwtVerify(new TextDecoder().decode(plaintext), issuerPublic, {
    algorithms: ['ES256'], issuer: ISSUER, audience: AUDIENCE, currentDate: new Date(now * 1000),
    requiredClaims: ['exp', 'iat', 'sub'],
  });
  return payload;
}
