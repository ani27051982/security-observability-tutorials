// node:test: session ids are 55 header bytes; JWTs grow with claims past cookie and header limits.
// Author: Animesh Kumar Dubey
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Sessions, permissions, sessionId, sizeRow } from '../src/sizes.mjs';

test('a session id is 256 bits: 43 characters, 55 header bytes', async () => {
  assert.equal(sessionId().length, 43);
  assert.equal((await sizeRow(0)).sessionHeader, 55);
});

test('JWT size grows with permissions past the cookie and the 8 KB header line', async () => {
  const small = await sizeRow(0);
  const fat = await sizeRow(60);
  const giant = await sizeRow(300);
  assert.ok(small.jwtHeader > 5 * small.sessionHeader);
  assert.ok(fat.fitsCookie && fat.fits8k);
  assert.ok(!giant.fitsCookie && !giant.fits8k);
  assert.equal(new Set(permissions(300)).size, 300);
});

test('a ban deletes sessions now', () => {
  const s = new Sessions();
  const a = s.create('alice');
  s.create('alice');
  const b = s.create('bob');
  assert.equal(s.ban('alice'), 2);
  assert.equal(s.get(a), null);
  assert.equal(s.get(b), 'bob');
});
