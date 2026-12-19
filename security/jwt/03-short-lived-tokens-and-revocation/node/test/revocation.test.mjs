// node:test for the deny-list and versions. Author: Animesh Kumar Dubey
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { TokenService } from '../src/revocation.mjs';

const setup = (checks = true) => {
  const clock = { t: 1_800_000_000 };
  const svc = new TokenService({ key: randomBytes(32), now: () => clock.t, checks });
  return { clock, svc };
};

test('logout denies the jti until the token would have expired', async () => {
  const { clock, svc } = setup();
  const token = await svc.issue('alice');
  assert.equal((await svc.verify(token)).sub, 'alice');
  await svc.revoke(token);
  await assert.rejects(svc.verify(token), /deny-list/);
  assert.equal(svc.deny.entries.size, 1);
  clock.t += 330;
  assert.equal(svc.deny.has('x'), false);
  assert.equal(svc.deny.entries.size, 0);
  svc.deny.revoke('dead', clock.t - 100);
  assert.equal(svc.deny.peak, 1);
});

test('logout everywhere bumps the version: old tokens die, new ones work', async () => {
  const { svc } = setup();
  const old = await svc.issue('alice');
  assert.equal(svc.revokeAll('alice'), 1);
  await assert.rejects(svc.verify(old), /outdated/);
  assert.equal((await svc.verify(await svc.issue('alice'))).ver, 1);
});

test('without checks a revoked token keeps working and costs no lookups', async () => {
  const { svc } = setup(false);
  const token = await svc.issue('alice');
  await svc.revoke(token);
  assert.equal((await svc.verify(token)).sub, 'alice');
  assert.equal(svc.lookups, 0);
});
