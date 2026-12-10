'use strict';

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { hashPassword, verifyPassword, needsRehash, verifyAndUpgrade, upgradeUser } = require('./kadavuchol');

(async () => {
  const password = 'correct horse battery staple';
  const encoded = await hashPassword(password);
  assert.match(encoded, /^scrypt:131072:8:1\$[0-9a-f]+\$[0-9a-f]{64}$/);
  assert.equal(await verifyPassword(password, encoded), true);
  assert.equal(await verifyPassword('wrong', encoded), false);
  assert.equal(needsRehash(encoded), false);

  const weak = await hashPassword(password, { N: 32768, r: 8, p: 1 });
  assert.equal(needsRehash(weak), true);
  const upgraded = await verifyAndUpgrade(password, weak);
  assert.equal(upgraded.verified, true);
  assert.equal(upgraded.upgraded, true);
  assert.equal(await verifyPassword(password, upgraded.encoded), true);

  const refused = await verifyAndUpgrade('wrong', weak);
  assert.equal(refused.verified, false);
  assert.equal(refused.upgraded, false);
  assert.equal(refused.encoded, weak);

  const salt = crypto.randomBytes(8).toString('hex');
  const digest = crypto.pbkdf2Sync(password, salt, 600000, 32, 'sha256').toString('base64');
  const django = `pbkdf2_sha256$600000$${salt}$${digest}`;
  assert.equal(await verifyPassword(password, django), true);
  assert.equal(await verifyPassword('wrong', django), false);

  const user = { password: weak };
  const result = await upgradeUser(
    user,
    password,
    (value) => value.password,
    (value, replacement) => {
      value.password = replacement;
    }
  );
  assert.equal(result.verified, true);
  assert.equal(result.upgraded, true);
  assert.equal(await verifyPassword(password, user.password), true);

  const failedUser = { password: weak };
  const failed = await upgradeUser(
    failedUser,
    'wrong',
    (value) => value.password,
    (value, replacement) => {
      value.password = replacement;
    }
  );
  assert.equal(failed.verified, false);
  assert.equal(failedUser.password, weak);

  console.log('node adapter tests passed');
})().catch((error) => {
  console.error(error);
  process.exit(1);
});
