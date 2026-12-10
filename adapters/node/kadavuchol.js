'use strict';

/**
 * Node adapter for Kadavuchol.
 *
 * Node has no built-in Argon2, so this adapter targets scrypt with the policy
 * minimum (N=2^17, r=8, p=1) and can verify Django PBKDF2 plus passlib/Werkzeug
 * scrypt values. It never upgrades a hash before the old password verifies.
 * If `argon2` or `bcrypt` is installed, those formats are verified through the
 * optional native module; this file does not implement either primitive.
 */

const crypto = require('node:crypto');

const TARGET = Object.freeze({ N: 131072, r: 8, p: 1, dklen: 32 });
const MAX_N = 1 << 22;
const MAX_R = 64;
const MAX_P = 64;
const MAX_MEMORY = 2 * 1024 * 1024 * 1024;

function scryptOptions(params) {
  return {
    N: params.N,
    r: params.r,
    p: params.p,
    maxmem: Math.max(64 * 1024 * 1024, 128 * params.N * params.r * 2),
  };
}

function validateScrypt(N, r, p) {
  if (!Number.isInteger(N) || N < 2 || N > MAX_N || (N & (N - 1)) !== 0) {
    throw new Error('invalid scrypt N');
  }
  if (!Number.isInteger(r) || r < 1 || r > MAX_R) throw new Error('invalid scrypt r');
  if (!Number.isInteger(p) || p < 1 || p > MAX_P) throw new Error('invalid scrypt p');
  if (128 * N * r > MAX_MEMORY) throw new Error('scrypt parameters exceed the memory cap');
}

function parseScrypt(encoded) {
  const parts = encoded.split('$');
  if (parts.length !== 3) return null;
  const match = /^scrypt:(\d+):(\d+):(\d+)$/.exec(parts[0]);
  if (!match) return null;
  const N = Number(match[1]);
  const r = Number(match[2]);
  const p = Number(match[3]);
  try {
    validateScrypt(N, r, p);
  } catch {
    return null;
  }
  if (!/^[0-9a-f]+$/i.test(parts[2]) || parts[2].length % 2 !== 0) return null;
  return { N, r, p, salt: parts[1], digest: Buffer.from(parts[2], 'hex') };
}

function scryptAsync(password, params) {
  return new Promise((resolve, reject) => {
    crypto.scrypt(password, params.salt, params.digest.length, scryptOptions(params), (error, key) => {
      if (error) reject(error);
      else resolve(key);
    });
  });
}

async function hashPassword(password, params = TARGET) {
  const selected = { ...TARGET, ...params };
  validateScrypt(selected.N, selected.r, selected.p);
  const salt = crypto.randomBytes(16).toString('hex');
  const digest = await new Promise((resolve, reject) => {
    crypto.scrypt(
      password,
      salt,
      selected.dklen,
      scryptOptions(selected),
      (error, key) => (error ? reject(error) : resolve(key))
    );
  });
  return `scrypt:${selected.N}:${selected.r}:${selected.p}$${salt}$${digest.toString('hex')}`;
}

function safeEqual(left, right) {
  if (!Buffer.isBuffer(left) || !Buffer.isBuffer(right) || left.length !== right.length) return false;
  return crypto.timingSafeEqual(left, right);
}

function parseDjango(encoded) {
  const match = /^pbkdf2_(sha256|sha512)\$(\d+)\$([^$]+)\$([A-Za-z0-9+/=]+)$/.exec(encoded);
  if (!match) return null;
  const iterations = Number(match[2]);
  if (!Number.isInteger(iterations) || iterations < 1 || iterations > 50000000) return null;
  return {
    variant: match[1],
    iterations,
    salt: match[3],
    digest: Buffer.from(match[4], 'base64'),
  };
}

function pbkdf2Async(password, salt, iterations, length, variant) {
  return new Promise((resolve, reject) => {
    crypto.pbkdf2(password, salt, iterations, length, variant, (error, key) =>
      error ? reject(error) : resolve(key)
    );
  });
}

async function verifyPassword(password, encoded) {
  if (typeof password !== 'string' || typeof encoded !== 'string') return false;
  const scrypt = parseScrypt(encoded);
  if (scrypt) {
    try {
      return safeEqual(await scryptAsync(password, scrypt), scrypt.digest);
    } catch {
      return false;
    }
  }
  const django = parseDjango(encoded);
  if (django) {
    try {
      return safeEqual(
        await pbkdf2Async(password, django.salt, django.iterations, django.digest.length, django.variant),
        django.digest
      );
    } catch {
      return false;
    }
  }
  if (encoded.startsWith('$2')) {
    try {
      const bcrypt = require('bcrypt');
      return await bcrypt.compare(password, encoded);
    } catch {
      return false;
    }
  }
  if (encoded.startsWith('$argon2')) {
    try {
      const argon2 = require('argon2');
      return await argon2.verify(encoded, password);
    } catch {
      return false;
    }
  }
  return false;
}

function needsRehash(encoded) {
  const parsed = parseScrypt(encoded);
  if (!parsed) return true;
  return parsed.N < TARGET.N || parsed.r < TARGET.r || parsed.p < TARGET.p;
}

async function verifyAndUpgrade(password, encoded) {
  if (!(await verifyPassword(password, encoded))) {
    return { verified: false, upgraded: false, encoded };
  }
  if (!needsRehash(encoded)) {
    return { verified: true, upgraded: false, encoded };
  }
  const replacement = await hashPassword(password);
  if (!(await verifyPassword(password, replacement))) {
    return { verified: true, upgraded: false, encoded };
  }
  return { verified: true, upgraded: true, encoded: replacement };
}

async function upgradeUser(user, password, getHash, setHash) {
  const stored = getHash(user);
  if (!stored) return { verified: false, upgraded: false };
  const result = await verifyAndUpgrade(password, stored);
  if (result.verified && result.upgraded) {
    setHash(user, result.encoded);
  }
  return { verified: result.verified, upgraded: result.upgraded };
}

module.exports = {
  TARGET,
  hashPassword,
  verifyPassword,
  needsRehash,
  verifyAndUpgrade,
  upgradeUser,
  parseScrypt,
};
