// Byte helpers shared by the reference implementation and the vectors.

import crypto from 'node:crypto';

export const hex = (b) => Buffer.from(b).toString('hex');
export const fromHex = (h) => Buffer.from(h, 'hex');
export const utf8 = (s) => Buffer.from(s, 'utf8');
export const EMPTY = Buffer.alloc(0);

export function assert(condition, message) {
  if (!condition) throw new Error(`Assertion failed: ${message}`);
}

export function u16(n) {
  const b = Buffer.alloc(2);
  b.writeUInt16BE(n);
  return b;
}

/** Deterministic pseudo-random bytes for vector inputs: SHA-256 chain over a label. */
export function fixture(label, length) {
  const out = [];
  let counter = 0;
  while (Buffer.concat(out).length < length) {
    out.push(sha256(utf8(`cloak test vector:${label}:${counter++}`)));
  }
  return Buffer.concat(out).subarray(0, length);
}

export function uuidBytes(uuid) {
  const b = fromHex(uuid.replaceAll('-', ''));
  assert(b.length === 16, `uuid ${uuid}`);
  return b;
}

export const sha256 = (data) => crypto.createHash('sha256').update(data).digest();

export const u32 = (n) => {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(n);
  return b;
};

export const u64 = (n) => {
  const b = Buffer.alloc(8);
  b.writeBigUInt64BE(BigInt(n));
  return b;
};
