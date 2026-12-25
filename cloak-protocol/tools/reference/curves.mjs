// X25519 and Ed25519 keys, strict checks and signatures (PROTOCOL.md §2, §5.1).

import crypto from 'node:crypto';

import { assert, fromHex, hex } from './bytes.mjs';

export const X25519_PKCS8 = fromHex('302e020100300506032b656e04220420');
export const X25519_SPKI = fromHex('302a300506032b656e032100');
export const ED25519_PKCS8 = fromHex('302e020100300506032b657004220420');

export const ED25519_SPKI = fromHex('302a300506032b6570032100');

export const x25519Private = (raw) =>
  crypto.createPrivateKey({ key: Buffer.concat([X25519_PKCS8, raw]), format: 'der', type: 'pkcs8' });

export const x25519Public = (raw) =>
  crypto.createPublicKey({ key: Buffer.concat([X25519_SPKI, raw]), format: 'der', type: 'spki' });

export const x25519PublicFromPrivate = (raw) =>
  crypto.createPublicKey(x25519Private(raw)).export({ format: 'der', type: 'spki' }).subarray(-32);

export const x25519 = (skRaw, pkRaw) =>
  crypto.diffieHellman({ privateKey: x25519Private(skRaw), publicKey: x25519Public(pkRaw) });

export const ed25519Private = (seed) =>
  crypto.createPrivateKey({ key: Buffer.concat([ED25519_PKCS8, seed]), format: 'der', type: 'pkcs8' });

export const ed25519PublicFromSeed = (seed) =>
  crypto.createPublicKey(ed25519Private(seed)).export({ format: 'der', type: 'spki' }).subarray(-32);

/** Signature blob, format 1: 0x01 || Ed25519 signature (64). */
export const signBlob = (seed, message) => Buffer.concat([Buffer.from([1]), crypto.sign(null, message, ed25519Private(seed))]);

export const GROUP_ORDER = 2n ** 252n + 27742317777372353535851937790883648493n;
export const FIELD_PRIME = 2n ** 255n - 19n;

/** Encodings of the eight small-order points of edwards25519. */
export const SMALL_ORDER = [
  '0100000000000000000000000000000000000000000000000000000000000000',
  'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
  '0000000000000000000000000000000000000000000000000000000000000000',
  '0000000000000000000000000000000000000000000000000000000000000080',
  'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a',
  'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa',
  '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05',
  '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85',
];

export const littleEndian = (b) => BigInt(`0x${hex(Buffer.from(b).reverse()) || '0'}`);
export const yOf = (point) => littleEndian(point) & ((1n << 255n) - 1n);

/**
 * Whether a 32-byte edwards25519 encoding is canonical (PROTOCOL.md §2): `y` below p, and no sign
 * bit on a point whose `x` is 0, which only `y` = 1 and `y` = p − 1 have.
 */
export function isCanonicalPoint(point) {
  const y = yOf(point);
  const signed = (point[31] & 0x80) !== 0;
  return y < FIELD_PRIME && !(signed && (y === 1n || y === FIELD_PRIME - 1n));
}

/** Strict Ed25519 public key check (PROTOCOL.md §2); returns null when usable, else the reason. */
export function checkSigningKey(key) {
  if (key.length !== 32 || !isCanonicalPoint(key)) return 'non_canonical_key';
  return SMALL_ORDER.includes(hex(key)) ? 'small_order_key' : null;
}

/** Strict Ed25519 check; returns null when valid, else the reason. */
export function strictVerify(publicKey, message, signatureBlob) {
  const keyReason = checkSigningKey(publicKey);
  if (keyReason !== null) return keyReason;
  if (signatureBlob.length !== 65 || signatureBlob[0] !== 1) return 'bad_signature';
  const signature = signatureBlob.subarray(1);
  const R = signature.subarray(0, 32);
  if (littleEndian(signature.subarray(32)) >= GROUP_ORDER) return 'non_canonical_signature';
  if (!isCanonicalPoint(R)) return 'non_canonical_signature';
  if (SMALL_ORDER.includes(hex(R))) return 'bad_signature';
  const key = crypto.createPublicKey({ key: Buffer.concat([ED25519_SPKI, publicKey]), format: 'der', type: 'spki' });
  return crypto.verify(null, message, key, signature) ? null : 'bad_signature';
}

/**
 * u-coordinates of the five X25519 points of small order (PROTOCOL.md §5.1), little-endian: 0, 1,
 * p − 1, and the two points of order 8.
 */
export const X25519_SMALL_ORDER = [
  '0000000000000000000000000000000000000000000000000000000000000000',
  '0100000000000000000000000000000000000000000000000000000000000000',
  'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
  'e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800',
  '5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157',
];

/** Strict X25519 public key check (PROTOCOL.md §5.1); returns null when usable, else the reason. */
export function checkEncryptionKey(key) {
  if (key.length !== 32 || (key[31] & 0x80) !== 0 || littleEndian(key) >= FIELD_PRIME) return 'non_canonical_key';
  return X25519_SMALL_ORDER.includes(hex(key)) ? 'small_order_key' : null;
}

// ---------------------------------------------------------------------------------------------
// edwards25519 arithmetic, only to build signatures that a cofactored verifier would accept and
// the cofactorless one refuses (PROTOCOL.md §2)
// ---------------------------------------------------------------------------------------------

export const fieldMod = (a) => ((a % FIELD_PRIME) + FIELD_PRIME) % FIELD_PRIME;
export function fieldPow(base, exponent) {
  let result = 1n;
  let b = fieldMod(base);
  for (let e = exponent; e > 0n; e >>= 1n) {
    if (e & 1n) result = (result * b) % FIELD_PRIME;
    b = (b * b) % FIELD_PRIME;
  }
  return result;
}
export const fieldInverse = (a) => fieldPow(a, FIELD_PRIME - 2n);
export const ED_D = fieldMod(-121665n * fieldInverse(121666n));
export const SQRT_MINUS_ONE = fieldPow(2n, (FIELD_PRIME - 1n) / 4n);

/** Decodes a canonical point into extended coordinates (RFC 8032 §5.1.3). */
export function decodePoint(bytes) {
  const y = yOf(bytes);
  const x2 = fieldMod((y * y - 1n) * fieldInverse(ED_D * y * y + 1n));
  let x = fieldPow(x2, (FIELD_PRIME + 3n) / 8n);
  if (fieldMod(x * x - x2) !== 0n) x = fieldMod(x * SQRT_MINUS_ONE);
  assert(fieldMod(x * x - x2) === 0n, 'point on the curve');
  if ((x & 1n) !== BigInt(bytes[31] >> 7)) x = fieldMod(-x);
  return { x, y, z: 1n, t: fieldMod(x * y) };
}

/** Adds two points (RFC 8032 §5.1.4). */
export function addPoints(p, q) {
  const a = fieldMod((p.y - p.x) * (q.y - q.x));
  const b = fieldMod((p.y + p.x) * (q.y + q.x));
  const c = fieldMod(2n * ED_D * p.t * q.t);
  const d = fieldMod(2n * p.z * q.z);
  const e = b - a;
  const f = d - c;
  const g = d + c;
  const h = b + a;
  return { x: fieldMod(e * f), y: fieldMod(g * h), z: fieldMod(f * g), t: fieldMod(e * h) };
}

/** Multiplies a point by a scalar. */
export function multiplyPoint(point, scalar) {
  let result = { x: 0n, y: 1n, z: 1n, t: 0n };
  let addend = point;
  for (let n = scalar; n > 0n; n >>= 1n) {
    if (n & 1n) result = addPoints(result, addend);
    addend = addPoints(addend, addend);
  }
  return result;
}

/** Encodes a point (RFC 8032 §5.1.2). */
export function encodePoint(point) {
  const zInverse = fieldInverse(point.z);
  const x = fieldMod(point.x * zInverse);
  const y = fieldMod(point.y * zInverse);
  const bytes = Buffer.from(y.toString(16).padStart(64, '0'), 'hex').reverse();
  bytes[31] |= Number(x & 1n) << 7;
  return bytes;
}

export const scalarBytes = (n) => Buffer.from(n.toString(16).padStart(64, '0'), 'hex').reverse();
export const sha512 = (...parts) => crypto.createHash('sha512').update(Buffer.concat(parts)).digest();
export const ED_BASE = decodePoint(fromHex('5866666666666666666666666666666666666666666666666666666666666666'));

/** The secret scalar of an Ed25519 seed (RFC 8032 §5.1.5). */
export function secretScalar(seed) {
  const h = sha512(seed).subarray(0, 32);
  h[0] &= 248;
  h[31] &= 127;
  h[31] |= 64;
  return littleEndian(h);
}

/** An Ed25519 signature blob `R ‖ S` for nonce point [R], over [publicKey] as encoded. */
export function signWith(scalar, nonce, R, publicKey, message) {
  const k = littleEndian(sha512(encodePoint(R), publicKey, message)) % GROUP_ORDER;
  return { k, blob: Buffer.concat([Buffer.from([1]), encodePoint(R), scalarBytes((nonce + k * scalar) % GROUP_ORDER)]) };
}
