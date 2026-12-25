// Hashes, key derivation, encrypted blobs and padding (PROTOCOL.md §2, §4, §8.1).

import crypto from 'node:crypto';

import { EMPTY, assert } from './bytes.mjs';

export const hmacSha256 = (key, data) => crypto.createHmac('sha256', key).update(data).digest();

/** HKDF-SHA256 (RFC 5869) in one call. An empty salt means HashLen zero bytes. */
export function hkdf(ikm, salt, info, length = 32) {
  return Buffer.from(crypto.hkdfSync('sha256', ikm, salt, info, length));
}

/** HKDF-Extract; an empty salt is HashLen zero bytes. */
export function hkdfExtract(salt, ikm) {
  return hmacSha256(salt.length === 0 ? Buffer.alloc(32) : salt, ikm);
}

/** HKDF-Expand. */
export function hkdfExpand(prk, info, length) {
  const blocks = [];
  let previous = EMPTY;
  for (let i = 1; Buffer.concat(blocks).length < length; i++) {
    previous = hmacSha256(prk, Buffer.concat([previous, info, Buffer.from([i])]));
    blocks.push(previous);
  }
  return Buffer.concat(blocks).subarray(0, length);
}

/** Argon2id with suite-1 constraints: parallelism 1, 32-byte output. */
export function argon2id(password, salt, memoryKib, iterations) {
  return Buffer.from(
    crypto.argon2Sync('argon2id', {
      message: password,
      nonce: salt,
      parallelism: 1,
      tagLength: 32,
      memory: memoryKib,
      passes: iterations,
    }),
  );
}

export function hchacha20(key, nonce16) {
  assert(key.length === 32 && nonce16.length === 16, 'hchacha20 input');
  const s = new Uint32Array(16);
  s[0] = 0x61707865;
  s[1] = 0x3320646e;
  s[2] = 0x79622d32;
  s[3] = 0x6b206574;
  for (let i = 0; i < 8; i++) s[4 + i] = key.readUInt32LE(i * 4);
  for (let i = 0; i < 4; i++) s[12 + i] = nonce16.readUInt32LE(i * 4);
  const rotl = (v, c) => ((v << c) | (v >>> (32 - c))) >>> 0;
  const qr = (a, b, c, d) => {
    s[a] += s[b]; s[d] = rotl(s[d] ^ s[a], 16);
    s[c] += s[d]; s[b] = rotl(s[b] ^ s[c], 12);
    s[a] += s[b]; s[d] = rotl(s[d] ^ s[a], 8);
    s[c] += s[d]; s[b] = rotl(s[b] ^ s[c], 7);
  };
  for (let i = 0; i < 10; i++) {
    qr(0, 4, 8, 12); qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15);
    qr(0, 5, 10, 15); qr(1, 6, 11, 12); qr(2, 7, 8, 13); qr(3, 4, 9, 14);
  }
  const out = Buffer.alloc(32);
  [0, 1, 2, 3, 12, 13, 14, 15].forEach((word, i) => out.writeUInt32LE(s[word], i * 4));
  return out;
}

export function chachaPolySeal(key, nonce12, aad, plaintext) {
  const cipher = crypto.createCipheriv('chacha20-poly1305', key, nonce12, { authTagLength: 16 });
  cipher.setAAD(aad, { plaintextLength: plaintext.length });
  return Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
}

export function chachaPolyOpen(key, nonce12, aad, sealed) {
  const decipher = crypto.createDecipheriv('chacha20-poly1305', key, nonce12, { authTagLength: 16 });
  decipher.setAAD(aad, { plaintextLength: sealed.length - 16 });
  decipher.setAuthTag(sealed.subarray(sealed.length - 16));
  return Buffer.concat([decipher.update(sealed.subarray(0, sealed.length - 16)), decipher.final()]);
}

export function xchachaSeal(key, nonce24, aad, plaintext) {
  const subkey = hchacha20(key, nonce24.subarray(0, 16));
  const nonce12 = Buffer.concat([Buffer.alloc(4), nonce24.subarray(16)]);
  return chachaPolySeal(subkey, nonce12, aad, plaintext);
}

export function xchachaOpen(key, nonce24, aad, sealed) {
  const subkey = hchacha20(key, nonce24.subarray(0, 16));
  const nonce12 = Buffer.concat([Buffer.alloc(4), nonce24.subarray(16)]);
  return chachaPolyOpen(subkey, nonce12, aad, sealed);
}

/** Encrypted blob, format 1: 0x01 || nonce (24) || ciphertext || tag (16). */
export function encryptBlob(key, nonce24, aad, plaintext) {
  return Buffer.concat([Buffer.from([1]), nonce24, xchachaSeal(key, nonce24, aad, plaintext)]);
}

export function decryptBlob(key, aad, blob) {
  assert(blob[0] === 1 && blob.length >= 41, 'encrypted blob format');
  return xchachaOpen(key, blob.subarray(1, 25), aad, blob.subarray(25));
}

export const PAD_BLOCK = 256;

export function pad(data) {
  const length = (Math.floor((data.length + 1 + PAD_BLOCK - 1) / PAD_BLOCK)) * PAD_BLOCK;
  const out = Buffer.alloc(length);
  data.copy(out);
  out[data.length] = 0x80;
  return out;
}

/** Strict unpadding (PROTOCOL.md §8.1); returns the content or throws `bad_padding`. */
export function unpad(data) {
  if (data.length === 0 || data.length % PAD_BLOCK !== 0) throw new Error('bad_padding');
  let i = data.length - 1;
  while (i >= 0 && data[i] === 0) i--;
  if (i < 0 || data[i] !== 0x80 || data.length - i > PAD_BLOCK) throw new Error('bad_padding');
  return data.subarray(0, i);
}
