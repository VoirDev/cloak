// HPKE (RFC 9180), mode_base, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305, and
// sealed blobs (PROTOCOL.md §4).

import { EMPTY, assert, u16, utf8 } from './bytes.mjs';
import { chachaPolyOpen, chachaPolySeal, hkdfExpand, hkdfExtract } from './ciphers.mjs';
import { x25519, x25519PublicFromPrivate } from './curves.mjs';

export const HPKE_V1 = utf8('HPKE-v1');
export const KEM_SUITE_ID = Buffer.concat([utf8('KEM'), u16(0x0020)]);
export const HPKE_SUITE_ID = Buffer.concat([utf8('HPKE'), u16(0x0020), u16(0x0001), u16(0x0003)]);

export const labeledExtract = (suiteId, salt, label, ikm) =>
  hkdfExtract(salt, Buffer.concat([HPKE_V1, suiteId, utf8(label), ikm]));

export const labeledExpand = (suiteId, prk, label, info, length) =>
  hkdfExpand(prk, Buffer.concat([u16(length), HPKE_V1, suiteId, utf8(label), info]), length);

export function hpkeDeriveKeyPair(ikm) {
  const prk = labeledExtract(KEM_SUITE_ID, EMPTY, 'dkp_prk', ikm);
  const sk = labeledExpand(KEM_SUITE_ID, prk, 'sk', EMPTY, 32);
  return { sk, pk: x25519PublicFromPrivate(sk) };
}

export function hpkeSharedSecret(dh, enc, pkR) {
  const prk = labeledExtract(KEM_SUITE_ID, EMPTY, 'eae_prk', dh);
  return labeledExpand(KEM_SUITE_ID, prk, 'shared_secret', Buffer.concat([enc, pkR]), 32);
}

export function hpkeKeySchedule(sharedSecret, info) {
  const pskIdHash = labeledExtract(HPKE_SUITE_ID, EMPTY, 'psk_id_hash', EMPTY);
  const infoHash = labeledExtract(HPKE_SUITE_ID, EMPTY, 'info_hash', info);
  const context = Buffer.concat([Buffer.from([0x00]), pskIdHash, infoHash]);
  const secret = labeledExtract(HPKE_SUITE_ID, sharedSecret, 'secret', EMPTY);
  return {
    key: labeledExpand(HPKE_SUITE_ID, secret, 'key', context, 32),
    nonce: labeledExpand(HPKE_SUITE_ID, secret, 'base_nonce', context, 12),
  };
}

/** Single-shot HPKE seal with the ephemeral key derived from `ikmE` (random in production). */
export function hpkeSeal(pkR, info, aad, plaintext, ikmE) {
  const { sk: skE, pk: enc } = hpkeDeriveKeyPair(ikmE);
  const sharedSecret = hpkeSharedSecret(x25519(skE, pkR), enc, pkR);
  const { key, nonce } = hpkeKeySchedule(sharedSecret, info);
  return { enc, ciphertext: chachaPolySeal(key, nonce, aad, plaintext), skE };
}

export function hpkeOpen(skR, enc, info, aad, ciphertext) {
  const pkR = x25519PublicFromPrivate(skR);
  const sharedSecret = hpkeSharedSecret(x25519(skR, enc), enc, pkR);
  const { key, nonce } = hpkeKeySchedule(sharedSecret, info);
  return chachaPolyOpen(key, nonce, aad, ciphertext);
}

/** Sealed blob, format 1: 0x01 || enc (32) || ciphertext || tag (16). */
export function sealBlob(pkR, info, aad, plaintext, ikmE) {
  const { enc, ciphertext } = hpkeSeal(pkR, info, aad, plaintext, ikmE);
  return Buffer.concat([Buffer.from([1]), enc, ciphertext]);
}

export function openBlob(skR, info, aad, blob) {
  assert(blob[0] === 1 && blob.length >= 49, 'sealed blob format');
  return hpkeOpen(skR, blob.subarray(1, 33), info, aad, blob.subarray(33));
}
