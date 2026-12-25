// signatures.json: strict Ed25519, and the X25519 keys an identity may have (PROTOCOL.md §2, §5.1).

import crypto from 'node:crypto';

import { assert, fixture, fromHex, hex } from '../reference/bytes.mjs';
import { Canonical } from '../reference/canonical.mjs';
import {
  ED_BASE, FIELD_PRIME, GROUP_ORDER, SMALL_ORDER, X25519_SMALL_ORDER, addPoints, checkEncryptionKey, decodePoint, encodePoint, littleEndian, multiplyPoint,
  scalarBytes, secretScalar, sha512, signBlob, signWith, strictVerify, x25519Private, x25519Public,
} from '../reference/curves.mjs';
import { alice } from './people.mjs';

export function signatureVectors() {
  const message = new Canonical().label('cloak/v1/test').text('strict Ed25519').bytes();
  const valid = signBlob(alice.signingSeed, message);
  const sValue = littleEndian(valid.subarray(33));
  const unreduced = Buffer.from(valid);
  const sPlusL = sValue + GROUP_ORDER;
  Buffer.from(sPlusL.toString(16).padStart(64, '0'), 'hex').reverse().copy(unreduced, 33);
  const nonCanonicalR = Buffer.from(valid);
  Buffer.alloc(32, 0xff).copy(nonCanonicalR, 1);
  nonCanonicalR[32] = 0x7f;
  const identityPoint = fromHex(SMALL_ORDER[0]);
  // R is the identity and S = k·a, so the cofactorless equation holds; only the check of R refuses it.
  const smallOrderR = signWith(secretScalar(alice.signingSeed), 0n, decodePoint(identityPoint), alice.signingPublicKey, message).blob;
  const smallOrderSignature = Buffer.concat([Buffer.from([1]), identityPoint, Buffer.alloc(32)]);

  // A point of order 8 added to R, or to the key, keeps the cofactored equation true and breaks the
  // cofactorless one, which is the one every implementation checks.
  const a = secretScalar(alice.signingSeed);
  const A = multiplyPoint(ED_BASE, a);
  assert(encodePoint(A).equals(alice.signingPublicKey), 'secret scalar');
  const torsion = decodePoint(fromHex(SMALL_ORDER[4]));
  assert(encodePoint(multiplyPoint(torsion, 8n)).equals(fromHex(SMALL_ORDER[0])), 'order 8');
  assert(!encodePoint(multiplyPoint(torsion, 4n)).equals(fromHex(SMALL_ORDER[0])), 'not order 4');
  const nonce = littleEndian(sha512(fixture('torsion-nonce', 32))) % GROUP_ORDER;
  const torsionR = signWith(a, nonce, addPoints(multiplyPoint(ED_BASE, nonce), torsion), alice.signingPublicKey, message).blob;
  const mixedKey = encodePoint(addPoints(A, torsion));
  let mixedMessage = message;
  let mixed = signWith(a, nonce, multiplyPoint(ED_BASE, nonce), mixedKey, mixedMessage);
  for (let i = 0; mixed.k % 8n === 0n; i += 1) {
    mixedMessage = Buffer.concat([message, Buffer.from([i])]);
    mixed = signWith(a, nonce, multiplyPoint(ED_BASE, nonce), mixedKey, mixedMessage);
  }
  // The other way round: 8 divides k mod L, so the small-order parts cancel out and the signature is
  // valid, but not the 512-bit hash k is reduced from. Only the reduction §2 names accepts it.
  let cancelledMessage = message;
  let cancelled = signWith(a, nonce, multiplyPoint(ED_BASE, nonce), mixedKey, cancelledMessage);
  const hashOf = ({ blob }, signed) => littleEndian(sha512(blob.subarray(1, 33), mixedKey, signed));
  for (let i = 0; cancelled.k % 8n !== 0n || hashOf(cancelled, cancelledMessage) % 8n === 0n; i += 1) {
    cancelledMessage = Buffer.concat([message, Buffer.from([i])]);
    cancelled = signWith(a, nonce, multiplyPoint(ED_BASE, nonce), mixedKey, cancelledMessage);
  }
  // The cofactored equation [8][S]B = [8]R + [8][k]A holds for both; only the cofactorless one fails.
  for (const [blob, key, signed] of [[torsionR, alice.signingPublicKey, message], [mixed.blob, mixedKey, mixedMessage]]) {
    const R = decodePoint(blob.subarray(1, 33));
    const S = littleEndian(blob.subarray(33));
    const k = littleEndian(sha512(blob.subarray(1, 33), key, signed)) % GROUP_ORDER;
    assert(encodePoint(multiplyPoint(multiplyPoint(ED_BASE, S), 8n)).equals(
      encodePoint(multiplyPoint(addPoints(R, multiplyPoint(decodePoint(key), k)), 8n))), 'cofactored equation');
  }
  const signedZeroX = fromHex('0100000000000000000000000000000000000000000000000000000000000080');
  const zeroXR = Buffer.from(valid);
  signedZeroX.copy(zeroXR, 1);

  // y = p + 1 is y = 1 written another way.
  const keyAboveP = scalarBytes(FIELD_PRIME + 1n);

  const cases = [
    { name: 'valid', publicKey: alice.signingPublicKey, signature: valid, message },
    { name: 'mixed-order-key-cancelled', publicKey: mixedKey, signature: cancelled.blob, message: cancelledMessage },
    { name: 's-not-reduced', publicKey: alice.signingPublicKey, signature: unreduced, message },
    { name: 'r-not-canonical', publicKey: alice.signingPublicKey, signature: nonCanonicalR, message },
    { name: 'small-order-key', publicKey: identityPoint, signature: smallOrderSignature, message },
    { name: 'unknown-format', publicKey: alice.signingPublicKey, signature: Buffer.concat([Buffer.from([2]), valid.subarray(1)]), message },
    { name: 'wrong-message', publicKey: alice.signingPublicKey, signature: valid, message: Buffer.concat([message, Buffer.from([0])]) },
    { name: 'r-with-torsion', publicKey: alice.signingPublicKey, signature: torsionR, message },
    { name: 'mixed-order-key', publicKey: mixedKey, signature: mixed.blob, message: mixedMessage },
    { name: 'key-zero-x-with-sign', publicKey: signedZeroX, signature: valid, message },
    { name: 'key-not-below-p', publicKey: keyAboveP, signature: valid, message },
    { name: 'signature-too-short', publicKey: alice.signingPublicKey, signature: valid.subarray(0, 64), message },
    { name: 'signature-too-long', publicKey: alice.signingPublicKey, signature: Buffer.concat([valid, Buffer.from([0])]), message },
    { name: 'r-of-small-order', publicKey: alice.signingPublicKey, signature: smallOrderR, message },
    { name: 'r-zero-x-with-sign', publicKey: alice.signingPublicKey, signature: zeroXR, message },
  ].map((c) => ({
    name: c.name,
    publicKey: hex(c.publicKey),
    message: hex(c.message),
    signature: hex(c.signature),
    reason: strictVerify(c.publicKey, c.message, c.signature),
  }));
  assert(cases.slice(0, 2).every((c) => c.reason === null) && cases.slice(2).every((c) => c.reason !== null), 'signature cases');

  return {
    description: 'Strict Ed25519 (PROTOCOL.md §2, §11). signature = 0x01 || R || S. `reason` null means valid; otherwise it must be refused for that reason. ' +
      '`r-with-torsion` and `mixed-order-key` pass the cofactored equation and fail the cofactorless one; `*-zero-x-with-sign` set the sign bit of a point whose x is 0. ' +
      '`mixed-order-key-cancelled` is valid, but only with k reduced mod L before the key is multiplied by it. ' +
      '`r-of-small-order` satisfies the equation and is refused before it is checked.',
    smallOrderPoints: SMALL_ORDER,
    cases,
  };
}

/**
 * X25519 public keys an identity may or may not register (PROTOCOL.md §5.1): every point of small
 * order, a key with its top bit set, and one not below p, are refused; a real key is not.
 */
export function encryptionKeyVectors() {
  const topBit = Buffer.from(alice.encryptionPublicKey);
  topBit[31] |= 0x80;
  const keys = [
    alice.encryptionPublicKey,
    ...X25519_SMALL_ORDER.map(fromHex),
    fromHex('edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f'),
    topBit,
  ];
  // Every small-order point gives the all-zero shared secret, which X25519 refuses.
  for (const point of X25519_SMALL_ORDER) {
    let refused = false;
    try {
      crypto.diffieHellman({ privateKey: x25519Private(fixture('x25519-check', 32)), publicKey: x25519Public(fromHex(point)) });
    } catch {
      refused = true;
    }
    assert(refused, `small order ${point}`);
  }
  const cases = keys.map((key) => ({ key: hex(key), reason: checkEncryptionKey(key) }));
  assert(cases[0].reason === null && cases.slice(1).every((c) => c.reason !== null), 'encryption key cases');
  return cases;
}
