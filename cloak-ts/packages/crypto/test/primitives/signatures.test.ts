import { describe, expect, it } from 'vitest';

import { checkSignature, sign } from '../../src/index.ts';
import { checkEncryptionKey } from '../../src/primitives/hpke.ts';
import { checkSigningKey } from '../../src/primitives/signatures.ts';
import { identityNamed } from '../support/fixtures.ts';
import {
  fromHex,
  hex,
  named,
  objects,
  reasonOf,
  text,
  texts,
  vectors,
} from '../support/vectors.ts';

const SIGNATURES = vectors('signatures.json');
const CASES = objects(SIGNATURES, 'cases');
const alice = identityNamed('alice-v1');

describe('strict Ed25519', () => {
  it.each(CASES.map((vector) => [text(vector, 'name'), vector] as const))(
    'gives the vector verdict for %s',
    (_, vector) => {
      expect(
        checkSignature(hex(vector, 'publicKey'), hex(vector, 'message'), hex(vector, 'signature')),
      ).toBe(reasonOf(vector));
    },
  );

  it('signs deterministically', () => {
    const valid = named(CASES, 'valid');
    expect(sign(alice.signingSeed, hex(valid, 'message'))).toEqual(hex(valid, 'signature'));
  });

  it('refuses every point of small order as a key', () => {
    for (const point of texts(SIGNATURES, 'smallOrderPoints'))
      expect(checkSigningKey(fromHex(point))).toBe('small_order_key');
    expect(checkSigningKey(alice.keys.signingPublicKey)).toBeUndefined();
  });

  it('refuses a malformed signature, after a bad key', () => {
    const message = new Uint8Array(1);
    for (const signature of [new Uint8Array(0), new Uint8Array(64), new Uint8Array(65)]) {
      expect(checkSignature(alice.keys.signingPublicKey, message, signature)).toBe('bad_signature');
      expect(checkSignature(new Uint8Array(32), message, signature)).toBe('small_order_key');
      expect(checkSignature(new Uint8Array(31), message, signature)).toBe('non_canonical_key');
    }
  });
});

describe('encryption keys', () => {
  it.each(
    objects(vectors('identity.json'), 'encryptionKeys').map(
      (vector) => [text(vector, 'key'), vector] as const,
    ),
  )('are checked: %s', (_, vector) => {
    expect(checkEncryptionKey(hex(vector, 'key'))).toBe(reasonOf(vector));
  });
});
