import { describe, expect, it } from 'vitest';

import { decryptBlob, encryptBlob } from '../../src/primitives/blobs.ts';
import { pad, unpad } from '../../src/primitives/padding.ts';
import { errorCode } from '../support/fixtures.ts';
import { hex, objects, reasonOf, text, vectors } from '../support/vectors.ts';

const AEAD = vectors('aead.json');

describe('encrypted blobs', () => {
  it.each(objects(AEAD, 'cases').map((vector) => [text(vector, 'name'), vector] as const))(
    'encrypt and decrypt %s',
    (_, vector) => {
      const [key, ad, plaintext] = [
        hex(vector, 'key'),
        hex(vector, 'ad'),
        hex(vector, 'plaintext'),
      ];
      const blob = encryptBlob(key, ad, plaintext, hex(vector, 'nonce'));
      expect(blob).toEqual(hex(vector, 'blob'));
      expect(decryptBlob(key, ad, blob)).toEqual(plaintext);
    },
  );

  it.each(objects(AEAD, 'negatives').map((vector) => [text(vector, 'name'), vector] as const))(
    'refuse %s',
    (_, vector) => {
      const open = () => decryptBlob(hex(vector, 'key'), hex(vector, 'ad'), hex(vector, 'blob'));
      expect(errorCode(open)).toBe(reasonOf(vector));
    },
  );
});

describe('padding', () => {
  it('fills whole 256-byte blocks and comes off again', () => {
    for (const vector of objects(AEAD, 'padding')) {
      expect(pad(hex(vector, 'input'))).toEqual(hex(vector, 'padded'));
      expect(unpad(hex(vector, 'padded'))).toEqual(hex(vector, 'input'));
    }
  });

  it.each(
    objects(AEAD, 'paddingNegatives').map((vector) => [text(vector, 'name'), vector] as const),
  )('refuses %s', (_, vector) => {
    expect(errorCode(() => unpad(hex(vector, 'input')))).toBe(reasonOf(vector));
  });
});
