import { describe, expect, it } from 'vitest';

import { isCloakCryptoError } from '../../src/index.ts';
import { openBlob, sealBlob } from '../../src/primitives/hpke.ts';
import { hex, objects, reasonOf, text, vectors } from '../support/vectors.ts';

const HPKE = vectors('hpke.json');

describe('HPKE', () => {
  it.each(objects(HPKE, 'cases').map((vector) => [text(vector, 'name'), vector] as const))(
    'seals %s with the vector ephemeral key and opens it',
    async (_, vector) => {
      const [info, aad, plaintext] = [
        hex(vector, 'info'),
        hex(vector, 'aad'),
        hex(vector, 'plaintext'),
      ];
      const sealed = await sealBlob(hex(vector, 'pkR'), info, aad, plaintext, hex(vector, 'ikmE'));
      expect(sealed).toEqual(hex(vector, 'blob'));
      expect(await openBlob(hex(vector, 'skR'), info, aad, sealed)).toEqual(plaintext);
    },
  );

  it.each(objects(HPKE, 'negatives').map((vector) => [text(vector, 'name'), vector] as const))(
    'refuses %s',
    async (_, vector) => {
      await expect(
        openBlob(hex(vector, 'skR'), hex(vector, 'info'), hex(vector, 'aad'), hex(vector, 'blob')),
      ).rejects.toMatchObject({ code: reasonOf(vector) });
    },
  );

  it('seals nothing to a key no one can hold', async () => {
    for (const vector of objects(vectors('identity.json'), 'encryptionKeys')) {
      if (reasonOf(vector) === undefined) continue;
      const byte = new Uint8Array(1);
      await expect(sealBlob(hex(vector, 'key'), byte, byte, byte)).rejects.toSatisfy(
        isCloakCryptoError,
      );
    }
  });
});
