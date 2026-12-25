import { describe, expect, it } from 'vitest';

import {
  isCommittedKey,
  keyCommitment,
  openEnvelope,
  sealEnvelope,
  unwrapPreviousKey,
  wrapPreviousKey,
} from '../../src/index.ts';
import { contentKey, wrapKey } from '../../src/vault/vaultKeys.ts';
import { errorCode, identityNamed } from '../support/fixtures.ts';
import { hex, named, num, objects, text, toHex, vectors } from '../support/vectors.ts';

const KEYS = objects(vectors('kdf.json'), 'vaultKeys');
const WRAPS = objects(vectors('aead.json'), 'cases');

/** The vector vault key of a vault at a version. */
function vaultKey(vaultId: string, keyVersion: number): Uint8Array {
  const found = KEYS.find(
    (json) => text(json, 'vaultId') === vaultId && num(json, 'keyVersion') === keyVersion,
  );
  if (found === undefined) throw new Error('vault key');
  return hex(found, 'vaultKey');
}

describe('vault keys', () => {
  it('derive their content key, wrapping key and commitment', () => {
    for (const vector of KEYS) {
      const vaultId = text(vector, 'vaultId');
      const key = hex(vector, 'vaultKey');
      const version = num(vector, 'keyVersion');
      const committed = hex(vector, 'keyCommitment');
      expect(toHex(contentKey(key, vaultId))).toBe(text(vector, 'contentKey'));
      expect(toHex(wrapKey(key, vaultId))).toBe(text(vector, 'wrapKey'));
      expect(keyCommitment(key, vaultId, version)).toEqual(committed);
      expect(isCommittedKey(key, vaultId, version, committed)).toBe(true);
      expect(isCommittedKey(key, vaultId, version + 1, committed)).toBe(false);
      expect(isCommittedKey(new Uint8Array(32), vaultId, version, committed)).toBe(false);
    }
  });

  it('are never committed under a version a u32 cannot hold', () => {
    const key = new Uint8Array(32);
    const vaultId = text(KEYS[0] ?? {}, 'vaultId');
    expect(() => keyCommitment(key, vaultId, 2 ** 32 + 1)).toThrow(RangeError);
    expect(() => keyCommitment(key, vaultId, -1)).toThrow(RangeError);
  });

  it.each([
    ['previous-wrapped-key', 2, 1],
    ['previous-wrapped-key-over-a-spoiled-version', 3, 1],
  ] as const)('wrap an earlier key as in %s', (name, keyVersion, previousVersion) => {
    const vector = named(WRAPS, name);
    const vaultId = '0192f5a3-0000-7aaa-8bbb-0123456789cd';
    const link = { vaultId, keyVersion, previousVersion };
    const key = vaultKey(vaultId, keyVersion);
    const previous = vaultKey(vaultId, previousVersion);
    const blob = hex(vector, 'blob');
    expect(wrapPreviousKey(key, link, previous, hex(vector, 'nonce'))).toEqual(blob);
    expect(unwrapPreviousKey(key, link, blob)).toEqual(previous);
    const other = { ...link, keyVersion: 4 };
    expect(errorCode(() => unwrapPreviousKey(key, other, blob))).toBe('decryption_failed');
    for (const wrong of [0, keyVersion])
      expect(
        errorCode(() => wrapPreviousKey(key, { ...link, previousVersion: wrong }, previous)),
      ).toBe('invalid_format');
  });
});

describe('envelopes', () => {
  it.each(
    objects(vectors('hpke.json'), 'cases').map((vector) => [text(vector, 'name'), vector] as const),
  )('seal the vault key of %s to its recipient alone', async (_, vector) => {
    const recipient = identityNamed(text(vector, 'recipient'));
    const vaultId = text(vector, 'vaultId');
    const version = num(vector, 'vaultKeyVersion');
    const to = { userId: recipient.keys.userId, userKeyVersion: recipient.keys.keyVersion };
    const envelope = await sealEnvelope(
      recipient.keys.encryptionPublicKey,
      vaultId,
      version,
      to,
      hex(vector, 'plaintext'),
      hex(vector, 'ikmE'),
    );
    expect(toHex(envelope)).toBe(text(vector, 'blob'));
    const open = (as: typeof to): Promise<Uint8Array> =>
      openEnvelope(recipient.encryptionPrivateKey, vaultId, version, as, envelope);
    expect(toHex(await open(to))).toBe(text(vector, 'plaintext'));
    await expect(open({ ...to, userKeyVersion: 9 })).rejects.toMatchObject({
      code: 'decryption_failed',
    });
  });
});
