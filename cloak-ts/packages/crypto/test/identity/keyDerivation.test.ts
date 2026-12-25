import { describe, expect, it } from 'vitest';

import {
  deriveLocalRecordKey,
  deriveMasterKey,
  derivePasswordKey,
  deriveRecoverySigningKey,
  openLocalRecord,
  requireKdfParams,
  sealLocalRecord,
} from '../../src/index.ts';
import { recoveryBundleKey } from '../../src/identity/recoveryKey.ts';
import { errorCode, identityNamed } from '../support/fixtures.ts';
import { child, hex, named, num, objects, text, toHex, vectors } from '../support/vectors.ts';

const KDF = vectors('kdf.json');

describe('the master key', () => {
  const vector = child(KDF, 'masterKey');
  const kdf = child(vector, 'kdf');
  const options = {
    password: text(vector, 'password'),
    secretKey: hex(vector, 'secretKey'),
    userId: text(vector, 'userId'),
    kdf: {
      salt: hex(kdf, 'salt'),
      memoryKib: num(kdf, 'memoryKib'),
      iterations: num(kdf, 'iterations'),
      parallelism: num(kdf, 'parallelism'),
    },
  };

  it('derives from the password and the secret key, wherever Argon2id runs', async () => {
    const asked: string[] = [];
    const masterKey = await deriveMasterKey({
      ...options,
      passwordHasher: async (password, params) => {
        asked.push(password);
        const passwordKey = await derivePasswordKey(password, params);
        expect(toHex(passwordKey)).toBe(text(vector, 'passwordKey'));
        return passwordKey;
      },
    });
    expect(asked).toEqual([options.password]);
    expect(toHex(masterKey)).toBe(text(vector, 'masterKey'));
    expect(await deriveMasterKey(options)).toEqual(masterKey);
  });

  it('refuses a password key of the wrong size', async () => {
    const passwordHasher = () => Promise.resolve(new Uint8Array(16));
    await expect(deriveMasterKey({ ...options, passwordHasher })).rejects.toMatchObject({
      code: 'invalid_format',
    });
  });

  it('refuses a password with a lone surrogate before anything hashes it', async () => {
    const password = 'x\uD800';
    const passwordHasher = () => Promise.reject(new Error('hashed'));
    const refused = { code: 'invalid_format' };
    await expect(deriveMasterKey({ ...options, password, passwordHasher })).rejects.toMatchObject(
      refused,
    );
    await expect(derivePasswordKey(password, options.kdf)).rejects.toMatchObject(refused);
  });

  it('refuses a password that is empty or no Unicode, wherever it is hashed', async () => {
    const kdf = { salt: new Uint8Array(16), memoryKib: 65_536, iterations: 2, parallelism: 1 };
    const secretKey = new Uint8Array(16);
    const passwordHasher = () => Promise.resolve(new Uint8Array(32));
    const refused = { code: 'invalid_format' };
    for (const password of ['', '\ud800']) {
      await expect(derivePasswordKey(password, kdf)).rejects.toMatchObject(refused);
      await expect(
        deriveMasterKey({
          password,
          secretKey,
          userId: '0192f5a4-7c3e-5b1a-9d2e-5f6a7b8c9d0e',
          kdf,
          passwordHasher,
        }),
      ).rejects.toMatchObject(refused);
    }
  });

  it('accepts parameters within the bounds and refuses the others', () => {
    const limits = child(KDF, 'kdfLimits');
    const check = (json: ReturnType<typeof child>) =>
      errorCode(() => {
        requireKdfParams({
          salt: hex(json, 'salt'),
          memoryKib: num(json, 'memoryKib'),
          iterations: num(json, 'iterations'),
          parallelism: num(json, 'parallelism'),
        });
      });
    for (const accepted of objects(limits, 'accept')) expect(check(accepted)).toBeUndefined();
    for (const refused of objects(limits, 'refuse')) expect(check(refused)).toBe('invalid_kdf');
  });
});

describe('the recovery key', () => {
  it('derives its bundle key and its signing key', () => {
    for (const vector of objects(KDF, 'recoveryKeys')) {
      const userId = text(vector, 'userId');
      const recoveryKey = hex(vector, 'recoveryKey');
      expect(toHex(recoveryBundleKey(recoveryKey, userId))).toBe(
        text(vector, 'recoveryKeyBundleKey'),
      );
      const recovery = deriveRecoverySigningKey(recoveryKey, userId);
      expect(toHex(recovery.seed)).toBe(text(vector, 'recoverySigningSeed'));
      expect(toHex(recovery.publicKey)).toBe(text(vector, 'recoverySigningPublicKey'));
    }
  });

  it('has its size', () => {
    const { userId } = identityNamed('alice-v1').keys;
    const short = new Uint8Array(15);
    expect(errorCode(() => deriveRecoverySigningKey(short, userId))).toBe('invalid_format');
  });
});

describe('local records', () => {
  it('derive their key from the local state key', () => {
    for (const vector of objects(KDF, 'localState')) {
      const key = deriveLocalRecordKey(hex(vector, 'localStateKey'), text(vector, 'userId'));
      expect(toHex(key)).toBe(text(vector, 'recordKey'));
    }
  });

  it('open under their own name only', () => {
    const vector = named(objects(vectors('aead.json'), 'cases'), 'local-record');
    const key = hex(vector, 'key');
    const blob = hex(vector, 'blob');
    const name = `cloak/v1/${identityNamed('alice-v1').keys.userId}/pins`;
    expect(sealLocalRecord(key, name, hex(vector, 'plaintext'), hex(vector, 'nonce'))).toEqual(
      blob,
    );
    expect(openLocalRecord(key, name, blob)).toEqual(hex(vector, 'plaintext'));
    expect(errorCode(() => openLocalRecord(key, `${name}x`, blob))).toBe('decryption_failed');
  });
});
