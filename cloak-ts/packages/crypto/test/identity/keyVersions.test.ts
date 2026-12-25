import { describe, expect, it, vi } from 'vitest';

import {
  createIdentity,
  deriveMasterKey,
  encryptionKeyFor,
  fingerprint,
  holdsKeys,
  keysDigest,
  openPrivateKeyBundle,
  openRecoveryKeyBundle,
  publicKeysOf,
  replaceIdentityKeys,
  sealPrivateKeyBundle,
  verifyKeyStatement,
  wipeIdentitySecrets,
} from '../../src/index.ts';
import { sealRecoveryKeyBundle } from '../../src/identity/keyBundles.ts';
import { fingerprintMessage } from '../../src/identity/publicKeys.ts';
import { IDENTITIES, errorCode, identityNamed, toIdentity } from '../support/fixtures.ts';
import { child, hex, named, objects, text, toHex, vectors } from '../support/vectors.ts';

const KDF = vectors('kdf.json');
const BLOBS = objects(vectors('aead.json'), 'cases');

describe('key versions', () => {
  it.each(IDENTITIES.map((identity) => [identity.name, identity] as const))(
    'derive the public keys and digest of %s',
    (_, identity) => {
      const { userId, keyVersion } = identity.keys;
      const keys = publicKeysOf(userId, keyVersion, identity, identity.recoveryKey);
      expect(keys).toEqual(identity.keys);
      expect(toHex(keysDigest(keys))).toBe(identity.keysDigest);
    },
  );

  it('tell whether private keys are theirs', () => {
    const alice = identityNamed('alice-v1');
    const bob = identityNamed('bob-v1');
    expect(holdsKeys(alice, alice.keys)).toBe(true);
    expect(holdsKeys(bob, alice.keys)).toBe(false);
    const { encryptionPublicKey, signingPublicKey } = bob.keys;
    expect(holdsKeys(alice, { ...alice.keys, encryptionPublicKey })).toBe(false);
    expect(holdsKeys(alice, { ...alice.keys, signingPublicKey })).toBe(false);
  });

  it('have a fingerprint', () => {
    const vector = child(vectors('text.json'), 'fingerprint');
    const { keys } = toIdentity(child(vector, 'identity'));
    expect(toHex(fingerprintMessage(keys))).toBe(text(vector, 'message'));
    expect(toHex(keysDigest(keys))).toBe(text(vector, 'digest'));
    expect(fingerprint(keys)).toBe(text(vector, 'code'));
  });

  it('are created, unlocked, recovered and replaced', async () => {
    const userId = identityNamed('alice-v1').keys.userId;
    const first = await createIdentity(userId, 'first password');
    expect(first.keys.keyVersion).toBe(1);
    expect(verifyKeyStatement(first.statement)).toBe(true);
    const opened = openRecoveryKeyBundle(first.recoveryKey, first.keys, first.recoveryKeyBundle);
    expect(opened).toEqual(first.secrets);

    const second = await replaceIdentityKeys({
      current: first.keys,
      currentSecrets: opened,
      currentRecoveryKey: first.recoveryKey,
      password: 'second password',
    });
    expect(second.keys.keyVersion).toBe(2);
    expect(verifyKeyStatement(second.statement, first.keys)).toBe(true);
    const masterKey = await deriveMasterKey({
      password: 'second password',
      secretKey: second.secretKey,
      userId,
      kdf: second.kdf,
    });
    const secrets = openPrivateKeyBundle(masterKey, second.keys, second.privateKeyBundle);
    expect(secrets).toEqual(second.secrets);
    expect(encryptionKeyFor(secrets, 2, 1)).toEqual(first.secrets.encryptionPrivateKey);
    expect(encryptionKeyFor(secrets, 2, 2)).toEqual(second.secrets.encryptionPrivateKey);
    expect(encryptionKeyFor(secrets, 2, 3)).toBeUndefined();
    // Nothing of the old local state key goes with the new version.
    expect(secrets.localStateKey).not.toEqual(first.secrets.localStateKey);
    wipeIdentitySecrets(secrets);
    expect(secrets.signingSeed).toEqual(new Uint8Array(32));
  }, 30_000);

  it('leave no secret behind when they cannot be made', async () => {
    const drawn: Uint8Array[] = [];
    const original = crypto.getRandomValues.bind(crypto);
    const random = vi.spyOn(crypto, 'getRandomValues').mockImplementation((array) => {
      if (array instanceof Uint8Array) drawn.push(array);
      return original(array);
    });
    try {
      const failing = () => Promise.reject(new Error('no worker'));
      const { userId } = identityNamed('alice-v1').keys;
      await expect(createIdentity(userId, 'password', failing)).rejects.toThrow('no worker');
    } finally {
      random.mockRestore();
    }
    // Both private keys, the local state key, the secret key and the recovery key; not the public salt.
    const secrets = drawn.slice(0, 5);
    expect(secrets.map((secret) => secret.length)).toEqual([32, 32, 32, 16, 32]);
    for (const secret of secrets) expect(secret.every((byte) => byte === 0)).toBe(true);
  });
});

describe('key bundles', () => {
  const masterKey = hex(child(KDF, 'masterKey'), 'masterKey');
  const localStateKeys = objects(KDF, 'localState').map((json) => hex(json, 'localStateKey'));
  const secretsOf = (name: string, version: number, earlier: readonly Uint8Array[]) => ({
    encryptionPrivateKey: identityNamed(name).encryptionPrivateKey,
    signingSeed: identityNamed(name).signingSeed,
    localStateKey: localStateKeys[version - 1] ?? new Uint8Array(),
    earlierEncryptionKeys: earlier,
  });
  const v1 = identityNamed('alice-v1');
  const v2 = identityNamed('alice-v2');
  const secrets1 = secretsOf('alice-v1', 1, []);
  const secrets2 = secretsOf('alice-v2', 2, [v1.encryptionPrivateKey]);

  it('are sealed and opened as the vectors do', () => {
    const first = named(BLOBS, 'private-key-bundle-v1');
    const second = named(BLOBS, 'private-key-bundle-v2');
    const recovery = named(BLOBS, 'recovery-key-bundle-v1');
    expect(sealPrivateKeyBundle(masterKey, v1.keys, secrets1, hex(first, 'nonce'))).toEqual(
      hex(first, 'blob'),
    );
    expect(sealPrivateKeyBundle(masterKey, v2.keys, secrets2, hex(second, 'nonce'))).toEqual(
      hex(second, 'blob'),
    );
    expect(
      sealRecoveryKeyBundle(v1.recoveryKey, v1.keys, secrets1, hex(recovery, 'nonce')),
    ).toEqual(hex(recovery, 'blob'));
    expect(openPrivateKeyBundle(masterKey, v1.keys, hex(first, 'blob'))).toEqual(secrets1);
    expect(openPrivateKeyBundle(masterKey, v2.keys, hex(second, 'blob'))).toEqual(secrets2);
    expect(openRecoveryKeyBundle(v1.recoveryKey, v1.keys, hex(recovery, 'blob'))).toEqual(secrets1);
  });

  it('open for their own version only', () => {
    const second = hex(named(BLOBS, 'private-key-bundle-v2'), 'blob');
    expect(errorCode(() => openPrivateKeyBundle(masterKey, v1.keys, second))).toBe(
      'decryption_failed',
    );
  });
});
