import { ed25519, x25519 } from '@noble/curves/ed25519.js';

import { equalBytes, randomBytes } from '../primitives/bytes.ts';
import { signingPublicKey } from '../primitives/signatures.ts';
import {
  sealPrivateKeyBundle,
  sealRecoveryKeyBundle,
  wipeIdentitySecrets,
  type IdentitySecrets,
} from './keyBundles.ts';
import { signKeyStatement, type KeyStatement } from './keyStatements.ts';
import {
  DEFAULT_KDF_COST,
  deriveMasterKey,
  type KdfParams,
  type PasswordHasher,
} from './masterKey.ts';
import { CRYPTO_SUITE, type PublicKeys } from './publicKeys.ts';
import { deriveRecoverySigningKey } from './recoveryKey.ts';

/** Everything a client creates for a new key version. Only public parts and bundles leave the device. */
export interface NewKeyVersion {
  /** The public keys of the version. */
  readonly keys: PublicKeys;
  /** The private keys. */
  readonly secrets: IdentitySecrets;
  /** The signed key statement. */
  readonly statement: KeyStatement;
  /** 16-byte secret key; shown once as a code and kept on devices. */
  readonly secretKey: Uint8Array;
  /** 32-byte recovery key; shown once as a code. */
  readonly recoveryKey: Uint8Array;
  /** KDF parameters with a fresh salt. */
  readonly kdf: KdfParams;
  /** Private keys under the master key. */
  readonly privateKeyBundle: Uint8Array;
  /** Private keys under the recovery key. */
  readonly recoveryKeyBundle: Uint8Array;
}

/**
 * Builds the public keys of a key version from its private keys and recovery key.
 *
 * @param userId Owner.
 * @param keyVersion Key version.
 * @param secrets Private keys of the version.
 * @param recoveryKey Recovery key of the version.
 * @returns The public keys.
 */
export function publicKeysOf(
  userId: string,
  keyVersion: number,
  secrets: Pick<IdentitySecrets, 'encryptionPrivateKey' | 'signingSeed'>,
  recoveryKey: Uint8Array,
): PublicKeys {
  const recovery = deriveRecoverySigningKey(recoveryKey, userId);
  recovery.seed.fill(0);
  return {
    userId,
    keyVersion,
    cryptoSuite: CRYPTO_SUITE,
    encryptionPublicKey: x25519.getPublicKey(secrets.encryptionPrivateKey),
    signingPublicKey: signingPublicKey(secrets.signingSeed),
    recoverySigningPublicKey: recovery.publicKey,
  };
}

/**
 * Whether opened private keys are the ones public keys describe (`PROTOCOL.md` §12.2).
 *
 * @param secrets Private keys of an opened bundle.
 * @param keys Public keys, as a server states them.
 * @returns Whether both key pairs match.
 */
export function holdsKeys(
  secrets: Pick<IdentitySecrets, 'encryptionPrivateKey' | 'signingSeed'>,
  keys: Pick<PublicKeys, 'encryptionPublicKey' | 'signingPublicKey'>,
): boolean {
  return (
    equalBytes(x25519.getPublicKey(secrets.encryptionPrivateKey), keys.encryptionPublicKey) &&
    equalBytes(signingPublicKey(secrets.signingSeed), keys.signingPublicKey)
  );
}

/**
 * Creates key version 1 of a new identity (`PROTOCOL.md` §12.1).
 *
 * @param userId Host user registering.
 * @param password Chosen master password.
 * @param passwordHasher Where Argon2id runs; the calling thread by default.
 * @returns The identity; show the secret key and recovery key codes once.
 */
export async function createIdentity(
  userId: string,
  password: string,
  passwordHasher?: PasswordHasher,
): Promise<NewKeyVersion> {
  return newKeyVersion({
    userId,
    password,
    passwordHasher,
    keyVersion: 1,
    earlierEncryptionKeys: [],
  });
}

/** Inputs of {@link replaceIdentityKeys}. */
export interface ReplaceIdentityKeysOptions {
  /** The current key version. */
  readonly current: PublicKeys;
  /** Its private keys, opened with the recovery key. */
  readonly currentSecrets: IdentitySecrets;
  /** Its recovery key, which signs the new version. */
  readonly currentRecoveryKey: Uint8Array;
  /** New master password. */
  readonly password: string;
  /** Where Argon2id runs; the calling thread by default. */
  readonly passwordHasher?: PasswordHasher | undefined;
}

/**
 * Creates the next key version after a suspected leak (`PROTOCOL.md` §5.6): new key pairs, a new
 * recovery key, a new `localStateKey`, a new secret key and salt, and a statement signed by the new
 * signing key and the current recovery signing key.
 *
 * @param options Current version, its secrets and recovery key, and the new password.
 * @returns The new key version; it shares no bytes with the current secrets, which may be wiped.
 */
export async function replaceIdentityKeys(
  options: ReplaceIdentityKeysOptions,
): Promise<NewKeyVersion> {
  const { current, currentSecrets, currentRecoveryKey, password } = options;
  const recoverySigningSeed = deriveRecoverySigningKey(currentRecoveryKey, current.userId).seed;
  try {
    return await newKeyVersion({
      userId: current.userId,
      password,
      passwordHasher: options.passwordHasher,
      keyVersion: current.keyVersion + 1,
      earlierEncryptionKeys: [
        currentSecrets.encryptionPrivateKey,
        ...currentSecrets.earlierEncryptionKeys,
      ].map((key) => key.slice()),
      previous: { keys: current, recoverySigningSeed },
    });
  } finally {
    recoverySigningSeed.fill(0);
  }
}

/** Inputs of {@link newKeyVersion}. */
interface NewKeyVersionOptions {
  /** Owner. */
  readonly userId: string;
  /** Master password for the new bundle. */
  readonly password: string;
  /** Where Argon2id runs; the calling thread when absent. */
  readonly passwordHasher: PasswordHasher | undefined;
  /** Version to create. */
  readonly keyVersion: number;
  /** Earlier X25519 private keys, newest first. */
  readonly earlierEncryptionKeys: readonly Uint8Array[];
  /** The version followed, with its recovery signing seed; absent for version 1. */
  readonly previous?: { readonly keys: PublicKeys; readonly recoverySigningSeed: Uint8Array };
}

/** Generates a key version with fresh secrets, bundles and its statement; wipes them if it fails. */
async function newKeyVersion(options: NewKeyVersionOptions): Promise<NewKeyVersion> {
  const secrets: IdentitySecrets = {
    encryptionPrivateKey: x25519.utils.randomSecretKey(),
    signingSeed: ed25519.utils.randomSecretKey(),
    localStateKey: randomBytes(32),
    earlierEncryptionKeys: options.earlierEncryptionKeys,
  };
  const secretKey = randomBytes(16);
  const recoveryKey = randomBytes(32);
  try {
    return await sealKeyVersion(options, secrets, secretKey, recoveryKey);
  } catch (error: unknown) {
    wipeIdentitySecrets(secrets);
    secretKey.fill(0);
    recoveryKey.fill(0);
    throw error;
  }
}

/** Derives the public parts of a key version from its fresh secrets and seals its bundles. */
async function sealKeyVersion(
  { userId, password, passwordHasher, keyVersion, previous }: NewKeyVersionOptions,
  secrets: IdentitySecrets,
  secretKey: Uint8Array,
  recoveryKey: Uint8Array,
): Promise<NewKeyVersion> {
  const kdf: KdfParams = { salt: randomBytes(16), ...DEFAULT_KDF_COST, parallelism: 1 };
  const keys = publicKeysOf(userId, keyVersion, secrets, recoveryKey);
  const masterKey = await deriveMasterKey({ password, secretKey, userId, kdf, passwordHasher });
  let privateKeyBundle: Uint8Array;
  try {
    privateKeyBundle = sealPrivateKeyBundle(masterKey, keys, secrets);
  } finally {
    masterKey.fill(0);
  }
  return {
    keys,
    secrets,
    statement: signKeyStatement(keys, secrets.signingSeed, previous),
    secretKey,
    recoveryKey,
    kdf,
    privateKeyBundle,
    recoveryKeyBundle: sealRecoveryKeyBundle(recoveryKey, keys, secrets),
  };
}
