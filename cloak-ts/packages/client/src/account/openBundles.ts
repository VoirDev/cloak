import {
  deriveMasterKey,
  fingerprint,
  holdsKeys,
  isCloakCryptoError,
  openPrivateKeyBundle,
  openRecoveryKeyBundle,
  publicKeysOf,
  requireKdfParams,
  sameKeys,
  wipeIdentitySecrets,
  type IdentitySecrets,
  type PasswordHasher,
} from '@voirdev/cloak-crypto';

import type { Identity } from '../api/shapes.ts';
import { CloakKeyChangedError } from '../errors/CloakKeyChangedError.ts';
import { CloakUnlockError, type CloakUnlockErrorReason } from '../errors/CloakUnlockError.ts';

/** What opens the private key bundle. */
export interface UnlockSecrets {
  /** The password. */
  readonly password: string;
  /** The secret key; the caller overwrites it. */
  readonly secretKey: Uint8Array;
  /** Where Argon2id runs. */
  readonly passwordHasher?: PasswordHasher | undefined;
}

/**
 * Opens the private keys with the password and the secret key (`PROTOCOL.md` §12.2).
 *
 * @param identity What the server served.
 * @param unlock The password and the secret key.
 * @returns The private keys, which the served public keys describe.
 * @throws {CloakUnlockError} `wrong_credentials` when they open nothing.
 * @throws {CloakKeyChangedError} when the server passes other public keys off as the user's.
 * @throws {CloakCryptoError} `invalid_kdf` for KDF parameters outside the protocol's bounds.
 */
export async function openWithPassword(
  identity: Identity,
  unlock: UnlockSecrets,
): Promise<IdentitySecrets> {
  const { keys, kdf } = identity;
  requireKdfParams(kdf);
  const masterKey = await deriveMasterKey({ ...unlock, userId: keys.userId, kdf });
  let secrets: IdentitySecrets;
  try {
    secrets = opening('wrong_credentials', () =>
      openPrivateKeyBundle(masterKey, keys, identity.privateKeyBundle),
    );
  } finally {
    masterKey.fill(0);
  }
  return requireOwn(identity, secrets, holdsKeys(secrets, keys));
}

/**
 * Opens the private keys with the recovery key (`PROTOCOL.md` §5.5).
 *
 * @param identity What the server served.
 * @param recoveryKey The recovery key; the caller overwrites it.
 * @returns The private keys, which the served public keys describe, as they do what the recovery
 *   key derives.
 * @throws {CloakUnlockError} `wrong_recovery_key` when it opens nothing.
 * @throws {CloakKeyChangedError} when the server passes other public keys off as the user's.
 */
export function openWithRecoveryKey(identity: Identity, recoveryKey: Uint8Array): IdentitySecrets {
  const { keys } = identity;
  const secrets = opening('wrong_recovery_key', () =>
    openRecoveryKeyBundle(recoveryKey, keys, identity.recoveryKeyBundle),
  );
  const own = publicKeysOf(keys.userId, keys.keyVersion, secrets, recoveryKey);
  return requireOwn(identity, secrets, sameKeys(own, keys));
}

/** The opened keys, unless the served public keys are not theirs: then they are wiped. */
function requireOwn(
  identity: Identity,
  secrets: IdentitySecrets,
  matches: boolean,
): IdentitySecrets {
  if (matches) return secrets;
  wipeIdentitySecrets(secrets);
  throw new CloakKeyChangedError(identity.hostUserId, {
    served: fingerprint(identity.keys),
    confirmed: false,
  });
}

/** Opens a bundle; a failed tag means a wrong secret, anything else stays what it is. */
function opening(reason: CloakUnlockErrorReason, open: () => IdentitySecrets): IdentitySecrets {
  try {
    return open();
  } catch (error: unknown) {
    if (isCloakCryptoError(error) && error.code === 'decryption_failed')
      throw new CloakUnlockError(reason, { cause: error });
    throw error;
  }
}
