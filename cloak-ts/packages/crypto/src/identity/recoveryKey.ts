import { CloakCryptoError } from '../CloakCryptoError.ts';
import { uuidBytes } from '../primitives/bytes.ts';
import { hkdf } from '../primitives/hkdf.ts';
import { LABELS } from '../primitives/labels.ts';
import { signingPublicKey } from '../primitives/signatures.ts';

/** The Ed25519 key pair derived from a recovery key. */
export interface RecoverySigningKey {
  /** The 32-byte seed. */
  readonly seed: Uint8Array;
  /** The 32-byte public key. */
  readonly publicKey: Uint8Array;
}

/**
 * Key of the recovery key bundle.
 *
 * @param recoveryKey 32-byte recovery key.
 * @param userId Owner.
 * @returns `HKDF(recoveryKey, salt = userId, "cloak/v1/recovery-key-bundle")`.
 */
export function recoveryBundleKey(recoveryKey: Uint8Array, userId: string): Uint8Array {
  return hkdf(requireRecoveryKey(recoveryKey), uuidBytes(userId), LABELS.recoveryKeyBundle);
}

/**
 * Derives the recovery signing key, which signs the next key version, a transfer of ownership and the
 * deletion of the account (`PROTOCOL.md` §5.5). Compare its public key with the current key version's
 * before using it, and wipe the seed once the action has ended.
 *
 * @param recoveryKey 32-byte recovery key.
 * @param userId Owner.
 * @returns The signing key.
 */
export function deriveRecoverySigningKey(
  recoveryKey: Uint8Array,
  userId: string,
): RecoverySigningKey {
  const seed = hkdf(requireRecoveryKey(recoveryKey), uuidBytes(userId), LABELS.recoverySign);
  return { seed, publicKey: signingPublicKey(seed) };
}

/** Fails unless a recovery key has 32 bytes; returns it. */
function requireRecoveryKey(recoveryKey: Uint8Array): Uint8Array {
  if (recoveryKey.length !== 32)
    throw new CloakCryptoError('invalid_format', 'Recovery keys have 32 bytes');
  return recoveryKey;
}
