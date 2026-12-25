import { CloakCryptoError } from '../CloakCryptoError.ts';
import { decryptBlob, encryptBlob } from '../primitives/blobs.ts';
import { concatBytes } from '../primitives/bytes.ts';
import { Canonical } from '../primitives/canonical.ts';
import { hkdf } from '../primitives/hkdf.ts';
import { LABELS } from '../primitives/labels.ts';
import { CRYPTO_SUITE, type PublicKeys } from './publicKeys.ts';
import { recoveryBundleKey } from './recoveryKey.ts';

/** Version byte of the bundle plaintext. */
const BUNDLE_VERSION = 1;

/** Size of a bundle plaintext without earlier encryption keys. */
const BUNDLE_BASE_BYTES = 97;

/**
 * A user's private keys at one key version: what both bundles hold (`PROTOCOL.md` §5.4).
 * Only an unlocked session has them.
 */
export interface IdentitySecrets {
  /** X25519 private key of this version. */
  readonly encryptionPrivateKey: Uint8Array;
  /** Ed25519 seed of this version's signing key. */
  readonly signingSeed: Uint8Array;
  /** 32 random bytes that protect the device's local state (§15). */
  readonly localStateKey: Uint8Array;
  /** X25519 private keys of earlier versions, newest first: index 0 is version n − 1. */
  readonly earlierEncryptionKeys: readonly Uint8Array[];
}

/**
 * Overwrites every private key of {@link IdentitySecrets} with zeros, once nothing will use them
 * again. JavaScript keeps no promise that no other copy exists, so this shortens how long keys
 * stay in memory rather than guaranteeing they are gone.
 *
 * @param secrets Secrets to wipe; unusable afterwards.
 */
export function wipeIdentitySecrets(secrets: IdentitySecrets): void {
  secrets.encryptionPrivateKey.fill(0);
  secrets.signingSeed.fill(0);
  secrets.localStateKey.fill(0);
  for (const key of secrets.earlierEncryptionKeys) key.fill(0);
}

/**
 * Picks the X25519 private key that opens an envelope sealed to a given key version.
 *
 * @param secrets Private keys of the current version.
 * @param currentVersion Current key version.
 * @param userKeyVersion Key version the envelope was sealed to.
 * @returns The private key, or `undefined` when the bundle no longer carries it.
 */
export function encryptionKeyFor(
  secrets: IdentitySecrets,
  currentVersion: number,
  userKeyVersion: number,
): Uint8Array | undefined {
  if (userKeyVersion === currentVersion) return secrets.encryptionPrivateKey;
  if (userKeyVersion > currentVersion || userKeyVersion < 1) return undefined;
  return secrets.earlierEncryptionKeys[currentVersion - userKeyVersion - 1];
}

/**
 * Encrypts the private keys under the master key (`PROTOCOL.md` §5.4).
 *
 * @param masterKey 32-byte master key.
 * @param keys The key version's public keys, which name the owner and version.
 * @param secrets Keys to protect.
 * @param nonce Fixed nonce for tests; random by default.
 * @returns The private key bundle.
 */
export function sealPrivateKeyBundle(
  masterKey: Uint8Array,
  keys: Pick<PublicKeys, 'userId' | 'keyVersion'>,
  secrets: IdentitySecrets,
  nonce?: Uint8Array,
): Uint8Array {
  const ad = bundleAd(LABELS.privateKeyBundle, keys.userId, keys.keyVersion);
  return sealBundle(privateKeyBundleKey(masterKey), ad, secrets, nonce);
}

/**
 * Opens the private key bundle; a wrong password or secret key fails here and nowhere else.
 *
 * @param masterKey 32-byte master key.
 * @param keys Owner and key version the server says the bundle holds.
 * @param bundle Private key bundle.
 * @returns The private keys.
 * @throws {CloakCryptoError} `decryption_failed` for a wrong password, secret key or version;
 *   `invalid_format` for a malformed plaintext.
 */
export function openPrivateKeyBundle(
  masterKey: Uint8Array,
  keys: Pick<PublicKeys, 'userId' | 'keyVersion'>,
  bundle: Uint8Array,
): IdentitySecrets {
  const ad = bundleAd(LABELS.privateKeyBundle, keys.userId, keys.keyVersion);
  return openBundle(privateKeyBundleKey(masterKey), ad, bundle);
}

/**
 * Encrypts the private keys under the recovery key (`PROTOCOL.md` §5.5).
 *
 * @param recoveryKey 32-byte recovery key of the same version.
 * @param keys Owner and key version.
 * @param secrets Keys to protect.
 * @param nonce Fixed nonce for tests; random by default.
 * @returns The recovery key bundle.
 */
export function sealRecoveryKeyBundle(
  recoveryKey: Uint8Array,
  keys: Pick<PublicKeys, 'userId' | 'keyVersion'>,
  secrets: IdentitySecrets,
  nonce?: Uint8Array,
): Uint8Array {
  const ad = bundleAd(LABELS.recoveryKeyBundle, keys.userId, keys.keyVersion);
  return sealBundle(recoveryBundleKey(recoveryKey, keys.userId), ad, secrets, nonce);
}

/**
 * Opens the recovery key bundle, for recovery or key replacement.
 *
 * @param recoveryKey 32-byte recovery key.
 * @param keys Owner and key version.
 * @param bundle Recovery key bundle.
 * @returns The private keys.
 * @throws {CloakCryptoError} `decryption_failed` for a wrong recovery key or version.
 */
export function openRecoveryKeyBundle(
  recoveryKey: Uint8Array,
  keys: Pick<PublicKeys, 'userId' | 'keyVersion'>,
  bundle: Uint8Array,
): IdentitySecrets {
  const ad = bundleAd(LABELS.recoveryKeyBundle, keys.userId, keys.keyVersion);
  return openBundle(recoveryBundleKey(recoveryKey, keys.userId), ad, bundle);
}

/**
 * Builds a bundle's associated data (`PROTOCOL.md` §5.4, §5.5).
 *
 * @param label Which bundle.
 * @param userId Owner.
 * @param keyVersion Key version the bundle holds.
 * @returns Canonical associated data.
 */
export function bundleAd(
  label: typeof LABELS.privateKeyBundle | typeof LABELS.recoveryKeyBundle,
  userId: string,
  keyVersion: number,
): Uint8Array {
  return Canonical.of(label).uuid(userId).u8(CRYPTO_SUITE).u32(keyVersion).build();
}

/**
 * Key of the private key bundle.
 *
 * @param masterKey 32-byte master key.
 * @returns `HKDF(masterKey, salt = empty, "cloak/v1/private-key-bundle")`.
 */
function privateKeyBundleKey(masterKey: Uint8Array): Uint8Array {
  return hkdf(masterKey, new Uint8Array(0), LABELS.privateKeyBundle);
}

/** Encrypts secrets under a bundle key, which it overwrites together with the plaintext. */
function sealBundle(
  bundleKey: Uint8Array,
  ad: Uint8Array,
  secrets: IdentitySecrets,
  nonce: Uint8Array | undefined,
): Uint8Array {
  let plaintext: Uint8Array | undefined;
  try {
    plaintext = bundlePlaintext(secrets);
    return encryptBlob(bundleKey, ad, plaintext, nonce);
  } finally {
    bundleKey.fill(0);
    plaintext?.fill(0);
  }
}

/** Opens a bundle with its key, which it overwrites together with the plaintext. */
function openBundle(bundleKey: Uint8Array, ad: Uint8Array, bundle: Uint8Array): IdentitySecrets {
  let plaintext: Uint8Array | undefined;
  try {
    plaintext = decryptBlob(bundleKey, ad, bundle);
    return secretsFromPlaintext(plaintext);
  } finally {
    bundleKey.fill(0);
    plaintext?.fill(0);
  }
}

/** Bundle plaintext (`PROTOCOL.md` §5.4). */
function bundlePlaintext(secrets: IdentitySecrets): Uint8Array {
  return concatBytes(
    Uint8Array.of(BUNDLE_VERSION),
    requireKey32(secrets.encryptionPrivateKey),
    requireKey32(secrets.signingSeed),
    requireKey32(secrets.localStateKey),
    ...secrets.earlierEncryptionKeys.map(requireKey32),
  );
}

/** Parses a bundle plaintext. */
function secretsFromPlaintext(plaintext: Uint8Array): IdentitySecrets {
  if (
    plaintext.length < BUNDLE_BASE_BYTES ||
    (plaintext.length - BUNDLE_BASE_BYTES) % 32 !== 0 ||
    plaintext[0] !== BUNDLE_VERSION
  ) {
    throw new CloakCryptoError('invalid_format', 'Unsupported key bundle');
  }
  return {
    encryptionPrivateKey: plaintext.slice(1, 33),
    signingSeed: plaintext.slice(33, 65),
    localStateKey: plaintext.slice(65, 97),
    earlierEncryptionKeys: Array.from(
      { length: (plaintext.length - BUNDLE_BASE_BYTES) / 32 },
      (_, index) =>
        plaintext.slice(BUNDLE_BASE_BYTES + index * 32, BUNDLE_BASE_BYTES + (index + 1) * 32),
    ),
  };
}

/** Fails unless a value is 32 bytes; returns it. */
function requireKey32(key: Uint8Array): Uint8Array {
  if (key.length !== 32) throw new CloakCryptoError('invalid_format', 'Keys have 32 bytes');
  return key;
}
