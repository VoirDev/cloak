import { CloakCryptoError } from '../CloakCryptoError.ts';
import { decryptBlob, encryptBlob } from '../primitives/blobs.ts';
import { equalBytes, randomBytes, utf8, uuidBytes } from '../primitives/bytes.ts';
import { Canonical } from '../primitives/canonical.ts';
import { openBlob, sealBlob } from '../primitives/hpke.ts';
import { hkdf } from '../primitives/hkdf.ts';
import { LABELS } from '../primitives/labels.ts';

/** Who an envelope is for: a member at one of their key versions. */
export interface EnvelopeRecipient {
  /** The member. */
  readonly userId: string;
  /** The member's identity key version the envelope is sealed to. */
  readonly userKeyVersion: number;
}

/**
 * Generates a new random vault key, for a new vault or the next key version.
 *
 * @returns 32 random bytes.
 */
export function generateVaultKey(): Uint8Array {
  return randomBytes(32);
}

/**
 * Derives the key that encrypts section content in a vault (`PROTOCOL.md` §6.1).
 *
 * @param vaultKey 32-byte vault key.
 * @param vaultId Vault the key belongs to.
 * @returns `HKDF(vaultKey, salt = vaultId, "cloak/v1/vault-content")`.
 */
export function contentKey(vaultKey: Uint8Array, vaultId: string): Uint8Array {
  return hkdf(requireKey(vaultKey), uuidBytes(vaultId), LABELS.vaultContent);
}

/**
 * Derives the key that wraps an earlier vault key (`PROTOCOL.md` §6.1).
 *
 * @param vaultKey 32-byte vault key.
 * @param vaultId Vault the key belongs to.
 * @returns `HKDF(vaultKey, salt = vaultId, "cloak/v1/vault-wrap")`.
 */
export function wrapKey(vaultKey: Uint8Array, vaultId: string): Uint8Array {
  return hkdf(requireKey(vaultKey), uuidBytes(vaultId), LABELS.vaultWrap);
}

/**
 * Computes a vault key's commitment, which the signed entry that creates the version carries
 * (`PROTOCOL.md` §6.1).
 *
 * @param vaultKey 32-byte vault key.
 * @param vaultId Vault.
 * @param keyVersion Version of the key.
 * @returns `HKDF(vaultKey, salt = uuid vaultId ‖ u32 keyVersion, "cloak/v1/vault-key-commit")`.
 * @throws {RangeError} when the version is outside `0..2^32-1`.
 */
export function keyCommitment(
  vaultKey: Uint8Array,
  vaultId: string,
  keyVersion: number,
): Uint8Array {
  // Canonical range-checks the version: a DataView would wrap 2^32 + 1 to 1.
  const salt = new Canonical().uuid(vaultId).u32(keyVersion).build();
  return hkdf(requireKey(vaultKey), salt, LABELS.vaultKeyCommit);
}

/**
 * Whether a key is the one a verified log commits to (`PROTOCOL.md` §6.1). A client checks every key
 * it opens before any use, and passes over one that is not (§6.3).
 *
 * @param vaultKey Key as opened from an envelope or a wrap.
 * @param vaultId Vault.
 * @param keyVersion Version the key claims to be.
 * @param committed Commitment of that version from the verified log.
 * @returns Whether it is the committed key.
 */
export function isCommittedKey(
  vaultKey: Uint8Array,
  vaultId: string,
  keyVersion: number,
  committed: Uint8Array,
): boolean {
  return equalBytes(keyCommitment(vaultKey, vaultId, keyVersion), committed);
}

/**
 * Builds an envelope's context (`PROTOCOL.md` §6.3), its HPKE associated data.
 *
 * @param vaultId Vault.
 * @param keyVersion Vault key version the envelope holds.
 * @param recipient Member and their key version.
 * @returns Canonical context.
 */
export function envelopeContext(
  vaultId: string,
  keyVersion: number,
  recipient: EnvelopeRecipient,
): Uint8Array {
  return Canonical.of(LABELS.vaultKey)
    .uuid(vaultId)
    .u32(keyVersion)
    .uuid(recipient.userId)
    .u32(recipient.userKeyVersion)
    .build();
}

/**
 * Seals a vault key to a member's X25519 key of their newest version (`PROTOCOL.md` §6.3).
 *
 * @param recipientPublicKey The member's X25519 public key of [recipient].userKeyVersion.
 * @param vaultId Vault.
 * @param keyVersion Vault key version.
 * @param recipient Member and their key version.
 * @param vaultKey 32-byte vault key at [keyVersion].
 * @param ephemeralIkm Fixed ephemeral input for tests; random by default.
 * @returns An 81-byte sealed blob.
 */
export function sealEnvelope(
  recipientPublicKey: Uint8Array,
  vaultId: string,
  keyVersion: number,
  recipient: EnvelopeRecipient,
  vaultKey: Uint8Array,
  ephemeralIkm?: Uint8Array,
): Promise<Uint8Array> {
  return sealBlob(
    recipientPublicKey,
    utf8(LABELS.vaultKey),
    envelopeContext(vaultId, keyVersion, recipient),
    requireKey(vaultKey),
    ephemeralIkm,
  );
}

/**
 * Opens a vault key sealed to the caller. Check it with {@link isCommittedKey} before use.
 *
 * @param encryptionPrivateKey The caller's X25519 private key of [recipient].userKeyVersion.
 * @param vaultId Vault.
 * @param keyVersion Vault key version the server named.
 * @param recipient The caller and the key version the envelope is sealed to.
 * @param envelope Sealed blob.
 * @returns The 32-byte vault key.
 * @throws {CloakCryptoError} `decryption_failed` when the envelope was made for another vault,
 *   version, member or member key version.
 */
export async function openEnvelope(
  encryptionPrivateKey: Uint8Array,
  vaultId: string,
  keyVersion: number,
  recipient: EnvelopeRecipient,
  envelope: Uint8Array,
): Promise<Uint8Array> {
  return requireKey(
    await openBlob(
      encryptionPrivateKey,
      utf8(LABELS.vaultKey),
      envelopeContext(vaultId, keyVersion, recipient),
      envelope,
    ),
  );
}

/** Which key version carries which earlier one (`PROTOCOL.md` §6.2). */
export interface KeyLink {
  /** The vault. */
  readonly vaultId: string;
  /** The version whose key wraps the other. */
  readonly keyVersion: number;
  /** The wrapped version: the newest earlier one its author could open. */
  readonly previousVersion: number;
}

/**
 * Builds the associated data of an earlier vault key.
 *
 * @param link The two versions.
 * @returns Canonical associated data.
 */
export function previousKeyAd(link: KeyLink): Uint8Array {
  return Canonical.of(LABELS.vaultPrevious)
    .uuid(link.vaultId)
    .u32(link.keyVersion)
    .u32(link.previousVersion)
    .build();
}

/**
 * Wraps an earlier vault key by a new one, so holders of the new key read older content.
 *
 * @param vaultKey Vault key at [link].keyVersion.
 * @param link The two versions.
 * @param previousKey Vault key at [link].previousVersion.
 * @param nonce Fixed nonce for tests; random by default.
 * @returns A 73-byte encrypted blob.
 */
export function wrapPreviousKey(
  vaultKey: Uint8Array,
  link: KeyLink,
  previousKey: Uint8Array,
  nonce?: Uint8Array,
): Uint8Array {
  requireEarlierVersion(link);
  return encryptBlob(
    wrapKey(vaultKey, link.vaultId),
    previousKeyAd(link),
    requireKey(previousKey),
    nonce,
  );
}

/**
 * Opens an earlier vault key with a newer one. Check it with {@link isCommittedKey} before use.
 *
 * @param vaultKey Vault key at [link].keyVersion.
 * @param link The two versions.
 * @param wrapped The wrap of [link].keyVersion.
 * @returns The 32-byte vault key at [link].previousVersion.
 * @throws {CloakCryptoError} `decryption_failed` when the wrap belongs to another vault or versions.
 */
export function unwrapPreviousKey(
  vaultKey: Uint8Array,
  link: KeyLink,
  wrapped: Uint8Array,
): Uint8Array {
  requireEarlierVersion(link);
  return requireKey(decryptBlob(wrapKey(vaultKey, link.vaultId), previousKeyAd(link), wrapped));
}

/** Fails unless the wrapped version is an earlier one. */
function requireEarlierVersion(link: KeyLink): void {
  if (link.previousVersion < 1 || link.previousVersion >= link.keyVersion)
    throw new CloakCryptoError('invalid_format', 'A key version wraps an earlier one');
}

/** Fails unless a value is a 32-byte vault key; returns it. */
function requireKey(key: Uint8Array): Uint8Array {
  if (key.length !== 32) throw new CloakCryptoError('invalid_format', 'Vault keys have 32 bytes');
  return key;
}
