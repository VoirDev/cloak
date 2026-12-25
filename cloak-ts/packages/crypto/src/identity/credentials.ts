import { sha256 } from '@noble/hashes/sha2.js';

import { Canonical } from '../primitives/canonical.ts';
import type { KdfParams } from './masterKey.ts';
import { LABELS } from '../primitives/labels.ts';

/** A new private key bundle and the parameters that open it (`PROTOCOL.md` §5.4). */
export interface CredentialsChange {
  /** The user. */
  readonly userId: string;
  /** The identity key version whose keys sign the change, the current one. */
  readonly keyVersion: number;
  /** The credentials version the change creates. */
  readonly credentialsVersion: number;
  /** The new bundle. */
  readonly privateKeyBundle: Uint8Array;
  /** Argon2id parameters of the new bundle. */
  readonly kdf: KdfParams;
}

/**
 * Builds the statement a new private key bundle is signed with, so that someone holding only the
 * host's session cannot replace it.
 *
 * @param change The change.
 * @returns Canonical message.
 */
export function credentialsMessage(change: CredentialsChange): Uint8Array {
  return Canonical.of(LABELS.credentials)
    .uuid(change.userId)
    .u32(change.keyVersion)
    .u32(change.credentialsVersion)
    .digest32(sha256(change.privateKeyBundle))
    .digest32(sha256(change.kdf.salt))
    .u32(change.kdf.memoryKib)
    .u32(change.kdf.iterations)
    .u8(change.kdf.parallelism)
    .build();
}

/** The deletion of one's own identity (`PROTOCOL.md` §5.7). */
export interface IdentityDeletion {
  /** The user. */
  readonly userId: string;
  /** The current identity key version. */
  readonly keyVersion: number;
  /** The current credentials version. */
  readonly credentialsVersion: number;
  /** Unix time in seconds after which the server refuses the statement. */
  readonly notAfter: number;
}

/**
 * Builds the statement a user signs to delete their own identity, with the signing key and the
 * recovery signing key of the current version. It expires, so a captured one cannot be sent again
 * later.
 *
 * @param deletion The deletion.
 * @returns Canonical message.
 */
export function identityDeletionMessage(deletion: IdentityDeletion): Uint8Array {
  return Canonical.of(LABELS.identityDeletion)
    .uuid(deletion.userId)
    .u32(deletion.keyVersion)
    .u32(deletion.credentialsVersion)
    .u64(deletion.notAfter)
    .build();
}
