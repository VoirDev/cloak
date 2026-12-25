import { sha256 } from '@noble/hashes/sha2.js';

import { isUuid } from '../primitives/bytes.ts';
import {
  Canonical,
  isOptionalBytes32,
  isOptionalUuid,
  isU32,
  isU64,
} from '../primitives/canonical.ts';
import { LABELS } from '../primitives/labels.ts';
import { sign } from '../primitives/signatures.ts';

/** Role in a vault, weakest first; each role includes every weaker one. */
export type Role = 'viewer' | 'editor' | 'admin' | 'owner';

/** What a vault is for good: one person's, or one with members (`PROTOCOL.md` §7.2). */
export type VaultKind = 'personal' | 'shared';

/** Kind of a vault log entry (`PROTOCOL.md` §7.2). */
export type LogEntryKind =
  | 'vault_created'
  | 'member_added'
  | 'member_role_set'
  | 'member_removed'
  | 'member_keys_replaced'
  | 'key_rotated'
  | 'ownership_transferred'
  | 'vault_deleted';

/** Role codes of the canonical encoding (`PROTOCOL.md` §3); the order is the strength. */
export const ROLE_CODE = { viewer: 1, editor: 2, admin: 3, owner: 4 } as const satisfies Record<
  Role,
  number
>;

/** Vault kind codes of the canonical encoding (`PROTOCOL.md` §3). */
export const VAULT_KIND_CODE = { personal: 1, shared: 2 } as const satisfies Record<
  VaultKind,
  number
>;

/** Kind codes of the canonical encoding (`PROTOCOL.md` §3). */
export const KIND_CODE = {
  vault_created: 1,
  member_added: 2,
  member_role_set: 3,
  member_removed: 4,
  member_keys_replaced: 5,
  key_rotated: 6,
  ownership_transferred: 7,
  vault_deleted: 8,
} as const satisfies Record<LogEntryKind, number>;

/** The fields of a vault log entry's signed message (`PROTOCOL.md` §7.1). */
export interface LogEntryFields {
  /** Vault whose log the entry extends. */
  readonly vaultId: string;
  /** Position in the log, from 1. */
  readonly seq: number;
  /** `entryHash` of the previous entry; absent for `seq` 1. */
  readonly previousHash?: Uint8Array | undefined;
  /** Kind of entry. */
  readonly kind: LogEntryKind;
  /** Kind of the vault; only `vault_created` sets it. */
  readonly vaultKind?: VaultKind | undefined;
  /** The person the entry is about, if the kind takes one. */
  readonly subjectUserId?: string | undefined;
  /** Role set, if the kind takes one. */
  readonly role?: Role | undefined;
  /** Vault key version once the entry applies. */
  readonly keyVersion: number;
  /** `keysDigest` of the subject's keys; absent without a subject. */
  readonly subjectKeys?: Uint8Array | undefined;
  /** The subject's identity key version; absent with {@link LogEntryFields.subjectKeys}. */
  readonly subjectKeyVersion?: number | undefined;
  /** Commitment of the key version the entry creates. */
  readonly keyCommitment?: Uint8Array | undefined;
  /** Merkle root over the vault's latest writes; only `key_rotated` sets it (§7.5). */
  readonly checkpoint?: Uint8Array | undefined;
  /** Author, who signs. */
  readonly authorUserId: string;
  /** The author's identity key version that signs. */
  readonly authorKeyVersion: number;
}

/**
 * Tells whether one role includes another.
 *
 * @param role Role held, or `undefined` for none.
 * @param needed Role required.
 * @returns `true` when [role] is [needed] or stronger.
 */
export function roleIncludes(role: Role | undefined, needed: Role): boolean {
  return role !== undefined && ROLE_CODE[role] >= ROLE_CODE[needed];
}

/**
 * Tells whether someone may change the access of people with these roles: an admin or the owner, and
 * stronger than each of them (`PROTOCOL.md` §7.2).
 *
 * @param author Role of the one who would do it, or `undefined` for none.
 * @param roles The roles someone has and would get.
 * @returns Whether the author manages them all.
 */
export function manages(author: Role | undefined, ...roles: readonly Role[]): boolean {
  return (
    author !== undefined &&
    roleIncludes(author, 'admin') &&
    roles.every((role) => ROLE_CODE[author] > ROLE_CODE[role])
  );
}

/**
 * Tells whether every field of an entry fits its type in the canonical encoding (`PROTOCOL.md`
 * §3), so that {@link logMessage} encodes it: UUIDs, 32-byte values, `u32` and `u64` numbers in
 * range, and known kinds and role. Fields typed by the compiler may still hold anything a server
 * sent, so a reader checks before it encodes.
 *
 * @param entry Entry fields, as served.
 * @returns Whether the entry has a canonical message.
 */
export function isWellFormedLogEntry(entry: LogEntryFields): boolean {
  return (
    isUuid(entry.vaultId) &&
    isU64(entry.seq) &&
    isOptionalBytes32(entry.previousHash) &&
    Object.hasOwn(KIND_CODE, entry.kind) &&
    (entry.vaultKind === undefined || Object.hasOwn(VAULT_KIND_CODE, entry.vaultKind)) &&
    isOptionalUuid(entry.subjectUserId) &&
    (entry.role === undefined || Object.hasOwn(ROLE_CODE, entry.role)) &&
    isU32(entry.keyVersion) &&
    isOptionalBytes32(entry.subjectKeys) &&
    isU32(entry.subjectKeyVersion ?? 0) &&
    isOptionalBytes32(entry.keyCommitment) &&
    isOptionalBytes32(entry.checkpoint) &&
    isUuid(entry.authorUserId) &&
    isU32(entry.authorKeyVersion)
  );
}

/**
 * Builds the message an author signs for a vault log entry; absent ids are the nil UUID, absent
 * digests 32 zero bytes, an absent role, version or time 0.
 *
 * @param entry Entry fields.
 * @returns Canonical message.
 */
export function logMessage(entry: LogEntryFields): Uint8Array {
  return Canonical.of(LABELS.vaultLog)
    .uuid(entry.vaultId)
    .u64(entry.seq)
    .digest32(entry.previousHash)
    .u8(KIND_CODE[entry.kind])
    .u8(entry.vaultKind === undefined ? 0 : VAULT_KIND_CODE[entry.vaultKind])
    .uuid(entry.subjectUserId)
    .u8(entry.role === undefined ? 0 : ROLE_CODE[entry.role])
    .u32(entry.keyVersion)
    .digest32(entry.subjectKeys)
    .u32(entry.subjectKeyVersion ?? 0)
    .digest32(entry.keyCommitment)
    .digest32(entry.checkpoint)
    .uuid(entry.authorUserId)
    .u32(entry.authorKeyVersion)
    .build();
}

/**
 * Hashes a log entry into its `entryHash`, which the next entry chains to.
 *
 * @param entry Entry fields.
 * @returns `SHA-256(logMessage)`.
 */
export function entryHash(entry: LogEntryFields): Uint8Array {
  return sha256(logMessage(entry));
}

/**
 * Signs a log entry, or confirms an `ownership_transferred`, which carries a second signature over
 * the same message (`PROTOCOL.md` §7.1).
 *
 * @param entry Entry fields.
 * @param seed Seed of the author's signing key of `authorKeyVersion`, or for the confirmation of
 *   their recovery signing key.
 * @returns The signature blob.
 */
export function signLogEntry(entry: LogEntryFields, seed: Uint8Array): Uint8Array {
  return sign(seed, logMessage(entry));
}
