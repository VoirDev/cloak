import { sha256 } from '@noble/hashes/sha2.js';

import { isUuid } from '../primitives/bytes.ts';
import {
  Canonical,
  isBytes32,
  isFlag,
  isOptionalBytes32,
  isU32,
  isU64,
} from '../primitives/canonical.ts';
import { LABELS } from '../primitives/labels.ts';
import { sign } from '../primitives/signatures.ts';
import type { SectionAddress } from './sectionContent.ts';
import { isSectionName } from './sectionNames.ts';

/** The fields of a section write's signed message (`PROTOCOL.md` §8.2). */
export interface SectionWriteFields extends SectionAddress {
  /** 1 for the first write, then one more for each later one, deletions included. */
  readonly dataVersion: number;
  /** Whether the write deletes the section; a deletion has no ciphertext. */
  readonly deleted: boolean;
  /** Sequence number of the log head the writer verified right before writing. */
  readonly logSeq: number;
  /** `entryHash` of that head. */
  readonly logHeadHash: Uint8Array;
  /** `writeHash` of the section's previous write; absent for the first. */
  readonly previousWriteHash?: Uint8Array | undefined;
  /** Writer. */
  readonly writerUserId: string;
  /** The writer's identity key version that signs. */
  readonly writerKeyVersion: number;
  /** Section ciphertext; absent for a deletion. */
  readonly ciphertext?: Uint8Array | undefined;
}

/** A section write as a member reads it. */
export interface SectionWrite extends SectionWriteFields {
  /** The writer's signature over {@link sectionWriteMessage}. */
  readonly signature: Uint8Array;
}

/**
 * A write's signed fields with the ciphertext's digest in place of the ciphertext
 * (`PROTOCOL.md` §8.2): enough to check the signature and the write's standing.
 */
export interface SectionHeaderFields extends Omit<SectionWriteFields, 'ciphertext'> {
  /** `SHA-256(ciphertext)`; absent for a deletion. */
  readonly ciphertextHash?: Uint8Array | undefined;
}

/** A write's header as a member reads it. */
export interface SectionHeader extends SectionHeaderFields {
  /** The writer's signature. */
  readonly signature: Uint8Array;
}

/**
 * The digest a header carries in place of the ciphertext.
 *
 * @param ciphertext Section ciphertext.
 * @returns `SHA-256(ciphertext)`.
 */
export function sectionCiphertextHash(ciphertext: Uint8Array): Uint8Array {
  return sha256(ciphertext);
}

/**
 * The header of a write: its fields with the ciphertext replaced by its digest.
 *
 * @param write Write fields.
 * @returns The header fields.
 */
export function toSectionHeader<T extends SectionWriteFields>(
  write: T,
): Omit<T, 'ciphertext'> & SectionHeaderFields {
  const { ciphertext, ...rest } = write;
  return {
    ...rest,
    ...(ciphertext === undefined ? {} : { ciphertextHash: sectionCiphertextHash(ciphertext) }),
  };
}

/**
 * Builds the message a writer signs.
 *
 * @param write Write fields.
 * @returns Canonical message.
 */
export function sectionWriteMessage(write: SectionWriteFields): Uint8Array {
  return sectionHeaderMessage(toSectionHeader(write));
}

/**
 * Builds the signed message from a header; equal to {@link sectionWriteMessage} of the write.
 *
 * @param header Header fields.
 * @returns Canonical message.
 */
export function sectionHeaderMessage(header: SectionHeaderFields): Uint8Array {
  return Canonical.of(LABELS.sectionWrite)
    .uuid(header.vaultId)
    .uuid(header.nodeId)
    .str(header.sectionName)
    .u32(header.vaultKeyVersion)
    .u64(header.dataVersion)
    .flag(header.deleted)
    .u64(header.logSeq)
    .digest32(header.logHeadHash)
    .digest32(header.previousWriteHash)
    .uuid(header.writerUserId)
    .u32(header.writerKeyVersion)
    .digest32(header.ciphertextHash)
    .build();
}

/**
 * Tells whether every field of a header fits its type in the canonical encoding (`PROTOCOL.md`
 * §3), so that {@link sectionHeaderMessage} encodes it: UUIDs, `u32` and `u64` numbers in range, a
 * boolean `deleted` and 32-byte digests, and whether the section name has the only form §8.1 allows.
 * Fields typed by the compiler may still hold anything a server sent, so a reader checks before it
 * encodes.
 *
 * @param header Header fields, as served.
 * @returns Whether the header has a canonical message.
 */
export function isWellFormedSectionHeader(header: SectionHeaderFields): boolean {
  return (
    isUuid(header.vaultId) &&
    isUuid(header.nodeId) &&
    isSectionName(header.sectionName) &&
    isU32(header.vaultKeyVersion) &&
    isU64(header.dataVersion) &&
    isFlag(header.deleted) &&
    isU64(header.logSeq) &&
    isBytes32(header.logHeadHash) &&
    isOptionalBytes32(header.previousWriteHash) &&
    isUuid(header.writerUserId) &&
    isU32(header.writerKeyVersion) &&
    isOptionalBytes32(header.ciphertextHash)
  );
}

/**
 * Hashes a write into its `writeHash`, which the next write and checkpoints refer to.
 *
 * @param write Write fields.
 * @returns `SHA-256(sectionWrite)`.
 */
export function writeHash(write: SectionWriteFields): Uint8Array {
  return sha256(sectionWriteMessage(write));
}

/**
 * Hashes a header into the write's `writeHash`.
 *
 * @param header Header fields.
 * @returns `SHA-256(sectionWrite)`.
 */
export function headerWriteHash(header: SectionHeaderFields): Uint8Array {
  return sha256(sectionHeaderMessage(header));
}

/**
 * Signs a write.
 *
 * @param write Write fields.
 * @param signingSeed Seed of the writer's signing key of `writerKeyVersion`.
 * @returns The signature blob.
 */
export function signSectionWrite(write: SectionWriteFields, signingSeed: Uint8Array): Uint8Array {
  return sign(signingSeed, sectionWriteMessage(write));
}
