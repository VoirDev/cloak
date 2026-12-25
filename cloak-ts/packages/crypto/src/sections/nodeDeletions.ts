import { sha256 } from '@noble/hashes/sha2.js';

import { CloakCryptoError } from '../CloakCryptoError.ts';
import { compareBytes, isUuid, utf8 } from '../primitives/bytes.ts';
import { Canonical, isBytes32, isU32, isU64 } from '../primitives/canonical.ts';
import { LABELS } from '../primitives/labels.ts';
import { sign } from '../primitives/signatures.ts';
import type { CheckpointLeaf } from '../vault/checkpoints.ts';
import type { KeyTrust } from '../vault/keyTrust.ts';
import type { VaultLogState } from '../vault/logState.ts';
import type { SectionMark } from './sectionMarks.ts';
import {
  checkWriter,
  findHead,
  judgingCheckpoints,
  requireCheckpoint,
  type HeadRefusal,
  type OpenCheckpoints,
  type SignedAtHead,
} from './signedHead.ts';

/** The fields of the signature that ends a whole node (`PROTOCOL.md` §8.5). */
export interface NodeDeletionFields extends Omit<SignedAtHead, 'signature'> {
  /** The node. */
  readonly nodeId: string;
  /** Digest of its live sections as the user was shown them; see {@link sectionsDigest}. */
  readonly sectionsDigest: Uint8Array;
}

/** A node's deletion as a member reads it. */
export interface NodeDeletion extends NodeDeletionFields, SignedAtHead {}

/**
 * Digests the live sections a node's deletion ends.
 *
 * @param sections The latest write of each, in any order.
 * @returns `SHA-256` over their names, data versions and hashes, by ascending bytes of the name.
 * @throws {CloakCryptoError} `invalid_format` when a section is named twice.
 */
export function sectionsDigest(sections: readonly Omit<CheckpointLeaf, 'nodeId'>[]): Uint8Array {
  if (new Set(sections.map(({ sectionName }) => sectionName)).size !== sections.length)
    throw new CloakCryptoError('invalid_format', 'A node has one section of each name');
  const message = new Canonical();
  for (const { sectionName, dataVersion, writeHash } of sections.toSorted((a, b) =>
    compareBytes(utf8(a.sectionName), utf8(b.sectionName)),
  ))
    message.str(sectionName).u64(dataVersion).digest32(writeHash);
  return sha256(message.build());
}

/**
 * Builds the message a writer signs to end a node.
 *
 * @param deletion The deletion's fields.
 * @returns Canonical message.
 */
export function nodeDeletionMessage(deletion: NodeDeletionFields): Uint8Array {
  return Canonical.of(LABELS.nodeDeletion)
    .uuid(deletion.vaultId)
    .uuid(deletion.nodeId)
    .u64(deletion.logSeq)
    .digest32(deletion.logHeadHash)
    .digest32(deletion.sectionsDigest)
    .uuid(deletion.writerUserId)
    .u32(deletion.writerKeyVersion)
    .build();
}

/**
 * Signs a node's deletion.
 *
 * @param deletion The deletion's fields.
 * @param signingSeed Seed of the writer's signing key of `writerKeyVersion`.
 * @returns The signature blob.
 */
export function signNodeDeletion(
  deletion: NodeDeletionFields,
  signingSeed: Uint8Array,
): Uint8Array {
  return sign(signingSeed, nodeDeletionMessage(deletion));
}

/**
 * Why a node's deletion does not stand (`PROTOCOL.md` §8.5):
 *
 * - `malformed`: a field is outside the range of its type in §3;
 * - `vault_deleted`: the vault's log ends in its deletion;
 * - a {@link HeadRefusal}: the head it cites, its writer or its signature;
 * - `not_in_checkpoint`: a checkpoint made after its head still holds the node;
 * - `rollback`: this device saw a write of the node that cites a later head.
 */
export type NodeDeletionRefusal =
  'malformed' | 'vault_deleted' | HeadRefusal | 'not_in_checkpoint' | 'rollback';

/** Outcome of judging a node's deletion. */
export type NodeDeletionCheck =
  | {
      /** Discriminant. */
      readonly ok: true;
      /**
       * Whether the device remembers the node as deleted even if it never saw the node: not once a
       * checkpoint was made after the deletion's head, since somebody removed since could have dated
       * it back.
       */
      readonly isRemembered: boolean;
    }
  | {
      /** Discriminant. */
      readonly ok: false;
      /** Why it does not stand. */
      readonly reason: NodeDeletionRefusal;
    };

/** What judging a node's deletion needs besides the verified log. */
export interface NodeDeletionOptions {
  /** What the reader knows of people's keys. */
  readonly trust: KeyTrust;
  /** The opened checkpoints; the ones `judgingCheckpoints` names must be there. */
  readonly checkpoints: OpenCheckpoints;
  /** What this device remembers of the node's sections. */
  readonly marks: readonly Pick<SectionMark, 'logSeq'>[];
}

/**
 * Judges whether a node's deletion stands (`PROTOCOL.md` §8.5).
 *
 * @param deletion The deletion, as served.
 * @param log The verified log of the node's vault.
 * @param options What the reader knows.
 * @returns Whether it stands, or the first rule it breaks.
 * @throws {RangeError} when `checkpoints` lacks one the deletion is judged by.
 */
export function checkNodeDeletion(
  deletion: NodeDeletion,
  log: VaultLogState,
  options: NodeDeletionOptions,
): NodeDeletionCheck {
  const refuse = (reason: NodeDeletionRefusal): NodeDeletionCheck => ({ ok: false, reason });
  if (!isWellFormed(deletion)) return refuse('malformed');
  if (log.deleted) return refuse('vault_deleted');
  const { trust, checkpoints, marks } = options;
  const message = nodeDeletionMessage(deletion);
  const head = findHead(deletion, message, log, trust);
  if (typeof head === 'string') return refuse(head);
  const writer = checkWriter(deletion, message, log, trust);
  if (writer !== undefined) return refuse(writer);

  const judging = judgingCheckpoints(log, deletion.logSeq);
  const holdsNode = (seq: number): boolean =>
    requireCheckpoint(checkpoints, seq).holdsNode(deletion.nodeId);
  if (judging !== undefined && (holdsNode(judging.first) || holdsNode(judging.latest)))
    return refuse('not_in_checkpoint');
  if (marks.some(({ logSeq }) => logSeq > deletion.logSeq)) return refuse('rollback');
  return { ok: true, isRemembered: judging === undefined };
}

/** Whether every field fits its type in the canonical encoding (`PROTOCOL.md` §3). */
function isWellFormed(deletion: NodeDeletionFields): boolean {
  return (
    isUuid(deletion.vaultId) &&
    isUuid(deletion.nodeId) &&
    isU64(deletion.logSeq) &&
    isBytes32(deletion.logHeadHash) &&
    isBytes32(deletion.sectionsDigest) &&
    isUuid(deletion.writerUserId) &&
    isU32(deletion.writerKeyVersion)
  );
}
