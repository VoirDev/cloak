import { equalBytes } from '../primitives/bytes.ts';
import { checkSignature, type SignatureRefusal } from '../primitives/signatures.ts';
import type { CheckpointContents } from '../vault/checkpoints.ts';
import { keysOfVersion, trustedKeys, type KeyTrust } from '../vault/keyTrust.ts';
import { roleIncludes } from '../vault/logEntries.ts';
import { membershipAt, type LogPoint, type VaultLogState } from '../vault/logState.ts';

/** What section writes and node deletions have in common: a head they cite, and who signed them. */
export interface SignedAtHead {
  /** The vault. */
  readonly vaultId: string;
  /** Sequence number of the log head the writer verified right before signing. */
  readonly logSeq: number;
  /** `entryHash` of that head. */
  readonly logHeadHash: Uint8Array;
  /** Who signed. */
  readonly writerUserId: string;
  /** The writer's identity key version that signs. */
  readonly writerKeyVersion: number;
  /** The writer's signature. */
  readonly signature: Uint8Array;
}

/**
 * Why what cites a head is refused for it or for its writer (`PROTOCOL.md` §8.4 rules 1 and 3):
 *
 * - `fork`: the log has another hash at `logSeq`, and the writer did sign this one;
 * - `not_a_head`: the log ends before `logSeq`;
 * - `not_an_editor`: the writer's keys were not committed for an editor at `logSeq`;
 * - a {@link SignatureRefusal}: the signature does not verify.
 */
export type HeadRefusal = 'fork' | 'not_a_head' | 'not_an_editor' | SignatureRefusal;

/**
 * The entry a write or a deletion cites (`PROTOCOL.md` §8.4 rule 1). A server can make up any
 * header, so another hash is a fork only with the writer's signature.
 *
 * @param signed The write or deletion.
 * @param message Its signed message.
 * @param log The verified log of its vault, which was not deleted.
 * @param trust What the reader knows of people's keys.
 * @returns The entry, or why the head is refused.
 */
export function findHead(
  signed: SignedAtHead,
  message: Uint8Array,
  log: VaultLogState,
  trust: KeyTrust,
): LogPoint | HeadRefusal {
  const point = signed.vaultId === log.vaultId ? log.points[signed.logSeq - 1] : undefined;
  if (point === undefined) return 'not_a_head';
  if (equalBytes(point.hash, signed.logHeadHash)) return point;
  const isSigned = keysOfVersion(trust, signed.writerUserId, signed.writerKeyVersion).some(
    (keys) => checkSignature(keys.signingPublicKey, message, signed.signature) === undefined,
  );
  return isSigned ? 'fork' : 'bad_signature';
}

/**
 * Checks that an editor's committed keys signed a write or a deletion (`PROTOCOL.md` §8.4 rule 3).
 *
 * @param signed The write or deletion, whose head is one of the log.
 * @param message Its signed message; absent to leave out a signature that was checked before.
 * @param log The verified log of its vault.
 * @param trust What the reader knows of people's keys.
 * @returns Why it is refused, or `undefined`.
 */
export function checkWriter(
  signed: SignedAtHead,
  message: Uint8Array | undefined,
  log: VaultLogState,
  trust: KeyTrust,
): HeadRefusal | undefined {
  const { writerUserId, writerKeyVersion, logSeq } = signed;
  const membership = membershipAt(log, writerUserId, logSeq);
  if (membership?.keyVersion !== writerKeyVersion || !roleIncludes(membership.role, 'editor'))
    return 'not_an_editor';
  const writer = trustedKeys(trust, writerUserId, membership);
  if (writer === undefined) return 'not_an_editor';
  if (message === undefined) return undefined;
  return checkSignature(writer.signingPublicKey, message, signed.signature);
}

/** The checkpoints made after a head, as far as they judge what cites it. */
export interface JudgingCheckpoints {
  /** `seq` of the first one. */
  readonly first: number;
  /** `seq` of the latest one, which may be the first. */
  readonly latest: number;
}

/**
 * The checkpoints a write or a deletion is judged by (`PROTOCOL.md` §8.4 rule 4): the first made
 * after its head, and the latest. The caller opens both before it asks for a verdict.
 *
 * @param log The verified log of the vault.
 * @param logSeq The head the write or deletion cites.
 * @returns Their `seq`, or `undefined` when no checkpoint was made after the head.
 */
export function judgingCheckpoints(
  log: Pick<VaultLogState, 'checkpoints'>,
  logSeq: number,
): JudgingCheckpoints | undefined {
  const first = log.checkpoints.find(({ seq }) => seq > logSeq);
  const latest = log.checkpoints.at(-1);
  return first === undefined || latest === undefined
    ? undefined
    : { first: first.seq, latest: latest.seq };
}

/** The opened checkpoints of a vault, by the `seq` of the entry that carries each. */
export type OpenCheckpoints = ReadonlyMap<number, CheckpointContents>;

/**
 * An opened checkpoint.
 *
 * @param checkpoints The opened checkpoints.
 * @param seq The entry that carries it.
 * @returns What it holds.
 * @throws {RangeError} when the caller did not open it.
 */
export function requireCheckpoint(checkpoints: OpenCheckpoints, seq: number): CheckpointContents {
  const contents = checkpoints.get(seq);
  if (contents === undefined)
    throw new RangeError(`What checkpoint ${String(seq)} holds is not given`);
  return contents;
}
