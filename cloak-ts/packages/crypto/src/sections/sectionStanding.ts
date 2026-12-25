import { sha256 } from '@noble/hashes/sha2.js';

import { equalBytes, isAbsent } from '../primitives/bytes.ts';
import type { KeyTrust } from '../vault/keyTrust.ts';
import type { VaultLogState } from '../vault/logState.ts';
import {
  isWellFormedSectionHeader,
  sectionHeaderMessage,
  type SectionHeader,
} from './sectionWrites.ts';
import {
  checkWriter,
  findHead,
  judgingCheckpoints,
  requireCheckpoint,
  type HeadRefusal,
  type JudgingCheckpoints,
  type OpenCheckpoints,
} from './signedHead.ts';

/**
 * Why a write does not stand (`PROTOCOL.md` §8.4 rules 1 to 4):
 *
 * - `malformed`: a header field is outside the range of its type in §3 or the form of §8.1;
 * - `bad_write_hash`: the write was served with another `writeHash` than its header gives;
 * - `vault_deleted`: the vault's log ends in its deletion, after which no write stands;
 * - a {@link HeadRefusal}: the head it cites, its writer or its signature;
 * - `wrong_key_version`: `vaultKeyVersion` is not the vault's key version at `logSeq`;
 * - `bad_deletion`: a deletion with a ciphertext, or a write without;
 * - `not_in_checkpoint`: the first checkpoint after its head does not hold it, or one holds what it
 *   deletes;
 * - `rollback`: the write was replaced or deleted since;
 * - `fork`: also when the latest checkpoint holds another write that is not newer.
 */
export type StandingRefusal =
  | 'malformed'
  | 'bad_write_hash'
  | 'vault_deleted'
  | HeadRefusal
  | 'wrong_key_version'
  | 'bad_deletion'
  | 'not_in_checkpoint'
  | 'rollback';

/** Outcome of judging a write's standing. */
export type StandingCheck =
  | {
      /** Discriminant. */
      readonly ok: true;
      /** The write's `writeHash`. */
      readonly writeHash: Uint8Array;
      /**
       * Whether the device remembers it as the section's newest write. A deletion with a checkpoint
       * after its head is not: someone who lost the right to write could have dated it back.
       */
      readonly raisesMark: boolean;
    }
  | {
      /** Discriminant. */
      readonly ok: false;
      /** Why it does not stand. */
      readonly reason: StandingRefusal;
    };

/** What judging a write's standing needs besides the verified log. */
export interface StandingOptions {
  /** What the reader knows of people's keys. */
  readonly trust: KeyTrust;
  /** The opened checkpoints; the ones {@link judgingCheckpoints} names must be there. */
  readonly checkpoints: OpenCheckpoints;
  /** `writeHash` as the server states it; when present it must match. */
  readonly servedWriteHash?: Uint8Array | undefined;
  /**
   * Whether this very write stood when this device judged it before (`PROTOCOL.md` §15): its
   * signature is not checked again, and every other rule is. Never set it for a refused write.
   */
  readonly stoodBefore?: boolean | undefined;
}

/**
 * Judges a write's standing from its header (`PROTOCOL.md` §8.4), except for rule 5, which is
 * `checkSectionOrder`. The caller has already continued the log to `logSeq` when it can.
 *
 * @param header The write's header, as served.
 * @param log The verified log of the write's vault.
 * @param options What the reader knows.
 * @returns The `writeHash` of a write that stands, or the first rule it breaks.
 * @throws {RangeError} when `checkpoints` lacks one the write is judged by.
 */
export function checkSectionStanding(
  header: SectionHeader,
  log: VaultLogState,
  options: StandingOptions,
): StandingCheck {
  const refuse = (reason: StandingRefusal): StandingCheck => ({ ok: false, reason });
  if (!isWellFormedSectionHeader(header)) return refuse('malformed');
  const message = sectionHeaderMessage(header);
  const writeHash = sha256(message);
  const { trust, checkpoints, servedWriteHash, stoodBefore } = options;
  if (servedWriteHash !== undefined && !equalBytes(servedWriteHash, writeHash))
    return refuse('bad_write_hash');
  if (log.deleted) return refuse('vault_deleted');

  const head = findHead(header, message, log, trust);
  if (typeof head === 'string') return refuse(head);
  if (header.vaultKeyVersion !== head.keyVersion) return refuse('wrong_key_version');
  if (header.deleted !== isAbsent(header.ciphertextHash)) return refuse('bad_deletion');
  const writer = checkWriter(header, stoodBefore === true ? undefined : message, log, trust);
  if (writer !== undefined) return refuse(writer);

  const judging = judgingCheckpoints(log, header.logSeq);
  if (judging === undefined) return { ok: true, writeHash, raisesMark: true };
  const refusal = header.deleted
    ? checkDeletedLeaves(header, judging, checkpoints)
    : checkLeaves(header, writeHash, judging, checkpoints);
  return refusal === undefined
    ? { ok: true, writeHash, raisesMark: !header.deleted }
    : refuse(refusal);
}

/** Rule 4 for a write with content: it is its section's leaf in both checkpoints. */
function checkLeaves(
  header: SectionHeader,
  writeHash: Uint8Array,
  { first, latest }: JudgingCheckpoints,
  checkpoints: OpenCheckpoints,
): StandingRefusal | undefined {
  const leafAt = (seq: number) => requireCheckpoint(checkpoints, seq).leafOf(header);
  const isLeaf = (leaf: ReturnType<typeof leafAt>): boolean =>
    leaf?.dataVersion === header.dataVersion && equalBytes(leaf.writeHash, writeHash);
  if (!isLeaf(leafAt(first))) return 'not_in_checkpoint';
  const leaf = leafAt(latest);
  if (isLeaf(leaf)) return undefined;
  return leaf === undefined || leaf.dataVersion > header.dataVersion ? 'rollback' : 'fork';
}

/** Rule 4 for a deletion: neither checkpoint holds a leaf for its section. */
function checkDeletedLeaves(
  header: SectionHeader,
  { first, latest }: JudgingCheckpoints,
  checkpoints: OpenCheckpoints,
): StandingRefusal | undefined {
  for (const seq of [first, latest]) {
    const leaf = requireCheckpoint(checkpoints, seq).leafOf(header);
    if (leaf !== undefined)
      return leaf.dataVersion > header.dataVersion ? 'rollback' : 'not_in_checkpoint';
  }
  return undefined;
}
