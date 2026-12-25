import { sha256 } from '@noble/hashes/sha2.js';

import type { PublicKeys } from '../identity/publicKeys.ts';
import { equalBytes, isAbsent } from '../primitives/bytes.ts';
import { checkSignature } from '../primitives/signatures.ts';
import { isWellFormedLeaf, openCheckpoint, type CheckpointLeaf } from './checkpoints.ts';
import { setFields, type SetFields } from './entryFields.ts';
import { applyEntry } from './entryRules.ts';
import { trustedKeys, type KeyTrust } from './keyTrust.ts';
import { LogDraft } from './LogDraft.ts';
import { isWellFormedLogEntry, logMessage, type LogEntryFields } from './logEntries.ts';
import type { LogRefusal } from './logRefusal.ts';
import type { VaultLogState } from './logState.ts';

/** A log entry as a member reads it. */
export interface LogEntry extends LogEntryFields {
  /** The author's signature over {@link logMessage}. */
  readonly signature: Uint8Array;
  /** Signature by the author's recovery signing key, on a transfer of ownership (§7.1). */
  readonly confirmation?: Uint8Array | undefined;
  /** `entryHash` as the server states it; when present it must match. */
  readonly entryHash?: Uint8Array | undefined;
  /** Leaves of the entry's checkpoint, when the reader has them; their root must match. */
  readonly checkpointLeaves?: readonly CheckpointLeaf[] | undefined;
}

/** Where reading a log starts, and what it is judged by. */
export interface VaultLogStart {
  /** The vault the reader asked for; every entry must belong to it. */
  readonly vaultId: string;
  /** What the reader knows of people's keys. */
  readonly trust: KeyTrust;
  /** A verified snapshot to continue; absent to start from `seq` 1. */
  readonly from?: VaultLogState | undefined;
  /**
   * Without a snapshot, the head the device keeps of a forgotten vault (`PROTOCOL.md` §15), through
   * which the log must pass.
   */
  readonly verifiedHead?: { readonly seq: number; readonly hash: Uint8Array } | undefined;
}

/** A log that breaks a rule. */
export interface RefusedLog {
  /** Discriminant. */
  readonly ok: false;
  /** Why the log is refused. */
  readonly reason: LogRefusal;
  /** First entry that breaks a rule. */
  readonly failSeq: number;
}

/** Outcome of reading a log. */
export type ReadVaultLogResult =
  | {
      /** Discriminant. */
      readonly ok: true;
      /** The verified state. */
      readonly state: VaultLogState;
    }
  | RefusedLog;

/**
 * Reads a vault log that arrives in pages. Each page is checked as it comes, so a forged one stops
 * the read; nothing read counts before {@link VaultLogReader.finish} says so.
 */
export interface VaultLogReader {
  /** `seq` the next entry must have. */
  readonly nextSeq: number;

  /**
   * Checks the next entries by `PROTOCOL.md` §7.6.
   *
   * @param entries Entries in order, right after the last one read.
   * @returns The first rule broken, after which the reader is done; `undefined` when all hold.
   */
  read(entries: readonly LogEntry[]): RefusedLog | undefined;

  /**
   * Ends the log where it was read to, and checks that it has an entry and passes through the head
   * the reader had verified.
   *
   * @returns The verified state, or the rule broken.
   */
  finish(): ReadVaultLogResult;
}

/**
 * Starts reading a vault log, from `seq` 1 or from a verified snapshot.
 *
 * @param start Where to start and what the reader knows.
 * @returns The reader.
 */
export function createVaultLogReader(start: VaultLogStart): VaultLogReader {
  const { vaultId, trust, from, verifiedHead } = start;
  const refuse = (reason: LogRefusal, failSeq: number): RefusedLog => ({
    ok: false,
    reason,
    failSeq,
  });
  const draft = new LogDraft(vaultId, from);
  return {
    get nextSeq() {
      return draft.nextSeq;
    },
    read(entries) {
      if (from !== undefined && from.vaultId !== vaultId)
        return refuse('broken_chain', from.points.length + 1);
      for (const entry of entries) {
        const failSeq = draft.nextSeq;
        const reason = readEntry(draft, entry, trust);
        if (reason !== undefined) return refuse(reason, failSeq);
      }
      return undefined;
    },
    finish() {
      if (draft.points.length === 0) return refuse('broken_chain', 1);
      if (from === undefined && verifiedHead !== undefined) {
        const point = draft.points[verifiedHead.seq - 1];
        if (point === undefined || !equalBytes(point.hash, verifiedHead.hash))
          return refuse('rollback', verifiedHead.seq);
      }
      return { ok: true, state: draft.toState() };
    },
  };
}

/** Checks one entry by §7.6 and applies it to the draft. */
function readEntry(draft: LogDraft, entry: LogEntry, trust: KeyTrust): LogRefusal | undefined {
  if (!isWellFormedLogEntry(entry) || entry.checkpointLeaves?.every(isWellFormedLeaf) === false)
    return 'malformed';

  // Rule 1: the chain.
  const message = logMessage(entry);
  const hash = sha256(message);
  if (entry.vaultId !== draft.vaultId || entry.seq !== draft.nextSeq) return 'broken_chain';
  if (!followsHash(entry.previousHash, draft.points.at(-1)?.hash)) return 'broken_chain';
  if (entry.entryHash !== undefined && !equalBytes(entry.entryHash, hash)) return 'broken_chain';
  if (draft.deleted) return 'vault_deleted';

  // Rule 2: the author, the signature and the confirmation. Rule 3: the rules of the kind.
  const fields = setFields(entry);
  const refusal =
    checkAuthor(draft, entry, fields, message, trust) ?? applyEntry(draft, entry, fields, trust);
  if (refusal !== undefined) return refusal;

  if (fields.checkpoint !== undefined) {
    const { checkpointLeaves } = entry;
    const root = fields.checkpoint;
    if (checkpointLeaves !== undefined && openCheckpoint(checkpointLeaves, root) === undefined)
      return 'bad_checkpoint';
    draft.checkpoints.push({ seq: entry.seq, root });
  }
  draft.points.push({
    seq: entry.seq,
    hash,
    kind: entry.kind,
    keyVersion: entry.keyVersion,
    authorUserId: entry.authorUserId,
    authorKeyVersion: entry.authorKeyVersion,
  });
  return undefined;
}

/** Whether `previousHash` is the last entry's hash, or absent before the first entry. */
function followsHash(previousHash: Uint8Array | undefined, last: Uint8Array | undefined): boolean {
  if (last === undefined) return isAbsent(previousHash);
  return previousHash !== undefined && equalBytes(previousHash, last);
}

/** Rule 2: a member, or the creator, signed the entry, and confirmed it where the kind needs it. */
function checkAuthor(
  draft: LogDraft,
  entry: LogEntry,
  fields: SetFields,
  message: Uint8Array,
  trust: KeyTrust,
): LogRefusal | undefined {
  const isFirst = draft.points.length === 0;
  if (isFirst !== (entry.kind === 'vault_created')) return 'invalid_entry';
  if (!isFirst && !draft.members.has(entry.authorUserId)) return 'not_authorized';
  const author = authorKeys(draft, entry, fields, trust);
  if (author === undefined) return 'unverified_keys';
  const signature = checkSignature(author.signingPublicKey, message, entry.signature);
  if (signature !== undefined) return signature;

  const { confirmation } = entry;
  if (entry.kind !== 'ownership_transferred')
    return confirmation === undefined ? undefined : 'unexpected_field';
  if (confirmation === undefined) return 'missing_confirmation';
  return checkSignature(author.recoverySigningPublicKey, message, confirmation);
}

/**
 * The author's trusted keys of `authorKeyVersion`: the ones the vault commits for them, or for
 * `vault_created` and `member_keys_replaced` the ones the entry names itself.
 */
function authorKeys(
  draft: LogDraft,
  { kind, authorUserId, authorKeyVersion }: LogEntryFields,
  fields: SetFields,
  trust: KeyTrust,
): PublicKeys | undefined {
  const namesOwnKeys = kind === 'vault_created' || kind === 'member_keys_replaced';
  const digest = namesOwnKeys ? fields.subjectKeys : draft.members.get(authorUserId)?.keysDigest;
  if (digest === undefined) return undefined;
  return trustedKeys(trust, authorUserId, { keyVersion: authorKeyVersion, keysDigest: digest });
}
