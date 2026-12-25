import type { LogEntryKind, Role, VaultKind } from './logEntries.ts';

/** A user's membership: their role and the key version it commits (`PROTOCOL.md` §7.2). */
export interface Membership {
  /** Role in the vault. */
  readonly role: Role;
  /** Committed identity key version; only it carries the member's rights. */
  readonly keyVersion: number;
  /** `keysDigest` of that version. */
  readonly keysDigest: Uint8Array;
}

/**
 * One verified entry as a snapshot keeps it: enough to place writes on the log and to tell who
 * signed what, without the entry itself.
 */
export interface LogPoint {
  /** Sequence number of the entry. */
  readonly seq: number;
  /** Its `entryHash`. */
  readonly hash: Uint8Array;
  /** Its kind. */
  readonly kind: LogEntryKind;
  /** The vault key version after it. */
  readonly keyVersion: number;
  /** Who signed it. */
  readonly authorUserId: string;
  /** The identity key version that signed it. */
  readonly authorKeyVersion: number;
}

/** A change of one user's membership, as of an entry. */
export interface MembershipChange {
  /** The entry that made it. */
  readonly seq: number;
  /** The membership from that entry on; absent once the user is no longer a member. */
  readonly membership?: Membership | undefined;
}

/** A `key_rotated`, with the checkpoint it carries (`PROTOCOL.md` §7.5). */
export interface CheckpointRecord {
  /** Sequence number of the entry. */
  readonly seq: number;
  /** The signed root. */
  readonly root: Uint8Array;
}

/**
 * A verified vault log (`PROTOCOL.md` §15): one point per entry, each member's history, the
 * checkpoints and the key commitments. It grows with the log, not with the log times the members.
 * A client keeps it as the vault's snapshot and continues it with new entries.
 */
export interface VaultLogState {
  /** The vault. */
  readonly vaultId: string;
  /** Whether it is a personal or a shared vault. */
  readonly kind: VaultKind;
  /** One point per entry; index `seq - 1`. Never empty. */
  readonly points: readonly LogPoint[];
  /** Members after the last entry, by user id. */
  readonly members: ReadonlyMap<string, Membership>;
  /** Every change of each user's membership, oldest first; see {@link membershipAt}. */
  readonly history: ReadonlyMap<string, readonly MembershipChange[]>;
  /** The checkpoints, in log order. */
  readonly checkpoints: readonly CheckpointRecord[];
  /** Key commitment of every vault key version. */
  readonly commitments: ReadonlyMap<number, Uint8Array>;
  /** Whether someone who should not has known the vault key since the last rotation (§7.4). */
  readonly rotationDue: boolean;
  /** Whether the owner deleted the vault; nothing follows that entry (§12.3). */
  readonly deleted: boolean;
}

/**
 * The last entry of a log state.
 *
 * @param state A verified log.
 * @returns The point.
 */
export function logHead(state: VaultLogState): LogPoint {
  const head = state.points.at(-1);
  if (head === undefined) throw new RangeError('A verified log has at least one entry');
  return head;
}

/**
 * A user's membership right after entry [seq]: what a write citing that head is judged by
 * (`PROTOCOL.md` §8.4).
 *
 * @param state A verified log.
 * @param userId The user.
 * @param seq An entry of the log.
 * @returns The membership, or `undefined` when the user was not a member then.
 */
export function membershipAt(
  state: Pick<VaultLogState, 'history'>,
  userId: string,
  seq: number,
): Membership | undefined {
  const changes = state.history.get(userId) ?? [];
  // Binary search for the first change after the entry.
  let low = 0;
  let high = changes.length;
  while (low < high) {
    const middle = (low + high) >> 1;
    if ((changes[middle]?.seq ?? 0) <= seq) low = middle + 1;
    else high = middle;
  }
  return changes[low - 1]?.membership;
}

/**
 * Who made a user a member of the vault the last time they joined it: the author of the
 * `vault_created` or `member_added` entry their current membership started with (`PROTOCOL.md`
 * §9).
 *
 * @param state A verified log.
 * @param userId The user.
 * @returns The author, or `undefined` when the user is not a member.
 */
export function addedBy(state: VaultLogState, userId: string): string | undefined {
  const seq = memberSince(state, userId);
  return seq === undefined ? undefined : state.points[seq - 1]?.authorUserId;
}

/**
 * The entry a user's current membership started with. An acceptance counts only at a head from there
 * on (`PROTOCOL.md` §9).
 *
 * @param state A verified log.
 * @param userId The user.
 * @returns Its `seq`, or `undefined` when the user is not a member.
 */
export function memberSince(state: VaultLogState, userId: string): number | undefined {
  const changes = state.history.get(userId) ?? [];
  let start = changes.length - 1;
  if (changes[start]?.membership === undefined) return undefined;
  while (start > 0 && changes[start - 1]?.membership !== undefined) start -= 1;
  return changes[start]?.seq;
}
