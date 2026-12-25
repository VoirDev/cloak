import { cloakUserId, logHead, type LogEntryKind, type Role } from '@voirdev/cloak-crypto';

import type { ServedEntry } from '../api/shapes.ts';
import { CloakInputError } from '../errors/CloakInputError.ts';
import { CloakNotAMemberError } from '../errors/CloakNotAMemberError.ts';
import { judgeEnds } from '../nodes/judgeEnds.ts';
import { describeWrite, type WrittenSection } from '../sections/DecryptedSection.ts';
import { judgeWrites, provesWriter } from '../sections/judgeWrites.ts';
import type { EndedNode } from '../sections/readVault.ts';
import type { SessionContext } from '../SessionContext.ts';
import type { Keyring } from '../trust/Keyring.ts';
import { LatestWrites } from './LatestWrites.ts';
import type { OpenVault } from './OpenVault.ts';
import { requireAcceptedBefore } from './requirements.ts';
import { SignedEntries } from './SignedEntries.ts';

/** What a signed change of a vault did: the kind of its log entry (`PROTOCOL.md` §7.2). */
export type VaultChange = LogEntryKind;

/** A signed change of a vault's members, roles or keys. */
export interface HistoryEntry {
  /** The vault. */
  readonly vaultId: string;
  /** Its number in the vault's log. */
  readonly seq: number;
  /** What was done. */
  readonly change: VaultChange;
  /** Host user id of who signed it. */
  readonly byUserId: string;
  /** Host user id of whom it is about, when it is about someone. */
  readonly userId?: string | undefined;
  /** The role given. */
  readonly role?: Role | undefined;
  /** When, by the server's word. */
  readonly at: Date;
}

/** A section by who last wrote or deleted it. */
export type HistorySection = WrittenSection & {
  /** Whether the last write deleted it. */
  readonly deleted: boolean;
};

/** What was done in a vault, newest first. Nothing here holds earlier content. */
export interface VaultHistory {
  /** Signed changes of members, roles and keys. */
  readonly entries: readonly HistoryEntry[];
  /** Sections by their last write only: what it replaced is gone, and with it who wrote that. */
  readonly sections: readonly HistorySection[];
  /** Records a member deleted, or, when nobody in particular was asked about, the service removed. */
  readonly ended: readonly EndedNode[];
}

/** Which part of a vault's history to read. */
export interface HistoryOptions {
  /** From when on. */
  readonly since: Date;
  /** Host user id of whose doing to list; everyone's by default. */
  readonly by?: string | undefined;
}

/**
 * Requires a date to list from.
 *
 * @param since The date.
 * @throws {CloakInputError} for none.
 */
function requireDate(since: Date): void {
  // Untyped callers may leave it out, and it has no default.
  if (!((since as unknown) instanceof Date) || Number.isNaN(since.getTime()))
    throw new CloakInputError('`since` is no date');
}

/**
 * Reads what was done in a vault.
 *
 * @param context The session.
 * @param vaultId The vault.
 * @param options Since when, and by whom.
 * @returns The history, newest first.
 * @throws {CloakNotAMemberError} for someone who was never in the vault.
 */
export async function readHistory(
  context: SessionContext,
  vaultId: string,
  { since, by }: HistoryOptions,
): Promise<VaultHistory> {
  requireDate(since);
  const vault = await context.book.open(vaultId);
  requireAcceptedBefore(vault);
  const byUserId = by === undefined ? undefined : cloakUserId(by);
  if (by !== undefined && !vault.state.history.has(byUserId ?? ''))
    throw new CloakNotAMemberError([by]);
  return historyOf(context, vault, since, byUserId);
}

/**
 * Lists what was signed in a vault since a date.
 *
 * @param context The session.
 * @param opened The vault.
 * @param since The date, by the server's word.
 * @param byUserId Cloak id of whose doing to list; everyone's by default.
 * @returns The history, newest first.
 */
async function historyOf(
  context: SessionContext,
  opened: OpenVault,
  since: Date,
  byUserId: string | undefined,
): Promise<VaultHistory> {
  const { book, keyring } = context;
  const { id: vaultId } = opened;
  const entries = await entriesSince(context, opened, since, byUserId);

  const latest = new LatestWrites(context, vaultId);
  await latest.refresh();
  const written = latest.writes
    .filter(
      ({ writtenAt, writerUserId }) =>
        new Date(writtenAt) >= since && (byUserId ?? writerUserId) === writerUserId,
    )
    .sort((one, other) => other.changeSeq - one.changeSeq);
  const ends = latest.ended
    .filter(
      ({ endedAt, deletion }) =>
        new Date(endedAt) >= since &&
        (byUserId === undefined || deletion?.writerUserId === byUserId),
    )
    .sort((one, other) => other.changeSeq - one.changeSeq);
  const { seq } = logHead(opened.state);
  const isBehind =
    written.some(({ logSeq }) => logSeq > seq) ||
    ends.some(({ deletion }) => (deletion?.logSeq ?? 0) > seq);
  const vault = isBehind ? await book.open(vaultId) : opened;
  const judgements = await judgeWrites(context, vault, written);
  const standing = await judgeEnds(context, vault, ends);
  return {
    entries,
    sections: written
      .filter((_, index) => provesWriter(judgements[index]?.refusal))
      .map((header) => ({
        ...describeWrite(header, new Date(header.writtenAt), keyring),
        deleted: header.deleted,
      })),
    ended: ends.flatMap(({ nodeId }) => {
      const end = standing.get(nodeId);
      return end === undefined ? [] : [{ address: { vaultId, nodeId }, ended: end }];
    }),
  };
}

/**
 * Lists the entries of a vault's log since a date.
 *
 * @param context The session.
 * @param vault The vault.
 * @param since The date, by the server's word.
 * @param byUserId Cloak id of whose entries; everyone's by default.
 * @returns The entries, newest first.
 */
async function entriesSince(
  context: SessionContext,
  vault: OpenVault,
  since: Date,
  byUserId: string | undefined,
): Promise<readonly HistoryEntry[]> {
  const { keyring } = context;
  const entries: ServedEntry[] = [];
  for await (const page of new SignedEntries(context, vault).backwards()) {
    const recent = page.filter(({ createdAt }) => new Date(createdAt) >= since);
    if (recent.length === 0) break;
    entries.push(
      ...recent.filter(({ authorUserId }) => (byUserId ?? authorUserId) === authorUserId),
    );
  }
  await keyring.load(
    entries.flatMap(({ authorUserId, subjectUserId }) =>
      subjectUserId === undefined ? [authorUserId] : [authorUserId, subjectUserId],
    ),
  );
  return entries.map((entry) => describeEntry(vault.id, entry, keyring));
}

/** An entry as the user is shown it. */
function describeEntry(vaultId: string, entry: ServedEntry, keyring: Keyring): HistoryEntry {
  const { seq, kind, authorUserId, subjectUserId, role, createdAt } = entry;
  return {
    vaultId,
    seq,
    change: kind,
    byUserId: keyring.nameOf(authorUserId),
    ...(subjectUserId !== undefined && { userId: keyring.nameOf(subjectUserId) }),
    ...(role !== undefined && { role }),
    at: new Date(createdAt),
  };
}
