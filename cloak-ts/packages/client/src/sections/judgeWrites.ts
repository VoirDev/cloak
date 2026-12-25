import {
  checkSectionOrder,
  checkSectionStanding,
  headerWriteHash,
  judgingCheckpoints,
  type VaultLogState,
} from '@voirdev/cloak-crypto';

import type { ServedHeader } from '../api/shapes.ts';
import type { SectionRefusal } from '../errors/CloakSectionError.ts';
import type { SessionContext } from '../SessionContext.ts';
import type { RecordStore } from '../storage/sessionRecords.ts';
import type { OpenVault } from '../vaults/OpenVault.ts';
import { vouchingRecord } from '../vaults/vaultRecords.ts';
import { placeKey, raiseMarks, readMarks } from './sectionMarks.ts';

/** What judging a write gave. */
export interface Judgement {
  /** Why it is refused; absent when it stands. */
  readonly refusal?: SectionRefusal | undefined;
  /** Whether what this device saw of the section refused it, rather than the vault's log. */
  readonly byMark: boolean;
}

/**
 * Where what a vault shows is remembered: on the device while the user's acceptance counts, and
 * otherwise for this session alone.
 *
 * @param context The session.
 * @param vault The vault.
 * @returns The records.
 */
export function recordsOf(context: SessionContext, vault: OpenVault): RecordStore {
  return vault.accepted ? context.local : context.unaccepted;
}

/**
 * Judges the latest writes of sections (`PROTOCOL.md` §8.4) by the vault's log, its checkpoints and
 * what this device saw of them. Those that stand raise their marks and, in a vault that vouches, pin
 * their writers (§9).
 *
 * @param context The session.
 * @param vault The verified vault, its log no older than the writes.
 * @param writes The writes, one per section.
 * @param stoodAt The end of the log by which this device judged that very write to stand before; its
 *   standing is judged again only when a checkpoint was made since (§15).
 * @returns A judgement per write, in order.
 */
export async function judgeWrites<Write extends ServedHeader>(
  context: SessionContext,
  vault: OpenVault,
  writes: readonly Write[],
  stoodAt: (write: Write) => number | undefined = () => undefined,
): Promise<readonly Judgement[]> {
  const { checkpoints, keyring } = context;
  const { state } = vault;
  if (writes.length === 0) return [];
  await loadWriters(context, state, writes);

  const refusals = new Map<Write, SectionRefusal>();
  const raising = new Set<Write>();
  for (const write of writes) {
    const stood = stoodAt(write);
    if (stood !== undefined && judgingCheckpoints(state, stood) === undefined) {
      raising.add(write);
      continue;
    }
    const standing = checkSectionStanding(write, state, {
      trust: keyring.trust,
      checkpoints: await checkpoints.judging(state, write.logSeq),
      servedWriteHash: write.writeHash,
      stoodBefore: stood !== undefined,
    });
    if (!standing.ok) refusals.set(write, standing.reason);
    else if (standing.raisesMark) raising.add(write);
  }

  const behind = await recordsOf(context, vault).change(async (records) => {
    const refused = new Map<Write, SectionRefusal>();
    const standing = writes.filter((write) => !refusals.has(write));
    const marks = await readMarks(
      { read: (record) => records.get(record) },
      state,
      standing.map(({ nodeId }) => nodeId),
    );
    for (const write of standing) {
      const refusal = marks.ended.has(write.nodeId)
        ? 'node_deleted'
        : checkSectionOrder(marks.sections.get(placeKey(write)), write);
      if (refusal !== undefined) refused.set(write, refusal);
    }
    const kept = standing.filter((write) => !refused.has(write));
    await raiseMarks(records, state, { writes: kept.filter((write) => raising.has(write)) });
    if ((await records.get(vouchingRecord(vault.id)))?.vouches === true && vault.accepted)
      await keyring.vouch(
        records,
        vault.id,
        kept.map(({ writerUserId }) => writerUserId),
      );
    return refused;
  });

  return writes.map((write) => {
    const byLog = refusals.get(write);
    if (byLog !== undefined) return { refusal: byLog, byMark: false };
    const byMark = behind.get(write);
    return { refusal: byMark, byMark: byMark !== undefined };
  });
}

/** Refusals that say nobody proved who signed something. */
const UNPROVEN: ReadonlySet<SectionRefusal> = new Set([
  'malformed',
  'bad_write_hash',
  'fork',
  'not_a_head',
  'wrong_key_version',
  'bad_deletion',
  'not_an_editor',
  'bad_signature',
  'non_canonical_signature',
  'non_canonical_key',
  'small_order_key',
]);

/**
 * Whether a write or a deletion is proved to be of the editor it names, whether or not it stands.
 *
 * @param refusal Why it was refused, if it was.
 * @returns Whether its signature holds.
 */
export function provesWriter(refusal: SectionRefusal | undefined): boolean {
  return refusal === undefined || !UNPROVEN.has(refusal);
}

/**
 * Whether a write is proved to be of the editor it names. Its writer's keys are loaded.
 *
 * @param context The session.
 * @param state The vault's verified log.
 * @param header The write.
 * @returns Whether its signature holds.
 */
export async function isSignedWrite(
  { checkpoints, keyring }: SessionContext,
  state: VaultLogState,
  header: ServedHeader,
): Promise<boolean> {
  const standing = checkSectionStanding(header, state, {
    trust: keyring.trust,
    checkpoints: await checkpoints.judging(state, header.logSeq),
    servedWriteHash: header.writeHash,
  });
  return provesWriter(standing.ok ? undefined : standing.reason);
}

/**
 * Loads the keys of everyone who wrote, again for whoever signs with a version not known.
 *
 * @param context The session.
 * @param state The vault's verified log.
 * @param signed Writes or deletions.
 */
export async function loadWriters(
  { keyring }: SessionContext,
  state: VaultLogState,
  signed: readonly { readonly writerUserId: string; readonly writerKeyVersion: number }[],
): Promise<void> {
  // Someone the log never had is no editor, whatever keys they have.
  const members = signed.filter(({ writerUserId }) => state.history.has(writerUserId));
  await keyring.load(members.map(({ writerUserId }) => writerUserId));
  const newer = members.filter(
    ({ writerUserId, writerKeyVersion }) =>
      (keyring.newest(writerUserId)?.keyVersion ?? 0) < writerKeyVersion,
  );
  await keyring.load(
    newer.map(({ writerUserId }) => writerUserId),
    true,
  );
}

/**
 * The write a header is, as marks compare it.
 *
 * @param header The write.
 * @returns It with its computed `writeHash`.
 */
export function hashed<Header extends ServedHeader>(header: Header): Header {
  return { ...header, writeHash: headerWriteHash(header) };
}
