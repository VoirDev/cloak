import { checkNodeDeletion, type NodeDeletion } from '@voirdev/cloak-crypto';

import type { ServedEnd } from '../api/shapes.ts';
import { loadWriters, recordsOf } from '../sections/judgeWrites.ts';
import { placeOf, raiseMarks, readMarks, type StoredMark } from '../sections/sectionMarks.ts';
import type { SessionContext } from '../SessionContext.ts';
import type { OpenVault } from '../vaults/OpenVault.ts';
import type { NodeEnd } from './NodeEnd.ts';

/**
 * Judges the ends of nodes the server serves (`PROTOCOL.md` §8.5), and remembers the deletions that
 * surely were made when they say.
 *
 * @param context The session.
 * @param vault The verified vault, its log no older than the ends.
 * @param ends The ends, one per node.
 * @returns How each node ended. A member's deletion that does not stand is left out.
 */
export async function judgeEnds(
  context: SessionContext,
  vault: OpenVault,
  ends: readonly ServedEnd[],
): Promise<ReadonlyMap<string, NodeEnd>> {
  const { checkpoints, keyring } = context;
  const { state } = vault;
  if (ends.length === 0) return new Map();
  const deletions = new Map<ServedEnd, NodeDeletion>();
  for (const end of ends)
    if (end.deletion !== undefined)
      deletions.set(end, { ...end.deletion, vaultId: vault.id, nodeId: end.nodeId });
  await loadWriters(context, state, [...deletions.values()]);
  const judging = new Map<ServedEnd, Awaited<ReturnType<typeof checkpoints.judging>>>();
  for (const [end, { logSeq }] of deletions)
    judging.set(end, await checkpoints.judging(state, logSeq));

  return recordsOf(context, vault).change(async (records) => {
    const known = await readMarks(
      { read: (record) => records.get(record) },
      state,
      ends.map(({ nodeId }) => nodeId),
    );
    const marksOf = new Map<string, StoredMark[]>();
    for (const [key, mark] of known.sections) {
      const { nodeId } = placeOf(key);
      marksOf.set(nodeId, [...(marksOf.get(nodeId) ?? []), mark]);
    }
    const ended = new Set<string>();
    const removed = new Set<string>();
    const result = new Map<string, NodeEnd>();
    for (const end of ends) {
      const { nodeId } = end;
      const at = new Date(end.endedAt);
      const deletion = deletions.get(end);
      if (deletion === undefined) {
        removed.add(nodeId);
        result.set(nodeId, { by: 'service', at });
        continue;
      }
      const marks = marksOf.get(nodeId) ?? [];
      const verdict = checkNodeDeletion(deletion, state, {
        trust: keyring.trust,
        checkpoints: judging.get(end) ?? new Map(),
        marks,
      });
      if (!verdict.ok) continue;
      // Otherwise somebody removed since could have dated it back.
      const confirmed = verdict.isRemembered || marks.length > 0 || known.ended.has(nodeId);
      if (confirmed) ended.add(nodeId);
      result.set(nodeId, {
        by: 'member',
        userId: keyring.nameOf(deletion.writerUserId),
        at,
        confirmed,
      });
    }
    await raiseMarks(records, state, { ended, removed });
    return result;
  });
}
