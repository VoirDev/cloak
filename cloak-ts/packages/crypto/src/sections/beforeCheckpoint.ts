import { equalBytes } from '../primitives/bytes.ts';
import type { CheckpointContents, CheckpointLeaf } from '../vault/checkpoints.ts';
import { checkSectionOrder, type OrderedWrite, type SectionMark } from './sectionMarks.ts';

/** The latest write of a section, a deletion included, as far as a checkpoint's author compares it. */
export interface LatestWrite extends OrderedWrite {
  /** Node of the section. */
  readonly nodeId: string;
  /** Section name. */
  readonly sectionName: string;
  /** Whether the write deletes the section. */
  readonly deleted: boolean;
}

/** The end of a node as the server serves it (`PROTOCOL.md` §8.5). */
export interface NodeEnd {
  /** The node. */
  readonly nodeId: string;
  /** The head a member's deletion cites; absent for a removal by the host. */
  readonly logSeq?: number | undefined;
}

/** A mark with the section it is for. */
export interface MarkedSection extends SectionMark {
  /** Node of the section. */
  readonly nodeId: string;
  /** Section name. */
  readonly sectionName: string;
}

/** What the author of a checkpoint compares before signing it (`PROTOCOL.md` §7.5). */
export interface BeforeCheckpoint {
  /** The vault's last checkpoint, opened; absent when it has none. */
  readonly last?: { readonly seq: number; readonly contents: CheckpointContents } | undefined;
  /** The latest write of every section of the vault, deletions included, as served. */
  readonly writes: readonly LatestWrite[];
  /** The end of every node that ended, as served. */
  readonly ends: readonly NodeEnd[];
  /** What this device remembers of the vault's sections. */
  readonly marks: readonly MarkedSection[];
  /** The nodes this device knows to be deleted. */
  readonly deletedNodes: ReadonlySet<string>;
}

/**
 * Compares what a server serves of a vault with its last checkpoint and with what this device
 * remembers, before the device signs a new checkpoint over it (`PROTOCOL.md` §7.5). It does not
 * judge whether each write stands.
 *
 * @param served What is served, and what the author knows.
 * @returns `rollback` when the server turns back time, `malformed` when it names a section twice, or
 *   `undefined` when the author may sign.
 */
export function checkBeforeCheckpoint(
  served: BeforeCheckpoint,
): 'rollback' | 'malformed' | undefined {
  const { last, writes, marks, deletedNodes } = served;
  const latest = new Map(writes.map((write) => [keyOf(write), write]));
  if (latest.size !== writes.length) return 'malformed';
  const ends = new Map(served.ends.map((end) => [end.nodeId, end]));
  const isExplained = (section: Pick<CheckpointLeaf, 'nodeId' | 'sectionName'>): boolean =>
    latest.has(keyOf(section)) || ends.has(section.nodeId);

  if (last !== undefined) {
    const { seq, contents } = last;
    if (writes.some((write) => turnsBack(write, seq, contents))) return 'rollback';
    if (!contents.leaves.every(isExplained)) return 'rollback';
    for (const { nodeId, logSeq } of ends.values())
      if (logSeq !== undefined && logSeq < seq && contents.holdsNode(nodeId)) return 'rollback';
  }
  if (writes.some(({ nodeId }) => deletedNodes.has(nodeId))) return 'rollback';
  for (const mark of marks) {
    if (!isExplained(mark)) return 'rollback';
    const write = latest.get(keyOf(mark));
    if (write !== undefined && checkSectionOrder(mark, write) !== undefined) return 'rollback';
    const endedAt = ends.get(mark.nodeId)?.logSeq;
    if (endedAt !== undefined && mark.logSeq > endedAt) return 'rollback';
  }
  return undefined;
}

/** Whether a served write cannot follow the last checkpoint, made by entry [seq]. */
function turnsBack(write: LatestWrite, seq: number, contents: CheckpointContents): boolean {
  const leaf = contents.leafOf(write);
  if (write.logSeq >= seq) return leaf !== undefined && write.dataVersion <= leaf.dataVersion;
  if (write.deleted) return leaf !== undefined;
  return leaf?.dataVersion !== write.dataVersion || !equalBytes(leaf.writeHash, write.writeHash);
}

/** A section's place in a map; no node id holds a slash. */
function keyOf({ nodeId, sectionName }: Pick<CheckpointLeaf, 'nodeId' | 'sectionName'>): string {
  return `${nodeId}/${sectionName}`;
}
