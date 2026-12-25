import type { SectionHeaderFields, SectionMark, VaultLogState } from '@voirdev/cloak-crypto';
import * as z from 'zod';

import type { Records, RecordType } from '../storage/LocalState.ts';
import { storedBytes, storedCount, storedMap, storedSet } from '../storage/recordShapes.ts';
import type { RecordStore } from '../storage/sessionRecords.ts';
import { vaultRecords } from '../vaults/vaultRecords.ts';

/** The newest write of a section this device saw (`PROTOCOL.md` §15). */
export interface StoredMark extends SectionMark {
  /** Whether the section is to be served: not once it was deleted, or the service removed it. */
  readonly isLive: boolean;
  /** Its change number, by the server's word: a read of later changes need not bring it. */
  readonly changeSeq: number;
}

/** A section's address within its vault. */
export interface SectionPlace {
  /** Node of the section. */
  readonly nodeId: string;
  /** Section name. */
  readonly sectionName: string;
}

/** A write a mark is raised to. */
export type SeenWrite = Pick<SectionHeaderFields, 'dataVersion' | 'logSeq' | 'deleted'> &
  SectionPlace & {
    /** Its `writeHash`, computed. */
    readonly writeHash: Uint8Array;
    /** Its change number, by the server's word. */
    readonly changeSeq: number;
  };

/** What this device remembers of a vault's nodes, or of some of them. */
export interface VaultMarks {
  /** The marks of sections, by {@link placeKey}. */
  readonly sections: ReadonlyMap<string, StoredMark>;
  /** The nodes known to be deleted, for good. */
  readonly ended: ReadonlySet<string>;
}

/** Nothing remembered. */
const NOTHING: VaultMarks = { sections: new Map(), ended: new Set() };

/** Every bucket of a vault: the first two characters of a node's id. */
const BUCKETS: readonly string[] = Array.from({ length: 256 }, (_, index) =>
  index.toString(16).padStart(2, '0'),
);

/** A section's place as a key. */
export function placeKey({ nodeId, sectionName }: SectionPlace): string {
  return `${nodeId}/${sectionName}`;
}

/** The place a key was made of. */
export function placeOf(key: string): SectionPlace {
  const [nodeId = '', sectionName = ''] = key.split('/');
  return { nodeId, sectionName };
}

/** The bucket a node's marks are in. */
function bucketOf({ nodeId }: Pick<SectionPlace, 'nodeId'>): string {
  return nodeId.slice(0, 2);
}

/** What is remembered of the nodes of a bucket. */
function marksRecord(vaultId: string, bucket: string): RecordType<VaultMarks> {
  return {
    name: `${vaultRecords(vaultId)}marks/${bucket}`,
    shape: z.object({
      sections: storedMap(
        z.tuple([
          z.string(),
          z.object({
            dataVersion: storedCount,
            writeHash: storedBytes,
            logSeq: storedCount,
            isLive: z.boolean(),
            changeSeq: z.number().int().nonnegative(),
          }),
        ]),
      ),
      ended: storedSet(z.string()),
    }),
  };
}

/**
 * Reads what this device remembers of a vault.
 *
 * @param store Where records of the vault are.
 * @param state The vault's verified log.
 * @param nodeIds The nodes; all of them by default.
 * @returns The marks. Those of other nodes in the same buckets are among them.
 */
export async function readMarks(
  store: Pick<RecordStore, 'read'>,
  state: VaultLogState,
  nodeIds?: Iterable<string>,
): Promise<VaultMarks> {
  const buckets =
    nodeIds === undefined
      ? BUCKETS
      : [...new Set([...nodeIds].map((nodeId) => bucketOf({ nodeId })))];
  const read = await Promise.all(
    buckets.map((bucket) => store.read(marksRecord(state.vaultId, bucket))),
  );
  return {
    sections: new Map(read.flatMap((marks) => [...(marks?.sections ?? [])])),
    ended: new Set(read.flatMap((marks) => [...(marks?.ended ?? [])])),
  };
}

/** What {@link raiseMarks} takes in. */
export interface SeenChanges {
  /** Latest writes of sections that stand. */
  readonly writes?: readonly SeenWrite[];
  /** Nodes known to be deleted from now on. Their marks go. */
  readonly ended?: ReadonlySet<string>;
  /** Nodes the service removed. Their marks stay, so nothing older comes back unnoticed. */
  readonly removed?: ReadonlySet<string>;
}

/**
 * Remembers what stands, and never lowers a mark.
 *
 * @param records The user's records, under the lock.
 * @param state The vault's verified log.
 * @param seen What stands.
 */
export async function raiseMarks(
  records: Records,
  state: VaultLogState,
  { writes = [], ended = new Set(), removed = new Set() }: SeenChanges,
): Promise<void> {
  const buckets = new Set([
    ...writes.map(bucketOf),
    ...[...ended, ...removed].map((nodeId) => bucketOf({ nodeId })),
  ]);
  for (const bucket of buckets) {
    const record = marksRecord(state.vaultId, bucket);
    const before = (await records.get(record)) ?? NOTHING;
    const isHere = (nodeId: string): boolean => bucketOf({ nodeId }) === bucket;
    const nowEnded = new Set([...before.ended, ...[...ended].filter(isHere)]);
    const sections = new Map(before.sections);
    let isChanged = nowEnded.size !== before.ended.size;
    for (const write of writes) {
      const { dataVersion, writeHash, logSeq, deleted, changeSeq } = write;
      const key = placeKey(write);
      const mark = sections.get(key);
      const isNewer =
        mark === undefined ||
        mark.dataVersion < dataVersion ||
        (mark.dataVersion === dataVersion && mark.changeSeq < changeSeq);
      if (!isHere(write.nodeId) || !isNewer) continue;
      sections.set(key, { dataVersion, writeHash, logSeq, isLive: !deleted, changeSeq });
      isChanged = true;
    }
    for (const [key, mark] of sections) {
      const { nodeId } = placeOf(key);
      if (nowEnded.has(nodeId)) isChanged = sections.delete(key);
      else if (mark.isLive && removed.has(nodeId)) {
        sections.set(key, { ...mark, isLive: false });
        isChanged = true;
      }
    }
    if (isChanged) await records.set(record, { sections, ended: nowEnded });
  }
}
